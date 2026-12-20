package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wushilin/pf-simple/pfrelay"
)

// ---------- secrets ----------

func TestSecretsSealAndOpen(t *testing.T) {
	dir := t.TempDir()
	box := &secretBox{path: filepath.Join(dir, "pf.key")}
	sealed, err := box.seal("k3f9-x2mq-7hpa")
	if err != nil {
		t.Fatal(err)
	}
	if !isSealed(sealed) || strings.Contains(sealed, "x2mq") {
		t.Fatalf("sealed = %q", sealed)
	}
	if info, err := os.Stat(box.path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", info, err)
	}
	again, _ := box.seal("k3f9-x2mq-7hpa")
	if again == sealed {
		t.Fatal("two seals of one value are equal: the nonce is not random")
	}
	for _, s := range []string{sealed, again} {
		if got, err := box.open(s); err != nil || got != "k3f9-x2mq-7hpa" {
			t.Fatalf("open = %q, %v", got, err)
		}
	}
	if got, _ := box.open("plain-text"); got != "plain-text" {
		t.Fatalf("plain text came back as %q", got)
	}
	// A fresh process reads the key from the file.
	if got, err := (&secretBox{path: box.path}).open(sealed); err != nil || got != "k3f9-x2mq-7hpa" {
		t.Fatalf("reload: %q, %v", got, err)
	}
	// Another key, or none, is refused loudly.
	other := &secretBox{path: filepath.Join(dir, "other.key")}
	if _, err := other.open(sealed); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing key: %v", err)
	}
	if _, err := other.seal("x"); err != nil {
		t.Fatal(err)
	}
	if _, err := other.open(sealed); err == nil || !strings.Contains(err.Error(), "another key") {
		t.Fatalf("wrong key: %v", err)
	}
	if _, err := (&secretBox{}).seal("x"); err == nil {
		t.Fatal("sealed without a config file")
	}
}

// ---------- the in-memory pipe ----------

func TestMemPipeLifecycle(t *testing.T) {
	t.Run("half-close", func(t *testing.T) {
		a, b := newMemPipe("a", "b")
		if _, err := a.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		_ = a.CloseWrite()
		got, err := io.ReadAll(b)
		if err != nil || string(got) != "hello" {
			t.Fatalf("read %q, %v", got, err)
		}
		// The other direction still works after a half-close.
		if _, err := b.Write([]byte("back")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(a, buf); err != nil || string(buf) != "back" {
			t.Fatalf("back: %q %v", buf, err)
		}
	})
	t.Run("close ends both directions for the peer", func(t *testing.T) {
		a, b := newMemPipe("a", "b")
		readErr := make(chan error, 1)
		go func() {
			_, err := b.Read(make([]byte, 1))
			readErr <- err
		}()
		time.Sleep(20 * time.Millisecond)
		_ = a.Close()
		select {
		case err := <-readErr:
			if err != io.EOF {
				t.Fatalf("peer read after close: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("a blocked read did not wake when the far end closed")
		}
		if _, err := b.Write([]byte("x")); err == nil {
			t.Fatal("a write to a closed peer succeeded")
		}
		if _, err := a.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("own read after close: %v", err)
		}
	})
	t.Run("a writer blocked on a full buffer wakes when the reader closes", func(t *testing.T) {
		a, b := newMemPipe("a", "b")
		werr := make(chan error, 1)
		go func() {
			_, err := a.Write(make([]byte, memPipeBuffer+1))
			werr <- err
		}()
		time.Sleep(20 * time.Millisecond)
		_ = b.Close()
		select {
		case err := <-werr:
			if err == nil {
				t.Fatal("the write succeeded")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the writer stayed blocked")
		}
	})
	t.Run("deadlines", func(t *testing.T) {
		a, b := newMemPipe("a", "b")
		_ = b.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
		start := time.Now()
		if _, err := b.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("read: %v", err)
		}
		if time.Since(start) > time.Second {
			t.Fatal("the deadline was late")
		}
		// Clearing it lets a read wait again; a write wakes it.
		_ = b.SetReadDeadline(time.Time{})
		go func() { time.Sleep(20 * time.Millisecond); _, _ = a.Write([]byte("z")) }()
		if n, err := b.Read(make([]byte, 1)); n != 1 || err != nil {
			t.Fatalf("read after clearing: %d %v", n, err)
		}
		_ = a.SetWriteDeadline(time.Now().Add(30 * time.Millisecond))
		if _, err := a.Write(make([]byte, memPipeBuffer+1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("write: %v", err)
		}
	})
}

// ---------- config ----------

func TestRelaySpecChecks(t *testing.T) {
	secrets = &secretBox{path: filepath.Join(t.TempDir(), "pf.key")}
	t.Cleanup(func() { secrets = &secretBox{} })
	for _, c := range []struct {
		spec listenerSpec
		want string
	}{
		{listenerSpec{Listen: "1", Target: "x:1", RelayWord: testWord}, "not both"},
		{listenerSpec{Listen: "1", RelayHub: "https://h/"}, "needs relay_word"},
		{listenerSpec{Listen: "1", RelayWord: "nope"}, "relay_word"},
		{listenerSpec{Listen: "1", RelayWord: testWord, RelayClientToken: "short"}, "client token"},
		{listenerSpec{Listen: "1", RelayWord: testWord, RelayHub: "http://h/"}, "https"},
		{listenerSpec{Listen: "1", RelayWord: testWord, RelayTransport: "udp"}, "relay_transport"},
		{listenerSpec{Listen: "1", RelayWord: testWord, RelayInsecure: true}, "remote hub"},
		{listenerSpec{Listen: "1", RelayWord: testWord, RelayHub: "h", RelayCA: "/nonexistent"}, "relay_ca"},
	} {
		if _, _, err := buildForwarding(c.spec); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: err = %v, want %q", c.spec, err, c.want)
		}
	}

	fw, spec, err := buildForwarding(listenerSpec{Listen: "2222", RelayWord: " K3F9-X2MQ-7HPA ", RelayClientToken: "client-token-123",
		RelayHub: "hub.example.com:8443/xzfe", RelayTransport: "ws"})
	if err != nil {
		t.Fatal(err)
	}
	if spec.RelayWord != testWord || spec.RelayHub != "https://hub.example.com:8443/xzfe" || spec.RelayTransport != "websocket" {
		t.Fatalf("normalized: %+v", spec)
	}
	if fw.target != "relay:k3f9-… @ hub.example.com:8443/xzfe" {
		t.Fatalf("label %q", fw.target)
	}
	// Nothing secret is shown or sent to the console.
	red := spec.redacted()
	js, _ := json.Marshal(red)
	if strings.Contains(string(js), "x2mq") || strings.Contains(string(js), "client-token") || !red.RelayWordSet || !red.RelayTokenSet {
		t.Fatalf("redacted: %s", js)
	}
	if red.RelayWordMasked != "k3f9-****-**pa" || red.RelayTokenMasked != "cl************23" {
		t.Fatalf("masked: %q %q", red.RelayWordMasked, red.RelayTokenMasked)
	}
	for in, want := range map[string]string{"": "", "abc": "***", "abcd": "****", "abcde": "ab*de", "12345678": "12****78"} {
		if got := maskSecret(in); got != want {
			t.Errorf("maskSecret(%q) = %q, want %q", in, got, want)
		}
	}
	// An edit that leaves the secrets empty keeps them; one that clears the
	// token drops it.
	kept := listenerSpec{Listen: "2222", RelayHub: spec.RelayHub}.keepSecrets(spec)
	if kept.RelayWord != testWord || kept.RelayClientToken != "client-token-123" {
		t.Fatalf("kept: %+v", kept)
	}
	if c := (listenerSpec{Listen: "2222", RelayClearToken: true}).keepSecrets(spec); c.RelayClientToken != "" {
		t.Fatal("the token was not cleared")
	}
	if c := (listenerSpec{Listen: "2222", Target: "h:1"}).keepSecrets(spec); c.RelayWord != "" {
		t.Fatal("a TCP target kept the word")
	}
	// The file keeps them sealed, and they open again.
	sealed, err := spec.sealed()
	if err != nil || !isSealed(sealed.RelayWord) || !isSealed(sealed.RelayClientToken) {
		t.Fatalf("sealed: %+v %v", sealed, err)
	}
	if _, back, err := buildForwarding(sealed); err != nil || back.RelayWord != testWord || back.RelayClientToken != "client-token-123" {
		t.Fatalf("reopened: %+v %v", back, err)
	}
}

// A listener added in the console is written to the config file with its
// secrets sealed, and loads again from it.
func TestRelayListenerSavedSealed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pf.toml")
	if err := os.WriteFile(path, []byte("[console]\nlisten = \"127.0.0.1:1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { secrets = &secretBox{} })
	mgr := newManager(cfg.forwards, cfg.console.manage, halfCloseIdleTimeout)
	mgr.configPath, mgr.consoleRaw = path, cfg.consoleRaw
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := mgr.startAll(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.shutdown)
	if _, err := mgr.add(listenerSpec{Listen: fmt.Sprintf("127.0.0.1:%d", freePort(t)), RelayWord: testWord, RelayClientToken: "client-token-123"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("x2mq")) || bytes.Contains(raw, []byte("client-token")) || !bytes.Contains(raw, []byte(secretPrefix)) {
		t.Fatalf("config file:\n%s", raw)
	}
	if _, err := os.Stat(secretKeyPath(path)); err != nil {
		t.Fatal(err)
	}
	for _, l := range mgr.snapshot() {
		if l.Spec.RelayWord != "" || l.Spec.RelayClientToken != "" {
			t.Fatalf("snapshot leaks a secret: %+v", l.Spec)
		}
	}
	secrets = &secretBox{}
	again, err := loadConfig(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(again.forwards) != 1 || again.forwards[0].stats.relay == nil || again.forwards[0].stats.relay.t.token != "client-token-123" {
		t.Fatalf("reloaded: %+v", again.forwards)
	}
}

// ---------- end to end ----------

// startRelayListener runs a listener whose target is the tunnel spec names,
// and returns its address.
func startRelayListener(t *testing.T, spec listenerSpec) (string, *listenerStats) {
	t.Helper()
	spec.Listen = "127.0.0.1:1" // only named: the test listens itself
	fw, _, err := buildForwarding(spec)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); ln.Close(); fw.stats.relay.close() })
	go acceptConnections(ctx, ln, fw.stats, halfCloseIdleTimeout)
	return ln.Addr().String(), fw.stats
}

// echoThrough sends a line through addr and reads it back, then half-closes
// and expects the end of the stream.
func echoThrough(t *testing.T, addr string) {
	t.Helper()
	c := dial(t, addr)
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	msg := []byte("through the tunnel\n")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo: %q %v", got, err)
	}
	_ = c.CloseWrite()
	if rest, err := io.ReadAll(c); err != nil || len(rest) != 0 {
		t.Fatalf("after half-close: %q %v", rest, err)
	}
}

func serveWord(t *testing.T, f *relayFixture, target, clientToken string, quic bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		// The next subtest may serve the same word: it must not take this
		// tunnel, about to close, for its own.
		waitFor(t, "the word to be given up", func() bool {
			_, err := f.hub.admitLocal(testWord, clientToken)
			return err != nil
		})
	})
	c := f.client(t, testWord, testServeToken)
	if quic {
		c = f.quicClient(t, testWord, testServeToken)
	}
	c.ClientToken = clientToken
	go func() { _ = c.Serve(ctx, target) }()
	waitFor(t, "the word to be served", func() bool {
		_, err := f.hub.admitLocal(testWord, clientToken)
		return err == nil
	})
}

func TestRelayListenerLocalHub(t *testing.T) {
	f := newRelayFixture(t, "")
	setLocalHub(f.hub)
	t.Cleanup(func() { setLocalHub(nil) })
	for _, quicServe := range []bool{false, true} {
		name := "websocket serving side"
		if quicServe {
			name = "quic serving side"
			f.withQUIC(t)
		}
		t.Run(name, func(t *testing.T) {
			serveWord(t, f, echoTarget(t), "client-token-123", quicServe)
			addr, stats := startRelayListener(t, listenerSpec{RelayWord: testWord, RelayClientToken: "client-token-123"})
			for range 3 {
				echoThrough(t, addr)
			}
			if stats.failed.Load() != 0 {
				t.Fatalf("%d failed", stats.failed.Load())
			}
			// A wrong token is refused at once, and the client is reset.
			bad, badStats := startRelayListener(t, listenerSpec{RelayWord: testWord, RelayClientToken: "wrong-token-123"})
			// The reset may come before the dial has returned.
			if c, err := net.Dial("tcp", bad); err == nil {
				_ = c.SetDeadline(time.Now().Add(15 * time.Second))
				_, err = c.Read(make([]byte, 1))
				c.Close()
				if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("a refused tunnel was not reset: %v", err)
				}
			}
			waitFor(t, "the failure to be counted", func() bool { return badStats.failed.Load() == 1 })
		})
	}
}

func TestRelayListenerRemoteHub(t *testing.T) {
	f := newRelayFixture(t, "")
	f.withQUIC(t)
	serveWord(t, f, echoTarget(t), "", false)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, transport := range []string{"", "quic", "websocket"} {
		t.Run("transport="+transport, func(t *testing.T) {
			addr, stats := startRelayListener(t, listenerSpec{RelayHub: f.url, RelayWord: testWord, RelayTransport: transport, RelayCA: ca})
			echoThrough(t, addr)
			echoThrough(t, addr)
			if stats.failed.Load() != 0 {
				t.Fatalf("%d failed", stats.failed.Load())
			}
			stats.relay.mu.Lock()
			fellBack := !stats.relay.quicUntil.IsZero()
			stats.relay.mu.Unlock()
			if fellBack {
				t.Fatal("auto fell back to WebSocket while QUIC works")
			}
		})
	}
}

// Where QUIC cannot be reached, auto falls back to WebSocket and stays
// there; a wrong token is not a reason to fall back.
func TestRelayListenerFallsBackToWebSocket(t *testing.T) {
	f := newRelayFixture(t, "") // no QUIC listener: discovery says so
	serveWord(t, f, echoTarget(t), "", false)
	addr, stats := startRelayListener(t, listenerSpec{RelayHub: f.url, RelayWord: testWord, RelayInsecure: true})
	echoThrough(t, addr)
	stats.relay.mu.Lock()
	until := stats.relay.quicUntil
	stats.relay.mu.Unlock()
	if time.Until(until) < quicRetryAfter-time.Minute {
		t.Fatalf("no fallback recorded: %v", until)
	}
	echoThrough(t, addr)
	if stats.failed.Load() != 0 {
		t.Fatalf("%d failed", stats.failed.Load())
	}
	if fallBack(context.Background(), pfrelay.ErrAccessDenied) {
		t.Fatal("a refusal of the token would fall back")
	}
}

// ---------- the lifecycle of a broken pipe ----------

// A target that resets its connection ends the client's at once, with a
// reset: not a clean FIN, and not after the half-close idle timeout.
func TestPipeAbortsOnUpstreamReset(t *testing.T) {
	target := startServer(t, func(c *net.TCPConn) {
		_, _ = c.Read(make([]byte, 1))
		_ = c.SetLinger(0)
		c.Close() // RST
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stats := newListenerStats(0, ln.Addr().String(), target)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); ln.Close() })
	go acceptConnections(ctx, ln, stats, time.Hour) // the idle timeout would never fire
	c := dial(t, ln.Addr().String())
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = c.Read(make([]byte, 1))
	if err == nil || err == io.EOF {
		t.Fatalf("client read: %v, want a reset", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("the client heard after %s", time.Since(start))
	}
}

// A serving side whose target is unreachable fails the connection through
// a local relay listener: the client is reset, not left open.
func TestRelayListenerTargetDown(t *testing.T) {
	f := newRelayFixture(t, "")
	setLocalHub(f.hub)
	t.Cleanup(func() { setLocalHub(nil) })
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()
	serveWord(t, f, deadAddr, "", false)
	addr, _ := startRelayListener(t, listenerSpec{RelayWord: testWord})
	c := dial(t, addr)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = c.Write([]byte("x"))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	if err == nil || err == io.EOF || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("client read: %v, want a reset", err)
	}
}

// ---------- probe ----------

func TestProbe(t *testing.T) {
	f := newRelayFixture(t, "")
	f.withQUIC(t)
	setLocalHub(f.hub)
	t.Cleanup(func() { setLocalHub(nil) })
	serveWord(t, f, echoTarget(t), "client-token-123", false)

	local := relayTarget{word: testWord, token: "client-token-123", transport: transportAuto}
	if r := local.probe(context.Background()); len(r) != 1 || !r[0].OK {
		t.Fatalf("local: %+v", r)
	}
	local.token = "wrong-token-123"
	if r := local.probe(context.Background()); r[0].OK || !strings.Contains(r[0].Detail, "wrong") {
		t.Fatalf("local, wrong token: %+v", r)
	}
	remote := relayTarget{hub: f.url, word: testWord, token: "client-token-123", transport: transportAuto, insecure: true}
	r := remote.probe(context.Background())
	if len(r) != 2 || !r[0].OK || !r[1].OK || r[0].Via != "QUIC" || r[1].Via != "WebSocket" {
		t.Fatalf("remote: %+v", r)
	}
	remote.word = otherWord
	if r := remote.probe(context.Background()); r[0].OK || r[1].OK || !strings.Contains(r[1].Detail, "access denied") {
		t.Fatalf("remote, nobody serving: %+v", r)
	}
	if r := probeTCP(context.Background(), echoTarget(t)); !r[0].OK {
		t.Fatalf("tcp: %+v", r)
	}

	// Through the console: a listener's probe, and the limit on repeats.
	mgr := newManager(nil, &managePolicy{}, halfCloseIdleTimeout)
	cs := newConsoleServer("", "", mgr)
	fw, _, err := buildForwarding(listenerSpec{Listen: "127.0.0.1:1", RelayWord: testWord, RelayClientToken: "client-token-123"})
	if err != nil {
		t.Fatal(err)
	}
	mgr.appendLocked(fw.stats, sourceConfig, false)
	h := cs.handler()
	probe := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/pf/api/listeners/0/probe", nil)
		req.Header.Set("X-PF-Console", "1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := probe()
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) || strings.Contains(rec.Body.String(), "x2mq") {
		t.Fatalf("probe: %d %s", rec.Code, rec.Body)
	}
	if rec := probe(); rec.Code != http.StatusOK {
		t.Fatalf("a second probe of this hub at once: %d", rec.Code)
	}
	// A remote hub's tunnel is probed at most once every few seconds.
	fw, _, err = buildForwarding(listenerSpec{Listen: "127.0.0.1:1", RelayHub: f.url, RelayInsecure: true, RelayWord: testWord, RelayClientToken: "client-token-123"})
	if err != nil {
		t.Fatal(err)
	}
	mgr.appendLocked(fw.stats, sourceConfig, false)
	probeRemote := func() int {
		req := httptest.NewRequest(http.MethodPost, "/pf/api/listeners/1/probe", nil)
		req.Header.Set("X-PF-Console", "1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if c := probeRemote(); c != http.StatusOK {
		t.Fatalf("remote probe: %d", c)
	}
	if c := probeRemote(); c != http.StatusTooManyRequests {
		t.Fatalf("a second remote probe at once: %d", c)
	}
}
