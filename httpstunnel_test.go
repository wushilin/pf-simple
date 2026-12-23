package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wushilin/pf-simple/internal/clientcli"
	"github.com/wushilin/pf-simple/internal/httptunnel"
	"github.com/wushilin/pf-simple/internal/tunnel"
	"github.com/wushilin/pf-simple/pfrelay"
)

type httpsTunnelFixture struct {
	h    *httpsTunnel
	cs   *consoleServer
	srv  *httptest.Server
	tls  *tls.Config
	path string // the config file
	base string
}

// newHTTPSTunnelFixture runs a console from a config file, served over https
// with the HTTP timeouts of the real one cut short, so a tunnel that is
// still under them breaks.
func newHTTPSTunnelFixture(t *testing.T, console string) *httpsTunnelFixture {
	t.Helper()
	path := writeConfig(t, "[console]\nlisten = \"127.0.0.1:1\"\n"+console)
	cfg, err := loadConfig(path, "")
	if err != nil {
		t.Fatal(err)
	}
	mgr := newManager(nil, cfg.console.manage, halfCloseIdleTimeout)
	mgr.configPath, mgr.consoleRaw, mgr.httpsRaw = cfg.configPath, cfg.consoleRaw, cfg.httpsTunnel
	cs := newConsoleServer("", "", mgr)
	h, err := newHTTPSTunnel(cfg.httpsTunnel, halfCloseIdleTimeout, mgr.allocID, cfg.console.manage)
	if err != nil {
		t.Fatal(err)
	}
	h.persist, h.denyDelay = mgr.saveHTTPSTunnel, 5*time.Millisecond
	h.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "echo.test":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		case "mixed.test": // one address inside 127.0.0.0/30, one outside
			return []netip.Addr{netip.MustParseAddr("127.0.0.9"), netip.MustParseAddr("127.0.0.1")}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	cs.httpsTunnel = h
	srv := httptest.NewUnstartedServer(cs.handler())
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond
	srv.StartTLS()
	t.Cleanup(func() { h.closeAll(); srv.CloseClientConnections(); srv.Close() })
	return &httpsTunnelFixture{h: h, cs: cs, srv: srv, path: path, base: srv.URL + consolePrefix,
		tls: srv.Client().Transport.(*http.Transport).TLSClientConfig}
}

// group adds a group with one token, which it returns.
func (f *httpsTunnelFixture) group(t *testing.T, name string, targets ...tunnelTargetSpec) string {
	t.Helper()
	if err := f.h.addGroup(name, targets); err != nil {
		t.Fatal(err)
	}
	token, err := f.h.addToken(name, "tok")
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func (f *httpsTunnelFixture) dial(token, host, port, address string) (net.Conn, error) {
	target, err := httptunnel.ParseTarget(host, port, address)
	if err != nil {
		return nil, err
	}
	return httptunnel.Dial(context.Background(), f.base+httptunnel.Path, token, target, f.tls)
}

func (f *httpsTunnelFixture) mustDial(t *testing.T, token, host, port, address string) net.Conn {
	t.Helper()
	c, err := f.dial(token, host, port, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return c
}

func statusOf(err error) int {
	var se *tunnel.StatusError
	if errors.As(err, &se) {
		return se.Code
	}
	return 0
}

func pingPong(t *testing.T, c net.Conn) {
	t.Helper()
	buf := make([]byte, 4)
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo: %q, %v", buf, err)
	}
}

// wantReset reads until c ends, and wants it to break, not finish.
func wantReset(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := io.Copy(io.Discard, c)
	if ne, ok := err.(net.Error); err == nil || ok && ne.Timeout() {
		t.Fatalf("the connection should be reset; it ended with %v", err)
	}
}

func portOf(t *testing.T, addr string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func TestHTTPSTunnelRules(t *testing.T) {
	for _, tc := range []struct {
		host, ports, address string // the rule
		reqHost, reqAddress  string // the request, port 443
		ip                   string // where it would go
		want                 bool
	}{
		{"vpn.example.com", "443", "", "vpn.example.com", "", "10.0.0.5", true},
		{"vpn.example.com", "443", "", "VPN.example.com.", "", "10.0.0.5", true},
		{"vpn.example.com", "1-442,444", "", "vpn.example.com", "", "10.0.0.5", false},
		{"vpn.example.com", "443", "", "other.example.com", "", "10.0.0.5", false},
		// The name is only a label once the client picks the address.
		{"vpn.example.com", "443", "", "vpn.example.com", "169.254.169.254", "169.254.169.254", false},
		{"*", "443", "", "x", "127.0.0.1", "127.0.0.1", false},
		{"*", "443", "", "x", "", "127.0.0.1", true},
		{"vpn.example.com", "443", "10.0.0.0/8", "vpn.example.com", "10.1.2.3", "10.1.2.3", true},
		{"vpn.example.com", "443", "10.0.0.0/8", "vpn.example.com", "11.1.2.3", "11.1.2.3", false},
		{"vpn.example.com", "443", "10.0.0.0/8", "vpn.example.com", "", "11.1.2.3", false},
		{"vpn.example.com", "443", "10.0.0.0/8", "vpn.example.com", "::ffff:10.1.2.3", "10.1.2.3", true},
		{"10.0.0.0/8", "443", "", "10.1.2.3", "", "10.1.2.3", true},
		{"10.0.0.0/8", "443", "", "::ffff:10.1.2.3", "", "10.1.2.3", true},
		{"10.0.0.0/8", "443", "", "10.1.2.3", "10.1.2.3", "10.1.2.3", true},
		{"10.0.0.0/8", "443", "", "10.1.2.3", "10.1.2.4", "10.1.2.4", false},
		{"10.0.0.0/8", "443", "", "ten.example.com", "", "10.1.2.3", false},
		{"2001:db8::/32", "443", "", "2001:db8::1", "", "2001:db8::1", true},
		{"2001:db8::1", "443", "", "[2001:DB8:0::1]", "", "2001:db8::1", true},
	} {
		rule, _, err := parseTunnelTarget(tunnelTargetSpec{tc.host, tc.ports, tc.address})
		if err != nil {
			t.Fatalf("%+v: %v", tc, err)
		}
		target, err := httptunnel.ParseTarget(tc.reqHost, "443", tc.reqAddress)
		if err != nil {
			t.Fatalf("%+v: %v", tc, err)
		}
		if got := rule.permits(target, netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("%+v: got %v", tc, got)
		}
	}
	for _, bad := range []tunnelTargetSpec{{"", "1", ""}, {"a b", "1", ""}, {"a", "", ""}, {"a", "0", ""}, {"a", "70000", ""}, {"a", "1", "b"}, {"10.0.0.0/33", "1", ""}, {"::ffff:10.0.0.0/104", "1", ""}} {
		if _, _, err := parseTunnelTarget(bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	// Names some resolvers read as addresses, and things that are neither.
	for _, host := range []string{"", "127.1", "0x7f.1", "2130706433", "0x7f000001", "a..b", "-a", "a/b", "a:1", "fe80::1%eth0", "a\nb", "127.0.0.1."} {
		if got, err := httptunnel.CleanHost(host); err == nil && got != "127.0.0.1" {
			t.Errorf("host %q was accepted as %q", host, got)
		}
	}
}

func TestHTTPSTunnelCarriesConnections(t *testing.T) {
	f := newHTTPSTunnelFixture(t, "")
	port := portOf(t, echoTarget(t))
	token := f.group(t, "vpn", tunnelTargetSpec{"echo.test", port, ""})
	if _, err := f.dial(token, "echo.test", port, ""); statusOf(err) != http.StatusNotFound {
		t.Fatalf("it is off until turned on: %v", err)
	}
	if err := f.h.setEnabled(true); err != nil {
		t.Fatal(err)
	}
	c := f.mustDial(t, token, "echo.test", port, "")
	pingPong(t, c)
	time.Sleep(500 * time.Millisecond) // past the HTTP server's timeouts
	pingPong(t, c)

	st := f.h.snapshot(f.cs.prefix)
	tok := st.Groups[0].Tokens[0]
	if tok.Conns != 1 || tok.Opened != 1 || tok.BytesUp != 8 || tok.BytesDown != 8 || tok.Sessions[0].Target != "echo.test:"+port {
		t.Fatalf("open: %+v", tok)
	}

	// Big and full duplex, then a half-close that lets the rest come back.
	const size = 8 << 20
	go func() {
		_, _ = c.Write(make([]byte, size))
		_ = c.(interface{ CloseWrite() error }).CloseWrite()
	}()
	if n, err := io.Copy(io.Discard, c); err != nil || n != size {
		t.Fatalf("got %d bytes, %v", n, err)
	}
	waitFor(t, "the connection to be counted as closed", func() bool {
		tok := f.h.snapshot(f.cs.prefix).Groups[0].Tokens[0]
		return tok.Conns == 0 && tok.BytesUp == size+8 && tok.BytesDown == size+8
	})
}

// A request without a valid token cannot tell this endpoint from a path
// that does not exist.
func TestHTTPSTunnelHidden(t *testing.T) {
	f := newHTTPSTunnelFixture(t, "")
	f.group(t, "vpn", tunnelTargetSpec{"*", "1-65535", ""})
	_ = f.h.setEnabled(true)
	send := func(path, token string) string {
		req, _ := http.NewRequest("PUT", f.base+path+"?host=127.0.0.1&port=1", nil)
		if token != "" {
			req.Header.Set(httptunnel.HeaderToken, token)
		}
		resp, err := f.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		resp.Header.Del("Date")
		body, _ := io.ReadAll(resp.Body)
		h, _ := json.Marshal(resp.Header)
		return resp.Status + string(h) + string(body)
	}
	unknown := send("/nothing-here", "")
	if !strings.HasPrefix(unknown, "404") {
		t.Fatal(unknown)
	}
	for _, token := range []string{"", "short", strings.Repeat("x", 40)} {
		if got := send("/tunnel", token); got != unknown {
			t.Errorf("token %q:\n%s\nan unknown path:\n%s", token, got, unknown)
		}
	}
	// Guessing blocks the address, and the right token then looks wrong too.
	f.h.guesses.limit = 3
	good, _ := f.h.addToken("vpn", "good")
	for range 3 {
		send("/tunnel", "wrong")
	}
	if got := send("/tunnel", good); got != unknown {
		t.Errorf("after guessing: %s", got)
	}
}

func TestHTTPSTunnelRefusals(t *testing.T) {
	f := newHTTPSTunnelFixture(t, "")
	port := portOf(t, echoTarget(t))
	closed := strconv.Itoa(freePort(t))
	token := f.group(t, "vpn",
		tunnelTargetSpec{"echo.test", port + "," + closed, ""},
		tunnelTargetSpec{"mixed.test", port, "127.0.0.0/30"},
		tunnelTargetSpec{"pinned.test", port, "127.0.0.1"},
		tunnelTargetSpec{"gone.test", port, ""})
	_ = f.h.setEnabled(true)
	for _, tc := range []struct {
		host, port, address string
		status              int
	}{
		{"echo.test", port, "", 0},
		{"mixed.test", port, "", 0}, // only its permitted address is dialed
		{"mixed.test", port, "127.0.0.1", 0},
		{"mixed.test", port, "127.0.0.9", 403},
		{"pinned.test", port, "", 0}, // needs no DNS
		{"echo.test", port, "127.0.0.1", 403},
		{"echo.test", "1", "", 403},
		{"127.0.0.1", port, "", 403},
		{"gone.test", port, "", 502},
		{"echo.test", closed, "", 502},
	} {
		c, err := f.dial(token, tc.host, tc.port, tc.address)
		if statusOf(err) != tc.status || (err != nil) != (tc.status != 0) {
			t.Errorf("%+v: %v", tc, err)
		}
		if err == nil {
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			pingPong(t, c)
			c.Close()
		}
	}
	raw := func(query string, header ...string) int {
		req, _ := http.NewRequest("PUT", f.base+"/tunnel?"+query, nil)
		req.Header.Set(httptunnel.HeaderToken, token)
		for i := 0; i+1 < len(header); i += 2 {
			req.Header.Set(header[i], header[i+1])
		}
		resp, err := f.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	good := "host=echo.test&port=" + port
	if code := raw(good); code != http.StatusUpgradeRequired {
		t.Errorf("no upgrade: %d", code)
	}
	if code := raw(good, "Connection", "Upgrade", "Upgrade", "pf-tunnel/9"); code != http.StatusUpgradeRequired {
		t.Errorf("another version: %d", code)
	}
	for _, q := range []string{"", "host=echo.test", "host=echo.test&port=0", "host=echo.test&port=http", "host=a%0Ab&port=1", good + "&address=echo.test"} {
		if code := raw(q, "Connection", "Upgrade", "Upgrade", httptunnel.Protocol); code != http.StatusBadRequest {
			t.Errorf("%q: %d", q, code)
		}
	}
}

// The console's own fences hold for tunnels as for listeners, and the name
// a client gives does not get an address past them.
func TestHTTPSTunnelFences(t *testing.T) {
	port := portOf(t, echoTarget(t))
	f := newHTTPSTunnelFixture(t, "allow_target_hosts = [\"echo.test\", \"10.0.0.0/8\"]\n")
	token := f.group(t, "vpn", tunnelTargetSpec{"*", "1-65535", ""}, tunnelTargetSpec{"*", "1-65535", "0.0.0.0/0"})
	_ = f.h.setEnabled(true)
	pingPong(t, f.mustDial(t, token, "echo.test", port, ""))
	for _, tc := range [][2]string{{"mixed.test", ""}, {"127.0.0.1", ""}, {"echo.test", "127.0.0.1"}} {
		if _, err := f.dial(token, tc[0], port, tc[1]); statusOf(err) != http.StatusForbidden {
			t.Errorf("%v: %v", tc, err)
		}
	}
}

// A change of settings reaches the connections that are open: what could
// not be opened any more is reset, and the rest is left alone.
func TestHTTPSTunnelChangesReachOpenConnections(t *testing.T) {
	f := newHTTPSTunnelFixture(t, "")
	port := portOf(t, echoTarget(t))
	target := tunnelTargetSpec{"echo.test", port, ""}
	_ = f.h.setEnabled(true)
	other := f.mustDial(t, f.group(t, "other", target), "echo.test", port, "")
	pingPong(t, other)
	token := f.group(t, "vpn", target)

	open := func() net.Conn {
		c := f.mustDial(t, token, "echo.test", port, "")
		pingPong(t, c)
		return c
	}
	c := open()
	if err := f.h.setTargets("vpn", []tunnelTargetSpec{{"else.test", "1", ""}, target}); err != nil {
		t.Fatal(err)
	}
	pingPong(t, c) // still allowed
	if err := f.h.setTargets("vpn", nil); err != nil {
		t.Fatal(err)
	}
	wantReset(t, c)
	if _, err := f.dial(token, "echo.test", port, ""); statusOf(err) != http.StatusForbidden {
		t.Fatalf("no targets left: %v", err)
	}
	_ = f.h.setTargets("vpn", []tunnelTargetSpec{target})

	c = open()
	old := token
	var err error
	if token, err = f.h.rotateToken("vpn", "tok"); err != nil {
		t.Fatal(err)
	}
	wantReset(t, c)
	if _, err := f.dial(old, "echo.test", port, ""); statusOf(err) != http.StatusNotFound {
		t.Fatalf("the replaced token: %v", err)
	}
	c = open()
	if err := f.h.deleteToken("vpn", "tok"); err != nil {
		t.Fatal(err)
	}
	wantReset(t, c)
	token, _ = f.h.addToken("vpn", "tok")
	c = open()
	if err := f.h.deleteGroup("vpn"); err != nil {
		t.Fatal(err)
	}
	wantReset(t, c)
	pingPong(t, other)
	if err := f.h.setEnabled(false); err != nil {
		t.Fatal(err)
	}
	wantReset(t, other)
}

// A target that breaks must not look like one that finished.
func TestHTTPSTunnelTargetReset(t *testing.T) {
	f := newHTTPSTunnelFixture(t, "")
	addr := startServer(t, func(c *net.TCPConn) {
		_, _ = c.Write([]byte("half an ans"))
		time.Sleep(50 * time.Millisecond)
		_ = c.SetLinger(0)
		c.Close()
	})
	token := f.group(t, "g", tunnelTargetSpec{"127.0.0.1", portOf(t, addr), ""})
	_ = f.h.setEnabled(true)
	wantReset(t, f.mustDial(t, token, "127.0.0.1", portOf(t, addr), ""))
}

// Behind a reverse proxy that terminates TLS and passes the upgrade on, the
// tunnel works and the console shows the client's address, not the proxy's.
func TestHTTPSTunnelBehindProxy(t *testing.T) {
	f := newHTTPSTunnelFixture(t, "")
	port := portOf(t, echoTarget(t))
	token := f.group(t, "g", tunnelTargetSpec{"echo.test", port, ""})
	_ = f.h.setEnabled(true)
	plain := httptest.NewServer(f.cs.handler())
	defer plain.Close()
	to, _ := url.Parse(plain.URL)
	https := true
	front := httptest.NewTLSServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(to)
		r.Out.Header.Set("X-Forwarded-For", "203.0.113.7")
		if https {
			r.Out.Header.Set("X-Forwarded-Proto", "https")
		}
	}})
	defer front.Close()
	f.base = front.URL + consolePrefix
	f.tls = front.Client().Transport.(*http.Transport).TLSClientConfig
	c := f.mustDial(t, token, "echo.test", port, "")
	pingPong(t, c)
	if got := f.h.snapshot("").Groups[0].Tokens[0].Sessions[0].ClientRemote; !strings.HasPrefix(got, "203.0.113.7") {
		t.Errorf("client shown as %s", got)
	}
	c.Close()
	https = false
	if _, err := f.dial(token, "echo.test", port, ""); statusOf(err) != http.StatusBadRequest {
		t.Errorf("a proxy that does not say https: %v", err)
	}
}

// Bytes sent along with the request belong to the target.
func TestHTTPSTunnelEarlyBytes(t *testing.T) {
	f := newHTTPSTunnelFixture(t, "")
	port := portOf(t, echoTarget(t))
	token := f.group(t, "g", tunnelTargetSpec{"echo.test", port, ""})
	_ = f.h.setEnabled(true)
	c, err := tls.Dial("tcp", f.srv.Listener.Addr().String(), f.tls)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, "PUT /pf/tunnel?host=echo.test&port="+port+" HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: "+
		httptunnel.Protocol+"\r\nX-Tunnel-Token: "+token+"\r\n\r\nearly")
	var got []byte
	buf := make([]byte, 1024)
	for !strings.HasSuffix(string(got), "\r\n\r\nearly") {
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("got %q, %v", got, err)
		}
		got = append(got, buf[:n]...)
	}
}

// The admin API, and what it leaves in the config file.
func TestHTTPSTunnelAPI(t *testing.T) {
	f := newHTTPSTunnelFixture(t, "")
	plain := httptest.NewServer(f.cs.handler())
	defer plain.Close()
	api := plain.URL + consolePrefix + "/api/https-tunnel"
	do := func(path, body string, want int) string {
		t.Helper()
		code, out := apiPost(t, api+path, body)
		if code != want {
			t.Fatalf("%s %s: %d %s", path, body, code, out)
		}
		return out
	}
	do("/groups", `{"name":"vpn","targets":[{"host":"VPN.example.com","ports":"1194","address":"10.0.0.5"}]}`, 204)
	do("/groups", `{"name":"vpn","targets":[]}`, 409)
	do("/groups", `{"name":"../x","targets":[]}`, 400)
	do("/groups", `{"name":"x","targets":[{"host":"a","ports":"no"}]}`, 400)
	do("/groups/none/targets", `{"targets":[]}`, 404)
	do("/groups/vpn/targets", `{}`, 400)
	var made struct{ Name, Token string }
	if err := json.Unmarshal([]byte(do("/groups/vpn/tokens", `{"name":"alice"}`, 200)), &made); err != nil || made.Name != "alice" || len(made.Token) != newTokenLen {
		t.Fatalf("%+v, %v", made, err)
	}
	do("/groups/vpn/tokens", `{"name":"alice"}`, 409)
	do("/groups/vpn/tokens", `{"name":"bob"}`, 200)
	do("/groups/vpn/tokens/bob/rotate", ``, 200)
	do("/groups/vpn/tokens/bob/delete", ``, 204)
	do("/groups/vpn/tokens/bob/delete", ``, 404)
	do("/settings", `{"enabled":true}`, 204)

	resp, err := http.Post(api+"/settings", "application/json", strings.NewReader(`{"enabled":false}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("without the CSRF header: %d", resp.StatusCode)
	}

	if strings.Contains(readFile(t, f.path), made.Token) {
		t.Fatal("the config file holds the token itself")
	}
	cfg, err := loadConfig(f.path, "")
	if err != nil {
		t.Fatal(err)
	}
	h, err := newHTTPSTunnel(cfg.httpsTunnel, time.Second, newManager(nil, nil, 0).allocID, nil)
	if err != nil {
		t.Fatal(err)
	}
	st := h.snapshot("/pf")
	if !st.Enabled || st.Path != "/pf/tunnel" || len(st.Groups) != 1 || len(st.Groups[0].Tokens) != 1 ||
		st.Groups[0].Targets[0] != (tunnelTargetSpec{"vpn.example.com", "1194", "10.0.0.5"}) {
		t.Fatalf("after a restart: %+v", st)
	}

	// A save that fails changes nothing.
	f.h.persist = func(*httpsTunnelTable) error { return errors.New("disk full") }
	do("/groups/vpn/delete", ``, 500)
	if len(f.h.snapshot("").Groups) != 1 {
		t.Fatal("the group is gone although it could not be saved")
	}
	f.h.persist = nil
	do("/groups/vpn/delete", ``, 403)
}

func TestHTTPSTunnelConfigErrors(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	for _, body := range []string{
		"[https_tunnel]\n[[https_tunnel.group]]\nname = \"a\"\n[[https_tunnel.group]]\nname = \"a\"\n",
		"[https_tunnel]\n[[https_tunnel.group]]\nname = \"a\"\n[[https_tunnel.group.target]]\nhost = \"x\"\n",
		"[https_tunnel]\n[[https_tunnel.group]]\nname = \"a\"\n[[https_tunnel.group.token]]\nname = \"t\"\ntoken_sha256 = \"zz\"\n",
		"[https_tunnel]\n[[https_tunnel.group]]\nname = \"a\"\n[[https_tunnel.group.token]]\nname = \"t\"\ntoken_sha256 = \"" + hash + "\"\n[[https_tunnel.group.token]]\nname = \"u\"\ntoken_sha256 = \"" + hash + "\"\n",
	} {
		if _, err := loadConfig(writeConfig(t, "[console]\nlisten = \"1\"\n"+body), ""); err == nil || !strings.Contains(err.Error(), "[https_tunnel]") {
			t.Errorf("%s: %v", body, err)
		}
	}
	path := filepath.Join(t.TempDir(), "x.toml")
	if err := os.WriteFile(path, []byte("[https_tunnel]\n[[forward]]\nlisten = \"1\"\ntarget = \"a:1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path, ""); err == nil {
		t.Error("[https_tunnel] without a [console] was accepted")
	}
}

// Runs the real command line in a child, as TestUnifiedClientProcess does.
func TestConnectRawProcess(t *testing.T) {
	args := os.Getenv("PF_TEST_CONNECT_RAW")
	if args == "" {
		return
	}
	os.Args = append([]string{"pf-client", "connect-raw"}, strings.Split(args, "\n")...)
	clientcli.Main(clientcli.Program{
		Name: "pf-client", Transport: "websocket", NewClient: pfrelay.NewClient,
		ProtoMin: pfrelay.ProtoMin, ProtoMax: pfrelay.ProtoMax,
	})
	os.Exit(0)
}

// connectRaw runs pf-client connect-raw to target, and returns its address
// once it listens.
func (f *httpsTunnelFixture) connectRaw(t *testing.T, token, target string) string {
	t.Helper()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	bind := net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t)))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestConnectRawProcess$")
	cmd.Env = append(os.Environ(), "PF_TEST_CONNECT_RAW="+strings.Join([]string{"-c", f.base + "/tunnel", "-t", token, "-h", target, "-b", bind, "--ca", ca}, "\n"))
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("pf-client:\n%s", logs.String())
		}
	})
	waitFor(t, "connect-raw to listen", func() bool {
		// Bound means taken: a connection would open a tunnel.
		ln, err := net.Listen("tcp", bind)
		if err == nil {
			ln.Close()
		}
		return err != nil
	})
	return bind
}

// Every local connection is a connection of its own to the target.
func TestConnectRaw(t *testing.T) {
	f := newHTTPSTunnelFixture(t, "")
	port := portOf(t, echoTarget(t))
	token := f.group(t, "g", tunnelTargetSpec{"echo.test", port, ""})
	_ = f.h.setEnabled(true)
	bind := f.connectRaw(t, token, "echo.test:"+port)
	for range 3 {
		c := dial(t, bind)
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		pingPong(t, c) // and stays open
	}
	if tok := f.h.snapshot("").Groups[0].Tokens[0]; tok.Conns != 3 || tok.Opened != 3 {
		t.Fatalf("%d open, %d opened; want 3", tok.Conns, tok.Opened)
	}
}

// The whole way to a server on the internet, by its name in real DNS. That
// TLS verifies as www.google.com shows whose bytes come back. Skipped where
// this machine cannot reach Google without the tunnel.
func TestConnectRawGoogle(t *testing.T) {
	const google = "www.google.com:443"
	direct, err := net.DialTimeout("tcp", google, 5*time.Second)
	if err != nil {
		t.Skipf("no way to %s from here: %v", google, err)
	}
	direct.Close()
	f := newHTTPSTunnelFixture(t, "")
	f.h.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	token := f.group(t, "g", tunnelTargetSpec{"www.google.com", "443", ""})
	_ = f.h.setEnabled(true)
	bind := f.connectRaw(t, token, google)
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true, // a connection for each request
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", bind)
		},
	}}
	const requests = 3
	for range requests {
		resp, err := client.Get("https://www.google.com/generate_204")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("Google answered %s", resp.Status)
		}
	}
	if n := f.h.snapshot("").Groups[0].Tokens[0].Opened; n != requests {
		t.Fatalf("%d connections for %d requests", n, requests)
	}
}
