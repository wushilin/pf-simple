package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/pem"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wushilin/pf-simple/internal/clientcli"
	"github.com/wushilin/pf-simple/pfrelay"
	"github.com/wushilin/pf-simple/pfrelayquic"
)

// The programs setup runs as: pf-client-quic, which falls back to
// pf-client's WebSocket.
var (
	setupWS   = clientcli.Program{Name: "pf-client", Transport: "websocket", Version: version, NewClient: pfrelay.NewClient, ProtoMin: pfrelay.ProtoMin, ProtoMax: pfrelay.ProtoMax}
	setupQUIC = clientcli.Program{Name: "pf-client-quic", Transport: "quic", Version: version, NewClient: pfrelayquic.NewClient, ProtoMin: pfrelayquic.Proto, ProtoMax: pfrelayquic.Proto, Other: &setupWS}
)

// TestSetupClientProcess runs pf-client-quic in a child, as ssh runs the
// ProxyCommand that setup ssh-client writes.
func TestSetupClientProcess(t *testing.T) {
	args := os.Getenv("PF_TEST_SETUP_ARGS")
	if args == "" {
		return
	}
	os.Args = append([]string{"pf-client-quic"}, strings.Split(args, "\n")...)
	clientcli.Main(setupQUIC)
	os.Exit(0)
}

// fakeSSHD greets every connection as an SSH server does, then echoes.
func fakeSSHD(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.WriteString(c, "SSH-2.0-FakeSSH_1.0\r\n")
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// setupEnv is a hub, an SSH server, and where setup thinks it is installed.
type setupEnv struct {
	f      *relayFixture
	sshd   string
	ca     string
	binDir string
}

func newSetupEnv(t *testing.T, quic bool) *setupEnv {
	t.Helper()
	f := newRelayFixture(t, "")
	if quic {
		f.withQUIC(t)
	}
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pf-client-quic", "pf-client"} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old := clientcli.Executable
	clientcli.Executable = func() (string, error) { return filepath.Join(binDir, "pf-client-quic"), nil }
	t.Cleanup(func() { clientcli.Executable = old })
	if resolved, err := filepath.EvalSymlinks(binDir); err == nil {
		binDir = resolved // as setup names it: /var is /private/var on macOS
	}
	return &setupEnv{f: f, sshd: fakeSSHD(t), ca: ca, binDir: binDir}
}

func (e *setupEnv) setup(t *testing.T, input string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := clientcli.Setup(setupQUIC, args, strings.NewReader(input), &out)
	return out.String(), err
}

func TestSetupSSHServer(t *testing.T) {
	for _, tc := range []struct {
		name string
		quic bool
		via  string
	}{{"over QUIC", true, "QUIC"}, {"falls back to WebSocket", false, "WebSocket"}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newSetupEnv(t, tc.quic)
			out, err := e.setup(t, "", "ssh-server", "--server", e.f.url, "--serve-token", testServeToken,
				"--target", e.sshd, "--name", "Test SSH", "--word", "k3f9-x2mq-7hpa", "--client-token", "hunter22x",
				"--ca", e.ca, "--yes", "--dry-run")
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			for _, want := range []string{
				"Accepted by pf-simple " + version, "Found SSH-2.0-FakeSSH_1.0", "Serve token:   " + testServeToken[:2] + "*",
				"Client token:  hu*****2x", "Test passed over " + tc.via, "the SSH server answered SSH-2.0-FakeSSH_1.0", "Dry run",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q:\n%s", want, out)
				}
			}
			if strings.Contains(out, testServeToken) || strings.Contains(out, "hunter22x") {
				t.Errorf("a token is shown in full:\n%s", out)
			}
			if !tc.quic && !strings.Contains(out, "Trying WebSocket") {
				t.Errorf("the fallback is not explained:\n%s", out)
			}
			// The trial registration is gone again: the word is free.
			c := e.f.client(t, "k3f9-x2mq-7hpa", "")
			c.ClientToken = "hunter22x"
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for c.Check(ctx) == nil {
				if !sleepFor(ctx, 50*time.Millisecond) {
					t.Fatal("the trial registration outlived setup")
				}
			}
		})
	}

	t.Run("refusals", func(t *testing.T) {
		e := newSetupEnv(t, true)
		base := []string{"ssh-server", "--server", e.f.url, "--ca", e.ca, "--target", e.sshd, "--name", "x", "--yes", "--dry-run"}
		for name, c := range map[string]struct {
			args []string
			want string
		}{
			"a wrong serve token": {[]string{"--serve-token", strings.Repeat("x", 40)}, "does not take this serve token"},
			"a bad word":          {[]string{"--serve-token", testServeToken, "--word", "abc"}, "word"},
			"a short token":       {[]string{"--serve-token", testServeToken, "--client-token", "short"}, "client token"},
			"no SSH server":       {[]string{"--serve-token", testServeToken, "--target", "127.0.0.1:1"}, "cannot reach 127.0.0.1:1"},
			"an untrusted cert":   {[]string{"--serve-token", testServeToken, "--ca", ""}, "not trusted"},
		} {
			args := append(append([]string{}, base...), c.args...)
			if name == "an untrusted cert" {
				args = []string{"ssh-server", "--server", e.f.url, "--yes", "--dry-run"}
			}
			if out, err := e.setup(t, "", args...); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v; want %q\n%s", name, err, c.want, out)
			}
		}
	})

	t.Run("questions", func(t *testing.T) {
		e := newSetupEnv(t, true)
		me, _ := user.Current()
		// Server, serve token, target, word (the random one), client token
		// (none), name, user; a bad target first.
		input := e.f.url + "\n" + testServeToken + "\n127.0.0.1:1\n" + e.sshd + "\n\n\nQuestion SSH\n" + me.Username + "\n"
		out, err := e.setup(t, input, "ssh-server", "--ca", e.ca, "--dry-run")
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if !strings.Contains(out, "cannot reach 127.0.0.1:1") || !strings.Contains(out, "Test passed over QUIC") || !strings.Contains(out, "Client token:  none") {
			t.Fatalf("output:\n%s", out)
		}
	})
}

func sleepFor(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func TestSetupSSHClient(t *testing.T) {
	e := newSetupEnv(t, true)
	home := t.TempDir()
	t.Setenv("HOME", home)
	const word, ct = "zz22-zz33-zz44", "hunter22x"

	// Not served yet: --yes takes "do not save" for the alias.
	args := []string{"ssh-client", "--alias", "lab", "--server", e.f.url, "--word", word, "--client-token", ct, "--user", "me", "--ca", e.ca, "--yes"}
	if out, err := e.setup(t, "", args...); err == nil || !strings.Contains(err.Error(), "not served") {
		t.Fatalf("an unserved word = %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(home, ".ssh", "config")); err == nil {
		t.Fatal("an alias was saved for a tunnel that failed its test")
	}

	// Served over WebSocket; setup connects over QUIC.
	s := e.f.client(t, word, testServeToken)
	s.ClientToken = ct
	up := make(chan struct{}, 1)
	s.Events.OnServing = func(ok bool) {
		if ok {
			select {
			case up <- struct{}{}:
			default:
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx, e.sshd) }()
	select {
	case <-up:
	case <-time.After(10 * time.Second):
		t.Fatal("the word was not served")
	}

	out, err := e.setup(t, "", args...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "Test passed over QUIC") || !strings.Contains(out, "ssh lab") || strings.Contains(out, ct) {
		t.Fatalf("output:\n%s", out)
	}
	cfgPath := filepath.Join(home, ".config", "pf-client", "lab.toml")
	if fi, err := os.Stat(cfgPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("config: %v, %v", fi, err)
	}
	sshConfig, _ := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	wantProxy := `ProxyCommand "` + filepath.Join(e.binDir, "pf-client-quic") + `" connect -c "` + cfgPath + `"`
	if !strings.Contains(string(sshConfig), "Host lab\n    User me\n") || !strings.Contains(string(sshConfig), wantProxy) {
		t.Fatalf("~/.ssh/config =\n%s", sshConfig)
	}

	// What ssh runs reaches the SSH server: the config works as written.
	cmdCtx, cmdCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cmdCancel()
	cmd := exec.CommandContext(cmdCtx, os.Args[0], "-test.run=^TestSetupClientProcess$")
	cmd.Env = append(os.Environ(), "PF_TEST_SETUP_ARGS=connect\n-c\n"+cfgPath)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(stdout)
	greeting, err := r.ReadString('\n')
	if err != nil || greeting != "SSH-2.0-FakeSSH_1.0\r\n" {
		t.Fatalf("through the ProxyCommand: %q, %v\n%s", greeting, err, stderr.String())
	}
	_, _ = io.WriteString(stdin, "ping\n")
	if echo, err := r.ReadString('\n'); err != nil || echo != "ping\n" {
		t.Fatalf("echo = %q, %v", echo, err)
	}
	stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the ProxyCommand ended with %v\n%s", err, stderr.String())
	}

	// Again, with another user: the block is replaced, not added.
	args[10] = "other" // --user
	if out, err := e.setup(t, "", args...); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	sshConfig, _ = os.ReadFile(filepath.Join(home, ".ssh", "config"))
	if strings.Count(string(sshConfig), "Host lab") != 1 || !strings.Contains(string(sshConfig), "User other") {
		t.Fatalf("~/.ssh/config after a second setup =\n%s", sshConfig)
	}

	// A wrong client token fails the test.
	args[10], args[8], args[2] = "me", "wrong-token-1", "lab2" // --user, --client-token, --alias
	if out, err := e.setup(t, "", args...); err == nil {
		t.Fatalf("a wrong client token passed:\n%s", out)
	}
}
