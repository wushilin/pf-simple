package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/wushilin/pf-simple/internal/clientcli"
	"github.com/wushilin/pf-simple/pfrelay"
)

// Run the real CLI entry point in a child so shutdown goes through its
// signal handler and an exit on startup failure is observable.
func TestUnifiedClientProcess(t *testing.T) {
	config := os.Getenv("PF_TEST_UNIFIED_CONFIG")
	if config == "" {
		return
	}
	os.Args = []string{"pf-client", "run", "-c", config}
	clientcli.Main(clientcli.Program{
		Name: "pf-client", Transport: "websocket", NewClient: pfrelay.NewClient,
		ProtoMin: pfrelay.ProtoMin, ProtoMax: pfrelay.ProtoMax,
	})
	os.Exit(0)
}

func runUnifiedClient(t *testing.T, body string, mode os.FileMode) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "client.toml")
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestUnifiedClientProcess$")
	cmd.Env = append(os.Environ(), "PF_TEST_UNIFIED_CONFIG="+path)
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	return cmd, &logs
}

func TestUnifiedClientTwoExchanges(t *testing.T) {
	first := newRelayFixture(t, "")
	second := newRelayFixture(t, "")
	second.mount("/office")
	dir, err := os.MkdirTemp("/tmp", "pf-client-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "forward.sock")
	addr := &net.UnixAddr{Name: socket, Net: "unix"}
	stale, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
	tcpAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	body := fmt.Sprintf(`
[[exchange]]
id = "first"
endpoint = %q
serve_token = %q
insecure = true

[[exchange]]
id = "second"
endpoint = %q
insecure = true

[[serve]]
exchange_id = "first"
word = %q
name = "First"
target = %q

[[serve]]
exchange_id = "second"
word = %q
name = "Second"
target = %q
serve_token = %q
client_token = "open-sesame"

[[connect]]
exchange_id = "first"
word = %q
bind_addr = %q

[[connect]]
exchange_id = "second"
word = %q
client_token = "open-sesame"
bind_type = "sock"
bind_addr = %q
bind_mode = "0660"
`, first.url, testServeToken, second.url, testWord, echoTarget(t), otherWord, echoTarget(t), testServeToken2, testWord, tcpAddr, otherWord, socket)

	cmd, logs := runUnifiedClient(t, body, 0o600)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Log(logs.String())
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c1 := first.client(t, testWord, "")
	c2 := second.client(t, otherWord, "")
	c2.ClientToken = "open-sesame"
	defer c1.Close()
	defer c2.Close()
	waitFor(t, "both unified-config registrations", func() bool {
		return c1.Check(ctx) == nil && c2.Check(ctx) == nil
	})
	info, err := os.Stat(socket)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode = %v", info.Mode())
	}
	for _, bind := range []struct{ network, address string }{{"tcp", tcpAddr}, {"unix", socket}} {
		conn, err := net.DialTimeout(bind.network, bind.address, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, "unified echo"); err != nil {
			t.Fatal(err)
		}
		if err := conn.(pfrelay.HalfCloser).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(conn); err != nil || string(got) != "unified echo" {
			t.Fatalf("%s echo = %q, %v", bind.network, got, err)
		}
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	waited = true
	if err != nil {
		t.Fatalf("shutdown: %v\n%s", err, logs)
	}
	if _, err := os.Lstat(socket); !os.IsNotExist(err) {
		t.Fatalf("socket after SIGTERM: %v", err)
	}
	for _, want := range []string{"[first k3f9-x2mq-7hpa] serve target", "[first k3f9-x2mq-7hpa] connect listening",
		"[second zz22-zz33-zz44] serve target", "[second zz22-zz33-zz44] connect listening", "unix:" + socket + " -> tunnel"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("missing log %q in %s", want, logs)
		}
	}
}

func TestUnifiedClientSocketStartupFailure(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "pf-client-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	first, second := filepath.Join(dir, "first.sock"), filepath.Join(dir, "second.sock")
	body := fmt.Sprintf(`
[[exchange]]
id = "test"
endpoint = "https://127.0.0.1:1/"

[[connect]]
exchange_id = "test"
word = %q
bind_type = "sock"
bind_addr = %q

[[connect]]
exchange_id = "test"
word = %q
bind_type = "sock"
bind_addr = %q
`, testWord, first, otherWord, second)
	checkFailure := func(want string) {
		t.Helper()
		cmd, logs := runUnifiedClient(t, body, 0o600)
		if err := cmd.Run(); err == nil || !strings.Contains(logs.String(), want) {
			t.Fatalf("startup = %v\n%s", err, logs)
		}
		if _, err := os.Lstat(first); !os.IsNotExist(err) {
			t.Fatalf("first socket after startup failure: %v", err)
		}
	}
	t.Run("regular file", func(t *testing.T) {
		if err := os.WriteFile(second, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		checkFailure("exists and is not a Unix socket")
		if got, err := os.ReadFile(second); err != nil || string(got) != "keep" {
			t.Fatalf("existing file = %q, %v", got, err)
		}
		if err := os.Remove(second); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("live socket", func(t *testing.T) {
		live, err := net.Listen("unix", second)
		if err != nil {
			t.Fatal(err)
		}
		defer live.Close()
		checkFailure("is in use")
		conn, err := net.DialTimeout("unix", second, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	})
}

func TestUnifiedClientRelayStartupFailure(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "pf-client-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "forward.sock")
	f := newRelayFixture(t, "")
	old := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer old.Close()
	for _, tt := range []struct {
		name, endpoint, connectToken, want string
	}{
		{"registration refused", f.url, "", "serve #1 [test k3f9-x2mq-7hpa]: access denied"},
		{"old protocol", old.URL, "open-sesame", "connect #1 [test zz22-zz33-zz44]: this server is too old"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cmd, logs := runUnifiedClient(t, fmt.Sprintf(`
[[exchange]]
id = "test"
endpoint = %q
insecure = true
serve_token = "invalid-token-0123456789abcdefgh"

[[exchange]]
id = "unused"
endpoint = "https://example.org/"

[[serve]]
exchange_id = "test"
word = %q
name = "Test"
target = "22"

[[connect]]
exchange_id = "test"
word = %q
client_token = %q
bind_type = "sock"
bind_addr = %q
`, tt.endpoint, testWord, otherWord, tt.connectToken, socket), 0o644)
			if err := cmd.Run(); err == nil || !strings.Contains(logs.String(), tt.want) {
				t.Fatalf("startup = %v\n%s", err, logs)
			}
			if _, err := os.Lstat(socket); !os.IsNotExist(err) {
				t.Fatalf("socket after startup failure: %v", err)
			}
			for _, warning := range []string{`exchange "unused" is unused`, "holds a token and is readable by every user"} {
				if !strings.Contains(logs.String(), warning) {
					t.Errorf("missing warning %q in %s", warning, logs)
				}
			}
		})
	}
}
