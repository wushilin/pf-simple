package pfrelay

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wushilin/pf-simple/internal/tunnel"
)

func TestConnectUnixHalfClose(t *testing.T) {
	legs := make(chan *tunnel.Conn, 1)
	hub := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(tunnel.HeaderProto, "2")
		if leg, err := tunnel.Upgrade(w, r, nil); err == nil {
			legs <- leg
		}
	}))
	defer hub.Close()
	client, err := NewClient(hub.URL, "k3f9-x2mq-7hpa", hub.Client().Transport.(*http.Transport).TLSClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	dir, err := os.MkdirTemp("/tmp", "pf-unix-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "app.sock")
	addr := &net.UnixAddr{Name: path, Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- client.Connect(ctx, ln) }()
	app, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	deadline, _ := ctx.Deadline()
	_ = app.SetDeadline(deadline)
	if _, err := io.WriteString(app, "request"); err != nil {
		t.Fatal(err)
	}
	if err := app.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var stream *tunnel.Stream
	select {
	case leg := <-legs:
		stream = tunnel.NewStream(leg)
	case <-ctx.Done():
		t.Fatal("no tunnel connection")
	}
	defer stream.Close()
	_ = stream.SetDeadline(deadline)
	if got, err := io.ReadAll(stream); string(got) != "request" || err != nil {
		t.Fatalf("hub read %q: %v", got, err)
	}
	if _, err := io.WriteString(stream, "reply"); err != nil {
		t.Fatal(err)
	}
	if err := stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(app); string(got) != "reply" || err != nil {
		t.Fatalf("app read %q: %v", got, err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
