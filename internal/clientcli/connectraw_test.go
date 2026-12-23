package clientcli

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

const testTunnelToken = "0123456789012345678901234567890123456789"

func TestParseConnectRaw(t *testing.T) {
	split := func(s string) []string { return strings.Fields(strings.ReplaceAll(s, " TOKEN", " "+testTunnelToken)) }
	o, err := parseConnectRaw(split("-c https://relay.example.com/x/tunnel -t TOKEN -h VPN.example.com:1194 -b 1194 --address=10.0.0.5"), "")
	if err != nil {
		t.Fatal(err)
	}
	if o.link != "https://relay.example.com/x/tunnel" || o.token != testTunnelToken || o.target.String() != "vpn.example.com:1194 (10.0.0.5)" || o.bind != "127.0.0.1:1194" {
		t.Fatalf("%+v", o)
	}
	if o, err = parseConnectRaw(split("--connect https://r/pf/tunnel --host [2001:db8::1]:22 --bind stdio"), testTunnelToken); err != nil || o.bind != "-" || o.token != testTunnelToken {
		t.Fatalf("%+v, %v", o, err)
	}
	for _, args := range []string{"-h", "--help", "-c https://r/pf/tunnel --help"} {
		if o, err := parseConnectRaw(split(args), ""); o != nil || err != nil {
			t.Errorf("%s: %+v, %v; want the usage", args, o, err)
		}
	}
	for _, args := range []string{
		"",
		"-c https://r/pf/tunnel -h a:1 -b 2", // no token
		"-c https://r/pf/tunnel -t short -h a:1 -b 2",              // not one
		"-t TOKEN -h a:1 -b 2",                                     // no link
		"-c http://r/pf/tunnel -t TOKEN -h a:1 -b 2",               // in the clear
		"-c https://r/pf/ -t TOKEN -h a:1 -b 2",                    // the server, not its tunnel link
		"-c https://r/pf/tunnel?host=x -t TOKEN -h a:1 -b 2",       // more than the link
		"-c https://r/pf/tunnel -t TOKEN -h a -b 2",                // no port
		"-c https://r/pf/tunnel -t TOKEN -h a:1",                   // nowhere to listen
		"-c https://r/pf/tunnel -t TOKEN -h a:1 -b",                // no value
		"-c https://r/pf/tunnel -t TOKEN -h a:1 -b 2 -b 3",         // twice
		"-c https://r/pf/tunnel -t TOKEN -h a:1 -b 2 extra",        // what is this
		"-c https://r/pf/tunnel -t TOKEN -h a:1 -b 2 --address b",  // not an address
		"-c https://r/pf/tunnel -t TOKEN -h a:1 -b 2 -k --ca file", // which one
	} {
		if o, err := parseConnectRaw(split(args), ""); err == nil {
			t.Errorf("accepted %q: %+v", args, o)
		}
	}
}

func tcpPair(t *testing.T) (a, b *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []net.Conn{c, s} {
		_ = x.SetDeadline(time.Now().Add(10 * time.Second))
		t.Cleanup(func() { x.Close() })
	}
	return c.(*net.TCPConn), s.(*net.TCPConn)
}

func TestJoin(t *testing.T) {
	app, local := tcpPair(t)
	conn, server := tcpPair(t)
	result := make(chan error, 1)
	go func() {
		up, down, err := join(context.Background(), local, conn)
		if err == nil && (up != 7 || down != 6) {
			t.Errorf("counted %d up, %d down", up, down)
		}
		result <- err
	}()
	// The app finishes first and still gets the answer.
	_, _ = app.Write([]byte("request"))
	_ = app.CloseWrite()
	if got, err := io.ReadAll(server); err != nil || string(got) != "request" {
		t.Fatalf("%q, %v", got, err)
	}
	_, _ = server.Write([]byte("answer"))
	server.Close()
	if got, err := io.ReadAll(app); err != nil || string(got) != "answer" {
		t.Fatalf("%q, %v", got, err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}

	// A tunnel that breaks is a reset for the app, not the end of a stream.
	app, local = tcpPair(t)
	conn, server = tcpPair(t)
	go func() { _, _, err := join(context.Background(), local, conn); result <- err }()
	_ = server.SetLinger(0)
	server.Close()
	if _, err := io.ReadAll(app); err == nil {
		t.Error("the app saw a clean end")
	}
	if err := <-result; err == nil {
		t.Error("join reported no error")
	}
}

// connect-raw is pf-client's alone: over https, whatever blocks QUIC.
func TestConnectRawNotOverQUIC(t *testing.T) {
	defer func(p Program) { prog = p }(prog)
	if !strings.Contains(helpText(), "connect-raw") {
		t.Error("pf-client's help does not mention connect-raw")
	}
	prog = Program{Name: "pf-client-quic", Transport: "quic"}
	if strings.Contains(helpText(), "connect-raw") {
		t.Error("pf-client-quic's help offers connect-raw")
	}
	for _, args := range [][]string{nil, {"--help"}, {"-c", "https://r/pf/tunnel", "-t", testTunnelToken, "-h", "a:1", "-b", "2"}} {
		if err := connectRaw(args, io.Discard); err == nil || !strings.Contains(err.Error(), "use pf-client instead") {
			t.Errorf("pf-client-quic connect-raw %q: %v; want to be sent to pf-client", args, err)
		}
	}
}
