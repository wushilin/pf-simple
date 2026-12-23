// Package httptunnel is the wire of the HTTPS tunnel: one PUT request that
// turns into a raw TCP connection to a target the server dials, much like
// CONNECT on a proxy. docs/HTTPS-TUNNEL.md specifies it.
//
// It is not the relay hub's tunnel protocol (docs/PROTOCOL.md), shares
// nothing with it, and has a version of its own, in the Upgrade header.
package httptunnel

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/wushilin/pf-simple/internal/tunnel"
)

const (
	// Path is the endpoint, under the server's prefix: /pf/tunnel.
	Path = "/tunnel"
	// HeaderToken carries the token. It is a header and not a query
	// parameter because proxies log URLs.
	HeaderToken = "X-Tunnel-Token"
	// Protocol is what the request upgrades to. A change to what follows the
	// 101, or to what a request means, is a new version here.
	Protocol = "pf-tunnel/1"

	maxHost = 253
)

// Target is what a request asks for: Host and Port, and optionally the
// Address to dial instead of looking Host up.
type Target struct {
	Host    string
	Port    int
	Address netip.Addr // the zero Addr when not given
}

// String is the target for a log or the console. Host was checked, so it
// holds nothing that could forge a log line.
func (t Target) String() string {
	s := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	if t.Address.IsValid() {
		s += " (" + t.Address.String() + ")"
	}
	return s
}

// ParseTarget checks the three parts of a target as text.
func ParseTarget(host, port, address string) (Target, error) {
	var t Target
	var err error
	if t.Host, err = CleanHost(host); err != nil {
		return Target{}, err
	}
	t.Port, err = strconv.Atoi(port)
	if err != nil || t.Port < 1 || t.Port > 65535 || strconv.Itoa(t.Port) != port {
		return Target{}, errors.New("port must be a number from 1 to 65535")
	}
	if address != "" {
		if t.Address, err = ParseIP(address); err != nil {
			return Target{}, errors.New("address must be an IP address")
		}
	}
	return t, nil
}

// ParseIP reads an IP address without a zone. An IPv4 address written as
// IPv6 becomes plain IPv4, so it cannot slip past a rule about the other.
func ParseIP(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, err
	}
	if ip.Zone() != "" {
		return netip.Addr{}, errors.New("an IP address with a zone is not supported")
	}
	return ip.Unmap(), nil
}

// CleanHost checks a host name or IP address and returns the one form that
// rules are matched against: lower case, no trailing dot, no brackets.
func CleanHost(host string) (string, error) {
	bare := host
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		bare = host[1 : len(host)-1]
	}
	if ip, err := ParseIP(bare); err == nil {
		return ip.String(), nil
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	bad := name == "" || len(name) > maxHost
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			bad = true
			break
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				bad = true
			}
		}
	}
	// 127.1, 0x7f.1 and 2130706433 are host names by their letters, but some
	// resolvers read them as addresses. No real name ends in a number.
	if last := labels[len(labels)-1]; !bad && last[0] >= '0' && last[0] <= '9' {
		if _, err := strconv.ParseUint(last, 0, 64); err == nil || strings.Trim(last, "0123456789") == "" {
			bad = true
		}
	}
	if bad {
		return "", errors.New("host must be a host name or an IP address")
	}
	return name, nil
}

// Upgrade reports whether a request asks for this protocol.
func Upgrade(h http.Header) bool {
	return hasToken(h, "Connection", "upgrade") && hasToken(h, "Upgrade", Protocol)
}

func hasToken(h http.Header, name, want string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), want) {
				return true
			}
		}
	}
	return false
}

// Accept takes the connection over from the HTTP server and answers 101.
// What follows in both directions is the target's bytes, untouched.
func Accept(w http.ResponseWriter) (net.Conn, error) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("this connection cannot be upgraded")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(tunnel.WriteTimeout))
	if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+Protocol+"\r\n\r\n"); err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{}) // the HTTP server's timeouts end here
	return wrap(conn, rw.Reader), nil
}

// wrap returns conn with what rd already read from it put back. A plain TCP
// connection with nothing to put back stays itself, so it can be spliced.
func wrap(conn net.Conn, rd *bufio.Reader) net.Conn {
	if _, plain := conn.(*net.TCPConn); plain && rd.Buffered() == 0 {
		return conn
	}
	c := &Conn{Conn: conn}
	if n := rd.Buffered(); n > 0 {
		c.early, _ = rd.Peek(n)
	}
	return c
}

// Conn is an upgraded connection over TLS, or one whose peer sent its first
// bytes along with the request.
type Conn struct {
	net.Conn
	early  []byte // read by the HTTP side; only Read touches it
	failed atomic.Bool
}

func (c *Conn) Read(p []byte) (int, error) {
	if len(c.early) > 0 {
		n := copy(p, c.early)
		c.early = c.early[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// CloseWrite ends this side's stream and leaves the other open.
func (c *Conn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// Fail makes Close reset the connection, so the peer sees that it broke
// rather than that the stream ended.
func (c *Conn) Fail(string) { c.failed.Store(true) }

func (c *Conn) Close() error {
	if !c.failed.Load() {
		return c.Conn.Close()
	}
	raw := c.Conn
	if t, ok := raw.(*tls.Conn); ok {
		raw = t.NetConn() // no close_notify: that would be a clean end
	}
	if tcp, ok := raw.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	return raw.Close()
}

// Dial opens a tunnel to target through the endpoint at link, such as
// https://relay.example.com/pf/tunnel. tlsConfig may be nil.
func Dial(ctx context.Context, link, token string, target Target, tlsConfig *tls.Config) (net.Conn, error) {
	q := url.Values{"host": {target.Host}, "port": {strconv.Itoa(target.Port)}}
	if target.Address.IsValid() {
		q.Set("address", target.Address.String())
	}
	u, err := url.Parse(link + "?" + q.Encode())
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" {
		return nil, errors.New("only https URLs are supported")
	}
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), "443")
	}
	ctx, cancel := context.WithTimeout(ctx, tunnel.HandshakeLimit)
	defer cancel()
	raw, err := (&net.Dialer{Timeout: tunnel.DialTimeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{}
	if tlsConfig != nil {
		cfg = tlsConfig.Clone()
	}
	if cfg.ServerName == "" {
		cfg.ServerName = u.Hostname()
	}
	cfg.NextProtos = []string{"http/1.1"} // HTTP/2 has no Upgrade
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	// Not NewRequestWithContext's job alone: the request is written by hand,
	// so a cancelled ctx has to end it through the deadline.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	fail := func(err error) (net.Conn, error) {
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), nil)
	if err != nil {
		return fail(err)
	}
	req.Header.Set(HeaderToken, token)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", Protocol)
	req.Header.Set("User-Agent", "pf-client")
	if err := req.Write(conn); err != nil {
		return fail(err)
	}
	rd := bufio.NewReader(conn)
	resp, err := http.ReadResponse(rd, req)
	if err != nil {
		return fail(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		msg := tunnel.ErrorText(resp.Body)
		resp.Body.Close()
		conn.Close()
		if resp.StatusCode == http.StatusNotFound {
			msg = "refused: the token is wrong, or this server has no HTTPS tunnel at " + link
		}
		return nil, &tunnel.StatusError{Code: resp.StatusCode, Msg: msg, Header: resp.Header}
	}
	if !hasToken(resp.Header, "Upgrade", Protocol) {
		return fail(fmt.Errorf("the server switched to %q, not %s", resp.Header.Get("Upgrade"), Protocol))
	}
	if !stop() {
		return fail(context.Canceled)
	}
	_ = conn.SetDeadline(time.Time{})
	return wrap(conn, rd), nil
}
