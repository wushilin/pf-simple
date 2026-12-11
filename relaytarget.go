package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/wushilin/pf-simple/internal/tunnel"
	"github.com/wushilin/pf-simple/pfrelay"
	"github.com/wushilin/pf-simple/pfrelayquic"
)

// A listener's target can be a tunnel instead of a host:port: a word served
// on this process's own relay hub, or on a remote one. Each connection to
// the listener then connects through the tunnel, as `pf-client connect`
// does. Nothing new goes on the wire: this is protocol 1's connect, or
// protocol 3's over QUIC, sent by pf-simple.

const (
	transportAuto      = "auto"
	transportQUIC      = "quic"
	transportWebSocket = "websocket"

	// relayDialTimeout bounds getting a tunnel's leg: longer than a TCP
	// dial, as it is an HTTPS or QUIC handshake and a request.
	relayDialTimeout = 15 * time.Second
	// quicTryTimeout is how long the automatic transport gives QUIC before
	// it falls back to WebSocket, and quicRetryAfter how long it then keeps
	// to WebSocket before it tries QUIC again.
	quicTryTimeout = 5 * time.Second
	quicRetryAfter = 5 * time.Minute
)

// relayTarget is a listener's tunnel, checked and normalized.
type relayTarget struct {
	hub       string // "" for this process's hub; else https://host[:port]/prefix
	word      string
	token     string // the client token; "" for none
	transport string // transportAuto, transportQUIC or transportWebSocket
	ca        string
	insecure  bool
}

// localHub is this process's relay hub, for listeners whose tunnel is
// served here; nil without a console.
var localHub struct {
	sync.Mutex
	h *tunnelHub
}

func setLocalHub(h *tunnelHub) {
	localHub.Lock()
	localHub.h = h
	localHub.Unlock()
}

func getLocalHub() *tunnelHub {
	localHub.Lock()
	defer localHub.Unlock()
	return localHub.h
}

// isRelay reports whether a spec's target is a tunnel.
func (s listenerSpec) isRelay() bool {
	return s.RelayWord != "" || s.RelayHub != "" || s.RelayClientToken != "" ||
		s.RelayTransport != "" || s.RelayCA != "" || s.RelayInsecure
}

// parseRelayTarget checks a spec's relay_* fields and normalizes them in
// place. Secrets may come sealed (from the config file); they are opened.
func parseRelayTarget(spec *listenerSpec) (relayTarget, error) {
	var r relayTarget
	if spec.Target != "" {
		return r, errors.New("give either target or relay_word, not both")
	}
	word, err := secrets.open(spec.RelayWord)
	if err != nil {
		return r, fmt.Errorf("relay_word: %w", err)
	}
	if word == "" {
		return r, errors.New("a relay target needs relay_word, the tunnel's word")
	}
	if r.word, err = tunnel.NormalizeWord(word); err != nil {
		return r, fmt.Errorf("relay_word: %w", err)
	}
	if r.token, err = secrets.open(spec.RelayClientToken); err != nil {
		return r, fmt.Errorf("relay_client_token: %w", err)
	}
	if r.token != "" {
		if err := tunnel.CheckClientToken(r.token); err != nil {
			return r, fmt.Errorf("relay_client_token: %w", err)
		}
	}
	if r.hub, err = normalizeHub(spec.RelayHub); err != nil {
		return r, err
	}
	switch t := strings.ToLower(strings.TrimSpace(spec.RelayTransport)); t {
	case "", transportAuto:
		r.transport = transportAuto
	case transportQUIC, transportWebSocket:
		r.transport = t
	case "ws":
		r.transport = transportWebSocket
	default:
		return r, fmt.Errorf("relay_transport %q: use auto, quic or websocket", spec.RelayTransport)
	}
	r.ca, r.insecure = strings.TrimSpace(spec.RelayCA), spec.RelayInsecure
	if r.hub == "" && (r.ca != "" || r.insecure) {
		return r, errors.New("relay_ca and relay_insecure are for a remote hub (relay_hub); this hub needs neither")
	}
	if r.ca != "" && r.insecure {
		return r, errors.New("give relay_ca or relay_insecure, not both")
	}
	if r.ca != "" {
		if _, err := r.tlsConfig(); err != nil {
			return r, err
		}
	}
	spec.RelayWord, spec.RelayClientToken, spec.RelayHub, spec.RelayCA = r.word, r.token, r.hub, r.ca
	spec.RelayTransport = r.transport
	if r.transport == transportAuto {
		spec.RelayTransport = "" // what the file says when it says nothing
	}
	return r, nil
}

// normalizeHub checks a remote hub's address: https://host[:port] and the
// hub's path, as pf-client takes it. A missing scheme means https; ""
// means this process's own hub.
func normalizeHub(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("relay_hub %q: use https://host[:port]/, with the hub's path if it has one; leave it empty for this server's own hub", raw)
	}
	if strings.Contains(u.EscapedPath(), "%") {
		return "", fmt.Errorf("relay_hub %q: the path may not hold %%-escapes", raw)
	}
	prefix, err := tunnel.CleanPrefix(u.Path)
	if err != nil {
		return "", fmt.Errorf("relay_hub %q: %w", raw, err)
	}
	return "https://" + u.Host + prefix, nil
}

// label is how the target is shown everywhere: the start of the word only,
// as the hub shows words, and never the client token.
func (r relayTarget) label() string {
	where := "this hub"
	if r.hub != "" {
		where = strings.TrimPrefix(r.hub, "https://")
		where = strings.TrimSuffix(where, "/pf")
	}
	return "relay:" + wordLabel(r.word) + " @ " + where
}

// hostPort is the remote hub's address, for the console's target fences.
func (r relayTarget) hostPort() (host, port string) {
	u, _ := url.Parse(r.hub)
	host, port = u.Hostname(), u.Port()
	if port == "" {
		port = "443"
	}
	return host, port
}

func (r relayTarget) tlsConfig() (*tls.Config, error) {
	switch {
	case r.insecure:
		return &tls.Config{InsecureSkipVerify: true}, nil
	case r.ca != "":
		pem, err := os.ReadFile(r.ca)
		if err != nil {
			return nil, fmt.Errorf("relay_ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("relay_ca: %s holds no PEM certificate", r.ca)
		}
		return &tls.Config{RootCAs: pool}, nil
	}
	return nil, nil
}

// newClient makes an SDK client for a remote hub over one transport.
func (r relayTarget) newClient(transport string) (*pfrelay.Client, error) {
	conf, err := r.tlsConfig()
	if err != nil {
		return nil, err
	}
	newClient := pfrelay.NewClient
	if transport == transportQUIC {
		newClient = pfrelayquic.NewClient
	}
	c, err := newClient(r.hub, r.word, conf)
	if err != nil {
		return nil, err
	}
	c.ClientToken = r.token
	c.Agent = "pf-simple " + version
	return c, nil
}

// relayDialer opens the connections of one listener whose target is a
// tunnel. Its SDK clients are made on first use and closed when the
// listener stops.
type relayDialer struct {
	t relayTarget

	mu        sync.Mutex
	clients   map[string]*pfrelay.Client // by transport
	quicUntil time.Time                  // auto: WebSocket only until then
}

func newRelayDialer(t relayTarget) *relayDialer {
	return &relayDialer{t: t, clients: make(map[string]*pfrelay.Client)}
}

func (d *relayDialer) client(transport string) (*pfrelay.Client, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if c := d.clients[transport]; c != nil {
		return c, nil
	}
	c, err := d.t.newClient(transport)
	if err != nil {
		return nil, err
	}
	d.clients[transport] = c
	return c, nil
}

// close releases the clients' connections to the hub. Connections already
// open are pipes of the listener and end with it.
func (d *relayDialer) close() {
	d.mu.Lock()
	clients := d.clients
	d.clients, d.quicUntil = make(map[string]*pfrelay.Client), time.Time{}
	d.mu.Unlock()
	for _, c := range clients {
		_ = c.Close()
	}
}

// dial opens one connection through the tunnel. from names the connection
// in the hub's log.
func (d *relayDialer) dial(ctx context.Context, from string) (net.Conn, error) {
	if d.t.hub == "" {
		h := getLocalHub()
		if h == nil {
			return nil, errors.New("this server has no relay hub (it needs a [console])")
		}
		return h.dialLocal(d.t.word, d.t.token, from)
	}
	switch d.t.transport {
	case transportQUIC, transportWebSocket:
		return d.dialOver(ctx, d.t.transport)
	}
	d.mu.Lock()
	tryQUIC := time.Now().After(d.quicUntil)
	d.mu.Unlock()
	if tryQUIC {
		qctx, cancel := context.WithTimeout(ctx, quicTryTimeout)
		conn, err := d.dialOver(qctx, transportQUIC)
		cancel()
		if err == nil || !fallBack(ctx, err) {
			return conn, err
		}
		d.mu.Lock()
		d.quicUntil = time.Now().Add(quicRetryAfter)
		d.mu.Unlock()
		log.Printf("%s: QUIC failed (%v); using WebSocket, and trying QUIC again in %s", d.t.label(), err, quicRetryAfter)
	}
	return d.dialOver(ctx, transportWebSocket)
}

func (d *relayDialer) dialOver(ctx context.Context, transport string) (net.Conn, error) {
	c, err := d.client(transport)
	if err != nil {
		return nil, err
	}
	conn, err := c.Dial(ctx)
	if err != nil {
		return nil, relayError(err)
	}
	return conn, nil
}

// fallBack reports whether a failure over QUIC is QUIC's, which WebSocket
// may not have: not a refusal of the word or the token, which the hub
// would give over either, and not the listener stopping.
func fallBack(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, pfrelay.ErrAccessDenied) {
		return false
	}
	var se *tunnel.StatusError
	if errors.As(err, &se) && se.Code == http.StatusTooManyRequests && !strings.Contains(se.Msg, "QUIC") {
		return false
	}
	return true
}

// relayError says what a refusal means for a listener.
func relayError(err error) error {
	if errors.Is(err, pfrelay.ErrAccessDenied) {
		return errors.New("access denied: nobody serves this word on the hub, or the client token is wrong")
	}
	return err
}

// ---------- probe ----------

// probeResult is one way of reaching a listener's target, tried once.
type probeResult struct {
	Via    string `json:"via"` // "tcp", "this hub", "QUIC" or "WebSocket"
	OK     bool   `json:"ok"`
	Millis int64  `json:"ms"`
	Detail string `json:"detail"`
}

// probeTCP dials a host:port and hangs up.
func probeTCP(ctx context.Context, target string) []probeResult {
	start := time.Now()
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(dctx, "tcp", target)
	r := probeResult{Via: "tcp", Millis: time.Since(start).Milliseconds()}
	if err != nil {
		r.Detail = pipeErrText(err)
		return []probeResult{r}
	}
	_ = c.Close()
	r.OK, r.Detail = true, "reachable"
	return []probeResult{r}
}

// probe asks whether someone serves the tunnel now, with the client token
// given: protocol 1's check, over each transport the listener may use.
func (r relayTarget) probe(ctx context.Context) []probeResult {
	if r.hub == "" {
		start := time.Now()
		res := probeResult{Via: "this hub"}
		h := getLocalHub()
		if h == nil {
			res.Detail = "this server has no relay hub"
		} else if _, err := h.admitLocal(r.word, r.token); err != nil {
			res.Detail = err.Error()
		} else {
			res.OK, res.Detail = true, "served: target available"
		}
		res.Millis = time.Since(start).Milliseconds()
		return []probeResult{res}
	}
	transports := []string{r.transport}
	if r.transport == transportAuto {
		transports = []string{transportQUIC, transportWebSocket}
	}
	out := make([]probeResult, len(transports))
	var wg sync.WaitGroup
	for i, t := range transports {
		wg.Go(func() { out[i] = r.probeOver(ctx, t) })
	}
	wg.Wait()
	return out
}

func (r relayTarget) probeOver(ctx context.Context, transport string) probeResult {
	res := probeResult{Via: "WebSocket"}
	if transport == transportQUIC {
		res.Via = "QUIC"
	}
	start := time.Now()
	c, err := r.newClient(transport)
	if err == nil {
		cctx, cancel := context.WithTimeout(ctx, relayDialTimeout)
		err = c.Check(cctx)
		cancel()
		_ = c.Close()
	}
	res.Millis = time.Since(start).Milliseconds()
	if err != nil {
		res.Detail = relayError(err).Error()
		return res
	}
	res.OK, res.Detail = true, "served: target available"
	return res
}

// probeLimiter keeps the console's probes of one tunnel apart: a remote
// hub counts refused checks against this server's address and blocks it
// after a few.
type probeLimiter struct {
	mu   sync.Mutex
	last map[[32]byte]time.Time
}

const probeEvery = 3 * time.Second

func (p *probeLimiter) allow(key string) (wait time.Duration) {
	k := sha256.Sum256([]byte(key))
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.last == nil {
		p.last = make(map[[32]byte]time.Time)
	}
	now := time.Now()
	for kk, t := range p.last {
		if now.Sub(t) > probeEvery {
			delete(p.last, kk)
		}
	}
	if t, ok := p.last[k]; ok {
		return probeEvery - now.Sub(t)
	}
	p.last[k] = now
	return 0
}

// redacted is the spec as the console may see it: whether the secrets are
// set, not what they are.
func (s listenerSpec) redacted() listenerSpec {
	s.RelayWordSet, s.RelayTokenSet = s.RelayWord != "", s.RelayClientToken != ""
	s.RelayWordMasked, s.RelayTokenMasked = maskWord(s.RelayWord), maskSecret(s.RelayClientToken)
	s.RelayWord, s.RelayClientToken, s.RelayClearToken = "", "", false
	return s
}

// maskWord shows a saved word as k3f9-****-**pa: its first group and its
// last two characters, enough to tell saved words apart.
func maskWord(w string) string {
	if len(w) != 14 {
		return maskSecret(w)
	}
	return w[:4] + "-****-**" + w[12:]
}

// maskSecret shows a saved secret's first and last two characters, and a *
// for each one between; one of 4 characters or fewer is all *.
func maskSecret(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 4 {
		return strings.Repeat("*", len(s))
	}
	return s[:2] + strings.Repeat("*", len(s)-4) + s[len(s)-2:]
}

// keepSecrets fills what an edit from the console left empty with the
// listener's saved secrets: the console is never sent them, so it cannot
// send them back.
func (s listenerSpec) keepSecrets(old listenerSpec) listenerSpec {
	if s.Target != "" || !old.isRelay() {
		return s
	}
	if s.RelayWord == "" {
		s.RelayWord = old.RelayWord
	}
	if s.RelayClientToken == "" && !s.RelayClearToken {
		s.RelayClientToken = old.RelayClientToken
	}
	return s
}

// sealed is the spec as the config file keeps it.
func (s listenerSpec) sealed() (listenerSpec, error) {
	var err error
	if s.RelayWord, err = secrets.seal(s.RelayWord); err != nil {
		return s, err
	}
	if s.RelayClientToken, err = secrets.seal(s.RelayClientToken); err != nil {
		return s, err
	}
	return s, nil
}
