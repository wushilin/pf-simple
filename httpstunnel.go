package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wushilin/pf-simple/internal/httptunnel"
)

// The HTTPS tunnel: PUT <prefix>/tunnel?host=&port=&address= with a token
// opens a TCP connection from this server to a target and turns the request
// into that connection, like CONNECT on a proxy. docs/HTTPS-TUNNEL.md
// specifies it. It has nothing to do with the relay hub (tunnel.go) and its
// protocol, beyond sharing the listener.
//
// Who may reach what is set by groups. A group has a list of targets and any
// number of tokens; each of its tokens reaches exactly its targets. Groups
// are managed in the console and kept in the config file, which holds only
// the tokens' hashes.
//
// A request without a valid token is answered as any unknown path is, by the
// same code. Nothing is resumed: a connection that breaks is over, on both
// sides, because neither knows which bytes arrived.
//
// A change to a group applies to open connections too: whatever its tokens
// could no longer open is reset.

const (
	maxTunnelGroups  = 1000
	maxGroupTargets  = 256
	maxGroupTokens   = 1000
	maxTunnelName    = 32
	tunnelListenName = "HTTPS tunnel"
	// How long looking a target up and connecting to it may take in all;
	// the client gives up a little later.
	tunnelOpenLimit = 10 * time.Second
)

// ---------- targets ----------

// tunnelTargetSpec is one target of a group, as in the config file and the
// console.
type tunnelTargetSpec struct {
	// Host is a host name, an IP, a CIDR or "*". A name is matched as
	// written; it never matches an IP or CIDR it might resolve to.
	Host string `toml:"host" json:"host"`
	// Ports is a list of ports and ranges: "443, 8000-8100".
	Ports string `toml:"ports" json:"ports"`
	// Address, an IP or CIDR, is where the connection must really go,
	// whatever DNS says. With one IP the server dials it without a lookup.
	// Without Address, a client may not name an address of its own.
	Address string `toml:"address,omitempty" json:"address"`
}

// tunnelRule is a checked tunnelTargetSpec.
type tunnelRule struct {
	any     bool         // host "*"
	name    string       // or a host name
	net     netip.Prefix // or an IP or CIDR
	ports   *portMatcher
	address netip.Prefix // the zero Prefix when not given
}

func parsePrefix(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		ip, err := httptunnel.ParseIP(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, errors.New("write an IPv4 range as IPv4")
	}
	return p.Masked(), nil
}

// parseTunnelTarget checks a target and returns it as it is kept.
func parseTunnelTarget(spec tunnelTargetSpec) (tunnelRule, tunnelTargetSpec, error) {
	spec.Host, spec.Ports, spec.Address = strings.TrimSpace(spec.Host), strings.TrimSpace(spec.Ports), strings.TrimSpace(spec.Address)
	var r tunnelRule
	var err error
	bad := func(format string, args ...any) (tunnelRule, tunnelTargetSpec, error) {
		return tunnelRule{}, spec, fmt.Errorf(format, args...)
	}
	if spec.Host == "" {
		return bad("host is missing: a host name, an IP, a CIDR, or * for any")
	}
	if spec.Host == "*" {
		r.any = true
	} else if r.net, err = parsePrefix(strings.Trim(spec.Host, "[]")); err == nil {
		spec.Host = prefixText(r.net)
	} else if r.name, err = httptunnel.CleanHost(spec.Host); err == nil {
		spec.Host = r.name
	} else {
		return bad("host %q is not a host name, IP, CIDR or *", spec.Host)
	}
	if spec.Ports == "" {
		return bad("ports is missing for host %s: for example 1194, or 443, 8000-8100", spec.Host)
	}
	if r.ports, err = parsePortMatcher("ports", spec.Ports); err != nil {
		return bad("host %s: %w", spec.Host, err)
	}
	if spec.Address != "" {
		if r.address, err = parsePrefix(strings.Trim(spec.Address, "[]")); err != nil {
			return bad("host %s: address %q is not an IP or CIDR", spec.Host, spec.Address)
		}
		spec.Address = prefixText(r.address)
	}
	return r, spec, nil
}

// prefixText writes a single address without its /32 or /128.
func prefixText(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// matches reports whether the rule covers the target's host and port.
func (r tunnelRule) matches(t httptunnel.Target) bool {
	if !r.ports.allows(strconv.Itoa(t.Port)) {
		return false
	}
	if r.any {
		return true
	}
	if ip, err := netip.ParseAddr(t.Host); err == nil {
		return r.net.IsValid() && r.net.Contains(ip)
	}
	return r.name != "" && r.name == t.Host
}

// permits reports whether the rule lets the target t be reached at ip.
func (r tunnelRule) permits(t httptunnel.Target, ip netip.Addr) bool {
	if !r.matches(t) {
		return false
	}
	if r.address.IsValid() {
		return r.address.Contains(ip)
	}
	// The host alone was allowed. An address the client made up for it is
	// not: the name would then be a label on a connection to anywhere.
	return !t.Address.IsValid() || t.Address.String() == t.Host
}

func permitted(rules []tunnelRule, t httptunnel.Target, ip netip.Addr) bool {
	for _, r := range rules {
		if r.permits(t, ip) {
			return true
		}
	}
	return false
}

// refusal is why a request with a valid token gets no connection.
type refusal struct {
	status int
	msg    string
}

func (e *refusal) Error() string { return e.msg }

// addresses returns where t may be dialed under rules, in order. looked says
// that DNS chose them.
func (h *httpsTunnel) addresses(ctx context.Context, rules []tunnelRule, t httptunnel.Target) (ips []netip.Addr, looked bool, err error) {
	denied := &refusal{http.StatusForbidden, "this token may not reach " + t.String()}
	if t.Address.IsValid() {
		if !permitted(rules, t, t.Address) {
			return nil, false, denied
		}
		return []netip.Addr{t.Address}, false, nil
	}
	if ip, err := netip.ParseAddr(t.Host); err == nil {
		if !permitted(rules, t, ip) {
			return nil, false, denied
		}
		return []netip.Addr{ip}, false, nil
	}
	match := false
	for _, r := range rules {
		if !r.matches(t) {
			continue
		}
		if r.address.IsSingleIP() {
			return []netip.Addr{r.address.Addr()}, false, nil
		}
		match = true
	}
	if !match {
		return nil, false, denied // before any lookup: DNS is not for whoever may not connect
	}
	found, err := h.lookup(ctx, t.Host)
	if err != nil {
		reason := "the lookup failed"
		var dns *net.DNSError
		if errors.As(err, &dns) && dns.IsNotFound {
			reason = "no such host"
		}
		return nil, true, &refusal{http.StatusBadGateway, "cannot reach " + t.String() + ": " + reason}
	}
	for _, ip := range found {
		if ip = ip.Unmap(); permitted(rules, t, ip) {
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		return nil, true, denied
	}
	return ips, true, nil
}

// ---------- groups and tokens ----------

type httpsTunnel struct {
	idle      time.Duration
	newID     func() int
	policy    *managePolicy // [console]'s fences hold here too; may be nil
	denyDelay time.Duration
	denials   chan struct{}
	guesses   guessLimiter
	lookup    func(ctx context.Context, host string) ([]netip.Addr, error)
	// persist writes the settings to the config file; nil when pf-simple was
	// started from the command line, and there are no groups then.
	persist func(*httpsTunnelTable) error

	mu      sync.Mutex
	enabled bool
	stopped bool           // shutting down: nothing new is let in
	groups  []*tunnelGroup // replaced whole on a change, never edited
	byToken map[secretHash]tokenOwner
	conns   map[*tunnelConn]struct{}
}

type tunnelGroup struct {
	id      int // tells its connections apart in the flow log; kept through edits
	name    string
	targets []tunnelTargetSpec
	rules   []tunnelRule
	tokens  []*groupToken
}

// groupToken is one token. A replaced token is a new groupToken with the
// same name and counters, so connections know which one opened them.
type groupToken struct {
	name  string
	hash  secretHash
	count *tokenCount
}

// tokenCount is guarded by httpsTunnel.mu.
type tokenCount struct {
	opened, failed uint64
	up, down       uint64 // of closed connections
	lastUsed       int64  // unix milliseconds; 0 if not since pf-simple started
}

type tokenOwner struct {
	group *tunnelGroup
	token *groupToken
}

// tunnelConn is one connection, from the moment its token was accepted.
type tunnelConn struct {
	groupID int
	token   *groupToken
	target  httptunnel.Target
	ip      netip.Addr     // where it went; zero while that is being found out
	stats   *listenerStats // of this connection alone
	cancel  context.CancelFunc
}

func newHTTPSTunnel(set *httpsTunnelTable, idle time.Duration, newID func() int, policy *managePolicy) (*httpsTunnel, error) {
	h := &httpsTunnel{
		idle: idle, newID: newID, policy: policy,
		denyDelay: relayDenyDelay, denials: make(chan struct{}, relayDenials),
		guesses: guessLimiter{limit: guessLimit, seen: make(map[string]*guessCount)},
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		conns: make(map[*tunnelConn]struct{}),
	}
	groups, err := set.build(newID)
	if err != nil {
		return nil, err
	}
	h.enabled = set != nil && (set.Enabled == nil || *set.Enabled)
	h.useLocked(groups)
	return h, nil
}

// build checks a config file's groups. newID may be nil, to only check.
func (t *httpsTunnelTable) build(newID func() int) ([]*tunnelGroup, error) {
	if t == nil {
		return nil, nil
	}
	if len(t.Groups) > maxTunnelGroups {
		return nil, fmt.Errorf("at most %d groups", maxTunnelGroups)
	}
	names, hashes := make(map[string]bool), make(map[secretHash]bool)
	var groups []*tunnelGroup
	for i, spec := range t.Groups {
		if err := checkTunnelName("group", spec.Name); err != nil {
			return nil, fmt.Errorf("group #%d: %w", i+1, err)
		}
		if names[spec.Name] {
			return nil, fmt.Errorf("group %s is there twice", spec.Name)
		}
		names[spec.Name] = true
		g := &tunnelGroup{name: spec.Name}
		var err error
		if g.rules, g.targets, err = parseTunnelTargets(spec.Targets); err != nil {
			return nil, fmt.Errorf("group %s: %w", spec.Name, err)
		}
		if len(spec.Tokens) > maxGroupTokens {
			return nil, fmt.Errorf("group %s: at most %d tokens", spec.Name, maxGroupTokens)
		}
		tokens := make(map[string]bool)
		for _, tok := range spec.Tokens {
			if err := checkTunnelName("token", tok.Name); err != nil {
				return nil, fmt.Errorf("group %s: %w", spec.Name, err)
			}
			raw, err := hex.DecodeString(tok.TokenSHA256)
			if err != nil || len(raw) != sha256.Size {
				return nil, fmt.Errorf("group %s, token %s: token_sha256 must be the SHA-256 of the token, as 64 hex digits; add tokens in the console to have them generated", spec.Name, tok.Name)
			}
			hash := secretHash(raw)
			if tokens[tok.Name] || hashes[hash] {
				return nil, fmt.Errorf("group %s, token %s: names must be unique in the group, and tokens everywhere", spec.Name, tok.Name)
			}
			tokens[tok.Name], hashes[hash] = true, true
			g.tokens = append(g.tokens, &groupToken{name: tok.Name, hash: hash, count: new(tokenCount)})
		}
		if newID != nil {
			g.id = newID()
		}
		groups = append(groups, g)
	}
	return groups, nil
}

func parseTunnelTargets(specs []tunnelTargetSpec) ([]tunnelRule, []tunnelTargetSpec, error) {
	if len(specs) > maxGroupTargets {
		return nil, nil, fmt.Errorf("at most %d targets", maxGroupTargets)
	}
	rules, clean := make([]tunnelRule, len(specs)), make([]tunnelTargetSpec, len(specs))
	for i, spec := range specs {
		var err error
		if rules[i], clean[i], err = parseTunnelTarget(spec); err != nil {
			return nil, nil, fmt.Errorf("target #%d: %w", i+1, err)
		}
	}
	return rules, clean, nil
}

func checkTunnelName(what, name string) error {
	if name == "" || len(name) > maxTunnelName {
		return fmt.Errorf("a %s name is 1 to %d characters long", what, maxTunnelName)
	}
	for i, c := range name {
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || c != '-' && c != '_' && c != '.') {
			return fmt.Errorf("a %s name may only use letters, digits, '-', '_' and '.', and starts with a letter or digit", what)
		}
	}
	return nil
}

func (h *httpsTunnel) table(enabled bool, groups []*tunnelGroup) *httpsTunnelTable {
	t := &httpsTunnelTable{Enabled: &enabled}
	for _, g := range groups {
		spec := tunnelGroupSpec{Name: g.name, Targets: g.targets}
		for _, tok := range g.tokens {
			spec.Tokens = append(spec.Tokens, tenantSpec{Name: tok.name, TokenSHA256: hex.EncodeToString(tok.hash[:])})
		}
		t.Groups = append(t.Groups, spec)
	}
	return t
}

func (h *httpsTunnel) useLocked(groups []*tunnelGroup) {
	h.groups, h.byToken = groups, make(map[secretHash]tokenOwner)
	for _, g := range groups {
		for _, tok := range g.tokens {
			h.byToken[tok.hash] = tokenOwner{g, tok}
		}
	}
}

var errTunnelFixed = &refusal{http.StatusForbidden, "the HTTPS tunnel can only be set up when pf-simple runs from a config file (-c)"}

// change saves new settings, uses them once that worked, and resets the
// connections they no longer allow. edit gets a copy of the list of groups;
// it replaces groups in it and does not modify them.
func (h *httpsTunnel) change(why string, edit func(enabled *bool, groups []*tunnelGroup) ([]*tunnelGroup, error)) error {
	if h.persist == nil {
		return errTunnelFixed
	}
	h.mu.Lock()
	enabled := h.enabled
	groups, err := edit(&enabled, append([]*tunnelGroup(nil), h.groups...))
	if err == nil {
		if err = h.persist(h.table(enabled, groups)); err != nil {
			err = &refusal{http.StatusInternalServerError, err.Error()}
		}
	}
	if err != nil {
		h.mu.Unlock()
		return err
	}
	h.enabled = enabled
	h.useLocked(groups)
	var over []*tunnelConn
	for c := range h.conns {
		if !h.allowedLocked(c) {
			over = append(over, c)
		}
	}
	h.mu.Unlock()
	log.Printf("https tunnel: %s", why)
	cutTunnels(over, why)
	changes.notify()
	return nil
}

// cutTunnels resets connections, whether they are open or still dialing.
func cutTunnels(conns []*tunnelConn, why string) {
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.cancel()
			pipes.interruptListener(c.stats, why)
		}()
	}
	wg.Wait()
}

// allowedLocked reports whether c could be opened under the settings now.
func (h *httpsTunnel) allowedLocked(c *tunnelConn) bool {
	if !h.enabled || h.stopped {
		return false
	}
	own, ok := h.byToken[c.token.hash]
	if !ok || own.token != c.token || own.group.id != c.groupID {
		return false
	}
	for _, r := range own.group.rules {
		if r.matches(c.target) && (!c.ip.IsValid() || r.permits(c.target, c.ip)) {
			return true
		}
	}
	return false
}

func findGroup(groups []*tunnelGroup, name string) (int, error) {
	for i, g := range groups {
		if g.name == name {
			return i, nil
		}
	}
	return 0, &refusal{http.StatusNotFound, "no such group"}
}

func findToken(g *tunnelGroup, name string) (int, error) {
	for i, t := range g.tokens {
		if t.name == name {
			return i, nil
		}
	}
	return 0, &refusal{http.StatusNotFound, "no such token in this group"}
}

func (h *httpsTunnel) setEnabled(on bool) error {
	why := "turned off"
	if on {
		why = "turned on"
	}
	return h.change(why, func(enabled *bool, groups []*tunnelGroup) ([]*tunnelGroup, error) {
		*enabled = on
		return groups, nil
	})
}

func (h *httpsTunnel) addGroup(name string, targets []tunnelTargetSpec) error {
	if err := checkTunnelName("group", name); err != nil {
		return err
	}
	rules, clean, err := parseTunnelTargets(targets)
	if err != nil {
		return err
	}
	return h.change("added group "+name, func(_ *bool, groups []*tunnelGroup) ([]*tunnelGroup, error) {
		if _, err := findGroup(groups, name); err == nil {
			return nil, &refusal{http.StatusConflict, "a group with this name already exists"}
		}
		if len(groups) >= maxTunnelGroups {
			return nil, fmt.Errorf("this server already has its limit of %d groups", maxTunnelGroups)
		}
		return append(groups, &tunnelGroup{id: h.newID(), name: name, targets: clean, rules: rules}), nil
	})
}

// editGroup changes one group: edit gets a copy of it to modify.
func (h *httpsTunnel) editGroup(name, why string, edit func(g *tunnelGroup) error) error {
	return h.change(why, func(_ *bool, groups []*tunnelGroup) ([]*tunnelGroup, error) {
		i, err := findGroup(groups, name)
		if err != nil {
			return nil, err
		}
		g := *groups[i]
		g.tokens = append([]*groupToken(nil), g.tokens...)
		if err := edit(&g); err != nil {
			return nil, err
		}
		groups[i] = &g
		return groups, nil
	})
}

func (h *httpsTunnel) setTargets(group string, targets []tunnelTargetSpec) error {
	rules, clean, err := parseTunnelTargets(targets)
	if err != nil {
		return err
	}
	return h.editGroup(group, "changed the targets of group "+group, func(g *tunnelGroup) error {
		g.rules, g.targets = rules, clean
		return nil
	})
}

func (h *httpsTunnel) deleteGroup(name string) error {
	return h.change("deleted group "+name, func(_ *bool, groups []*tunnelGroup) ([]*tunnelGroup, error) {
		i, err := findGroup(groups, name)
		if err != nil {
			return nil, err
		}
		return append(groups[:i], groups[i+1:]...), nil
	})
}

// addToken makes a token for a group and returns it. Only its hash is kept,
// so this is the one time it can be shown.
func (h *httpsTunnel) addToken(group, name string) (string, error) {
	if err := checkTunnelName("token", name); err != nil {
		return "", err
	}
	token, err := newServeToken()
	if err != nil {
		return "", err
	}
	err = h.editGroup(group, "added token "+group+"/"+name, func(g *tunnelGroup) error {
		if _, err := findToken(g, name); err == nil {
			return &refusal{http.StatusConflict, "a token with this name already exists in the group"}
		}
		if len(g.tokens) >= maxGroupTokens {
			return fmt.Errorf("this group already has its limit of %d tokens", maxGroupTokens)
		}
		g.tokens = append(g.tokens, &groupToken{name: name, hash: sha256.Sum256([]byte(token)), count: new(tokenCount)})
		return nil
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// rotateToken replaces a token's secret. The old one stops working and its
// connections end.
func (h *httpsTunnel) rotateToken(group, name string) (string, error) {
	token, err := newServeToken()
	if err != nil {
		return "", err
	}
	err = h.editGroup(group, "replaced token "+group+"/"+name, func(g *tunnelGroup) error {
		i, err := findToken(g, name)
		if err != nil {
			return err
		}
		g.tokens[i] = &groupToken{name: name, hash: sha256.Sum256([]byte(token)), count: g.tokens[i].count}
		return nil
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (h *httpsTunnel) deleteToken(group, name string) error {
	return h.editGroup(group, "deleted token "+group+"/"+name, func(g *tunnelGroup) error {
		i, err := findToken(g, name)
		if err != nil {
			return err
		}
		g.tokens = append(g.tokens[:i], g.tokens[i+1:]...)
		return nil
	})
}

// closeAll ends every connection as pf-simple stops.
func (h *httpsTunnel) closeAll() {
	h.mu.Lock()
	h.stopped = true
	all := make([]*tunnelConn, 0, len(h.conns))
	for c := range h.conns {
		all = append(all, c)
	}
	h.mu.Unlock()
	cutTunnels(all, "pf-simple is stopping")
}

// ---------- the endpoint ----------

// handler serves the endpoint under prefix ahead of next, which gets every
// other request, and every request this one does not want to be known to:
// the answer is then the one any unknown path gets.
func (h *httpsTunnel) handler(prefix string, next http.Handler) http.Handler {
	path := prefix + httptunnel.Path
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != path || !h.open(w, r) {
			next.ServeHTTP(w, r)
		}
	})
}

// open answers a request for a tunnel, or returns false to have it answered
// as if there were no such endpoint.
func (h *httpsTunnel) open(w http.ResponseWriter, r *http.Request) bool {
	given := r.Header.Get(httptunnel.HeaderToken)
	if given == "" {
		return false
	}
	h.mu.Lock()
	on := h.enabled && !h.stopped
	h.mu.Unlock()
	if !on || h.guesses.blocked(sourceKey(r)) {
		return false
	}
	// Tokens are found by their hash, so the time this takes says nothing
	// about them.
	hash := sha256.Sum256([]byte(given))
	h.mu.Lock()
	own, ok := h.byToken[hash]
	h.mu.Unlock()
	if !ok {
		h.guesses.failed(sourceKey(r))
		select {
		case h.denials <- struct{}{}:
			time.Sleep(h.denyDelay)
			<-h.denials
		default: // many at once: they are not worth more goroutines
		}
		return false
	}

	// From here on the client holds a token and is told what is wrong.
	if !overTLS(r) {
		writeError(w, http.StatusBadRequest, "the tunnel is only served over https; a reverse proxy in front must set X-Forwarded-Proto")
		return true
	}
	if !httptunnel.Upgrade(r.Header) {
		w.Header().Set("Upgrade", httptunnel.Protocol)
		w.Header().Set("Connection", "Upgrade")
		writeError(w, http.StatusUpgradeRequired, "send Connection: Upgrade and Upgrade: "+httptunnel.Protocol+"; a reverse proxy in front must pass both on")
		return true
	}
	if r.ContentLength != 0 {
		writeError(w, http.StatusBadRequest, "the request must have no body")
		return true
	}
	q := r.URL.Query()
	target, err := httptunnel.ParseTarget(q.Get("host"), q.Get("port"), q.Get("address"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return true
	}
	h.connect(w, r, own, target)
	return true
}

func (h *httpsTunnel) connect(w http.ResponseWriter, r *http.Request, own tokenOwner, target httptunnel.Target) {
	id, start, from := connIDs.Add(1), time.Now(), peerAddr(r)
	who := own.group.name + "/" + own.token.name
	stats := newListenerStats(own.group.id, tunnelListenName, target.String())
	stats.name, stats.clientAddr = who, from
	ctx, cancel := context.WithTimeout(r.Context(), tunnelOpenLimit)
	defer cancel()
	c := &tunnelConn{groupID: own.group.id, token: own.token, target: target, stats: stats, cancel: cancel}

	h.mu.Lock()
	h.conns[c] = struct{}{} // from here on a change of settings reaches it
	own.token.count.lastUsed = start.UnixMilli()
	h.mu.Unlock()
	var end flowView
	opened := false
	defer func() {
		h.mu.Lock()
		delete(h.conns, c)
		n := own.token.count
		if opened {
			n.up, n.down = n.up+end.BytesUp, n.down+end.BytesDown
		} else {
			n.failed++
		}
		h.mu.Unlock()
		changes.notify()
	}()
	refuse := func(result string, err error) {
		status, reason := http.StatusBadGateway, "cannot reach "+target.String()+": "+pipeErrText(err)
		var no *refusal
		if errors.As(err, &no) {
			status, reason = no.status, no.msg
		}
		log.Printf("https tunnel: %s: %s -> %s refused: %s", who, from, target, reason)
		now := time.Now().UnixMilli()
		flows.record(flowView{
			ID: id, Seq: flowSeq.Add(1), ListenerID: stats.id, Listener: stats.labelFor(stats.listen), Target: stats.target,
			Client: from, Started: start.UnixMilli(), Ended: now, Result: result, Reason: reason,
		})
		writeError(w, status, reason)
	}

	ips, looked, err := h.addresses(ctx, own.group.rules, target)
	if err == nil {
		err = h.fence(target, ips, looked)
	}
	if err != nil {
		result := flowRefused
		var no *refusal
		if errors.As(err, &no) && no.status == http.StatusBadGateway {
			result = flowFailed
		}
		refuse(result, err)
		return
	}
	upstream, ip, err := dialAny(ctx, ips, target.Port)
	if err != nil {
		refuse(flowFailed, err)
		return
	}
	// The settings may have changed meanwhile, or before the connection was
	// listed: they decide once more, now that its address is known.
	h.mu.Lock()
	c.ip = ip
	allowed := h.allowedLocked(c)
	if allowed {
		opened = true
		own.token.count.opened++
	}
	h.mu.Unlock()
	if !allowed {
		upstream.Close()
		refuse(flowRefused, &refusal{http.StatusForbidden, "this token may no longer reach " + target.String()})
		return
	}
	client, err := httptunnel.Accept(w)
	if err != nil {
		upstream.Close()
		log.Printf("https tunnel: %s: %s -> %s: the client left: %v", who, from, target, err)
		return
	}
	log.Printf("https tunnel: %s: connection #%d opened: %s -> %s at %s", who, id, from, target, ip)
	end = servePipe(id, start, client, upstream, stats, h.idle, true)
	how := end.Result
	if end.Reason != "" {
		how += ": " + end.Reason
	}
	log.Printf("https tunnel: %s: connection #%d closed after %s: %d bytes to the target, %d to the client; %s",
		who, id, time.Since(start).Round(time.Second), end.BytesUp, end.BytesDown, how)
}

// fence applies [console]'s allow_target_hosts and allow_target_ports, so
// that the console cannot reach further through a group than through a
// listener. A name is matched by name only when DNS chose the address.
func (h *httpsTunnel) fence(t httptunnel.Target, ips []netip.Addr, looked bool) error {
	if h.policy == nil {
		return nil
	}
	ok := h.policy.targetPorts.allows(strconv.Itoa(t.Port))
	if looked {
		ok = ok && h.policy.targetHosts.allows(t.Host)
	} else {
		ok = ok && h.policy.targetHosts.allows(ips[0].String())
	}
	if !ok {
		return &refusal{http.StatusForbidden, t.String() + " is outside allow_target_hosts or allow_target_ports of this server"}
	}
	return nil
}

// dialAny connects to the first address that answers, sharing out the time
// that is left between those still to try.
func dialAny(ctx context.Context, ips []netip.Addr, port int) (net.Conn, netip.Addr, error) {
	var first error
	for i, ip := range ips {
		limit := dialTimeout
		if end, ok := ctx.Deadline(); ok {
			limit = min(limit, time.Until(end)/time.Duration(len(ips)-i))
		}
		one, cancel := context.WithTimeout(ctx, limit)
		conn, err := (&net.Dialer{}).DialContext(one, "tcp", netip.AddrPortFrom(ip, uint16(port)).String())
		cancel()
		if err == nil {
			return conn, ip, nil
		}
		if first == nil {
			first = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, netip.Addr{}, first
}

// ---------- console ----------

type httpsTunnelState struct {
	Manage  bool               `json:"manage"` // false: started from the command line
	Enabled bool               `json:"enabled"`
	Path    string             `json:"path"` // of the endpoint
	Groups  []tunnelGroupState `json:"groups"`
}

type tunnelGroupState struct {
	Name    string             `json:"name"`
	Targets []tunnelTargetSpec `json:"targets"`
	Tokens  []tunnelTokenState `json:"tokens"`
}

type tunnelTokenState struct {
	Name     string `json:"name"`
	LastUsed int64  `json:"lastUsed,omitempty"` // unix ms; absent if not since pf-simple started
	Opened   uint64 `json:"opened"`
	Failed   uint64 `json:"failed"`
	// Bytes delivered, of closed and open connections.
	BytesUp   uint64 `json:"bytesUp"`
	BytesDown uint64 `json:"bytesDown"`
	// Conns counts the open connections; Sessions lists at most the newest
	// maxSnapshotPipes.
	Conns    int             `json:"conns"`
	Sessions []tunnelSession `json:"sessions"`
}

type tunnelSession struct {
	pipeSnapshot
	Target string `json:"target"`
}

func (h *httpsTunnel) snapshot(prefix string) httpsTunnelState {
	h.mu.Lock()
	out := httpsTunnelState{Manage: h.persist != nil, Enabled: h.enabled, Path: prefix + httptunnel.Path, Groups: make([]tunnelGroupState, len(h.groups))}
	at := make(map[*tokenCount]*tunnelTokenState)
	for i, g := range h.groups {
		gs := tunnelGroupState{Name: g.name, Targets: append([]tunnelTargetSpec{}, g.targets...), Tokens: make([]tunnelTokenState, len(g.tokens))}
		for j, tok := range g.tokens {
			n := tok.count
			gs.Tokens[j] = tunnelTokenState{Name: tok.name, LastUsed: n.lastUsed, Opened: n.opened, Failed: n.failed, BytesUp: n.up, BytesDown: n.down, Sessions: []tunnelSession{}}
			at[n] = &gs.Tokens[j]
		}
		out.Groups[i] = gs
	}
	stats, owner := make([]*listenerStats, 0, len(h.conns)), make([]*tokenCount, 0, len(h.conns))
	for c := range h.conns {
		stats, owner = append(stats, c.stats), append(owner, c.token.count)
	}
	h.mu.Unlock()
	// Each connection has counters of its own, which still hold its bytes if
	// it has closed since the lock was released.
	for i, l := range pipes.snapshot(stats) {
		ts := at[owner[i]]
		if ts == nil {
			continue // its token was just deleted
		}
		ts.BytesUp += l.BytesUp
		ts.BytesDown += l.BytesDown
		for _, p := range l.Pipes {
			ts.Conns++
			ts.Sessions = append(ts.Sessions, tunnelSession{p, l.Target})
		}
	}
	for _, ts := range at {
		sort.Slice(ts.Sessions, func(i, j int) bool { return ts.Sessions[i].ID < ts.Sessions[j].ID })
		if n := len(ts.Sessions); n > maxSnapshotPipes {
			ts.Sessions = ts.Sessions[n-maxSnapshotPipes:]
		}
	}
	return out
}

func (s *consoleServer) httpsTunnelRoutes(mux *http.ServeMux, p string, read, write func(http.HandlerFunc) http.HandlerFunc) {
	if s.httpsTunnel == nil {
		return
	}
	h := s.httpsTunnel
	mux.HandleFunc("GET "+p+"/https-tunnel", read(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, h.snapshot(s.prefix))
	}))
	mux.HandleFunc("POST "+p+"/https-tunnel/settings", write(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Enabled *bool `json:"enabled"`
		}
		if !decodeTunnelBody(w, r, &body) {
			return
		}
		if body.Enabled == nil {
			writeError(w, http.StatusBadRequest, "enabled is missing")
			return
		}
		answerTunnel(w, "", "", h.setEnabled(*body.Enabled))
	}))
	mux.HandleFunc("POST "+p+"/https-tunnel/groups", write(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name    string             `json:"name"`
			Targets []tunnelTargetSpec `json:"targets"`
		}
		if decodeTunnelBody(w, r, &body) {
			answerTunnel(w, "", "", h.addGroup(strings.TrimSpace(body.Name), body.Targets))
		}
	}))
	mux.HandleFunc("POST "+p+"/https-tunnel/groups/{group}/targets", write(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Targets *[]tunnelTargetSpec `json:"targets"`
		}
		if !decodeTunnelBody(w, r, &body) {
			return
		}
		if body.Targets == nil { // an empty list is a choice; none is a mistake
			writeError(w, http.StatusBadRequest, "targets is missing")
			return
		}
		answerTunnel(w, "", "", h.setTargets(r.PathValue("group"), *body.Targets))
	}))
	mux.HandleFunc("POST "+p+"/https-tunnel/groups/{group}/delete", write(func(w http.ResponseWriter, r *http.Request) {
		answerTunnel(w, "", "", h.deleteGroup(r.PathValue("group")))
	}))
	mux.HandleFunc("POST "+p+"/https-tunnel/groups/{group}/tokens", write(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name string `json:"name"`
		}
		if !decodeTunnelBody(w, r, &body) {
			return
		}
		name := strings.TrimSpace(body.Name)
		token, err := h.addToken(r.PathValue("group"), name)
		answerTunnel(w, name, token, err)
	}))
	mux.HandleFunc("POST "+p+"/https-tunnel/groups/{group}/tokens/{name}/rotate", write(func(w http.ResponseWriter, r *http.Request) {
		token, err := h.rotateToken(r.PathValue("group"), r.PathValue("name"))
		answerTunnel(w, r.PathValue("name"), token, err)
	}))
	mux.HandleFunc("POST "+p+"/https-tunnel/groups/{group}/tokens/{name}/delete", write(func(w http.ResponseWriter, r *http.Request) {
		answerTunnel(w, "", "", h.deleteToken(r.PathValue("group"), r.PathValue("name")))
	}))
}

func decodeTunnelBody(w http.ResponseWriter, r *http.Request, into any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)) // holds maxGroupTargets
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		writeError(w, http.StatusBadRequest, "bad request: "+err.Error())
		return false
	}
	return true
}

func answerTunnel(w http.ResponseWriter, name, token string, err error) {
	var no *refusal
	switch {
	case errors.As(err, &no):
		writeError(w, no.status, no.msg)
	case err != nil:
		writeError(w, http.StatusBadRequest, err.Error())
	case token != "":
		writeJSON(w, map[string]string{"name": name, "token": token})
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
