package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/wushilin/pf-simple/internal/tunnel"
)

// settings is what pf-simple runs with, whether it came from flags or from a
// --config file.
type settings struct {
	forwards []forwarding
	console  *consoleSettings // nil when the console is off
	// configPath and consoleRaw let the console rewrite the config file.
	// consoleRaw is [console] exactly as written.
	configPath string
	consoleRaw *consoleTable
	tunnel     *tunnelSettings // nil when nothing was said about tunnels
	tunnelRaw  *tunnelTable
	// httpsTunnel is [https_tunnel], checked; nil when the file has none.
	httpsTunnel *httpsTunnelTable
}

type tunnelSettings struct {
	enabled   bool
	anonymous bool         // "pf-client serve" needs no serve token
	tenants   []tenantSpec // who may run "pf-client serve" here
	reuse     reuseSettings
	quic      quicSettings
}

// tunnelTable is the [tunnel] table; its presence turns the relay hub on,
// unless it says enabled = false. Enabled is always written back, so the
// table survives a rewrite with nothing else in it. The console's Relay hub
// tab changes enabled and anonymous_serve, and adds the table if the file
// had none.
type tunnelTable struct {
	Enabled *bool `toml:"enabled"`
	// AnonymousServe lets "pf-client serve" register without a serve token.
	AnonymousServe bool         `toml:"anonymous_serve,omitempty"`
	Tenants        []tenantSpec `toml:"tenant,omitempty"`
	// Reuse is [tunnel.reuse]: reusing the serving side's accept legs
	// (tunnel protocol 2). Left out, the defaults apply.
	Reuse *reuseTable `toml:"reuse,omitempty"`
	// QUIC is [tunnel.quic]: the QUIC listener of tunnel protocol 3. Left
	// out, it is off.
	QUIC *quicTable `toml:"quic,omitempty"`
}

// quicTable is [tunnel.quic]; a key left out keeps its default.
type quicTable struct {
	Enabled        bool   `toml:"enabled"`
	Listen         string `toml:"listen,omitempty"`
	AdvertiseHost  string `toml:"advertise_host,omitempty"`
	AdvertisePort  int    `toml:"advertise_port,omitzero"`
	MaxConnections int    `toml:"max_connections,omitzero"`
	MaxBufferedMiB int    `toml:"max_buffered_mib,omitzero"`
}

func (t *quicTable) settings() quicSettings {
	s := defaultQUIC
	if t == nil {
		return s
	}
	s.Enabled, s.AdvertiseHost, s.AdvertisePort = t.Enabled, t.AdvertiseHost, t.AdvertisePort
	if t.Listen != "" {
		s.Listen = t.Listen
	}
	if t.MaxConnections != 0 {
		s.MaxConnections = t.MaxConnections
	}
	if t.MaxBufferedMiB != 0 {
		s.MaxBufferedMiB = t.MaxBufferedMiB
	}
	return s
}

// quicTableOf is the table that writes s back.
func quicTableOf(s quicSettings) *quicTable {
	return &quicTable{Enabled: s.Enabled, Listen: s.Listen, AdvertiseHost: s.AdvertiseHost, AdvertisePort: s.AdvertisePort,
		MaxConnections: s.MaxConnections, MaxBufferedMiB: s.MaxBufferedMiB}
}

// reuseTable is [tunnel.reuse]; a key left out keeps its default.
type reuseTable struct {
	Enabled   *bool `toml:"enabled,omitempty"`
	IdleSec   *int  `toml:"idle_seconds,omitempty"`
	MinIdle   *int  `toml:"min_idle,omitempty"`
	MaxIdle   *int  `toml:"max_idle,omitempty"`
	TenantCap *int  `toml:"tenant_cap,omitempty"`
	HubCap    *int  `toml:"hub_cap,omitempty"`
}

// settings applies the table to the defaults.
func (t *reuseTable) settings() reuseSettings {
	r := defaultReuse
	if t == nil {
		return r
	}
	set := func(dst *int, v *int) {
		if v != nil {
			*dst = *v
		}
	}
	if t.Enabled != nil {
		r.Enabled = *t.Enabled
	}
	set(&r.IdleSec, t.IdleSec)
	set(&r.MinIdle, t.MinIdle)
	set(&r.MaxIdle, t.MaxIdle)
	set(&r.TenantCap, t.TenantCap)
	set(&r.HubCap, t.HubCap)
	return r
}

// reuseTableOf is the table that writes r back.
func reuseTableOf(r reuseSettings) *reuseTable {
	return &reuseTable{Enabled: &r.Enabled, IdleSec: &r.IdleSec, MinIdle: &r.MinIdle, MaxIdle: &r.MaxIdle, TenantCap: &r.TenantCap, HubCap: &r.HubCap}
}

// tenantSpec is one [[tunnel.tenant]]: a name and the SHA-256 of its serve
// token. The console creates them and shows the token once; the file never
// holds it.
type tenantSpec struct {
	Name        string `toml:"name"`
	TokenSHA256 string `toml:"token_sha256"`
}

// httpsTunnelTable is [https_tunnel]: the HTTPS tunnel (httpstunnel.go), on
// unless it says enabled = false. The console's HTTPS tunnel tab writes it.
type httpsTunnelTable struct {
	Enabled *bool             `toml:"enabled"`
	Groups  []tunnelGroupSpec `toml:"group,omitempty"`
}

// tunnelGroupSpec is one [[https_tunnel.group]]: targets, and the tokens
// that may reach them.
type tunnelGroupSpec struct {
	Name    string             `toml:"name"`
	Targets []tunnelTargetSpec `toml:"target,omitempty"`
	Tokens  []tenantSpec       `toml:"token,omitempty"`
}

type consoleSettings struct {
	addr     string
	password string
	manage   *managePolicy // set in config mode: the console may change listeners
	// tlsMode makes the console serve https itself: tlsSelfSigned or
	// tlsDirectory, with the files in tlsDir; tlsOff is plain http.
	// tlsNames are extra names for a self-signed certificate.
	tlsMode  string
	tlsDir   string
	tlsNames []string
	// prefix is the path the console and the relay hub are served under.
	prefix string
}

// consoleTable is the [console] table. The tags keep a rewritten file free of
// keys the user never set.
type consoleTable struct {
	Listen   string `toml:"listen"`
	Password string `toml:"password,omitempty"`
	// TLS serves https on the console's listener: "self_signed" (pf-simple
	// is its own CA) or "directory" (server.pem and server.key of your
	// own); absent or "off" is plain http. TLSDir is where the files are,
	// "certs" next to this file by default. TLSNames adds host names and
	// addresses to a self-signed certificate. The console's Relay hub tab
	// changes all three.
	TLS      string   `toml:"tls,omitempty"`
	TLSDir   string   `toml:"tls_dir,omitempty"`
	TLSNames []string `toml:"tls_names,omitempty"`
	// Path is where the console and the relay hub are served, "/pf" by
	// default. Another path, such as "/xzfe-aeeg-e2da", hides the server
	// from whoever does not know it; clients then give it in the server's
	// URL: https://host/xzfe-aeeg-e2da/.
	Path string `toml:"path,omitempty"`
	// Optional fences for listeners added or edited in the console. An
	// omitted one means no restriction.
	AllowTargetHosts []string `toml:"allow_target_hosts,omitempty"`
	AllowTargetPorts string   `toml:"allow_target_ports,omitempty"`
	AllowBindHosts   []string `toml:"allow_bind_hosts,omitempty"`
	AllowBindPorts   string   `toml:"allow_bind_ports,omitempty"`
}

// listenerSpec is one listener as written in a config file, in the console's
// state file, or sent by the console's "Add listener" form. Every source goes
// through buildForwarding, so they share one set of rules.
type listenerSpec struct {
	Name   string `toml:"name,omitempty" json:"name"`
	Listen string `toml:"listen" json:"listen"`
	Target string `toml:"target,omitempty" json:"target"`
	// A tunnel instead of a target: a word served on this server's relay
	// hub, or on the remote hub RelayHub. The word and the client token are
	// secrets: the file keeps them encrypted (secrets.go), and the console
	// is never sent them back, only whether they are set.
	RelayHub         string `toml:"relay_hub,omitempty" json:"relayHub,omitempty"`
	RelayWord        string `toml:"relay_word,omitempty" json:"relayWord,omitempty"`
	RelayClientToken string `toml:"relay_client_token,omitempty" json:"relayClientToken,omitempty"`
	RelayTransport   string `toml:"relay_transport,omitempty" json:"relayTransport,omitempty"` // "" (auto), quic or websocket
	RelayCA          string `toml:"relay_ca,omitempty" json:"relayCA,omitempty"`
	RelayInsecure    bool   `toml:"relay_insecure,omitempty" json:"relayInsecure,omitempty"`
	// For the console only. It is sent RelayWordSet and RelayTokenSet in
	// place of the secrets; an edit that leaves a secret empty keeps the
	// saved one, and RelayClearToken removes the token.
	RelayWordSet     bool   `toml:"-" json:"relayWordSet,omitempty"`
	RelayTokenSet    bool   `toml:"-" json:"relayTokenSet,omitempty"`
	RelayWordMasked  string `toml:"-" json:"relayWordMasked,omitempty"`
	RelayTokenMasked string `toml:"-" json:"relayTokenMasked,omitempty"`
	RelayClearToken  bool   `toml:"-" json:"relayClearToken,omitempty"`
	MaxConnections   int64  `toml:"max_connections,omitzero" json:"maxConnections"`
	TotalSpeed       string `toml:"total_speed,omitempty" json:"totalSpeed"`
	PerConnSpeed     string `toml:"per_connection_max_speed,omitempty" json:"perConnSpeed"`
	// LowLatency copies every read at once. Otherwise a short read in a
	// stream may wait up to 5ms for more, so busy streams move in fewer,
	// larger chunks (Linux only; see copyStream).
	LowLatency bool `toml:"low_latency,omitempty" json:"lowLatency"`
	// Enabled is false for a listener stopped in the console; absent means
	// enabled. The form never sends it.
	Enabled *bool `toml:"enabled,omitempty" json:"-"`
}

// fileConfig mirrors the TOML file. See pf-simple.example.toml.
type fileConfig struct {
	Console *consoleTable `toml:"console,omitempty"`
	Tunnel  *tunnelTable  `toml:"tunnel,omitempty"`
	// HTTPSTunnel is not part of [tunnel], which is the relay hub.
	HTTPSTunnel *httpsTunnelTable `toml:"https_tunnel,omitempty"`
	Forward     []listenerSpec    `toml:"forward"`
}

const maxNameLen = 64

// newForwarding applies the address shorthand: a bare listen port binds to
// every interface, and a target without a port reuses the listen port. A
// listen address that starts with udp: forwards UDP; tcp: is the default.
func newForwarding(listen, target string) (forwarding, error) {
	addr, udp := cutUDP(listen)
	listen, err := normalizeListen(addr, "")
	if err != nil {
		return forwarding{}, err
	}
	_, port, _ := net.SplitHostPort(listen)
	target, err = normalizeTarget(target, port)
	if err != nil {
		return forwarding{}, err
	}
	if udp {
		listen = udpPrefix + listen
	}
	return forwarding{listen: listen, target: target, stats: newListenerStats(0, listen, target)}, nil
}

// buildForwarding validates a listenerSpec and returns a ready forwarding.
// The returned spec is normalized (trimmed name, canonical addresses).
func buildForwarding(spec listenerSpec) (forwarding, listenerSpec, error) {
	spec.Name = strings.TrimSpace(spec.Name)
	spec.TotalSpeed = strings.TrimSpace(spec.TotalSpeed)
	spec.PerConnSpeed = strings.TrimSpace(spec.PerConnSpeed)
	spec.Target = strings.TrimSpace(spec.Target)
	spec.RelayWordSet, spec.RelayTokenSet, spec.RelayClearToken = false, false, false
	spec.RelayWordMasked, spec.RelayTokenMasked = "", ""
	relay := spec.isRelay()
	if strings.TrimSpace(spec.Listen) == "" || (spec.Target == "" && !relay) {
		return forwarding{}, spec, errors.New("both listen and target are required (or relay_word for a relay target)")
	}
	if len(spec.Name) > maxNameLen {
		return forwarding{}, spec, fmt.Errorf("name is longer than %d characters", maxNameLen)
	}
	addr, udp := cutUDP(spec.Listen)
	if udp {
		switch {
		case relay:
			return forwarding{}, spec, errors.New("a UDP listener needs a host:port target: relay tunnels carry TCP only")
		case spec.MaxConnections != 0:
			return forwarding{}, spec, errors.New("max_connections does not apply to a UDP listener")
		case spec.LowLatency:
			return forwarding{}, spec, errors.New("low_latency does not apply to a UDP listener: datagrams are never held back")
		}
	}
	var fw forwarding
	var err error
	if relay {
		var rt relayTarget
		if rt, err = parseRelayTarget(&spec); err != nil {
			return forwarding{}, spec, err
		}
		listen, err := normalizeListen(addr, "")
		if err != nil {
			return forwarding{}, spec, err
		}
		fw = forwarding{listen: listen, target: rt.label(), stats: newListenerStats(0, listen, rt.label())}
		fw.stats.relay = newRelayDialer(rt)
		spec.Listen = listen
	} else {
		if fw, err = newForwarding(spec.Listen, spec.Target); err != nil {
			return forwarding{}, spec, err
		}
		spec.Listen, spec.Target = fw.listen, fw.target
	}
	if spec.MaxConnections < 0 {
		return forwarding{}, spec, errors.New("max_connections must be 0 (unlimited) or more")
	}
	fw.stats.name = spec.Name
	fw.stats.maxConns = spec.MaxConnections
	fw.stats.lowLatency = spec.LowLatency
	for _, lim := range []struct {
		key   string
		value string
		dst   *float64
	}{{"total_speed", spec.TotalSpeed, &fw.stats.totalRate}, {"per_connection_max_speed", spec.PerConnSpeed, &fw.stats.perConnRate}} {
		if lim.value == "" {
			continue
		}
		rate, err := parseRate(lim.value)
		if err != nil {
			return forwarding{}, spec, fmt.Errorf("%s: %w", lim.key, err)
		}
		*lim.dst = rate
	}
	fw.stats.totalUp = newLimiter(fw.stats.totalRate)
	fw.stats.totalDown = newLimiter(fw.stats.totalRate)
	fw.stats.spec = spec
	return fw, spec, nil
}

// loadConfig reads a TOML config file. Unknown keys are errors so that a typo
// fails loudly instead of being ignored. An empty console password falls back
// to envPassword, as with --console.
func loadConfig(path, envPassword string) (settings, error) {
	var fc fileConfig
	md, err := toml.DecodeFile(path, &fc)
	if err != nil {
		return settings{}, fmt.Errorf("config %s: %w", path, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, len(undecoded))
		for i, k := range undecoded {
			keys[i] = k.String()
		}
		return settings{}, fmt.Errorf("config %s: unknown keys: %s", path, strings.Join(keys, ", "))
	}

	var s settings
	secrets.path = secretKeyPath(path)
	seen := make(map[string]bool)
	for i, spec := range fc.Forward {
		fw, _, err := buildForwarding(spec)
		if err != nil {
			return settings{}, fmt.Errorf("config %s: forward #%d: %w", path, i+1, err)
		}
		if seen[fw.listen] {
			return settings{}, fmt.Errorf("config %s: forward #%d: listen address %s is used twice", path, i+1, fw.listen)
		}
		seen[fw.listen] = true
		fw.fromFile = true
		fw.disabled = spec.Enabled != nil && !*spec.Enabled
		s.forwards = append(s.forwards, fw)
	}
	s.configPath = path
	s.consoleRaw = fc.Console

	if c := fc.Console; c != nil {
		if c.Listen == "" {
			return settings{}, fmt.Errorf("config %s: [console] needs listen", path)
		}
		addr, err := normalizeListen(c.Listen, "127.0.0.1")
		if err != nil {
			return settings{}, fmt.Errorf("config %s: [console]: %w", path, err)
		}
		password := c.Password
		if password == "" {
			password = envPassword
		}
		mode, err := checkTLSMode(c.TLS)
		if err != nil {
			return settings{}, fmt.Errorf("config %s: [console]: %w", path, err)
		}
		if err := checkTLSNames(c.TLSNames); err != nil {
			return settings{}, fmt.Errorf("config %s: [console]: %w", path, err)
		}
		prefix, err := tunnel.CleanPrefix(c.Path)
		if err != nil {
			return settings{}, fmt.Errorf("config %s: [console] path: %w", path, err)
		}
		s.console = &consoleSettings{addr: addr, password: password, tlsMode: mode, tlsDir: c.TLSDir, tlsNames: c.TLSNames, prefix: prefix}
		if c.Password != "" {
			if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o004 != 0 {
				fmt.Fprintf(os.Stderr, "warning: %s holds the console password and is readable by every user; consider chmod 600\n", path)
			}
		}
		// In config mode the console manages listeners and writes them back
		// here, so the file's directory must be writable.
		policy, err := newManagePolicy(c)
		if err != nil {
			return settings{}, fmt.Errorf("config %s: [console]: %w", path, err)
		}
		if err := checkWritableDir(path); err != nil {
			return settings{}, fmt.Errorf("config %s: %w", path, err)
		}
		s.console.manage = policy
	}
	if t := fc.Tunnel; t != nil {
		if s.console == nil {
			return settings{}, fmt.Errorf("config %s: [tunnel] needs a [console]: tunnels are served on the console's address", path)
		}
		if err := checkTenants(t.Tenants); err != nil {
			return settings{}, fmt.Errorf("config %s: [tunnel]: %w", path, err)
		}
		if t.Enabled == nil {
			on := true
			t.Enabled = &on
		}
		reuse := t.Reuse.settings()
		if msg := reuse.check(); msg != "" {
			return settings{}, fmt.Errorf("config %s: [tunnel.reuse]: %s", path, msg)
		}
		q := t.QUIC.settings()
		if msg := q.check(); msg != "" {
			return settings{}, fmt.Errorf("config %s: [tunnel.quic]: %s", path, msg)
		}
		s.tunnel = &tunnelSettings{enabled: *t.Enabled, anonymous: t.AnonymousServe, tenants: t.Tenants, reuse: reuse, quic: q}
		s.tunnelRaw = t
	}
	if t := fc.HTTPSTunnel; t != nil {
		if s.console == nil {
			return settings{}, fmt.Errorf("config %s: [https_tunnel] needs a [console]: it is served on the console's address", path)
		}
		if _, err := t.build(nil); err != nil {
			return settings{}, fmt.Errorf("config %s: [https_tunnel]: %w", path, err)
		}
		if t.Enabled == nil {
			on := true
			t.Enabled = &on
		}
		s.httpsTunnel = t
	}
	if len(s.forwards) == 0 && s.console == nil {
		return settings{}, fmt.Errorf("config %s: nothing to run: add a [[forward]] or a [console]", path)
	}
	return s, nil
}

// cliTenants turns --tunnel tokens into tenants named cli-1, cli-2, ...
func cliTenants(tokens []string) ([]tenantSpec, error) {
	specs := make([]tenantSpec, len(tokens))
	for i, token := range tokens {
		if err := tunnel.CheckSecret("serve token", token); err != nil {
			return nil, err
		}
		sum := sha256.Sum256([]byte(token))
		specs[i] = tenantSpec{Name: fmt.Sprintf("cli-%d", i+1), TokenSHA256: hex.EncodeToString(sum[:])}
	}
	return specs, checkTenants(specs)
}

// relayStatePath is where the hub keeps its reserved words: next to the
// config file, which pf-simple already rewrites there.
func relayStatePath(configPath string) string {
	if configPath == "" {
		return ""
	}
	return strings.TrimSuffix(configPath, filepath.Ext(configPath)) + ".relay.json"
}

// checkWritableDir makes sure the console can later replace path atomically,
// which needs a new file in the same directory.
func checkWritableDir(path string) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".pf-simple-write-test-*")
	if err != nil {
		return fmt.Errorf("pf-simple rewrites this file when listeners change, but cannot create files in %s (%v); keep the file in a directory the service can write, such as a systemd StateDirectory (LoadCredential copies are read-only)", dir, err)
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

// errConfigExclusive is returned when --config is combined with other flags.
var errConfigExclusive = errors.New("--config/-c cannot be combined with other flags or forwards; put everything in the config file")
