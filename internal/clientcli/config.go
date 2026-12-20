package clientcli

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/wushilin/pf-simple/pfrelay"
)

type fileConfig struct {
	Server      string         `toml:"server"`
	Word        string         `toml:"word"`
	Target      string         `toml:"target"`
	Listen      string         `toml:"listen"`
	Name        string         `toml:"name"`
	ServeToken  string         `toml:"serve_token"`
	ClientToken string         `toml:"client_token"`
	CA          string         `toml:"ca"`
	Insecure    bool           `toml:"insecure"`
	StatsEvery  *string        `toml:"stats_interval"`
	Exchanges   []fileExchange `toml:"exchange"`
	Serves      []fileServe    `toml:"serve"`
	Connects    []fileConnect  `toml:"connect"`
}

type fileExchange struct {
	ID         string  `toml:"id"`
	Endpoint   string  `toml:"endpoint"`
	Transport  *string `toml:"transport"`
	ServeToken string  `toml:"serve_token"`
	CA         string  `toml:"ca"`
	Insecure   bool    `toml:"insecure"`

	transport string
	tlsConfig *tls.Config
}

type fileServe struct {
	ExchangeID  string  `toml:"exchange_id"`
	Word        string  `toml:"word"`
	Name        string  `toml:"name"`
	Target      string  `toml:"target"`
	ServeToken  *string `toml:"serve_token"`
	ClientToken string  `toml:"client_token"`
}

type fileConnect struct {
	ExchangeID  string  `toml:"exchange_id"`
	Word        string  `toml:"word"`
	ClientToken string  `toml:"client_token"`
	BindType    *string `toml:"bind_type"`
	BindAddr    string  `toml:"bind_addr"`
	BindMode    *string `toml:"bind_mode"`
}

type job struct {
	forward
	exchange   *fileExchange
	table      string
	command    string
	serveToken string
	network    string // "tcp" or "unix", for connect
	mode       os.FileMode
}

func (o *options) load(path string) error {
	var fc fileConfig
	md, err := toml.DecodeFile(path, &fc)
	if err != nil {
		return fmt.Errorf("config %s: %w", path, err)
	}
	if err := unknownKeys(md); err != nil {
		return fmt.Errorf("config %s: %w", path, err)
	}
	if fc.StatsEvery != nil {
		if o.statsEvery, err = parseStatsEvery(*fc.StatsEvery); err != nil {
			return fmt.Errorf("config %s: stats_interval: %w", path, err)
		}
	}
	if md.IsDefined("exchange") || md.IsDefined("serve") || md.IsDefined("connect") {
		for _, key := range []string{"server", "word", "target", "listen", "name", "serve_token", "client_token", "ca", "insecure"} {
			if md.IsDefined(key) {
				return fmt.Errorf("config %s: top-level key %s cannot be mixed with exchange, serve or connect tables", path, key)
			}
		}
		o.jobs, err = fc.jobs(path, o.command)
		if err != nil {
			return fmt.Errorf("config %s: %w", path, err)
		}
		return nil
	}
	o.server, o.word, o.name, o.insecure = fc.Server, fc.Word, fc.Name, fc.Insecure
	if fc.ServeToken != "" {
		o.serveToken = fc.ServeToken
	}
	if fc.ClientToken != "" {
		o.clientToken = fc.ClientToken
	}
	if o.ca = fc.CA; o.ca != "" && !filepath.IsAbs(o.ca) {
		o.ca = filepath.Join(filepath.Dir(path), o.ca) // relative to the config file
	}
	holdsToken := fc.ServeToken != "" || fc.ClientToken != ""
	warnTokenFile(path, holdsToken)
	if o.command == "run" {
		return fmt.Errorf("config %s: 'run' needs [[serve]] or [[connect]] tables", path)
	}
	if o.command == "server-version" {
		if o.server == "" {
			return fmt.Errorf("config %s: server is missing; 'server-version' needs it", path)
		}
		return nil
	}
	what := "listen"
	if o.command == "serve" {
		what = "target"
	}
	o.endpoint = fc.Listen
	if o.command == "serve" {
		o.endpoint = fc.Target
	}
	for key, value := range map[string]string{"server": o.server, what: o.endpoint} {
		if value == "" {
			return fmt.Errorf("config %s: %s is missing; '%s' needs it", path, key, o.command)
		}
	}
	if o.command == "connect" && o.word == "" {
		return fmt.Errorf("config %s: word is missing; 'connect' needs it", path)
	}
	return nil
}

func unknownKeys(md toml.MetaData) error {
	undecoded := md.Undecoded()
	if len(undecoded) == 0 {
		return nil
	}
	unknown := make(map[string]bool, len(undecoded))
	for _, key := range undecoded {
		unknown[key.String()] = true
	}
	tables := map[string]int{"exchange": 0, "serve": 0, "connect": 0}
	keys := make([]string, 0, len(undecoded))
	for _, key := range md.Keys() {
		table := key[0]
		if n, ok := tables[table]; ok && len(key) == 1 {
			tables[table] = n + 1
		}
		name := key.String()
		if unknown[name] {
			if n := tables[table]; n > 0 && len(key) > 1 {
				name = fmt.Sprintf("%s #%d: %s", table, n, name)
			}
			keys = append(keys, name)
		}
	}
	return fmt.Errorf("unknown keys: %s", strings.Join(keys, ", "))
}

func warnTokenFile(path string, holdsToken bool) {
	if holdsToken {
		if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o004 != 0 {
			fmt.Fprintf(os.Stderr, "warning: %s holds a token and is readable by every user; consider chmod 600\n", path)
		}
	}
}

var exchangeID = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)

func (e *fileExchange) validate(path string) error {
	if !exchangeID.MatchString(e.ID) {
		return errors.New("id must contain 1 to 32 ASCII letters, digits, underscores, dots or hyphens")
	}
	e.transport = prog.Transport
	if e.Transport != nil {
		e.transport = *e.Transport
	}
	binaries := map[string]string{"websocket": "pf-client", "quic": "pf-client-quic"}
	binary, ok := binaries[e.transport]
	if !ok {
		return fmt.Errorf("invalid transport %q: use websocket or quic", e.transport)
	}
	if e.transport != prog.Transport {
		return fmt.Errorf("exchange %q uses %s; use %s", e.ID, e.transport, binary)
	}
	if e.Endpoint == "" {
		return errors.New("endpoint is missing")
	}
	// Use a placeholder word to validate the URL even for unused exchanges.
	if _, err := pfrelay.NewClient(e.Endpoint, "aaaa-bbbb-cccc", nil); err != nil {
		return err
	}
	if e.CA != "" && e.Insecure {
		return errors.New("ca and insecure contradict each other")
	}
	if e.CA != "" && !filepath.IsAbs(e.CA) {
		e.CA = filepath.Join(filepath.Dir(path), e.CA)
	}
	if err := checkServeToken(e.ServeToken); err != nil {
		return err
	}
	var err error
	e.tlsConfig, err = configuredTLS(e.CA, e.Insecure)
	return err
}

func checkServeToken(token string) error {
	if token == "" {
		return nil
	}
	return pfrelay.CheckSecret("serve token", token)
}

func (fc *fileConfig) jobs(path, command string) ([]job, error) {
	exchanges := make(map[string]*fileExchange, len(fc.Exchanges))
	used := make(map[string]bool, len(fc.Exchanges))
	holdsToken := false
	for i := range fc.Exchanges {
		e := &fc.Exchanges[i]
		if err := e.validate(path); err != nil {
			return nil, fmt.Errorf("exchange #%d: %w", i+1, err)
		}
		if exchanges[e.ID] != nil {
			return nil, fmt.Errorf("exchange #%d: duplicate id %q", i+1, e.ID)
		}
		exchanges[e.ID] = e
		holdsToken = holdsToken || e.ServeToken != ""
	}

	words := make(map[[3]string]string)
	binds := make(map[string]string)
	jobs := make([]job, 0, len(fc.Serves)+len(fc.Connects))
	add := func(j job, id string) error {
		j.exchange = exchanges[id]
		if j.exchange == nil {
			return fmt.Errorf("%s: exchange_id %q does not name an exchange", j.table, id)
		}
		used[id] = true
		if err := j.validate(); err != nil {
			return fmt.Errorf("%s: %w", j.table, err)
		}
		key := [3]string{j.command, id, j.word}
		if first, ok := words[key]; ok {
			return fmt.Errorf("%s: duplicate word in exchange %q (also in %s)", j.table, id, first)
		}
		words[key] = j.table
		if j.command == "connect" {
			if first, ok := binds[j.endpoint]; ok {
				return fmt.Errorf("%s: duplicate bind_addr %q (also in %s)", j.table, j.endpoint, first)
			}
			binds[j.endpoint] = j.table
		}
		holdsToken = holdsToken || j.clientToken != "" || j.serveToken != ""
		if command == "run" || command == j.command {
			jobs = append(jobs, j)
		}
		return nil
	}

	for i, s := range fc.Serves {
		j := job{
			table: fmt.Sprintf("serve #%d", i+1), command: "serve",
			forward: forward{word: s.Word, name: s.Name, endpoint: s.Target, clientToken: s.ClientToken},
		}
		if s.ServeToken != nil {
			j.serveToken = *s.ServeToken
		} else if e := exchanges[s.ExchangeID]; e != nil {
			j.serveToken = e.ServeToken
		}
		if err := add(j, s.ExchangeID); err != nil {
			return nil, err
		}
	}
	for i, c := range fc.Connects {
		j := job{
			table: fmt.Sprintf("connect #%d", i+1), command: "connect",
			forward: forward{word: c.Word, endpoint: c.BindAddr, clientToken: c.ClientToken},
		}
		if err := j.setBind(c.BindType, c.BindMode); err != nil {
			return nil, fmt.Errorf("%s: %w", j.table, err)
		}
		if err := add(j, c.ExchangeID); err != nil {
			return nil, err
		}
	}

	for _, e := range fc.Exchanges {
		if !used[e.ID] {
			fmt.Fprintf(os.Stderr, "warning: %s: exchange %q is unused\n", path, e.ID)
		}
	}
	warnTokenFile(path, holdsToken)
	if len(jobs) == 0 {
		switch command {
		case "serve", "connect":
			return nil, fmt.Errorf("'%s' needs at least one [[%s]] table", command, command)
		case "server-version":
			return nil, errors.New("'server-version -c' needs a flat config file with server and serve_token")
		default:
			return nil, errors.New("'run' needs [[serve]] or [[connect]] tables")
		}
	}
	return jobs, nil
}

func (j *job) validate() error {
	if j.word == "" {
		return errors.New("word is missing")
	}
	if isStdio(j.endpoint) {
		return errors.New("stdio is only available on the command line or in a flat config file")
	}
	if err := checkServeToken(j.serveToken); err != nil {
		return err
	}
	if j.network == "unix" {
		if !filepath.IsAbs(j.endpoint) {
			return errors.New("bind_addr must be an absolute Unix socket path")
		}
		j.endpoint = filepath.Clean(j.endpoint)
		var err error
		j.word, err = pfrelay.NormalizeWord(j.word)
		if err != nil {
			return err
		}
		if j.clientToken != "" {
			return pfrelay.CheckClientToken(j.clientToken)
		}
		return nil
	}
	if j.command == "connect" && j.endpoint == "" {
		return errors.New("bind_addr is missing")
	}
	return j.forward.check(j.command, j.exchange.Endpoint)
}

func (j *job) setBind(typ, mode *string) error {
	bindType := "network"
	if typ != nil {
		bindType = *typ
	}
	switch bindType {
	case "network":
		j.network = "tcp"
		if mode != nil {
			return errors.New("bind_mode requires bind_type = \"sock\"")
		}
	case "sock":
		j.network, j.mode = "unix", 0o600
		if mode != nil {
			n, err := strconv.ParseUint(*mode, 8, 9)
			if err != nil {
				return errors.New("bind_mode must be an octal permission string from 0000 to 0777")
			}
			j.mode = os.FileMode(n)
		}
	default:
		return fmt.Errorf("invalid bind_type %q: use network or sock", bindType)
	}
	return nil
}
