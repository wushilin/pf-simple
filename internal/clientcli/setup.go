package clientcli

// setup.go is "pf-client setup": a few questions, a real test through the
// server, and then a service (ssh-server) or an ssh alias (ssh-client).
// Nothing here is on the wire: it uses the SDK as serve and connect do.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/wushilin/pf-simple/pfrelay"
	"golang.org/x/term"
)

const setupUsage = `pf-client setup: set up SSH through a pf-simple server, step by step.

  pf-client setup ssh-server
      on the machine whose SSH server is to be reached: test, then install
      a service (systemd on Linux, launchd on macOS)
  pf-client setup ssh-client
      on the machine you ssh from: test, then add an alias to ~/.ssh/config

Each step is checked as it is answered, and before anything is saved the
setup runs a real connection through the server and reads the SSH
server's greeting. It tries QUIC first and falls back to WebSocket.

Every question can be answered with a flag instead; with --yes nothing is
asked, and what no flag gives takes its default.

  --server <url>        the pf-simple server: relay.example.com, with the
                        hub's path if it has one (relay.example.com/my-hub/)
  --serve-token <t>     ssh-server: your serve token, from the server's admin
  --word <word>         the tunnel's word; ssh-server makes a random one
  --target <host:port>  ssh-server: the SSH server to offer (127.0.0.1:22)
  --name <name>         ssh-server: the tunnel's name in the server's console
  --client-token <t>    a second secret on top of the word, 8 to 128
                        characters, the same on both sides; empty for none
  --user <user>         ssh-server: the user the service runs as;
                        ssh-client: the user to log in as
  --alias <name>        ssh-client: the name to type after ssh
  --transport <t>       auto (QUIC, else WebSocket), quic or websocket
  --ca <file>           trust the server's certificate if this CA issued it
  -k, --insecure        do not verify the server's certificate
  --yes                 ask nothing
  --dry-run             ask and test, then show what would be written, and
                        write nothing
`

// setupFlags are the answers, from flags or questions.
type setupFlags struct {
	server, serveToken, word, target, name, clientToken string
	user, alias, transport, ca                          string
	insecure, yes, dryRun                               bool
	given                                               map[string]bool
}

// asker asks questions on a terminal, or reads the answers from a pipe.
type asker struct {
	in     *bufio.Reader
	out    io.Writer
	hidden bool // in is a terminal: secrets are read without echo
	yes    bool
}

// Setup runs "pf-client setup", reading answers from in and talking to out.
func Setup(p Program, args []string, in io.Reader, out io.Writer) error {
	prog, version = p, p.Version
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(out, named(setupUsage))
		if len(args) == 0 {
			return errors.New("setup needs ssh-server or ssh-client")
		}
		return nil
	}
	what := args[0]
	if what == "install-service" {
		return installServiceCmd(args[1:], in, out)
	}
	if what != "ssh-server" && what != "ssh-client" {
		return fmt.Errorf("unknown setup %q: use ssh-server or ssh-client", what)
	}
	f := &setupFlags{given: map[string]bool{}}
	fs := flag.NewFlagSet("setup "+what, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	for name, v := range map[string]*string{
		"server": &f.server, "serve-token": &f.serveToken, "word": &f.word, "target": &f.target,
		"name": &f.name, "client-token": &f.clientToken, "user": &f.user, "alias": &f.alias,
		"transport": &f.transport, "ca": &f.ca,
	} {
		fs.StringVar(v, name, "", "")
	}
	fs.BoolVar(&f.insecure, "k", false, "")
	fs.BoolVar(&f.insecure, "insecure", false, "")
	fs.BoolVar(&f.yes, "yes", false, "")
	fs.BoolVar(&f.dryRun, "dry-run", false, "")
	if err := fs.Parse(args[1:]); err != nil {
		return fmt.Errorf("setup %s: %w (see %s setup --help)", what, err, prog.Name)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("setup %s: unexpected %q (see %s setup --help)", what, fs.Arg(0), prog.Name)
	}
	fs.Visit(func(fl *flag.Flag) { f.given[fl.Name] = true })
	if _, err := candidates(f.transport); err != nil { // before any question
		return err
	}
	if f.ca != "" {
		abs, err := filepath.Abs(f.ca)
		if err != nil {
			return err
		}
		f.ca = abs // the saved config is read from elsewhere
	}

	a := &asker{in: bufio.NewReader(in), out: out, yes: f.yes}
	if file, ok := in.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		a.hidden = true
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if what == "ssh-server" {
		return setupSSHServer(ctx, a, f)
	}
	return setupSSHClient(ctx, a, f)
}

// Executable is this program's file, which setup installs or names in
// ~/.ssh/config; tests, run from a test binary, replace it.
var Executable = os.Executable

// errCutShort is input that ended before every question was answered.
var errCutShort = errors.New("setup cut short: no answer")

func (a *asker) readLine(secret bool) (string, error) {
	if secret && a.hidden {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(a.out)
		if err != nil {
			return "", errCutShort
		}
		return strings.TrimSpace(string(b)), nil
	}
	s, err := a.in.ReadString('\n')
	if err != nil && (err != io.EOF || s == "") {
		return "", errCutShort
	}
	return strings.TrimSpace(s), nil
}

// ask fills *v: from its flag when given, else from the question, which is
// asked again until check accepts the answer. An empty answer is def.
// check returns the value to keep.
func (a *asker) ask(question, def string, v *string, given, secret bool, check func(string) (string, error)) error {
	if given || a.yes {
		s := *v
		if !given {
			s = def
		}
		out, err := check(s)
		if err != nil {
			return fmt.Errorf("%s: %w", strings.ToLower(question[:1])+question[1:], err)
		}
		*v = out
		return nil
	}
	for {
		prompt := question
		if def != "" {
			prompt += " [" + def + "]"
		}
		fmt.Fprint(a.out, prompt+": ")
		s, err := a.readLine(secret)
		if err != nil {
			return err
		}
		if s == "" {
			s = def
		}
		out, err := check(s)
		if err == nil {
			*v = out
			return nil
		}
		fmt.Fprintf(a.out, "  %v\n", err)
	}
}

// askSecret is ask for a token: hidden, and typed twice on a terminal,
// since a typo would only show on the other machine.
func (a *asker) askSecret(question string, v *string, given bool, check func(string) (string, error)) error {
	if given || a.yes || !a.hidden {
		return a.ask(question, "", v, given, true, check)
	}
	for {
		if err := a.ask(question, "", v, false, true, check); err != nil {
			return err
		}
		if *v == "" {
			return nil
		}
		fmt.Fprint(a.out, "  Once more, to be sure: ")
		again, err := a.readLine(true)
		if err != nil {
			return err
		}
		if again == *v {
			return nil
		}
		fmt.Fprintln(a.out, "  They differ; again.")
	}
}

// confirm asks a yes/no question; --yes takes the default.
func (a *asker) confirm(question string, def bool) (bool, error) {
	if a.yes {
		return def, nil
	}
	hint := " [y/N] "
	if def {
		hint = " [Y/n] "
	}
	for {
		fmt.Fprint(a.out, question+hint)
		s, err := a.readLine(false)
		if err != nil {
			return false, err
		}
		switch strings.ToLower(s) {
		case "":
			return def, nil
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
	}
}

// setupServerURL turns what was typed into the server URL the client takes:
// https is assumed, and http refused.
func setupServerURL(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("the server is needed, like relay.example.com or relay.example.com/my-hub/")
	}
	if strings.HasPrefix(strings.ToLower(s), "http://") {
		return "", errors.New("only https is supported: give the server without http://")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	if !strings.HasSuffix(s, "/") {
		s += "/"
	}
	if _, err := pfrelay.NewClient(s, "aaaa-aaaa-aaaa", nil); err != nil {
		return "", err
	}
	return s, nil
}

// setupTLS is how the server's certificate is checked. Setup does not pin a
// certificate it was shown, as serve and connect may for one run: the
// saved setup must work on its own later, so it needs a CA or -k.
func setupTLS(ctx context.Context, server, ca string, insecure bool) (*tls.Config, error) {
	if insecure || ca != "" {
		return configuredTLS(ca, insecure)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, verifyErr, err := pfrelay.ProbeCert(ctx, server)
	if err != nil {
		return nil, fmt.Errorf("cannot reach %s: %w", server, err)
	}
	if verifyErr != nil {
		return nil, fmt.Errorf("the server's certificate is not trusted here (%v): run setup again with --ca <the CA's PEM file>, or with --insecure to skip the check", verifyErr)
	}
	return nil, nil
}

// askServer asks for the server until it answers over https with a
// certificate this machine trusts.
func askServer(ctx context.Context, a *asker, f *setupFlags) (*tls.Config, error) {
	var tlsConfig *tls.Config
	err := a.ask("pf-simple server (e.g. relay.example.com/my-hub/)", "", &f.server, f.given["server"], false, func(s string) (string, error) {
		u, err := setupServerURL(s)
		if err != nil {
			return "", err
		}
		tlsConfig, err = setupTLS(ctx, u, f.ca, f.insecure)
		return u, err
	})
	return tlsConfig, err
}

func checkWord(s string) (string, error) {
	if s == "" {
		return "", errors.New("the word is needed: three groups of four letters or digits, like k3f9-x2mq-7hpa")
	}
	return pfrelay.NormalizeWord(s)
}

func checkClientToken(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	return s, pfrelay.CheckClientToken(s)
}

// mask shows a secret's ends only, like the server's console.
func mask(s string) string {
	switch {
	case s == "":
		return "none"
	case len(s) <= 4:
		return strings.Repeat("*", len(s))
	}
	return s[:2] + strings.Repeat("*", len(s)-4) + s[len(s)-2:]
}

// printable makes what a remote end sent safe to show.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

// readGreeting reads the first line the far end sends, as an SSH server
// does as soon as a connection opens.
func readGreeting(conn net.Conn) (string, error) {
	_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	line, err := bufio.NewReaderSize(conn, 256).ReadSlice('\n')
	if err != nil && !(errors.Is(err, bufio.ErrBufferFull) && len(line) > 0) {
		if len(line) == 0 {
			return "", fmt.Errorf("it sent nothing: %w", err)
		}
	}
	return printable(strings.TrimRight(string(line), "\r\n")), nil
}

func isSSH(greeting string) bool { return strings.HasPrefix(greeting, "SSH-") }

// candidates are the transports to try, in order.
func candidates(transport string) ([]Program, error) {
	other := func(t string) (Program, bool) {
		if prog.Other != nil && prog.Other.Transport == t {
			return *prog.Other, true
		}
		return Program{}, false
	}
	switch strings.ToLower(transport) {
	case "", "auto":
		out := []Program{prog}
		if p, ok := other("websocket"); ok && prog.Transport == "quic" {
			out = append(out, p)
		}
		return out, nil
	case "quic", "websocket", "ws":
		t := strings.ToLower(transport)
		if t == "ws" {
			t = "websocket"
		}
		if prog.Transport == t {
			return []Program{prog}, nil
		}
		if p, ok := other(t); ok {
			return []Program{p}, nil
		}
		return nil, fmt.Errorf("%s speaks %s only: for QUIC, run pf-client-quic setup (install.sh installs both)", prog.Name, prog.Transport)
	}
	return nil, fmt.Errorf("unknown transport %q: use auto, quic or websocket", transport)
}

func transportName(p Program) string {
	if p.Transport == "quic" {
		return "QUIC"
	}
	return "WebSocket"
}

// binaryOf is the program file that speaks p's transport: this one, or the
// other one beside it.
func binaryOf(p Program) (string, error) {
	exe, err := Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	if p.Name == prog.Name {
		return exe, nil
	}
	dir, base := filepath.Split(exe)
	for _, name := range []string{strings.Replace(base, prog.Name, p.Name, 1), p.Name, p.Name + ".exe"} {
		path := filepath.Join(dir, name)
		if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() && path != exe {
			return path, nil
		}
	}
	return "", fmt.Errorf("%s is not beside %s: install both programs (install.sh and the release archive have both), or choose --transport %s", p.Name, exe, prog.Transport)
}

// setupTunnel is what both tests need.
type setupTunnel struct {
	server, word, clientToken string
	tls                       *tls.Config
}

func (t setupTunnel) client(p Program) (*pfrelay.Client, error) {
	c, err := p.NewClient(t.server, t.word, t.tls)
	if err != nil {
		return nil, err
	}
	c.ClientToken, c.Agent = t.clientToken, p.Name+" "+version+" setup"
	return c, nil
}

// route is the transport chosen, and whether the word was found served.
type route struct {
	p      Program
	served bool
}

// clientRoute asks whether the word is served, over each transport in
// turn, and takes the first that says yes. Over QUIC, a no comes from the
// hub's HTTPS endpoint before any QUIC is tried (docs/PROTOCOL.md §13.2),
// so it says nothing of whether QUIC gets through: an unserved word gets
// the last transport that answered, WebSocket where there is one, which
// works wherever https does. Each no costs one of the few refusals an
// address gets a minute.
func clientRoute(ctx context.Context, a *asker, transport string, t setupTunnel) (route, error) {
	cands, err := candidates(transport)
	if err != nil {
		return route{}, err
	}
	var fails []string
	var denied *Program
	for i, p := range cands {
		c, err := t.client(p)
		if err != nil {
			return route{}, err
		}
		cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		err = c.Check(cctx)
		cancel()
		c.Close()
		switch {
		case err == nil:
			return route{p: p, served: true}, nil
		case ctx.Err() != nil:
			return route{}, ctx.Err()
		case errors.Is(err, pfrelay.ErrAccessDenied):
			pp := p
			denied = &pp
		default:
			fails = append(fails, fmt.Sprintf("over %s: %v", transportName(p), err))
			if i+1 < len(cands) {
				fmt.Fprintf(a.out, "  Over %s: %v. Trying %s ...\n", transportName(p), err, transportName(cands[i+1]))
			}
		}
	}
	if denied != nil {
		return route{p: *denied}, nil
	}
	return route{}, errors.New("the server cannot be reached for tunnels: " + strings.Join(fails, "; "))
}

// serverRoute runs the trial over each transport in turn, and takes the
// first that passes. One with a fallback after it gets less time.
func serverRoute(ctx context.Context, a *asker, f *setupFlags, t setupTunnel) (Program, string, error) {
	cands, err := candidates(f.transport)
	if err != nil {
		return Program{}, "", err
	}
	var fails []string
	for i, p := range cands {
		limit := 20 * time.Second
		if i+1 < len(cands) {
			limit = 10 * time.Second
		}
		got, err := trialServe(ctx, p, t, f.serveToken, f.name, f.target, limit)
		if err == nil {
			return p, got, nil
		}
		if ctx.Err() != nil {
			return Program{}, "", ctx.Err()
		}
		fails = append(fails, fmt.Sprintf("over %s: %v", transportName(p), err))
		if i+1 < len(cands) {
			fmt.Fprintf(a.out, "  Over %s: %v. Trying %s ...\n", transportName(p), err, transportName(cands[i+1]))
		}
	}
	return Program{}, "", errors.New("test failed " + strings.Join(fails, "; "))
}

// greetThrough opens a connection through the tunnel and reads the far
// end's greeting.
func greetThrough(ctx context.Context, c *pfrelay.Client) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := c.Dial(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return readGreeting(conn)
}

// trialServe serves the word for a moment, as the service will, and
// connects through it as the client will.
func trialServe(ctx context.Context, p Program, t setupTunnel, serveToken, name, target string, limit time.Duration) (string, error) {
	sc, err := t.client(p)
	if err != nil {
		return "", err
	}
	defer sc.Close()
	sc.ServeToken, sc.Name = serveToken, name
	up := make(chan struct{}, 1)
	sc.Events.OnServing = func(ok bool) {
		if ok {
			select {
			case up <- struct{}{}:
			default:
			}
		}
	}
	sctx, cancel := context.WithCancel(ctx)
	var serveErr error
	done := make(chan struct{})
	go func() { serveErr = sc.Serve(sctx, target); close(done) }()
	defer func() { cancel(); <-done }()

	select {
	case <-up:
	case <-done:
		return "", fmt.Errorf("the server did not take the tunnel: %w", serveErr)
	case <-time.After(limit):
		return "", fmt.Errorf("the tunnel did not come up within %v", limit)
	case <-ctx.Done():
		return "", ctx.Err()
	}
	cc, err := t.client(p)
	if err != nil {
		return "", err
	}
	defer cc.Close()
	return greetThrough(ctx, cc)
}

// waitServed waits until the word is served, as after the service starts.
// It asks every 2s, to stay well within the refusals an address gets.
func waitServed(ctx context.Context, p Program, t setupTunnel, limit time.Duration) error {
	c, err := t.client(p)
	if err != nil {
		return err
	}
	defer c.Close()
	deadline := time.Now().Add(limit)
	for {
		cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		err = c.Check(cctx)
		cancel()
		if err == nil || time.Now().After(deadline) || ctx.Err() != nil {
			return err
		}
		if !sleepCtx(ctx, 2*time.Second) {
			return ctx.Err()
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// ---------- ssh-server ----------

// serveFile is the config file the service reads (pf-client serve -c).
type serveFile struct {
	Server      string `toml:"server"`
	Word        string `toml:"word"`
	Target      string `toml:"target"`
	Name        string `toml:"name"`
	ServeToken  string `toml:"serve_token,omitempty"`
	ClientToken string `toml:"client_token,omitempty"`
	CA          string `toml:"ca,omitempty"`
	Insecure    bool   `toml:"insecure,omitempty"`
}

// connectFile is the config file ssh's ProxyCommand reads (connect -c).
type connectFile struct {
	Server      string `toml:"server"`
	Word        string `toml:"word"`
	Listen      string `toml:"listen"`
	ClientToken string `toml:"client_token,omitempty"`
	CA          string `toml:"ca,omitempty"`
	Insecure    bool   `toml:"insecure,omitempty"`
}

func encodeTOML(header string, v any) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(header)
	if err := toml.NewEncoder(&b).Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// slugOf turns a tunnel's name into the service's: lower case, letters,
// digits and dashes.
func slugOf(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	s := strings.Trim(b.String(), "-")
	if len(s) > 40 {
		s = strings.Trim(s[:40], "-")
	}
	if s == "" {
		s = "ssh"
	}
	return s
}

func checkName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("the name is needed")
	}
	if len(s) > 64 || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", errors.New("use up to 64 characters, on one line")
	}
	return s, nil
}

func checkUser(s string) (string, error) {
	if s == "" {
		return "", errors.New("the user is needed")
	}
	if _, err := user.Lookup(s); err != nil {
		return "", fmt.Errorf("no user %q on this machine", s)
	}
	return s, nil
}

// serviceUserDefault is who runs setup: the user behind sudo, if any.
func serviceUserDefault() string {
	if os.Geteuid() == 0 {
		if u := os.Getenv("SUDO_USER"); u != "" && u != "root" {
			return u
		}
		return "nobody"
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

func setupSSHServer(ctx context.Context, a *asker, f *setupFlags) error {
	plat, err := servicePlatform(runtime.GOOS, "/")
	if err != nil && !f.dryRun {
		return err
	}
	fmt.Fprintln(a.out, "This sets up this machine's SSH server to be reached through a pf-simple server.")
	fmt.Fprintln(a.out)

	tlsConfig, err := askServer(ctx, a, f)
	if err != nil {
		return err
	}
	var serverVersion string
	err = a.askSecret("Serve token, from the server's admin (empty for none)", &f.serveToken, f.given["serve-token"], func(s string) (string, error) {
		if s == "" {
			serverVersion = ""
			return "", nil
		}
		if err := checkServeToken(s); err != nil {
			return "", err
		}
		c, err := pfrelay.NewClient(f.server, "aaaa-aaaa-aaaa", tlsConfig)
		if err != nil {
			return "", err
		}
		defer c.Close()
		c.ServeToken = s
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		info, err := c.Probe(pctx)
		switch {
		case errors.Is(err, pfrelay.ErrNoProbe):
			serverVersion = "an older pf-simple"
		case err != nil:
			return "", fmt.Errorf("the server does not take this serve token: %w", err)
		default:
			serverVersion = "pf-simple " + info.Version
		}
		return s, nil
	})
	if err != nil {
		return err
	}
	if serverVersion != "" {
		fmt.Fprintf(a.out, "  Accepted by %s.\n", serverVersion)
	}

	var greeting string
	err = a.ask("SSH server to offer, host:port", "127.0.0.1:22", &f.target, f.given["target"], false, func(s string) (string, error) {
		hp, err := hostPort(s, "target")
		if err != nil {
			return "", err
		}
		conn, err := net.DialTimeout("tcp", hp, 5*time.Second)
		if err != nil {
			return "", fmt.Errorf("cannot reach %s: %v", hp, err)
		}
		defer conn.Close()
		if greeting, err = readGreeting(conn); err != nil {
			return "", fmt.Errorf("%s answers, but %v", hp, err)
		}
		return hp, nil
	})
	if err != nil {
		return err
	}
	if isSSH(greeting) {
		fmt.Fprintf(a.out, "  Found %s.\n", greeting)
	} else {
		fmt.Fprintf(a.out, "  Note: %s does not look like an SSH server: it said %q.\n", f.target, greeting)
	}

	random, err := pfrelay.NewWord()
	if err != nil {
		return err
	}
	if err := a.ask("Word, the tunnel's secret address (Enter for this random one)", random, &f.word, f.given["word"], false, checkWord); err != nil {
		return err
	}
	if err := a.askSecret("Client token, asked of whoever connects (8 to 128 characters; empty for none)", &f.clientToken, f.given["client-token"], checkClientToken); err != nil {
		return err
	}
	host, _ := os.Hostname()
	host, _, _ = strings.Cut(host, ".")
	if err := a.ask("Name, shown in the server's console", strings.TrimSpace(host+" SSH"), &f.name, f.given["name"], false, checkName); err != nil {
		return err
	}
	if err := a.ask("Run the service as user", serviceUserDefault(), &f.user, f.given["user"], false, checkUser); err != nil {
		return err
	}

	fmt.Fprintf(a.out, "\nYou are setting up:\n")
	fmt.Fprintf(a.out, "  Server:        %s\n", f.server)
	fmt.Fprintf(a.out, "  Serve token:   %s\n", mask(f.serveToken))
	fmt.Fprintf(a.out, "  Word:          %s\n", f.word)
	fmt.Fprintf(a.out, "  Target:        %s\n", f.target)
	fmt.Fprintf(a.out, "  Client token:  %s\n", mask(f.clientToken))
	fmt.Fprintf(a.out, "  Name:          %s\n", f.name)
	fmt.Fprintf(a.out, "  Runs as:       %s\n\n", f.user)

	t := setupTunnel{server: f.server, word: f.word, clientToken: f.clientToken, tls: tlsConfig}
	fmt.Fprintln(a.out, "Testing: serving the word for a moment, and connecting through it ...")
	start := time.Now()
	p, got, err := serverRoute(ctx, a, f, t)
	if err != nil {
		return err
	}
	r := route{p: p}
	fmt.Fprintf(a.out, "Test passed over %s in %.1fs: the SSH server answered %s\n\n", transportName(r.p), time.Since(start).Seconds(), got)

	bin, err := binaryOf(r.p)
	if err != nil {
		return err
	}
	cfg, err := encodeTOML(fmt.Sprintf("# Written by %s setup ssh-server: %s serves this machine's SSH server.\n", prog.Name, r.p.Name), serveFile{
		Server: f.server, Word: f.word, Target: f.target, Name: f.name, ServeToken: f.serveToken,
		ClientToken: f.clientToken, CA: f.ca, Insecure: f.insecure,
	})
	if err != nil {
		return err
	}
	spec := serviceSpec{Slug: slugOf(f.name), Title: f.name, User: f.user, Program: r.p.Name, Binary: bin}
	if f.dryRun {
		fmt.Fprintln(a.out, "Dry run: nothing is written. The service would be:")
		if plat == nil {
			fmt.Fprintf(a.out, "  (%v)\n", errNoServiceManager)
			return nil
		}
		for _, line := range plat.describe(spec) {
			fmt.Fprintf(a.out, "  %s\n", line)
		}
		return nil
	}
	ok, err := a.confirm(fmt.Sprintf("Install it as the service %s and start it now?", plat.unitName(spec)), true)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(a.out, "Nothing was installed.")
		return nil
	}
	if os.Geteuid() == 0 {
		err = installService(plat, spec, cfg, a.out, execRunner)
	} else {
		err = installWithSudo(ctx, spec, cfg, a.out)
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(a.out, "Checking that the service serves the word ...")
	if err := waitServed(ctx, r.p, t, 30*time.Second); err != nil {
		return fmt.Errorf("the service was installed, but the word is not served yet (%v); see its log: %s", err, plat.logHint(spec))
	}
	fmt.Fprintf(a.out, "\nDone: %s serves %s as %q, and starts with the machine.\n", r.p.Name, f.target, f.name)
	fmt.Fprintf(a.out, "Its log: %s\n\n", plat.logHint(spec))
	fmt.Fprintln(a.out, "On the machine you ssh from, run the installer with ssh-client, or:")
	fmt.Fprintf(a.out, "  %s setup ssh-client --server %s --word %s\n", r.p.Name, f.server, f.word)
	if f.clientToken != "" {
		fmt.Fprintln(a.out, "and give it the same client token.")
	}
	return nil
}

// installWithSudo runs the install step as root, with the config on its
// stdin: the secrets never sit in a file anyone else could read or swap.
func installWithSudo(ctx context.Context, spec serviceSpec, cfg []byte, out io.Writer) error {
	sudo, err := lookPath("sudo")
	if err != nil {
		return errors.New("installing a service needs root: run setup again with sudo, or as root")
	}
	self, err := Executable()
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "Installing needs root: sudo may ask for your password.")
	args := []string{self, "setup", "install-service", "--slug", spec.Slug, "--title", spec.Title,
		"--user", spec.User, "--program", spec.Program, "--binary", spec.Binary}
	return execRunner.runIn(ctx, bytes.NewReader(cfg), out, sudo, args...)
}

// ---------- ssh-client ----------

var aliasPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func setupSSHClient(ctx context.Context, a *asker, f *setupFlags) error {
	if os.Geteuid() == 0 && os.Getenv("SUDO_USER") != "" {
		return errors.New("run ssh-client setup as yourself, not with sudo: it writes your own ~/.ssh/config")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	sshConfig := filepath.Join(home, ".ssh", "config")
	fmt.Fprintln(a.out, "This sets up an ssh alias that reaches an SSH server through a pf-simple server.")
	fmt.Fprintln(a.out)

	err = a.ask("Alias, the name you will type after ssh", "", &f.alias, f.given["alias"], false, func(s string) (string, error) {
		if !aliasPattern.MatchString(s) {
			return "", errors.New("use letters, digits, dots, dashes and underscores, like office-ssh")
		}
		if err := aliasFree(sshConfig, s); err != nil {
			return "", err
		}
		return s, nil
	})
	if err != nil {
		return err
	}
	tlsConfig, err := askServer(ctx, a, f)
	if err != nil {
		return err
	}
	if err := a.ask("Word of the tunnel", "", &f.word, f.given["word"], false, checkWord); err != nil {
		return err
	}
	if err := a.askSecret("Client token (empty if the tunnel has none)", &f.clientToken, f.given["client-token"], checkClientToken); err != nil {
		return err
	}
	me := ""
	if u, err := user.Current(); err == nil {
		me = u.Username
	}
	if err := a.ask("User to log in as", me, &f.user, f.given["user"], false, func(s string) (string, error) {
		if s == "" || strings.ContainsAny(s, " \t\"'%") {
			return "", errors.New("give the user name on the SSH server")
		}
		return s, nil
	}); err != nil {
		return err
	}

	fmt.Fprintf(a.out, "\nYou are setting up:\n")
	fmt.Fprintf(a.out, "  Alias:         ssh %s\n", f.alias)
	fmt.Fprintf(a.out, "  Server:        %s\n", f.server)
	fmt.Fprintf(a.out, "  Word:          %s\n", f.word)
	fmt.Fprintf(a.out, "  Client token:  %s\n", mask(f.clientToken))
	fmt.Fprintf(a.out, "  User:          %s\n\n", f.user)

	t := setupTunnel{server: f.server, word: f.word, clientToken: f.clientToken, tls: tlsConfig}
	fmt.Fprintln(a.out, "Testing: connecting through the tunnel ...")
	start := time.Now()
	r, err := clientRoute(ctx, a, f.transport, t)
	if err != nil {
		return err
	}
	if r.served {
		c, err := t.client(r.p)
		if err != nil {
			return err
		}
		got, err := greetThrough(ctx, c)
		c.Close()
		if err != nil {
			return fmt.Errorf("test failed over %s: %w", transportName(r.p), err)
		}
		fmt.Fprintf(a.out, "Test passed over %s in %.1fs: the SSH server answered %s\n\n", transportName(r.p), time.Since(start).Seconds(), got)
	} else {
		fmt.Fprintln(a.out, "  The server answers, but nobody serves this word right now, or the client token is wrong.")
		ok, err := a.confirm("Save the alias anyway, to use once it is served?", false)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("test failed: the tunnel is not served, or the client token is wrong")
		}
		if r.p.Transport == "websocket" && prog.Transport == "quic" {
			fmt.Fprintln(a.out, "  Untested, it uses WebSocket, which works wherever https does; run setup again once the tunnel is served, to try QUIC.")
		}
	}

	bin, err := binaryOf(r.p)
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(home, ".config", "pf-client", f.alias+".toml")
	cfg, err := encodeTOML(fmt.Sprintf("# Written by %s setup ssh-client, for \"ssh %s\".\n", prog.Name, f.alias), connectFile{
		Server: f.server, Word: f.word, Listen: "stdio", ClientToken: f.clientToken, CA: f.ca, Insecure: f.insecure,
	})
	if err != nil {
		return err
	}
	block, err := sshBlock(f.alias, f.user, bin, cfgPath)
	if err != nil {
		return err
	}
	if f.dryRun {
		fmt.Fprintf(a.out, "Dry run: nothing is written. %s would get %s (mode 600), and %s:\n%s", filepath.Dir(cfgPath), filepath.Base(cfgPath), sshConfig, block)
		return nil
	}
	ok, err := a.confirm(fmt.Sprintf("Save the alias %s?", f.alias), true)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(a.out, "Nothing was saved.")
		return nil
	}
	if err := writePrivate(cfgPath, cfg); err != nil {
		return err
	}
	if err := addSSHAlias(sshConfig, f.alias, block); err != nil {
		return err
	}
	fmt.Fprintf(a.out, "Saved: %s holds the word and token (mode 600), and %s has the alias.\n\n", cfgPath, sshConfig)
	fmt.Fprintf(a.out, "Connect with:  ssh %s\n", f.alias)
	return nil
}

// writePrivate writes a file only its owner can read, in a directory only
// its owner can enter, replacing it whole.
func writePrivate(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return replaceFile(path, data, 0o600)
}

// replaceFile writes path through a temporary file beside it, so a reader
// sees the old file or the new one, never half of it.
func replaceFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
