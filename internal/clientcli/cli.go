// Package clientcli is pf-client, the client of pf-simple's ad-hoc tunnels:
// one side serves a local target, the other connects to it through a local
// port, and they meet at a pf-simple server by a shared token.
//
// It is shared by pf-client (WebSocket, pfrelay) and pf-client-quic (QUIC,
// pfrelayquic): the two differ only in their Program.
package clientcli

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/BurntSushi/toml"

	"github.com/wushilin/pf-simple/pfrelay"
)

const usage = `pf-client: reach a TCP port on another machine through a pf-simple server.

  pf-client serve   <server> [word] <target> --name <name>   offer a target
  pf-client connect <server> <word> <listen>                 reach it on a local port
  pf-client serve|connect -c <file>                          the same, from a config file
  pf-client word                                             print a random word
  pf-client version                                          print this program's version
  pf-client server-version --server <server> --token <t>     ask a server for its version

Run "serve" on the machine that can reach the target and "connect" where you
want to use it, with the same word:

  pf-client serve https://relay.example.com/ 22 --name "Office SSH"
  pf-client connect https://relay.example.com/ k3f9-x2mq-7hpa 2222
  ssh -p 2222 user@127.0.0.1

"server-version" prints the server's version and the tunnel protocols it
and this pf-client speak, and so whether they fit. It needs a serve token
of that server (--token is short for --serve-token): without one a server
says nothing about itself.

<server>  the pf-simple server, https only:  https://relay.example.com/
          with its path, if it has one:     https://relay.example.com/xzfe-aeeg-e2da/
<word>    the tunnel's secret, the same on both sides: three groups of four
          letters or digits, like k3f9-x2mq-7hpa; case does not matter.
          "serve" without a word makes a random one and prints it; it
          leaves out 0, o, 1, i and l, which are easy to confuse. Anyone
          who guesses the word can connect, so prefer a random one. The
          first serve token to register a word owns it until the server's
          admin clears it.
<target>  host:port, or a port alone for 127.0.0.1;
          "stdio" or "-" offers this program's own stdin/stdout instead, to
          one connection, and then exits: a pipe between two machines
            tar c dir | pf-client serve <server> stdio --name copy
            pf-client connect <server> <word> stdio | tar x
<listen>  host:port, or a port alone to listen on 127.0.0.1 only;
          "stdio" or "-" carries one connection over stdin/stdout and
          then exits, silent unless it fails, for ssh:
            ssh -o ProxyCommand="pf-client connect <server> <word> stdio" user@host

Flags:
  -c, --config <file>    read everything from a TOML file instead of the
                         command line; keys: server, word, target (serve),
                         listen (connect), name, serve_token, client_token,
                         ca, insecure. Several tunnels in one run: give each
                         its own [[tunnel]] table with word, target or
                         listen, name and client_token (not stdio)
  -n, --name <name>      what the tunnel is called in the server's console,
                         e.g. "Office SSH"; "serve" needs it
  -s, --serve-token <t>  your serve token, from the server's admin: permission
                         to register there, for "serve"; defaults to
                         $PF_SERVE_TOKEN. Without one the registration is
                         anonymous, which works only on a server that allows
                         serving without a token
  -t, --client-token <t> a second secret on top of the word, 8 to 128
                         characters; defaults to $PF_CLIENT_TOKEN. Given to
                         "serve", whoever connects must give the same one to
                         "connect"; a wrong or missing one is "access denied"
  --ca <file>            trust the server's certificate if this CA issued it:
                         a PEM file, such as certs/ca.crt of a pf-simple that
                         serves https itself. No question is asked then
  -k, --insecure         do not verify the server's certificate
  --version              print the version

Without -k, a certificate that does not verify is shown with its fingerprint
and you are asked whether to trust it for this run.

With stdio a command carries one connection and exits. Otherwise both
commands run until interrupted and recover on their own, so they can be
started once and left. "serve" registers again whenever it loses the
server, pausing 1s, 2s, 4s ... up to 30s between attempts, and starting over
from 1s once it has been up for a minute. "connect" keeps listening whether
or not the tunnel is up, and says in its log when that changes. Only a
mistake stops them: a malformed argument, or the server refusing the very
first "serve" (wrong serve token, or a word that belongs to someone else).
Nothing is resumed: a connection whose link breaks is closed, and whatever
was using it connects again.

Every log line starts with the tunnel it is about, as the first group of
its word: [k3f9-…]. Each connection is logged when it opens and when it
closes, with its id, the same on both sides and on the server, and with how
many connections that tunnel carries now and has carried since the start:

  [k3f9-…] connection 61578a5b opened: tunnel -> 127.0.0.1:22; 1 active, 12 total
`

// Program is what one command is: its name, version, and how it makes its
// client.
type Program struct {
	Name      string // "pf-client" or "pf-client-quic"
	Version   string
	NewClient func(base, word string, tlsConfig *tls.Config) (*pfrelay.Client, error)
	// ProtoMin and ProtoMax are the tunnel protocols its client speaks.
	ProtoMin, ProtoMax int
}

// prog is the command running; pf-client's until Main says otherwise.
var prog = Program{Name: "pf-client", NewClient: pfrelay.NewClient, ProtoMin: pfrelay.ProtoMin, ProtoMax: pfrelay.ProtoMax}

// version is the command's version.
var version string

// named puts the command's own name in a text written for pf-client.
func named(s string) string {
	if prog.Name == "pf-client" {
		return s
	}
	return strings.ReplaceAll(s, "pf-client", prog.Name)
}

// Main runs the command p and exits.
func Main(p Program) {
	prog, version = p, p.Version
	log.SetFlags(log.Ltime)
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, prog.Name+":", err)
		os.Exit(1)
	}
}

// forward is one tunnel to serve or to connect to.
type forward struct {
	word        string
	generated   bool   // the word was made up here, so it must be shown
	endpoint    string // serve: the target; connect: the listen address; "-" for stdio
	name        string
	clientToken string
}

// options is one invocation, from the command line or a config file.
type options struct {
	command string // "serve", "connect", "word" or "server-version"
	server  string
	// The tunnel of the command line, or of a config file without
	// [[tunnel]] tables.
	forward
	// many is the tunnels of a config file with [[tunnel]] tables: those
	// that the command uses. forward is unused then.
	many       []forward
	serveToken string
	ca         string // PEM file of a CA to trust for the server
	insecure   bool
}

// forwards is every tunnel of the run.
func (o *options) forwards() []forward {
	if o.many != nil {
		return o.many
	}
	return []forward{o.forward}
}

// fileConfig is a pf-client config file: the same parameters as the command
// line, for "pf-client serve -c file" or "pf-client connect -c file". One
// file may hold both target and listen and serve either command.
//
// With [[tunnel]] tables one run carries several tunnels through the same
// server: each table is a tunnel, and word, target, listen and name are
// given there instead of at the top. A command uses the tables that have
// its key (target for serve, listen for connect) and leaves the others.
type fileConfig struct {
	Server      string       `toml:"server"`
	Word        string       `toml:"word"`
	Target      string       `toml:"target"`
	Listen      string       `toml:"listen"`
	Name        string       `toml:"name"`
	ServeToken  string       `toml:"serve_token"`
	ClientToken string       `toml:"client_token"` // with [[tunnel]]: for the tables that give none
	CA          string       `toml:"ca"`
	Insecure    bool         `toml:"insecure"`
	Tunnels     []fileTunnel `toml:"tunnel"`
}

type fileTunnel struct {
	Word        string `toml:"word"`
	Target      string `toml:"target"`
	Listen      string `toml:"listen"`
	Name        string `toml:"name"`
	ClientToken string `toml:"client_token"`
}

var errUsage = errors.New("usage: pf-client serve <server> [word] <target> --name <name>, pf-client connect <server> <word> <listen>, or either with -c <file>; run 'pf-client -h' for more")

// parse turns the arguments into checked options, reading the config file
// if one is named. It returns nil options when it already printed what was
// asked for (-h, --version).
func parse(args []string, envToken, envClientToken string, out io.Writer) (*options, error) {
	o := &options{serveToken: envToken}
	o.clientToken = envClientToken
	configPath, serverFlag := "", ""
	var pos, flags []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		// Flags that take a value: "--flag value" or "--flag=value".
		value := func(target *string) error {
			if _, v, ok := strings.Cut(a, "="); ok && strings.HasPrefix(a, "--") {
				*target = v
				return nil
			}
			if i+1 >= len(args) {
				return fmt.Errorf("%s needs a value", a)
			}
			i++
			*target = args[i]
			return nil
		}
		name, _, _ := strings.Cut(a, "=")
		var err error
		switch name {
		case "-c", "--config":
			err = value(&configPath)
		case "--server":
			flags = append(flags, name)
			err = value(&serverFlag)
		case "-s", "--serve-token", "--token":
			flags = append(flags, name)
			err = value(&o.serveToken)
		case "-t", "--client-token":
			flags = append(flags, name)
			err = value(&o.clientToken)
		case "--ca":
			flags = append(flags, name)
			err = value(&o.ca)
		case "-n", "--name":
			flags = append(flags, name)
			err = value(&o.name)
		case "-k", "--insecure":
			flags = append(flags, name)
			o.insecure = true
		case "-h", "--help", "help":
			fmt.Fprint(out, named(usage))
			return nil, nil
		case "--version", "-version", "version":
			fmt.Fprintf(out, "%s %s (tunnel protocol %s)\n", prog.Name, version, pfrelay.ProtoRange(prog.ProtoMin, prog.ProtoMax))
			return nil, nil
		default:
			if strings.HasPrefix(a, "-") && a != "-" {
				return nil, fmt.Errorf("unknown flag %s; run 'pf-client -h' for usage", a)
			}
			pos = append(pos, a)
		}
		if err != nil {
			return nil, err
		}
	}
	if len(pos) == 0 {
		return nil, errUsage
	}
	o.command = pos[0]
	switch {
	case o.command == "word" && len(pos) == 1 && configPath == "":
		return o, nil
	case serverFlag != "" && o.command != "server-version":
		return nil, fmt.Errorf("--server is for 'server-version'; '%s' takes the server as its first argument", o.command)
	case o.command != "serve" && o.command != "connect" && o.command != "server-version":
		return nil, errUsage
	case configPath != "":
		// As with pf-simple -c, the file is the whole configuration.
		if len(pos) > 1 || len(flags) > 0 {
			return nil, fmt.Errorf("-c cannot be combined with other arguments (got %s); put everything in the config file", strings.Join(append(pos[1:], flags...), ", "))
		}
		if err := o.load(configPath); err != nil {
			return nil, err
		}
	case o.command == "server-version" && len(pos) == 1 && serverFlag != "":
		o.server = serverFlag
	case o.command == "server-version" && len(pos) == 2 && serverFlag == "":
		o.server = pos[1]
	case o.command == "server-version":
		return nil, errors.New("usage: pf-client server-version --server <server> --token <serve-token>")
	case o.command == "serve" && len(pos) == 3:
		o.server, o.endpoint = pos[1], pos[2]
	case len(pos) == 4:
		o.server, o.word, o.endpoint = pos[1], pos[2], pos[3]
	default:
		return nil, errUsage
	}

	var err error
	if o.ca != "" && o.insecure {
		return nil, errors.New("--ca and -k contradict each other: trust the CA, or skip the check")
	}
	if o.command == "server-version" {
		if o.serveToken == "" {
			return nil, errors.New("server-version needs a serve token of that server: give --token, set $PF_SERVE_TOKEN, or put serve_token in the config file. Without one a server says nothing about itself")
		}
		if err := pfrelay.CheckSecret("serve token", o.serveToken); err != nil {
			return nil, err
		}
		if o.word, err = pfrelay.NewWord(); err != nil { // not sent; a client is made with one
			return nil, err
		}
		if _, err := pfrelay.NewClient(o.server, o.word, nil); err != nil {
			return nil, err
		}
		return o, nil
	}
	// No serve token: an anonymous registration, if the server allows it.
	if o.command == "serve" && o.serveToken != "" {
		if err := pfrelay.CheckSecret("serve token", o.serveToken); err != nil {
			return nil, err
		}
	}
	if o.many == nil {
		if err := o.forward.check(o.command, o.server); err != nil {
			return nil, err
		}
		return o, nil
	}
	// Several tunnels: each one checked, and no word or port used twice.
	words, listens := map[string]int{}, map[string]int{}
	for i := range o.many {
		f := &o.many[i]
		if isStdio(f.endpoint) {
			return nil, fmt.Errorf("tunnel #%d: stdio carries one connection for one tunnel and cannot be in a [[tunnel]] table; give it on the command line, or in a config file without [[tunnel]]", i+1)
		}
		if err := f.check(o.command, o.server); err != nil {
			return nil, fmt.Errorf("tunnel #%d: %w", i+1, err)
		}
		if first, dup := words[f.word]; dup {
			return nil, fmt.Errorf("tunnel #%d: the word is the one of tunnel #%d; each tunnel needs its own", i+1, first)
		}
		words[f.word] = i + 1
		if o.command == "connect" {
			if first, dup := listens[f.endpoint]; dup {
				return nil, fmt.Errorf("tunnel #%d: listen %s is the one of tunnel #%d; each tunnel needs its own", i+1, f.endpoint, first)
			}
			listens[f.endpoint] = i + 1
		}
	}
	return o, nil
}

// check validates one tunnel for command and puts its parts in the form the
// rest of the program uses; for "serve" without a word it makes one up.
func (f *forward) check(command, server string) error {
	f.name = strings.TrimSpace(f.name)
	var err error
	if command == "serve" {
		if f.name == "" {
			return errors.New("serve needs a name for the tunnel, shown in the server's console: --name \"Office SSH\", or name = \"...\" in the config file")
		}
		if f.word == "" { // made up here, and printed once it is being served
			if f.word, err = pfrelay.NewWord(); err != nil {
				return err
			}
			f.generated = true
		}
		if isStdio(f.endpoint) {
			f.endpoint = "-"
		} else if f.endpoint, err = hostPort(f.endpoint, "target"); err != nil {
			return err
		}
	} else if isStdio(f.endpoint) {
		f.endpoint = "-"
	} else {
		if f.endpoint, err = hostPort(f.endpoint, "listen address"); err != nil {
			return err
		}
	}
	if f.clientToken != "" {
		if err := pfrelay.CheckClientToken(f.clientToken); err != nil {
			return err
		}
	}
	// NewClient checks the server URL and the word, before any network use.
	if _, err := pfrelay.NewClient(server, f.word, nil); err != nil {
		return err
	}
	f.word, err = pfrelay.NormalizeWord(f.word) // so the same word twice is seen
	return err
}

// load fills the options from a config file. Unknown keys are errors, so a
// typo is reported instead of ignored.
func (o *options) load(path string) error {
	var fc fileConfig
	md, err := toml.DecodeFile(path, &fc)
	if err != nil {
		return fmt.Errorf("config %s: %w", path, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, len(undecoded))
		for i, k := range undecoded {
			keys[i] = k.String()
		}
		return fmt.Errorf("config %s: unknown keys: %s", path, strings.Join(keys, ", "))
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
	for _, ft := range fc.Tunnels {
		holdsToken = holdsToken || ft.ClientToken != ""
	}
	if holdsToken {
		if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o004 != 0 {
			fmt.Fprintf(os.Stderr, "warning: %s holds a token and is readable by every user; consider chmod 600\n", path)
		}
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
	if len(fc.Tunnels) > 0 {
		for key, value := range map[string]string{"word": fc.Word, "target": fc.Target, "listen": fc.Listen, "name": fc.Name} {
			if value != "" {
				return fmt.Errorf("config %s: %s is given at the top and there are [[tunnel]] tables; put it in the table of the tunnel it belongs to", path, key)
			}
		}
		if o.server == "" {
			return fmt.Errorf("config %s: server is missing; '%s' needs it", path, o.command)
		}
		for i, ft := range fc.Tunnels {
			f := forward{word: ft.Word, endpoint: ft.Listen, name: ft.Name, clientToken: ft.ClientToken}
			if o.command == "serve" {
				f.endpoint = ft.Target
			}
			if f.endpoint == "" { // a tunnel for the other command
				continue
			}
			if f.clientToken == "" {
				f.clientToken = o.clientToken
			}
			if o.command == "connect" && f.word == "" {
				return fmt.Errorf("config %s: tunnel #%d: word is missing; 'connect' needs it", path, i+1)
			}
			o.many = append(o.many, f)
		}
		if len(o.many) == 0 {
			return fmt.Errorf("config %s: no [[tunnel]] has a %s; '%s' needs one", path, what, o.command)
		}
		return nil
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

func run(args []string) error {
	o, err := parse(args, os.Getenv("PF_SERVE_TOKEN"), os.Getenv("PF_CLIENT_TOKEN"), os.Stdout)
	if err != nil || o == nil {
		return err
	}
	if o.command == "word" {
		word, err := pfrelay.NewWord()
		if err == nil {
			fmt.Println(word)
		}
		return err
	}
	fwds := o.forwards()
	stdio := o.endpoint == "-" // never with several tunnels

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if stdio {
		// A caller such as ssh hangs up as it leaves: let the connection
		// finish cleanly first (see hangupGrace).
		var cancel context.CancelFunc
		ctx, cancel = onHangup(ctx, hangupGrace)
		defer cancel()
	}

	tlsConfig, err := trust(ctx, o.server, o.ca, o.insecure, !stdio)
	if err != nil {
		return err
	}
	// One client per tunnel. Each logs under its tunnel's label, so the
	// lines of several tunnels can be told apart, and one tunnel's lines
	// read the same whether it runs alone or with others.
	clients := make([]*pfrelay.Client, len(fwds))
	for i, f := range fwds {
		client, err := prog.NewClient(o.server, f.word, tlsConfig)
		if err != nil {
			return err
		}
		// Over QUIC this closes the connection to the hub on the way out,
		// after what was sent last (an err, an unregister) has had its
		// moment to arrive (§13.5); otherwise the hub holds a dead
		// connection until its idle timeout, against its limit per address
		// (§13.8).
		defer client.Close()
		client.Name, client.ClientToken, client.Agent = f.name, f.clientToken, prog.Name+" "+version
		if o.command == "serve" || o.command == "server-version" {
			client.ServeToken = o.serveToken
		}
		prefix := "[" + client.Label() + "] " // letters, digits and a dash: nothing a format would read
		client.Logf = func(format string, args ...any) { log.Printf(prefix+format, args...) }
		clients[i] = client
	}
	client := clients[0]

	if o.command == "server-version" {
		info, err := client.Probe(ctx)
		if err != nil {
			return err
		}
		mine := pfrelay.ProtoRange(prog.ProtoMin, prog.ProtoMax)
		if prog.ProtoMin >= 3 {
			// Over QUIC: the server's range is its WebSocket one, and
			// protocol 3 is negotiated over QUIC (docs/PROTOCOL.md §13.11).
			fmt.Printf("server:  pf-simple %s, tunnel protocol %s over WebSocket\n", info.Version, pfrelay.ProtoRange(info.ProtoMin, info.ProtoMax))
			fmt.Printf("client:  %s %s, tunnel protocol %s over QUIC\n", prog.Name, version, mine)
			fmt.Printf("token:   %s\n", info.Token)
			return nil
		}
		fmt.Printf("server:  pf-simple %s, tunnel protocol %s\n", info.Version, pfrelay.ProtoRange(info.ProtoMin, info.ProtoMax))
		fmt.Printf("client:  %s %s, tunnel protocol %s\n", prog.Name, version, mine)
		if proto := min(info.ProtoMax, prog.ProtoMax); proto >= info.ProtoMin && proto >= prog.ProtoMin {
			fmt.Printf("in use:  tunnel protocol %d\n", proto)
		} else {
			fmt.Printf("in use:  none: the two share no tunnel protocol\n")
		}
		fmt.Printf("token:   %s\n", info.Token)
		return nil
	}
	// In an error that ends a run of several tunnels, say whose it is.
	whose := func(i int, err error) error {
		if err != nil && len(fwds) > 1 {
			return fmt.Errorf("tunnel %s: %w", clients[i].Label(), err)
		}
		return err
	}
	if o.command == "serve" {
		for _, f := range fwds {
			if !f.generated {
				continue
			}
			listen := "<listen>"
			if stdio {
				listen = "stdio"
			}
			if f.clientToken != "" {
				listen += " --client-token <the client token>"
			}
			log.Printf("word: %s   (connect with: %s connect %s %s %s)", f.word, prog.Name, o.server, f.word, listen)
		}
		if o.serveToken == "" {
			log.Printf("no serve token: registering anonymously, which the server must allow")
		}
		if stdio {
			// Stdin can be read once: one connection, and its end is ours.
			err := client.ServeOne(ctx, pfrelay.Stdio{In: os.Stdin, Out: os.Stdout})
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		// A tunnel the server refuses outright is a mistake, and it stops
		// the others with it rather than leave a run that is half of what
		// was asked for.
		return together(ctx, len(fwds), func(ctx context.Context, i int) error {
			err := clients[i].Serve(ctx, fwds[i].endpoint)
			if err != nil && o.serveToken == "" && err.Error() == "access denied" {
				err = errors.New("access denied: this server does not allow serving without a serve token; give --serve-token, set $PF_SERVE_TOKEN, or put serve_token in the config file")
			}
			return whose(i, err)
		})
	}
	if stdio {
		// One connection for one caller, such as ssh: fail at once. Stderr
		// is the caller's terminal, so say nothing unless it goes wrong.
		client.Logf = func(string, ...any) {}
		if err := client.Check(ctx); err != nil {
			return err
		}
		err := client.ConnectOne(ctx, pfrelay.Stdio{In: os.Stdin, Out: os.Stdout})
		if ctx.Err() != nil { // stopped by the caller: not a failure
			return nil
		}
		return err
	}
	// Listen whether or not the tunnels are up yet, and keep listening when
	// they go away: each connection is carried if it can be at that moment.
	lns := make([]net.Listener, len(fwds))
	closeAll := func() {
		for _, ln := range lns {
			if ln != nil {
				_ = ln.Close()
			}
		}
	}
	for i, f := range fwds {
		if lns[i], err = net.Listen("tcp", f.endpoint); err != nil {
			closeAll()
			return whose(i, err)
		}
	}
	// A server too old for what was asked is a mistake to report now, not
	// something to wait out.
	if err := together(ctx, len(fwds), func(ctx context.Context, i int) error {
		var tooOld *pfrelay.ProtoError
		if err := clients[i].Check(ctx); errors.As(err, &tooOld) {
			return whose(i, err)
		}
		return nil
	}); err != nil {
		closeAll()
		return err
	}
	for i, c := range clients {
		c.Logf("listening on %s", lns[i].Addr())
		go c.Watch(ctx)
	}
	return together(ctx, len(fwds), func(ctx context.Context, i int) error {
		return whose(i, clients[i].Connect(ctx, lns[i]))
	})
}

// together runs fn for 0 to n-1 at once and waits for all of them. The
// first to fail stops the others, through their context, and its error is
// the result.
func together(ctx context.Context, n int, fn func(ctx context.Context, i int) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, n)
	for i := range n {
		go func() { errs <- fn(ctx, i) }()
	}
	var first error
	for range n {
		if err := <-errs; err != nil && first == nil {
			first = err
			cancel()
		}
	}
	return first
}

// trust decides how the server's certificate is checked: normally, not at
// all (-k), or pinned to one the user accepted by fingerprint.
func trust(ctx context.Context, server, ca string, insecure, mayAsk bool) (*tls.Config, error) {
	if insecure {
		return &tls.Config{InsecureSkipVerify: true}, nil
	}
	if ca != "" {
		// Only this CA: the certificate must chain to it and name the
		// host in the server URL.
		pem, err := os.ReadFile(ca)
		if err != nil {
			return nil, fmt.Errorf("--ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("--ca: %s holds no PEM certificate", ca)
		}
		return &tls.Config{RootCAs: pool}, nil
	}
	cert, verifyErr, err := pfrelay.ProbeCert(ctx, server)
	if err != nil {
		return nil, fmt.Errorf("cannot reach %s: %w", server, err)
	}
	if verifyErr == nil {
		return nil, nil
	}
	info, _ := os.Stdin.Stat()
	if !mayAsk || info == nil || info.Mode()&os.ModeCharDevice == 0 {
		return nil, fmt.Errorf("the server's certificate is not trusted (%v); give its CA with --ca, or use -k to skip the check", verifyErr)
	}
	fmt.Fprintf(os.Stderr, "The server's certificate is not trusted: %v\n  subject:     %s\n  issuer:      %s\n  valid until: %s\n  SHA-256:     %s\nDo you trust this certificate for this run? [y/N] ",
		verifyErr, cert.Subject, cert.Issuer, cert.NotAfter.Format("2006-01-02"), pfrelay.Fingerprint(cert))
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return pfrelay.PinnedTLS(cert), nil
	}
	return nil, errors.New("certificate not trusted")
}

// isStdio reports whether an endpoint names stdin/stdout.
func isStdio(s string) bool { return s == "-" || strings.EqualFold(s, "stdio") }

func isPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == s
}

func hostPort(s, what string) (string, error) {
	if isPort(s) {
		return net.JoinHostPort("127.0.0.1", s), nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil || !isPort(port) || (host == "" && what == "target") {
		return "", fmt.Errorf("invalid %s %q: use host:port, or a port alone for 127.0.0.1", what, s)
	}
	return net.JoinHostPort(host, port), nil
}
