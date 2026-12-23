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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/wushilin/pf-simple/pfrelay"
)

const usage = `pf-client: reach a TCP port on another machine through a pf-simple server.

  pf-client serve   <server> [word] <target> --name <name>   offer a target
  pf-client connect <server> <word> <listen>                 reach it on a local port
  pf-client serve|connect -c <file>                          the same, from a config file
  pf-client run -c <file>                                    run all serves and connects
` + connectRawSummary + `  pf-client setup ssh-server|ssh-client                      guided setup for SSH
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
                         ca, insecure, stats_interval. A multi-tunnel file uses [[exchange]],
                         [[serve]] and [[connect]] tables. Use "run" for both
                         roles, or "serve" or "connect" for just that role.
                         Connect binds can be TCP or Unix sockets. Use CLI or
                         flat-file settings for stdio.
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
  --stats-interval <t>   how often to log a summary of the traffic, such as
                         30s or 5m; 1m by default, 0 for never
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

Every log line starts with the tunnel it is about: its word, as in
[k3f9-x2mq-7hpa], or [office k3f9-x2mq-7hpa] with an exchange. The word is
the tunnel's secret, so keep the log as private as the word. Each connection
is logged when it opens and closes, with its id, the same on both sides
and on the server, and with the tunnel's active and total counts:

  [k3f9-x2mq-7hpa] connection 61578a5b opened: tunnel -> 127.0.0.1:22; 1 active, 12 total

Every minute (--stats-interval) with traffic, connections or an outage sums
the tunnel up. "up" is what went to the target and "down" what came from it,
on both sides, with the speed since the summary before:

  [k3f9-x2mq-7hpa] stats: up 1.2 MiB (20.5 KiB/s), down 3.4 GiB (58.1 MiB/s); connections: 1 active, 12 total, 0 failed; tunnel UP for 3h2m10s

On a terminal the log is in colors; set $NO_COLOR to turn them off. In a file
or a pipe it is plain text.

Losing the server is logged as DISCONNECTED and its return as RECONNECTED by
"serve", and as the tunnel being DOWN, with what is wrong, and UP again by
"connect".
`

// connectRawSummary is connect-raw in the usage. It goes over https only, so
// pf-client-quic neither has it nor mentions it.
const connectRawSummary = `  pf-client connect-raw -c <link> -t <token> -h <host:port> -b <bind:port>
                                                             reach host:port from the server
                                                             itself; "connect-raw --help" for more
`

func helpText() string {
	if prog.Transport != "websocket" {
		return named(strings.Replace(usage, connectRawSummary, "", 1))
	}
	return usage
}

// Program is what one command is: its name, version, and how it makes its
// client.
type Program struct {
	Name      string // "pf-client" or "pf-client-quic"
	Transport string // "websocket" or "quic"
	Version   string
	NewClient func(base, word string, tlsConfig *tls.Config) (*pfrelay.Client, error)
	// ProtoMin and ProtoMax are the tunnel protocols its client speaks.
	ProtoMin, ProtoMax int
	// Other is the other transport, which setup falls back to (and whose
	// program it expects beside this one): pf-client-quic sets pf-client.
	Other *Program
}

// prog is the command running; pf-client's until Main says otherwise.
var prog = Program{Name: "pf-client", Transport: "websocket", NewClient: pfrelay.NewClient, ProtoMin: pfrelay.ProtoMin, ProtoMax: pfrelay.ProtoMax}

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
	if wantsColor(os.Stderr, os.Getenv) {
		log.SetOutput(colorWriter{os.Stderr})
	}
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
	command string
	server  string
	forward
	jobs       []job // set for a multi-tunnel config
	serveToken string
	ca         string
	insecure   bool
	statsEvery time.Duration // how often the log sums up the traffic; 0 is never
}

var errUsage = errors.New("usage: pf-client serve <server> [word] <target> --name <name>, pf-client connect <server> <word> <listen>, or either with -c <file>; run 'pf-client -h' for more")

// parse turns the arguments into checked options, reading the config file
// if one is named. It returns nil options when it already printed what was
// asked for (-h, --version).
func parse(args []string, envToken, envClientToken string, out io.Writer) (*options, error) {
	o := &options{serveToken: envToken, statsEvery: defaultStatsEvery}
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
		case "--stats-interval":
			flags = append(flags, name)
			var text string
			if err = value(&text); err == nil {
				o.statsEvery, err = parseStatsEvery(text)
			}
		case "-k", "--insecure":
			flags = append(flags, name)
			o.insecure = true
		case "-h", "--help", "help":
			fmt.Fprint(out, helpText())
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
	case o.command != "serve" && o.command != "connect" && o.command != "server-version" && o.command != "run":
		return nil, errUsage
	case configPath != "":
		// As with pf-simple -c, the file is the whole configuration.
		if len(pos) > 1 || len(flags) > 0 {
			return nil, fmt.Errorf("-c cannot be combined with other arguments (got %s); put everything in the config file", strings.Join(append(pos[1:], flags...), ", "))
		}
		if err := o.load(configPath); err != nil {
			return nil, err
		}
		if o.jobs != nil {
			return o, nil
		}
	case o.command == "run":
		return nil, errors.New("usage: pf-client run -c <file>")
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
	if err := o.forward.check(o.command, o.server); err != nil {
		return nil, err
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

func run(args []string) error {
	if len(args) > 0 && args[0] == "setup" {
		return Setup(prog, args[1:], os.Stdin, os.Stdout)
	}
	if len(args) > 0 && args[0] == "connect-raw" {
		return connectRaw(args[1:], os.Stdout)
	}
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
	stdio := o.endpoint == "-"
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if stdio {
		// A caller such as ssh hangs up as it leaves: let the connection
		// finish cleanly first (see hangupGrace).
		var cancel context.CancelFunc
		ctx, cancel = onHangup(ctx, hangupGrace)
		defer cancel()
	}

	if o.jobs != nil {
		return runJobs(ctx, o.jobs, o.statsEvery)
	}
	tlsConfig, err := trust(ctx, o.server, o.ca, o.insecure, !stdio)
	if err != nil {
		return err
	}
	serveToken := o.serveToken
	if o.command == "connect" {
		serveToken = ""
	}
	client, err := makeClient(o.server, o.forward, serveToken, "", tlsConfig)
	if err != nil {
		return err
	}
	defer client.Close()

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
	if o.command == "serve" {
		if o.generated {
			listen := "<listen>"
			if stdio {
				listen = "stdio"
			}
			if o.clientToken != "" {
				listen += " --client-token <the client token>"
			}
			log.Printf("word: %s   (connect with: %s connect %s %s %s)", o.word, prog.Name, o.server, o.word, listen)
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
		err := newMonitor(client, true, o.statsEvery).during(func() error { return client.Serve(ctx, o.endpoint) })
		if err != nil && o.serveToken == "" && err.Error() == "access denied" {
			return errors.New("access denied: this server does not allow serving without a serve token; give --serve-token, set $PF_SERVE_TOKEN, or put serve_token in the config file")
		}
		return err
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
	ln, err := net.Listen("tcp", o.endpoint)
	if err != nil {
		return err
	}
	defer ln.Close()
	if err := checkProtocol(ctx, client); err != nil {
		return err
	}
	client.Logf("listening on %s", ln.Addr())
	return newMonitor(client, false, o.statsEvery).during(func() error { return watchAndConnect(ctx, client, ln) })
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
	if insecure || ca != "" {
		return configuredTLS(ca, insecure)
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

func configuredTLS(ca string, insecure bool) (*tls.Config, error) {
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
	return nil, nil
}
