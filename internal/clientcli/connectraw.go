package clientcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/wushilin/pf-simple/internal/httptunnel"
	"github.com/wushilin/pf-simple/internal/tunnel"
	"github.com/wushilin/pf-simple/pfrelay"
)

const connectRawUsage = `pf-client connect-raw: a local port that leads to a TCP target, as the
pf-simple server reaches it. No "pf-client serve" is needed.

  pf-client connect-raw -c <link> -t <token> -h <host:port> -b <bind:port>

Each connection to bind:port becomes a connection of its own from the server
to host:port:

  pf-client connect-raw -c https://relay.example.com/pf/tunnel -t <token> \
      -h vpn.example.com:1194 -b 127.0.0.1:1194

  -c, --connect <link>    the server's tunnel link, from the HTTPS tunnel tab
                          of its console; https only, and ends in /tunnel
  -t, --token <token>     your token, from the server's admin; it decides which
                          targets you may reach. Defaults to $PF_TUNNEL_TOKEN,
                          which keeps it out of the process list
  -h, --host <host:port>  the target
  -b, --bind <bind:port>  where to listen; a port alone is on 127.0.0.1 only.
                          "stdio" or "-" carries one connection over
                          stdin/stdout instead, for ssh's ProxyCommand
      --address <ip>      have the server connect to this address instead of
                          looking the host up; the token must allow it
      --ca <file>         trust the server's certificate if this CA issued it
  -k, --insecure          do not verify the server's certificate
      --help              print this

Nothing is resumed: a connection whose link breaks is reset, and the program
using it connects again.
`

// "pf-client connect-raw": a local port whose connections the server makes
// to a fixed target, each through a PUT request of its own
// (docs/HTTPS-TUNNEL.md). There is no serving side and no word, so none of
// pfrelay's tunnels are involved. Its flags are its own: -c, -t and -h mean
// something else to the other commands.
//
// Nothing is resumed. A connection whose link breaks is reset, and the
// program using it connects again.

// tunnelHalfClosed is how long a connection may stay idle after one side
// has finished; the server has the same rule.
const tunnelHalfClosed = 30 * time.Second

type rawOptions struct {
	link, token, bind string // bind is "-" for stdio
	target            httptunnel.Target
	ca                string
	insecure          bool
}

// parseConnectRaw checks the arguments. It returns nil options for --help.
func parseConnectRaw(args []string, envToken string) (*rawOptions, error) {
	o := &rawOptions{}
	var host, address string
	values := map[string]*string{
		"-c": &o.link, "--connect": &o.link, "-t": &o.token, "--token": &o.token, "-h": &host, "--host": &host,
		"-b": &o.bind, "--bind": &o.bind, "--address": &address, "--ca": &o.ca,
	}
	if len(args) == 1 && (args[0] == "-h" || args[0] == "help") {
		return nil, nil
	}
	for i := 0; i < len(args); i++ {
		name, value, inline := args[i], "", false
		if strings.HasPrefix(name, "--") {
			name, value, inline = strings.Cut(name, "=")
		}
		switch name {
		case "--help":
			return nil, nil
		case "-k", "--insecure":
			o.insecure = true
			continue
		}
		dst := values[name]
		if dst == nil {
			return nil, fmt.Errorf("unknown argument %q; run 'pf-client connect-raw --help' for usage", args[i])
		}
		if !inline {
			if i++; i >= len(args) {
				return nil, fmt.Errorf("%s needs a value", name)
			}
			value = args[i]
		}
		if *dst != "" {
			return nil, fmt.Errorf("%s is given twice", name)
		}
		*dst = value
	}
	for _, need := range []struct{ value, what string }{{o.link, "-c <link>"}, {host, "-h <host:port>"}, {o.bind, "-b <bind:port>"}} {
		if need.value == "" {
			return nil, fmt.Errorf("connect-raw needs %s; run 'pf-client connect-raw --help' for usage", need.what)
		}
	}
	if o.token == "" {
		o.token = envToken
	}
	if o.token == "" {
		return nil, errors.New("connect-raw needs a token from the server's admin: give -t, or set $PF_TUNNEL_TOKEN")
	}
	if err := pfrelay.CheckSecret("token", o.token); err != nil {
		return nil, err
	}
	if o.ca != "" && o.insecure {
		return nil, errors.New("--ca and -k contradict each other: trust the CA, or skip the check")
	}
	// The link is an ordinary server URL whose path goes on to the endpoint.
	link, err := tunnel.NormalizeBase(o.link)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(link, httptunnel.Path) {
		return nil, fmt.Errorf("%s is not a tunnel link: it ends in %s, like https://relay.example.com/pf%s; the server's console shows it in the HTTPS tunnel tab", o.link, httptunnel.Path, httptunnel.Path)
	}
	o.link = link
	name, port, err := net.SplitHostPort(host)
	if err != nil {
		return nil, fmt.Errorf("invalid target %q: use host:port, as the server reaches it", host)
	}
	if o.target, err = httptunnel.ParseTarget(name, port, address); err != nil {
		return nil, fmt.Errorf("invalid target: %w", err)
	}
	if isStdio(o.bind) {
		o.bind = "-"
	} else if o.bind, err = hostPort(o.bind, "bind address"); err != nil {
		return nil, err
	}
	return o, nil
}

func connectRaw(args []string, out io.Writer) error {
	if prog.Transport != "websocket" {
		return errors.New("connect-raw goes over https, not QUIC, so pf-client-quic does not have it; use pf-client instead: pf-client connect-raw -c <link> -t <token> -h <host:port> -b <bind:port>")
	}
	o, err := parseConnectRaw(args, os.Getenv("PF_TUNNEL_TOKEN"))
	if err != nil {
		return err
	}
	if o == nil {
		fmt.Fprint(out, connectRawUsage)
		return nil
	}
	stdio := o.bind == "-"
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if stdio {
		var cancel context.CancelFunc
		ctx, cancel = onHangup(ctx, hangupGrace)
		defer cancel()
	}
	tlsConfig, err := trust(ctx, o.link, o.ca, o.insecure, !stdio)
	if err != nil {
		return err
	}
	open := func(ctx context.Context) (net.Conn, error) {
		return httptunnel.Dial(ctx, o.link, o.token, o.target, tlsConfig)
	}
	if stdio {
		conn, err := open(ctx)
		if err != nil {
			return err
		}
		_, _, err = join(ctx, pfrelay.Stdio{In: os.Stdin, Out: os.Stdout}, conn)
		if ctx.Err() != nil { // stopped by the caller: not a failure
			return nil
		}
		return err
	}
	ln, err := net.Listen("tcp", o.bind)
	if err != nil {
		return err
	}
	log.Printf("listening on %s; connections go to %s through %s", ln.Addr(), o.target, o.link)
	return serveTunnel(ctx, ln, o.target.String(), open)
}

// serveTunnel opens one tunnel for every connection to ln until ctx ends.
func serveTunnel(ctx context.Context, ln net.Listener, target string, open func(context.Context) (net.Conn, error)) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	defer ln.Close()
	for id := 1; ; id++ {
		local, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Out of file descriptors, say: that passes.
			log.Printf("accept: %v; trying again in 1s", err)
			select {
			case <-time.After(time.Second):
			case <-ctx.Done():
				return nil
			}
			continue
		}
		go func() {
			start := time.Now()
			conn, err := open(ctx)
			if err != nil {
				log.Printf("connection %d to %s failed: %v", id, target, err)
				reset(local)
				return
			}
			log.Printf("connection %d opened: %s -> %s", id, local.RemoteAddr(), target)
			up, down, err := join(ctx, local, conn)
			why := "finished"
			if err != nil {
				why = err.Error()
			}
			log.Printf("connection %d closed after %s: %d bytes up, %d down; %s", id, time.Since(start).Round(time.Second), up, down, why)
		}()
	}
}

// reset closes c so that its peer sees a broken connection, not a finished
// one.
func reset(c io.Closer) {
	switch x := c.(type) {
	case *net.TCPConn:
		_ = x.SetLinger(0)
	case *httptunnel.Conn:
		x.Fail("")
	}
	_ = c.Close()
}

// join copies both ways between the local side and the tunnel until both
// have finished, and closes them. A side that finishes is half-closed on the
// other; one that breaks resets it.
func join(ctx context.Context, local io.ReadWriteCloser, conn net.Conn) (up, down int64, err error) {
	var sent, got, last atomic.Int64
	last.Store(time.Now().UnixNano())
	done := make(chan error, 2)
	run := func(dst io.Writer, src io.Reader, n *atomic.Int64, what string) {
		buf := make([]byte, 64<<10)
		for {
			r, err := src.Read(buf)
			if r > 0 {
				w, werr := dst.Write(buf[:r])
				n.Add(int64(w))
				last.Store(time.Now().UnixNano())
				if werr != nil {
					done <- fmt.Errorf("%s: %w", what, werr)
					return
				}
			}
			if errors.Is(err, io.EOF) {
				if cw, ok := dst.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				done <- nil
				return
			}
			if err != nil {
				done <- fmt.Errorf("%s: %w", what, err)
				return
			}
		}
	}
	go run(conn, local, &sent, "local to server")
	go run(local, conn, &got, "server to local")

	var idle <-chan time.Time
	for finished := 0; finished < 2 && err == nil; {
		select {
		case err = <-done:
			finished++
			if idle == nil {
				t := time.NewTicker(time.Second)
				defer t.Stop()
				idle = t.C
			}
		case <-idle:
			if time.Since(time.Unix(0, last.Load())) > tunnelHalfClosed {
				err = fmt.Errorf("one side finished and the other was idle for %s", tunnelHalfClosed)
			}
		case <-ctx.Done():
			err = ctx.Err()
		}
	}
	if err != nil {
		reset(local)
		reset(conn)
	} else {
		_ = local.Close()
		_ = conn.Close()
	}
	return sent.Load(), got.Load(), err
}
