package main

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
	"sync"
	"syscall"
	"time"

	"github.com/wushilin/pf-simple/internal/httptunnel"
	"github.com/wushilin/pf-simple/internal/tunnel"
)

const halfCloseIdleTimeout = 30 * time.Second
const dialTimeout = 5 * time.Second

// copyChunkSize is the most data moved per read/splice call in either direction.
const copyChunkSize = 64 << 10

type forwarding struct {
	listen   string
	target   string
	stats    *listenerStats
	fromFile bool // from a config file rather than the command line
	disabled bool // saved as enabled = false
}

func parseForward(value string) (forwarding, error) {
	if strings.Count(value, "@") != 1 {
		return forwarding{}, fmt.Errorf("%q must have the form listen@target, like 8080@10.0.0.6 or 0.0.0.0:8080@10.0.0.6:80", value)
	}
	listen, target, _ := strings.Cut(value, "@")
	return newForwarding(listen, target)
}

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--version" || os.Args[1] == "-version") {
		fmt.Printf("pf-simple %s (tunnel protocol %s)\n", version, tunnel.ProtoRange(tunnel.ProtoMin, tunnel.ProtoMax))
		return
	}
	log.Printf("pf-simple %s", version)
	cfg, err := parseArgs(os.Args[1:], os.Stderr, os.Getenv("PF_PASSWORD"))
	if err != nil {
		exitForArgsError(err)
	}
	var policy *managePolicy
	if cfg.console != nil {
		policy = cfg.console.manage
	}
	mgr := newManager(cfg.forwards, policy, halfCloseIdleTimeout)
	mgr.configPath, mgr.consoleRaw, mgr.tunnelRaw = cfg.configPath, cfg.consoleRaw, cfg.tunnelRaw
	mgr.httpsRaw = cfg.httpsTunnel
	var console *consoleServer
	if cfg.console != nil {
		console = newConsoleServer(cfg.console.addr, cfg.console.password, mgr)
		if cfg.console.prefix != "" {
			console.prefix = cfg.console.prefix
		}
		// The hub is always there with a console, switched on or off: from
		// a config file, the console's Relay hub tab can change that.
		var tenants []tenantSpec
		if cfg.tunnel != nil {
			tenants = cfg.tunnel.tenants
		}
		console.tunnels = newTunnelHub(tenants, halfCloseIdleTimeout, mgr.allocID, relayStatePath(cfg.configPath))
		setLocalHub(console.tunnels)
		quicHub := newQUICHub(console.tunnels, cfg.configPath)
		// Before anything listens, so a bad certificate stops the start.
		console.tls = newTLSManager(cfg.console.addr, cfg.configPath)
		if err := console.tls.start(cfg.console.tlsMode, cfg.console.tlsDir, cfg.console.tlsNames); err != nil {
			log.Fatalf("%v", err)
		}
		// Like the hub, always there with a console, and off until the
		// config file or the console turns it on.
		if console.httpsTunnel, err = newHTTPSTunnel(cfg.httpsTunnel, halfCloseIdleTimeout, mgr.allocID, policy); err != nil {
			log.Fatalf("https tunnel: %v", err)
		}
		if cfg.configPath != "" {
			console.httpsTunnel.persist = mgr.saveHTTPSTunnel
			console.tls.persist = mgr.saveConsoleTLS
		}
		console.tunnels.enabled = cfg.tunnel != nil && cfg.tunnel.enabled
		console.tunnels.anonymous = cfg.tunnel != nil && cfg.tunnel.anonymous
		if cfg.tunnel != nil {
			console.tunnels.reuse = cfg.tunnel.reuse
			quicHub.set = cfg.tunnel.quic
		}
		if cfg.configPath != "" {
			console.tunnels.persist = mgr.saveTenants
			console.tunnels.persistSettings = mgr.saveTunnelSettings
			console.tunnels.persistReuse = mgr.saveTunnelReuse
			quicHub.persist = mgr.saveTunnelQUIC
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, mgr, console); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

func run(ctx context.Context, mgr *manager, console *consoleServer) error {
	if err := mgr.startAll(ctx); err != nil {
		return err
	}
	var wg sync.WaitGroup
	if console != nil {
		ln, err := net.Listen("tcp", console.addr)
		if err != nil {
			mgr.shutdown()
			return fmt.Errorf("console listen on %s: %w", console.addr, err)
		}
		scheme, tlsOn := "http", console.tls.config.Load() != nil
		if tlsOn {
			scheme = "https"
		}
		ln = console.tls.listen(ln)
		mode := "password required"
		if console.password == "" {
			mode = "no password"
		}
		if console.mgr.policy != nil {
			mode += ", listener management on"
		}
		if console.tunnels.enabled {
			mode += ", tunnels on"
		}
		if console.httpsTunnel != nil && console.httpsTunnel.enabled {
			mode += ", HTTPS tunnel on"
		}
		log.Printf("console on %s://%s%s/ (%s)", scheme, ln.Addr(), console.prefix, mode)
		if q := console.tunnels.quic; q != nil && q.set.Enabled {
			if err := q.start(); err != nil {
				log.Printf("relay: %v; the QUIC listener stays off until it is fixed in the console", err)
			}
		}
		if tlsOn {
			log.Printf("console TLS: %s", console.tls.describe())
		} else if console.tunnels.enabled {
			log.Printf("the relay hub answers only over https: put a TLS reverse proxy that sets X-Forwarded-Proto in front, or turn on the console's own TLS (in the Relay hub tab, with tls in [console], or --console-tls)")
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			console.serve(ctx, ln)
		}()
	}
	<-ctx.Done()
	mgr.shutdown()
	wg.Wait()
	return ctx.Err()
}

func acceptConnections(ctx context.Context, ln net.Listener, l *listenerStats, idleTimeout time.Duration) {
	var pause time.Duration // after a failed accept; reset by a good one
	for {
		client, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return // the listener was stopped
			}
			// Anything else, such as running out of file descriptors, may
			// pass: keep the listener, and try again after a pause that
			// grows, as net/http does.
			pause = min(max(2*pause, 5*time.Millisecond), time.Second)
			log.Printf("accept on %s: %v; trying again in %s", ln.Addr(), err, pause)
			select {
			case <-ctx.Done():
				return
			case <-time.After(pause):
			}
			continue
		}
		pause = 0
		id, start := connIDs.Add(1), time.Now()
		if !l.admit() {
			l.rejected.Add(1)
			changes.notify()
			flows.refused(id, l, start, client, flowRefused, fmt.Sprintf("max_connections (%d) reached", l.maxConns))
			reject(client)
			continue
		}
		l.conns.Add(1)
		go func() {
			defer l.conns.Done()
			handleConnection(ctx, id, start, client, l, idleTimeout)
		}()
	}
}

// reject refuses a connection over max_connections with an immediate RST.
func reject(c net.Conn) {
	switch x := c.(type) {
	case *net.TCPConn:
		_ = x.SetLinger(0)
	case *httptunnel.Conn:
		x.Fail("refused")
	}
	_ = c.Close()
}

// handleConnection forwards one client. ctx is the listener's: stopping the
// listener cancels a dial that is still in progress.
func handleConnection(ctx context.Context, id uint64, start time.Time, client net.Conn, l *listenerStats, idleTimeout time.Duration) {
	defer l.release()
	l.accepted.Add(1)
	changes.notify()
	var upstream net.Conn
	var err error
	if l.relay != nil {
		dialCtx, cancel := context.WithTimeout(ctx, relayDialTimeout)
		upstream, err = l.relay.dial(dialCtx, fmt.Sprintf("%s (listener #%d)", client.RemoteAddr(), l.id))
		cancel()
	} else {
		dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
		upstream, err = (&net.Dialer{}).DialContext(dialCtx, "tcp", l.target)
		cancel()
	}
	if err != nil {
		if ctx.Err() == nil {
			l.failed.Add(1)
			changes.notify()
			log.Printf("connect to %s: %v", l.target, err)
			flows.refused(id, l, start, client, flowFailed, err.Error())
		} else {
			flows.refused(id, l, start, client, flowRefused, "listener stopped")
		}
		reject(client)
		return
	}
	servePipe(id, start, client, upstream, l, idleTimeout, true)
}

// servePipe copies between two connected legs until both directions end, and
// closes them. Listeners hand it two TCP connections, or a TCP connection
// and a relay leg; the hub hands it two tunnel legs. It returns the flow
// log's record of how the pipe ended.
//
// With abortOnError (listeners), a read or write that fails in either
// direction ends the whole pipe at once, and each leg's peer is told that
// it broke: a reset on TCP, a reason on a relay leg. The hub's own pipes
// keep the protocol's way instead (PROTOCOL.md §8.3): a failure goes on as
// a half-close first, and its reason when the connection ends.
func servePipe(id uint64, start time.Time, client, upstream net.Conn, l *listenerStats, idleTimeout time.Duration, abortOnError bool) (end flowView) {
	defer client.Close()
	defer upstream.Close()
	p := pipes.add(id, start, l, client, upstream)
	if p == nil { // the listener is stopping
		flows.refused(id, l, start, client, flowRefused, "listener stopped")
		reject(client)
		reject(upstream)
		return flowView{Result: flowRefused, Reason: "listener stopped"}
	}
	idle := false
	// Runs before the deferred Closes, so the flow log sees the pipe's final
	// counts and both addresses.
	defer func() {
		pipes.remove(p)
		end = flows.ended(p, idle)
	}()
	defer p.end()
	flows.opened(p)

	// Each copy direction ends independently. CloseWrite propagates its EOF
	// without preventing the opposite direction from returning a final response.
	done := make(chan struct{}, 2)
	broken := make(chan string, 2)
	activity := make(chan struct{}, 1)
	signalActivity := func() {
		select {
		case activity <- struct{}{}:
		default:
		}
	}
	p.up.activity = signalActivity
	p.down.activity = signalActivity
	copyDirection := func(dst, src net.Conn, f *flow, what string) {
		err := copyStream(dst, src, f)
		f.finish()
		if p.interrupted.Load() {
			done <- struct{}{}
			return // the pipe is being reset; a FIN would race the RST
		}
		select {
		case <-p.ended:
			// The pipe is over and its legs are being closed, which is
			// what ended this copy: a half-close now would tell the peer
			// that the other side finished cleanly.
			done <- struct{}{}
			return
		default:
		}
		if err != nil && abortOnError {
			// Not the clean end of the stream: a half-close would tell the
			// peer this side finished. End the pipe instead.
			broken <- what + ": " + pipeErrText(err)
			done <- struct{}{}
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyDirection(upstream, client, &p.up, "client to target")
	go copyDirection(client, upstream, &p.down, "target to client")

	completed := 0
	var timer *time.Timer
	var timeout <-chan time.Time
	for completed < 2 {
		select {
		case reason := <-broken:
			// Mark it before the legs close, so the other copy, which the
			// close wakes, does not report its own failure or half-close.
			p.failReason.Store(&reason)
			p.end()
			abortLeg(client, reason)
			abortLeg(upstream, reason)
			if timer != nil {
				timer.Stop()
			}
			return end // the deferred Closes end the other direction
		case <-done:
			completed++
			if completed == 1 {
				timer = time.NewTimer(idleTimeout)
				timeout = timer.C
			}
		case <-activity:
			if timer != nil {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(idleTimeout)
			}
		case <-timeout:
			if p.up.throttling.Load() || p.down.throttling.Load() {
				timer.Reset(idleTimeout)
				continue
			}
			// Activity and the timer may become ready together. Honor a
			// completed throttle wait before treating the connection as idle.
			select {
			case <-activity:
				timer.Reset(idleTimeout)
				continue
			default:
			}
			idle = true
			return end // deferred Close interrupts the remaining blocked copy.
		}
	}
	if timer != nil {
		timer.Stop()
	}
	return end
}

// abortLeg makes the coming Close of a leg say that the connection broke:
// a TCP reset rather than a FIN, a reason on a relay leg.
func abortLeg(c net.Conn, reason string) {
	switch x := c.(type) {
	case *net.TCPConn:
		_ = x.SetLinger(0)
	case interface{ Fail(string) }:
		x.Fail("the connection broke on the far side (" + reason + ")")
	}
}

// pipeErrText is a copy's error as the flow log shows it.
func pipeErrText(err error) string {
	var remote *tunnel.RemoteError
	if errors.As(err, &remote) {
		return remote.Reason
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		return op.Op + ": " + op.Err.Error()
	}
	return err.Error()
}

// copyBuffered moves src to dst through a user-space buffer, counting bytes
// and reporting activity after every write that makes progress.
func copyBuffered(dst, src net.Conn, f *flow) error {
	buf := make([]byte, f.chunk())
	for {
		n, err := src.Read(buf)
		if n > 0 {
			f.gotRead(int64(n))
			if !f.throttle(int64(n)) {
				return context.Canceled
			}
			w, werr := dst.Write(buf[:n])
			f.wrote(int64(w))
			if werr != nil {
				return werr
			}
			if w != n {
				return io.ErrShortWrite
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
