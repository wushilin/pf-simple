package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// udpPrefix in front of a listen address makes the listener forward UDP. It
// stays part of the address everywhere (config, console, logs), so the same
// port can be forwarded for TCP and UDP side by side.
const udpPrefix = "udp:"

// tcpPrefix says what a listen address without a prefix means anyway. It is
// taken everywhere and written to the config file, but is not part of the
// address elsewhere: the API and the logs give TCP addresses without it.
const tcpPrefix = "tcp:"

// udpIdleTimeout ends a UDP session that carried nothing either way. UDP has
// no end of its own, so this is how sessions normally end.
const udpIdleTimeout = 60 * time.Second

// udpQueue is how many datagrams of one client may wait for the target or a
// speed limit. What comes on top is dropped, as a full router queue would.
const udpQueue = 128

const maxDatagram = 64 << 10

var datagrams = sync.Pool{New: func() any { b := make([]byte, maxDatagram); return &b }}

// cutUDP splits the udp: or tcp: prefix off a listen address. Without one the
// address is a TCP one.
func cutUDP(listen string) (addr string, udp bool) {
	listen = strings.TrimSpace(listen)
	if len(listen) >= len(udpPrefix) && strings.EqualFold(listen[:len(udpPrefix)], udpPrefix) {
		return listen[len(udpPrefix):], true
	}
	if len(listen) >= len(tcpPrefix) && strings.EqualFold(listen[:len(tcpPrefix)], tcpPrefix) {
		return listen[len(tcpPrefix):], false
	}
	return listen, false
}

func (l *listenerStats) isUDP() bool { return strings.HasPrefix(l.listen, udpPrefix) }

// udpClient is the client leg of a session: the listener's socket, which all
// its clients share, and one client's address.
type udpClient struct {
	*net.UDPConn
	addr netip.AddrPort
}

func (c udpClient) RemoteAddr() net.Addr {
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(c.addr.Addr().Unmap(), c.addr.Port()))
}
func (c udpClient) Write(b []byte) (int, error) { return c.WriteToUDPAddrPort(b, c.addr) }
func (c udpClient) Close() error                { return nil } // the socket is the listener's

// udpSession is what one client address sends and gets back, through a
// socket of its own to the target.
type udpSession struct {
	client udpClient
	queue  chan []byte
	last   atomic.Int64 // when a datagram last moved, in unix nanoseconds
}

func (s *udpSession) touch() { s.last.Store(time.Now().UnixNano()) }

// serveUDP forwards datagrams until pc closes or ctx ends.
func serveUDP(ctx context.Context, pc *net.UDPConn, l *listenerStats, idle time.Duration) {
	var mu sync.Mutex
	sessions := make(map[netip.AddrPort]*udpSession)
	buf := make([]byte, maxDatagram)
	for {
		n, from, err := pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("read on %s: %v", l.listen, err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		mu.Lock()
		s := sessions[from]
		if s == nil {
			s = &udpSession{client: udpClient{pc, from}, queue: make(chan []byte, udpQueue)}
			sessions[from] = s
			l.accepted.Add(1)
			l.conns.Add(1)
			go func() {
				defer l.conns.Done()
				s.run(ctx, l, idle, func() {
					mu.Lock()
					delete(sessions, from)
					mu.Unlock()
				})
			}()
		}
		s.touch()
		select {
		case s.queue <- append([]byte(nil), buf[:n]...):
		default: // full: drop it
		}
		mu.Unlock()
	}
}

// run connects to the target and copies both ways until the session is idle
// or stopped. forget takes the session out of the listener's table, so the
// client's next datagram starts a new one.
func (s *udpSession) run(ctx context.Context, l *listenerStats, idle time.Duration, forget func()) {
	defer forget()
	id, start := connIDs.Add(1), time.Now()
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "udp", l.target) // may look up a name
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			flows.refused(id, l, start, s.client, flowRefused, "listener stopped")
			return
		}
		l.failed.Add(1)
		changes.notify()
		log.Printf("connect to udp %s: %v", l.target, err)
		flows.refused(id, l, start, s.client, flowFailed, err.Error())
		return
	}
	upstream := conn.(*net.UDPConn)
	defer upstream.Close()
	p := pipes.add(id, start, l, s.client, upstream)
	if p == nil {
		flows.refused(id, l, start, s.client, flowRefused, "listener stopped")
		return
	}
	p.up.activity, p.down.activity = s.touch, s.touch
	flows.opened(p)

	var copies sync.WaitGroup
	copies.Go(func() { s.copyUp(p, upstream) })
	copies.Go(func() { s.copyDown(p, upstream) })

	s.wait(ctx, p, idle)
	forget()
	p.end()
	_ = upstream.Close() // wakes copyDown
	copies.Wait()
	pipes.remove(p)
	flows.ended(p, !p.interrupted.Load())
}

// wait returns when the session is over: idle, or interrupted.
func (s *udpSession) wait(ctx context.Context, p *pipe, idle time.Duration) {
	timer := time.NewTimer(idle)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			p.interrupt("listener stopped")
			return
		case <-p.ended:
			return
		case <-timer.C:
			left := idle - time.Since(time.Unix(0, s.last.Load()))
			if p.up.throttling.Load() || p.down.throttling.Load() {
				left = idle // waiting for a speed limit is not idle
			}
			if left <= 0 {
				return
			}
			timer.Reset(left)
		}
	}
}

// Errors of single datagrams do not end a session: an ICMP "port
// unreachable" while the target restarts, or a datagram too large for the
// way. The datagram is lost, as UDP allows, and the next one is tried.

func (s *udpSession) copyUp(p *pipe, upstream *net.UDPConn) {
	for {
		select {
		case <-p.ended:
			return
		case b := <-s.queue:
			p.up.gotRead(int64(len(b)))
			if !p.up.throttle(int64(len(b))) {
				return
			}
			if n, err := upstream.Write(b); err == nil {
				p.up.wrote(int64(n))
			}
		}
	}
}

func (s *udpSession) copyDown(p *pipe, upstream *net.UDPConn) {
	for {
		buf, n, err := readDatagram(upstream)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-p.ended:
				return
			case <-time.After(5 * time.Millisecond): // never spin on an error that stays
			}
			continue
		}
		s.touch()
		p.down.gotRead(int64(n))
		ok := p.down.throttle(int64(n))
		if ok {
			if w, err := s.client.Write((*buf)[:n]); err == nil {
				p.down.wrote(int64(w))
			}
		}
		datagrams.Put(buf)
		if !ok {
			return
		}
	}
}
