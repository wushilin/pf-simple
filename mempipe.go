package main

import (
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// memPipe is an in-memory connection pair with half-close, for a listener
// that connects through this process's own relay hub: one end goes to the
// hub as a connecting side's leg, the other to the listener, each as a
// framed tunnel stream (the encoding of protocol 3, which needs a FIN and
// nothing else of its transport).
//
// Neither end can be left half open by the other going away: Close ends
// both directions, so the far end reads the end of the stream and its
// writes fail at once; CloseWrite ends one, as a FIN. Deadlines work as on
// any net.Conn, and writes block while memPipeBuffer bytes wait unread.

const memPipeBuffer = 256 << 10

// memDir is one direction: what one end wrote and the other has not read.
type memDir struct {
	mu      sync.Mutex
	buf     []byte
	eof     bool          // the writer half-closed or closed
	gone    bool          // the reader closed: writes fail
	changed chan struct{} // closed and replaced on every change
}

func newMemDir() *memDir { return &memDir{changed: make(chan struct{})} }

// signal wakes whoever waits on d. Called with d.mu held.
func (d *memDir) signal() {
	close(d.changed)
	d.changed = make(chan struct{})
}

type memAddr string

func (a memAddr) Network() string { return "pipe" }
func (a memAddr) String() string  { return string(a) }

type memConn struct {
	rd, wr        *memDir
	local, remote net.Addr
	rdl, wdl      *memDeadline
	closeOnce     sync.Once
}

// newMemPipe returns the two ends; a's local address is aName.
func newMemPipe(aName, bName string) (*memConn, *memConn) {
	ab, ba := newMemDir(), newMemDir()
	a := &memConn{rd: ba, wr: ab, local: memAddr(aName), remote: memAddr(bName), rdl: newMemDeadline(), wdl: newMemDeadline()}
	b := &memConn{rd: ab, wr: ba, local: memAddr(bName), remote: memAddr(aName), rdl: newMemDeadline(), wdl: newMemDeadline()}
	return a, b
}

func (c *memConn) Read(p []byte) (int, error) {
	d := c.rd
	for {
		d.mu.Lock()
		switch {
		case d.gone:
			d.mu.Unlock()
			return 0, net.ErrClosed
		case len(d.buf) > 0:
			n := copy(p, d.buf)
			d.buf = d.buf[n:]
			if len(d.buf) == 0 {
				d.buf = nil // let the backing array go
			}
			d.signal()
			d.mu.Unlock()
			return n, nil
		case d.eof:
			d.mu.Unlock()
			return 0, io.EOF
		case len(p) == 0:
			d.mu.Unlock()
			return 0, nil
		}
		wait := d.changed
		d.mu.Unlock()
		expired := c.rdl.wait()
		select {
		case <-wait:
		case <-expired:
			if c.rdl.passed() {
				return 0, os.ErrDeadlineExceeded
			}
		}
	}
}

func (c *memConn) Write(p []byte) (int, error) {
	d, written := c.wr, 0
	for {
		d.mu.Lock()
		switch {
		case d.gone:
			d.mu.Unlock()
			return written, io.ErrClosedPipe
		case d.eof:
			d.mu.Unlock()
			return written, net.ErrClosed
		case len(p) == 0:
			d.mu.Unlock()
			return written, nil
		}
		if room := memPipeBuffer - len(d.buf); room > 0 {
			n := min(room, len(p))
			d.buf = append(d.buf, p[:n]...)
			p, written = p[n:], written+n
			d.signal()
			d.mu.Unlock()
			continue
		}
		wait := d.changed
		d.mu.Unlock()
		expired := c.wdl.wait()
		select {
		case <-wait:
		case <-expired:
			if c.wdl.passed() {
				return written, os.ErrDeadlineExceeded
			}
		}
	}
}

// CloseWrite is a FIN: the far end reads io.EOF after what was written.
func (c *memConn) CloseWrite() error {
	d := c.wr
	d.mu.Lock()
	if !d.eof {
		d.eof = true
		d.signal()
	}
	d.mu.Unlock()
	return nil
}

// Close ends both directions: a FIN for the far end's reads, and its writes
// fail from now on, as nobody will read them.
func (c *memConn) Close() error {
	c.closeOnce.Do(func() {
		_ = c.CloseWrite()
		d := c.rd
		d.mu.Lock()
		d.gone, d.buf = true, nil
		d.signal()
		d.mu.Unlock()
	})
	return nil
}

func (c *memConn) LocalAddr() net.Addr  { return c.local }
func (c *memConn) RemoteAddr() net.Addr { return c.remote }

func (c *memConn) SetDeadline(t time.Time) error {
	c.rdl.set(t)
	c.wdl.set(t)
	return nil
}
func (c *memConn) SetReadDeadline(t time.Time) error  { c.rdl.set(t); return nil }
func (c *memConn) SetWriteDeadline(t time.Time) error { c.wdl.set(t); return nil }

// memDeadline is a deadline that wakes waiters when it passes or moves.
type memDeadline struct {
	mu    sync.Mutex
	at    time.Time
	timer *time.Timer
	ch    chan struct{} // closed when the deadline passes or is moved
}

func newMemDeadline() *memDeadline { return &memDeadline{ch: make(chan struct{})} }

func (d *memDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	close(d.ch) // wake waiters so they look again
	d.ch = make(chan struct{})
	d.at = t
	if t.IsZero() {
		return
	}
	if dur := time.Until(t); dur > 0 {
		ch := d.ch
		d.timer = time.AfterFunc(dur, func() {
			d.mu.Lock()
			if d.ch == ch {
				close(ch)
				d.ch = make(chan struct{})
			}
			d.mu.Unlock()
		})
	}
}

// wait returns a channel closed when the deadline passes or moves; one
// already passed is closed.
func (d *memDeadline) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.at.IsZero() && !time.Now().Before(d.at) {
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	return d.ch
}

func (d *memDeadline) passed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.at.IsZero() && !time.Now().Before(d.at)
}
