package main

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wushilin/pf-simple/internal/httptunnel"
)

// changes records that something the console shows has changed. The
// console's emitter checks it on a fixed tick and sends nothing while it is
// clear. Writers only pay for an atomic load, and a store on the first change.
var changes changeSignal

type changeSignal struct{ dirty atomic.Bool }

func (c *changeSignal) notify() {
	if !c.dirty.Load() {
		c.dirty.Store(true)
	}
}

// take reports whether anything changed since the last call and clears it.
func (c *changeSignal) take() bool { return c.dirty.Swap(false) }

// flow counts one direction of a pipe. read is what the source socket gave
// us; written is what reached the destination socket.
type flow struct {
	read       atomic.Uint64
	written    atomic.Uint64
	done       atomic.Bool // the source reached EOF or the copy failed
	throttling atomic.Bool // intentional rate-limit waits are not idle time
	activity   func()
	// Speed limits for this direction: the listener's shared total and this
	// pipe's own cap. Either may be nil; both are enforced.
	total   *limiter
	perConn *limiter
	cancel  chan struct{} // closed when the pipe ends; wakes a limited wait
	linger  bool          // a splice copy may hold short reads for more
}

// chunk is the most bytes one read or splice may move in this direction.
func (f *flow) chunk() int {
	n := copyChunkSize
	for _, l := range []*limiter{f.total, f.perConn} {
		if l != nil {
			n = min(n, limitedChunk(l.rate))
		}
	}
	return n
}

// throttle waits until n more bytes fit both limits.
func (f *flow) throttle(n int64) bool {
	if f.total == nil && f.perConn == nil {
		return waitAll(n, f.cancel)
	}
	f.throttling.Store(true)
	defer func() {
		if f.activity != nil {
			f.activity() // start a fresh idle period when the wait ends
		}
		f.throttling.Store(false)
	}()
	return waitAll(n, f.cancel, f.total, f.perConn)
}

func (f *flow) gotRead(n int64) {
	if n > 0 {
		f.read.Add(uint64(n))
	}
}

func (f *flow) wrote(n int64) {
	if n <= 0 {
		return
	}
	f.written.Add(uint64(n))
	if f.activity != nil {
		f.activity()
	}
	changes.notify()
}

// finish marks the source side of this direction as closed.
func (f *flow) finish() {
	f.done.Store(true)
	changes.notify()
}

// pipe is one forwarded connection: the client leg and the upstream leg.
type pipe struct {
	id          uint64
	listener    *listenerStats
	started     time.Time
	client      net.Conn
	upstream    net.Conn
	up          flow // client -> upstream
	down        flow // upstream -> client
	interrupted atomic.Bool
	resetReason atomic.Pointer[string] // why it was interrupted, for the flow log
	// failReason is why the serving side refused the connection after it
	// had taken it on a reused leg (protocol 2): the flow log shows it as
	// failed, as a refusal on a fresh leg is.
	failReason atomic.Pointer[string]
	ended      chan struct{} // closed by end(); shared by both flows' cancel
	endOnce    sync.Once
}

// end wakes any copy goroutine waiting on a rate limit.
func (p *pipe) end() { p.endOnce.Do(func() { close(p.ended) }) }

// interrupt resets both legs: SO_LINGER 0 makes Close send RST instead of
// FIN, and closing the sockets wakes both copy goroutines. Linger is set on
// both sockets before either is closed, and the copy goroutines skip their
// CloseWrite once interrupted, so neither peer sees a FIN before the RST.
func (p *pipe) interrupt(reason string) {
	if !p.interrupted.CompareAndSwap(false, true) {
		return
	}
	p.resetReason.Store(&reason)
	changes.notify()
	p.end()
	legs := []net.Conn{p.client, p.upstream}
	for _, conn := range legs {
		switch x := conn.(type) {
		case *net.TCPConn:
			_ = x.SetLinger(0)
		case *httptunnel.Conn:
			x.Fail(reason)
		}
	}
	// Both legs at once: a tunnel leg whose peer is not reading can take a
	// few seconds to close.
	var wg sync.WaitGroup
	for _, conn := range legs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = conn.Close()
		}()
	}
	wg.Wait()
}

func (l *listenerStats) labelFor(addr string) string {
	if l.name == "" {
		return addr
	}
	return l.name + " [" + addr + "]"
}

// limitsNote describes configured limits for the startup log.
func (l *listenerStats) limitsNote() string {
	var parts []string
	if l.totalRate > 0 {
		parts = append(parts, "total "+fmtByteRate(l.totalRate))
	}
	if l.perConnRate > 0 {
		parts = append(parts, fmtByteRate(l.perConnRate)+" per connection")
	}
	if l.maxConns > 0 {
		parts = append(parts, fmt.Sprintf("max %d connections", l.maxConns))
	}
	if l.lowLatency {
		parts = append(parts, "low latency")
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

// admit reserves a connection slot, or reports false when max_connections
// is reached. Every admitted connection must call release.
func (l *listenerStats) admit() bool {
	n := l.active.Add(1)
	if l.maxConns > 0 && n > l.maxConns {
		l.active.Add(-1)
		return false
	}
	return true
}

func (l *listenerStats) release() { l.active.Add(-1) }

// listenerStats holds the counters of one --forward mapping.
type listenerStats struct {
	// id is set by the manager before the listener first starts and only
	// changes while it is stopped; connections read it without a lock.
	id     int
	spec   listenerSpec // as configured; written back to the state file
	name   string       // optional label from the config file
	listen string
	target string       // host:port, or a relay target's label
	relay  *relayDialer // nil for a host:port target
	// clientAddr is where the client is, when the socket's own address is a
	// reverse proxy's (the HTTPS tunnel); empty otherwise.
	clientAddr string
	accepted   atomic.Uint64
	failed     atomic.Uint64 // upstream dial failures
	rejected   atomic.Uint64 // refused because max_connections was reached
	// active counts connections from accept until close, including those
	// still dialing upstream; it enforces maxConns.
	active   atomic.Int64
	maxConns int64 // 0 = unlimited
	// conns counts handleConnection goroutines so a stop can wait for them;
	// closing refuses new pipes while a stop is in progress.
	conns   sync.WaitGroup
	closing atomic.Bool
	// totalUp and totalDown are shared by all pipes of this forward, one per
	// direction; perConnRate (bytes/s) gives each pipe its own limiter per
	// direction. Zero values mean unlimited.
	totalUp     *limiter
	totalDown   *limiter
	totalRate   float64
	perConnRate float64
	// lowLatency turns lingering off for this listener's pipes.
	lowLatency bool
	// Bytes delivered by pipes that already closed; live pipes are added at
	// snapshot time.
	closedUp   atomic.Uint64
	closedDown atomic.Uint64
}

// clientOf is a client's address, for the console.
func (l *listenerStats) clientOf(client net.Conn) string {
	if l.clientAddr != "" {
		return l.clientAddr
	}
	return client.RemoteAddr().String()
}

func newListenerStats(id int, listen, target string) *listenerStats {
	return &listenerStats{id: id, listen: listen, target: target}
}

// pipeRegistry tracks every live pipe. The mutex is only held to add, remove
// or list pipes; byte counters are atomics updated without it.
type pipeRegistry struct {
	mu    sync.Mutex
	pipes map[uint64]*pipe
}

var pipes = &pipeRegistry{pipes: make(map[uint64]*pipe)}

// add registers a pipe under its connection's id; started is when the
// client was accepted.
func (r *pipeRegistry) add(id uint64, started time.Time, l *listenerStats, client, upstream net.Conn) *pipe {
	p := &pipe{id: id, listener: l, started: started, client: client, upstream: upstream, ended: make(chan struct{})}
	p.up.total, p.up.perConn, p.up.cancel = l.totalUp, newLimiter(l.perConnRate), p.ended
	p.down.total, p.down.perConn, p.down.cancel = l.totalDown, newLimiter(l.perConnRate), p.ended
	p.up.linger, p.down.linger = !l.lowLatency, !l.lowLatency
	r.mu.Lock()
	if l.closing.Load() {
		r.mu.Unlock()
		return nil
	}
	r.pipes[p.id] = p
	r.mu.Unlock()
	changes.notify()
	return p
}

func (r *pipeRegistry) remove(p *pipe) {
	r.mu.Lock()
	delete(r.pipes, p.id)
	// Fold totals in under the lock so a concurrent snapshot never counts a
	// pipe twice or misses it.
	p.listener.closedUp.Add(p.up.written.Load())
	p.listener.closedDown.Add(p.down.written.Load())
	r.mu.Unlock()
	changes.notify()
}

// interruptListener resets every open pipe of one listener and refuses new
// ones. closing is set under the registry lock, so a connection that was
// still dialing cannot register after the sweep and slip through.
func (r *pipeRegistry) interruptListener(l *listenerStats, reason string) {
	r.mu.Lock()
	l.closing.Store(true)
	var victims []*pipe
	for _, p := range r.pipes {
		if p.listener == l {
			victims = append(victims, p)
		}
	}
	r.mu.Unlock()
	// All at once: closing a leg whose peer is not reading can take a few
	// seconds, which one after another would add up.
	var wg sync.WaitGroup
	for _, p := range victims {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.interrupt(reason)
		}()
	}
	wg.Wait()
}

func (r *pipeRegistry) get(id uint64) *pipe {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pipes[id]
}

// list returns the live pipes oldest first, at most max of them (the newest);
// truncated says some were left out. max <= 0 means all.
func (r *pipeRegistry) list(max int) (live []*pipe, truncated bool) {
	r.mu.Lock()
	live = make([]*pipe, 0, len(r.pipes))
	for _, p := range r.pipes {
		live = append(live, p)
	}
	r.mu.Unlock()
	sort.Slice(live, func(i, j int) bool { return live[i].id < live[j].id })
	if max > 0 && len(live) > max {
		return live[len(live)-max:], true
	}
	return live, false
}

// Snapshot types are the console's JSON API.

type pipeSnapshot struct {
	ID             uint64 `json:"id"`
	ListenerID     int    `json:"listenerId"`
	Started        int64  `json:"started"` // unix milliseconds
	ClientRemote   string `json:"clientRemote"`
	ClientLocal    string `json:"clientLocal"`
	UpstreamLocal  string `json:"upstreamLocal"`
	UpstreamRemote string `json:"upstreamRemote"`
	ClientToPF     uint64 `json:"clientToPf"`
	PFToUpstream   uint64 `json:"pfToUpstream"`
	UpstreamToPF   uint64 `json:"upstreamToPf"`
	PFToClient     uint64 `json:"pfToClient"`
	UpDone         bool   `json:"upDone"`
	DownDone       bool   `json:"downDone"`
	Interrupted    bool   `json:"interrupted"`
}

// maxSnapshotPipes bounds each listener's pipe list in a console push, so a
// listener with thousands of connections cannot flood the browser. PipeCount
// still reports the true number.
const maxSnapshotPipes = 500

type listenerSnapshot struct {
	ID        int          `json:"id"`
	Source    string       `json:"source"` // "config" or "console"
	Running   bool         `json:"running"`
	Error     string       `json:"error,omitempty"`
	Spec      listenerSpec `json:"spec"` // as configured, for the edit form
	Name      string       `json:"name"`
	Rejected  uint64       `json:"rejected"`
	MaxConns  int64        `json:"maxConns"` // 0 = unlimited
	PipeCount int          `json:"pipeCount"`
	Listen    string       `json:"listen"`
	Target    string       `json:"target"`
	Accepted  uint64       `json:"accepted"`
	Failed    uint64       `json:"failed"`
	BytesUp   uint64       `json:"bytesUp"` // delivered upstream, closed + live
	BytesDown uint64       `json:"bytesDown"`
	// Speed limits in bytes per second, per direction; 0 = unlimited.
	TotalSpeed   float64        `json:"totalSpeed"`
	PerConnSpeed float64        `json:"perConnSpeed"`
	LowLatency   bool           `json:"lowLatency"`
	Pipes        []pipeSnapshot `json:"pipes"`
}

func (r *pipeRegistry) snapshot(listeners []*listenerStats) []listenerSnapshot {
	out := make([]listenerSnapshot, len(listeners))
	byID := make(map[*listenerStats]*listenerSnapshot, len(listeners))
	for i, l := range listeners {
		out[i] = listenerSnapshot{
			Spec: l.spec.redacted(),
			ID:   l.id, Name: l.name, Listen: l.listen, Target: l.target,
			Rejected: l.rejected.Load(), MaxConns: l.maxConns,
			Accepted: l.accepted.Load(), Failed: l.failed.Load(),
			TotalSpeed: l.totalRate, PerConnSpeed: l.perConnRate, LowLatency: l.lowLatency,
			Pipes: []pipeSnapshot{},
		}
		byID[l] = &out[i]
	}

	r.mu.Lock()
	live := make([]*pipe, 0, len(r.pipes))
	for _, p := range r.pipes {
		live = append(live, p)
	}
	for i, l := range listeners {
		out[i].BytesUp = l.closedUp.Load()
		out[i].BytesDown = l.closedDown.Load()
	}
	for _, p := range live {
		if ls := byID[p.listener]; ls != nil {
			ls.BytesUp += p.up.written.Load()
			ls.BytesDown += p.down.written.Load()
		}
	}
	r.mu.Unlock()

	sort.Slice(live, func(i, j int) bool { return live[i].id < live[j].id })
	for _, p := range live {
		ls := byID[p.listener]
		if ls == nil {
			continue
		}
		ls.Pipes = append(ls.Pipes, p.snapshot())
	}
	for i := range out {
		out[i].PipeCount = len(out[i].Pipes)
		if n := len(out[i].Pipes); n > maxSnapshotPipes {
			out[i].Pipes = out[i].Pipes[n-maxSnapshotPipes:] // keep the newest
		}
	}
	return out
}

func (p *pipe) snapshot() pipeSnapshot {
	return pipeSnapshot{
		ID:             p.id,
		ListenerID:     p.listener.id,
		Started:        p.started.UnixMilli(),
		ClientRemote:   p.listener.clientOf(p.client),
		ClientLocal:    p.client.LocalAddr().String(),
		UpstreamLocal:  p.upstream.LocalAddr().String(),
		UpstreamRemote: p.upstream.RemoteAddr().String(),
		ClientToPF:     p.up.read.Load(),
		PFToUpstream:   p.up.written.Load(),
		UpstreamToPF:   p.down.read.Load(),
		PFToClient:     p.down.written.Load(),
		UpDone:         p.up.done.Load(),
		DownDone:       p.down.done.Load(),
		Interrupted:    p.interrupted.Load(),
	}
}
