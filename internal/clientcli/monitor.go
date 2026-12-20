package clientcli

import (
	"fmt"
	"sync"
	"time"

	"github.com/wushilin/pf-simple/internal/tunnel"
	"github.com/wushilin/pf-simple/pfrelay"
)

// defaultStatsEvery is how often the log sums up a tunnel's traffic.
const defaultStatsEvery = time.Minute

// parseStatsEvery reads --stats-interval: a duration of at least a second,
// or 0 for no summaries.
func parseStatsEvery(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 || (d > 0 && d < time.Second) {
		return 0, fmt.Errorf("invalid interval %q: use a duration of at least 1s, such as 30s or 5m, or 0 for never", s)
	}
	return d, nil
}

// monitor follows one tunnel: whether it is up, and what it carries, which
// it sums up in the log now and then.
type monitor struct {
	client  *pfrelay.Client
	serving bool // or connecting
	every   time.Duration

	mu     sync.Mutex
	up     bool
	everUp bool
	since  time.Time // when up last changed

	last   pfrelay.Stats // at the last summary
	lastAt time.Time
}

// newMonitor follows client, which must not be in use yet.
func newMonitor(client *pfrelay.Client, serving bool, every time.Duration) *monitor {
	now := time.Now()
	m := &monitor{client: client, serving: serving, every: every, since: now, lastAt: now}
	client.Events.OnServing = m.set
	client.Events.OnTunnel = func(up bool, _ error) { m.set(up) }
	return m
}

func (m *monitor) set(up bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if up != m.up {
		m.up, m.since = up, time.Now()
	}
	m.everUp = m.everUp || up
}

// wasUp reports whether the tunnel has ever been up.
func (m *monitor) wasUp() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.everUp
}

// during runs fn, logging a summary every so often, and one at the end for
// what the last one did not cover.
func (m *monitor) during(fn func() error) error {
	if m.every <= 0 {
		return fn()
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		t := time.NewTicker(m.every)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-t.C:
				if line := m.summary(now); line != "" {
					m.client.Logf("%s", line)
				}
			}
		}
	}()
	err := fn()
	close(stop)
	<-stopped
	if st := m.client.Stats(); st.Opened > 0 {
		toTarget, toApp := m.directions(st)
		m.client.Logf("stopped; in all: up %s, down %s; connections: %d total, %d failed",
			tunnel.FormatBytes(toTarget), tunnel.FormatBytes(toApp), st.Opened, st.Failed)
	}
	return err
}

// directions names what st counts from the two ends of the whole tunnel, as
// the connection lines do.
func (m *monitor) directions(st pfrelay.Stats) (toTarget, toApp int64) {
	if m.serving {
		return st.Received, st.Sent
	}
	return st.Sent, st.Received
}

// summary is the line for now, or nothing for an idle tunnel that is up and
// carried nothing since the line before.
func (m *monitor) summary(now time.Time) string {
	st := m.client.Stats()
	before, seconds := m.last, now.Sub(m.lastAt).Seconds()
	m.last, m.lastAt = st, now
	m.mu.Lock()
	up, since := m.up, m.since
	m.mu.Unlock()
	if up && st.Active == 0 && st == before {
		return ""
	}
	toTarget, toApp := m.directions(st)
	wasToTarget, wasToApp := m.directions(before)
	speed := func(now, was int64) string {
		if seconds <= 0 {
			return "0 B/s"
		}
		return tunnel.FormatBytes(int64(float64(now-was)/seconds)) + "/s"
	}
	state := "DOWN"
	if up {
		state = "UP"
	}
	return fmt.Sprintf("stats: up %s (%s), down %s (%s); connections: %d active, %d total, %d failed; tunnel %s for %s",
		tunnel.FormatBytes(toTarget), speed(toTarget, wasToTarget), tunnel.FormatBytes(toApp), speed(toApp, wasToApp),
		st.Active, st.Opened, st.Failed, state, tunnel.FormatAge(now.Sub(since).Round(time.Second)))
}
