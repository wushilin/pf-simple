package clientcli

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/wushilin/pf-simple/pfrelay"
)

func TestStatsInterval(t *testing.T) {
	for in, want := range map[string]time.Duration{"0": 0, "1s": time.Second, "5m": 5 * time.Minute} {
		if got, err := parseStatsEvery(in); err != nil || got != want {
			t.Errorf("%q = %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "60", "-1s", "10ms", "often"} {
		if _, err := parseStatsEvery(in); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}

func TestSummary(t *testing.T) {
	client, err := pfrelay.NewClient("https://hub.example/", "k3f9-x2mq-7hpa", nil)
	if err != nil {
		t.Fatal(err)
	}
	m := newMonitor(client, false, time.Minute)
	start := m.lastAt
	line := m.summary(start.Add(time.Minute))
	if !strings.Contains(line, "tunnel DOWN for 1m0s") {
		t.Errorf("a tunnel that never came up: %q", line)
	}
	client.Events.OnTunnel(true, nil)
	if !m.wasUp() {
		t.Error("it was up")
	}
	if line = m.summary(start.Add(2 * time.Minute)); line != "" {
		t.Errorf("an idle tunnel that is up says %q", line)
	}
	// 60 MiB less than now, 30 seconds ago, sent by the connecting side.
	m.last = pfrelay.Stats{Sent: -60 << 20}
	if line = m.summary(start.Add(150 * time.Second)); !strings.Contains(line, "up 0 B (2.0 MiB/s), down 0 B (0 B/s)") || !strings.Contains(line, "tunnel UP") {
		t.Errorf("connecting side: %q", line)
	}
	// To the serving side, the same bytes are received ones.
	m.serving, m.last = true, pfrelay.Stats{Received: -60 << 20}
	if line = m.summary(start.Add(180 * time.Second)); !strings.Contains(line, "up 0 B (2.0 MiB/s), down 0 B (0 B/s)") {
		t.Errorf("serving side: %q", line)
	}
	client.Events.OnTunnel(false, fmt.Errorf("gone"))
	if line = m.summary(time.Now().Add(5 * time.Second)); !strings.Contains(line, "tunnel DOWN for 5s") {
		t.Errorf("after an outage began: %q", line)
	}
}
