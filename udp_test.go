package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// udpEcho answers every datagram with itself, and returns its address.
func udpEcho(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, maxDatagram)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

func startUDPForwarder(t *testing.T, target string, idle time.Duration, configure func(*listenerSpec)) (string, *listenerStats) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	spec := listenerSpec{Listen: "udp:" + pc.LocalAddr().String(), Target: target}
	if configure != nil {
		configure(&spec)
	}
	fw, _, err := buildForwarding(spec)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); serveUDP(ctx, pc.(*net.UDPConn), fw.stats, idle) }()
	t.Cleanup(func() { cancel(); pc.Close(); <-done; fw.stats.conns.Wait() })
	return pc.LocalAddr().String(), fw.stats
}

func dialUDP(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func exchange(t *testing.T, c net.Conn, msg []byte) {
	t.Helper()
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, maxDatagram)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], msg) {
		t.Fatalf("got %d bytes back, want the %d sent", n, len(msg))
	}
}

func waitUDP(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out: " + what)
		}
	}
}

func openPipes(l *listenerStats) int { return pipes.snapshot([]*listenerStats{l})[0].PipeCount }

func TestUDPForward(t *testing.T) {
	addr, l := startUDPForwarder(t, udpEcho(t), time.Minute, nil)
	a, b := dialUDP(t, addr), dialUDP(t, addr)
	// Datagrams keep their size, from empty to the largest there is.
	for _, size := range []int{1, 0, 1400, 9000, 65507} {
		exchange(t, a, bytes.Repeat([]byte{'a'}, size))
		exchange(t, b, bytes.Repeat([]byte{'b'}, size))
	}
	if got := l.accepted.Load(); got != 2 {
		t.Errorf("%d sessions, want one per client", got)
	}
	waitUDP(t, "byte counts", func() bool {
		s := pipes.snapshot([]*listenerStats{l})[0]
		return s.BytesUp == 2*(1+1400+9000+65507) && s.BytesDown == s.BytesUp
	})
}

func TestUDPIdleSessionEnds(t *testing.T) {
	addr, l := startUDPForwarder(t, udpEcho(t), 200*time.Millisecond, nil)
	c := dialUDP(t, addr)
	for range 8 { // traffic keeps it open past the timeout
		exchange(t, c, []byte("x"))
		time.Sleep(50 * time.Millisecond)
	}
	if got := l.accepted.Load(); got != 1 {
		t.Fatalf("%d sessions while busy, want 1", got)
	}
	waitUDP(t, "the idle session to end", func() bool { return openPipes(l) == 0 })
	exchange(t, c, []byte("again"))
	if got := l.accepted.Load(); got != 2 {
		t.Errorf("%d sessions, want a second one", got)
	}
}

// A target that is down answers with ICMP errors; the session outlives them.
func TestUDPTargetComesBack(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := pc.LocalAddr().String()
	pc.Close()
	addr, l := startUDPForwarder(t, target, time.Minute, nil)
	c := dialUDP(t, addr)
	for range 5 {
		_, _ = c.Write([]byte("lost"))
		time.Sleep(10 * time.Millisecond)
	}
	if pc, err = net.ListenPacket("udp", target); err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	time.Sleep(20 * time.Millisecond)
	_, _ = c.Write([]byte("hello"))
	buf := make([]byte, 100)
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _, err := pc.ReadFrom(buf); err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("got %q, %v", buf[:n], err)
	}
	if l.accepted.Load() != 1 {
		t.Error("the session did not survive")
	}
}

// The total is shared by all clients, in each direction, and datagrams
// larger than the limiter's chunk arrive whole.
func TestUDPTotalSpeedIsShared(t *testing.T) {
	for _, dir := range []string{"up", "down"} {
		t.Run(dir, func(t *testing.T) {
			// up floods the forwarder; down has the target answer each
			// small datagram with a large one.
			const size, rate = 1400, 20000.0
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			go func() {
				buf := make([]byte, maxDatagram)
				for {
					n, from, err := pc.ReadFrom(buf)
					if err != nil {
						return
					}
					if dir == "up" && n != size {
						t.Errorf("a datagram of %d arrived, want %d", n, size)
					}
					if dir == "down" {
						for range 40 {
							_, _ = pc.WriteTo(buf[:size], from)
						}
					}
				}
			}()
			addr, l := startUDPForwarder(t, pc.LocalAddr().String(), time.Minute, func(s *listenerSpec) { s.TotalSpeed = "20KB/s" })
			start := time.Now()
			for range 2 {
				c := dialUDP(t, addr)
				if dir == "down" {
					_, _ = c.Write([]byte("go"))
					continue
				}
				for range 40 {
					_, _ = c.Write(make([]byte, size))
				}
			}
			time.Sleep(1500 * time.Millisecond)
			s := pipes.snapshot([]*listenerStats{l})[0]
			got := s.BytesUp
			if dir == "down" {
				got = s.BytesDown
			}
			want := rate * time.Since(start).Seconds()
			if float64(got) < want*0.6 || float64(got) > want*1.3 {
				t.Errorf("moved %d bytes, want about %.0f", got, want)
			}
		})
	}
}

func TestUDPSpecs(t *testing.T) {
	for listen, want := range map[string]string{"udp:53": "udp::53", " UDP:127.0.0.1:53 ": "udp:127.0.0.1:53", "udp:[::1]:53": "udp:[::1]:53"} {
		fw, spec, err := buildForwarding(listenerSpec{Listen: listen, Target: "10.0.0.6"})
		if err != nil || spec.Listen != want || fw.listen != want || fw.target != "10.0.0.6:53" {
			t.Errorf("%q: %q -> %q, %v", listen, spec.Listen, fw.target, err)
		}
	}
	for want, spec := range map[string]listenerSpec{
		"max_connections": {Listen: "udp:53", Target: "a", MaxConnections: 1},
		"low_latency":     {Listen: "udp:53", Target: "a", LowLatency: true},
		"relay":           {Listen: "udp:53", RelayWord: testWord},
		"port":            {Listen: "udp:0", Target: "a"},
	} {
		if _, _, err := buildForwarding(spec); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want an error about %s", spec, err, want)
		}
	}
	if fw, err := parseForward("udp:53@10.0.0.6"); err != nil || fw.listen != "udp::53" {
		t.Errorf("command line: %+v, %v", fw, err)
	}
}

// The console adds, stops, restarts and saves a UDP listener, next to a TCP
// one on the same port, within the policy's fences.
func TestUDPListenerFromConsole(t *testing.T) {
	port := freePort(t)
	path := writeConfig(t, fmt.Sprintf("[console]\nlisten = \"127.0.0.1:1\"\nallow_bind_ports = \"%d\"\n", port))
	base, mgr := startFromConfig(t, path)
	echo := udpEcho(t)
	for _, prefix := range []string{"", "udp:"} {
		body := fmt.Sprintf(`{"listen":"%s127.0.0.1:%d","target":%q}`, prefix, port, echo)
		if code, msg := apiPost(t, base+"/api/listeners", body); code >= 300 {
			t.Fatalf("add %s: %d %s", body, code, msg)
		}
	}
	if code, _ := apiPost(t, base+"/api/listeners", fmt.Sprintf(`{"listen":"udp:127.0.0.1:%d","target":%q}`, port+1, echo)); code < 400 {
		t.Error("a port outside allow_bind_ports was accepted")
	}
	if !strings.Contains(readFile(t, path), fmt.Sprintf(`listen = "udp:127.0.0.1:%d"`, port)) {
		t.Errorf("not saved:\n%s", readFile(t, path))
	}
	var id int
	for _, l := range mgr.snapshot() {
		if strings.HasPrefix(l.Listen, "udp:") {
			id = l.ID
		}
	}
	c := dialUDP(t, fmt.Sprintf("127.0.0.1:%d", port))
	exchange(t, c, []byte("one"))
	if code, msg := apiPost(t, fmt.Sprintf("%s/api/listeners/%d/probe", base, id), ""); code != 400 {
		t.Errorf("probe: %d %s", code, msg)
	}
	if err := mgr.stop(id); err != nil {
		t.Fatal(err)
	}
	if s := snapshotFor(mgr, id); s.Running || s.PipeCount != 0 {
		t.Errorf("after stop: running %v, %d sessions", s.Running, s.PipeCount)
	}
	if err := mgr.start(id); err != nil {
		t.Fatal(err)
	}
	exchange(t, dialUDP(t, fmt.Sprintf("127.0.0.1:%d", port)), []byte("two"))
}

// TestTCPPrefix: tcp: is taken wherever a listen address is, means the same as
// no prefix, and is what the config file gets on the next save.
func TestTCPPrefix(t *testing.T) {
	for _, listen := range []string{"127.0.0.1:81", "tcp:127.0.0.1:81", " TCP:127.0.0.1:81"} {
		for _, spec := range []listenerSpec{{Listen: listen, Target: "a"}, {Listen: listen, RelayWord: testWord}} {
			fw, out, err := buildForwarding(spec)
			if err != nil || fw.listen != "127.0.0.1:81" || out.Listen != fw.listen || fw.stats.isUDP() {
				t.Errorf("%+v: listen %q, spec %q, %v", spec, fw.listen, out.Listen, err)
			}
		}
	}
	if fw, err := parseForward("tcp:53@10.0.0.6"); err != nil || fw.listen != ":53" || fw.target != "10.0.0.6:53" {
		t.Errorf("command line: %+v, %v", fw, err)
	}

	path := writeConfig(t, "[console]\nlisten = \"127.0.0.1:1\"\n"+
		"[[forward]]\nlisten = \"127.0.0.1:81\"\ntarget = \"a:1\"\n"+
		"[[forward]]\nlisten = \"tcp:127.0.0.1:82\"\ntarget = \"a:1\"\n"+
		"[[forward]]\nlisten = \"udp:127.0.0.1:81\"\ntarget = \"a:1\"\n")
	s, err := loadConfig(path, "")
	if err != nil {
		t.Fatal(err)
	}
	m := &manager{configPath: path, consoleRaw: s.consoleRaw}
	for _, fw := range s.forwards {
		m.list = append(m.list, &managedListener{stats: fw.stats, source: sourceConfig, enabled: true})
	}
	for range 2 { // saving what was saved changes nothing
		if err := m.saveLocked(); err != nil {
			t.Fatal(err)
		}
		data := readFile(t, path)
		for _, want := range []string{`"tcp:127.0.0.1:81"`, `"tcp:127.0.0.1:82"`, `"udp:127.0.0.1:81"`} {
			if strings.Count(data, "listen = "+want) != 1 {
				t.Errorf("config lacks listen = %s:\n%s", want, data)
			}
		}
		if s, err = loadConfig(path, ""); err != nil || len(s.forwards) != 3 {
			t.Fatalf("reading it back: %v", err)
		}
	}
}
