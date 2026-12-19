package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/wushilin/pf-simple/internal/quictun"
)

// A real QUIC connection through a UDP listener: the handshake with the
// target's own certificate, then streams that carry data both ways at once.
// QUIC sends full-size datagrams in bursts and probes for larger ones, and
// its checks would catch one that came back cut short or from another address.
func TestUDPCarriesQUIC(t *testing.T) {
	const size = 10240 << 10 // each way
	for _, tc := range []struct{ name, speed string }{
		{"unlimited", ""},
		{"total speed limit", "20MB/s"}, // datagrams are dropped, and QUIC recovers
	} {
		t.Run(tc.name, func(t *testing.T) {
			certPEM, keyPEM, err := quictun.NewCertificate("127.0.0.1")
			if err != nil {
				t.Fatal(err)
			}
			cert, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				t.Fatal(err)
			}
			const alpn = "udp-forward-test"
			server, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{alpn}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			go func() { // echo every stream
				conn, err := server.Accept(ctx)
				if err != nil {
					return
				}
				for {
					s, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func() { _, _ = io.Copy(s, s); _ = s.Close() }()
				}
			}()

			addr, l := startUDPForwarder(t, server.Addr().String(), time.Minute, func(s *listenerSpec) { s.TotalSpeed = tc.speed })
			block, _ := pem.Decode(certPEM)
			conn, err := quic.DialAddr(ctx, addr, &tls.Config{
				InsecureSkipVerify: true, // pinned below instead
				VerifyConnection: func(cs tls.ConnectionState) error {
					if sha256.Sum256(cs.PeerCertificates[0].Raw) != sha256.Sum256(block.Bytes) {
						t.Error("not the target's certificate")
					}
					return nil
				},
				NextProtos: []string{alpn},
			}, nil)
			if err != nil {
				t.Fatalf("handshake through the forwarder: %v", err)
			}
			defer conn.CloseWithError(0, "")
			if got := conn.RemoteAddr().(*net.UDPAddr).String(); got != addr {
				t.Fatalf("connected to %s, not to the forwarder %s", got, addr)
			}

			const streams = 4
			start := time.Now()
			var wg sync.WaitGroup
			for range streams {
				wg.Go(func() {
					data := make([]byte, size/streams)
					_, _ = rand.Read(data)
					s, err := conn.OpenStreamSync(ctx)
					if err != nil {
						t.Error(err)
						return
					}
					go func() { _, _ = s.Write(data); _ = s.Close() }()
					back := sha256.New()
					n, err := io.Copy(back, s)
					if err != nil || n != int64(len(data)) || [32]byte(back.Sum(nil)) != sha256.Sum256(data) {
						t.Errorf("%d of %d bytes came back, or not the same ones: %v", n, len(data), err)
					}
				})
			}
			wg.Wait()
			took := time.Since(start)

			s := pipes.snapshot([]*listenerStats{l})[0]
			if s.PipeCount != 1 || s.BytesUp < uint64(size) || s.BytesDown < uint64(size) {
				t.Errorf("%d sessions, %d bytes up and %d down; want 1 and at least %d each way", s.PipeCount, s.BytesUp, s.BytesDown, size)
			}
			t.Logf("%d bytes each way in %v", size, took)
			if tc.speed != "" && took < 400*time.Millisecond { // 10 MiB at 20 MB/s is half a second
				t.Errorf("took %v: the speed limit did not hold", took)
			}
		})
	}
}
