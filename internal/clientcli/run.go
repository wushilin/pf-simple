package clientcli

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/wushilin/pf-simple/pfrelay"
)

func makeClient(server string, f forward, serveToken, exchangeID string, tlsConfig *tls.Config) (*pfrelay.Client, error) {
	client, err := prog.NewClient(server, f.word, tlsConfig)
	if err != nil {
		return nil, err
	}
	client.Name, client.ClientToken, client.Agent = f.name, f.clientToken, prog.Name+" "+version
	client.ServeToken = serveToken
	// The whole word: the log is this user's own, and says which tunnel to
	// connect to. It is then in no message itself.
	label := f.word
	if exchangeID != "" {
		label = exchangeID + " " + label
	}
	prefix := "[" + label + "] "
	client.Logf = func(format string, args ...any) { log.Printf(prefix+format, args...) }
	return client, nil
}

func runJobs(ctx context.Context, jobs []job, every time.Duration) error {
	listeners := make([]net.Listener, len(jobs))
	for i, j := range jobs {
		if j.command != "connect" {
			continue
		}
		ln, err := j.listen(ctx)
		if err != nil {
			return fmt.Errorf("%s (%s): %w", j.table, j.exchange.ID, err)
		}
		// Closed when runJobs returns. Not on ctx: Connect closes it on its
		// own context, a child of ctx, and treats an accept error as a
		// failure unless that context is done. A close of ours on ctx could
		// win the race against that child's cancellation, and turn a clean
		// SIGTERM into exit status 1.
		defer ln.Close()
		listeners[i] = ln
	}

	tlsConfigs := make(map[*fileExchange]*tls.Config)
	clients := make([]*pfrelay.Client, len(jobs))
	for i, j := range jobs {
		e := j.exchange
		cfg, ok := tlsConfigs[e]
		if !ok {
			cfg = e.tlsConfig
			if cfg == nil {
				var err error
				cfg, err = trust(ctx, e.Endpoint, "", false, true)
				if err != nil {
					return fmt.Errorf("exchange %q (%s): %w", e.ID, j.table, err)
				}
			}
			tlsConfigs[e] = cfg
		}
		client, err := makeClient(e.Endpoint, j.forward, j.serveToken, e.ID, cfg)
		if err != nil {
			return fmt.Errorf("%s (%s): %w", j.table, e.ID, err)
		}
		defer client.Close()
		clients[i] = client
	}

	whose := func(i int, err error) error {
		if err == nil {
			return nil
		}
		return fmt.Errorf("%s [%s %s]: %w", jobs[i].table, jobs[i].exchange.ID, jobs[i].word, err)
	}
	if err := together(ctx, len(jobs), func(ctx context.Context, i int) error {
		if listeners[i] == nil {
			return nil
		}
		return whose(i, checkProtocol(ctx, clients[i]))
	}); err != nil {
		return err
	}

	for i, j := range jobs {
		if ln := listeners[i]; ln != nil {
			clients[i].Logf("connect listening on %s:%s", ln.Addr().Network(), ln.Addr())
		} else {
			clients[i].Logf("serve target %s", j.endpoint)
		}
	}
	return together(ctx, len(jobs), func(ctx context.Context, i int) error {
		m := newMonitor(clients[i], listeners[i] == nil, every)
		if ln := listeners[i]; ln != nil {
			return whose(i, m.during(func() error { return watchAndConnect(ctx, clients[i], ln) }))
		}
		return whose(i, m.during(func() error { return serveJob(ctx, clients[i], m, jobs[i].endpoint) }))
	})
}

func serveJob(ctx context.Context, client *pfrelay.Client, m *monitor, target string) error {
	for {
		err := client.Serve(ctx, target)
		if err == nil || !m.wasUp() {
			return err
		}
		// The SDK reports a protocol mismatch even after a successful
		// registration. Keep retrying this job if a relay has downgraded.
		const retryDelay = 30 * time.Second
		client.Logf("cannot register (%v); trying again in %s", err, retryDelay)
		select {
		case <-time.After(retryDelay):
		case <-ctx.Done():
			return nil
		}
	}
}

func checkProtocol(ctx context.Context, client *pfrelay.Client) error {
	var tooOld *pfrelay.ProtoError
	if err := client.Check(ctx); errors.As(err, &tooOld) {
		return err
	}
	return nil
}

func watchAndConnect(ctx context.Context, client *pfrelay.Client, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		client.Watch(ctx)
	}()
	err := client.Connect(ctx, ln)
	cancel()
	<-watched
	return err
}

func (j job) listen(ctx context.Context) (net.Listener, error) {
	if j.network == "tcp" {
		return net.Listen("tcp", j.endpoint)
	}
	path := j.endpoint
	if err := clearStaleSocket(ctx, path); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, j.mode); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

func clearStaleSocket(ctx context.Context, path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s exists and is not a Unix socket", path)
	}
	dialer := net.Dialer{Timeout: time.Second}
	conn, err := dialer.DialContext(ctx, "unix", path)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("Unix socket %s is in use", path)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("cannot check Unix socket %s: %w", path, err)
	}
	// A different listener may have taken over the path during the probe.
	current, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !os.SameFile(info, current) {
		return fmt.Errorf("Unix socket %s changed during startup", path)
	}
	return os.Remove(path)
}
