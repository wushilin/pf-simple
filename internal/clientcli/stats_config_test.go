package clientcli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStatsIntervalSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.toml")
	parseFile := func(command, body string) (*options, error) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return parse([]string{command, "-c", path}, "", "", io.Discard)
	}
	flat := "server = \"https://relay.example.com/\"\nword = \"k3f9-x2mq-7hpa\"\nlisten = \"2222\"\n"
	for _, c := range []struct {
		command, body string
		want          time.Duration
	}{
		{"connect", flat, time.Minute},
		{"connect", flat + "stats_interval = \"30s\"\n", 30 * time.Second},
		{"run", "stats_interval = \"0\"\n" + exchangeConfig + connectConfig, 0},
	} {
		if o, err := parseFile(c.command, c.body); err != nil || o.statsEvery != c.want {
			t.Errorf("%s = %+v, %v; want %v", c.body, o, err, c.want)
		}
	}
	if _, err := parseFile("connect", flat+"stats_interval = \"soon\"\n"); err == nil || !strings.Contains(err.Error(), "stats_interval") {
		t.Errorf("a bad interval: %v", err)
	}
	o, err := parse([]string{"connect", "https://relay.example.com/", "k3f9-x2mq-7hpa", "2222", "--stats-interval=5m"}, "", "", io.Discard)
	if err != nil || o.statsEvery != 5*time.Minute {
		t.Errorf("the flag: %+v, %v", o, err)
	}
}
