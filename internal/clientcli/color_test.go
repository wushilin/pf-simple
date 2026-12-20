package clientcli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestColorLine(t *testing.T) {
	codes := regexp.MustCompile("\x1b\\[[0-9;]*m")
	for line, want := range map[string][]string{
		"15:04:05 [office k3f9-x2mq-7hpa] RECONNECTED to https://h/pf after 7s offline\n": {
			colorDim + "15:04:05", colorCyan + "[office k3f9-x2mq-7hpa]", colorGreen + "RECONNECTED"},
		"15:04:05 [k3f9-x2mq-7hpa] still DISCONNECTED after 3s: cannot register with h\n": {
			colorRed + "DISCONNECTED", colorYellow + "cannot register"},
		"15:04:05 [k3f9-x2mq-7hpa] stats: up 1.2 MiB (20 B/s); 1 active, 2 total, 0 failed; tunnel UP for 4s\n": {
			colorBold + "1.2 MiB", colorBold + "20 B/s", colorGreen + "UP"},
		"15:04:05 [k3f9-x2mq-7hpa] connection 61578a5b opened: 127.0.0.1:1 -> tunnel\n": {colorPurple + "connection 61578a5b"},
		"no time, no tunnel\n": nil,
	} {
		got := colorLine(line)
		if plain := codes.ReplaceAllString(got, ""); plain != line {
			t.Errorf("colors changed the text: %q became %q", line, plain)
		}
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%q has no %q", got, w)
			}
		}
	}
}

func TestWantsColorOnlyOnATerminal(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if wantsColor(f, func(string) string { return "" }) {
		t.Error("a file wants no colors")
	}
}
