package clientcli

import (
	"io"
	"os"
	"regexp"
	"strings"

	"golang.org/x/term"
)

// The colors of the log on a terminal.
const (
	colorOff    = "\x1b[0m"
	colorDim    = "\x1b[2m"
	colorBold   = "\x1b[1m"
	colorRed    = "\x1b[1;31m"
	colorGreen  = "\x1b[1;32m"
	colorYellow = "\x1b[33m"
	colorPurple = "\x1b[35m"
	colorCyan   = "\x1b[36m"
)

// wantsColor reports whether what is written to f is seen by someone, in
// colors: f is a terminal that has them, and $NO_COLOR (no-color.org) does
// not say otherwise.
func wantsColor(f *os.File, getenv func(string) string) bool {
	if getenv("NO_COLOR") != "" || getenv("TERM") == "dumb" {
		return false
	}
	return term.IsTerminal(int(f.Fd())) && enableColor(f)
}

// colorWriter colors each log line written through it. The log package
// writes one whole line at a time.
type colorWriter struct{ w io.Writer }

func (c colorWriter) Write(line []byte) (int, error) {
	if _, err := io.WriteString(c.w, colorLine(string(line))); err != nil {
		return 0, err
	}
	return len(line), nil
}

var (
	// The time, and the tunnel in brackets: "15:04:05 [office k3f9-x2mq-7hpa] ".
	logHead = regexp.MustCompile(`^(\d\d:\d\d:\d\d) (\[[^\]]*\] )?`)
	// What stands out in the message. The first group that matches colors it.
	logToken = regexp.MustCompile(`(\b(?:DISCONNECTED|DOWN|not connected yet)\b)` +
		`|(\b(?:RECONNECTED|CONNECTED|UP)\b)` +
		`|(\b(?:[1-9]\d* failed|failed:|refused|cannot (?:register|reach|bring))\b)` +
		`|(\bconnection [0-9a-f]{8}\b)` +
		`|(\b\d+(?:\.\d+)? (?:B|[KMGT]iB)(?:/s)?)`)
	tokenColors = []string{colorRed, colorGreen, colorYellow, colorPurple, colorBold}
)

func colorLine(line string) string {
	var b strings.Builder
	if m := logHead.FindStringSubmatch(line); m != nil {
		b.WriteString(colorDim + m[1] + colorOff + " ")
		if m[2] != "" {
			b.WriteString(colorCyan + strings.TrimSuffix(m[2], " ") + colorOff + " ")
		}
		line = line[len(m[0]):]
	}
	at := 0
	for _, m := range logToken.FindAllStringSubmatchIndex(line, -1) {
		for i, color := range tokenColors {
			if m[2+2*i] >= 0 {
				b.WriteString(line[at:m[0]] + color + line[m[0]:m[1]] + colorOff)
				at = m[1]
				break
			}
		}
	}
	b.WriteString(line[at:])
	return b.String()
}
