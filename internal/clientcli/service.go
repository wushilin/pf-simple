package clientcli

// service.go installs the service of "setup ssh-server" (systemd or
// launchd), and edits ~/.ssh/config for "setup ssh-client".

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// serviceSpec is one service: a tunnel served by Program, as User.
type serviceSpec struct {
	Slug    string // pf-client-<slug>
	Title   string // the tunnel's name
	User    string
	Program string // pf-client or pf-client-quic
	Binary  string // the file to install as Program
}

var errNoServiceManager = errors.New("setup ssh-server installs a systemd service on Linux or a launchd one on macOS; elsewhere, run \"pf-client serve -c <file>\" under your own service manager (see the README)")

// platform is where and how a service is installed. root is "/" but in
// tests.
type platform struct {
	os   string // linux or darwin
	root string
}

func servicePlatform(goos, root string) (*platform, error) {
	switch goos {
	case "linux":
		if _, err := os.Stat(filepath.Join(root, "run/systemd/system")); err != nil {
			return nil, errors.New("this Linux does not run systemd: " + errNoServiceManager.Error())
		}
	case "darwin":
	default:
		return nil, errNoServiceManager
	}
	return &platform{os: goos, root: root}, nil
}

func (p *platform) path(rel string) string { return filepath.Join(p.root, rel) }

func (p *platform) binPath(s serviceSpec) string { return "/opt/pf-client/bin/" + s.Program }

func (p *platform) configPath(s serviceSpec) string {
	if p.os == "darwin" {
		return "/opt/pf-client/etc/" + s.Slug + ".toml"
	}
	return "/etc/pf-client/" + s.Slug + ".toml"
}

func (p *platform) label(s serviceSpec) string { return "pf-client." + s.Slug }

func (p *platform) unitName(s serviceSpec) string {
	if p == nil {
		return "pf-client-" + s.Slug
	}
	if p.os == "darwin" {
		return p.label(s)
	}
	return "pf-client-" + s.Slug + ".service"
}

func (p *platform) unitPath(s serviceSpec) string {
	if p.os == "darwin" {
		return "/Library/LaunchDaemons/" + p.label(s) + ".plist"
	}
	return "/etc/systemd/system/pf-client-" + s.Slug + ".service"
}

func (p *platform) logPath(s serviceSpec) string { return "/var/log/pf-client-" + s.Slug + ".log" }

func (p *platform) logHint(s serviceSpec) string {
	if p.os == "darwin" {
		return p.logPath(s)
	}
	return "journalctl -u " + p.unitName(s)
}

// unit is the systemd unit or the launchd plist.
func (p *platform) unit(s serviceSpec) string {
	if p.os == "darwin" {
		esc := func(v string) string {
			var b bytes.Buffer
			_ = xml.EscapeText(&b, []byte(v))
			return b.String()
		}
		return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<!-- Written by pf-client setup ssh-server: ` + esc(strings.ReplaceAll(s.Title, "--", "- -")) + ` -->
	<key>Label</key>
	<string>` + esc(p.label(s)) + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + esc(p.binPath(s)) + `</string>
		<string>serve</string>
		<string>-c</string>
		<string>` + esc(p.configPath(s)) + `</string>
	</array>
	<key>UserName</key>
	<string>` + esc(s.User) + `</string>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>5</integer>
	<key>StandardOutPath</key>
	<string>` + esc(p.logPath(s)) + `</string>
	<key>StandardErrorPath</key>
	<string>` + esc(p.logPath(s)) + `</string>
</dict>
</plist>
`
	}
	// systemd reads % as a specifier, everywhere in a unit.
	title := strings.ReplaceAll(s.Title, "%", "%%")
	return `# Written by pf-client setup ssh-server.
[Unit]
Description=pf-client: ` + title + `
Wants=network-online.target
After=network-online.target

[Service]
User=` + s.User + `
ExecStart=` + p.binPath(s) + ` serve -c ` + p.configPath(s) + `
Restart=always
RestartSec=5
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
`
}

// commands start the service, replacing one that runs already.
func (p *platform) commands(s serviceSpec) [][]string {
	if p.os == "darwin" {
		return [][]string{
			{"launchctl", "bootout", "system/" + p.label(s)}, // fails when it is not loaded: fine
			{"launchctl", "enable", "system/" + p.label(s)},
			{"launchctl", "bootstrap", "system", p.unitPath(s)},
		}
	}
	return [][]string{
		{"systemctl", "daemon-reload"},
		{"systemctl", "enable", p.unitName(s)},
		{"systemctl", "restart", p.unitName(s)},
	}
}

// describe is what installing would do, for --dry-run.
func (p *platform) describe(s serviceSpec) []string {
	out := []string{
		"program:  " + p.binPath(s) + "  (copied from " + s.Binary + ")",
		"config:   " + p.configPath(s) + "  (mode 600, owned by " + s.User + ")",
		"service:  " + p.unitPath(s),
		"log:      " + p.logHint(s),
		"then:",
	}
	for _, c := range p.commands(s) {
		out = append(out, "  "+strings.Join(c, " "))
	}
	return out
}

// runner runs the commands that start the service; tests replace it.
type runner interface {
	run(name string, args ...string) error
	runIn(ctx context.Context, in io.Reader, out io.Writer, name string, args ...string) error
}

type osRunner struct{}

func (osRunner) run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (osRunner) runIn(ctx context.Context, in io.Reader, out io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, out
	return cmd.Run()
}

var execRunner runner = osRunner{}

var lookPath = exec.LookPath

var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

func (s serviceSpec) check() error {
	if !slugPattern.MatchString(s.Slug) {
		return fmt.Errorf("invalid service name %q", s.Slug)
	}
	if _, err := checkName(s.Title); err != nil {
		return fmt.Errorf("name: %w", err)
	}
	if s.Program != "pf-client" && s.Program != "pf-client-quic" {
		return fmt.Errorf("invalid program %q", s.Program)
	}
	if !filepath.IsAbs(s.Binary) {
		return fmt.Errorf("the program to install must be an absolute path, not %q", s.Binary)
	}
	if _, err := user.Lookup(s.User); err != nil {
		return fmt.Errorf("no user %q on this machine", s.User)
	}
	return nil
}

// installServiceCmd is "setup install-service", the root half of setup
// ssh-server: it reads the config on stdin.
func installServiceCmd(args []string, in io.Reader, out io.Writer) error {
	var s serviceSpec
	fs := flag.NewFlagSet("setup install-service", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&s.Slug, "slug", "", "")
	fs.StringVar(&s.Title, "title", "", "")
	fs.StringVar(&s.User, "user", "", "")
	fs.StringVar(&s.Program, "program", "", "")
	fs.StringVar(&s.Binary, "binary", "", "")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("setup install-service: %w", err)
	}
	if os.Geteuid() != 0 {
		return errors.New("setup install-service must run as root")
	}
	plat, err := servicePlatform(runtime.GOOS, "/")
	if err != nil {
		return err
	}
	cfg, err := io.ReadAll(io.LimitReader(in, 64<<10))
	if err != nil {
		return err
	}
	return installService(plat, s, cfg, out, execRunner)
}

// installService puts the program, its config and the service in place,
// then starts the service. It runs as root (or, in tests, in a directory
// standing in for /).
func installService(p *platform, s serviceSpec, cfg []byte, out io.Writer, r runner) error {
	if err := s.check(); err != nil {
		return err
	}
	u, err := user.Lookup(s.User)
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)

	// The config must be one that "serve -c" takes.
	cfgPath := p.path(p.configPath(s))
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		return err
	}
	probe, err := os.CreateTemp(filepath.Dir(cfgPath), ".check-*.toml")
	if err != nil {
		return err
	}
	defer os.Remove(probe.Name())
	_ = probe.Chmod(0o600)
	_, err = probe.Write(cfg)
	if cerr := probe.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if o, err := parse([]string{"serve", "-c", probe.Name()}, "", "", io.Discard); err != nil || o == nil || o.jobs != nil {
		return fmt.Errorf("the config to install is not a serve config: %v", err)
	}

	// The program: root's, so the service user cannot change what runs.
	bin, err := os.ReadFile(s.Binary)
	if err != nil {
		return err
	}
	binPath := p.path(p.binPath(s))
	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		return err
	}
	if err := replaceFile(binPath, bin, 0o755); err != nil {
		return err
	}
	fmt.Fprintf(out, "  installed %s\n", p.binPath(s))

	// The config: only the service user reads it.
	if err := replaceFile(cfgPath, cfg, 0o600); err != nil {
		return err
	}
	if err := os.Lchown(cfgPath, uid, gid); err != nil {
		return err
	}
	fmt.Fprintf(out, "  wrote %s (mode 600, owned by %s)\n", p.configPath(s), s.User)

	if p.os == "darwin" {
		// launchd opens the log as the service user: make it theirs.
		logPath := p.path(p.logPath(s))
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			return err
		}
		f.Close()
		if err := os.Lchown(logPath, uid, gid); err != nil {
			return err
		}
	}
	unitPath := p.path(p.unitPath(s))
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		return err
	}
	if err := replaceFile(unitPath, []byte(p.unit(s)), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(out, "  wrote %s\n", p.unitPath(s))
	for i, c := range p.commands(s) {
		err := r.run(c[0], c[1:]...)
		if err != nil && !(p.os == "darwin" && i == 0) { // bootout of nothing fails
			return err
		}
	}
	fmt.Fprintf(out, "  started %s\n", p.unitName(s))
	return nil
}

// ---------- ~/.ssh/config ----------

func markers(alias string) (begin, end string) {
	return "# >>> pf-client setup: " + alias + " >>>", "# <<< pf-client setup: " + alias + " <<<"
}

// sshQuote quotes a path for ssh_config, where % starts a token.
func sshQuote(path string) (string, error) {
	if strings.ContainsAny(path, "\"\n") {
		return "", fmt.Errorf("the path %q cannot go in ~/.ssh/config", path)
	}
	return `"` + strings.ReplaceAll(path, "%", "%%") + `"`, nil
}

// sshBlock is the alias's entry in ~/.ssh/config, between markers that let
// setup find and replace it.
func sshBlock(alias, login, bin, cfg string) (string, error) {
	qb, err := sshQuote(bin)
	if err != nil {
		return "", err
	}
	qc, err := sshQuote(cfg)
	if err != nil {
		return "", err
	}
	begin, end := markers(alias)
	return begin + "\n" +
		"Host " + alias + "\n" +
		"    User " + login + "\n" +
		"    ProxyCommand " + qb + " connect -c " + qc + "\n" +
		"    ServerAliveInterval 30\n" +
		end + "\n", nil
}

// hostLine is the patterns of a "Host" line, or nil for any other line.
func hostLine(line string) []string {
	fields := strings.Fields(strings.ReplaceAll(strings.TrimSpace(line), "=", " "))
	if len(fields) < 2 || !strings.EqualFold(fields[0], "Host") {
		return nil
	}
	return fields[1:]
}

// managedSpan is where the alias's block is: the lines from its begin
// marker to its end marker, or -1.
func managedSpan(lines []string, alias string) (int, int) {
	begin, end := markers(alias)
	for i, l := range lines {
		if strings.TrimSpace(l) != begin {
			continue
		}
		for j := i + 1; j < len(lines); j++ {
			if strings.TrimSpace(lines[j]) == end {
				return i, j
			}
		}
	}
	return -1, -1
}

func readSSHConfig(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n"), nil
}

// aliasFree refuses an alias that ~/.ssh/config already has as its own:
// setup only replaces what it wrote.
func aliasFree(path, alias string) error {
	lines, err := readSSHConfig(path)
	if err != nil {
		return err
	}
	b, e := managedSpan(lines, alias)
	for i, l := range lines {
		if b >= 0 && i >= b && i <= e {
			continue
		}
		for _, pat := range hostLine(l) {
			if pat == alias {
				return fmt.Errorf("%s already has a Host %s of its own: pick another alias, or remove that one first", path, alias)
			}
		}
	}
	return nil
}

// addSSHAlias puts block in ~/.ssh/config: in place of the alias's earlier
// block, or else before the first Host or Match, so that a "Host *" further
// down does not override it. The file before the change is kept beside it.
func addSSHAlias(path, alias, block string) error {
	if err := aliasFree(path, alias); err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved // a config linked from elsewhere stays linked
	}
	lines, err := readSSHConfig(path)
	if err != nil {
		return err
	}
	blockLines := strings.Split(strings.TrimSuffix(block, "\n"), "\n")
	var out []string
	if b, e := managedSpan(lines, alias); b >= 0 {
		out = append(append(append(out, lines[:b]...), blockLines...), lines[e+1:]...)
	} else {
		at := len(lines)
		for i, l := range lines {
			fields := strings.Fields(strings.TrimSpace(l))
			if len(fields) > 0 && (strings.EqualFold(fields[0], "Host") || strings.EqualFold(fields[0], "Match")) {
				at = i
				break
			}
		}
		out = append(out, lines[:at]...)
		if at > 0 && strings.TrimSpace(lines[at-1]) != "" {
			out = append(out, "")
		}
		out = append(out, blockLines...)
		if at < len(lines) {
			out = append(out, "")
		}
		out = append(out, lines[at:]...)
	}
	mode := os.FileMode(0o600)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
		old, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := replaceFile(path+".pf-client-backup", old, 0o600); err != nil {
			return err
		}
	} else if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return replaceFile(path, []byte(strings.Join(out, "\n")+"\n"), mode)
}
