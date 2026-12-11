package clientcli

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetupServerURL(t *testing.T) {
	for in, want := range map[string]string{
		"relay.example.com":                  "https://relay.example.com/",
		"relay.example.com/my-hub":           "https://relay.example.com/my-hub/",
		" https://relay.example.com:8443/x/": "https://relay.example.com:8443/x/",
	} {
		if got, err := setupServerURL(in); err != nil || got != want {
			t.Errorf("setupServerURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "http://relay.example.com/", "https://relay.example.com/?x=1"} {
		if got, err := setupServerURL(in); err == nil {
			t.Errorf("setupServerURL(%q) = %q; want an error", in, got)
		}
	}
}

func TestMaskAndSlug(t *testing.T) {
	for in, want := range map[string]string{"": "none", "abc": "***", "abcd": "****", "hunter22": "hu****22"} {
		if got := mask(in); got != want {
			t.Errorf("mask(%q) = %q; want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"Office SSH": "office-ssh", "  Ann's MacBook -- SSH! ": "ann-s-macbook-ssh", "日本": "ssh",
		strings.Repeat("ab", 30): strings.Repeat("ab", 20),
	} {
		if got := slugOf(in); got != want || !slugPattern.MatchString(got) {
			t.Errorf("slugOf(%q) = %q; want %q", in, got, want)
		}
	}
}

func TestAskerRetries(t *testing.T) {
	var out bytes.Buffer
	a := &asker{in: bufio.NewReader(strings.NewReader("abc\nk3f9-X2MQ-7hpa\n")), out: &out}
	var word string
	if err := a.ask("Word", "", &word, false, false, checkWord); err != nil || word != "k3f9-x2mq-7hpa" {
		t.Fatalf("ask = %q, %v", word, err)
	}
	if !strings.Contains(out.String(), "Word: ") || strings.Count(out.String(), "Word: ") != 2 {
		t.Fatalf("the question was not asked again after a bad answer:\n%s", out.String())
	}
	// An empty answer is the default; input that ends is an error.
	a = &asker{in: bufio.NewReader(strings.NewReader("\n")), out: io.Discard}
	if err := a.ask("Target", "127.0.0.1:22", &word, false, false, func(s string) (string, error) { return s, nil }); err != nil || word != "127.0.0.1:22" {
		t.Fatalf("default = %q, %v", word, err)
	}
	if err := a.ask("Target", "", &word, false, false, func(s string) (string, error) { return s, nil }); err != errCutShort {
		t.Fatalf("after the input ended: %v", err)
	}
	// A flag that is given is checked, not asked.
	word = "bad"
	if err := a.ask("Word", "", &word, true, false, checkWord); err == nil || !strings.HasPrefix(err.Error(), "word:") {
		t.Fatalf("a bad flag = %v", err)
	}
}

func TestCandidates(t *testing.T) {
	defer func(p Program) { prog = p }(prog)
	ws := Program{Name: "pf-client", Transport: "websocket"}
	prog = Program{Name: "pf-client-quic", Transport: "quic", Other: &ws}
	names := func(ps []Program) (out []string) {
		for _, p := range ps {
			out = append(out, p.Name)
		}
		return out
	}
	for transport, want := range map[string]string{"": "pf-client-quic pf-client", "quic": "pf-client-quic", "WS": "pf-client", "websocket": "pf-client"} {
		ps, err := candidates(transport)
		if got := strings.Join(names(ps), " "); err != nil || got != want {
			t.Errorf("candidates(%q) = %q, %v; want %q", transport, got, err, want)
		}
	}
	prog = ws
	if ps, err := candidates("auto"); err != nil || len(ps) != 1 {
		t.Errorf("pf-client auto = %v, %v", ps, err)
	}
	if _, err := candidates("quic"); err == nil || !strings.Contains(err.Error(), "pf-client-quic setup") {
		t.Errorf("pf-client --transport quic = %v", err)
	}
	if _, err := candidates("udp"); err == nil {
		t.Error("an unknown transport was taken")
	}
}

func TestSSHConfigEdits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".ssh", "config")
	block := func(alias string) string {
		b, err := sshBlock(alias, "me", "/opt/bin/pf-client-quic", "/home/me/.config/pf-client/"+alias+".toml")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// No file yet: it is made, private.
	if err := addSSHAlias(path, "office", block("office")); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("new config: %v, %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Dir(path)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("new ~/.ssh: %v, %v", fi, err)
	}

	// An existing file: the block goes before the first Host, so "Host *"
	// does not override it; the old file is kept.
	existing := "Include ~/.orbstack/ssh/config\n\nHost *\n    User nobody\n"
	if err := os.WriteFile(path, []byte(existing), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil { // WriteFile keeps an existing file's mode
		t.Fatal(err)
	}
	if err := addSSHAlias(path, "office", block("office")); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	want := "Include ~/.orbstack/ssh/config\n\n" + block("office") + "\nHost *\n    User nobody\n"
	if string(got) != want {
		t.Fatalf("config =\n%s\nwant\n%s", got, want)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o644 {
		t.Fatalf("the file's mode changed: %v", fi.Mode())
	}
	if old, _ := os.ReadFile(path + ".pf-client-backup"); string(old) != existing {
		t.Fatalf("backup = %q", old)
	}
	if !strings.Contains(string(got), `ProxyCommand "/opt/bin/pf-client-quic" connect -c "/home/me/.config/pf-client/office.toml"`) {
		t.Fatalf("no ProxyCommand in\n%s", got)
	}

	// Again: the block is replaced, not added twice.
	b2, _ := sshBlock("office", "other", "/opt/bin/pf-client", "/x.toml")
	if err := addSSHAlias(path, "office", b2); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(path)
	if strings.Count(string(got), "Host office") != 1 || !strings.Contains(string(got), "User other") || !strings.HasSuffix(string(got), "Host *\n    User nobody\n") {
		t.Fatalf("replaced config =\n%s", got)
	}

	// A Host of the user's own is not touched.
	if err := os.WriteFile(path, []byte("Host office lab\n    HostName 10.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := addSSHAlias(path, "lab", block("lab")); err == nil || !strings.Contains(err.Error(), "of its own") {
		t.Fatalf("an alias the user has = %v", err)
	}
	if err := addSSHAlias(path, "labs", block("labs")); err != nil {
		t.Fatal(err)
	}

	// A linked config stays linked; the file it points at changes.
	real := filepath.Join(dir, "dotfiles-ssh-config")
	if err := os.WriteFile(real, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "linked")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := addSSHAlias(link, "office", block("office")); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced: %v, %v", fi, err)
	}
	if got, _ := os.ReadFile(real); !strings.Contains(string(got), "Host office") {
		t.Fatalf("the linked file = %q", got)
	}

	// Paths are quoted, with % doubled.
	if q, err := sshQuote("/a b/100%"); err != nil || q != `"/a b/100%%"` {
		t.Fatalf("sshQuote = %q, %v", q, err)
	}
	if _, err := sshQuote(`/a"b`); err == nil {
		t.Fatal("a quote in a path was taken")
	}
}

type fakeRunner struct{ ran []string }

func (f *fakeRunner) run(name string, args ...string) error {
	f.ran = append(f.ran, name+" "+strings.Join(args, " "))
	return nil
}

func (f *fakeRunner) runIn(_ context.Context, _ io.Reader, _ io.Writer, name string, args ...string) error {
	return f.run(name, args...)
}

func TestInstallService(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "pf-client-quic-linux-amd64")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := []byte("server = \"https://relay.example.com/\"\nword = \"k3f9-x2mq-7hpa\"\ntarget = \"127.0.0.1:22\"\nname = \"Office 100% <SSH>\"\nclient_token = \"hunter22\"\n")
	spec := serviceSpec{Slug: "office-100-ssh", Title: "Office 100% <SSH>", User: me.Username, Program: "pf-client-quic", Binary: bin}

	t.Run("linux", func(t *testing.T) {
		root := t.TempDir()
		if _, err := servicePlatform("linux", root); err == nil {
			t.Fatal("a Linux without systemd was taken")
		}
		if err := os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755); err != nil {
			t.Fatal(err)
		}
		p, err := servicePlatform("linux", root)
		if err != nil {
			t.Fatal(err)
		}
		r := &fakeRunner{}
		if err := installService(p, spec, cfg, io.Discard, r); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(filepath.Join(root, "etc/pf-client/office-100-ssh.toml")); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("config: %v, %v", fi, err)
		}
		if fi, err := os.Stat(filepath.Join(root, "opt/pf-client/bin/pf-client-quic")); err != nil || fi.Mode().Perm() != 0o755 {
			t.Fatalf("program: %v, %v", fi, err)
		}
		unit, _ := os.ReadFile(filepath.Join(root, "etc/systemd/system/pf-client-office-100-ssh.service"))
		for _, want := range []string{
			"Description=pf-client: Office 100%% <SSH>\n", "User=" + me.Username + "\n",
			"ExecStart=/opt/pf-client/bin/pf-client-quic serve -c /etc/pf-client/office-100-ssh.toml\n", "Restart=always\n",
		} {
			if !strings.Contains(string(unit), want) {
				t.Errorf("unit lacks %q:\n%s", want, unit)
			}
		}
		if got := strings.Join(r.ran, "; "); got != "systemctl daemon-reload; systemctl enable pf-client-office-100-ssh.service; systemctl restart pf-client-office-100-ssh.service" {
			t.Errorf("ran %s", got)
		}
		// Nothing is left behind by the config check.
		if m, _ := filepath.Glob(filepath.Join(root, "etc/pf-client/.check-*")); len(m) > 0 {
			t.Errorf("left %v", m)
		}
	})

	t.Run("darwin", func(t *testing.T) {
		root := t.TempDir()
		for _, d := range []string{"var/log", "Library/LaunchDaemons"} {
			if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		p, _ := servicePlatform("darwin", root)
		r := &fakeRunner{}
		if err := installService(p, spec, cfg, io.Discard, r); err != nil {
			t.Fatal(err)
		}
		plist, _ := os.ReadFile(filepath.Join(root, "Library/LaunchDaemons/pf-client.office-100-ssh.plist"))
		for _, want := range []string{
			"<string>pf-client.office-100-ssh</string>", "<string>/opt/pf-client/etc/office-100-ssh.toml</string>",
			"<string>" + me.Username + "</string>", "Office 100% &lt;SSH&gt;", "<key>KeepAlive</key>",
		} {
			if !strings.Contains(string(plist), want) {
				t.Errorf("plist lacks %q:\n%s", want, plist)
			}
		}
		if _, err := os.Stat(filepath.Join(root, "var/log/pf-client-office-100-ssh.log")); err != nil {
			t.Error(err)
		}
		if len(r.ran) != 3 || !strings.HasPrefix(r.ran[2], "launchctl bootstrap system /Library/LaunchDaemons/pf-client.office-100-ssh.plist") {
			t.Errorf("ran %v", r.ran)
		}
	})

	t.Run("refused", func(t *testing.T) {
		root := t.TempDir()
		p, _ := servicePlatform("darwin", root)
		for name, c := range map[string]struct {
			spec serviceSpec
			cfg  []byte
		}{
			"a connect config":  {spec, []byte("server = \"https://relay.example.com/\"\nword = \"k3f9-x2mq-7hpa\"\nlisten = \"2222\"\n")},
			"not toml":          {spec, []byte("server = ")},
			"a bad slug":        {serviceSpec{Slug: "../x", Title: "x", User: me.Username, Program: "pf-client", Binary: bin}, cfg},
			"another program":   {serviceSpec{Slug: "x", Title: "x", User: me.Username, Program: "sh", Binary: bin}, cfg},
			"a relative binary": {serviceSpec{Slug: "x", Title: "x", User: me.Username, Program: "pf-client", Binary: "pf-client"}, cfg},
			"no such user":      {serviceSpec{Slug: "x", Title: "x", User: "no-such-user-pf", Program: "pf-client", Binary: bin}, cfg},
		} {
			if err := installService(p, c.spec, c.cfg, io.Discard, &fakeRunner{}); err == nil {
				t.Errorf("%s was installed", name)
			}
		}
		if _, err := os.Stat(filepath.Join(root, "Library")); err == nil {
			t.Error("a refused install wrote a service")
		}
	})
}
