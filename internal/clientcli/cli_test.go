package clientcli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const token = "serve-token-0123456789abcdefghijkl"

func TestParse(t *testing.T) {
	ok := func(args ...string) *options {
		t.Helper()
		o, err := parse(args, "", "", io.Discard)
		if err != nil || o == nil {
			t.Fatalf("parse(%q) = %+v, %v", args, o, err)
		}
		return o
	}
	fails := func(want string, args ...string) {
		t.Helper()
		if o, err := parse(args, "", "", io.Discard); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("parse(%q) = %+v, %v; want an error with %q", args, o, err, want)
		}
	}

	o := ok("serve", "https://relay.example.com/", "K3F9-x2mq-7hpa", "22", "--name", "Office SSH", "-s", token)
	if o.endpoint != "127.0.0.1:22" || o.name != "Office SSH" || o.generated || o.serveToken != token {
		t.Fatalf("serve = %+v", o)
	}
	// Without a word, serve makes one up.
	o = ok("serve", "https://relay.example.com/", "10.0.0.6:5432", "--name=DB", "--serve-token="+token)
	if !o.generated || len(o.word) != 14 || o.endpoint != "10.0.0.6:5432" || o.name != "DB" {
		t.Fatalf("serve without a word = %+v", o)
	}
	if o := ok("connect", "https://relay.example.com/", "k3f9-x2mq-7hpa", "2222"); o.endpoint != "127.0.0.1:2222" {
		t.Fatalf("connect = %+v", o)
	}
	if o := ok("connect", "https://relay.example.com/", "k3f9-x2mq-7hpa", "-", "-k"); o.endpoint != "-" || !o.insecure {
		t.Fatalf("connect over stdio = %+v", o)
	}
	for _, spelling := range []string{"stdio", "STDIO", "StdIO"} {
		if o := ok("connect", "https://relay.example.com/", "k3f9-x2mq-7hpa", spelling); o.endpoint != "-" {
			t.Fatalf("connect %s = %+v", spelling, o)
		}
	}
	if o := ok("serve", "https://relay.example.com/", "Stdio", "--name", "x", "-s", token); o.endpoint != "-" || !o.generated {
		t.Fatalf("serve stdio = %+v", o)
	}

	fails("needs a name", "serve", "https://relay.example.com/", "22", "-s", token)
	// Without a serve token the registration is anonymous.
	if o := ok("serve", "https://relay.example.com/", "22", "--name", "x"); o.serveToken != "" || !o.generated {
		t.Fatalf("anonymous serve = %+v", o)
	}
	fails("at least 32", "serve", "https://relay.example.com/", "22", "--name", "x", "-s", "short")
	// A client token, on either side.
	if o := ok("serve", "https://relay.example.com/", "22", "--name", "x", "--client-token=hunter22"); o.clientToken != "hunter22" {
		t.Fatalf("serve with a client token = %+v", o)
	}
	if o := ok("connect", "https://relay.example.com/", "k3f9-x2mq-7hpa", "stdio", "-t", "hunter22"); o.clientToken != "hunter22" {
		t.Fatalf("connect with a client token = %+v", o)
	}
	if o := ok("connect", "https://relay.example.com/", "k3f9-x2mq-7hpa", "stdio", "--ca", "/etc/pf/ca.crt"); o.ca != "/etc/pf/ca.crt" {
		t.Fatalf("connect with a CA = %+v", o)
	}
	fails("contradict", "connect", "https://relay.example.com/", "k3f9-x2mq-7hpa", "2222", "--ca=/x/ca.crt", "-k")
	for _, args := range [][]string{
		{"server-version", "--server", "https://relay.example.com/", "--token", token},
		{"server-version", "--server=https://relay.example.com/", "--serve-token=" + token},
		{"server-version", "https://relay.example.com/", "-s", token},
	} {
		if o := ok(args...); o.command != "server-version" || o.serveToken != token || o.server != "https://relay.example.com/" {
			t.Fatalf("parse(%q) = %+v", args, o)
		}
	}
	fails("needs a serve token", "server-version", "--server", "https://relay.example.com/")
	fails("usage", "server-version", "--token", token)
	fails("usage", "server-version", "https://relay.example.com/", "extra", "--token", token)
	fails("https", "server-version", "--server", "http://relay.example.com/", "--token", token)
	fails("--server is for", "connect", "--server", "https://relay.example.com/", "k3f9-x2mq-7hpa", "2222")
	// "version" prints, like --version, and asks nothing of the network.
	var out strings.Builder
	if o, err := parse([]string{"version"}, "", "", &out); err != nil || o != nil || !strings.HasPrefix(out.String(), "pf-client "+version+" (tunnel protocol ") {
		t.Fatalf("version = %+v, %v, %q", o, err, out.String())
	}
	fails("at least 8", "connect", "https://relay.example.com/", "k3f9-x2mq-7hpa", "2222", "-t", "short")
	fails("without spaces", "connect", "https://relay.example.com/", "k3f9-x2mq-7hpa", "2222", "-t", "has a space")
	fails("three groups", "connect", "https://relay.example.com/", "asdf123", "2222")
	fails("https", "connect", "http://relay.example.com/", "k3f9-x2mq-7hpa", "2222")
	fails("usage", "connect", "https://relay.example.com/", "2222") // connect cannot make up a word
	fails("unknown flag", "connect", "--nope")

	dir := t.TempDir()
	path := filepath.Join(dir, "client.toml")
	write := func(body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`server = "https://relay.example.com/"
word = "k3f9-x2mq-7hpa"
target = "192.168.44.132:22"
listen = "2222"
name = "Office SSH"
serve_token = "` + token + `"
`)
	o = ok("serve", "-c", path)
	if o.endpoint != "192.168.44.132:22" || o.word != "k3f9-x2mq-7hpa" || o.name != "Office SSH" || o.serveToken != token || o.generated {
		t.Fatalf("serve -c = %+v", o)
	}
	// The same file serves connect, which takes listen instead of target.
	if o = ok("connect", "--config="+path); o.endpoint != "127.0.0.1:2222" {
		t.Fatalf("connect -c = %+v", o)
	}
	fails("cannot be combined", "serve", "-c", path, "-k")
	fails("cannot be combined", "serve", "-c", path, "https://relay.example.com/")

	write("server = \"https://relay.example.com/\"\ntarget = \"22\"\nname = \"x\"\nserve_tokens = \"typo\"\n")
	fails("unknown keys: serve_tokens", "serve", "-c", path)
	write("server = \"https://relay.example.com/\"\nword = \"k3f9-x2mq-7hpa\"\n")
	fails("listen is missing", "connect", "-c", path)
	write("server = \"https://relay.example.com/\"\nlisten = \"2222\"\n")
	fails("word is missing", "connect", "-c", path)
}

const exchangeConfig = `[[exchange]]
id = "office"
endpoint = "https://relay.example.com/path/"
serve_token = "` + token + `"
`

const serveConfig = `[[serve]]
exchange_id = "office"
word = "K3F9-x2mq-7hpa"
name = "Office SSH"
target = "22"
client_token = "hunter22"
`

const connectConfig = `[[connect]]
exchange_id = "office"
word = "k3f9-x2mq-7hpa"
bind_addr = "2222"
`

func parseConfig(t *testing.T, command, body string) (*options, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "client.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return parse([]string{command, "-c", path}, "env-serve-token", "env-client-token", io.Discard)
}

func TestUnifiedConfig(t *testing.T) {
	body := exchangeConfig + `[[exchange]]
id = "second"
endpoint = "https://hub2.example.com/"
transport = "websocket"
insecure = true
` + serveConfig + connectConfig + `[[connect]]
exchange_id = "second"
word = "k3f9-x2mq-7hpa"
bind_type = "sock"
bind_addr = "/tmp/sockets/../test.sock"
`
	for command, want := range map[string][]string{
		"serve": {"serve #1"}, "connect": {"connect #1", "connect #2"}, "run": {"serve #1", "connect #1", "connect #2"},
	} {
		o, err := parseConfig(t, command, body)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, j := range o.jobs {
			got = append(got, j.table)
			if j.exchange.transport != "websocket" || j.word != "k3f9-x2mq-7hpa" {
				t.Fatalf("defaults and word normalization: %+v", j)
			}
			switch j.table {
			case "serve #1":
				if j.serveToken != token || j.clientToken != "hunter22" || j.endpoint != "127.0.0.1:22" {
					t.Fatalf("serve: %+v", j)
				}
			case "connect #1":
				if j.network != "tcp" || j.endpoint != "127.0.0.1:2222" || j.clientToken != "" || j.serveToken != "" {
					t.Fatalf("network connect: %+v", j)
				}
			case "connect #2":
				if j.network != "unix" || j.endpoint != "/tmp/test.sock" || j.mode != 0o600 || !j.exchange.Insecure {
					t.Fatalf("socket connect: %+v", j)
				}
			}
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("%s selected %v, want %v", command, got, want)
		}
	}
	for _, override := range []string{"", strings.Repeat("a", 32)} {
		o, err := parseConfig(t, "serve", exchangeConfig+serveConfig+"serve_token = \""+override+"\"\n")
		if err != nil || o.jobs[0].serveToken != override {
			t.Fatalf("override: %v, %v", o, err)
		}
	}
	o, err := parseConfig(t, "connect", exchangeConfig+strings.Replace(connectConfig, `"2222"`, `"/tmp/test.sock"`, 1)+"bind_type = \"sock\"\nbind_mode = \"0660\"\n")
	if err != nil || o.jobs[0].mode != 0o660 {
		t.Fatalf("bind mode: %v, %v", o, err)
	}
	original := prog
	t.Cleanup(func() { prog = original })
	prog.Name, prog.Transport = "pf-client-quic", "quic"
	o, err = parseConfig(t, "run", exchangeConfig+serveConfig)
	if err != nil || o.jobs[0].exchange.transport != "quic" {
		t.Fatalf("QUIC default: %v, %v", o, err)
	}
	if _, err := parseConfig(t, "run", exchangeConfig+"transport = \"websocket\"\n"+serveConfig); err == nil || !strings.Contains(err.Error(), `exchange "office" uses websocket; use pf-client`) {
		t.Fatalf("QUIC transport mismatch: %v", err)
	}
}

func TestUnifiedConfigValidation(t *testing.T) {
	if _, err := parse([]string{"run"}, "", "", io.Discard); err == nil || !strings.Contains(err.Error(), "run -c") {
		t.Fatalf("run without a config: %v", err)
	}
	for _, key := range []string{"server", "word", "target", "listen", "name", "serve_token", "client_token", "ca", "insecure"} {
		value := `""`
		if key == "insecure" {
			value = "false"
		}
		if _, err := parseConfig(t, "run", key+" = "+value+"\n"+exchangeConfig+serveConfig); err == nil || !strings.Contains(err.Error(), "top-level key "+key) {
			t.Errorf("mixed %s: %v", key, err)
		}
	}
	socket := strings.Replace(connectConfig, `"2222"`, `"/tmp/test.sock"`, 1) + "bind_type = \"sock\"\n"
	for _, tt := range []struct {
		name, command, body, want string
	}{
		{"flat run", "run", "server = \"https://example.org\"\n", "'run' needs"},
		{"empty run", "run", exchangeConfig, "'run' needs"},
		{"empty serve", "serve", exchangeConfig + connectConfig, "'serve' needs"},
		{"empty connect", "connect", exchangeConfig + serveConfig, "'connect' needs"},
		{"bad id", "run", strings.Replace(exchangeConfig, `id = "office"`, `id = "bad/id"`, 1), "exchange #1: id"},
		{"duplicate id", "run", exchangeConfig + exchangeConfig, "exchange #2: duplicate id"},
		{"endpoint required", "run", "[[exchange]]\nid = \"x\"\n", "exchange #1: endpoint"},
		{"invalid URL", "run", strings.Replace(exchangeConfig, "https://", "http://", 1), "exchange #1: invalid server URL"},
		{"transport mismatch", "run", exchangeConfig + "transport = \"quic\"\n", `exchange "office" uses quic; use pf-client-quic`},
		{"bad transport", "run", exchangeConfig + "transport = \"udp\"\n", "exchange #1: invalid transport"},
		{"CA conflict", "run", exchangeConfig + "ca = \"ca.pem\"\ninsecure = true\n", "exchange #1: ca and insecure"},
		{"relative CA", "run", exchangeConfig + "ca = \"ca.pem\"\n", "ca.pem"},
		{"exchange token", "run", strings.Replace(exchangeConfig, token, "short", 1), "exchange #1: the serve token"},
		{"serve token", "run", exchangeConfig + serveConfig + "serve_token = \"short\"\n", "serve #1: the serve token"},
		{"serve client token", "run", exchangeConfig + strings.Replace(serveConfig, "hunter22", "short", 1), "serve #1: the client token"},
		{"connect client token", "run", exchangeConfig + socket + "client_token = \"short\"\n", "connect #1: the client token"},
		{"missing reference", "run", exchangeConfig + strings.Replace(serveConfig, `exchange_id = "office"`, "", 1), "serve #1: exchange_id"},
		{"unknown exchange", "run", strings.Replace(exchangeConfig+connectConfig, `exchange_id = "office"`, `exchange_id = "none"`, 1), "connect #1: exchange_id"},
		{"missing serve word", "run", exchangeConfig + strings.Replace(serveConfig, `word = "K3F9-x2mq-7hpa"`, "", 1), "serve #1: word is missing"},
		{"missing connect word", "run", exchangeConfig + strings.Replace(connectConfig, `word = "k3f9-x2mq-7hpa"`, "", 1), "connect #1: word is missing"},
		{"invalid word", "run", exchangeConfig + strings.Replace(connectConfig, "k3f9-x2mq-7hpa", "bad", 1), "connect #1: the word"},
		{"duplicate serve word", "run", exchangeConfig + serveConfig + strings.ToLower(serveConfig), "serve #2: duplicate word"},
		{"duplicate connect word", "run", exchangeConfig + connectConfig + strings.Replace(connectConfig, "2222", "2223", 1), "connect #2: duplicate word"},
		{"duplicate network bind", "run", exchangeConfig + connectConfig + strings.NewReplacer("k3f9-x2mq-7hpa", "aaaa-bbbb-cccc", "2222", "127.0.0.1:2222").Replace(connectConfig), "connect #2: duplicate bind_addr"},
		{"duplicate socket bind", "run", exchangeConfig + socket + strings.NewReplacer("k3f9-x2mq-7hpa", "aaaa-bbbb-cccc", "/tmp/test.sock", "/tmp/a/../test.sock").Replace(socket), "connect #2: duplicate bind_addr"},
		{"bind type", "run", exchangeConfig + connectConfig + "bind_type = \"udp\"\n", "connect #1: invalid bind_type"},
		{"bind mode on network", "run", exchangeConfig + connectConfig + "bind_mode = \"0600\"\n", "connect #1: bind_mode requires"},
		{"bad octal", "run", exchangeConfig + socket + "bind_mode = \"0899\"\n", "connect #1: bind_mode must be"},
		{"bad bind mode type", "run", exchangeConfig + socket + "bind_mode = 600\n", "connect.bind_mode"},
		{"relative socket", "run", exchangeConfig + strings.Replace(socket, "/tmp/test.sock", "test.sock", 1), "connect #1: bind_addr must be an absolute"},
		{"stdio serve", "run", exchangeConfig + strings.Replace(serveConfig, `"22"`, `"stdio"`, 1), "serve #1: stdio"},
		{"stdio connect", "run", exchangeConfig + strings.Replace(socket, `"/tmp/test.sock"`, `"-"`, 1), "connect #1: stdio"},
		{"serve name", "run", exchangeConfig + strings.Replace(serveConfig, `name = "Office SSH"`, "", 1), "serve #1: serve needs a name"},
		{"serve target", "run", exchangeConfig + strings.Replace(serveConfig, `"22"`, `"/tmp/target.sock"`, 1), "serve #1: invalid target"},
		{"missing bind", "run", exchangeConfig + strings.Replace(connectConfig, `bind_addr = "2222"`, "", 1), "connect #1: bind_addr is missing"},
		{"invalid bind", "run", exchangeConfig + strings.Replace(connectConfig, `"2222"`, `"host:0"`, 1), "connect #1: invalid listen address"},
		{"unknown key", "serve", exchangeConfig + serveConfig + connectConfig + connectConfig + "bnd_type = \"sock\"\n", "connect #2: connect.bnd_type"},
		{"old format", "run", "[[tunnel]]\nword = \"aaaa-bbbb-cccc\"\n", "unknown keys: tunnel"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := parseConfig(t, tt.command, tt.body); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want error containing %q", err, tt.want)
			}
		})
	}
}
