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

	// Several tunnels in one file: each command takes the tables with its key.
	const head = "server = \"https://relay.example.com/\"\nserve_token = \"" + token + "\"\nclient_token = \"hunter22\"\n"
	write(head + `
[[tunnel]]
word = "K3F9-x2mq-7hpa"
target = "22"
listen = "2222"
name = "Office SSH"

[[tunnel]]
word = "aaaa-bbbb-cccc"
target = "10.0.0.6:5432"
name = "DB"
client_token = "another-one"

[[tunnel]]
word = "dddd-eeee-ffff"
listen = "0.0.0.0:8080"
`)
	o = ok("serve", "-c", path)
	if len(o.many) != 2 || o.serveToken != token ||
		o.many[0] != (forward{word: "k3f9-x2mq-7hpa", endpoint: "127.0.0.1:22", name: "Office SSH", clientToken: "hunter22"}) ||
		o.many[1] != (forward{word: "aaaa-bbbb-cccc", endpoint: "10.0.0.6:5432", name: "DB", clientToken: "another-one"}) {
		t.Fatalf("serve -c with tunnels = %+v", o.many)
	}
	o = ok("connect", "-c", path)
	if len(o.many) != 2 || o.many[0].endpoint != "127.0.0.1:2222" || o.many[1].endpoint != "0.0.0.0:8080" || o.many[1].word != "dddd-eeee-ffff" {
		t.Fatalf("connect -c with tunnels = %+v", o.many)
	}
	if got := o.forwards(); len(got) != 2 {
		t.Fatalf("forwards = %+v", got)
	}
	// serve makes up the words that are left out, one each.
	write(head + "[[tunnel]]\ntarget = \"22\"\nname = \"a\"\n[[tunnel]]\ntarget = \"23\"\nname = \"b\"\n")
	if o = ok("serve", "-c", path); !o.many[0].generated || !o.many[1].generated || o.many[0].word == o.many[1].word {
		t.Fatalf("serve -c without words = %+v", o.many)
	}
	fails("no [[tunnel]] has a listen", "connect", "-c", path)
	write(head + "word = \"k3f9-x2mq-7hpa\"\n[[tunnel]]\ntarget = \"22\"\nname = \"a\"\n")
	fails("word is given at the top", "serve", "-c", path)
	write(head + "[[tunnel]]\ntarget = \"22\"\n")
	fails("tunnel #1: serve needs a name", "serve", "-c", path)
	write(head + "[[tunnel]]\nlisten = \"2222\"\n")
	fails("tunnel #1: word is missing", "connect", "-c", path)
	write(head + "[[tunnel]]\nword = \"k3f9-x2mq-7hpa\"\nlisten = \"stdio\"\n")
	fails("tunnel #1: stdio", "connect", "-c", path)
	write(head + "[[tunnel]]\nword = \"k3f9-x2mq-7hpa\"\nlisten = \"2222\"\n[[tunnel]]\nword = \"K3F9-X2MQ-7HPA\"\nlisten = \"2223\"\n")
	fails("tunnel #2: the word is the one of tunnel #1", "connect", "-c", path)
	write(head + "[[tunnel]]\nword = \"k3f9-x2mq-7hpa\"\nlisten = \"2222\"\n[[tunnel]]\nword = \"aaaa-bbbb-cccc\"\nlisten = \"127.0.0.1:2222\"\n")
	fails("tunnel #2: listen 127.0.0.1:2222 is the one of tunnel #1", "connect", "-c", path)
	write(head + "[[tunnel]]\nword = \"k3f9-x2mq-7hpa\"\nlisten = \"2222\"\nnmae = \"typo\"\n")
	fails("unknown keys: tunnel.nmae", "connect", "-c", path)
}
