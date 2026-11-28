# One pf-client config for many exchanges, serves and connects

Implemented on `tunnel-logging`. The multi-tunnel format replaces the
unreleased `[[tunnel]]` tables from PR #34 and uses its per-tunnel logging.
See the [client documentation](../README.md#multi-tunnel-client-configuration) and the
[multi-tunnel example](../pf-client.multi.example.toml) for usage.

Read `AGENTS.md` first. Nothing here is a wire change: every serve and
connect is an ordinary tunnel of protocol 0 to 3, so no protocol version is
raised and `docs/PROTOCOL.md` is not touched. If any step seems to need a
wire change, stop and say so.

## Goal

One config file can define several relay servers ("exchanges"), several
tunnels to serve, and several tunnels to connect to. Serves and connects
refer to an exchange by its `id`. One process runs them all.

## Unchanged

- The command line without a file: `pf-client serve <server> [word] <target> --name ...`,
  `pf-client connect <server> <word> <listen>`, `stdio`, `word` and
  `server-version`, with all their flags and env vars.
- The existing flat config file (top-level `server`, `word`, `target`,
  `listen`, `name`, `serve_token`, `client_token`, `ca`, `insecure`) with
  `serve -c` / `connect -c`. Deployed daemons use it, for example
  `/opt/pf-client/etc/ssh.toml` with `pf-client-quic serve -c`.
- stdio stays command-line and flat-file only. It is not allowed in the new
  format.

## The format

```toml
[[exchange]]
id = "baba"                         # required, unique, [A-Za-z0-9_.-]{1,32}
endpoint = "https://relay.example.com/xzfe-aeeg-e2da/"   # required, same rules as `server` today
transport = "websocket"             # "websocket" | "quic"; default: the binary's own
serve_token = "..."                 # optional default for this exchange's [[serve]]
ca = "ca.pem"                       # optional, relative to the config file
insecure = false                    # optional; contradicts ca

[[exchange]]
id = "office"
endpoint = "https://hub2.example.com/"

[[serve]]
exchange_id = "baba"                # required, must name an [[exchange]]
word = "k3f9-x2mq-7hpa"             # required (no made-up words in a file)
name = "Office SSH"                 # required, as for serve today
target = "192.168.44.132:22"        # required, host:port (same parsing as today)
serve_token = "..."                 # optional; overrides the exchange's; none = anonymous
client_token = "..."                # optional

[[connect]]
exchange_id = "office"
word = "p7wd-4nrc-m2ku"             # required
client_token = "..."                # optional
bind_type = "network"               # "network" | "sock"; default "network"
bind_addr = "0.0.0.0:443"           # network: [host:]port, same parsing as `listen` today

[[connect]]
exchange_id = "baba"
word = "aaaa-bbbb-cccc"
bind_type = "sock"
bind_addr = "/tmp/test2.sock"       # sock: an absolute path to a Unix socket
bind_mode = "0600"                  # sock only, optional, default 0600
```

Decisions made here (change them if wanted):
- `serve_token`, `ca`, `insecure` and `transport` belong to the exchange, because a
  serve token is a tenant of one server. `[[serve]]` may override
  `serve_token`.
- `word` is required in `[[serve]]`. A daemon should serve a stable word,
  not a new one each run.
- A file is the new format when it has any `[[exchange]]`, `[[serve]]` or
  `[[connect]]` table. Mixing in the flat top-level keys (`server`, `word`,
  `target`, `listen`, `name`, `serve_token`, `client_token`, `ca`,
  `insecure`) is an error that says which key.
- Remove `[[tunnel]]` and its code, docs and tests from PR #34. It was never
  released. Keep two formats, not three.

## Commands

- New: `pf-client run -c <file>` runs every `[[serve]]` and every
  `[[connect]]` in the file. `run` without `-c` is a usage error.
- `pf-client serve -c <new-format file>` runs only its `[[serve]]`
  tables, and `connect -c` only its `[[connect]]` tables. Each is an error
  if there are none.
- `server-version -c` uses the flat format with `server` and `serve_token`.
- Update `-h`, `README.md` (the pf-client section) and
  `pf-client.example.toml`. Add a separate `pf-client.multi.example.toml`,
  or a commented section, with the format above.

## Transport

`Program.NewClient` (in `internal/clientcli/cli.go`) is per binary:
`pf-client` makes WebSocket clients and `pf-client-quic` makes QUIC ones.
For now:
- An exchange's `transport` defaults to the binary's own.
- An exchange whose `transport` the binary cannot speak is refused at
  startup, with a message naming the exchange and the other binary.
- Follow-up, not in this task: one binary that speaks both. `Program` would
  carry a constructor per transport, and `pf-client-quic` would link both.

## Validation (all at startup, before any network use; errors name the table, e.g. `serve #2`)

- Unknown keys are errors, as today (`toml` undecoded keys).
- Exchange `id` is unique. Every `exchange_id` resolves. An exchange
  nobody uses is a warning, not an error.
- `endpoint` passes `pfrelay.NewClient`'s URL check. `ca` and `insecure`
  together are an error.
- Words are normalized (`pfrelay.NormalizeWord`). These must be unique:
  `(exchange_id, word)` across `[[serve]]`, and `(exchange_id, word)`
  across `[[connect]]`. The same word may be both served and connected in
  one file: that is a loopback, and it is allowed.
- Secrets are checked as today (`pfrelay.CheckSecret` for serve tokens,
  `pfrelay.CheckClientToken`).
- `bind_addr` must be unique across `[[connect]]`. For `network`, compare
  after `hostPort` normalization. For `sock`, compare after
  `filepath.Clean`.
- `bind_mode` is allowed only with `sock`. It is an octal string.
- No `target`/`bind_addr` of `stdio` / `-`.
- Warn when the file holds a token and is world-readable, as today.

## Unix socket binds (`bind_type = "sock"`)

- **Fix first:** `(*pfrelay.Client).Connect` (`pfrelay/client.go`, around
  line 913) does `conn.(*net.TCPConn)` and would panic on a Unix listener.
  Change it to accept any conn that has `CloseWrite` (`HalfCloser`;
  `*net.UnixConn` has it), and close plus log any other. The exported
  signature stays the same. Add a pfrelay test that connects through a Unix
  listener and checks the half-close.
- Listening: `net.Listen("unix", path)`. Before that, if the path exists:
  if it is a socket and a dial to it fails with connection refused, remove
  it (stale). If it is a socket that answers, error ("in use"). If it is not
  a socket, error. Then `chmod` to `bind_mode`.
- On exit the listener's Close removes the file (Go's default for
  listeners it created). Make sure this happens on SIGINT/SIGTERM.
- The "from" in log lines is empty for Unix conns. Log `unix:<path>`
  instead.
- Unix sockets are only for `[[connect]]`. A `[[serve]]` target stays
  host:port (a Unix target is a possible follow-up).

## Running

- One `*pfrelay.Client` per `[[serve]]` and per `[[connect]]`, as
  `[[tunnel]]` does in PR #34 (`together`, `whose`). Over QUIC each opens
  its own connection. That is fine: the hub allows 64 per address.
- The log prefix becomes `[<exchange_id> <word label>]`, e.g.
  `[baba k3f9-…]`. With only the CLI or the flat file, keep today's
  `[k3f9-…]`.
- Startup order: open every connect listener first, and on any failure
  close them all and exit. Then run the version/proto `Check` per connect,
  as today (a `ProtoError` is fatal). Then start all serves and connects
  together.
- Failure policy, as in PR #34: a serve the server refuses outright at the
  start (403/409, `ProtoError`) stops the whole run, naming the table.
  After that, each tunnel reconnects on its own and never stops the
  others.
- Each run prints a startup summary: one line per serve and per connect,
  with exchange id, word label, and target or bind.

## Tests

The configuration tests live in [`internal/clientcli/cli_test.go`](../internal/clientcli/cli_test.go).
[`client_config_test.go`](../client_config_test.go) runs the CLI against two
relay fixtures and checks startup failures and socket cleanup.
[`pfrelay/connect_unix_test.go`](../pfrelay/connect_unix_test.go) checks
half-close in both directions through a Unix listener.

- Parsing: a full file like the one above; the defaults (transport,
  bind_type, serve_token from the exchange, bind_mode); every validation
  error above; the flat-format and the CLI cases that exist today still
  pass unchanged.
- `serve -c` and `connect -c` on a new-format file pick the right subset;
  `run -c` picks both.
- Integration with the existing relay fixture: two hubs (two exchanges),
  one file that serves a word on each and connects to both, including a
  `sock` bind, and an echo through every one. Also: a stale socket file is
  replaced, and a live one is refused.
- A transport mismatch is refused with a clear message.
- `go vet`, `gofmt`, and `go test -race` on `internal/clientcli` and
  `pfrelay`. Note: `TestCrossTransport/quic_*` sometimes times out under
  full-suite load on this machine. Re-run it alone before blaming the
  change.

## Acceptance criteria

- Everything above is implemented, documented and tested.
- `[[tunnel]]` is gone.
- The CLI, stdio and flat-file behavior are byte-for-byte unchanged in
  their tests.
- No change under `internal/tunnel/`, `internal/quictun/`, `hub_quic.go`
  or `sdk/` beyond what the Unix-listener fix needs (none expected outside
  `pfrelay/`).
