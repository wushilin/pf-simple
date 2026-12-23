# Notes for agents working on pf-simple

## The tunnel protocol is sealed

`pf-client`, the SDKs and the relay hub in `pf-simple` speak a versioned
protocol. Its short definition is the comment at the top of
[`internal/tunnel/proto.go`](internal/tunnel/proto.go), and the full
specification is [`docs/PROTOCOL.md`](docs/PROTOCOL.md). Read both before
touching anything under `internal/tunnel/`, `internal/quictun/`,
`internal/relayhook/`, `internal/clientcli/`, `pfrelay/`, `pfrelayquic/`,
`sdk/`, `tunnel.go`, `hub_quic.go`, `cmd/pf-client/` or
`cmd/pf-client-quic/`.

Where the code lives:

- `internal/tunnel/` holds the wire: the WebSocket, the stream framing,
  the headers and protocol negotiation. The hub and the Go SDK share it.
- `pfrelay/` is the Go SDK, which pf-client is built on. Its exported API
  is public, and changing it is a breaking change for its users.
- `pfrelayquic/` is the Go SDK over QUIC (protocol 3). It returns the same
  `*pfrelay.Client`, with its transport attached through
  `internal/relayhook`; `internal/quictun/` holds what it shares with the
  hub (`hub_quic.go`). `internal/clientcli/` is the command line of both
  pf-client and pf-client-quic.
- `sdk/<language>/` holds the other SDKs, and `sdk/<language>-quic/` their
  QUIC versions.
- `sdk/swift/` is the Swift SDK for both transports: an API over the Rust
  SDKs, with no protocol code of its own. `iOS/` is an iPhone app on it.
- `conformance/` and `conformance_test.go` are the conformance suite,
  which every SDK must pass.

A change to the protocol goes into `docs/PROTOCOL.md` and into the suite
together with the code.

**Protocol 1 is sealed** (it is what 0.14.0 speaks):

- `serve`: a word, a name and a target; a serve token, or none where the
  server allows serving without one; optionally a client token (sent as its
  SHA-256) that whoever connects must give.
- `connect` and `check`: a word; the client token if the tunnel has one.
- `accept`: a word and a connection id, or the reason there is no
  connection.
- `version`: a serve token; answers with the server's program version and
  protocol range. The server's version is told to nobody without a valid
  serve token: not in a header, not in an error.
- The `X-PF-*` headers, the WebSocket framing, and the `eof` and `err:`
  text frames.

**Protocol 2** (0.15.0) adds one optional feature on top of protocol 1:
reusing the serving side's accept legs (`docs/PROTOCOL.md` §12). It is gated
on the negotiated protocol on both `serve` and `accept`, so peers of
protocol 0 and 1 see exactly protocol 1. Treat protocol 2 as sealed once it
is released, like protocol 1.

**Protocol 3** (0.16.0) is the QUIC transport (`docs/PROTOCOL.md` §13).
It exists only over QUIC, and is negotiated in each QUIC request; the
WebSocket endpoints stay at protocols 0 to 2 and know nothing of it. A QUIC
client and a WebSocket client work together through the hub's bridge.
Treat it as sealed once released, like protocols 1 and 2: a change over
QUIC is protocol 4, negotiated the same way.

Rules:

1. **Do not change protocol 1.** No header renamed, removed or given a new
   meaning; no new header that a peer has to understand; no change to the
   frames or to what a status code means to the other side. Released
   binaries in the field depend on it staying exactly as it is.
2. **Anything new on the wire is a new protocol version.** Raise
   `ProtoMax`, describe the version in `proto.go`, add it to
   `protoRelease`, give each new feature an entry in `featureProto`, make
   `Client.needs` (in `pfrelay/client.go`) and every SDK that speaks the
   transport name it, describe
   the version in `docs/PROTOCOL.md`, and make the server honor it only when the
   negotiated version allows. The steps are at the end of the comment in
   `proto.go`.
3. **Never decide behavior from the program version** (`X-PF-Version`). It
   is for logs and the console. Behavior follows the negotiated protocol
   number only.
4. **Keep speaking old versions.** One `pf-client` must work with servers
   of several ages and the other way round. Do not raise `ProtoMin`, and do
   not drop protocol 0 (peers from before 0.14.0 that announce nothing),
   unless the project's owner asks for it.
5. **A feature the peer cannot honor is refused loudly, never ignored.**
   The client raises the minimum it offers to the version of the newest
   feature the run depends on, and refuses a server that answers with less
   (`ProtoError`).
6. **Do not change the protocol on your own initiative.** If a task seems
   to need a wire change, say so and propose it as the next protocol
   version; do not slip it into the current one.

Changes that are not on the wire (logging, retries, the console, command
line flags, config keys) are not protocol changes and need no new version.

## The HTTPS tunnel is a separate protocol

`PUT <prefix>/tunnel` (`httpstunnel.go`, `internal/httptunnel/`,
`internal/clientcli/connectraw.go`, `pf-client connect-raw`) is `pf-tunnel/1`,
specified in [`docs/HTTPS-TUNNEL.md`](docs/HTTPS-TUNNEL.md). It is not part of
the tunnel protocol above: it has no number there, the SDKs and the
conformance suite do not cover it, and it must not touch the hub's endpoints,
headers or tokens. Its version is in the `Upgrade` header. Once released, a
change to it on the wire is `pf-tunnel/2`, and `/1` stays supported.
