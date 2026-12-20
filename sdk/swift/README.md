# PFRelay (Swift)

The Swift SDK for the [pf-simple](../../README.md) relay hub: serve a tunnel,
or connect through one, from an iPhone or Mac app, with no `pf-client` in
between. One client speaks both transports: QUIC (tunnel protocol 3) and
WebSocket (protocols 0 to 2).

It is a Swift API over the Rust SDKs, [`pfrelay`](../rust) and
[`pfrelay-quic`](../rust-quic), so the protocol is theirs and behaves the
same. It needs iOS 15, or macOS 12 on Apple silicon, and builds on Linux.

It is not published yet. To use it, run `./build-xcframework.sh` on a Mac with
Xcode and Rust, and add this folder to your project as a local package. Your
app then contains the Rust library; nothing else is needed at run time.

## Connecting

```swift
import PFRelay

let client = try RelayClient(.init(
    server: "https://hub.example/", word: "k3f9-x2mq-7hpa",
    transport: .quic, clientToken: "open-sesame"))

let connection = try await client.dial()
try await connection.write(Data("hello".utf8))
try await connection.finishWriting()          // the far end reads the end
while let data = try await connection.read() { print(data.count) }
await connection.close()
```

Or open a local port for code that wants to speak TCP, until `close()`:

```swift
let port = try await client.openLocalPort(8080)   // 0 takes any free one
```

## Serving

```swift
var settings = RelayConfiguration(
    server: "https://hub.example/", word: RelayClient.newWord(), serveToken: token)
settings.name = "My phone"
let listener = try await RelayClient(settings).listen()
for try await connection in listener {
    Task { await handle(connection) }
}
```

`serveTCP(to: "127.0.0.1:8080")` serves a TCP service instead.

## Good to know

- **Cancellation.** Whatever waits ends with `CancellationError` when its task
  is cancelled. Other failures are a `RelayError`; its `isFinal` says whether
  trying again is pointless.
- **Retries.** `listen` and `serveTCP` register again after losing the hub.
  `watch()` reports through `RelayEvents.onTunnel` whether a tunnel is up.
- **Events** are called on the library's own threads: return quickly, and hop
  to the main actor for the UI.
- **Certificates.** The hub is checked against the system's trust, unless
  `trustedCertificates` gives others.
- **In the background** iOS suspends an app within seconds and may kill its
  sockets. Call `disconnect()` and open local ports again when it returns.
  Serving from a phone works while the app runs.

## Working on it

`rust/` is the bridge, whose Swift side UniFFI generates into
`Sources/PFRelayBindings`. After changing it, run `./build.sh`. The driver in
`Sources/Driver` takes the transport from `$PFRELAY_TRANSPORT`; from the
repository root, with a Swift toolchain:

```sh
sdk/swift/build.sh
swift build -c release --package-path sdk/swift --product pfrelay-driver
for t in websocket quic; do
  PF_CONFORMANCE_DRIVER="env PFRELAY_TRANSPORT=$t sdk/swift/.build/release/pfrelay-driver" \
    go test -count=1 -run TestConformance .
done
```

## License

Apache License 2.0; see [LICENSE](LICENSE).
