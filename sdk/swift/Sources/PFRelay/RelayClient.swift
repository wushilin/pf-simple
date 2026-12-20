import Foundation
import PFRelayBindings

/// What a ``RelayClient`` needs to know.
public struct RelayConfiguration: Sendable {
    /// The hub: `https://host[:port]`, with the hub's path when it is
    /// mounted somewhere other than `/pf`.
    public var server: String
    /// The tunnel's word, such as `k3f9-x2mq-7hpa`.
    public var word: String
    public var transport: RelayTransport
    /// A serve token of the hub, for serving and ``RelayClient/probe()``.
    /// Without one the hub must allow anonymous serving.
    public var serveToken: String?
    /// The secret that whoever connects must give, if the tunnel has one.
    public var clientToken: String?
    /// What the hub's console calls the tunnel, when serving.
    public var name: String?
    /// What the hub's console shows as the tunnel's target, when serving.
    public var target: String?
    /// What this program calls itself in the hub's log, such as `MyApp 1.2`.
    public var agent: String = "pfrelay-swift \(RelayClient.version)"
    /// PEM certificates to trust for the hub **in place of** the system's,
    /// for a hub that issues its own.
    public var trustedCertificates: Data?
    public var events = RelayEvents()

    /// The newest WebSocket protocol to offer; for the conformance suite.
    package var maxProtocol: UInt32?

    public init(
        server: String, word: String, transport: RelayTransport = .quic,
        serveToken: String? = nil, clientToken: String? = nil
    ) {
        self.server = server
        self.word = word
        self.transport = transport
        self.serveToken = serveToken
        self.clientToken = clientToken
    }
}

/// Talks to one relay hub about one tunnel: serves it, or connects
/// through it.
///
/// ```swift
/// let client = try RelayClient(.init(server: "https://hub.example", word: "k3f9-x2mq-7hpa"))
/// let connection = try await client.dial()
/// try await connection.write(Data("hello".utf8))
/// ```
///
/// Everything that waits ends with `CancellationError` when its task is
/// cancelled.
public final class RelayClient: Sendable {
    /// This package's version.
    public static let version = "0.1.0"

    private let ffi: FfiClient

    /// Checks the settings. Nothing is sent to the hub yet.
    public init(_ configuration: RelayConfiguration) throws {
        let c = configuration
        ffi = try translating {
            try FfiClient(
                config: FfiConfig(
                    server: c.server, word: c.word, transport: c.transport.ffi,
                    serveToken: c.serveToken, clientToken: c.clientToken, name: c.name, target: c.target,
                    agent: c.agent, caPem: c.trustedCertificates, maxProto: c.maxProtocol),
                events: EventSink(c.events))
        }
    }

    /// A new random word for a tunnel.
    public static func newWord() -> String { PFRelayBindings.newWord() }

    /// The tunnel's word, in its normal form.
    public var word: String { ffi.word() }

    // MARK: Connecting

    /// Opens one connection through the tunnel.
    ///
    /// The hub answers before the serving side does, so when that side
    /// cannot be reached, or cannot reach its target, the first read fails
    /// with ``RelayError/remote(_:)``.
    public func dial() async throws -> RelayConnection {
        try await RelayConnection(cancellable { [ffi] in try await ffi.dial(cancel: $0) })
    }

    /// Returns if someone serves the tunnel and the client token is right.
    public func check() async throws {
        try await cancellable { [ffi] in try await ffi.check(cancel: $0) }
    }

    /// Opens a local TCP port whose connections go through the tunnel, as
    /// `pf-client connect` does. Port 0 takes any free one.
    public func openLocalPort(_ port: UInt16 = 0, host: String = "127.0.0.1") async throws -> RelayLocalPort {
        let forwarder = try await cancellable { [ffi] _ in try await ffi.bindTcp(host: host, port: port) }
        return RelayLocalPort(forwarder)
    }

    /// Reports through ``RelayEvents/onTunnel`` whether the tunnel is up,
    /// until the task is cancelled.
    public func watch() async throws {
        try await cancellable { [ffi] in try await ffi.watch(cancel: $0) }
    }

    // MARK: Serving

    /// Registers the tunnel, and returns once it is registered. Whatever
    /// waiting may cure is retried; the rest is thrown. The listener stays
    /// registered, also after losing the hub, until it is closed.
    public func listen() async throws -> RelayListener {
        try await RelayListener(cancellable { [ffi] in try await ffi.listen(cancel: $0) })
    }

    /// Serves the tunnel to a TCP service such as `127.0.0.1:8080`, until
    /// the task is cancelled or the hub refuses for good.
    public func serveTCP(to target: String) async throws {
        try await cancellable { [ffi] in try await ffi.serveTcp(target: target, cancel: $0) }
    }

    /// Asks the hub for its version. Needs a serve token.
    public func probe() async throws -> RelayServerInfo {
        let info = try await cancellable { [ffi] in try await ffi.probe(cancel: $0) }
        let low = Int(info.protoMin)
        return RelayServerInfo(
            version: info.version, protocols: low...max(low, Int(info.protoMax)), tokenName: info.token)
    }

    // MARK: Connections

    public var statistics: RelayStatistics {
        let s = ffi.stats()
        return RelayStatistics(
            opened: s.opened, active: s.active, failed: s.failed, sent: s.sent, received: s.received)
    }

    /// The connections open now, forwarded ones included.
    public var connections: [RelayConnectionInfo] { ffi.connections().map(RelayConnectionInfo.init) }

    /// Drops an open connection; the far end hears the reason. False when
    /// there is no such connection.
    @discardableResult
    public func dropConnection(id: String, reason: String) -> Bool {
        ffi.dropConnection(id: id, reason: reason)
    }

    /// Closes the QUIC connection to the hub at once, ending what it
    /// carries; the next request opens a new one. Use it when the app
    /// returns from the background, where iOS may have killed the
    /// connection without telling. Does nothing over WebSocket.
    public func disconnect() { ffi.disconnect() }
}

/// A local TCP port that leads into a tunnel. It stays open until
/// ``close()``, or until the last reference to it is gone.
public final class RelayLocalPort: Sendable {
    public let host: String
    public let port: UInt16
    private let running: Task<Void, Error>

    init(_ forwarder: FfiForwarder) {
        host = forwarder.host()
        port = forwarder.port()
        running = Task { try await cancellable { try await forwarder.run(cancel: $0) } }
    }

    deinit { running.cancel() }

    /// Closes the port, and ends the connections that came through it.
    public func close() { running.cancel() }

    /// Waits until the port is closed; throws if it closed by a failure.
    public func waitUntilClosed() async throws {
        do { try await running.value } catch is CancellationError {}
    }
}

/// A tunnel being served. Loop over it for its connections:
///
/// ```swift
/// for try await connection in listener {
///     Task { await handle(connection) }
/// }
/// ```
///
/// The loop ends when the listener is closed.
public final class RelayListener: Sendable, AsyncSequence {
    public typealias Element = RelayConnection

    private let ffi: FfiListener

    init(_ ffi: FfiListener) { self.ffi = ffi }

    deinit { ffi.close() }

    /// Waits for the next connection. Throws ``RelayError/closed`` once the
    /// listener is closed. At most 128 connections wait to be accepted.
    public func accept() async throws -> RelayConnection {
        try await RelayConnection(cancellable { [ffi] in try await ffi.accept(cancel: $0) })
    }

    /// Whether the tunnel is registered with the hub right now.
    public var isUp: Bool { ffi.isUp() }

    /// Stops serving. Accepted connections stay open.
    public func close() { ffi.close() }

    public func makeAsyncIterator() -> Iterator { Iterator(listener: self) }

    public struct Iterator: AsyncIteratorProtocol {
        let listener: RelayListener

        public mutating func next() async throws -> RelayConnection? {
            do { return try await listener.accept() } catch RelayError.closed { return nil }
        }
    }
}

/// One connection through a tunnel: a stream of bytes each way.
///
/// One task may read while another writes. Letting go of it closes it.
public final class RelayConnection: Sendable {
    private let ffi: FfiConn
    /// The hub's id for the connection, the same on both ends.
    public let id: String

    init(_ ffi: FfiConn) {
        self.ffi = ffi
        id = ffi.info().id
    }

    public var info: RelayConnectionInfo { RelayConnectionInfo(ffi.info()) }

    /// Waits for data and returns what there is, up to `count` bytes, or nil
    /// once the far end has finished writing.
    public func read(upTo count: Int = 65536) async throws -> Data? {
        precondition(count > 0, "asked to read nothing")
        let max = UInt32(clamping: count)
        let data = try await cancellable { [ffi] in try await ffi.read(max: max, cancel: $0) }
        return data.isEmpty ? nil : data
    }

    /// Sends all of `data`, waiting while the far end is slow. If it is
    /// cancelled, part of the data may have been sent.
    public func write(_ data: Data) async throws {
        try await cancellable { [ffi] in try await ffi.write(data: data, cancel: $0) }
    }

    /// Tells the far end that no more data comes. Reading goes on.
    public func finishWriting() async throws {
        try await cancellable { [ffi] in try await ffi.finishWriting(cancel: $0) }
    }

    /// Sends what was written, then ends the connection. It is a clean end
    /// if the far end has finished writing too.
    public func close() async { try? await ffi.close() }

    /// Drops the connection; the far end hears the reason.
    public func fail(_ reason: String) async { await ffi.fail(reason: reason) }

    /// Why the connection failed, once that is known. Look at it after the
    /// end of the data: the reason can arrive just behind it.
    public var failure: RelayError? { ffi.failure().flatMap(RelayError.init) }
}
