import Foundation
import PFRelayBindings

/// How a client reaches the hub. The two work together: a tunnel served
/// over one can be reached over the other.
public enum RelayTransport: String, Sendable, CaseIterable {
    /// QUIC, over UDP. The hub must offer it (pf-simple 0.16.0 or later).
    /// Where UDP is blocked it fails to connect; it does not fall back.
    case quic
    /// WebSocket, over HTTPS. Works wherever a web page does.
    case webSocket

    /// The tunnel protocols this transport speaks, such as `0-2`.
    public var protocols: String { PFRelayBindings.protocols(transport: ffi) }

    var ffi: FfiTransport {
        switch self {
        case .quic: return .quic
        case .webSocket: return .webSocket
        }
    }
}

/// Everything that can go wrong. A cancelled task throws
/// `CancellationError` instead.
public enum RelayError: Error, Equatable, Sendable {
    /// A setting is not acceptable.
    case configuration(String)
    /// The hub refused a token or a word.
    case accessDenied
    /// The hub, or a proxy in front of it, refused with this HTTP status.
    case status(Int, String)
    /// There is no relay hub at this address.
    case noRelay(String)
    /// The hub is too old for what was asked.
    case hubTooOld(String)
    /// The far end or the hub dropped the connection, for this reason. The
    /// text comes from the other side: treat it as untrusted.
    case remote(String)
    /// This side dropped the connection, for this reason.
    case dropped(String)
    /// The link to the hub broke.
    case link(String)
    /// The hub answered something that is not the protocol.
    case protocolViolation(String)
    /// TLS failed, for instance a certificate that does not verify.
    case tls(String)
    /// This side closed the connection or listener.
    case closed
    /// Something else, such as a local port that is taken.
    case io(String)

    /// Whether trying again cannot help.
    public var isFinal: Bool {
        switch self {
        case .configuration, .accessDenied, .noRelay, .hubTooOld: return true
        case .status(let code, _): return (400..<500).contains(code) && code != 408 && code != 429
        default: return false
        }
    }

    init?(_ error: FfiError) {
        switch error {
        case .Config(let reason): self = .configuration(reason)
        case .AccessDenied: self = .accessDenied
        case .Status(let code, let reason): self = .status(Int(code), reason)
        case .NoRelay(let reason): self = .noRelay(reason)
        case .HubTooOld(let reason): self = .hubTooOld(reason)
        case .Remote(let reason): self = .remote(reason)
        case .Dropped(let reason): self = .dropped(reason)
        case .Link(let reason): self = .link(reason)
        case .Protocol(let reason): self = .protocolViolation(reason)
        case .Tls(let reason): self = .tls(reason)
        case .Closed: self = .closed
        case .Io(let reason): self = .io(reason)
        case .Cancelled: return nil
        }
    }
}

extension RelayError: LocalizedError, CustomStringConvertible {
    public var description: String {
        switch self {
        case .accessDenied: return "access denied"
        case .closed: return "closed"
        case .dropped(let reason): return "dropped by this side: \(reason)"
        case .status(_, let text), .configuration(let text), .noRelay(let text), .hubTooOld(let text),
            .remote(let text), .link(let text), .protocolViolation(let text), .tls(let text), .io(let text):
            return text
        }
    }

    public var errorDescription: String? { description }
}

/// Which end of the tunnel a connection belongs to.
public enum RelaySide: String, Sendable {
    /// Opened by ``RelayClient/dial()``.
    case connect
    /// Brought in by a ``RelayListener``.
    case serve
}

/// A snapshot of one connection.
public struct RelayConnectionInfo: Sendable, Equatable, Identifiable {
    /// The hub's id for the connection, the same on both ends.
    public let id: String
    public let side: RelaySide
    public let opened: Date
    /// Bytes sent into the tunnel.
    public let sent: Int64
    /// Bytes received from the tunnel.
    public let received: Int64
    /// This end has finished writing.
    public let finishedWriting: Bool
    /// The far end has finished writing.
    public let farEndFinished: Bool

    init(_ info: FfiConnInfo) {
        id = info.id
        side = info.side == .connect ? .connect : .serve
        opened = Date(timeIntervalSince1970: info.opened)
        sent = info.sent
        received = info.received
        finishedWriting = info.wroteEof
        farEndFinished = info.readEof
    }
}

/// A client's connections since it was made.
public struct RelayStatistics: Sendable, Equatable {
    public let opened: UInt64
    /// Open now.
    public let active: UInt64
    /// Ended with an error.
    public let failed: UInt64
    /// Bytes sent into the tunnel.
    public let sent: Int64
    /// Bytes received from the tunnel.
    public let received: Int64
}

/// The hub's answer to ``RelayClient/probe()``.
public struct RelayServerInfo: Sendable, Equatable {
    /// The hub's program version.
    public let version: String
    /// The WebSocket tunnel protocols it speaks.
    public let protocols: ClosedRange<Int>
    /// The name of the serve token that asked.
    public let tokenName: String
}

/// Handlers for what happens in a client; all optional.
///
/// They are called synchronously on the library's own threads: return
/// quickly, do not block, and hop to the main actor to touch the UI.
public struct RelayEvents: Sendable {
    /// The tunnel was registered with the hub, or lost its registration.
    public var onServing: (@Sendable (_ up: Bool) -> Void)?
    /// What ``RelayClient/watch()`` found: the first result and each change.
    public var onTunnel: (@Sendable (_ up: Bool, _ error: RelayError?) -> Void)?
    public var onOpen: (@Sendable (RelayConnectionInfo) -> Void)?
    /// Once for each `onOpen`, with the final figures; no error after a
    /// clean finish.
    public var onClose: (@Sendable (RelayConnectionInfo, RelayError?) -> Void)?
    /// This side refused a connection: the target could not be reached, or
    /// too many were waiting to be accepted.
    public var onRefuse: (@Sendable (_ id: String, _ reason: String) -> Void)?
    /// What the client has to say about registrations and retries.
    public var onLog: (@Sendable (String) -> Void)?

    public init() {}
}

final class EventSink: FfiEvents {
    private let events: RelayEvents

    init(_ events: RelayEvents) { self.events = events }

    func serving(up: Bool) { events.onServing?(up) }
    func tunnel(up: Bool, error: FfiError?) { events.onTunnel?(up, error.flatMap(RelayError.init)) }
    func opened(connection: FfiConnInfo) { events.onOpen?(RelayConnectionInfo(connection)) }
    func closed(connection: FfiConnInfo, error: FfiError?) {
        events.onClose?(RelayConnectionInfo(connection), error.flatMap(RelayError.init))
    }
    func refused(id: String, reason: String) { events.onRefuse?(id, reason) }
    func log(message: String) { events.onLog?(message) }
}

/// Turns the bindings' errors into the public ones.
func translating<T>(_ body: () throws -> T) throws -> T {
    do { return try body() } catch let e as FfiError { throw publicError(e) }
}

private func publicError(_ e: FfiError) -> Error { RelayError(e) ?? CancellationError() }

/// Runs something that may wait, ending the wait when the task is
/// cancelled: Rust cannot see that by itself.
func cancellable<T: Sendable>(_ body: @Sendable (Cancel) async throws -> T) async throws -> T {
    try Task.checkCancellation()
    let cancel = Cancel()
    do {
        return try await withTaskCancellationHandler {
            try await body(cancel)
        } onCancel: {
            cancel.cancel()
        }
    } catch let e as FfiError {
        throw publicError(e)
    }
}
