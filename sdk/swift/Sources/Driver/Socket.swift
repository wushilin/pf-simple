import Dispatch
import Foundation

#if canImport(Glibc)
import Glibc
private let streamType = Int32(SOCK_STREAM.rawValue)
#else
import Darwin
private let streamType = SOCK_STREAM
#endif

struct SocketError: Error, CustomStringConvertible {
    let description: String
    init(_ what: String) { description = "\(what): \(String(cString: strerror(errno)))" }
}

/// A plain IPv4 TCP socket for the driver: blocking calls, each direction on
/// a queue of its own, so nothing blocks Swift's own threads.
final class Socket: @unchecked Sendable {
    private let fd: Int32
    private let reads = DispatchQueue(label: "socket.reads")
    private let writes = DispatchQueue(label: "socket.writes")

    private init(_ fd: Int32) {
        self.fd = fd
        var on: Int32 = 1
        setsockopt(fd, Int32(IPPROTO_TCP), TCP_NODELAY, &on, socklen_t(MemoryLayout<Int32>.size))
    }

    deinit { close(fd) }

    private static func address(_ host: String, _ port: UInt16) throws -> sockaddr_in {
        var a = sockaddr_in()
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = port.bigEndian
        guard inet_pton(AF_INET, host, &a.sin_addr) == 1 else {
            errno = EINVAL
            throw SocketError(host)
        }
        return a
    }

    private static func with<T>(_ a: inout sockaddr_in, _ body: (UnsafeMutablePointer<sockaddr>, socklen_t) -> T) -> T {
        withUnsafeMutablePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
    }

    static func connect(host: String, port: UInt16) async throws -> Socket {
        var a = try address(host, port)
        let s = Socket(socket(AF_INET, streamType, 0))
        return try await s.run(on: s.writes) {
            guard with(&a, { Foundation.connect(s.fd, $0, $1) }) == 0 else { throw SocketError("connect") }
            return s
        }
    }

    static func listen(host: String, port: UInt16) throws -> Socket {
        var a = try address(host, port)
        let s = Socket(socket(AF_INET, streamType, 0))
        var on: Int32 = 1
        setsockopt(s.fd, SOL_SOCKET, SO_REUSEADDR, &on, socklen_t(MemoryLayout<Int32>.size))
        guard with(&a, { bind(s.fd, $0, $1) }) == 0, Foundation.listen(s.fd, 512) == 0 else { throw SocketError("listen") }
        return s
    }

    var localPort: UInt16 {
        var a = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = Socket.with(&a) { p, _ in getsockname(fd, p, &length) }
        return UInt16(bigEndian: a.sin_port)
    }

    private func run<T: Sendable>(on queue: DispatchQueue, _ body: @escaping () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { c in queue.async { c.resume(with: Result(catching: body)) } }
    }

    func accept() async throws -> Socket {
        try await run(on: reads) { [self] in
            while true {
                let n = Foundation.accept(fd, nil, nil)
                if n >= 0 { return Socket(n) }
                if errno != EINTR && errno != ECONNABORTED { throw SocketError("accept") }
            }
        }
    }

    /// What has arrived, or nil at the end.
    func read() async throws -> Data? {
        try await run(on: reads) { [self] in
            var buffer = [UInt8](repeating: 0, count: 65536)
            while true {
                let n = recv(fd, &buffer, buffer.count, 0)
                if n > 0 { return Data(buffer[0..<n]) }
                if n == 0 { return nil }
                if errno != EINTR { throw SocketError("read") }
            }
        }
    }

    func write(_ data: Data) async throws {
        try await run(on: writes) { [self] in
            try data.withUnsafeBytes { raw in
                var sent = 0
                while sent < raw.count {
                    let n = send(fd, raw.baseAddress! + sent, raw.count - sent, 0)
                    if n >= 0 { sent += n } else if errno != EINTR { throw SocketError("write") }
                }
            }
        }
    }

    func finishWriting() { shutdown(fd, Int32(SHUT_WR)) }

    /// Ends both directions, waking whatever waits on them.
    func abort() { shutdown(fd, Int32(SHUT_RDWR)) }
}
