// The conformance driver of the Swift SDK: the program the pf-simple
// conformance suite runs to put the SDK through its cases. It uses the SDK
// as an application would. See conformance/README.md.
//
// --transport quic|websocket (or $PFRELAY_TRANSPORT) picks the transport,
// and so whether it is tested as a protocol 0-2 or a protocol 3 SDK.

import Dispatch
import Foundation
import PFRelay

let usageText = """
    usage:
      pfrelay-driver serve   --server URL --ca FILE --word WORD --target HOST:PORT [--serve-token T] [--client-token T] [--name NAME] [--mode listen|forward] [--no-accept]
      pfrelay-driver connect --server URL --ca FILE --word WORD --listen HOST:PORT [--client-token T] [--mode listen|forward]
      pfrelay-driver check   --server URL --ca FILE --word WORD [--client-token T]
      pfrelay-driver version --server URL --ca FILE --serve-token T
      pfrelay-driver protocols
    Every command also takes --transport quic|websocket, and over websocket
    --proto-max N (0: announce no protocol).
    """

enum Command: String { case serve, connect, check, version, protocols }
enum Mode: String { case listen, forward }
enum Query: String { case stats, conns, drop }
enum Outcome: String { case ok, failed }
enum Flag: String {
    case server, ca, word, target, listen, name, mode, transport
    case serveToken = "serve-token"
    case clientToken = "client-token"
    case noAccept = "no-accept"
    case protoMax = "proto-max"
}

let dropReason = "dropped by the conformance suite"
let targetUnreachable = "the serving side could not reach its target"

let outputLock = NSLock()

/// Prints one line on stdout, whole, at once.
func say(_ line: String) {
    outputLock.lock()
    defer { outputLock.unlock() }
    FileHandle.standardOutput.write(Data((line + "\n").utf8))
}

func note(_ line: String) { FileHandle.standardError.write(Data((line + "\n").utf8)) }

/// Ends the program. Not with exit(), which waits for the stdin that
/// answerQueries is reading; nothing here is buffered.
func leave(_ code: Int32) -> Never { _exit(code) }

func quit(_ code: Int32, _ message: String) -> Never {
    note(message)
    leave(code)
}

func usage(_ message: String) -> Never { quit(2, message + "\n" + usageText) }

/// Exits with the code the suite expects for `error`.
func quit(for error: Error) -> Never {
    let code: Int32
    switch error as? RelayError {
    case .hubTooOld: code = 3
    case .accessDenied: code = 4
    case .configuration: code = 2
    default: code = 1
    }
    quit(code, "\(error)")
}

func parseFlags(_ arguments: ArraySlice<String>) -> [Flag: String] {
    var flags: [Flag: String] = [:]
    var rest = arguments
    while let argument = rest.popFirst() {
        guard argument.hasPrefix("--") else { usage("unexpected argument \(argument)") }
        let parts = argument.dropFirst(2).split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        guard let flag = Flag(rawValue: String(parts[0])) else { usage("unknown flag \(argument)") }
        if parts.count == 2 {
            flags[flag] = String(parts[1])
        } else if flag == .noAccept {
            flags[flag] = "true"
        } else if let value = rest.popFirst() {
            flags[flag] = value
        } else {
            usage("\(argument) needs a value")
        }
    }
    return flags
}

func hostPort(_ text: String) -> (host: String, port: UInt16) {
    guard let colon = text.lastIndex(of: ":"), let port = UInt16(text[text.index(after: colon)...]) else {
        usage("\(text) is not HOST:PORT")
    }
    return (String(text[..<colon]), port)
}

/// Copies both ways, passing half-closes on, until both directions are done
/// or one fails. A failure ends both ends, with a reason for the far one.
func pipe(_ tcp: Socket, _ connection: RelayConnection) async {
    do {
        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask {
                while let data = try await tcp.read() { try await connection.write(data) }
                try await connection.finishWriting()
            }
            group.addTask {
                while let data = try await connection.read() { try await tcp.write(data) }
                tcp.finishWriting()
            }
            do {
                while try await group.next() != nil {}
            } catch {
                // Wakes the other direction, whichever side it waits on.
                tcp.abort()
                group.cancelAll()
                throw error
            }
        }
        await connection.close()
    } catch {
        await connection.fail("\(error)")
    }
}

func serve(_ client: RelayClient, target: String, accepting: Bool) async throws {
    let (host, port) = hostPort(target)
    let listener = try await client.listen()  // its registration says ready
    guard accepting else {
        while true { try await Task.sleep(nanoseconds: 3_600_000_000_000) }
    }
    for try await connection in listener {
        Task {
            do {
                await pipe(try await Socket.connect(host: host, port: port), connection)
            } catch {
                await connection.fail(targetUnreachable)
            }
        }
    }
}

func connect(_ client: RelayClient, on listener: Socket) async throws {
    while true {
        let tcp = try await listener.accept()
        Task {
            do { await pipe(tcp, try await client.dial()) } catch { note("dial: \(error)") }
        }
    }
}

func json(_ value: Any) -> String {
    let data = try! JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed, .sortedKeys])
    return String(decoding: data, as: UTF8.self)
}

/// Answers the suite's queries on stdin, one line each.
func answerQueries(_ client: RelayClient) {
    while let line = readLine() {
        let words = line.split(separator: " ").map(String.init)
        guard let first = words.first, let query = Query(rawValue: first) else { continue }
        let answer: Any
        switch query {
        case .stats:
            let s = client.statistics
            answer = ["opened": s.opened, "active": s.active, "failed": s.failed, "sent": s.sent, "received": s.received] as [String: Any]
        case .conns:
            answer = client.connections.map {
                ["id": $0.id, "side": $0.side.rawValue, "sent": $0.sent, "received": $0.received] as [String: Any]
            }
        case .drop:
            answer = words.count > 1 && client.dropConnection(id: words[1], reason: dropReason)
        }
        say("\(query.rawValue) \(json(answer))")
    }
}

final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func first() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        defer { done = true }
        return !done
    }
}

// MARK: The program

guard let command = CommandLine.arguments.dropFirst().first.flatMap(Command.init) else { usage("no command") }
let flags = parseFlags(CommandLine.arguments.dropFirst(2))
func required(_ flag: Flag) -> String {
    guard let value = flags[flag], !value.isEmpty else { usage("--\(flag.rawValue) is required") }
    return value
}

let transportName = flags[.transport] ?? ProcessInfo.processInfo.environment["PFRELAY_TRANSPORT"] ?? "websocket"
guard let transport = RelayTransport.allCases.first(where: { $0.rawValue.lowercased() == transportName.lowercased() })
else { usage("unknown transport \(transportName)") }
if command == .protocols {
    say(transport.protocols)
    leave(0)
}
guard let mode = Mode(rawValue: flags[.mode] ?? Mode.listen.rawValue) else { usage("unknown mode") }

// version needs no word, but a client is made with one.
var configuration = RelayConfiguration(
    server: required(.server), word: flags[.word] ?? "aaaa-bbbb-cccc", transport: transport,
    serveToken: flags[.serveToken].flatMap { $0.isEmpty ? nil : $0 },
    clientToken: flags[.clientToken].flatMap { $0.isEmpty ? nil : $0 })
configuration.name = flags[.name] ?? "conformance"
configuration.target = flags[.target]
configuration.agent += " conformance"
if let ca = flags[.ca] {
    guard let pem = FileManager.default.contents(atPath: ca) else { usage("cannot read \(ca)") }
    configuration.trustedCertificates = pem
}
if let text = flags[.protoMax] {
    guard let n = UInt32(text) else { usage("--proto-max needs a number") }
    configuration.maxProtocol = n
}
configuration.events.onLog = { note($0) }
configuration.events.onOpen = { say("opened \($0.id) \($0.side.rawValue)") }
configuration.events.onClose = { info, error in
    if let error { note("connection \(info.id) failed: \(error)") }
    let outcome: Outcome = error == nil ? .ok : .failed
    say("closed \(info.id) \(info.sent) \(info.received) \(outcome.rawValue)")
}
configuration.events.onRefuse = { id, _ in say("refused \(id)") }
if command == .serve {
    let ready = Once()
    configuration.events.onServing = { up in if up, ready.first() { say("ready") } }
}
if command == .connect {
    configuration.events.onTunnel = { up, _ in say(up ? "tunnel up" : "tunnel down") }
}

let client: RelayClient
do { client = try RelayClient(configuration) } catch { quit(for: error) }

signal(SIGPIPE, SIG_IGN)
signal(SIGTERM, SIG_IGN)
let terminated = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .global())
terminated.setEventHandler { leave(0) }
terminated.resume()

if command == .serve || command == .connect {
    Thread.detachNewThread { answerQueries(client) }
}

do {
    switch command {
    case .protocols: break
    case .check: try await client.check()
    case .version:
        let info = try await client.probe()
        say(json([
            "version": info.version, "protoMin": info.protocols.lowerBound,
            "protoMax": info.protocols.upperBound, "token": info.tokenName,
        ] as [String: Any]))
    case .serve:
        let target = required(.target)
        if mode == .forward {
            try await client.serveTCP(to: target)
        } else {
            try await serve(client, target: target, accepting: flags[.noAccept] == nil)
        }
    case .connect:
        let (host, port) = hostPort(required(.listen))
        if mode == .forward {
            let local = try await client.openLocalPort(port, host: host)
            say("listening \(local.host):\(local.port)")
            Task { try await client.watch() }
            try await local.waitUntilClosed()
        } else {
            let listener = try Socket.listen(host: host, port: port)
            say("listening \(host):\(listener.localPort)")
            Task { try await client.watch() }
            try await connect(client, on: listener)
        }
    }
} catch {
    quit(for: error)
}
leave(0)
