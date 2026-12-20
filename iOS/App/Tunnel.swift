import Foundation
import PFRelay

/// Runs one profile: keeps its local port open, and tells whether the
/// tunnel behind it is up. Whatever breaks is tried again until `stop`.
@MainActor
final class Tunnel: ObservableObject {
    enum State: Equatable {
        case stopped
        case starting
        case up
        case down(String)
    }

    @Published private(set) var state = State.stopped
    @Published private(set) var since = Date()
    @Published private(set) var statistics: RelayStatistics?
    /// Bytes a second, to and from the other side.
    @Published private(set) var speed = (up: 0.0, down: 0.0)
    @Published private(set) var log: [LogLine] = []

    struct LogLine: Identifiable {
        let id: Int
        let time: Date
        let text: String
    }

    private var running: Task<Void, Never>?
    private var watching: Task<Void, Never>?
    private var client: RelayClient?
    private var lineCount = 0
    /// Tells the events of the client in use from those of one before it.
    private var generation = 0

    func start(_ profile: Profile) {
        stop()
        set(.starting)
        note("starting on \(profile.bind)")
        running = Task { [weak self] in
            var pause = 1.0
            while !Task.isCancelled {
                let began = Date()
                do {
                    try await self?.run(profile)
                } catch is CancellationError {
                    return
                } catch {
                    guard !Task.isCancelled else { return }
                    self?.failed("\(error)", retryingIn: pause)
                }
                if Date().timeIntervalSince(began) > 60 { pause = 1 }
                try? await Task.sleep(nanoseconds: UInt64(pause * 1e9))
                pause = min(pause * 2, 30)
            }
        }
    }

    func stop() {
        guard let running else { return }
        running.cancel()
        self.running = nil
        release()
        set(.stopped)
        note("stopped")
    }

    /// Looks at the tunnel now, not at the next turn: the network changed.
    func checkNow() {
        guard running != nil, let client else { return }
        watch(client)
    }

    /// Opens the port and returns, by throwing, only when that is over.
    private func run(_ profile: Profile) async throws {
        guard let address = profile.address else { throw RelayError.configuration("the local address is not valid") }
        generation += 1
        let mine = generation
        var configuration = profile.configuration
        configuration.events.onLog = { text in
            Task { @MainActor [weak self] in self?.note(text) }
        }
        configuration.events.onTunnel = { up, error in
            Task { @MainActor [weak self] in
                guard let self, self.generation == mine, self.running != nil else { return }
                self.set(up ? .up : .down(Self.explain(error)))
            }
        }
        let client = try RelayClient(configuration)
        defer { if generation == mine { release() } }
        let port = try await client.openLocalPort(address.port, host: address.host)
        self.client = client
        note("listening on \(port.host):\(port.port)")
        watch(client)
        let meter = Task { [weak self] in
            var last = client.statistics
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                let now = client.statistics
                self?.measured(now, since: last)
                last = now
            }
        }
        defer { meter.cancel() }
        try await withTaskCancellationHandler {
            try await port.waitUntilClosed()
        } onCancel: {
            port.close()
        }
        throw RelayError.io("the local port was closed")
    }

    private func watch(_ client: RelayClient) {
        watching?.cancel()
        watching = Task { try? await client.watch() }
    }

    private func release() {
        watching?.cancel()
        watching = nil
        client?.disconnect()
        client = nil
        speed = (0, 0)
    }

    private func measured(_ now: RelayStatistics, since last: RelayStatistics) {
        if statistics != now { statistics = now }
        let speed = (up: Double(now.sent - last.sent), down: Double(now.received - last.received))
        if speed != self.speed { self.speed = speed }
    }

    private func failed(_ why: String, retryingIn pause: Double) {
        set(.down(why))
        note("\(why); trying again in \(Int(pause)) s")
    }

    private func set(_ new: State) {
        guard new != state else { return }
        state = new
        since = Date()
        switch new {
        case .up: note("the tunnel is UP")
        case .down(let why): note("the tunnel is DOWN: \(why)")
        case .starting, .stopped: break
        }
    }

    private func note(_ text: String) {
        lineCount += 1
        log.append(LogLine(id: lineCount, time: Date(), text: text))
        if log.count > 300 { log.removeFirst(log.count - 300) }
    }

    private static func explain(_ error: RelayError?) -> String {
        switch error {
        case .accessDenied: return "nobody is serving this tunnel, or the word or client token is wrong"
        case .some(let error): return "\(error)"
        case nil: return "not reachable"
        }
    }
}
