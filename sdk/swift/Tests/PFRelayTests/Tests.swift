import XCTest

@testable import PFRelay

/// What the conformance suite cannot see: errors and cancellation as Swift
/// gets them. Nothing here leaves the machine.
final class PFRelayTests: XCTestCase {
    /// A port of this machine where nothing listens.
    private func client(_ transport: RelayTransport, events: RelayEvents = .init()) throws -> RelayClient {
        var c = RelayConfiguration(server: "https://127.0.0.1:9", word: "K3F9-x2mq-7hpa", transport: transport)
        c.events = events
        return try RelayClient(c)
    }

    func testWords() throws {
        XCTAssertEqual(try client(.quic).word, "k3f9-x2mq-7hpa")
        XCTAssertEqual(RelayClient.newWord().split(separator: "-").map(\.count), [4, 4, 4])
        XCTAssertEqual(RelayTransport.webSocket.protocols, "0-2")
        XCTAssertEqual(RelayTransport.quic.protocols, "3-3")
    }

    func testBadSettingsAreRefusedAtOnce() {
        for (server, word) in [("http://hub.example", "k3f9-x2mq-7hpa"), ("https://hub.example", "short")] {
            for transport in RelayTransport.allCases {
                XCTAssertThrowsError(try RelayClient(.init(server: server, word: word, transport: transport))) {
                    guard case RelayError.configuration(let why) = $0 else { return XCTFail("\($0)") }
                    XCTAssertFalse(why.isEmpty)
                    XCTAssertTrue(RelayError.configuration(why).isFinal)
                }
            }
        }
    }

    func testAHubThatCannotBeReached() async throws {
        for transport in RelayTransport.allCases {
            do {
                _ = try await client(transport).dial()
                XCTFail("dialed nothing")
            } catch let error as RelayError {
                XCTAssertFalse(error.isFinal, "\(error)")
            }
        }
    }

    /// Each of these would wait for ever: the hub is never there, and the
    /// local port is never closed.
    func testCancellationEndsEveryWait() async throws {
        for transport in RelayTransport.allCases {
            let client = try client(transport)
            let waits: [(String, @Sendable () async throws -> Void)] = [
                ("listen", { _ = try await client.listen() }),
                ("serveTCP", { try await client.serveTCP(to: "127.0.0.1:9") }),
                ("watch", { try await client.watch() }),
            ]
            for (name, wait) in waits {
                let task = Task { try await wait() }
                try await Task.sleep(nanoseconds: 200_000_000)
                let cancelled = Date()
                task.cancel()
                do {
                    try await task.value
                    XCTFail("\(name) returned")
                } catch { XCTAssertTrue(error is CancellationError, "\(name): \(error)") }
                XCTAssertLessThan(Date().timeIntervalSince(cancelled), 1, name)
            }
        }
    }

    func testALocalPortClosesAndCanBeOpenedAgain() async throws {
        let client = try client(.quic)
        let first = try await client.openLocalPort()
        XCTAssertNotEqual(first.port, 0)
        do {
            _ = try await client.openLocalPort(first.port)
            XCTFail("the port was free")
        } catch let error as RelayError {
            guard case .io = error else { return XCTFail("\(error)") }
        }
        first.close()
        try await first.waitUntilClosed()
        let second = try await client.openLocalPort(first.port)
        XCTAssertEqual(second.port, first.port)
        second.close()
    }

    func testWatchReportsATunnelThatIsDown() async throws {
        let down = expectation(description: "down")
        var events = RelayEvents()
        events.onTunnel = { up, error in if !up, error != nil { down.fulfill() } }
        let client = try client(.webSocket, events: events)
        let watching = Task { try await client.watch() }
        await fulfillment(of: [down], timeout: 5)
        watching.cancel()
    }
}
