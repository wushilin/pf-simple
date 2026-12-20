import Foundation
import PFRelay

/// One tunnel and the local address that leads into it.
struct Profile: Codable, Identifiable, Equatable {
    var id = UUID()
    var name = ""
    var url = ""
    var word = ""
    var clientToken = ""
    /// `host:port`, or a port alone for 127.0.0.1.
    var bind = ""
    var transport = Transport.quic
    /// Started, and to be started again with the app.
    var enabled = false

    enum Transport: String, Codable, CaseIterable, Identifiable {
        case quic, websocket
        var id: Self { self }
        var label: String { self == .quic ? "QUIC" : "WebSocket" }
        var relay: RelayTransport { self == .quic ? .quic : .webSocket }
    }

    var title: String { name.isEmpty ? (URL(string: url)?.host ?? "Tunnel") : name }

    /// The host and port to listen on, or nil when `bind` is neither form.
    var address: (host: String, port: UInt16)? {
        let text = bind.trimmingCharacters(in: .whitespaces)
        if let port = UInt16(text), port > 0 { return ("127.0.0.1", port) }
        guard let colon = text.lastIndex(of: ":"), let port = UInt16(text[text.index(after: colon)...]), port > 0
        else { return nil }
        let host = text[..<colon].trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        return host.isEmpty ? nil : (host, port)
    }

    var configuration: RelayConfiguration {
        func clean(_ s: String) -> String { s.trimmingCharacters(in: .whitespacesAndNewlines) }
        var c = RelayConfiguration(
            server: clean(url), word: clean(word), transport: transport.relay,
            clientToken: clean(clientToken).isEmpty ? nil : clean(clientToken))
        c.agent = "pf-tunnels-ios \(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "")"
        return c
    }

    /// What is wrong with it, in words, or nil.
    var problem: String? {
        guard address != nil else { return "The local address is a port, such as 1194, or host:port." }
        do { _ = try RelayClient(configuration) } catch { return "\(error)" }
        return nil
    }
}

/// The profiles, in a file that is encrypted until the phone is first
/// unlocked after it starts.
enum ProfileFile {
    static var url: URL {
        let folder = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return folder.appendingPathComponent("profiles.json")
    }

    static func load() throws -> [Profile] {
        guard FileManager.default.fileExists(atPath: url.path) else { return [] }
        return try JSONDecoder().decode([Profile].self, from: Data(contentsOf: url))
    }

    static func save(_ profiles: [Profile]) throws {
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try JSONEncoder().encode(profiles).write(
            to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }
}
