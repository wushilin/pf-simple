import Foundation
import Network
import SwiftUI

/// All profiles and the tunnels that run them.
@MainActor
final class Model: ObservableObject {
    static let shared = Model()

    @Published private(set) var profiles: [Profile] = []
    @Published var problem: String?
    @AppStorage("keepRunning") var keepRunning = true { didSet { updateKeeper() } }

    let keeper = BackgroundKeeper()
    private var tunnels: [UUID: Tunnel] = [:]
    private let network = NWPathMonitor()
    private var interfaces: [String]?
    private var lastBeat = Date()

    private init() {
        do { profiles = try ProfileFile.load() } catch {
            // Not overwritten until a change is saved.
            problem = "The saved tunnels could not be read: \(error.localizedDescription)"
        }
        for profile in profiles where profile.enabled { tunnel(profile.id).start(profile) }
        updateKeeper()
        network.pathUpdateHandler = { path in
            let names = path.status == .satisfied ? path.availableInterfaces.map(\.name) : []
            Task { @MainActor in Model.shared.networkChanged(names) }
        }
        network.start(queue: .main)
        Task { [weak self] in
            while true {
                try? await Task.sleep(nanoseconds: 5_000_000_000)
                self?.beat()
            }
        }
    }

    func tunnel(_ id: UUID) -> Tunnel {
        if let t = tunnels[id] { return t }
        let t = Tunnel()
        tunnels[id] = t
        return t
    }

    func profile(_ id: UUID) -> Profile? { profiles.first { $0.id == id } }

    func setRunning(_ on: Bool, _ id: UUID) {
        guard let i = profiles.firstIndex(where: { $0.id == id }) else { return }
        profiles[i].enabled = on
        save()
        if on { tunnel(id).start(profiles[i]) } else { tunnel(id).stop() }
        updateKeeper()
    }

    /// Adds or replaces a profile; a running one starts again with it.
    func put(_ profile: Profile) {
        if let i = profiles.firstIndex(where: { $0.id == profile.id }) {
            guard profiles[i] != profile else { return }
            profiles[i] = profile
        } else {
            profiles.append(profile)
        }
        save()
        if profile.enabled { tunnel(profile.id).start(profile) }
    }

    func delete(_ id: UUID) {
        tunnels.removeValue(forKey: id)?.stop()
        profiles.removeAll { $0.id == id }
        save()
        updateKeeper()
    }

    private func save() {
        do { try ProfileFile.save(profiles) } catch {
            problem = "The tunnels could not be saved: \(error.localizedDescription)"
        }
    }

    private func updateKeeper() { keeper.set(keepRunning && profiles.contains(where: \.enabled)) }

    private func networkChanged(_ names: [String]) {
        defer { interfaces = names }
        guard let before = interfaces, before != names, !names.isEmpty else { return }
        for t in tunnels.values { t.checkNow() }
    }

    /// Called every few seconds. A long gap means iOS had suspended the app,
    /// which may kill its sockets without a word: start everything afresh.
    func beat() {
        let gap = Date().timeIntervalSince(lastBeat)
        lastBeat = Date()
        guard gap > 30 else { return }
        for profile in profiles where profile.enabled { tunnel(profile.id).start(profile) }
    }
}
