import CoreLocation
import PFRelay
import SwiftUI

struct TunnelList: View {
    @EnvironmentObject var model: Model
    @State private var editing: Profile?

    var body: some View {
        NavigationStack {
            List {
                ForEach(model.profiles) { profile in
                    NavigationLink(value: profile.id) {
                        TunnelRow(profile: profile, tunnel: model.tunnel(profile.id))
                    }
                }
                .onDelete { for id in $0.map({ model.profiles[$0].id }) { model.delete(id) } }
                BackgroundSection(keeper: model.keeper)
            }
            .overlay {
                if model.profiles.isEmpty {
                    VStack(spacing: 8) {
                        Text("No tunnels yet").font(.headline)
                        Button("Add a tunnel") { editing = Profile() }
                    }
                }
            }
            .navigationTitle("PF Tunnels")
            .navigationDestination(for: UUID.self) { TunnelDetail(id: $0) }
            .toolbar {
                Button { editing = Profile() } label: { Label("Add a tunnel", systemImage: "plus") }
            }
            .sheet(item: $editing) { ProfileForm(profile: $0) }
            .alert("Something went wrong", isPresented: .constant(model.problem != nil)) {
                Button("OK") { model.problem = nil }
            } message: { Text(model.problem ?? "") }
        }
    }
}

struct BackgroundSection: View {
    @EnvironmentObject var model: Model
    @ObservedObject var keeper: BackgroundKeeper

    var body: some View {
        Section {
            Toggle("Keep running in the background", isOn: $model.keepRunning)
            if model.keepRunning && (keeper.permission == .denied || keeper.permission == .restricted) {
                Button("Allow location in Settings") {
                    if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                }
            }
        } footer: {
            Text("Uses the location permission, the only way iOS lets a tunnel stay open. The location is not stored or sent. Choose “Always”, and do not swipe the app away.")
        }
    }
}

struct StateDot: View {
    let state: Tunnel.State
    var body: some View {
        Circle().fill(color).frame(width: 10, height: 10).accessibilityLabel(state.label)
    }
    private var color: Color {
        switch state {
        case .stopped: return .gray
        case .starting: return .yellow
        case .up: return .green
        case .down: return .red
        }
    }
}

extension Tunnel.State {
    var label: String {
        switch self {
        case .stopped: return "Stopped"
        case .starting: return "Connecting"
        case .up: return "Up"
        case .down: return "Down, retrying"
        }
    }
}

struct TunnelRow: View {
    @EnvironmentObject var model: Model
    let profile: Profile
    @ObservedObject var tunnel: Tunnel

    var body: some View {
        HStack(spacing: 12) {
            StateDot(state: tunnel.state)
            VStack(alignment: .leading, spacing: 2) {
                Text(profile.title).font(.headline)
                Text("\(profile.bind) · \(profile.transport.label) · \(tunnel.state.label)")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            RunToggle(profile: profile)
        }
    }
}

struct RunToggle: View {
    @EnvironmentObject var model: Model
    let profile: Profile
    var body: some View {
        Toggle("Run \(profile.title)", isOn: Binding(
            get: { profile.enabled }, set: { model.setRunning($0, profile.id) }
        )).labelsHidden()
    }
}

struct TunnelDetail: View {
    @EnvironmentObject var model: Model
    let id: UUID
    @State private var editing: Profile?

    var body: some View {
        if let profile = model.profile(id) {
            TunnelStatus(profile: profile, tunnel: model.tunnel(id))
                .navigationTitle(profile.title)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar { Button("Edit") { editing = profile } }
                .sheet(item: $editing) { ProfileForm(profile: $0) }
        }
    }
}

struct TunnelStatus: View {
    let profile: Profile
    @ObservedObject var tunnel: Tunnel

    var body: some View {
        List {
            Section {
                HStack {
                    StateDot(state: tunnel.state)
                    Text(tunnel.state.label)
                    Spacer()
                    if tunnel.state != .stopped {
                        Text(tunnel.since, style: .relative).foregroundStyle(.secondary).monospacedDigit()
                    }
                    RunToggle(profile: profile)
                }
                if case .down(let why) = tunnel.state { Text(why).font(.callout).foregroundStyle(.red) }
                LabeledContent("Local address", value: profile.bind)
                LabeledContent("Server", value: profile.url)
            }
            if let s = tunnel.statistics {
                Section("Traffic") {
                    LabeledContent("Uploaded", value: "\(bytes(s.sent)) (\(bytes(Int64(tunnel.speed.up)))/s)")
                    LabeledContent("Downloaded", value: "\(bytes(s.received)) (\(bytes(Int64(tunnel.speed.down)))/s)")
                    LabeledContent("Connections", value: "\(s.active) open, \(s.opened) in all, \(s.failed) failed")
                }
            }
            Section("Log") {
                ForEach(tunnel.log.reversed()) { line in
                    VStack(alignment: .leading) {
                        Text(line.time, style: .time).font(.caption2).foregroundStyle(.secondary)
                        Text(line.text).font(.caption.monospaced()).textSelection(.enabled)
                    }
                }
            }
        }
    }

    private func bytes(_ n: Int64) -> String { ByteCountFormatter.string(fromByteCount: n, countStyle: .binary) }
}

struct ProfileForm: View {
    @EnvironmentObject var model: Model
    @Environment(\.dismiss) private var dismiss
    @State var profile: Profile
    @State private var problem: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Name (optional)", text: $profile.name)
                }
                Section("Tunnel") {
                    TextField("https://hub.example.com/", text: $profile.url).keyboardType(.URL)
                    TextField("Word, like k3f9-x2mq-7hpa", text: $profile.word)
                    SecureField("Client token (if it has one)", text: $profile.clientToken)
                    Picker("Transport", selection: $profile.transport) {
                        ForEach(Profile.Transport.allCases) { Text($0.label).tag($0) }
                    }
                }
                Section {
                    TextField("127.0.0.1:1194", text: $profile.bind).keyboardType(.numbersAndPunctuation)
                } header: { Text("Local address") } footer: {
                    Text("Other apps on this phone connect here. A port alone means 127.0.0.1.")
                }
                if let problem { Text(problem).foregroundStyle(.red) }
            }
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .navigationTitle(model.profile(profile.id) == nil ? "New tunnel" : "Edit tunnel")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) { Button("Save", action: save) }
            }
        }
    }

    private func save() {
        problem = profile.problem ?? taken
        guard problem == nil else { return }
        model.put(profile)
        dismiss()
    }

    private var taken: String? {
        model.profiles.first { $0.id != profile.id && $0.address?.port == profile.address?.port }
            .map { "\($0.title) uses that port already." }
    }
}
