import SwiftUI

@main
struct PFTunnelsApp: App {
    @StateObject private var model = Model.shared
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            TunnelList().environmentObject(model)
        }
        .onChange(of: phase) { phase in if phase == .active { model.beat() } }
    }
}
