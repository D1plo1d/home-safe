import SwiftUI

@main
struct HomeSecureApp: App {
    @State private var model = AppModel()
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            RootView(model: model)
                .onOpenURL { model.follow($0) }
                .onChange(of: phase) { _, now in model.phase(now) }
        }
    }
}
