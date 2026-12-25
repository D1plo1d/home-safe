import SwiftUI

@main
struct HomeSecureApp: App {
    @State private var model: AppModel?
    @State private var early: URL?
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            Group {
                if let model {
                    RootView(model: model)
                } else {
                    ZStack { Color.ground.ignoresSafeArea(); Mark() }
                }
            }
            // The model makes the web view, and one that was made before the app had a
            // window ends the app at the first touch (UIKit of iOS 26).
            .background(InWindow {
                guard model == nil else { return }
                model = AppModel()
                if let early { model?.follow(early) }
                early = nil
            })
            .onOpenURL { url in if let model { model.follow(url) } else { early = url } }
            .onChange(of: phase) { _, now in model?.phase(now) }
        }
    }
}

/// Says when it is in a window.
private struct InWindow: UIViewRepresentable {
    let there: () -> Void

    final class Probe: UIView {
        var there: () -> Void = {}
        override func didMoveToWindow() {
            super.didMoveToWindow()
            // Not in the middle of putting views up.
            if window != nil { Task { there() } }
        }
    }

    func makeUIView(context: Context) -> Probe {
        let probe = Probe()
        probe.isUserInteractionEnabled = false
        probe.there = there
        return probe
    }

    func updateUIView(_ probe: Probe, context: Context) { probe.there = there }
}
