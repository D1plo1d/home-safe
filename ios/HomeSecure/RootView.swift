import SwiftUI
import WebKit

struct RootView: View {
    @Bindable var model: AppModel

    var body: some View {
        ZStack {
            Color.ground.ignoresSafeArea()
            // The page stays where it is, so that nothing starts over.
            VStack(spacing: 0) {
                if onPage { bar }
                EngineView(view: model.engine.view)
                    .ignoresSafeArea(.container, edges: .bottom)
            }
            .opacity(onPage ? 1 : 0)
            .accessibilityHidden(!onPage)
            if model.screen == .home {
                PlacesView(model: model).transition(.opacity)
            }
            if model.screen == .starting { Mark().transition(.opacity) }
            if model.isCovered {
                ZStack { Color.ground.ignoresSafeArea(); Mark() }
            }
        }
        .animation(.easeOut(duration: 0.22), value: model.screen)
        .tint(.accentColor)
        .sheet(isPresented: $model.isScanning) { ScannerView(words: model.words) { model.follow($0) } }
        .environment(\.locale, model.words.locale)
    }

    private var onPage: Bool {
        switch model.screen {
        case .page, .device: true
        default: false
        }
    }

    @ViewBuilder private var bar: some View {
        switch model.screen {
        case .device(let name):
            ZStack {
                Text(name).font(.headline).lineLimit(1).padding(.horizontal, 96)
                HStack {
                    Button { model.close() } label: { Label(model.words("Devices"), systemImage: "chevron.backward").labelStyle(.titleAndIcon) }
                        .accessibilityIdentifier("back")
                    Spacer()
                }
            }
            .padding(.horizontal, 16)
            .frame(height: 44)
        case .page where model.canClose:
            HStack {
                Spacer()
                Button { model.close() } label: { Image(systemName: "xmark").fontWeight(.semibold).frame(width: 44, height: 44) }
                    .accessibilityLabel(model.words("Close"))
                    .accessibilityIdentifier("close")
            }
            .padding(.horizontal, 12)
            .frame(height: 44)
        default:
            EmptyView()
        }
    }
}

struct EngineView: UIViewRepresentable {
    let view: WKWebView
    func makeUIView(context: Context) -> WKWebView { view }
    func updateUIView(_ view: WKWebView, context: Context) {}
}

/// The rings of the web page, at rest.
struct Mark: View {
    var body: some View {
        ZStack {
            Circle().stroke(Color.brass.opacity(0.35), lineWidth: 2).frame(width: 190)
            Circle().stroke(Color.brass.opacity(0.65), lineWidth: 2).frame(width: 133)
            Circle().fill(Color.accentColor).frame(width: 76)
        }
        .accessibilityHidden(true)
    }
}

extension Color {
    static let ground = Color("Ground")
    static let brass = Color(red: 0.73, green: 0.54, blue: 0.17)
}
