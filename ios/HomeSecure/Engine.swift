import AuthenticationServices
import LocalAuthentication
import SafariServices
import UIKit
import WebKit

/// What the engine tells the app.
@MainActor protocol EngineDelegate: AnyObject {
    func home(_ state: HomeState)
    func showsPage(must: Bool)
    func shows(device: String)
    /// The page wants a code that is on a device.
    func scans()
    func restarted()
    /// A language was chosen in the page: `Words.key`.
    func speaks(_ code: String?)
    var words: Words { get }
}

/// The page that connects to devices (`web/bootstrap`), in a web view: the same code as
/// in a browser, tested there. This gives it what a browser would (`host.js`) and
/// answers nothing but the page itself: a device's screen runs in a frame of the page,
/// closed off from everything but its own device.
@MainActor final class Engine: NSObject {
    let view: WKWebView
    weak var delegate: EngineDelegate?

    private let keeper: Keeper
    private let query: String
    /// Used once already, so that closing a screen of the page, which starts the page
    /// anew, does not ask for the person's face again. Gone when the app locks.
    private var unlocked: LAContext?
    private var signingIn: ASWebAuthenticationSession?

    init(keeper: Keeper, query: String = "") {
        self.keeper = keeper
        self.query = query
        let setup = WKWebViewConfiguration()
        setup.setURLSchemeHandler(PageFiles(folder: Bundle.main.url(forResource: "web", withExtension: nil) ?? Bundle.main.bundleURL), forURLScheme: PageFiles.scheme)
        // The page keeps nothing itself.
        setup.websiteDataStore = .nonPersistent()
        // The setup music starts once it has been made, a moment after the tap.
        setup.mediaTypesRequiringUserActionForPlayback = []
        setup.allowsInlineMediaPlayback = true
        view = WKWebView(frame: .zero, configuration: setup)
        super.init()
        setup.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "homeSecure")
        view.navigationDelegate = self
        view.uiDelegate = self
        view.isOpaque = false
        view.backgroundColor = UIColor(named: "Ground")
        view.scrollView.contentInsetAdjustmentBehavior = .never
        view.allowsLinkPreview = false
        #if DEBUG
        view.isInspectable = true
        #endif
    }

    /// Starts the page, or starts it anew, with a code that was scanned if there is one.
    func start(code: String? = nil) {
        // Nothing the view has already may outlive this.
        let scripts = view.configuration.userContentController
        scripts.removeAllUserScripts()
        scripts.addUserScript(WKUserScript(source: bridge(), injectionTime: .atDocumentStart, forMainFrameOnly: true, in: .page))
        var address = URLComponents(string: "\(PageFiles.origin)/")!
        address.fragment = code
        // The same address with another "#" would not load anything.
        address.queryItems = [URLQueryItem(name: "run", value: UUID().uuidString)]
        view.load(URLRequest(url: address.url!))
    }

    /// For what iOS asks in the app's name. What goes wrong is said by the page, which has it in the same language.
    private var words: Words { delegate?.words ?? Words() }

    var isUnlocked: Bool { unlocked != nil }
    /// Whether there is anything to unlock.
    var hasVault: Bool { keeper.all()["home-secure/vault/v1"] != nil }

    /// From now on the person is asked again.
    func forgetUnlocking() {
        unlocked?.invalidate()
        unlocked = nil
    }

    private func bridge() -> String {
        let given: [String: Any] = [
            "name": "Home Secure on \(UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone")",
            "lock": Locks.name, "query": query, "origin": PageFiles.origin, "kept": keeper.all(),
        ]
        let json = String(decoding: (try? JSONSerialization.data(withJSONObject: given)) ?? Data("{}".utf8), as: UTF8.self)
        let source = Bundle.main.url(forResource: "host", withExtension: "js").flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? ""
        // The file is one function, after a comment.
        let function = source.split(separator: "\n", omittingEmptySubsequences: false).drop { $0.hasPrefix("//") }.joined(separator: "\n")
        return "(\(function.trimmingCharacters(in: .whitespacesAndNewlines)))(\(json));"
    }

    /// Asks something of the page. What goes wrong there it says on the list.
    func ask(_ what: String, _ given: Any...) async {
        _ = try? await view.callAsyncJavaScript("await window.homeSecureApp?.[what](...given)",
                                                arguments: ["what": what, "given": given], in: nil, contentWorld: .page)
    }

    // MARK: What the page asks

    private func answer(_ what: String, _ body: [String: Any]) async throws -> Any? {
        let text = { (name: String) in body[name] as? String ?? "" }
        switch what {
        case "keep":
            try keeper.keep(text("name"), body["value"] as? String)
            if text("name") == Words.key { delegate?.speaks(body["value"] as? String) }
        case "take":
            return keeper.take(text("shelf"), text("name"))?.base64EncodedString()
        case "put":
            guard let data = Data(base64Encoded: text("data")) else { return nil }
            try keeper.put(text("shelf"), text("name"), data, most: body["most"] as? Int ?? 24)
        case "newLock":
            let context = LAContext()
            if !Locks.simulated {
                guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
                    throw Locks.Failure("Set a passcode on this iPhone first: it is what protects your devices.")
                }
                guard (try? await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: words("Lock your devices with this"))) == true else {
                    throw Locks.Failure("Not locked yet.")
                }
            }
            let (credential, secret) = try Locks.make()
            unlocked = context
            return ["credential": credential, "secret": secret.base64EncodedString()]
        case "openLock":
            let fresh = body["fresh"] as? Bool ?? true
            let context = fresh ? LAContext() : unlocked ?? LAContext()
            let (credential, secret) = try await Locks.open(body["credentials"] as? [String] ?? [], with: context, saying: words("Open your devices"))
            unlocked = context
            return ["credential": credential, "secret": secret.base64EncodedString()]
        case "signIn":
            return try await signIn(text("url"))
        case "home":
            let data = try JSONSerialization.data(withJSONObject: body["state"] ?? [:])
            delegate?.home(try JSONDecoder().decode(HomeState.self, from: data))
        case "screen":
            delegate?.showsPage(must: body["must"] as? Bool ?? false)
        case "device":
            delegate?.shows(device: text("name"))
        case "scan":
            delegate?.scans()
        case "copy":
            // Not to the person's other devices, and not for long.
            UIPasteboard.general.setItems([["public.utf8-plain-text": text("text")]],
                                          options: [.localOnly: true, .expirationDate: Date.now.addingTimeInterval(120)])
        case "share":
            let file = URL.temporaryDirectory.appending(path: URL(filePath: text("name")).lastPathComponent)
            try (Data(base64Encoded: text("data")).flatMap { $0.isEmpty ? nil : $0 } ?? Data(text("text").utf8)).write(to: file, options: .completeFileProtection)
            let sheet = UIActivityViewController(activityItems: [file], applicationActivities: nil)
            sheet.completionWithItemsHandler = { _, _, _, _ in try? FileManager.default.removeItem(at: file) }
            sheet.popoverPresentationController?.sourceView = view
            presenter?.present(sheet, animated: true)
        case "print":
            // Such as a label: on paper of exactly this size, if the printer has it.
            guard let data = Data(base64Encoded: text("data")), let width = body["width"] as? Double, let height = body["height"] as? Double else { return nil }
            let paper = Paper(size: CGSize(width: width / 25.4 * 72, height: height / 25.4 * 72))
            let printer = UIPrintInteractionController.shared
            let info = UIPrintInfo.printInfo()
            info.jobName = "Home Secure"
            info.outputType = .photo
            printer.printInfo = info
            printer.printingItem = data
            printer.delegate = paper
            // The controller does not hold on to it.
            printer.present(animated: true) { _, _, _ in withExtendedLifetime(paper) {} }
        default:
            throw Locks.Failure("The app does not know that.")
        }
        return nil
    }

    private var presenter: UIViewController? {
        var top = view.window?.rootViewController
        while let next = top?.presentedViewController { top = next }
        return top
    }

    /// In the system's own window, which tells this app alone how it ended.
    private func signIn(_ address: String) async throws -> [String: String] {
        guard let url = URL(string: address) else { throw Locks.Failure("Not signed in.") }
        let ended: URL = try await withCheckedThrowingContinuation { over in
            let session = ASWebAuthenticationSession(url: url, callback: .customScheme(PageFiles.scheme)) { back, _ in
                if let back { over.resume(returning: back) } else { over.resume(throwing: Locks.Failure("Not signed in.")) }
            }
            session.presentationContextProvider = self
            signingIn = session
            if !session.start() { over.resume(throwing: Locks.Failure("Not signed in.")) }
        }
        signingIn = nil
        let told = URLComponents(url: ended, resolvingAgainstBaseURL: false)?.queryItems ?? []
        let said = Dictionary(told.map { ($0.name, $0.value ?? "") }, uniquingKeysWith: { first, _ in first })
        guard let session = said["session"], !session.isEmpty else { throw Locks.Failure("Not signed in.") }
        return ["session": session, "provider": said["provider"] ?? ""]
    }
}

/// Asks a printer for paper of one size.
private final class Paper: NSObject, UIPrintInteractionControllerDelegate {
    let size: CGSize
    init(size: CGSize) { self.size = size }
    func printInteractionController(_ controller: UIPrintInteractionController, choosePaper papers: [UIPrintPaper]) -> UIPrintPaper {
        .bestPaper(forPageSize: size, withPapersFrom: papers)
    }
}

extension Engine: WKScriptMessageHandlerWithReply {
    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) async -> (Any?, String?) {
        let from = message.frameInfo
        guard from.isMainFrame, from.securityOrigin.protocol == PageFiles.scheme,
              let body = message.body as? [String: Any], let what = body["what"] as? String else { return (nil, "Not for you.") }
        do { return (try await answer(what, body) ?? NSNull(), nil) } catch { return (nil, error.localizedDescription) }
    }
}

extension Engine: ASWebAuthenticationPresentationContextProviding {
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        view.window ?? ASPresentationAnchor()
    }
}

extension Engine: WKNavigationDelegate, WKUIDelegate {
    /// The page stays where it is, and so do the frames in it. A link to the web opens in
    /// a window of its own.
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
        guard let url = action.request.url else { return .cancel }
        if action.targetFrame?.isMainFrame == false { return ["about", "data", "blob"].contains(url.scheme) ? .allow : .cancel }
        if url.scheme == PageFiles.scheme { return .allow }
        if action.navigationType == .linkActivated { openOutside(url) }
        return .cancel
    }

    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration, for action: WKNavigationAction,
                 windowFeatures: WKWindowFeatures) -> WKWebView? {
        if action.sourceFrame.isMainFrame, let url = action.request.url { openOutside(url) }
        return nil
    }

    private func openOutside(_ url: URL) {
        guard url.scheme == "https" else { return }
        presenter?.present(SFSafariViewController(url: url), animated: true)
    }

    /// The camera, for reading a device's light: the page's to use, not a device's.
    func webView(_ webView: WKWebView, decideMediaCapturePermissionsFor origin: WKSecurityOrigin, initiatedBy frame: WKFrameInfo,
                 type: WKMediaCaptureType) async -> WKPermissionDecision {
        frame.isMainFrame && type == .camera ? .grant : .deny
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        delegate?.restarted()
    }
}
