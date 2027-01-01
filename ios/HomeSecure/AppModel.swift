import Observation
import SwiftUI

/// What is on screen, and what brings it there.
@MainActor @Observable final class AppModel {
    enum Screen: Equatable {
        /// The page has not said anything yet, or waits for the person's face.
        case starting
        case home
        /// A screen of the page: setting a device up, settings, the lock.
        case page
        /// A device's own, under this name.
        case device(String)
    }

    private(set) var screen = Screen.starting
    private(set) var state = HomeState()
    /// The place being opened.
    private(set) var opening: Place.ID?
    private(set) var isCovered = false
    /// A screen of the page has a way back once there is a list to go back to.
    private(set) var canClose = false
    var isScanning = false
    /// What the app says things in. The page has the same.
    private(set) var words = Words()
    /// Another that it can be in, as long as nobody has said what they want.
    private(set) var offered: Words?
    /// The place opened by itself when the app starts, if the person wants that.
    var startsWith: Place.ID? {
        didSet { UserDefaults.standard.set(startsWith, forKey: "startsWith") }
    }

    let engine: Engine

    /// Open since the page was started: the list has been there.
    private var isOpen = false
    private var hadVault = false
    private var waiting: Link?
    private var last: Place.ID?
    private var leftAt: Date?
    private var backAt: Date?

    /// How long the app may be left before it locks.
    static let grace: TimeInterval = 5 * 60

    init(environment: [String: String] = ProcessInfo.processInfo.environment) {
        let keeper = Keeper()
        #if DEBUG
        // For tests, which start without anything and bring a simulated device.
        if environment["HS_RESET"] != nil {
            keeper.forgetAll()
            Locks.forgetAll()
            UserDefaults.standard.removeObject(forKey: "startsWith")
        }
        if let tongue = environment["HS_TONGUE"] { try? keeper.keep(Words.key, tongue) }
        engine = Engine(keeper: keeper, query: environment["HS_QUERY"] ?? "")
        waiting = environment["HS_LINK"].flatMap(Link.init)
        #else
        engine = Engine(keeper: keeper)
        #endif
        startsWith = UserDefaults.standard.string(forKey: "startsWith")
        engine.delegate = self
        speaks(keeper.all()[Words.key])
        start()
    }

    /// The page from the beginning. With a code in hand it goes along, as the page then
    /// leads through the lock and the device in one.
    private func start() {
        isOpen = false
        hadVault = engine.hasVault
        opening = nil
        screen = .starting
        if case .code(let code) = waiting {
            waiting = nil
            engine.start(code: code)
        } else {
            engine.start()
        }
    }

    // MARK: What the person does

    func open(_ place: Place.ID, only device: Place.Device.ID = "") {
        guard opening == nil else { return }
        opening = place
        last = place
        state.message = ""
        Task {
            await engine.ask("open", place, device)
            opening = nil
        }
    }

    /// Back to the list, from wherever it is.
    func close() {
        if case .device = screen {
            last = nil
            Task { await engine.ask("leave") }
        } else {
            // Whatever that screen was in the middle of ends with the page.
            start()
        }
    }

    /// Another language, or "" for English. The page keeps it, and says what it has said again.
    func speak(_ code: String) {
        speaks(code)
        Task { await engine.ask("tongue", code) }
    }

    func settings() { Task { await engine.ask("settings") } }
    func undo() { Task { await engine.ask("undo") } }
    func rename(_ place: Place, to name: String) { Task { await engine.ask("rename", place.id, name) } }
    func remove(_ device: Place.Device) { Task { await engine.ask("remove", device.id) } }

    func move(_ from: IndexSet, to: Int) {
        state.places.move(fromOffsets: from, toOffset: to)
        let order = state.places.map(\.id)
        Task { await engine.ask("order", order) }
    }

    /// The word at the bottom of the list has been there long enough.
    func forgetUndo() { state.undo = false }

    func follow(_ url: URL) {
        if let link = Link(url.absoluteString) { follow(link) }
    }

    func follow(_ link: Link) {
        isScanning = false
        waiting = link
        guard isOpen else {
            // At the lock, or before anything is set up: a code goes in at the front.
            if case .code = link { start() }
            return
        }
        goOn()
    }

    /// Does what was asked for before the list was there.
    private func goOn() {
        guard let link = waiting else { return }
        waiting = nil
        switch link {
        case .open(let id):
            if state.places.contains(where: { $0.id == id }) { open(id) } else { state.message = words("That is not in your list any more.") }
        case .code(let code):
            Task { await engine.ask("scanned", code) }
        }
    }

    // MARK: Leaving and coming back

    func phase(_ now: ScenePhase) {
        // What the app switcher takes a picture of.
        isCovered = now != .active
        switch now {
        case .background:
            leftAt = .now
        case .active:
            guard let left = leftAt else { return }
            leftAt = nil
            backAt = .now
            if Date.now.timeIntervalSince(left) > Self.grace { lock() }
        default:
            break
        }
    }

    private func lock() {
        engine.forgetUnlocking()
        last = nil
        start()
    }
}

extension AppModel: EngineDelegate {
    func home(_ state: HomeState) {
        self.state = state
        opening = nil
        screen = .home
        let first = !isOpen
        isOpen = true
        if waiting != nil { return goOn() }
        if first, let startsWith, state.places.contains(where: { $0.id == startsWith }) { return open(startsWith) }
        // iOS closes connections while an app is away. Back again, the person expects
        // to be where they were.
        if state.lost, let last, let back = backAt, Date.now.timeIntervalSince(back) < 15 {
            backAt = nil
            open(last)
        }
    }

    func showsPage(must: Bool) {
        canClose = !must && (isOpen || hadVault && engine.isUnlocked)
        screen = .page
    }

    func shows(device: String) { screen = .device(device) }

    func scans() { isScanning = true }

    func speaks(_ code: String?) {
        words = Words(code ?? "")
        offered = code == nil ? Words.offered() : nil
    }

    /// iOS took the page's memory back.
    func restarted() { start() }
}
