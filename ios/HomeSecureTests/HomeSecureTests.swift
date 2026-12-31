import LocalAuthentication
import XCTest
@testable import HomeSecure

final class LinkTests: XCTestCase {
    func testCodesFromAnyAddress() {
        let code = String(repeating: "aB3_-", count: 40)
        XCTAssertEqual(Link("https://d1plo1d.github.io/home-safe/#\(code)"), .code(code))
        XCTAssertEqual(Link(" http://localhost:8080/?room=x#join.\(code)\n"), .code("join.\(code)"))
    }

    func testPlaces() {
        let place = Place(id: "0123456789abcdef", group: false, name: "lamp", devices: [])
        XCTAssertEqual(Link(Link.to(place).absoluteString), .open(place.id))
    }

    func testWhatIsNoCode() {
        for text in ["", "#", "https://example.com/", "https://example.com/#short", "home-secure://open/../../x", "home-secure://open/xyz",
                     "https://example.com/#\(String(repeating: "a", count: 50))<script>"] {
            XCTAssertNil(Link(text), text)
        }
    }
}

final class KeeperTests: XCTestCase {
    private let keeper = Keeper(folder: .temporaryDirectory.appending(path: UUID().uuidString))
    override func tearDown() { keeper.forgetAll() }

    func testKeepsAndForgets() throws {
        XCTAssertEqual(keeper.all(), [:])
        try keeper.keep("a/b", "1")
        try keeper.keep("c", "2")
        try keeper.keep("a/b", "3")
        XCTAssertEqual(keeper.all(), ["a/b": "3", "c": "2"])
        try keeper.keep("c", nil)
        XCTAssertEqual(Keeper(folder: keeper.folder).all(), ["a/b": "3"])
    }

    func testShelfKeepsTheNewest() throws {
        for i in 0..<4 {
            try keeper.put("apps", "../\(i)", Data([UInt8(i)]), most: 2)
            Thread.sleep(forTimeInterval: 0.02)
        }
        XCTAssertNil(keeper.take("apps", "../1"))
        XCTAssertEqual(keeper.take("apps", "../2"), Data([2]))
        XCTAssertEqual(keeper.take("apps", "../3"), Data([3]))
        XCTAssertNil(keeper.take("other", "../3"))
    }
}

final class PageTests: XCTestCase {
    private var files: PageFiles { PageFiles(folder: Bundle.main.url(forResource: "web", withExtension: nil)!) }

    func testThePageIsInTheApp() throws {
        let get = { (path: String) in self.files.file(for: URL(string: PageFiles.origin + path)!) }
        XCTAssertEqual(get("/?run=1#x")?.name, "index.html")
        XCTAssertGreaterThan(try XCTUnwrap(get("/hs_bootstrap.wasm")).data.count, 100_000)
        XCTAssertNotNil(get("/places.js"))
        XCTAssertNil(get("/sw.js"))
        XCTAssertNil(get("/../Info.plist"))
        XCTAssertNil(get("/%2e%2e/Info.plist"))
        XCTAssertNil(files.file(for: URL(string: "home-secure-app://other/boot.js")!))
        XCTAssertEqual(PageFiles.type(of: "a.b.wasm"), "application/wasm")
    }

    func testWhatThePageTells() throws {
        let told = #"{"places":[{"id":"1","group":true,"name":"Workshop","devices":[{"id":"2","name":"a","detail":""},{"id":"3","name":"b","detail":""}]}],"message":"","isError":false,"lost":true,"undo":false}"#
        let state = try JSONDecoder().decode(HomeState.self, from: Data(told.utf8))
        XCTAssertEqual(state.places.first?.devices.count, 2)
        XCTAssertTrue(state.lost)
    }
}

final class WordsTests: XCTestCase {
    func testEveryLanguageIsInTheApp() {
        for code in Words.tongues.keys {
            let words = Words(code)
            XCTAssertEqual(words.code, code)
            for sentence in ["Scan a code", "Settings", "They work together, so the app opens whichever answers. Tap one to open that one."] {
                XCTAssertNotEqual(words(sentence), sentence, code)
            }
            XCTAssertTrue(words("This app can be in {1}, too.", words.name).contains(words.name))
            XCTAssertEqual(words("nobody says this"), "nobody says this")
        }
        XCTAssertEqual(Words("xx"), Words())
        XCTAssertEqual(Words()("Tap {1}. Then wait.", "it"), "Tap it. Then wait.")
    }

    func testWhatIsChecked() throws {
        let folder = URL.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let write = { (text: String) in try Data(text.utf8).write(to: folder.appending(path: "tongue-de.tsv")) }
        try write("Yes\tJa\tAnna 9bc0f726\n")
        XCTAssertTrue(Words("de", in: folder).isChecked)
        try write("Yes\tJo\tAnna 9bc0f726\n")
        XCTAssertFalse(Words("de", in: folder).isChecked, "it was changed afterwards")
        try write("Yes\tJa\tAnna 9bc0f726\nNo\tNein\n")
        XCTAssertFalse(Words("de", in: folder).isChecked)
    }

    func testWhatIsOffered() {
        XCTAssertNil(Words.offered(to: ["en-US", "de-DE"]))
        XCTAssertNil(Words.offered(to: ["nl-NL"]))
        XCTAssertEqual(Words.offered(to: ["nl-NL", "pt-BR", "de-CH", "en"])?.code, "de")
    }

    func testAListOfNames() {
        let place = Place(id: "1", group: true, name: "Workshop", devices: ["a", "b"].map { .init(id: $0, name: $0, detail: "") })
        XCTAssertEqual(place.detail(Words("de").locale), "a und b")
        XCTAssertEqual(place.detail(Words().locale), "a and b")
    }
}

final class LockTests: XCTestCase {
    func testALockIsKeptAndFound() async throws {
        let (credential, secret) = try Locks.make()
        let other = try Locks.make()
        XCTAssertEqual(secret.count, 32)
        XCTAssertNotEqual(secret, other.secret)
        XCTAssertEqual(Locks.here(["not here", credential]), credential)
        let opened = try await Locks.open(["not here", credential], with: LAContext())
        XCTAssertEqual(opened.secret, secret)
        do {
            _ = try await Locks.open(["not here"], with: LAContext())
            XCTFail("opened what is not there")
        } catch {}
    }
}
