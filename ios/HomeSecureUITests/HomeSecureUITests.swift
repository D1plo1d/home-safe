import XCTest

/// The whole way, against the simulated device (tools/device-sim) on the same Mac: set
/// up by sound through its pretend room, its screen, the list, and back in after a
/// restart. `ios/test.sh` starts the device and says where it is.
final class HomeSecureUITests: XCTestCase {
    private let app = XCUIApplication()

    override func setUp() { continueAfterFailure = false }

    private func keep(_ name: String) {
        let picture = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        picture.name = name
        picture.lifetime = .keepAlways
        add(picture)
        // And small, in the log, for those who can read only that.
        let screen = XCUIScreen.main.screenshot().image
        let size = CGSize(width: 180, height: 180 * screen.size.height / screen.size.width)
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        let small = UIGraphicsImageRenderer(size: size, format: format).jpegData(withCompressionQuality: 0.5) { _ in screen.draw(in: CGRect(origin: .zero, size: size)) }
        print("PICTURE \(name.replacingOccurrences(of: " ", with: "-")) \(small.base64EncodedString())")
    }

    /// Everything on screen, for when something is not.
    private func see(_ element: XCUIElement, _ what: String, seconds: TimeInterval = 20, file: StaticString = #filePath, line: UInt = #line) {
        if element.waitForExistence(timeout: seconds) { return }
        keep("missing")
        let there = app.debugDescription.split(separator: "\n")
            .filter { $0.contains("label:") || $0.contains("identifier:") || $0.contains("WebView") }
            .map { $0.trimmingCharacters(in: .whitespaces).replacing(#/0x[0-9a-f]+, /#, with: "") }.joined(separator: " / ").prefix(7000)
        XCTFail("never saw \(what). There is: \(there)", file: file, line: line)
    }

    /// Presses something in the page as a person does: scrolls until it is on the screen, waits until that stands
    /// still, and presses where it is then. XCTest scrolls by itself, but presses while the page still moves.
    private func press(_ element: XCUIElement) {
        let screen = app.frame.insetBy(dx: 0, dy: 40)
        for _ in 0..<6 {
            var was = CGRect.null
            for _ in 0..<20 where element.frame != was {
                was = element.frame
                Thread.sleep(forTimeInterval: 0.3)
            }
            if screen.contains(element.frame) { break }
            if element.frame.maxY > screen.maxY { app.swipeUp() } else { app.swipeDown() }
        }
        element.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap()
    }

    func testFromACodeToADeviceAndBack() throws {
        let given = ProcessInfo.processInfo.environment
        let query = try XCTUnwrap(given["HS_QUERY"], "run this with ios/test.sh")
        let link = try XCTUnwrap(given["HS_LINK"])
        app.launchEnvironment = ["HS_RESET": "1", "HS_QUERY": query, "HS_LINK": link]
        app.launch()

        let page = app.webViews.firstMatch
        let lock = page.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Lock with'")).firstMatch
        see(lock, "the first screen", seconds: 60)
        keep("1 lock")
        lock.tap()

        let saved = page.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'I have saved'")).firstMatch
        see(saved, "the backup code")
        keep("2 backup code")
        XCTAssertFalse(app.buttons["close"].exists, "no leaving before the code is written down")
        // A simulator that is slow to begin with loses a tap now and then.
        let box = page.switches.matching(NSPredicate(format: "label CONTAINS 'I have saved'")).firstMatch
        for _ in 0..<3 where box.value as? String != "1" {
            box.tap()
            let ticked = XCTNSPredicateExpectation(predicate: NSPredicate(format: "value == '1'"), object: box)
            _ = XCTWaiter.wait(for: [ticked], timeout: 5)
        }
        press(page.buttons["Continue"])

        // Its name, and the network it is to join.
        see(page.textFields.firstMatch, "the device's form")
        let fill = { (field: XCUIElement, text: String) in field.tap(); field.typeText(text) }
        fill(page.textFields.element(boundBy: 0), "Any Network")
        fill(page.secureTextFields.firstMatch, "any password")
        fill(page.textFields.element(boundBy: 1), "desk-lamp")
        keep("3 details")
        // Enter does what the button does.
        page.textFields.element(boundBy: 1).typeText("\n")

        let back = app.buttons["back"]
        see(back, "the device's screen", seconds: 90)
        let light = page.switches.matching(NSPredicate(format: "label == 'On' OR label == 'Off'")).firstMatch
        see(light, "the switch of the device's own screen")
        keep("4 device")
        let before = light.label
        light.tap()
        XCTAssertTrue(page.switches[before == "On" ? "Off" : "On"].waitForExistence(timeout: 10), "the device answers")

        // The list, and in again.
        back.tap()
        let place = app.buttons["place"]
        see(place, "the list")
        XCTAssertTrue(place.label.contains("desk-lamp"), place.label)
        keep("5 list")
        place.tap()
        see(back, "the device again")
        see(light, "its screen again")
        back.tap()
        see(place, "the list again")

        // Settings are the page's, with a way back of their own.
        app.buttons["Settings"].tap()
        see(page.buttons["Done"], "settings")
        XCTAssertFalse(app.buttons["close"].exists, "one way back is enough")
        keep("6 settings")
        press(page.buttons["Done"])
        see(place, "the list after settings")

        // Started again: open without setting anything up, and by a link.
        app.terminate()
        app.launchEnvironment = ["HS_QUERY": query]
        app.launch()
        see(place, "the list after a restart", seconds: 60)
        place.swipeLeft()
        // On a busy Mac the swipe can come before the list listens.
        if !app.buttons["Remove"].waitForExistence(timeout: 5) { place.swipeLeft() }
        app.buttons["Remove"].tap()
        see(app.staticTexts["No devices yet"], "an empty list")
        keep("7 empty")
        app.buttons["Undo"].tap()
        see(place, "the device, had back")

        // By a link, which starts it once more: here to nothing that is in the list.
        app.open(URL(string: "home-secure://open/0123456789abcdef")!)
        see(app.staticTexts["message"], "what came of the link", seconds: 60)
        XCTAssertTrue(app.staticTexts["message"].label.contains("not in your list"))

        // In another language, which says that nobody has checked it, and back.
        app.terminate()
        app.launchEnvironment = ["HS_QUERY": query, "HS_TONGUE": "de"]
        app.launch()
        see(app.buttons["Einstellungen"], "the list in German", seconds: 60)
        see(app.staticTexts["tongue"], "that nobody has checked it")
        XCTAssertTrue(app.staticTexts["tongue"].label.contains("Maschine"), app.staticTexts["tongue"].label)
        keep("8 german")
        app.buttons["english"].tap()
        see(app.buttons["Settings"], "the list in English again")
        XCTAssertFalse(app.staticTexts["tongue"].exists)
    }
}
