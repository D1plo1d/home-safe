import Foundation

/// What a person opens: devices that work together, or one by itself. Told by the
/// page (web/bootstrap/www/places.js), without any keys or codes.
struct Place: Codable, Identifiable, Hashable {
    struct Device: Codable, Identifiable, Hashable {
        let id: String
        let name: String
        let detail: String
    }

    let id: String
    let group: Bool
    let name: String
    let devices: [Device]

    func detail(_ locale: Locale) -> String {
        group ? devices.map(\.name).formatted(.list(type: .and).locale(locale)) : devices.first?.detail ?? ""
    }
}

/// The list as the page last told it.
struct HomeState: Codable, Equatable {
    var places: [Place] = []
    var message = ""
    var isError = false
    /// The connection to the device on screen was lost: that is why the list is back.
    var lost = false
    /// What was just taken off the list can be had back.
    var undo = false
}

/// Where a link or a scanned code leads.
enum Link: Equatable {
    /// `home-secure://open/<id of a place>`, for widgets, Shortcuts and NFC tags.
    case open(String)
    /// What follows the "#" in the QR code of a device, or of a phone or computer that
    /// is to be let in.
    case code(String)

    init?(_ text: String) {
        let text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if let url = URL(string: text), url.scheme == "home-secure", url.host() == "open" {
            let id = url.lastPathComponent
            guard id.wholeMatch(of: /[0-9a-f]{16}/) != nil else { return nil }
            self = .open(id)
            return
        }
        // The page checks it properly; this only keeps out what cannot be one.
        guard let mark = text.firstIndex(of: "#") else { return nil }
        let code = String(text[text.index(after: mark)...])
        guard code.wholeMatch(of: /[A-Za-z0-9._\-]{40,1000}/) != nil else { return nil }
        self = .code(code)
    }

    static func to(_ place: Place) -> URL { URL(string: "home-secure://open/\(place.id)")! }
}
