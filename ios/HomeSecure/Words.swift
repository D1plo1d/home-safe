import Foundation

/// The app's own screens in other languages. They are written in English and look here for
/// each sentence: in the page's files (`web/words`), which the app brings along, and in the
/// language that was chosen in the page or in the list.
///
/// Unless people have checked how a language is translated, whoever sees it is told so
/// (`TongueNote`).
struct Words: Equatable, Sendable {
    static let tongues = ["cs": "Čeština", "de": "Deutsch", "es": "Español", "fr": "Français", "it": "Italiano",
                          "ja": "日本語", "pl": "Polski", "uk": "Українська"]
    /// What the page keeps the choice under (`tongue.js`): one of these, or "" for English.
    static let key = "home-secure/tongue"

    /// Empty for English.
    let code: String
    /// Whether people have checked all of it.
    let isChecked: Bool
    private let said: [String: String]

    init(_ code: String = "", in folder: URL? = Bundle.main.url(forResource: "web", withExtension: nil)) {
        guard Self.tongues[code] != nil, let file = folder?.appending(path: "tongue-\(code).tsv"),
              let text = try? String(contentsOf: file, encoding: .utf8)
        else {
            self.code = ""
            isChecked = true
            said = [:]
            return
        }
        // In English, in that language, and who has checked it with what they saw.
        let lines = text.split(separator: "\n").map { $0.split(separator: "\t").map(String.init) }.filter { $0.count > 1 }
        self.code = code
        isChecked = lines.allSatisfy { $0.count > 2 && $0[2].hasSuffix(" \(Self.seen($0[0], $0[1]))") }
        said = Dictionary(lines.map { ($0[0], $0[1]) }, uniquingKeysWith: { first, _ in first })
    }

    /// One that the phone is in, if the app can be, too.
    static func offered(to languages: [String] = Locale.preferredLanguages) -> Words? {
        let first = languages.map { String($0.prefix(2)) }.first { $0 == "en" || tongues[$0] != nil }
        guard let first, first != "en" else { return nil }
        let words = Words(first)
        return words.code.isEmpty ? nil : words
    }

    /// FNV-1a, as `tools/words/words.mjs` has it: a line that is changed counts as not checked.
    private static func seen(_ english: String, _ other: String) -> String {
        var number: UInt32 = 0x811c_9dc5
        for byte in "\(english)\t\(other)".utf8 { number = (number ^ UInt32(byte)) &* 0x0100_0193 }
        return String(format: "%08x", number)
    }

    var name: String { Self.tongues[code] ?? "English" }
    /// For what iOS puts together, such as "a, b and c".
    var locale: Locale { Locale(identifier: code.isEmpty ? "en" : code) }

    /// A sentence or more, `{1}` in it being the first of `given`. In English if there is no other.
    func callAsFunction(_ english: String, _ given: String...) -> String {
        let sentences = english.replacing(/([.?!]) (?=\p{Lu})/) { "\($0.1)\n" }.split(separator: "\n").map(String.init)
        var text = said[english] ?? sentences.map { said[$0] ?? $0 }.joined(separator: code == "ja" ? "" : " ")
        for (place, one) in given.enumerated() { text = text.replacingOccurrences(of: "{\(place + 1)}", with: one) }
        return text
    }
}
