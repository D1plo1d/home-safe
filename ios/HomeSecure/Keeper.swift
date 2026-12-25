import CryptoKit
import Foundation

/// What the page would keep in a browser, in files of the app's own. The vault
/// arrives encrypted, with a key that this never has. On top of that iOS encrypts the
/// files whenever the phone is locked.
struct Keeper {
    let folder: URL

    init(folder: URL = .applicationSupportDirectory.appending(path: "kept")) {
        self.folder = folder
    }

    private static func fileName(_ name: String) -> String {
        SHA256.hash(data: Data(name.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private var values: URL { folder.appending(path: "values.json") }

    /// Everything kept by name.
    func all() -> [String: String] {
        guard let data = try? Data(contentsOf: values) else { return [:] }
        return (try? JSONDecoder().decode([String: String].self, from: data)) ?? [:]
    }

    /// Whole or not at all: a phone that is switched off in between has the one before.
    func keep(_ name: String, _ value: String?) throws {
        var now = all()
        now[name] = value
        try write(JSONEncoder().encode(now), to: values)
    }

    private func write(_ data: Data, to file: URL) throws {
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: file, options: [.atomic, .completeFileProtection])
    }

    // Large files that a device would otherwise have to send again each time: its
    // own screen, and what that screen asks to have kept. The page checks their hash.

    private func shelf(_ shelf: String) -> URL { folder.appending(path: "shelves").appending(path: Self.fileName(shelf)) }

    func take(_ shelf: String, _ name: String) -> Data? {
        try? Data(contentsOf: self.shelf(shelf).appending(path: Self.fileName(name)))
    }

    /// In place of the oldest, if there are more than `most`.
    func put(_ shelf: String, _ name: String, _ data: Data, most: Int) throws {
        let place = self.shelf(shelf)
        try write(data, to: place.appending(path: Self.fileName(name)))
        let files = try FileManager.default.contentsOfDirectory(at: place, includingPropertiesForKeys: [.contentModificationDateKey])
        let written = { (file: URL) in (try? file.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate ?? .distantPast }
        for old in files.sorted(by: { written($0) > written($1) }).dropFirst(max(1, most)) {
            try? FileManager.default.removeItem(at: old)
        }
    }

    func forgetAll() { try? FileManager.default.removeItem(at: folder) }
}
