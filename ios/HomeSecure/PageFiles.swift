import Foundation
import UniformTypeIdentifiers
import WebKit

/// Gives the page its own files, which are in the app (`web/bootstrap/dist`), under an
/// address of the app's own. Nothing of the page comes over the network.
final class PageFiles: NSObject, WKURLSchemeHandler {
    static let scheme = "home-secure-app"
    static let origin = "\(scheme)://app"

    private let folder: URL
    private let names: Set<String>

    init(folder: URL) {
        self.folder = folder
        names = Set((try? FileManager.default.contentsOfDirectory(atPath: folder.path())) ?? [])
    }

    static func type(of name: String) -> String {
        switch name.split(separator: ".").last {
        case "html": "text/html; charset=utf-8"
        case "js": "text/javascript; charset=utf-8"
        case "wasm": "application/wasm"
        default: "application/octet-stream"
        }
    }

    func file(for url: URL) -> (name: String, data: Data)? {
        let path = url.path()
        let name = path == "/" || path.isEmpty ? "index.html" : String(path.dropFirst())
        // One of those there are, and no way out of the folder.
        guard url.host() == "app", names.contains(name), let data = try? Data(contentsOf: folder.appending(path: name)) else { return nil }
        return (name, data)
    }

    func webView(_ webView: WKWebView, start task: any WKURLSchemeTask) {
        guard let url = task.request.url, let (name, data) = file(for: url) else {
            task.didFailWithError(URLError(.fileDoesNotExist))
            return
        }
        let answer = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [
            "Content-Type": Self.type(of: name), "Content-Length": String(data.count), "Cache-Control": "no-store",
        ])!
        task.didReceive(answer)
        task.didReceive(data)
        task.didFinish()
    }

    func webView(_ webView: WKWebView, stop task: any WKURLSchemeTask) {}
}
