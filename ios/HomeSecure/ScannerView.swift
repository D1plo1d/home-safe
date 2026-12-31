import SwiftUI
import VisionKit

/// Reads the QR code on a device, or on the screen of a phone or computer that is to be
/// let in.
struct ScannerView: View {
    let words: Words
    let found: (Link) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var isOther = false

    var body: some View {
        NavigationStack {
            Group {
                if DataScannerViewController.isSupported, DataScannerViewController.isAvailable {
                    Scanner { text in
                        if let link = Link(text) { found(link) } else { isOther = true }
                    }
                    .ignoresSafeArea()
                    .overlay(alignment: .bottom) {
                        Text(isOther ? words("That is not a Home Secure code.") : words("On the device, or on the other phone or computer"))
                            .font(.subheadline.weight(.medium))
                            .padding(.horizontal, 18).padding(.vertical, 12)
                            .background(.regularMaterial, in: .capsule)
                            .padding(.bottom, 36)
                    }
                } else {
                    ContentUnavailableView(words("The camera is off"), systemImage: "camera",
                                           description: Text(words("Allow Home Secure to use it in the Settings app, under Privacy & Security, Camera.")))
                }
            }
            .navigationTitle(words("Scan a code"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button(words("Cancel")) { dismiss() } } }
        }
    }
}

private struct Scanner: UIViewControllerRepresentable {
    let read: (String) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(read: read) }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])], qualityLevel: .balanced, isHighlightingEnabled: true)
        scanner.delegate = context.coordinator
        try? scanner.startScanning()
        return scanner
    }

    func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {}

    static func dismantleUIViewController(_ scanner: DataScannerViewController, coordinator: Coordinator) { scanner.stopScanning() }

    @MainActor final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let read: (String) -> Void
        private var seen: Set<String> = []

        init(read: @escaping (String) -> Void) { self.read = read }

        func dataScanner(_ scanner: DataScannerViewController, didAdd items: [RecognizedItem], allItems: [RecognizedItem]) {
            for case .barcode(let code) in items {
                // Each once: a code stays in view.
                if let text = code.payloadStringValue, seen.insert(text).inserted { read(text) }
            }
        }
    }
}
