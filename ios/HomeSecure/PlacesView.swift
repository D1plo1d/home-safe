import SwiftUI

/// The landing page: the clusters and devices a person has.
struct PlacesView: View {
    let model: AppModel
    @State private var shown: Place?
    private var words: Words { model.words }

    var body: some View {
        NavigationStack {
            Group {
                if model.state.places.isEmpty { empty } else { list }
            }
            .background(Color.ground)
            .navigationTitle("Home Secure")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button(words("Settings"), systemImage: "gearshape") { model.settings() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button(words("Scan a code"), systemImage: "qrcode.viewfinder") { model.isScanning = true }
                }
            }
            .safeAreaInset(edge: .bottom) {
                VStack(spacing: 0) {
                    notes
                    if model.state.places.isEmpty { TongueNote(model: model).padding(.horizontal, 24).padding(.bottom, 12) }
                }
            }
        }
        .disabled(model.opening != nil)
        .sheet(item: $shown) { place in
            // As it is now, not as it was when it was opened.
            PlaceSheet(model: model, place: model.state.places.first { $0.id == place.id } ?? place)
        }
    }

    private var list: some View {
        List {
            ForEach(model.state.places) { place in
                Button { model.open(place.id) } label: { row(place) }
                    .accessibilityIdentifier("place")
                    .contextMenu { menu(place) }
                    .swipeActions(allowsFullSwipe: !place.group) {
                        // A group goes one device at a time, in its own sheet.
                        if let device = place.devices.first, !place.group {
                            Button(words("Remove"), role: .destructive) { model.remove(device) }
                        } else {
                            Button(words("Devices")) { shown = place }.tint(.accentColor)
                        }
                    }
            }
            .onMove { model.move($0, to: $1) }
            Section { TongueNote(model: model).listRowBackground(Color.clear).listRowSeparator(.hidden) }
        }
        .scrollContentBackground(.hidden)
    }

    private func row(_ place: Place) -> some View {
        HStack(spacing: 14) {
            Image(systemName: place.group ? "square.stack.3d.up" : "dot.radiowaves.left.and.right")
                .foregroundStyle(Color.accentColor)
                .frame(width: 28)
            VStack(alignment: .leading, spacing: 2) {
                Text(place.name).font(.body.weight(.medium)).foregroundStyle(Color.primary)
                let detail = place.detail(words.locale)
                if !detail.isEmpty {
                    Text(detail).font(.subheadline).foregroundStyle(.secondary).lineLimit(1)
                }
            }
            Spacer()
            if model.opening == place.id {
                ProgressView()
            } else if model.startsWith == place.id {
                Image(systemName: "bolt.fill").font(.footnote).foregroundStyle(.secondary).accessibilityLabel(words("Opens with the app"))
            }
        }
        .frame(minHeight: 44)
        .contentShape(.rect)
    }

    @ViewBuilder private func menu(_ place: Place) -> some View {
        Button(model.startsWith == place.id ? words("Don't open with the app") : words("Open with the app"), systemImage: "bolt") {
            model.startsWith = model.startsWith == place.id ? nil : place.id
        }
        ShareLink(item: Link.to(place)) { Label(words("Share a link to it"), systemImage: "link") }
        if place.group { Button(words("Name and devices"), systemImage: "square.stack.3d.up") { shown = place } }
    }

    private var empty: some View {
        ContentUnavailableView {
            Label(words("No devices yet"), systemImage: "dot.radiowaves.left.and.right")
        } description: {
            Text(words("Scan the QR code on a device to add it."))
        } actions: {
            Button(words("Scan a code")) { model.isScanning = true }.buttonStyle(.borderedProminent).controlSize(.large)
        }
    }

    @ViewBuilder private var notes: some View {
        if model.state.undo {
            HStack {
                Text(words("Removed"))
                Spacer()
                Button(words("Undo")) { model.undo() }.fontWeight(.semibold)
            }
            .padding(.horizontal, 18).padding(.vertical, 13)
            .glassEffect(.regular, in: .capsule)
            .shadow(color: .black.opacity(0.12), radius: 12, y: 4)
            .padding(.horizontal, 20).padding(.bottom, 8)
            .task {
                // A test's computer can take longer than that to find the button.
                let isTest = ProcessInfo.processInfo.environment["HS_QUERY"] != nil
                try? await Task.sleep(for: .seconds(isTest ? 60 : 6))
                if !Task.isCancelled { model.forgetUndo() }
            }
        } else if !model.state.message.isEmpty {
            Text(model.state.message)
                .font(.subheadline)
                .foregroundStyle(model.state.isError ? Color.red : Color.secondary)
                .multilineTextAlignment(.center)
                .accessibilityIdentifier("message")
                .padding(.horizontal, 24).padding(.bottom, 12)
        }
    }
}

/// Says that nobody has checked the translation, for as long as that is so, and has English
/// one tap away. As long as nobody has said what they want: that there is one.
struct TongueNote: View {
    let model: AppModel

    var body: some View {
        if let offer = model.offered {
            let doubt = offer.isChecked ? "" : " \(offer("This translation was made by a machine, and nobody has checked it. Where it matters, go by the English."))"
            note(offer("This app can be in {1}, too.", offer.name) + doubt) {
                Button(offer("Use it")) { model.speak(offer.code) }.fontWeight(.semibold).accessibilityIdentifier("use")
                Button(offer("No, thanks")) { model.speak("") }.accessibilityIdentifier("english")
            }
        } else if !model.words.isChecked {
            note(model.words("This translation was made by a machine, and nobody has checked it. Where it matters, go by the English.")) {
                Button(model.words("Show it in English")) { model.speak("") }.accessibilityIdentifier("english")
            }
        }
    }

    private func note(_ text: String, @ViewBuilder does: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(text).foregroundStyle(.secondary).accessibilityIdentifier("tongue")
            // Side by side if there is room. In a list each has to be a button by itself.
            HStack(spacing: 22) { does() }.buttonStyle(.borderless)
        }
        .font(.footnote)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// A group: what it is called, and the devices in it, each of which can be opened by
/// itself.
struct PlaceSheet: View {
    let model: AppModel
    let place: Place
    @State private var name = ""
    private var words: Words { model.words }
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section(words("Name")) {
                    TextField(place.name, text: $name).submitLabel(.done).onSubmit { model.rename(place, to: name) }
                }
                Section {
                    ForEach(place.devices) { device in
                        Button(device.name) {
                            dismiss()
                            model.open(place.id, only: device.id)
                        }
                        .foregroundStyle(Color.primary)
                        .swipeActions { Button(words("Remove"), role: .destructive) { model.remove(device) } }
                    }
                } header: { Text(words("Devices")) } footer: {
                    Text(words("They work together, so the app opens whichever answers. Tap one to open that one."))
                }
            }
            .navigationTitle(place.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button(words("Done")) { if !name.isEmpty { model.rename(place, to: name) }; dismiss() } }
        }
        .presentationDetents([.medium, .large])
    }
}
