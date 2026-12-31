# The iPhone app

A landing page with a person's clusters and devices. Tap one and the app connects to it
and shows its screen.

Connecting, the vault and setting a device up are the web page's (`web/bootstrap`), which
runs inside the app unchanged and is tested in browsers. The app gives it what a browser
would, and has these of its own:

| | |
|---|---|
| The list | Clusters and devices, in the person's order. A cluster opens through whichever of its devices answers, the one that did last time first (`web/bootstrap/www/places.js`). It can be named, and each device in it opened by itself. |
| One that opens with the app | Off until the person picks one (hold a row). |
| Links | `home-secure://open/<id>`, for Shortcuts, NFC tags and widgets. The id says nothing about the place. |
| The lock | 32 random bytes in the keychain, given out for Face ID, Touch ID or the passcode and never to another phone (`Locks.swift`). To the vault it is one more lock, like a browser's passkey. |
| The scanner | For devices' codes, and for letting another phone or computer in (`docs/protocols/join.md`). |
| Locking | After five minutes away. The app switcher shows only the mark. Back sooner, it opens the device that was on screen again. |

## Building

On a Mac with Xcode 26.4 or newer, and Rust with the `wasm32-unknown-unknown` target:

    web/bootstrap/build.sh
    open ios/HomeSecure.xcodeproj

Pick your team under Signing & Capabilities to run it on a phone (a free Apple account
does, for seven days at a time). It needs iOS 26.4, the first with WebTransport.

`ios/test.sh` runs the tests in the simulator against the simulated device
(`cargo build --release --manifest-path tools/device-sim/Cargo.toml` first). CI does the
same on every change (`.github/workflows/ios.yml`) and keeps pictures of the screens.

## How it is put together

- `Engine.swift`: the web view. Gives the page its files (`PageFiles.swift`) under
  `home-secure-app://app`, and answers what `page/host.js` passes on. It answers the page
  only: a device's screen runs in a closed-off frame of the page, and what comes from a
  frame is refused.
- `AppModel.swift`: what is on screen, and what brings it there.
- `Keeper.swift`: what the page keeps. The vault arrives encrypted; iOS encrypts the file
  once more while the phone is locked.
- `Words.swift`: the app's screens in other languages, from the page's files (`web/words`). Whatever a
  view says goes through it, and CI does not let a sentence through that is in no other language.
- Everything else is a view.

## App Store

What the rules say and why it is built this way is in the project note `ios-app.md`. In
short: device screens are pages from hardware the person owns, shown in a frame that
reaches nothing of the phone; the app has no catalogue and makes no programs; it never
says "apps", "install" or "store".

Before it can be sent in:

- An Apple developer membership, and the export question on encryption answered. (The app
  has encryption of its own, so `ITSAppUsesNonExemptEncryption` is not set here.)
- A demo for reviewers, who have no device: a simulated one on the internet, or a video and
  a device's QR code.
- A domain. With one, codes scanned with the phone's own camera open the app rather than
  the web page. The app's lock does not depend on it.

## Not done

- **Never run on a real iPhone.** What a simulator cannot show: Face ID, the camera, the
  setup music through a real speaker, the question about the local network, `.local` names.
- Setting devices up over Bluetooth (iPhone browsers cannot; an app could, through
  `web/bootstrap/www/nearby.js`), and joining a device's own Wi-Fi without the Settings app.
- Widgets, notifications.
- Signing in waits for the account server, as on the web.
