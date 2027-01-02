# home-safe

Home Secure: an opinionated, locally secured IoT framework.

Memory-safe Rust on ESP32 devices, post-quantum end-to-end encryption
from the browser to the device, WebAssembly applications that hot-reload on
the device, and no cloud service: the only central piece is a static web page.

**Status: early.** Provisioning works in simulation and a real Chrome opens
WebTransport sessions to the device-side stack on a host. No firmware or
user-facing web app exists yet. Read
[docs/design.md](docs/design.md) for how the app should feel, and
[docs/architecture.md](docs/architecture.md) for the design, the risks and
the roadmap.

## What works today

On a host, with the device simulated and a real Chrome as the browser, the
whole path from a new device to its app on your screen:

1. The page opens with the device's QR code in its address. It creates a
   vault locked by a passkey.
2. You type the Wi-Fi details. The page seals them to the device and plays
   them as sound; the device joins and answers the same way.
3. The page connects over WebTransport, recognising the device's
   certificate by a hash it computed itself.
4. Inside that connection the two authenticate each other with post-quantum
   keys. Nothing is served before this.
5. The page fetches the device's own app, checks it, keeps it, and runs it
   in a sandbox. Taps reach the device; changes at the device reach the app.

```sh
web/bootstrap/build.sh
(cd tools/device-sim && cargo build --release)
(cd web/bootstrap && npm install --no-save playwright-core)
node web/bootstrap/tests/e2e.mjs web/bootstrap/dist tools/device-sim/target/release/device-sim
```

What is real in that test: Chrome, its WebTransport and passkey code, the
page, the WebAssembly module, the device core and its QUIC stack. What is
simulated: the room the sound crosses, and the Wi-Fi.

**Nothing has run on a chip yet,** and no sound has crossed a real room.

### Try it yourself

A device on your own computer, and the app for it, in one command:

```sh
rustup target add wasm32-unknown-unknown   # once
./try-it.sh
```

It prints an address. Open it in Chrome: that stands in for scanning the
device's QR code. Then go through it as a user would: create a passkey,
save the backup code, type a Wi-Fi name and password (any will
do; this device always joins) and a name for the device. Its app appears,
with one switch.

- The app needs a browser whose passkeys can protect stored data (it says
  so if yours cannot). Phones do; on a computer it depends on the browser
  and how it keeps passkeys.
- Typing `b` and Enter in the terminal presses the device's button.
- Stop it with Ctrl-C and run `./try-it.sh` again: it is the same device,
  still set up, and the browser reconnects. `./try-it.sh fresh` starts a
  brand-new one.
- The sound is carried to the device directly, through a simulated room.
  Nothing plays from the speakers.

This is the real device core, the real QUIC stack and the real page. Only
the hardware is missing.

#### From a phone

To set the device up from a phone and use it from there:

```sh
./try-it.sh phone          # or: ./try-it.sh fresh phone
```

This puts the device on your network, makes it listen through this
computer's microphone, and draws a QR code in the terminal: the one a real
device would have printed on it. Scan it with the phone's camera. The phone
opens the app from this repository's GitHub Pages site (a phone needs the
app over HTTPS; `HS_APP` names another address) and sends the Wi-Fi details
as music, so turn the phone's volume up and hold it near the computer. The
phone and the computer have to be on the same network.

Like most devices, this one has no speaker. It answers with its status
light, which is the dot at the start of the bottom line of the terminal,
and the phone finds it on the network. `./try-it.sh phone speaker` is a
device that has one and also answers through the computer's speakers.

| The light | Means |
|---|---|
| blue, a blip every two seconds | waiting to be set up |
| white, flashing on the beat | it can hear the music |
| amber, flickering | joining the network |
| green, steady | online |
| red, three short flashes | the network refused the password |
| magenta, two long flashes | the network was not found |
| cyan, long flashes | it heard a request it could not use |

To see the last three, give the Wi-Fi password `wrong-password`, or the
network name `nowhere`, or cover the phone's speaker part-way through.

- A real device is found at its name on the network, port 443. The
  simulator can have neither, so the QR code's link also says where it is
  (`at=`). This trial therefore does not test whether your phone can
  resolve `.local` names.

- Some terminals draw the QR code with stripes through it. If the phone
  will not read it, open the `qr.svg` address printed under it and scan
  that.
- While it listens, the bottom line of the terminal shows how loud the
  microphone is hearing and what the device makes of it:

  ```text
  ○ mic ▕██████████░░░░░░░░░░▏  -30 dB  listening · count-in 4% (needs 20%)
  ● mic ▕█████████████░░░░░░░▏  -21 dB  receiving a message · 57 of 194 bytes
  ```

  The percentage is how closely the sound of the last moments matched the
  count-in of a request (the four hi-hat hits it opens with); speech, noise
  and other music stay in single figures. Above it the terminal says in words what arrived: a request
  decrypted, one too damaged to read, one made from another device's QR
  code, or a count-in with nothing readable after it. If the bar does
  not move when the phone plays, the microphone is the place to look.
- On Linux this needs the ALSA headers (`libasound2-dev` on Debian and
  Ubuntu).
- The app is published to GitHub Pages from `main` once Pages is switched on
  for the repository (Settings, Pages, Source: GitHub Actions).
- The path through real air (phone speaker to laptop microphone and back) is
  new and has not been tuned on real hardware. Everything else in this mode
  is tested.

The sound on its own, with the room's echoes and noise written to WAV files,
and the piece the app plays as one file to listen to:

```sh
cargo run -p hs-sim --example provision
cargo run --release -p hs-sim --example song -- piece.wav
```

## Layout

| Path | Purpose |
|---|---|
| [`crates/hs-device`](crates/hs-device) | The whole device above its hardware, with no I/O of its own |
| [`web/bootstrap`](web/bootstrap) | The single-page app: a Rust/WebAssembly core and a page script |
| [`web/device-app`](web/device-app) | The app a device serves to browsers |
| [`firmware`](firmware) | Firmware for the ESP32-C5, ESP32-S31, ESP32-P4 and classic ESP32 (built, never run) |
| [`products/camera`](products/camera) | The firmware of a camera: an ESP32-P4 with a sensor, or an ESP32-S31 with a webcam ([guide](docs/camera.md); built, never run) |
| [`tools/device-sim`](tools/device-sim) | The device core on a host, for browser tests |
| [`crates/hs-programs`](crates/hs-programs) | On-device WebAssembly programs, replaceable while running, on stable and beta channels |
| [`crates/hs-cluster`](crates/hs-cluster) | For clusters: data that merges without conflict, leader election, and finding and keeping things across a fleet |
| [`crates/hs-kem`](crates/hs-kem) | ML-KEM-768 for chips with very little RAM |
| [`crates/hs-stick`](crates/hs-stick) | A USB stick in place of an SD card ([spec](docs/protocols/card.md#a-usb-stick)) |
| [`crates/hs-shelf`](crates/hs-shelf) | A sealed store on an SD card, for what a device keeps for others ([spec](docs/protocols/card.md)) |
| [`crates/hs-film`](crates/hs-film) | What a camera makes, for watching live and as recordings: H.264 or JPEG ([spec](docs/protocols/pictures.md)). [`web/film`](web/film) is the app's half |
| [`crates/hs-camera`](crates/hs-camera) | A camera of Home Secure's own: live, recorded to a card, and found again ([guide](docs/camera.md)). [`web/camera-app`](web/camera-app) is its app |
| [`crates/hs-look`](crates/hs-look) | Single pictures from a camera to another device, at the moment that the other chooses, or only where something in them is ([spec](docs/protocols/look.md)) |
| [`crates/hs-see`](crates/hs-see) | Finds marks, holes and parts in single pictures, on a small chip |
| [`crates/hs-uvc`](crates/hs-uvc) | USB webcams that make H.264 or JPEGs, on the ESP32-S31 ([guide](docs/usb-camera.md)) |
| [`crates/hs-usbnet`](crates/hs-usbnet) | Being a USB network adapter, so that a machine is reached through the device alone ([guide](docs/usb-cable.md)) |
| [`crates/hs-crypto`](crates/hs-crypto) | Post-quantum identity (ML-KEM-768), X25519, HKDF, ChaCha20-Poly1305 |
| [`crates/hs-provision`](crates/hs-provision) | QR pairing code, sealed Wi-Fi request and status reply ([spec](docs/protocols/provisioning.md)) |
| [`crates/hs-modem`](crates/hs-modem) | Data-over-sound modem: the data is the hi-hat of a song, with Reed-Solomon |
| [`crates/hs-song`](crates/hs-song) | The song the app plays under that hi-hat: plucked strings, carrying nothing |
| [`crates/hs-cert`](crates/hs-cert) | Weekly WebTransport certificates a paired browser can compute but not use ([spec](docs/protocols/certificates.md)) |
| [`crates/hs-session`](crates/hs-session) | End-to-end session: ML-KEM handshake, records, wire format ([spec](docs/protocols/session.md)) |
| [`crates/hs-webtransport`](crates/hs-webtransport) | HTTP/3 and WebTransport codecs for the device-side server |
| [`crates/hs-sim`](crates/hs-sim) | Acoustic channel model, end-to-end simulations, demos |
| [`vendor/embedded-quic`](vendor) | The QUIC stack, patched to present X.509 certificates |
| [`vendor/esp32p4-camera`](vendor/esp32p4-camera) | The ESP32-P4's camera port and H.264 encoder: Espressif's drivers in Rust (Apache-2.0) |

The requests a device answers are in [docs/protocols/app.md](docs/protocols/app.md).
Every crate under `crates/` except `hs-sim` is `no_std` and forbids
`unsafe`. The same code is compiled for the device, the browser and the
tests.

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

CI also builds the device core for both chips (bare-metal RISC-V), builds
the page's module for `wasm32-unknown-unknown` and holds it to a size
budget, estimates on-chip timings under QEMU, and runs the Chrome test
above.

```sh
rustup target add wasm32-unknown-unknown riscv32imac-unknown-none-elf riscv32imafc-unknown-none-elf
cargo build --release --target riscv32imac-unknown-none-elf -p hs-device
cargo build --release --target riscv32imafc-unknown-none-elf -p hs-device
node web/bootstrap/tests/wasm_self_test.mjs web/bootstrap/dist/hs_bootstrap.wasm
```

Which pinned certificates Chrome accepts (not in CI):

```sh
cd tools/wt-probe && npm install --no-save playwright-core
cargo build --release && node chrome_probe.mjs
```

Modem performance against channel conditions:

```sh
cargo run --release -p hs-sim --example sweep
```

## Security

Nothing here has been audited, and the post-quantum crates it builds on have
not been either. Do not use it to protect anything yet.

## License

MIT
