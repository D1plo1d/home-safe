# home-safe

Home Secure: an opinionated, locally secured IoT framework.

Memory-safe Rust on ESP32 devices, post-quantum end-to-end encryption
from the browser to the device, WebAssembly applications that hot-reload on
the device, and no cloud service: the only central piece is a static web page.

**Status: early.** The first vertical slice works in simulation. No firmware
or user-facing web app exists yet. Read
[docs/architecture.md](docs/architecture.md) for the design, the risks and
the roadmap.

## What works today

First-contact provisioning, end to end, on a simulated acoustic channel: a
browser scans a device's QR code, encrypts Wi-Fi credentials to it, plays
them as sound, and the device answers the same way.

```sh
cargo run -p hs-sim --example provision
```

```text
1. Device QR code (130 characters after the #):
   https://app.example/#AU7wE4j4qd6sgHL727NfXv6U8ho8mX...

2. Browser seals the Wi-Fi credentials: 176 bytes, 4.9 s of sound.
   Room: three echoes within 30 ms, noise 6 dB below the signal.

3. Device heard it and decrypted:
   network "Attic Network", hostname greenhouse-1.local, owner Fingerprint(61842c22aecb..)

4. Device answered in 1.5 s of sound; browser decrypted: Joined { ipv4: [192, 168, 4, 27], port: 4433 }
```

The two bursts are written to `target/hs-sim/request.wav` and `reply.wav`.

## Layout

| Path | Purpose |
|---|---|
| [`crates/hs-crypto`](crates/hs-crypto) | Post-quantum identity (ML-KEM-768), X25519, HKDF, ChaCha20-Poly1305 |
| [`crates/hs-provision`](crates/hs-provision) | QR pairing code, sealed Wi-Fi request and status reply ([spec](docs/protocols/provisioning.md)) |
| [`crates/hs-modem`](crates/hs-modem) | Data-over-sound modem: multi-tone FSK with Reed-Solomon |
| [`crates/hs-sim`](crates/hs-sim) | Acoustic channel model, end-to-end simulations, demos |
| [`web/bootstrap`](web/bootstrap) | Browser bootstrap core, Rust to WebAssembly |

`hs-crypto`, `hs-provision` and `hs-modem` are `no_std` and forbid `unsafe`.
The same code is compiled for the device, the browser and the tests.

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

Portability is checked in CI: the shared crates build for a bare-metal
RISC-V target, and the bootstrap builds for `wasm32-unknown-unknown`, runs a
full provisioning exchange under Node, and must stay inside its size budget.

```sh
rustup target add wasm32-unknown-unknown riscv32imac-unknown-none-elf
cargo build --release --target riscv32imac-unknown-none-elf -p hs-crypto -p hs-provision -p hs-modem
cargo build --release --target wasm32-unknown-unknown -p hs-bootstrap
node web/bootstrap/tests/wasm_self_test.mjs target/wasm32-unknown-unknown/release/hs_bootstrap.wasm
```

Which pinned certificates a real browser accepts for WebTransport (needs
Chrome and Playwright; not run in CI):

```sh
cd tools/wt-probe && cargo build --release && node chrome_probe.mjs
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
