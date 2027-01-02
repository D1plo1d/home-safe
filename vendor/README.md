# Vendored code

## esp32p4-camera

Not a copy but a translation: Espressif's drivers for the ESP32-P4's camera port and H.264
encoder, in Rust. It is here because it is under their licence, Apache-2.0, and because it
needs `unsafe`, which the project's own crates forbid. [Its README](esp32p4-camera/README.md)
says what comes from where.

## embassy-usb-synopsys-otg

`embassy-usb-synopsys-otg` 0.5.0 from crates.io (https://github.com/embassy-rs/embassy,
MIT OR Apache-2.0), which `esp-hal` uses. Added for USB cameras, in host mode only:

- `Channel::stream` and `Stream` in `host.rs`, and `ring.rs`: an isochronous IN endpoint is
  read in every microframe by the interrupt handler, which puts the packets where a task
  finds them later. Upstream wakes a task for every packet, 8000 a second.
- Up to three packets in a microframe for such an endpoint (`alloc_pipe`), which some
  cameras need. Upstream refuses.
- While a stream runs, the interrupt at the start of every microframe is off.
- A bulk endpoint that has nothing to send is asked again after half a millisecond. Upstream
  asks at once, so that a camera with a picture every 33 ms keeps the core busy in between.
- The memory in the controller is split differently, with more of it for what comes in.

`cargo test --features host --lib` tests the ring, and how the channel is asked again, on
memory in place of registers. It has not run on a chip.

To update: put `ring.rs` back, and what `git diff` shows of `host.rs`.

## ml-dsa

`ml-dsa` 0.1.3 from crates.io (https://github.com/RustCrypto/signatures, MIT
OR Apache-2.0), with one addition: `src/small.rs`, the same key generation,
signing and checking in steps that are never merged into one function, with
what passes between them on the heap in pieces of 4 kB and the public matrix
made a row at a time. For ML-DSA-44, making a key takes about 28 kB of stack
in place of 124 (76 with `alloc`), signing 16 in place of 72, and a key kept
for checking 1.3 kB in place of 25. The arithmetic is upstream's, called in
the same order; the module's test compares keys, signatures and verdicts with
upstream's for all three parameter sets
(`cargo test --lib --no-default-features --features alloc`).

Outside that file: `lib.rs` declares it, `signing_nonces` and `rej_ntt_poly`
are visible to it, and `Cargo.toml` lacks upstream's integration tests and
benches with what only they need.

To update: replace the directory with the new release and put those back.

## embedded-quic

`embedded-quic` 0.5.0 from crates.io (https://github.com/microtun/embedded-quic,
MIT OR Apache-2.0), with five changes. The two that matter most: **a server can present an X.509
certificate**, and **a client can talk to an ordinary X.509 server**.

Upstream authenticates with raw public keys only (RFC 7250) and refuses a
client that does not offer them. Web browsers never offer them; they expect
an X.509 certificate, which WebTransport lets a page pin by hash. The patch:

- `Config::x509_certificate`: an optional DER certificate for the server's
  key. It is sent as opaque bytes and never parsed.
- `tls/server.rs`: a client that does not offer raw public keys is served
  that certificate instead of being refused, and the raw-public-key
  certificate type is only confirmed to clients that offered it.
- `tls/certificate.rs`, `tls/mod.rs`: the Certificate message writer takes
  the bytes to send, with a size limit suited to a certificate.

The second, for a device sending to its lookup server over HTTP/3:

- `PeerAuth::AnyX509Server` (client only): no `server_certificate_type`
  extension is sent, so any TLS server answers with its X.509 chain. The
  leaf's key must still sign the handshake (CertificateVerify); the chain
  is not checked but kept, as DER, for the application to check
  (`Connection::peer_certificates`, with `alloc`).
- `tls/client.rs` (the ClientHello and EncryptedExtensions),
  `tls/certificate.rs` (reading the chain and the leaf's key with a small
  DER walk), `tls/mod.rs` (keeping it), `connection/mod.rs` (the accessor,
  and refusing the mode on a server), `config.rs` (the mode).

A third, small one, in `tls/kex/mlkem.rs`: a client generating its ML-KEM key
and using it are separate functions, and with `alloc` the key between them is
on the heap. That takes 11 kB off the deepest stack of a handshake
(`bench/stack`).

A fourth, in `crypto.rs`: `set_gcm_hardware` has a platform's hardware do AES-GCM and
the block of AES that hides a packet's number, and a server then prefers AES-128-GCM
(`tls/server.rs`). `gcm_seal` does the same for whoever calls it. Without the call nothing
is different. `tests/gcm_hardware.rs`.

Clients that offer raw public keys behave exactly as before, and the crate's
own tests pass unchanged (`RUST_MIN_STACK=33554432 cargo test`; the larger
stack is needed by upstream's loopback tests in debug builds).

Verified against Chrome by the end-to-end test (`web/bootstrap/tests/e2e.mjs`). This change should be offered
upstream; until it lands there, this copy is what the project builds.

And for chips with very little RAM, feature `small-kem`: the ML-KEM half of X25519MLKEM768 goes by `crates/hs-kem`
(`tls/kex/mlkem.rs`), which needs 5 kB of stack in place of 30. Off unless it is asked for; only the code that is
compiled then is ours.

To update: replace the directory with the new upstream release and reapply
the patches, which touch only the files above.
