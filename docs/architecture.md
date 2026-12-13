# Home Secure architecture

Status: working draft, December 2026. Sections marked **Decided** describe
code that exists. Sections marked **Proposed** are the plan and are meant to
be argued with.

## What this is

An opinionated framework for IoT devices that are secured locally and owned
by the person who holds them.

- Devices are ESP32-class microcontrollers running memory-safe Rust.
- Everything between a user's browser and a device is end-to-end encrypted
  with hybrid post-quantum cryptography.
- There is no cloud service. The only central artifact is a static web page.
- Device applications are WebAssembly modules that can be replaced without
  downtime, from more than one update channel.
- Devices form clusters that replicate data and survive members dropping off.

## Trust boundary

**Trusted:** the IoT device, the user's browser, and the code of the static
single-page app.

**Not trusted:** the Wi-Fi network and everything on it, the router, mDNS
answers, Tailscale relays, the TLS layer underneath WebTransport, the cloud
drive that stores connection info, the air in the room during audio
provisioning, and the web server's *logs* (the pairing code travels in the URL
fragment, which browsers do not send).

Consequences that shape the design:

1. Security never rests on the transport. TLS certificates exist to satisfy
   the browser; the end-to-end session runs inside and is what authenticates
   the device.
2. Anything stored outside the browser or the device is encrypted before it
   leaves.
3. The static app is the one piece that could betray every user at once, so
   it is kept small enough to audit, built reproducibly, and its job is to
   hand over to an app served by the user's own device as early as possible.

## System overview

```text
                 static host (untrusted transport, trusted code)
                        |
                        | bootstrap app: Rust -> wasm, cached after first load
                        v
 +--------------------------------------+        +---------------------------+
 | Browser                              |        | Device (ESP32)            |
 |                                      |  QR    |                           |
 |  camera  <---------------------------+--------+  pairing code             |
 |  speaker ====== sealed request =====>|  sound |  microphone               |
 |  mic     <===== sealed status =======|        |  speaker                  |
 |                                      |        |                           |
 |  WebTransport (self-signed, pinned   | mDNS / |  WebTransport endpoint    |
 |  by certificate hash)   <----------->| LAN /  |                           |
 |    +- E2E session (X-Wing) <-------->| tail-  |  E2E session              |
 |         +- device-served app         | scale  |    +- app host (wasm,     |
 |                                      |        |       hot-swappable)      |
 |  vault: WebAuthn PRF -> key          |        |  replicated store (CRDT)  |
 +------------------+-------------------+        +-------------+-------------+
                    |                                          |
        encrypted connection info                     other devices in the
        in the user's own cloud drive                 cluster (same E2E layer)
```

## Repository layout

| Path | What | State |
|---|---|---|
| `crates/hs-crypto` | Identity (X-Wing), X25519, HKDF, ChaCha20-Poly1305, entropy trait | Built |
| `crates/hs-provision` | Pairing code, sealed Wi-Fi request and status reply | Built |
| `crates/hs-modem` | Data-over-sound modem | Built, simulated only |
| `crates/hs-sim` | Acoustic channel model, end-to-end flows, demos | Built |
| `web/bootstrap` | Browser bootstrap, Rust to wasm | Core only: self-test and size budget |
| `crates/hs-session` | End-to-end session handshake and record layer | Next |
| `crates/hs-store`, `hs-cluster` | CRDT store, replication, leader election | Planned |
| `firmware/` | ESP32 firmware and wasm app host | Planned, after hardware spikes |

The first three crates are `no_std`, contain no `unsafe`, and are compiled
unchanged for the device, the browser and host tests. Both ends of every
protocol are the same code.

## Decisions

### 1. Identities are KEM keys, named by fingerprint — Decided

Every device and user has one long-term identity: an
[X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) key
pair (ML-KEM-768 + X25519). A party proves its identity by decapsulating, as
in KEMTLS, instead of signing. This avoids post-quantum signatures, which are
several kilobytes and expensive on a microcontroller.

An X-Wing public key is 1216 bytes, so it is referred to by a 32-byte SHA-256
fingerprint and fetched in full over the network, then checked.

The implementation is RustCrypto's `x-wing`, wrapped in `hs-crypto` and
checked against the draft's official test vector. Neither `x-wing` nor
`ml-kem` has had an independent audit. That is a known gap to close before
anything ships.

### 2. Audio provisioning uses X25519 plus a pairing secret — Decided, please review

The brief says the QR code carries the device public key and the audio channel
is encrypted to it. A post-quantum ciphertext to that key is 1120 bytes. At
the modem's current rate that is about 28 extra seconds of sound, and the
1216-byte key would need a dense QR code.

So the audio leg is hybrid in a different way:

- The QR code carries an X25519 key, a 256-bit **pairing secret**, and the
  fingerprint of the device's X-Wing identity: 97 bytes.
- The request is encrypted under `HKDF(X25519 shared secret || pairing secret)`.

An attacker who has not seen the QR code learns nothing even with a quantum
computer, because the pairing secret is symmetric. An attacker who *has* seen
the QR code still has to break X25519. The cost is that the QR code is now a
secret, not just a public key. Full details and the threat model are in
[protocols/provisioning.md](protocols/provisioning.md).

All traffic after provisioning uses X-Wing. If the modem turns out fast enough
on real hardware, the audio leg can move to X-Wing too without changing
anything else.

### 3. Rust everywhere, size first — Decided

The bootstrap app is Rust compiled to WebAssembly, with no framework, no
`std` and no generated bindings. CI builds it, runs a full provisioning
exchange inside the module under Node, and fails if the gzip size exceeds the
budget in `web/bootstrap/tests/wasm_self_test.mjs`. The module has zero
imports today; each browser API it needs later is one hand-written import.

The first measurement, with the whole crypto, provisioning and modem core
linked in: 130 kB raw, 48 kB gzip, 41 kB brotli. The budget is 64 kB gzip.

The release profile for the whole workspace is `opt-level = "z"`, fat LTO,
one codegen unit, `panic = "abort"`.

### 4. One root secret per device — Decided

A device generates 32 random bytes on first boot and derives everything else
(identity seed, provisioning key, pairing secret) with HKDF. One thing to
store, in encrypted flash.

### 5. End-to-end session — Proposed

A mutually authenticated, forward-secret handshake using only KEMs:

```text
client -> device : client ephemeral X-Wing key, ciphertext to device identity
device -> client : ciphertext to client ephemeral, ciphertext to client identity
both             : keys = HKDF(all three shared secrets, transcript hash)
both             : key confirmation
```

The device identity is authenticated against the fingerprint from the QR
code. The client identity is authenticated against the owner fingerprint
enrolled during provisioning. The handshake is transport-agnostic so the same
code secures browser-to-device and device-to-device links.

### 6. TLS certificates derived from the pairing secret — Proposed

WebTransport lets a page connect to a server with a self-signed certificate
if the page supplies the certificate's hash, but only for
[short-lived ECDSA certificates](https://www.w3.org/TR/webtransport/#custom-certificate-requirements)
(valid for at most two weeks, no RSA). A device that rotates certificates that often has to get
every new hash to every browser somehow.

Proposal: derive each period's certificate key and the entire certificate
deterministically from the pairing secret and the period number. Any paired
browser can then *compute* the current hash with the same Rust code, offline,
however long it has been away. This is safe because TLS is not a trust layer
here (consequence 1 of the trust boundary).

The device needs the correct time to do this, which is why the provisioning
request carries a timestamp.

### 7. Data model — Proposed

Conflict-free replicated data types by default, so writes never wait for a
quorum. Leader election (Raft-style, with membership defined by the cluster)
only for state that cannot be expressed as a CRDT. Read replicas are a
per-collection policy. Cross-device queries fan out over the same E2E
sessions and merge.

### 8. Vault and connection info — Proposed

User data at rest is encrypted with a key derived from the WebAuthn PRF
extension. The minimum needed to reconnect to a device (name, pairing code,
last known address) is about 150 bytes per device, stored encrypted in the
user's own Google Drive or iCloud.

## Platform constraints checked in December 2026

These are facts about browsers that the design depends on. They move; recheck
before relying on them.

- **WebTransport** is in all major engines; MDN lists the constructor as
  newly Baseline since March 2026. On Apple platforms it needs iOS/macOS 26.4
  or later. Source:
  [MDN](https://developer.mozilla.org/en-US/docs/Web/API/WebTransport/WebTransport),
  [compat notes](https://echo.semantic-ui.com/compat).
- **`serverCertificateHashes`** (what makes self-signed device certificates
  usable) works in Chromium since version 100, and in Firefox after a series
  of fixes. Source:
  [caniuse](https://caniuse.com/mdn-api_webtransport_webtransport_options_servercertificatehashes_parameter),
  [Bugzilla 1934402](https://bugzilla.mozilla.org/show_bug.cgi?id=1934402).
  **Safari support for this option is not confirmed** and has to be tested on
  a real iPhone before the transport design is final.
- **Chrome Local Network Access.** Since Chrome 142, pages need a user
  permission to reach local addresses, and Chrome is extending that to
  WebTransport. Expect a one-time prompt. Source:
  [Chrome blog](https://developer.chrome.com/blog/local-network-access),
  [guide](https://developer.chrome.com/docs/modern-web-guidance/guides/security/local-network-access).
- **WebAuthn PRF** works with Google Password Manager on Android and with
  Apple Passwords; third-party password managers and some hardware-key paths
  are uneven. A fallback is needed. Source:
  [Corbado support matrix](https://www.corbado.com/blog/passkeys-prf-webauthn).

## Risks, in the order they could sink the design

1. **WebTransport on an ESP32.** WebTransport means HTTP/3 over QUIC with
   TLS 1.3, on a microcontroller. No off-the-shelf stack for this is known to
   work. This needs a hardware spike before more is built on top of it. If it
   fails, the E2E session does not care what carries it, so a lighter
   transport can replace it, but browser rules for reaching local devices
   over anything else are restrictive.
2. **Safari and certificate hashes** (above).
3. **The modem on real hardware.** It is validated against a simulated room
   only. Real speakers, microphones, AGC and noise suppression will need
   tuning, and browsers must be told to disable voice processing on the
   microphone.
4. **Unaudited post-quantum crates** (decision 1).
5. **Cloud storage without a backend.** Google Drive and iCloud both need an
   app registration to be used from a static page. That is a central
   dependency, though not a server.

## Roadmap

| Milestone | Scope |
|---|---|
| **M0** (this change) | Crypto core, pairing code, sealed provisioning, audio modem, simulation, wasm self-test |
| **M1** | `hs-session` handshake and record layer; deterministic certificates |
| **M2** | Hardware spikes: QUIC/WebTransport on ESP32, modem on real audio, wasm runtime with hot swap |
| **M3** | Bootstrap app: QR scan, audio, passkey vault, connect, fetch and cache the device app |
| **M4** | Firmware: provisioning mode, Wi-Fi, mDNS, enrolment, update channels, app host |
| **M5** | Clusters: round-robin connect, replication, CRDT store, queries, leader election |
| **M6** | Connection info in the user's cloud drive |

## Open questions

1. **Hardware.** Which ESP32? The plan assumes an ESP32-S3 with PSRAM (FPU
   for the modem, memory for QUIC and wasm). Does the device have both a
   microphone and a speaker, and how is the QR code presented?
2. **Pairing secret in the QR code** (decision 2): acceptable?
3. **iPhone support**: required at launch?
4. **Resale.** The pairing secret is static. Should factory reset rotate it,
   which needs a display or a reprinted code?
5. **More than one user.** Who may enrol a second user, and how?
6. **Cloud drive registration** (risk 5): acceptable?
