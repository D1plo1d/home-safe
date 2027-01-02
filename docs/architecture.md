# Home Secure architecture

Status: working draft, December 2026. Sections marked **Decided** describe
code that exists. Sections marked **Proposed** are the plan and are meant to
be argued with.

## What this is

An opinionated framework for IoT devices that are secured locally and owned
by the person who holds them.

- Devices are ESP32-class microcontrollers running memory-safe Rust.
- Everything between a user's browser and a device is end-to-end encrypted
  with post-quantum cryptography.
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
 |  eyes    <----- status light --------+--------+  red, green, blue light   |
 |  mic     <===== sealed status =======|        |  speaker (if it has one)  |
 |                                      |        |                           |
 |  WebTransport (self-signed, pinned   | mDNS / |  WebTransport endpoint    |
 |  by certificate hash)   <----------->| LAN /  |                           |
 |    +- E2E session (ML-KEM) <-------->| tail-  |  E2E session              |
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
| `crates/hs-crypto` | Identity (ML-KEM-768), X25519, HKDF, ChaCha20-Poly1305, entropy trait | Built |
| `crates/hs-provision` | Pairing code, sealed Wi-Fi request and status reply | Built |
| `crates/hs-softap` | The device's own Wi-Fi network, for setting it up: ARP, DHCP, UDP on Ethernet frames. And whether a network cable leads to a network | Built, tested against Linux and Chrome, never on a chip |
| `crates/hs-lane` | Sealed frames straight from one device to another on a cable, for what cannot wait a millisecond ([spec](protocols/lane.md)) | Built, tested on a computer, never on a chip |
| `crates/hs-modem` | Data-over-sound modem | Built, simulated only |
| `crates/hs-session` | End-to-end session: ML-KEM handshake, records, wire format | Built |
| `crates/hs-cert` | Weekly transport certificates a paired browser can compute | Built |
| `crates/hs-webtransport` | HTTP/3 and WebTransport codecs for the device-side server | Built |
| `vendor/embedded-quic` | The QUIC stack, with X.509 server certificates added | Vendored |
| `crates/hs-device` | The whole device above its hardware, with no I/O of its own | Built, run on a host only |
| `crates/hs-programs` | On-device WebAssembly programs: stable and beta channels, replaced while running | Built; in the simulator, not in the firmware builds |
| `web/bootstrap` | The single-page app: a Rust/wasm core and a page script | Built, tested in Chrome |
| `web/device-app` | The app a device serves to browsers | Built: one switch |
| `tools/device-sim` | The device core on a host, with a simulated room and Wi-Fi | Built |
| `tools/wt-probe` | Probe of which pinned certificates a browser accepts | Built |
| `crates/hs-sim` | Acoustic channel model, end-to-end flows, demos | Built |
| `bench/device` | Instruction counts per operation under QEMU | Built |
| `bench/stack` | Real devices on stacks the size of a small chip's | Built, run in CI |
| `firmware/` | Firmware for the ESP32-C5, ESP32-S31, ESP32-P4 and classic ESP32: the hardware under the device core | Built and linked for all four chips; never run |
| `products/camera`, `vendor/esp32p4-camera` | A camera's firmware, on the ESP32-P4 with a sensor or the ESP32-S31 with a webcam; the P4's camera port and encoder ([guide](camera.md)) | Built and linked for both; never run |
| `crates/hs-cluster` | Shared data that merges without conflict; leader election | Both carried between devices by `hs-device` |
| `crates/hs-release` | Firmware releases: signed records, and chunk and block hashes so every 1 kB piece is checked; the release tool | Built; carried by `hs-device` (`update.rs`) |
| `crates/hs-proto`, `proto/`, `tools/proto-gen` | What browsers and devices, and devices among themselves, say to each other, as Protocol Buffers: the descriptions, what is made from it for Rust and JavaScript, and a codec of a few kilobytes, for products' own messages too | Built ([app](protocols/app.md), [cluster](protocols/cluster.md)) |
| `crates/hs-proof` | Branches as sparse Merkle trees, cut into shards; updates, proofs and signed checkpoints | Built; devices write them, hold copies for others and read them back (`hs-device`) |
| `crates/hs-access` | Who may do what: people, roles and passes, from papers that admins and people sign ([protocol](protocols/access.md)) | Built, tested with whole simulated devices and in Chrome; never on a chip |
| `crates/hs-mldsa` | ML-DSA-44 within a small chip's stack and heap | Built; used for cards, releases and checkpoints |
| `crates/hs-kem` | ML-KEM-768 in 5 kB of stack and with no key kept but its seed, for chips that have no room for RustCrypto's (feature `small-kem` of `hs-device`, off everywhere else) | Built, compared with RustCrypto's, **reviewed by nobody else** |
| `crates/hs-stick` | A USB stick where others have an SD card: mass storage as blocks for `hs-shelf` | Built, tested on pretend sticks, never on a real one |
| `crates/hs-shelf` | A sealed store for an SD card: records in a log, in one file beside whatever else is on it | Built, tested on pretend cards, never on a real one |
| `crates/hs-film`, `web/film` | A camera's film: the last moments of it for those who watch, recordings, and in the browser drawing them and making MP4s | Built, tested in Chrome with a pretend camera |
| `crates/hs-camera`, `web/camera-app` | A camera as a product: it records to a card without end, the oldest making way for the newest ([guide](camera.md)) | Built, tested in Chrome with a simulated camera and card |
| `crates/hs-look` | Single pictures from a camera to another device of its group, such as a printer, or only where something in them is ([spec](protocols/look.md)) | Built, tested with pretend devices |
| `crates/hs-see` | Finds marks, holes and parts in single pictures, on the camera or on whoever has a webcam | Built, tested on drawn pictures |
| `crates/hs-uvc` | USB webcams that make H.264 or JPEGs, for the ESP32-S31 ([guide](usb-camera.md)) | Built, tested with pretend cameras, never with a real one |
| `crates/hs-usbnet` | Being a USB network adapter for a machine that is then reached through the device alone ([guide](usb-cable.md)) | Built, tested with a real Linux in QEMU, never on a chip |

Every protocol crate is `no_std`, contains no `unsafe`, and is compiled
unchanged for the device, the browser and host tests. Both ends of every
protocol are the same code.

## Decisions

### 1. Identities are ML-KEM keys, named by fingerprint — Decided

Every device and user has one long-term identity: an ML-KEM-768 key pair
(FIPS 203). A party proves its identity by decapsulating, as in KEMTLS,
instead of signing. This avoids post-quantum signatures, which are several
kilobytes and expensive on a microcontroller.

An ML-KEM-768 public key is 1184 bytes, so it is referred to by a 32-byte
SHA-256 fingerprint and fetched in full over the network, then checked.

**ML-KEM alone, not a hybrid.** The first version used X-Wing (ML-KEM-768
plus X25519). It was dropped for the inner session because that session
always runs inside a transport whose key exchange is already a hybrid
(X25519MLKEM768), and because the curve arithmetic was most of the cost:
by instruction count, about 214 ms of device CPU per connection on an
ESP32-C6 for the hybrid against 50 ms for ML-KEM alone
([device-timings.md](device-timings.md)).

What that gives up, if ML-KEM itself were ever broken:

- *Confidentiality* is still covered against a passive attacker by the
  outer layer's X25519.
- *Device authenticity* is still covered by the outer certificate, provided
  the split-key design in decision 6 holds, so that no user can impersonate
  the outer layer.
- *User authenticity is not covered.* The outer layer never authenticates
  the user, so the device's check that it is talking to its owner would
  rest on ML-KEM alone.

The implementation is RustCrypto's `ml-kem`, wrapped in `hs-crypto` and
checked against the standard's example key. It has not had an independent
audit. That is a known gap to close before anything ships.

### 2. Audio provisioning uses X25519 plus a pairing secret — Decided, please review

The brief says the QR code carries the device public key and the audio channel
is encrypted to it. A post-quantum ciphertext to that key is 1088 bytes. At
the modem's current rate that is most of a minute of extra sound, and the
1184-byte key would need a dense QR code.

So the audio leg gets its post-quantum protection a different way:

- The QR code carries an X25519 key, a 256-bit **pairing secret**, and the
  fingerprint of the device's ML-KEM identity. With the transport key of
  decision 6 the whole code is 161 bytes.
- The request is encrypted under `HKDF(X25519 shared secret || pairing secret)`.

An attacker who has not seen the QR code learns nothing even with a quantum
computer, because the pairing secret is symmetric. An attacker who *has* seen
the QR code still has to break X25519. The cost is that the QR code is now a
secret, not just a public key. Full details and the threat model are in
[protocols/provisioning.md](protocols/provisioning.md).

All traffic after provisioning uses ML-KEM. If the modem turns out fast
enough on real hardware, the audio leg can move to ML-KEM too without
changing anything else. Until then, this leg is the one place where secrecy
against someone who has seen the QR code rests on an elliptic curve.

**Four ways to carry it** (the owner, 2026-12-21 and 2026-12-25). The same sealed
request also goes by radio through a device near it that is set up already, over
Bluetooth, or over a Wi-Fi network the device makes itself, as the QR code says. The
app goes through another device when the person has one and both can (none can today:
[off with the radio links](protocols/nearby.md)), then takes Bluetooth when
the browser has it, then sound, and the device's own Wi-Fi only when nothing else is
common to both.
See [provisioning](protocols/provisioning.md#which-way-is-used). Bluetooth
costs about 330 kB of flash and 28 kB of RAM on the C5, so a board with 4 MB
of flash goes without.

### 3. Rust everywhere, size first — Decided

The bootstrap app is Rust compiled to WebAssembly, with no framework, no
`std` and no generated bindings. CI builds it, runs a full provisioning
exchange inside the module under Node, and fails if the gzip size exceeds the
budget in `web/bootstrap/tests/wasm_self_test.mjs`. The module has zero
imports today; each browser API it needs later is one hand-written import.

The first measurement, with the whole crypto, provisioning and modem core
linked in: 131 kB raw, 50 kB gzip, 42 kB brotli. The budget is 64 kB gzip.

The release profile for the whole workspace is `opt-level = "z"`, fat LTO,
one codegen unit, `panic = "abort"`.

### 4. One root secret per device — Decided

A device generates 32 random bytes on first boot and derives everything else
(identity seed, provisioning key, pairing secret) with HKDF. One thing to
store, in encrypted flash.

### 5. End-to-end session — Built, not yet reviewed

A mutually authenticated, forward-secret handshake using only KEMs,
implemented in `crates/hs-session` and specified in
[protocols/session.md](protocols/session.md):

```text
client -> device : one-time ML-KEM key, ciphertext to the device identity,
                   the client's identity encrypted to the device
device -> client : ciphertext to the one-time key, ciphertext to the client
                   identity, confirmation
client -> device : confirmation
```

The device identity is authenticated against the fingerprint from the QR
code. The client identity is authenticated against the fingerprints the
device has enrolled, the first of which arrives during provisioning. Every
stream and the datagram flow then get their own keys. The handshake is
transport-agnostic, so the same code can secure device-to-device links.

Its layout on the transport is fixed too: a handshake stream, then numbered
streams of length-prefixed records and numbered datagrams. The device core
and the single-page app speak it over a real WebTransport connection from
Chrome in CI. The design has had no outside review.

### 6. Certificates any paired browser can compute, that only the device can use — Built, not yet reviewed

WebTransport lets a page connect to a server whose certificate no authority
vouches for, if the page supplies the certificate's hash, but only for
[short-lived ECDSA certificates](https://www.w3.org/TR/webtransport/#custom-certificate-requirements)
(valid for at most two weeks, no RSA). A device that rotates certificates that
often has to get every new hash to every browser somehow.

So the certificate for each week is something a paired browser can rebuild
byte for byte, offline, however long it has been away, without being able to
use it. `crates/hs-cert` implements it and
[protocols/certificates.md](protocols/certificates.md) specifies it.

- The device has one long-term P-256 **transport key**. The private half
  never leaves it. The public half (64 bytes) travels in the pairing code,
  which grows from 97 to 161 bytes.
- Each week's certificate is a fixed template around that public key and
  the week's dates. It contains nothing secret and nothing random, so the
  device and the browser compute the same bytes.
- The browser pins the hashes for the previous, current and next week.

No user can impersonate the device's outer layer to another user, because
the TLS handshake needs the private key. Computing a certificate takes a few
hashes; the browser needs no elliptic-curve code for it.

**This is simpler than first proposed.** The proposal gave every week its
own key (the long-term key plus a public tweak) and had the certificate
signed by a key derived from the pairing secret. That was built, and Chrome
accepted it. It added 25 kB gzipped of P-256 code to the bootstrap app, half
as much again, for no security: a public tweak means one week's key gives
away the rest, and a signing key every paired user holds vouches for
nothing. What is built instead uses the same key every week and fills the
certificate's signature field with a hash, since nothing can check a
signature on a certificate that is pinned and names an unknown issuer. The
cost of the simpler design is the one any server certificate has: a stolen
transport key works until the device is reset.

Chrome 158 opens a session to our own stack presenting such a certificate,
with the hashes computed from the public key and the date alone, and refuses
hashes computed for another key. This runs in CI.

The device needs a clock that is right to within three days. One that has
lost the time and has no way to get it cannot be connected to; see the
risks below.

The probe that established what Chrome requires:

**Tested against Chrome 158** with `tools/wt-probe` (13 December 2026). Each
row is a real WebTransport session with the certificate's hash pinned,
echoing a stream and a datagram:

| Certificate | Accepted |
|---|---|
| ECDSA P-256, self-signed, 10 days | yes |
| ECDSA P-256 key, signed by a different P-256 key | yes |
| ECDSA P-256 key, signed by an Ed25519 key | yes |
| ECDSA P-256 key, signed by an ML-DSA-44 key | yes |
| ECDSA P-256, self-signed, 20 days | no |
| ECDSA P-384, self-signed, 10 days | yes |
| Ed25519, self-signed, 10 days | no |
| ML-DSA-44, self-signed, 10 days | no |

So in Chrome the certificate does not have to be self-signed and whoever
signs it is not examined, which is what this design relies on. The two-week
limit is enforced. The key *inside* the certificate has to be ECDSA, P-256
or P-384. The ML-DSA failure does not show which side refused: Chrome may
not offer that signature algorithm, or the test server may not have been
able to sign with it. Firefox and Safari are not tested yet. A browser that
insisted on self-signed certificates could not be served by any scheme in
which the browser computes the certificate, since that takes the private
key.

The provisioning request carries a timestamp, which is how the device first
learns the time. TLS is not a trust layer here (consequence 1 of the trust
boundary); this only keeps the outer layer from being weaker than it has to
be.

### 7. Data model — Partly built

Data that merges without conflict by default, so writes never wait for
anyone. A leader, chosen by election, only for what cannot be expressed
that way.

`crates/hs-cluster` has both as logic with no I/O, tested against simulated
devices and networks:

- **The store.** Every device holds a full copy of a key-value store and
  writes to its own. Copies exchange what the other is missing. The later
  change to a key wins, by a clock that moves forward with everything a
  device sees, so a device with a wrong or missing clock still orders its
  own changes after what it knew. Deletions are remembered and can win.
  Tested: random writes, deletions and one-way exchanges among three
  devices with disagreeing clocks always converge.
- **The election.** Raft's leader election: numbered terms, one vote per
  device per term, a leader needs more than half. A leader that loses
  touch with the majority stands down. Tested on a network that loses a
  third of its messages and keeps splitting: no term ever has two leaders,
  the smaller side of a split has none, and a leader emerges when the
  network settles.

- **Links between devices** ([cluster protocol](protocols/cluster.md)).
  Every device of an owner holds a membership card signed with the
  owner's fleet key and its cell's roster; devices link only with devices
  showing a card of the same fleet, find their cells' members through a
  DHT, and keep a few links across the fleet. Two devices do not keep a
  connection: one short QUIC handshake carrying the session handshake
  (device identity in the browser's place) leaves them keys, and from then
  on they exchange sealed packets over plain UDP on the same port. Only the
  device with the lower fingerprint dials, so that two dials never collide;
  the other asks to be dialled with an unauthenticated nudge when it has no
  keys. Tested over a simulated network: devices link within seconds,
  refuse a device of another fleet, find each other again after
  a restart or an outage, and follow a device that changes address.

- **The same links by radio** ([without the network](protocols/nearby.md)), **built and
  switched off** (the owner, 2026-12-25): they were to be on all chips or on none, and
  the classic ESP32 has no RAM to be in a cell. When the
  network is gone, devices of a cell send the same packets straight from radio to
  radio over ESP-NOW. It is one more kind of address to the device core and is
  trusted no more than the network. ESP-NOW was chosen because it runs beside a
  Wi-Fi connection on every chip here. Wi-Fi Aware is the standard for this and
  phones have it, but web pages cannot use it, and Espressif's chips cannot run it
  beside an ordinary Wi-Fi connection; it is worth another look when either changes.
  Tested over simulated radios, never on a chip.

- **A Wi-Fi network of the device's own while the owner's is gone** ([how](protocols/nearby.md#a-wi-fi-network-of-its-own);
  the owner, 2026-12-25). For the browser, which cannot use ESP-NOW: the same access
  point a device is set up over, with a password, and over it the same session as
  ever. Off unless switched on. Chosen over a session through Bluetooth, which would
  carry a few tens of kilobytes a second, too little for a 3D printer's files.

- **The store over those links.** Changes are deltas that merge in any
  order, pushed on to every peer as soon as they are made or arrive.
  Hellos carry the copy's root digest; copies that differ narrow the
  difference down by group and bucket digests and swap only those
  buckets' entries, so the cost follows the difference, not the store or
  the number of writers. Deletions are forgotten after thirty days, and a
  device out of touch for longer starts afresh from one that stayed.
  Hellos also say which protocol versions a device speaks. Browsers read
  and write the store, and devices keep it in flash. Tested over a
  simulated network: changes spread within a second, writes made apart
  agree once together, a lost packet is made up for at the next hello,
  and data reaches a device through one between.

- **The election over those links**, with Raft's pre-vote so that a device
  cut off from the rest does not raise its term, and a term ceiling kept in
  flash so that a restart cannot lead to a second vote in a term while
  writing only once in sixteen elections. Tested across three devices: they
  agree on one leader, replace it when it drops off, and a device cut off
  for an hour writes nothing.

- **Proofs for copies held by others** ([proofs and
  checkpoints](protocols/proofs.md)). A device's data is kept in branches,
  each a sparse Merkle tree whose root it signs with its own ML-DSA key
  every few seconds while it writes. Branches too large for one device are
  cut into shards by key prefix; a shard's holder keeps its items and the
  hashes beside its path, follows the writer's updates when asked, and
  proves any of its items, or an absence, in a few hundred bytes. Tested:
  shards of every depth stay in step with the writer through random writes
  and deletions, and no proof bent by a single bit verifies. Carried over
  the DHT (`hs-cluster` `shards`): writers push heads and shards to the
  devices nearest their keys, holders catch up when asked and republish
  hourly, readers check the writer's signature and the proof. Simulated
  with ten thousand devices: a read of one print job from a day of 20,000
  costs well under a kilobyte once the reader has the checkpoint, and
  every item with a copy left stays readable with the printer off and a
  fifth of the fleet gone. Devices hold such copies for each other, in
  memory or on an SD card if they have one ([card](protocols/card.md)).
  What a device writes itself, by app request or from the product's
  machine, is in its flash before it is signed, so that no version is ever
  signed twice for different contents; its card names the key it signs
  with, and whoever holds its copies can hand on that card and key. Tested
  with six whole devices on a network losing one packet in twenty: every
  copy arrives, and with the writer gone and the power cut everywhere,
  every device reads everything. Each write is for the device alone, its
  cell or the whole fleet, and anything but the last is encrypted, so that
  the devices holding copies cannot read it
  ([who can](protocols/proofs.md#who-can-read-it)). A device that joins a
  cell can read what its members wrote for it, even with them off; one that
  leaves can read nothing written after. The app's side is not built.

- **Records a cell agrees on** ([records](protocols/records.md)), for a product's
  machine: which printer makes which copy, each once. A change is done once more than
  half of the cell has it in flash; the elected leader puts them in order. Of two
  devices one has two votes, and goes on without the other. With too
  few devices left, the owner can sign that one goes on without the others, and when
  they are back what both sides did is put together. Tested with over a hundred thousand
  random courses of events, with whole devices and in Chrome.

- **Files** ([files](protocols/files.md)), of any size, for a product's machine: a
  print job, say. A file is encrypted under a key of its own that is part of its
  name, cut into pieces, and kept by devices with an SD card, three copies of each
  piece, so that any two devices can be unplugged. Whoever wants a file kept looks
  after its copies; devices are asked what they have, and there is no list of it.
  Tested with up to twenty whole devices on a network that loses packets.

- **Logs of people's vaults** ([vault](protocols/vault.md)): what a person's browsers
  leave for each other, on three devices with an SD card. Below, section 8.

- **Updates over the air** ([updates](protocols/updates.md)). Releases
  signed by the project's release key; each fleet's admins choose
  channels in a policy signed with the fleet key. Devices announce what
  they hold in the DHT, fetch a kilobyte at a time from any holder,
  checking every piece, write the idle app slot, and in a cell restart
  one at a time with the leader last. A new image confirms itself or goes
  back. Tested over a simulated network (`tests/updates.rs`); the firmware
  side is written against the bootloader crate and has not run on a chip.

Not built: which data is replicated where
(read replicas per collection); queries across devices; the app issuing cards and rosters; the browser
spreading its connections across a cluster. Deleted keys are
remembered for ever, which will need pruning.

### 8. Vault and connection info — Built in the browser; cloud storage not started

What the page keeps (the user's identity key and, for each device, its
pairing code, name and [address book](protocols/app.md#addresses)) is one
encrypted record in the browser's storage: the vault.

- The vault is encrypted with a random **vault key** (AES-256-GCM, through
  WebCrypto).
- The vault key is stored wrapped twice. Once under a key from the
  **passkey**, through the WebAuthn PRF extension, for everyday unlocking.
  There is no passphrase: a lock a person makes up would be the weakest
  thing in the design, and the one a hurried user picks. A browser whose
  passkeys cannot do this is refused, like one that cannot open the
  connection (the owner's decision).
- And once under a **backup code**: 160 random bits, shown once as 32
  characters when the vault is made. The page does not go on until the
  user says the code is saved. The code is not stored anywhere.
- The stored record can be saved as a **backup file**. It is exactly as
  encrypted as it is in the browser. The file and the code together set up
  a new phone with the same identity and devices, so no device has to be
  reset. Coming back this way gives the vault a new key, which is an entry in
  its log: the person's other phones get it sealed for each of them, a lost one
  does not, and the backup code stays the same
  ([a new key](protocols/vault.md#a-new-key)).

- **The list of devices is kept as changes that merge in any order**
  (`web/bootstrap/www/changes.js`): a device added or removed, placed in
  the list, or one of its details set, each with a hybrid-logical-clock
  stamp and the browser's id. The list is what the changes add up to, the
  latest stamp winning for each device and detail (a last-writer-wins
  map); changes that can no longer win are dropped on every save, so the
  vault stays small. Edits made on several browsers, offline, therefore
  come out the same in whatever order they meet. In memory the page works
  on the plain list and turns its edits into changes when it saves.
- **The Wi-Fi for new devices** (the owner, 2026-12-25): the name and password of the
  network that the last device joined, so that the next one need not ask. Kept only
  once a device has joined with them. The form shows the name and offers to give
  another; Settings can forget it. Between browsers, whichever was set or forgotten
  last stands. A backup file saved before it was forgotten still has it, encrypted.
- **Shared through the person's account, offline first** (the owner's
  choice, 2026-12-16). A signed-in browser keeps working from its own copy
  and, in the background (after every save, when it comes back online or
  into view, and every five minutes), fetches the account's copy from the
  project's server (`/vault`), merges it in, and puts the result back
  when the account's copy lacks something. The server stores the record
  exactly as encrypted as a backup file, one per account, at most 512 kB,
  and merges nothing. A copy sealed with another key is another vault
  (another setup, another identity): it is left alone and the page says
  so. The app's own files are kept by a service worker (`www/sw.js`,
  network first), so it opens with no internet.
- **Shared through the devices, with no server** (the owner, 2026-12-28;
  [vault.md](protocols/vault.md)). The vault's changes go into a log of sealed,
  signed entries that are never altered. A browser that opens a device takes those that
  its cluster has and it lacks, and leaves those that the cluster lacks. Three devices
  with an SD card keep them, and can neither read nor add any. On by itself
  where there is a card, and not there where there is none.
- **Somebody who has lost all their phones** scans the code on any of their devices and enters
  their backup code (the owner, 2026-12-31; [recovery.md](protocols/recovery.md)). Each
  phone leaves with every device that it opens what that takes: the identity and the
  vault's key, sealed to the backup code. The devices of a cell pass it on to each other, so
  after a new backup code one of them has to be opened, and the page says which cells have
  yet to hear of it (the owner, 2027-01-01). So the code together with a device is enough
  to be that person, which it was not before: the page says to keep them apart.
- **A second browser joins** by being let in from one that has the vault,
  with a QR code between the two, through one of the person's devices and no server
  (the owner, 2027-01-01; [join.md](protocols/join.md)), or by
  signing in to the same account and entering the backup code. It takes
  the vault as it is (same key, identity and backup code) and adds a
  passkey of its own to the vault's locks, so each browser unlocks with
  its own passkey.
- **Any of a person's phones can remove another** (the owner, 2026-12-29;
  [who it is for](protocols/vault.md#who-it-is-for)), after its person has given their
  passkey right then. The vault gets a new key, which the rest go along to by themselves.
  The backup code outranks the phones, so it can take the vault back from a thief who
  removed the others.
- **What it changes about the risks**, as put to the owner: the contents
  are as safe as before (keys from passkeys and backup codes, nothing a
  person chose, so stolen copies cannot be broken offline); the server
  learns each account's sync times, addresses and roughly how many
  devices (from the size); it could hand back an old copy, which merging
  makes harmless (changes are only ever added together) but can hold
  changes back; and if the server goes away, browsers keep their copies
  and a new phone needs a backup file.
- Not built: an identity towards devices for each browser, so that one
  that was stolen open can be shut out of them, padding the vault's
  size, a copy in the person's own cloud drive as well.
- The page opens on the list and connects to nothing until a device is
  picked. Devices are put in order by holding and dragging them and taken
  off by swiping them away (or with Edit), with Undo for a few seconds
  (`web/bootstrap/www/rows.js`; how it should feel: `docs/design.md`).
  Taking one off does not reset it, and scanning its code adds it back.
  The account and the backup file are in Settings, behind the gear.

Losing the passkey and the backup code loses the vault. Since a device
belongs to its first owner's identity, that means resetting every device.
That is deliberate: there is nobody else who could let the user back in.

Not built: keeping the record in the user's own Google Drive or iCloud, so
that a backup file does not have to be saved by hand and does not go stale
when a device is added. Both need an app registration with the provider.

**In the iPhone app** (`ios/`, the owner, 2026-12-25) the page runs inside an app that
draws the list itself, as a landing page of clusters and devices. The vault is the same,
with a lock of another kind: random bytes in the phone's keychain, given out for Face ID or
the passcode, in place of a passkey. A passkey would tie the app to the website's domain,
which is not chosen yet. What the app gives the page, and to nothing else in it, is in
`ios/page/host.js`.

### 9. WebTransport is the browser transport — Decided

Browser-to-device traffic runs over WebTransport and nothing else. WebRTC
data channels were considered as a fallback and rejected: the standard is
old, message sizes are tightly limited, and streams suffer head-of-line
blocking. The work is to make WebTransport fit on the device, not to route
around it.

**Candidate stack.** [`embedded-quic`](https://github.com/microtun/embedded-quic)
(0.5.0) is a `no_std`, sans-io QUIC client and server with no allocator and
no `unsafe`. It supports the hybrid post-quantum key exchange browsers offer
by default (X25519MLKEM768), ECDSA P-256 signatures, streams and datagrams,
and is interop-tested against Quinn. All of a connection's memory is fixed at
compile time by four parameters. Measured on a 64-bit host with
`size_of::<Connection<S, B, P, D>>()`:

| Stream slots `S` | Buffer per stream `B` | Datagram queue `D` | Connection size |
|---|---|---|---|
| 8 | 1024 | 2400 | 48.5 kB |
| 12 | 1024 | 2400 | 58.9 kB |
| 12 | 2048 | 2400 | 82.9 kB |
| 12 | 4096 | 2400 | 130.9 kB |
| 16 | 2048 | 2400 | 101.2 kB |

These are sizes of the QUIC connection only; TLS handshake stack use and
the network stack come on top and are not measured yet.

**Proven against a real browser** (13 December 2026). The device core
(`crates/hs-device`) runs the QUIC stack above and our own HTTP/3 and
WebTransport codecs (`crates/hs-webtransport`). On a host, behind a UDP
socket, Chrome 158 opens a session to it with the certificate hash pinned,
sends an extended CONNECT that our QPACK decoder reads, and then runs the
whole application over it. CI repeats this on every change.

Two things had to be built to get there:

1. *X.509 on the wire.* `embedded-quic` authenticates with raw public keys
   (RFC 7250) and refused clients that do not offer them, which is every
   browser. `vendor/embedded-quic` is the upstream crate plus a small patch
   that lets a server present an X.509 certificate as opaque bytes. See
   `vendor/README.md`; the change should go upstream.
2. *HTTP/3 and WebTransport.* `hs-webtransport` is `no_std`, allocation-free
   codecs: SETTINGS, stream classification, QPACK without the dynamic table
   (including Huffman strings), the CONNECT response, and session framing.

**What it costs in memory.** A browser will not connect unless it may open
three unidirectional streams for HTTP/3 itself, and the QUIC stack keeps a
slot in reserve for every stream the peer may still open. With room for the
CONNECT stream and a few application streams each way that comes to 16
slots, so the connection that Chrome talked to is 107 kB of fixed state
(2 kB per stream buffer). Three of those slots do almost nothing after the
first second; shrinking them is the obvious saving.

**What is still unproven.** The same thing on a chip, with a real network
stack, and against Firefox and Safari.

`embedded-quic` is new and unaudited. If it does not hold up, the fallback is
Quinn's `quinn-proto` on ESP-IDF with `std` and a heap, which is mature but
has no fixed memory bound.

### 10. Classical signatures only where a browser forces them — Decided

Browsers require the pinned WebTransport certificate to be ECDSA P-256 (it is
the only algorithm every browser must accept for hash-pinned certificates,
and RSA is forbidden). That signature is the one classical-only primitive in
the system, and nothing rests on it: the certificate is pinned by hash, and
the device is authenticated by the ML-KEM session inside. Someone who can
forge P-256 signatures can impersonate the TLS layer and then fails the inner
handshake.

- TLS key exchange with browsers uses X25519MLKEM768, so the outer layer's
  confidentiality is post-quantum too.
- The certificate algorithm must stay swappable. Chrome 158 accepts P-256
  and P-384 keys in pinned certificates and did not complete a handshake
  with an ML-DSA one (decision 6). If browsers start accepting ML-DSA, the
  device switches; if they withdraw the curves before offering a
  replacement, the transport stops working, so this is an availability risk
  to watch, not a confidentiality one.
- The inner session is ML-KEM alone (decision 1). Together with the outer
  key exchange, traffic stays confidential if either ML-KEM or X25519 holds.
- The audio provisioning leg is the exception worth knowing about. It uses
  X25519 plus the pairing secret (decision 2). If elliptic curves fall, that
  leg is protected by the pairing secret alone.

### 11. The chips: ESP32-C5, ESP32-S31 and the classic ESP32 — Decided

The project is designed for two of Espressif's RISC-V chips, and also runs
on the classic ESP32, with less (the owner, 2026-12-21).

| Chip | Cores | Instruction set | Clock | RAM | PSRAM | Network |
|---|---|---|---|---|---|---|
| ESP32-C5 | 1 | RV32IMAC | 240 MHz | 384 kB | up to 16 MB | Wi-Fi 6, 2.4 and 5 GHz |
| ESP32-S31 | 2 | RV32IMAFC | 320 MHz | 512 kB | up to 32 MB | Wi-Fi 6, 2.4 GHz; gigabit Ethernet |
| ESP32-P4 (v3.0 and later) | 2 | RV32IMAFC | 400 MHz | 768 kB | 16 or 32 MB | none: a cable |
| ESP32 (WROOM-32D) | 2 | Xtensa LX6 | 240 MHz | 520 kB, about 290 kB of it for data | none on this module | Wi-Fi 4, 2.4 GHz |

Sources: [ESP32-C5](https://www.espressif.com/en/products/socs/esp32-c5),
[ESP32-S31](https://www.espressif.com/en/products/socs/esp32-s31) and its
[module datasheet](https://documentation.espressif.com/esp32-s31-wroom-1_wroom-1u_datasheet_en.pdf).
The S31 was announced in March 2026 and its datasheets are still marked
preliminary.

The ESP32-P4 is there for cameras (the owner, 2026-12-25): it is the one that has a camera port
and encodes H.264 ([guide](camera.md)).

What follows from this:

- **Standard Rust for the RISC-V chips.** Both are upstream Rust targets
  (`riscv32imac-unknown-none-elf`, `riscv32imafc-unknown-none-elf`), so no
  vendor compiler fork is needed. CI builds the whole device core for both.
  Espressif's Rust HAL and radio driver list them all.
- **The C5 is the floor for everything the project does.** One core, no
  FPU, 384 kB. Everything has to fit and run there; the audio modem is integer arithmetic for this reason. The
  S31's second core and FPU are headroom, not a requirement.
- **RAM is the constraint.** One WebTransport connection is about 107 kB of
  QUIC state. Both chips take PSRAM, which is where more than a couple of
  connections, and the on-device programs, will have to live. The C5 and the
  classic ESP32 use smaller buffers: 69 kB a connection. The stack is the
  other half: the post-quantum arithmetic needs 30 kB in single functions,
  and the device 60 kB in all (`bench/stack`).
- **Timings.** The benchmark runs the C5's instruction set under QEMU; see
  [device-timings.md](device-timings.md). The S31 is faster per instruction
  and has not been modelled separately.

The ESP32-C6 has the C5's instruction set and would run the same build, but
has no PSRAM and is not a target.

**The classic ESP32** is there for the many boards that have one. It needs
Espressif's own build of the Rust compiler, and it has the least RAM for
data, so it goes without Bluetooth, programs and Tailscale. The sums are in
[the firmware's README](../firmware/README.md#memory).
Published attacks get past its secure boot and flash encryption, on its
latest revision too, so a person who has the board should be assumed able to
read its secrets. The other Xtensa chips are not targets.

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
  caniuse now lists Safari on iOS 26.4 and later as supporting it. **That has
  not been tried here** and has to be tested on a real iPhone before the
  transport design is final.
- **Where the app can be hosted.** It needs a plain static HTTPS host that
  adds no Content-Security-Policy of its own: a policy's `connect-src` governs
  WebTransport, and the behaviour being specified blocks hash-pinned
  connections under any policy that does not opt in with
  `'unsafe-webtransport-hashes'`. Sandboxed hosts that also withhold the
  microphone (Claude artifacts, for one) cannot run it. The app is published
  from `main` to GitHub Pages (`.github/workflows/pages.yml`). Source:
  [WPT sync for the CSP behaviour](https://bugzilla.mozilla.org/show_bug.cgi?id=2016081).
- **Chrome Local Network Access.** Since Chrome 142, pages need a user
  permission to reach local addresses, and Chrome is extending that to
  WebTransport. Expect a one-time prompt. Source:
  [Chrome blog](https://developer.chrome.com/blog/local-network-access),
  [guide](https://developer.chrome.com/docs/modern-web-guidance/guides/security/local-network-access).
- **Post-quantum TLS in browsers.** Chrome, Firefox, Safari and Edge offer
  X25519MLKEM768 key exchange by default. No browser negotiates ML-DSA server
  certificates by default yet. After the NSA's 2 December 2026 advisory to
  accelerate the post-quantum transition, Chrome and Edge announced they will
  stop trusting certificate *authorities* with P-256 keys on 15 March 2027;
  leaf keys and certificates that chain to no root, like ours, are not
  covered, but Google has said it may restrict more. Source:
  [Chrome Root Program notice](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o),
  [browser comparison](https://www.postquantumsecurity.org/publications/browsers_pqc.html).
- **WebAuthn PRF** works with Google Password Manager on Android and with
  Apple Passwords; third-party password managers and some hardware-key paths
  are uneven. A fallback is needed. Source:
  [Corbado support matrix](https://www.corbado.com/blog/passkeys-prf-webauthn).

Estimated device timings for every operation are in
[device-timings.md](device-timings.md).

## Risks, in the order they could sink the design

1. **WebTransport on an ESP32.** A real Chrome now completes a session
   against our stack on a host (decision 9), and memory fits on paper. It
   has not run on a chip, where the Wi-Fi stack, a single core and 100 kB
   per connection all have to coexist.
2. **Safari and certificate hashes** (above).
3. **The modem on real hardware.** It is validated against a simulated room
   only. Real speakers, microphones, AGC and noise suppression will need
   tuning, and browsers must be told to disable voice processing on the
   microphone. The data is the hi-hat of a song, all of it between 4.75 and
   7 kHz and mixed quietly: pleasant to hear, but it leans on the top of
   what small speakers and microphones do well, and in simulation it
   tolerates about 18 dB less white noise than the sound before it
   ([provisioning](protocols/provisioning.md#sound)).
4. **Finding a device that cannot say where it is.** Most devices have no
   speaker, so the browser has only the device's `.local` name, which not
   every phone resolves (Android only since 2021, never over a VPN). And
   the browser cannot simply keep trying: Chrome penalises every failed
   WebTransport connection for minutes, so attempts have to be few and
   well timed ([provisioning](protocols/provisioning.md#finding-the-device-afterwards)).
   Once a browser has connected, the device tells it where it is and the
   browser keeps that as an [address book](protocols/app.md#addresses), so
   a number that changes is learned the next time the name works. For the
   first connection, and for a phone that can never use the name, the
   device's light blinks its address for the phone's camera
   ([provisioning](protocols/provisioning.md#the-light-tells-a-camera-the-address-device-to-browser)).
   That works with no network and nobody else's service, and has been
   tested against a model of a camera and a film in Chrome, not yet with a
   real light and a real phone. The owner has decided the order: the name
   where it works; then a record on a small server he runs, which nothing
   may depend on ([lookup](protocols/lookup.md): built and tested locally,
   not deployed); then the light.
5. **An unaudited post-quantum crate** (decision 1).
6. **Cloud storage without a backend.** Google Drive and iCloud both need an
   app registration to be used from a static page. That is a central
   dependency, though not a server.
7. **A device that does not know the time.** Its certificate is chosen by
   date and checked against the browser's clock (decision 6). A device that
   loses power, has no battery-backed clock and cannot reach a time server
   is unreachable until something tells it the time. Nothing does yet;
   candidates are another device in the cluster, or the audio channel.

## Roadmap

| Milestone | Scope | State |
|---|---|---|
| **M0** | Crypto core, pairing code, sealed provisioning, audio modem, simulation | Done |
| **M1** | Session handshake and records; derived certificates | Done, unreviewed |
| **M2** | X.509 in the QUIC stack, HTTP/3 and WebTransport, the device core, a real browser session on a host | Done on a host |
| **M3** | Single-page app: pairing code, passkey vault, sound, connect, fetch, cache and run the device's app | Done, tested in Chrome against the simulated device |
| **M4** | Firmware for the C5, S31 and classic ESP32: Wi-Fi, mDNS, audio, storage, time | Written and built; never run on a chip |
| **M5** | On-device wasm programs with hot reload and update channels | Runtime and requests done and tested on a host. Not in the firmware: needs external RAM, and storage for programs |
| **M6** | Clusters: round-robin connect, replication, CRDT store, queries, leader election | Devices of one fleet link on owner-signed cards, find their cells through a DHT, keep data in step by scope, agree on a leader per cell and hand out jobs once, tested over a simulated network. The cell's machines agree on records. Round-robin, read replicas and queries are not built |
| **M7** | Connection info in the user's cloud drive | Planned; needs an app registration |

Not done anywhere: anything on a real chip, sound through a real speaker
and microphone, scanning the QR code with the camera from inside the page
(a phone's own camera opens the page with the code), Firefox and Safari.

## Open questions

1. **Hardware.** The chips are settled (decision 11), and the owner expects
   most devices to have a microphone and a multi-colour status light but no
   speaker. How is the QR code presented?
2. **Pairing secret in the QR code** (decision 2): acceptable?
3. **iPhone support**: required at launch?
4. **Resale.** The pairing secret is static. Should factory reset rotate it,
   which needs a display or a reprinted code?
5. **More than one user.** Who may enrol a second user, and how?
6. **Cloud drive registration** (risk 6): acceptable?
7. **Keeping time** (risk 7). Is internet time (SNTP) acceptable when the
   network has it, and what should an offline device fall back to?
8. **One transport key for the device's life** (decision 6): acceptable, or
   is weekly key rotation worth 25 kB in the bootstrap app?
