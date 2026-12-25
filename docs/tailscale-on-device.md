# Tailscale on the device, without external RAM

The question (the owner, 2026-12-20): can a Tailscale client in Rust fit on
the ESP32-C5, which has no external RAM?

**Short answer: it fits, relay included, and it is built.** The device
can be a node on its owner's tailnet: turned on from the app, signed in
through Tailscale's own sign-in page (or an auth key), reached directly or
through Tailscale's DERP relay. On the C5 it adds about 103 kB of flash and
17 kB of fixed RAM, plus about 29 kB of heap while Tailscale is on. Nothing
here has run on a chip or against Tailscale's real servers yet; it is tested
against Tailscale's own Rust implementation and a test control server.

The other ESP32 client, MicroLink (C, ESP-IDF), needs 85 to 116 kB of static
SRAM and a 512 kB buffer in external RAM for the control plane. The
difference is in how the map is read, described below.

## What was built

`crates/hs-tailnet`: `no_std`, no heap, sans-IO. The caller owns the
sockets, the clock and the randomness; every table has a size fixed at
compile time.

| Part | Module | Tested against |
|---|---|---|
| Noise IK (control) and IKpsk2 (WireGuard), BLAKE2s, HMAC key derivation | `noise`, `crypto` | The handshake vectors in Tailscale's `ts_noise` |
| Control channel ("ts2021"): HTTP upgrade on port 80, Noise handshake, 4 kB records | `control` | Tailscale's `ts_noise` responder and `ts_control_noise` record codec playing the server |
| HTTP/2, one request at a time, body streamed through | `h2` | The `h2` crate's server: a 300 kB body that only arrives if flow control works, statuses (Huffman-coded), pings |
| The map, read as it streams: own address and name, peers, relay regions, changes, removals, patches, keep-alives | `json`, `netmap` | Tailscale's `ts_control_serde` reading the same 88 kB map response, fed one byte at a time and in every size up to whole |
| WireGuard: both handshake roles, transport, replay window | `wg` | Tailscale's `ts_tunnel`, both directions |
| Disco: ping, pong, call-me-maybe, in NaCl's box | `disco` | Tailscale's `ts_disco_protocol` |
| STUN binding requests ("tailnode", fingerprint) | `stun` | The `stun-rs` crate |
| DERP frames: server key, client info, packets, pings | `derp` | Frames built by hand; the box opened with the server's key |
| TLS 1.3 client for the relay: X25519, ChaCha20-Poly1305, certificates checked with `hs-chain` (ECDSA and RSA chains, ECDSA and RSA-PSS signatures) | `tls` | `rustls` as the server, ECDSA and RSA chains, fed in every piece size |
| The relay: home region chosen by STUN round-trip, packets both ways, call-me-maybe to move to a direct path | `node` | A relay double built on `rustls` |
| A whole node: control, sign-in, map, sessions, relay, inner IPv4/UDP | `node` | A control server assembled from the pieces above, and a peer that is `ts_tunnel` and `ts_disco_protocol` |

`crates/hs-testcontrol` is a Tailscale control server, relay and STUN
responder for tests and for trying things on one computer: sign-in pages
with an Approve button, auth keys, a map streamed on every change, a relay
over TLS. `tailscale-rs` (Tailscale's own client) joins it and reaches the
device through its relay (`crates/hs-testcontrol/tests/phone.rs`,
`crates/hs-device/tests/tailscale.rs`).

### In the device

`hs-device` (feature `tailscale`) holds the node. It shares the device's
UDP port: WireGuard, disco and STUN packets are told apart from QUIC by
their first bytes (QUIC always sets the `0x40` bit; the cluster's packets
start with zero). What comes out of the tunnel is handled as UDP from the
sender's `100.x` address; what the device sends to a `100.x` address goes
back through it. The platform only carries TCP for the node's control
channel and relay (`Action::Connect` and `Close`, `tcp_connected`,
`tcp_received`, `tcp_closed`, `poll_tcp`): `firmware/src/tailnet.rs` with
a task per connection, `tools/device-sim/src/tcp.rs` with threads.

The owner turns it on and off from the app (requests `tailscale`, `tailscale_on` and `tailscale_off`, event
`T`: [protocols/app.md](protocols/app.md#tailscale)). The app gives the
device Tailscale's control server and its key with the request, so the
device never fetches the key; the app's copy is written in by the Pages
build. The device keeps the server and key in its state and rejoins after a
restart. Its node, machine and disco keys come from its root secret, so the
same device is the same node after a restart; turning Tailscale off logs it
out.

### In the app

After setup the app asks how the device is to be reached, with "Local
access only" chosen; "Access from anywhere with Tailscale" runs sign-in
(the device's sign-in address in a Tailscale window, approved there),
checks once whether this phone reaches the device on the tailnet, and says
what to do if not. Settings › Away from home has a switch per device. A
phone that has reached a tailnet address tries Tailscale's addresses first,
since they work at home and away; any other phone tries them last. Tested
in Chrome against the simulator and the test control server
(`web/bootstrap/tests/tailscale.mjs`).

## Measured

The C5 firmware, linked with and without the feature (release build,
21 December 2026).

| | Without | With Tailscale | Added |
|---|---|---|---|
| Code (`.text`) | 1,098,402 | 1,193,852 | 95.5 kB |
| Constants (`.rodata`) | 45,720 | 52,936 | 7.2 kB (4.6 kB of it the relays' root certificates) |
| RAM in fixed use (`.data` + `.bss`) | 226,468 | 243,588 | 17.1 kB |
| Stack left over | 53,312 | 36,192 | |
| Heap, only while Tailscale is on | | | about 29 kB |

The fixed RAM is the two TCP tasks (4 kB in, 2 kB out and 1 kB of I/O
each) and two more sockets in the network stack. The heap is the node
itself (`Node<32, 32>`): a 4 kB control record buffer, 32 peers, 32 relay
regions, four WireGuard sessions, 6 kB of TLS handshake scratch and the
relay's buffers; it is allocated when the owner turns Tailscale on and
freed when they turn it off. The firmware's heap is 214 kB.

Earlier, as a prototype with direct paths only and the node in a static,
it was 62 kB of flash and 28 kB of fixed RAM. Moving the node to the heap
gave most of that RAM back to devices that do not use Tailscale.

### How it stays small

- **The map is never held.** A map response for 40 peers is 88 kB of JSON
  (host details, user profiles, capabilities, DNS). It is read as it
  arrives: a tokenizer with a 96-byte string buffer, a 32-level context
  stack, and the few fields kept per peer (key, disco key, address, home
  relay, four endpoints) written straight into the table. This is where
  MicroLink spends its 512 kB.
- **Buffers the size of a record or a packet.** Control records are at
  most 4 kB, so 4 kB holds one whole; HTTP/2 frames are never buffered, only
  their 9-byte headers.
- **The relay's TLS records are decrypted as they stream.** TLS allows
  16 kB records, and a client that waits for whole records needs a 16 kB
  buffer. This one decrypts application data as it arrives and checks the
  tag at the record's end, closing the connection if it fails; that is
  safe here because every relayed packet is WireGuard, authenticated end to
  end. Handshake records are kept whole in a 6 kB scratch buffer.
- **No network stack inside the tunnel.** The only thing reachable through
  it is the device's WebTransport port, which is UDP. Inner packets are an
  IPv4 header and a UDP header, checked and stripped in place.
- **Few sessions.** Four peers at a time have WireGuard sessions (720 bytes
  each); a fifth takes the place of the one quiet longest.

### Time

X25519 costs 24 ms on a C5 (`docs/device-timings.md`). Answering a WireGuard
handshake takes five of them, about 120 ms, once every two minutes for each
peer in use. The control handshake takes five, once per connection. A disco
key costs one per peer and is kept. ChaCha20-Poly1305 adds about 0.6 ms per
kilobyte each way.

## Not built yet

1. **Port mapping** (NAT-PMP, PCP, UPnP), which makes direct paths work
   behind more routers. STUN is built; without a direct path, the relay
   carries everything.
2. **The map's packet filter is not enforced.** The device accepts only UDP
   to its server port, only from the sending peer's own tailnet address,
   and then authenticates the browser itself as on the local network.
3. **Larger tailnets.** The table holds 32 peers; more are counted and
   left out. A tag and an access rule that lets only the owner's devices
   see the device keeps its map small.
4. **IPv6 endpoints** are ignored, as the firmware's network stack is IPv4
   only.
5. **Key expiry.** Tailscale expires node keys (180 days by default)
   unless the device is tagged or expiry is turned off in the admin
   console. The app does not say so yet.
6. **Closing the sign-in window.** Tailscale's sign-in has no way to send
   the person back to the app, so the app keeps its link to the window it
   opened and closes it once the device is approved. If Tailscale's page
   cuts that link (some sign-in pages send a header that does), the window
   stays open and the person switches back by hand; the app's screen moves
   on either way. Not yet tried against the real page.

## Try it

```sh
cargo test -p hs-tailnet -p hs-testcontrol
cargo test -p hs-device --test tailscale
# A test control server, then the simulator trusting its relay:
cargo run -p hs-testcontrol          # prints control, controlKey, relayRoots
tools/device-sim/target/release/device-sim --site web/bootstrap/dist \
  --tailnet-roots <relayRoots>
# and open the page with ?tailscale=<control>&tailscaleKey=<controlKey>
```

The tests use Tailscale's own Rust implementation (`tailscale-rs`, an
unaudited preview) as the other end, so they check that both agree on the
wire, not that either is right. Nothing has talked to Tailscale's real
control server or relays yet.
