# Tailscale on the device, without external RAM

The question (the owner, 2026-12-20): can a Tailscale client in Rust fit on
the ESP32-C5, which has no external RAM?

**Short answer: the direct-path part fits, measured.** A node that signs
in, reads the map, and talks WireGuard and disco with the owner's phones
adds about 62 kB of flash and 28 kB of RAM to the C5 firmware, and uses no
heap. The relay (DERP) part, for when no direct path exists, is not built:
it needs a TLS client over TCP, which adds roughly 90 kB of flash and,
depending on how large the relay's TLS records get, between 9 kB and 24 kB of
RAM while connected. That likely fits, with little room to spare. Nothing
here has run on a chip or against Tailscale's real servers yet.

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
| A whole node: control, sign-in, map, sessions, inner IPv4/UDP | `node` | A control server assembled from the pieces above, and a peer that is `ts_tunnel` and `ts_disco_protocol` |

The end-to-end test (`tests/node.rs`) has the node upgrade, handshake, ask
to register, receive the sign-in address, follow it up, get authorized,
stream the map, accept a WireGuard handshake from the peer, deliver the
peer's datagram to the device's server port, drop one whose inner address
is not the peer's, send an answer the peer's WireGuard accepts (with a
correct IPv4 checksum), and answer the peer's disco ping with a pong it
opens.

`firmware/src/tailnet.rs` (feature `tailscale`) puts the node in the C5
firmware: a task keeps the control connection, the main loop carries
WireGuard on UDP port 41641 and hands what comes out to the device core as
ordinary UDP from a `100.x` address; what the core sends to a `100.x`
address goes back through the tunnel. Nothing in the device core changed.

## Measured

The C5 firmware, linked with and without the feature (release build, `opt-level
= "s"`, 20 December 2026). Without the feature the build is byte for byte the
same as before.

| | Without | With Tailscale | Added |
|---|---|---|---|
| Code (`.text`) | 1,091,872 | 1,151,006 | 59.1 kB |
| Constants (`.rodata`) | 45,584 | 48,024 | 2.4 kB |
| RAM in fixed use (`.data` + `.bss`) | 226,412 | 254,180 | 27.8 kB |
| Stack left over | 53,376 | 25,600 | |
| Heap used | | | 0 |

Where the 27.8 kB of RAM goes:

| | Bytes |
|---|---|
| The node (`Node<32, 8>`): 4 kB record buffer for control, 32 peers, 8 relay regions, 4 peers with sessions, sign-in address | 12,096 |
| The control task: TCP buffers (2 kB in, 1 kB out) and its own 3 kB of I/O | 6,336 |
| The main loop: the WireGuard socket's buffers (4.6 kB) and two packet buffers | 7,848 |
| Two more sockets in the network stack | 1,464 |

**Where it comes from.** All of the C5's SRAM is already spoken for: fixed
data, 214 kB of heap, and the stack gets the rest. So the 28 kB came out of
the stack, which went from 53 kB to 26 kB. Whether 26 kB is enough is not
known: the browser connection's handshake (ML-KEM, P-256 signing) has not
had its stack use measured. The other way is to keep the stack and take the
28 kB from the heap (`HEAP_BYTES` 150 kB to 122 kB), which leaves less for
the radio; how much the radio uses is not measured either. Both numbers
are the first things to measure on a board (`firmware/README.md`), and they
decide which way to go.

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

1. **DERP, the relay.** Without it the device is reachable only where a
   direct path exists: most home routers allow one, but a phone behind
   carrier-grade NAT talking to a home router that does not map ports may
   not get through. The frames are done; what is missing is TLS 1.3 over
   TCP. A probe with `embedded-tls` for the C5's target came to 88 kB of
   flash, most of it its own copies of P-256, SHA-256 and AES-GCM; the
   firmware already has these through `embedded-quic`, whose TLS 1.3 could
   be given a record layer instead. Certificates check with `hs-chain`, which
   handles the ECDSA chains Let's Encrypt issues for Tailscale's relays.
   The RAM depends on record size. TLS allows 16 kB records, so a safe
   client keeps a 16.6 kB read buffer (24 kB with the write side and TCP).
   Tailscale's relay server writes through a 4 kB buffered writer, so its
   records should not exceed about 4 kB, which would make it about 9 kB in
   all; that has to be checked against a real relay before relying on it.
2. **Fetching the control server's key.** Done once over HTTPS
   (`/key`), then kept; the same TLS client as DERP. Until then the key is
   given at build time.
3. **The sign-in flow in the app.** The node exposes the sign-in address
   the control server gives; the app's Tailscale screens (the design canvas
   "Tailscale access: onboarding and later") would show it. For now the
   prototype joins with an auth key given at build time.
4. **Port mapping** (NAT-PMP, PCP, UPnP), which makes direct paths work
   behind more routers. STUN is built.
5. **The map's packet filter is not enforced.** The device accepts only UDP
   to its server port, only from the sending peer's own tailnet address,
   and then authenticates the browser itself as on the local network.
6. **Larger tailnets.** The table holds 32 peers; more are counted and
   left out. A tag and an access rule that lets only the owner's devices
   see the device keeps its map small.
7. **IPv6 endpoints** are ignored, as the firmware's network stack is IPv4
   only.

Keys come from the device's root secret, so they survive restarts without
a flash record. Tailscale expires node keys (180 days by default) unless
the device is tagged or expiry is turned off; the app should say so when
it sets the device up.

## Try it

```sh
cargo test -p hs-tailnet
HS_TAILSCALE_CONTROL_KEY=<hex> HS_TAILSCALE_AUTH_KEY=tskey-auth-... \
  cargo build --release --features "esp32c5 tailscale" \
  --target riscv32imac-unknown-none-elf   # in firmware/
```

The tests use Tailscale's own Rust implementation (`tailscale-rs`, an
unaudited preview) as the other end, so they check that both agree on the
wire, not that either is right. Nothing has talked to Tailscale's real
control server or relays yet.
