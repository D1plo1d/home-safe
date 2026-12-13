# Session protocol, version 1

The end-to-end session between a user's browser and a device. It runs
inside the WebTransport connection and is the layer that authenticates both
ends; the transport underneath is treated as untrusted. Implemented in
`crates/hs-session`.

**This protocol is new and has had no outside review.** It follows the
shape of KEMTLS: authentication by key encapsulation, no signatures.

## Keys

| Key | Held by | Lifetime |
|---|---|---|
| Device identity, ML-KEM-768 | device | permanent; fingerprint in the QR code |
| Client identity, ML-KEM-768 | user's browser | permanent; fingerprint enrolled on the device |
| Ephemeral, ML-KEM-768 | client | one handshake |

The client must already hold the device's full identity key and have checked
it against the fingerprint from the QR code.

## Messages

```text
client                                                            device
hello  = version[1] = 1
       ‖ eph[1184]                     one-time public key
       ‖ ct_D[1088]                    encapsulated to the device identity
       ‖ sealed(client identity)[1184 + 16]
                                                              -------->
reply  = ct_E[1088]                    encapsulated to eph
       ‖ ct_C[1088]                    encapsulated to the client identity
       ‖ confirm_D[16]
                                                              <--------
finish = confirm_C[16]
                                                              -------->
```

Sizes: 3473, 2192 and 16 bytes.

## Key schedule

`ss_D`, `ss_E` and `ss_C` are the shared secrets of the three
encapsulations. HKDF is HKDF-SHA-256; the AEAD is ChaCha20-Poly1305.

```text
k_id       = HKDF(salt = SHA-256("home-safe/session/v1/hello" ‖ fp_D ‖ version ‖ eph ‖ ct_D),
                  ikm  = ss_D, info = "client identity")
sealed(x)  = AEAD(k_id, nonce 0, no associated data, x)

transcript = SHA-256("home-safe/session/v1/transcript" ‖ fp_D ‖ SHA-256(hello) ‖ ct_E ‖ ct_C)
prk        = HKDF-Extract(salt = transcript, ikm = ss_D ‖ ss_E ‖ ss_C)
confirm_D  = AEAD(HKDF-Expand(prk, "device confirm"), nonce 0, aad = transcript, empty)
confirm_C  = AEAD(HKDF-Expand(prk, "client confirm"), nonce 0, aad = transcript, empty)
```

`fp_D` is the device identity fingerprint.

## Device behaviour

1. Decapsulate `ct_D`; open the sealed client identity. Failure: reject.
2. Ask the application whether that identity's fingerprint is enrolled. If
   not: reject, sending nothing.
3. Encapsulate to `eph` and to the client identity; send the reply.
4. Accept no application data until `confirm_C` verifies. Only then is the
   user authenticated.

## Records

Each stream direction and each datagram direction has its own key:

```text
key = HKDF-Expand(prk, kind[1] ‖ from_client[1] ‖ id[8, little endian])
      kind "s" for a stream (id = the transport's stream id), "d" for datagrams (id = 0)
```

- **Streams:** records are sealed with a counter nonce starting at zero and
  must be opened in order. A record that is altered, repeated, dropped or
  reordered fails, and the stream is abandoned.
- **Datagrams:** each carries its 64-bit number, used as the nonce. The
  receiver accepts a number once, and only if it is newer than, or within
  64 of, the newest it has accepted.

How records are framed on a stream is the transport integration's job and
is not specified yet.

## What it provides

- **Device authentication.** Only the holder of the device identity can
  recover `ss_D`, without which neither the client identity nor the session
  keys can be computed.
- **User authentication.** Only the holder of the client identity can
  recover `ss_C` and so produce `confirm_C`.
- **Forward secrecy.** `ss_E` depends on a key the client discards after
  the handshake. Later theft of both identity keys does not reveal past
  session keys.
- **Identity hiding.** The client's identity key is encrypted to the
  device, so an observer of the transport does not learn which user is
  connecting. The device's identity is not hidden: anyone who knows its
  public key can tell whether a hello is addressed to it only by trying to
  be the device.
- **No cross-talk.** Keys are bound to the device, to the whole transcript,
  and to the stream and direction.

## Known limits

- **ML-KEM is the only assumption.** There is no classical fallback in this
  layer (architecture decision 1).
- **A hello can be replayed** to make the device do the work of answering
  (about 63 ms on an ESP32-C6). It yields nothing, but it is a cost; the
  transport's own handshake comes first and is the place to rate-limit.
- **The device learns which enrolled user is calling before that user is
  proven.** It must not act on the claim until the finish verifies.
- **No session resumption and no rekeying.** A new connection is a new
  handshake.
