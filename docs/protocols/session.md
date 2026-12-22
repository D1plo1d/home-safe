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

## On the transport

The session runs over any transport that offers reliable streams and,
optionally, unreliable datagrams. For browsers that is WebTransport. The
transport's own stream numbers are not used, because a browser does not
reveal them to a page.

Every stream starts with a header from whoever opened it:

```text
00                  the handshake stream
01 ‖ number[8]      a stream of records; number is big endian
02                  the identity stream
03                  a request to set the device up
```

**Identity stream.** A client that has the device's fingerprint but not yet
its 1184-byte identity key opens a stream with header `02`. The device
answers with the key and closes the stream. The client checks the key
against the fingerprint before using it, and keeps it for next time.
Nothing here is secret or needs authenticating: a wrong key fails the
fingerprint check.

**Handshake stream.** The client opens one stream with header `00`, sends
the hello, reads the reply, sends the finish and closes the stream. Until
the finish verifies, the device accepts no record streams and no datagrams.

**Provisioning stream.** On a device waiting to be set up, a stream with
header `03` carries a sealed request and its sealed reply
([provisioning](provisioning.md#over-the-devices-own-wi-fi)). It has nothing
to do with the session and needs none.

**Record streams.** Each side numbers the streams it opens from zero. The
two directions of a stream have separate keys:

```text
key = HKDF-Expand(prk, "s" ‖ opened_by_client[1] ‖ sent_by_client[1] ‖ number[8])
```

After the header a stream is a sequence of records, in both directions if
the stream is bidirectional:

```text
record = header[2] ‖ ciphertext[length] ‖ tag[16]
header = last[1 bit] ‖ length[15 bits]          length ≤ 4096
```

A record is sealed with ChaCha20-Poly1305 under the direction's key, with
the record's position in that direction (0, 1, 2, …) as the nonce and its
header as associated data. The sender sets `last` on its final record, which
may be empty.

The receiver:

- accepts a stream number from the peer once, and only if it is newer than,
  or within 64 of, the newest it has accepted;
- refuses a header whose length is over 4096 without waiting for more;
- abandons the stream if a record fails, or if anything follows the last
  record;
- treats a stream that ends without a last record as cut short.

**Datagrams.** Each direction has one key:

```text
key      = HKDF-Expand(prk, "d" ‖ sent_by_client[1] ‖ sent_by_client[1] ‖ 0[8])
datagram = number[8] ‖ ciphertext ‖ tag[16]
```

`number` counts the sender's datagrams from zero, big endian, and is the
nonce. The receiver accepts a number once, and only if it is newer than, or
within 64 of, the newest it has accepted. A datagram that fails to verify
does not use up its number.

Overhead: 18 bytes per record, 9 per stream, 24 per datagram.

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
- **No replay, reordering or silent truncation** by whoever carries the
  bytes. A record cannot be repeated, moved or dropped, a whole stream
  cannot be played back within the session, and a stream cannot be ended
  early without the receiver knowing.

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
- **Record lengths and stream counts are visible** to whoever carries the
  bytes. Contents are not.
- **A stream that arrives more than 64 behind the newest is refused,** as
  the price of refusing replays with fixed memory. The opener has to retry
  on a new stream.
- **Stream headers are not authenticated on their own.** A changed number
  selects keys under which the first record fails. Someone carrying the
  bytes can use up stream numbers this way, which is no more than they can
  do by dropping packets.
