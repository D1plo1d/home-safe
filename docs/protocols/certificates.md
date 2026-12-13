# Transport certificates, version 1

How a device's WebTransport certificate is made, so that a paired browser
can compute its hash without contacting the device. Implemented in
`crates/hs-cert`.

**This construction is new and has had no outside review.** TLS is not what
authenticates a device (the [session](session.md) inside the connection
does), so a flaw here weakens the outer layer only.

## Why

A browser will open a WebTransport session to a server that no certificate
authority vouches for if the page supplies the SHA-256 hash of the server's
certificate. The certificate must then be valid for no more than two weeks
and hold an ECDSA key. So a device needs a new certificate about weekly, and
every paired browser needs its hash, including a browser that last saw the
device months ago and can only reach it over this very connection.

## Design

The device has one long-term P-256 **transport key**. Its public half
travels in the pairing code. Each week's certificate is a fixed template
around that public key and the week's dates. Nothing in it is secret and
nothing in it is random, so the device and every paired browser produce the
same bytes, and the same hash.

What makes the certificate the device's is the private key, which never
leaves the device and without which a TLS handshake cannot be completed.

Computing a certificate takes a few SHA-256 blocks. A browser needs no
elliptic-curve code for it.

## Inputs

| Value | Held by | Where it comes from |
|---|---|---|
| Transport key `k` (P-256 scalar) | device only | 32 bytes derived from the device root secret, as `(seed mod (n − 1)) + 1` |
| Transport public key `K = k·G`: X ‖ Y, 64 bytes | device, paired browsers | the pairing code |
| Period `i` | everyone | the clock: `floor(Unix time / 604800)` |

## The certificate

X.509 version 3, DER, at most 333 bytes:

| Field | Value |
|---|---|
| Serial number | the byte `01` followed by `i` as 8 bytes, big endian |
| Signature algorithm | ecdsa-with-SHA256 |
| Issuer | `CN=home-safe pinned by hash` (UTF8String) |
| Not before | start of the period minus 3 days |
| Not after | end of the period plus 3 days |
| Subject | `CN=home-safe device` (UTF8String) |
| Public key | id-ecPublicKey, prime256v1, `04 ‖ K` |
| Extensions | keyUsage, critical, digitalSignature only |
| Signature | see below |

Times are `UTCTime` through 2049 and `GeneralizedTime` from 2050.

### The signature field is not a signature

A certificate that is accepted because its hash is pinned, and that names an
issuer nobody has a key for, carries a signature that nothing can check.
Making it a real one would mean giving every browser a signing key and the
code to sign with, for no gain. So the field is filled, in the shape of an
ECDSA signature, with two numbers derived from the bytes that would have
been signed (`tbs`, the DER of the `TBSCertificate`):

```text
r = SHA-256("home-safe/cert/v1" ‖ "/unsigned/" ‖ "r" ‖ tbs), top bit cleared
s = SHA-256("home-safe/cert/v1" ‖ "/unsigned/" ‖ "s" ‖ tbs), top bit cleared
signature = DER SEQUENCE { INTEGER r, INTEGER s }
```

Clearing the top bit keeps both below the order of the curve.

## Use

- **Device:** at time `T` present the certificate for period `floor(T /
  604800)` and sign the TLS handshake with `k`.
- **Browser:** pass the hashes for the previous, current and next period as
  `serverCertificateHashes`.

Each certificate is valid for thirteen days. The connection works while the
two clocks agree to within three days.

## Properties

- **Only the device can use the certificate.** The TLS handshake needs `k`.
  A paired user cannot impersonate the device's outer layer to another
  paired user, and neither can anyone else.
- **The certificate and its hash are public.** Anyone who has connected to
  the device has seen `K` and can compute every future certificate. That
  gives them nothing: a certificate is no use without `k`.
- **The key does not rotate.** The weekly certificate satisfies the
  browser's limit; it does not limit how long a stolen `k` is useful. A
  stolen `k` lets an attacker on the network stand in for the device at the
  outer layer until the device is reset. The inner session still stops
  them reading or forging anything.

An earlier draft gave each week its own key, the long-term key plus a public
tweak, and signed the certificate with a key derived from the pairing
secret. It worked in Chrome. It was dropped because it added 25 kB
(gzipped) of elliptic-curve code to the bootstrap app, half as much again,
and bought no security: the tweak was public, so one week's key gave away
all of them, and the signing key was known to every paired user.

## Tested

- Chrome 158 accepts this certificate from our own QUIC stack with the three
  hashes computed from `K` and the date alone, and refuses the connection
  when the hashes are computed for a different key (`tools/wt-host`, run in
  CI).
- Chrome 158 refuses a certificate with no extensions, which is why there is
  one.
- The known answer below was rebuilt byte for byte by an independent
  implementation written from this document (Python, with OpenSSL deriving
  `K`).

Firefox and Safari are not tested. A browser that insisted on checking the
signature of a pinned certificate could not accept any certificate that is
not self-signed, and a self-signed one cannot be computed without `k`.

## Known limits

- **The device needs a clock that is right to within three days.** A device
  that has lost track of time and cannot reach a time source cannot be
  connected to until it is told the time some other way. That way does not
  exist yet.
- **Classical cryptography.** Browsers accept nothing else here.
- **`K` is not checked by the browser** to be a point on the curve, which
  would take the arithmetic this design avoids. A wrong value yields
  hashes that match nothing, and the connection fails.

## Known answer

```text
transport key seed   07 × 32
period               2924             (12 to 25 January 2026)

K   84928bd3491ffde7ad42a11aa13f1d5870b1966234ef02f7fe427b242c5fde45
    fb5da83741a48081a7ae2f7451fa0154a786e846485e73e52bb9e145d0e05993
certificate, 329 bytes
  308201453081eda0030201020209010000000000000b6c300a06082a8648ce3d
  04030230233121301f06035504030c18686f6d652d736166652070696e6e6564
  2062792068617368301e170d3236303131323030303030305a170d3236303132
  353030303030305a301b3119301706035504030c10686f6d652d736166652064
  65766963653059301306072a8648ce3d020106082a8648ce3d03010703420004
  84928bd3491ffde7ad42a11aa13f1d5870b1966234ef02f7fe427b242c5fde45
  fb5da83741a48081a7ae2f7451fa0154a786e846485e73e52bb9e145d0e05993
  a3123010300e0603551d0f0101ff040403020780300a06082a8648ce3d040302
  0347003044022009ab4f7b0e4042a6b87a86001d841ce657c7e926037956215a
  380d7f4ed4373602202fc16a0fe51ab49550ed1356ae86d1d522e46c0d6e6aef
  aec53bbb0cfa8299c6
SHA-256              23cf344b595a437969f0ad81dffc1993aeaf5e8de784f771bee94d591856dba5
```
