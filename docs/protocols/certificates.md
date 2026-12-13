# Transport certificates, version 1

How a device's WebTransport certificate is derived, so that a paired browser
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

## Inputs

| Value | Held by | Where it comes from |
|---|---|---|
| Transport key `k` (P-256 scalar) | device only | derived from the device root secret |
| Transport public key `K = k·G`, 33 bytes compressed | device, paired browsers | the pairing code |
| Pairing secret, 32 bytes | device, paired browsers | the pairing code |
| Period `i` | everyone | the clock: `floor(Unix time / 604800)` |

## Derivation

HKDF is HKDF-SHA-256. `n` is the order of P-256. Integers are big endian.

```text
tweak    t_i = HKDF(salt = "home-safe/cert/v1", ikm = K, info = "leaf" ‖ i[8], 32 bytes) mod n
leaf key     = k + t_i  mod n              device only
leaf public  = K + t_i·G                   anyone holding K

signer   s   = (HKDF(salt = "home-safe/cert/v1", ikm = pairing secret, info = "issuer", 32 bytes)
                mod (n − 1)) + 1
```

The device's `k` is derived the same way as `s`: 32 bytes reduced into
`1 … n − 1`.

## The certificate

X.509 version 3, DER, at most 328 bytes:

| Field | Value |
|---|---|
| Serial number | the byte `01` followed by `i` as 8 bytes |
| Signature algorithm | ecdsa-with-SHA256 |
| Issuer | `CN=home-safe pairing` (UTF8String) |
| Not before | start of the period minus 3 days |
| Not after | end of the period plus 3 days |
| Subject | `CN=home-safe device` (UTF8String) |
| Public key | id-ecPublicKey, prime256v1, the leaf public key uncompressed |
| Extensions | keyUsage, critical, digitalSignature only |

Times are `UTCTime` through 2049 and `GeneralizedTime` from 2050. The
signature is ECDSA with SHA-256 by `s`, with the deterministic nonce of
RFC 6979 and no normalisation of the result, encoded as a DER sequence of
two integers.

Every byte is a function of `K`, the pairing secret and `i`, so everyone
who holds those computes the same certificate and the same hash.

## Use

- **Device:** at time `T` present the certificate for period `floor(T /
  604800)` and prove possession of its leaf key in the TLS handshake.
- **Browser:** pass the hashes for the previous, current and next period as
  `serverCertificateHashes`.

Each certificate is valid for thirteen days. The connection works while the
two clocks agree to within three days.

## Properties

- **Only the device can use the certificate.** The TLS handshake needs the
  leaf private key, which needs `k`. A paired user cannot impersonate the
  device's outer layer to another paired user.
- **The hash cannot be computed without the pairing secret,** because the
  signature cannot. This is a convenience more than a defence: the hash of
  a certificate is not a secret once the device has presented it.
- **One week's key is no use in another week,** to an attacker who does not
  already hold `k`.
- **A leaf key is as sensitive as the transport key.** `t_i` is public, so
  whoever learns one leaf key learns `k` and every other leaf key. The
  device must protect them equally.
- **The issuer signature proves nothing about the device.** Anyone with the
  pairing secret can produce it. Nothing verifies it; it exists to make the
  bytes reproducible and the certificate well formed.

The additive derivation is the one used for unhardened child keys in
Bitcoin wallets (BIP 32) and for Tor onion service keys.

## Tested

- Chrome 158 accepts this certificate from our own QUIC stack with the three
  hashes computed from `K` and the pairing secret alone, and refuses the
  connection when the hashes are computed with a wrong pairing secret
  (`tools/wt-host`, run in CI).
- Chrome 158 refuses a certificate with no extensions, which is why there is
  one.
- The known answer below was reproduced with an independent implementation
  (Python `cryptography` on OpenSSL), signature included.

Firefox and Safari are not tested.

## Known limits

- **The device needs a clock that is right to within three days.** A device
  that has lost track of time and cannot reach a time source cannot be
  connected to until it is told the time some other way. That way does not
  exist yet.
- **Changing the pairing secret changes every certificate.** Every paired
  browser needs the new secret.
- **Classical cryptography.** Browsers accept nothing else here.

## Known answer

```text
transport key seed   07 × 32          (k = seed mod (n − 1) + 1)
pairing secret       09 × 32
period               2924             (12 to 25 January 2026)

K                    0384928bd3491ffde7ad42a11aa13f1d5870b1966234ef02f7fe427b242c5fde45
certificate, 322 bytes
  3082013e3081e6a0030201020209010000000000000b6c300a06082a8648ce3d
  040302301c311a301806035504030c11686f6d652d736166652070616972696e
  67301e170d3236303131323030303030305a170d323630313235303030303030
  5a301b3119301706035504030c10686f6d652d73616665206465766963653059
  301306072a8648ce3d020106082a8648ce3d030107034200044d8d5946eb3fc8
  d2414b6e055124f4327ec564d65867aecf1c0f8e4a7a63bf9d80e59b2bbebe70
  3aa96bdd8cb96bb3debdc31a0a701013ba775b93e50ee08456a3123010300e06
  03551d0f0101ff040403020780300a06082a8648ce3d04030203470030440220
  1ebe6d0f45961b1d08e44e5f54da09057a34adcb93aaa4ac078300a2c0ce292b
  0220372f979d5527b2b81eb3ace49bf6adbac06eeb486e76fef89c0b3606b652
  1499
SHA-256              09f2a2ad6129b8208f72b8e7898a4e1bc99533e26e0d378efa665938b4694c76
```
