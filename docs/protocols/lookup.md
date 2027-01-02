# Lookup records

How a phone that cannot find a device by its name learns where it is: the
device tells a small server, and the phone asks it. The server keeps
records it cannot read and cannot forge. Nothing depends on it: if it is
slow or gone, a device is found by its name, by the
[address book](app.md#addresses), by
[asking another device](app.md#where-the-others-are) or by
[its light](provisioning.md#the-light-tells-a-camera-the-address-device-to-browser).

The order a browser goes in is the owner's: the name where names work on
that phone, then what the server says, then the address book, then another device.

The code: `crates/hs-lookup` (the formats, shared by the device and the
page), `services/lookup` (the server, a Cloudflare Worker with Workers KV),
`crates/hs-device/src/lookup.rs` (when a device sends), and the lookup
section of `web/bootstrap/www/boot.js`.

## The token, and what comes of it

A browser that is signed in to the server makes a 16-byte random **token**
for a device. From it, with HKDF-SHA-256 (salt `home-secure lookup v1`, the
token as input):

| Label | Length | What it is |
|---|---|---|
| `id` | 16 | where the record is kept: `/r/<32 hex digits>` |
| `mac` | 32 | the key the server checks updates with |
| `seal` | 32 | the key the record is sealed with; the server never has it |

Whoever has the token can read the record. The token is kept in the vault,
and a device tells it to anyone it has let in, so everyone who uses the
device can read its record, signed in or not.

## Giving a device its token

- **In the provisioning song**, as an optional last field of the request:
  `len[1] ‖ token[16] ‖ server` (the server's name, perhaps with `:port`:
  lower-case letters, digits, dots and hyphens, at most 64 bytes). About
  35 bytes: around 1.4 seconds more music. See
  [provisioning](provisioning.md#request-browser-to-device).
- **Over a session**, with the request `set_lookup` of the
  [app protocol](app.md): `05` alone asks for the device's token and server,
  which anyone it has let in may; `05 ‖ token ‖ server` sets them, and `05
  00` clears them, which only its owner may.

A browser claims the record (below) before giving the token, so that the
device's first update is kept. Setting the lookup, even to what it was,
makes the device send at once: that is how a browser that has just claimed
a record has it filled.

## The record

```text
plain   = len[1] ‖ addresses[len] ‖ zero padding to 96 bytes
stored  = counter[8, big endian] ‖ ChaCha20-Poly1305(seal, nonce = counter, aad)(plain) ‖ tag[16]
aad     = "home-secure lookup record" ‖ id[16] ‖ counter[8, big endian]
update  = stored ‖ HMAC-SHA-256(mac, "home-secure lookup update" ‖ id ‖ stored)
```

`addresses` is zero or more of kind[1] ‖ port[2] ‖ length[1] ‖ host[length], the
same that the request `addresses` of the [app protocol](app.md#addresses) answers
with. Kind `01` is a name, `02` an IPv4 address[4], `03` an IPv6 address[16].
A record keeps this form because it is sealed in a fixed size. Every record is the same size (120 bytes stored, 152 sent).
The counter is the time in milliseconds since 1970, or one more than the
last if that is not higher: it is the nonce as well as the version, and is
never used twice with one token.

## Sending an update (device to server)

HTTPS over HTTP/3: the device already speaks QUIC to browsers, so it sends
from its own UDP socket with the same stack, as a client. The request:

```text
:method PUT
:scheme https
:authority <server>
:path /r/<id>
content-length 152

<update>
```

On port 443 unless the server's name gives another; the platform only looks
the name up (`Action::Resolve`). The connection carries this one request
and is closed when the answer comes (H3_NO_ERROR), or given up on after the
QUIC handshake's ten seconds, or twenty in all.

### Checking the server's certificate

Both chips' firmware and the simulator are built with certificate
checking (hs-device's `certificates` feature: about 35 kB of flash on the
ESP32-C5, whose image is then 1.15 MB). Such a device checks the server's
chain the way a browser would, with much less (`crates/hs-chain`):
ECDSA on P-256 or P-384 with SHA-256 or SHA-384 only, a leaf whose
subjectAltName names the server (or its address) and that may serve
HTTPS, intermediates that are CAs, every certificate in date by the
device's clock, and a last signature by one of its **roots**. No RSA, no
revocation, and a certificate with a critical extension it does not know
is refused. Cloudflare serves ECDSA chains to a client that only offers
ECDSA.

The roots come from browsers. The app carries a bundle
(`web/bootstrap/www/roots.js`, made from `tools/roots` by `cargo run -p
hs-chain --example bundle -- VERSION`: ISRG Root X2, GTS Root R4, the two
SSL.com ECC roots and DigiCert Global Root G3, which between them cover the
certificate authorities Cloudflare uses) and gives it to a device with the
request `set_roots` ([app protocol](app.md)) when the device has an older
one. **Only the device's owner may.** Whoever chooses the roots can put in
one of their own and pose as the lookup server to the device; someone
else the owner let in would learn nothing they do not have already (any
of them may ask for the token), but they could hold the device's updates
back, for good if a bundle could not be replaced. So a bundle from the
owner replaces whatever the device has, newer or older, and the app only
ever gives one newer than the device's.

```text
bundle = version[4, big endian] ‖ count[1] ‖ anchor * count
anchor = SHA-256(the root's subject Name, DER)[32] ‖ len[1] ‖ the root's SubjectPublicKeyInfo[len]
```

A device with no roots does not check, only that the server holds the key
of the certificate it shows; a device with roots sends nothing to a server
they do not vouch for.

**A device that has been away a long time** may come back with roots that
no longer lead to the server's chain (a root retired, the server moved to
a new authority) or with a clock that is far behind. Its updates then fail
until a browser connects to it, which brings the current roots and the
time. That browser found the device without the server (by name, address
book or light), so nothing is lost but the server's help in the meantime.
Roots last decades and authorities announce changes years ahead; the app's
bundle is updated well before.

Whatever the device knows, what an update carries is sealed and MACed
with keys the server never sees, so a server that is not the real one can
neither read nor change where a device is. What checking adds is keeping
the record's id from it; see [what that exposes](#what-an-id-gives-away).

A device sends when its addresses differ from what the server last
accepted (kept in its flash, so a restart at the same address sends
nothing), once it knows the time. One request at a time. After a failure
it waits a minute, then two, doubling to an hour.

The server answers:

| Status | Meaning |
|---|---|
| 204 | kept |
| 400 | not 152 bytes |
| 403 | the MAC is wrong |
| 404 | nobody has claimed this record |
| 409 | not newer than the record it has |
| 426 | not over HTTPS |
| 429 | less than ten seconds since the last update |

The server refuses plain HTTP for everything (426), so nothing that names
a record crosses a network in the clear, whoever sends it.

## Reading a record (browser to server)

`GET /r/<id>` answers `stored` (120 bytes), or 404. Anyone may ask; only a
holder of the token can open it. One internet address may read 60 records
a minute (429 beyond that), which makes trying ids pointless; the address
is counted and not kept. The browser waits a second and a half at
most, opens the record, ignores it if its counter is not newer than the
last it saw, and puts its addresses at the front of the address book.

## Accounts and claims

Reading needs nothing. Keeping a record needs a **claim**, and claiming
needs signing in, which is what makes it costly to fill the server with
records.

- **Signing in** is with Google, Apple or GitHub, in a pop-up the server
  runs (`/auth/<provider>?origin=<the app's origin>`). At the end the
  pop-up posts a session to the page that opened it, which must be one of
  the server's `ALLOWED_ORIGINS`, and closes. (For the iPhone app it ends on an address with
  the app's own scheme, which iOS gives only to the app that opened the window.) The session is a token the
  server signs, good for 90 days, kept in the vault. The server keeps no
  name or address: an account is a hash of the provider and the person's id
  there.
- **Claiming**: `POST /claims` with `Authorization: Bearer <session>` and
  `{"id": "<32 hex>", "mac": "<64 hex>"}`. A record already claimed with
  another MAC key is refused (409). Several accounts may claim one record
  (16 at most): the people who live with a device. One account may claim
  64 records.
- **Letting go**: `DELETE /claims/<id>`. When the last claimant lets go,
  the record goes.

## What the server can and cannot do

It cannot read where a device is, or give a browser an address the device
did not send: the record is sealed with a key it never has. It can withhold
a record, give an old one (the browser ignores one older than it has seen),
or give none; each costs the browser a second and a half at most, or one
failed connection attempt. Only the device whose QR code was scanned can
complete a connection anywhere.

It does see which accounts claim how many records, and when each device
updates and from which internet address (Cloudflare's edge sees addresses;
the Worker keeps none and has logs off). Anyone watching the device's
network sees that it talks to the server, and when, but not which record.

## What an id gives away

The id is the one thing that travels without the token's protection: it
names the record in every request. Whoever learns it can read the record
(sealed: they learn its size, which is always the same, and its counter,
which is when the device last moved) and can tell when it changes. They
cannot open it, forge it, or claim it with another key. Ways to learn one:

| Who | How | Now |
|---|---|---|
| Someone on the network path | reads the request | closed: HTTPS only, the server refuses plain HTTP |
| Someone who can intercept the device's connection (a hostile Wi-Fi, DNS spoofing) | poses as the server | closed once a browser has given the device roots; open until then |
| Someone guessing | tries ids | 2¹²⁸ ids and 60 reads a minute |
| The server, or Cloudflare | holds them | by design; it sees addresses and times anyway |
| Someone with a phone's vault | has the token | they have everything |

What a learned id is worth: whether and when the device's address changes,
for as long as the token stays the same. Changing the id with time (an id
per week derived from the token) would end that, at the cost of the server
keeping a record per period; it is not done.

## Vaults

The same server keeps, for each signed-in account, one vault: the record a
browser stores, as encrypted as a backup file (`GET`, `PUT` and `DELETE`
`/vault`, with the session; at most 512 kB; one write a second). Browsers
merge copies themselves; the server cannot read them. See
`docs/architecture.md`, section 8.

It is also where a new browser and one that has the vault meet while the one
lets the other in (`/joins`): [join.md](join.md).

**None of a person's ways back depends on it**: with the code on a device and their backup code they get
everything from their devices ([recovery](recovery.md)).

## Not done

- Roots signed by the project, so that a device takes them only from the
  app that the project publishes and not from any page a let-in browser
  runs. Waits for a signing key, which firmware updates will need too.

- The real sign-ins (Google, Apple, GitHub) are written and have never run:
  they need the owner's registrations with each. The tests use a test-only
  sign-in that production never offers.
- The server is not deployed. Until it is, `DEFAULT_LOOKUP` in `boot.js` is
  empty and the app offers no sign-in. A test or trial on this computer can
  name a server with `?lookup=`.
- With only one device, the app opens it straight away, so the place to
  sign in is the setup form.
