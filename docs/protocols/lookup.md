# Lookup records

How a phone that cannot find a device by its name learns where it is: the
device tells a small server, and the phone asks it. The server keeps
records it cannot read and cannot forge. Nothing depends on it: if it is
slow or gone, a device is found by its name, by the
[address book](app.md#addresses) or by
[its light](provisioning.md#the-light-tells-a-camera-the-address-device-to-browser).

The order a browser goes in is the owner's: the name where names work on
that phone, then what the server says, then the address book.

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
- **Over a session**, with the Lookup request (`05`) of the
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

`addresses` is what the device's Addresses request (`04`) answers, without
its status byte. Every record is the same size (120 bytes stored, 152 sent).
The counter is the time in milliseconds since 1970, or one more than the
last if that is not higher: it is the nonce as well as the version, and is
never used twice with one token.

## Sending an update (device to server)

```text
PUT /r/<id> HTTP/1.1
Host: <server>
Content-Type: application/octet-stream
Content-Length: 152
Connection: close

<update>
```

Plain HTTP, on port 80 unless the server's name gives another: everything
in it is sealed already, and the device has no TLS client. A device sends
when its addresses differ from what the server last accepted (kept in its
flash, so a restart at the same address sends nothing), once it knows the
time. One request at a time. After a failure it waits a minute, then two,
doubling to an hour.

The server answers:

| Status | Meaning |
|---|---|
| 204 | kept |
| 400 | not 152 bytes |
| 403 | the MAC is wrong |
| 404 | nobody has claimed this record |
| 409 | not newer than the record it has |
| 429 | less than ten seconds since the last update |

## Reading a record (browser to server)

`GET /r/<id>` answers `stored` (120 bytes), or 404. Anyone may ask; only a
holder of the token can open it. The browser waits a second and a half at
most, opens the record, ignores it if its counter is not newer than the
last it saw, and puts its addresses at the front of the address book.

## Accounts and claims

Reading needs nothing. Keeping a record needs a **claim**, and claiming
needs signing in, which is what makes it costly to fill the server with
records.

- **Signing in** is with Google, Apple or GitHub, in a pop-up the server
  runs (`/auth/<provider>?origin=<the app's origin>`). At the end the
  pop-up posts a session to the page that opened it, which must be one of
  the server's `ALLOWED_ORIGINS`, and closes. The session is a token the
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
updates and from which internet address. Anyone watching the device's
network sees that it talks to the server, and the record's id, which never
changes.

## Not done

- The real sign-ins (Google, Apple, GitHub) are written and have never run:
  they need the owner's registrations with each. The tests use a test-only
  sign-in that production never offers.
- The server is not deployed. Until it is, `DEFAULT_LOOKUP` in `boot.js` is
  empty and the app offers no sign-in. A test or trial on this computer can
  name a server with `?lookup=`.
- With only one device, the app opens it straight away, so the place to
  sign in is the setup form.
