# Letting another phone or computer in

A person's vault opens with a passkey, and a passkey made on an iPhone does not
reach a Linux computer. So each phone or computer has a passkey of its own, and one
that is already in lets the next one in (the owner, 2026-12-25). The backup code
still works too.

The two meet at **one of the person's devices**, which passes sealed letters on between them: no account and no
server (the owner, 2027-01-01). Where there is an account server, a computer that has signed in there can show a code
as well.

The code: `web/join` (the cryptography and the drawing of QR codes, a WebAssembly module fetched
only for this), `web/scan` (reading one off a camera's picture, another, with [rxing](https://github.com/rxing-core/rxing); it imports nothing, so it sees the picture and nothing else), `web/bootstrap/www/join.js` (the screens, and how the letters are sent), `www/scan.js`
(the camera), `crates/hs-device/src/meeting.rs` (the device), and the class `Join` in
`services/lookup` (the same at an account). The tests are `web/bootstrap/tests/meet.mjs` and `join.mjs`, and `crates/hs-device/tests/access.rs`.
**It has not been reviewed by anybody outside, and should be before it protects
anything real. It has never run with a real device or a real camera.**

## What people see

One that is in shows a QR code (Settings, "Phones and computers", "Add"). Both have to be able to reach
the device: at home, or with Tailscale.

- **The new one is a phone.** It scans the code with its own camera app.
- **The new one is a computer.** It opens the app, chooses "I already use another phone", and the code is held up
  to its camera. A computer with no camera gets the same as a link ("Send a link instead").

Both then show the same four digits. The person says so on the one that is in, and gives its passkey. The new one makes its
own, and tells the other one that it has.

With an account server the other way round works too: the new one signs in, shows a code, and a phone that is in scans it and says "Allow".

The others hear of it: the next time each has fetched the account's copy, its list
says who can now open the devices.

## The code

A link to the app with `#join.` and bytes in base64url: 81, and for kind 2 where the two meet. What follows `#` is not
sent to where the page comes from, and the page takes it out of the address at once.

| Bytes | |
|---|---|
| 1 | kind: 1, the new one shows it, and they meet at the account; 2, the one that is in shows it, and they meet at a device |
| 16 | random; for kind 1 the id of the meeting place |
| 32 | secret, random; it goes nowhere but into the code |
| 32 | kind 1: SHA-256("home-secure join key" ‖ the new one's public key ‖ its id in the vault). Kind 2: SHA-256("home-secure join nonce" ‖ nonce) |
| 96 | kind 2: which device, the last 96 bytes of its [pairing code](provisioning.md#pairing-code). So the new one knows it for the right one, and cannot set it up |
| up to 3 times | kind 2: where it is, the likeliest first: port (2, big-endian) ‖ 0 ‖ IPv4 address (4), or port ‖ length (1) ‖ name |

"The code" below is the first 81 bytes.

## What is said

`K(x)` is HKDF-SHA-256 with the whole code as salt and "home-secure join" ‖ secret ‖
`x` as key material.

1. **ask**, by the new one: version (2) ‖ a new ML-KEM-768 public key (1,184 bytes) ‖
   what the vault is to know it by (16 bytes, a hash of [its keys](vault.md#who-it-is-for)) ‖ its name (at most 60 bytes, such as "Chrome on Linux") ‖ HMAC-SHA-256 of all that
   with `K("")`, label "request".
2. **nonce**, kind 2 only, by the one that is in, once it has the ask: the 32 bytes that
   the code is bound to. Both now show the first 64 bits of SHA-256("home-secure join
   digits" ‖ nonce ‖ ask), modulo 10,000.
3. **answer**, by the one that is in, once its person has agreed and given their
   passkey, which also vouches in the vault for the new one: `no`, or the ciphertext (1,088 bytes) ‖ the vault's key sealed with
   ChaCha20-Poly1305 under `K(shared secret)`, label "answer", with SHA-256(ask) as
   associated data; and beside it the vault, encrypted as always.

The new one opens the answer, makes a passkey, wraps the vault's key with what the
passkey yields, and adds that to the vault's locks. From then on it is like any
other of the person's browsers.

## Why each part is there

| Somebody who… | is stopped by |
|---|---|
| is the device where they meet, or runs the account server | the secret in the code: without it they can neither ask, nor answer, nor change either |
| records everything, and has a quantum computer later | ML-KEM, and the secret |
| saw the QR code (a screen share, a photo, the link on its way) and can reach the device | the key pair: the answer opens only for the new one |
| does that and asks first with a key of their own, kind 1 | the code is bound to the new one's key |
| does that, kind 2 | the four digits: they depend on a nonce that is not said until the ask can no longer be changed, so they cannot be worked towards; one chance in 10,000. The new one also finds that its code has been used |
| gets the person to scan a code of theirs | kind 1 works only within one account: they would have to be signed in to the person's own. And the screen says what is about to happen |
| finds the app open | the passkey, which is asked for again (once, if it was given to open the app for this) |
| answers the new one with a vault of their own, to have devices set up in it | the secret again: only who has the code can answer |

What is left: a person who sends somebody a picture of their own kind 2 code and then
confirms the digits has let them in. A thief who is signed in to the person's account
and gets them to scan a code and allow it, too.

## The meeting place at a device

The one that is in asks its person's devices in turn until one can be reached, and has it open a place
(`meet`), for somebody with an identity that follows from the code: the one with the seed
HKDF-SHA-256(the code; no salt; `home-secure/join/v1/guest`, 64 bytes). It lasts ten minutes, and a person has one at a time. Whoever opens a [session](session.md)
with that identity can leave and read letters there (`letters`), and do nothing else: everything else is `MAY_NOT`.

Each of the two counts its letters from 1. A letter has at most 3,500 bytes, and is there until the other one
has said that it has read it. Leaving the same one again does nothing, in case the answer was lost; another one with the same
number is `TAKEN`, which is how the second person with a code learns that it has been used. Once 8 kB wait on a small chip (24 kB on others) the next is `NOT_YET`.

What is said (`ask`, `nonce`, `answer`, and `joined`: the new one's lock, for the list) is JSON with that name, compressed (raw
deflate) and sealed: iv[12] ‖ AES-256-GCM under HKDF-SHA-256(the code; `home-secure/join/v1/letters`), with `from-the-new-one` or `to-the-new-one` as associated
data. It is cut into pieces of 3,400 bytes, each behind a byte that is 1 for the last. This seal keeps what the two call themselves from the
device; what matters is sealed as above, within it.

**A small chip has one connection**, so unless the device says that both can stay (`stay`) each comes by for a moment and
leaves again, and waits 1.2 s. In Chrome with a simulated device both show the number about two seconds after the code was opened.

## The meeting place at an account

`/joins/<id, 32 hex digits>` on the account server, a Durable Object rather than KV,
which can take a minute to show in one place what was written in another. Everything
in it is gone after ten minutes, or when either side is done.

| | |
|---|---|
| `POST` `{"kind": "code"}` | makes it; needs a session |
| `PUT …/ask`, `…/answer` | leaves a part, once: 409 the second time |
| `GET ?have=n` | the parts, as soon as there are more than `n`, or after 20 s |
| `DELETE` | done |

Only the account that made it may do any of that. The server learns that an account let somebody
in, when, and what the new browser calls itself ("Chrome on Linux").

## Who can open the vault, and locking the others out

The vault has a list of the browsers that can open it: by passkey id, what each called
itself and when it came. It is inside the encryption. It is on the screen "Phones and
computers".

**Each of them can remove another there**, with its passkey ([who it is for](vault.md#who-it-is-for)). The rest go
along by themselves, through the devices or the account.

"Lock out all the others" gives the vault a new key, which only this one's passkey and
a new backup code open, and replaces the account's copy. It is for when the backup code may be
known to somebody. The others keep what they
have, and are told that the account's list has a lock they cannot open; scanning lets
the ones that the person still has back in.

**It does not take anything back.** All of a person's browsers share one identity
towards devices, so one that was open when it was stolen can still reach them, until
they are reset. The screen says so. Ending that needs an identity for each browser,
which people now have of their own ([who may do what](access.md)), but not each of their
browsers.
