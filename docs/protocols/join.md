# Letting another phone or computer in

A person's vault opens with a passkey, and a passkey made on an iPhone does not
reach a Linux computer. So each phone or computer has a passkey of its own, and one
that is already in lets the next one in (the owner, 2026-12-25). The backup code
still works too.

The code: `web/join` (the cryptography and the QR code, a WebAssembly module fetched
only for this), `web/bootstrap/www/join.js` (the screens), and the class `Join` in
`services/lookup` (where the two meet). The test is `web/bootstrap/tests/join.mjs`.
**It has not been reviewed by anybody outside, and should be before it protects
anything real.** It needs the account server, which is not deployed yet.

## What people see

The phone always does the scanning, with its own camera app.

- **The new one is a computer.** It opens the app, chooses "Use the devices from your
  account" and signs in, and shows a QR code. A phone that is in scans it, says
  "Allow", and the computer makes its passkey.
- **The new one is a phone.** One that is in shows a QR code (Settings, "Phones and
  computers", "Add"). The new phone scans it and signs in to nothing. Both show the
  same four digits; the person says so on the one that is in, and gives its passkey.

The others hear of it: the next time each has fetched the account's copy, its list
says who can now open the devices.

## The code

A link to the app with `#join.` and 81 bytes in base64url. What follows `#` is not
sent to where the page comes from, and the page takes it out of the address at once.

| Bytes | |
|---|---|
| 1 | kind: 1, the new one shows it; 2, the one that is in shows it |
| 16 | id of the meeting place, random |
| 32 | secret, random; it goes nowhere but into the code |
| 32 | kind 1: SHA-256("home-secure join key" ‖ the new one's public key ‖ its id in the vault). Kind 2: SHA-256("home-secure join nonce" ‖ nonce) |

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
| runs the account server | the secret in the code: without it they can neither ask, nor answer, nor change either |
| records everything, and has a quantum computer later | ML-KEM, and the secret |
| saw the QR code (a screen share, a photo) and can read the server | the key pair: the answer opens only for the new one |
| does that and asks first with a key of their own, kind 1 | the code is bound to the new one's key |
| does that, kind 2 | the four digits: they depend on a nonce that is not said until the ask can no longer be changed, so they cannot be worked towards; one chance in 10,000. The new one also finds that its code has been used |
| gets the person to scan a code of theirs | kind 1 works only within one account: they would have to be signed in to the person's own. And the screen says what is about to happen |
| finds the app open | the passkey, which is asked for again (once, if it was given to open the app for this) |
| answers the new one with a vault of their own, to have devices set up in it | the secret again: only who has the code can answer |

What is left: a person who sends somebody a picture of their own kind 2 code and then
confirms the digits has let them in. A thief who is signed in to the person's account
and gets them to scan a code and allow it, too.

## The meeting place

`/joins/<id, 32 hex digits>` on the account server, a Durable Object rather than KV,
which can take a minute to show in one place what was written in another. Everything
in it is gone after ten minutes, or when either side is done.

| | |
|---|---|
| `POST` `{"kind": "code"}` or `{"kind": "invite"}` | makes it; needs a session |
| `PUT …/ask`, `…/nonce`, `…/answer` | leaves a part, once: 409 the second time |
| `GET ?have=n` | the parts, as soon as there are more than `n`, or after 20 s |
| `DELETE` | done |

Only the account that made it may do any of that, except that anyone who has the id of
an `invite` may ask, listen and end it. The server learns that an account let somebody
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
