# Coming back with a device and the backup code

Somebody has lost all their phones. They scan the QR code on any of their devices with a
new one, enter their backup code, and are back: no backup file, no account, no server, no internet
but for the page itself (the owner, 2026-12-31).

Code: `web/bootstrap/www/recovery.js` (the browser), `crates/hs-device/src/recovery.rs` (the
device). **Never run on a chip, and it needs outside cryptographic review.**

It is in every device but those with 4 MB of flash and an SD card, which have no room for it. It
takes no SD card, and nobody is asked anything: each phone leaves what it takes with every device
that it opens, a moment after the [vault's log](vault.md) has been gone through, and again when
there is something new to leave.

## What is left with a device

From the backup code follow (HKDF-SHA-256, no salt; the code's 20 bytes as key material):

| `info` | |
|---|---|
| `home-secure/vault/v1/backup/kem` | the seed of an ML-KEM-768 key ([the vault](vault.md#who-it-is-for) has this one already) |
| `home-secure/vault/v1/backup/way` | the seed of another one: an *identity*, as a person has one towards devices |

What is public of both is in every copy of the vault, so every phone can leave this, without
knowing the code:

```text
way     = the fingerprint of that identity                                                   32 bytes
mark    = HKDF-SHA-256(vault key; "home-secure/recovery/mark/v1" ‖ what it is about)         16 bytes
sealed  = ML-KEM-768 ciphertext[1088] ‖ once[32] ‖ tag[16] ‖ iv[12] ‖ ciphertext ‖ tag[16]   at most 4,000 bytes
```

`once` is a random key, sealed to the backup code's ML-KEM key like a [new key of the
vault](vault.md#a-new-key) (statement `["home-secure vault", "key", "recovery"]`). Under it, with
AES-256-GCM and `home-secure recovery` as associated data, is JSON: its length in two bytes, the
text compressed (raw deflate), and zeros up to a multiple of 512 bytes.

```text
{ "identity": …, "key": the vault's, "fleet": the fleet's key, "turned": …, "here": { name, kind, fleet, cell } }
```

`turned` says which new keys of the vault are in its key. Without that nobody could go along with the
next one. `here` is about the device it is left with. All else is in the vault's log, or had again
from the devices.

The `mark` tells a phone whether the same is there already. It comes from the vault's key, so it
tells the device nothing.

## Requests

| Request | Who | Answer | |
|---|---|---|---|
| `recovery` | one of the people | `recovery` | the `way` and the `mark` of what they have left here, or nothing |
| `set_recovery` | one of the people | | leaves it, in place of what the same person has left before; with nothing in it, takes that away |
| `recovery` | whoever opens the session as `way` | `recovery` | all of it |

A session that is opened as `way` can ask for that and nothing else: everything else is
`MAY_NOT`. It is the usual [session](session.md), so whoever opens it has shown that they have the key
that follows from the code, and the device has shown that it is the one whose QR code was scanned.
The code itself is never sent.

It counts only while the person who left it may use the device themselves. `NOT_ALLOWED`: the
`way` is somebody else's already, or is the identity of one who is let in. `TOO_MANY`: six people have left
something (four on small chips), and all of them may still use the device. It is kept in flash, in
two copies.

## Finding the device

The new phone has a code and no name. So a device answers on the network also to the name that it had
before it was given one, which follows from its QR code: `home-secure-3f2a.local`. A phone that cannot
look names up reads [its light](provisioning.md#the-light-tells-a-camera-the-address-device-to-browser),
which tells the address for five minutes after the device was switched on.

## After that

What the device gave is as good as an old [backup file](vault.md#a-second-phone-without-a-server) with one
device in it. The new phone gets a passkey, the backup code stays the same, and with the first device
that it opens:

- **where a device has an SD card**, the vault's log has all other devices, and the vault gets a new key;
- **where none has**, the list begins with that one device. The others let this phone in as well, as it is
  the same person, and scanning their codes adds them again.

Other phones that the log tells of are still in. The page says so until the person has been to the settings,
where they remove the one that they have lost.

## Who can do what with it

| Somebody who… | |
|---|---|
| takes a device apart, or breaks into it | has the sealed part, and can guess at the code offline for as long as they like. It is 160 random bits that nobody chose, so there is no hope in that, with a quantum computer neither |
| does that, and **finds the code years later** | can open it. What is in it, the person's identity, never changes. A new backup code does not help against a copy that was taken. Resetting the devices does |
| has the code, the QR code of a device and a way to reach it on the network | **is that person**. Before this it took the code and a backup file, or the account. So the code is not to be kept with the devices, and the page says so |
| had a phone that was [removed](vault.md#who-it-is-for) | does not know the code, and gets no new key of the vault from a device |
| knows an old backup code | can use it with each device that none of the person's phones has opened since. The page says so when it makes a new one |
| is a device that lies | can give nothing, or an old one. Then another device will do |
| is another person on the same device | cannot read it, nor take its place |

A phone that was removed and that somebody can unlock still opens the devices, as all of a person's
phones are one user to them, and could leave nonsense there. The next phone of theirs that opens the device puts
it right.

## Tested

- `crates/hs-device/tests/access.rs`: who gets what, a restart, somebody who is sent away, everything that is too
  long or cut short.
- `web/bootstrap/tests/recovery.mjs`: in Chrome, with one device without a card that has restarted since, with two of which one has a card,
  with another device after the vault got a new key, with a wrong code, and with a device that is not there.
- `web/bootstrap/tests/log.mjs`: among the random courses of phones, some come back in this way, from what a
  phone had left at any time before.

## Not built

- Devices do not pass it on to each other. Each has what the last phone left that opened it. An old one
  still leads to the newest key, if the vault's log is there.
- A device that shows its QR code on a screen shows it only until it has an owner, as there is a secret in it. For coming back
  the code has to be on paper, or on another device.
- Vaults from before 2027 have no `way` until their backup code is next entered somewhere.
