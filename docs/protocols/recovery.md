# Coming back with a device and the backup code

Somebody has lost all their phones. They scan the QR code on any of their devices with a
new one, enter their backup code, and are back: no backup file, no account, no server, no internet
but for the page itself (the owner, 2026-12-31).

Code: `web/bootstrap/www/recovery.js` (the browser), `crates/hs-device/src/recovery.rs` (the
device). **Never run on a chip, and it needs outside cryptographic review.**

It is in every device. It takes no SD card, and nobody is asked anything: each phone leaves what it takes with every device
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
{ "identity": …, "key": the vault's, "fleet": the fleet's key, "turned": …, "round": the number of the backup code,
  "devices": [{ id, name, kind, fleet, cell, addresses }, …] }
```

`turned` says which new keys of the vault are in its key. Without that nobody could go along with the
next one. `devices` are those of the [cell](cluster.md#cells) that the device is in, or itself alone: as many as there
is room for. `id` is what tells a device apart, the last 96 bytes of its [pairing code](provisioning.md). All else
is in the vault's log, or had again from the devices.

The `mark` tells a phone whether the same is there already. It comes from the vault's key, so it
tells the device nothing.

## Requests

| Request | Who | Answer | |
|---|---|---|---|
| `recovery` | one of the people | `recovery` | the `way` and the `mark` of what they have left here, or nothing |
| `set_recovery` | one of the people | | leaves it, in place of what the same person has left before; `NOT_NEWER` if that is not older |
| `recovery` | whoever opens the session as `way` | `recovery` | all of it |

A session that is opened as `way` can ask for that and nothing else: everything else is
`MAY_NOT`. It is the usual [session](session.md), so whoever opens it has shown that they have the key
that follows from the code, and the device has shown that it is the one whose QR code was scanned.
The code itself is never sent.

What is left says which comes after which: `code`, the number of the backup code (the first of a vault is 1, and each
new one counts on), and then `at`, the phone's time in milliseconds, or one more than what is there. So a phone that has not heard of a new
backup code cannot bring the old one back, whatever its clock says. It sees that there is a greater number, or at the
same number a greater `way`, leaves what is there, and says so.

It counts only while the person who left it may use the device themselves. `NOT_ALLOWED`: the
`way` is somebody else's already, or is the identity of one who is let in. `TOO_MANY`: six people have left
something (four on small chips), and all of them may still use the device. It is kept in flash, in
two copies.

## From device to device

The devices of a [cell](cluster.md#cells) pass it on to each other, so a new backup code counts at all of them
once one of them has been opened (the owner, 2027-01-01). A device that lies must not be able to change it, or to
bring an old one back, so the phone adds to `set_recovery`:

```text
key   = HKDF-SHA-256(the person's identity, 64 bytes; "home-secure/recovery/passed-on/key/v1" ‖ the device's fingerprint[32])
says  = way[32] ‖ mark[16] ‖ code, u32 big-endian ‖ at, u64 big-endian
tags  = for each device of the cell, 16 at most:
        its fingerprint[8] ‖ HMAC-SHA-256(its key; "home-secure/recovery/passed-on/v1" ‖ the person's fingerprint[32] ‖ says ‖ sealed)[16]
```

Each device is given its own `key` and no other's. So a device takes from another only what has a tag that is right for
itself, from somebody who has opened it before, and that comes after what it has.

In the cell's [packets](cluster.md#messages) (`PeerMessage.recovery`) they say `have` (the first 8 bytes of
whose it is, the code's number and the time), a few times when that changes or somebody is newly linked, and every two minutes.
Whoever has an older one asks for the newer in pieces of 1,000 bytes. A device that said it had something newer and gave
nothing that is right is not asked for that again in the next two minutes, nor for more than three such things, so that it cannot keep the others from it.

It does not go from one cell to another. They are a person's separate groups of devices, and the phone says which of them
have yet to hear of it.

## A new backup code

**Settings › Backup › Make a new backup code**, or locking out the other phones. The vault gets a new key with it. Then the page goes
through the person's groups, connects to one device of each, and shows which take only the new
one and which could not be reached. Those are in the settings, and in a line under the list of devices, until one
device of each has been opened. A device that is switched off meanwhile hears of it from the others.

The person's other phones have the vault from before. The next time one of them opens a device, it says that there is a new
backup code. They enter it there once, and it gets the vault from a device that it knows: nothing has to be scanned, its
passkey stays, and what it knew of devices is added.

## A code with no secret in it

The QR code of a device has what it takes to set it up in it, so a device that shows it on a screen takes it away
once it has an owner. For coming back the other part is enough. So such a device can show its [pairing
code](provisioning.md) with zeros in place of the 64 bytes that set it up (`Setup::way_back` in `hs-device`), at any time and to
anybody: it says which device this is, and no more than that. No request can be sealed to it, and the page
says that the device has an owner when somebody scans it who has not lost anything.

A printer with [PrintSpool](https://github.com/D1plo1d/home-secure-cnc) has it on its screen behind a **?**, also while
its buttons are locked.

## Finding the device

The new phone has a code and no name. So a device answers on the network also to the name that it had
before it was given one, which follows from its QR code: `home-secure-3f2a.local`. A phone that cannot
look names up reads [its light](provisioning.md#the-light-tells-a-camera-the-address-device-to-browser),
which tells the address for five minutes after the device was switched on.

## After that

What the device gave is as good as an old [backup file](vault.md#a-second-phone-without-a-server) with the
devices of that cell in it. The new phone gets a passkey, the backup code stays the same, and with the first device
that it opens:

- **where a device has an SD card**, the vault's log has all other devices, and the vault gets a new key;
- **where none has**, the list begins with the devices of that cell. Others let this phone in as well, as it is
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
| knows an old backup code | can use it with each group of devices of which none has been opened since, and with a device that has been off since. The page says which those are |
| is a device that lies | can give nothing, or an old one. Then another device will do. It cannot make the others take anything |
| sees the code that a device with an owner shows | learns which device it is, and can tell it on the network |
| is another person on the same device | cannot read it, nor take its place |

A phone that was removed and that somebody can unlock still opens the devices, as all of a person's
phones are one user to them, and could leave nonsense there. The next phone of theirs that opens the device puts
it right.

## Tested

- `crates/hs-device/tests/access.rs`: who gets what, a restart, somebody who is sent away, everything that is too
  long or cut short; a cell in which packets are lost and a device is off, and one with a device that lies.
- `crates/hs-device/tests/provisioning.rs`: nothing can be sealed to the code with no secret in it.
- `web/bootstrap/tests/recovery.mjs`: in Chrome, with one device without a card that has restarted since, with two of which one has a card,
  with another device after the vault got a new key, with a wrong code, and with a device that is not there;
  by a code with no secret in it; then a new backup code with two groups of which one cannot be reached, and the person's other phone after that.
- `web/bootstrap/tests/log.mjs`: among the random courses of phones, some come back in this way, from what a
  phone had left at any time before.

## Not built

- More than 16 devices, or more than fit: the rest are in the vault's log.
- Vaults from before 2027 have no `way` until their backup code is next entered somewhere.
