# The vault's log

How a person's phones and computers get each other's changes through their own
devices: no account, no server, no internet. A browser that reaches a device takes from
its cluster what the person's other browsers have left there, and leaves what it has
changed itself. The devices keep it on their SD cards and cannot read any of it.

Code: `web/bootstrap/www/log.js` (the browser), `crates/hs-card/src/vault.rs` (an
entry), `crates/hs-device/src/vaults.rs` (keeping and passing on). **Never run on a
chip, and it needs outside cryptographic review.**

It is there by itself wherever a device of the cluster has an [SD card](card.md), and
nowhere else. Nobody is asked anything. Settings says so once it has worked, and says
nothing where it cannot.

It goes beside the account server's copy of the vault ([lookup](lookup.md),
`docs/architecture.md` section 8), and needs none of it. A browser that has both uses
both.

## A log of changes that merge

The log is a set of *entries*. Each is written once, by one browser, and never altered.
What is in one is whatever its writer's vault said that no entry before it did:

- changes to the list of devices, each with its stamp (`changes.js`: of two for the
  same detail the later one counts),
- passkeys that open the vault, and what their browsers are called (all are kept),
- the fleet's key (of two, the one made first),
- the Wi-Fi for the next device (whichever was set, or forgotten, last),
- the sign-in to the account server, if there is one.

All of it merges to the same in any order and however often. So browsers need to agree on
nothing: **whoever has the same entries has the same vault**, and nobody waits for
anybody. The vault as it is stored in the browser is what the entries come to, plus
what has been changed since the last visit to a device. The next visit makes one entry
of that. Not in the log: the person's identity, which never changes and which a
browser has before it can open any device, and devices' identity keys (1,184 bytes each),
which each device gives again and the browser checks against its pairing code.

Something that makes no difference makes no entry: a device's addresses in another
order, or how recent an answer of the lookup server was.

### A visit

1. "What do you have of this log?" The device asks others, and answers with the ids.
2. The browser fetches those that it does not have, and drops any that do not open.
3. It merges them into the vault. A passkey that is new is named on the list of devices, as
   with the account ("… can now open your devices").
4. If the vault says something that the entries do not, it writes that as an entry.
5. It gives the device each of its entries that the cluster lacks.

This is done a moment after a device was opened, after each change while one is open,
and every five minutes. The browser keeps the entries, so it also carries them from one cluster
to the next. A visit cut short loses nothing.

### Putting it together

When there are more than eight entries or so, a browser writes all that they say into as
few new ones as it takes (*parts*), and lists what those replace: of each writer,
everything up to a number. Whoever has all the parts, browser or device, drops
what they replace. Until then nothing is dropped. A replaced entry that turns up late is
dropped too, and if it comes back somewhere it does no harm.

### Numbers used twice

A browser numbers its entries. One that is put back to an earlier state (a phone restored from a
backup of the phone) would use numbers again. It notices when it finds entries of its own that
it does not know, and goes on under another name. What it had changed is still in its
vault, so it goes into an entry again.

## Entries

```text
entry  = public key[1312] ‖ signature[2420] ‖ body                    at most 8,192 bytes
body   = 01 ‖ writer[8] ‖ number[4] ‖ parts[1] ‖ count[1] ‖ (writer[8] ‖ number[4]) × count
         ‖ iv[12] ‖ ciphertext ‖ tag[16]
log    = SHA-256("home-safe/vault/log/v1" ‖ public key)
id     = SHA-256("home-safe/vault/entry/v1" ‖ log ‖ body)[..16]
```

An entry whose `parts` is 255 tells of a [new key](#a-new-key). It lists nothing, and nothing
replaces it.

`writer` is 8 random bytes that a browser makes for each log. `parts` is zero, or of how
many the entry is one; only then is there a list, of what they replace, at most 32
writers long. The first part has the number after the one listed for its own writer, and
the others follow. Numbers are big endian and begin with 1.

Both keys come from the vault's key, which the browsers share and no device has:

```text
sealing key  = HKDF-SHA-256(vault key; "home-secure/vault/log/v1")            AES-256-GCM
signing seed = HKDF-SHA-256(vault key; "home-secure/vault/log/sign/v1")       ML-DSA-44
```

The IV is random. What is before it in the body and the log's name are associated data.
The signature is over the body, with the context `home-safe/vault/v1`, made with the
deterministic variant, so any of the browsers can make it anew: they keep the
bodies only.

The plaintext is JSON, filled up with spaces to a multiple of 512 bytes, at most 3,968:

```text
{ "d": [pairing code, …], "c": [[stamp, index in d, kind, detail, value], …],
  "locks": […], "browsers": {…}, "fleet": {…}, "wifi": {…}, "lookup": {…} }
```

## A new key

Somebody who comes back with their backup code gives the vault a new key (the owner, 2026-12-28).
It takes the place of the old one for all that is written from then on: the signing key
follows from it, so there is a new log. The last entries of the old log say where it goes on:

```text
{ "sealed": { phone: base64(ML-KEM-768 ciphertext[1088] ‖ sealed key[32] ‖ tag[16]), … } }     two phones in each
{ "signer": base64(the backup code's public key) }
{ "newKey": { "to": the new log, "at": milliseconds, "kept": [phone, …], "backup": { salt, iv, data },
              "signature": base64 } }
```

- **Each phone that is to come along** gets the new key sealed for it alone. Its ML-KEM key is made
  from its passkey's output, so there is nothing to keep, and the public half is beside its
  passkey in the vault (`kem`). `phone` is `SHA-256(the passkey's id)[..4]`. At its next visit to a
  device it goes over by itself, puts the vault under the new key, and what it had changed
  goes into the new log.
- **A lost phone** is not in `kept` and gets none. What it still writes into the old log is read
  by nobody.
- **The backup code stays the same**: `backup` is the new key sealed under it. So an old
  backup file is still good. It leads to the old log, whose end leads on, any number of times.
- **It takes the backup code to do this.** `signature` is ML-DSA-44, with a key made from the
  code (HKDF; `home-secure/vault/v1/backup/sign`), over the old log's name and all of `newKey`, context
  `home-safe/vault/new-key/v1`. The public half has been in every copy of the vault since the
  code was made. Without that a lost phone, which has the old key, could shut the others out. (A vault
  made before 2026-12-29 has no such key; there the first one is taken on trust.)

Who comes along:

- **Nobody is lost** (a further phone, or a passkey that is gone): all the phones in the vault. If one
  of them has not been opened since there is this, and so has no key to seal to, the vault keeps its key:
  a new one would protect from nobody.
- **One is lost**: only those that were in the backup file, with the keys that it has for
  them. The log is no witness here, as the lost phone may have put another one into it. The
  rest are left out.
- **Left out** and yours after all: the page says so, and Settings asks for the backup code. With
  that the phone opens `backup`, goes over, and nothing that it had changed is lost.

**The code is kept** from the moment that it is entered to the next visit that comes out even, a
week at most, sealed under the vault's key. By then the phone may have to go through several keys, or
be cut off.

**Two new keys at once**, on two phones that had not heard of each other, would part the vault. So
for a month each phone looks at the end of its former logs at every visit, tells every cluster of
it, and if there are two, all go by the one whose `to` is smaller. For that a vault keeps
its former keys (`former`), eight at most.

What it does not do: **a lost phone that somebody can unlock still opens the devices.** All of a
person's phones are one user to them. The page says to reset the devices then. Ending that takes
an identity for each phone (`docs/architecture.md`, section 8).

## Requests

Any user that a device has let in may make them ([app protocol](app.md)).

| Request | Answer | |
|---|---|---|
| `vault_log` | `vault_log` | what there is of a log: the ids of its entries, and how many devices keep it, or have a card with room for it. None: there is nowhere to keep one |
| `vault_entry` | `vault_entry` | an entry |
| `vault_add` | | keeps one |

`NOT_YET` means that the device is still asking others, or passing the entry on: the
browser asks again with the same, twice a second. `vault_add` is `OK` once the entry is
on a card. `BAD_CARD`: it is not signed with the log's key. `TOO_MANY`: there is no
room. `NOT_KEPT`: there is no card. One of the few devices that have
none of this ([below](#which-devices)) answers `BAD_REQUEST`.

## Between devices

Three devices with a card keep each log, if there are as many: those that have it
already, or else those nearest its name in the fleet's [DHT](cluster.md#the-dht), and
then others that the device is linked with. A device without a card passes entries on, from a browser to those that
have one and back; it holds one at a time in memory (four where there is more).

A `Vault` ([`proto/cluster.proto`](../../proto/cluster.proto)), sealed under the keys of
the two devices like all they say:

| | |
|---|---|
| `has` | "this is what I have of the log": the ids; whether I have a card, and room. `keep`: please keep it too. `used`: a browser has just asked for it. Answered with the same, unless it is an `answer` |
| `want` | a kilobyte of an entry, please |
| `part` | that kilobyte, and how long the entry is; zero: I do not have it |

Whoever keeps a log and hears of entries that it lacks fetches them, checks the
signature, and keeps them. So two copies that went apart are the same once they
have met, and it does not matter who asked whom.

To find out who has what, a device asks those it is linked with and the six nearest the
log's name, and waits for at most 3 seconds for the first and 9 for the others. Keepers do that
for each log every ten minutes, and ask others to keep it if there are fewer
than three. **With fewer cards there are fewer copies**: with one card in
the house, one.

### On the card

In a directory `HOMEVALT`, sealed like a machine's files ([card](card.md#a-machines-files)),
its secret made with `"vaults"`. Each entry is a file; file 0 says on which day each log was last
asked for by a browser. A C5 keeps 8 people's logs and 96 entries of them, the S31 and the P4
32 and 384 (`VAULTS` in `board.rs`). When there is no room, a log that no browser has asked for in 180 days makes
way for a new one, and one that is in use never does. A log has at most 64 entries, and parts that
put it together are still taken then.

## What devices, or somebody with a card, can do

- **Read it: no.** They see how many entries there are and about how long, how many
  browsers wrote them (as random names), and when. A device also knows whose browser
  asks, as it does anyway.
- **Change it, or add to it: no.** An entry that the vault's key did not sign is taken by no
  device and does not open in a browser.
- **Hold back** what they have, or say there is none: yes. Then a browser gets it from the
  others, or not. It loses nothing that it had: an old state is only fewer
  entries, and never undoes a change.
- **Take up room** with logs of their own: a device of the fleet can have others keep
  logs until they have no room for new ones. It cannot push out one that is in use.

Who has the vault's key can read and write all of it, which is every browser
that the person has let in. A [new key](#a-new-key) ends that for those that do not get it. They keep
what they had.

## A second phone without a server

It needs the vault's key once. Without the account server ([join](join.md)) that is a
backup file and the backup code. The page adds a passkey of the new phone's own, and asks
nothing else; somebody who lost the other phone says so there. However old the file is, one
device in it that can still be reached is enough to learn the rest.

## Tested

- `web/bootstrap/tests/log.mjs`: random courses of events with up to five browsers and
  three clusters: visits cut short, browsers put back to an earlier state, and new keys, several at
  once too. All come out the same, and every cluster has everything (1,600 such courses). By hand: a lost
  phone, with another that it let in; a new key that is not signed with the backup code. A vault of 64 devices takes 8 entries, and never more than 24 while names change
  200 times.
- `crates/hs-device/tests/vaults.rs`: whole devices on a network with one packet in
  twenty lost. Five entries given to a device without a card are on cards within some
  seconds, on three devices, and are read through another without a card with two
  of those three off.
- `web/bootstrap/tests/locally.mjs`: two phones in Chrome that only ever open a device
  without a card. A visit takes about a second, and some seconds when there is a new key. A lost phone is left
  out, and another comes back with the backup code.
- `bench/stack`: checking entries within a small chip's stack.

## Which devices

All of them, without a product having to ask for it: about 30 kB of flash on the C5. Two are
left out by themselves (`crates/hs-device/build.rs`): one with 4 MB of flash **and** an SD
card, where it is 42 kB too much, and the classic ESP32, which can be in no fleet. One with 4 MB
and no card passes entries on like any other.

## Not built

- In a large fleet where few devices have a card, a log can be on devices that are neither
  linked with the one that a browser opened nor among those nearest its name. It is
  found through those of its cell. [Files](files.md#not-built) have the same limit.
- Telling the devices that an old log is of no use any more. It goes after its 180 days, when the
  room is needed.
- Giving the vault a new key without coming back: from Settings, for a phone just lost.
- A new key through the account server alone. Where no device has a card, coming back leaves the
  key as it is; "Lock out all the others" ([join](join.md)) gives a new one there.
- Letting a phone in through the devices in place of the account server, and the list of
  those let in without an account.
