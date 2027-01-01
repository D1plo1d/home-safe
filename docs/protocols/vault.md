# The vault's log

How a person's phones and computers get each other's changes through their own
devices: no account, no server, no internet. A browser that reaches a device takes from
its cluster what the person's other browsers have left there, and leaves what it has
changed itself. The devices keep it on their SD cards and cannot read any of it.

Code: `web/bootstrap/www/log.js` (the browser), `web/bootstrap/www/phones.js` (who it is for),
`crates/hs-card/src/vault.rs` (an entry), `crates/hs-device/src/vaults.rs` (keeping and passing on). **Never run on a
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
- what was signed about [who it is for](#who-it-is-for) (all of it is kept),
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

An entry whose `parts` is 255 tells whoever is still there of a [new key](#a-new-key). It lists nothing, and nothing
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
  "locks": […], "facts": […], "browsers": {…}, "fleet": {…}, "wifi": {…}, "lookup": {…} }
```

## Who it is for

Any of a person's phones and computers can remove another (the owner, 2026-12-29), and the
backup code outranks them all. Below, a *phone* is any of these.

Each phone has two keys of its own, made at random with its passkey: one that it is sent
a new key with (ML-KEM-768), and one that it says with who is in and who is out (ML-DSA-44). Both
seeds are kept in its lock, each sealed under a key from the passkey's output. The first is open
as long as the vault is, so that a phone goes along by itself. **The second is opened only right
after the person has given their passkey**: having found a phone unlocked is not enough. The backup
code gives both kinds of key as well (HKDF; `home-secure/vault/v1/backup/kem` and `…/sign`), and
their public halves are in every copy of the vault.

What is known of phones are signed *facts*, never altered and good in any order:

```text
{ "phone": id, "kem": base64, "sign": base64 }              id = SHA-256("home-secure phone/v1" ‖ kem ‖ sign)[..16]
{ "vouch": id, "by": id or "code", "at": ms, "signature" }                                   by let it in
{ "by", "out": [id…], "stay": [id…], "after": [turn…], "at", "commit", "signature" }         a turn
```

A signature is over the JSON text of a list that begins with `"home-secure vault"` and what is
meant (`"in"`, `"turn"`), with the context `home-safe/vault/members/v1`.

- **Whoever lets a phone in vouches for it**: the one that scans or shows the code ([join](join.md)), or
  the backup code. A phone is in if somebody who is in vouches for it, back to the backup code.
- **A turn** gives the vault a new key and puts out the phones in `out`, for good. Whoever these had let in goes
  too, but for those in `stay`: the page names them, and the person unticks what is not theirs. One that
  comes back later does so as another phone, with new keys.

### Which turns count

All of them, but for these rules:

1. **A turn that puts a phone out makes void what that phone signed**, except what is listed in `after`: the
   turns that whoever made it had gone along with. So one that is out can do nothing any more.
2. **The backup code's turns always count**, and so does what they list in `after`.
3. If phones have put each other out, a phone stays with **what it had gone along with first**. One that
   hears of both at once goes with neither. The page says so, and the backup code settles it.

So a thief who also knows the passcode of a phone can remove the others, if they are first. "I did not
remove it" and the backup code, on any of the others, then removes the thief and undoes that.

By the first rule somebody can be in again whom the person had removed: on a phone that they then
removed on another, before that one had heard of it. The page says that too.

## A new key

The key of a vault is what it began with and a random part from each turn that counts, all combined
with XOR. A phone that was put out by one of them never gets that one's part. So two phones that remove
two others without knowing of each other need no agreement: both parts go in, whoever knows of both has
the same key, and neither of the two that were removed has it. The signing key follows from the
vault's, so with each new key there is a new log.

Whoever goes from one log to the next tells the one they came from, for a month, in entries that nothing
replaces: the turns that it lacks, who signed them, and of each its part, sealed for each phone that is in
and for the backup code:

```text
{ "seal": turn, "to": id or "code", "data": base64(ML-KEM-768 ciphertext[1088] ‖ part[32] ‖ tag[16]) }
```

`commit` in a turn is SHA-256("home-secure vault key part" ‖ part), so anybody who has a part can
hand it on and nobody can hand out a false one. Whoever made the turn may not have heard of a phone that
another had just let in. That phone says in the log who it is, and the next that comes by seals the part
for it. Every phone looks at the logs it came from, in the last month, at every visit.

What a phone had changed goes along with it into the new log. What a phone that is out writes into the old
one is read by nobody.

**Two months after a turn** the phones it put out are forgotten, with what was signed about them. Only
what it came to is kept.

### Through the account server

The [account's copy](lookup.md) is sealed with the key of whoever wrote it last. Beside it are the last
entries of the logs it came from (`last`: by log, their bodies), so a phone with an earlier key goes along
there in the same way, without any device having a card.

### Coming back with the backup code

- **Nobody is lost**: the vault gets a new key and everybody goes along (the owner, 2026-12-28), unless one of
  the phones has not been opened since phones have keys. Then it keeps the one it has: a new one would
  protect from nobody.
- **One is lost**: the code's turn puts it out. Those in the backup file go along, and those that
  one of them let in since. One that the lost phone let in since then needs the code once.
- **The backup code stays the same**, and an old backup file stays good. It leads to its log, whose end
  leads on, any number of times: every part is sealed for the code too.
- **The code is kept** from the moment that it is entered to the next visit that comes out even, a week at most,
  sealed under the vault's key.

A vault from before 2026-12-29 knows no keys of phones. Each phone makes its own the next time it is
unlocked, and the first time somebody is removed that takes the backup code, once on each.

What this does not do: **a phone that was removed still opens the devices** while somebody can unlock it. All
of a person's phones are one user to them. The page says to reset the devices then. Ending that takes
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
that the person has let in. A [new key](#a-new-key) ends that for one that is removed. It keeps
what it had, and as it still has the old key it can fill the old log. It cannot take the place of what the
others have said there, nor follow them.

## A second phone without a server

It needs the vault's key once. Without the account server ([join](join.md)) it gets that from any of the
person's devices, with the QR code on it and the backup code ([recovery](recovery.md)), or from a
backup file and the backup code. The page adds a passkey of the new phone's own, and asks
nothing else; somebody who lost the other phone says so there. However old the file is, one
device in it that can still be reached is enough to learn the rest.

## Tested

- `web/bootstrap/tests/log.mjs`: random courses of events with up to five browsers and
  three clusters and an account server: visits cut short, browsers put back to an earlier state, phones that
  let others in, remove each other and come back with the backup code, several at once too. All come out the
  same, no phone that is out has the key, and every cluster has everything. In as many more, a thief with a
  phone and its passkey lets others in and removes whom they like at any time; the backup code puts it right
  each time (over a thousand of each). A vault of 64 devices takes 8 entries, and never more than 24 while names change
  200 times.
- `crates/hs-device/tests/vaults.rs`: whole devices on a network with one packet in
  twenty lost. Five entries given to a device without a card are on cards within some
  seconds, on three devices, and are read through another without a card with two
  of those three off.
- `web/bootstrap/tests/locally.mjs`: two phones in Chrome that only ever open a device
  without a card. A visit takes less than a second, and up to three when there is a new key. A lost phone is left
  out and comes back later; one phone removes another; and the backup code takes the vault back from it. The same
  through the account server is in `web/bootstrap/tests/join.mjs`.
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
- Who is in is taken from the copy of the vault that a new phone starts with, as all else is. Somebody who has the
  vault's key and the account could have put in a phone there that the others do not know.
- Letting a phone in through the devices in place of the account server, and the list of
  those let in without an account.
