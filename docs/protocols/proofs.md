# Proofs and checkpoints

How a reader checks one value taken from someone else's copy: the value
comes with a short proof, and the proof ends at a root its writer signed.
Code: `crates/hs-proof`. Needs outside cryptographic review.

## Branches are sparse Merkle trees

A writing device keeps its data in branches (its settings, its status, a
day of print jobs). Each branch is a binary tree over the 256-bit hashes
of item names:

```text
key        = SHA-256("home-safe/proof/key/v1" ‖ name)
value hash = SHA-256("home-safe/proof/value/v1" ‖ value)
leaf       = SHA-256(00 ‖ key ‖ value hash)
inner      = SHA-256(01 ‖ left ‖ right)
```

A subtree holding no items hashes to 32 zero bytes, one holding exactly
one item hashes to that item's leaf wherever below it the item sits, and
one holding more to `inner` of its halves. Bit `d` of the key, from the
top, says which half the item is in at depth `d`. Places never move, and
paths are about `log₂ n` long for `n` items.

## What devices write

A device's own data comes from its app
([requests `70` to `73`](app.md#data-of-the-devices-own)) or from the
product's machine (`Machine::write`). An item in a branch starts with its
name, so that whoever has it can say what it is, and a value cannot pass for
another item's:

```text
item value = name length[1] ‖ name ‖ value
```

The device keeps all of it in memory, and in a journal in its flash
(`crates/hs-device/src/journal.rs`; 256 kB of the `hs` partition). A write
is there before the branch is signed at its new version, and only then does
anybody else get to see it: a power cut can undo a write that nobody has
seen, but never leads to one version signed for two different contents.
After a restart the device signs and pushes its branches again. How much it
keeps is set by its memory: 12 kB on the C5, 48 kB on the S31 (`ROOM` in
`firmware/src/board.rs`), each item taking about 220 bytes besides its name
and value. That is for settings, status and lists. Whole files, such as
print jobs, go another way ([files](files.md)).

Signing takes about 34 kB of heap for a moment. A device without that much
to spare waits until there is, which on the C5 is when no browser is
connected; until then others read the version before.

A device keeps its data when it leaves its fleet. When it joins another, it
forgets it, and erases it from its flash: the next owner should not read
it, nor the next fleet hold it. New branches then go on from the highest
version there was, in case the device comes back.

## Who can read it

Each write says who it is for. Branches for different ones have nothing to do
with each other, even if they have the same name.

| | Audience | Who can read it |
|---|---|---|
| `00` | the device | the device that wrote it, and nobody else |
| `01` | the group | it and the other members of its cell, those that join later too |
| `02` | the fleet | every device of the fleet, as with shared data |

Copies go to whichever devices of the fleet are nearest, so most holders are none
of the audience. What is not for the fleet is encrypted before it goes into the
branch, and the names are hidden. A holder still sees who wrote, when, how many
items there are and about how long each is.

```text
branch     = HMAC-SHA-256(names key, "branch" ‖ name)     instead of the hashes
key        = HMAC-SHA-256(names key, "item" ‖ name)       used for the fleet's
item value = key number[2] ‖ salt[16] ‖ ciphertext ‖ tag[16]
item key   = HKDF-SHA-256(salt: salt, secret: audience's key,
                          info: "item" ‖ branch ‖ key)
```

The plaintext is the item value above, sealed with ChaCha20-Poly1305: nonce zero,
as each key is used once, and the writer's identity as associated data. An item
cannot be passed off under another name, in another branch or as another
writer's. The signature and the proofs are over the ciphertext, so holders
check and hand on what they cannot read.

**The device's keys** come from its root secret and 16 random bytes, its *age*,
which are new in each fleet and if its flash is ever lost.

**The group's key** is one of 4,096 in a row, each the hash of the one after it:

```text
key[4095] = from the root secret and the age
key[n]    = SHA-256("home-safe/before/v1" ‖ key[n + 1])
```

A writer starts with `key[0]` and goes to the next when a member leaves the
group, when the owner revokes anything, or when it leaves itself. Whoever has a key
can work out all those before it and none after. So a member needs one key for
each writer, one that joins can read what is there already, and one that leaves
can read nothing written from then on. **It can still read what was written
before**, if it gets hold of a copy: it could have kept that anyway, and nothing
is encrypted again. After the last key a writer writes nothing more for a group.

**Members get keys from each other**, over their links ([kind
`11`](cluster.md#keys)): from the writer, or from any member that has them, so
that what a device wrote can be read with that device off, by members that were not
there before. They collect them before they are needed and keep them in flash. A
key says which roster and which revocations it was given out under. A member that
has not seen those yet does not take it, and one never gives it to a device that is
not in its own newest roster; otherwise the first key after somebody was sent
away could reach them through a member that had not heard. A key from the
writer itself is replaced only by the writer, or by one that hashes to it: a
member can get in the way of another's reading, but cannot make it take
something false, since the items are signed by their writer.

What this does not do: a member that is broken into gives away all that the group
can read, and, until the owner removes it, all that is written next. Like the rest
of this page, it needs outside cryptographic review.

## Checkpoints

Each device has an ML-DSA-44 signing key made from a seed derived from its
root secret. Its membership card names the key by
`SHA-256("home-safe/signer/v1" ‖ public key)` (app request `28` gives that
to whoever makes the card). Card and key together are the device's *signer
record*: anyone with the fleet's key can check that the owner vouched for
the device, that it has not been revoked since, and what it signs with.

```text
signer record = card[2567] ‖ public key[1312]
```

```text
checkpoint = 01 ‖ writer[32] ‖ branch[32] ‖ version[8] ‖ time[8] ‖ count[8] ‖ root[32]
             ‖ signature[2420]
branch     = SHA-256("home-safe/proof/branch/v1" ‖ name)
```

Signed over the bytes before the signature, context
`home-safe/checkpoint/v1`, deterministic variant. A writer signs a branch
only after writing to it, at most every few seconds, so quiet branches
cost nothing and their proofs stay current. A reader that finds the writer
offline treats its last checkpoint as current and shows the time.

## Shards

A branch too large for one device is cut into shards: the items under one
prefix of their keys. A shard's holder keeps the items and the shard's
*witness*, the subtree beside its path at each bit of the prefix, which
all of its items share. From those it can compute every hash inside the
shard, so it can prove any of its items, or that a name is not there.

```text
shard = bits[1] ‖ prefix[⌈bits/8⌉] ‖ node × bits ‖ count[4] ‖ item × count
item  = key[32] ‖ length[2] ‖ value
node  = 00 (empty) | 01 ‖ hash[32] | 02 ‖ key[32] ‖ value hash[32] (a lone item)
```

A holder whose shard grows too large splits it in two and needs nothing
from the writer to do so.

## Updates

A change to one item changes exactly one hash of every other shard's
witness: the one where the two paths part, which is on the changed path.
So with each write the writer publishes an update, the new subtrees along
each changed key's path:

```text
update = count[2] ‖ entry × count
entry  = key[32] ‖ from[1] ‖ to[1] ‖ node × (to − from + 1, or none)
```

Entries are sorted by key; each starts below the depths it shares with the
one before. A path ends where its subtree is empty or a lone item. The
writer may cut paths off below the deepest shard it knows of; a holder of
a deeper shard is then told to fetch a fresh witness. Holders apply
updates when someone asks them for an item, not as they come, and check
the result against the newest signed root; a mismatch also means fetching
a fresh witness from the writer.

## Proofs

```text
proof    = depth[1] ‖ from[1] ‖ terminal ‖ sibling × (depth − from)
terminal = 03 (the item) | 00 (nothing there) | 02 ‖ key[32] ‖ value hash[32] (another item)
sibling  = 00 | 01 ‖ hash[32] | 02 ‖ key[32] ‖ value hash[32]
```

Siblings come deepest first. A sibling is given whole only where it is a
lone item beside nothing: there, the reader checks that its key is on the
other side at that depth, which is what stops an item being passed off as
absent. A reader verifies by hashing up from the terminal and comparing
with the signed root.

A reader keeps what it has checked under one root; later proofs from the
same branch are cut off (`from`) where they meet a subtree it already
knows, so reading many items of one shard pays the full path once.

## Across the fleet

`crates/hs-cluster/src/shards.rs` carries branches over the DHT, with no
I/O of its own.

- **Writers** sign a branch at most every two seconds after writing to it,
  then push its *head* (the checkpoint, how deep it is cut, and the updates
  since the last checkpoint) to the three devices nearest the head's DHT
  key, and each changed shard to the three nearest its key. A branch is cut
  one bit deeper each time it doubles past 64 items a shard, or 4 kB of them,
  so that a small device can take any shard. A shard whose
  holders have it as last pushed gets only its changed items and its new
  witness, without the signature; any other goes out whole, with it.
- **Holders** keep what the writer pushes, and copies from anyone else only
  when the writer's signature checks out. With a writer's copies they keep
  its signer record, which they ask the writer for; whoever they give a copy
  to asks them for it in turn, and keeps the message waiting meanwhile. When
  the fleet's revocations change, every record is checked again before it
  next counts, so what a revoked device wrote is no longer believed,
  whenever it wrote it. Asked for an item at a newer
  version, a holder asks the writer for its shard's new witness (a few
  hundred bytes, if the writer has not written since it signed and the
  shard's items are unchanged); failing that, the head's updates from the
  writer or the head's holders; failing that, it answers with the version
  it has, signed. Every hour a holder pushes what it holds to the devices
  now nearest, unless someone else just pushed it the same, so copies
  follow devices coming and going even with the writer off.
- **Readers** ask the writer for the head (and its holders if the writer is
  slow), then one holder of the item's shard, themselves first if they hold
  it, and the next after a quarter
  of a second or a refusal; the writer last of all, since lookups
  sometimes stop short of the nearest devices. A holder answering at the
  version the reader asked leaves out the checkpoint, which the reader has,
  and trims the proof to what the reader has not yet checked. Lookups are
  reused for five minutes.

```text
push head  = 01 ‖ head
push shard = 02 ‖ checkpoint ‖ shard
get head   = 03 ‖ id[4] ‖ writer[32] ‖ branch[32] ‖ since[8] ‖ have[8]
head is    = 04 ‖ id[4] ‖ (00 none | 01 ‖ head | 02 yours is the newest)
read       = 05 ‖ id[4] ‖ writer ‖ branch ‖ key[32] ‖ depth[1] ‖ known[1] ‖ version[8]
read is    = 06 ‖ id[4] ‖ (00 not held | 01 ‖ checkpoint ‖ item | 02 ‖ item)
item       = (00 | 01 ‖ length[2] ‖ value) ‖ proof
fresh      = 07 ‖ writer ‖ branch ‖ bits[1] ‖ prefix[32]
changes    = 08 ‖ writer ‖ branch ‖ bits[1] ‖ prefix[32] ‖ base[8] ‖ version[8] ‖ root[32]
             ‖ node × bits ‖ count[2] ‖ change × count
change     = key[32] ‖ (00 | 01 ‖ length[2] ‖ value)
witness    = 09 ‖ id[4] ‖ writer ‖ branch ‖ bits[1] ‖ prefix[32] ‖ since[8]
get signer = 0a ‖ writer
signer is  = 0b ‖ writer ‖ signer record, or no more if it is not held
head       = checkpoint ‖ depth[1] ‖ count[2] ‖ (version[8] ‖ length[4] ‖ update) × count
```

Between devices these travel as cluster messages of kind `0d`
([cluster](cluster.md#data-kept-for-others)), the ones larger than a packet
in pieces. A device keeps what it holds in memory, or on an SD card if it
has one ([card](card.md)).

Measured in `crates/hs-cluster/tests/shards.rs`, ten thousand simulated
devices, a printer's day of 20,000 jobs cut into 512 shards (bytes are
everything sent, both ways, packet overhead included):

| | Bytes | Time |
|---|---|---|
| A reader's first read from the branch | 3.5 kB, of which 2.4 kB is the checkpoint; and 17 kB of DHT lookups | 180 ms |
| Later reads, jobs from anywhere in the day | 0.7 kB; and 8 kB of lookups | |
| Later reads, jobs of one shard | 0.4–0.6 kB, lookups included | |
| An unchanged job after the printer changed others | 1.2 kB | |
| Publishing the day | 18.6 MB in all: three copies of 2.2 MB cut into 512 signed shards, and the printer's signer record to each of 1,400 holders | |
| A reader, the printer off | | 560 ms |

With the printer off and a fifth of the fleet gone, an hour of
republishing later, reads succeed for every item with a copy left; upkeep,
DHT included, is 12 B/s a device.

Devices write branches, hold copies for others, serve them and catch them up
(`crates/hs-device/src/holding.rs` and `own.rs`). A browser reads any
device's data through the one it is connected to, and takes that device's
word for the check. Not built: the app's side; checking the proof in the
browser itself;
whole files; and keeping copies for others in the chip's own flash.

## Sizes

From `crates/hs-proof/tests/tree.rs`:

| Branch | Proof of one item | Witness of a shard of ~54 items | Update for one change |
|---|---|---|---|
| 1,000 items | 367 B (12 levels) | 132 B | 431 B |
| 100,000 items | 598 B (19 levels) | 363 B | 761 B |

Updates cut to the depth of the shards (seven bits for 5,000 items) are
about half the size. Proofs are hashes only: there is no post-quantum
scheme with constant-size proofs, and shorter hashes would weaken the
margin against quantum search.
