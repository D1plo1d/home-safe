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

## Checkpoints

Each device has an ML-DSA-44 signing key made from a seed derived from its
root secret. Its card names the key by
`SHA-256("home-safe/signer/v1" ‖ public key)`; the 1,312-byte key itself
is fetched from anyone and checked against that.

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
  one bit deeper each time it doubles past 64 items a shard. A shard whose
  holders have it as last pushed gets only its changed items and its new
  witness, without the signature; any other goes out whole, with it.
- **Holders** keep what the writer pushes, and copies from anyone else only
  when the writer's signature checks out. Asked for an item at a newer
  version, a holder asks the writer for its shard's new witness (a few
  hundred bytes, if the writer has not written since it signed and the
  shard's items are unchanged); failing that, the head's updates from the
  writer or the head's holders; failing that, it answers with the version
  it has, signed. Every hour a holder pushes what it holds to the devices
  now nearest, unless someone else just pushed it the same, so copies
  follow devices coming and going even with the writer off.
- **Readers** ask the writer for the head (and its holders if the writer is
  slow), then one holder of the item's shard, and the next after a quarter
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
| Publishing the day | 12.7 MB in all (three copies of 2.2 MB) | |
| A reader, the printer off | | 560 ms |

With the printer off and a fifth of the fleet gone, an hour of
republishing later, reads succeed for every item with a copy left; upkeep,
DHT included, is 12 B/s a device.

Devices hold copies for others, serve them and catch them up
(`crates/hs-device/src/holding.rs`). Not built: devices writing branches of
their own (they have to outlast a restart, and nothing in the app writes
one yet; until then devices have nothing to hold), naming the signing key
in cards (until then a holder refuses copies from anyone but their writer,
so republishing does nothing), keeping copies in the chip's own flash, and
reaching the fleet's data from a browser through one device.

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
