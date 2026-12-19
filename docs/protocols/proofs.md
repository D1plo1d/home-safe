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
