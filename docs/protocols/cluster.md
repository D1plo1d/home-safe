# Cluster protocol, version 4

How devices of one owner find each other and keep in touch. Their messages are
[Protocol Buffers](https://protobuf.dev), described in
[`proto/cluster.proto`](../../proto/cluster.proto); this page says what they do.
Implemented in
`crates/hs-device/src/cluster.rs`; tested over a simulated network in
`crates/hs-device/tests/cluster.rs`.

Devices establish keys, say hello, keep their copies of the shared store
the same, and agree on a leader.

## Who is in a fleet

Every device of an owner holds the owner's fleet key, a membership card
signed with it, and its cell's roster, also signed (`crates/hs-card`, app
requests `join_fleet` and `roster`). A device links with any device that shows a card
of the same fleet for the identity it proves, and with nobody else; a home
with two devices is a fleet of one cell.

A cell is the devices its roster names, at most sixteen. Its members elect
a leader among themselves, keep the cell's data, and hand out its jobs.
The app names one device of the fleet for a new device to start from; the
device finds its cell's members through the fleet's DHT (each member writes
where it is under its cell's key every twenty minutes) and from each other
(`members`: a member tells a member where the others are), and keeps where they
are in flash, at most sixteen, about a hundred bytes each.

### Teams

Sixteen is what can agree on something quickly while every member is linked with every other.
What more devices do together goes over cells: **cells whose numbers have the same upper six
bits are a team**, and share their work. So a team has up to 1,024 cells, some 12,000 devices as
the page fills them, and an owner up to 64 teams. Devices do not enforce it: a machine that says
something to other cells ([below](#what-machines-say-to-each-other)) looks at the number of the
cell that asks. 3D printers are the first that do (`docs/fleet.md` in `home-secure-cnc`).

In the browser the thirteenth device of a team begins another cell, which leaves room for
cameras; the next one goes where there is the most room. Only the newcomer is told, and passes
the roster on to the others of its cell once it has found them. A device that is alone in its
cell agrees with itself, until others join.

### Members that only help

Some members can be there only for the others: a camera that looks at a printer, say. The
roster says which (`helpers`). They have no vote, so the others go on as they would without
them, whether one is there or not; they have no part in [records](records.md) and jobs, get no
keys to what members [write for the cell](proofs.md#who-can-read-it), and share none of the
work. They do link with the cell's members, hold its part of the shared store, and their
machines talk to those of the others. A machine is told of them apart
(`hs_device::Cell::helpers`). One of them leads itself.

Only the owner (the first user enrolled on a device) may give it a card, a
roster or a list of revocations, or tell it to go on [without the
others](records.md#going-on-without-the-others).

Anything a device shares is readable by every device it reaches. A
compromised device exposes what was replicated to it; that is the price of
replication, and why only the owner signs cards.

A roster goes from device to device: the owner's browser gives a new one to
whichever device it can reach, and that one passes it on (`roster`), in pieces of a
kilobyte, to every device it is linked with that is or was of the cell, with
each hello until it says that it has it. The receiver checks the owner's
signature and takes only a newer one, so passing it on needs no trust. A device
keeps the signed roster in memory only, so one that restarted cannot pass it on;
another, or the browser, does.

### In the browser

**A new device joins the person's usual fleet by itself**, right after it is set up, in
a cell of its own: the devices know each other, go by the same [papers](access.md) and
can [say where the others are](app.md#where-the-others-are), and share no work, unless their product
[does so from the start](app.md#working-together). One that
was set up before that joins when it is next opened. There is nothing to switch on.

**A person can have several fleets** (`web/bootstrap/www/fleets.js`), which the app calls
*groups*. Setup says which one a device goes into, with "Use another" beside it for a
different one or a new one, once there is a device already. Settings, "Groups", names them, says which
one is for new devices, and moves a device. People, roles and rules are of one fleet each.

- The vault holds the seed of each fleet's key and what it is called: `fleet`, the one that was
  begun first, and `fleets`. The first seed follows from the person's identity (HKDF-SHA-256,
  `home-secure/fleet/v1`), so that two phones that are out of touch begin the same one; the
  others are random. Copies of a vault merge in any order, and no key is ever lost
  (`fleetsOf` in `changes.js`).
- A device that goes to another fleet is first taken out of its cell's roster, which one of
  the others has to hear. On joining a fleet with another key, or on `leave_fleet`, the device
  cuts all its links and forgets the peers it knew and all the shared data it held, before it
  reads another packet: otherwise it would take what one fleet shares along to the next.
- A chip that can be in no fleet (the classic ESP32) is used by itself, as before.

`web/bootstrap/www/groups.js`, with `web/fleet` to sign, has devices work together. The vault notes
for each device whose card it has (`fleet`) and its cell (`cell`). To have two
devices of a fleet work together, the page connects to the second beside the first, asks both
for their signing key and addresses, and gives each a card, the other to start
from, and the roster. Devices that are linked already may pass the roster on before the
page does, and then it signs a newer one. An app asks for that screen
([app protocol](app.md#working-together)).

## No standing connections

A device does not keep a connection open to its peers. An ESP32-C5 has
memory for one connection at a time, and a browser should find it free.
Instead two devices run one short handshake, keep the keys it produces, and
exchange small sealed packets over plain UDP from then on, much as
WireGuard does.

### The handshake

The device whose identity fingerprint is lower (compared as bytes) dials.
It opens a QUIC connection to the other's address with the application
protocol `hs-peer`, and pins the other's transport key as a raw public key
(RFC 7250): the SHA-256 of its P-256 SubjectPublicKeyInfo. The dialled
device answers with that key instead of the X.509 certificate it shows
browsers, because the dialler asks for a raw key. QUIC does not
authenticate the dialler; the session handshake does.

On the first stream:

```text
dialler -> peer : 01 ‖ card section
peer -> dialler : identity public key[1184]
dialler -> peer : session hello[3473]     (the dialler in the client's place)
peer -> dialler : session reply[2192]
dialler -> peer : session finish[16]
peer -> dialler : 01, and the end of the stream
```

The session hello, reply and finish are those of the
[session protocol](session.md), with the dialler's own device identity as
the client identity. The dialler checks the identity key against the
fingerprint it expected; the dialled device accepts the hello only
if the dialler's identity is one of its peers. On the acceptance the
dialler closes the connection. The whole exchange takes about a second.

Only one side dials so that two devices never both dial at once: both
listen and dial on the same port, so two simultaneous handshakes would
share one pair of addresses and each device would take the other's for its
own.

The dialler renews the keys after an hour, and dials again whenever it has
not heard from the other for ninety seconds and its keys are older than
that. A failed dial is retried after five seconds, then ten, twenty and so
on, up to ten minutes.

### Membership cards

The card section in the handshake is `00`, or `01` ‖ card[2567]. A device
accepts a dialler whose card is signed by its fleet's key, names the
identity the dialler proves in the session handshake, and is not revoked;
a dialler checks the card of the device it dialled the same way. A link
lasts while its card stands: a newer list of revocations (app request
`revoke`) cuts it at the next tick.

Only the lower fingerprint dials a device both know, and the other nudges.
A device found through membership or the DHT may not know this one, and
would ignore its nudges, so it is dialled whatever the order; so is one
whose nudges go unanswered twice. Retries back off with a random part, so
that devices do not keep trying in step.

### Nudges

The other device, when it has no keys for a peer (after a restart, say),
asks to be dialled:

```text
00 ‖ nudge id[8]
nudge id = SHA-256("home-safe/peer-nudge/v1" ‖ sender ‖ receiver)[0..8]
```

where `sender` and `receiver` are identity fingerprints. A nudge carries no
proof. It can only bring the dialler's next handshake forward, at most once
every thirty seconds per peer, and it does not change a known peer's
address. A nudge that is not answered is repeated with the same growing
waits as a failed dial.

### Sealed packets

```text
00 ‖ link id[8] ‖ number[8] ‖ ciphertext ‖ tag[16]
link id = SHA-256("home-safe/peer-link/v1" ‖ initiator ‖ responder ‖ sender)[0..8]
```

The number, ciphertext and tag are a session datagram
([session protocol](session.md)), sealed with the session's datagram key
for the sender's direction. The link id tells the receiver which peer sent
it and from which handshake the keys come: two devices may hold keys from
a handshake each dialled, and send with the newer. A packet that is forged,
altered, repeated or more than 64 behind the newest is dropped.

No QUIC version 1 packet starts with a zero byte (QUIC sets the second bit
of every first byte), so sealed packets and nudges share the device's port
with QUIC. A sealed packet is at most 1200 bytes: the content at most 1151.

The link id depends only on the two devices, so someone on the network can
tell that the same two devices are talking. Nothing else about what they
say is visible.

A sealed packet that checks out tells the receiver where its sender is now.
If that has changed, the device answers there from then on and stores the
new address.

## Messages

A sealed packet has a hello in it or a `PeerMessage`, which says one of these. A
device ignores what it does not know.

| | |
|---|---|
| `vote` | the election (below) |
| `groups`, `buckets` | the sender's digests of the shared store, or of one group of it (below) |
| `entries` | entries of one bucket |
| `broadcast` | passing changes on (below) |
| `held` | "I hold this change to a job", to the leader that made it |
| `membership` | who is linked with whom in the fleet (below) |
| `dht` | finding things in the fleet (below) |
| `members` | where the sender's cell's members are |
| `roster` | a piece of the cell's roster, passed on; or, with no pieces, "the newest I have" |
| `update` | firmware updates ([updates](updates.md)) |
| `kept` | data kept for others (below) |
| `machine` | anything, from the sender's machine to the receiver's, within a cell (below) |
| `file` | files, fetched and kept for each other ([files](files.md)) |
| `keys` | keys to what members wrote for the cell (below) |
| `records` | what the cell agrees on ([records](records.md)) |
| `vault` | logs of people's vaults, kept for them ([vault](vault.md)) |
| `access` | who may do what, and what devices have each other do ([access](access.md)) |
| `recovery` | what brings somebody back who has lost all their phones ([recovery](recovery.md#from-device-to-device)); within a cell |
| `introduce`, `introduced` | "call this request out for a new device", and what became of it ([provisioning](provisioning.md#through-a-device-near-it)); within a cell |

```text
hello = 01 ‖ lowest[1] ‖ highest[1] ‖ Hello
```

No `PeerMessage` begins with `01`. `Hello` has the root of each scope of the store,
and whether the sender's copy is in touch; `answer` asks the receiver to say hello
back at once.

A hello is sent every thirty seconds, and at once as the first word under
new keys (the dialler first; the other answers when it hears it). A peer
heard from in the last ninety seconds is up.

Without a network, all of this goes on by radio: see
[Without the network](nearby.md), which also has the other fields of a hello.

### Versions

A hello says which versions of these messages the sender speaks, from
`lowest` to `highest`. Two devices speak the highest version both know; if
there is none, each ignores everything but the other's hellos. The first
three bytes of a hello are the same in every version, so that devices far
apart in version still learn that they cannot talk, and the one that is
behind can be told to update. A device sends nothing but hellos to a peer
whose hello it has not yet heard. This is version 4, the first of Protocol
Buffers, and the only one spoken: no real device has run an earlier one.

A new field, or a new thing for a `PeerMessage` to say, needs no new version: who
does not know it skips it. A version is for a change that the others must know of.

## The shared store

Every device holds a copy of a key-value store and writes to its own
(`crates/hs-cluster`: the later change to a key wins, by a clock that never
runs backwards; deletions are remembered). Keys are at most 64 bytes and
values at most 512. A device refuses a write that would make its copy, in
its stored form, larger than 3584 bytes, so that it fits a 4 kB sector of
flash.

### Scopes

Keys that start `cell/` belong to the device's cell: only the devices of
the cell hold them, and they travel only over links within the cell. All
other keys belong to the fleet, and every device holds them. Each scope is
a store of its own, with its own digests; the two together are limited to
the 3584 bytes. A hello carries the fleet's root to every peer and the
cell's root and the jobs' root only to devices of the same cell. The digest
messages and broadcast name the scope; a device ignores cell-scope messages from a
device outside its cell.

Data about one device (a printer's state, say) goes under `cell/`: its
cell holds it, so it is there while the device is off, and anyone can read
it from any device of the cell. Data everyone needs (settings, profiles)
goes in the fleet's scope.

A replica is the first eight bytes of a device's identity fingerprint.

A change is a delta: a store of one key. Merging it is the same as merging
two stores, so changes may arrive in any order, more than once, or not at
all and be made up for later. Nothing keeps a log of who wrote what, so
nothing grows with the number of devices that ever wrote.

### What a device will not take

- **A change stamped more than five minutes ahead** of the device's own
  clock (when it knows the time): the later change to a key wins, so a
  device with a clock far ahead, wrong or lying, would otherwise win every
  write until then. Jobs are stamped with terms, not times, and are exempt.
- **A change to a key that belongs to another device**, unless it comes
  from that device, made by it, over a link with it. Such keys are
  `cell/dev/` ‖ the device's replica name[8] ‖ `/` ‖ anything; a cell's
  members all link with each other, so a device's own changes reach every
  member without passing through another member that could alter them.
  After writing one, a device says hello to every member at once, so that
  they compare and take it from it directly. A browser writes such a key
  only on the device it belongs to (Set and Delete elsewhere answer `01`).
- **A DHT entry stored by anyone but its writer** (below).

A member can still write any other key of its cell or fleet and read
everything replicated to it, unless an admin has given it a role that says otherwise
([access](access.md#what-devices-share)), and acknowledge job changes it does not hold;
signed checkpoints and per-reader tags are the planned answers.

### Passing changes on

A change made on a device, by a browser, is broadcast (Plumtree,
`crates/hs-cluster`): sent whole down the links of a tree that spans the
devices, and by id down the others. Every link a device has, within its
cell or across the fleet, takes part (the cell's own data only within the
cell). A device that receives a change it already had
prunes that link from the tree; one that hears of a change by id and lacks
it a second later asks for it. So each device receives each change about
once, however many devices there are, and devices with no link between
them share everything through those between them.

```text
id = SHA-256("home-safe/broadcast/v1" ‖ change)[..8]
```

The ids go out every half second. `change` is a `Change` as the device that made it
wrote it: the others pass those bytes on as they are, so that it has the same id
everywhere.

### Finding what differs

Pushing is fast but not reliable: a packet may be lost, or a peer away.
Hellos make up for it. Each key falls in one of 256 buckets, by the first
byte of SHA-256("home-safe/store/v2/bucket" ‖ key). A bucket's digest is
the exclusive or, over its entries, of the first eight bytes of

```text
SHA-256("home-safe/store/v2/entry" ‖ key length[1] ‖ key ‖ time[8] ‖ replica[8]
        ‖ 00, or 01 ‖ value length[2] ‖ value)
```

Sixteen consecutive buckets make a group; a group's digest is the exclusive
or of its buckets', and the root the exclusive or of all of them.

1. A device whose root differs from the one in a peer's hello sends its
   group digests (`groups`), at most once a second per peer, and says hello
   back at once, so that the peer does the same.
2. The peer answers with its bucket digests (`buckets`) for each group whose
   digest differs from its own.
3. For each bucket that differs, the first device sends all its entries in
   it (`entries` with `answer`), in as many messages as it takes, the last
   marked `last`.
4. The peer merges them, and when the last arrives answers with each of its
   own entries in that bucket that it did not receive (`entries` without `answer`).

The cost grows with the difference, not with the size of the store or the
number of devices. A lost packet only leaves a difference that the next
hello finds.

### Forgetting deletions

A deletion is remembered for thirty days, then forgotten, so deleted keys
do not take room for ever. A device forgets only while in touch, meaning
its root matched a peer's within those thirty days, or when it has no
peers at all; a device out of touch keeps everything.

A device that has been out of touch for longer than that may still hold
what the others deleted and have since forgotten deleting. A hello's
`in_touch` says whether the sender's copy is in touch. A device out of
touch that hears from one in touch first forgets everything it held when
it lost touch, keeping only what was written since, and takes the rest
afresh from its peers.

## Jobs

Some things must be decided once: which printer takes a print job. A value
that merges cannot do that, since two devices may each write "mine" at the
same moment and the later write wins after both have started. Jobs are a
third scope, keys starting `job/`, held by the devices of a cell and
written only by the cell's leader (`crates/hs-device/src/claims.rs`, app
requests `post`, `claim`, `renew`, `done` and `release`).

- The leader stamps each write with its term (term × 2²⁴, plus a count), so
  a later leader's writes win over an earlier one's whatever the clocks
  say; it writes nothing once it has seen a later term's writes.
- A device that receives a change to a job sends the leader `held`. A write
  counts once the leader and enough others to make a majority of the cell
  hold it; until then the answer is "not yet", and the asker asks again. A
  write not confirmed in ten seconds is given up and written again when
  asked.
- A new leader first compares jobs with a majority of the cell, asking each
  peer to say hello back at once. Any two majorities share a
  device, so it then holds every write that counted. A write it holds from
  an earlier term counts only once it has written it again.
- A claim is a lease of thirty seconds, renewed by its holder; the leader
  opens a job whose lease has lapsed.

A leader cut off from its cell gets no majority, so confirms nothing, and
stands down within seconds. Jobs are not tidied by age (their stamps are
terms, not times), so a done job stays until removed; and jobs share the
store's 3584 bytes, a few dozen per cell.

## The leader

For the few things that cannot be merged, the cluster agrees on one
device that decides: Raft's leader election (`crates/hs-cluster`), with
its pre-vote extension, over the sealed links. (In products with
[records](records.md) one of two devices has two votes.) A cell's members are the
devices its roster names, so every member agrees on who they are; a device
with no roster yet is a cell of one.

| `Vote` | |
|---|---|
| `PRE_VOTE` | "would you vote for me in term `term`?" Changes nobody's term |
| `PRE_VOTE_REPLY` | `granted`: yes; `term`: the answering device's term |
| `REQUEST_VOTE` | "vote for me in term `term`" |
| `VOTE` | `granted`: given; `term`: the answering device's term |
| `HEARTBEAT` | "I lead term `term`" |
| `HEARTBEAT_SEEN` | the answer to a heartbeat |

A leader sends a heartbeat every second. A device that hears none for three
to six seconds (chosen at random) asks the others whether it would win; a
device that has heard from a leader within three seconds says no. With a
majority of yeses it raises its term, votes for itself and asks for votes;
with a majority of votes it leads. No term has two leaders. A leader that
stops hearing from a majority stands down.

The pre-vote means a device that is cut off from the rest asks and asks
without raising its term, so it does not unseat a working leader when it
comes back, and does not write to flash while it is away.

A device must never vote twice in a term, including across a restart. It
keeps a *ceiling* in its stored state: a term it has not reached. Whenever
its term reaches the ceiling, it raises it by sixteen and stores it before
sending anything (platforms carry out the store before they send). After a
restart it starts at the ceiling, above every term it may have voted in.
So the term is written to flash once in sixteen elections, not on every
one. A device that restarts at a term above the cluster's unseats the
leader once, and the cluster elects again in the higher term.

A device that has no peers leads itself.

Browsers can ask a device who leads ([app protocol](app.md#cluster)). What a cell's
machines agree on goes through the leader ([records](records.md)); in a product built
with that, those vote here that vote there, which can be fewer than the roster names.

Browsers read and write the store through the
[app protocol](app.md#shared-data), and are told when it has changed.

## Fleets

Linking every device with every other stops working long before ten
thousand devices: each would send hellos to all the others. A device in a
fleet (one with a membership card) also runs two more pieces from
`crates/hs-cluster`:

- **Membership** (HyParView): each device keeps an active view of five
  devices it links with and a passive view of thirty it could link with.
  A new device joins through any member, and word of it walks six steps
  through the network so that devices far apart take it in. Links are
  symmetric. A failed link is replaced from the passive view; a device
  with no links asks in a way that cannot be refused. Every five minutes a
  device swaps a few names with the device at the end of a random walk.
- **Broadcast** (Plumtree): whole messages go down a tree of links,
  ids down the rest, half a second's worth at a time. A device that gets a
  second copy prunes that link from the tree; one that hears of a message
  by id and lacks it a second later asks for it, which grafts that link
  back in. Broadcast is best effort: the store's hellos make up for
  anything missed.

A device joins its fleet's membership through the device the app named
for it to start from, and membership finds the rest; a device alone in
the membership joins again every thirty seconds through a device it knows. Membership messages to a device not linked
with yet wait (at most sixteen) while this device dials it.

A `Device` in these messages is where to find one: its identity, its transport key,
and its IPv4 address and port if they are known.

### The DHT

`crates/hs-cluster/src/dht.rs` is a distributed hash table in the manner of
Kademlia, for finding things without every device holding everything:
ids are identity fingerprints, keys are SHA-256("home-safe/dht/v1" ‖ name),
distance is their exclusive or. Each device keeps three contacts in each
distance band, asks three devices at once in a lookup until the nearest six
it has heard of have answered, and stores a key on the three devices
nearest it. A key holds one entry per writer (newest
stamp wins), each with a lifetime, and stored only when it comes from its
writer; writers write again before it ends, which
also moves entries onto devices that have since become nearest. Bands are
refreshed hourly. Devices carry it (`dht`) to find their cells'
members; a question may need a dial first, so a device waits ten seconds
for an answer.

Simulated with ten thousand devices (`tests/dht.rs`; two thousand in a debug
build):

| | |
|---|---|
| Contacts per device | 24.8 on average, 42 at most (4.7 kB of descriptions) |
| Upkeep, quiet | 17.7 bytes/s per device sent |
| A lookup | 83 messages, 8.4 kB in all, 115 ms; the true nearest three found 299 times in 300 |
| Keys stored | all 300 found; 299 after a fifth of devices dropped off at once |

Lookups ended once the nearest three had answered until December 2026: 69
messages and 6.5 kB a lookup, but they stopped short of the truly nearest
about one time in fifty, and far more often just after many devices had
dropped off, when a reader looking for a shard's holders would miss live
ones (`tests/shards.rs`). Waiting for six costs a fifth more and finds them.

Branches of data too large to copy everywhere are kept in shards on the
devices nearest their keys and read one item at a time against their
writers' signed checkpoints: see [proofs and checkpoints](proofs.md).

Passing changes on band by band over the DHT's contacts (Kadcast) was
measured too, to see whether it could replace membership and broadcast: it
reached 99.8% of devices with everyone present and a third once a fifth had
dropped off, against broadcast's 100% and 99.95% while links fail. So
devices keep membership and broadcast for passing changes on, and use the
DHT for lookups and storage.

### Cells

A cell is the devices its roster names, at most sixteen. It has its own
leader, elected among its members only (below). The fleet joins cells
together, and changes cross cells by broadcast like any other. A fleet of
ten thousand devices is then some six hundred cells of sixteen, or more of
fewer, each device keeping at most fifteen links in its cell and five in
the fleet.

A member writes its own description under SHA-256("home-safe/dht/v1" ‖
"cell/" ‖ fleet id[8] ‖ cell[2]) every twenty minutes, to last forty, and at
once when its address changes. It looks the key up every fifteen seconds while
some member of its roster is not known, and hourly after. A device that has
just started, or moved, writes again after fifteen seconds, a minute and five minutes: at first it knows few
others, and its description can go to devices nobody looks on. When two
members link, each keeps where the other is, tells it where the members it
knows are (`members`), and tells every member again when it learns of more.
Tested: twelve devices in three cells, each told only of the device set up
before it, all know where their cells' members are, keep one leader per
cell, and share every value within two minutes. Over a hundred runs with
different random draws all were settled within thirty seconds, or eighty
with the smaller connections of a C5; with packets delayed by up to 60 ms
and 3% of them lost, within a hundred.

A link fails, for membership, when its peer has not been heard from for
ninety seconds, three dials in a row fail, or its card is revoked.

Simulated with ten thousand devices (`crates/hs-cluster/tests/fleet.rs`),
counting every byte as the device would send it, with links of 2–20 ms:

| | |
|---|---|
| Links per device | 4.9 active, 21 passive |
| Quiet, per device | 54 bytes/s sent: 40 membership, 14 hellos, under 1 new links |
| A 60-byte change | reaches all 10,000; 1.000 whole copies per device; 157 bytes per device in all |
| Depth | 12.8 hops on average, 23 at most |
| A fifth drop off at once | survivors stay one network; 0.05% of deliveries missed while links fail (made up by hellos); everything after reaches all |

## What machines say to each other

A product's machine (`hs_device::Machine`) can say up to 1100 bytes at a time to
the machine of another device of its cell (`machine`). The device seals it and sees to
who it is from; whether it arrives, and what it means, is for the machines. A
machine is told who is in its cell and who was heard from in the last ninety
seconds, and which of them only help.

Beyond its cell a machine can say as much to (`hs_device::Far`, message `far`):

| | |
|---|---|
| `Anyone` | a device of another cell, a different one each time: one that there is a link with, or one of those that membership and the DHT know of |
| `Near` | all devices of other cells that there is a link with, some five. If each passes on what it has not heard before, it gets to all of the fleet |
| `Cell` | a device of the cell with that number, a different one each time. Where they are is looked up in the DHT, under the same key as members of the cell do, and remembered for ten minutes |
| `Device` | one that has said something before |

If there is no link it is made first, which takes some hundred milliseconds of handshakes; so
this is for a word now and then. It can be lost, like anything between machines. Whoever is told
something has shown a card of the fleet, and is no less trusted than a member of the cell.

## Data kept for others

Copies of other devices' branches, and questions about them, are the
messages of [proofs](proofs.md#across-the-fleet), carried as `kept`:

| `Kept` | |
|---|---|
| `whole` | one that fits a packet |
| `offer` | I have one of this many bytes for you |
| `ask` | its piece `index`, please |
| `piece` | the piece |
| `done` | that is all, or: I do not want it |

A copy to keep is always offered, even if it would fit, so that it
is known to have arrived; so is an answer too large for a packet. Whoever
it is for asks for the pieces, at most four at once of everything arriving
and three of one message, and again after a second for what did not come.
An offer is made again every second until something is asked for or `done`
comes, and after three seconds without another question; it is given up
after twelve seconds of silence, and with it whatever else waits for a
device that never answered. A device too busy to take one says nothing and
is offered it again; one that would have to be larger than it takes is
refused with `done`. One device is offered three at a time, and four lookups
in the DHT are under way at once: a chip has room for about eight packets.

## Keys

What a device writes for its cell is encrypted, and members give each other the keys
([who can read it](proofs.md#who-can-read-it)). These are
`keys`, taken only from members of the cell:

- `ask`: whose key do you have? The first bytes of an identity.
- `give`: a writer's key and its names key, and which cell and which of the writer's
  keys it is.

The numbers of the roster and the revocations are the writer's when it gave the key
out. A key given under newer ones than the receiver has is dropped, and asked
for again once it has them. Whoever wants one asks the writer twice, if it is
there, and then the other members once each, two seconds apart. A writer with a new
key tells the members that are there at once. Members also ask for keys they do
not need yet: when another member turns up, when the roster changes, and
after 20 seconds, 40 and so on up to an hour while any are missing.

## Costs

On the device, a handshake is a QUIC client handshake and the client side
of a session handshake: about the same work as a browser connecting (about
a quarter of a second of a C6-class core, estimated, not measured on a
chip). For each peer, a hello is about 50 bytes each way every thirty
seconds, whatever the number of devices or keys. Copies that differ cost
about 170 bytes for the group digests, 130 for each group that differs,
and the entries of each bucket that differs, each way. The leader's
heartbeat and its answer are about 40 bytes each way every second.

A dial that nobody has answered yet gives way: if a browser or another
device opens a connection meanwhile and there is no room for it, the dial is
dropped and tried again a second later, without counting as a failure.
Otherwise devices with room for one connection that dialled one another in a
circle would all wait until every dial had failed, and a browser would not
be heard while a device dialled one that is switched off. While another
device is answering, which takes a fraction of a second, the connection is
taken, and a browser tries again. A device with its one connection taken by
a browser does not dial, and does not answer a dial.

## Not yet

- Anything that uses the leader; an agreed log (the rest of Raft) for data
  that must be decided once, in order.
- A fleet-wide queue of jobs: an index of cells with open jobs, and
  claiming across cells. Removing done jobs.
- Queries that span cells: today a browser reads a cell's data from any
  device of that cell.
- The app side of fleets of more than one cell, and of revoking.
- Peers on IPv6, or reached by name: the dialler needs an IPv4 address.
