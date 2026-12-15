# Cluster protocol, version 1

How devices of one owner find each other and keep in touch. Implemented in
`crates/hs-device/src/cluster.rs`; tested over a simulated network in
`crates/hs-device/tests/cluster.rs`.

Devices establish keys, say hello, keep their copies of the shared store
the same, and agree on a leader.

## Who is in a cluster

The owner's browser introduces devices to one another
([app protocol](app.md#cluster), request `20`). An introduction gives a
device another device's identity fingerprint and transport key (both from
that device's pairing code) and the address it was last reached at. A
device accepts a link with exactly the devices it was introduced to, and
introductions are one-sided: for two devices to link, each must be
introduced to the other.

Only the owner (the first user enrolled on a device) may introduce or
forget a peer. A device keeps at most eight. They are stored with its state
in flash, about a hundred bytes each.

Anything a device shares with its peers is readable by each of them. A
compromised device in a cluster exposes what was replicated to it; that is
the price of replication, and why only the owner decides who is in.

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
dialler -> peer : 01
peer -> dialler : identity public key[1184]
dialler -> peer : session hello[3473]     (the dialler in the client's place)
peer -> dialler : session reply[2192]
dialler -> peer : session finish[16]
peer -> dialler : 01, and the end of the stream
```

The session hello, reply and finish are those of the
[session protocol](session.md), with the dialler's own device identity as
the client identity. The dialler checks the identity key against the
fingerprint it was introduced to; the dialled device accepts the hello only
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

The first byte of a sealed packet's content says what it is. A device
ignores kinds it does not know.

| Kind | Content | Meaning |
|---|---|---|
| `01` | summary | hello: "I am here, and this is what I have seen" |
| `02` | batch[4] ‖ index[1] ‖ total[1] ‖ part | part of a batch of store changes |
| `03` | kind[1] ‖ term[8] ‖ granted[1] | the election (below) |

A hello is sent every thirty seconds; at once as the first word under new
keys (the dialler first; the other answers when it hears it); and at once
to every peer when the store has changed on this device, whether by a
browser's write or by changes from another peer.

A peer heard from in the last ninety seconds is up.

## The shared store

Every device holds a full copy of a key-value store and writes to its own
(`crates/hs-cluster`: the later change to a key wins, by a clock that never
runs backwards; deletions are remembered). Keys are at most 64 bytes and
values at most 512. A device refuses a write that would make its copy, in
its stored form, larger than 3584 bytes, so that it fits a 4 kB sector of
flash.

```text
summary = count[1] ‖ (replica[8] ‖ changes seen[8])*
change  = time[8] ‖ replica[8] ‖ sequence[8] ‖ key length[1] ‖ key
          ‖ 00 (deleted), or 01 ‖ value length[2] ‖ value
```

A replica is the first eight bytes of a device's identity fingerprint.

When a device hears a hello whose summary is behind its own for any
replica, it sends that peer every change the summary has not seen, with its
own summary in front, as a batch: one or more parts (at most sixteen), each
in its own sealed packet, the summary and the changes packed in order. The
receiver applies a batch only once every part has arrived, because the
summary vouches that the batch holds everything beyond what the receiver
had seen. A batch that loses a part is dropped after ten seconds or when
the next one starts, and is sent again after the next hello.

When the summary is ahead of its own, the device says hello back at once (at
most once a second per peer), which has the same effect the other way.

Changes travel through devices: a device passes on what it received to its
other peers at once, so two devices that were never introduced to each
other still share everything through one that knows both.

## The leader

For the few things that cannot be merged, the cluster agrees on one
device that decides: Raft's leader election (`crates/hs-cluster`), with
its pre-vote extension, over the sealed links. A device's members are
itself and its peers, so the election is only sound when every device has
been introduced to every other, which is how the app introduces them.

| Kind | Message | |
|---|---|---|
| `01` | pre-vote | "would you vote for me in term `term`?" Changes nobody's term |
| `02` | pre-vote reply | `granted`: yes; `term`: the answering device's term |
| `03` | request vote | "vote for me in term `term`" |
| `04` | vote | `granted`: given; `term`: the answering device's term |
| `05` | heartbeat | "I lead term `term`" |
| `06` | heartbeat seen | the answer to a heartbeat |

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

Browsers can ask a device who leads ([app protocol](app.md#cluster)). Nothing
uses the leader yet.

Browsers read and write the store through the
[app protocol](app.md#shared-data), and are told when it has changed.

## Costs

On the device, a handshake is a QUIC client handshake and the client side
of a session handshake: about the same work as a browser connecting (about
a quarter of a second of a C6-class core, estimated, not measured on a
chip). For each peer, a hello is about 50 bytes each way every thirty seconds,
plus 16 for each device whose changes the store holds. The leader's
heartbeat and its answer are 44 bytes each way every second.

While a device is dialling, its connection is taken; a browser that tries
to connect in that second is not answered and tries again. A device with
its one connection taken by a browser does not dial, and does not answer a
dial.

## Not yet

- Anything that uses the leader; an agreed log (the rest of Raft) for data
  that must be decided once, in order.
- Read replicas per collection (every device holds everything today), and
  queries across devices.
- Introducing devices from the app (the request exists; the app does not
  send it yet).
- Peers on IPv6, or reached by name: the dialler needs an IPv4 address.
