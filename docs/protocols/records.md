# Records a cell agrees on

Which printer makes which copy of a part; who has the only key; what the settings of
a machine are that several devices look after. Data that merges by itself
([shared data](cluster.md)) cannot say such things, because two devices that cannot
hear each other would both say yes. Here the devices of a [cell](cluster.md) agree
first: **each record is made once, or changed only by whoever has seen what it is now**,
whatever is switched off, cut off or restarted meanwhile.

For a device's [machine](app.md#the-machine), in products built with the feature
`records`, which all devices of a cell have to have. In `crates/hs-cluster`
(`ledger.rs`: what is decided and how; `pipe.rs`: messages between two devices, in
order) and `crates/hs-device/src/records.rs` (links, flash, the machine).

## What a machine does with it

```rust
fn propose(&mut self) -> Option<Proposal>;               // key, what it was, what it is to be
fn decided(&mut self, proposal: &Proposal, outcome: Outcome);   // Done, Changed or Full
fn record(&mut self, key: &[u8], now: Option<(&[u8], Version)>);
fn standing(&mut self, standing: Option<&Standing>);     // can anything be decided?
fn merge(&mut self, key: &[u8], ours: Option<&[u8]>, theirs: Option<&[u8]>) -> Option<Vec<u8>>;
```

- *Make, if there is none*: `was` is `None`. Of any number of machines that propose
  the same key one is told `Done`, and the others `Changed`.
- *Change, if it is still what I saw*: `was` is the version that `record` told.
- *Remove*: `value` is `None`.

For something that may be done several times, a record for each time: `copy 1`,
`copy 2` and so on of a part, each claimed on its own.

**Nothing is claimed for a time only.** If the printer that has a copy goes off, the
copy stays its own: nobody can know whether it is still printing. Somebody who can
see it says so, and the record is changed.

Keys are up to 64 bytes, values up to 512, all of a cell's records 8 kB together
unless the firmware says otherwise (`Device::set_records_room`). What is larger, or
is only for some, goes into a [file](files.md), and its name into the record.

A device in no cell with others has nobody to agree with; `standing` says so with
`None`, and its machine decides for itself.

## How it is decided

More than half of the devices that vote have to have a change in flash before anybody
is told that it is done. Any two such halves share a device, so two changes that
exclude each other are never both done. That is what prevents doubles; the *leader*,
chosen by the [election](cluster.md#the-leader), only puts changes in order. So a
device cut off from the others gets nothing done, the leader included, and it goes on
by itself once there is a link again.

- The leader keeps all records, gives each change a *version* (its term, and a count),
  and sends it to all. As there are few records, a device that missed something gets
  all of them.
- A new leader first asks more than half of those that vote what they have, and goes
  on from the newest. A device that has answered follows no earlier leader any more,
  and in that term no other.
- Who votes is part of the records' state. A new member of the cell votes once it has
  all there is; one that is taken out of the roster stops. One at a time, so that the
  halves before and after share a device. The very first time all of the cell have to be
  there at once.
- With two devices more than half is both. **For a cell that is to go on with any one
  device off there have to be three**, and the third can be any device with the
  feature.

## Going on without the others

With half or more of the voters gone, nothing is decided. If they stay away, the
owner can say, on a device that is left, that it goes on without them:

```text
statement = 01 ‖ fleet[8] ‖ cell[2] ‖ count[4] ‖ after[32] ‖ device[32] ‖ signature[2420]
name      = SHA-256("home-safe/era/v1" ‖ statement without the signature)
```

signed with the fleet key like [cards](cluster.md#who-is-in-a-fleet) (context
`home-safe/carry-on/v1`), request [`2b`](app.md#cluster). `count` goes up by one each
time, and `after` is the name of the time before, or zeros: so a statement is only for
the cell as the owner saw it. From then on that one device alone votes. Whoever it can
reach joins it and votes again, one by one.

**When the others are back** they hear of the higher count, with the statement to
show for it, stop deciding, and hand over what they have. What only one side changed
is taken as it is. They get their votes back by themselves.

**If the owner says so on both sides** while they are apart, both go on, and both may
do the same thing. Then the one with the higher count takes the other in, or, with
the same, the one with the higher name. What both changed since they were last
together is put to the machine (`merge`), which knows what it means: that two printers
made copy 2, say. Nothing is thrown away unseen. "Since they were last together" is
kept with the records: the last version that all of the cell had. It can be older than
it might be, so a machine may be asked about something that it need not have been.

The page tells the owner before that something could be made twice, and that it is to be
done on one device only (`web/bootstrap/www/groups.js`). If a device is taken out of a
cell and too few of those that vote are left because of that, the page signs the
statement by itself.

## Between devices

Messages of kind `12` between devices of a cell, sealed under their keys like all
others, each a packet of `pipe.rs`:

```text
packet    = from[4] ‖ to[4] ‖ next expected[4] ‖ number[4] ‖ flags[1] ‖ bytes
in a pipe = 00 ‖ statement | 01 ‖ message
```

The messages are listed in `crates/hs-cluster/src/ledger/wire.rs`. A device takes one
that says that its cell has gone on without it only with the statement for it.

In flash they are in the journal of the device's own data
([proofs](proofs.md#what-devices-write)): a change at a time, and now and then all of
it. A device sends nothing that rests on something that is not in its flash yet.

## What it does not do

- **It trusts the devices of the cell**, like everything a cell shares. One that has been
  taken over can say that something is decided that is not.
- It does not know what a machine has done, only what it said. One that prints without
  asking, or before the answer, is on its own.
- Any user of a device can see how the cell stands (`2a`); only its owner can have it go
  on.

## Tested

Over a hundred thousand courses of events at random, with one to five devices, links that
break, restarts in the middle of writing, and an owner who tells some of them to go on
again and again: nothing was made twice in a cell that was not told so, nothing that was
done was lost, and in the end all agreed. It found the faults that reading had not: a
leader that led the same term twice, two leaders of one term with different voters, an
answer to an old question taken for the answer to a new one. With whole devices, on a
network that loses one packet in ten: `crates/hs-device/tests/records.rs`; with the page
in Chrome: `web/bootstrap/tests/groups.mjs`. **Never on a chip, and nobody else has
reviewed it.**
