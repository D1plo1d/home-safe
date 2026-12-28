# Files

Files of any size in the fleet's [DHT](proofs.md): a print job, a recording, a set
of measurements. A device's [machine](app.md#the-machine) names a file, gives the
name to whoever may read it, and any device of the fleet that has the name can
fetch the file. Devices with an [SD card](card.md) keep files for the others, in
pieces, so a file outlives the devices it was on. In `crates/hs-device/src/files.rs`
and `depot.rs`, for products built with the feature `files`.

(Small things, up to some kilobytes, are written with a
[branch](proofs.md) instead, which also says who wrote them and in which order. A
file has no writer and cannot be changed. The two go together: put the file's name
in a branch or a record.)

## Names

A file is named by a reference, 68 bytes:

```text
reference = id[32] ‖ key[32] ‖ length[4]
id        = SHA-256("home-safe/file/v2" ‖ map)
map       = length[4] ‖ lock[32] ‖ hash[32] × pieces
lock      = SHA-256("home-safe/file/lock/v1" ‖ secret)
secret    = SHA-256("home-safe/file/forget/v1" ‖ key)
```

The key is 32 random bytes, new for every file. A file is cut into packets of 1,024
bytes, the last one shorter. Each is sealed with ChaCha20-Poly1305 under the file's
key, its number the nonce, which makes it 16 bytes longer. 1,024 packets are a
piece, 1 MB; or twice as many, and twice again, until there are at most 128 pieces.
A hash in the map is that of a whole piece, sealed.

**Whoever has the reference can read the file, and nobody else can**, the devices
that keep it included. So who may read a file is settled by who is given its
reference: what machines say to each other
([`machine`](cluster.md#what-machines-say-to-each-other)) goes only to the cell, and so
does what a device writes for its cell ([proofs](proofs.md#who-can-read-it)).

Because the hashes are of what is sealed, a device that cannot read a file can
still check every piece of it, and never keeps or passes on a wrong one.

`FileNaming` makes the reference while the file arrives; `Machine::random` gives the
machine its source of keys.

A machine that has a reference from another cell can say which (`Fetch::cell`): that cell's
devices are looked up and asked too, so a file that nobody keeps for others is found as well.

A device that leaves the cell keeps the references it had, and could have copied
the files; it gets none of those made later.

## Outliving the device it is on

A machine says which files are to be kept (`Machine::kept_file`). The device then
sees to it that every piece is on **three devices**, itself included if its machine
has the file. So any two devices can be unplugged and the file is still there. It
need not be the device the file came from: whoever wants a file kept looks after it,
and the more of them do, the less it depends on any.

- Every ten minutes it asks the devices it is linked with, and the six whose names
  are nearest the file's id in the DHT, what they have. If pieces are on fewer than
  three, it asks some to keep them, the nearest first; those fetch them by
  themselves, from anybody who has them. With one copy missing it waits fifteen
  minutes first, as a device may only be restarting; with two missing it does not.
- Pieces are spread by a hash of the file, the piece and the device, so that two
  who look after the same file ask the same devices, and no device needs room for
  all of a large file.
- Whoever keeps pieces does so for thirty days after it was last asked. So nothing
  has to be cleaned up if everybody who wanted a file is gone.
- When a file is of no use any more the machine says so (`file_to_forget`), and
  whoever keeps it forgets it at once. That takes the `secret` above, so only
  somebody who can read a file can do it. A device that was off misses it, and
  forgets the file after its thirty days.
- `Machine::file_copies` tells how many copies there are, for the machine to show.

How much a device keeps is up to its firmware (`DEPOT` in `board.rs`), and at most
half of that is for devices of other cells. **There have to be three devices to have
three copies, two of them with a card.** With fewer the file is on as many as there
are, and `file_copies` says so.

There is no list of who has what, which could be wrong or lost: devices are asked.

## Messages

A `File` ([`proto/cluster.proto`](../../proto/cluster.proto)) between devices
([cluster](cluster.md#messages)), each of them sealed under the keys of the two
devices like all others. Packets and pieces are numbered from 0; sets of pieces are
128 bits, piece 0 the lowest.

| | |
|---|---|
| `want` | up to 32 packets, please |
| `packet` | one of them, sealed as above |
| `not_here` | I do not have that |
| `ask` | what do you have of it? And go on keeping it until then |
| `have` | the answer |
| `ask_map`, `map` | a part of the map, up to 1,024 bytes |
| `keep` | keep these pieces until then |
| `forget` | forget it: here is the secret |

Bit `i` of `wanted` asks for packet `first + i`. `until` is in milliseconds since
1970, 0 if whoever asks does not want it kept; a device never keeps a file for more
than thirty days from now. `coming` are the pieces that a device has been asked to
keep and is fetching. `whole`: its machine has all of the file; `map`: it has the map.
`room` is in kilobytes.

## Fetching

The device that fetches does the work; the one that gives answers each question and
keeps nothing in mind.

- It asks who has what as above, and takes one piece after the other, from whoever
  has it, those its machine named first. One that does not have it after all, sends
  a packet that does not open, goes off, or says nothing for eight seconds is left
  for the next, and the file goes on from where it was.
- It has at most 4 packets under way at first, one more after each few that arrive,
  up to 16, and half as many after a loss. It asks again for those that take three
  times as long as usual.
- Bytes go to the machine in order. At the end the whole has to match the id: a
  device that has the key could make up packets that open. If it does not, the file
  is fetched again from the start, without the devices it came from.
- If everybody who is there says no, the machine is told within half a minute. While
  one that may have it is silent, it goes on trying for 45 seconds after the last
  packet. The machine can want the file again later.

## On the card

Pieces are kept as they are sent, in files like those of a machine
([card](card.md#a-machines-files)), in a directory of their own. File `n` here has
the map in number `256n`, piece `p` in `256n + 1 + p`, and until when it is kept in
`256n + 255`. That directory's secret is `HKDF(…; "kept")` in place of `"machine"`.

## What they can do to each other

- A device of the fleet can say it has a piece and not have it, or have others keep
  files of no use. Neither gets anything wrong past the hashes; the second takes at
  most the room that is given to other cells, for thirty days.
- Devices that keep a file know its length, its id, and who asks for it.
- **Whoever can read a file can have it forgotten.** To the printers of a cell that
  is no more than they can do anyway.

## Measured

In simulation, with 2 to 4 ms each way and room for five packets in each device, as
on the chips, with 24 different courses of events: 1 MB comes in 4 seconds. With one
packet in twenty lost, 300 kB in 4 seconds; with one in three, 40 kB in about 40. A
file of 2.5 MB is on three devices of six about 20 seconds after it is there, and
comes whole with any two of the six off, in 1 to 40 seconds: the longer, the more of
those that are asked first are off. In a fleet of twenty it is found by a device that
is linked with none of those that have it. **Never tried between two chips.**

## Not built

- In a large fleet where few devices have a card, a file can be on devices that are
  neither linked with whoever wants it nor among the nearest. It is found then only
  if the machine names one that has it.
- Fewer bytes for the same safety: with an erasure code any two of six devices could
  be off for half again as many bytes, instead of three times as many. On a card,
  room is not what is short.
- The app's own way to put a file there and get it: it goes through the machine.
- Going on with half a file after a restart, when a machine fetches it. Pieces that
  are kept do.
