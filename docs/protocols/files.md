# Files between devices

How a [machine](app.md#the-machine) gets a large file from another device of its
[cell](cluster.md): a print job that is on one printer's card and that another is
to print. In `crates/hs-device/src/files.rs`, for products built with the feature
`files`.

## References

A file is named by a reference, 68 bytes:

```text
reference = id[32] ‖ key[32] ‖ length[4]
id        = SHA-256("home-safe/shared-file/v1" ‖ key ‖ length[4] ‖ SHA-256(file))
```

The key is 32 random bytes, new for every file. **Whoever has the reference can
read the file, and nobody else can**, the devices it passes through and those that
only hold it included. So who may read a file is settled by who is given its
reference. A queue shared by the printers of a cell carries the references of its
jobs, and has to go only to those printers: what machines say to each other
([`0e`](cluster.md#what-machines-say-to-each-other)) does, and so does what a
device writes for its cell ([proofs](proofs.md#who-can-read-it)).

`FileNaming` makes the reference while the file arrives; `Machine::random` gives
the machine its source of keys.

A device that leaves the cell keeps the references it had, and could have copied
the files; it gets none of those made later.

## Messages

Messages of kind `10` between devices (`cluster.md`), each of them sealed under the
keys of the two devices like all others. A file is packets of 1,024 bytes, the last
one shorter, numbered from 0.

```text
want     = 10 ‖ 00 ‖ id[32] ‖ first[4] ‖ wanted[4]
packet   = 10 ‖ 01 ‖ id[first 8] ‖ number[4] ‖ sealed bytes ‖ tag[16]
not here = 10 ‖ 02 ‖ id[first 8]
```

Bit `i` of `wanted` asks for packet `first + i`. A packet is sealed with
ChaCha20-Poly1305 under the file's key, with its number as nonce and the id as
associated data. The same file gives the same packets whoever sends them, so no
nonce is used for two contents.

## Fetching

The device that fetches does the work; the one that gives answers each question and
keeps nothing in mind.

- It asks one device at a time, those its machine named first and then the rest of
  the cell. One that does not have the file, sends a packet that does not open,
  goes off, or says nothing for eight seconds is left for the next, and the file
  goes on from where it was.
- It has at most 4 packets under way at first, one more after each few that arrive,
  up to 16, and half as many after a loss. It asks again for those that take three
  times as long as usual.
- Bytes go to the machine in order. At the end the whole has to match the id: a
  device that has the key could make up packets that open. If it does not, the file
  is fetched again from the start, without the devices it came from.
- One that goes off or falls silent is asked again after the others, as its link may
  be bad for a while; one that does not have the file, or sent something wrong, is
  not. If nobody else is left and nothing has come for 20 seconds, the machine is
  told, and can want the file again later.

## Measured

In simulation, with 2 to 4 ms each way and room for five packets in each device, as
on the chips: 1 MB in 4 seconds. With one packet in twenty lost, 300 kB in 4
seconds; with one in three, 40 kB in about 40. Never tried between two chips.

## Not built

- Devices of other cells, or without a machine, holding files for a cell. The
  format allows it, as they could not read them.
- Going on with half a file after a restart.
