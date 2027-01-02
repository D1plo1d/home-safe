# The SD card

A device keeps copies of other devices' data for its fleet: heads and
shards of their branches ([proofs](proofs.md)). Without a card it keeps a
few in memory, and forgets them when it restarts. (Its own data is in its
flash, card or no card.) With one it keeps many
times as many, and they outlast a power cut. A card is optional: a board
built for one works without, and goes on working if it is taken out.

A product's [machine](app.md#the-machine) can keep large files on it too,
such as what a printer is to print ([below](#a-machines-files)). And a device
keeps pieces of its fleet's [files](files.md) there, for others, and the
[logs of people's vaults](vault.md).

Code: `crates/hs-shelf` (the store, and the file it is in),
`crates/hs-cluster/src/shards.rs` (what is kept there and what in memory),
`crates/hs-device/src/holding.rs` (carrying it between devices),
`firmware/src/card.rs` (the card itself). **Never tried with a real card or
on a chip.**

## What is on it

One file, `HOMESAFE.DAT`, and if the machine has files, a directory
`HOMESAFE`, `HOMEKEPT` for pieces of files kept for others and `HOMEVALT` for logs of
people's vaults, beside whatever
else is on the card. The device
changes nothing else, and never formats a card. It has to have a partition
table (MBR) and FAT16 or FAT32 on its first partition, as cards up to 32 GB
are sold; larger ones come as exFAT and have to be formatted as FAT32
first. A card the device cannot read is left as it is, and the device goes
on without.

The file grows as it is needed, up to a size set in the firmware
(`CARD_BYTES` in `board.rs`: 4 MB on the C5, 12 MB on the S31) or until the
card is full, when the device makes do with what the file has. What limits
how much a device keeps is not the card but memory: each thing kept takes
about 300 bytes of it, wherever it is, so the C5 is set to keep 48 and the
S31 128 until their heap is in external RAM.

## A USB stick

On a board with a USB port and no holder for a card, a USB stick does the same, with the same files on it
(`crates/hs-stick`, over any port that `embassy-usb-driver` knows). What is different:

- It has to have blocks of 512 bytes, as sticks up to 2 TB have, and FAT16 or FAT32. It may begin with the file
  system, without a partition table, as some are sold.
- A stick may say that something is written while it only holds it in its memory. So after every write it is told
  to write that down (`SYNCHRONIZE CACHE`), and the next goes out after that. That is what makes the order of writes, which
  the log and the files need after a power cut, hold on a stick too. One that does not know that command is taken at its word.
- What goes wrong is tried four times. After that, or once it was pulled out, the stick counts as lost until the
  device starts again, as a card does.
- It goes straight into the port, without a hub.

**Never tried with a real stick.** To look at first: how long one takes to be ready after it is plugged in, and how
long it may be busy with itself in the middle of a write, which for cheap ones can be most of a second.

## Anyone can take it out

So everything in it but lengths and counts is sealed with
ChaCha20-Poly1305:

```text
key of the fleet   = HKDF(salt = SHA-256(fleet public key), HKDF("home-safe/holding/v1", root secret; "root"); "home-safe/card/v1")
key of one start   = HKDF(salt = 16 random bytes, key of the fleet; "home-safe/card/record/v1")
nonce              = 2 × the record's number, or 2 × number + 1
```

- **Reading it** takes the device's root secret, which never leaves its
  flash. In another device, or in the same device in another fleet, the
  file shows nothing, and its room is used again. (Somebody with the device
  as well as the card has the root secret too, unless flash encryption is
  on.)
- **Changing it** is noticed: a record that does not open is as good as not
  there, and is fetched from the fleet again.
- **Putting it back to an earlier state** shows the device older copies.
  They carry their version and their writer's signature like any copy, so a
  reader sees that they are old; the device catches up when asked. Because
  each start of the device uses a key of its own, it cannot be made to use
  a key and a nonce twice.
- What an onlooker does learn is how many things are kept, how large they
  are, and how often they change.

## The store

A log. Records are written one after another and never over one still
wanted, so a power cut loses at most the one being written.

```text
file    = segment × n                       (256 kB each)
segment = heading (one 512-byte sector) ‖ record × m
heading = "HSCS" ‖ generation[8] ‖ SHA-256 of those, first 8 bytes
record  = "HSCR" ‖ generation[8] ‖ sectors[2] ‖ label length[2] ‖ contents length[4]
          ‖ number[8] ‖ salt[16] ‖ sealed(label) ‖ sealed(contents), to a whole sector
label   = name length[1] ‖ name ‖ note
```

Both seals cover the head from `sectors` on. A record replaced or no longer
wanted has its first sector written over with one that says so (`HSCX`).
One segment is always free; when the one being written is full, the free
one is next, and the segment with the least still wanted in it is emptied
into that and becomes the free one. A third of the file can always be
filled, whatever the sizes; `hs-shelf`'s tests hold it there for thousands
of writes, cut the power at 1,500 random moments, some while starting, and
bend random bytes.

At start the device reads the first sector of every record, and checks
whole the ones of the newest segment, the only place one can have been cut
short.

## What is kept in it

```text
name            = kind[1] ‖ writer[32] ‖ branch[32] ‖ bits[1] ‖ prefix[32]
kind            : 00 a head, 01 a shard, 02 a writer's signer record (what
                  does not apply is zero)
note            = version[8] ‖ signed[1]
head contents   = a Head, as in proto/cluster.proto
shard contents  = (00 | 01 ‖ checkpoint) ‖ shard
signer contents = signer record, as in proofs.md
```

Memory has an index of all of it and the few used last. A message that
needs something only the card has waits while it is read, and later ones
about the same thing wait behind it. A change is written half a minute
after it arrives, or at once when memory is short, so that a busy branch is
not written with every change; one lost to a power cut before that is
caught up on like any other. When there are too many or too much, what was
pushed longest ago goes, and a writer's signer record with the last of its
copies. Copies are republished from the card one at a
time.

If the card fails or is taken out, what was only there is no longer held.
The device says so to whoever asks, they ask the next holder, and the
fleet's hourly republishing makes the missing copies good. The device looks
for a card again when it next starts.

## A machine's files

`hs_device::Files`, given to a machine that says it wants them
(`Machine::wants_files`) when the device starts. Each has a number, is
written once from start to end, and can then be read anywhere. In the
directory `HOMESAFE` they are `F0000000.DAT` and so on. (Pieces of files kept for
others are in `HOMEKEPT` in the same way, with a secret of their own:
[files](files.md#on-the-card).)

```text
file   = head (one 512-byte sector) ‖ block × n
head   = "HSF1" ‖ id[4] ‖ length[4] ‖ salt[16] ‖ tag[16]
block  = sealed(4080 bytes) ‖ tag[16]; the last is shorter, and filled up to a whole sector
secret = HKDF(salt = "home-safe/files/v1", HKDF("home-safe/holding/v1", root secret; "root"); "machine")
key    = HKDF(salt, secret; "home-safe/file/v1")
nonce  = 0 for the head (its first 28 bytes, not hidden), 1 + the block's number for a block
```

What is said [above](#anyone-can-take-it-out) of somebody with the card in
hand goes for these too, except that they stay when the device joins another
fleet, and that a file put back after it was removed is taken for one that
is there: a machine has to remove what it does not know. A file is there once
all of it is. One that the power went out on is not, and its room is used
again, unless the machine asks what was cut short (`Files::cut`) and takes it
(`rescue`): then it is as long as the blocks that the card's directory knew of.
That is for recordings, of which most is better than nothing. A machine that
makes one has the directory brought up to date every few seconds (`save`), can
read what is written while it goes on (`peek`), and can end a file before it is
as long as it was to be (`finish`), which fills up the last block with zeros. The
head still says the first length, so after a restart such a file is one that was
cut short.

The FAT library does not give back the room of a file it deletes, but does
for one it empties, so a file no longer wanted is emptied and its place used
for the next. If the power goes in the very moment that one is emptied, what
is left of its room is lost to the card until it is repaired or formatted.
`hs-shelf`'s tests write many times what a card holds, look at it with
another implementation of FAT, and cut the power between any two sectors
over a thousand times: every file that was there is still there.

**What others have put there.** A machine can also read a file that was copied to the card on a
computer, in a directory of the card's root (`Files::read_beside`): a printer finds its slicers that
way, so that it needs no internet for them. Nothing of that is sealed, and whoever had the card in
hand may have written it, so the machine has to check it, such as by a signature. The device never
changes such files.

A card taken out and put back is not seen again until the device restarts.

## Simulated

`crates/hs-cluster/tests/shards.rs` runs the ten thousand devices of
[proofs](proofs.md) with every copy on a card and none in memory: the same
reads succeed, each waiting a little for the card (first reads 200 ms
instead of 180 with a card that takes 30 ms). In a house of sixty devices
whose power fails, the writer never coming back, everything it wrote is
read back; without cards, nothing is.
`crates/hs-device/tests/holding.rs` does it with six whole devices, the
real store, and a network losing one packet in twenty.
