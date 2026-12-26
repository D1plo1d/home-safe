# The lane

For what one device of a product has to tell another within a millisecond, over a cable that
both are on. What there is for everything else (`Machine::say`, [cluster.md](cluster.md)) goes
through two device cores that may be busy for tens of milliseconds, and through a network.

`crates/hs-lane` seals and opens; `firmware/src/wired.rs` puts the frames on the cable and takes
them off. The first to use it is `audio-secure`, for sound. **Tested on a computer, never on a
chip. It belongs in the outside review.**

## A frame

An Ethernet frame of type `88b5`, which IEEE 802 leaves to whatever somebody does on a network
of their own. It goes to one device, at the address of its socket, and gets through switches
and not through routers. In it:

```text
version[1] = 1
name[4]        which key, little-endian; says nothing about it
count[8]       little-endian: 0, 1, 2 and so on
ciphertext     at least 17 bytes, as a cable pads frames that are too short
tag[16]
```

ChaCha20-Poly1305. The nonce is four zeros and the count; what is signed along is
`"hs-lane\0"`, the version, the name and the count.

## Keys

There is no handshake here. Two devices of a cell already have a sealed, post-quantum way
to each other, and agree over that:

1. Who wants to speak thinks of a random 64-bit number when it starts, and asks with it.
2. Who is to hear answers with a random key and a random name for it. **The same number gets the
   same key, any other number a new one.**
3. Who speaks counts from nought, once for each key.

So no key ever seals two frames with the same count: whoever has restarted has forgotten its
number and its key together. Each direction has a key of its own, and each pair of devices.

## What it promises, and what not

- Nobody without the key can read a frame, make one, or play one back: who hears takes only
  counts higher than the last.
- Whoever is on the cable sees which sockets talk, how much, and when, and can hold frames up.
- A frame can be lost, and nobody is told.
- A key lives until either device restarts. It is not in flash. Whoever takes a running device
  apart can read what was recorded since then.
