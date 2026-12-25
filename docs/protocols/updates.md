# Firmware updates over the air

How a device learns of a new firmware release, fetches it from devices that
already have it, checks every piece, and installs it without its cell ever
losing more than one member at a time. Code: `crates/hs-release` (the
format and the release tool), `crates/hs-device/src/update.rs` (the
device), `firmware/src/storage.rs` (app slots). Tests:
`crates/hs-device/tests/updates.rs`.

## Who decides

- **The project signs releases** with its release key (ML-DSA-44), kept
  offline. Devices have its public half built in (`HS_RELEASE_KEY` at
  build time). Firmware built without it trusts the development key, whose
  seed is public (`hs_release::DEVELOPMENT_SEED`): such firmware must never
  reach a device in someone's home.
- **A fleet's admins decide what their devices take**, in an update
  policy signed with the fleet key: whether to take stable releases, beta
  releases too, and a version to hold at. Without a policy a device takes
  stable releases only.

```text
policy = 01 ‖ fleet[8] ‖ serial[8] ‖ channels[1] ‖ hold at[4] ‖ signature[2420]
channels: bit 0 stable, bit 1 beta; hold at 0: no limit
```

Signed with the context `home-safe/update-policy/v1`. The newest serial
wins. It is for the whole fleet, and `hold at` for the versions of every
product in it, so number products that share a fleet alike. The app gives it
to any device (request `update_policy`, the owner only), and devices pass it
on (below).

## Releases

```text
record      = 02 ‖ chip[1] ‖ product[16] ‖ channel[1] ‖ version[4] ‖ size[4] ‖ blocks[32]
              ‖ lowest[2] ‖ highest[2] ‖ time[8] ‖ signature[2420]
chunk hash  = SHA-256("home-safe/release/chunk/v1" ‖ index[4] ‖ chunk)
block hash  = SHA-256("home-safe/release/block/v1" ‖ block[4] ‖ chunk hash × up to 32)
blocks      = SHA-256("home-safe/release/blocks/v1" ‖ size[4] ‖ block hash × count)
id          = SHA-256(the record before its signature)
```

- **Fields:** `chip` is 1 for the C5, 2 for the S31, 3 for the classic ESP32, 0x7f for the simulator. `channel` is 0 for stable, 1 for beta.
- **Product:** what the firmware makes of the device, as 1 to 16 lowercase letters, digits and hyphens with zeros after them: `home-secure` for the firmware here, and another for each product built on it. The same key signs them all, and a chip says nothing of what is soldered to it. A device refuses every release that is not of the product it was built as, so changing that needs a USB cable.
- **Chunks and blocks:** the image is cut into 1 kB chunks, 32 chunks to a 32 kB block.
- **Protocol versions:** `lowest` and `highest` are the cluster protocol versions the release speaks. A device refuses a release that could not talk to devices still running its own firmware.
- **Signature:** context `home-safe/release/v1`.
- **The image** is the app image as espflash writes it (`espflash save-image`), written as it is into the idle slot.

The release tool: `cargo run -p hs-release --features tool -- keygen |
public | sign | check` (see `src/bin/release.rs`).

## Finding releases

Every device that holds a release whole (the image it runs, or one it has
fetched) says so in the fleet's DHT, under
`dht::key_of("release/" ‖ chip ‖ product)`, as `device ‖ version[4] ‖ channel[1] ‖
id[32]`. A device that holds the fleet's policy says so under
`dht::key_of("update-policy/" ‖ fleet)`, as `device ‖ serial[8] ‖
digest[32]`. Entries last two hours and are written again hourly.

A device looks under both a minute after joining its network, then hourly,
and two minutes after it sees another member of its cell ready with a
newer version. It takes the newest release its policy allows that it has
not refused before.

## Fetching

From any device that holds the release, over the fleet's links, one
kilobyte at a time, four pieces in flight, a question unanswered for three
seconds asked of the next holder:

```text
what  = 0 record (1 kB pieces) | 1 block hashes (1 kB pieces)
      | 2 chunk hashes of block `index` | 3 chunk `index` | 4 policy (1 kB pieces)
```

These are `Update`s ([`proto/cluster.proto`](../../proto/cluster.proto)): `ask`, and
`piece` or `none` in answer. `object` is the release's id, or the policy's digest.
The order of
fetching is:

1. **The record**, checked against the release key.
2. **The block hashes**, checked against `blocks`.
3. **For each block:** its chunk hashes, checked against the block's hash; then its chunks, each checked against its hash.

Chunks are written in order, so the platform erases each 4 kB sector of the
idle slot as the writing reaches it. Progress is kept in flash a block at a
time, and fetching resumes after a restart. A holder of a release still
being fetched serves the blocks it has. A browser can hand a release over
instead (requests `update_record` and `update_piece`): the device says which piece it wants
next.

## Installing, one at a time

A device alone installs at once. In a cell, each member writes its turn
under its own key `cell/dev/<replica>/update` (only it may write there):

```text
turn  = state[1] ‖ version[4] ‖ time[8] ‖ kind[4]
state = 01 ready | 02 restarting | 03 confirmed
kind  = the first bytes of SHA-256(the key it finds its releases under)
```

`kind` is there because a cell may mix products and chips: the versions of
two kinds have nothing to do with one another.

A member that has a release whole says it is ready, waits ten seconds for
the others to hear, and restarts when:

- no other member is restarting (and has been for less than ten minutes);
- it is the lowest of the ready members by replica name;
- if it leads the cell, every other member of its kind already runs the new version, and none of another kind is waiting to restart; or it has waited half an hour.

What a device does can be in the way. While a product's machine says that a
restart would do harm (`Machine::busy`), its device waits, without holding up
the others. And while it does something that has to be on time
(`Machine::keeps_time`), the image is not fetched, as writing to flash stops
what runs from there for some tens of milliseconds at a time. A member that said it was ready and then got
busy says so (`confirmed`, with the version it runs), and one that has been
ready for more than half an hour is not waited for any more: it may be off.

It says it is restarting, waits two seconds, and asks the platform to boot
the idle slot.

## Confirming, or going back

A new image confirms itself once it has been up a minute, on its network,
and (in a cell) linked with another member; it then says so in its turn.
One that has not confirmed within ten minutes, or that restarts more than
three times before confirming, goes back to the image before, and that
release is not taken again. The bootloader espflash flashes cannot roll
back by itself, so the device core decides and the firmware switches
slots (`OtaImageState` `Invalid`, then the other slot).

Measured in `tests/updates.rs` (four devices of one cell, a release of
about 100 kB handed to one of them):

- the others found it through the DHT and fetched it from that member;
- they restarted one at a time, the leader last, each after the one before had confirmed;
- all four ran the new version within five minutes.

## Requests

In the [app protocol](app.md):

| Request | Asks | Answer |
|---|---|---|
| `update_record` | take this release | `wanted` (the piece wanted first), or a status: `BAD_CARD` bad record, `NOT_ALLOWED` by the policy, `NOT_NEWER`, `NO_UPDATES` not set up |
| `update_piece` | a piece of it | `wanted` (the next one), nothing (complete), or `BAD_REQUEST` (did not check out) |
| `update_policy` | the fleet's policy (owner) | nothing, or `BAD_CARD` |
| `updates` | where updates stand | `updates` |

## Not built yet

- The app's side: handing releases over, and the admins' choice of channels.
- A place releases are published.
- The simulator does not simulate updates.
- Nothing has run on a chip.
