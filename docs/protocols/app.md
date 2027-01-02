# Application protocol, version 2

What a browser asks of a device once the [session](session.md) is up.
The messages are Protocol Buffers, described in
[`proto/app.proto`](../../proto/app.proto); this page says what they do.
Implemented in `crates/hs-device/src/app.rs` (device) and
`web/bootstrap/www/boot.js` (browser).

It is enough for the bootstrap page to fetch and run a device's own app, for
that app to drive one switched output, and for a product to bring requests of
its own.

## Requests

The client opens a bidirectional record stream and sends the request as one
or more records, the last one marked. The device answers on the same stream
the same way. One request per stream.

A request is a `Request`: one of the fields of `ask`. The answer is an
`Answer`: a `status`, which is not there if it was done, and one of the
fields of `result` if there is something to say. So an answer of no bytes at
all is "done". Which result belongs to which request is in the description;
in the tables here it is in the right-hand column.

| Request | Answer | |
|---|---|---|
| `info` | `info` | the device's name, its output, and its app's length and SHA-256 |
| `app` | `app` | the device's web app: one HTML document |
| `switch` | `output` | reads the output, or turns it on, off or over |
| `addresses` | `addresses` | [where it can be reached](#addresses) |
| `lookup` | `lookup` | the token and the server; empty if it has none |
| `set_lookup` | | sets them, or clears them if it is empty; owner only |
| `roots` | `roots_version` | the version of the roots the device has, zero for none; `BAD_REQUEST` from a device that does not check certificates. See [lookup](lookup.md#checking-the-servers-certificate) |
| `set_roots` | `roots_version` | replaces them; owner only |

| `allowed` | `allowed` | what whoever asks may do, and what there is that can be allowed |
| `paper`, `which_paper` | `paper` | takes and gives the papers that say who may do what |
| `invite`, `letter`, `which_letter` | `letter` | letting in somebody new; the first is for admins |

A device answers `BAD_REQUEST` to a request that it does not know or that
is not whole, `NOT_OWNER` to one that only its owner may make, and `MAY_NOT` to one that
whoever asks has no permission for. The owner is whoever set the device up, until the
admins of its fleet have said who may do what: from then on it is any of them. See
[who may do what](access.md), also for what others may ask.

### Changing the messages

Devices and browsers of different ages talk to each other. A field that is
not known is skipped, so messages grow by new fields. A number never gets a
new meaning; the numbers of fields that go are reserved.

`cargo run -p hs-proto-gen` makes the types for Rust and JavaScript from the
description, and a test fails if they are not the newest. The code that reads
and writes them is this project's own, because of what the usual libraries
cost on a chip. For all the messages here in both directions, in bytes of an
ESP32-C5's flash:

| | |
|---|---|
| `crates/hs-proto` | 11,000 |
| `micropb` 0.8 | 20,900 |
| `prost` 0.14 | 38,200 |
| `femtopb` 0.9 | 40,900 |

Reading copies and allocates nothing. Both implementations are tested
against another library's with random messages, and with a description that has everything
in it which there can be (`tools/proto-gen/tests`,
`web/bootstrap/tests/proto.mjs`). In a firmware image the change from
hand-written bytes to messages cost 16.8 kB, those between devices included, and no
static memory.

### A product's own messages

What a product's app asks of its [machine](#the-machine), and what its machines say to each
other, is up to the product. If it is Protocol Buffers too, the same code reads and writes it:
`hs-proto` on the device, and `web/bootstrap/www/proto.js` in the app. A product has a
description of its own and makes its types with the library `tools/proto-gen`:

```rust
let shop = hs_proto_gen::Schema::read(Path::new("proto"), "shop.proto");
let by = "cargo run -p shop --example make";
hs_proto_gen::write(vec![
    ("src/shop.rs".into(), hs_proto_gen::rust(&shop, Shape::Owned, by)),
    ("web/messages.js".into(), hs_proto_gen::javascript(&shop, &["Request", "Answer"], by)),
]);
```

and has a test call `hs_proto_gen::check` with the same, so that they are never old.

- **`Shape::Borrowed`** is what the messages here are: a type borrows from the bytes that it
  was read from, and nothing is copied. For what is looked at and done with.
- **`Shape::Owned`** has `String` and `Vec` in it. For what is kept, or put together from many
  parts: a list in a list needs no lists of borrowed ones beside it. `hs_proto::unknown` finds
  the fields that a newer device has put in, for whoever writes such a message again.

As owned types, the 59 messages of `home-secure-cnc` take 29 kB of an ESP32-S31's flash. With
`prost` they took 118 kB.

Both have `bool`, `uint32`, `uint64`, `sint32`, `float`, `fixed32`, `fixed64`, `string`, `bytes`,
enumerations, messages, `optional`, one `oneof` in a message, and `repeated` messages and
numbers (`uint32`, `uint64`, `sint32`, `float`). JavaScript has all of that but `fixed64`. A
message cannot be in itself, so that nobody can send one that takes all of the stack.

### What is not in messages

- **A product's own requests**: `60`, then whatever its app and its
  [machine](#the-machine) have agreed on. Its answer is the machine's, whole.
- **[Datagrams](#datagrams)**, which are one byte and at most what the machine says.
- **What is signed, hashed or sealed**: cards, rosters, revocations,
  policies, releases. Messages carry those as bytes. Two libraries may write one
  message differently, so what a signature is over has a form of its own.
- **What a device keeps in flash.**
- **Setting a device up** ([provisioning](provisioning.md)): each byte of a
  request takes 40 ms of the song.

What two devices say to each other is in messages too, from a description of its own
([cluster](cluster.md)).

### Older devices

Before December 2026 a request was an operation byte followed by arguments
packed by hand. Every field of `ask` has a number of 16 or more, so the first
byte of a message is `80` or more, and all operation bytes were below that:
neither can be taken for the other. A device from then answers a message with the
single byte `01`, which is not a message. The page then fetches `older.js` and
asks that device in the old way. A device answers the old requests with `01`.

## Addresses

How a browser finds the device next time. The device lists every address
it knows itself to have, each with the UDP port it listens on there, the
one to try first first:

| Host | |
|---|---|
| `name` | a DNS name (ASCII, lower case), such as `greenhouse-1.local` |
| `ipv4` | four bytes |
| `ipv6` | sixteen bytes |

Today a device reports two: its IPv4 address on the network it joined, and
its name with `.local`. The number comes first because, while it is
current, it works on phones that cannot look a `.local` name up. A device
that does not yet know its address reports none. A client skips addresses
whose kind it does not know, which is how further ones (an overlay network's address and
name, say) can be added.

The browser asks after every handshake and keeps the answer, in its vault,
as that device's *address book*:

- After a connection the book is the address that just worked, then what
  the device reported, in the device's order: eight entries at most.
- What the device no longer reports is forgotten. It knows where it is, and
  an address that fails is not free: Chrome holds every failed WebTransport
  connection against the page
  ([provisioning](provisioning.md#finding-the-device-afterwards)), and one
  to a number nothing answers at takes about four seconds to fail.
- To connect, the browser tries the entries one at a time. In what order
  depends on whether the phone can look names up at all, which some cannot
  (an Android phone with a VPN on never can) and which each browser learns
  for itself:
  - **Names work here:** names first, then numbers. A name is right when a
    number has gone stale.
  - **Names do not work here:** numbers first, and names last, as a last
    resort that costs one attempt.
  - **Not known yet:** the book's own order, whatever worked last first.

  "Names work" is learned when a device answers to its name, and is kept
  for good. "Names do not work" is learned when a name fails and a number
  then reaches the same device, and is kept for a week, so that switching
  a VPN off is noticed. It is a fact about the browser, so it is stored
  beside the vault, not in it.
- A device that does not know this request leaves the browser with
  the book it has. One it has no book for yet is looked for at the address
  it gave when it was set up, if it gave one, and at its name.

So a device whose router gives it a new number is found by its name, says
what the new number is, and is found by number from then on, by every
browser the vault reaches. Where names do not work, another device says
where it went (below), or the [lookup server](lookup.md) does.

The list travels inside the session, so only an enrolled user learns it and
nobody in between can change it. It would do little harm if they could: an
address is only somewhere to try, and nothing but the device whose QR code
was scanned can complete the connection there (pinned certificate, then the
inner handshake).

### Where the others are

Devices of a [fleet](cluster.md) keep track of each other, so any of them can
say where another one is now. No server is asked.

- **In passing.** After every connection to a device that is in a group, the
  browser asks it for its `peers`. Where one of them is up at a number that is
  not in its book, that number goes first in the book, in place of the numbers
  that were there. Names and addresses on a tailnet stay.
- **When a device is at none of the addresses in its book**, the browser asks
  another device of the fleet `where` it is, and tries that address, if it is
  a new one. It asks those it is connected to already first, then those it
  reached last, then those of the same group. It tries two at most, at one
  address each: if neither is there, the phone is not where they are, and every
  attempt that fails costs time and counts against the page in Chrome.

`where` names a device by its identity, and its cell. A device that is up and
of the same cell as the one that is asked is known. Any other is looked up where
the devices of the fleet write down where they are (the
[DHT](cluster.md#the-dht)): `NOT_YET` says to ask again, which the browser does
every half second for twelve seconds. After two and a half seconds the device
goes by what it has found. `NOT_FOUND`: no device knows, or it is in no fleet.

A device writes its new address down when it changes. Devices that kept the old
one can go on naming it for up to a minute.

Only a person who is let in may ask, and only about a device whose identity they
know, which is in its QR code. An answer is somewhere to look and nothing else,
as above: a device that lies costs one attempt.

**What this does not do:** a device that is in no fleet is known to no other. That is
a classic ESP32, or one set up before devices joined by themselves and not opened since. It
is found by its name, its light or the lookup server.

Tested in Chrome with simulated devices (`web/bootstrap/tests/where.mjs`), and
with six devices in three cells (`crates/hs-device/tests/cluster.rs`). Never on
a chip.

## Programs

A device built with program support runs WebAssembly programs that can be
replaced while it runs. It keeps one per channel (stable and beta)
and runs the one on the channel it follows. What a program is, and how one
takes over from another without a gap, is in `crates/hs-programs`.

| Request | Answer | |
|---|---|---|
| `programs` | `programs` | the channel it follows, whether a program runs, and the SHA-256 of the one on each channel |
| `install` | | puts a module of at most 64 kB on a channel |
| `follow` | | follows a channel |
| `call` | `called` | passes a request to the running program |

| Status | Meaning |
|---|---|
| `NOT_A_PROGRAM` | not a program this device can run |
| `STATE_REFUSED` | the new program would not take the running one's state; the running one carries on |
| `PROGRAM_FAILED` | the program failed to answer; it carries on |
| `NO_PROGRAM` | there is no program there |

Installing on the channel the device follows, and following another
channel, replace the running program between two requests. If the
replacement cannot start or will not take the state, nothing changes.

Any enrolled user may install a program. A program can read and switch the
device's output and can do nothing else to the device.

## Cluster

The owner's browser makes devices part of the owner's fleet, and of a cell
within it ([cluster protocol](cluster.md)).

| Request | Answer | |
|---|---|---|
| `peers` | `peers` | each device known: its identity, whether it is up, its IPv4 address and port if known, whether it is reached by radio |
| `where` | `where` | where another device of the fleet is ([above](#where-the-others-are)) |
| `leader` | `leader` | the term, and the identity of the leader if one is known; `here` if it is this device |
| `join_fleet` | | the fleet's public key[1312], a card[2567] and perhaps a device to start from; owner only |
| `leave_fleet` | | owner only |
| `revoke` | | revocations; owner only |
| `roster` | | a roster; owner only |
| `signer` | `signer` | the fingerprint of the key this device signs its data with; no bytes if it writes none |
| `standing` | `standing` | how its cell stands |
| `carry_on` | | a statement; owner only |
| `goes_first` | | the first eight bytes of a device's identity; owner only |

`join_fleet` gives the device its owner's fleet key and its own membership card
(`crates/hs-card`); the card must name this device's identity, its
transport key and the key `signer` answers with (or zeros in place of that:
the device is then of the fleet, but nobody takes
[data it writes](#data-of-the-devices-own)), and says which cell it is in. From then on the device links
with any device that shows a card of the same fleet, and with nobody else.
`start` names a device of the fleet to start from: the identity[32] and
transport key[64] from that device's pairing code, and its
[addresses](#addresses) (the device keeps the first IPv4 address). The app names
one when it sets a device up; it may ask again to name more. A card of the same fleet
replaces the old one and keeps the revocations, and the roster if the cell
is the same.

`roster` says who is in the device's cell, signed with the fleet key: the
cell's election and its jobs count only these devices. A roster of another
cell, or not newer than the one the device has, is refused.

`peers` lists the devices of the fleet the device knows where to find: its
cell's members (found through the fleet, at most sixteen) and any it was
told to start from. `up` is true if the device was heard from in the last
ninety seconds.

| Status | Meaning |
|---|---|
| `BAD_CARD` | the card is not signed by that key or not for this device; the revocations or roster are not signed by the fleet's key, not newer, or of another cell; or the device has no fleet |

`standing` and `carry_on` are about the [records](records.md) that the machines of the
cell agree on, in products that have them; others answer `BAD_REQUEST`. `count` and
`name` say when the cell was last told to go on without some of it. Of each member
it says whether there is a link with it, whether it votes, whether it is this device,
and whether it has two votes, and so is the one of two devices that goes on without
the other. A statement is [signed](records.md#going-on-without-the-others) for the cell
as it stands: `NOT_NEWER` if it is not, any more.

`goes_first` sets which of a cell of two goes on when they lose touch
([records](records.md#choosing-which-one)): `NOT_YET` if not both are there now. That it
was done says that it was asked for; `standing` says when it is so.

## The vault's log

`vault_log`, `vault_entry` and `vault_add` are how a person's browsers leave changes to
their vault for each other: [the vault's log](vault.md#requests). `recovery` and `set_recovery` are for
when they have lost all of them: [coming back](recovery.md#requests). `meet` and `letters` are for letting another
phone in: [the meeting place](join.md#the-meeting-place-at-a-device).

## Without the network

Devices of a cell can go on [by radio](nearby.md) when there is no network between
them. That is off in every build today.

| Request | Answer | |
|---|---|---|
| `nearby` | `nearby` | whether this device can (`can`), and whether it does (`on`) |
| `set_nearby` | | on or off; owner only |
| `own_wifi` | `own_wifi` | the [Wi-Fi network it makes](nearby.md#a-wi-fi-network-of-its-own) while the owner's is gone: whether it does (`on`), its name and its password |
| `set_own_wifi` | `own_wifi` | on or off; owner only |

Builds without the one or the other answer `BAD_REQUEST`.

### A new device near this one

| Request | Answer | |
|---|---|---|
| `introduce` | `introduction` | call a request out by radio for a new device ([how](provisioning.md#through-a-device-near-it)) |

`device` is the new device's identity fingerprint, and `request` what is sealed for it.
The device has the others of its cell call too. It stops three seconds after it was
last asked, so the client asks again with the same every 300 ms or so until `answer`
has the sealed reply. `heard` says that the new device has the request. `NOT_YET`
means that another request is being called out. Anyone who is let in may ask.

## Shared data

The data the devices of a cluster share ([cluster protocol](cluster.md#the-shared-store)).

Keys that start `cell/` are held only by the devices of this device's
cell; all others by every device of the fleet ([scopes](cluster.md#scopes)).
Keys that start `cell/dev/` ‖ a device's replica name[8] ‖ `/` belong to
that device: only it writes them, so `set` and `delete` of such a key on any
other device answer `BAD_REQUEST`.

Any user of the device may read and write it. A device that is not in a
cluster has a store of its own all the same.

| Request | Answer | |
|---|---|---|
| `get` | `value` | the value of a key |
| `set` | | |
| `delete` | | |
| `list` | `items` | each key that starts with this, in order, and its value |

| Status | Meaning |
|---|---|
| `NOT_FOUND` | the key has no value |
| `TOO_LARGE` | the key is empty or longer than 64 bytes, the value longer than 512, or the store has no room |

## Data of the device's own

What a device records itself: its settings, its history, the jobs it has
done. Unlike the shared data above there is room for more than a few
kilobytes, only this device writes it, and not every device has all of it:
it is in this device's flash, and others of the fleet hold copies, so it
can be read while this device is off
([how](proofs.md#what-devices-write)). It is in named branches of named
items, each branch for an *audience*: what is not for the whole fleet is
encrypted, and the devices that hold copies cannot read it
([who can](proofs.md#who-can-read-it)).

| Request | Answer | |
|---|---|---|
| `write` | | changes to one branch |
| `read` | `read` | an item of a device's: its value, and as of when |
| `branches` | `branches` | this device's branches: for whom, their names, versions and how many items |
| `items` | `items` | the items of one of them after a name |

A write changes one branch, all of it or nothing, and is answered once it
would outlast a power cut. A branch is made by the first write to it. Names
are 1 to 64 bytes, values at most 2,048, and there are at most eight
branches. If in doubt, write for the cell: on a device in no cell, that is
for nobody else until it is in one. The same name for another audience is
another branch.

`writer` is a device's identity: this one's, or any other's of the fleet,
whose items this device finds, checks and hands on. That takes a moment, so
the first answer is `NOT_YET`; ask again shortly. The browser takes the device's
word for having checked. The answer says whether this is the newest the writer
is known to have said, the branch's version, and when the writer signed it
in Unix milliseconds (zero: it did not know the time); with the writer off,
show it as of then.

Items come in an order of their own, about three kilobytes at a time.
`after` is empty at first and then the last name received; an answer with
no items is the end.

Any user of the device may read all that it can, and write this device's.

| Status | Meaning |
|---|---|
| `TOO_MANY` | there are eight branches already |
| `NOT_FOUND` | there is no such item, or (`items`) branch. With `read`, the answer has as of when all the same |
| `TOO_LARGE` | a name or value is empty or too long, or there is no room |
| `NOT_YET` | still asking other devices: ask again (the same request) shortly |
| `NOT_KEPT` | this device has nowhere to keep data of its own |
| `UNREACHABLE` | nobody that has the item, or the key to it, answered with anything that checked out |
| `NOT_FOR_THIS` | it is for other devices than this one |

## Jobs

Jobs a cell hands out exactly once, such as print jobs for its printers
([cluster protocol](cluster.md#jobs)). Requests go to the cell's leader; any
user may make them, and the user who claims a job holds it.

| Request | Answer | |
|---|---|---|
| `post` | | an id, and what belongs to the job |
| `claim` | `lease_until` | |
| `renew` | `lease_until` | |
| `done` | | |
| `release` | | |

An id is at most 56 bytes. A job is read with `get` or `list` as the key
`job/<id>`, whose value is `state[1] ‖ holder[32] ‖ lease until[8] ‖ data`, state
`00` open, `01` claimed, `02` done, as the cell keeps it. `set` and `delete`
refuse `job/` keys (`BAD_REQUEST`).

| Status | Meaning |
|---|---|
| `NOT_FOUND` | no such job |
| `NOT_LEADER` | this device does not lead its cell; `leader` in the answer says who does, if it knows |
| `TAKEN` | someone else holds the job, or it is done: `job` in the answer has it |
| `NOT_YET` | not confirmed yet: ask again (the same request) shortly |

A claim lasts thirty seconds unless renewed. Asking again is safe: a
request already confirmed is answered the same again.

## The machine

A product built on Home Secure is more than a switch: it brings a machine
(`hs_device::Machine`) and the web app that drives it. What they say to each
other is their own affair; the device carries it.

| Request | Answer |
|---|---|
| `60` ‖ the machine's request, up to 48 kB (16 on small chips) | the machine's answer, whole: its first byte is `00` if it was done, or else a number of `Status` |

A device that is no more than a switch answers `01`. Any user may ask; the
machine is told whether it is the owner. A machine can also write
[data of the device's own](#data-of-the-devices-own). While a machine says that it is busy
(printing, say) the device does not restart into new firmware, and while it
says that it has to be on time it does not fetch any. It can have
[large files on the device's SD card](card.md#a-machines-files).

A machine with a screen of its own can show the device's QR code on it: while the
device has no owner it is told the link, and all the while what the status light says
(`Machine::setup`). Once there is an owner it is not told the link any more, and has to
take it off the screen: whoever has seen it could set the device up in the owner's place
if it were ever put back to how it was new.

A machine can also talk to those of the other devices of its cell
([cluster](cluster.md#what-machines-say-to-each-other)), and
[fetch files](files.md) from them.

A machine with a camera can show what it sees: [pictures](pictures.md).

### Working together

An app whose devices share their work says so in its HTML, with a name for the
kind of device:

```html
<meta name="home-secure-group" content="printer">
```

If they are to share their work from the start, and not only once somebody has said so, it says that too:

```html
<meta name="home-secure-together" content="from-the-start">
```

A device of such a product then joins the others of its kind in its fleet by itself, when it is first opened
([`together`](../../web/bootstrap/www/groups.js)), into the cell where most of them are. One that somebody has
taken out stays out, until they put it back or move it to another fleet. It comes to the others one at a time, by one
that can be reached, and tries again the next time it is opened.

An app can ask the page for the screen on which the owner chooses which of their
devices work together, with `{ homeSecure: 1, id, share: true }` in place of a
`request`. The page shows it over the app, offers only devices of the same kind,
and answers once the person is done. The app learns nothing of what is in the
person's list; its device hears who is in its cell.

Such an app can also ask for a camera of Home Secure's own that looks at what its device
does, with `{ homeSecure: 1, id, camera: { of, now } }`: `of` in words, and `now` what it
calls the one it has, if any. The owner picks one of theirs, which becomes a member of the
device's cell that [only helps](cluster.md#members-that-only-help). `response` is `{ id, name }`:
the first 8 bytes of the camera's identity in hex, as the device's machine knows it, and what
its owner calls it; `id` is empty for none, and `response` is `null` if they went back. The
device can then have [single pictures](look.md) of it, and the app [show what it
sees](pictures.md#what-another-device-sees).

## Datagrams

| First byte | Direction | Meaning |
|---|---|---|
| `S` | client to device | which [pictures](pictures.md) have come |
| `E` | device to client | the output changed; followed by output[1] |
| `S` | device to client | the shared data changed, here or on another device of the cluster |
| `M` | device to client | something the machine has to say, up to 1000 bytes |
| `P` | client to device | ping; the device answers with `p` and the same bytes |
| `p` | device to client | answer to a ping |
| `T` | device to client | the device's Tailscale state changed; ask for it with `tailscale` |

Events are best effort, as datagrams are. A client that needs the current
state asks for it.

## Tailscale

A device built with Tailscale (feature `tailscale`) can join its owner's
tailnet, so that phones with Tailscale reach it from anywhere at its
tailnet address, the same way as at home. One without answers these with
`BAD_REQUEST`. See [tailscale-on-device.md](../tailscale-on-device.md).

| Request | |
|---|---|
| `tailscale` | how it stands |
| `tailscale_on` | the control server and its key, and perhaps an auth key; owner only |
| `tailscale_off` | owner only |

Each is answered with `tailscale`, which has the state, and what belongs to it:

| State | | |
|---|---|---|
| `OFF` | | |
| `STARTING` | reaching the control server | |
| `SIGN_IN` | waiting for sign-in | the sign-in address |
| `JOINED` | on the tailnet | its IPv4 address, its MagicDNS name, its relay region (zero for none yet) |
| `TROUBLE` | the control server refused (an auth key it did not accept, say) or cannot be reached | |

`tailscale_on` gives the control server (Tailscale's is `controlplane.tailscale.com`,
port 80) and its public key, which the device keeps and uses to rejoin
after a restart, and optionally an auth key, which it uses once and does
not keep. Without an auth key the device asks to join and the state
becomes `SIGN_IN`: someone signs in at the address and approves it. `tailscale_off` logs
the device out of the tailnet and forgets the server.

While on the tailnet the device lists its tailnet address and MagicDNS
name with its [other addresses](#addresses), at the same port.

## The device's app

The device announces the hash of the app it serves. The bootstrap page
fetches the app once, checks it against that hash, stores it by hash, and
runs it in a sandboxed frame (`sandbox="allow-scripts"`, so it has no origin,
no storage and no network access of its own). The page and the app exchange
messages:

| From | Message | Meaning |
|---|---|---|
| app | `{homeSecure: 1, id, request}` | send these bytes to the device as a request |
| page | `{homeSecure: 1, id, response}` or `{…, id, error}` | the device's answer |
| page | `{homeSecure: 1, event}` | a datagram from the device |
| page | `{homeSecure: 1, name, tongue}` | the device's name, once the app has loaded, and what the page says things in: `cs`, `de`, `es`, `fr`, `it`, `ja`, `pl`, `uk`, `""` for English, or nothing if nobody has chosen |
| app | `{homeSecure: 1, id, keep}` | keep these bytes, by their SHA-256 |
| app | `{homeSecure: 1, id, kept}` | give back the bytes with this SHA-256, in hexadecimal: `response` has them, or `null` |
| app | `{homeSecure: 1, id, picture, width, height, name, how}` | put a PNG on paper of so many millimetres (`how`: `"print"`), or into a file (`"save"`, also a JPEG, an MP4, an INI file in plain ASCII, a certificate in DER, or a CSV table: a line of words of small letters, and then nothing but numbers) |
| app | `{homeSecure: 1, id, watch}` | be shown what the device's camera sees, or no longer: [pictures](pictures.md) |

**Keeping files.** For what is large and seldom changes, so that an app has to get it
from its device only once. The page keeps twelve files of up to 32 MB, for all apps
together, and the browser may drop them at any time. They are named by what is in them
and checked again when they are given back, so no app can leave something for another
that is not what it asked for. An app can find out whether another has kept a file that
it knows the hash of. They are not encrypted: nothing private belongs there.

**Pictures**, for labels. The browser's print screen opens, or the file is saved, which
on a phone means that its other apps are offered it. Only just after somebody has
tapped something in the app, where the browser can tell. An older page asks the
device with an empty request for each of these, and the answer is `01`.

**In other languages.** An app that has its own goes by `tongue`. One that has none may have the page's
([`web/words`](../../web/words/README.md)): with `<meta name="home-secure-tongue" content="page">` in it, the page puts a
script in front of it that puts what it says into the language that was chosen, as far as the page knows how. That is after
the app was checked against its hash, and in the same frame.

The app never sees keys, the pairing code or other devices. Everything it
sends travels inside the session the page holds.

## Before the session

A connection that has not completed the handshake can open the handshake
stream and the identity stream, and nothing else. A record stream opened
before then is reset. A connection that has not authenticated within ten
seconds is closed.

## When the browser leaves

A page that is closed or reloaded ends its WebTransport session: the
CONNECT stream finishes or is reset. Chrome keeps the QUIC connection
underneath for some time afterwards. The device does not: when the session
ends it closes the connection, because it has memory for very few (one, on
the smallest chip) and the next thing that page's owner does is likely to
be connecting again. A browser that disappears without a word, as a phone
leaving the network does, is noticed by the connection's idle timeout (30
seconds).
