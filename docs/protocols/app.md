# Application protocol, version 1

What a browser asks of a device once the [session](session.md) is up.
Implemented in `crates/hs-device/src/app.rs` (device) and
`web/bootstrap/www/boot.js` (browser).

This is the first, small version: enough for the bootstrap page to fetch and
run a device's own app, and for that app to drive one switched output. The
on-device programs of the roadmap will extend it.

## Requests

The client opens a bidirectional record stream and sends the request as one
or more records, the last one marked. The device answers on the same stream
the same way. One request per stream.

A request is an operation byte followed by its arguments. A response is a
status byte (`00` done, `01` not understood) followed by the result.

| Operation | Request | Result |
|---|---|---|
| Info | `01` | output[1] ‖ app length[4] ‖ app SHA-256[32] ‖ device name (UTF-8, to the end) |
| App | `02` | the device's web app: one HTML document |
| Switch | `03` ‖ how[1] | output[1] |
| Addresses | `04` | zero or more of: kind[1] ‖ port[2] ‖ length[1] ‖ host[length] |
| Lookup | `05` | token[16] ‖ server, or nothing |
| Set lookup | `05` ‖ token[16] ‖ server, or `05 00` to clear | nothing; owner only |
| Roots | `06`, or `06` ‖ bundle (owner only) | version[4] of the roots the device has (zero for none), after replacing them with `bundle`; `06` (not the owner) when someone else gives a bundle; `01` from a device that does not check certificates. See [lookup](lookup.md#checking-the-servers-certificate) |

`how` is `00` report, `01` on, `02` off, `03` toggle. `output` is `00` off
or `01` on. Numbers are big endian.

Requests `40` to `42` are about Tailscale ([below](#tailscale)).

## Addresses

How a browser finds the device next time. The device lists every address
it knows itself to have, each with the UDP port it listens on there, the
one to try first first:

| Kind | Host |
|---|---|
| `01` | a DNS name (ASCII, lower case), such as `greenhouse-1.local` |
| `02` | an IPv4 address, four bytes |
| `03` | an IPv6 address, sixteen bytes |

Today a device reports two: its IPv4 address on the network it joined, and
its name with `.local`. The number comes first because, while it is
current, it works on phones that cannot look a `.local` name up. A device
that does not yet know its address reports none. A client skips kinds it
does not know, which is how further ones (an overlay network's address and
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
- A device from before this request answers `01`. The browser then keeps
  the book it has. One it has no book for yet is looked for at the address
  it gave when it was set up, if it gave one, and at its name.

So a device whose router gives it a new number is found by its name, says
what the new number is, and is found by number from then on, by every
browser the vault reaches. What the book cannot do is find a device whose
number has changed from a phone that cannot use its name; that needs a way
to look the device up from outside the network, which is not built.

The list travels inside the session, so only an enrolled user learns it and
nobody in between can change it. It would do little harm if they could: an
address is only somewhere to try, and nothing but the device whose QR code
was scanned can complete the connection there (pinned certificate, then the
inner handshake).

## Programs

A device built with program support runs WebAssembly programs that can be
replaced while it runs. It keeps one per channel (`00` stable, `01` beta)
and runs the one on the channel it follows. What a program is, and how one
takes over from another without a gap, is in `crates/hs-programs`.

| Operation | Request | Result |
|---|---|---|
| Programs | `10` | following[1] ‖ running[1] ‖ then for stable and for beta: `00`, or `01` ‖ SHA-256[32] |
| Install | `11` ‖ channel[1] ‖ module | none |
| Follow | `12` ‖ channel[1] | none |
| Call | `13` ‖ request | the program's response |

A module may be at most 64 kB. Further statuses:

| Status | Meaning |
|---|---|
| `02` | not a program this device can run |
| `03` | the new program would not take the running one's state; the running one carries on |
| `04` | the program failed to answer; it carries on |
| `05` | there is no program there |

Installing on the channel the device follows, and following another
channel, replace the running program between two requests. If the
replacement cannot start or will not take the state, nothing changes.

Any enrolled user may install a program. A program can read and switch the
device's output and can do nothing else to the device.

## Cluster

The owner's browser makes devices part of the owner's fleet, and of a cell
within it ([cluster protocol](cluster.md)).

| Operation | Request | Result |
|---|---|---|
| Peers | `22` | for each device known: identity[32] ‖ up[1] ‖ address |
| Leader | `23` | term[8] ‖ `00` (none known), `01` (this device), or `02` ‖ identity[32] |
| Fleet | `24` ‖ fleet public key[1312] ‖ card[2567] (‖ start), or `24` alone to leave | none |
| Revoke | `25` ‖ revocations | none |
| Roster | `27` ‖ roster | none |
| Signer | `28` | the fingerprint of the key this device signs its data with[32]; zeros if it writes none |
| Standing | `2a` | state[1] ‖ count[4] ‖ name[32] ‖ (device[8] ‖ flags[1]) × n |
| Go on alone | `2b` ‖ statement | none |
| Goes on first | `2c` ‖ device[8] | none |

Fleet gives the device its owner's fleet key and its own membership card
(`crates/hs-card`); the card must name this device's identity, its
transport key and the key Signer answers with (or zeros in place of that:
the device is then of the fleet, but nobody takes
[data it writes](#data-of-the-devices-own)), and says which cell it is in. From then on the device links
with any device that shows a card of the same fleet, and with nobody else.
`start` names a device of the fleet to start from: identity[32] ‖ transport
key[64] ‖ addresses, the identity and key from that device's pairing code
and `addresses` a list in the form [Addresses](#addresses) answers with
(the device keeps the first IPv4 address). The app names one when it sets a
device up; it may send Fleet again to name more. A card of the same fleet
replaces the old one and keeps the revocations, and the roster if the cell
is the same.

Roster says who is in the device's cell, signed with the fleet key: the
cell's election and its jobs count only these devices. A roster of another
cell, or not newer than the one the device has, is refused.

Peers lists the devices of the fleet the device knows where to find: its
cell's members (found through the fleet, at most sixteen) and any it was
told to start from. `up` is `01` if the device was heard from in the last
ninety seconds, and `address` is `00` and six zero bytes, or `01` ‖ IPv4[4]
‖ port[2].

| Status | Meaning |
|---|---|
| `06` | only the device's owner may ask that |
| `0a` | the card is not signed by that key or not for this device; the revocations or roster are not signed by the fleet's key, not newer, or of another cell; or the device has no fleet |

Standing and Go on alone are about the [records](records.md) that the machines of the
cell agree on, in products that have them; others answer `01`. `state`: `00`, the
device is in no cell with others; `01`, nothing can be decided now; `02`, it can.
`count` and `name` say when the cell was last told to go on without some of it, and
then come its members by the first eight bytes of their identity. `flags`: 1, there is
a link with it; 2, it votes; 4, it is this device; 8, it has two
votes, and of two devices is the one that goes on without the other. `statement` is
[signed](records.md#going-on-without-the-others) for the cell as it stands: `0f` if it
is not, any more.

*Goes on first* sets which of a cell of two goes on when they lose touch
([records](records.md#choosing-which-one)): `0d` if not both are there now. `00` says that
it was asked for; Standing says when it is so.

Fleet, Revoke, Roster, Go on alone and Goes on first are the owner's alone: the first user enrolled on
the device.

## Shared data

The data the devices of a cluster share ([cluster protocol](cluster.md#the-shared-store)).

Keys that start `cell/` are held only by the devices of this device's
cell; all others by every device of the fleet ([scopes](cluster.md#scopes)).
Keys that start `cell/dev/` ‖ a device's replica name[8] ‖ `/` belong to
that device: only it writes them, so Set and Delete of such a key on any
other device answer `01`.

Any user of the device may read and write it. A device that is not in a
cluster has a store of its own all the same.

| Operation | Request | Result |
|---|---|---|
| Get | `30` ‖ key | value |
| Set | `31` ‖ key length[1] ‖ key ‖ value | none |
| Delete | `32` ‖ key | none |
| List | `33` ‖ prefix | for each key starting with the prefix, in order: key length[1] ‖ key ‖ value length[2] ‖ value |

| Status | Meaning |
|---|---|
| `08` | the key has no value |
| `09` | the key is empty or longer than 64 bytes, the value longer than 512, or the store has no room |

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

| Operation | Request | Result |
|---|---|---|
| Write | `70` ‖ audience[1] ‖ branch ‖ change × n | none |
| Read | `71` ‖ writer[32] ‖ audience[1] ‖ branch ‖ item's name | as of ‖ value |
| Branches | `72` | for each branch of this device's: audience[1] ‖ name length[1] ‖ name ‖ version[8] ‖ items[4] |
| Items | `73` ‖ audience[1] ‖ branch ‖ after | for each item: name length[1] ‖ name ‖ value length[2] ‖ value |

```text
audience = 00 this device | 01 its cell | 02 the whole fleet
branch = name length[1] ‖ name
change = 01 ‖ name length[1] ‖ name ‖ value length[2] ‖ value    set an item
       | 00 ‖ name length[1] ‖ name                              remove it
as of  = newest[1] ‖ version[8] ‖ time[8]
```

A write changes one branch, all of it or nothing, and is answered once it
would outlast a power cut. A branch is made by the first write to it. Names
are 1 to 64 bytes, values at most 2,048, and there are at most eight
branches. If in doubt, write for the cell (`01`): on a device in no cell, that is
for nobody else until it is in one. The same name for another audience is
another branch.

`writer` is a device's identity: this one's, or any other's of the fleet,
whose items this device finds, checks and hands on. That takes a moment, so
the first answer is `0d`; ask again shortly. The browser takes the device's
word for having checked. `as of` says whether this is the newest the writer
is known to have said, the branch's version, and when the writer signed it
in Unix milliseconds (zero: it did not know the time); with the writer off,
show it as of then.

Items come in an order of their own, about three kilobytes at a time.
`after` is empty at first and then the last name received; an answer with
no items is the end.

Any user of the device may read all that it can, and write this device's.

| Status | Meaning |
|---|---|
| `07` | there are eight branches already |
| `08` | there is no such item, or (Items) branch. For Read, `as of` follows |
| `09` | a name or value is empty or too long, or there is no room |
| `0d` | still asking other devices: ask again (the same request) shortly |
| `11` | this device has nowhere to keep data of its own |
| `12` | nobody that has the item, or the key to it, answered with anything that checked out |
| `13` | it is for other devices than this one |

## Jobs

Jobs a cell hands out exactly once, such as print jobs for its printers
([cluster protocol](cluster.md#jobs)). Requests go to the cell's leader; any
user may make them, and the user who claims a job holds it.

| Operation | Request | Result |
|---|---|---|
| Post | `34` ‖ id length[1] ‖ id ‖ data | none |
| Claim | `35` ‖ id | lease until[8] (Unix ms) |
| Renew | `36` ‖ id | lease until[8] |
| Done | `37` ‖ id | none |
| Release | `38` ‖ id | none |

An id is at most 56 bytes. A job is read with Get or List as the key
`job/<id>`: `state[1] ‖ holder[32] ‖ lease until[8] ‖ data`, state `00`
open, `01` claimed, `02` done. Set and Delete refuse `job/` keys (`01`).

| Status | Meaning |
|---|---|
| `08` | no such job |
| `0b` | this device does not lead its cell: `0b ‖ 00`, or `0b ‖ 01 ‖ identity[32]` of the leader |
| `0c` | someone else holds the job, or it is done: `0c ‖` the job's value |
| `0d` | not confirmed yet: ask again (the same request) shortly |

A claim lasts thirty seconds unless renewed. Asking again is safe: a
request already confirmed answers `00` again.

## The machine

A product built on Home Secure is more than a switch: it brings a machine
(`hs_device::Machine`) and the web app that drives it. What they say to each
other is their own affair; the device carries it.

| Operation | Request | Result |
|---|---|---|
| Machine | `60` ‖ the machine's request, up to 16 kB | the machine's answer, whole: its first byte is a status as elsewhere |

A device that is no more than a switch answers `01`. Any user may ask; the
machine is told whether it is the owner. A machine can also write
[data of the device's own](#data-of-the-devices-own). While a machine says that it is busy
(printing, say) the device does not restart into new firmware. It can have
[large files on the device's SD card](card.md#a-machines-files).

A machine can also talk to those of the other devices of its cell
([cluster](cluster.md#what-machines-say-to-each-other)), and
[fetch files](files.md) from them.

### Working together

An app whose devices share their work says so in its HTML, with a name for the
kind of device:

```html
<meta name="home-secure-group" content="printer">
```

It can then ask the page for the screen on which the owner chooses which of their
devices work together, with `{ homeSecure: 1, id, share: true }` in place of a
`request`. The page shows it over the app, offers only devices of the same kind,
and answers once the person is done. The app learns nothing of what is in the
person's list; its device hears who is in its cell.

## Datagrams

| First byte | Direction | Meaning |
|---|---|---|
| `E` | device to client | the output changed; followed by output[1] |
| `S` | device to client | the shared data changed, here or on another device of the cluster |
| `M` | device to client | something the machine has to say, up to 1000 bytes |
| `P` | client to device | ping; the device answers with `p` and the same bytes |
| `p` | device to client | answer to a ping |
| `T` | device to client | the device's Tailscale state changed; ask for it with `40` |

Events are best effort, as datagrams are. A client that needs the current
state asks for it.

## Tailscale

A device built with Tailscale (feature `tailscale`) can join its owner's
tailnet, so that phones with Tailscale reach it from anywhere at its
tailnet address, the same way as at home. One without answers these with
`01`. See [tailscale-on-device.md](../tailscale-on-device.md).

| Operation | Request | Result |
|---|---|---|
| State | `40` | state[1], then what the state has |
| On | `41` ‖ port[2] ‖ control key[32] ‖ host length[1] ‖ host ‖ auth length[1] ‖ auth key | the state, as for `40`; owner only (`06` for anyone else) |
| Off | `42` | the state (off); owner only |

The states, with what follows each:

| State | | Followed by |
|---|---|---|
| `00` | off | |
| `01` | starting: reaching the control server | |
| `02` | waiting for sign-in | length[1] ‖ the sign-in address (UTF-8) |
| `03` | on the tailnet | IPv4 address[4] ‖ name length[1] ‖ MagicDNS name ‖ relay region[2] (zero for none yet) |
| `04` | in trouble: the control server refused (an auth key it did not accept, say) or cannot be reached | |

`41` gives the control server (Tailscale's is `controlplane.tailscale.com`,
port 80) and its public key, which the device keeps and uses to rejoin
after a restart, and optionally an auth key, which it uses once and does
not keep. Without an auth key the device asks to join and the state
becomes `02`: someone signs in at the address and approves it. `42` logs
the device out of the tailnet and forgets the server.

While on the tailnet the device lists its tailnet address and MagicDNS
name with its other addresses (`04`), at the same port.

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
| page | `{homeSecure: 1, name}` | the device's name, once the app has loaded |
| app | `{homeSecure: 1, id, keep}` | keep these bytes, by their SHA-256 |
| app | `{homeSecure: 1, id, kept}` | give back the bytes with this SHA-256, in hexadecimal: `response` has them, or `null` |
| app | `{homeSecure: 1, id, picture, width, height, name, how}` | put a PNG on paper of so many millimetres (`how`: `"print"`), or into a file (`"save"`) |

**Keeping files.** For what is large and seldom changes, so that an app has to get it
from its device only once. The page keeps six files of up to 32 MB, for all apps
together, and the browser may drop them at any time. They are named by what is in them
and checked again when they are given back, so no app can leave something for another
that is not what it asked for. An app can find out whether another has kept a file that
it knows the hash of. They are not encrypted: nothing private belongs there.

**Pictures**, for labels. The browser's print screen opens, or the file is saved, which
on a phone means that its other apps are offered it. Only just after somebody has
tapped something in the app, where the browser can tell. An older page asks the
device with an empty request for each of these, and the answer is `01`.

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
