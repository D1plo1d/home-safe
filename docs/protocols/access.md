# Who may do what

People have roles, and roles say what is allowed. The same goes for the agents that work
for them, for guests and codes, and for what devices do with each other. Every device
decides for itself, by papers that people have signed, so no server is needed and nobody who
passes something on can change it (the owner, 2026-12-28).

The formats are in [`proto/access.proto`](../../proto/access.proto), the decisions in
`crates/hs-access`, and what a device does with them in `crates/hs-device/src/access.rs`.
**This is new and has had no outside review.** It has never run on a chip. It takes about 45 kB of
flash (feature `access`), and the 4 MB builds go without it: a device with one of those has its owner
and nobody else.

## The papers

| | Says | Signed by |
|---|---|---|
| **Admins** | whose word counts, and how many of them it takes to change that | admins of the version before |
| **Access** | the people, the roles, what devices may do, the rules | one admin |
| **Pass** | somebody lets an agent, a guest or whoever has a code do a part of what they may | whoever gives it |

A paper is a `Signed`: its bytes, and one or more ML-DSA-44 signatures over them with the
context `home-safe/access/v1/` ‖ kind\[1\], each with the public key that made it. Papers name
keys by their SHA-256.

**Until an admin has said something, a device goes by its owner**, whoever set it up, as
before. From the first Access on it goes by the papers alone, and its owner is whoever they
say. Papers are for a fleet, so a device has to be in one ([cluster](cluster.md)); the app
sees to that.

### Admins

There is no root that everything hangs on for good. The fleet's own key is version 0. Each
version after that names all admins, is one more than the last, has the SHA-256 of the last
one's body in it, and is signed by as many admins *of the last one* as that says. The app
makes versions that need one signature; devices check any number.

- **Two made at once:** both can be good. That of the admin who has been one longer counts,
  everywhere, whichever a device got first; the keys are in that order. So one who was sent
  away cannot undo it with a version of their own, unless the other was newer than them.
- A device keeps the last four, for others that were away. One that was away for longer gets
  the rest from an admin's app, which has them all.
- Who is an admin is only said here. A person in Access is one if their key is.

### Access

All of it is one paper, 16 kB at most: some sixty people, a dozen roles, and rules. The one with
the highest serial counts, and of two with the same serial the one with the higher hash. If
whoever signed the last one is no admin any more, it stands until there is another, but that
one may have any serial: so nobody can leave one behind that cannot be replaced.

A device refuses an Access without an admin among its people, and a version of the admins that
would leave none, as nobody could change anything any more.

**A role** is a list of permissions by name, such as `printer.take-back`. A product names its own
(`Machine::permissions`), and the device has a few:

| | |
|---|---|
| `device.share` | give agents, guests and codes a part of one's own |
| `device.camera` | see what its camera sees |
| `device.switch` | use its switch, if it is no more than that |
| `device.data`, `device.programs` | what devices share, and programs, where a product does not see to it |

What a role does not name is refused, also what an update brings. **A role holds everywhere, or on
certain devices** (`Role.some`), as its admin says (the owner, 2027-01-02): so members may use one printer and
not the other, and where devices share work, each takes only that of people who may use it. A device that does not
know `some` allows less, and a place that is none is nowhere. A person has roles, each
everywhere or in certain places too (a group of devices, or one). There are no exceptions for
single people: somebody who needs something else gets another role. **Admins may everything**,
and what changes the device or says who may do what is for them alone; that is no permission,
as whoever had it could give themselves the rest.

### Passes

A pass names whose part it is, who holds it (the SHA-256 of the key that they open sessions
with), what is allowed, where, until when, and for a code what it does and how often.

**What a pass allows is worked out each time**, from the pass *and* from what whoever gave it may do
at that moment, here. So it is never more than they have, shrinks when they lose something, and
is over when they are gone or may not give passes any more. An agent's pass names a role
for agents; what that says then counts. An agent with a key of its own can give passes on, which are
a part of its own again, three deep at most. A pass is never an admin, whoever gave it.

**There are three sorts.** An agent has a role, on all devices or some. A guest has a list of
permissions, or one *thing* that a product knows by a name of its own, such as a print. A code
does one thing (`deed`) and may nothing else: `use_code`, with sixteen random bytes that are the
same if it is asked again because the answer got lost.

- **How often** is counted by one device, so a code that is counted is for one device, and any other is
  refused. The count is in its flash before it does anything. If the power goes in just that
  moment, it may have counted what it did not do.
- Whoever gave the code needs the permission that the action asks for (`Offer::needs`), at the moment it
  is used.
- **Whoever has the link has the pass.** There is nothing to sign in to, and it can be sent on. An admin can end
  anybody's pass, and whoever gave one can end theirs.

The link is `#pass.` ‖ secret ‖ `.` ‖ from whom, what it is called, its sort and where the devices are ‖ `.` ‖
their pairing codes, with a dot between them. A camera that looks at one of them is in it too, marked with a 1,
if the pass lets its holder see: what it sees comes from the camera itself, which holds a guest to the one
thing that they may watch ([look](look.md#who-may-look)).
The holder's identity follows from the secret (HKDF, `home-secure/pass/identity/v1`), so the vault of
whoever gives it keeps the secret to show the link again. It works where the device can be reached: on its
network, or over Tailscale. **There is no relay for guests** (left out by the owner, 2026-12-28).

A pass stays with whoever gave it, with its holder and with its places; anything else can be
changed by a newer one, and a last one ends it. Devices remember what is over, so no old
copy comes back. A device that does not know the time refuses a pass that has an end.

## On a device

Everything that is asked is looked at again as things are then, not as they were when the
session began. Somebody who is sent away is cut off, not only refused next time. Of the device's own
requests, those that only tell something are for all people, a few for guests as well
(what the device is, its app), and **everything that is not listed in `need()` is for admins**, so
that a new request is never open by mistake. What a machine lets others ask is its own to say
(`Machine::request_from`); one that says nothing answers admins only.

**A device passes a request on** for somebody by naming them (`Who`), not by saying what they may:
the other one looks that up itself, in its own papers.

**One that is cut off** cannot hear that somebody was sent away. If a device that has a group has heard
less than half of it for 30 days (`days_apart`), it lets in admins only, until it hears the others
again. Nothing else lapses: a device never drops out of its group for having been away, nobody has
to renew anything, and a device that is alone goes on for ever.

## One thing after another

A **rule** says that when something happens on one device, another does something: a print is done, a
speaker plays a sound. Only admins make them, as part of Access. A rule is all the
permission that is needed for it, and gives no other: there is no way for one device to ask another for
an action that no rule names.

A product says what can happen (`Machine::events`, `happened`) and what it can do
(`Machine::actions`, `act`), under names that begin with its own, so products need not know each
other. A device without a machine has its switch.

The device where it happened tells the one that the rule names (`Follow`: a random number, the rule,
the time), once a second for ten seconds, until it says `Followed`. It is found by its cell if there is no link
yet. The other one looks the rule up **in its own papers**, and does it only if the rule is about the device that
says so, as that one's card and session prove. It does the same number once, nothing that is
older than 15 seconds by both clocks, and at most as much an hour as the rule says (60 if it does not), which
also ends two rules that set each other off. A device that is off is not told later.

## What devices share

Every device reads and changes [what devices share](cluster.md#the-shared-store), as ever,
unless an admin has given it a role (`DeviceRole`). Then it may what that says: `data.read` and `data.write`, of
everything or what is under a key. What is its own (`cell/dev/`) it always writes.

- **What it may not change, the others do not take**, whoever hands it on. The change says which device made
  it; as such a device could write another's name there, it is believed only about its own changes and takes no part
  in passing on others'.
- **What it may not see, it is not sent.** Two devices compare only what both may see, so neither learns
  from a hash that there is more. What it has already it is told to forget, which one that was broken into need not
  do.
- What members write for their group ([proofs](proofs.md)) is encrypted: a device that may not read everything
  gets no keys, and the others go on to new ones, as if it had left.
- It is not about jobs, records or what machines of a product say to each other.

## Between devices

[`Access`](../../proto/cluster.proto) in a `PeerMessage`. A device that has papers tells those it is
linked with which ones, when that changes and every thirty seconds (`have`: some thirty bytes). One
that sees that another has something newer asks for it a kilobyte at a time, and tells its own
neighbours once it has it. That reaches a whole fleet, as a change to shared data does. Nobody is
believed: what comes is checked as if it came from a stranger.

Passes go only to the devices that they are for, at most 24 on each (four on small chips). That one is over is
taken on the word of any device of the fleet: a device that is broken into could so end passes,
but not make one, or bring one back.

## Somebody new

An admin's app makes 32 random bytes, and shows them in a QR code with the way to one device.
From them follow a key to open a session with that device, once and for a while (`invite`), and a
key that seals two letters which are left there: the new one's, with their name and the hashes of
their two keys; and the answer, with the devices there are. The device cannot read or change
either. Before anything is signed, the admin sees the name and says yes. What the new one has from then on is
their own vault and identity, not a copy of anybody's.

## What it does not do

- **A device that is broken into** does as it likes itself, whatever papers say, and can tell others that
  somebody asks who does not. That gets it no further than its group and what that person may.
- **An admin who is sent away** can still tell something to a device that has not heard of it yet.
  It is put right when that one hears the rest.
- **Whose word counts for devices** (cards, rosters, revocations) is still the fleet's key alone, which only
  whoever began the fleet has. Another admin can look after people, roles and rules, but cannot put devices
  together. Asking for more than one signature is checked by devices, and not offered by the app.
- **A device may say that something happened that did not**, if it is broken into: whatever a rule makes of
  that can be set off, as often as the rule allows.
- What somebody has seen, they have seen.
