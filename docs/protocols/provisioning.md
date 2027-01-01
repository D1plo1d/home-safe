# Provisioning protocol, version 1

How a factory-fresh device, with no network, receives Wi-Fi credentials and
its first owner from a browser. Implemented in `crates/hs-provision` (messages
and cryptography, and what the ways of carrying them need agreed),
`crates/hs-modem` (sound) and `crates/hs-softap` (the device's own Wi-Fi).
Run it end to end by sound with:

```sh
cargo run -p hs-sim --example provision
```

## Parties and channels

| Channel | Direction | Capacity | Who else can observe |
|---|---|---|---|
| QR code | device to browser | about 160 bytes, static | anyone who sees the device |
| Radio, through a device near it | both | a request in 2 ms, once the new device listens there | anyone in radio range |
| Bluetooth | both | a request in under a second | anyone in radio range |
| The device's own Wi-Fi | both | not a limit | anyone in radio range |
| Sound | browser to device | about 40 bytes/s | anyone in the room |
| Sound | device to browser (the app does not listen) | about 40 bytes/s | anyone in the room |

Another device's radio, Bluetooth, sound and the device's own Wi-Fi are four
ways to carry the same two frames, a sealed request and a sealed reply. None is
trusted: which one is used changes who might notice, and nothing about who can
read, forge or replay what.

## Which way is used

The [pairing code](#pairing-code) says which ways the device has. The app
takes the first of these that the device and the browser both have, without
asking:

1. **Through a device near it**, if the person has one that is set up and the new one's
   code says that it can. None says so today: [the radio links are off](nearby.md). Nothing to
   choose, hear or join, the phone need not be near, and the device says what
   went wrong and where it is.
2. **Bluetooth**, whenever the browser has Web Bluetooth (Chrome on Android
   and on computers; no browser on an iPhone). Nothing to join or to hear,
   and the device says what went wrong and where it is.
3. **Sound.** Every browser has it.
4. **The device's own Wi-Fi**, only when it is the only way both have. The
   person has to leave the page to join the network, and their phone is off
   the internet meanwhile.

Another way is offered (a button, "Use sound instead") only after the first
has let the person down. When there is none in common, the app says so and
which browsers have one, before asking for anything. If no device of the
person's gets through to the new one, the app goes to the next way by itself and
says so.

## Flow

By sound:

```text
browser                                              device
   |                                                    | (button press: enter
   |                                                    |  provisioning mode)
   | <---------------- QR: pairing code --------------- |
   |                                                    |
   | seal(request) ========= sound, ~10 s ===========>  | light: white, on the beat
   |                                                    | open(request)
   |                                                    | join Wi-Fi (light: amber)
   |                                                    | light: green, or what went wrong
   |          sound, ~3.5 s ============ seal(status)  | (only if it has a speaker;
   |                                                    |  the browser no longer listens)
   |                                                    |
   | ---- connect over the network, ML-KEM session ---> |
```

Most devices have no speaker. Such a device answers a request with its
status light and nothing else, and the browser learns that it worked by
finding the device on the network and completing the session handshake
with it. A device that does have a speaker also sends the reply below,
but the app no longer listens for it (since 2026-12-16): asking for the
microphone cost a permission prompt for every person setting a device up,
and the light, the address book, the lookup server and the light read by
the camera do the reply's two jobs (saying what went wrong, and where the
device is). The reply remains on the device side, and an app could listen
again without changing it. Nothing about security rests on the reply: a device is this user's when
the pinned WebTransport connection and the ML-KEM handshake have gone
through, and not before.

## Pairing code

161 or 162 bytes, base64url without padding (215 or 216 characters), carried in the fragment
of the bootstrap app's URL so that scanning it with a phone camera opens the
app and the code is never sent to the web server:

```text
https://<bootstrap app>/#<215 or 216 characters>
```

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | version: 1, or 2 if the last field is there |
| 1 | 32 | device provisioning key (X25519 public key) |
| 33 | 32 | pairing secret |
| 65 | 32 | identity fingerprint: SHA-256("home-safe/identity/v1" ‖ ML-KEM-768 public key) |
| 97 | 64 | transport key: the X and Y coordinates of a P-256 point, for [certificates](certificates.md) |

| 161 | 1 | version 2 only: the ways the device can be set up, added together: 1 sound, 2 its own Wi-Fi, 4 Bluetooth, 8 through a device near it, 16 on a cable |

A device set up by sound alone has a version 1 code, the same as before there
were other ways; a version 2 code that says so is refused, so that a code has
one way of being written. Bits without a meaning are ignored. The ways are
advice and are not authenticated: changing them can only make the app try a
way that does not work.

A device that has an owner can show its code with zeros for the provisioning key and the pairing secret. That
says which device it is, for [coming back](recovery.md#a-code-with-no-secret-in-it), and sets nothing up: an X25519 key of zeros
is refused.

The keys are derived on the device from its root secret:

```text
prk             = HKDF-Extract(salt = "home-safe/device-root/v1", ikm = root)
identity seed   = HKDF-Expand(prk, "identity seed", 64)
provisioning sk = HKDF-Expand(prk, "provisioning dh", 32)
pairing secret  = HKDF-Expand(prk, "pairing secret", 32)
```

## Key schedule

```text
eph              fresh X25519 key pair, generated by the browser per request
context          = SHA-256("home-safe/provision/v1" ‖ device key ‖ identity fingerprint ‖ eph public)
prk              = HKDF-Extract(salt = context, ikm = X25519(eph, device key) ‖ pairing secret)
k_request        = HKDF-Expand(prk, "request", 32)
k_reply(salt)    = HKDF-Expand(prk, "reply" ‖ salt, 32)
```

HKDF is HKDF-SHA-256. The AEAD is ChaCha20-Poly1305 with an all-zero nonce:
every key encrypts exactly one message. X25519 outputs of low-order points are
rejected by both sides.

## Through a device near it

**Off in every build**, with [the radio links](nearby.md) it needs.

A device that is set up can call a request out by radio ([ESP-NOW](nearby.md)) for
a new one that has no network yet, and hand its reply back. Implemented in
`crates/hs-device/src/introduce.rs`, `firmware/src/near.rs` and
`web/bootstrap/www/nearby.js`.

```text
app              device that is set up           the others of its cell       new device
 | introduce ------->|                                                            |
 |                   | -- "call this out too" ------->|                           |
 |                   | == request, every 50 ms ==============================>    |
 |                   |                                | == every 100 ms ======>   |
 |                   | <============================================== heard ==   |
 | <-- heard --------|                                                            | joins
 |                   | <============================================ answer ==    |
 | <-- answer -------| == got it ============================================>    |
```

The app connects to a few of the person's devices at once, one of each cell and at
most three, and asks each again and again (`introduce`, [app protocol](app.md#a-new-device-near-this-one)).
The new device may be near any device of those cells. A device calls out for as long
as it is asked: it stops three seconds after the last time.

Every packet goes to everyone in reach:

```text
01 ‖ 01 ‖ id[4] ‖ hint[4] ‖ request     to the new device
01 ‖ 02 ‖ id[4]                         "I have it"
01 ‖ 03 ‖ id[4] ‖ reply                 until somebody has it, for at most 8 s
01 ‖ 04 ‖ id[4]                         "I have the reply"

id   = SHA-256("home-safe/introduce/v1" ‖ request)[0..4]
hint = SHA-256("home-safe/introduce-to/v1" ‖ identity fingerprint ‖ id)[0..4]
```

`request` and `reply` are the sealed frames below. Devices in between can neither
read nor change them; one that lies about them can only make this way fail. By the
hint a new device knows that a request is for it without trying to open each. Requests
for others leave no trace on its light.

**The channel.** The devices that are set up are on the owner's network and cannot
leave its channel, and the new one does not know which that is. So it goes round: it
leaves the channel of its own Wi-Fi four times a second to listen on another for 120
ms, the usual ones (1, 6, 11) first. All of 2.4 GHz takes about 3 seconds, and with
the 5 GHz channels of a C5 about 5. It does not while a phone is connected to it.
After a failure it answers on the channel the request came on.

If the new device cannot use the network's band (a 2.4 GHz chip, and the owner's
devices on 5 GHz), it hears nothing, and the app takes the next way after 12 seconds.

**Tested** over simulated radios (`crates/hs-device/tests/introducing.rs`: 40% of
packets lost, a cell of which only one is near, a wrong password), and in Chrome
against simulators (`nearby.mjs`). Never on a chip.

## Over Bluetooth

A device waiting to be set up advertises the service
`7d5c0001-6b1e-4f0a-9a53-486f6d655365`, and answers a scan with its name,
`Home Secure` and the first four hexadecimal digits of its identity
fingerprint (`Home Secure 3F2A`). The app asks the browser for a device of
exactly that name, so the browser's list holds one entry. No pairing or
bonding: the frames are sealed already.

| Characteristic | Use |
|---|---|
| `7d5c0002-…` | the request, by writes with a response |
| `7d5c0003-…` | the reply, by notifications |

A page is not told how much a write can carry, so frames are cut to what any
connection can: chunks of at most 20 bytes.

```text
chunk = header[1] ‖ part[1..19]      header = number from 0, plus 80 on the last
```

Number 0 starts a frame, whatever came before; a chunk out of order is
refused. The device refuses the write that completes a request which is not
for it, and every write while it is not waiting to be set up. An ordinary
request is eight writes and a reply three notifications.

The app waits 45 seconds for the reply, which is longer than the device takes
to try a network, then disconnects.

## Over the device's own Wi-Fi

A device waiting to be set up is an access point with that same name and **no
password**. What crosses it is sealed, so a password would protect nothing
and would have to be typed. The device is at **10.72.83.1**, an address home
routers do not use, and gives phones the ones after it (DHCP). The network
leads nowhere: every name asked of it does not exist, so that a phone quickly
says "no internet" and asks whether to stay, instead of quietly using mobile
data.

The app opens a WebTransport session to `https://10.72.83.1:<port>/`, with the
device's certificate pinned by hash as always, and on it one stream:

```text
browser: 03 ‖ request, then closes its side
device:  reply, then closes its side; or resets the stream if the request
         is not for it or it is not waiting to be set up
```

**The port says which week it is.** A browser accepts the certificate only
while it is in date ([certificates](certificates.md)), and a device that has
never been on a network does not know the date. It cannot be asked for one
before the certificate is accepted, and a connection to a numbered address
says nothing before that except where it was made to. So the port is **20000
plus the certificate period** (22972 in the week of 21 December 2026), good
until the year 2161, and the device answers at all of them, each with that
week's certificate. This is not a way to set the device's clock, which only a
sealed request does. Someone else choosing the port gets a certificate for a
key only the device holds; the device makes at most eight before a restart,
because each is kept in memory, and none for weeks its clock knows are past.

**Afterwards.** The device keeps its network while it joins the owner's, then
for five seconds more so that the reply arrives, and then switches it off. The
phone goes back to the network it was on by itself. The app waits until it can
reach its own server again (a question that costs nothing if it fails, unlike
a connection to a device), then connects at the address in the reply.

Joining a network on another channel moves the device's own network there too,
and some phones lose it. The app then has no reply: it looks for the device on
the owner's network, and if it is not there asks what its light is doing, as
it does after sound.

## By cable

A device on a network cable is on its owner's network before anybody has set it up. Until
then it answers (mDNS) to the name that it would call its Wi-Fi network, as names are written:
**`home-secure-3f2a.local`**, at the port that every device uses. The app connects there, with
the certificate pinned by hash as always, and the same stream goes over it as [over the
device's own Wi-Fi](#over-the-devices-own-wi-fi). In place of a Wi-Fi network the request says
`cable`, and there is no password.

The device takes the date from the network, as always, for a certificate of this week. Without
a way to the internet it does not know it, and cannot be set up this way.

A device that has Wi-Fi as well lists both. Whether its cable is in shows when the app looks for
it on the network, for two and a half seconds at most, before it asks for anything. If it is
not there, the next way is taken. One that was set up like this knows no Wi-Fi network, and is
gone from the network when the cable is.

A phone that does not find such names (Android before 12) cannot either. The device's light
could tell it where to look, as it does [later](#the-light-tells-a-camera-the-address-device-to-browser); that is not there yet.

**Tested:** the device's end of the network with a Linux DHCP client and a
real Chrome over a virtual Ethernet, with a device that did not know the date;
and the whole flow in Chrome against the simulator (`nearby.mjs`), where
Bluetooth is a stand-in for the browser's. Never on a chip, and never with a
real phone.

## Request (browser to device)

```text
frame     = eph public[32] ‖ ciphertext ‖ tag[16]        aad = context
plaintext = version[1] = 1
          ‖ unix time[8, little endian]
          ‖ owner fingerprint[32]
          ‖ len[1] ‖ SSID            1..32 bytes
          ‖ len[1] ‖ Wi-Fi secret    0, 8..63, or 64 hex digits
          ‖ len[1] ‖ hostname        1..63 of a-z 0-9 -, no leading/trailing -
          ‖ len[1] ‖ lookup          optional: token[16] ‖ server, see lookup.md
          ‖ zero padding to a multiple of 32 bytes
```

Padding hides the exact passphrase length; only a 32-byte bucket is visible.
Decoding is strict: unknown versions, trailing bytes, non-zero or excess
padding and invalid fields are all rejected. Frames are 112 to 336 bytes; a
typical one is 176 (208 with a lookup). The lookup is never empty, so a
zero where it would start is padding: a request without one.

The timestamp gives the device a clock before it has a network. The owner
fingerprint names the identity that will be allowed to open the first
end-to-end session.

## Reply (device to browser)

```text
frame     = salt[16] ‖ ciphertext[9] ‖ tag[16]           aad = context
plaintext = version[1] = 1 ‖ sequence[1] ‖ status[1] ‖ detail[6]
```

| Status | Meaning | Detail |
|---|---|---|
| 0 | joined | IPv4 address[4] ‖ WebTransport UDP port[2, little endian] |
| 1 | network not found | zero |
| 2 | authentication failed | zero |
| 3 | no address | zero |
| 4 | already owned by someone else | zero |

Every reply is 41 bytes whatever the outcome. The salt is fresh and random
per reply. The browser accepts a reply only if its sequence number is higher
than any it has accepted in this session.

The address is a hint for browsers that cannot resolve `.local` names. The
mDNS name is the stable identifier.

The reply goes back the way the request came. By sound, a device with no
speaker sends none.

## The light (device to person)

Every state has its own colour and its own rhythm, so that either alone is
enough: the colour for a quick look and for describing a problem to someone
else, the rhythm for a light of one colour and for people who cannot tell
the colours apart. The colours are the seven that a red, a green and a blue
light make by being on or off; nothing is dimmed.

| The device is | Colour | Rhythm |
|---|---|---|
| waiting to be set up | blue | an 80 ms blip every 2 s |
| hearing a request arrive | white | a flash on every beat of its music (every 480 ms, from the first hit of the count-in) |
| joining the network | amber | on and off five times a second |
| online, and telling a camera where it is | green | a long flash, then a flurry, over and over |
| online | green | steady |
| refused by the network (wrong password) | red | three short flashes, then a pause, every 2 s |
| unable to find the network, or given no address | magenta | two half-second flashes, then a pause, every 2.4 s |
| unable to read a request it heard the start of | cyan | one 1 s flash every 3 s |
| given a request that was not for it | cyan | a long flash and two short every 3 s |

The two about the network are shown until the next attempt. The two about
what was heard are shown for half a minute. While a request arrives the
device is locked to its hi-hat, which is how the light keeps time with
music it is not playing; from the moment the request is understood the
light says what the device is doing about it, though the music has its
ending still to play.

The patterns are defined in `crates/hs-device/src/light.rs`, and a test
there checks that no two rhythms are alike with the colour taken away.

## The light tells a camera the address (device to browser)

A phone that cannot look the device's name up cannot learn its address
over the network, and most devices have no speaker to say it. So the light
says it, and the phone's camera reads it. This needs no network, no
internet and nobody else's service: it is the way that always works.

**When.** From the moment the device joins a network (every time: first
setup, power on, a new address from the router) until a browser has been
let in, or for five minutes, whichever comes first. So switching a device
off and on makes it tell again. Then the light is steady green.

**How.** The light is only switched on and off, so a light of one colour
can do it; it is green, because the device is online. Time is cut into
units of 100 ms:

```text
mark[on for 6 units, off for 2] ‖ bits, two units each ‖ (and round again)
a one is on, then off; a zero is off, then on
```

Nothing but the mark stays on for more than two units, so it cannot be
mistaken; and every bit holds a change, so a camera needs no idea of how
bright "on" is, only which half of a bit was the brighter.

**The bits**, the first sent first, numbers high bit first:

| Address | Bits | In all, with the check | A turn takes |
|---|---|---|---|
| 192.168.c.d | `0`, c, d | 25 | 5.8 s |
| 10.b.c.d | `10`, b, c, d | 34 | 7.6 s |
| 172.16.c.d to 172.31.c.d | `110`, the low four bits of the second byte, c, d | 31 | 7.0 s |
| any other | `1110`, all four bytes | 44 | 9.6 s |
| any, on a port other than 443 | `1111`, all four bytes, the port | 60 | 12.8 s |

then eight check bits: a CRC-8 (polynomial `07`, starting from `ff`, no
reflection) of the four bytes of the address and the two of the port, high
byte first. An address has one way of being written: a reader refuses the
longer forms for an address or port that has a shorter one.

**Reading it** (`web/bootstrap/www/blink.js`, fetched only when needed).
The camera's picture is cut into overlapping squares, and each is watched
two ways: its brightest point, and how much of it is bright. In each, the
reader looks for a mark and then for bits. Because the pattern repeats, a
bit that has not come round again since the mark is taken from one turn
earlier, so one turn in front of the camera is enough wherever in the
pattern the camera came in. A pattern is believed only if every lit unit
was brighter than every dark one by a clear step (a window's edge in a
shaking hand varies; it does not switch) and the check bits agree.

Then the browser makes one connection attempt at that address. As always,
only the device whose QR code was scanned can complete it, so a pattern
misread, or shown by something that is not the device, costs a failed
attempt and nothing else. The address is not a secret from anyone who can
see the light: it is an address on the home network.

**What has and has not been tested.** The device's encoder, the reader
and a third encoder written from the table agree on a set of addresses
(`web/bootstrap/tests/blink-vectors.json`). The reader is run against a
model of a phone camera (`blink_reader.mjs`: frame rates from 15 to 60 a
second, long exposures, late and lost frames, a shaking hand, a window in
the picture, a camera adjusting its own brightness, small and large
lights), and reads every case in about one turn; it reads nothing from
lights that are doing something else. In Chrome, a film of the simulated
device's light is played as the camera and the page connects at the
address it reads (`blink.mjs`). No real light has been read by a real
phone. The model's one known limit is a light fainter than what is behind
it, which is not read.

## Finding the device afterwards

The browser looks for `https://<name>.local/` (port 443) with the device's
certificate pinned by hash. Two things shape how:

- **Attempts are few.** Chrome counts every WebTransport connection that
  fails against the page for minutes afterwards and delays the next one,
  doubling with each (about five seconds after ten failures, a minute after
  fourteen). So the app does not poll. It makes one attempt when the hi-hat
  ends and one more four seconds later, then asks the person what the
  device's light is doing; "still flickering yellow" is the cue for another
  two, and "green" for one more by name (the device is known to be there
  now) and then for reading the address from the light. A browser that has
  learned it cannot look names up ([the address book](app.md#addresses))
  makes none of these attempts: it waits the same eight seconds for the
  device to join, asks about the light, and goes from green straight to
  the camera. For the same reason it tries a device's addresses one at
  a time, the one that worked last first.
- **`.local` is not universal.** It resolves on Apple systems and Windows,
  on Linux with Avahi, and on Android only since a 2021 system update and
  never over a VPN. A device with a speaker gives its address in the reply;
  one without has its name, and its light: when the name does not work
  the app offers to read the address through the camera
  ([above](#the-light-tells-a-camera-the-address-device-to-browser)). From
  then on the device tells the browser where it is each time it connects,
  and the browser keeps that ([the address book](app.md#addresses)); and
  the light is there again whenever the book is out of date.

## Sound

The sound is a short piece of music, and the data is its hi-hat. Integer
arithmetic on 16-bit samples in the receiver throughout, so no FPU is
needed.

**Hits.** The hi-hat plays sixteenth notes at 125 beats a minute: a hit
every 120 ms. A hit is a burst of twelve tones struck together and dying
away, and the receiver measures the first 64 ms of it. Every tone is a whole
number of cycles in 64 ms, so tones sounding together can be told apart
exactly.

**Tones.** There are forty-eight, 46.875 Hz apart, from 4750 Hz to 6953 Hz:
tone t is at (304 + 3t) cycles in 64 ms. The ear hears that band as texture,
not as pitch. It is cut into twelve slices of four neighbouring tones:
slice s holds tones 4s to 4s + 3.

**A hit carries three bytes.** It sounds one tone from every slice, and
which of the four is two bits. Byte b of a hit (0 to 2) sets slices 4b to
4b + 3, its two lowest bits first. The receiver measures all four tones of
a slice and takes the loudest. Every hit has one tone in every slice, so
all hits have the same shape and there is no tune in them to hear.

```text
count-in[4 hits] ‖ header and body, three bytes a hit ‖ (ending)
count-in  = hit h (0 to 3) sounds, in slice s, tone (h * (1 + 2 * (s mod 2)) + s) mod 4
            of that slice: every slice sounds each of its tones once
header    = Reed-Solomon(8,2) over payload length (u16, little endian)
body      = payload ‖ CRC-16/CCITT-FALSE, in blocks of at most 128 bytes,
            each followed by Reed-Solomon parity (about 25%, at least 8 bytes)
            then zero bytes to a whole number of hits
```

The receiver finds the count-in by watching the even slices: each of the
four hits must put more power on its own tones there than on the other
three tones of those slices, and at least a fifth of all the power in the
band. Hits that carry data, and sounds that ring on every tone, fail the
first test; noise fails the second.

**The ending.** A browser's request does not stop when its data does. The
hi-hat plays on to the end of the bar (sixteen hits to a bar, counted from
the first hit after the count-in), then for two more beats, then closes on
one hit of all forty-eight tones left to ring for 1.8 s. None of that
carries anything, but it is in the band a reply uses, so the device waits
for it to be over (and a tenth of a second more) before it answers. It
knows how long that is from the length of the frame. Joining the network
usually takes longer anyway. A device's reply has no ending: its data, and
then the open hit.

**The song.** Nothing below 4.4 kHz carries anything, and the receiver
filters it out (a fourth-order high-pass at 4.5 kHz). The browser plays a
song there, in time with the hi-hat: a tune, a broken chord and a bass on
plucked strings, in A minor, five bars that repeat for as long as there is
data, then an ending that lands on an open chord as the hi-hat's last hit
rings (`crates/hs-song`). The song, how loud each part is, and how hard
each hit of the hi-hat is played are the sender's business and not part of
the protocol; a device answers with the hi-hat alone.

A request of ordinary size is 14.9 s of music, of which the data is the
first 9.8 s and the hi-hat the first 12.8 s. A reply is 3.0 s and the ring
of its last hit.

Measured against the simulated channel (`cargo run --release -p hs-sim
--example sweep`), with white noise across the receiver's whole band at a
level given against full scale, and each sound played as it really is: the
piece peaking at 0.8 of full scale with the hi-hat at its place in the mix,
176 bytes, phone at 48 kHz to device at 16 kHz; and a device's answer, the
hi-hat alone at 0.8, 41 bytes, the other way.

| | The piece, reliable with noise up to | An answer |
|---|---|---|
| no echo | -27 dB or better (not found: 100% at every level tried) | -18 dB (10% at -15 dB) |
| three echoes within 30 ms | -33 dB (60% of frames at -30 dB) | -21 dB (93% at -18 dB) |
| sample clock error | ±1000 ppm at -42 dB | |

This is a good deal less than the sound it replaced could take. That one
(a tune in the Dorian mode whose accompaniment was the data, 560 Hz to
5 kHz, 10.2 s and 3.4 s) was reliable with white noise up to -11 dB without
echo and -15 dB with: about 18 dB more than the piece. Two things account
for it. The hi-hat is percussion, mostly the gaps between hits, and each
hit dies away; and in the piece it is mixed well under the strings, because
it is the part that has to be put up with. White noise overstates the loss,
since a real room has far less noise at 5 to 7 kHz than lower down, but
how much less is not something a simulation can say. If real rooms turn
out to need more, the first thing to turn up is the hi-hat's level in the
mix (`HI_HAT` in `crates/hs-song`), which is worth 1 dB per dB. The owner
chose the music.

These numbers are from simulation. Nothing here has been through a real
speaker and microphone yet, and this sound asks more of them than the last
one did: all of the data is above 4.7 kHz.

## Security properties

These hold for every way of carrying the frames.

Assuming the pairing code has been seen only by the user:

- **Confidentiality** of the Wi-Fi credentials and owner fingerprint against
  anyone recording the sound, including an attacker who later has a quantum
  computer: the key depends on the 256-bit pairing secret.
- **Authenticity of the request:** only someone holding the pairing code can
  produce a request the device accepts.
- **Authenticity of the reply:** only the device can produce it; it is bound
  to this request by `context`; old replies cannot be replayed into a new
  attempt, and replies within an attempt cannot be reordered.
- **No key or nonce reuse,** even if an attacker replays a recorded request
  to the device, because each reply key depends on a fresh salt.

If the attacker has also seen the pairing code:

- They can provision the device themselves when it is in provisioning mode
  and they are within earshot or radio range. This is by design the same power as physical
  access.
- They can decrypt a recorded request only by also breaking X25519. That is
  the one place a quantum computer helps, and it needs both the recording
  and the code.

## Known limits

- **Replayed requests.** A recorded request replayed while the device is in
  provisioning mode re-applies the same credentials and owner. It gives the
  attacker nothing new, but the device should leave provisioning mode after
  the first accepted request. That is firmware policy and not yet written.
- **Static pairing secret.** A previous owner still knows it. Rotating it on
  factory reset needs a way to show the new code. A device with a screen has one
  since `Machine::setup`; that it makes a new secret then is not built.
- **No forward secrecy against device compromise.** Someone who later
  extracts the device root can decrypt old recorded requests. Changing the
  Wi-Fi password after decommissioning a device covers the exposure.
- **Elliptic curves.** The request's secrecy against someone who has seen
  the pairing code rests on X25519. If that falls, the pairing secret is the
  only protection, and the code must be treated as a secret outright.
- **Being in the way.** Anyone in radio range can join the device's own
  network or connect to it over Bluetooth, and so keep others from doing it
  for as long as they stay. They learn its name and that it is waiting to be
  set up, and can send it nothing it will accept.
- **Presence.** The modem tells a room that provisioning is happening and
  how long the request is, to within 32 bytes.
