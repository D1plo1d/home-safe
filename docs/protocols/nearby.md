# Without the network

What devices do when the owner's Wi-Fi is gone, or one of them is out of its
reach: they send to one another by radio, with nothing between. And how a phone still
reaches one: [over a Wi-Fi network of the device's own](#a-wi-fi-network-of-its-own).
The radio links are implemented in
`crates/hs-device/src/near.rs` and `cluster.rs`, and for the chips in
`firmware/src/near.rs`; tested over simulated radios in
`crates/hs-device/tests/nearby.rs`. **Never tried on a chip.**

> **The radio links are off in every build** (the owner, 2026-12-25: on all chips or on
> none). They take 38 kB of flash and a cell to belong to, and the classic ESP32 has no
> RAM to be in one. They are the option `esp-now` of the firmware. The
> [Wi-Fi network of its own](#a-wi-fi-network-of-its-own) needs neither and is there on
> every chip.

## One more kind of address

A device's radio has an address, its MAC, and to the device core that is one
more place a device can be, next to an IPv4 address and port. On Espressif's
chips a packet for one goes out as an ESP-NOW frame (version 2, at most 1470
bytes; everything devices send one another is shorter).

What is in the packets is what the [cluster protocol](cluster.md) sends over
the network, byte for byte: the same QUIC handshake with the session handshake
in it, the same sealed packets. ESP-NOW's own encryption is not used. So being
near proves nothing, and whoever records the radio has what they would have
from recording the Wi-Fi: packets sealed with post-quantum keys.

Elections, jobs, the shared store, records and what the machines tell each
other go on over it. **Files and firmware do not**: they would fill the channel
that everything else needs, and can wait for the network. No browser can use
it: web pages have no way to send such frames.

A device that is not in reach of the other's radio is not reached; nothing is
passed along by a third.

## When it is used

Devices use the network while it works, and the radio is silent.

- A device that loses its network says hello by radio at once, to each device of
  its cell it holds keys with, and one still on the network answers the same
  way. There is no handshake: keys belong to the two devices, not to an address.
- One that has no word from a member of its cell for 65 seconds calls it by
  radio: after 2 seconds, then 4, and so on up to once a minute. A device that is
  switched off costs that one frame a minute.
- While two devices are in touch by radio only, they say hello every 5 seconds,
  and are taken to be out of touch after 16. Once a minute they try the network.
- A hello that comes over the network ends it: they go back.

A device that restarts has no keys. It nudges by radio, to everyone in reach; the
nudge names one device in a way only their cell can read. The one with the lower
identity then dials, as ever, if it has heard the other in the last moments. A
handshake by radio gets 4 seconds. The date is not needed: these handshakes pin a
key and have no certificate in them. A device takes a connection by radio
only when it expects one from a member of its cell, so a stranger in reach
cannot take the one place a browser needs.

## Which channel

Radios hear one another only on the same channel. A device on a network is on
its access point's and cannot leave. One that is off it looks for the others:

- **Alone**, it spends half of its time where its network was, 0.4 seconds at a
  time, and the other half on channels picked at random. It calls when it comes
  to one.
- **Once it has met others**, all go by one of them: one that is on the network,
  or else the one with the lowest identity. A hello says who that is, the channel,
  and whether it is on the network.
- While someone is missing, those that others do not go by leave for one such stay
  at a time and look on the other channels: every 4 seconds at first, then every
  15.

| Field of a hello | |
|---|---|
| `on_network` | the sender is on a network, or makes one, so its channel is fixed |
| `channel` | the channel it is on |
| `anchor` | the first bytes of the identity of the device it goes by |
| `anchor_on_network` | whether that one is on a network |

Looking for the network takes the radio through every channel for seconds. So a
device in touch with others by radio only listens for it on the channel it is on,
every 15 seconds, and searches everywhere each fourth time.

How long until all are in touch, in simulation, with one frame in twenty lost
(40 runs, median and longest):

| | 2 devices | 3 devices | 8 devices |
|---|---|---|---|
| The router goes, the devices stay on | | 10 ms, 2.2 s | 10 ms, 33 s |
| Everything restarts, with no router | 1.8 s, 6 s | 15 s, 19 s | 85 s, 134 s |

The second is slow because every pair needs a handshake, some 25 kB on a channel
that carries 1 Mbit/s, and a device does one at a time.

## A Wi-Fi network of its own

Implemented in `crates/hs-device/src/hosting.rs`, `crates/hs-softap` and the firmware's
main loop; in the app, `ownWifi` and `joinBackup` in `boot.js`.

The owner can have a device make a Wi-Fi network whenever theirs is gone: **off
unless switched on**, for each device (Settings, "Backup Wi-Fi"; `set_own_wifi`, [app
protocol](app.md#without-the-network)). It then starts once the device has had no
network for a minute, which leaves a router time to restart, and also after a power
cut that took the router too.

| | |
|---|---|
| Name | `Home Secure 3F2A backup`, with the start of the device's identity fingerprint |
| Password | four groups of four letters and digits (WPA2) |
| The device | 10.72.83.1, at the ports it is [set up at](provisioning.md#over-the-devices-own-wi-fi), for the same reason: it may not know the date |
| Channel | the one the owner's network was on, or 6 if that is one where it would have to watch for radar first |

It is the network a device is set up over, with a password: it leads nowhere, gives
phones their addresses, and answers no name. What comes over it is a session like any
other, with the same certificate and the same post-quantum handshake. The password
only keeps strangers off the network; it lets nobody in to the device.

```text
password = HKDF(salt = "home-safe/backup-wifi/v1", ikm = backup key, info = owner's fingerprint)
           16 bytes, five bits of each as one of 0123456789abcdefghjkmnpqrstvwxyz
backup key = HKDF-Expand(prk of the device's root, "backup wifi", 32)
```

It stays the same for as long as the device has the same owner, so that a phone that
has joined once joins again by itself. Whoever is let in can ask for it, and still
knows it when they are not any more.

**The app** asks for the name and password each time it connects and keeps them in
the vault: when they are needed it is too late to ask. The page itself opens from the
browser's copy. When a device cannot be reached the page shows how to join its
network. A phone that has done so once tries 10.72.83.1 by itself from then on, after
the device's likeliest address.

**Meanwhile** the device goes on looking for the owner's network, once a minute, or every
five while a phone is connected, which hears nothing from it for some seconds then. When
the network is back the device joins it and ends its own, at once if nobody is
connected, and otherwise when they have gone or after five minutes.

One device serves the phones that join it, and hands nothing on to the others: to
reach another device, join that one's. Without the radio links the devices of a cell
hear nothing of one another until the network is back; what they share is put
together then. (With them, a device that makes a network cannot leave its channel, says
so in its hellos (`on_network`), and the others come to it; it then looks for the owner's
network mostly on that channel, and only there while a phone is connected.)

Tested in Chrome against a simulator, with the page's own server out of reach
(`nearby.mjs`), and beside the radio links in `nearby.rs`. Never on a chip, and never
with a real phone. Some phones use mobile data when a Wi-Fi network has no internet,
and then do not find the device, unless they are told to stay connected.

## A new device

Devices that are set up can also reach one that is not, to set it up. It is in no
cell yet, so that goes [differently](provisioning.md#through-a-device-near-it): its
packets begin with `01`, where those of the cell begin with `00` or are QUIC's.

## Switching it off

It is on. The owner can switch it off for a device, over the network
([app protocol](app.md#without-the-network)): `set_nearby`. The device then
neither calls nor answers, nor does it help to set up others.
