# A device as somebody else's network cable

Some machines have a control port on the network that asks nobody who they are: whoever is on
the same Wi-Fi can start them, stop them and heat them. If such a machine has a USB socket that
takes a network adapter, a Home Secure device can be that adapter, and the only thing on the
other end of it. The machine's own Wi-Fi is switched off. From then on nobody reaches it but
through the device, which is as hard to get into as any other.

```
 phone ── encrypted, as always ── device ── USB: a network of two ── machine
          (the owner's Wi-Fi)              (whatever the machine speaks)
```

**Built, and tried with a real Linux in an emulator. No chip has been plugged into anything.**

## What it is made of

| | |
|---|---|
| `crates/hs-usbnet` | the adapter (CDC-NCM, `embassy-usb`'s), the address that it gives the machine, and the device's own network stack there |
| `firmware/src/usb_cable.rs` | the ESP32-S31's high-speed USB port for that (feature `usb-cable`) |
| `firmware/src/links.rs` | TCP connections for a product's machine, over the USB port or on the owner's network (feature `links`) |
| `tools/usb-cable` | plugs the adapter into a Linux kernel in QEMU, over USB/IP |

A product turns `usb-cable` on, puts the port into `Parts::usb`, and opens connections with
`links::Links`. The port cannot be for a webcam at the same time (`usb-camera`).

## The two networks

The device is on both, and **no packet goes from one to the other**: they have a network stack
each, and only the product's machine speaks with both. The machine gets 10.72.84.2 by DHCP, and
the device is 10.72.84.1. It is told of no router and no name server, so it does not try to
reach the internet this way, and whatever else it is connected to stays its way there. So:

- **It protects only while the machine is on no other network.** Its Wi-Fi has to be switched
  off by hand, in its own settings.
- It gets no updates by itself any more, and nothing that needs its maker's cloud works.
- Its buttons, its screen and its other sockets are as open as before to who stands next to it.

## What Linux calls it

`eth0`, if its address is one that a maker was given, and `usb0` if it is made up. Machines
that expect an adapter in their socket have settings for `eth0` alone. So the machine's end has
one of the four addresses that Espressif gave the chip, the one for Bluetooth, which has a
random one here. The device's own end is made up.

`tools/usb-cable/run.sh` checks that, that the address arrives, and that files go both ways.

## To try first on a real chip

1. Plugged into a Linux computer: `ip addr` shows an `eth` or `enx` with 10.72.84.2.
2. Whether the socket gives enough power. The adapter says that it takes 400 mA at the most; the
   radio takes the most when it sends. If the chip restarts then, it needs 5 V of its own, with
   the socket's 5 V wire left off.
3. Unplugged and plugged in again, with the machine switched off and on in between.
4. How fast a file goes. In the emulator that says nothing.
