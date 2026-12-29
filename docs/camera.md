# A camera

`hs-camera` is what a camera of Home Secure's own does, whatever sees for it: it shows its
film live, records it to an SD card, and plays it back. Nothing of it is anywhere else: the
browser gets it from the camera, end to end encrypted, and the card is sealed with a key that
only this camera has ([card](protocols/card.md#anyone-can-take-it-out)).

Try it on a computer: `./try-it.sh filming`. The camera there looks at a house that is not
there, and its card is a file.

**Status:** built, and tested in Chrome with the simulated camera and card. The firmware for two
boards builds. **No chip has run it, and no real camera has been seen by it.**

## Building one

| | ESP32-P4 | ESP32-S31 |
|---|---|---|
| Sees with | a sensor on the camera port: an OV5647, as in the Raspberry Pi's first camera and its many copies | a [webcam on USB](usb-camera.md) that makes H.264 itself, or JPEGs |
| Makes | H.264 in the chip, 1920×1080 at 28 pictures a second (or 1280×960 at 30, which sees more of a room) | nothing: it passes on what the webcam makes |
| Network | a cable, which can power it too; [set up over it](protocols/provisioning.md#by-cable) | Wi-Fi |
| Records to | a microSD card, in the board's own holder | a card holder wired for SPI |
| Firmware | `products/camera/build.sh p4` | `products/camera/build.sh s31` |

For the ESP32-P4 the firmware expects [Waveshare's
ESP32-P4-WIFI6-POE-ETH](https://www.waveshare.com/esp32-p4-wifi6-poe-eth.htm), or another board
that is wired like Espressif's own (its ESP32-P4-NANO, say), with a chip marked **NRW16X or
NRW32X**: earlier ones are another revision, which this does not run on. The Wi-Fi of such
boards is a second chip, an ESP32-C6, which is left alone.

Flash it with [`espflash`](https://github.com/esp-rs/espflash):

```sh
espflash flash --monitor --flash-size 8mb --partition-table firmware/partitions/8mb.csv \
  products/camera/target/riscv32imafc-unknown-none-elf/release/hs-camera-firmware
```

While the camera has no owner, it shows its code on the serial port every ten seconds: scan it
with a phone that is on the same network, or open the link under it. There is a red light on
GPIO20, a green one on GPIO21 and a blue one on GPIO22 for those who connect them, and a button
to ground on GPIO5.

What a first board has to show, in this order: whether the sensor answers and its pictures come
whole and in the right colours; whether the encoder's film plays; whether a card is found (its
power comes through the chip); and whether the cable's chip gets an address. The camera port
and the encoder are driven by [a translation of Espressif's
drivers](../vendor/esp32p4-camera/README.md).

Exposure and white balance are the sensor's own. Not used yet of the ESP32-P4: its second
core, its hardware for AES, and the faster ways to read a card.

## On a USB cable

The ESP32-P4's camera is a webcam as well, for what its **high-speed USB port** is plugged
into: an ESP32-S31 with [`usb-camera`](usb-camera.md), as a printer has, or any computer. It
makes one size of H.264 (UVC 1.5, "frame based", over a bulk endpoint), and a key frame when it
is asked for one. No network is needed for that, nor any setting up, and all else goes on beside
it.

- **The port.** On Waveshare's ESP32-P4-ETH it is the small connector with 4 pins, not the USB-C
  one, which is for power and for flashing. Whether it takes power from there too is not
  known: until it is, give the board its own, and connect only ground and the two data wires.
- **Who sees it.** Whoever can plug a cable into it, live and nothing that was recorded. If the
  owner has switched the camera off, nothing comes out here either.
- **A computer** shows it if its program takes H.264 from a webcam: on Linux
  `ffplay -f v4l2 -input_format h264 /dev/video0`.
- **Its numbers** on the bus (1209:0001) are for trying things out. Whoever sells one needs
  their own.

`crates/hs-uvc/src/webcam.rs` is tested against what reads webcams on the ESP32-S31, over a
pretend bus (`crates/hs-uvc/tests/webcam.rs`). Neither has been on a real one.

## Recording

It records all the time, unless its owner says that it is only to be watched, or is off. Off
means off: nothing asks the camera for pictures then.

- **Files.** A film is one file, up to 256 MB or a hundredth of the room there is, called by
  the second it began in. The next begins at the key frame that there is no more room for, so
  none is lost between two. Its format is that of [recordings](protocols/pictures.md#recordings).
- **A full card.** The oldest makes way. How much there is room for is not known until the
  card is full for the first time; the film that was being written then is lost, up to 256 MB,
  and from then on the camera knows. The owner can also have recordings deleted after some days.
- **A power cut** loses two seconds: that is how often what is written is made to last.
- **The date.** What is recorded before the camera knows it (it learns it from the network) gets
  its time once it does. If it never did, the app shows it right before what came after.
- **Finding a moment.** No index is kept. A moment is about where it would be if every second
  took as many bytes, and from there on a key frame is known by its looks, and by the frames
  behind it. Those that were found, and one in four seconds of what is recorded since the last
  start, are remembered.
- **JPEGs.** Of a camera that makes no H.264, five pictures a second are recorded.
- **Flash.** What is known of the films is kept in the chip's flash four times a day, and
  otherwise read from the films again, as flash wears.

Several people can watch, each what their connection allows. A slow one has the camera make
less, but never less than what the recording is good for: what sees (`Eye::turn`) is told
whether it is recorded.

## The app

One screen: what the camera sees, and a line of time under a needle. Dragging the line goes
back, and shows what was there while it is dragged; let go, it plays from there; past its end it
is live again. Two fingers, or a wheel, spread it from a day to five minutes. A video of what
is under the needle is put together in the browser, without encoding anything again, and
saved or handed on.

The app and the camera speak `proto/camera.proto`. `crates/hs-camera/build.rs` makes the app
one file.

## Looking at another device

A device whose app offers it (a printer's) can have a camera look at what it does. The owner
picks the camera in that app, with one tap; both have to be on, and on the list of the phone
that does it. The camera then belongs to that device's group, but only helps: nothing waits for
it when it is off. The device's app shows what it sees, over a connection to the camera of its
own, and the device takes [single pictures](protocols/look.md) through it, or has it [look for
something](protocols/look.md#looking-for-something) and say where that is. The camera goes on
recording as before, and its switch for Off holds for all of them.

## Not there

- Sound.
- Recording only when something moves, or saying so. H.264 has what is needed for that in it.
- Copies on other devices. [Files](protocols/files.md) could be kept by the fleet, but a camera
  makes more in an hour than most devices have room for.
