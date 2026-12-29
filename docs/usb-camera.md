# A webcam on the ESP32-S31

A product can show what a USB webcam sees, live and in recordings
([pictures](protocols/pictures.md)). The camera compresses its pictures; the chip encrypts
them and passes them on. **None of this has run on a chip or with a real camera.** The
protocol is tested against pretend cameras (`crates/hs-uvc/tests`), and the firmware builds.

## Which camera

One that is a standard USB camera (UVC), at high speed, plugged in without a hub, and that
makes one of these itself:

- **H.264**, in the "frame based" format. 1080p at 30 pictures a second takes about 500 kB
  a second. Few webcams have it. Logitech's C920 and C922 lost it in 2018; the C930e has it
  in a form that is not supported here.
- **JPEGs** (MJPEG), which nearly every webcam has. They take ten times the bytes, so 720p
  is the most that is asked for by default.

On Linux, `v4l2-ctl --list-formats-ext` says what a camera has.

**Or an ESP32-P4 with a sensor.** Home Secure's own [camera](camera.md) is such a webcam too, on
its high-speed USB port: 1080p in H.264, and a key frame whenever it is asked for one, which not
every webcam can. There is nothing to choose; it is one as soon as it is plugged in.

A product says what it wants (`hs_uvc::offer::Want`), and the camera is asked for the best
that it has: H.264 before JPEGs, then the largest, then as many a second as wanted. If a
camera says that it needs more of the bus than there is, it is asked for the next best.

## In a product

```rust
machine: move || {
    let want = Want { film: (1920, 1080), jpeg: (1280, 720), rate: 30 };
    let camera = UsbCamera::start(spawner, usb, want, 2 << 20).ok()?;
    // `camera.film()` is what `Machine::picture` gives out.
}
```

Feature `usb-camera` of `firmware`, on the ESP32-S31 with external RAM. It needs
`[patch.crates-io]` for `embassy-usb-synopsys-otg`, as in `firmware/Cargo.toml`.

The board has to bring out the S31's high-speed USB port (its own two pins, not the
serial port's), and give the camera 5 V.

`camera.ask_for(want)` wants something else of it later: JPEGs in place of H.264, say, which the chip
can look at itself (`crates/hs-see`), with `film: (0, 0)`. If it has none it goes on as before.

## What it takes

A camera sends in every microframe, 8000 times a second, and what is not taken then is
gone. So the packets are taken by the interrupt handler, not by a task that would have to be
woken each time: a small addition to the driver ([`vendor/README.md`](../vendor/README.md)).
A task looks every millisecond at what has come. All of it is on the core that does the
networking. The camera sends only while somebody watches or records.

Some cameras send over a bulk endpoint instead, as Home Secure's own does. They are asked twice
a millisecond while they have nothing, and nothing of what they send gets lost: about a
thousand packets a second for 1080p, in place of 8000.

If the handler comes too late, a packet is lost, and with it the picture; of H.264 all
until the next key frame. The camera is asked for one if it can be.

## What a camera could do

It is a computer with somebody else's program in it. What it sends is read as something that
may be meant to do harm: `hs-uvc` has no `unsafe`, limits what it keeps, and is tested with
descriptors and packets that make no sense. A camera could still show something other than
what it sees, and send pictures that attack the browser's decoder, which is made for films
from strangers. It gets no network and no keys.
