# Firmware

Home Secure for the ESP32-C5, the ESP32-S31, the ESP32-P4 and the classic
ESP32 (as on the ESP32-WROOM-32D module).

**This has been built and never run.** It compiles and links for all four
chips.
Nobody has flashed it. Everything a device does above its hardware is in
`crates/hs-device` and is tested on a host and against a real browser; this
crate is the part underneath, written from Espressif's documentation.
Expect the first hours on a board to go into this crate.

## What is here

| File | Does |
|---|---|
| `src/main.rs` | Start-up and the one loop that moves packets, sound, button presses and time between the hardware and the device core |
| `src/network.rs` | Joining Wi-Fi and reporting why not |
| `src/cable.rs` | The same for the ESP32-P4, which has no radio: a network cable |
| `src/wired.rs` | A network cable beside Wi-Fi on the ESP32-S31 (feature `ethernet`), and [the lane](../docs/protocols/lane.md) on it |
| `src/clock.rs` | Asking the time |
| `src/own_wifi.rs` | The network the device makes to be set up over, or to be reached over while the owner's is gone (the frames are `crates/hs-softap`) |
| `src/near.rs` | Reaching other devices with no network between, over ESP-NOW (feature `esp-now`, off in every build; [how, and why](../docs/protocols/nearby.md)) |
| `src/bluetooth.rs` | Being set up over Bluetooth (feature `bluetooth`, on by default) |
| `src/storage.rs` | The root secret and the device's state in flash |
| `src/card.rs` | An SD card (feature `sd-card`) |
| `src/usb_camera.rs` | A webcam on the S31 (feature `usb-camera`; [guide](../docs/usb-camera.md)) |
| `src/usb_cable.rs` | The S31's USB port as a network adapter for some other machine (feature `usb-cable`; [guide](../docs/usb-cable.md)) |
| `src/links.rs` | TCP connections for a product's machine (feature `links`) |
| `src/sensor.rs` | A sensor on the P4's camera port, and its H.264 encoder (feature `sensor-camera`; [guide](../docs/camera.md)) |
| `src/board.rs` | Memory sizes and pins |

It is built on Espressif's bare-metal Rust crates (`esp-hal`, `esp-radio`,
`esp-rtos`) and `embassy-net`. No ESP-IDF, and no C toolchain for the two
RISC-V chips.

## Build

```sh
rustup target add riscv32imac-unknown-none-elf riscv32imafc-unknown-none-elf
firmware/build.sh c5     # ESP32-C5
firmware/build.sh s31    # ESP32-S31
firmware/build.sh p4     # ESP32-P4, silicon v3.0 or later (NRW16X, NRW32X)
```

Espressif's crates need Rust 1.100 or newer.

The classic ESP32 is an Xtensa chip, which Rust's own compiler cannot build
for. It needs Espressif's, installed beside it:

```sh
cargo install espup --locked
espup install --targets esp32 --toolchain-version 1.100.0.0
. ~/export-esp.sh
HS_FEATURES="--features flash-4mb" firmware/build.sh esp32   # 4 MB, as on the standard WROOM-32D
firmware/build.sh esp32                                      # a module with 8 MB or more
```

### Tailscale (optional)

`--features tailscale` makes the device a node on its owner's tailnet, so a
phone with Tailscale on reaches it from anywhere, directly or through
Tailscale's relay. The owner turns it on from the app. About 103 kB of
flash and 17 kB of fixed RAM on the C5, and 29 kB of heap while it is on.
See
[`docs/tailscale-on-device.md`](../docs/tailscale-on-device.md).

### A network cable beside Wi-Fi (optional)

`--features ethernet --features psram` for the ESP32-S31. The device uses the cable whenever it
leads to a network, and goes to Wi-Fi when it does not. What decides is whether somebody gives
out addresses at its other end, and not whether it is plugged in. On the cable, Wi-Fi is off
and the air is left to Bluetooth.

The chip has half of what a cable needs; the board has to have the rest. The pins in `board.rs`
are those of Espressif's ESP32-S31-Function-CoreBoard-1 (a gigabit YT8531). It runs at
100 Mbit/s: external RAM and gigabit want different clocks from the same source. A smaller
chip for 100 Mbit/s, such as an IP101 or LAN8720, needs fewer pins (`wired::Wires::Rmii`). If none
answers, the device does without a cable.

It takes 37 kB of RAM, which is why external RAM has to have the rest.

### Data of the device's own (on by default)

What the app or the product's machine writes is kept in flash, and copies of
it by other devices of the fleet
([how](../docs/protocols/proofs.md#what-devices-write)). About 40 kB of
flash. It is part of the default features; a build with
`--no-default-features` has to name it (`--features data`). Not on the
classic ESP32, which cannot be in a fleet.

### An SD card (optional)

`HS_FEATURES="--features sd-card"` lets the device keep what it holds for
others of its fleet on an SD card, where it outlasts a restart, and its
machine keep large files there; without a
card in the holder the same firmware keeps a little in memory
([how](../docs/protocols/card.md)). Any plain SPI card holder will do; the
pins are below. The card has to be formatted as FAT16 or FAT32 (cards over
32 GB come as exFAT), and keeps its other files. About 55 kB of flash and
1 kB of fixed RAM, and 300 bytes of heap for each thing kept
(`ROOM` in `board.rs`). Not on the classic ESP32, which cannot be in a
fleet. It fits a 4 MB C5 too:
`HS_FEATURES="--no-default-features --features flash-4mb --features data --features sd-card"`.
`build.sh` then has SHA-2 written as loops, which takes some 50 kB less.

### Logs of people's vaults

What a person's phones leave for each other ([how](../docs/protocols/vault.md)): kept
on an SD card, and passed on by devices without one. In every build without being
named, about 30 kB of flash, with two exceptions that follow from the other features: 4 MB
of flash together with an SD card, where there is no room, and the classic ESP32, which
cannot be in a fleet (`crates/hs-device/build.rs`).

### Other people

Letting others use the device ([who may do what](../docs/protocols/access.md)): the feature
`access`, part of the default features, about 45 kB of flash; a build with
`--no-default-features` has to name it. The 4 MB builds go without it, for lack of room: such a
device has its owner and nobody else.

## Flash

With [`espflash`](https://github.com/esp-rs/espflash) and the board on USB:

```sh
espflash flash --monitor --flash-size 8mb --partition-table firmware/partitions/8mb.csv \
  firmware/target/riscv32imac-unknown-none-elf/release/hs-firmware
```

For a WROOM-32D with 4 MB:

```sh
espflash flash --monitor --flash-size 4mb --partition-table firmware/partitions/4mb.csv \
  firmware/target/xtensa-esp32-none-elf/release/hs-firmware
```

The partition table matters, and is hard to change once a device is in
use (an update over the air cannot change it; only flashing over USB
can):

| Table | Flash | App slots | The firmware's storage (`hs`) |
|---|---|---|---|
| `partitions/8mb.csv` (the baseline) | 8 MB | two of 2.5 MB | 2.9 MB |
| `partitions/4mb.csv`, built with `HS_FEATURES="--no-default-features --features flash-4mb"` | 4 MB | two of 1.5 MB | 960 kB |

Two slots are for updates over the air: a new image goes into the slot not
running. Programs make the image about 1.75 MB, so they need the 8 MB
table, and so does Bluetooth (1.59 MB); `flash-4mb` refuses both. CI checks
that the image without them fits a 1.5 MB slot (`check-size.py`). What `hs` holds is listed in
`src/storage.rs`. Flashed with the chip's default table instead, the
firmware falls back to six sectors of `nvs`, keeping the fleet in one copy
and no revocations.

### Releases and the release key

Updates over the air install only images whose release is signed by the
key the firmware was built with ([updates](../docs/protocols/updates.md)):

```sh
cargo run -p hs-release --features tool -- keygen release-key.seed   # once; keep it offline
HS_RELEASE_KEY=$(cargo run -q -p hs-release --features tool -- public release-key.seed) \
HS_VERSION=7 firmware/build.sh c5
espflash save-image --chip esp32c5 firmware/target/riscv32imac-unknown-none-elf/release/hs-firmware image.bin
cargo run -p hs-release --features tool -- sign release-key.seed c5 home-secure stable 7 image.bin release.record
```

Built without `HS_RELEASE_KEY`, the firmware trusts the development key
(`development-release-key.hex`), whose seed is public: anyone can sign for
it. That is for trying things out; such firmware must never reach a device
in someone's home. `HS_VERSION` is the version the release will carry (0
when unset).

There is no console output yet; add logging before debugging.

## Wiring

Set in `src/board.rs`. The defaults:

| Function | Pin (C5, S31) | Pin (classic ESP32) | Part |
|---|---|---|---|
| Switched output | GPIO10 | GPIO23 | an LED or a relay driver |
| Button, to ground | GPIO28 (C5), GPIO9 (S31) | GPIO0, the BOOT button | press: flip the output; hold five seconds: listen for a new network |
| Microphone clock, select, data | GPIO2, GPIO3, GPIO4 | GPIO32, GPIO33, GPIO34 | I2S microphone such as an INMP441 |
| Amplifier clock, select, data | GPIO5, GPIO6, GPIO7 | GPIO18, GPIO19, GPIO21 | I2S amplifier such as a MAX98357A, and a speaker. Optional: set `SPEAKER` in `board.rs` to `true` if fitted |
| SD card clock, data in (to the card), data out (from it), select | GPIO8, GPIO9, GPIO1, GPIO0 (C5); GPIO14, GPIO15, GPIO16, GPIO17 (S31) | none | an SD card holder wired for SPI, at 3.3 V. Optional, with `sd-card` |
| Status light: red, green, blue | GPIO23, GPIO24, GPIO25 (C5); GPIO11, GPIO12, GPIO13 (S31) | GPIO25, GPIO26, GPIO27 | a common-cathode RGB LED with a resistor on each leg, or three LEDs; high is on |

On the ESP32-P4: the switched output is GPIO4, the button GPIO5, the light GPIO20, GPIO21 and
GPIO22; there is no sound. The network's chip and the card are where Espressif's board and
those like it (Waveshare's) have them: `board.rs`.

The status light is how the device answers a person: what it shows is in
[the provisioning protocol](../docs/protocols/provisioning.md#the-light-device-to-person).
For a few minutes after it joins a network the light also blinks the
device's address, for a phone's camera to read
([how](../docs/protocols/provisioning.md#the-light-tells-a-camera-the-address-device-to-browser)).
Each pin is only ever on or off. The addressable LED on Espressif's own
development boards needs a driver this firmware does not have yet.

The S31 pins are placeholders: check them against the board before use.

On the classic ESP32, if the device hears nothing, tie the microphone's
left/right pin the other way: the firmware listens to one side of the
stereo pair, and which one this chip puts first has not been tried.

## The classic ESP32 (ESP32-WROOM-32D)

It does what the others do, with these differences:

- **No Bluetooth, programs or Tailscale.** There is no RAM for them, and
  the build refuses them. It is set up by sound or over its own Wi-Fi.
- **One browser at a time**, as on the C5.
- **Not in a fleet.** There is too little stack and heap to try, so it is
  built to keep nothing for others and no data of its own.
- **Physical attacks.** Published attacks get past this chip's secure boot
  and flash encryption, on revision 3 too ([CVE-2020-15048 and
  CVE-2020-13629](https://documentation.espressif.com/Security%20Advisory%20CVE-2020-15048,%2013629%20EN_1.html),
  [CVE-2023-35818](https://documentation.espressif.com/AR2023-005%20Security%20Advisory%20Concerning%20Bypassing%20Secure%20Boot%20and%20Flash%20Encryption%20Using%20EMFI%20EN.pdf)).
  Assume a person who has the board can read its secrets.
- **An old module.** Espressif sells the WROOM-32D with 4 MB of flash and
  marks it [not recommended for new designs](https://documentation.espressif.com/esp32-wroom-32d_esp32-wroom-32u_datasheet_en.pdf).

## Memory

RAM is divided three ways: what is fixed when the firmware is built, the
heap (`HEAP_BYTES` and `RECLAIMED_HEAP_BYTES` in `board.rs`), and the stack,
which gets what is left. In kB, with one browser connected:

| | C5 | C5, no Bluetooth | C5, Tailscale, no Bluetooth | C5, Tailscale and Bluetooth | Classic ESP32 |
|---|---|---|---|---|---|
| Stack | 67 | 69 | 63 | 61 | 64 |
| Heap | 178 | 204 | 194 | 168 | 167 |
| of it for the device core | 105 | 105 | 134 | 134 | 105 |
| left for the radio | 73 | 99 | 60 | 34 | 62 |
| the same, in a fleet | 44 | 70 | 31 | 5 | |

**What the radio needs is not measured**; 50 to 60 is likely, so Tailscale
and Bluetooth together on a C5 are doubtful, and so are a fleet and either
of them. A fleet takes 1 kB for its key, 16 kB for what the device keeps
for others and 12 kB for data of its own (`ROOM` in `board.rs`). Signing that
data takes 42 kB more for a moment; the C5 has it only while no browser is
connected, and waits until then. Bluetooth gives most of its heap back
once the device is set up. The S31 leaves 64 kB of stack and 302 kB of heap;
its two connections are the larger kind, and take 255 kB of that with the
rest of the device core, so it is as tight, unless the product hands over
external RAM (`psram`).

- **The stack has to be at least 60 kB.** ML-KEM and ML-DSA take about 30
  kB in one call, whatever is under them (signing and checking are split up
  for it, `vendor/ml-dsa/src/small.rs`). `bench/stack` runs real
  devices on stacks of that size, starting up, joining a fleet, linking up
  and checking a release; CI runs it, and checks what every build leaves
  (`check-size.py`). To see which functions are large, `check-frames.py`
  lists them for the classic ESP32.
- **Connections are small** on the C5 and the classic ESP32 (feature `compact` of
  `hs-device`): 1 kB of buffer per stream in place of 2 kB. That is 41 kB
  less heap for a browser, and slower transfers. The device core's figure is
  from a build for a 32-bit computer, counting its allocations while Chrome
  set it up and used it: 95 kB at most, and 10 kB for the `Device`.

If a board restarts when a browser connects, one of the two has run out:
`HEAP_BYTES` moves RAM between them.

## What to check first on a board

1. **It boots and joins a network.** The memory sizes in `board.rs` are
   estimates: see "Memory" above.
2. **Sound.** The sample format the microphone delivers, its level, and
   whether the 16 kHz clock is accurate enough for the modem.
3. **One browser connection** from the single-page app, on the same network.
4. **Being set up over the air.** Over Bluetooth; and over the device's own
   Wi-Fi, where the questions are whether the phone keeps the network when
   the device joins one on another channel, and whether the heap holds a
   browser's connection beside the access point (Bluetooth is switched off
   as soon as a phone uses the access point). `ONBOARDING` in `board.rs` says
   which ways the QR code offers.
5. **The SD card**, if the board has one. Whether it starts at all (400 kHz,
   then 20 MHz), whether `HOMESAFE.DAT` appears on it and other files stay,
   and how long the main loop stands still while a shard is written.
6. **Without a router**, two boards of one cell, built with `HS_FEATURES="--features esp-now"`. Whether ESP-NOW reaches the other
   while both are on the network, whether a handshake gets through in 4 seconds,
   and whether the radio goes to the channel the loop asks for (`near.rs`).
   And whether a new board hears one that is set up while its own Wi-Fi and
   Bluetooth are on (`near::visit`): the driver has to go to another channel for
   120 ms and come back.
7. **The backup Wi-Fi.** Whether a phone joins it and stays, whether
   looking for the owner's network leaves the phone be, and how fast a large file goes over it.
8. **The cable beside Wi-Fi** (`ethernet`). Whether the chip for it answers, whether the device
   leaves Wi-Fi for the cable and comes back when it is pulled out, and that it stays on
   Wi-Fi when the cable leads to another device and nowhere else.
9. **The time.** Without a time server and after a power cut longer than
   three days, the device cannot present a certificate browsers accept.

## Before it is a product

- Turn on flash encryption and secure boot. The root secret and the Wi-Fi
  password are in flash.
- Print the QR code: it is `Device::setup_link()`. A product with a screen can show
  it there instead (`Machine::setup`), and the camera shows it on its serial port; the
  switch does neither, and nothing shows its code yet.
- More than one browser at a time on the C5 needs the heap in external RAM.
- On-device programs (`--features programs`) are off: the interpreter adds
  about 600 kB of flash, and a running program needs at least 64 kB of
  heap, twice that while one replaces another. That needs the heap in
  external RAM first. Programs are also not yet kept across a restart.
- IPv6, Wi-Fi beside the ESP32-P4, and updating the firmware over the air are not
  done.
