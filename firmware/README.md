# Firmware

Home Secure for the ESP32-C5 and ESP32-S31.

**This has been built and never run.** It compiles and links for both chips.
Nobody has flashed it. Everything a device does above its hardware is in
`crates/hs-device` and is tested on a host and against a real browser; this
crate is the part underneath, written from Espressif's documentation.
Expect the first hours on a board to go into this crate.

## What is here

| File | Does |
|---|---|
| `src/main.rs` | Start-up and the one loop that moves packets, sound, button presses and time between the hardware and the device core |
| `src/network.rs` | Joining Wi-Fi and reporting why not; asking the time |
| `src/own_wifi.rs` | The network the device makes to be set up over (the frames are `crates/hs-softap`) |
| `src/bluetooth.rs` | Being set up over Bluetooth (feature `bluetooth`, on by default) |
| `src/storage.rs` | The root secret and the device's state in flash |
| `src/card.rs` | An SD card (feature `sd-card`) |
| `src/board.rs` | Memory sizes and pins |

It is built on Espressif's bare-metal Rust crates (`esp-hal`, `esp-radio`,
`esp-rtos`) and `embassy-net`. No ESP-IDF, no C toolchain.

## Build

```sh
rustup target add riscv32imac-unknown-none-elf riscv32imafc-unknown-none-elf
firmware/build.sh c5     # ESP32-C5
firmware/build.sh s31    # ESP32-S31
```

Espressif's crates need Rust 1.100 or newer.

### Tailscale (optional)

`--features tailscale` makes the device a node on its owner's tailnet, so a
phone with Tailscale on reaches it from anywhere, directly or through
Tailscale's relay. The owner turns it on from the app. About 103 kB of
flash and 17 kB of fixed RAM on the C5, and 29 kB of heap while it is on.
See
[`docs/tailscale-on-device.md`](../docs/tailscale-on-device.md).

### An SD card (optional)

`HS_FEATURES="--features sd-card"` lets the device keep what it holds for
others of its fleet on an SD card, where it outlasts a restart; without a
card in the holder the same firmware keeps a little in memory
([how](../docs/protocols/card.md)). Any plain SPI card holder will do; the
pins are below. The card has to be formatted as FAT16 or FAT32 (cards over
32 GB come as exFAT), and keeps its other files. About 55 kB of flash and
1 kB of fixed RAM, and 300 bytes of heap for each thing kept
(`ROOM` in `board.rs`). It fits a 4 MB board too:
`HS_FEATURES="--no-default-features --features flash-4mb --features sd-card"`.

## Flash

With [`espflash`](https://github.com/esp-rs/espflash) and the board on USB:

```sh
espflash flash --monitor --flash-size 8mb --partition-table firmware/partitions/8mb.csv \
  firmware/target/riscv32imac-unknown-none-elf/release/hs-firmware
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
cargo run -p hs-release --features tool -- sign release-key.seed c5 stable 7 image.bin release.record
```

Built without `HS_RELEASE_KEY`, the firmware trusts the development key
(`development-release-key.hex`), whose seed is public: anyone can sign for
it. That is for trying things out; such firmware must never reach a device
in someone's home. `HS_VERSION` is the version the release will carry (0
when unset).

There is no console output yet; add logging before debugging.

## Wiring

Set in `src/board.rs`. The defaults:

| Function | Pin | Part |
|---|---|---|
| Switched output | GPIO10 | an LED or a relay driver |
| Button, to ground | GPIO28 (C5), GPIO9 (S31) | press: flip the output; hold five seconds: listen for a new network |
| Microphone clock, select, data | GPIO2, GPIO3, GPIO4 | I2S microphone such as an INMP441 |
| Amplifier clock, select, data | GPIO5, GPIO6, GPIO7 | I2S amplifier such as a MAX98357A, and a speaker. Optional: set `SPEAKER` in `board.rs` to `true` if fitted |
| SD card clock, data in (to the card), data out (from it), select | GPIO8, GPIO9, GPIO1, GPIO0 (C5); GPIO14, GPIO15, GPIO16, GPIO17 (S31) | an SD card holder wired for SPI, at 3.3 V. Optional, with `sd-card` |
| Status light: red, green, blue | GPIO23, GPIO24, GPIO25 (C5); GPIO11, GPIO12, GPIO13 (S31) | a common-cathode RGB LED with a resistor on each leg, or three LEDs; high is on |

The status light is how the device answers a person: what it shows is in
[the provisioning protocol](../docs/protocols/provisioning.md#the-light-device-to-person).
For a few minutes after it joins a network the light also blinks the
device's address, for a phone's camera to read
([how](../docs/protocols/provisioning.md#the-light-tells-a-camera-the-address-device-to-browser)).
Each pin is only ever on or off. The addressable LED on Espressif's own
development boards needs a driver this firmware does not have yet.

The S31 pins are placeholders: check them against the board before use.

## What to check first on a board

1. **It boots and joins a network.** The memory sizes in `board.rs` are
   estimates. The C5 build leaves a 37 kB stack (50 kB without Bluetooth, 20 kB
   with Tailscale as well); the handshake's stack use
   has not been measured.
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
6. **The time.** Without a time server and after a power cut longer than
   three days, the device cannot present a certificate browsers accept.

## Before it is a product

- Turn on flash encryption and secure boot. The root secret and the Wi-Fi
  password are in flash.
- Print the QR code. The pairing code comes from `Device::pairing_code()`;
  nothing shows it yet.
- More than one browser at a time on the C5 needs the heap in external RAM.
- On-device programs (`--features programs`) are off: the interpreter adds
  about 600 kB of flash, and a running program needs at least 64 kB of
  heap, twice that while one replaces another. That needs the heap in
  external RAM first. Programs are also not yet kept across a restart.
- IPv6, Ethernet on the S31, and updating the firmware over the air are not
  done.
