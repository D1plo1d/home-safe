//! What differs between boards: memory and pins.
//!
//! The pins are a starting point for a development board with a button and
//! something to switch. Change them to match the wiring.

/// Which chip, as releases name it.
#[cfg(feature = "esp32c5")]
pub const CHIP: hs_device::Chip = hs_device::Chip::C5;
#[cfg(feature = "esp32s31")]
pub const CHIP: hs_device::Chip = hs_device::Chip::S31;
#[cfg(feature = "esp32")]
pub const CHIP: hs_device::Chip = hs_device::Chip::Esp32;

/// Heap for the radio driver, the network stack and the device core. What is
/// left after it is the stack.
///
/// The device core needs about 105 kB with one browser connected (145 kB
/// without `compact`); in a fleet, [`ROOM`] for what it keeps for others and
/// of its own, and 42 kB free for a moment to sign that with, or it waits
/// (on the C5, until no browser is connected); Tailscale 29 kB while it is on; the radio, 50 to 60 kB as far as is known. The stack has to be at
/// least 60 kB (README.md, "Memory"), which CI checks for every build here.
/// Nothing has measured these on a chip.
///
/// Bluetooth takes about 28 kB of the C5's RAM for good, most of it code
/// that has to run from there, and more of the S31's; Tailscale 17 kB.
#[cfg(feature = "esp32c5")]
pub const HEAP_BYTES: usize = 1024
    * match (cfg!(feature = "bluetooth"), cfg!(feature = "tailscale")) {
        (false, false) => 140,
        (true, false) => 114,
        (false, true) => 130,
        (true, true) => 104,
    };
#[cfg(all(
    feature = "esp32s31",
    not(feature = "bluetooth"),
    not(feature = "psram")
))]
pub const HEAP_BYTES: usize = 300 * 1024;
#[cfg(all(feature = "esp32s31", feature = "bluetooth", not(feature = "psram")))]
pub const HEAP_BYTES: usize = 238 * 1024;
/// With external RAM for the rest, internal memory is left to the product. A printer with a
/// camera has none to spare.
#[cfg(all(feature = "esp32s31", feature = "psram"))]
pub const HEAP_BYTES: usize = 92 * 1024;
#[cfg(feature = "esp32")]
pub const HEAP_BYTES: usize = 71 * 1024;

/// More heap, in the memory the bootloader and the ROM have finished with.
#[cfg(not(feature = "esp32"))]
pub const RECLAIMED_HEAP_BYTES: usize = 64 * 1024;
#[cfg(feature = "esp32")]
pub const RECLAIMED_HEAP_BYTES: usize = 96 * 1024;

/// Room for packets waiting to be handled, and to be sent.
#[cfg(not(feature = "esp32"))]
pub const PACKET_BYTES: usize = 6000;
#[cfg(feature = "esp32")]
pub const PACKET_BYTES: usize = 4500;

/// How many browsers may be connected at once. Bounded by memory until the
/// heap is moved to external RAM.
#[cfg(not(feature = "esp32s31"))]
pub const MAX_CONNECTIONS: usize = 1;
#[cfg(feature = "esp32s31")]
pub const MAX_CONNECTIONS: usize = 2;

/// What the device keeps for others of its fleet: how much memory it takes,
/// and with an SD card (feature `sd-card`) how many things it keeps there.
/// Each takes about 300 bytes of memory wherever it is, so memory and not
/// the card sets how many, until the heap is moved to external RAM. And how
/// much memory there is for data of its own, which is in flash as well. Like
/// the rest here, estimates.
#[cfg(feature = "esp32c5")]
pub const ROOM: hs_device::Room = hs_device::Room {
    memory: 16 * 1024,
    copies: 48,
    largest: 12 * 1024,
    own: 12 * 1024,
};
#[cfg(feature = "esp32s31")]
pub const ROOM: hs_device::Room = hs_device::Room {
    memory: 48 * 1024,
    copies: 128,
    largest: 24 * 1024,
    own: 48 * 1024,
};

/// The classic ESP32 cannot be in a fleet, for lack of stack, so it has
/// nobody to keep anything for.
#[cfg(feature = "esp32")]
pub const ROOM: hs_device::Room = hs_device::Room {
    memory: 0,
    copies: 0,
    largest: 0,
    own: 0,
};

/// How large the file on an SD card may grow: enough for as many of the
/// largest things as may be kept, with the room that moving them about
/// takes. The larger, the longer a start takes, which looks through it all.
#[cfg(all(feature = "sd-card", feature = "esp32c5"))]
pub const CARD_BYTES: u32 = 4 * 1024 * 1024;
#[cfg(all(feature = "sd-card", feature = "esp32s31"))]
pub const CARD_BYTES: u32 = 12 * 1024 * 1024;

/// How much of the card is for pieces of the fleet's files, so that they outlive the
/// devices they are from (feature `files`; `docs/protocols/files.md`). It is taken as
/// files come, and what else is on the card may take it first.
#[cfg(all(feature = "sd-card", feature = "files", feature = "esp32c5"))]
pub const DEPOT: hs_device::DepotRoom = hs_device::DepotRoom {
    bytes: 512 * 1024 * 1024,
    files: 64,
};
#[cfg(all(feature = "sd-card", feature = "files", feature = "esp32s31"))]
pub const DEPOT: hs_device::DepotRoom = hs_device::DepotRoom {
    bytes: 2048 * 1024 * 1024,
    files: 256,
};

/// Whether the board has an amplifier and speaker. Most products will not:
/// the device then answers a request with its light alone, and the browser
/// finds it on the network. With one, it also says how joining went.
pub const SPEAKER: bool = false;

/// The ways this board can be set up, which its QR code carries: by sound
/// if it has a microphone, over a Wi-Fi network of its own, and, if they are
/// built in, over Bluetooth and through a device near it. Leave out what the
/// product does not have.
pub const ONBOARDING: hs_device::Onboarding = {
    use hs_device::Onboarding;
    let ways = Onboarding::SOUND.and(Onboarding::WIFI);
    let ways = if cfg!(feature = "esp-now") {
        ways.and(Onboarding::NEIGHBOUR)
    } else {
        ways
    };
    if cfg!(feature = "bluetooth") {
        ways.and(Onboarding::BLUETOOTH)
    } else {
        ways
    }
};

/// Takes a switch's [`Parts`](crate::Parts) out of the chip's peripherals: a
/// development board with a button and something to switch.
///
/// - `output`: drives whatever the device switches.
/// - `button`: pulled low when pressed. A press flips the output.
/// - `light_red`, `light_green`, `light_blue`: the status light, one pin a
///   colour, high for on (a common-cathode RGB LED with a resistor on each
///   leg, or three LEDs). The seven colours it shows are these three on or
///   off, so nothing is dimmed. An addressable LED, as on Espressif's own
///   development boards, needs a driver this firmware does not have yet.
/// - `mic_*`: an I2S microphone (for example an INMP441).
/// - `amp_*`: an I2S amplifier and speaker (for example a MAX98357A).
///
/// - `card_*`: an SD card on SPI (feature `sd-card`): clock, data to the
///   card, data from it (pulled up), and select.
///
/// The microphone and the amplifier each get their own clock pins, so
/// neither depends on how the other is wired.
#[cfg(feature = "esp32c5")]
pub fn parts(p: esp_hal::peripherals::Peripherals) -> crate::Parts {
    crate::Parts {
        output: p.GPIO10.into(),
        button: p.GPIO28.into(),
        light: [p.GPIO23.into(), p.GPIO24.into(), p.GPIO25.into()],
        sound: Some(crate::Sound {
            i2s: p.I2S0,
            dma: p.DMA_CH0,
            microphone: [p.GPIO2.into(), p.GPIO3.into(), p.GPIO4.into()],
            speaker: [p.GPIO5.into(), p.GPIO6.into(), p.GPIO7.into()],
        }),
        #[cfg(feature = "sd-card")]
        card: Some(crate::CardHolder {
            spi: p.SPI2,
            clock: p.GPIO8.into(),
            to: p.GPIO9.into(),
            from: p.GPIO1.into(),
            select: p.GPIO0.into(),
        }),
        flash: p.FLASH,
        timer: p.TIMG0,
        wifi: p.WIFI,
        #[cfg(feature = "bluetooth")]
        bluetooth: p.BT,
        rng: p.RNG,
        adc1: p.ADC1,
        #[cfg(feature = "psram")]
        psram: p.PSRAM,
    }
}

/// The same for this chip.
#[cfg(feature = "esp32s31")]
pub fn parts(p: esp_hal::peripherals::Peripherals) -> crate::Parts {
    crate::Parts {
        output: p.GPIO10.into(),
        button: p.GPIO9.into(),
        light: [p.GPIO11.into(), p.GPIO12.into(), p.GPIO13.into()],
        sound: Some(crate::Sound {
            i2s: p.I2S0,
            dma: p.DMA_CH0,
            microphone: [p.GPIO2.into(), p.GPIO3.into(), p.GPIO4.into()],
            speaker: [p.GPIO5.into(), p.GPIO6.into(), p.GPIO7.into()],
        }),
        #[cfg(feature = "sd-card")]
        card: Some(crate::CardHolder {
            spi: p.SPI2,
            clock: p.GPIO14.into(),
            to: p.GPIO15.into(),
            from: p.GPIO16.into(),
            select: p.GPIO17.into(),
        }),
        flash: p.FLASH,
        timer: p.TIMG0,
        wifi: p.WIFI,
        #[cfg(feature = "bluetooth")]
        bluetooth: p.BT,
        rng: p.RNG,
        adc1: p.ADC1,
        aes: Some(crate::aes::AesParts {
            aes: p.AES,
            dma: p.DMA_AXI_CH2,
        }),
        #[cfg(feature = "psram")]
        psram: p.PSRAM,
    }
}

/// An ESP32-WROOM-32D or -32E, by the pin names on its usual development
/// boards. GPIO6 to 11 are the module's own flash; 34 to 39 are only inputs;
/// 0, 2, 5, 12 and 15 are read at reset (12 sets the flash's voltage, and a
/// module that finds it high does not start), so of those only the BOOT
/// button's is used.
#[cfg(feature = "esp32")]
pub fn parts(p: esp_hal::peripherals::Peripherals) -> crate::Parts {
    crate::Parts {
        output: p.GPIO23.into(),
        button: p.GPIO0.into(),
        light: [p.GPIO25.into(), p.GPIO26.into(), p.GPIO27.into()],
        sound: Some(crate::Sound {
            i2s: p.I2S1,
            dma: p.DMA_I2S1,
            microphone: [p.GPIO32.into(), p.GPIO33.into(), p.GPIO34.into()],
            speaker: [p.GPIO18.into(), p.GPIO19.into(), p.GPIO21.into()],
        }),
        flash: p.FLASH,
        timer: p.TIMG0,
        wifi: p.WIFI,
        rng: p.RNG,
        adc1: p.ADC1,
        i2s0: p.I2S0,
    }
}

#[cfg(not(any(feature = "esp32c5", feature = "esp32s31", feature = "esp32")))]
compile_error!("choose a chip: --features esp32c5, esp32s31 or esp32");
#[cfg(all(feature = "esp32", any(feature = "programs", feature = "tailscale")))]
compile_error!("the classic ESP32 has no RAM to spare for programs or Tailscale");
#[cfg(all(feature = "esp32", feature = "bluetooth"))]
compile_error!(
    "Bluetooth takes 64 kB of the classic ESP32's RAM, which it does not have. Build with --no-default-features"
);
#[cfg(all(feature = "psram", not(feature = "esp32s31")))]
compile_error!("external RAM is only set up for the ESP32-S31 (feature `psram`)");
