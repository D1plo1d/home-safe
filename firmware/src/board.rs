//! What differs between boards: memory and pins.
//!
//! The pins are a starting point for a development board with a button and
//! something to switch. Change them to match the wiring.

/// Which chip, as releases name it.
#[cfg(feature = "esp32c5")]
pub const CHIP: hs_device::Chip = hs_device::Chip::C5;
#[cfg(feature = "esp32s31")]
pub const CHIP: hs_device::Chip = hs_device::Chip::S31;
#[cfg(feature = "esp32p4")]
pub const CHIP: hs_device::Chip = hs_device::Chip::P4;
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
/// The camera's encoder needs 160 kB of it for pictures of 1920 dots across. There is no
/// radio that would.
#[cfg(feature = "esp32p4")]
pub const HEAP_BYTES: usize = 224 * 1024;
#[cfg(feature = "esp32")]
pub const HEAP_BYTES: usize = 71 * 1024;

/// More heap, in the memory the bootloader and the ROM have finished with.
#[cfg(not(any(feature = "esp32", feature = "esp32p4")))]
pub const RECLAIMED_HEAP_BYTES: usize = 64 * 1024;
#[cfg(feature = "esp32p4")]
pub const RECLAIMED_HEAP_BYTES: usize = 60 * 1024;
#[cfg(feature = "esp32")]
pub const RECLAIMED_HEAP_BYTES: usize = 96 * 1024;

/// Room for packets waiting to be handled, and to be sent.
#[cfg(not(any(feature = "esp32", feature = "esp32p4")))]
pub const PACKET_BYTES: usize = 6000;
#[cfg(feature = "esp32p4")]
pub const PACKET_BYTES: usize = 12_000;
#[cfg(feature = "esp32")]
pub const PACKET_BYTES: usize = 4500;

/// How many browsers may be connected at once. Bounded by memory until the
/// heap is moved to external RAM.
#[cfg(not(any(feature = "esp32s31", feature = "esp32p4")))]
pub const MAX_CONNECTIONS: usize = 1;
#[cfg(feature = "esp32s31")]
pub const MAX_CONNECTIONS: usize = 2;
#[cfg(feature = "esp32p4")]
pub const MAX_CONNECTIONS: usize = 4;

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
#[cfg(any(feature = "esp32s31", feature = "esp32p4"))]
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
#[cfg(all(feature = "sd-card", any(feature = "esp32s31", feature = "esp32p4")))]
pub const CARD_BYTES: u32 = 12 * 1024 * 1024;

/// How much of the card is for pieces of the fleet's files, so that they outlive the
/// devices they are from (feature `files`; `docs/protocols/files.md`). It is taken as
/// files come, and what else is on the card may take it first.
#[cfg(all(feature = "sd-card", feature = "files", feature = "esp32c5"))]
pub const DEPOT: hs_device::DepotRoom = hs_device::DepotRoom {
    bytes: 512 * 1024 * 1024,
    files: 64,
};
#[cfg(all(
    feature = "sd-card",
    feature = "files",
    any(feature = "esp32s31", feature = "esp32p4")
))]
pub const DEPOT: hs_device::DepotRoom = hs_device::DepotRoom {
    bytes: 2048 * 1024 * 1024,
    files: 256,
};

/// The logs of people's vaults on the card (`docs/protocols/vault.md`), for which 4 MB of flash
/// have no room.
/// An entry takes about 120 bytes of memory, and a log is some ten of them.
#[cfg(all(feature = "sd-card", not(feature = "flash-4mb"), feature = "esp32c5"))]
pub const VAULTS: hs_device::VaultRoom = hs_device::VaultRoom {
    logs: 8,
    entries: 96,
};
#[cfg(all(
    feature = "sd-card",
    not(feature = "flash-4mb"),
    any(feature = "esp32s31", feature = "esp32p4")
))]
pub const VAULTS: hs_device::VaultRoom = hs_device::VaultRoom {
    logs: 32,
    entries: 384,
};

/// Whether the board has an amplifier and speaker. Most products will not:
/// the device then answers a request with its light alone, and the browser
/// finds it on the network. With one, it also says how joining went.
pub const SPEAKER: bool = false;

/// The ways this board can be set up, which its QR code carries: by sound
/// if it has a microphone, over a Wi-Fi network of its own, and, if they are
/// built in, over Bluetooth and through a device near it. Leave out what the
/// product does not have.
///
/// The ESP32-P4 is on a network by its cable.
#[cfg(feature = "esp32p4")]
pub const ONBOARDING: hs_device::Onboarding = hs_device::Onboarding::CABLE;
#[cfg(not(feature = "esp32p4"))]
pub const ONBOARDING: hs_device::Onboarding = {
    use hs_device::Onboarding;
    let ways = Onboarding::SOUND.and(Onboarding::WIFI);
    let ways = if cfg!(feature = "ethernet") {
        ways.and(Onboarding::CABLE)
    } else {
        ways
    };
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

/// The same, and what this chip has for a camera.
#[cfg(any(feature = "esp32s31", feature = "esp32p4"))]
pub fn parts(p: esp_hal::peripherals::Peripherals) -> crate::Parts {
    parts_and_eye(p).0
}

/// What a camera is on: the USB port, which has pins of its own.
#[cfg(feature = "esp32s31")]
pub type Eye = esp_hal::peripherals::USB_HS<'static>;
/// What a camera is on: the wires that its sensor is told things by, and the USB port that it
/// can be a webcam on. That one and the camera port have pins of their own.
#[cfg(feature = "esp32p4")]
pub struct Eye {
    pub i2c: esp_hal::peripherals::I2C0<'static>,
    pub data: esp_hal::gpio::AnyPin<'static>,
    pub clock: esp_hal::gpio::AnyPin<'static>,
    pub usb: esp_hal::peripherals::USB_HS<'static>,
}

/// See [`parts`] and [`Eye`].
#[cfg(feature = "esp32s31")]
pub fn parts_and_eye(p: esp_hal::peripherals::Peripherals) -> (crate::Parts, Eye) {
    // With a socket for a network cable, the pins are those of Espressif's
    // ESP32-S31-Function-CoreBoard-1: the cable has 5 to 19, and all else is on its header.
    #[cfg(feature = "ethernet")]
    let cable = crate::wired::Port {
        ethernet: p.ETH,
        wires: crate::wired::Wires::Rgmii {
            rx_clock: p.GPIO14,
            rx_control: p.GPIO15,
            rx: (p.GPIO19, p.GPIO18, p.GPIO17, p.GPIO16),
            tx_clock: p.GPIO13,
            tx_control: p.GPIO12,
            tx: (p.GPIO8, p.GPIO9, p.GPIO10, p.GPIO11),
        },
        control: (p.GPIO5.into(), p.GPIO6.into()),
        reset: p.GPIO7.into(),
        by_product: false,
    };
    #[cfg(feature = "ethernet")]
    let (output, button, light, microphone, speaker) = (
        p.GPIO42.into(),
        p.GPIO61.into(),
        [p.GPIO43.into(), p.GPIO44.into(), p.GPIO45.into()],
        [p.GPIO46.into(), p.GPIO47.into(), p.GPIO48.into()],
        [p.GPIO38.into(), p.GPIO39.into(), p.GPIO40.into()],
    );
    #[cfg(not(feature = "ethernet"))]
    let (output, button, light, microphone, speaker) = (
        p.GPIO10.into(),
        p.GPIO9.into(),
        [p.GPIO11.into(), p.GPIO12.into(), p.GPIO13.into()],
        [p.GPIO2.into(), p.GPIO3.into(), p.GPIO4.into()],
        [p.GPIO5.into(), p.GPIO6.into(), p.GPIO7.into()],
    );
    #[cfg(all(feature = "sd-card", feature = "ethernet"))]
    let (clock, to, from, select) = (
        p.GPIO20.into(),
        p.GPIO21.into(),
        p.GPIO22.into(),
        p.GPIO23.into(),
    );
    #[cfg(all(feature = "sd-card", not(feature = "ethernet")))]
    let (clock, to, from, select) = (
        p.GPIO14.into(),
        p.GPIO15.into(),
        p.GPIO16.into(),
        p.GPIO17.into(),
    );
    let parts = crate::Parts {
        output,
        button,
        light,
        sound: Some(crate::Sound {
            i2s: p.I2S0,
            dma: p.DMA_CH0,
            microphone,
            speaker,
        }),
        #[cfg(feature = "sd-card")]
        card: Some(crate::CardHolder {
            spi: p.SPI2,
            clock,
            to,
            from,
            select,
        }),
        flash: p.FLASH,
        timer: p.TIMG0,
        wifi: p.WIFI,
        #[cfg(feature = "ethernet")]
        cable: Some(cable),
        // Whoever has a use for the port puts it here.
        #[cfg(feature = "usb-cable")]
        usb: None,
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
    };
    (parts, p.USB_HS)
}

/// The same for this chip, on a board that follows Espressif's own (ESP32-P4-Function-EV) in
/// how the cable's chip and the SD card are wired, as Waveshare's ESP32-P4-ETH, -NANO and
/// -WIFI6-POE-ETH do. The button and the light are wherever there are free pins, on the
/// header.
#[cfg(feature = "esp32p4")]
pub fn parts_and_eye(p: esp_hal::peripherals::Peripherals) -> (crate::Parts, Eye) {
    #[cfg(feature = "sd-card")]
    card_power(p.GPIO45);
    // Where those boards have the connector for a camera.
    let eye = Eye {
        i2c: p.I2C0,
        data: p.GPIO7.into(),
        clock: p.GPIO8.into(),
        usb: p.USB_HS,
    };
    let parts = crate::Parts {
        output: p.GPIO4.into(),
        button: p.GPIO5.into(),
        light: [p.GPIO20.into(), p.GPIO21.into(), p.GPIO22.into()],
        sound: None,
        // Four of the six wires that the holder has: enough for two megabytes a second.
        #[cfg(feature = "sd-card")]
        card: Some(crate::CardHolder {
            spi: p.SPI2,
            clock: p.GPIO43.into(),
            to: p.GPIO44.into(),
            from: p.GPIO39.into(),
            select: p.GPIO42.into(),
        }),
        flash: p.FLASH,
        timer: p.TIMG0,
        cable: crate::network::Port {
            ethernet: p.ETH,
            clock: p.GPIO50,
            receive: (p.GPIO29, p.GPIO30, p.GPIO28),
            send: (p.GPIO34, p.GPIO35, p.GPIO49),
            control: (p.GPIO31, p.GPIO52),
            reset: p.GPIO51.into(),
        },
        rng: p.RNG,
        adc1: p.ADC1,
        #[cfg(feature = "psram")]
        psram: p.PSRAM,
    };
    (parts, eye)
}

/// The card, and the chip's pins to it, get their power from the chip's fourth regulator;
/// Waveshare's boards have a switch on the way, which is on while GPIO45 is low.
#[cfg(all(feature = "esp32p4", feature = "sd-card"))]
fn card_power(switch: esp_hal::peripherals::GPIO45<'static>) {
    use esp_hal::gpio::{Level, Output, OutputConfig};
    // As esp-hal does it for its own driver of such cards (`sdmmc/esp32p4.rs`): 3.3 volts,
    // slowly at first.
    let power = esp_hal::peripherals::PMU::regs();
    power.ext_ldo_p1_0p2a_ana().modify(|_, w| {
        w.ana_0p2a_en_cur_lim_1().set_bit();
        w.ana_0p2a_en_vdet_1().set_bit()
    });
    power.ext_ldo_p1_0p2a().modify(|_, w| {
        w._0p2a_force_tieh_sel_1().set_bit();
        // SAFETY: the first of the ways to choose how many volts.
        unsafe { w._0p2a_tieh_sel_1().bits(0) };
        w._0p2a_tieh_1().set_bit();
        w._0p2a_xpd_1().set_bit()
    });
    let switch = Output::new(switch, Level::Low, OutputConfig::default());
    core::mem::forget(switch);
    esp_hal::delay::Delay::new().delay_millis(2);
    power
        .ext_ldo_p1_0p2a_ana()
        .modify(|_, w| w.ana_0p2a_en_cur_lim_1().clear_bit());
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

#[cfg(not(any(
    feature = "esp32c5",
    feature = "esp32s31",
    feature = "esp32p4",
    feature = "esp32"
)))]
compile_error!("choose a chip: --features esp32c5, esp32s31, esp32p4 or esp32");
#[cfg(all(feature = "esp32", any(feature = "programs", feature = "tailscale")))]
compile_error!("the classic ESP32 has no RAM to spare for programs or Tailscale");
#[cfg(all(feature = "esp32", feature = "bluetooth"))]
compile_error!(
    "Bluetooth takes 64 kB of the classic ESP32's RAM, which it does not have. Build with --no-default-features"
);
#[cfg(all(feature = "psram", not(any(feature = "esp32s31", feature = "esp32p4"))))]
compile_error!("external RAM is only set up for the ESP32-S31 and ESP32-P4 (feature `psram`)");
