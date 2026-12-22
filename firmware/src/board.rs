//! What differs between boards: memory and pins.
//!
//! The pins are a starting point for a development board with a button and
//! something to switch. Change them to match the wiring.

/// Which chip, as releases name it.
#[cfg(feature = "esp32c5")]
pub const CHIP: hs_device::Chip = hs_device::Chip::C5;
#[cfg(feature = "esp32s31")]
pub const CHIP: hs_device::Chip = hs_device::Chip::S31;

/// Heap for the radio driver, the network stack and the device core.
///
/// One browser connection is about 110 kB of it. These figures leave room
/// for the radio and are estimates: nothing has measured them on a chip.
///
/// Bluetooth takes about 28 kB of the C5's RAM for good, most of it code
/// that has to run from there, and more of the S31's. Much of that comes out of the heap, so that
/// the stack does not bear all of it.
#[cfg(all(feature = "esp32c5", not(feature = "bluetooth")))]
pub const HEAP_BYTES: usize = 150 * 1024;
#[cfg(all(feature = "esp32c5", feature = "bluetooth"))]
pub const HEAP_BYTES: usize = 134 * 1024;
#[cfg(all(feature = "esp32s31", not(feature = "bluetooth"), not(feature = "psram")))]
pub const HEAP_BYTES: usize = 320 * 1024;
#[cfg(all(feature = "esp32s31", feature = "bluetooth", not(feature = "psram")))]
pub const HEAP_BYTES: usize = 256 * 1024;
/// With external RAM for the rest, internal memory is left to the product.
#[cfg(all(feature = "esp32s31", feature = "psram"))]
pub const HEAP_BYTES: usize = 160 * 1024;

/// How many browsers may be connected at once. Bounded by memory until the
/// heap is moved to external RAM.
#[cfg(feature = "esp32c5")]
pub const MAX_CONNECTIONS: usize = 1;
#[cfg(feature = "esp32s31")]
pub const MAX_CONNECTIONS: usize = 2;

/// Whether the board has an amplifier and speaker. Most products will not:
/// the device then answers a request with its light alone, and the browser
/// finds it on the network. With one, it also says how joining went.
pub const SPEAKER: bool = false;

/// The ways this board can be set up, which its QR code carries: by sound
/// if it has a microphone, over a Wi-Fi network of its own, and over
/// Bluetooth if that is built in. Leave out what the product does not have.
pub const ONBOARDING: hs_device::Onboarding = {
    use hs_device::Onboarding;
    let ways = Onboarding::SOUND.and(Onboarding::WIFI);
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
        flash: p.FLASH,
        timer: p.TIMG0,
        wifi: p.WIFI,
        #[cfg(feature = "bluetooth")]
        bluetooth: p.BT,
        rng: p.RNG,
        adc1: p.ADC1,
        psram: None,
    }
}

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
/// The microphone and the amplifier each get their own clock pins, so
/// neither depends on how the other is wired.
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
        flash: p.FLASH,
        timer: p.TIMG0,
        wifi: p.WIFI,
        #[cfg(feature = "bluetooth")]
        bluetooth: p.BT,
        rng: p.RNG,
        adc1: p.ADC1,
        psram: None,
    }
}

#[cfg(not(any(feature = "esp32c5", feature = "esp32s31")))]
compile_error!("choose a chip: --features esp32c5 or --features esp32s31");
