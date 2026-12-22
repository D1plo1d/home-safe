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

/// Heap for the radio driver, the network stack and the device core.
///
/// One browser connection is about 110 kB of it. These figures leave room
/// for the radio and are estimates: nothing has measured them on a chip.
///
/// Bluetooth takes about 28 kB of the C5's RAM for good, most of it code
/// that has to run from there, and more of the S31's. Much of that comes out of the heap, so that
/// the stack does not bear all of it.
///
/// The classic ESP32 has the least: its connections are smaller (feature
/// `compact` of `hs-device`), and what is left after this heap is the
/// stack, which the cryptography needs about 60 kB of. See README.md,
/// "Memory on the classic ESP32", before changing it.
#[cfg(all(feature = "esp32c5", not(feature = "bluetooth")))]
pub const HEAP_BYTES: usize = 150 * 1024;
#[cfg(all(feature = "esp32c5", feature = "bluetooth"))]
pub const HEAP_BYTES: usize = 134 * 1024;
#[cfg(all(feature = "esp32s31", not(feature = "bluetooth")))]
pub const HEAP_BYTES: usize = 320 * 1024;
#[cfg(all(feature = "esp32s31", feature = "bluetooth"))]
pub const HEAP_BYTES: usize = 256 * 1024;
#[cfg(feature = "esp32")]
pub const HEAP_BYTES: usize = 66 * 1024;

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
/// the card sets how many, until the heap is moved to external RAM. Like
/// the rest here, estimates.
#[cfg(feature = "esp32c5")]
pub const ROOM: hs_device::Room = hs_device::Room {
    memory: 12 * 1024,
    copies: 48,
    largest: 12 * 1024,
};
#[cfg(feature = "esp32s31")]
pub const ROOM: hs_device::Room = hs_device::Room {
    memory: 32 * 1024,
    copies: 128,
    largest: 24 * 1024,
};

/// The classic ESP32 cannot be in a fleet, for lack of stack, so it has
/// nobody to keep anything for.
#[cfg(feature = "esp32")]
pub const ROOM: hs_device::Room = hs_device::Room {
    memory: 0,
    copies: 0,
    largest: 0,
};

/// How large the file on an SD card may grow: enough for as many of the
/// largest things as may be kept, with the room that moving them about
/// takes. The larger, the longer a start takes, which looks through it all.
#[cfg(all(feature = "sd-card", feature = "esp32c5"))]
pub const CARD_BYTES: u32 = 4 * 1024 * 1024;
#[cfg(all(feature = "sd-card", feature = "esp32s31"))]
pub const CARD_BYTES: u32 = 12 * 1024 * 1024;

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

/// Names the board's pins. Each use takes the pin out of `$peripherals`.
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
macro_rules! pin {
    ($peripherals:ident, output) => {
        $peripherals.GPIO10
    };
    ($peripherals:ident, button) => {
        $peripherals.GPIO28
    };
    ($peripherals:ident, light_red) => {
        $peripherals.GPIO23
    };
    ($peripherals:ident, light_green) => {
        $peripherals.GPIO24
    };
    ($peripherals:ident, light_blue) => {
        $peripherals.GPIO25
    };
    ($peripherals:ident, mic_clock) => {
        $peripherals.GPIO2
    };
    ($peripherals:ident, mic_select) => {
        $peripherals.GPIO3
    };
    ($peripherals:ident, mic_data) => {
        $peripherals.GPIO4
    };
    ($peripherals:ident, amp_clock) => {
        $peripherals.GPIO5
    };
    ($peripherals:ident, amp_select) => {
        $peripherals.GPIO6
    };
    ($peripherals:ident, amp_data) => {
        $peripherals.GPIO7
    };
    ($peripherals:ident, card_clock) => {
        $peripherals.GPIO8
    };
    ($peripherals:ident, card_to) => {
        $peripherals.GPIO9
    };
    ($peripherals:ident, card_from) => {
        $peripherals.GPIO1
    };
    ($peripherals:ident, card_select) => {
        $peripherals.GPIO0
    };
}
#[cfg(feature = "esp32s31")]
macro_rules! pin {
    ($peripherals:ident, output) => {
        $peripherals.GPIO10
    };
    ($peripherals:ident, button) => {
        $peripherals.GPIO9
    };
    ($peripherals:ident, light_red) => {
        $peripherals.GPIO11
    };
    ($peripherals:ident, light_green) => {
        $peripherals.GPIO12
    };
    ($peripherals:ident, light_blue) => {
        $peripherals.GPIO13
    };
    ($peripherals:ident, mic_clock) => {
        $peripherals.GPIO2
    };
    ($peripherals:ident, mic_select) => {
        $peripherals.GPIO3
    };
    ($peripherals:ident, mic_data) => {
        $peripherals.GPIO4
    };
    ($peripherals:ident, amp_clock) => {
        $peripherals.GPIO5
    };
    ($peripherals:ident, amp_select) => {
        $peripherals.GPIO6
    };
    ($peripherals:ident, amp_data) => {
        $peripherals.GPIO7
    };
    ($peripherals:ident, card_clock) => {
        $peripherals.GPIO14
    };
    ($peripherals:ident, card_to) => {
        $peripherals.GPIO15
    };
    ($peripherals:ident, card_from) => {
        $peripherals.GPIO16
    };
    ($peripherals:ident, card_select) => {
        $peripherals.GPIO17
    };
}
/// An ESP32-WROOM-32D or -32E, by the pin names on its usual development
/// boards. GPIO6 to 11 are the module's own flash; 34 to 39 are only inputs;
/// 0, 2, 5, 12 and 15 are read at reset (12 sets the flash's voltage, and a
/// module that finds it high does not start), so of those only the BOOT
/// button's is used.
#[cfg(feature = "esp32")]
macro_rules! pin {
    ($peripherals:ident, output) => {
        $peripherals.GPIO23
    };
    ($peripherals:ident, button) => {
        $peripherals.GPIO0
    };
    ($peripherals:ident, light_red) => {
        $peripherals.GPIO25
    };
    ($peripherals:ident, light_green) => {
        $peripherals.GPIO26
    };
    ($peripherals:ident, light_blue) => {
        $peripherals.GPIO27
    };
    ($peripherals:ident, mic_clock) => {
        $peripherals.GPIO32
    };
    ($peripherals:ident, mic_select) => {
        $peripherals.GPIO33
    };
    ($peripherals:ident, mic_data) => {
        $peripherals.GPIO34
    };
    ($peripherals:ident, amp_clock) => {
        $peripherals.GPIO18
    };
    ($peripherals:ident, amp_select) => {
        $peripherals.GPIO19
    };
    ($peripherals:ident, amp_data) => {
        $peripherals.GPIO21
    };
}
pub(crate) use pin;

/// The sound unit and the channel that moves its samples.
///
/// The classic ESP32 has two sound units, and its source of true randomness
/// at start-up runs on the first, so sound is on the second.
#[cfg(not(feature = "esp32"))]
macro_rules! sound_unit {
    ($peripherals:ident) => {
        ($peripherals.I2S0, $peripherals.DMA_CH0)
    };
}
#[cfg(feature = "esp32")]
macro_rules! sound_unit {
    ($peripherals:ident) => {
        ($peripherals.I2S1, $peripherals.DMA_I2S1)
    };
}
pub(crate) use sound_unit;

/// Switches on the chip's own source of true randomness. It has to be off
/// again before sound or the radio start.
#[cfg(not(feature = "esp32"))]
macro_rules! randomness {
    ($peripherals:ident) => {
        esp_hal::rng::TrngSource::new($peripherals.RNG, $peripherals.ADC1)
    };
}
#[cfg(feature = "esp32")]
macro_rules! randomness {
    ($peripherals:ident) => {
        esp_hal::rng::TrngSource::new($peripherals.RNG, $peripherals.ADC1, $peripherals.I2S0)
    };
}
pub(crate) use randomness;

#[cfg(not(any(feature = "esp32c5", feature = "esp32s31", feature = "esp32")))]
compile_error!("choose a chip: --features esp32c5, esp32s31 or esp32");
#[cfg(all(feature = "esp32", any(feature = "programs", feature = "tailscale")))]
compile_error!("the classic ESP32 has no RAM to spare for programs or Tailscale");
#[cfg(all(feature = "esp32", feature = "bluetooth"))]
compile_error!(
    "Bluetooth takes 64 kB of the classic ESP32's RAM, which it does not have. Build with --no-default-features"
);
