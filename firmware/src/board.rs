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
#[cfg(all(feature = "esp32s31", not(feature = "bluetooth")))]
pub const HEAP_BYTES: usize = 320 * 1024;
#[cfg(all(feature = "esp32s31", feature = "bluetooth"))]
pub const HEAP_BYTES: usize = 256 * 1024;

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
}
pub(crate) use pin;

#[cfg(not(any(feature = "esp32c5", feature = "esp32s31")))]
compile_error!("choose a chip: --features esp32c5 or --features esp32s31");
