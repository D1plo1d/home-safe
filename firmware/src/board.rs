//! What differs between boards: memory and pins.
//!
//! The pins are a starting point for a development board with a button and
//! something to switch. Change them to match the wiring.

/// Heap for the radio driver, the network stack and the device core.
///
/// One browser connection is about 110 kB of it. These figures leave room
/// for the radio and are estimates: nothing has measured them on a chip.
#[cfg(feature = "esp32c5")]
pub const HEAP_BYTES: usize = 150 * 1024;
#[cfg(feature = "esp32s31")]
pub const HEAP_BYTES: usize = 320 * 1024;

/// How many browsers may be connected at once. Bounded by memory until the
/// heap is moved to external RAM.
#[cfg(feature = "esp32c5")]
pub const MAX_CONNECTIONS: usize = 1;
#[cfg(feature = "esp32s31")]
pub const MAX_CONNECTIONS: usize = 2;

/// Names the board's pins. Each use takes the pin out of `$peripherals`.
///
/// - `output`: drives whatever the device switches.
/// - `button`: pulled low when pressed. A press flips the output.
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
