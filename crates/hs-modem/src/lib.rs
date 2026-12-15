//! A data-over-sound modem for Home Secure provisioning.
//!
//! A phone and a factory-fresh device share no network, but one has a speaker
//! and the other a microphone. This crate turns short byte frames into audio
//! and back, in both directions, with the same code on both ends.
//!
//! # Signal design
//!
//! * **The hi-hat of a song.** The data is a hi-hat playing sixteenth notes
//!   at 125 beats a minute. Each hit is a short burst of twelve tones
//!   between 4.75 and 7 kHz, where the ear hears texture and not pitch. The
//!   band is cut into twelve slices of four tones; a hit sounds one tone
//!   from each, and which one is two bits: three bytes a hit, 200 bit/s
//!   raw. The receiver only ever asks "which of these four is loudest",
//!   which makes it indifferent to volume, AGC and the uneven frequency
//!   response of phone speakers and MEMS microphones. Every hit has the
//!   same shape, so there is no tune in the data to hear.
//! * **Room for the song.** Nothing below 4.4 kHz carries anything, and the
//!   receiver filters it out. Whoever sends is free to play a song there
//!   in time with the hi-hat (see [`score`] for the timing, and the
//!   `hs-song` crate for the one the app plays).
//! * **A count-in and an ending.** A frame opens with four hits that are
//!   always the same, which is what a receiver looks for. After the data
//!   the hi-hat plays out the bar and two more beats and closes on an open
//!   hit; [`Modulator::reply`] leaves the ending out.
//! * **Hits 120 ms apart**, of which the receiver integrates the first
//!   64 ms: a hit has died away before the next, which absorbs room echo.
//! * **Reed-Solomon** over GF(256) with roughly 25% parity, plus a CRC-16.
//! * **Sample-rate agnostic.** Everything is defined in hertz and seconds;
//!   a 48 kHz browser and a 16 kHz microcontroller interoperate.
//! * **Integer arithmetic.** The audio path works on 16-bit samples with
//!   table oscillators, so it needs no FPU. Float entry points exist for Web
//!   Audio and convert at the edge.
//!
//! The modem provides no secrecy or authenticity. Anyone in the room hears
//! it. Frames are expected to be sealed already (see `hs-provision`).
//!
//! # Status
//!
//! Validated against a simulated acoustic channel (noise, echo, resampling,
//! clock drift). Not yet tuned on real speakers and microphones.
//!
//! # Example
//!
//! ```
//! use hs_modem::{Demodulator, Modulator};
//!
//! let audio: Vec<f32> = Modulator::new(48_000, b"hello").unwrap().collect();
//!
//! let mut rx = Demodulator::new(48_000).unwrap();
//! rx.push(&audio);
//! rx.push(&[0.0; 4800]); // a little trailing silence
//! assert_eq!(rx.poll().unwrap().unwrap(), b"hello");
//! ```

#![no_std]

extern crate alloc;

mod demodulator;
mod dsp;
mod frame;
mod modulator;
mod profile;

pub use demodulator::{Demodulator, Progress};

/// The timing of the hi-hat, for whoever plays along with it.
///
/// A frame made by [`Modulator::new`] is a count-in of one beat, then
/// [`Modulator::bars`] whole bars of four beats, then an ending of two
/// beats, then one open hit left to ring.
pub mod score {
    use crate::profile;

    /// Seconds from one hit to the next: a sixteenth note.
    pub const HIT_S: f32 = profile::HIT_S;
    /// Hits in a beat.
    pub const BEAT_HITS: usize = profile::BEAT_HITS;
    /// Hits in a bar.
    pub const BAR_HITS: usize = profile::BAR_HITS;
    /// Hits in the count-in.
    pub const COUNT_IN_HITS: usize = profile::SYNC.len();
    /// Hits in the ending, before the open hit.
    pub const ENDING_HITS: usize = profile::ENDING_HITS;
    /// Seconds the open hit rings for.
    pub const OPEN_S: f32 = profile::OPEN_LENGTH_S;
    /// Nothing the modem plays or listens to is below this frequency.
    pub const FLOOR_HZ: f32 = 4400.0;
}
pub use frame::MAX_PAYLOAD_LEN;
pub use modulator::Modulator;
pub use profile::MIN_SAMPLE_RATE;

/// Modem errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The payload is empty or longer than [`MAX_PAYLOAD_LEN`].
    PayloadLength,
    /// The sample rate is below [`MIN_SAMPLE_RATE`].
    SampleRate,
    /// A frame was detected but had more errors than the code can correct.
    Corrupt,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::PayloadLength => "payload length out of range",
            Error::SampleRate => "sample rate too low",
            Error::Corrupt => "frame too corrupted to decode",
        })
    }
}

impl core::error::Error for Error {}
