//! A data-over-sound modem for Home Secure provisioning.
//!
//! A phone and a factory-fresh device share no network, but one has a speaker
//! and the other a microphone. This crate turns short byte frames into audio
//! and back, in both directions, with the same code on both ends.
//!
//! # Signal design
//!
//! * **A short piece of music.** Two chords alternate, a bass and a tune
//!   play over them, and the data is the accompaniment: in every symbol,
//!   four of the current chord's twelve notes sound, and which four is one
//!   byte. The receiver knows the piece, so it knows the chord and which
//!   note the tune is on, and only ever asks "which four of the others are
//!   loudest together". That makes it indifferent to volume, AGC and the
//!   uneven frequency response of phone speakers and MEMS microphones. The
//!   notes run from 560 Hz to 5 kHz; the piece is in the Dorian mode, in
//!   just intonation, which puts every note on a frequency the receiver
//!   can separate exactly. See the `profile` module's source for the score.
//! * **40 ms symbols** (32 ms integration + 8 ms guard), 200 bit/s raw. The
//!   guard absorbs room echo and makes symbol timing uncritical.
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
