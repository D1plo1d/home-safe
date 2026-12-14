//! Bytes to audio.

use alloc::vec::Vec;

use crate::dsp::{cos_q15, phase_step, sin_q15};
use crate::profile::{
    BAR, BEAT, CLOSE_BASS, CLOSE_CHORD, CLOSE_HELD, CLOSE_SYMBOLS, CLOSE_TUNE, Free, LEAD_IN,
    MIN_SAMPLE_RATE, Note, PREAMBLE_SYMBOLS, RAMP_S, SYNC, VOICES, chord_at, note_hz,
    period_samples, tune_at,
};
use crate::{Error, frame};

/// Fractional bits in sample positions.
const POS_BITS: u32 = 16;
/// Notes that can sound in one symbol: the bass, the tune and the data's.
const PARTS: usize = 2 + VOICES;

// How loud each part is, in Q15 (32767 is full scale). With all of them
// sounding they add up to full scale. The curves are tables so that the
// browser's copy of this code carries no exponential or logarithm; the
// tests check them against the formulas.
/// Each of the two notes of the sync word.
const SYNC_LEVEL: i32 = 9830;
/// Each of the two notes of the lead-in.
const LEAD_IN_LEVEL: i32 = 6553;

/// The tune's notes are struck and ring, like a music box: how loud one is
/// each symbol after it was struck. 0.27 of full scale at the strike,
/// falling towards 0.35 of that with a time constant of seven symbols.
const BELL: [i32; 22] = [
    8847, 8082, 7418, 6843, 6344, 5912, 5537, 5212, 4930, 4686, 4475, 4291, 4132, 3994, 3875, 3771,
    3681, 3603, 3536, 3477, 3427, 3383,
];

/// The bass pulses twice a bar: how loud it is each symbol after a pulse.
/// 0.13 of full scale at the pulse, falling towards 0.55 of that with a
/// time constant of six symbols.
const PULSE: [i32; 22] = [
    4260, 3965, 3716, 3505, 3327, 3176, 3048, 2940, 2848, 2771, 2705, 2649, 2602, 2562, 2529, 2500,
    2476, 2456, 2438, 2424, 2411, 2401,
];

/// How loud each of the data's four notes is, by note: 0.15 of full scale
/// up to 1500 Hz, then a quarter less for each octave above it, so that the
/// top is not shrill, but never less than 0.55 of it.
const DATA_LEVEL: [(Note, i32); 18] = [
    (18, 4915),
    (25, 4915),
    (27, 4915),
    (30, 4915),
    (36, 4915),
    (40, 4915),
    (45, 4915),
    (50, 4843),
    (54, 4706),
    (60, 4519),
    (72, 4196),
    (80, 4009),
    (90, 3801),
    (100, 3614),
    (108, 3477),
    (120, 3291),
    (144, 2968),
    (160, 2781),
];

fn bell(age: usize) -> i32 {
    BELL[age.min(BELL.len() - 1)]
}

fn pulse(since: usize) -> i32 {
    PULSE[since.min(PULSE.len() - 1)]
}

fn data_level(note: Note) -> i32 {
    DATA_LEVEL
        .iter()
        .find(|&&(n, _)| n == note)
        .map_or(0, |&(_, level)| level)
}

/// One note for the length of one symbol, its loudness moving in a straight
/// line from the start of the symbol to the end.
#[derive(Clone, Copy, Default)]
struct Part {
    /// Oscillator step per sample. The phase is this times the number of
    /// the sample, counted from the start of the frame, so that the same
    /// note in consecutive symbols is one unbroken tone, whatever part
    /// plays it.
    step: u32,
    /// Loudness at the start and at the end, Q15.
    from: i32,
    to: i32,
}

/// Everything sounding in one symbol.
#[derive(Clone, Copy, Default)]
struct Sounding {
    parts: [Part; PARTS],
    len: usize,
}

impl Sounding {
    /// The sum of the parts at sample `n`, `progress` (Q15) of the way
    /// through the symbol. Within full scale, because the levels add up to
    /// no more than one.
    #[inline]
    fn value(&self, n: u32, progress: i32) -> i32 {
        let mut sum = 0;
        for part in &self.parts[..self.len] {
            let level = part.from + (((part.to - part.from) * progress) >> 15);
            sum += (sin_q15(part.step.wrapping_mul(n)) * level) >> 15;
        }
        sum
    }
}

/// Streams the audio for one frame, one sample at a time.
///
/// As an [`Iterator`] it yields `f32` samples in `-amplitude..=amplitude`
/// (default 0.8) for Web Audio. [`next_i16`](Self::next_i16) yields the same
/// signal as 16-bit samples without touching floating point, for a device's
/// DAC or I2S amplifier. The stream ends after the last symbol has faded out;
/// the caller is responsible for any surrounding silence.
pub struct Modulator {
    /// Header and body, a byte to a symbol.
    bytes: Vec<u8>,
    sample_rate: f32,
    /// Samples per symbol, Q16.
    period: u32,
    /// Samples of cross-fade, Q16.
    ramp: u32,
    /// Peak amplitude, Q15.
    amplitude: i32,
    /// Index of the symbol currently sounding.
    index: usize,
    /// Position within the current symbol, Q16 samples.
    pos: u32,
    /// Samples produced so far.
    n: u32,
    current: Sounding,
    /// The previous symbol, still fading out during the ramp.
    previous: Option<Sounding>,
}

impl Modulator {
    /// Prepares to transmit `payload` (1 to [`crate::MAX_PAYLOAD_LEN`] bytes).
    pub fn new(sample_rate: u32, payload: &[u8]) -> Result<Self, Error> {
        if sample_rate < MIN_SAMPLE_RATE {
            return Err(Error::SampleRate);
        }
        let bytes = frame::encode(payload)?;
        let sample_rate = sample_rate as f32;
        let q16 = |samples: f32| (samples * (1u32 << POS_BITS) as f32 + 0.5) as u32;
        let mut this = Self {
            bytes,
            sample_rate,
            period: q16(period_samples(sample_rate)),
            ramp: q16(RAMP_S * sample_rate),
            amplitude: (0.8 * 32768.0) as i32,
            index: 0,
            pos: 0,
            n: 0,
            current: Sounding::default(),
            previous: None,
        };
        this.current = this.sounding(0);
        Ok(this)
    }

    /// Sets the peak amplitude (clamped to `0.0..=1.0`).
    pub fn with_amplitude(mut self, amplitude: f32) -> Self {
        self.amplitude = (amplitude.clamp(0.0, 1.0) * 32767.0) as i32;
        self
    }

    /// Symbols in the whole frame: lead-in, sync word, data and close.
    fn symbols(&self) -> usize {
        PREAMBLE_SYMBOLS + self.bytes.len() + CLOSE_SYMBOLS
    }

    /// Total number of samples this modulator produces.
    pub fn total_samples(&self) -> usize {
        let total = self.symbols() as u64 * u64::from(self.period) + u64::from(self.ramp);
        total.div_ceil(1 << POS_BITS) as usize
    }

    /// Duration of the frame in seconds.
    pub fn duration_secs(&self) -> f32 {
        self.total_samples() as f32 / self.sample_rate
    }

    /// What sounds during symbol `index` of the frame.
    fn sounding(&self, index: usize) -> Sounding {
        let mut sounding = Sounding::default();
        let mut add = |note: Note, from: i32, to: i32| {
            sounding.parts[sounding.len] = Part {
                step: phase_step(note_hz(note), self.sample_rate),
                from,
                to,
            };
            sounding.len += 1;
        };
        if index < PREAMBLE_SYMBOLS {
            let (pair, level) = match index.checked_sub(LEAD_IN.len()) {
                None => (LEAD_IN[index], LEAD_IN_LEVEL),
                Some(sync) => (SYNC[sync], SYNC_LEVEL),
            };
            for note in pair {
                add(note, level, level);
            }
            return sounding;
        }
        let index = index - PREAMBLE_SYMBOLS;
        if let Some(&byte) = self.bytes.get(index) {
            // The bass pulses on the first and third beats. A new chord
            // starts at full; the pulse in the middle of a bar swells up to
            // it over one symbol.
            let since = index % (2 * BEAT);
            let swell = since == 0 && !index.is_multiple_of(BAR);
            add(
                chord_at(index).bass,
                pulse(if swell { 2 * BEAT } else { since }),
                pulse(since + 1),
            );
            let tune = tune_at(index);
            add(tune.note, bell(tune.age), bell(tune.age + 1));
            for note in Free::at(index).sounding(byte) {
                add(note, data_level(note), data_level(note));
            }
            return sounding;
        }
        let index = index - self.bytes.len();
        if index < CLOSE_SYMBOLS {
            add(CLOSE_BASS, pulse(index), pulse(index + 1));
            add(CLOSE_TUNE, bell(index), bell(index + 1));
            if index < CLOSE_HELD {
                for note in CLOSE_CHORD {
                    add(note, data_level(note), data_level(note));
                }
            }
        }
        sounding
    }

    /// The next sample as a signed 16-bit value, or `None` when the frame is
    /// over. Integer arithmetic only, but for each note's frequency, worked
    /// out once per symbol.
    pub fn next_i16(&mut self) -> Option<i16> {
        let ending = self.index >= self.symbols();
        if ending && (self.previous.is_none() || self.pos >= self.ramp) {
            return None;
        }

        // Raised-cosine cross-fade from the previous symbol into this one:
        // weight = (1 - cos(pi * pos / ramp)) / 2, in Q15. A note that
        // carries on is the same tone on both sides of the fade, so it is
        // not disturbed by it.
        let fade_in = if self.pos < self.ramp {
            let half_turn = ((u64::from(self.pos) << 31) / u64::from(self.ramp)) as u32;
            (32767 - cos_q15(half_turn)) / 2
        } else {
            self.previous = None;
            32767
        };
        let mut mix = 0i32;
        if !ending {
            let progress = ((u64::from(self.pos) << 15) / u64::from(self.period)) as i32;
            mix += (self.current.value(self.n, progress) * fade_in) >> 15;
        }
        if let Some(previous) = &self.previous {
            mix += (previous.value(self.n, 1 << 15) * (32767 - fade_in)) >> 15;
        }

        self.n = self.n.wrapping_add(1);
        self.pos += 1 << POS_BITS;
        if !ending && self.pos >= self.period {
            self.pos -= self.period;
            self.index += 1;
            self.previous = Some(self.current);
            self.current = self.sounding(self.index);
        }
        // `mix` is within ±32767; scale to ±amplitude.
        Some(((mix * self.amplitude) >> 15) as i16)
    }
}

impl Iterator for Modulator {
    type Item = f32;

    fn next(&mut self) -> Option<f32> {
        self.next_i16().map(|s| f32::from(s) / 32768.0)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.total_samples()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_and_amplitude() {
        for rate in [16_000u32, 22_050, 44_100, 48_000] {
            let m = Modulator::new(rate, &[0xa5; 40]).unwrap();
            let expected = m.total_samples();
            let samples: Vec<f32> = m.collect();
            assert!(
                samples.len().abs_diff(expected) <= 1,
                "{rate}: {} vs {expected}",
                samples.len()
            );
            let peak = samples.iter().fold(0.0f32, |p, s| p.max(s.abs()));
            assert!(peak <= 0.8 + 1e-3, "{rate}: peak {peak}");
            assert!(peak > 0.4, "{rate}: peak {peak}");
            // Starts and ends at (near) silence: no clicks.
            assert!(samples[0].abs() < 1e-3);
            assert!(samples[samples.len() - 1].abs() < 0.02);
        }
    }

    #[test]
    fn integer_and_float_outputs_are_the_same_signal() {
        let mut ints = Modulator::new(16_000, b"same").unwrap();
        let floats = Modulator::new(16_000, b"same").unwrap();
        for f in floats {
            assert_eq!(f, f32::from(ints.next_i16().unwrap()) / 32768.0);
        }
        assert_eq!(ints.next_i16(), None);
    }

    #[test]
    fn the_parts_fit_in_full_scale_together() {
        // Loudest moment of each, all at once.
        let loudest_data = DATA_LEVEL.iter().map(|&(_, level)| level).max().unwrap();
        assert!(4 * loudest_data + BELL[0] + PULSE[0] <= 32767);
        const { assert!(2 * SYNC_LEVEL <= 32767) };
    }

    #[test]
    fn the_loudness_tables_follow_their_formulas() {
        let q15 = |level: f32| libm::roundf(level * 32767.0) as i32;
        for (age, &level) in BELL.iter().enumerate() {
            let formula = 0.27 * (0.35 + 0.65 * libm::expf(-(age as f32) / 7.0));
            assert!((level - q15(formula)).abs() <= 1, "bell {age}");
        }
        for (since, &level) in PULSE.iter().enumerate() {
            let formula = 0.13 * (0.55 + 0.45 * libm::expf(-(since as f32) / 6.0));
            assert!((level - q15(formula)).abs() <= 1, "pulse {since}");
        }
        for (note, level) in DATA_LEVEL {
            let octaves_above = libm::log2f(note_hz(note) / 1500.0);
            let taper = if octaves_above <= 0.0 {
                1.0
            } else {
                (1.0 - 0.25 * octaves_above).max(0.55)
            };
            assert!((level - q15(0.15 * taper)).abs() <= 1, "note {note}");
        }
        // Long enough for the longest note of the tune and for the close.
        assert!(BELL.len() > 2 * BEAT && PULSE.len() > 2 * BEAT);
        assert!(BELL.len() > CLOSE_SYMBOLS);
    }

    #[test]
    fn every_note_data_can_sound_has_a_loudness() {
        for index in 0..8 * BAR {
            for &note in Free::at(index).notes() {
                assert!(data_level(note) > 0, "note {note}");
            }
        }
        for note in CLOSE_CHORD {
            assert!(data_level(note) > 0, "note {note}");
        }
    }

    #[test]
    fn a_held_note_is_one_unbroken_tone() {
        // The lead-in is the same pair twice: across the join the signal
        // must be the plain sum of two sines, with no dip or bump.
        let rate = 48_000u32;
        let audio: Vec<f32> = Modulator::new(rate, b"x").unwrap().collect();
        let period = (period_samples(rate as f32)) as usize;
        let expected = |n: usize| {
            LEAD_IN[0]
                .iter()
                .map(|&note| {
                    libm::sinf(2.0 * core::f32::consts::PI * note_hz(note) * n as f32 / rate as f32)
                })
                .sum::<f32>()
                * (LEAD_IN_LEVEL as f32 / 32767.0)
                * 0.8
        };
        for (n, &sample) in audio
            .iter()
            .enumerate()
            .take(period + 400)
            .skip(period - 200)
        {
            assert!((sample - expected(n)).abs() < 0.004, "sample {n}");
        }
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(Modulator::new(8_000, b"x").err(), Some(Error::SampleRate));
        assert_eq!(
            Modulator::new(48_000, b"").err(),
            Some(Error::PayloadLength)
        );
    }
}
