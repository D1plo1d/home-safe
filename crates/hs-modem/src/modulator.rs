//! Bytes to audio.

use alloc::vec::Vec;

use crate::dsp::{cos_q15, phase_step, sin_q15};
use crate::profile::{
    INTRO, MIN_SAMPLE_RATE, OUTRO, RAMP_S, SUB_BANDS, Symbol, VOICE_LEVEL, period_samples, tone_hz,
};
use crate::{Error, frame};

/// Fractional bits in sample positions.
const POS_BITS: u32 = 16;

/// The oscillators of one symbol: one tone per sub-band.
#[derive(Clone, Copy, Default)]
struct Voices {
    phase: [u32; SUB_BANDS],
    step: [u32; SUB_BANDS],
}

impl Voices {
    /// Sum of the tones, each at full scale (so within `±SUB_BANDS * 32767`).
    #[inline]
    fn next(&mut self) -> i32 {
        let mut sum = 0;
        for ((phase, step), level) in self.phase.iter_mut().zip(self.step).zip(VOICE_LEVEL) {
            sum += (sin_q15(*phase) * level) >> 15;
            *phase = phase.wrapping_add(step);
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
    symbols: Vec<Symbol>,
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
    current: Voices,
    /// The previous symbol, still fading out during the ramp.
    previous: Option<Voices>,
}

impl Modulator {
    /// Prepares to transmit `payload` (1 to [`crate::MAX_PAYLOAD_LEN`] bytes).
    pub fn new(sample_rate: u32, payload: &[u8]) -> Result<Self, Error> {
        if sample_rate < MIN_SAMPLE_RATE {
            return Err(Error::SampleRate);
        }
        // A few chords before and after, for whoever is listening. The
        // receiver only looks for the sync word and ignores them.
        let mut symbols = INTRO.to_vec();
        symbols.extend(frame::encode(payload)?);
        symbols.extend_from_slice(&OUTRO);
        let sample_rate = sample_rate as f32;
        let q16 = |samples: f32| (samples * (1u32 << POS_BITS) as f32 + 0.5) as u32;
        let mut this = Self {
            symbols,
            sample_rate,
            period: q16(period_samples(sample_rate)),
            ramp: q16(RAMP_S * sample_rate),
            amplitude: (0.8 * 32768.0) as i32,
            index: 0,
            pos: 0,
            current: Voices::default(),
            previous: None,
        };
        this.current = this.voices(0, None);
        Ok(this)
    }

    /// Sets the peak amplitude (clamped to `0.0..=1.0`).
    pub fn with_amplitude(mut self, amplitude: f32) -> Self {
        self.amplitude = (amplitude.clamp(0.0, 1.0) * 32767.0) as i32;
        self
    }

    /// Total number of samples this modulator produces.
    pub fn total_samples(&self) -> usize {
        let total = self.symbols.len() as u64 * u64::from(self.period) + u64::from(self.ramp);
        total.div_ceil(1 << POS_BITS) as usize
    }

    /// Duration of the frame in seconds.
    pub fn duration_secs(&self) -> f32 {
        self.total_samples() as f32 / self.sample_rate
    }

    /// The notes of symbol `index`. A voice that keeps the note it had in
    /// `before` carries on where it was, so a held note is one unbroken
    /// tone and not two that fade across each other.
    fn voices(&self, index: usize, before: Option<&Voices>) -> Voices {
        let mut v = Voices::default();
        if let Some(symbol) = self.symbols.get(index) {
            for (band, step) in v.step.iter_mut().enumerate() {
                *step = phase_step(tone_hz(band, symbol[band]), self.sample_rate);
                if let Some(before) = before
                    && before.step[band] == *step
                {
                    v.phase[band] = before.phase[band];
                }
            }
        }
        v
    }

    /// The next sample as a signed 16-bit value, or `None` when the frame is
    /// over. Integer arithmetic only.
    pub fn next_i16(&mut self) -> Option<i16> {
        let ending = self.index >= self.symbols.len();
        if ending && (self.previous.is_none() || self.pos >= self.ramp) {
            return None;
        }

        // Raised-cosine cross-fade from the previous symbol into this one:
        // weight = (1 - cos(pi * pos / ramp)) / 2, in Q15.
        let fade_in = if self.pos < self.ramp {
            let half_turn = ((u64::from(self.pos) << 31) / u64::from(self.ramp)) as u32;
            (32767 - cos_q15(half_turn)) / 2
        } else {
            self.previous = None;
            32767
        };
        // The voices' levels add up to full scale, so each sum is within
        // one tone's range and the products below stay inside 32 bits.
        let mut mix = 0i32;
        if !ending {
            mix += (self.current.next() * fade_in) >> 15;
        }
        if let Some(previous) = &mut self.previous {
            mix += (previous.next() * (32767 - fade_in)) >> 15;
        }

        self.pos += 1 << POS_BITS;
        if !ending && self.pos >= self.period {
            self.pos -= self.period;
            self.index += 1;
            let next = self.voices(self.index, Some(&self.current));
            self.previous = Some(self.current);
            self.current = next;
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
    fn rejects_bad_input() {
        assert_eq!(Modulator::new(8_000, b"x").err(), Some(Error::SampleRate));
        assert_eq!(
            Modulator::new(48_000, b"").err(),
            Some(Error::PayloadLength)
        );
    }
}
