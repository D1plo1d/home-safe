//! Bytes to audio.

use alloc::vec::Vec;
use core::f32::consts::PI;

use crate::profile::{MIN_SAMPLE_RATE, RAMP_S, SUB_BANDS, Symbol, period_samples, tone_hz};
use crate::{Error, frame};

/// One sine oscillator. Phase is kept in cycles and wrapped every sample so
/// precision does not degrade over a long frame.
#[derive(Clone, Copy, Default)]
struct Oscillator {
    phase: f32,
    step: f32,
}

impl Oscillator {
    fn next(&mut self) -> f32 {
        let s = libm::sinf(2.0 * PI * self.phase);
        self.phase += self.step;
        if self.phase >= 1.0 {
            self.phase -= 1.0;
        }
        s
    }
}

type Voices = [Oscillator; SUB_BANDS];

/// Streams the audio for one frame, one sample at a time.
///
/// Samples are in `-amplitude..=amplitude` (default 0.8) at the sample rate
/// given to [`Modulator::new`]. The iterator ends after the last symbol has
/// faded out; the caller is responsible for any surrounding silence.
pub struct Modulator {
    symbols: Vec<Symbol>,
    sample_rate: f32,
    period: f32,
    ramp: f32,
    amplitude: f32,
    /// Index of the symbol currently sounding.
    index: usize,
    /// Position within the current symbol, in samples.
    pos: f32,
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
        let symbols = frame::encode(payload)?;
        let sample_rate = sample_rate as f32;
        let mut this = Self {
            symbols,
            sample_rate,
            period: period_samples(sample_rate),
            ramp: RAMP_S * sample_rate,
            amplitude: 0.8,
            index: 0,
            pos: 0.0,
            current: Voices::default(),
            previous: None,
        };
        this.current = this.voices(0);
        Ok(this)
    }

    /// Sets the peak amplitude (clamped to `0.0..=1.0`).
    pub fn with_amplitude(mut self, amplitude: f32) -> Self {
        self.amplitude = amplitude.clamp(0.0, 1.0);
        self
    }

    /// Total number of samples this modulator produces.
    pub fn total_samples(&self) -> usize {
        libm::ceilf(self.symbols.len() as f32 * self.period + self.ramp) as usize
    }

    /// Duration of the frame in seconds.
    pub fn duration_secs(&self) -> f32 {
        self.total_samples() as f32 / self.sample_rate
    }

    fn voices(&self, index: usize) -> Voices {
        let mut v = Voices::default();
        if let Some(symbol) = self.symbols.get(index) {
            for (band, osc) in v.iter_mut().enumerate() {
                osc.step = tone_hz(band, symbol[band]) / self.sample_rate;
            }
        }
        v
    }
}

fn mix(voices: &mut Voices) -> f32 {
    voices.iter_mut().map(Oscillator::next).sum()
}

impl Iterator for Modulator {
    type Item = f32;

    fn next(&mut self) -> Option<f32> {
        let ending = self.index >= self.symbols.len();
        if ending && (self.previous.is_none() || self.pos >= self.ramp) {
            return None;
        }

        // Raised-cosine cross-fade from the previous symbol into this one.
        let fade_in = if self.pos < self.ramp {
            0.5 - 0.5 * libm::cosf(PI * self.pos / self.ramp)
        } else {
            self.previous = None;
            1.0
        };
        let mut sample = 0.0;
        if !ending {
            sample += fade_in * mix(&mut self.current);
        }
        if let Some(previous) = &mut self.previous {
            sample += (1.0 - fade_in) * mix(previous);
        }

        self.pos += 1.0;
        if !ending && self.pos >= self.period {
            self.pos -= self.period;
            self.index += 1;
            self.previous = Some(self.current);
            self.current = self.voices(self.index);
        }
        Some(sample * self.amplitude / SUB_BANDS as f32)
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
    fn rejects_bad_input() {
        assert_eq!(Modulator::new(8_000, b"x").err(), Some(Error::SampleRate));
        assert_eq!(
            Modulator::new(48_000, b"").err(),
            Some(Error::PayloadLength)
        );
    }
}
