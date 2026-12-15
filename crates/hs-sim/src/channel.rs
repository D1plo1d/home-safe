//! A model of the acoustic path from a speaker to a microphone.
//!
//! It is not a room simulator. It applies, one at a time and controllably,
//! the impairments that break naive audio modems: echo, the two ends running
//! at different (and slightly wrong) sample rates, level changes, clipping,
//! low-frequency hum and broadband noise.

use crate::rng::SimRng;

/// One reflection: a delayed, attenuated copy of the signal.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Echo {
    /// Delay after the direct path, in seconds.
    pub delay_s: f32,
    /// Amplitude relative to the direct path.
    pub gain: f32,
}

/// Low-frequency interference such as mains hum.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Hum {
    /// Frequency in hertz.
    pub hz: f32,
    /// Amplitude in the receiver's full-scale units.
    pub amplitude: f32,
}

/// The acoustic path and the receiving sound card.
#[derive(Clone, Debug, PartialEq)]
pub struct Channel {
    /// Reflections added to the direct path.
    pub echoes: Vec<Echo>,
    /// Error of the receiver's sample clock relative to the transmitter's,
    /// in parts per million. Consumer audio crystals are within about 100.
    pub clock_ppm: f32,
    /// Linear gain of the direct path (distance, volume setting).
    pub gain: f32,
    /// Signal-to-noise ratio in dB, measured against the received signal
    /// power, with white noise across the receiver's whole band. `None` for
    /// a noiseless channel.
    pub snr_db: Option<f32>,
    /// White noise across the receiver's whole band at this level, in dB
    /// against full scale, however loud the signal is. This is the measure
    /// to compare two kinds of sound by: a room is as noisy as it is,
    /// whatever is played in it.
    pub noise_dbfs: Option<f32>,
    /// Hum added at the receiver.
    pub hum: Option<Hum>,
    /// Hard-clip level of the receiver's converter, if it saturates.
    pub clip: Option<f32>,
    /// Silence (noise only) before the signal, in seconds.
    pub lead_s: f32,
    /// Silence (noise only) after the signal, in seconds.
    pub tail_s: f32,
}

impl Default for Channel {
    fn default() -> Self {
        Self {
            echoes: Vec::new(),
            clock_ppm: 0.0,
            gain: 1.0,
            snr_db: None,
            noise_dbfs: None,
            hum: None,
            clip: None,
            lead_s: 0.25,
            tail_s: 0.25,
        }
    }
}

impl Channel {
    /// A small reverberant room: three reflections within 30 ms.
    pub fn small_room() -> Self {
        Self {
            echoes: vec![
                Echo {
                    delay_s: 0.004,
                    gain: 0.5,
                },
                Echo {
                    delay_s: 0.011,
                    gain: -0.3,
                },
                Echo {
                    delay_s: 0.027,
                    gain: 0.15,
                },
            ],
            ..Self::default()
        }
    }

    /// Sets the signal-to-noise ratio.
    pub fn with_snr_db(mut self, snr_db: f32) -> Self {
        self.snr_db = Some(snr_db);
        self
    }

    /// Sets the noise to a level against full scale.
    pub fn with_noise_dbfs(mut self, noise_dbfs: f32) -> Self {
        self.noise_dbfs = Some(noise_dbfs);
        self
    }

    /// Passes `tx` (sampled at `tx_rate`) through the channel and returns
    /// what a receiver sampling at `rx_rate` records.
    pub fn transmit(&self, tx: &[f32], tx_rate: u32, rx_rate: u32, rng: &mut SimRng) -> Vec<f32> {
        // Reflections, at the transmit rate.
        let mut air = tx.to_vec();
        for echo in &self.echoes {
            let delay = (echo.delay_s * tx_rate as f32).round() as usize;
            if air.len() < tx.len() + delay {
                air.resize(tx.len() + delay, 0.0);
            }
            for (i, &s) in tx.iter().enumerate() {
                air[i + delay] += echo.gain * s;
            }
        }

        // The receiver's clock decides how many samples it takes of that.
        let actual_rx_rate = f64::from(rx_rate) * (1.0 + f64::from(self.clock_ppm) * 1e-6);
        let mut received = resample(&air, f64::from(tx_rate), actual_rx_rate);
        for s in &mut received {
            *s *= self.gain;
        }
        let signal_power = received.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>()
            / received.len().max(1) as f64;

        let lead = (self.lead_s * rx_rate as f32) as usize;
        let tail = (self.tail_s * rx_rate as f32) as usize;
        let mut out = vec![0.0f32; lead];
        out.extend_from_slice(&received);
        out.resize(out.len() + tail, 0.0);

        if let Some(snr_db) = self.snr_db {
            let sigma = (signal_power / 10f64.powf(f64::from(snr_db) / 10.0)).sqrt();
            for s in &mut out {
                *s += (sigma * rng.gaussian()) as f32;
            }
        }
        if let Some(noise_dbfs) = self.noise_dbfs {
            let sigma = 10f64.powf(f64::from(noise_dbfs) / 20.0);
            for s in &mut out {
                *s += (sigma * rng.gaussian()) as f32;
            }
        }
        if let Some(hum) = self.hum {
            let phase = rng.uniform() * std::f64::consts::TAU;
            for (n, s) in out.iter_mut().enumerate() {
                let t = n as f64 / f64::from(rx_rate);
                *s += hum.amplitude
                    * (std::f64::consts::TAU * f64::from(hum.hz) * t + phase).sin() as f32;
            }
        }
        if let Some(limit) = self.clip {
            for s in &mut out {
                *s = s.clamp(-limit, limit);
            }
        }
        out
    }
}

/// Band-limited resampling by windowed-sinc interpolation.
///
/// Slow and simple; this is a test fixture, not a product resampler.
pub fn resample(input: &[f32], from_hz: f64, to_hz: f64) -> Vec<f32> {
    const ZERO_CROSSINGS: f64 = 24.0;
    if input.is_empty() {
        return Vec::new();
    }
    let ratio = from_hz / to_hz;
    // Cut off just below the lower of the two Nyquist frequencies.
    let cutoff = 0.5 * (to_hz / from_hz).min(1.0) * 0.94; // cycles per input sample
    let radius = ZERO_CROSSINGS / (2.0 * cutoff);
    let out_len = (input.len() as f64 / ratio).floor() as usize;
    // Both the sinc and the window advance by a fixed angle per tap, so step
    // them with a rotation instead of calling sin/cos for every tap.
    let sinc_step = std::f64::consts::TAU * cutoff;
    let window_step = std::f64::consts::PI / radius;
    let (sinc_sin_d, sinc_cos_d) = sinc_step.sin_cos();
    let (win_sin_d, win_cos_d) = window_step.sin_cos();
    (0..out_len)
        .map(|i| {
            let t = i as f64 * ratio;
            let lo = (t - radius).ceil().max(0.0) as usize;
            let hi = ((t + radius).floor() as usize).min(input.len() - 1);
            let x0 = t - lo as f64;
            let (mut sinc_sin, mut sinc_cos) = (sinc_step * x0).sin_cos();
            let (mut win_sin, mut win_cos) = (window_step * x0).sin_cos();
            let mut acc = 0.0f64;
            for (k, &sample) in input.iter().enumerate().take(hi + 1).skip(lo) {
                let x = t - k as f64;
                let sinc = if x.abs() < 1e-9 {
                    1.0
                } else {
                    sinc_sin / (sinc_step * x)
                };
                let window = 0.5 + 0.5 * win_cos;
                acc += f64::from(sample) * 2.0 * cutoff * sinc * window;
                // Rotate both angles back by one tap (x decreases by 1).
                (sinc_sin, sinc_cos) = (
                    sinc_sin * sinc_cos_d - sinc_cos * sinc_sin_d,
                    sinc_cos * sinc_cos_d + sinc_sin * sinc_sin_d,
                );
                (win_sin, win_cos) = (
                    win_sin * win_cos_d - win_cos * win_sin_d,
                    win_cos * win_cos_d + win_sin * win_sin_d,
                );
            }
            acc as f32
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(hz: f64, rate: f64, len: usize) -> Vec<f32> {
        (0..len)
            .map(|n| (std::f64::consts::TAU * hz * n as f64 / rate).sin() as f32)
            .collect()
    }

    fn rms(x: &[f32]) -> f64 {
        (x.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>() / x.len() as f64).sqrt()
    }

    #[test]
    fn resample_preserves_in_band_tones() {
        let input = tone(3000.0, 48_000.0, 48_000);
        let out = resample(&input, 48_000.0, 16_000.0);
        assert_eq!(out.len(), 16_000);
        let expected = tone(3000.0, 16_000.0, 16_000);
        // Compare away from the edges, where the filter has full support.
        let err: Vec<f32> = out[500..15_500]
            .iter()
            .zip(&expected[500..15_500])
            .map(|(a, b)| a - b)
            .collect();
        assert!(rms(&err) < 0.01, "rms error {}", rms(&err));
    }

    #[test]
    fn resample_rejects_out_of_band_tones() {
        // 11 kHz cannot be represented at 16 kHz and must not alias.
        let input = tone(11_000.0, 48_000.0, 48_000);
        let out = resample(&input, 48_000.0, 16_000.0);
        assert!(rms(&out[500..15_500]) < 0.01);
    }

    #[test]
    fn snr_is_what_it_says() {
        let tx = tone(3000.0, 16_000.0, 32_000);
        let ch = Channel {
            lead_s: 0.0,
            tail_s: 0.0,
            ..Channel::default().with_snr_db(6.0)
        };
        let rx = ch.transmit(&tx, 16_000, 16_000, &mut SimRng::new(1));
        let clean = Channel {
            snr_db: None,
            ..ch.clone()
        }
        .transmit(&tx, 16_000, 16_000, &mut SimRng::new(1));
        let noise: Vec<f32> = rx.iter().zip(&clean).map(|(a, b)| a - b).collect();
        let snr = 20.0 * (rms(&clean) / rms(&noise)).log10();
        assert!((snr - 6.0).abs() < 0.3, "measured {snr} dB");
    }

    #[test]
    fn clock_error_changes_sample_count() {
        let tx = vec![0.0f32; 160_000];
        let ch = Channel {
            clock_ppm: 500.0,
            lead_s: 0.0,
            tail_s: 0.0,
            ..Channel::default()
        };
        let rx = ch.transmit(&tx, 16_000, 16_000, &mut SimRng::new(1));
        assert_eq!(rx.len(), 160_080);
    }
}
