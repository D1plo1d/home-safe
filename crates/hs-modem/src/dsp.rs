//! Integer signal-processing primitives.
//!
//! Everything on the audio path is integer arithmetic on 16-bit samples, so
//! the modem costs the same on a microcontroller without an FPU as on one
//! with. Floating point is used only for a handful of set-up calculations.

/// log2 of the sine table length.
const TABLE_BITS: u32 = 10;
const TABLE_LEN: usize = 1 << TABLE_BITS;

/// One full cycle of a sine wave, scaled to `i16`. Built at compile time.
static SINE: [i16; TABLE_LEN] = build_sine_table();

const fn build_sine_table() -> [i16; TABLE_LEN] {
    let mut table = [0i16; TABLE_LEN];
    let mut i = 0;
    while i < TABLE_LEN {
        // Angle in (-pi, pi], where the Taylor series converges quickly.
        let turn = i as f64 / TABLE_LEN as f64;
        let x = (if turn <= 0.5 { turn } else { turn - 1.0 }) * core::f64::consts::TAU;
        let x2 = x * x;
        let mut term = x;
        let mut sum = x;
        let mut k = 1;
        while k < 16 {
            term = -term * x2 / ((2 * k) as f64 * (2 * k + 1) as f64);
            sum += term;
            k += 1;
        }
        let scaled = sum * 32767.0;
        table[i] = if scaled >= 0.0 {
            (scaled + 0.5) as i16
        } else {
            (scaled - 0.5) as i16
        };
        i += 1;
    }
    table
}

/// Sine of a phase given as a fraction of a turn in the full `u32` range.
#[inline(always)]
pub(crate) fn sin_q15(phase: u32) -> i32 {
    i32::from(SINE[(phase >> (32 - TABLE_BITS)) as usize])
}

/// Cosine of a phase given as a fraction of a turn in the full `u32` range.
#[inline(always)]
pub(crate) fn cos_q15(phase: u32) -> i32 {
    sin_q15(phase.wrapping_add(1 << 30))
}

/// Phase advance per sample for a tone, as a fraction of a turn in `u32`.
pub(crate) fn phase_step(hz: f32, sample_rate: f32) -> u32 {
    (f64::from(hz) / f64::from(sample_rate) * 4_294_967_296.0 + 0.5) as u32
}

/// Correlates `samples` with a tone, continuing its oscillator from `phase`.
///
/// Returns the in-phase and quadrature sums (sample times Q15 sine, exact)
/// and the oscillator phase after the last sample, so that consecutive calls
/// add up coherently.
#[inline]
pub(crate) fn correlate(samples: &[i16], mut phase: u32, step: u32) -> (i64, i64, u32) {
    let (mut re, mut im) = (0i64, 0i64);
    for &sample in samples {
        let s = i32::from(sample);
        re += i64::from(s * cos_q15(phase));
        im += i64::from(s * sin_q15(phase));
        phase = phase.wrapping_add(step);
    }
    (re, im, phase)
}

/// Bits dropped from a correlation sum before squaring, chosen so that a
/// full-scale tone over the longest supported window still fits.
pub(crate) const POWER_SHIFT: u32 = 12;

/// Squared magnitude of a correlation sum, after dropping `shift` bits.
#[inline]
pub(crate) fn power(re: i64, im: i64, shift: u32) -> u64 {
    let (re, im) = (re >> shift, im >> shift);
    (re * re + im * im) as u64
}

/// Sum of squares of `samples`.
#[inline]
pub(crate) fn energy(samples: &[i16]) -> u64 {
    samples
        .iter()
        .map(|&s| (i32::from(s) * i32::from(s)) as u64)
        .sum()
}

/// Converts a float sample (nominally `-1.0..=1.0`) to `i16`, saturating.
#[inline]
pub(crate) fn to_i16(sample: f32) -> i16 {
    (sample * 32767.0) as i16
}

/// Fourth-order Butterworth high-pass, in fixed point: two second-order
/// sections (direct form I) one after the other.
///
/// Removes everything under the modem's band before energy is measured:
/// mains hum, handling noise, room rumble, speech, and the song the sender
/// plays under the hi-hat, any of which can be far louder than the hi-hat
/// itself. It has to be steep: the lowest tone that carries data is not far
/// above the top of the song.
pub(crate) struct HighPass {
    sections: [Section; 2],
}

/// Fractional bits in the coefficients.
const COEFF_BITS: u32 = 24;
/// Fractional bits kept in the samples between and inside the sections, so
/// that a very quiet signal is not lost in rounding.
const STATE_BITS: u32 = 8;

struct Section {
    b: [i64; 3],
    a: [i64; 2],
    x: [i32; 2],
    y: [i32; 2],
}

impl Section {
    /// A second-order high-pass with the given sharpness at the corner.
    fn new(cutoff_hz: f32, sample_rate: f32, q: f32) -> Self {
        let w0 = 2.0 * core::f32::consts::PI * cutoff_hz / sample_rate;
        let (sin, cos) = (libm::sinf(w0), libm::cosf(w0));
        let alpha = sin / (2.0 * q);
        let a0 = 1.0 + alpha;
        let fixed = |v: f32| libm::roundf(v / a0 * (1u32 << COEFF_BITS) as f32) as i64;
        Self {
            b: [
                fixed((1.0 + cos) / 2.0),
                fixed(-(1.0 + cos)),
                fixed((1.0 + cos) / 2.0),
            ],
            a: [fixed(-2.0 * cos), fixed(1.0 - alpha)],
            x: [0; 2],
            y: [0; 2],
        }
    }

    #[inline]
    fn process(&mut self, x: i32) -> i32 {
        let acc = self.b[0] * i64::from(x)
            + self.b[1] * i64::from(self.x[0])
            + self.b[2] * i64::from(self.x[1])
            - self.a[0] * i64::from(self.y[0])
            - self.a[1] * i64::from(self.y[1]);
        // Twice full scale is room enough for the filter's overshoot.
        const LIMIT: i64 = 1 << (16 + STATE_BITS);
        let y = (acc >> COEFF_BITS).clamp(-LIMIT, LIMIT) as i32;
        self.x = [x, self.x[0]];
        self.y = [y, self.y[0]];
        y
    }
}

impl HighPass {
    pub(crate) fn new(cutoff_hz: f32, sample_rate: f32) -> Self {
        // The two sharpnesses that make a fourth-order Butterworth filter.
        Self {
            sections: [
                Section::new(cutoff_hz, sample_rate, 0.541_196_1),
                Section::new(cutoff_hz, sample_rate, 1.306_563),
            ],
        }
    }

    #[inline]
    pub(crate) fn process(&mut self, sample: i16) -> i16 {
        let mut v = i32::from(sample) << STATE_BITS;
        for section in &mut self.sections {
            v = section.process(v);
        }
        ((v + (1 << (STATE_BITS - 1))) >> STATE_BITS)
            .clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn sine_table_matches_libm() {
        for (i, &v) in SINE.iter().enumerate() {
            let exact = libm::sin(i as f64 / TABLE_LEN as f64 * core::f64::consts::TAU) * 32767.0;
            assert!(
                (f64::from(v) - exact).abs() <= 0.5001,
                "index {i}: {v} vs {exact}"
            );
        }
        assert_eq!(sin_q15(0), 0);
        assert_eq!(sin_q15(1 << 30), 32767);
        assert_eq!(cos_q15(0), 32767);
        assert_eq!(cos_q15(1 << 31), -32767);
    }

    fn tone(hz: f32, rate: f32, amplitude: f32, len: usize) -> Vec<i16> {
        (0..len)
            .map(|n| {
                let phase =
                    2.0 * core::f64::consts::PI * f64::from(hz) * n as f64 / f64::from(rate);
                (libm::sin(phase) * f64::from(amplitude)) as i16
            })
            .collect()
    }

    #[test]
    fn correlation_picks_out_the_right_tone() {
        let rate = 16_000.0;
        let x = tone(2000.0, rate, 8000.0, 512);
        let on = correlate(&x, 0, phase_step(2000.0, rate));
        let off = correlate(&x, 0, phase_step(2062.5, rate));
        let p_on = power(on.0, on.1, POWER_SHIFT);
        let p_off = power(off.0, off.1, POWER_SHIFT);
        assert!(p_on > 1000 * p_off.max(1), "{p_on} vs {p_off}");
        // Power of a pure tone is (A N / 2 * 2^15 / 2^shift)^2.
        let expected = (8000.0f64 * 256.0 * 32767.0 / 4096.0).powi(2);
        let ratio = p_on as f64 / expected;
        assert!((0.98..1.02).contains(&ratio), "ratio {ratio}");
    }

    #[test]
    fn split_correlation_equals_whole() {
        let rate = 16_000.0;
        let x = tone(3125.0, rate, 12_000.0, 512);
        let step = phase_step(3125.0, rate);
        let whole = correlate(&x, 0, step);
        let (mut re, mut im, mut phase) = (0i64, 0i64, 0u32);
        for block in x.chunks(32) {
            let (r, i, p) = correlate(block, phase, step);
            re += r;
            im += i;
            phase = p;
        }
        assert_eq!((re, im, phase), whole);
    }

    #[test]
    fn full_scale_never_overflows() {
        // Longest window (96 kHz) of a full-scale square wave.
        let x: Vec<i16> = (0..3072)
            .map(|n| if n % 16 < 8 { i16::MAX } else { i16::MIN })
            .collect();
        let (re, im, _) = correlate(&x, 0, phase_step(6000.0, 96_000.0));
        let _ = power(re, im, POWER_SHIFT);
        assert!(energy(&x) < u64::MAX / 4096);
    }

    #[test]
    fn high_pass_blocks_the_song_and_passes_the_hi_hat() {
        let rms = |x: &[i16]| {
            libm::sqrt(x.iter().map(|&s| f64::from(s) * f64::from(s)).sum::<f64>() / x.len() as f64)
        };
        for rate in [16_000.0, 48_000.0] {
            let gain = |hz: f32, amplitude: f32| {
                let x = tone(hz, rate, amplitude, 8000);
                let mut f = HighPass::new(4500.0, rate);
                let y: Vec<i16> = x.iter().map(|&s| f.process(s)).collect();
                rms(&y[4000..]) / rms(&x[4000..])
            };
            let run = |hz: f32| gain(hz, 10_000.0);
            // Hum, and the notes a song is made of.
            assert!(run(50.0) < 0.001, "50 Hz gain {}", run(50.0));
            assert!(run(440.0) < 0.001, "440 Hz gain {}", run(440.0));
            assert!(run(1760.0) < 0.05, "1760 Hz gain {}", run(1760.0));
            // The lowest tone that carries data, and the highest.
            assert!(
                (0.7..1.02).contains(&run(4750.0)),
                "4750 Hz gain {}",
                run(4750.0)
            );
            assert!(
                (0.95..1.02).contains(&run(6953.0)),
                "6953 Hz gain {}",
                run(6953.0)
            );
            // A signal of a few steps of the converter comes through as
            // well as a loud one.
            assert!(
                (0.9..1.1).contains(&gain(6000.0, 4.0)),
                "quiet gain {}",
                gain(6000.0, 4.0)
            );
        }
    }

    #[test]
    fn float_conversion_saturates() {
        assert_eq!(to_i16(0.0), 0);
        assert_eq!(to_i16(1.0), 32767);
        assert_eq!(to_i16(4.0), 32767);
        assert_eq!(to_i16(-4.0), -32768);
        assert_eq!(to_i16(f32::NAN), 0);
    }
}
