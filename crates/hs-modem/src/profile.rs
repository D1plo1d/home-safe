//! The on-air signal profile. Both ends must agree on every value here;
//! changing any of them is a protocol break.

use core::f32::consts::PI;

/// Number of tones sounded simultaneously (one per sub-band).
pub(crate) const SUB_BANDS: usize = 4;
/// Tones per sub-band: each sub-band carries `log2(16) = 4` bits per symbol.
pub(crate) const TONES_PER_BAND: usize = 16;
/// Frequency of the lowest tone.
pub(crate) const BASE_HZ: f32 = 1875.0;
/// Spacing between adjacent tones: exactly two cycles per integration
/// window, so all tones are orthogonal over it with margin for clock error.
pub(crate) const TONE_SPACING_HZ: f32 = 62.5;
/// Part of each symbol the receiver integrates over.
pub(crate) const INTEGRATION_S: f32 = 0.032;
/// Start of each symbol that the receiver skips: echo of the previous symbol
/// dies away here, and symbol timing only has to be right to within it.
pub(crate) const GUARD_S: f32 = 0.008;
/// Cross-fade between consecutive symbols, to avoid clicks and splatter.
pub(crate) const RAMP_S: f32 = 0.002;

/// Lowest supported sample rate. The top tone is 5812.5 Hz.
pub const MIN_SAMPLE_RATE: u32 = 16_000;

/// One symbol: the tone index chosen in each sub-band.
pub(crate) type Symbol = [u8; SUB_BANDS];

/// Sent first, to let speaker amplifiers and microphone AGC settle. Shares
/// no tone with the first sync symbol.
pub(crate) const LEAD_IN: Symbol = [8, 3, 5, 0];

/// The synchronisation word. Within each sub-band every symbol uses a
/// different tone, so a misaligned receiver sees no matching energy.
pub(crate) const SYNC: [Symbol; 4] = [[1, 6, 11, 12], [14, 9, 4, 3], [5, 2, 15, 8], [10, 13, 0, 7]];

/// Frequency of a tone in hertz.
pub(crate) fn tone_hz(band: usize, value: u8) -> f32 {
    BASE_HZ + (band * TONES_PER_BAND + value as usize) as f32 * TONE_SPACING_HZ
}

/// Samples per symbol period (may be fractional).
pub(crate) fn period_samples(sample_rate: f32) -> f32 {
    (INTEGRATION_S + GUARD_S) * sample_rate
}

/// Angular frequency of a tone in radians per sample.
pub(crate) fn tone_omega(band: usize, value: u8, sample_rate: f32) -> f32 {
    2.0 * PI * tone_hz(band, value) / sample_rate
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_word_has_no_repeated_tone_per_band() {
        for band in 0..SUB_BANDS {
            let mut seen = [false; TONES_PER_BAND];
            seen[LEAD_IN[band] as usize] = true;
            for s in SYNC {
                assert!(!seen[s[band] as usize]);
                seen[s[band] as usize] = true;
            }
        }
    }

    #[test]
    fn tones_fit_below_nyquist_and_are_orthogonal() {
        let top = tone_hz(SUB_BANDS - 1, TONES_PER_BAND as u8 - 1);
        assert!(top < MIN_SAMPLE_RATE as f32 / 2.0);
        // Whole number of cycles per integration window for every tone.
        let cycles = BASE_HZ * INTEGRATION_S;
        assert!((cycles - libm::roundf(cycles)).abs() < 1e-4);
        assert!((TONE_SPACING_HZ * INTEGRATION_S - 2.0).abs() < 1e-6);
    }
}
