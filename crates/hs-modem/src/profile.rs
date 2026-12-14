//! The on-air signal profile. Both ends must agree on every value here;
//! changing any of them is a protocol break.

/// Voices sounding at once. Each plays one note per symbol.
pub(crate) const SUB_BANDS: usize = 4;
/// Notes each voice chooses from: two bits per voice per symbol.
pub(crate) const TONES_PER_BAND: usize = 4;
/// How long the receiver listens to each symbol. Every note completes a
/// whole number of cycles in this time, which is what lets the receiver
/// tell them apart exactly.
pub(crate) const INTEGRATION_S: f32 = 0.032;
/// Silence-free gap at the start of each symbol while the notes change and
/// the room's echoes of the previous ones die away.
pub(crate) const GUARD_S: f32 = 0.008;
/// How long one note takes to fade into the next. Long enough not to click,
/// short enough to be over before the receiver starts listening.
pub(crate) const RAMP_S: f32 = 0.006;
/// The lowest sample rate the modem works at.
pub const MIN_SAMPLE_RATE: u32 = 16_000;

/// One symbol: the note each voice plays, as an index into its four.
pub(crate) type Symbol = [u8; SUB_BANDS];

/// The notes, as multiples of 31.25 Hz (one cycle per listening time).
///
/// They are a pentatonic scale in just intonation, do = 750 Hz, spread over
/// three octaves and shared out between four voices from low to high:
///
/// ```text
/// voice 0   la  do  re  mi      625, 750, 843.75, 937.5 Hz
/// voice 1   sol la  do  re      1125, 1250, 1500, 1687.5 Hz
/// voice 2   mi  sol la  do      1875, 2250, 2500, 3000 Hz
/// voice 3   re  mi  sol la      3375, 3750, 4500, 5000 Hz
/// ```
///
/// Any notes of a pentatonic scale sound well together, so every symbol is
/// a consonant chord whatever the data. Just intonation (whole-number
/// ratios) is what puts every note on an exact multiple of 31.25 Hz.
const NOTES: [[u16; TONES_PER_BAND]; SUB_BANDS] = [
    [20, 24, 27, 30],
    [36, 40, 48, 54],
    [60, 72, 80, 96],
    [108, 120, 144, 160],
];

/// How loud each voice is, in Q15, adding up to full scale. The low voices
/// carry the sound; the high ones are kept quieter so that it is not shrill.
pub(crate) const VOICE_LEVEL: [i32; SUB_BANDS] = [9830, 8847, 7864, 6226];

/// The chord held just before the sync word.
pub(crate) const LEAD_IN: Symbol = [3, 3, 3, 3];
/// The sync word: all four voices climbing their four notes together.
pub(crate) const SYNC: [Symbol; 4] = [[0, 0, 0, 0], [1, 1, 1, 1], [2, 2, 2, 2], [3, 3, 3, 3]];

/// Played before the frame, and ignored by the receiver: three held chords
/// that say something is starting. do major, la minor, do major an octave
/// up in the middle voices.
pub(crate) const INTRO: [Symbol; 9] = [
    [1, 0, 0, 2],
    [1, 0, 0, 2],
    [1, 0, 0, 2],
    [0, 1, 0, 1],
    [0, 1, 0, 1],
    [0, 1, 0, 1],
    [1, 2, 1, 1],
    [1, 2, 1, 1],
    [1, 2, 1, 1],
];
/// Played after the frame, and ignored by the receiver: a falling close.
pub(crate) const OUTRO: [Symbol; 6] = [
    [3, 3, 1, 2],
    [3, 3, 1, 2],
    [1, 2, 3, 1],
    [1, 2, 3, 1],
    [1, 2, 3, 1],
    [1, 2, 3, 1],
];

/// The frequency of a voice's note.
pub(crate) fn tone_hz(band: usize, value: u8) -> f32 {
    f32::from(NOTES[band][value as usize]) / INTEGRATION_S
}

pub(crate) fn period_samples(sample_rate: f32) -> f32 {
    (INTEGRATION_S + GUARD_S) * sample_rate
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sync_word_cannot_be_mistaken_for_a_shifted_copy_of_itself() {
        for band in 0..SUB_BANDS {
            // Each voice plays four different notes in the sync word...
            let mut seen = [false; TONES_PER_BAND];
            for s in SYNC {
                assert!(!seen[s[band] as usize]);
                seen[s[band] as usize] = true;
            }
            // ...and does not start it on the note it was already holding.
            assert_ne!(LEAD_IN[band], SYNC[0][band]);
        }
    }

    #[test]
    fn notes_are_exact_distinct_and_below_nyquist() {
        let all: alloc::vec::Vec<u16> = NOTES.iter().flatten().copied().collect();
        // Rising through the voices, at least three cycles apart over the
        // listening time (the old evenly spaced tones were two apart).
        for pair in all.windows(2) {
            assert!(pair[1] >= pair[0] + 3, "{pair:?}");
        }
        assert!(tone_hz(SUB_BANDS - 1, 3) < MIN_SAMPLE_RATE as f32 / 2.0);
        // A whole number of cycles in the listening time, by construction.
        for band in 0..SUB_BANDS {
            for value in 0..TONES_PER_BAND as u8 {
                let cycles = tone_hz(band, value) * INTEGRATION_S;
                assert!((cycles - libm::roundf(cycles)).abs() < 1e-3);
            }
        }
    }

    #[test]
    fn the_notes_are_a_pentatonic_scale() {
        // do re mi sol la, as ratios to do, in any octave.
        let scale = [(1, 1), (9, 8), (5, 4), (3, 2), (5, 3)];
        for note in NOTES.iter().flatten() {
            let mut n = u32::from(*note) * 24; // against do = 24 units
            let mut d = 24 * 24;
            while n >= 2 * d {
                d *= 2;
            }
            while n < d {
                n *= 2;
            }
            assert!(
                scale.iter().any(|&(a, b)| n * b == d * a),
                "{note} is not in the scale"
            );
        }
    }

    #[test]
    fn the_voices_fill_the_full_scale_between_them() {
        assert_eq!(VOICE_LEVEL.iter().sum::<i32>(), 32767);
        assert!(VOICE_LEVEL.windows(2).all(|pair| pair[0] > pair[1]));
    }

    #[test]
    fn the_ramp_is_over_before_listening_starts() {
        assert!(RAMP_S < GUARD_S);
    }
}
