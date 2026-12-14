//! The on-air signal: a short piece of music in the Dorian mode, with the
//! data as its accompaniment. Both ends must agree on every value here;
//! changing any of them is a protocol break.
//!
//! Time is cut into symbols of 40 ms. The receiver listens to the last 32 ms
//! of each, and every note is a whole number of cycles in 32 ms (a multiple
//! of 31.25 Hz), which is what lets it tell notes sounding together apart
//! exactly. A [`Note`] is that whole number.
//!
//! The piece alternates two chords, a bar (forty symbols) each: a minor
//! seventh on the tonic and a major chord with a seventh on the fourth.
//! Written as if the tonic were D (it is 937.5 Hz, close to B flat):
//!
//! ```text
//! tonic    D F A C     in the ratios 10 : 12 : 15 : 18
//! fourth   G B D F     in the ratios 20 : 25 : 30 : 36
//! ```
//!
//! The B in the second chord is the raised sixth that makes this Dorian and
//! not plain minor. Each chord's four notes, over about three octaves, are
//! twelve candidates. In every symbol:
//!
//! * a bass note sounds (the chord's root), carrying nothing;
//! * the tune sounds its note, carrying nothing;
//! * four of the candidates sound, and which four is one byte of data. If
//!   the tune is on one of the twelve, that one is left to the tune and the
//!   four are chosen from the other eleven.
//!
//! Four out of eleven can be chosen in 330 ways, so a byte always fits. The
//! receiver knows the tune, so it knows which notes to ignore.

/// Part of each symbol the receiver integrates over.
pub(crate) const INTEGRATION_S: f32 = 0.032;
/// Start of each symbol that the receiver skips: the notes change here, the
/// echo of the previous ones dies away here, and symbol timing only has to
/// be right to within it.
pub(crate) const GUARD_S: f32 = 0.008;
/// How long one symbol's notes take to fade into the next's.
pub(crate) const RAMP_S: f32 = 0.005;
/// Lowest supported sample rate. The top note is 5000 Hz.
pub const MIN_SAMPLE_RATE: u32 = 16_000;

/// A pitch, as its number of cycles in the integration time.
pub(crate) type Note = u8;
/// The highest note used.
pub(crate) const TOP_NOTE: Note = 160;

/// Frequency of a note in hertz.
pub(crate) fn note_hz(note: Note) -> f32 {
    f32::from(note) / INTEGRATION_S
}

/// Samples per symbol period (may be fractional).
pub(crate) fn period_samples(sample_rate: f32) -> f32 {
    (INTEGRATION_S + GUARD_S) * sample_rate
}

/// Notes of a chord that data chooses among.
pub(crate) const CANDIDATES: usize = 12;
/// Notes the data sounds at once.
pub(crate) const VOICES: usize = 4;

pub(crate) struct Chord {
    /// The bass note sounded under it.
    pub bass: Note,
    /// Its notes over about three octaves, rising.
    pub notes: [Note; CANDIDATES],
}

/// D F A C, with D in the bass.
const TONIC: Chord = Chord {
    bass: 15,
    notes: [18, 27, 30, 36, 45, 54, 60, 72, 90, 108, 120, 144],
};
/// G B D F, with G in the bass.
const FOURTH: Chord = Chord {
    bass: 20,
    notes: [25, 30, 36, 40, 50, 60, 72, 80, 100, 120, 144, 160],
};

/// Symbols in a beat: 150 beats a minute.
pub(crate) const BEAT: usize = 10;
/// Symbols in a bar, which is also how long each chord lasts.
pub(crate) const BAR: usize = 4 * BEAT;
const PROGRESSION: [&Chord; 2] = [&TONIC, &FOURTH];

/// The chord sounding during data symbol `index`.
pub(crate) fn chord_at(index: usize) -> &'static Chord {
    PROGRESSION[(index / BAR) % PROGRESSION.len()]
}

/// The tune, as notes and how many symbols each lasts. Eight bars, then it
/// starts again. D=60 F=72 G=80 A=90 B=100 C=108 D=120.
const TUNE: [(Note, u8); 30] = [
    (60, 10),
    (72, 10),
    (90, 10),
    (80, 10),
    //
    (100, 15),
    (90, 5),
    (80, 20),
    //
    (90, 10),
    (108, 10),
    (90, 5),
    (80, 5),
    (72, 10),
    //
    (80, 10),
    (100, 10),
    (120, 20),
    //
    (108, 10),
    (90, 10),
    (72, 10),
    (60, 10),
    //
    (50, 10),
    (60, 10),
    (80, 10),
    (100, 10),
    //
    (90, 10),
    (72, 5),
    (80, 5),
    (90, 10),
    (108, 10),
    //
    (100, 20),
    (80, 20),
];
const TUNE_SYMBOLS: usize = 8 * BAR;

/// Where the tune is at one symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TuneNote {
    pub note: Note,
    /// Symbols since this note was struck.
    pub age: usize,
}

/// The tune during data symbol `index`.
pub(crate) fn tune_at(index: usize) -> TuneNote {
    let mut at = index % TUNE_SYMBOLS;
    for (note, symbols) in TUNE {
        if at < usize::from(symbols) {
            return TuneNote { note, age: at };
        }
        at -= usize::from(symbols);
    }
    unreachable!("the tune is as long as its bars")
}

/// Two notes sounded together before the data.
pub(crate) type Pair = [Note; 2];

/// Sent first, to let speaker amplifiers and microphone gain settle, and
/// because the first few milliseconds of a sound are often lost. The
/// receiver does not look for it.
pub(crate) const LEAD_IN: [Pair; 2] = [[30, 45], [30, 45]];
/// The synchronisation word: the tonic chord climbing in two voices. No
/// note is used twice, so a receiver that is a symbol or more out of step
/// sees nothing where it expects each pair.
pub(crate) const SYNC: [Pair; 6] = [
    [18, 60],
    [27, 72],
    [30, 90],
    [36, 108],
    [45, 120],
    [54, 144],
];
/// Symbols before the first data symbol.
pub(crate) const PREAMBLE_SYMBOLS: usize = LEAD_IN.len() + SYNC.len();

/// The close, after the last data symbol, for the listener alone: home, on
/// the tonic chord with its sixth, held and then left to ring.
pub(crate) const CLOSE_BASS: Note = 15;
pub(crate) const CLOSE_TUNE: Note = 60;
pub(crate) const CLOSE_CHORD: [Note; VOICES] = [30, 36, 45, 50];
/// Symbols the closing chord is held for.
pub(crate) const CLOSE_HELD: usize = 10;
/// Symbols the close lasts in all.
pub(crate) const CLOSE_SYMBOLS: usize = 14;

/// For each byte, which four of `n` notes sound, as a set of bits. The ways
/// of choosing four are taken in dictionary order and the 256 bytes spread
/// evenly over them.
const fn choices(n: usize) -> [u16; 256] {
    let ways = n * (n - 1) * (n - 2) * (n - 3) / 24;
    let mut table = [0u16; 256];
    let mut way = 0;
    let mut byte = 0;
    let mut a = 0;
    while a < n {
        let mut b = a + 1;
        while b < n {
            let mut c = b + 1;
            while c < n {
                let mut d = c + 1;
                while d < n {
                    if byte < 256 && byte * ways / 256 == way {
                        table[byte] = 1 << a | 1 << b | 1 << c | 1 << d;
                        byte += 1;
                    }
                    way += 1;
                    d += 1;
                }
                c += 1;
            }
            b += 1;
        }
        a += 1;
    }
    table
}

/// When the tune is on one of the chord's notes.
const CHOICES_OF_11: [u16; 256] = choices(CANDIDATES - 1);
/// When it is not.
const CHOICES_OF_12: [u16; 256] = choices(CANDIDATES);

/// The notes data can choose among during one symbol: the chord's, without
/// the one the tune is on.
pub(crate) struct Free {
    notes: [Note; CANDIDATES],
    len: usize,
}

impl Free {
    pub(crate) fn at(index: usize) -> Self {
        let tune = tune_at(index).note;
        let mut notes = [0; CANDIDATES];
        let mut len = 0;
        for note in chord_at(index).notes {
            if note != tune {
                notes[len] = note;
                len += 1;
            }
        }
        Self { notes, len }
    }

    pub(crate) fn notes(&self) -> &[Note] {
        &self.notes[..self.len]
    }

    /// Which of [`notes`](Self::notes) each byte sounds, as a set of bits.
    pub(crate) fn choices(&self) -> &'static [u16; 256] {
        if self.len == CANDIDATES {
            &CHOICES_OF_12
        } else {
            &CHOICES_OF_11
        }
    }

    /// The four notes that carry `byte`.
    pub(crate) fn sounding(&self, byte: u8) -> [Note; VOICES] {
        let chosen = self.choices()[usize::from(byte)];
        let mut out = [0; VOICES];
        let mut next = 0;
        for (i, &note) in self.notes().iter().enumerate() {
            if chosen & (1 << i) != 0 {
                out[next] = note;
                next += 1;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn notes_are_below_nyquist() {
        assert!(note_hz(TOP_NOTE) < MIN_SAMPLE_RATE as f32 / 2.0);
        for chord in PROGRESSION {
            assert!(chord.notes.windows(2).all(|pair| pair[0] < pair[1]));
            assert_eq!(*chord.notes.last().unwrap().max(&TOP_NOTE), TOP_NOTE);
            // The bass is below every note data can sound.
            assert!(chord.bass < chord.notes[0]);
        }
    }

    #[test]
    fn the_chords_are_in_tune() {
        // A note's pitch, whatever its octave: what is left after halving.
        fn pitch(note: Note) -> Note {
            if note.is_multiple_of(2) {
                pitch(note / 2)
            } else {
                note
            }
        }
        // Tonic: D F A C = 30 : 36 : 45 : 54, which is 10 : 12 : 15 : 18.
        // Fourth: G B D F = 20 : 25 : 30 : 36.
        for (chord, pitches) in [(&TONIC, [15, 9, 45, 27]), (&FOURTH, [5, 25, 15, 9])] {
            // Every note is one of the four pitches, each in several octaves.
            for note in chord.notes {
                assert!(pitches.contains(&pitch(note)), "{note}");
            }
            for wanted in pitches {
                let octaves = chord.notes.iter().filter(|&&n| pitch(n) == wanted).count();
                assert!((2..=4).contains(&octaves), "pitch {wanted}");
            }
            assert!(pitches.contains(&pitch(chord.bass)));
        }
    }

    #[test]
    fn the_tune_fills_its_bars() {
        let total: usize = TUNE.iter().map(|&(_, n)| usize::from(n)).sum();
        assert_eq!(total, TUNE_SYMBOLS);
        // No note is held across a bar line.
        let mut at = 0;
        for (_, symbols) in TUNE {
            assert_eq!(at / BAR, (at + usize::from(symbols) - 1) / BAR);
            at += usize::from(symbols);
        }
        assert_eq!(tune_at(0), TuneNote { note: 60, age: 0 });
        assert_eq!(tune_at(9), TuneNote { note: 60, age: 9 });
        assert_eq!(tune_at(10), TuneNote { note: 72, age: 0 });
        assert_eq!(tune_at(TUNE_SYMBOLS - 1), TuneNote { note: 80, age: 19 });
        assert_eq!(tune_at(TUNE_SYMBOLS), tune_at(0));
    }

    #[test]
    fn the_tune_and_bass_never_sit_on_a_note_data_is_using() {
        for index in 0..TUNE_SYMBOLS {
            let free = Free::at(index);
            let tune = tune_at(index).note;
            assert!(!free.notes().contains(&tune));
            assert!(!free.notes().contains(&chord_at(index).bass));
            assert!(free.notes().len() >= CANDIDATES - 1);
        }
    }

    #[test]
    fn every_byte_sounds_its_own_four_notes() {
        for (n, table) in [(11, &CHOICES_OF_11), (12, &CHOICES_OF_12)] {
            let mut seen = Vec::new();
            for &chosen in table.iter() {
                assert_eq!(chosen.count_ones(), VOICES as u32);
                assert!(chosen < 1 << n);
                assert!(!seen.contains(&chosen));
                seen.push(chosen);
            }
        }
        // Spread over all the ways, not bunched at the low notes.
        assert_eq!(CHOICES_OF_11[0], 0b1111);
        // The last byte takes the last way but one: notes 6, 8, 9 and 10.
        assert_eq!(CHOICES_OF_11[255], 0b111_0100_0000);
        let free = Free::at(0);
        assert_eq!(free.sounding(0), [18, 27, 30, 36]);
    }

    #[test]
    fn the_sync_word_uses_no_note_twice() {
        let mut seen = Vec::new();
        for pair in SYNC {
            for note in pair {
                assert!(!seen.contains(&note));
                seen.push(note);
            }
        }
        // And the lead-in does not sound like its first pair.
        for pair in LEAD_IN {
            assert!(pair.iter().all(|note| !SYNC[0].contains(note)));
        }
    }

    #[test]
    fn the_fade_is_over_before_listening_starts() {
        const { assert!(RAMP_S < GUARD_S) };
    }
}
