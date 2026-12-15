//! The song the Home Secure app plays while it sends by sound.
//!
//! The data is the hi-hat (see `hs-modem`). This is everything else: a
//! tune, a broken chord and a bass on plucked strings, in a little room.
//! It carries nothing and a receiver filters it out; it is there so that
//! what a person hears is a short piece of music with a beginning and an
//! end, not a modem.
//!
//! The piece is in A minor and does not quite settle: the home chord has
//! its ninth added, the second chord has a note that is not in the key
//! (F with a raised fourth), the fourth leans hard towards home, and the
//! last chord leaves out the note that would say whether it is major or
//! minor.
//!
//! ```text
//! count-in | A minor (add 9) | F (raised 4th) | A minor (add 9) | E seventh | A minor (add 9) | ...
//!                                    ... | D minor (add 6), two beats | A, open, left to ring
//! ```
//!
//! The bars repeat for as long as there is data. Nothing here is above
//! 4 kHz, so the song and the hi-hat never meet.
//!
//! Sender only: a device answers with the hi-hat alone
//! ([`hs_modem::Modulator::reply`]).

#![no_std]

extern crate alloc;

mod room;
mod strings;

use alloc::vec;
use alloc::vec::Vec;

use hs_modem::score::{BAR_HITS, BEAT_HITS, COUNT_IN_HITS, ENDING_HITS, HIT_S};
use hs_modem::{Error, Modulator};
use strings::{Strings, Touch};

// The notes, in hertz (equal temperament, A at 440).
const A2: f32 = 110.0;
const D3: f32 = 146.832;
const E3: f32 = 164.814;
const F3: f32 = 174.614;
const GS3: f32 = 207.652;
const A3: f32 = 220.0;
const B3: f32 = 246.942;
const C4: f32 = 261.626;
const D4: f32 = 293.665;
const E4: f32 = 329.628;
const F4: f32 = 349.228;
const GS4: f32 = 415.305;
const A4: f32 = 440.0;
const B4: f32 = 493.883;
const C5: f32 = 523.251;
const D5: f32 = 587.330;
const E5: f32 = 659.255;
const A5: f32 = 880.0;

/// A bar: the tune as (note, beats), the bass, and the chord the
/// accompaniment breaks up.
type Bar = (&'static [(f32, f32)], f32, [f32; 4]);

const BARS: [Bar; 5] = [
    (&[(E4, 1.5), (A4, 0.5), (B4, 2.0)], A2, [A3, E4, B3, C4]),
    (&[(C5, 1.0), (B4, 1.0), (A4, 2.0)], F3, [F3, C4, B3, E4]),
    (&[(E4, 1.5), (A4, 0.5), (C5, 2.0)], A2, [A3, E4, B3, C4]),
    (&[(D5, 1.0), (B4, 1.0), (GS4, 2.0)], E3, [E3, B3, GS3, D4]),
    (&[(A4, 3.0), (B4, 1.0)], A2, [A3, E4, B3, C4]),
];
const ENDING: Bar = (&[(F4, 1.0), (E4, 1.0)], D3, [D4, F4, B3, A3]);
/// The last chord, from the bottom, spread like a strummed harp.
const HOME: [f32; 6] = [A2, A3, E4, B4, E5, A5];
/// Which note of the chord sounds on each eighth of a bar: it climbs and
/// then stops, leaving the second half of the bar open.
const BROKEN: [Option<usize>; 8] = [None, Some(1), Some(2), Some(3), None, Some(2), None, None];

// How loud each part is. The hi-hat is quiet against the strings: it is
// percussion, and it is the part that has to be put up with.
const TUNE: f32 = 0.26;
const BASS: f32 = 0.20;
const CHORD: f32 = 0.075;
/// The hi-hat's peak. Each of its tones comes to about 0.03.
const HI_HAT: f32 = 0.27;
/// The echoes of the room, against the strings themselves.
const ROOM: f32 = 0.34;
/// The loudest sample of the finished piece.
const PEAK: f32 = 0.8;

/// The last chord is held this long, and the piece fades over this long at
/// the very end.
const HOLD_S: f32 = 3.9;
const FADE_S: f32 = 1.0;

const TUNE_TOUCH: Touch = Touch {
    at: 0.5,
    dark: 1.15,
    ring: 1.5,
};
const OCTAVE_TOUCH: Touch = Touch {
    at: 0.5,
    dark: 1.6,
    ring: 1.05,
};
const CHORD_TOUCH: Touch = Touch {
    at: 0.22,
    dark: 1.5,
    ring: 1.0,
};
const BASS_TOUCH: Touch = Touch {
    at: 0.3,
    dark: 1.7,
    ring: 1.6,
};

/// A frame as a piece of music, ready to play.
pub struct Piece {
    /// The samples, at the rate asked for.
    pub samples: Vec<i16>,
    /// How many of them it takes for the data to have been played. A
    /// receiver has everything by then; the rest is the ending.
    pub data_samples: usize,
    /// How many of them the hi-hat lasts. After this the piece is only the
    /// last chord ringing, which is not in the modem's band: an answer can
    /// be heard over it.
    pub hi_hat_samples: usize,
}

/// Plays the tune's notes: plucked in the middle of the string, which
/// leaves it hollow-sounding, with a faint copy an octave up.
fn sing(strings: &mut Strings, at: f32, hz: f32, seconds: f32, level: f32) {
    strings.pluck(at, hz, seconds, level, TUNE_TOUCH);
    strings.pluck(at + 0.012, 2.0 * hz, seconds, level * 0.22, OCTAVE_TOUCH);
}

fn bar(strings: &mut Strings, start: f32, beat: f32, (tune, bass, chord): Bar, beats: usize) {
    strings.pluck(start, bass, beats as f32 * beat, BASS, BASS_TOUCH);
    for (eighth, which) in BROKEN.iter().take(2 * beats).enumerate() {
        if let Some(which) = *which {
            let level = CHORD * (0.9 - 0.06 * eighth as f32);
            strings.pluck(
                start + eighth as f32 * beat / 2.0,
                chord[which],
                beat,
                level,
                CHORD_TOUCH,
            );
        }
    }
    let mut at = 0.0;
    for &(hz, length) in tune {
        sing(strings, start + at * beat, hz, length * beat, TUNE);
        at += length;
    }
}

/// The strings alone, for a piece with `bars` bars of data.
fn strings_track(rate: f32, bars: usize) -> Vec<f32> {
    let beat = BEAT_HITS as f32 * HIT_S;
    let first_bar = COUNT_IN_HITS as f32 * HIT_S;
    let ending = first_bar + (bars * BAR_HITS) as f32 * HIT_S;
    let home = ending + ENDING_HITS as f32 * HIT_S;

    let mut song = vec![0.0f32; ((home + HOLD_S) * rate) as usize];
    let mut strings = Strings::new(&mut song, rate);
    // One note before the first bar, on the count-in.
    sing(&mut strings, beat / 2.0, E4, 0.9, TUNE * 0.6);
    for i in 0..bars {
        let start = first_bar + (i * BAR_HITS) as f32 * HIT_S;
        bar(&mut strings, start, beat, BARS[i % BARS.len()], 4);
    }
    bar(&mut strings, ending, beat, ENDING, 2);
    for (i, &hz) in HOME.iter().enumerate() {
        let high = Touch {
            at: 0.5,
            dark: 1.2,
            ring: 2.0,
        };
        let (level, touch) = match i {
            0 => (
                BASS * 1.1,
                Touch {
                    ring: 2.0,
                    ..BASS_TOUCH
                },
            ),
            5 => (TUNE * 0.8, high),
            _ => (TUNE * 0.5, high),
        };
        strings.pluck(home + 0.09 * i as f32, hz, 3.4, level, touch);
    }
    room::add(&mut song, rate, ROOM);
    song
}

/// Makes the piece that carries `payload` (1 to
/// [`hs_modem::MAX_PAYLOAD_LEN`] bytes), at `sample_rate` hertz.
pub fn render(sample_rate: u32, payload: &[u8]) -> Result<Piece, Error> {
    let hi_hat = Modulator::new(sample_rate, payload)?.with_amplitude(HI_HAT);
    let rate = sample_rate as f32;
    let hi_hat_samples = hi_hat.total_samples();
    let data_samples = (hi_hat.data_secs(payload.len()) * rate) as usize;

    let mut song = strings_track(rate, hi_hat.bars());
    for (slot, hit) in song.iter_mut().zip(hi_hat) {
        *slot += hit;
    }
    let fade = (FADE_S * rate) as usize;
    let len = song.len();
    for (i, slot) in song.iter_mut().enumerate().skip(len - fade) {
        *slot *= (len - i) as f32 / fade as f32;
    }
    let loudest = song.iter().fold(0.0f32, |m, s| m.max(s.abs()));
    let gain = PEAK * 32767.0 / loudest;
    Ok(Piece {
        samples: song.iter().map(|s| (s * gain) as i16).collect(),
        data_samples,
        hi_hat_samples,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hs_modem::Demodulator;

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 131 + 17) as u8).collect()
    }

    #[test]
    fn the_piece_is_as_long_as_its_bars_and_as_loud_as_it_should_be() {
        let piece = render(16_000, &payload(60)).unwrap();
        let hi_hat = Modulator::new(16_000, &payload(60)).unwrap();
        let seconds = piece.samples.len() as f32 / 16_000.0;
        let expected =
            (COUNT_IN_HITS + hi_hat.bars() * BAR_HITS + ENDING_HITS) as f32 * HIT_S + HOLD_S;
        assert!((seconds - expected).abs() < 0.01, "{seconds} s");
        let loudest = piece
            .samples
            .iter()
            .map(|s| s.unsigned_abs())
            .max()
            .unwrap();
        assert!((26_000..=26_214).contains(&loudest), "{loudest}");
        // It ends in silence, and the hi-hat is over before the strings.
        assert_eq!(piece.samples[piece.samples.len() - 1], 0);
        assert!(piece.data_samples < piece.hi_hat_samples);
        assert!(piece.hi_hat_samples < piece.samples.len());
    }

    #[test]
    fn it_is_the_same_every_time() {
        let a = render(16_000, &payload(20)).unwrap();
        let b = render(16_000, &payload(20)).unwrap();
        assert!(a.samples == b.samples);
    }

    #[test]
    fn the_data_is_heard_through_the_song() {
        for rate in [16_000u32, 44_100, 48_000] {
            for len in [1usize, 60, 176] {
                let piece = render(rate, &payload(len)).unwrap();
                let mut rx = Demodulator::new(rate).unwrap();
                rx.push_i16(&piece.samples);
                assert_eq!(
                    rx.poll(),
                    Some(Ok(payload(len))),
                    "rate {rate} length {len}"
                );
                // And nothing else in it is taken for a frame.
                assert_eq!(rx.poll(), None);
                assert_eq!(rx.false_starts(), 0, "rate {rate} length {len}");
            }
        }
    }

    /// The power of `samples` at `hz`: what is really at that frequency,
    /// measured through a window that does not smear loud low notes up
    /// into it (the receiver filters those out before it measures).
    fn power_at(samples: &[f32], hz: f32, rate: f32) -> f32 {
        use core::f32::consts::PI;
        let (mut re, mut im) = (0.0f32, 0.0f32);
        for (i, s) in samples.iter().enumerate() {
            let window = 1.0 - libm::cosf(2.0 * PI * i as f32 / samples.len() as f32);
            let turn = 2.0 * PI * hz * i as f32 / rate;
            re += window * s * libm::cosf(turn);
            im += window * s * libm::sinf(turn);
        }
        (re * re + im * im) / (samples.len() * samples.len()) as f32
    }

    #[test]
    fn the_strings_stay_out_of_the_hi_hat_band() {
        // What the receiver measures is the power on each of the modem's
        // tones over the first 64 ms of each hit. Wherever in the piece
        // that falls, the strings must put next to nothing there: a
        // thousandth of what the softest hit puts on one of its tones.
        let rate = 48_000.0;
        let strings = strings_track(rate, 5);
        let softest_tone = {
            // A tone of a soft hit: 0.03 at its start, falling to a quarter
            // of that over the 64 ms. Its power as measured is that of a
            // steady tone of about half its starting height.
            let height = HI_HAT / 9.0 * 0.55 * 0.5;
            height * height / 4.0
        };
        let window = (0.064 * rate) as usize;
        let mut worst = 0.0f32;
        let mut hit = 0;
        while ((hit as f32 * HIT_S) * rate) as usize + window < strings.len() {
            let start = ((hit as f32 * HIT_S) * rate) as usize;
            for tone in (0..48).step_by(5) {
                let hz = 4750.0 + 46.875 * tone as f32;
                worst = worst.max(power_at(&strings[start..start + window], hz, rate));
            }
            hit += 1;
        }
        assert!(
            worst < softest_tone / 1000.0,
            "{} dB below",
            10.0 * libm::log10f(softest_tone / worst)
        );
    }
}
