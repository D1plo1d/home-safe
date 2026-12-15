//! A plucked string.
//!
//! Not a recording and not a single tone: a real string sounds a whole
//! series of overtones, each a little sharp of true (strings are stiff),
//! each dying away at its own rate, the high ones first. Where along its
//! length it is plucked decides which overtones are strong. Two strings a
//! hair apart in pitch give the slow shimmer of a doubled course, and the
//! finger leaving the string adds a short rustle.

use alloc::vec::Vec;
use core::f32::consts::PI;

use libm::{cosf, expf, logf, sinf, sqrtf};

/// Nothing the strings sound is above this. The modem's band starts at
/// 4.75 kHz and the song must stay out of it.
const TOP_HZ: f32 = 4000.0;
/// The two strings of a course are this far either side of the note:
/// a cent and a half.
const APART: f32 = 0.000_866_8;
/// How much sharper than true each overtone runs, by the square of its
/// number.
const STIFFNESS: f32 = 0.000_15;
/// A string rings on this long after its note is over, fading.
pub(crate) const RING_ON_S: f32 = 0.9;
const RELEASE_S: f32 = 0.5;
const ATTACK_S: f32 = 0.003;
/// The rustle of the pluck: how long, how loud against the string, and the
/// band it sits in.
const RUSTLE_S: f32 = 0.012;
const RUSTLE_LEVEL: f32 = 0.12;
const RUSTLE_HZ: (f32, f32) = (700.0, 3500.0);
const RUSTLE_PARTS: usize = 12;

/// How a string is plucked.
#[derive(Clone, Copy)]
pub(crate) struct Touch {
    /// How far along the string, as a fraction: a half leaves it hollow.
    pub(crate) at: f32,
    /// How fast the overtones fall away with their number.
    pub(crate) dark: f32,
    /// How long it sounds, against an ordinary string.
    pub(crate) ring: f32,
}

/// Numbers that look random and are always the same: the piece must sound
/// the same every time.
pub(crate) struct Dice(u32);

impl Dice {
    pub(crate) fn new() -> Self {
        Self(0x2545_f491)
    }

    /// The next number, at least 0 and below 1.
    pub(crate) fn roll(&mut self) -> f32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        (self.0 >> 8) as f32 / (1 << 24) as f32
    }
}

/// Where the strings are being played, and the scraps they share.
pub(crate) struct Strings<'a> {
    pub(crate) track: &'a mut [f32],
    pub(crate) rate: f32,
    pub(crate) dice: Dice,
    note: Vec<f64>,
}

impl<'a> Strings<'a> {
    pub(crate) fn new(track: &'a mut [f32], rate: f32) -> Self {
        Self {
            track,
            rate,
            dice: Dice::new(),
            note: Vec::new(),
        }
    }

    /// Plucks a note of `hz` at `at_s` seconds, to sound for `seconds`.
    pub(crate) fn pluck(&mut self, at_s: f32, hz: f32, seconds: f32, level: f32, touch: Touch) {
        let rate = self.rate;
        let start = (at_s * rate) as usize;
        let Some(room) = self.track.len().checked_sub(start) else {
            return;
        };
        let length = seconds + RING_ON_S;
        let n = ((length * rate) as usize).min(room);
        self.note.clear();
        self.note.resize(n, 0.0);

        // Low strings ring longer.
        let longest = touch.ring * 0.9 * expf(0.4 * logf(440.0 / hz));
        // Both strings of the course are set off by the one pluck, so each
        // overtone starts in step on the two of them and drifts apart from
        // there. (Started out of step, a low note can cancel itself for as
        // long as it lasts.)
        let mut phases = [0.0f32; 24];
        for phase in &mut phases {
            *phase = 2.0 * PI * self.dice.roll();
        }
        for side in [-APART, APART] {
            let string = hz * (1.0 + side);
            for k in 1..=24 {
                let number = k as f32;
                let f = number * string * sqrtf(1.0 + STIFFNESS * number * number);
                if f > TOP_HZ {
                    break;
                }
                let strength =
                    0.5 * sinf(number * PI * touch.at).abs() * expf(-touch.dark * logf(number));
                if strength < 1e-4 {
                    continue;
                }
                // A sine dying away, as a recurrence: each sample from the
                // two before it.
                let fade = expf(-(1.0 + 0.3 * (number - 1.0)) / (longest * rate));
                let turn = 2.0 * PI * f / rate;
                let phase = phases[k - 1];
                let (c1, c2) = (
                    f64::from(2.0 * fade * cosf(turn)),
                    f64::from(fade) * f64::from(fade),
                );
                let mut y1 = f64::from(strength * sinf(phase - turn) / fade);
                let mut y2 = f64::from(strength * sinf(phase - 2.0 * turn) / (fade * fade));
                // No further than it can be heard.
                let audible = (logf(1e-4 / strength) / logf(fade)) as usize;
                for slot in self.note.iter_mut().take(audible) {
                    let y = c1 * y1 - c2 * y2;
                    *slot += y;
                    y2 = y1;
                    y1 = y;
                }
            }
        }

        // The finger leaving the string.
        let rustle = ((RUSTLE_S * rate) as usize).min(n);
        for _ in 0..RUSTLE_PARTS {
            let f = RUSTLE_HZ.0 + (RUSTLE_HZ.1 - RUSTLE_HZ.0) * self.dice.roll();
            let phase = 2.0 * PI * self.dice.roll();
            let turn = 2.0 * PI * f / rate;
            for (i, slot) in self.note.iter_mut().take(rustle).enumerate() {
                let swell = 0.5 - 0.5 * cosf(2.0 * PI * i as f32 / rustle as f32);
                *slot += f64::from(RUSTLE_LEVEL / 5.0 * swell * sinf(turn * i as f32 + phase));
            }
        }

        for (i, (slot, y)) in self.track[start..].iter_mut().zip(&self.note).enumerate() {
            let t = i as f32 / rate;
            // Eased in, so that the start of a note is not a click that
            // spills into the modem's band.
            let attack = if t < ATTACK_S {
                0.5 - 0.5 * cosf(PI * t / ATTACK_S)
            } else {
                1.0
            };
            let release = ((length - t) / RELEASE_S).clamp(0.0, 1.0);
            *slot += level * attack * release * *y as f32;
        }
    }
}
