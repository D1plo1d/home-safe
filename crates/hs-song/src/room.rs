//! A little room for the strings to sound in.
//!
//! Eight delay lines of different lengths feed back into one another,
//! which turns each sound into a wash of echoes that thickens and dies
//! away: the usual way to make a room without recording one.

use alloc::vec;
use alloc::vec::Vec;

use libm::expf;

/// The echoes begin this long after the sound.
const BEFORE_S: f32 = 0.012;
/// They fall to about a third in this time.
const FADE_S: f32 = 0.22;
/// The lengths of the delay lines, in seconds. None is a simple fraction
/// of another, so their echoes never line up.
const LINES_S: [f32; 8] = [
    0.0113, 0.0149, 0.0191, 0.0233, 0.0277, 0.0331, 0.0389, 0.0431,
];

struct Room {
    lines: [Vec<f32>; 8],
    at: [usize; 8],
    gain: [f32; 8],
    before: Vec<f32>,
    before_at: usize,
}

impl Room {
    fn new(rate: f32) -> Self {
        let mut gain = [0.0; 8];
        let lines = core::array::from_fn(|i| {
            // An odd number of samples, so that no two lines share a factor
            // of two.
            let n = (LINES_S[i] * rate) as usize | 1;
            gain[i] = expf(-(n as f32) / (FADE_S * rate));
            vec![0.0; n]
        });
        Self {
            lines,
            at: [0; 8],
            gain,
            before: vec![0.0; ((BEFORE_S * rate) as usize).max(1)],
            before_at: 0,
        }
    }

    /// One sample in, the room's answer to everything so far out.
    fn step(&mut self, x: f32) -> f32 {
        let delayed = core::mem::replace(&mut self.before[self.before_at], x);
        self.before_at = (self.before_at + 1) % self.before.len();

        let mut out: [f32; 8] = core::array::from_fn(|i| self.lines[i][self.at[i]]);
        let heard = out[0] - out[1] + out[2] - out[3] + out[4] - out[5] + out[6] - out[7];
        // Each line's echo is shared out among all eight, half of them
        // turned over: the mixing that keeps the echoes from repeating.
        let mut span = 1;
        while span < 8 {
            let mut i = 0;
            while i < 8 {
                for j in i..i + span {
                    let (a, b) = (out[j], out[j + span]);
                    out[j] = a + b;
                    out[j + span] = a - b;
                }
                i += 2 * span;
            }
            span *= 2;
        }
        for (i, shared) in out.iter().enumerate() {
            // 0.35355 is one over the square root of eight: the sharing
            // out neither adds nor loses anything.
            self.lines[i][self.at[i]] = delayed + self.gain[i] * 0.353_553_4 * shared;
            self.at[i] = (self.at[i] + 1) % self.lines[i].len();
        }
        heard
    }
}

/// Adds a room to `dry`: its echoes, `wet` as loud as the sound itself.
pub(crate) fn add(dry: &mut [f32], rate: f32, wet: f32) {
    // How loud the room answers a single click, so that `wet` means the
    // same thing at every sample rate.
    let mut room = Room::new(rate);
    let mut energy = 0.0f32;
    for i in 0..(2.0 * rate) as usize {
        let y = room.step(if i == 0 { 1.0 } else { 0.0 });
        energy += y * y;
    }
    let wet = wet / libm::sqrtf(energy);

    let mut room = Room::new(rate);
    for slot in dry.iter_mut() {
        *slot += wet * room.step(*slot);
    }
}
