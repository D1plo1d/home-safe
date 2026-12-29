//! Finds things in single pictures, on a small chip and without the internet: for a machine
//! that looks where something is before it goes there (`docs/protocols/look.md`).
//!
//! - [`jpeg`] reads how bright a webcam's JPEG is, and leaves out its colours.
//! - [`round`] finds a round mark or a hole of a known size.
//! - [`thing`] finds what is in a picture that was not in the one before, and how it is turned:
//!   a part that hangs on a needle.
//! - [`Seeker`] does either, and remembers the picture before.
//! - [`Map`] is how a camera sees a machine: which way and how far something goes in its
//!   pictures when the machine moves it.
//!
//! All places are in dots of the picture, from the middle of its first dot at the top left,
//! to the right and down. Nothing here knows of a network or of a machine. What it is given may
//! be meant to do harm: it comes out of a camera, which is a computer with somebody else's
//! program in it.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

pub mod jpeg;
mod map;
mod round;
mod seek;
mod thing;

pub use map::{Map, Seen};
pub use round::round;
pub use seek::{For, Seek, Seeker, Sought};
pub use thing::thing;

/// How bright every dot of a picture is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grey {
    width: usize,
    height: usize,
    dots: Vec<u8>,
}

/// Something that was looked for.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Found {
    /// Where its middle is.
    pub at: [f32; 2],
    /// How long its sides are, or twice how wide it is if it is round.
    pub size: [f32; 2],
    /// By how much the first of the sides is turned from the horizontal, in degrees with the
    /// clock, more than -45 and at most 45. Nothing says which of the four sides is which.
    pub turn: f32,
    /// How sure that is, from 0 to 1. What is below a half was not found.
    pub sure: f32,
}

/// Where to look.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Place {
    /// About where it should be.
    pub at: [f32; 2],
    /// How far off it may be.
    pub reach: f32,
}

impl Grey {
    /// A picture of rows of dots from the top down. `None` if those are not as many as that
    /// takes.
    pub fn new(width: usize, height: usize, dots: Vec<u8>) -> Option<Self> {
        let sound = width > 0 && height > 0 && width.checked_mul(height) == Some(dots.len());
        sound.then_some(Self {
            width,
            height,
            dots,
        })
    }

    /// Dots across.
    pub fn width(&self) -> usize {
        self.width
    }

    /// Dots down.
    pub fn height(&self) -> usize {
        self.height
    }

    /// Row by row.
    pub fn dots(&self) -> &[u8] {
        &self.dots
    }

    /// Its middle.
    pub fn middle(&self) -> [f32; 2] {
        [self.width, self.height].map(|n| (n - 1) as f32 / 2.0)
    }

    fn row(&self, y: usize) -> &[u8] {
        &self.dots[y * self.width..(y + 1) * self.width]
    }

    /// How bright it is between dots. Beyond the edge it is as at the edge.
    fn between(&self, x: f32, y: f32) -> f32 {
        let x = x.clamp(0.0, (self.width - 1) as f32);
        let y = y.clamp(0.0, (self.height - 1) as f32);
        let (i, k) = (x as usize, y as usize);
        let (u, v) = (x - i as f32, y - k as f32);
        let (right, below) = ((i + 1).min(self.width - 1), (k + 1).min(self.height - 1));
        let (upper, lower) = (self.row(k), self.row(below));
        let of = |row: &[u8]| f32::from(row[i]) * (1.0 - u) + f32::from(row[right]) * u;
        of(upper) * (1.0 - v) + of(lower) * v
    }

    /// The dots within reach of a place: from and up to where, across and down. `None` if there
    /// are none.
    fn window(&self, place: &Place) -> Option<[[usize; 2]; 2]> {
        let sound = place.at.iter().all(|v| v.is_finite()) && place.reach.is_finite();
        let of = |at: f32, most: usize| {
            let from = libm::floorf(at - place.reach).clamp(0.0, most as f32);
            let to = libm::ceilf(at + place.reach + 1.0).clamp(0.0, most as f32);
            [from as usize, to as usize]
        };
        let all = [of(place.at[0], self.width), of(place.at[1], self.height)];
        (sound && all.iter().all(|[from, to]| to > from)).then_some(all)
    }
}

/// The middle one of some numbers, which this sorts. None of none.
fn median(all: &mut [f32]) -> Option<f32> {
    all.sort_unstable_by(f32::total_cmp);
    all.get(all.len() / 2).copied()
}

#[cfg(test)]
mod tests;
