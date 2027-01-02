//! SHA-3 and SHAKE with one state of 200 bytes, which is read and written in place.

use keccak::Keccak;
use zeroize::Zeroize;

/// A sponge that takes `RATE` bytes at a time.
struct Sponge<const RATE: usize> {
    state: [u64; 25],
    at: usize,
}

impl<const RATE: usize> Drop for Sponge<RATE> {
    fn drop(&mut self) {
        self.state.zeroize();
    }
}

impl<const RATE: usize> Sponge<RATE> {
    /// With all of the pieces in it, one after the other. `ends` says what kind it is.
    fn new(pieces: &[&[u8]], ends: u8) -> Self {
        let mut new = Self {
            state: [0; 25],
            at: 0,
        };
        for byte in pieces.iter().copied().flatten() {
            new.mix(new.at, *byte);
            new.at += 1;
            if new.at == RATE {
                new.turn();
            }
        }
        new.mix(new.at, ends);
        new.mix(RATE - 1, 0x80);
        new.turn();
        new
    }

    fn mix(&mut self, at: usize, byte: u8) {
        self.state[at / 8] ^= u64::from(byte) << (8 * (at % 8));
    }

    fn turn(&mut self) {
        Keccak::new().with_f1600(|f1600| f1600(&mut self.state));
        self.at = 0;
    }

    fn read(&mut self, out: &mut [u8]) {
        for byte in out {
            if self.at == RATE {
                self.turn();
            }
            *byte = (self.state[self.at / 8] >> (8 * (self.at % 8))) as u8;
            self.at += 1;
        }
    }
}

pub struct Shake128(Sponge<168>);
pub struct Shake256(Sponge<136>);

impl Shake128 {
    pub fn new(pieces: &[&[u8]]) -> Self {
        Self(Sponge::new(pieces, 0x1f))
    }

    pub fn read(&mut self, out: &mut [u8]) {
        self.0.read(out);
    }
}

impl Shake256 {
    pub fn new(pieces: &[&[u8]]) -> Self {
        Self(Sponge::new(pieces, 0x1f))
    }

    pub fn read(&mut self, out: &mut [u8]) {
        self.0.read(out);
    }
}

pub fn sha3_256(pieces: &[&[u8]]) -> [u8; 32] {
    let mut out = [0; 32];
    Sponge::<136>::new(pieces, 0x06).read(&mut out);
    out
}

pub fn sha3_512(pieces: &[&[u8]]) -> [u8; 64] {
    let mut out = [0; 64];
    Sponge::<72>::new(pieces, 0x06).read(&mut out);
    out
}
