//! Polynomials of 256 numbers below 3329, and what FIPS 203 does with them.

use zeroize::Zeroize;

/// How many of them a vector has in ML-KEM-768.
pub const K: usize = 3;
/// The numbers of a polynomial.
const N: usize = 256;
const Q: u16 = 3329;

/// 17 to the power of `n`.
const fn power(mut n: u32) -> u16 {
    let mut out = 1u32;
    while n > 0 {
        out = out * 17 % Q as u32;
        n -= 1;
    }
    out as u16
}

/// The powers of 17 that the transform goes by, in the order that it needs them.
const ZETAS: [u16; 128] = {
    let mut out = [0; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = power((i as u32).reverse_bits() >> 25);
        i += 1;
    }
    out
};

/// Takes `Q` off a number below twice that, if it is not below it.
fn once(a: u16) -> u16 {
    let less = a.wrapping_sub(Q);
    // All ones if that went below zero.
    less.wrapping_add(Q & (less >> 15).wrapping_neg())
}

/// What is left of a number below 2^25 when it is divided by `Q`.
fn reduce(a: u32) -> u16 {
    const INVERSE: u64 = (1 << 26) / Q as u64;
    let times = ((u64::from(a) * INVERSE) >> 26) as u32;
    once((a - times * u32::from(Q)) as u16)
}

fn multiply(a: u16, b: u16) -> u16 {
    reduce(u32::from(a) * u32::from(b))
}

fn subtract(a: u16, b: u16) -> u16 {
    once(a + Q - b)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Poly([u16; N]);

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// Two numbers of 12 bits out of three bytes.
fn two([a, b, c]: [u8; 3]) -> [u16; 2] {
    let [a, b, c] = [a, b, c].map(u16::from);
    [a | (b & 15) << 8, b >> 4 | c << 4]
}

impl Poly {
    pub const ZERO: Self = Self([0; N]);

    /// Sums of two bits less two others, for each number half a byte: `SamplePolyCBD`.
    pub fn sample_small(&mut self, mut read: impl FnMut(&mut [u8])) {
        for two in self.0.as_chunks_mut::<2>().0 {
            let mut byte = [0];
            read(&mut byte);
            for (i, out) in two.iter_mut().enumerate() {
                let bit = |n: usize| u16::from(byte[0] >> (4 * i + n) & 1);
                *out = subtract(bit(0) + bit(1), bit(2) + bit(3));
            }
        }
    }

    /// The transform in which polynomials are multiplied: `NTT`.
    #[inline(never)]
    pub fn transform(&mut self) {
        let mut zeta = ZETAS[1..].iter();
        for far in [128, 64, 32, 16, 8, 4, 2] {
            for block in self.0.chunks_exact_mut(2 * far) {
                let zeta = *zeta.next().expect("127 of them");
                let (low, high) = block.split_at_mut(far);
                for (a, b) in low.iter_mut().zip(high) {
                    let by = multiply(zeta, *b);
                    (*a, *b) = (once(*a + by), subtract(*a, by));
                }
            }
        }
    }

    /// And back again.
    #[inline(never)]
    pub fn transform_back(&mut self) {
        let mut zeta = ZETAS[1..].iter().rev();
        for far in [2, 4, 8, 16, 32, 64, 128] {
            for block in self.0.chunks_exact_mut(2 * far) {
                let zeta = *zeta.next().expect("127 of them");
                let (low, high) = block.split_at_mut(far);
                for (a, b) in low.iter_mut().zip(high) {
                    let was = *a;
                    *a = once(was + *b);
                    *b = multiply(zeta, subtract(*b, was));
                }
            }
        }
        for a in &mut self.0 {
            // 128 to the power of -1.
            *a = multiply(*a, 3303);
        }
    }

    pub fn add(&mut self, other: &Self) {
        for (a, b) in self.0.iter_mut().zip(&other.0) {
            *a = once(*a + b);
        }
    }

    /// Turns itself into `from` less itself.
    pub fn take_from(&mut self, from: &Self) {
        for (a, b) in self.0.iter_mut().zip(&from.0) {
            *a = subtract(*b, *a);
        }
    }

    /// Adds the product of the `i`th two of a transformed polynomial with those of another.
    fn add_two(&mut self, i: usize, [a, b]: [u16; 2], by: &Self) {
        let [c, d] = [by.0[2 * i], by.0[2 * i + 1]];
        // 17 to the power of one more than twice the number that is `i / 2` backwards, and for
        // every other two that less than nothing.
        let zeta = ZETAS[64 + i / 2];
        let zeta = if i.is_multiple_of(2) { zeta } else { Q - zeta };
        let first = u32::from(multiply(multiply(b, d), zeta)) + u32::from(a) * u32::from(c);
        let second = u32::from(a) * u32::from(d) + u32::from(b) * u32::from(c);
        self.0[2 * i] = once(self.0[2 * i] + reduce(first));
        self.0[2 * i + 1] = once(self.0[2 * i + 1] + reduce(second));
    }

    pub fn add_product(&mut self, other: &Self, by: &Self) {
        for (i, two) in other.0.as_chunks().0.iter().enumerate() {
            self.add_two(i, *two, by);
        }
    }

    /// The same with one that is encoded.
    #[inline(never)]
    pub fn add_product_of_encoded(&mut self, other: &[u8; 384], by: &Self) {
        for (i, three) in other.as_chunks().0.iter().enumerate() {
            // Who gave it has been told off if these are too large (`is_reduced`).
            self.add_two(i, two(*three).map(|a| reduce(a.into())), by);
        }
    }

    /// The same with one that is made of random bytes, which are no secret: `SampleNTT`.
    pub fn add_product_of_uniform(&mut self, mut read: impl FnMut(&mut [u8]), by: &Self) {
        let (mut i, mut held) = (0, None);
        while i < N / 2 {
            let mut three = [0; 3];
            read(&mut three);
            for a in two(three).into_iter().filter(|a| *a < Q) {
                match held.take() {
                    None => held = Some(a),
                    Some(first) if i < N / 2 => {
                        self.add_two(i, [first, a], by);
                        i += 1;
                    }
                    Some(_) => {}
                }
            }
        }
    }

    /// Twelve bits for each number.
    pub fn encode(&self, out: &mut [u8; 384]) {
        for (two, out) in self.0.as_chunks::<2>().0.iter().zip(out.as_chunks_mut().0) {
            let [a, b] = *two;
            *out = [a as u8, (a >> 8 | b << 4) as u8, (b >> 4) as u8];
        }
    }

    /// Whether all numbers of an encoded one are below `Q`.
    pub fn is_reduced(encoded: &[u8; 384]) -> bool {
        let mut all = encoded.as_chunks().0.iter().flat_map(|three| two(*three));
        all.all(|a| a < Q)
    }

    /// Ten bits for each number.
    pub fn compress_10(&self, out: &mut [u8; 320]) {
        for (four, out) in self.0.as_chunks::<4>().0.iter().zip(out.as_chunks_mut().0) {
            let all = four
                .iter()
                .rev()
                .fold(0, |all, a| all << 10 | u64::from(compress_10(*a)));
            let bytes: [u8; 8] = all.to_le_bytes();
            *out = [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4]];
        }
    }

    pub fn decompress_10(&mut self, from: &[u8; 320]) {
        for (four, from) in self
            .0
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(from.as_chunks::<5>().0)
        {
            let all = from
                .iter()
                .rev()
                .fold(0u64, |all, byte| all << 8 | u64::from(*byte));
            for (i, a) in four.iter_mut().enumerate() {
                let bits = (all >> (10 * i)) as u32 & 0x3ff;
                *a = ((bits * u32::from(Q) + 512) >> 10) as u16;
            }
        }
    }

    /// Four bits for each number.
    pub fn compress_4(&self, out: &mut [u8; 128]) {
        for (two, out) in self.0.as_chunks::<2>().0.iter().zip(out) {
            *out = compress_4(two[0]) | compress_4(two[1]) << 4;
        }
    }

    pub fn decompress_4(&mut self, from: &[u8; 128]) {
        for (two, from) in self.0.as_chunks_mut::<2>().0.iter_mut().zip(from) {
            *two = [from & 15, from >> 4].map(|bits| (u16::from(bits) * Q + 8) >> 4);
        }
    }

    /// Adds half of `Q` wherever a message has a bit.
    pub fn add_message(&mut self, message: &[u8; 32]) {
        for (i, a) in self.0.iter_mut().enumerate() {
            let bit = u16::from(message[i / 8] >> (i % 8) & 1);
            *a = once(*a + (bit.wrapping_neg() & Q.div_ceil(2)));
        }
    }

    /// Which numbers are nearer to half of `Q` than to nothing, as the bits of a message.
    pub fn message(&self, out: &mut [u8; 32]) {
        for (eight, out) in self.0.as_chunks::<8>().0.iter().zip(out) {
            *out = eight
                .iter()
                .rev()
                .fold(0, |all, a| all << 1 | compress_1(*a));
        }
    }
}

// Rounding `a * 2^bits / Q` without a division, which would take longer for some secrets than for
// others on many chips. A test goes through all numbers.

fn compress_10(a: u16) -> u16 {
    ((((u64::from(a) << 10) + 1664) * 1_290_168) >> 32) as u16 & 0x3ff
}

fn compress_4(a: u16) -> u8 {
    ((((u64::from(a) << 4) + 1664) * 1_290_168) >> 32) as u8 & 15
}

fn compress_1(a: u16) -> u8 {
    ((((u64::from(a) << 1) + 1664) * 1_290_168) >> 32) as u8 & 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_numbers_are_rounded_and_reduced_as_by_dividing() {
        let q = u64::from(Q);
        for a in 0..Q {
            let divided = |bits: u32| {
                // To the nearest, as FIPS 203 has it: there is no half, as `Q` is odd.
                (((u64::from(a) << bits) * 2 + q) / (2 * q)) & ((1 << bits) - 1)
            };
            assert_eq!(u64::from(compress_10(a)), divided(10), "{a}");
            assert_eq!(u64::from(compress_4(a)), divided(4), "{a}");
            assert_eq!(u64::from(compress_1(a)), divided(1), "{a}");
        }
        for a in 0..2 * u32::from(Q) * u32::from(Q) {
            assert_eq!(u32::from(reduce(a)), a % u32::from(Q));
        }
    }

    #[test]
    fn there_and_back_is_the_same() {
        let mut one = Poly(core::array::from_fn(|i| (i * i * 7 % 3329) as u16));
        let was = one;
        one.transform();
        assert_ne!(one, was);
        one.transform_back();
        assert_eq!(one, was);
    }
}
