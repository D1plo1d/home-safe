//! How coarse the next picture is to be, so that all of them together take as many bits as
//! they may. The encoder does the same within a picture, block by block, given what is
//! foretold here.
//!
//! After Espressif's `h264_rc.c`.

/// The coarsest there is.
const COARSEST: i32 = 51;

/// What the encoder is told of a picture before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Aim {
    /// The quantiser to begin with: 0 is the finest, 51 the coarsest.
    pub quality: u8,
    /// How many bits a block may take, for how much it differs, in the encoder's own measure.
    pub rate: u16,
    /// How much a block will differ from what it is made from, on average.
    pub differs: u16,
}

/// What the encoder says of a picture after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Came {
    /// Bits it took.
    pub bits: u32,
    /// The quantisers of all its blocks together.
    pub qualities: u32,
    /// How much all its blocks differed.
    pub differ: u32,
}

/// See the module.
#[derive(Clone, Debug)]
pub struct Rate {
    finest: i32,
    coarsest: i32,
    /// Bits a picture, and a second.
    each: f32,
    a_second: f32,
    blocks: u32,
    /// Of the last four pictures.
    bits: [f32; 4],
    differ: [f32; 4],
    count: usize,
    /// The average quantiser of the last picture, and what goes on top of it.
    quality: i32,
    more: i32,
    /// How far above the target it was lately, and in all, in bits.
    above: f32,
    owed: f32,
}

impl Rate {
    /// For pictures of so many blocks (of 16 by 16 dots), so many a second. The quantiser
    /// stays from `finest` to `coarsest`.
    pub fn new(finest: u8, coarsest: u8, bits_a_second: u32, a_second: u8, blocks: u32) -> Self {
        let mut rate = Self {
            finest: finest.into(),
            coarsest: coarsest.into(),
            each: 0.0,
            a_second: 0.0,
            blocks,
            bits: [0.0; 4],
            differ: [2.0; 4],
            count: 0,
            quality: (i32::from(finest) + i32::from(coarsest)) / 2,
            more: 0,
            above: 0.0,
            owed: 0.0,
        };
        rate.set(bits_a_second, a_second);
        rate.bits = [rate.each; 4];
        rate
    }

    /// Another target from now on.
    pub fn set(&mut self, bits_a_second: u32, a_second: u8) {
        self.a_second = bits_a_second as f32;
        self.each = (self.a_second / f32::from(a_second.max(1))).max(1.0);
    }

    /// What to aim at with the next picture.
    pub fn aim(&self, is_key: bool) -> Aim {
        let average = |of: &[f32; 4]| of.iter().sum::<f32>() / 4.0;
        let (bits, differ) = (average(&self.bits), average(&self.differ));
        // What the last ones took too much of is made up for.
        let target = ((self.each * 10.0 - bits * 4.0) / 6.0).max(1.0);
        let differ = if bits > 0.0 {
            differ * target / bits
        } else {
            differ
        };
        let differ = differ.max(1.0);
        let a_block = (target / self.blocks as f32) as u32;
        let rate = 256.0 * a_block as f32 / differ / 15.0;
        Aim {
            quality: (self.quality + self.more).clamp(self.finest, self.coarsest) as u8,
            rate: if is_key {
                1
            } else {
                rate.clamp(1.0, 65535.0) as u16
            },
            differs: differ.min(4095.0) as u16,
        }
    }

    /// What came of it.
    pub fn came(&mut self, aim: Aim, is_key: bool, mut came: Came) {
        // The sum is counted with 19 bits, and not at all of a key frame.
        let expected = u32::from(aim.quality) * self.blocks;
        const WRAP: u32 = 1 << 19;
        if is_key && came.qualities == 0 {
            came.qualities = expected;
        } else if expected >= WRAP && came.qualities == expected - WRAP {
            came.qualities += WRAP;
        }
        self.quality = ((came.qualities / self.blocks) as i32).min(COARSEST);
        let bits = came.bits as f32;
        self.owed = (self.owed + bits - self.each).clamp(-self.a_second, self.a_second);
        self.bits[self.count % 4] = bits;
        self.differ[self.count % 4] = came.differ as f32 / self.blocks as f32;
        self.count = (self.count + 1) % 4;
        let above = self.bits.iter().sum::<f32>() / 4.0 / self.each - 1.0;
        if self.above > 10.0 {
            self.above *= 0.85;
        }
        self.above += above;
        self.more = self.above.clamp(-5.0, 5.0) as i32;
        // If much is owed, at least one step.
        let owed = self.owed / self.each;
        if owed > 0.2 {
            self.more = self.more.max(1);
        } else if owed < -0.2 {
            self.more = self.more.min(-1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An encoder that needs so many bits for a picture at quantiser 26, half as many for six
    /// more, and ten times as many for a key frame. It keeps its quantiser.
    fn encode(rate: &mut Rate, needs: f32, is_key: bool) -> (f32, u8) {
        let aim = rate.aim(is_key);
        assert!((1..=4095).contains(&aim.differs) && aim.rate >= 1);
        let finer = (26.0 - f32::from(aim.quality)) / 6.0;
        let bits = needs * f32::powf(2.0, finer) * if is_key { 10.0 } else { 1.0 };
        let came = Came {
            bits: bits as u32,
            qualities: (u32::from(aim.quality) * rate.blocks) % (1 << 19) * u32::from(!is_key),
            differ: rate.blocks * 8,
        };
        rate.came(aim, is_key, came);
        (bits, aim.quality)
    }

    #[test]
    fn it_takes_as_many_bits_as_it_may() {
        for (target, needs) in [
            (4_000_000, 200_000.0),
            (1_000_000, 60_000.0),
            (8_000_000, 400_000.0),
        ] {
            let mut rate = Rate::new(18, 45, target, 30, 3600);
            let mut seconds = std::vec::Vec::new();
            for _ in 0..20 {
                let second: f32 = (0..30).map(|i| encode(&mut rate, needs, i == 0).0).sum();
                seconds.push(second);
            }
            let last = seconds[10..].iter().sum::<f32>() / 10.0 / target as f32;
            assert!((0.8..1.2).contains(&last), "{target}: {last} {seconds:?}");
        }
    }

    #[test]
    fn it_stays_within_its_limits() {
        let mut rate = Rate::new(20, 40, 2_000_000, 30, 8160);
        // Nothing moves: as fine as it may be, and no finer.
        let still = (0..200).map(|_| encode(&mut rate, 100.0, false).1).last();
        assert_eq!(still, Some(20));
        let storm = (0..200).map(|_| encode(&mut rate, 5e6, false).1).last();
        assert_eq!(storm, Some(40));
        // Told of less room, it makes less.
        let mut rate = Rate::new(10, 51, 4_000_000, 30, 3600);
        for _ in 0..150 {
            encode(&mut rate, 150_000.0, false);
        }
        rate.set(1_000_000, 30);
        for _ in 0..60 {
            encode(&mut rate, 150_000.0, false);
        }
        let after = (0..60)
            .map(|_| encode(&mut rate, 150_000.0, false).0)
            .sum::<f32>()
            / 2.0;
        assert!((0.8e6..1.25e6).contains(&after), "{after}");
    }
}
