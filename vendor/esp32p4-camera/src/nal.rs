//! What goes before the encoder's own bits: the parameter sets, which say how large the
//! pictures are, and the head of each picture's slice. ITU-T H.264, 7.3.
//!
//! After Espressif's `h264_nal.c`.

use alloc::vec::Vec;

/// Bits, the highest first, with the bytes that keep start codes out.
struct Bits {
    bytes: Vec<u8>,
    now: u8,
    /// How many of `now` are there.
    count: u32,
    zeros: u32,
}

impl Bits {
    fn new(kind: u8) -> Self {
        let mut bits = Self {
            bytes: alloc::vec![0, 0, 0, 1],
            now: 0,
            count: 0,
            zeros: 0,
        };
        bits.put(kind.into(), 8);
        bits
    }

    fn put(&mut self, value: u32, count: u32) {
        for at in (0..count).rev() {
            self.now = self.now << 1 | (value >> at & 1) as u8;
            self.count += 1;
            if self.count < 8 {
                continue;
            }
            if self.zeros >= 2 && self.now <= 3 {
                self.bytes.push(3);
                self.zeros = 0;
            }
            self.zeros = if self.now == 0 { self.zeros + 1 } else { 0 };
            self.bytes.push(self.now);
            (self.now, self.count) = (0, 0);
        }
    }

    /// A number, the smaller the shorter (`ue(v)`).
    fn number(&mut self, value: u32) {
        let long = 32 - (value + 1).leading_zeros();
        self.put(0, long - 1);
        self.put(value + 1, long);
    }

    /// The same with a sign (`se(v)`).
    fn signed(&mut self, value: i32) {
        self.number(match value {
            1.. => value as u32 * 2 - 1,
            _ => value.unsigned_abs() * 2,
        });
    }

    fn end(mut self) -> Vec<u8> {
        self.put(1, 1);
        while self.count > 0 {
            self.put(0, 1);
        }
        self.bytes
    }
}

/// The lowest level (times ten) whose limits these pictures are within (Table A-1).
fn level(blocks: u32, a_second: u32) -> u32 {
    const LEVELS: [(u32, u32, u32); 9] = [
        (11_880, 396, 20),
        (19_800, 792, 21),
        (20_250, 1_620, 22),
        (40_500, 1_620, 30),
        (108_000, 3_600, 31),
        (216_000, 5_120, 32),
        (245_760, 8_192, 41),
        (522_240, 8_704, 42),
        (589_824, 22_080, 50),
    ];
    let fits = |level: &&(u32, u32, u32)| blocks * a_second <= level.0 && blocks <= level.1;
    LEVELS.iter().find(fits).map_or(51, |level| level.2)
}

/// The sequence and picture parameter sets, each with its start code. Constrained Baseline,
/// as the encoder makes it. `quality`: the quantiser that [`Slice::delta`] counts from.
pub fn parameter_sets(width: u16, height: u16, a_second: u8, quality: u8) -> Vec<u8> {
    let (width, height) = (u32::from(width), u32::from(height));
    let (across, down) = (width.div_ceil(16), height.div_ceil(16));
    let mut set = Bits::new(0x67);
    // Profile 66, and that what is made is also within 77's.
    set.put(0x42c0, 16);
    set.put(level(across * down, a_second.into()), 8);
    set.number(0);
    // Pictures are counted with eight bits, and shown in the order that they come.
    set.number(4);
    set.number(2);
    set.number(1);
    set.put(0, 1);
    set.number(across - 1);
    set.number(down - 1);
    set.put(0b11, 2);
    let (right, below) = (across * 16 - width, down * 16 - height);
    set.put(u32::from(right + below > 0), 1);
    if right + below > 0 {
        for edge in [0, right / 2, 0, below / 2] {
            set.number(edge);
        }
    }
    // What the colours mean (BT.709, 16 to 235), and how many pictures there are a second.
    set.put(0b1_0011_0101, 9);
    set.put(0x01_0101, 24);
    set.put(0b01, 2);
    set.put(1, 32);
    set.put(u32::from(a_second) * 2, 32);
    set.put(0b1_0000, 5);
    let mut sets = set.end();

    let mut set = Bits::new(0x68);
    set.number(0);
    set.number(0);
    set.put(0, 2);
    set.number(0);
    set.number(0);
    set.number(0);
    set.put(0, 3);
    let from = i32::from(quality) - 26;
    set.signed(from);
    set.signed(from);
    set.signed(0);
    set.put(0b100, 3);
    sets.extend(set.end());
    sets
}

/// The start of a picture, up to where the encoder goes on. Not whole bytes.
pub struct Slice {
    /// With the start code. The last is only partly filled, if `bits` says so.
    pub bytes: Vec<u8>,
    /// How many bits it has in all.
    pub bits: u32,
}

impl Slice {
    /// `number`: of the picture since the last key frame, which is 0. `delta`: how much its
    /// quantiser is above that of the parameter sets.
    pub fn new(number: u8, delta: i32) -> Self {
        let is_key = number == 0;
        let mut slice = Bits::new(if is_key { 0x65 } else { 0x41 });
        slice.number(0);
        slice.number(if is_key { 7 } else { 5 });
        slice.number(0);
        slice.put(number.into(), 8);
        if is_key {
            slice.number(0);
            slice.put(0, 2);
        } else {
            slice.put(0, 3);
        }
        slice.signed(delta);
        // The filter against blocks, as strong as usual.
        slice.number(0);
        slice.signed(0);
        slice.signed(0);
        let bits = slice.bytes.len() as u32 * 8 + slice.count;
        let mut bytes = slice.bytes;
        if slice.count > 0 {
            bytes.push(slice.now << (8 - slice.count));
        }
        Self { bytes, bits }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_written_as_the_standard_says() {
        let mut bits = Bits::new(0);
        for value in [0, 1, 2, 3, 7, 8] {
            bits.number(value);
        }
        // 1 010 011 00100 0001000 0001001, and the end.
        assert_eq!(
            bits.end()[5..],
            [0b1010_0110, 0b0100_0001, 0b0000_0010, 0b0110_0000]
        );
        let mut bits = Bits::new(0);
        for value in [0, 1, -1, 2, -2] {
            bits.signed(value);
        }
        assert_eq!(bits.end()[5..], [0b1010_0110, 0b0100_0010, 0b1100_0000]);
        // No start code comes about by chance.
        let mut bits = Bits::new(1);
        bits.put(0, 32);
        bits.put(2, 8);
        assert_eq!(bits.end()[5..], [0, 0, 3, 0, 0, 3, 2, 0x80]);
    }

    #[test]
    fn a_slice_begins_like_this() {
        let key = Slice::new(0, 0);
        assert_eq!(key.bytes[..5], [0, 0, 0, 1, 0x65]);
        // 1 0001000 1 00000000 1 00 1 1 1 1: 24 bits.
        assert_eq!((key.bits, key.bytes.len()), (40 + 24, 8));
        assert_eq!(key.bytes[5..], [0b1000_1000, 0b1000_0000, 0b0100_1111]);
        let next = Slice::new(1, -3);
        // 1 00110 1 00000001 000 00111 1 1 1: 26 bits.
        assert_eq!((next.bits, next.bytes.len()), (40 + 26, 9));
        assert_eq!(
            next.bytes[4..],
            [0x41, 0b1001_1010, 0b0000_0010, 0b0000_1111, 0b1100_0000]
        );
    }

    /// Whole pictures with these heads: of a key frame every block is as it is, of the next
    /// one all are as they were. Another decoder has to make that of them.
    #[test]
    fn another_decoder_reads_it() {
        use std::process::{Command, Stdio};
        let (width, height) = (70u16, 50u16);
        let blocks = usize::from(width.div_ceil(16) * height.div_ceil(16));
        let tail = |slice: Slice| {
            let count = slice.bits % 8;
            let mut bytes = slice.bytes;
            let now = if count > 0 {
                bytes.pop().unwrap() >> (8 - count)
            } else {
                0
            };
            Bits {
                bytes,
                now,
                count,
                zeros: 0,
            }
        };
        let mut film = parameter_sets(width, height, 30, 31);
        for number in 0..4 {
            let mut bits = tail(Slice::new(number, i32::from(number) * 2 - 3));
            if number > 0 {
                bits.number(blocks as u32);
            } else {
                for block in 0..blocks {
                    // As it is, from the next whole byte on.
                    bits.number(25);
                    while bits.count > 0 {
                        bits.put(0, 1);
                    }
                    (0..384).for_each(|_| bits.put(16 + block as u32 * 10, 8));
                }
            }
            film.extend(bits.end());
        }
        let ffmpeg = Command::new("ffmpeg")
            .args([
                "-v", "error", "-xerror", "-f", "h264", "-i", "-", "-f", "rawvideo", "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let Ok(mut ffmpeg) = ffmpeg else {
            std::eprintln!("there is no ffmpeg here: not tested");
            return;
        };
        std::io::Write::write_all(&mut ffmpeg.stdin.take().unwrap(), &film).unwrap();
        let out = ffmpeg.wait_with_output().unwrap();
        assert!(
            out.stderr.is_empty(),
            "{}",
            std::string::String::from_utf8_lossy(&out.stderr)
        );
        let picture = usize::from(width) * usize::from(height) * 3 / 2;
        assert_eq!(out.stdout.len(), 4 * picture);
        for picture in out.stdout.chunks(picture) {
            assert_eq!([picture[8], picture[24]], [16, 26]);
            assert_eq!(picture[usize::from(width) * 40 + 40], 16 + (2 * 5 + 2) * 10);
        }
    }

    #[test]
    fn levels() {
        assert_eq!(level(120 * 68, 30), 41);
        assert_eq!(level(80 * 45, 30), 31);
        assert_eq!(level(40 * 23, 10), 22);
        assert_eq!(level(200 * 200, 30), 51);
    }
}
