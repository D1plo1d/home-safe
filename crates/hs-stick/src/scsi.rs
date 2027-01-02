//! What goes before and after each transfer, and the commands in it.

use crate::stick::Way;

/// How long what begins a command is, and what ends it.
pub const BEGINS: usize = 31;
pub const ENDS: usize = 13;
const BEGINS_WITH: [u8; 4] = *b"USBC";
const ENDS_WITH: [u8; 4] = *b"USBS";

/// A command: its bytes, how many of them count, which way its data goes and how many bytes that is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Command {
    pub bytes: [u8; 16],
    pub len: u8,
    pub way: Way,
    pub data: u32,
}

impl Command {
    fn new<const N: usize>(bytes: [u8; N], way: Way, data: u32) -> Self {
        let mut all = [0; 16];
        all[..N].copy_from_slice(&bytes);
        Self {
            bytes: all,
            len: N as u8,
            way,
            data,
        }
    }

    /// Whether it is ready.
    pub fn is_ready() -> Self {
        Self::new([0; 6], Way::Out, 0)
    }

    /// What went wrong last.
    pub fn why() -> Self {
        Self::new([0x03, 0, 0, 0, 18, 0], Way::In, 18)
    }

    /// What it is.
    pub fn what() -> Self {
        Self::new([0x12, 0, 0, 0, 36, 0], Way::In, 36)
    }

    /// How many blocks it has, and how large they are.
    pub fn size() -> Self {
        Self::new([0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], Way::In, 8)
    }

    fn blocks(kind: u8, from: u32, count: u16, way: Way) -> Self {
        let ([a, b, c, d], [e, f]) = (from.to_be_bytes(), count.to_be_bytes());
        let data = u32::from(count) * crate::BLOCK as u32;
        Self::new([kind, 0, a, b, c, d, 0, e, f, 0], way, data)
    }

    pub fn read(from: u32, count: u16) -> Self {
        Self::blocks(0x28, from, count, Way::In)
    }

    pub fn write(from: u32, count: u16) -> Self {
        Self::blocks(0x2a, from, count, Way::Out)
    }

    /// Writes down what it still holds in its memory.
    pub fn settle() -> Self {
        Self::new([0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0], Way::Out, 0)
    }

    /// What goes before its data.
    pub fn begins(&self, tag: u32) -> [u8; BEGINS] {
        let mut out = [0; BEGINS];
        out[..4].copy_from_slice(&BEGINS_WITH);
        out[4..8].copy_from_slice(&tag.to_le_bytes());
        out[8..12].copy_from_slice(&self.data.to_le_bytes());
        out[12] = if self.way == Way::In { 0x80 } else { 0 };
        out[14] = self.len;
        out[15..].copy_from_slice(&self.bytes);
        out
    }
}

/// How a command went: how many bytes of its data were left out, and whether it was done. `None` if
/// that is not what came, or not about this command, or the stick has lost its place.
pub fn ended(bytes: &[u8], tag: u32) -> Option<(u32, bool)> {
    let bytes: &[u8; ENDS] = bytes.try_into().ok()?;
    let word = |at: usize| u32::from_le_bytes([0, 1, 2, 3].map(|i| bytes[at + i]));
    let is_about = bytes[..4] == ENDS_WITH && word(4) == tag;
    (is_about && bytes[12] < 2).then(|| (word(8), bytes[12] == 0))
}
