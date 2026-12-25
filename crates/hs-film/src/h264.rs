//! What has to be known of H.264 in order to pass it on: where its parts begin, and which
//! pictures can be shown by themselves. (ITU-T H.264, 7.3.1 and Annex B.)

use alloc::vec::Vec;

use crate::Kind;

const SLICE: u8 = 1;
const KEY_SLICE: u8 = 5;
const SEQUENCE: u8 = 7;
const PICTURE: u8 = 8;

/// The parts (NAL units) of a stream with start codes, each without its own.
pub fn parts(stream: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = after_start(stream);
    core::iter::from_fn(move || {
        let part = rest?;
        let end = start(part);
        rest = end.and_then(|at| part.get(at + 3..));
        let part = &part[..end.unwrap_or(part.len())];
        // Zeros at the end belong to the next start code.
        let zeros = part.iter().rev().take_while(|byte| **byte == 0).count();
        Some(&part[..part.len() - zeros])
    })
    .filter(|part| !part.is_empty())
}

/// Where the next `00 00 01` is.
fn start(bytes: &[u8]) -> Option<usize> {
    let mut at = 0;
    while at + 2 < bytes.len() {
        // The third byte tells how far there can be none.
        match bytes[at + 2] {
            0 => at += 1,
            1 if bytes[at] == 0 && bytes[at + 1] == 0 => return Some(at),
            _ => at += 3,
        }
    }
    None
}

fn after_start(bytes: &[u8]) -> Option<&[u8]> {
    start(bytes).and_then(|at| bytes.get(at + 3..))
}

/// Makes frames of what a camera sends for each picture.
///
/// Cameras differ in when they send the parameter sets, without which a decoder cannot
/// begin: with every key frame, only with the first, or by themselves. Here every key frame
/// gets them.
#[derive(Debug, Default)]
pub struct Sorter {
    sequence: Vec<u8>,
    picture: Vec<u8>,
}

/// Parameter sets are a few dozen bytes. What is longer is something else.
const LONGEST_SET: usize = 256;

impl Sorter {
    /// Of a camera that has sent nothing yet.
    pub const fn new() -> Self {
        Self {
            sequence: Vec::new(),
            picture: Vec::new(),
        }
    }

    /// What a picture is, and its bytes ready to be shown. `None` if there is no picture in
    /// it, or one that nobody can begin with and that needs parameters that never came.
    pub fn sort(&mut self, bytes: Vec<u8>) -> Option<(Kind, Vec<u8>)> {
        let mut kind = None;
        let mut has_sets = 0;
        for part in parts(&bytes) {
            match part[0] & 0x1f {
                SEQUENCE if part.len() <= LONGEST_SET => {
                    keep(&mut self.sequence, part);
                    has_sets |= 1;
                }
                PICTURE if part.len() <= LONGEST_SET => {
                    keep(&mut self.picture, part);
                    has_sets |= 2;
                }
                KEY_SLICE => {
                    kind = Some(Kind::Key);
                    // The rest is slices: long, and nothing new in them.
                    break;
                }
                // Up to 4: slices, in one piece or in partitions.
                SLICE..KEY_SLICE => {
                    kind = Some(Kind::Follows);
                    break;
                }
                _ => {}
            }
        }
        if self.sequence.is_empty() || self.picture.is_empty() {
            return None;
        }
        let kind = kind?;
        if kind == Kind::Follows || has_sets == 3 {
            return Some((kind, bytes));
        }
        let mut whole = Vec::new();
        whole.reserve_exact(bytes.len() + self.sequence.len() + self.picture.len() + 8);
        for set in [&self.sequence, &self.picture] {
            whole.extend_from_slice(&[0, 0, 0, 1]);
            whole.extend_from_slice(set);
        }
        whole.extend_from_slice(&bytes);
        Some((kind, whole))
    }
}

fn keep(place: &mut Vec<u8>, part: &[u8]) {
    if place != part {
        place.clear();
        place.extend_from_slice(part);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn a_stream_is_cut_at_its_start_codes() {
        let stream = [
            0, 0, 0, 1, 0x67, 1, 2, 0, 0, 1, 0x68, 3, 0, 0, 0, 1, 0x65, 0, 0, 3, 1, 9,
        ];
        let all: Vec<&[u8]> = parts(&stream).collect();
        assert_eq!(all, [&[0x67, 1, 2][..], &[0x68, 3], &[0x65, 0, 0, 3, 1, 9]]);
        for nothing in [
            &[][..],
            &[0, 0],
            &[0, 0, 1],
            &[1, 2, 3, 4],
            &[0, 0, 1, 0, 0, 1],
        ] {
            assert_eq!(parts(nothing).count(), 0, "{nothing:?}");
        }
        // Whatever comes, it ends, and gives no more than there was.
        let mut state = 1u32;
        for _ in 0..2000 {
            let noise: Vec<u8> = (0..60)
                .map(|_| {
                    state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
                    (state >> 16) as u8 % 3
                })
                .collect();
            assert!(parts(&noise).map(<[u8]>::len).sum::<usize>() <= 60);
        }
    }

    #[test]
    fn a_key_frame_always_has_what_a_decoder_needs() {
        let mut sorter = Sorter::new();
        let slice = |kind: u8| vec![0, 0, 1, kind, 0x88, 7, 7];
        assert!(
            sorter.sort(slice(0x65)).is_none(),
            "nothing to decode it with"
        );
        // By themselves, as some cameras send them first.
        assert!(
            sorter
                .sort(vec![0, 0, 1, 0x67, 1, 0, 0, 1, 0x68, 2])
                .is_none()
        );
        let (kind, bytes) = sorter.sort(slice(0x65)).unwrap();
        assert_eq!(kind, Kind::Key);
        let all: Vec<u8> = parts(&bytes).map(|part| part[0] & 0x1f).collect();
        assert_eq!(all, [7, 8, 5]);
        // One that has them stays as it is.
        let (kind, again) = sorter.sort(bytes.clone()).unwrap();
        assert!(kind == Kind::Key && again == bytes);
        let (kind, bytes) = sorter.sort(slice(0x41)).unwrap();
        assert!(kind == Kind::Follows && bytes == slice(0x41));
    }
}
