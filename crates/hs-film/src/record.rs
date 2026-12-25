//! Films in files: [`MAGIC`], and then every frame behind its head.
//!
//! ```text
//! head = kind[1] ‖ how many bytes the frame has[4] ‖ milliseconds since the first frame[4]
//! ```
//!
//! Numbers are big-endian. A frame of no bytes, or anything else that is no frame, ends the
//! film: what follows is there to fill the file up. Nothing says how long the file is or where a frame is, so that
//! one that was cut short, by a power cut say, is a film that ends a little earlier. The
//! browser makes an MP4 of it (`web/film.js`), which is what other programs can show.

use crate::Kind;

/// How a file with a film begins.
pub const MAGIC: [u8; 8] = *b"HSFILM1\n";

/// Bytes before each frame.
pub const HEAD: usize = 9;

/// What goes before a frame of so many bytes.
pub fn head(kind: Kind, len: usize, ms: u32) -> [u8; HEAD] {
    let mut head = [kind as u8; HEAD];
    head[1..5].copy_from_slice(&(len as u32).to_be_bytes());
    head[5..].copy_from_slice(&ms.to_be_bytes());
    head
}

/// The frames of a file. It ends where the file does, or at the first thing that is none.
pub fn frames(file: &[u8]) -> impl Iterator<Item = (Kind, u32, &[u8])> {
    let mut rest = file.strip_prefix(&MAGIC[..]).unwrap_or(&[]);
    core::iter::from_fn(move || {
        let (head, after) = rest.split_first_chunk::<HEAD>()?;
        let kind = Kind::from_byte(head[0])?;
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let ms = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
        let (frame, after) = after.split_at_checked(len).filter(|_| len > 0)?;
        rest = after;
        Some((kind, ms, frame))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn what_was_written_is_read_and_a_cut_loses_only_the_end() {
        let mut file = MAGIC.to_vec();
        let films = [
            (Kind::Key, 0, &b"abc"[..]),
            (Kind::Follows, 33, b"z"),
            (Kind::Jpeg, 70, b"xy"),
        ];
        for (kind, ms, bytes) in films {
            file.extend(head(kind, bytes.len(), ms));
            file.extend(bytes);
        }
        assert_eq!(frames(&file).collect::<Vec<_>>(), films);
        for cut in 0..file.len() {
            let got: Vec<_> = frames(&file[..cut]).collect();
            assert!(got.len() < 3 && got[..] == films[..got.len()]);
        }
        // Filled up with zeros.
        let whole = file.len();
        file.extend([0; 40]);
        assert_eq!(frames(&file).count(), 3);
        file.truncate(whole);
        file[8] = 9;
        assert_eq!(frames(&file).count(), 0);
        assert_eq!(frames(b"something else entirely").count(), 0);
    }
}
