//! JPEGs as webcams send them, made into JPEGs that anything can show.
//!
//! "MJPEG" leaves out the Huffman tables, as they are always the same. Not every program
//! knows them by heart.

use alloc::vec::Vec;

/// The tables of ITU-T T.81, K.3, as a part of a JPEG: for each how many codes there are of
/// every length, and what they stand for.
const TABLES: [u8; 420] = tables();

const fn tables() -> [u8; 420] {
    const DC_BRIGHT: [u8; 16] = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
    const DC_COLOUR: [u8; 16] = [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0];
    const AC_BRIGHT: [u8; 16] = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125];
    const AC_COLOUR: [u8; 16] = [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 119];
    const FIRST: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    const BRIGHT: [u8; 162] = *b"\x01\x02\x03\x00\x04\x11\x05\x12\x21\x31\x41\x06\x13\x51\x61\x07\x22\x71\x14\x32\x81\x91\xa1\x08\x23\x42\xb1\xc1\x15\x52\xd1\xf0\x24\x33\x62\x72\x82\x09\x0a\x16\x17\x18\x19\x1a\x25\x26\x27\x28\x29\x2a\x34\x35\x36\x37\x38\x39\x3a\x43\x44\x45\x46\x47\x48\x49\x4a\x53\x54\x55\x56\x57\x58\x59\x5a\x63\x64\x65\x66\x67\x68\x69\x6a\x73\x74\x75\x76\x77\x78\x79\x7a\x83\x84\x85\x86\x87\x88\x89\x8a\x92\x93\x94\x95\x96\x97\x98\x99\x9a\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xb2\xb3\xb4\xb5\xb6\xb7\xb8\xb9\xba\xc2\xc3\xc4\xc5\xc6\xc7\xc8\xc9\xca\xd2\xd3\xd4\xd5\xd6\xd7\xd8\xd9\xda\xe1\xe2\xe3\xe4\xe5\xe6\xe7\xe8\xe9\xea\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9\xfa";
    const COLOUR: [u8; 162] = *b"\x00\x01\x02\x03\x11\x04\x05\x21\x31\x06\x12\x41\x51\x07\x61\x71\x13\x22\x32\x81\x08\x14\x42\x91\xa1\xb1\xc1\x09\x23\x33\x52\xf0\x15\x62\x72\xd1\x0a\x16\x24\x34\xe1\x25\xf1\x17\x18\x19\x1a\x26\x27\x28\x29\x2a\x35\x36\x37\x38\x39\x3a\x43\x44\x45\x46\x47\x48\x49\x4a\x53\x54\x55\x56\x57\x58\x59\x5a\x63\x64\x65\x66\x67\x68\x69\x6a\x73\x74\x75\x76\x77\x78\x79\x7a\x82\x83\x84\x85\x86\x87\x88\x89\x8a\x92\x93\x94\x95\x96\x97\x98\x99\x9a\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xb2\xb3\xb4\xb5\xb6\xb7\xb8\xb9\xba\xc2\xc3\xc4\xc5\xc6\xc7\xc8\xc9\xca\xd2\xd3\xd4\xd5\xd6\xd7\xd8\xd9\xda\xe2\xe3\xe4\xe5\xe6\xe7\xe8\xe9\xea\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9\xfa";
    let mut out = [0; 420];
    // The mark, and how long what follows is.
    (out[0], out[1], out[2], out[3]) = (0xff, 0xc4, 0x01, 0xa2);
    let mut at = 4;
    let mut table = 0;
    while table < 4 {
        let (name, counts, values): (u8, &[u8; 16], &[u8]) = match table {
            0 => (0x00, &DC_BRIGHT, &FIRST),
            1 => (0x10, &AC_BRIGHT, &BRIGHT),
            2 => (0x01, &DC_COLOUR, &FIRST),
            _ => (0x11, &AC_COLOUR, &COLOUR),
        };
        out[at] = name;
        at += 1;
        let mut i = 0;
        while i < 16 {
            out[at] = counts[i];
            (at, i) = (at + 1, i + 1);
        }
        i = 0;
        while i < values.len() {
            out[at] = values[i];
            (at, i) = (at + 1, i + 1);
        }
        table += 1;
    }
    out
}

/// A picture as a camera sent it, as a whole JPEG. `None` if it is none, or cut short.
pub fn whole(mut bytes: Vec<u8>) -> Option<Vec<u8>> {
    if bytes.get(..2) != Some(&[0xff, 0xd8]) {
        return None;
    }
    // Some cameras fill up their last packet.
    let end = bytes.windows(2).rposition(|two| two == [0xff, 0xd9])?;
    bytes.truncate(end + 2);
    // From mark to mark, up to where the picture itself begins.
    let mut at = 2;
    let mut has_tables = false;
    loop {
        let &[0xff, mark, high, low] = bytes.get(at..at + 4)? else {
            return None;
        };
        match mark {
            0xc4 => has_tables = true,
            0xda => break,
            // It may be filled up in front of a mark.
            0xff => {
                at += 1;
                continue;
            }
            _ => {}
        }
        at += 2 + usize::from(u16::from_be_bytes([high, low])).max(2);
    }
    if !has_tables {
        bytes.splice(at..at, TABLES);
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A grey square of 8 x 8, made with the usual tables, as `ffmpeg` makes it.
    fn jpeg(with_tables: bool) -> Vec<u8> {
        let mut out = alloc::vec![0xff, 0xd8, 0xff, 0xdb, 0, 67, 0];
        out.extend([8; 64]);
        out.extend([0xff, 0xc0, 0, 11, 8, 0, 8, 0, 8, 1, 1, 0x11, 0]);
        if with_tables {
            out.extend(TABLES);
        }
        out.extend([0xff, 0xda, 0, 8, 1, 1, 0, 0, 63, 0, 0x2b, 0xff, 0xd9]);
        out
    }

    #[test]
    fn the_tables_are_put_in_where_they_are_missing() {
        assert_eq!(
            usize::from(u16::from_be_bytes([TABLES[2], TABLES[3]])),
            TABLES.len() - 2
        );
        for (counts, values) in [(5, 12), (34, 162), (213, 12), (242, 162)] {
            let sum: usize = TABLES[counts..counts + 16]
                .iter()
                .map(|n| usize::from(*n))
                .sum();
            assert_eq!(sum, values);
        }
        assert_eq!(whole(jpeg(true)), Some(jpeg(true)));
        assert_eq!(whole(jpeg(false)), Some(jpeg(true)));
        // Filled up behind.
        let mut long = jpeg(false);
        long.extend([0; 100]);
        assert_eq!(whole(long), Some(jpeg(true)));
        // Cut short anywhere it is none.
        for len in 0..jpeg(true).len() {
            assert_eq!(whole(jpeg(true)[..len].to_vec()), None);
        }
    }
}
