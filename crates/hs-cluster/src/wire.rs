//! The store's changes and summaries as bytes: how they travel between
//! devices and how a copy is kept in flash.
//!
//! ```text
//! summary = count[1] ‖ (replica[8] ‖ changes seen[8])*
//! change  = time[8] ‖ replica[8] ‖ sequence[8] ‖ key length[1] ‖ key
//!           ‖ 00 (deleted), or 01 ‖ value length[2] ‖ value
//! ```
//!
//! Numbers are big endian.

use alloc::vec::Vec;

use crate::Replica;
use crate::store::{Change, Stamp, Summary};

/// The longest key.
pub const MAX_KEY_LEN: usize = 64;
/// The longest value.
pub const MAX_VALUE_LEN: usize = 512;
/// The most devices a summary can name.
pub const MAX_REPLICAS: usize = 32;

/// Bytes a change takes.
pub fn change_len(key: usize, value: Option<usize>) -> usize {
    8 + 8 + 8 + 1 + key + 1 + value.map_or(0, |value| 2 + value)
}

/// Bytes a summary takes.
pub fn summary_len(summary: &Summary) -> usize {
    1 + 16 * summary.len()
}

/// Appends a summary.
pub fn write_summary(summary: &Summary, out: &mut Vec<u8>) {
    out.push(summary.len() as u8);
    for (replica, count) in summary {
        out.extend_from_slice(&replica.0);
        out.extend_from_slice(&count.to_be_bytes());
    }
}

/// Reads a summary from the start of `bytes`; returns it and how many
/// bytes it took.
pub fn read_summary(bytes: &[u8]) -> Option<(Summary, usize)> {
    let (&count, mut rest) = bytes.split_first()?;
    let count = usize::from(count);
    if count > MAX_REPLICAS {
        return None;
    }
    let mut summary = Summary::new();
    for _ in 0..count {
        let (entry, tail) = rest.split_at_checked(16)?;
        let replica = Replica(entry[..8].try_into().ok()?);
        let seen = u64::from_be_bytes(entry[8..].try_into().ok()?);
        summary.insert(replica, seen);
        rest = tail;
    }
    Some((summary, 1 + 16 * count))
}

/// Appends a change.
pub fn write_change(change: &Change, out: &mut Vec<u8>) {
    out.extend_from_slice(&change.stamp.time.to_be_bytes());
    out.extend_from_slice(&change.stamp.replica.0);
    out.extend_from_slice(&change.sequence.to_be_bytes());
    out.push(change.key.len() as u8);
    out.extend_from_slice(&change.key);
    match &change.value {
        None => out.push(0),
        Some(value) => {
            out.push(1);
            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
            out.extend_from_slice(value);
        }
    }
}

/// Reads a change from the start of `bytes`; returns it and how many bytes
/// it took. Keys and values longer than the limits are refused.
pub fn read_change(bytes: &[u8]) -> Option<(Change, usize)> {
    let (head, rest) = bytes.split_at_checked(25)?;
    let time = u64::from_be_bytes(head[..8].try_into().ok()?);
    let replica = Replica(head[8..16].try_into().ok()?);
    let sequence = u64::from_be_bytes(head[16..24].try_into().ok()?);
    let key_len = usize::from(head[24]);
    if key_len > MAX_KEY_LEN {
        return None;
    }
    let (key, rest) = rest.split_at_checked(key_len)?;
    let (&flag, rest) = rest.split_first()?;
    let value = match flag {
        0 => None,
        1 => {
            let (len, rest) = rest.split_at_checked(2)?;
            let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
            if len > MAX_VALUE_LEN {
                return None;
            }
            Some(rest.get(..len)?.to_vec())
        }
        _ => return None,
    };
    let taken = change_len(key_len, value.as_ref().map(Vec::len));
    Some((
        Change {
            key: key.to_vec(),
            value,
            stamp: Stamp { time, replica },
            sequence,
        },
        taken,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_and_summaries_read_back() {
        let changes = [
            Change {
                key: b"lights/porch".to_vec(),
                value: Some(b"on at dusk".to_vec()),
                stamp: Stamp {
                    time: 1_765_000_000_123,
                    replica: Replica([7; 8]),
                },
                sequence: 42,
            },
            Change {
                key: b"gone".to_vec(),
                value: None,
                stamp: Stamp {
                    time: 3,
                    replica: Replica([1; 8]),
                },
                sequence: 1,
            },
        ];
        let mut bytes = Vec::new();
        for change in &changes {
            write_change(change, &mut bytes);
        }
        let mut at = 0;
        for change in &changes {
            let (read, taken) = read_change(&bytes[at..]).unwrap();
            assert_eq!(&read, change);
            assert_eq!(
                taken,
                change_len(change.key.len(), change.value.as_ref().map(Vec::len))
            );
            at += taken;
        }
        assert_eq!(at, bytes.len());

        let summary: Summary = [(Replica([1; 8]), 5), (Replica([2; 8]), 9)].into();
        let mut bytes = Vec::new();
        write_summary(&summary, &mut bytes);
        assert_eq!(bytes.len(), summary_len(&summary));
        assert_eq!(read_summary(&bytes), Some((summary, bytes.len())));
    }

    #[test]
    fn short_or_oversized_input_is_refused() {
        let change = Change {
            key: b"k".to_vec(),
            value: Some(b"v".to_vec()),
            stamp: Stamp {
                time: 1,
                replica: Replica([1; 8]),
            },
            sequence: 1,
        };
        let mut bytes = Vec::new();
        write_change(&change, &mut bytes);
        for cut in 0..bytes.len() {
            assert_eq!(read_change(&bytes[..cut]), None, "cut at {cut}");
        }
        let mut long_key = bytes.clone();
        long_key[24] = MAX_KEY_LEN as u8 + 1;
        assert_eq!(read_change(&long_key), None);
        assert_eq!(read_summary(&[MAX_REPLICAS as u8 + 1]), None);
    }
}
