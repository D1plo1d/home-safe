//! The store's changes as bytes: how they travel between devices and how a
//! copy is kept in flash.
//!
//! ```text
//! change = time[8] ‖ replica[8] ‖ key length[1] ‖ key
//!          ‖ 00 (deleted), or 01 ‖ value length[2] ‖ value
//! ```
//!
//! Numbers are big endian.

use alloc::vec::Vec;

use crate::Replica;
use crate::store::{Change, Stamp};

/// The longest key.
pub const MAX_KEY_LEN: usize = 64;
/// The longest value.
pub const MAX_VALUE_LEN: usize = 512;

/// Bytes a change takes.
pub fn change_len(key: usize, value: Option<usize>) -> usize {
    8 + 8 + 1 + key + 1 + value.map_or(0, |value| 2 + value)
}

/// Appends a change.
pub fn write_change(change: &Change, out: &mut Vec<u8>) {
    out.extend_from_slice(&change.stamp.time.to_be_bytes());
    out.extend_from_slice(&change.stamp.replica.0);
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
    let (head, rest) = bytes.split_at_checked(17)?;
    let time = u64::from_be_bytes(head[..8].try_into().ok()?);
    let replica = Replica(head[8..16].try_into().ok()?);
    let key_len = usize::from(head[16]);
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
        },
        taken,
    ))
}

/// Reads changes until `bytes` runs out; `None` if any is malformed.
pub fn read_changes(mut bytes: &[u8]) -> Option<Vec<Change>> {
    let mut changes = Vec::new();
    while !bytes.is_empty() {
        let (change, taken) = read_change(bytes)?;
        changes.push(change);
        bytes = &bytes[taken..];
    }
    Some(changes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_read_back() {
        let changes = [
            Change {
                key: b"lights/porch".to_vec(),
                value: Some(b"on at dusk".to_vec()),
                stamp: Stamp {
                    time: 1_765_000_000_123,
                    replica: Replica([7; 8]),
                },
            },
            Change {
                key: b"gone".to_vec(),
                value: None,
                stamp: Stamp {
                    time: 3,
                    replica: Replica([1; 8]),
                },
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
        assert_eq!(read_changes(&bytes).unwrap(), changes);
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
        };
        let mut bytes = Vec::new();
        write_change(&change, &mut bytes);
        for cut in 0..bytes.len() {
            assert_eq!(read_change(&bytes[..cut]), None, "cut at {cut}");
        }
        let mut long_key = bytes.clone();
        long_key[16] = MAX_KEY_LEN as u8 + 1;
        assert_eq!(read_change(&long_key), None);
    }
}
