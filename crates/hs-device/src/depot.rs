//! Pieces of large files that this device keeps for others, on its card
//! (`docs/protocols/files.md`). They are ciphertext: whoever has the file's
//! reference can read them, and this device cannot.
//!
//! Each file has a *map*: its length, the hash of each of its pieces, and the lock
//! that lets whoever may do so have it forgotten. The file's id is the map's hash,
//! so a map and every piece can be checked by anybody.
//!
//! ```text
//! map    = length[4] ‖ lock[32] ‖ hash[32] × pieces
//! id     = SHA-256("home-safe/file/v2" ‖ map)
//! number = file here × 256 + (0 the map | 1 + piece | 255 kept until[8])
//! ```

use alloc::boxed::Box;
use alloc::vec::Vec;

use hs_crypto::kdf::sha256;

use crate::machine::{FileId, FileProblem, Files};

/// Bytes of a file in one packet, and what they are sealed.
pub(crate) const LEN: usize = 1024;
pub(crate) const SEALED: usize = LEN + 16;
/// Packets in a piece, at least. Twice as many until there are at most
/// [`PIECES`] pieces.
const PACKETS: u32 = 1024;
/// The most pieces of a file.
pub(crate) const PIECES: usize = 128;
/// A map without its hashes.
pub(crate) const MAP_HEAD: usize = 4 + 32;
const UNTIL: u32 = 255;
/// The time until which a file is kept is written down this much apart, in
/// milliseconds.
const DAY: u64 = 86_400_000;
/// One whose time is not known is kept this long.
const UNKNOWN_FOR: u64 = 7 * DAY;

/// How many packets a file of `len` bytes has.
pub(crate) fn packets(len: u32) -> u32 {
    len.div_ceil(LEN as u32)
}

/// How many of them make a piece.
pub(crate) fn piece_packets(len: u32) -> u32 {
    let mut size = PACKETS;
    while packets(len).div_ceil(size) > PIECES as u32 {
        size *= 2;
    }
    size
}

/// How many pieces it has. An empty file has one, with nothing in it.
pub(crate) fn pieces(len: u32) -> u32 {
    packets(len).div_ceil(piece_packets(len)).max(1)
}

/// All of a file's pieces, as bits.
pub(crate) fn all_pieces(len: u32) -> u128 {
    u128::MAX >> (PIECES as u32 - pieces(len))
}

/// Bytes of a packet, not sealed.
pub(crate) fn packet_len(len: u32, number: u32) -> usize {
    (len - number * LEN as u32).min(LEN as u32) as usize
}

/// Bytes of a piece as it is kept.
fn piece_len(len: u32, piece: u32) -> u32 {
    let size = piece_packets(len);
    let first = piece * size;
    let count = (packets(len) - first).min(size);
    let end = (u64::from(first + count) * LEN as u64).min(u64::from(len));
    (end - u64::from(first) * LEN as u64) as u32 + count * 16
}

/// What a file is called, by its map.
pub(crate) fn id_of(map: &[u8]) -> FileId {
    sha256(&[b"home-safe/file/v2", map])
}

/// Whether a map is of the file called `id`; its length then.
pub(crate) fn check_map(id: &FileId, map: &[u8]) -> Option<u32> {
    let len = u32::from_be_bytes(*map.first_chunk::<4>()?);
    let whole = map.len() == MAP_HEAD + 32 * pieces(len) as usize;
    (whole && id_of(map) == *id).then_some(len)
}

/// How much a device keeps of its fleet's files ([`crate::Device::set_depot`]).
#[derive(Clone, Copy, Debug)]
pub struct DepotRoom {
    /// Bytes on the card. Half of them at most are for other cells.
    pub bytes: u64,
    /// Files, whole or in part: each takes about 100 bytes of memory.
    pub files: usize,
}

/// A file that some of is here.
pub(crate) struct Kept {
    pub(crate) id: FileId,
    pub(crate) len: u32,
    slot: u32,
    /// The pieces that are here.
    pub(crate) have: u128,
    /// Those that are to come.
    pub(crate) coming: u128,
    /// Until when, in milliseconds since 1970, and what of that is written
    /// down.
    pub(crate) until: u64,
    noted: u64,
    /// It is not for this device's own cell.
    pub(crate) far: bool,
}

/// What is kept.
pub(crate) struct Depot {
    files: Box<dyn Files>,
    room: DepotRoom,
    pub(crate) kept: Vec<Kept>,
}

impl Depot {
    /// Finds what is on the card. What is of no use any more goes.
    pub(crate) fn open(files: Box<dyn Files>, room: DepotRoom) -> Self {
        let mut depot = Self {
            files,
            room,
            kept: Vec::new(),
        };
        let mut there = depot.files.list();
        there.sort_unstable();
        for (number, len) in &there {
            let slot = number / 256;
            match number % 256 {
                0 => {
                    let mut map = alloc::vec![0; (*len as usize).min(MAP_HEAD + 32 * PIECES)];
                    let count = depot.files.read(*number, 0, &mut map).unwrap_or(0);
                    if count == map.len() {
                        let id = id_of(&map);
                        if let Some(len) = check_map(&id, &map) {
                            depot.kept.push(Kept {
                                id,
                                len,
                                slot,
                                have: 0,
                                coming: 0,
                                until: 0,
                                noted: 0,
                                // As it is not known: it can be of no harm.
                                far: false,
                            });
                        }
                    }
                }
                rest => {
                    let Some(kept) = depot.kept.last_mut().filter(|kept| kept.slot == slot) else {
                        continue;
                    };
                    if rest == UNTIL {
                        let mut until = [0; 8];
                        if depot.files.read(*number, 0, &mut until) == Ok(8) {
                            kept.until = u64::from_be_bytes(until);
                            kept.noted = kept.until;
                        }
                    } else if rest <= pieces(kept.len) && *len == piece_len(kept.len, rest - 1) {
                        kept.have |= 1 << (rest - 1);
                    }
                }
            }
        }
        for (number, _) in there {
            let of_use = depot.kept.iter().any(|kept| {
                let rest = number % 256;
                kept.slot == number / 256
                    && (rest == 0 || rest == UNTIL || kept.have & 1 << (rest - 1) != 0)
            });
            if !of_use {
                let _ = depot.files.remove(number);
            }
        }
        depot
    }

    pub(crate) fn is_lost(&self) -> bool {
        self.files.is_lost()
    }

    pub(crate) fn find(&self, id: &FileId) -> Option<usize> {
        self.kept.iter().position(|kept| kept.id == *id)
    }

    /// Bytes there is room for: for this device's own cell, or anybody else, who
    /// get half of it at most.
    pub(crate) fn room(&self, far: bool) -> u64 {
        if self.kept.len() >= self.room.files {
            return 0;
        }
        let used = |all: bool| -> u64 {
            let kept = self.kept.iter().filter(|kept| all || kept.far);
            kept.map(|kept| {
                (0..pieces(kept.len))
                    .filter(|piece| (kept.have | kept.coming) & 1 << piece != 0)
                    .map(|piece| u64::from(piece_len(kept.len, piece)))
                    .sum::<u64>()
            })
            .sum()
        };
        let left = self.room.bytes.saturating_sub(used(true));
        if far {
            left.min((self.room.bytes / 2).saturating_sub(used(false)))
        } else {
            left
        }
    }

    /// Bytes that some pieces of a file take.
    pub(crate) fn takes(len: u32, wanted: u128) -> u64 {
        (0..pieces(len))
            .filter(|piece| wanted & 1 << piece != 0)
            .map(|piece| u64::from(piece_len(len, piece)))
            .sum()
    }

    fn put(&mut self, number: u32, bytes: &[u8]) -> bool {
        let done = self.files.create(number, bytes.len() as u32) == Ok(true)
            && bytes
                .chunks(4096)
                .enumerate()
                .all(|(i, part)| self.files.write(number, i as u32 * 4096, part) == Ok(true));
        if !done {
            let _ = self.files.remove(number);
        }
        done
    }

    /// Begins to keep a file, by its map: nothing of it yet.
    pub(crate) fn add(&mut self, id: FileId, map: &[u8], until: u64, far: bool) -> Option<usize> {
        if let Some(at) = self.find(&id) {
            return Some(at);
        }
        let len = check_map(&id, map)?;
        if self.kept.len() >= self.room.files {
            return None;
        }
        let slot = (0..).find(|slot| !self.kept.iter().any(|kept| kept.slot == *slot))?;
        if !self.put(slot * 256, map) {
            return None;
        }
        self.kept.push(Kept {
            id,
            len,
            slot,
            have: 0,
            coming: 0,
            until: 0,
            noted: 0,
            far,
        });
        let at = self.kept.len() - 1;
        self.renew(at, until);
        Some(at)
    }

    /// Keeps a file for longer.
    pub(crate) fn renew(&mut self, at: usize, until: u64) {
        let kept = &mut self.kept[at];
        kept.until = kept.until.max(until);
        if kept.until >= kept.noted + DAY {
            let (number, until) = (kept.slot * 256 + UNTIL, kept.until);
            if self.put(number, &until.to_be_bytes()) {
                self.kept[at].noted = until;
            }
        }
    }

    /// Forgets those whose time is over.
    pub(crate) fn tidy(&mut self, wall: u64) {
        let mut at = 0;
        while at < self.kept.len() {
            if self.kept[at].until == 0 {
                self.renew(at, wall + UNKNOWN_FOR);
            }
            if self.kept[at].until < wall {
                self.remove(at);
            } else {
                at += 1;
            }
        }
    }

    pub(crate) fn remove(&mut self, at: usize) {
        let kept = self.kept.swap_remove(at);
        // The map goes first: what is without one is of no use.
        for rest in core::iter::once(0)
            .chain(1..=pieces(kept.len))
            .chain([UNTIL])
        {
            let _ = self.files.remove(kept.slot * 256 + rest);
        }
    }

    /// A file's map.
    pub(crate) fn map(&mut self, at: usize) -> Option<Vec<u8>> {
        let kept = &self.kept[at];
        let mut map = alloc::vec![0; MAP_HEAD + 32 * pieces(kept.len) as usize];
        let count = self.files.read(kept.slot * 256, 0, &mut map).ok()?;
        (count == map.len()).then_some(map)
    }

    /// Packets of a file from `first` on as they are kept, `out` full of them or
    /// up to the end of their piece. How many bytes.
    pub(crate) fn read(&mut self, at: usize, first: u32, out: &mut [u8]) -> usize {
        let kept = &self.kept[at];
        let size = piece_packets(kept.len);
        let piece = first / size;
        if piece >= pieces(kept.len) || kept.have & 1 << piece == 0 {
            return 0;
        }
        let number = kept.slot * 256 + 1 + piece;
        let from = (first % size) * SEALED as u32;
        self.files.read(number, from, out).unwrap_or(0)
    }

    /// Makes room for a piece that is about to come.
    pub(crate) fn begin(&mut self, at: usize, piece: u32) -> Result<bool, FileProblem> {
        let kept = &self.kept[at];
        self.files
            .create(kept.slot * 256 + 1 + piece, piece_len(kept.len, piece))
    }

    /// The next bytes of it.
    pub(crate) fn write(&mut self, at: usize, piece: u32, from: u32, bytes: &[u8]) -> bool {
        let number = self.kept[at].slot * 256 + 1 + piece;
        self.files.write(number, from, bytes) == Ok(true)
    }

    /// All of it was there. If its hash is not `hash`, it goes again.
    pub(crate) fn end(&mut self, at: usize, piece: u32, hash: &[u8; 32]) -> bool {
        let map = self.map(at);
        let right = map.as_ref().and_then(|map| {
            map.get(MAP_HEAD + 32 * piece as usize..)?
                .first_chunk::<32>()
        }) == Some(hash);
        let kept = &mut self.kept[at];
        if right {
            kept.have |= 1 << piece;
            kept.coming &= !(1 << piece);
        } else {
            let _ = self.files.remove(kept.slot * 256 + 1 + piece);
        }
        right
    }

    /// A piece will not come.
    pub(crate) fn give_up(&mut self, at: usize, piece: u32) {
        let kept = &mut self.kept[at];
        kept.coming &= !(1 << piece);
        if kept.have & 1 << piece == 0 {
            let _ = self.files.remove(kept.slot * 256 + 1 + piece);
        }
    }
}
