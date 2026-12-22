//! A device's own data in its flash: a journal that a power cut at any
//! moment leaves as it was before or after the last write.
//!
//! The flash given is two areas of the same size. One is in use: a
//! snapshot, then every write since, each on its own. When it is full, or
//! at the first write after a start (where the power may have gone in the
//! middle of a write, and flash half written cannot be written again), a
//! new snapshot goes into the other. That counts only once it is complete,
//! so there is always one area to go back to.
//!
//! ```text
//! area    = heading ‖ record × n ‖ record(end of snapshot) ‖ record × m
//! heading = "HSJ1" ‖ generation[4] ‖ 0[4] ‖ CRC-32 of those
//! record  = kind[1] ‖ 0 ‖ length[2] ‖ CRC-32(generation ‖ kind ‖ 0 ‖ length ‖ body)
//!           ‖ body, padded to 16 bytes
//! ```
//!
//! The area with the higher generation, of those complete, is the one in
//! use. Its records end where one does not check out: erased flash, what
//! an earlier generation left, or a write cut short. Numbers are big
//! endian. Everything is written in multiples of 16 bytes, once, as flash
//! encryption needs.

use alloc::vec::Vec;

/// Bytes erased at a time.
pub const SECTOR: u32 = 4096;
/// What writes are aligned to.
const BLOCK: usize = 16;
const MAGIC: [u8; 4] = *b"HSJ1";
/// The end of a snapshot.
const END: u8 = 0;

/// Flash for a device's own data.
pub trait Flash {
    /// How many bytes there are: whole sectors of 4 kB, an even number.
    fn len(&self) -> u32;
    /// Whether there is none.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Reads any bytes. `false`: it failed.
    fn read(&mut self, at: u32, out: &mut [u8]) -> bool;
    /// Erases the 4 kB sector at `at`.
    fn erase(&mut self, at: u32) -> bool;
    /// Writes to erased flash, `at` and the length multiples of 16.
    fn write(&mut self, at: u32, bytes: &[u8]) -> bool;
}

/// Why something was not written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    /// The area is full, or may not be written to: a new snapshot first.
    Full,
    /// The flash failed, or it does not fit even an empty area.
    Failed,
}

/// Where the journal stands.
pub(crate) struct Journal {
    /// The area in use, 0 or 1, and its generation; `None`: nothing kept.
    current: Option<(u32, u32)>,
    /// Where the next record goes, from the start of the area; `None`: a
    /// new snapshot first.
    end: Option<u32>,
}

/// CRC-32 (the common reflected one), a bit at a time.
fn crc(parts: &[&[u8]]) -> u32 {
    let mut crc = !0u32;
    for &byte in parts.iter().copied().flatten() {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

fn record(generation: u32, kind: u8, body: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(body.len()).ok()?.to_be_bytes();
    let head = [kind, 0, len[0], len[1]];
    let sum = crc(&[&generation.to_be_bytes(), &head, body]);
    let mut out = Vec::with_capacity((8 + body.len()).next_multiple_of(BLOCK));
    out.extend_from_slice(&head);
    out.extend_from_slice(&sum.to_be_bytes());
    out.extend_from_slice(body);
    out.resize(out.len().next_multiple_of(BLOCK), 0xff);
    Some(out)
}

/// The record at `at` of the area starting at `area`, and where the next
/// is.
fn read_record(
    flash: &mut impl Flash,
    area: u32,
    generation: u32,
    at: u32,
) -> Option<(u8, Vec<u8>, u32)> {
    let size = flash.len() / 2;
    let mut head = [0; 8];
    if at + 8 > size || !flash.read(area + at, &mut head) {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
    let next = at + (8 + len).next_multiple_of(BLOCK) as u32;
    if head[1] != 0 || next > size {
        return None;
    }
    let mut body = alloc::vec![0; len];
    if !flash.read(area + at + 8, &mut body) {
        return None;
    }
    let sum = crc(&[&generation.to_be_bytes(), &head[..4], &body]);
    (sum.to_be_bytes() == head[4..]).then_some((head[0], body, next))
}

impl Journal {
    /// Finds what is kept. [`Journal::read`] then gives it.
    pub(crate) fn open(flash: &mut impl Flash) -> Self {
        let size = flash.len() / 2;
        let mut best: Option<(u32, u32)> = None;
        for area in 0..2 {
            let mut heading = [0; BLOCK];
            if size == 0
                || !flash.read(area * size, &mut heading)
                || heading[..4] != MAGIC
                || heading[12..] != crc(&[&heading[..12]]).to_be_bytes()
            {
                continue;
            }
            let generation = u32::from_be_bytes(heading[4..8].try_into().expect("four bytes"));
            if best.is_some_and(|(_, newest)| newest >= generation) {
                continue;
            }
            let mut at = BLOCK as u32;
            while let Some((kind, _, next)) = read_record(flash, area * size, generation, at) {
                if kind == END {
                    best = Some((area, generation));
                    break;
                }
                at = next;
            }
        }
        Self {
            current: best,
            end: None,
        }
    }

    /// Hands what is kept to `each`, in the order it was written.
    pub(crate) fn read(&self, flash: &mut impl Flash, mut each: impl FnMut(u8, &[u8])) {
        let Some((area, generation)) = self.current else {
            return;
        };
        let area = area * (flash.len() / 2);
        let mut at = BLOCK as u32;
        while let Some((kind, body, next)) = read_record(flash, area, generation, at) {
            if kind != END {
                each(kind, &body);
            }
            at = next;
        }
    }

    /// Adds a record (`kind` not zero). Once this returns it outlasts a
    /// power cut.
    pub(crate) fn add(
        &mut self,
        flash: &mut impl Flash,
        kind: u8,
        body: &[u8],
    ) -> Result<(), Error> {
        let (Some((area, generation)), Some(at)) = (self.current, self.end) else {
            return Err(Error::Full);
        };
        // If this fails, what is there may be half written.
        self.end = None;
        self.end = Some(put(flash, area, generation, at, kind, body)?);
        Ok(())
    }

    /// Writes a snapshot: all that is to be kept, in place of what is.
    pub(crate) fn rewrite(
        &mut self,
        flash: &mut impl Flash,
        records: impl Iterator<Item = (u8, Vec<u8>)>,
    ) -> Result<(), Error> {
        let (area, generation) = match self.current {
            None => (0, 1),
            Some((area, generation)) => (1 - area, generation.wrapping_add(1).max(1)),
        };
        let start = area * (flash.len() / 2);
        let mut heading = [0; BLOCK];
        heading[..4].copy_from_slice(&MAGIC);
        heading[4..8].copy_from_slice(&generation.to_be_bytes());
        let sum = crc(&[&heading[..12]]);
        heading[12..].copy_from_slice(&sum.to_be_bytes());
        if flash.is_empty() || !flash.erase(start) || !flash.write(start, &heading) {
            return Err(Error::Failed);
        }
        let mut at = BLOCK as u32;
        for (kind, body) in records.chain(core::iter::once((END, Vec::new()))) {
            // Not fitting an empty area is for good.
            at = put(flash, area, generation, at, kind, &body).map_err(|_| Error::Failed)?;
        }
        self.current = Some((area, generation));
        self.end = Some(at);
        Ok(())
    }

    /// Erases everything but what is in use, after a snapshot that leaves
    /// something out for good. `false`: some of it could not be.
    pub(crate) fn clean(&self, flash: &mut impl Flash) -> bool {
        let (Some((area, _)), Some(end)) = (self.current, self.end) else {
            return false;
        };
        let size = flash.len() / 2;
        let used = (area * size)..(area * size + end);
        let mut ok = true;
        for sector in (0..flash.len()).step_by(SECTOR as usize) {
            if !used.contains(&sector) {
                ok &= flash.erase(sector);
            }
        }
        ok
    }
}

/// Writes a record at `at` of `area`, erasing each sector it comes to, and
/// says where the next goes.
fn put(
    flash: &mut impl Flash,
    area: u32,
    generation: u32,
    at: u32,
    kind: u8,
    body: &[u8],
) -> Result<u32, Error> {
    let size = flash.len() / 2;
    let bytes = record(generation, kind, body).ok_or(Error::Failed)?;
    let end = at + bytes.len() as u32;
    if end > size {
        return Err(Error::Full);
    }
    let start = area * size;
    let mut sector = at.next_multiple_of(SECTOR);
    while sector < end {
        if !flash.erase(start + sector) {
            return Err(Error::Failed);
        }
        sector += SECTOR;
    }
    if !flash.write(start + at, &bytes) {
        return Err(Error::Failed);
    }
    Ok(end)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    /// Flash that insists on being used as flash is, and can lose power
    /// after so many bytes written or erased.
    struct Chip {
        bytes: Vec<u8>,
        erased: Vec<bool>,
        power: usize,
        erases: usize,
    }

    impl Chip {
        fn new(sectors: usize) -> Self {
            // As with flash encryption: erased flash reads as anything.
            let bytes = (0..sectors * SECTOR as usize)
                .map(|i| (i * 131 + i / 7) as u8)
                .collect();
            Self {
                bytes,
                erased: vec![false; sectors * SECTOR as usize / BLOCK],
                power: usize::MAX,
                erases: 0,
            }
        }
    }

    impl Flash for Chip {
        fn len(&self) -> u32 {
            self.bytes.len() as u32
        }
        fn read(&mut self, at: u32, out: &mut [u8]) -> bool {
            let at = at as usize;
            out.copy_from_slice(&self.bytes[at..at + out.len()]);
            true
        }
        fn erase(&mut self, at: u32) -> bool {
            assert!(at.is_multiple_of(SECTOR));
            self.erases += 1;
            for block in at as usize / BLOCK..(at + SECTOR) as usize / BLOCK {
                if self.power < BLOCK {
                    self.power = 0;
                    return false;
                }
                self.power -= BLOCK;
                self.erased[block] = true;
                for byte in &mut self.bytes[block * BLOCK..(block + 1) * BLOCK] {
                    *byte = byte.wrapping_mul(77).wrapping_add(13);
                }
            }
            true
        }
        fn write(&mut self, at: u32, bytes: &[u8]) -> bool {
            let at = at as usize;
            assert!(at.is_multiple_of(BLOCK) && bytes.len().is_multiple_of(BLOCK));
            for (i, chunk) in bytes.chunks(BLOCK).enumerate() {
                let block = at / BLOCK + i;
                assert!(core::mem::take(&mut self.erased[block]), "written twice");
                let n = chunk.len().min(self.power);
                self.bytes[block * BLOCK..block * BLOCK + n].copy_from_slice(&chunk[..n]);
                self.power -= n;
                if n < chunk.len() {
                    return false;
                }
            }
            true
        }
    }

    /// What is kept: a list of records, the snapshot being all of them.
    fn all(chip: &mut Chip, journal: &Journal) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        journal.read(chip, |kind, body| {
            assert_eq!(kind, 1);
            // The first byte says what it replaces.
            let body = body.to_vec();
            match out.iter_mut().find(|old: &&mut Vec<u8>| old[0] == body[0]) {
                Some(old) => *old = body,
                None => out.push(body),
            }
        });
        out.sort();
        out
    }

    fn write(
        chip: &mut Chip,
        journal: &mut Journal,
        kept: &[Vec<u8>],
        body: &[u8],
    ) -> Result<(), Error> {
        match journal.add(chip, 1, body) {
            Err(Error::Full) => {
                let mut kept = kept.to_vec();
                kept.retain(|old| old[0] != body[0]);
                kept.push(body.to_vec());
                journal.rewrite(chip, kept.into_iter().map(|body| (1, body)))
            }
            other => other,
        }
    }

    #[test]
    fn what_is_written_is_there_after_a_power_cut_anywhere() {
        // Writes of all sizes, enough to fill an area several times over;
        // then the same with the power going after every so many bytes.
        let run = |power: usize| {
            let mut chip = Chip::new(4);
            chip.power = power;
            let mut journal = Journal::open(&mut chip);
            let mut kept: Vec<Vec<u8>> = Vec::new();
            for i in 0..120usize {
                let mut body = vec![i as u8; 1 + i * 37 % 700];
                body[0] = (i % 5) as u8;
                let before = kept.clone();
                kept.retain(|old| old[0] != body[0]);
                kept.push(body.clone());
                kept.sort();
                let done = write(&mut chip, &mut journal, &before, &body);
                if i % 40 == 39 || done.is_err() {
                    let failed = done.is_err();
                    chip.power = usize::MAX;
                    journal = Journal::open(&mut chip);
                    let there = all(&mut chip, &journal);
                    if failed {
                        assert!(there == kept || there == before, "write {i}");
                        // And it goes on from there.
                        write(&mut chip, &mut journal, &there, &body).unwrap();
                        journal = Journal::open(&mut chip);
                        assert_eq!(all(&mut chip, &journal), kept);
                        return None;
                    }
                    assert_eq!(there, kept);
                }
            }
            Some(usize::MAX - chip.power)
        };
        let whole = run(usize::MAX).unwrap();
        for power in (0..whole).step_by(97) {
            assert!(run(power).is_none(), "{power} of {whole}");
        }
    }

    #[test]
    fn nothing_there_and_no_room_are_said_so() {
        let mut chip = Chip::new(2);
        let mut journal = Journal::open(&mut chip);
        assert_eq!(all(&mut chip, &journal), Vec::<Vec<u8>>::new());
        assert_eq!(journal.add(&mut chip, 1, b"x"), Err(Error::Full));
        let large = (0..5u8).map(|i| (1, vec![i; 1000]));
        assert_eq!(journal.rewrite(&mut chip, large), Err(Error::Failed));
        // What was there before that is there still.
        journal
            .rewrite(&mut chip, core::iter::once((1, vec![9])))
            .unwrap();
        let large = (0..5u8).map(|i| (1, vec![i; 1000]));
        assert_eq!(journal.rewrite(&mut chip, large), Err(Error::Failed));
        let journal = Journal::open(&mut chip);
        assert_eq!(all(&mut chip, &journal), [vec![9]]);
        // Few erases: one for each sector used.
        assert_eq!(chip.erases, 3);
    }
}
