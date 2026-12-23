//! Named records on an SD card: what a device keeps there of other
//! devices' data (`docs/protocols/card.md`).
//!
//! No I/O of its own: a [`Disk`] is anything with 512-byte sectors, which
//! in the firmware is one file on the card. Records are written one after
//! another, never over one still wanted, so a power cut loses at most the record
//! being written; room is made by moving what is still wanted out of the
//! emptiest stretch of the file.
//!
//! A card can be taken out and read, or changed, by anyone. So everything
//! but lengths and counts is sealed (ChaCha20-Poly1305) under a key only
//! the device can derive, and a record that does not open is as good as
//! not there. Each start of the device seals under a key of its own, made
//! with a fresh random salt: a card put back to an earlier state cannot
//! make the device use a key and a nonce twice. Such a card can show the
//! device its own older records; whoever uses this has to be able to tell
//! (held data carries its writer's signature and version).
//!
//! ```text
//! file    = segment × n                       (256 kB each)
//! segment = heading (one sector) ‖ record × m
//! heading = "HSCS" ‖ generation[8] ‖ SHA-256 of those, first 8 bytes
//! record  = "HSCR" ‖ generation[8] ‖ sectors[2] ‖ label length[2] ‖ contents length[4]
//!           ‖ number[8] ‖ salt[16] ‖ sealed(label) ‖ sealed(contents), to a whole sector
//! label   = name length[1] ‖ name ‖ note
//! ```
//!
//! A segment is scanned from its start until something that is not a
//! record of its generation. A record replaced or forgotten has its first
//! sector written over with one that says so ("HSCX" in place of "HSCR",
//! and nothing sealed), so that what is on the card is what is kept; if
//! the power went in between, the record with the highest number counts.
//! Numbers are big endian.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(feature = "card")]
pub mod card;
#[cfg(feature = "card")]
pub mod files;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use hs_crypto::aead::{TAG_LEN, open, seal};
use hs_crypto::kdf::{Prk, SymmetricKey, sha256};

/// Bytes in a sector.
pub const SECTOR: usize = 512;
/// Sectors in a segment.
pub const SEGMENT: u32 = 512;
/// The most sectors one record takes: two fit a segment beside its heading,
/// so no segment is left mostly empty because the next record did not fit.
const RECORD_AT_MOST: u32 = (SEGMENT - 1) / 2;
/// The fewest segments a shelf works with.
const SEGMENTS_AT_LEAST: u32 = 4;
/// Bytes in a record before what is sealed.
const HEAD: usize = 4 + 8 + 2 + 2 + 4 + 8 + 16;
/// Where the part of the head that sealing covers starts. The generation,
/// before it, changes when a record is moved.
const COVERED: usize = 12;
/// The most bytes a name and its note take together: they share the first
/// sector with the head.
pub const LABEL_AT_MOST: usize = SECTOR - HEAD - TAG_LEN - 1;
/// The most bytes of contents a record holds with the longest label.
pub const CONTENTS_AT_MOST: usize = (RECORD_AT_MOST as usize - 1) * SECTOR - TAG_LEN;

const HEADING_MAGIC: [u8; 4] = *b"HSCS";
const RECORD_MAGIC: [u8; 4] = *b"HSCR";
const GONE_MAGIC: [u8; 4] = *b"HSCX";
/// Generations past this are not ours: nothing writes that often.
const GENERATION_AT_MOST: u64 = 1 << 48;
/// Sectors moved at a time.
const MOVED_AT_ONCE: usize = 8;

/// Where a shelf is kept: a run of sectors that grows as it is written.
pub trait Disk {
    /// What can go wrong.
    type Error;
    /// How many sectors have been written so far, holes included.
    fn sectors(&self) -> u32;
    /// Reads whole sectors, all of them written before.
    fn read(&mut self, sector: u32, out: &mut [u8]) -> Result<(), Self::Error>;
    /// Writes whole sectors. Past the end, the disk grows; what is left out
    /// in between may read as anything.
    fn write(&mut self, sector: u32, bytes: &[u8]) -> Result<(), Self::Error>;
    /// Returns once what was written would survive a power cut.
    fn flush(&mut self) -> Result<(), Self::Error>;
}

/// Why something was not kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error<E> {
    /// The card failed, or is gone.
    Disk(E),
    /// The record is larger than a record may be.
    TooLarge,
    /// More is kept already than there is room for ([`Shelf::room`]).
    Full,
}

impl<E> From<E> for Error<E> {
    fn from(error: E) -> Self {
        Error::Disk(error)
    }
}

/// A record found when the shelf was opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// Its name.
    pub name: Vec<u8>,
    /// The note put with it.
    pub note: Vec<u8>,
    /// Bytes of contents.
    pub len: usize,
}

#[derive(Clone, Copy)]
struct Place {
    segment: u32,
    /// From the start of the segment.
    sector: u32,
    sectors: u32,
    number: u64,
}

#[derive(Clone, Copy, Default)]
struct Segment {
    /// Zero: free.
    generation: u64,
    /// Sectors of live records.
    live: u32,
}

/// A record's head, as read.
struct Head {
    /// Replaced or forgotten.
    gone: bool,
    generation: u64,
    sectors: u32,
    label: usize,
    contents: usize,
    number: u64,
    salt: [u8; 16],
}

impl Head {
    fn read(sector: &[u8]) -> Option<Head> {
        let u16_at = |at: usize| u16::from_be_bytes(sector[at..at + 2].try_into().expect("two"));
        let u64_at = |at: usize| u64::from_be_bytes(sector[at..at + 8].try_into().expect("eight"));
        let gone = sector[..4] == GONE_MAGIC;
        if !gone && sector[..4] != RECORD_MAGIC {
            return None;
        }
        let head = Head {
            gone,
            generation: u64_at(4),
            sectors: u32::from(u16_at(12)),
            label: usize::from(u16_at(14)),
            contents: u32::from_be_bytes(sector[16..20].try_into().expect("four")) as usize,
            number: u64_at(20),
            salt: sector[28..44].try_into().expect("sixteen"),
        };
        (head.label <= LABEL_AT_MOST + 1
            && head.contents <= RECORD_AT_MOST as usize * SECTOR
            && head.sectors == sectors_for(head.label, head.contents)
            && head.sectors <= RECORD_AT_MOST)
            .then_some(head)
    }
}

fn sectors_for(label: usize, contents: usize) -> u32 {
    (HEAD + label + TAG_LEN + contents + TAG_LEN).div_ceil(SECTOR) as u32
}

fn hash(name: &[u8]) -> [u8; 16] {
    sha256(&[name])[..16].try_into().expect("sixteen")
}

fn heading(generation: u64) -> [u8; SECTOR] {
    let mut out = [0; SECTOR];
    out[..4].copy_from_slice(&HEADING_MAGIC);
    out[4..12].copy_from_slice(&generation.to_be_bytes());
    let check = sha256(&[&out[..12]]);
    out[12..20].copy_from_slice(&check[..8]);
    out
}

/// The first sector of a record replaced or forgotten.
fn gone(generation: u64, sectors: u32) -> [u8; SECTOR] {
    let mut out = [0; SECTOR];
    out[..4].copy_from_slice(&GONE_MAGIC);
    out[4..12].copy_from_slice(&generation.to_be_bytes());
    out[12..14].copy_from_slice(&(sectors as u16).to_be_bytes());
    let contents = sectors as usize * SECTOR - HEAD - 2 * TAG_LEN;
    out[16..20].copy_from_slice(&(contents as u32).to_be_bytes());
    out
}

/// The generation in a segment's heading; zero if it has none.
fn read_heading(sector: &[u8]) -> u64 {
    let generation = u64::from_be_bytes(sector[4..12].try_into().expect("eight"));
    if generation < GENERATION_AT_MOST && sector[..20] == heading(generation)[..20] {
        generation
    } else {
        0
    }
}

/// The keys: one a salt.
struct Keys {
    secret: SymmetricKey,
    /// This start's salt and key.
    salt: [u8; 16],
    key: SymmetricKey,
    /// The last other one used.
    other: Option<([u8; 16], SymmetricKey)>,
}

impl Keys {
    fn derive(secret: &SymmetricKey, salt: &[u8; 16]) -> SymmetricKey {
        Prk::extract(salt, &[secret.expose()]).key(b"home-safe/card/record/v1")
    }

    fn of(&mut self, salt: &[u8; 16]) -> &SymmetricKey {
        if *salt == self.salt {
            return &self.key;
        }
        if self.other.as_ref().is_none_or(|(known, _)| known != salt) {
            self.other = Some((*salt, Self::derive(&self.secret, salt)));
        }
        &self.other.as_ref().expect("just made").1
    }
}

/// What is kept on a card, and where: about fifty bytes of memory a
/// record.
pub struct Shelf {
    keys: Keys,
    index: BTreeMap<[u8; 16], Place>,
    segments: Vec<Segment>,
    /// The segment being written, and the sector next in it.
    head: Option<(u32, u32)>,
    /// The next record's number.
    number: u64,
}

impl Shelf {
    /// Opens the shelf on `disk`, which may take up to `sectors`, and says
    /// what is on it.
    ///
    /// `secret` is what the records are sealed with; records sealed with
    /// another are not seen, and their room is used again. `salt` has to be
    /// fresh random bytes each time. Of more than `most` records only the
    /// newest are kept.
    pub fn open<D: Disk>(
        disk: &mut D,
        sectors: u32,
        secret: SymmetricKey,
        salt: [u8; 16],
        most: usize,
    ) -> Result<(Self, Vec<Found>), Error<D::Error>> {
        let count = sectors / SEGMENT;
        if count < SEGMENTS_AT_LEAST {
            return Err(Error::Full);
        }
        let key = Keys::derive(&secret, &salt);
        let mut shelf = Self {
            keys: Keys {
                secret,
                salt,
                key,
                other: None,
            },
            index: BTreeMap::new(),
            segments: alloc::vec![Segment::default(); count as usize],
            head: None,
            number: 1,
        };
        let written = disk.sectors().min(count * SEGMENT);
        let mut sector = [0u8; SECTOR];
        for (at, segment) in shelf.segments.iter_mut().enumerate() {
            let start = at as u32 * SEGMENT;
            if start < written {
                disk.read(start, &mut sector)?;
                segment.generation = read_heading(&sector);
            }
        }
        let newest = shelf
            .segments
            .iter()
            .enumerate()
            .filter(|(_, segment)| segment.generation != 0)
            .max_by_key(|(_, segment)| segment.generation)
            .map(|(at, _)| at as u32);
        let mut found: BTreeMap<[u8; 16], Found> = BTreeMap::new();
        for at in 0..count {
            if shelf.segments[at as usize].generation != 0 {
                let last = newest == Some(at);
                let end = shelf.scan(disk, written, at, last, most, &mut found)?;
                if last {
                    shelf.head = Some((at, end));
                }
            }
        }
        for place in shelf.index.values() {
            shelf.segments[place.segment as usize].live += place.sectors;
        }
        shelf.release();
        // Interrupted while making room: finish.
        if shelf.head.is_some() && shelf.free().is_none() {
            shelf.reclaim(disk)?;
        }
        Ok((shelf, found.into_values().collect()))
    }

    /// Reads a segment's records into the index. Returns where they end.
    fn scan<D: Disk>(
        &mut self,
        disk: &mut D,
        written: u32,
        segment: u32,
        last: bool,
        most: usize,
        found: &mut BTreeMap<[u8; 16], Found>,
    ) -> Result<u32, Error<D::Error>> {
        let start = segment * SEGMENT;
        let generation = self.segments[segment as usize].generation;
        let mut sector = [0u8; SECTOR];
        let mut at = 1;
        while at < SEGMENT && start + at < written {
            disk.read(start + at, &mut sector)?;
            let Some(head) = Head::read(&sector) else {
                break;
            };
            if head.generation != generation
                || at + head.sectors > SEGMENT
                || start + at + head.sectors > written
            {
                break;
            }
            if head.gone {
                at += head.sectors;
                continue;
            }
            let here = at;
            let Some((name, note)) = self.label(&head, &mut sector) else {
                // Sealed by another device, or for another fleet.
                at += head.sectors;
                continue;
            };
            // Only the last record written can have been cut short, and
            // it is in the newest segment.
            if last && self.contents(disk, start + here, &head)?.is_none() {
                // Not to be taken for a whole one once this segment is no
                // longer the newest.
                disk.write(start + here, &[0; SECTOR])?;
                break;
            }
            at += head.sectors;
            self.number = self.number.max(head.number + 1);
            let id = hash(&name);
            let place = Place {
                segment,
                sector: here,
                sectors: head.sectors,
                number: head.number,
            };
            // The same number twice: moved, and not yet gone from where it
            // was. The newer segment's counts, so that the older empties.
            let age = |shelf: &Self, place: &Place| {
                let segment = &shelf.segments[place.segment as usize];
                (place.number, segment.generation)
            };
            if let Some(&known) = self.index.get(&id) {
                if age(self, &known) > age(self, &place) {
                    self.mark_gone(disk, &place)?;
                    continue;
                }
                self.mark_gone(disk, &known)?;
            }
            self.index.insert(id, place);
            found.insert(
                id,
                Found {
                    name,
                    note,
                    len: head.contents,
                },
            );
            if self.index.len() > most
                && let Some((id, oldest)) = self
                    .index
                    .iter()
                    .min_by_key(|(_, place)| place.number)
                    .map(|(id, place)| (*id, *place))
            {
                self.mark_gone(disk, &oldest)?;
                self.index.remove(&id);
                found.remove(&id);
            }
        }
        Ok(at)
    }

    /// Writes on the card that a record is no longer wanted.
    fn mark_gone<D: Disk>(&self, disk: &mut D, place: &Place) -> Result<(), Error<D::Error>> {
        let generation = self.segments[place.segment as usize].generation;
        disk.write(
            place.segment * SEGMENT + place.sector,
            &gone(generation, place.sectors),
        )?;
        Ok(())
    }

    /// Opens the label in a record's first sector: its name and note.
    fn label(&mut self, head: &Head, sector: &mut [u8; SECTOR]) -> Option<(Vec<u8>, Vec<u8>)> {
        let (covered, rest) = sector.split_at_mut(HEAD);
        let (label, rest) = rest.split_at_mut(head.label);
        let tag: [u8; TAG_LEN] = rest[..TAG_LEN].try_into().expect("sixteen");
        let key = self.keys.of(&head.salt);
        open(key, 2 * head.number, &covered[COVERED..], label, &tag).ok()?;
        let (&len, label) = label.split_first()?;
        let (name, note) = label.split_at_checked(usize::from(len))?;
        Some((name.to_vec(), note.to_vec()))
    }

    /// Reads and opens the contents of the record at `sector`.
    fn contents<D: Disk>(
        &mut self,
        disk: &mut D,
        sector: u32,
        head: &Head,
    ) -> Result<Option<Vec<u8>>, Error<D::Error>> {
        let mut record = alloc::vec![0u8; head.sectors as usize * SECTOR];
        disk.read(sector, &mut record)?;
        let start = HEAD + head.label + TAG_LEN;
        let (front, rest) = record.split_at_mut(start);
        let (contents, rest) = rest.split_at_mut(head.contents);
        let tag: [u8; TAG_LEN] = rest[..TAG_LEN].try_into().expect("sixteen");
        let key = self.keys.of(&head.salt);
        if open(
            key,
            2 * head.number + 1,
            &front[COVERED..HEAD],
            contents,
            &tag,
        )
        .is_err()
        {
            return Ok(None);
        }
        record.truncate(start + head.contents);
        record.drain(..start);
        Ok(Some(record))
    }

    /// How many bytes of contents there is always room for, whatever the
    /// sizes of the records: keep the total under this and [`Shelf::put`]
    /// is never [`Error::Full`]. Counted for each record as
    /// [`footprint`].
    pub fn room(&self) -> usize {
        (self.segments.len() - 2) * SEGMENT as usize * SECTOR / 3
    }

    /// How many records are kept.
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Whether none are.
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Keeps `contents` under `name`, in place of what was there, with a
    /// short `note` that [`Shelf::open`] gives back without reading the
    /// contents. After [`Error::Disk`], here or from anything else, open
    /// the shelf again before using it.
    ///
    /// # Panics
    ///
    /// If the name and note are longer than [`LABEL_AT_MOST`], or the name
    /// than 255 bytes.
    pub fn put<D: Disk>(
        &mut self,
        disk: &mut D,
        name: &[u8],
        note: &[u8],
        contents: &[u8],
    ) -> Result<(), Error<D::Error>> {
        assert!(
            name.len() <= 255 && name.len() + note.len() <= LABEL_AT_MOST,
            "a name and its note fit a sector"
        );
        let label = 1 + name.len() + note.len();
        if contents.len() > CONTENTS_AT_MOST {
            return Err(Error::TooLarge);
        }
        let sectors = sectors_for(label, contents.len());
        let (segment, at) = self.place_for(disk, sectors)?;

        // The number is used up whatever becomes of the write.
        let number = self.number;
        self.number += 1;
        let mut record = Vec::with_capacity(sectors as usize * SECTOR);
        record.extend_from_slice(&RECORD_MAGIC);
        record.extend_from_slice(&self.segments[segment as usize].generation.to_be_bytes());
        record.extend_from_slice(&(sectors as u16).to_be_bytes());
        record.extend_from_slice(&(label as u16).to_be_bytes());
        record.extend_from_slice(&(contents.len() as u32).to_be_bytes());
        record.extend_from_slice(&number.to_be_bytes());
        record.extend_from_slice(&self.keys.salt);
        let mut covered = [0u8; HEAD - COVERED];
        covered.copy_from_slice(&record[COVERED..]);
        record.push(name.len() as u8);
        record.extend_from_slice(name);
        record.extend_from_slice(note);
        let tag = seal(&self.keys.key, 2 * number, &covered, &mut record[HEAD..]);
        record.extend_from_slice(&tag);
        let start = record.len();
        record.extend_from_slice(contents);
        let tag = seal(
            &self.keys.key,
            2 * number + 1,
            &covered,
            &mut record[start..],
        );
        record.extend_from_slice(&tag);
        record.resize(sectors as usize * SECTOR, 0);

        disk.write(segment * SEGMENT + at, &record)?;
        disk.flush()?;
        self.head = Some((segment, at + sectors));
        self.segments[segment as usize].live += sectors;
        let place = Place {
            segment,
            sector: at,
            sectors,
            number,
        };
        if let Some(old) = self.index.insert(hash(name), place) {
            self.mark_gone(disk, &old)?;
            self.segments[old.segment as usize].live -= old.sectors;
            self.release();
        }
        Ok(())
    }

    /// Reads what is kept under `name`. `None` if nothing is, or if it no
    /// longer opens; it is then forgotten.
    pub fn get<D: Disk>(
        &mut self,
        disk: &mut D,
        name: &[u8],
    ) -> Result<Option<Vec<u8>>, Error<D::Error>> {
        let Some(&place) = self.index.get(&hash(name)) else {
            return Ok(None);
        };
        let start = place.segment * SEGMENT + place.sector;
        let mut sector = [0u8; SECTOR];
        disk.read(start, &mut sector)?;
        let mut contents = None;
        if let Some(head) = Head::read(&sector)
            && head.number == place.number
            && head.sectors == place.sectors
            && self
                .label(&head, &mut sector)
                .is_some_and(|(found, _)| found == name)
        {
            contents = self.contents(disk, start, &head)?;
        }
        if contents.is_none() {
            self.remove(disk, name)?;
        }
        Ok(contents)
    }

    /// Forgets what is kept under `name`.
    pub fn remove<D: Disk>(&mut self, disk: &mut D, name: &[u8]) -> Result<(), Error<D::Error>> {
        if let Some(old) = self.index.remove(&hash(name)) {
            self.mark_gone(disk, &old)?;
            self.segments[old.segment as usize].live -= old.sectors;
            self.release();
        }
        Ok(())
    }

    /// The first free segment: the first, so that the file grows only when
    /// it has to, and from its end.
    fn free(&self) -> Option<u32> {
        self.segments
            .iter()
            .position(|segment| segment.generation == 0)
            .map(|at| at as u32)
    }

    /// Segments with nothing live in them are free, but for the one being
    /// written.
    fn release(&mut self) {
        let head = self.head.map(|(segment, _)| segment);
        for (at, segment) in self.segments.iter_mut().enumerate() {
            if segment.live == 0 && head != Some(at as u32) {
                segment.generation = 0;
            }
        }
    }

    /// Where a record of `sectors` goes next.
    fn place_for<D: Disk>(
        &mut self,
        disk: &mut D,
        sectors: u32,
    ) -> Result<(u32, u32), Error<D::Error>> {
        for _ in 0..=self.segments.len() {
            if let Some((segment, at)) = self.head
                && at + sectors <= SEGMENT
            {
                return Ok((segment, at));
            }
            let next = self.free().ok_or(Error::Full)?;
            let generation = 1 + self
                .segments
                .iter()
                .map(|segment| segment.generation)
                .max()
                .unwrap_or(0);
            disk.write(next * SEGMENT, &heading(generation))?;
            self.segments[next as usize].generation = generation;
            self.head = Some((next, 1));
            self.release();
            // One is always kept free, to move into.
            if self.free().is_none() {
                self.reclaim(disk)?;
            }
        }
        Err(Error::Full)
    }

    /// Frees the segment with the least live in it by moving that to the
    /// one being written.
    fn reclaim<D: Disk>(&mut self, disk: &mut D) -> Result<(), Error<D::Error>> {
        let (head, mut to) = self.head.expect("a segment is being written");
        let victim = self
            .segments
            .iter()
            .enumerate()
            .filter(|(at, _)| *at as u32 != head)
            .min_by_key(|(_, segment)| segment.live)
            .map(|(at, _)| at as u32)
            .expect("there are several segments");
        if self.segments[victim as usize].live > SEGMENT - to {
            return Err(Error::Full);
        }
        let generation = self.segments[head as usize].generation;
        let moving: Vec<[u8; 16]> = self
            .index
            .iter()
            .filter(|(_, place)| place.segment == victim)
            .map(|(id, _)| *id)
            .collect();
        let mut buffer = alloc::vec![0u8; MOVED_AT_ONCE * SECTOR];
        for id in moving {
            let place = self.index[&id];
            let mut done = 0;
            while done < place.sectors {
                let count = (place.sectors - done).min(MOVED_AT_ONCE as u32);
                let bytes = &mut buffer[..count as usize * SECTOR];
                disk.read(victim * SEGMENT + place.sector + done, bytes)?;
                if done == 0 {
                    bytes[4..12].copy_from_slice(&generation.to_be_bytes());
                }
                disk.write(head * SEGMENT + to + done, bytes)?;
                done += count;
            }
            self.index.insert(
                id,
                Place {
                    segment: head,
                    sector: to,
                    ..place
                },
            );
            self.segments[victim as usize].live -= place.sectors;
            self.segments[head as usize].live += place.sectors;
            to += place.sectors;
            self.head = Some((head, to));
        }
        // Only now is what was moved gone from where it was.
        disk.flush()?;
        disk.write(victim * SEGMENT, &[0; SECTOR])?;
        self.release();
        Ok(())
    }
}

/// What a record of `contents` bytes takes of [`Shelf::room`], at most.
pub fn footprint(contents: usize) -> usize {
    sectors_for(LABEL_AT_MOST + 1, contents) as usize * SECTOR
}
