//! Large files on a card, each written once from start to end and then read
//! anywhere: what a printer is to print, say.
//!
//! They are in a directory of their own, `HOMESAFE` for those of the device's
//! machine, `HOMEKEPT` for those it keeps for others and `HOMEVALT` for the logs of
//! people's vaults, on the same file system as
//! the shelf (`card.rs`) and whatever else is on the card. Like the shelf's
//! records they are sealed: in another device they show nothing but how many
//! there are and how long, and one that has been changed cannot be read.
//!
//! ```text
//! file   = head (one 512-byte sector) ‖ block × n
//! head   = "HSF1" ‖ id[4] ‖ length[4] ‖ salt[16] ‖ tag[16]
//! block  = sealed(4080 bytes) ‖ tag[16]; the last is shorter, and filled up
//!          to a whole sector
//! key    = HKDF(salt, secret; "home-safe/file/v1"), a new one for each file
//! nonce  = 0 for the head (nothing but its first 28 bytes, as associated
//!          data), 1 + the block's number for a block
//! ```
//!
//! Numbers are big endian. A file is there once all of it is: one that the power
//! went out on is shorter than its head says, and its room is used again.
//!
//! **A file is never deleted**, but emptied and used for the next one: the FAT
//! library that this is built on does not give back the room of a file it
//! deletes, but does for one it empties. If the power goes in the moment that a
//! file is being emptied, what is left of its room is lost to the card until it
//! is repaired or formatted, and nothing else.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use embedded_sdmmc::{BlockDevice, Error as FatError, Mode, RawDirectory, RawFile};
use hs_crypto::aead::{TAG_LEN, open, seal};
use hs_crypto::kdf::Prk;
pub use hs_crypto::kdf::SymmetricKey;

use crate::SECTOR;
use crate::card::{Manager, Problem, Volume};

/// The directory for what the device's machine keeps, and files open there at once,
/// each of which takes 4 kB of memory.
pub const MACHINE: Place = Place("HOMESAFE", 6);
/// The one for what the device keeps for others.
pub const KEPT: Place = Place("HOMEKEPT", 3);
/// The one for the logs of people's vaults: one after the other.
pub const VAULTS: Place = Place("HOMEVALT", 1);
/// Files open at once in all.
pub(crate) const OPEN: usize = MACHINE.1 + KEPT.1 + VAULTS.1;
/// The most files.
const FILES: usize = 512;
/// A block on the card, and what is in it.
const BLOCK: usize = 4096;
const DATA: usize = BLOCK - TAG_LEN;
const MAGIC: [u8; 4] = *b"HSF1";
/// The head without its tag.
const HEAD: usize = 4 + 4 + 4 + 16;

/// Where files are: a directory, and how many are open at once.
#[derive(Clone, Copy)]
pub struct Place(&'static str, usize);

/// A place for a file on the card. Its number is its place in the list.
#[derive(Clone, Copy)]
struct Slot {
    id: u32,
    len: u32,
    state: State,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Free,
    /// Being written.
    Part,
    /// The power went out while it was. As long as what there is of it.
    Cut,
    Whole,
}

/// A file that is open.
struct Handle {
    slot: usize,
    file: RawFile,
    key: SymmetricKey,
    /// While it is written, what of the next block there is; then the block
    /// read last.
    block: Vec<u8>,
    /// The number of that block.
    number: Option<u32>,
    /// How many bytes have been written.
    got: u32,
    used: u32,
}

/// Large sealed files on a card.
pub struct Files<B: BlockDevice> {
    volume: Volume<B>,
    directory: RawDirectory,
    secret: SymmetricKey,
    random: fn(&mut [u8]),
    slots: Vec<Slot>,
    open: Vec<Handle>,
    most_open: usize,
    /// Goes up with every use of a file, to know which was used last.
    clock: u32,
    lost: bool,
}

impl<B: BlockDevice> Files<B> {
    /// Opens the files on a card. They are sealed under `secret`, which has to
    /// be for nothing else; `random` fills a buffer with random bytes.
    pub fn open(
        volume: Volume<B>,
        place: Place,
        secret: SymmetricKey,
        random: fn(&mut [u8]),
    ) -> Result<Self, Problem> {
        let files = volume.files();
        let root = files.open_root_dir(volume.raw())?;
        let directory = match files.open_dir(root, place.0) {
            Err(FatError::NotFound) => files
                .make_dir_in_dir(root, place.0)
                .and_then(|()| files.open_dir(root, place.0)),
            found => found,
        };
        files.close_dir(root)?;
        let mut this = Self {
            directory: directory?,
            volume,
            secret,
            random,
            slots: Vec::new(),
            open: Vec::new(),
            most_open: place.1,
            clock: 0,
            lost: false,
        };
        while this.slots.len() < FILES {
            let Some(slot) = this.look(this.slots.len())? else {
                break;
            };
            this.slots.push(slot);
        }
        Ok(this)
    }

    /// What is in a place, or `None` if there is no such place yet.
    fn look(&self, number: usize) -> Result<Option<Slot>, Problem> {
        let free = Slot {
            id: 0,
            len: 0,
            state: State::Free,
        };
        let files = self.volume.files();
        let entry = match files.find_directory_entry(self.directory, name(number).as_str()) {
            Err(FatError::NotFound) => return Ok(None),
            entry => entry?,
        };
        if entry.size < SECTOR as u32 {
            return Ok(Some(free));
        }
        let file = files.open_file_in_dir(self.directory, name(number).as_str(), Mode::ReadOnly)?;
        let head = self.head(file);
        files.close_file(file)?;
        Ok(Some(match head? {
            Some((id, len, _)) if u64::from(entry.size) == footprint(len) => Slot {
                id,
                len,
                state: State::Whole,
            },
            // Every block that the card's directory knows of was written before that.
            Some((id, len, _)) if entry.size >= (SECTOR + BLOCK) as u32 => Slot {
                id,
                len: ((entry.size - SECTOR as u32) / BLOCK as u32 * DATA as u32).min(len),
                state: State::Cut,
            },
            _ => free,
        }))
    }

    /// Reads a file's head: its number, its length and its key. `None` if it is
    /// not one of ours.
    fn head(&self, file: RawFile) -> Result<Option<(u32, u32, SymmetricKey)>, Problem> {
        let files = self.volume.files();
        let mut head = [0; HEAD + TAG_LEN];
        files.file_seek_from_start(file, 0)?;
        if files.read(file, &mut head)? != head.len() || head[..4] != MAGIC {
            return Ok(None);
        }
        let (head, tag) = head.split_at(HEAD);
        let number = |at: usize| u32::from_be_bytes(head[at..at + 4].try_into().expect("four"));
        let key = self.key(&head[12..]);
        let tag: &[u8; TAG_LEN] = tag.try_into().expect("a tag");
        Ok(open(&key, 0, head, &mut [], tag)
            .is_ok()
            .then(|| (number(4), number(8), key)))
    }

    fn key(&self, salt: &[u8]) -> SymmetricKey {
        Prk::extract(salt, &[self.secret.expose()]).key(b"home-safe/file/v1")
    }

    /// The files there are, whole: their numbers and lengths.
    pub fn list(&self) -> impl Iterator<Item = (u32, u32)> {
        self.slots
            .iter()
            .filter(|slot| slot.state == State::Whole)
            .map(|slot| (slot.id, slot.len))
    }

    /// Those that the power went out on while they were written, and how much there is of
    /// each. Their room is used for others unless they are taken with [`Files::rescue`].
    pub fn cut(&self) -> impl Iterator<Item = (u32, u32)> {
        self.slots
            .iter()
            .filter(|slot| slot.state == State::Cut)
            .map(|slot| (slot.id, slot.len))
    }

    /// From now on, until the next start, a file that was cut short is one like any other,
    /// as long as what there is of it. `false` if there is none.
    pub fn rescue(&mut self, id: u32) -> bool {
        let found = self.find(id, State::Cut);
        if let Some(number) = found {
            self.slots[number].state = State::Whole;
        }
        found.is_some()
    }

    /// Whether the card has failed or was taken out. It is of no more use then.
    pub fn is_lost(&self) -> bool {
        self.lost
    }

    /// Begins a file of `len` bytes, in place of any with the same number.
    /// `false` if there is no room for another file; whether there is for all
    /// of its bytes turns out as they are written.
    ///
    /// After [`Problem::Full`], here or below, the card is as good as before.
    pub fn create(&mut self, id: u32, len: u32) -> Result<bool, Problem> {
        self.remove(id)?;
        let free = |slot: &Slot| matches!(slot.state, State::Free | State::Cut);
        let number = self.slots.iter().position(free).unwrap_or(self.slots.len());
        // The end of the largest file FAT knows.
        if number == FILES || footprint(len) > u64::from(u32::MAX) || !self.make_way()? {
            return Ok(false);
        }
        let made = self.begin(number, id, len);
        if made == Err(Problem::Full) {
            self.remove(id)?;
        }
        self.noted(made).map(|()| true)
    }

    fn begin(&mut self, number: usize, id: u32, len: u32) -> Result<(), Problem> {
        let files = self.volume.files();
        let mut salt = [0; 16];
        (self.random)(&mut salt);
        let mut head = [0; SECTOR];
        head[..4].copy_from_slice(&MAGIC);
        head[4..8].copy_from_slice(&id.to_be_bytes());
        head[8..12].copy_from_slice(&len.to_be_bytes());
        head[12..HEAD].copy_from_slice(&salt);
        let key = self.key(&salt);
        let tag = seal(&key, 0, &head[..HEAD], &mut []);
        head[HEAD..HEAD + TAG_LEN].copy_from_slice(&tag);

        let file = files.open_file_in_dir(
            self.directory,
            name(number).as_str(),
            Mode::ReadWriteCreateOrTruncate,
        )?;
        let slot = Slot {
            id,
            len,
            state: State::Part,
        };
        match self.slots.get_mut(number) {
            Some(old) => *old = slot,
            None => self.slots.push(slot),
        }
        self.clock += 1;
        self.open.push(Handle {
            slot: number,
            file,
            key,
            block: Vec::with_capacity(BLOCK),
            number: None,
            got: 0,
            used: self.clock,
        });
        let files = self.volume.files();
        files.write(file, &head)?;
        // With this the card's directory knows where the file starts. If the
        // power goes, all of its room is found again from there.
        files.flush_file(file)?;
        if len == 0 {
            self.slots[number].state = State::Whole;
        }
        Ok(())
    }

    /// Writes the next bytes of a file that was begun. `false` if they are not
    /// the next, or more than it was to have.
    ///
    /// After [`Problem::Full`] the file is gone.
    pub fn write(&mut self, id: u32, at: u32, bytes: &[u8]) -> Result<bool, Problem> {
        let Some(place) = self.part(id) else {
            return Ok(false);
        };
        let number = self.open[place].slot;
        let len = self.slots[number].len;
        let got = self.open[place].got;
        let end = u32::try_from(bytes.len())
            .ok()
            .and_then(|n| at.checked_add(n));
        if at != got || end.is_none_or(|end| end > len) {
            return Ok(false);
        }
        match self.append(place, len, bytes) {
            Err(Problem::Full) => {
                self.remove(id)?;
                Err(Problem::Full)
            }
            done => self.noted(done).map(|()| true),
        }
    }

    fn append(&mut self, place: usize, len: u32, mut bytes: &[u8]) -> Result<(), Problem> {
        let files = self.volume.files();
        let handle = &mut self.open[place];
        while !bytes.is_empty() {
            let (now, rest) = bytes.split_at(bytes.len().min(DATA - handle.block.len()));
            bytes = rest;
            handle.block.extend_from_slice(now);
            handle.got += now.len() as u32;
            if handle.block.len() < DATA && handle.got < len {
                break;
            }
            let number = (handle.got - 1) / DATA as u32;
            let tag = seal(&handle.key, 1 + u64::from(number), &[], &mut handle.block);
            handle.block.extend_from_slice(&tag);
            handle
                .block
                .resize(handle.block.len().next_multiple_of(SECTOR), 0);
            files.write(handle.file, &handle.block)?;
            handle.block.clear();
            if handle.got == len {
                files.flush_file(handle.file)?;
                self.slots[handle.slot].state = State::Whole;
            }
        }
        Ok(())
    }

    /// The one that is being written, among those that are open.
    fn part(&self, id: u32) -> Option<usize> {
        self.open.iter().position(|handle| {
            let slot = &self.slots[handle.slot];
            slot.state == State::Part && slot.id == id
        })
    }

    /// Sees to it that what has been written of a file so far is found again if the power
    /// goes ([`Files::cut`]), but for the last four kilobytes. `false` if it is not being
    /// written.
    pub fn save(&mut self, id: u32) -> Result<bool, Problem> {
        let Some(place) = self.part(id) else {
            return Ok(false);
        };
        let done = self.volume.files().flush_file(self.open[place].file);
        self.noted(done.map_err(Problem::from)).map(|()| true)
    }

    /// Ends a file that is being written before it is as long as it was to be: with zeros,
    /// up to a multiple of 4080 bytes. It is whole then. After a restart it counts as cut
    /// short, though, as its head says otherwise. `false` if it is not being written.
    pub fn finish(&mut self, id: u32) -> Result<bool, Problem> {
        let Some(place) = self.part(id) else {
            return Ok(false);
        };
        let Handle {
            slot, got, block, ..
        } = &self.open[place];
        let (number, got) = (*slot, *got);
        let rest = match block.len() {
            0 => 0,
            some => (DATA - some).min((self.slots[number].len - got) as usize),
        };
        if rest > 0 && !self.write(id, got, &alloc::vec![0; rest])? {
            return Ok(false);
        }
        if self.slots[number].state == State::Part {
            self.save(id)?;
            self.slots[number].len = got + rest as u32;
            self.slots[number].state = State::Whole;
        }
        Ok(true)
    }

    /// Like [`Files::read`], but also of one that is being written, as far as it is.
    pub fn peek(&mut self, id: u32, at: u32, out: &mut [u8]) -> Result<usize, Problem> {
        let Some(place) = self.part(id) else {
            return self.read(id, at, out);
        };
        let done = self.fill_part(place, at, out);
        self.noted(done)
    }

    fn fill_part(&mut self, place: usize, at: u32, out: &mut [u8]) -> Result<usize, Problem> {
        let files = self.volume.files();
        let handle = &self.open[place];
        let sealed = handle.got - handle.block.len() as u32;
        let end = (SECTOR + (sealed / DATA as u32) as usize * BLOCK) as u32;
        let mut done = 0;
        while done < out.len() && at + (done as u32) < handle.got {
            let from = at + done as u32;
            let mut on_card;
            let bytes = if from >= sealed {
                &handle.block[(from - sealed) as usize..]
            } else {
                let number = from / DATA as u32;
                on_card = alloc::vec![0; BLOCK];
                files
                    .file_seek_from_start(handle.file, (SECTOR + number as usize * BLOCK) as u32)?;
                let got = files.read(handle.file, &mut on_card);
                // Where it goes on being written.
                files.file_seek_from_start(handle.file, end)?;
                let (bytes, tag) = on_card.split_at_mut(DATA);
                let tag: &[u8; TAG_LEN] = (&*tag).try_into().expect("a tag");
                if got? != BLOCK
                    || open(&handle.key, 1 + u64::from(number), &[], bytes, tag).is_err()
                {
                    return Ok(0);
                }
                &bytes[from as usize % DATA..]
            };
            let count = bytes.len().min(out.len() - done);
            out[done..done + count].copy_from_slice(&bytes[..count]);
            done += count;
        }
        Ok(done)
    }

    /// Reads from `at` on, and returns how many bytes: fewer than there is room
    /// for only at the file's end, and none if there is no such file, whole, or
    /// it has been changed.
    pub fn read(&mut self, id: u32, at: u32, out: &mut [u8]) -> Result<usize, Problem> {
        let done = self.fill(id, at, out);
        self.noted(done)
    }

    fn fill(&mut self, id: u32, at: u32, out: &mut [u8]) -> Result<usize, Problem> {
        let Some(number) = self.find(id, State::Whole) else {
            return Ok(0);
        };
        let len = self.slots[number].len;
        let mut done = 0;
        while done < out.len() && at + (done as u32) < len {
            let from = at + done as u32;
            let (block, offset) = (from / DATA as u32, (from % DATA as u32) as usize);
            let Some(bytes) = self.block(number, block)? else {
                return Ok(0);
            };
            let count = (bytes.len() - offset).min(out.len() - done);
            out[done..done + count].copy_from_slice(&bytes[offset..offset + count]);
            done += count;
        }
        Ok(done)
    }

    /// A block of a file, opened. `None` if it has been changed.
    fn block(&mut self, slot: usize, number: u32) -> Result<Option<&[u8]>, Problem> {
        let place = match self.open.iter().position(|handle| handle.slot == slot) {
            Some(place) => place,
            None => {
                self.make_way()?;
                let files = self.volume.files();
                let file =
                    files.open_file_in_dir(self.directory, name(slot).as_str(), Mode::ReadOnly)?;
                let head = self.head(file);
                let Ok(Some((_, _, key))) = head else {
                    files.close_file(file)?;
                    return head.map(|_| None);
                };
                self.open.push(Handle {
                    slot,
                    file,
                    key,
                    block: Vec::with_capacity(BLOCK),
                    number: None,
                    got: 0,
                    used: 0,
                });
                self.open.len() - 1
            }
        };
        self.clock += 1;
        let handle = &mut self.open[place];
        handle.used = self.clock;
        if handle.number != Some(number) {
            handle.number = None;
            let files = self.volume.files();
            let len = self.slots[slot].len - number * DATA as u32;
            let len = (len as usize).min(DATA);
            handle.block.resize(len + TAG_LEN, 0);
            files.file_seek_from_start(handle.file, (SECTOR + number as usize * BLOCK) as u32)?;
            match files.read(handle.file, &mut handle.block) {
                Ok(count) if count == len + TAG_LEN => {}
                // The card has lost track of where the rest of it is. That is
                // this file's trouble, not the card's.
                Ok(_) | Err(FatError::EndOfFile | FatError::BadCluster) => return Ok(None),
                Err(error) => return Err(error.into()),
            }
            let (bytes, tag) = handle.block.split_at_mut(len);
            let tag: &[u8; TAG_LEN] = (&*tag).try_into().expect("a tag");
            if open(&handle.key, 1 + u64::from(number), &[], bytes, tag).is_err() {
                return Ok(None);
            }
            handle.block.truncate(len);
            handle.number = Some(number);
        }
        Ok(Some(&handle.block))
    }

    /// Reads from `at` on of a file that somebody else has put on the card, as it is there:
    /// `name` in a directory of the card's root, both as FAT's short names (`NAME.EXT`).
    /// Returns how many bytes, none if there is no such file. Whoever had the card may have
    /// written it, so it is up to the caller whether to believe it.
    pub fn read_beside(
        &mut self,
        directory: &str,
        name: &str,
        at: u32,
        out: &mut [u8],
    ) -> Result<usize, Problem> {
        if self.lost {
            return Err(Problem::Gone);
        }
        // There is always room for one more file that is only looked at: `card::OPEN`.
        let files = self.volume.files();
        let mut look = || {
            let root = files.open_root_dir(self.volume.raw())?;
            let inner = files.open_dir(root, directory);
            files.close_dir(root)?;
            let inner = match inner {
                // A file of that name is no directory.
                Err(FatError::NotFound | FatError::OpenedFileAsDir) => return Ok(0),
                inner => inner?,
            };
            let done = part_of(files, inner, name, at, out);
            files.close_dir(inner)?;
            done
        };
        let done = look();
        self.noted(done)
    }

    /// Forgets a file, whole or not, and gives its room back.
    pub fn remove(&mut self, id: u32) -> Result<(), Problem> {
        for state in [State::Whole, State::Part, State::Cut] {
            while let Some(number) = self.find(id, state) {
                let done = self.empty(number);
                self.noted(done)?;
            }
        }
        Ok(())
    }

    /// Forgets every file but those that `keep` says yes to.
    pub fn retain(&mut self, keep: impl Fn(u32) -> bool) -> Result<(), Problem> {
        for number in 0..self.slots.len() {
            let Slot { id, state, .. } = self.slots[number];
            if state != State::Free && !keep(id) {
                let done = self.empty(number);
                self.noted(done)?;
            }
        }
        Ok(())
    }

    fn empty(&mut self, number: usize) -> Result<(), Problem> {
        let files = self.volume.files();
        self.slots[number].state = State::Free;
        if let Some(place) = self.open.iter().position(|handle| handle.slot == number) {
            files.close_file(self.open.swap_remove(place).file)?;
        }
        // First so that it is seen to be gone, should the power go while its room
        // is given back: its length is only put right after that.
        let place = name(number);
        let file = files.open_file_in_dir(self.directory, place.as_str(), Mode::ReadWriteAppend)?;
        let gone = files
            .file_seek_from_start(file, 0)
            .and_then(|()| files.write(file, &[0; SECTOR]));
        files.close_file(file).and(gone)?;
        let file = files.open_file_in_dir(
            self.directory,
            place.as_str(),
            Mode::ReadWriteCreateOrTruncate,
        )?;
        files.close_file(file)?;
        Ok(())
    }

    fn find(&self, id: u32, state: State) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| slot.state == state && slot.id == id)
    }

    /// Makes sure that one more file can be opened. `false` if all that are open
    /// are being written.
    fn make_way(&mut self) -> Result<bool, Problem> {
        if self.open.len() < self.most_open {
            return Ok(true);
        }
        let oldest = self
            .open
            .iter()
            .enumerate()
            .filter(|(_, handle)| self.slots[handle.slot].state != State::Part)
            .min_by_key(|(_, handle)| handle.used)
            .map(|(place, _)| place);
        let Some(place) = oldest else {
            return Ok(false);
        };
        let closed = self
            .volume
            .files()
            .close_file(self.open.swap_remove(place).file);
        self.noted(closed.map_err(Problem::from)).map(|()| true)
    }

    /// Remembers that the card is of no more use, if so.
    fn noted<T>(&mut self, done: Result<T, Problem>) -> Result<T, Problem> {
        self.lost |= matches!(done, Err(Problem::Gone | Problem::Format));
        done
    }
}

fn name(slot: usize) -> String {
    format!("F{slot:07}.DAT")
}

/// See [`Files::read_beside`].
fn part_of<B: BlockDevice>(
    files: &Manager<B>,
    directory: RawDirectory,
    name: &str,
    at: u32,
    out: &mut [u8],
) -> Result<usize, Problem> {
    let file = match files.open_file_in_dir(directory, name, Mode::ReadOnly) {
        Err(FatError::NotFound | FatError::OpenedDirAsFile) => return Ok(0),
        file => file?,
    };
    let mut count = 0;
    let mut read = || {
        if at >= files.file_length(file)? {
            return Ok(());
        }
        files.file_seek_from_start(file, at)?;
        while count < out.len() {
            match files.read(file, &mut out[count..]) {
                Ok(0) | Err(FatError::EndOfFile | FatError::BadCluster) => break,
                Ok(more) => count += more,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    };
    let done = read();
    files.close_file(file)?;
    done?;
    Ok(count)
}

/// Bytes a file of `len` takes on the card.
pub fn footprint(len: u32) -> u64 {
    let (whole, rest) = (u64::from(len) / DATA as u64, len as usize % DATA);
    let last = match rest {
        0 => 0,
        rest => (rest + TAG_LEN).next_multiple_of(SECTOR),
    };
    (SECTOR + last) as u64 + whole * BLOCK as u64
}
