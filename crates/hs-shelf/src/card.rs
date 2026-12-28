//! The shelf in a file on a FAT-formatted SD card.
//!
//! One file, `HOMESAFE.DAT`, beside whatever else is on the card, which is
//! left alone. The file grows as it is needed, up to a limit or until the
//! card is full. The card has to have a partition table (MBR) with a FAT16
//! or FAT32 partition first, as cards up to 32 GB are sold; larger ones
//! come as exFAT and have to be formatted as FAT32.

use alloc::rc::Rc;
use alloc::vec::Vec;

use embedded_sdmmc::{
    BlockDevice, Error as FatError, Mode, RawFile, RawVolume, TimeSource, Timestamp, VolumeIdx,
    VolumeManager,
};
use hs_crypto::kdf::SymmetricKey;

use crate::{Disk, Error, Found, SECTOR, SEGMENT, SEGMENTS_AT_LEAST, Shelf};

pub use embedded_sdmmc;

/// The file's name.
pub const FILE: &str = "HOMESAFE.DAT";

/// Files are dated the first of January 1980, FAT's beginning: the device
/// may not know the date.
pub(crate) struct NoClock;

impl TimeSource for NoClock {
    fn get_timestamp(&self) -> Timestamp {
        Timestamp {
            year_since_1970: 10,
            zero_indexed_month: 0,
            zero_indexed_day: 0,
            hours: 0,
            minutes: 0,
            seconds: 0,
        }
    }
}

/// What went wrong with the card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    /// It has no room left for the file to grow.
    Full,
    /// It is not formatted in a way this can use.
    Format,
    /// It does not answer, or not sensibly: most likely it was taken out.
    Gone,
}

impl<E: core::error::Error> From<FatError<E>> for Problem {
    fn from(error: FatError<E>) -> Self {
        match error {
            FatError::DiskFull | FatError::NotEnoughSpace => Problem::Full,
            FatError::FormatError(_) | FatError::NoSuchVolume | FatError::Unsupported => {
                Problem::Format
            }
            _ => Problem::Gone,
        }
    }
}

/// Files open at once: the shelf's, those of [`crate::files`], and one more there
/// that is only opened to be looked at or emptied.
const OPEN: usize = 1 + crate::files::OPEN + 1;

/// The file system of a card. All that is kept on a card has to go through one
/// of these and its clones: two would undo each other's work.
pub struct Volume<B: BlockDevice>(Rc<(Manager<B>, RawVolume)>);

// Directories open at once: the three that have files, and two on the way to somebody else's.
pub(crate) type Manager<B> = VolumeManager<B, NoClock, 5, OPEN, 1>;

impl<B: BlockDevice> Clone for Volume<B> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<B: BlockDevice> Volume<B> {
    /// Finds the card's file system. Nothing is written.
    pub fn open(blocks: B) -> Result<Self, Problem> {
        let files = VolumeManager::new_with_limits(blocks, NoClock, 0);
        let volume = files.open_raw_volume(VolumeIdx(0))?;
        Ok(Self(Rc::new((files, volume))))
    }

    pub(crate) fn files(&self) -> &Manager<B> {
        &self.0.0
    }

    pub(crate) fn raw(&self) -> RawVolume {
        self.0.1
    }
}

/// The file, as sectors.
struct File<B: BlockDevice> {
    volume: Volume<B>,
    file: RawFile,
    /// How long the card's directory says the file is.
    recorded: u32,
}

impl<B: BlockDevice> File<B> {
    fn open(volume: Volume<B>) -> Result<Self, Problem> {
        let files = volume.files();
        let root = files.open_root_dir(volume.raw())?;
        let file = files.open_file_in_dir(root, FILE, Mode::ReadWriteCreateOrAppend)?;
        files.close_dir(root)?;
        let recorded = files.file_length(file)?;
        Ok(Self {
            volume,
            file,
            recorded,
        })
    }

    fn length(&self) -> u32 {
        self.volume.files().file_length(self.file).unwrap_or(0)
    }
}

impl<B: BlockDevice> Disk for File<B> {
    type Error = Problem;

    fn sectors(&self) -> u32 {
        self.length() / SECTOR as u32
    }

    fn read(&mut self, sector: u32, out: &mut [u8]) -> Result<(), Problem> {
        let files = self.volume.files();
        files.file_seek_from_start(self.file, sector * SECTOR as u32)?;
        if files.read(self.file, out)? == out.len() {
            Ok(())
        } else {
            Err(Problem::Gone)
        }
    }

    fn write(&mut self, sector: u32, bytes: &[u8]) -> Result<(), Problem> {
        // A file has no holes: fill up to where this goes.
        let end = self.sectors();
        let files = self.volume.files();
        files.file_seek_from_start(self.file, sector.min(end) * SECTOR as u32)?;
        for _ in end..sector {
            files.write(self.file, &[0; SECTOR])?;
        }
        files.write(self.file, bytes)?;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Problem> {
        // Sectors are written as they come; what waits is the directory's
        // word for how long the file is.
        let length = self.length();
        if length != self.recorded {
            self.volume.files().flush_file(self.file)?;
            self.recorded = length;
        }
        Ok(())
    }
}

/// An SD card with a shelf on it.
pub struct Card<B: BlockDevice> {
    file: File<B>,
    /// The most sectors the file may take.
    limit: u32,
    /// The most records kept.
    most: usize,
    /// What the shelf is opened with again if the card turns out full.
    secret: SymmetricKey,
    salt: fn(&mut [u8]),
    shelf: Shelf,
}

impl<B: BlockDevice> Card<B> {
    /// Opens the shelf on a card, making its file if there is none, and
    /// says what is on it.
    ///
    /// The file may grow to `bytes`; at most `most` records are kept.
    /// `secret` is what they are sealed with; `random` fills a buffer with
    /// random bytes.
    pub fn open(
        blocks: B,
        bytes: u32,
        most: usize,
        secret: SymmetricKey,
        random: fn(&mut [u8]),
    ) -> Result<(Self, Vec<Found>), Problem> {
        Self::open_on(Volume::open(blocks)?, bytes, most, secret, random)
    }

    /// The same on a card that has more on it than the shelf.
    pub fn open_on(
        volume: Volume<B>,
        bytes: u32,
        most: usize,
        secret: SymmetricKey,
        random: fn(&mut [u8]),
    ) -> Result<(Self, Vec<Found>), Problem> {
        let mut file = File::open(volume)?;
        let limit = bytes / SECTOR as u32;
        let (shelf, found) = shelve(&mut file, limit, most, &secret, random)?;
        let card = Self {
            file,
            limit,
            most,
            secret,
            salt: random,
            shelf,
        };
        Ok((card, found))
    }

    /// Opens it afresh with another secret, as after joining another
    /// fleet: what was sealed with the old one is not seen any more.
    pub fn open_again(&mut self, secret: SymmetricKey) -> Result<Vec<Found>, Problem> {
        self.secret = secret;
        self.again()
    }

    fn again(&mut self) -> Result<Vec<Found>, Problem> {
        let (shelf, found) = shelve(
            &mut self.file,
            self.limit,
            self.most,
            &self.secret,
            self.salt,
        )?;
        self.shelf = shelf;
        Ok(found)
    }

    /// Bytes there is always room for ([`Shelf::room`]).
    pub fn room(&self) -> usize {
        self.shelf.room()
    }

    /// Keeps `contents` under `name` ([`Shelf::put`]). `false`: too large,
    /// or no room; what was there before may be gone.
    ///
    /// After a [`Problem`], here or below, the card is of no more use.
    pub fn put(&mut self, name: &[u8], note: &[u8], contents: &[u8]) -> Result<bool, Problem> {
        for _ in 0..2 {
            match self.shelf.put(&mut self.file, name, note, contents) {
                Ok(()) => return Ok(true),
                Err(Error::TooLarge | Error::Full) => return Ok(false),
                Err(Error::Disk(Problem::Full)) => {
                    // Other files have the rest of the card: make do with
                    // the whole segments there are.
                    self.limit = self.file.sectors() / SEGMENT * SEGMENT;
                    if self.limit < SEGMENTS_AT_LEAST * SEGMENT {
                        return Err(Problem::Full);
                    }
                    self.again()?;
                }
                Err(Error::Disk(problem)) => return Err(problem),
            }
        }
        Ok(false)
    }

    /// Reads what is kept under `name` ([`Shelf::get`]).
    pub fn get(&mut self, name: &[u8]) -> Result<Option<Vec<u8>>, Problem> {
        self.shelf.get(&mut self.file, name).map_err(problem)
    }

    /// Forgets what is kept under `name` ([`Shelf::remove`]).
    pub fn remove(&mut self, name: &[u8]) -> Result<(), Problem> {
        self.shelf.remove(&mut self.file, name).map_err(problem)
    }
}

fn shelve<B: BlockDevice>(
    file: &mut File<B>,
    limit: u32,
    most: usize,
    secret: &SymmetricKey,
    random: fn(&mut [u8]),
) -> Result<(Shelf, Vec<Found>), Problem> {
    let mut salt = [0; 16];
    random(&mut salt);
    Shelf::open(file, limit, secret.clone(), salt, most).map_err(problem)
}

fn problem(error: Error<Problem>) -> Problem {
    match error {
        Error::Disk(problem) => problem,
        Error::Full | Error::TooLarge => Problem::Full,
    }
}
