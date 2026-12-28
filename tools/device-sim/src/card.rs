//! An SD card that is a file on this computer. What is on it is written by what a device has
//! (`hs_shelf::files`), so the file can be looked at as any card's image can.

use std::cell::RefCell;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use hs_device::FileProblem;
use hs_shelf::card::embedded_sdmmc::{Block, BlockCount, BlockDevice, BlockIdx};
use hs_shelf::card::{Problem, Volume};
use hs_shelf::files::{Files, MACHINE, Place, SymmetricKey, VAULTS};

/// Where the partition begins, in sectors.
const START: u64 = 2048;

/// What a machine, or the device, keeps on it.
pub struct Card(Files<Image>);

impl Card {
    /// The card whose bytes are at `path`. If there is nothing there, a new one with room for
    /// so many megabytes, which takes no more of the disk than what is written to it. FAT32
    /// begins at about 40.
    pub fn open(path: &Path, megabytes: u64) -> io::Result<Self> {
        Self::open_in(MACHINE, path, megabytes)
    }

    /// The same for the logs of people's vaults. The card is to be used for nothing else.
    pub fn open_vaults(path: &Path, megabytes: u64) -> io::Result<Self> {
        Self::open_in(VAULTS, path, megabytes)
    }

    fn open_in(place: Place, path: &Path, megabytes: u64) -> io::Result<Self> {
        if !path.exists() {
            format(path, megabytes << 20)?;
        }
        let file = File::options().read(true).write(true).open(path)?;
        // Nobody can take this card to another device, so its key is no secret.
        let secret = SymmetricKey::from_bytes([7; 32]);
        let random = |out: &mut [u8]| getrandom::fill(out).expect("OS randomness");
        Volume::open(Image(RefCell::new(file)))
            .and_then(|volume| Files::open(volume, place, secret, random))
            .map(Self)
            .map_err(|problem| io::Error::other(format!("{problem:?}")))
    }
}

fn problem(problem: Problem) -> FileProblem {
    match problem {
        Problem::Full => FileProblem::Full,
        _ => FileProblem::Lost,
    }
}

impl hs_device::Files for Card {
    fn list(&self) -> Vec<(u32, u32)> {
        self.0.list().collect()
    }
    fn is_lost(&self) -> bool {
        self.0.is_lost()
    }
    fn create(&mut self, id: u32, len: u32) -> Result<bool, FileProblem> {
        self.0.create(id, len).map_err(problem)
    }
    fn write(&mut self, id: u32, at: u32, bytes: &[u8]) -> Result<bool, FileProblem> {
        self.0.write(id, at, bytes).map_err(problem)
    }
    fn read(&mut self, id: u32, at: u32, out: &mut [u8]) -> Result<usize, FileProblem> {
        self.0.read(id, at, out).map_err(problem)
    }
    fn peek(&mut self, id: u32, at: u32, out: &mut [u8]) -> Result<usize, FileProblem> {
        self.0.peek(id, at, out).map_err(problem)
    }
    fn save(&mut self, id: u32) -> Result<(), FileProblem> {
        self.0.save(id).map(|_| ()).map_err(problem)
    }
    fn finish(&mut self, id: u32) -> Result<bool, FileProblem> {
        self.0.finish(id).map_err(problem)
    }
    fn cut(&self) -> Vec<(u32, u32)> {
        self.0.cut().collect()
    }
    fn rescue(&mut self, id: u32) -> bool {
        self.0.rescue(id)
    }
    fn read_beside(
        &mut self,
        directory: &str,
        name: &str,
        at: u32,
        out: &mut [u8],
    ) -> Result<usize, FileProblem> {
        let done = self.0.read_beside(directory, name, at, out);
        done.map_err(problem)
    }
    fn remove(&mut self, id: u32) -> Result<(), FileProblem> {
        self.0.remove(id).map_err(problem)
    }
}

/// The card's sectors.
struct Image(RefCell<File>);

impl Image {
    fn at(&self, sector: BlockIdx) -> io::Result<std::cell::RefMut<'_, File>> {
        let mut file = self.0.borrow_mut();
        file.seek(SeekFrom::Start(u64::from(sector.0) * 512))?;
        Ok(file)
    }
}

impl BlockDevice for Image {
    type Error = io::Error;
    fn read(&self, blocks: &mut [Block], start: BlockIdx) -> io::Result<()> {
        let mut file = self.at(start)?;
        let mut blocks = blocks.iter_mut();
        blocks.try_for_each(|block| file.read_exact(&mut block.contents))
    }
    fn write(&self, blocks: &[Block], start: BlockIdx) -> io::Result<()> {
        let mut file = self.at(start)?;
        let mut blocks = blocks.iter();
        blocks.try_for_each(|block| file.write_all(&block.contents))
    }
    fn num_blocks(&self) -> io::Result<BlockCount> {
        let bytes = self.0.borrow().metadata()?.len();
        Ok(BlockCount((bytes / 512) as u32))
    }
}

/// The partition, for the one who formats it.
struct Partition(File);

impl Read for Partition {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.0.read(out)
    }
}
impl Write for Partition {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
impl Seek for Partition {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let start = START * 512;
        let to = match to {
            SeekFrom::Start(at) => SeekFrom::Start(at + start),
            other => other,
        };
        self.0.seek(to).map(|at| at.saturating_sub(start))
    }
}

fn format(path: &Path, bytes: u64) -> io::Result<()> {
    let mut file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)?;
    file.set_len(bytes)?;
    let sectors = (bytes / 512 - START) as u32;
    let mut first = [0; 512];
    // One partition, of FAT32.
    first[446 + 4] = 0x0c;
    first[446 + 8..446 + 12].copy_from_slice(&(START as u32).to_le_bytes());
    first[446 + 12..446 + 16].copy_from_slice(&sectors.to_le_bytes());
    first[510..].copy_from_slice(&[0x55, 0xaa]);
    file.write_all(&first)?;
    let options = fatfs::FormatVolumeOptions::new()
        .fat_type(fatfs::FatType::Fat32)
        .total_sectors(sectors);
    let mut partition = Partition(file);
    partition.seek(SeekFrom::Start(0))?;
    fatfs::format_volume(&mut partition, options)
}
