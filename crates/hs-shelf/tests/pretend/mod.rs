//! A pretend SD card, formatted and looked at afterwards by another
//! implementation of FAT, with somebody's own photo on it.

#![allow(dead_code, reason = "not every test uses all of it")]

use std::cell::RefCell;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::rc::Rc;
use std::sync::atomic::{AtomicU8, Ordering};

use hs_shelf::card::FILE;
use hs_shelf::card::embedded_sdmmc::{Block, BlockCount, BlockDevice, BlockIdx};

pub const START: usize = 2048 * 512;

/// The card's bytes, shared so that a test can look at them; whether it is in;
/// and how many more sectors are written before the power goes.
#[derive(Clone)]
pub struct Blocks(pub Rc<RefCell<(Vec<u8>, bool, u64)>>);

#[derive(Debug)]
pub struct Out;
impl std::fmt::Display for Out {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no card")
    }
}
impl std::error::Error for Out {}

impl BlockDevice for Blocks {
    type Error = Out;
    fn read(&self, blocks: &mut [Block], start: BlockIdx) -> Result<(), Out> {
        let card = self.0.borrow();
        if !card.1 {
            return Err(Out);
        }
        for (i, block) in blocks.iter_mut().enumerate() {
            let at = (start.0 as usize + i) * 512;
            block.contents.copy_from_slice(&card.0[at..at + 512]);
        }
        Ok(())
    }
    fn write(&self, blocks: &[Block], start: BlockIdx) -> Result<(), Out> {
        let mut card = self.0.borrow_mut();
        if !card.1 {
            return Err(Out);
        }
        for (i, block) in blocks.iter().enumerate() {
            if card.2 == 0 {
                return Err(Out);
            }
            card.2 -= 1;
            let at = (start.0 as usize + i) * 512;
            card.0[at..at + 512].copy_from_slice(&block.contents);
        }
        Ok(())
    }
    fn num_blocks(&self) -> Result<BlockCount, Out> {
        Ok(BlockCount((self.0.borrow().0.len() / 512) as u32))
    }
}

/// A formatted card of `megabytes`, with a photo of `photo` bytes on it.
pub fn card(megabytes: usize, photo: usize, kind: fatfs::FatType) -> Blocks {
    let mut bytes = vec![0u8; megabytes << 20];
    let sectors = (bytes.len() - START) / 512;
    let id = match kind {
        fatfs::FatType::Fat32 => 0x0c,
        _ => 0x06,
    };
    let entry = &mut bytes[446..462];
    entry[4] = id;
    entry[8..12].copy_from_slice(&((START / 512) as u32).to_le_bytes());
    entry[12..16].copy_from_slice(&(sectors as u32).to_le_bytes());
    bytes[510..512].copy_from_slice(&[0x55, 0xaa]);
    let mut volume = Cursor::new(bytes.split_off(START));
    fatfs::format_volume(
        &mut volume,
        fatfs::FormatVolumeOptions::new()
            .fat_type(kind)
            .bytes_per_cluster(if megabytes < 100 { 512 } else { 4096 }),
    )
    .unwrap();
    {
        volume.seek(SeekFrom::Start(0)).unwrap();
        let fs = fatfs::FileSystem::new(&mut volume, fatfs::FsOptions::new()).unwrap();
        let root = fs.root_dir();
        let mut file = root.create_file("holiday photo.jpg").unwrap();
        file.write_all(&vec![0x42; photo]).unwrap();
    }
    bytes.extend_from_slice(volume.get_ref());
    Blocks(Rc::new(RefCell::new((bytes, true, u64::MAX))))
}

/// The photo's and the shelf's lengths, as the other implementation sees
/// them; the photo's bytes checked.
pub fn look(card: &Blocks) -> (usize, Option<usize>) {
    let bytes = card.0.borrow().0[START..].to_vec();
    let fs = fatfs::FileSystem::new(Cursor::new(bytes), fatfs::FsOptions::new()).unwrap();
    let root = fs.root_dir();
    let mut photo = Vec::new();
    root.open_file("holiday photo.jpg")
        .unwrap()
        .read_to_end(&mut photo)
        .unwrap();
    assert!(photo.iter().all(|b| *b == 0x42), "the photo is untouched");
    let mut ours = Vec::new();
    let ours = root
        .open_file(FILE)
        .ok()
        .map(|mut file| file.read_to_end(&mut ours).unwrap());
    (photo.len(), ours)
}

pub fn random(out: &mut [u8]) {
    static NEXT: AtomicU8 = AtomicU8::new(1);
    for byte in out {
        *byte = NEXT.fetch_add(41, Ordering::Relaxed);
    }
}
