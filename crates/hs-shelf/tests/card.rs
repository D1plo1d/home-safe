//! The shelf in a file on a pretend SD card, formatted and looked at
//! afterwards by another implementation of FAT, with somebody's own files
//! beside it.

use std::cell::RefCell;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::rc::Rc;
use std::sync::atomic::{AtomicU8, Ordering};

use hs_crypto::kdf::SymmetricKey;
use hs_shelf::card::embedded_sdmmc::{Block, BlockCount, BlockDevice, BlockIdx};
use hs_shelf::card::{Card, FILE, Problem};
use hs_shelf::footprint;

const START: usize = 2048 * 512;

/// The card's bytes, shared so that a test can look at them, and pull the
/// card out.
#[derive(Clone)]
struct Blocks(Rc<RefCell<(Vec<u8>, bool)>>);

#[derive(Debug)]
struct Out;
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
fn card(megabytes: usize, photo: usize, kind: fatfs::FatType) -> Blocks {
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
    Blocks(Rc::new(RefCell::new((bytes, true))))
}

/// The photo's and the shelf's lengths, as the other implementation sees
/// them; the photo's bytes checked.
fn look(card: &Blocks) -> (usize, Option<usize>) {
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

fn random(out: &mut [u8]) {
    static NEXT: AtomicU8 = AtomicU8::new(1);
    for byte in out {
        *byte = NEXT.fetch_add(41, Ordering::Relaxed);
    }
}

fn secret(n: u8) -> SymmetricKey {
    SymmetricKey::from_bytes([n; 32])
}

#[test]
fn a_file_beside_somebodys_photos() {
    for (megabytes, kind) in [(40, fatfs::FatType::Fat32), (24, fatfs::FatType::Fat16)] {
        let blocks = card(megabytes, 1_000_000, kind);
        let limit = 2 << 20;
        let (mut shelf, found) = Card::open(blocks.clone(), limit, 100, secret(1), random).unwrap();
        assert!(found.is_empty());
        for round in 0..200u8 {
            let name = [round % 20];
            assert!(shelf.put(&name, b"", &vec![round; 9000]).unwrap());
        }
        for i in 0..20u8 {
            assert_eq!(shelf.get(&[i]).unwrap().unwrap(), vec![180 + i; 9000]);
        }
        shelf.remove(&[3]).unwrap();
        drop(shelf);
        let (photo, ours) = look(&blocks);
        assert_eq!(photo, 1_000_000);
        assert!(ours.unwrap() <= limit as usize);

        // After a restart.
        let (mut shelf, found) = Card::open(blocks.clone(), limit, 100, secret(1), random).unwrap();
        assert_eq!(found.len(), 19);
        assert_eq!(shelf.get(&[7]).unwrap().unwrap(), vec![187; 9000]);
        assert_eq!(shelf.get(&[3]).unwrap(), None);
        // In another fleet.
        assert!(shelf.open_again(secret(2)).unwrap().is_empty());
        assert!(shelf.put(b"new", b"", b"x").unwrap());
        assert_eq!(look(&blocks).0, 1_000_000);
    }
}

/// Other files leave less room than the shelf may take: it makes do.
#[test]
fn a_card_nearly_full_of_photos() {
    let blocks = card(24, 20_000_000, fatfs::FatType::Fat16);
    let (mut shelf, _) = Card::open(blocks.clone(), 16 << 20, 100, secret(1), random).unwrap();
    let before = shelf.room();
    let mut kept: Vec<u16> = Vec::new();
    let mut refused = 0;
    for round in 0..400u16 {
        while kept.len() * footprint(30_000) + footprint(30_000) > shelf.room() {
            shelf.remove(&kept.remove(0).to_be_bytes()).unwrap();
        }
        let contents = vec![round as u8; 30_000];
        if shelf.put(&round.to_be_bytes(), b"", &contents).unwrap() {
            kept.push(round);
        } else {
            refused += 1;
        }
    }
    assert!(shelf.room() < before);
    assert!(refused <= 1, "{refused}");
    println!(
        "{} kept in {} bytes of room, {before} before",
        kept.len(),
        shelf.room()
    );
    // What was on the part of the file given up is gone; all since is there.
    for round in kept.iter().rev().take(20) {
        assert_eq!(
            shelf.get(&round.to_be_bytes()).unwrap().unwrap(),
            vec![*round as u8; 30_000]
        );
    }
    assert_eq!(look(&blocks).0, 20_000_000);

    // No room at all.
    let blocks = card(24, 22_500_000, fatfs::FatType::Fat16);
    let (mut shelf, _) = Card::open(blocks.clone(), 16 << 20, 100, secret(1), random).unwrap();
    let ended = (0..200u8).find_map(|i| shelf.put(&[i], b"", &[i; 30_000]).err());
    assert_eq!(ended, Some(Problem::Full));
    assert_eq!(look(&blocks).0, 22_500_000);
}

#[test]
fn a_card_taken_out_or_of_no_use_says_so() {
    let blocks = card(24, 10, fatfs::FatType::Fat16);
    let (mut shelf, _) = Card::open(blocks.clone(), 4 << 20, 100, secret(1), random).unwrap();
    shelf.put(b"a", b"", b"x").unwrap();
    blocks.0.borrow_mut().1 = false;
    assert_eq!(shelf.put(b"b", b"", b"x"), Err(Problem::Gone));
    assert_eq!(shelf.get(b"a"), Err(Problem::Gone));

    // Not formatted, and formatted as exFAT.
    let blank = Blocks(Rc::new(RefCell::new((vec![0; 1 << 20], true))));
    let open = |blocks| Card::open(blocks, 4 << 20, 100, secret(1), random).err();
    assert_eq!(open(blank), Some(Problem::Format));
    let exfat = card(24, 10, fatfs::FatType::Fat16);
    exfat.0.borrow_mut().0[446 + 4] = 0x07;
    let before = exfat.0.borrow().0.clone();
    assert_eq!(open(exfat.clone()), Some(Problem::Format));
    assert!(exfat.0.borrow().0 == before, "and is left as it was");
}
