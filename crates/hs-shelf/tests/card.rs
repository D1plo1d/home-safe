//! The shelf in a file on a pretend SD card, formatted and looked at
//! afterwards by another implementation of FAT, with somebody's own files
//! beside it.

use std::cell::RefCell;
use std::rc::Rc;

use hs_crypto::kdf::SymmetricKey;
use hs_shelf::card::{Card, Problem};
use hs_shelf::footprint;
use pretend::{Blocks, card, look, random};

mod pretend;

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
    let blank = Blocks(Rc::new(RefCell::new((vec![0; 1 << 20], true, u64::MAX))));
    let open = |blocks| Card::open(blocks, 4 << 20, 100, secret(1), random).err();
    assert_eq!(open(blank), Some(Problem::Format));
    let exfat = card(24, 10, fatfs::FatType::Fat16);
    exfat.0.borrow_mut().0[446 + 4] = 0x07;
    let before = exfat.0.borrow().0.clone();
    assert_eq!(open(exfat.clone()), Some(Problem::Format));
    assert!(exfat.0.borrow().0 == before, "and is left as it was");
}
