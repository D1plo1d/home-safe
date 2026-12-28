//! Large files on a pretend SD card.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::rc::Rc;

use hs_crypto::kdf::SymmetricKey;
use hs_shelf::card::{Card, Problem, Volume};
use hs_shelf::files::{Files, KEPT, MACHINE, VAULTS, footprint};
use pretend::{Blocks, START, card, look, random};

mod pretend;

fn secret(n: u8) -> SymmetricKey {
    SymmetricKey::from_bytes([n; 32])
}

fn files(blocks: &Blocks, n: u8) -> Files<Blocks> {
    Files::open(
        Volume::open(blocks.clone()).unwrap(),
        MACHINE,
        secret(n),
        random,
    )
    .unwrap()
}

/// What file `id` has at `at`.
fn byte(id: u32, at: u32) -> u8 {
    (id.wrapping_mul(31) ^ at.wrapping_mul(0x9e37_79b9).rotate_left(9)) as u8
}

struct Dice(u64);
impl Dice {
    fn roll(&mut self, below: u32) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 20) % u64::from(below)) as u32
    }
}

fn put(files: &mut Files<Blocks>, id: u32, len: u32, piece: u32) -> Result<(), Problem> {
    assert!(files.create(id, len)?);
    for at in (0..len).step_by(piece as usize) {
        let bytes: Vec<u8> = (at..len.min(at + piece)).map(|at| byte(id, at)).collect();
        assert!(files.write(id, at, &bytes)?);
    }
    Ok(())
}

fn check(files: &mut Files<Blocks>, id: u32, len: u32, dice: &mut Dice) {
    let mut out = vec![0; 20_000];
    for _ in 0..8 {
        let at = dice.roll(len + 10);
        let room = 1 + dice.roll(20_000) as usize;
        let count = files.read(id, at, &mut out[..room]).unwrap();
        assert_eq!(
            count,
            room.min(len.saturating_sub(at) as usize),
            "{id} {at}"
        );
        assert!((0..count).all(|i| out[i] == byte(id, at + i as u32)));
    }
}

/// How many clusters are free, as the other implementation counts them.
fn free(blocks: &Blocks) -> u32 {
    let mut bytes = blocks.0.borrow().0[START..].to_vec();
    // Have it count, and not believe what the card says of itself.
    bytes[512 + 488..512 + 492].fill(0xff);
    let fs = fatfs::FileSystem::new(Cursor::new(bytes), fatfs::FsOptions::new()).unwrap();
    fs.stats().unwrap().free_clusters()
}

#[test]
fn files_come_and_go_beside_the_shelf_and_somebodys_photo() {
    for kind in [fatfs::FatType::Fat16, fatfs::FatType::Fat32] {
        let blocks = card(40, 3_000_000, kind);
        let volume = Volume::open(blocks.clone()).unwrap();
        let (mut shelf, _) = Card::open_on(volume.clone(), 1 << 20, 50, secret(9), random).unwrap();
        let mut files = Files::open(volume, MACHINE, secret(1), random).unwrap();
        let mut dice = Dice(7);
        let mut there = BTreeMap::new();
        let mut written = 0u64;
        // Many times what the card holds, so any room that is not given back
        // tells.
        for id in 1..160 {
            while there.values().sum::<u32>() > 18_000_000 || there.len() > 30 {
                let old = *there
                    .keys()
                    .nth(dice.roll(there.len() as u32) as usize)
                    .unwrap();
                files.remove(old).unwrap();
                there.remove(&old);
                assert_eq!(files.read(old, 0, &mut [0; 9]), Ok(0));
            }
            // Lengths about where a block ends are the ones to get wrong.
            let len = match id % 5 {
                0 => dice.roll(3) * 4080 + dice.roll(3) + 4079,
                1 => dice.roll(600),
                _ => dice.roll(4_000_000),
            };
            put(&mut files, id, len, 1 + dice.roll(16_000)).unwrap_or_else(|e| {
                panic!(
                    "{e:?} id {id} len {len} there {} {}",
                    there.len(),
                    there.values().sum::<u32>()
                )
            });
            written += u64::from(len);
            there.insert(id, len);
            assert!(shelf.put(&[id as u8 % 20], b"", &[id as u8; 5000]).unwrap());
            let (&some, &len) = there
                .iter()
                .nth(dice.roll(there.len() as u32) as usize)
                .unwrap();
            check(&mut files, some, len, &mut dice);
        }
        assert!(written > 150_000_000, "{written}");
        assert_eq!(shelf.get(&[159 % 20]).unwrap().unwrap(), [159; 5000]);
        drop((files, shelf));
        assert_eq!(look(&blocks).0, 3_000_000);

        // After a restart they are all there, and in another device none.
        let mut again = self::files(&blocks, 1);
        assert_eq!(again.list().collect::<BTreeMap<_, _>>(), there);
        for (&id, &len) in &there {
            check(&mut again, id, len, &mut dice);
        }
        assert_eq!(self::files(&blocks, 2).list().count(), 0);
        // All of the room comes back but a cluster for each place, which waits
        // for the next file.
        let (before, places) = (free(&blocks), 40);
        again.retain(|_| false).unwrap();
        drop(again);
        let took: u64 = there
            .values()
            .map(|len| footprint(*len).div_ceil(512))
            .sum();
        let back = u64::from(free(&blocks) - before);
        assert!(back + places >= took, "{back} of {took}");
    }
}

#[test]
fn the_power_goes_while_files_are_written() {
    let mut dice = Dice(3);
    let blocks = card(24, 1_000_000, fatfs::FatType::Fat16);
    let mut there: Vec<(u32, u32)> = Vec::new();
    for id in 1..120u32 {
        let mut files = files(&blocks, 1);
        assert_eq!(files.list().collect::<Vec<_>>().len(), there.len());
        for &(id, len) in &there {
            check(&mut files, id, len, &mut dice);
        }
        while there.len() > 3 {
            files.remove(there.remove(0).0).unwrap();
        }
        let len = 100_000 + dice.roll(3_000_000);
        // Most are cut short; what is left is a card as it was at that moment.
        if dice.roll(4) == 0 {
            put(&mut files, id, len, 12_288).unwrap();
            there.push((id, len));
        } else {
            assert!(files.create(id, len).unwrap());
            let cut = dice.roll(len);
            for at in (0..cut).step_by(12_288) {
                let bytes = vec![1; 12_288.min(len - at) as usize];
                assert!(files.write(id, at, &bytes).unwrap());
            }
            if cut + 12_288 >= len {
                // It was all there after all.
                files.remove(id).unwrap();
            }
        }
        drop(files);
        blocks.0.borrow_mut().1 = true;
    }
    assert_eq!(look(&blocks).0, 1_000_000);
    // None of the room was lost to those cut short.
    let mut files = files(&blocks, 1);
    files.retain(|_| false).unwrap();
    put(&mut files, 1000, 20_000_000, 16_000).unwrap();
}

/// Between any two sectors, also those in which the card keeps its books.
#[test]
fn the_power_goes_between_any_two_sectors() {
    let mut dice = Dice(17);
    let blocks = card(24, 1_000_000, fatfs::FatType::Fat16);
    let mut there: Vec<(u32, u32)> = Vec::new();
    let (mut cuts, mut worst) = (0, 0);
    for id in 1..1500u32 {
        let before = free(&blocks);
        blocks.0.borrow_mut().2 = u64::from(dice.roll(1200));
        // What was asked for when the power went may or may not have been done.
        let mut asked = None;
        let mut work = || -> Result<(), Problem> {
            let mut files = Files::open(Volume::open(blocks.clone())?, MACHINE, secret(1), random)?;
            for _ in 0..3 {
                if there.len() > 4 {
                    let old = there.remove(0);
                    asked = Some(old);
                    files.remove(old.0)?;
                }
                let new = (id * 10 + dice.roll(9), dice.roll(200_000));
                if there.iter().any(|(id, _)| *id == new.0) {
                    continue;
                }
                asked = Some(new);
                put(&mut files, new.0, new.1, 12_288)?;
                there.push(new);
            }
            asked = None;
            Ok(())
        };
        let cut = work().is_err();
        cuts += u32::from(cut);
        blocks.0.borrow_mut().2 = u64::MAX;
        let mut files = files(&blocks, 1);
        for (id, len) in files.list().collect::<Vec<_>>() {
            assert!(there.contains(&(id, len)) || asked == Some((id, len)));
            check(&mut files, id, len, &mut dice);
        }
        for &(id, len) in &there {
            check(&mut files, id, len, &mut dice);
        }
        if let Some((id, len)) = asked
            && files.list().any(|file| file == (id, len))
        {
            there.push((id, len));
        }
        drop(files);
        if cut && there.is_empty() {
            worst = worst.max(before.saturating_sub(free(&blocks)));
        }
        if free(&blocks) < 12_000 {
            // Room lost to cuts while a file was being emptied: see the module.
            break;
        }
    }
    assert!(cuts > 200, "{cuts}");
    assert_eq!(look(&blocks).0, 1_000_000);
    println!("{cuts} cuts, {} of 45000 clusters left", free(&blocks));
}

#[test]
fn a_changed_file_cannot_be_read() {
    let mut dice = Dice(5);
    let blocks = card(24, 10, fatfs::FatType::Fat16);
    let mut files = files(&blocks, 1);
    put(&mut files, 1, 300_000, 9000).unwrap();
    put(&mut files, 2, 300_000, 9000).unwrap();
    drop(files);
    let clean = blocks.0.borrow().0.clone();
    // Where the first file's bytes are, found by what the other one says.
    let fs = fatfs::FileSystem::new(
        Cursor::new(clean[START..].to_vec()),
        fatfs::FsOptions::new(),
    )
    .unwrap();
    let mut whole = Vec::new();
    fs.root_dir()
        .open_file("HOMESAFE/F0000000.DAT")
        .unwrap()
        .read_to_end(&mut whole)
        .unwrap();
    let sealed = whole[512..1024].to_vec();
    let place = clean.windows(512).position(|w| w == sealed).unwrap();
    assert!(
        !whole
            .windows(16)
            .any(|w| (0..16).all(|i| w[i] == byte(1, i as u32)))
    );
    for _ in 0..40 {
        blocks.0.borrow_mut().0 = clean.clone();
        blocks.0.borrow_mut().0[place + dice.roll(4096) as usize] ^= 1 << dice.roll(8);
        let mut files = self::files(&blocks, 1);
        let mut out = [0; 6000];
        assert_eq!(files.read(1, 0, &mut out), Ok(0));
        // The rest of it, and the other, are as they were.
        assert_eq!(files.read(1, 4080, &mut out), Ok(6000));
        assert_eq!(out[0], byte(1, 4080));
        check(&mut files, 2, 300_000, &mut dice);
        assert!(!files.is_lost());
    }
}

#[test]
fn a_full_card_and_one_that_is_taken_out() {
    let blocks = card(24, 15_000_000, fatfs::FatType::Fat16);
    let mut files = files(&blocks, 1);
    put(&mut files, 1, 2_000_000, 12_288).unwrap();
    for id in 2..6 {
        assert_eq!(put(&mut files, id, 9_000_000, 12_288), Err(Problem::Full));
        assert!(!files.is_lost());
    }
    // What failed took nothing with it.
    put(&mut files, 9, 5_000_000, 12_288).unwrap();
    check(&mut files, 1, 2_000_000, &mut Dice(1));
    assert_eq!(files.list().count(), 2);

    blocks.0.borrow_mut().1 = false;
    // One block of it is in memory still.
    let mut out = [0; 9000];
    assert_eq!(files.read(1, 1_000_000, &mut out), Err(Problem::Gone));
    assert!(files.is_lost());
    let gone = Volume::open(blocks.clone()).err();
    assert_eq!(gone, Some(Problem::Gone));
    let blank = Blocks(Rc::new(RefCell::new((vec![0; 1 << 20], true, u64::MAX))));
    assert_eq!(Volume::open(blank).err(), Some(Problem::Format));
}

#[test]
fn several_are_written_and_read_at_once() {
    let blocks = card(24, 10, fatfs::FatType::Fat16);
    let mut files = files(&blocks, 1);
    let mut dice = Dice(11);
    put(&mut files, 1, 500_000, 9000).unwrap();
    for id in 2..6 {
        assert!(files.create(id, 200_000).unwrap());
    }
    for at in (0..200_000).step_by(8000) {
        for id in 2..6 {
            let bytes: Vec<u8> = (at..at + 8000).map(|at| byte(id, at)).collect();
            assert_eq!(files.write(id, at + 1, &bytes), Ok(false), "not the next");
            assert!(files.write(id, at, &bytes).unwrap());
        }
        check(&mut files, 1, 500_000, &mut dice);
    }
    for id in 2..6 {
        assert_eq!(files.write(id, 200_000, b"x"), Ok(false), "past its end");
        check(&mut files, id, 200_000, &mut dice);
    }
    // More being written than can be open: the next has to wait.
    let mut begun = 0;
    while files.create(100 + begun, 5000).unwrap() {
        begun += 1;
        assert!(begun < 20);
    }
    files.remove(100).unwrap();
    assert!(files.create(200, 5000).unwrap());
    // A number is used again for another file.
    files.remove(200).unwrap();
    put(&mut files, 1, 70_000, 9000).unwrap();
    check(&mut files, 1, 70_000, &mut dice);
    assert_eq!(files.list().filter(|f| f.0 == 1).count(), 1);
}

#[test]
fn what_the_machine_has_and_what_is_kept_for_others_do_not_mix() {
    let blocks = card(8, 1000, fatfs::FatType::Fat16);
    let mut dice = Dice(5);
    for start in 0..3 {
        let volume = Volume::open(blocks.clone()).unwrap();
        let mut own = Files::open(volume.clone(), MACHINE, secret(1), random).unwrap();
        let mut kept = Files::open(volume.clone(), KEPT, secret(2), random).unwrap();
        let mut vaults = Files::open(volume, VAULTS, secret(3), random).unwrap();
        for id in 1..9 {
            // The same numbers, other lengths.
            let (one, two) = (10_000 * id, 7_000 * id + 3);
            if start == 0 {
                put(&mut own, id, one, 900).unwrap();
                put(&mut kept, id, two, 1100).unwrap();
                put(&mut vaults, id, 800 * id, 8000).unwrap();
            }
            check(&mut vaults, id, 800 * id, &mut dice);
            check(&mut own, id, one, &mut dice);
            check(&mut kept, id, two, &mut dice);
        }
        assert_eq!((own.list().count(), kept.list().count()), (8, 8));
        assert_eq!(vaults.list().count(), 8);
        // And there is a way to somebody else's still.
        assert_eq!(own.read_beside("NOTHERE", "X.TXT", 0, &mut [0; 8]), Ok(0));
    }
}

/// A recording: written on and on, read while it is, and ended when it is over or when the
/// power goes.
#[test]
fn a_recording_outlasts_a_power_cut() {
    let mut dice = Dice(23);
    let blocks = card(24, 1_000_000, fatfs::FatType::Fat16);
    let (mut cuts, mut out) = (0, vec![0; 20_000]);
    for id in 1..400u32 {
        blocks.0.borrow_mut().2 = u64::from(400 + dice.roll(5_000));
        let (mut saved, mut at, mut ended) = (0, 0, None);
        let mut work = || -> Result<(), Problem> {
            let mut files = files(&blocks, 1);
            // The one before.
            files.remove(id - 1)?;
            assert!(files.create(id, 2_000_000)?);
            let stop = dice.roll(3_000_000);
            while at < stop.min(2_000_000) {
                let len = (1 + dice.roll(16_000)).min(2_000_000 - at);
                let bytes: Vec<u8> = (at..at + len).map(|at| byte(id, at)).collect();
                assert!(files.write(id, at, &bytes)?);
                at += len;
                if dice.roll(5) == 0 {
                    files.save(id)?;
                    saved = at / 4080 * 4080;
                }
                let from = dice.roll(at + 5);
                let count = files.peek(id, from, &mut out)?;
                assert_eq!(count, out.len().min(at.saturating_sub(from) as usize));
                assert!((0..count).all(|i| out[i] == byte(id, from + i as u32)));
                assert!(files.read(id, from, &mut out)? == 0 || at == 2_000_000);
            }
            assert_eq!(files.finish(id)?, at < 2_000_000);
            assert!(!files.finish(id)?, "once");
            ended = Some(at);
            let len = at.next_multiple_of(4080).min(2_000_000);
            assert_eq!(files.list().collect::<Vec<_>>(), [(id, len)]);
            assert_eq!(files.read(id, len - 1, &mut out)?, 1);
            assert!(at == len || out[0] == 0);
            Ok(())
        };
        cuts += u32::from(work().is_err());
        blocks.0.borrow_mut().2 = u64::MAX;
        let mut files = files(&blocks, 1);
        let found: Vec<_> = files.cut().chain(files.list()).collect();
        let is_whole = files.list().count() == 1;
        let len = found
            .iter()
            .find(|(there, _)| *there == id)
            .map_or(0, |f| f.1);
        assert!(len >= saved && len <= at.next_multiple_of(4080));
        if let Some(at) = ended {
            assert_eq!(len, at.next_multiple_of(4080).min(2_000_000));
        }
        if len > 0 {
            assert_eq!(files.rescue(id), !is_whole);
            for _ in 0..4 {
                let from = dice.roll(len);
                let count = files.read(id, from, &mut out).unwrap();
                assert_eq!(count, out.len().min((len - from) as usize));
                let end = ended.unwrap_or(len);
                assert!(
                    (from..)
                        .zip(&out[..count])
                        .all(|(at, b)| at >= end || *b == byte(id, at))
                );
            }
        }
        if free(&blocks) < 6_000 {
            break;
        }
    }
    assert!(cuts > 30, "{cuts}");
    assert_eq!(look(&blocks).0, 1_000_000);
    // Nobody wants the last one: its room is used again.
    let mut files = files(&blocks, 1);
    files.retain(|_| false).unwrap();
    assert_eq!(files.cut().count() + files.list().count(), 0);
}

#[test]
fn what_a_computer_has_put_there_can_be_read() {
    for kind in [fatfs::FatType::Fat16, fatfs::FatType::Fat32] {
        let blocks = card(40, 10, kind);
        let long: Vec<u8> = (0..300_001).map(|at| byte(5, at)).collect();
        {
            let mut card = blocks.0.borrow_mut();
            let disk = Cursor::new(&mut card.0[START..]);
            let fs = fatfs::FileSystem::new(disk, fatfs::FsOptions::new()).unwrap();
            let tools = fs.root_dir().create_dir("TOOLS").unwrap();
            tools
                .create_file("LONG.BIN")
                .unwrap()
                .write_all(&long)
                .unwrap();
            tools.create_file("EMPTY.BIN").unwrap();
            tools.create_dir("INNER.BIN").unwrap();
        }
        // With all the files of its own open that there may be.
        let volume = Volume::open(blocks.clone()).unwrap();
        let _kept = Files::open(volume.clone(), KEPT, secret(2), random).unwrap();
        let mut files = Files::open(volume, MACHINE, secret(1), random).unwrap();
        for id in 1..12 {
            put(&mut files, id, 9000, 5000).unwrap();
            files.read(id, 0, &mut [0; 9]).unwrap();
        }
        let mut out = vec![0; 5000];
        for at in (0..long.len()).step_by(4999) {
            let count = files.read_beside("TOOLS", "LONG.BIN", at as u32, &mut out);
            assert_eq!(count, Ok(5000.min(long.len() - at)));
            assert_eq!(out[..count.unwrap()], long[at..at + count.unwrap()]);
        }
        for (directory, name, at) in [
            ("TOOLS", "LONG.BIN", long.len() as u32),
            ("TOOLS", "LONG.BIN", u32::MAX),
            ("TOOLS", "EMPTY.BIN", 0),
            ("TOOLS", "INNER.BIN", 0),
            ("TOOLS", "NONE.BIN", 0),
            ("NOTHING", "LONG.BIN", 0),
            ("HOMESAFE.DAT", "LONG.BIN", 0),
        ] {
            let count = files.read_beside(directory, name, at, &mut out);
            assert_eq!(count, Ok(0), "{directory}/{name} {at}");
        }
        assert!(!files.is_lost());
        check(&mut files, 3, 9000, &mut Dice(3));
        blocks.0.borrow_mut().1 = false;
        let gone = files.read_beside("TOOLS", "LONG.BIN", 0, &mut out);
        assert_eq!((gone, files.is_lost()), (Err(Problem::Gone), true));
    }
}
