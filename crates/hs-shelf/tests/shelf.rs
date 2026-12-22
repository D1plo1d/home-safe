//! A shelf on a pretend card, through long random use, power cuts at every
//! kind of moment, and hands that are not the device's.

use std::collections::BTreeMap;

use hs_crypto::kdf::SymmetricKey;
use hs_shelf::{CONTENTS_AT_MOST, Disk, Error, SECTOR, SEGMENT, Shelf, footprint};

/// A card that keeps the first `power` sectors written to it from now on
/// and then loses power.
struct Card {
    bytes: Vec<u8>,
    power: Option<u32>,
    writes: u64,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
struct Dead;

impl Card {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            power: None,
            writes: 0,
        }
    }
}

impl Disk for Card {
    type Error = Dead;
    fn sectors(&self) -> u32 {
        (self.bytes.len() / SECTOR) as u32
    }
    fn read(&mut self, sector: u32, out: &mut [u8]) -> Result<(), Dead> {
        if self.power == Some(0) {
            return Err(Dead);
        }
        let at = sector as usize * SECTOR;
        assert!(at + out.len() <= self.bytes.len(), "reads what was written");
        out.copy_from_slice(&self.bytes[at..at + out.len()]);
        Ok(())
    }
    fn write(&mut self, sector: u32, bytes: &[u8]) -> Result<(), Dead> {
        for (i, chunk) in bytes.as_chunks::<SECTOR>().0.iter().enumerate() {
            if let Some(power) = &mut self.power {
                if *power == 0 {
                    return Err(Dead);
                }
                *power -= 1;
            }
            let at = (sector as usize + i) * SECTOR;
            if self.bytes.len() < at + SECTOR {
                self.bytes.resize(at + SECTOR, 0xa5);
            }
            self.bytes[at..at + SECTOR].copy_from_slice(chunk);
            self.writes += 1;
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Dead> {
        if self.power == Some(0) {
            Err(Dead)
        } else {
            Ok(())
        }
    }
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
    fn salt(&mut self) -> [u8; 16] {
        self.bytes(16).try_into().unwrap()
    }
}

const SECTORS: u32 = 8 * SEGMENT;

fn secret(n: u8) -> SymmetricKey {
    SymmetricKey::from_bytes([n; 32])
}

fn open(card: &mut Card, random: &mut Random) -> (Shelf, Vec<hs_shelf::Found>) {
    Shelf::open(card, SECTORS, secret(1), random.salt(), 1000).unwrap()
}

#[test]
fn records_are_kept_replaced_and_found_again() {
    let (mut card, mut random) = (Card::new(), Random(7));
    let (mut shelf, found) = open(&mut card, &mut random);
    assert!(found.is_empty() && shelf.is_empty());
    shelf.put(&mut card, b"one", b"v1", b"first").unwrap();
    shelf.put(&mut card, b"two", b"", &[9; 5000]).unwrap();
    shelf.put(&mut card, b"one", b"v2", b"second").unwrap();
    shelf.put(&mut card, b"empty", b"n", b"").unwrap();
    assert_eq!(shelf.get(&mut card, b"one").unwrap().unwrap(), b"second");
    assert_eq!(shelf.get(&mut card, b"three").unwrap(), None);

    let (mut shelf, mut found) = open(&mut card, &mut random);
    found.sort_by(|a, b| a.name.cmp(&b.name));
    let said: Vec<_> = found
        .iter()
        .map(|f| (&f.name[..], &f.note[..], f.len))
        .collect();
    assert_eq!(
        said,
        [
            (&b"empty"[..], &b"n"[..], 0),
            (b"one", b"v2", 6),
            (b"two", b"", 5000)
        ]
    );
    assert_eq!(shelf.get(&mut card, b"two").unwrap().unwrap(), [9; 5000]);
    assert_eq!(shelf.get(&mut card, b"empty").unwrap().unwrap(), b"");
    shelf.remove(&mut card, b"two").unwrap();
    assert_eq!(shelf.get(&mut card, b"two").unwrap(), None);
    assert_eq!(shelf.len(), 2);
}

/// As full as it may be, with records of the most awkward sizes, for long
/// enough to write the whole card over many times.
#[test]
fn there_is_always_the_room_it_says() {
    for (seed, sizes) in [
        (1, &[CONTENTS_AT_MOST][..]),
        (2, &[171 * SECTOR - 600][..]),
        (3, &[100, 3000, CONTENTS_AT_MOST, 60_000, 0][..]),
        (4, &[500, 6000, 9000][..]),
    ] {
        let (mut card, mut random) = (Card::new(), Random(seed));
        let (mut shelf, _) = open(&mut card, &mut random);
        let mut kept: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let mut asked = 0u64;
        for _ in 0..4000 {
            let len = sizes[random.below(sizes.len() as u64) as usize];
            let contents = vec![random.next() as u8; len];
            let name = random.below(400).to_be_bytes().to_vec();
            kept.remove(&name);
            while kept.values().map(|c| footprint(c.len())).sum::<usize>() + footprint(len)
                > shelf.room()
            {
                let at = random.below(kept.len() as u64) as usize;
                let gone = kept.keys().nth(at).unwrap().clone();
                kept.remove(&gone);
                shelf.remove(&mut card, &gone).unwrap();
            }
            shelf.put(&mut card, &name, b"", &contents).unwrap();
            kept.insert(name, contents);
            asked += footprint(len) as u64 / SECTOR as u64;
        }
        assert_eq!(shelf.len(), kept.len());
        for (name, contents) in &kept {
            assert_eq!(shelf.get(&mut card, name).unwrap().as_ref(), Some(contents));
        }
        assert!(card.bytes.len() <= SECTORS as usize * SECTOR);
        println!(
            "sizes {sizes:?}: {:.2} sectors written for one asked",
            card.writes as f64 / asked as f64
        );
        let (mut shelf, found) = open(&mut card, &mut random);
        assert_eq!(found.len(), kept.len(), "what was forgotten stays so");
        for (name, contents) in &kept {
            assert_eq!(shelf.get(&mut card, name).unwrap().as_ref(), Some(contents));
        }
    }
}

/// Power goes at a random sector, again and again. Everything finished
/// before stays; what was being written is there whole or not at all.
#[test]
fn a_power_cut_loses_at_most_the_record_being_written() {
    let mut random = Random(11);
    let mut card = Card::new();
    let mut kept: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut cuts_while_opening = 0;
    for _ in 0..1500 {
        // Sometimes the power goes again while starting.
        if random.below(4) == 0 {
            card.power = Some(random.below(40) as u32);
            let salt = random.salt();
            if Shelf::open(&mut card, SECTORS, secret(1), salt, 1000).is_err() {
                cuts_while_opening += 1;
            }
            card.power = None;
        }
        let (mut shelf, found) = open(&mut card, &mut random);
        assert_eq!(found.len(), kept.len());
        for (name, contents) in &kept {
            assert_eq!(
                shelf.get(&mut card, name).unwrap().as_ref(),
                Some(contents),
                "a finished record is lost"
            );
        }
        card.power = Some(random.below(900) as u32);
        'power: loop {
            // Some are written once and stay, between others that come and
            // go, so that room has to be made by moving them.
            let cold = kept.len() < 60 && random.below(3) == 0;
            let (name, len) = if cold {
                (100 + random.below(1 << 40), 3000)
            } else {
                let sizes = [40, 3000, 20_000, 100_000];
                (random.below(12), sizes[random.below(4) as usize])
            };
            let name = name.to_be_bytes().to_vec();
            let contents = vec![random.next() as u8; len];
            let old = kept.remove(&name);
            while kept.values().map(|c| footprint(c.len())).sum::<usize>()
                + old.as_ref().map_or(0, |c| footprint(c.len()))
                + footprint(len)
                > shelf.room()
            {
                // The churning ones first; their names sort first.
                let gone = kept.keys().next().unwrap().clone();
                if shelf.remove(&mut card, &gone).is_err() {
                    // Still there, then, and so is the one to be replaced.
                    card.power = None;
                    kept.extend(old.map(|old| (name, old)));
                    break 'power;
                }
                kept.remove(&gone);
            }
            match shelf.put(&mut card, &name, b"", &contents) {
                Ok(()) => {
                    kept.insert(name, contents);
                }
                Err(Error::Disk(Dead)) => {
                    card.power = None;
                    let (mut shelf, _) = open(&mut card, &mut random);
                    let now = shelf.get(&mut card, &name).unwrap();
                    assert!(
                        now.is_none() && old.is_none() || now == old || now == Some(contents),
                        "neither the old record nor the new"
                    );
                    if let Some(now) = now {
                        kept.insert(name, now);
                    }
                    break;
                }
                Err(other) => panic!("{other:?}"),
            }
        }
    }
    assert!(cuts_while_opening > 0);
    println!("{} sectors written", card.writes);
}

#[test]
fn another_devices_card_shows_nothing_and_is_used_again() {
    let (mut card, mut random) = (Card::new(), Random(3));
    let (mut shelf, _) = open(&mut card, &mut random);
    for i in 0..100u8 {
        shelf
            .put(&mut card, &[i], b"secret name", &[i; 4000])
            .unwrap();
    }
    assert!(!card.bytes.windows(11).any(|w| w == b"secret name"));
    assert!(!card.bytes.windows(32).any(|w| w == [7; 32]));

    let salt = random.salt();
    let (mut theirs, found) = Shelf::open(&mut card, SECTORS, secret(2), salt, 1000).unwrap();
    assert!(found.is_empty());
    for i in 0..200u8 {
        theirs.put(&mut card, &[i], b"", &[i; 4000]).unwrap();
    }
    for i in 0..200u8 {
        assert_eq!(theirs.get(&mut card, &[i]).unwrap().unwrap(), [i; 4000]);
    }
}

/// Whatever is done to the bytes on the card, it opens or refuses, and
/// gives back only what was put there under that name.
#[test]
fn a_card_that_was_tampered_with_gives_nothing_false() {
    let (mut card, mut random) = (Card::new(), Random(5));
    let (mut shelf, _) = open(&mut card, &mut random);
    for i in 0..60u8 {
        shelf
            .put(&mut card, &[i], &[i], &vec![i; 700 * usize::from(i)])
            .unwrap();
    }
    let whole = card.bytes.clone();
    let mut lost = 0;
    for _ in 0..300 {
        card.bytes.clone_from(&whole);
        for _ in 0..=random.below(4) {
            // Heads and headings more than the rest.
            let sector = random.below(whole.len() as u64 / SECTOR as u64) as usize * SECTOR;
            let within = [60, 512][random.below(2) as usize];
            let at = sector + random.below(within) as usize;
            card.bytes[at] = random.next() as u8;
        }
        let (mut shelf, found) = open(&mut card, &mut random);
        for f in found {
            assert_eq!(f.name, f.note);
            match shelf.get(&mut card, &f.name).unwrap() {
                Some(contents) => {
                    assert_eq!(contents, vec![f.name[0]; 700 * usize::from(f.name[0])]);
                }
                None => lost += 1,
            }
        }
    }
    println!("{lost} records found damaged when read");
}

/// A card put back to how it was shows older records, but what is written
/// after is never sealed with the same key and nonce as what was written
/// in the meantime.
#[test]
fn a_card_put_back_does_not_repeat_a_key_and_nonce() {
    let (mut card, mut random) = (Card::new(), Random(9));
    let (mut shelf, _) = open(&mut card, &mut random);
    shelf.put(&mut card, b"a", b"", b"before").unwrap();
    let before = card.bytes.clone();
    let mut seen = Vec::new();
    for _ in 0..2 {
        card.bytes.clone_from(&before);
        let (mut shelf, _) = open(&mut card, &mut random);
        shelf.put(&mut card, b"a", b"", &[0; 32]).unwrap();
        seen.push(card.bytes[2 * SECTOR..3 * SECTOR].to_vec());
    }
    // Same number, same contents, different salt: different bytes.
    assert_eq!(seen[0][20..28], seen[1][20..28]);
    assert_ne!(seen[0][28..44], seen[1][28..44]);
    assert_ne!(seen[0][44..60], seen[1][44..60]);
}

#[test]
fn no_more_than_the_most_are_kept() {
    let (mut card, mut random) = (Card::new(), Random(13));
    let (mut shelf, _) = open(&mut card, &mut random);
    for i in 0..50u8 {
        shelf.put(&mut card, &[i], b"", b"x").unwrap();
    }
    let salt = random.salt();
    let (shelf, found) = Shelf::open(&mut card, SECTORS, secret(1), salt, 20).unwrap();
    assert_eq!((shelf.len(), found.len()), (20, 20));
    assert!(found.iter().all(|f| f.name[0] >= 30), "the newest");
    assert_eq!(
        Shelf::open(&mut card, 100, secret(1), salt, 20).err(),
        Some(Error::Full),
        "too small a card is refused"
    );
}
