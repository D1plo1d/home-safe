//! A pretend stick that does what the specifications say, and what real ones do besides.

use std::cell::RefCell;
use std::io::{Cursor, Read, Write};
use std::rc::Rc;

use embassy_futures::block_on;
use hs_crypto::kdf::SymmetricKey;
use hs_shelf::card::{Problem, Volume};
use hs_shelf::files::{Files, MACHINE};
use hs_stick::{BLOCK, Disk, Fault, Link, Stick, Way};

/// What is in it, and how it behaves.
struct Inside {
    blocks: Vec<u8>,
    /// What it says is written and is not yet, by block.
    held: Vec<(usize, Vec<u8>)>,
    holds: bool,
    /// So many commands it is not ready, or says that something has changed.
    wakes: u32,
    /// Knows how to write down what it holds.
    settles: bool,
    protected: bool,
    /// It cannot read this one.
    worn: Option<usize>,
    gone: bool,
    /// One transfer of so many goes wrong, and which comes next.
    trouble: Option<u32>,
    seed: u32,
    state: State,
    stalls: [bool; 2],
    sense: u8,
    /// How many commands it has done.
    done: u32,
}

enum State {
    Waits,
    Sends(Vec<u8>, usize, [u8; 13]),
    Takes(usize, usize, Vec<u8>, [u8; 13]),
    Ends([u8; 13]),
    /// It has lost its place until it is told to forget.
    Lost,
}

#[derive(Clone)]
struct Pretend(Rc<RefCell<Inside>>);

fn ends(tag: &[u8], left: usize, how: u8) -> [u8; 13] {
    let mut out = *b"USBS\0\0\0\0\0\0\0\0\0";
    out[4..8].copy_from_slice(tag);
    out[8..12].copy_from_slice(&(left as u32).to_le_bytes());
    out[12] = how;
    out
}

impl Inside {
    fn new(blocks: Vec<u8>) -> Self {
        Self {
            blocks,
            held: Vec::new(),
            holds: false,
            wakes: 0,
            settles: true,
            protected: false,
            worn: None,
            gone: false,
            trouble: None,
            seed: 1,
            state: State::Waits,
            stalls: [false; 2],
            sense: 0,
            done: 0,
        }
    }

    fn goes_wrong(&mut self) -> bool {
        self.seed = self
            .seed
            .wrapping_mul(1_664_525)
            .wrapping_add(1_013_904_223);
        self.trouble
            .is_some_and(|of| (self.seed >> 8).is_multiple_of(of))
    }

    fn settle(&mut self) {
        for (at, block) in self.held.drain(..) {
            self.blocks[at * BLOCK..][..BLOCK].copy_from_slice(&block);
        }
    }

    fn block(&self, at: usize) -> Vec<u8> {
        let held = self.held.iter().rev().find(|(it, _)| *it == at);
        let there = || self.blocks[at * BLOCK..][..BLOCK].to_vec();
        held.map_or_else(there, |(_, block)| block.clone())
    }

    fn command(&mut self, bytes: &[u8]) {
        assert_eq!((bytes.len(), &bytes[..4]), (31, &b"USBC"[..]));
        let tag = &bytes[4..8];
        let want = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let is_in = bytes[12] == 0x80;
        let command = &bytes[15..15 + usize::from(bytes[14])];
        self.done += 1;
        let refuse = |this: &mut Self, sense| {
            this.sense = sense;
            // It stalls where data was to come, and then says that it went wrong.
            if want > 0 {
                this.stalls[usize::from(!is_in)] = true;
            }
            this.state = State::Ends(ends(tag, want, 1));
        };
        if self.wakes > 0 && command[0] != 0x03 && command[0] != 0x12 {
            self.wakes -= 1;
            return refuse(self, if self.wakes.is_multiple_of(2) { 6 } else { 2 });
        }
        let from = || u32::from_be_bytes(command[2..6].try_into().unwrap()) as usize;
        let count = || usize::from(u16::from_be_bytes(command[7..9].try_into().unwrap()));
        let answer = match command[0] {
            0x00 => Vec::new(),
            0x03 => {
                let mut out = vec![0; 18];
                (out[0], out[2]) = (0x70, core::mem::take(&mut self.sense));
                out
            }
            0x12 => vec![0; 36],
            0x25 => {
                let last = (self.blocks.len() / BLOCK - 1) as u32;
                [last.to_be_bytes(), 512u32.to_be_bytes()].concat()
            }
            0x28 => {
                let all = from()..from() + count();
                if self.worn.is_some_and(|worn| all.contains(&worn)) {
                    return refuse(self, 3);
                }
                all.flat_map(|at| self.block(at)).collect()
            }
            0x2a if self.protected => return refuse(self, 7),
            0x2a => {
                assert!(!is_in && want == count() * BLOCK);
                assert!((from() + count()) * BLOCK <= self.blocks.len());
                self.state = State::Takes(from(), want, Vec::new(), ends(tag, 0, 0));
                return;
            }
            0x35 if self.settles => {
                self.settle();
                Vec::new()
            }
            _ => return refuse(self, 5),
        };
        assert_eq!(answer.len(), want);
        self.state = match want {
            0 => State::Ends(ends(tag, 0, 0)),
            _ => State::Sends(answer, 0, ends(tag, 0, 0)),
        };
    }
}

impl Link for Pretend {
    async fn send(&mut self, bytes: &[u8]) -> Result<(), Fault> {
        let mut it = self.0.borrow_mut();
        if it.gone {
            return Err(Fault::Gone);
        }
        if it.stalls[1] {
            return Err(Fault::Stalls);
        }
        if it.goes_wrong() {
            // Only some of it got there.
            it.state = State::Lost;
            return Err(Fault::Usb);
        }
        match core::mem::replace(&mut it.state, State::Lost) {
            State::Waits => it.command(bytes),
            State::Takes(at, want, mut all, ends) => {
                all.extend(bytes);
                assert!(all.len() <= want);
                if all.len() < want {
                    it.state = State::Takes(at, want, all, ends);
                    return Ok(());
                }
                for (i, block) in all.chunks(BLOCK).enumerate() {
                    it.held.push((at + i, block.to_vec()));
                }
                if !it.holds {
                    it.settle();
                }
                it.state = State::Ends(ends);
            }
            _ => it.stalls = [true; 2],
        }
        Ok(())
    }

    async fn fetch(&mut self, out: &mut [u8]) -> Result<usize, Fault> {
        let mut it = self.0.borrow_mut();
        if it.gone {
            return Err(Fault::Gone);
        }
        if it.stalls[0] {
            return Err(Fault::Stalls);
        }
        if it.goes_wrong() {
            it.state = State::Lost;
            return Err(Fault::Usb);
        }
        match core::mem::replace(&mut it.state, State::Lost) {
            State::Sends(all, at, ends) => {
                // In packets, of which a transfer may get only some.
                let count = out.len().min(all.len() - at).min(4096);
                out[..count].copy_from_slice(&all[at..][..count]);
                it.state = match at + count == all.len() {
                    true => State::Ends(ends),
                    false => State::Sends(all, at + count, ends),
                };
                Ok(count)
            }
            State::Ends(ends) => {
                out[..13].copy_from_slice(&ends);
                it.state = State::Waits;
                Ok(13)
            }
            _ => {
                it.stalls = [true; 2];
                Err(Fault::Stalls)
            }
        }
    }

    async fn go_on(&mut self, way: Way) -> Result<(), Fault> {
        let mut it = self.0.borrow_mut();
        if it.gone {
            return Err(Fault::Gone);
        }
        // One that has lost its place goes on stalling.
        it.stalls[usize::from(way == Way::Out)] = matches!(it.state, State::Lost);
        Ok(())
    }

    async fn forget(&mut self) -> Result<(), Fault> {
        self.0.borrow_mut().state = State::Waits;
        Ok(())
    }

    async fn pause(&mut self, _: u32) {}
}

/// A file system of 40 MB, behind a partition table or by itself.
fn formatted(table: bool) -> Vec<u8> {
    let mut all = Cursor::new(vec![0; 40 << 20]);
    let how = fatfs::FormatVolumeOptions::new().fat_type(fatfs::FatType::Fat32);
    fatfs::format_volume(&mut all, how).unwrap();
    let inside = all.into_inner();
    if !table {
        return inside;
    }
    let mut out = vec![0; 2048 * BLOCK];
    out[446 + 4] = 0x0c;
    out[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
    out[446 + 12..446 + 16].copy_from_slice(&((inside.len() / BLOCK) as u32).to_le_bytes());
    out[510..512].copy_from_slice(&[0x55, 0xaa]);
    out.extend(inside);
    out
}

fn disk(stick: &Pretend) -> Result<Disk<Pretend>, Fault> {
    block_on(async { Disk::new(Stick::start(stick.clone()).await?).await })
}

fn entropy(out: &mut [u8]) {
    thread_local!(static AT: RefCell<u32> = const { RefCell::new(7) });
    AT.with_borrow_mut(|at| {
        for byte in out {
            *at = at.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (*at >> 24) as u8;
        }
    });
}

fn open(stick: &Pretend) -> Files<Disk<Pretend>> {
    let volume = Volume::open(disk(stick).unwrap()).unwrap();
    Files::open(volume, MACHINE, SymmetricKey::from_bytes([9; 32]), entropy).unwrap()
}

fn content(len: usize, seed: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + i / 251 + seed) as u8).collect()
}

/// Writes a file, and says whether that went well.
fn put(files: &mut Files<Disk<Pretend>>, id: u32, all: &[u8]) -> Result<(), Problem> {
    assert!(files.create(id, all.len() as u32)?);
    for (i, piece) in all.chunks(3000).enumerate() {
        assert!(files.write(id, 3000 * i as u32, piece)?);
    }
    Ok(())
}

fn get(files: &mut Files<Disk<Pretend>>, id: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    let mut at = 0;
    while at < len {
        let end = len.min(at + 2000);
        let got = files.read(id, at as u32, &mut out[at..end]).unwrap();
        assert!(got > 0);
        at += got;
    }
    out
}

#[test]
fn files_are_kept_on_a_stick_as_on_a_card() {
    for table in [true, false] {
        let stick = Pretend(Rc::new(RefCell::new(Inside::new(formatted(table)))));
        stick.0.borrow_mut().wakes = 7;
        let all = content(300_000, 1);
        put(&mut open(&stick), 5, &all).unwrap();
        // After a restart it is there, and for another implementation of FAT it is a file system.
        let mut files = open(&stick);
        assert_eq!(files.list().collect::<Vec<_>>(), [(5, 300_000)]);
        assert_eq!(get(&mut files, 5, all.len()), all);
        let from = if table { 2048 * BLOCK } else { 0 };
        let inside = Cursor::new(stick.0.borrow().blocks[from..].to_vec());
        let there = fatfs::FileSystem::new(inside, fatfs::FsOptions::new()).unwrap();
        assert!(there.root_dir().iter().any(|it| it.unwrap().is_dir()));
        drop(there);
    }
}

#[test]
fn somebody_elses_file_can_be_read() {
    let mut image = Cursor::new(formatted(false));
    {
        let there = fatfs::FileSystem::new(&mut image, fatfs::FsOptions::new()).unwrap();
        let dir = there.root_dir().create_dir("PRINTSPL").unwrap();
        let mut file = dir.create_file("APP.GZ").unwrap();
        file.write_all(&content(5000, 2)).unwrap();
        let mut back = Vec::new();
        file.flush().unwrap();
        drop(file);
        dir.open_file("APP.GZ")
            .unwrap()
            .read_to_end(&mut back)
            .unwrap();
        assert_eq!(back.len(), 5000);
    }
    let stick = Pretend(Rc::new(RefCell::new(Inside::new(image.into_inner()))));
    let mut files = open(&stick);
    let mut out = [0; 2000];
    assert_eq!(
        files.read_beside("PRINTSPL", "APP.GZ", 4000, &mut out),
        Ok(1000)
    );
    assert_eq!(out[..1000], content(5000, 2)[4000..]);
}

/// Transfers go wrong all the time, and nothing is lost for it.
#[test]
fn what_goes_wrong_is_done_again() {
    let mut began_again = 0;
    for seed in 0..40 {
        let stick = Pretend(Rc::new(RefCell::new(Inside::new(formatted(seed % 2 == 0)))));
        (stick.0.borrow_mut().trouble, stick.0.borrow_mut().seed) = (Some(60), seed);
        stick.0.borrow_mut().settles = seed % 3 != 0;
        let all = content(40_000, seed as usize);
        // Four times in a row may still happen: then it is as if it were gone, and never wrong.
        let Ok(disk) = disk(&stick) else { continue };
        let Ok(volume) = Volume::open(disk) else {
            continue;
        };
        let Ok(mut files) =
            Files::open(volume, MACHINE, SymmetricKey::from_bytes([9; 32]), entropy)
        else {
            continue;
        };
        if put(&mut files, 1, &all).is_err() {
            continue;
        }
        stick.0.borrow_mut().trouble = None;
        assert_eq!(get(&mut open(&stick), 1, all.len()), all);
        began_again += 1;
    }
    assert!(began_again > 30, "{began_again} of 40");
}

/// A stick that says too soon that something is written loses nothing that it was asked to settle.
#[test]
fn what_it_holds_is_written_down() {
    let stick = Pretend(Rc::new(RefCell::new(Inside::new(formatted(true)))));
    stick.0.borrow_mut().holds = true;
    let all = content(100_000, 3);
    put(&mut open(&stick), 2, &all).unwrap();
    // The power goes.
    stick.0.borrow_mut().held.clear();
    assert_eq!(get(&mut open(&stick), 2, all.len()), all);
}

#[test]
fn what_cannot_be_used_is_said() {
    let new = |change: &dyn Fn(&mut Inside)| {
        let mut inside = Inside::new(formatted(true));
        change(&mut inside);
        Pretend(Rc::new(RefCell::new(inside)))
    };
    assert_eq!(disk(&new(&|it| it.gone = true)).err(), Some(Fault::Gone));
    // It never gets ready.
    assert_eq!(disk(&new(&|it| it.wakes = 10_000)).err(), Some(Fault::Usb));

    let stick = new(&|it| it.protected = true);
    let mut one = block_on(Stick::start(stick.clone())).unwrap();
    assert_eq!(block_on(one.write(9, &[0; BLOCK])), Err(Fault::Protected));
    assert_eq!(block_on(one.read(9, &mut [0; BLOCK])), Ok(()));
    // Nor what is not there at all.
    let blocks = one.blocks();
    assert!(block_on(one.read(blocks, &mut [0; BLOCK])).is_err());
    assert!(block_on(one.read(0, &mut [0; 100])).is_err());

    let stick = new(&|it| it.worn = Some(50));
    let mut one = block_on(Stick::start(stick)).unwrap();
    assert_eq!(
        block_on(one.read(49, &mut [0; 2 * BLOCK])),
        Err(Fault::Worn)
    );
    assert_eq!(block_on(one.read(51, &mut [0; 2 * BLOCK])), Ok(()));
}

/// Once it was pulled out nothing is read or written any more, even if one is in again.
#[test]
fn one_that_was_pulled_out_stays_lost() {
    let stick = Pretend(Rc::new(RefCell::new(Inside::new(formatted(true)))));
    let mut files = open(&stick);
    put(&mut files, 1, &content(9000, 4)).unwrap();
    stick.0.borrow_mut().gone = true;
    assert!(files.read(1, 0, &mut [0; 100]).is_err());
    stick.0.borrow_mut().gone = false;
    let done = stick.0.borrow().done;
    assert!(files.is_lost());
    assert!(files.read(1, 0, &mut [0; 100]).is_err());
    assert_eq!(stick.0.borrow().done, done);
    assert_eq!(get(&mut open(&stick), 1, 9000), content(9000, 4));
}
