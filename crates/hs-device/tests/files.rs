//! Machines of a cell fetching files from one another, over a network with
//! delays, losses, and devices with room for few packets, as chips are.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::rc::Rc;

use hs_crypto::identity::Fingerprint;
use hs_device::app::{ADDRESS_IPV4, OP_FLEET, OP_ROSTER, STATUS_OK};
use hs_device::{
    Device, Fetch, FetchProblem, FileId, FileKey, FileNaming, FileRef, Instant, Machine, Member,
    Network, State,
};
use hs_provision::{Hostname, Ssid, WifiSecret};

const UNIX: u64 = 1_765_000_000;

thread_local! {
    static DRAWN: Cell<u64> = const { Cell::new(1) };
}

fn random() -> u32 {
    DRAWN.with(|drawn| {
        let n = drawn
            .get()
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        drawn.set(n);
        (n >> 33) as u32
    })
}

fn entropy(dest: &mut [u8]) {
    for byte in dest {
        *byte = random() as u8;
    }
}

/// A machine with some files, as a printer has them on its card.
#[derive(Default)]
struct Shelf {
    files: Vec<(FileRef, Vec<u8>)>,
    fetch: Option<Fetch>,
    coming: Vec<u8>,
    over: Option<Result<(), FetchProblem>>,
    /// Bytes given so far.
    given: usize,
    /// Gives something else than it should.
    lies: bool,
    /// Takes no more than this.
    room: Option<usize>,
}

#[derive(Clone, Default)]
struct Printer(Rc<RefCell<Shelf>>);

impl Machine for Printer {
    fn request(&mut self, _: bool, _: &[u8]) -> Vec<u8> {
        vec![STATUS_OK]
    }
    fn fetch(&mut self) -> Option<Fetch> {
        self.0.borrow().fetch.clone()
    }
    fn fetched(&mut self, id: &FileId, at: u32, bytes: &[u8]) -> bool {
        let mut shelf = self.0.borrow_mut();
        assert_eq!(*id, shelf.fetch.as_ref().unwrap().file.id);
        if at == 0 {
            shelf.coming.clear();
        }
        assert_eq!(at as usize, shelf.coming.len(), "in order");
        shelf.coming.extend_from_slice(bytes);
        shelf.room.is_none_or(|room| shelf.coming.len() <= room)
    }
    fn fetch_over(&mut self, id: &FileId, how: Result<(), FetchProblem>) {
        let mut shelf = self.0.borrow_mut();
        let fetch = shelf.fetch.take().unwrap();
        assert_eq!(*id, fetch.file.id);
        if how.is_ok() {
            let bytes = std::mem::take(&mut shelf.coming);
            shelf.files.push((fetch.file, bytes));
        }
        shelf.over = Some(how);
    }
    fn give(&mut self, id: &FileId, at: u32, out: &mut [u8]) -> Option<(FileKey, usize)> {
        let mut shelf = self.0.borrow_mut();
        let (file, bytes) = shelf.files.iter().find(|(file, _)| file.id == *id)?;
        let rest = &bytes[at as usize..];
        let count = rest.len().min(out.len());
        out[..count].copy_from_slice(&rest[..count]);
        let key = file.key;
        if shelf.lies {
            out[count / 2] ^= 1;
        }
        shelf.given += count;
        Some((key, count))
    }
}

struct Packet {
    at: u64,
    from: SocketAddr,
    bytes: Vec<u8>,
}

struct Rig {
    now: u64,
    devices: Vec<Device<SocketAddr>>,
    printers: Vec<Printer>,
    on: Vec<bool>,
    /// What is on its way to each.
    air: Vec<VecDeque<Packet>>,
    loses_one_in: u32,
    /// Every packet that crossed the air.
    seen: Vec<u8>,
    listen: bool,
}

fn addr(i: usize) -> SocketAddr {
    SocketAddr::from(([192, 168, 1, 20 + i as u8], 443))
}

impl Rig {
    /// `cells`: how many devices are in each cell of one fleet.
    fn new(cells: &[usize]) -> Self {
        let count: usize = cells.iter().sum();
        let now = 5_000_000;
        let at = Instant::from_micros(now);
        let printers: Vec<Printer> = (0..count).map(|_| Printer::default()).collect();
        let mut devices: Vec<_> = (0..count)
            .map(|i| {
                let state = State {
                    network: Some(Network {
                        ssid: Ssid::new(b"Attic").unwrap(),
                        secret: WifiSecret::new(b"correct horse").unwrap(),
                        hostname: Hostname::new("printer").unwrap(),
                    }),
                    users: vec![Fingerprint([5; 32])],
                    ..State::default()
                };
                let mut device =
                    Device::new(&[i as u8 + 1; 32], Some(&state.to_bytes()), b"", entropy, 1);
                device.set_unix_time(at, UNIX);
                device.set_machine(Box::new(printers[i].clone()));
                let SocketAddr::V4(v4) = addr(i) else {
                    unreachable!()
                };
                device.network_joined(at, v4.ip().octets(), v4.port());
                device
            })
            .collect();
        let key = hs_card::FleetKey::from_seed(&[42; 32]);
        let codes: Vec<_> = devices
            .iter()
            .map(|device| {
                let code = device.pairing_code();
                (code.identity, code.transport.0)
            })
            .collect();
        let mut start = 0;
        for (cell, size) in cells.iter().enumerate() {
            let members: Vec<_> = codes[start..start + size]
                .iter()
                .map(|code| code.0)
                .collect();
            let roster = key.sign_roster(&hs_card::Roster {
                cell: cell as u16 + 1,
                serial: 1,
                members,
            });
            for i in start..start + size {
                let card = key.sign_card(&hs_card::Card {
                    identity: codes[i].0,
                    transport: codes[i].1,
                    signer: [0; 32],
                    cell: cell as u16 + 1,
                    issued: UNIX * 1000,
                });
                let mut request = vec![OP_FLEET];
                request.extend_from_slice(key.public().as_bytes());
                request.extend_from_slice(&card);
                let other = if i == 0 { 1 } else { 0 };
                request.extend_from_slice(&codes[other].0.0);
                request.extend_from_slice(&codes[other].1);
                request.push(ADDRESS_IPV4);
                request.extend_from_slice(&443u16.to_be_bytes());
                request.extend_from_slice(&[4, 192, 168, 1, 20 + other as u8]);
                assert_eq!(devices[i].request(&request), [STATUS_OK]);
                let mut request = vec![OP_ROSTER];
                request.extend_from_slice(&roster);
                assert_eq!(devices[i].request(&request), [STATUS_OK]);
            }
            start += size;
        }
        let mut rig = Self {
            now,
            on: vec![true; count],
            air: (0..count).map(|_| VecDeque::new()).collect(),
            devices,
            printers,
            loses_one_in: 0,
            seen: Vec::new(),
            listen: false,
        };
        rig.run(40_000, |_| false);
        rig
    }

    /// Runs for so many milliseconds, or until `done`; returns how many passed.
    fn run(&mut self, millis: u64, done: impl Fn(&Self) -> bool) -> u64 {
        for ms in 0..millis {
            if done(self) {
                return ms;
            }
            self.step();
            self.now += 1000;
        }
        millis
    }

    /// A millisecond: each device takes the packets that wait for it, as many
    /// as it has room for, sees to its timers and sends.
    fn step(&mut self) {
        let now = Instant::from_micros(self.now);
        for i in 0..self.devices.len() {
            let mut room = 5;
            while self.air[i].front().is_some_and(|p| p.at <= self.now) {
                let mut packet = self.air[i].pop_front().unwrap();
                if room > 0 && self.on[i] {
                    room -= 1;
                    self.devices[i].handle_udp(now, packet.from, &mut packet.bytes);
                }
            }
            if self.devices[i].poll_timeout().is_some_and(|due| due <= now) {
                self.devices[i].handle_timeout(now);
            }
            while self.devices[i].poll_action().is_some() {}
            let mut buf = [0; 1500];
            while let Some((n, to)) = self.devices[i].poll_udp(now, &mut buf) {
                if self.listen {
                    self.seen.extend_from_slice(&buf[..n]);
                }
                let lost = self.loses_one_in > 0 && random().is_multiple_of(self.loses_one_in);
                if let Some(target) = (0..self.devices.len()).find(|t| addr(*t) == to)
                    && self.on[i]
                    && !lost
                {
                    // Two to four milliseconds, in order.
                    let at = self.now + 2000 + u64::from(random() % 2000);
                    let at = self.air[target].back().map_or(at, |p| p.at.max(at));
                    self.air[target].push_back(Packet {
                        at,
                        from: addr(i),
                        bytes: buf[..n].to_vec(),
                    });
                }
            }
        }
    }

    fn member(&self, i: usize) -> Member {
        self.devices[i].pairing_code().identity.0[..8]
            .try_into()
            .unwrap()
    }

    /// Puts a file on a printer.
    fn put(&mut self, i: usize, bytes: &[u8]) -> FileRef {
        let mut key = [0; 32];
        entropy(&mut key);
        let mut naming = FileNaming::new(key);
        for piece in bytes.chunks(777) {
            naming.feed(piece);
        }
        let file = naming.finish();
        let mut shelf = self.printers[i].0.borrow_mut();
        shelf.files.push((file.clone(), bytes.to_vec()));
        file
    }

    /// Has a printer fetch one, and says how it ended and after how many
    /// milliseconds.
    fn fetch(
        &mut self,
        i: usize,
        file: &FileRef,
        from: &[usize],
        within: u64,
    ) -> (Option<Result<(), FetchProblem>>, u64) {
        let from = from.iter().map(|i| self.member(*i)).collect();
        let mut shelf = self.printers[i].0.borrow_mut();
        shelf.over = None;
        shelf.fetch = Some(Fetch {
            file: file.clone(),
            from,
        });
        drop(shelf);
        let took = self.run(within, |rig| rig.printers[i].0.borrow().over.is_some());
        (self.printers[i].0.borrow().over, took)
    }

    fn has(&self, i: usize, file: &FileRef, bytes: &[u8]) -> bool {
        let shelf = self.printers[i].0.borrow();
        shelf.files.iter().any(|(f, b)| f == file && b == bytes)
    }

    fn given(&self, i: usize) -> usize {
        self.printers[i].0.borrow().given
    }
}

fn gcode(len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < len {
        let line = format!(
            "G1 X{} Y{} E0.0{}\n",
            random() % 200,
            random() % 200,
            random() % 99
        );
        out.extend_from_slice(line.as_bytes());
    }
    out.truncate(len);
    out
}

#[test]
fn a_file_goes_from_printer_to_printer() {
    let mut rig = Rig::new(&[3]);
    let bytes = gcode(1_000_000);
    let file = rig.put(0, &bytes);
    assert_eq!(FileRef::from_bytes(&file.to_bytes()), Some(file.clone()));

    rig.listen = true;
    let (over, took) = rig.fetch(1, &file, &[], 60_000);
    assert_eq!(over, Some(Ok(())));
    assert!(rig.has(1, &file, &bytes));
    println!("1 MB in {took} ms");
    assert!(took < 5_000, "{took}");
    assert!(rig.given(0) < 1_100_000, "hardly anything twice");
    let seen = std::mem::take(&mut rig.seen);
    assert!(!seen.windows(4).any(|w| w == b"G1 X"));
    rig.listen = false;

    // The first one is off: the third gets it from the second.
    rig.on[0] = false;
    let (over, _) = rig.fetch(2, &file, &[0], 60_000);
    assert_eq!(over, Some(Ok(())));
    assert!(rig.has(2, &file, &bytes));

    // What nobody has is said to be nowhere, and soon.
    let mut other = file.clone();
    other.id[0] ^= 1;
    let (over, took) = rig.fetch(2, &other, &[], 60_000);
    assert_eq!(over, Some(Err(FetchProblem::NotFound)));
    assert!(took < 30_000, "{took}");
}

#[test]
fn files_of_any_length_arrive_whatever_gets_lost() {
    let mut rig = Rig::new(&[2]);
    for (len, one_in) in [
        (0, 0),
        (1, 0),
        (1023, 5),
        (1024, 5),
        (1025, 5),
        (40_000, 3),
        (300_000, 20),
    ] {
        rig.loses_one_in = one_in;
        let bytes = gcode(len);
        let file = rig.put(0, &bytes);
        let (over, took) = rig.fetch(1, &file, &[], 300_000);
        println!("{len} bytes, one in {one_in} lost: {took} ms");
        assert_eq!(over, Some(Ok(())), "{len}");
        assert!(rig.has(1, &file, &bytes));
    }
}

#[test]
fn a_source_that_goes_silent_or_lies_is_left_for_another() {
    let mut rig = Rig::new(&[4]);
    let bytes = gcode(400_000);
    let file = rig.put(0, &bytes);
    for other in [1, 2] {
        let shelf = &rig.printers[other].0;
        shelf.borrow_mut().files.push((file.clone(), bytes.clone()));
    }
    // It goes off in the middle: the rest comes from another, not all of it.
    let from = vec![rig.member(0)];
    rig.printers[3].0.borrow_mut().fetch = Some(Fetch {
        file: file.clone(),
        from,
    });
    rig.run(60_000, |rig| {
        rig.printers[3].0.borrow().coming.len() > 200_000
    });
    rig.on[0] = false;
    rig.run(60_000, |rig| rig.printers[3].0.borrow().over.is_some());
    assert!(rig.has(3, &file, &bytes));
    let rest = rig.given(1) + rig.given(2);
    assert!((190_000..230_000).contains(&rest), "{rest}");

    // One that has the key can make something up that looks right packet by
    // packet. The whole does not, and it is fetched again, from another.
    rig.printers[3].0.borrow_mut().files.clear();
    rig.printers[1].0.borrow_mut().lies = true;
    let (over, _) = rig.fetch(3, &file, &[1], 60_000);
    assert_eq!(over, Some(Ok(())));
    assert!(rig.has(3, &file, &bytes));

    // With nobody honest left there is no file, rather than a wrong one.
    rig.printers[3].0.borrow_mut().files.clear();
    rig.on[2] = false;
    let (over, _) = rig.fetch(3, &file, &[], 120_000);
    assert_eq!(over, Some(Err(FetchProblem::NotFound)));

    // And a machine with no more room can stop it.
    rig.printers[1].0.borrow_mut().lies = false;
    rig.printers[3].0.borrow_mut().room = Some(10_000);
    let (over, _) = rig.fetch(3, &file, &[1], 60_000);
    assert_eq!(over, Some(Err(FetchProblem::Stopped)));
}

#[test]
fn without_the_right_key_there_is_nothing_to_read() {
    let mut rig = Rig::new(&[2]);
    let bytes = gcode(50_000);
    let file = rig.put(0, &bytes);
    let mut wrong = file.clone();
    wrong.key[5] ^= 1;
    let (over, _) = rig.fetch(1, &wrong, &[], 60_000);
    assert_eq!(over, Some(Err(FetchProblem::NotFound)));
    assert!(rig.printers[1].0.borrow().coming.is_empty());
}
