//! A camera that records for hours, on a pretend card.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use hs_camera::messages::{self as m, AnswerAnswer, RequestAsk};
use hs_camera::{Camera, Eye, Sees, Stands};
use hs_device::{FileProblem, Files, Machine};
use hs_film::{Kind, Reel, record};
use hs_proto::Message;

struct Dice(u64);
impl Dice {
    fn roll(&mut self, below: u32) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 20) % u64::from(below)) as u32
    }
}

#[derive(Default)]
struct Sheet {
    len: u32,
    bytes: Vec<u8>,
    saved: usize,
    whole: bool,
    cut: bool,
}

/// A card with room for so many bytes. Copies of it are the same card.
#[derive(Clone, Default)]
struct Card(Rc<RefCell<Inside>>);

/// The files, how many bytes there is room for, and whether it was taken out.
type Inside = (BTreeMap<u32, Sheet>, usize, bool);

impl Card {
    fn new(room: usize) -> Self {
        Self(Rc::new(RefCell::new((BTreeMap::new(), room, false))))
    }
    /// The power goes.
    fn cut(&self) {
        for sheet in self.0.borrow_mut().0.values_mut() {
            let whole = sheet.bytes.len() == sheet.len as usize;
            if !sheet.whole {
                sheet.bytes.truncate(sheet.saved);
            }
            sheet.whole = whole;
            sheet.cut = !whole;
        }
    }
}

impl Files for Card {
    fn list(&self) -> Vec<(u32, u32)> {
        let card = self.0.borrow();
        let whole = card.0.iter().filter(|(_, sheet)| sheet.whole);
        whole.map(|(id, s)| (*id, s.bytes.len() as u32)).collect()
    }
    fn is_lost(&self) -> bool {
        self.0.borrow().2
    }
    fn create(&mut self, id: u32, len: u32) -> Result<bool, FileProblem> {
        let sheet = Sheet {
            len,
            ..Default::default()
        };
        self.0.borrow_mut().0.insert(id, sheet);
        Ok(true)
    }
    fn write(&mut self, id: u32, at: u32, bytes: &[u8]) -> Result<bool, FileProblem> {
        let mut card = self.0.borrow_mut();
        let there: usize = card.0.values().map(|sheet| sheet.bytes.len()).sum();
        if there + bytes.len() > card.1 {
            card.0.remove(&id);
            return Err(FileProblem::Full);
        }
        let sheet = card.0.get_mut(&id).unwrap();
        assert!(!sheet.whole && sheet.bytes.len() == at as usize);
        assert!(at as usize + bytes.len() <= sheet.len as usize, "it fits");
        sheet.bytes.extend_from_slice(bytes);
        Ok(true)
    }
    fn read(&mut self, id: u32, at: u32, out: &mut [u8]) -> Result<usize, FileProblem> {
        match self.0.borrow().0.get(&id).is_some_and(|sheet| sheet.whole) {
            true => self.clone().peek(id, at, out),
            false => Ok(0),
        }
    }
    fn peek(&mut self, id: u32, at: u32, out: &mut [u8]) -> Result<usize, FileProblem> {
        let card = self.0.borrow();
        let rest = card
            .0
            .get(&id)
            .and_then(|s| s.bytes.get(at as usize..))
            .unwrap_or(&[]);
        let count = rest.len().min(out.len());
        out[..count].copy_from_slice(&rest[..count]);
        Ok(count)
    }
    fn save(&mut self, id: u32) -> Result<(), FileProblem> {
        let mut card = self.0.borrow_mut();
        let sheet = card.0.get_mut(&id).unwrap();
        sheet.saved = sheet.bytes.len() / 4080 * 4080;
        Ok(())
    }
    fn finish(&mut self, id: u32) -> Result<bool, FileProblem> {
        let mut card = self.0.borrow_mut();
        let sheet = card.0.get_mut(&id).unwrap();
        let len = sheet
            .bytes
            .len()
            .next_multiple_of(4080)
            .min(sheet.len as usize);
        sheet.bytes.resize(len, 0);
        (sheet.whole, sheet.saved) = (true, len);
        Ok(true)
    }
    fn cut(&self) -> Vec<(u32, u32)> {
        let card = self.0.borrow();
        let cut = card.0.iter().filter(|(_, sheet)| sheet.cut);
        cut.map(|(id, s)| (*id, s.bytes.len() as u32)).collect()
    }
    fn rescue(&mut self, id: u32) -> bool {
        self.0.borrow_mut().0.get_mut(&id).is_some_and(|sheet| {
            sheet.whole |= sheet.cut;
            std::mem::take(&mut sheet.cut)
        })
    }
    fn remove(&mut self, id: u32) -> Result<(), FileProblem> {
        self.0.borrow_mut().0.remove(&id);
        Ok(())
    }
}

/// An eye that sees noise.
struct Noise {
    ms: u64,
    reel: Reel,
    dice: Dice,
    made: u32,
    jpegs: bool,
    /// How many bytes most frames have.
    size: u32,
    asked: bool,
    /// Whether it may show what it sees to others.
    sees: bool,
    /// How wide its pictures are, more or less.
    wide: u8,
}

/// What a frame is made of tells which it is.
fn number_of(frame: &[u8]) -> u32 {
    u32::from_be_bytes(frame[frame.len() - 4..].try_into().unwrap()) ^ 0x5a5a_5a5a
}

impl Noise {
    fn new(size: u32) -> Self {
        Self {
            ms: 1000,
            reel: Reel::new(8 << 20),
            dice: Dice(5),
            made: 0,
            jpegs: false,
            size,
            asked: false,
            sees: false,
            wide: 80,
        }
    }
    fn look(&mut self) {
        self.ms += 33 + u64::from(self.made.is_multiple_of(3));
        self.made += 1;
        let is_key = self.made % 30 == 1 || self.reel.wants_key();
        let kind = match (self.jpegs, is_key) {
            (true, _) => Kind::Jpeg,
            (_, true) => Kind::Key,
            _ => Kind::Follows,
        };
        let mut bytes = match kind {
            Kind::Jpeg => vec![0xff, 0xd8],
            Kind::Key => {
                let sets = [0, 0, 0, 1, 0x67, 66, 0, 31, self.wide, 0, 0, 0, 1, 0x68, 7];
                [&sets[..], &[0, 0, 0, 1, 0x65]].concat()
            }
            Kind::Follows => vec![0, 0, 0, 1, 0x41],
        };
        let len =
            self.size / 2 + self.dice.roll(self.size) + if is_key { self.size * 6 } else { 0 };
        // Some of it looks like the head of a frame.
        while bytes.len() < len as usize {
            match self.dice.roll(400) {
                0 => bytes.extend([1, 0, 0, 9, 9, 0, 0, 1, 1, 0, 0, 1, 0x67]),
                1 => bytes.extend(record::head(Kind::Key, 5000, self.ms as u32)),
                _ => bytes.extend((self.dice.roll(u32::MAX) | 0x0101_0101).to_le_bytes()),
            }
        }
        bytes.extend((self.made ^ 0x5a5a_5a5a).to_be_bytes());
        self.reel.push(kind, self.ms, bytes);
    }
}

impl Eye for Noise {
    fn now(&self) -> u64 {
        self.ms
    }
    fn stands(&self) -> Stands {
        Stands::Works(Sees {
            width: 1280,
            height: 720,
            a_second: 30,
            is_film: !self.jpegs,
        })
    }
    fn with_reel(&mut self, look: &mut dyn FnMut(&mut Reel)) {
        self.asked = true;
        look(&mut self.reel);
    }
    fn allow(&mut self, sees: bool) {
        self.sees = sees;
    }
}

fn ask(camera: &mut Camera<Noise>, owner: bool, ask: RequestAsk) -> AnswerAnswer {
    let mut request = Vec::new();
    m::Request { ask: Some(ask) }.encode(&mut request);
    let answer = camera.request(owner, &request);
    assert_eq!(answer[0], 0);
    m::Answer::decode(&answer[1..]).unwrap().answer.unwrap()
}

fn state(camera: &mut Camera<Noise>) -> m::State {
    match ask(camera, true, RequestAsk::State) {
        AnswerAnswer::State(state) => state,
        other => panic!("{other:?}"),
    }
}

fn run(camera: &mut Camera<Noise>, frames: u32) {
    for _ in 0..frames {
        camera.eye().look();
        for _ in 0..3 {
            camera.event();
        }
    }
}

/// Reads a film from a place to its end.
fn read(camera: &mut Camera<Noise>, film: u32, ms: Option<u32>, most: usize) -> (u32, Vec<u8>) {
    let mut read = m::Read { film, at: 0, ms };
    let (mut begins, mut all) = (None, Vec::new());
    loop {
        let AnswerAnswer::Piece(piece) = ask(camera, false, RequestAsk::Read(read)) else {
            panic!("no piece");
        };
        begins.get_or_insert(piece.at);
        all.extend_from_slice(&piece.bytes);
        if piece.over || all.len() > most {
            return (begins.unwrap(), all);
        }
        read = m::Read {
            film,
            at: piece.at + piece.bytes.len() as u32,
            ms: None,
        };
    }
}

fn frames(film: &[u8]) -> Vec<(Kind, u32, u32)> {
    record::frames(film)
        .map(|(kind, ms, bytes)| (kind, ms, number_of(bytes)))
        .collect()
}

fn started(card: &Card, kept: Option<&[u8]>, eye: Noise) -> Camera<Noise> {
    let mut camera = Camera::new(eye);
    camera.files(Some(Box::new(card.clone())));
    if let Some(kept) = kept {
        camera.restore(kept);
    }
    camera
}

const MIDNIGHT: u64 = 1_800_000_000_000;

#[test]
fn every_picture_is_recorded_and_found_again() {
    let card = Card::new(usize::MAX);
    let mut camera = started(&card, None, Noise::new(9_000));
    let now = camera.eye().now();
    camera.clock(MIDNIGHT);
    run(&mut camera, 1200);
    // Another size of pictures is another film, and so is one after a rest.
    camera.eye().wide = 120;
    run(&mut camera, 900);
    camera.eye().ms += 60_000;
    run(&mut camera, 300);

    let is = state(&mut camera);
    assert_eq!(
        (is.eye, is.card, is.films.len()),
        (m::Eye::WORKS, m::Card::GOOD, 3)
    );
    assert_eq!(is.now, MIDNIGHT + camera.eye().now() - now);
    assert_eq!(is.recording, is.films[2].number);
    let mut seen = Vec::new();
    for (i, film) in is.films.iter().enumerate() {
        assert_eq!(u64::from(film.number), film.began / 1000);
        let (_, bytes) = read(&mut camera, film.number, None, usize::MAX);
        let all = frames(&bytes);
        assert_eq!((all[0].0, all[0].1), (Kind::Key, 0));
        assert_eq!(all.last().unwrap().1, film.lasts);
        assert!(i < 2 || film.lasts.abs_diff(10_000) < 200, "{}", film.lasts);
        seen.extend(all.iter().map(|(_, _, number)| *number));
    }
    // The change came between two key frames, and the frames until the next are not lost
    // either: only they are in a film with others before them.
    assert_eq!(seen, (1..=2400).collect::<Vec<_>>());

    // After a restart nothing is known but the films.
    let look = |camera: &mut Camera<Noise>, dice: &mut Dice| {
        let films = state(camera).films;
        for film in films {
            let all = frames(&read(camera, film.number, None, usize::MAX).1);
            for _ in 0..40 {
                let ms = dice.roll(film.lasts + 3000);
                let (at, bytes) = read(camera, film.number, Some(ms), 200_000);
                assert!(at >= 8);
                let bytes = [&record::MAGIC[..], &bytes].concat();
                let first = frames(&bytes)[0];
                let mut keys = all.iter().filter(|(kind, _, _)| *kind == Kind::Key);
                assert_eq!(keys.rfind(|(_, at, _)| *at <= ms), Some(&first), "at {ms}");
            }
        }
    };
    let mut dice = Dice(77);
    look(&mut camera, &mut dice);
    let before = state(&mut camera).films;
    card.cut();
    let mut camera = started(&card, None, Noise::new(9_000));
    for _ in 0..5 {
        camera.event();
    }
    let after = state(&mut camera).films;
    assert_eq!(after.len(), 3);
    for (was, is) in before.iter().zip(&after) {
        assert_eq!(was.number, is.number);
        // The last was still being recorded.
        assert!(was.lasts - is.lasts < 2_200, "{} {}", was.lasts, is.lasts);
        assert!(was.lasts == is.lasts || is.number == after[2].number);
    }
    look(&mut camera, &mut dice);
}

#[test]
fn the_oldest_makes_way_on_a_full_card() {
    // Eighty megabytes, and nobody says so. Two hours of a film.
    let card = Card::new(80 << 20);
    let mut camera = started(&card, None, Noise::new(3_000));
    camera.clock(MIDNIGHT);
    let mut kept = None;
    let mut lost = 0;
    for _ in 0..200 {
        run(&mut camera, 500);
        kept = camera.keep().or(kept);
        let films = state(&mut camera).films;
        let long: u32 = films.iter().map(|film| film.lasts).sum();
        lost += u32::from(films.is_empty());
        if card.0.borrow().1 < 80 << 20 {
            assert!(long > 60_000);
        }
    }
    let films = state(&mut camera).films;
    let bytes: u32 = films.iter().map(|film| film.bytes).sum();
    assert!(
        films.len() > 2 && bytes > 30 << 20,
        "{} {bytes}",
        films.len()
    );
    let ends = films
        .windows(2)
        .map(|f| f[1].began - f[0].began - u64::from(f[0].lasts));
    assert!(
        ends.clone().all(|gap| gap < 200),
        "{:?}",
        ends.collect::<Vec<_>>()
    );
    assert_eq!(lost, 0);
    // It is known after a restart.
    let room = m::Kept::decode(&kept.unwrap()).unwrap().room;
    assert!((40..84).contains(&room), "{room}");
}

#[test]
fn the_date_can_come_late() {
    let card = Card::new(usize::MAX);
    let mut camera = started(&card, None, Noise::new(2_000));
    let began = camera.eye().now() + 34;
    run(&mut camera, 100);
    assert_eq!(
        (state(&mut camera).films[0].began, state(&mut camera).now),
        (0, 0)
    );
    let now = camera.eye().now();
    camera.clock(MIDNIGHT + now);
    let films = state(&mut camera).films;
    assert_eq!((films.len(), films[0].began), (1, MIDNIGHT + began));
    let kept = camera.keep().expect("the card does not know it");
    run(&mut camera, 100);
    // It goes on in one that is called by its time, and no picture is missing.
    let films = state(&mut camera).films;
    assert_eq!((films.len(), films[0].number), (2, 1));
    assert!(films[1].number > 1_700_000_000);
    let now = camera.eye().now();
    camera.clock(MIDNIGHT + now + 10);
    assert_ne!(state(&mut camera).recording, 0, "a little does not matter");
    card.cut();
    let mut again = started(&card, Some(&kept), Noise::new(2_000));
    again.event();
    assert_eq!(state(&mut again).films[0].began, MIDNIGHT + began);
    // Another one from before the date is known.
    run(&mut again, 60);
    let numbers: Vec<_> = state(&mut again).films.iter().map(|f| f.number).collect();
    assert_eq!((numbers.len(), numbers[2]), (3, 2));
}

#[test]
fn the_owner_says_what_is_kept() {
    let card = Card::new(usize::MAX);
    let mut camera = started(&card, None, Noise::new(2_000));
    camera.clock(MIDNIGHT);
    run(&mut camera, 100);
    let off = m::Settings {
        off: true,
        ..Default::default()
    };
    let refused = AnswerAnswer::Refused(m::Refusal::NOT_THE_OWNER);
    for not in [
        RequestAsk::Set(off),
        RequestAsk::ForgetAll,
        RequestAsk::Forget(m::Films::default()),
    ] {
        assert_eq!(ask(&mut camera, false, not), refused);
    }
    assert_eq!(camera.request(true, b"\xff\xff"), [1]);

    assert!(camera.eye().sees);
    ask(&mut camera, true, RequestAsk::Set(off));
    camera.eye().asked = false;
    run(&mut camera, 100);
    assert!(!camera.eye().asked, "nobody looks");
    assert!(!camera.eye().sees, "nor on a cable of its own");
    assert_eq!(camera.picture_room(), Some(0));
    let watched = hs_device::Watched::default();
    assert!(camera.picture(None, &watched).is_none());
    let is = state(&mut camera);
    assert_eq!((is.eye, is.recording, is.films.len()), (m::Eye::OFF, 0, 1));

    let live = m::Settings {
        live_only: true,
        ..Default::default()
    };
    ask(&mut camera, true, RequestAsk::Set(live));
    run(&mut camera, 100);
    assert!(camera.picture(None, &watched).is_some());
    assert_eq!(state(&mut camera).recording, 0);
    let kept = camera.keep().unwrap();
    assert!(camera.keep().is_none(), "once");

    let days = m::Settings {
        days: 2,
        ..Default::default()
    };
    ask(&mut camera, true, RequestAsk::Set(days));
    run(&mut camera, 100);
    assert_eq!(state(&mut camera).films.len(), 2);
    camera.eye().ms += 86_400_000 * 2;
    run(&mut camera, 100);
    let films = state(&mut camera).films;
    assert_eq!(films.len(), 1, "the others are older than two days");
    ask(
        &mut camera,
        true,
        RequestAsk::Forget(m::Films {
            number: vec![films[0].number, 9],
        }),
    );
    assert_eq!(card.list().len() + state(&mut camera).films.len(), 0);
    let read = RequestAsk::Read(m::Read {
        film: films[0].number,
        at: 0,
        ms: None,
    });
    assert_eq!(
        ask(&mut camera, true, read),
        AnswerAnswer::Refused(m::Refusal::NOT_THERE)
    );
    run(&mut camera, 100);
    ask(&mut camera, true, RequestAsk::ForgetAll);
    assert!(card.0.borrow().0.is_empty());

    let mut again = started(&card, Some(&kept), Noise::new(2_000));
    run(&mut again, 60);
    assert_eq!(state(&mut again).settings, Some(live));
    // The card is taken out.
    ask(&mut camera, true, RequestAsk::Set(m::Settings::default()));
    run(&mut camera, 60);
    card.0.borrow_mut().2 = true;
    run(&mut camera, 60);
    assert_eq!(
        (state(&mut camera).card, state(&mut camera).recording),
        (m::Card::LOST, 0)
    );
}

#[test]
fn of_jpegs_there_are_five_a_second() {
    let card = Card::new(usize::MAX);
    let mut eye = Noise::new(20_000);
    eye.jpegs = true;
    let mut camera = started(&card, None, eye);
    run(&mut camera, 300);
    let film = &state(&mut camera).films[0];
    let (lasts, number) = (film.lasts, film.number);
    let all = frames(&read(&mut camera, number, None, usize::MAX).1);
    assert!((40..=51).contains(&all.len()), "{}", all.len());
    let (at, _) = read(&mut camera, number, Some(lasts / 2), 1000);
    assert!(at > 8);
}

#[test]
fn another_device_looks_through_it_unless_it_is_off() {
    let mut camera = Camera::new(Noise::new(9_000));
    let mut looker = hs_look::Looker::new(5);
    let printer = [7; 8];
    // A tenth of a second in which each hears the other.
    let talk = |camera: &mut Camera<Noise>, looker: &mut hs_look::Looker| {
        for _ in 0..3 {
            camera.eye().look();
            let now = camera.eye().ms;
            camera.event();
            while let Some(message) = looker.say(now) {
                camera.hear(printer, &message);
            }
            for _ in 0..200 {
                if let Some((to, message)) = camera.say() {
                    assert_eq!(to, printer);
                    looker.hear(now, &message);
                }
            }
        }
    };
    let set = |camera: &mut Camera<Noise>, off| {
        let settings = m::Settings {
            off,
            live_only: true,
            days: 0,
        };
        ask(camera, true, RequestAsk::Set(settings));
    };
    set(&mut camera, false);
    talk(&mut camera, &mut looker);
    let now = camera.eye().ms;
    let stands = looker.stands(now).expect("it answers");
    assert_eq!((stands.width, stands.eye), (1280, hs_look::Eye::WORKS));
    // Nobody wants pictures yet, so the camera may rest.
    camera.eye().asked = false;
    talk(&mut camera, &mut looker);
    assert!(!camera.eye().asked);

    looker.look(now);
    let made = camera.eye().made;
    talk(&mut camera, &mut looker);
    talk(&mut camera, &mut looker);
    let picture = looker.take().expect("a picture");
    assert_eq!(picture.kind, Kind::Key);
    assert!(number_of(&picture.bytes) > made, "a new one");

    set(&mut camera, true);
    camera.eye().asked = false;
    looker.look(camera.eye().ms);
    looker.stay_awake(true);
    (0..100).for_each(|_| talk(&mut camera, &mut looker));
    assert!(!camera.eye().asked && looker.take().is_none());
    let stands = looker.stands(camera.eye().ms).unwrap();
    assert_eq!((stands.width, stands.eye), (0, hs_look::Eye::OFF));
}

/// Whoever may watch one print, say, sees it while a device that this one looks at is at work on
/// that, and nothing before, after or beside.
#[test]
fn a_guest_sees_only_what_they_were_let_see() {
    use hs_access::make::{Somebody, Told, access, pass};
    use hs_access::{Here, Pass, People, Sort};
    use hs_proto::Repeated;
    use hs_proto::access::{Grant, Place};

    let one = |n: u8, name| Somebody {
        seed: [n; 32],
        identity: [n; 32],
        name,
    };
    let (ann, guest, friend) = (one(1, "Ann"), one(8, "Vase"), one(9, "Friend"));
    let key = hs_card::FleetKey::from_seed(&ann.seed).public();
    let here = Here {
        device: [3; 8],
        cell: 5,
    };
    let mut people = People::new(&key, here, 8);
    let told = Told {
        fleet: key.id().0,
        serial: 1,
        people: &[(ann, 0, &[])],
        ..Told::default()
    };
    people.take(&access(&told, &ann)).unwrap();
    for (n, who, thing) in [(1, guest, &b"vase"[..]), (2, friend, b"")] {
        let grants = [Grant {
            what: "device.camera",
            under: &[],
        }];
        let place = [Place {
            device: &[],
            cell: 5,
        }];
        let given = Pass {
            id: &[n; 16],
            serial: 1,
            by: &ann.identity,
            name: who.name,
            sort: Sort::GUEST,
            holder: &who.identity,
            may: Repeated::Of(&grants),
            place: Repeated::Of(&place),
            thing,
            ..Pass::default()
        };
        people.take(&pass(key.id().0, given, &ann)).unwrap();
    }
    let asker = |who: Somebody| {
        let who = people.admits(&who.identity, None).unwrap();
        people.asker(who, None).unwrap()
    };

    let mut camera = Camera::new(Noise::new(9_000));
    let mut looker = hs_look::Looker::new(5);
    let tell = |camera: &mut Camera<Noise>, looker: &mut hs_look::Looker| {
        let now = camera.eye().ms;
        while let Some(message) = looker.say(now) {
            camera.hear([7; 8], &message);
        }
    };
    let sees = |camera: &Camera<Noise>, who| camera.may_watch(&asker(who));
    let made = |name: &[u8]| vec![b"ring".to_vec(), name.to_vec()];
    tell(&mut camera, &mut looker);
    assert!(!sees(&camera, guest), "nobody makes it");
    assert!(sees(&camera, friend) && sees(&camera, ann));
    looker.works_on(made(b"vase"));
    tell(&mut camera, &mut looker);
    assert!(sees(&camera, guest));
    // How the camera is set up, and what it has recorded, is not for them even now.
    let mut request = Vec::new();
    let ask = Some(RequestAsk::State);
    m::Request { ask }.encode(&mut request);
    let refused = camera.request_from(&asker(guest), &request);
    assert_eq!(refused.len(), 1);
    assert!(camera.request_from(&asker(friend), &request).len() > 1);
    assert!(!camera.may_hear(&asker(guest), &[1]));
    // Something else is made: at once.
    looker.works_on(made(b"cup"));
    tell(&mut camera, &mut looker);
    assert!(!sees(&camera, guest));
    // The one that makes it is gone.
    looker.works_on(made(b"vase"));
    tell(&mut camera, &mut looker);
    camera.eye().ms += 9_000;
    assert!(sees(&camera, guest));
    camera.eye().ms += 1_000;
    assert!(!sees(&camera, guest) && sees(&camera, friend));
}
