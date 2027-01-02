use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use hs_card::FleetKey;
use hs_proto::access::{
    Access, Admins, Deed, DeviceRole, For, Given, Grant, Key, Kind, Pass, Person, Place, Role,
    Rule, Somewhere, Sort,
};
use hs_proto::{Message, Repeated};

use super::*;

const ANN: u8 = 1; // Whose key is the fleet's.
const BOB: u8 = 2;
const CAT: u8 = 3;
const DAY: u64 = 86_400_000;
const NOW: u64 = 1_800_000_000_000;
const HERE: Here = Here {
    device: [9; 8],
    cell: 5,
};
const THERE: Here = Here {
    device: [8; 8],
    cell: 6,
};
const US: [Place<'static>; 1] = [Place {
    device: &HERE.device,
    cell: 0,
}];
const LOOK: &str = "printer.look";
const ADD: &str = "printer.add";
const BACK: &str = "printer.take-back";
const MEMBER: u32 = 1;
const HELPER: u32 = 2;
const CHIMER: u32 = 3;

fn cell(cell: u32) -> Place<'static> {
    Place { device: &[], cell }
}

fn only(device: &[u8; 8]) -> Place<'_> {
    Place { device, cell: 0 }
}

fn seed(who: u8) -> [u8; 32] {
    [who; 32]
}

/// The identity that somebody opens sessions with.
fn identity(who: u8) -> Hash {
    [who ^ 0x80; 32]
}

fn fleet() -> [u8; 8] {
    FleetKey::from_seed(&seed(ANN)).public().id().0
}

fn device(here: Here) -> People {
    People::new(&FleetKey::from_seed(&seed(ANN)).public(), here, 8)
}

/// `after`: the paper of the version before.
fn admins(version: u32, after: Option<&[u8]>, who: &[u8], need: u32, by: &[u8]) -> Vec<u8> {
    let hashes: Vec<Hash> = who.iter().map(|w| key_hash(&seed(*w))).collect();
    let keys: Vec<Key<'_>> = hashes.iter().map(|hash| Key { hash }).collect();
    let after = after.map(|paper| sha256(Signed::decode(paper).unwrap().body));
    let body = Admins {
        fleet: &fleet(),
        version,
        after: after.as_ref().map_or(&[], |hash| hash),
        key: Repeated::Of(&keys),
        need,
    };
    let seeds: Vec<_> = by.iter().map(|who| seed(*who)).collect();
    sign(Kind::ADMINS, &body.to_bytes(), &seeds)
}

struct Told<'a> {
    serial: u64,
    people: &'a [u8],
    /// What a member may.
    may: &'a [&'a str],
    /// What a member may in some places only.
    some: &'a [Somewhere<'a>],
    /// Where one is a member; nowhere in particular: everywhere.
    at: &'a [Place<'a>],
    by: u8,
}

impl Default for Told<'_> {
    fn default() -> Self {
        Self {
            serial: 1,
            people: &[ANN, BOB, CAT],
            may: &[LOOK, ADD, SHARE],
            some: &[],
            at: &[],
            by: ANN,
        }
    }
}

fn access(told: &Told<'_>) -> Vec<u8> {
    let given = [Given {
        role: MEMBER,
        place: Repeated::Of(told.at),
    }];
    let keys: Vec<_> = told
        .people
        .iter()
        .map(|w| (identity(*w), key_hash(&seed(*w)), w.to_string()))
        .collect();
    let people: Vec<Person<'_>> = keys
        .iter()
        .map(|(identity, key, name)| Person {
            identity,
            key,
            name,
            given: Repeated::Of(&given),
        })
        .collect();
    let grant = |what| Grant { what, under: &[] };
    let may: Vec<Grant<'_>> = told.may.iter().map(|what| grant(*what)).collect();
    let helper = [grant(LOOK), grant(BACK)];
    let chimer = [Grant {
        what: "data.write",
        under: b"chimes/",
    }];
    let role = |id, name, to, may| Role {
        id,
        name,
        to,
        may: Repeated::Of(may),
        some: Repeated::default(),
    };
    let member = Role {
        some: Repeated::Of(told.some),
        ..role(MEMBER, "Member", For::PEOPLE, &may)
    };
    let roles = [
        member,
        role(HELPER, "Helper", For::AGENTS, &helper),
        role(CHIMER, "Chimer", For::DEVICES, &chimer),
    ];
    let chimer = [Given {
        role: CHIMER,
        place: Repeated::Of(&[]),
    }];
    let devices = [DeviceRole {
        device: &THERE.device,
        given: Repeated::Of(&chimer),
    }];
    let rule = Rule {
        id: 1,
        name: "Chime",
        off: false,
        when: Some(cell(6)),
        event: "printer.done",
        then: Some(only(&HERE.device)),
        action: "speaker.play",
        with: b"chime",
        an_hour: 0,
    };
    let rules = [
        rule,
        Rule {
            id: 2,
            off: true,
            ..rule
        },
    ];
    let body = Access {
        fleet: &fleet(),
        serial: told.serial,
        role: Repeated::Of(&roles),
        person: Repeated::Of(&people),
        device: Repeated::Of(&devices),
        rule: Repeated::Of(&rules),
        days_apart: 0,
        known: Repeated::default(),
    };
    sign(Kind::ACCESS, &body.to_bytes(), &[seed(told.by)])
}

fn pass<'a>(id: &'a [u8; 16], by: &'a [u8], holder: &'a Hash, may: &'a [Grant<'a>]) -> Pass<'a> {
    Pass {
        id,
        serial: 1,
        by,
        name: "Guest",
        sort: Sort::GUEST,
        holder,
        may: Repeated::Of(may),
        ..Pass::default()
    }
}

fn give(pass: Pass<'_>, by: u8) -> Vec<u8> {
    let body = Pass {
        fleet: &fleet(),
        ..pass
    };
    sign(Kind::PASS, &body.to_bytes(), &[seed(by)])
}

fn may(people: &People, who: Who, what: &str) -> bool {
    people.asker(who, Some(NOW)).is_some_and(|a| a.may(what))
}

const ANY: [Grant<'static>; 3] = [
    Grant {
        what: LOOK,
        under: &[],
    },
    Grant {
        what: ADD,
        under: &[],
    },
    Grant {
        what: BACK,
        under: &[],
    },
];

#[test]
fn a_device_goes_by_its_owner_until_an_admin_says_something() {
    let mut here = device(HERE);
    assert!(here.asker(Who::Owner, None).unwrap().may(BACK));
    assert!(here.admits(&identity(ANN), None).is_none());
    assert_eq!(here.take(&access(&Told::default())), Ok(Taken::New));
    assert!(here.asker(Who::Owner, None).is_none());
    let ann = here.admits(&identity(ANN), None).unwrap();
    assert_eq!(ann, Who::Person(identity(ANN)));
    assert!(here.asker(ann, None).unwrap().is_admin());
}

#[test]
fn a_member_may_what_the_role_says_and_where() {
    let mut here = device(HERE);
    let mut there = device(THERE);
    let at = [cell(5)];
    let told = Told {
        at: &at,
        ..Told::default()
    };
    for one in [&mut here, &mut there] {
        one.take(&access(&told)).unwrap();
    }
    let bob = Who::Person(identity(BOB));
    assert!(may(&here, bob, ADD) && !may(&here, bob, BACK) && !may(&here, bob, "printer.new"));
    assert!(!may(&there, bob, ADD));
    assert!(may(&there, Who::Person(identity(ANN)), BACK));
    assert!(!here.asker(bob, None).unwrap().is_admin());
    // A place of a kind that this does not know is nowhere.
    let odd = [Place::default()];
    let told = Told {
        at: &odd,
        serial: 2,
        ..Told::default()
    };
    here.take(&access(&told)).unwrap();
    assert!(!may(&here, bob, ADD));
}

#[test]
fn a_role_can_hold_for_some_devices_only() {
    let mut here = device(HERE);
    let mut there = device(THERE);
    let add = [Grant {
        what: ADD,
        under: &[],
    }];
    let place = [only(&THERE.device)];
    let some = [
        Somewhere {
            place: Repeated::Of(&place),
            may: Repeated::Of(&add),
        },
        // Nowhere, and not everywhere.
        Somewhere {
            place: Repeated::default(),
            may: Repeated::Of(&add),
        },
    ];
    let told = Told {
        may: &[LOOK, SHARE],
        some: &some,
        ..Told::default()
    };
    for one in [&mut here, &mut there] {
        one.take(&access(&told)).unwrap();
    }
    let bob = Who::Person(identity(BOB));
    assert!(may(&here, bob, LOOK) && !may(&here, bob, ADD));
    assert!(may(&there, bob, LOOK) && may(&there, bob, ADD));
    // Each knows that of the other, too.
    let adds = |one: &People, at| one.asker_at(bob, at, None).unwrap().may(ADD);
    assert!(adds(&here, THERE) && !adds(&there, HERE));
    let asker = here.asker(bob, None).unwrap();
    assert!(asker.is_limited() && asker.at(THERE).unwrap().may(ADD));
    // A pass is a part of that, and goes back to who gave it.
    let holder = [7; 32];
    let all = [LOOK, ADD].map(|what| Grant { what, under: &[] });
    let by = identity(BOB);
    let paper = give(pass(&[1; 16], &by, &holder, &all), BOB);
    for (one, adds) in [(&mut here, false), (&mut there, true)] {
        one.take(&paper).unwrap();
        let pass = Who::Pass([1; 16]);
        assert!(may(one, pass, LOOK) && may(one, pass, ADD) == adds);
        assert_eq!(one.asker(pass, Some(5)).unwrap().person(), Some(by));
        assert_eq!(one.asker(bob, Some(5)).unwrap().person(), Some(by));
    }
}

#[test]
fn only_admins_say_who_may_what() {
    let mut here = device(HERE);
    let by = |by, serial| {
        access(&Told {
            by,
            serial,
            ..Told::default()
        })
    };
    assert_eq!(here.take(&by(BOB, 1)), Err(Refused::NotAllowed));
    here.take(&by(ANN, 2)).unwrap();
    assert_eq!(here.take(&by(BOB, 9)), Err(Refused::NotAllowed));
    assert_eq!(here.take(&by(ANN, 1)), Ok(Taken::Old));
    assert_eq!(here.take(&by(ANN, 2)), Ok(Taken::Old));

    let mut changed = by(ANN, 3);
    let at = changed
        .windows(LOOK.len())
        .position(|w| w == LOOK.as_bytes());
    changed[at.unwrap()] ^= 1;
    assert_eq!(here.take(&changed), Err(Refused::NotAllowed));
    // One paper is not another.
    let signed = by(ANN, 3);
    let mut other = Signed::decode(&signed).unwrap();
    other.kind = Kind::ADMINS;
    assert!(here.take(&other.to_bytes()).is_err());
    assert_eq!(here.take(&[]), Err(Refused::Broken));
    assert_eq!(here.take(&vec![0; MAX_PAPER + 1]), Err(Refused::Broken));
    // Another fleet's.
    let mut elsewhere = People::new(&FleetKey::from_seed(&seed(CAT)).public(), HERE, 8);
    assert_eq!(elsewhere.take(&signed), Err(Refused::Broken));
    // Nobody could change anything any more.
    let without = Told {
        people: &[BOB],
        serial: 5,
        ..Told::default()
    };
    assert_eq!(here.take(&access(&without)), Err(Refused::LocksOut));
}

#[test]
fn admins_come_and_go() {
    let mut here = device(HERE);
    here.take(&access(&Told::default())).unwrap();
    let one = admins(1, None, &[ANN, BOB], 1, &[ANN]);
    assert_eq!(
        here.take(&admins(1, None, &[ANN, BOB], 1, &[BOB])),
        Err(Refused::NotAllowed)
    );
    here.take(&one).unwrap();
    let bob = Who::Person(identity(BOB));
    assert!(here.asker(bob, None).unwrap().is_admin());
    let by_bob = |serial| {
        access(&Told {
            by: BOB,
            serial,
            ..Told::default()
        })
    };
    here.take(&by_bob(2)).unwrap();
    // Bob leaves something with a serial that nothing can top, before he is sent away.
    here.take(&by_bob(u64::MAX)).unwrap();
    let two = admins(2, Some(&one), &[ANN], 1, &[ANN]);
    here.take(&two).unwrap();
    assert!(!here.asker(bob, None).unwrap().is_admin());
    assert_eq!(here.versions(), (2, 0));
    assert_eq!(here.take(&by_bob(u64::MAX)), Err(Refused::NotAllowed));
    let told = Told {
        serial: 3,
        people: &[ANN, CAT],
        ..Told::default()
    };
    here.take(&access(&told)).unwrap();
    assert!(here.asker(bob, None).is_none());
    // He cannot come back by a version of his own, made in place of the one that sent him
    // away, however often he tries.
    for with in [&[BOB][..], &[ANN, BOB], &[BOB, ANN], &[ANN, BOB, CAT]] {
        let his = admins(2, Some(&one), with, 1, &[BOB]);
        assert!(matches!(
            here.take(&his),
            Ok(Taken::Old) | Err(Refused::LocksOut)
        ));
        // And one that got his first takes hers.
        let mut there = device(THERE);
        for paper in [&one, &his, &two] {
            let _ = there.take(paper);
        }
        assert_eq!(there.versions().0, 2);
        assert_eq!(there.mark(), {
            let mut plain = device(THERE);
            plain.take(&one).unwrap();
            plain.take(&two).unwrap();
            plain.mark()
        });
    }
    // One that was away needs all of them.
    let mut late = device(THERE);
    assert_eq!(late.take(&two), Err(Refused::Gap));
    late.take(here.admins_paper(1).unwrap()).unwrap();
    late.take(here.admins_paper(2).unwrap()).unwrap();
    late.take(here.access_paper().unwrap()).unwrap();
    assert_eq!(late.mark(), here.mark());
}

#[test]
fn as_many_admins_sign_as_have_to() {
    let mut here = device(HERE);
    let one = admins(1, None, &[ANN, BOB, CAT], 2, &[ANN]);
    here.take(&one).unwrap();
    let next = |by: &[u8]| admins(2, Some(&one), &[ANN, BOB], 1, by);
    assert_eq!(here.take(&next(&[ANN])), Err(Refused::NotAllowed));
    assert_eq!(here.take(&next(&[ANN, ANN])), Err(Refused::NotAllowed));
    assert_eq!(here.take(&next(&[ANN, 7])), Err(Refused::NotAllowed));
    assert_eq!(here.take(&next(&[CAT, BOB])), Ok(Taken::New));
    let none = admins(3, Some(&next(&[CAT, BOB])), &[], 0, &[ANN]);
    assert_eq!(here.take(&none), Err(Refused::Broken));
}

#[test]
fn a_pass_is_never_more_than_whoever_gave_it() {
    let mut here = device(HERE);
    here.take(&access(&Told::default())).unwrap();
    let (bob, ann) = (identity(BOB), identity(ANN));
    let (first, second) = ([1; 16], [2; 16]);
    let (guest, agent) = ([0x31; 32], [0x32; 32]);
    assert_eq!(
        here.take(&give(pass(&first, &bob, &guest, &ANY), CAT)),
        Err(Refused::NotAllowed)
    );
    here.take(&give(pass(&first, &bob, &guest, &ANY), BOB))
        .unwrap();
    let helper = Pass {
        role: HELPER,
        sort: Sort::AGENT,
        may: Repeated::default(),
        ..pass(&second, &ann, &agent, &[])
    };
    here.take(&give(helper, ANN)).unwrap();

    let guest = here.admits(&guest, Some(NOW)).unwrap();
    assert_eq!(guest, Who::Pass(first));
    assert!(may(&here, guest, ADD) && !may(&here, guest, BACK));
    let agent = here.admits(&agent, Some(NOW)).unwrap();
    assert!(may(&here, agent, BACK) && !may(&here, agent, ADD));
    let asker = here.asker(agent, Some(NOW)).unwrap();
    assert!(!asker.is_admin() && !asker.is_person() && asker.is_agent());
    assert_eq!((asker.name(), asker.for_whom()), ("Guest", Some("1")));

    // Bob may less from now on, and so may whoever has it from him.
    let less = Told {
        may: &[LOOK, SHARE],
        serial: 2,
        ..Told::default()
    };
    here.take(&access(&less)).unwrap();
    assert!(may(&here, guest, LOOK) && !may(&here, guest, ADD));
    // He may give nothing to anybody any more.
    let less = Told {
        may: &[LOOK],
        serial: 3,
        ..Told::default()
    };
    here.take(&access(&less)).unwrap();
    assert!(here.asker(guest, Some(NOW)).is_none());
    // And he is gone.
    let less = Told {
        people: &[ANN],
        serial: 4,
        ..Told::default()
    };
    here.take(&access(&less)).unwrap();
    assert!(here.pass(&first).is_none() && here.pass(&second).is_some());
}

#[test]
fn what_an_agent_gives_on_is_a_part_of_its_own() {
    let mut here = device(HERE);
    here.take(&access(&Told::default())).unwrap();
    let ann = identity(ANN);
    let ids = [[1; 16], [2; 16], [3; 16], [4; 16]];
    let holders = [[0x31; 32], [0x32; 32], [0x33; 32], [0x34; 32]];
    let share = [
        Grant {
            what: LOOK,
            under: &[],
        },
        Grant {
            what: SHARE,
            under: &[],
        },
    ];
    let keys = [11, 12, 13].map(|who| key_hash(&seed(who)));
    let first = Pass {
        key: &keys[0],
        ..pass(&ids[0], &ann, &holders[0], &share)
    };
    here.take(&give(first, ANN)).unwrap();
    let all = [ANY[0], ANY[1], ANY[2], share[1]];
    let second = Pass {
        key: &keys[1],
        ..pass(&ids[1], &ids[0], &holders[1], &all)
    };
    // The agent's own key, not that of the person behind it.
    assert_eq!(here.take(&give(second, ANN)), Err(Refused::NotAllowed));
    here.take(&give(second, 11)).unwrap();
    assert!(may(&here, Who::Pass(ids[1]), LOOK) && !may(&here, Who::Pass(ids[1]), ADD));
    let third = Pass {
        key: &keys[2],
        ..pass(&ids[2], &ids[1], &holders[2], &all)
    };
    here.take(&give(third, 12)).unwrap();
    let fourth = pass(&ids[3], &ids[2], &holders[3], &ANY);
    assert_eq!(here.take(&give(fourth, 13)), Err(Refused::NotAllowed));
    // Whoever ends the first ends all that hang on it.
    let over = Pass {
        serial: 2,
        ended: true,
        ..first
    };
    here.take(&give(over, ANN)).unwrap();
    assert!(ids.iter().all(|id| here.pass(id).is_none()));
    // And none comes back.
    assert_eq!(here.take(&give(first, ANN)), Ok(Taken::Old));
    let again = Pass { serial: 9, ..first };
    assert_eq!(here.take(&give(again, ANN)), Ok(Taken::Old));
    assert!(!here.wants(Known {
        id: ids[0],
        serial: 2
    }));
}

#[test]
fn a_pass_has_an_end_a_place_and_one_holder() {
    let mut here = device(HERE);
    here.take(&access(&Told::default())).unwrap();
    let bob = identity(BOB);
    let (id, holder) = ([1; 16], [0x31; 32]);
    let who = Who::Pass(id);
    let until = |serial, until| Pass {
        serial,
        until,
        ..pass(&id, &bob, &holder, &ANY)
    };
    here.take(&give(until(1, NOW), BOB)).unwrap();
    assert!(here.asker(who, Some(NOW - 1)).is_some());
    assert!(here.asker(who, Some(NOW)).is_none());
    assert!(here.asker(who, None).is_none());
    let elsewhere = [only(&THERE.device)];
    // It stays where it is for, and is kept nowhere else.
    let moved = Pass {
        place: Repeated::Of(&elsewhere),
        ..until(2, 0)
    };
    assert_eq!(here.take(&give(moved, BOB)), Err(Refused::Elsewhere));
    let mut there = device(THERE);
    there.take(&access(&Told::default())).unwrap();
    there.take(&give(moved, BOB)).unwrap();
    assert_eq!(there.shared_with(HERE).0, []);
    assert_eq!(there.shared_with(THERE).0.len(), 1);
    assert_eq!(here.shared_with(THERE).0.len(), 1);
    let both = [cell(5), cell(6)];
    let wider = Pass {
        place: Repeated::Of(&both),
        ..until(3, 0)
    };
    assert_eq!(here.take(&give(wider, BOB)), Err(Refused::NotAllowed));
    let other = Pass {
        serial: 3,
        ..pass(&id, &bob, &[0x55; 32], &ANY)
    };
    assert_eq!(here.take(&give(other, BOB)), Err(Refused::NotAllowed));
    // Nobody is called like somebody else.
    let twin = pass(&[2; 16], &bob, &holder, &ANY);
    assert_eq!(here.take(&give(twin, BOB)), Err(Refused::NotAllowed));
    let cat = identity(CAT);
    let person = pass(&[2; 16], &bob, &cat, &ANY);
    assert_eq!(here.take(&give(person, BOB)), Err(Refused::NotAllowed));

    // An admin ends it, and changes nothing else about it.
    let mut other = device(HERE);
    other.take(&access(&Told::default())).unwrap();
    other.take(&give(until(4, NOW), BOB)).unwrap();
    let over = |ended| Pass {
        ended,
        ..until(5, 0)
    };
    assert_eq!(
        other.take(&give(over(false), ANN)),
        Err(Refused::NotAllowed)
    );
    assert_eq!(other.take(&give(over(true), CAT)), Err(Refused::NotAllowed));
    assert_eq!(other.take(&give(over(true), ANN)), Ok(Taken::New));
    assert!(other.is_over(&id));

    here.take(&give(until(4, NOW), BOB)).unwrap();
    assert!(!here.tidy(NOW + DAY));
    assert!(here.tidy(NOW + DAY + 1));
    assert!(here.pass(&id).is_none());
}

#[test]
fn a_code_does_one_thing_if_its_giver_may() {
    let mut here = device(HERE);
    here.take(&access(&Told::default())).unwrap();
    let bob = identity(BOB);
    let code = |id, action| Pass {
        deed: Some(Deed { action, with: b"x" }),
        sort: Sort::CODE,
        times: 1,
        place: Repeated::Of(&US),
        ..pass(
            id,
            &bob,
            if id[0] == 1 { &[0x31; 32] } else { &[0x32; 32] },
            &[],
        )
    };
    here.take(&give(code(&[1; 16], ADD), BOB)).unwrap();
    here.take(&give(code(&[2; 16], BACK), BOB)).unwrap();
    let asker = here.asker(Who::Pass([1; 16]), Some(NOW)).unwrap();
    assert_eq!(asker.deed().unwrap().action, ADD);
    assert!(asker.giver_may(ADD));
    // It is for that alone: it may not ask for it, or anything else, by itself.
    assert!(!asker.may(ADD) && !asker.may(LOOK));
    let asker = here.asker(Who::Pass([2; 16]), Some(NOW)).unwrap();
    assert!(!asker.giver_may(BACK));

    // Once, also if the answer was lost, and after a restart.
    assert_eq!(here.use_code(&[1; 16], &[7; 16]), Use::New);
    let mut again = device(HERE);
    assert!(again.restore(&here.to_bytes()));
    assert_eq!(again.use_code(&[1; 16], &[7; 16]), Use::Again);
    assert_eq!(again.use_code(&[1; 16], &[8; 16]), Use::Over);
    assert_eq!(again.times_used(&[1; 16]), 1);
    // Not if nothing came of it.
    again.take_back_use(&[1; 16]);
    assert_eq!(again.use_code(&[1; 16], &[8; 16]), Use::New);
    // As often as one likes, and each is told apart from the last few.
    let mut free = code(&[3; 16], ADD);
    (free.times, free.holder) = (0, &[0x33; 32]);
    free.place = Repeated::default();
    here.take(&give(free, BOB)).unwrap();
    for n in 0..20 {
        assert_eq!(here.use_code(&[3; 16], &[n; 16]), Use::New);
        assert_eq!(here.use_code(&[3; 16], &[n; 16]), Use::Again);
    }
    assert_eq!(here.use_code(&[9; 16], &[1; 16]), Use::Over);

    // One that is counted is for one device, and one that does nothing is none.
    for place in [&[][..], &[cell(5)], &[only(&HERE.device), only(&[7; 8])]] {
        let mut many = code(&[4; 16], ADD);
        (many.place, many.holder) = (Repeated::Of(place), &[0x34; 32]);
        assert_eq!(here.take(&give(many, BOB)), Err(Refused::Broken));
    }
    let mut none = code(&[4; 16], ADD);
    (none.deed, none.holder) = (None, &[0x34; 32]);
    assert_eq!(here.take(&give(none, BOB)), Err(Refused::Broken));
}

#[test]
fn a_device_that_is_cut_off_lets_in_admins_only_after_a_while() {
    let mut here = device(HERE);
    here.take(&access(&Told::default())).unwrap();
    let bob = Who::Person(identity(BOB));
    let in_at = |here: &People, now| here.asker(bob, Some(now)).is_some();
    assert!(here.in_touch(true, true, Some(NOW)));
    assert!(!here.in_touch(true, true, Some(NOW + 1)));
    here.in_touch(true, false, Some(NOW + 31 * DAY));
    assert!(in_at(&here, NOW + 31 * DAY));
    let late = NOW + 31 * DAY + 1;
    here.in_touch(true, false, Some(late));
    assert!(here.is_apart() && !in_at(&here, late));
    assert!(here.asker(Who::Person(identity(ANN)), Some(late)).is_some());
    // A restart is no way round it.
    let mut again = device(HERE);
    assert!(again.restore(&here.to_bytes()));
    again.in_touch(true, false, Some(late));
    assert!(!in_at(&again, late));
    again.in_touch(true, true, Some(late));
    assert!(in_at(&again, late));
    // One that is alone has nobody to hear from.
    here.in_touch(false, false, Some(late + 999 * DAY));
    assert!(in_at(&here, late));
}

#[test]
fn devices_do_what_a_role_or_a_rule_says() {
    let mut here = device(HERE);
    let there = &THERE.device;
    // Nobody has said anything about it.
    assert!(here.device_reads(there, b"x") && here.device_writes(there, b"x"));
    here.take(&access(&Told::default())).unwrap();
    assert!(here.is_held(there) && !here.is_held(&HERE.device));
    assert!(here.device_writes(there, b"chimes/1") && !here.device_writes(there, b"other"));
    assert!(!here.device_reads(there, b"chimes/1"));
    assert!(here.device_writes(&HERE.device, b"other"));

    let done = Happening {
        on: THERE,
        event: "printer.done",
    };
    assert_eq!(here.follows(&done), [1]);
    assert_eq!(here.follows(&Happening { on: HERE, ..done }), []);
    let rule = here.rule_for_us(1, THERE).unwrap();
    assert_eq!((rule.action, rule.with), ("speaker.play", &b"chime"[..]));
    // Not for whoever it does not name, not somewhere else, not if it is off.
    assert!(here.rule_for_us(1, HERE).is_none() && here.rule_for_us(2, THERE).is_none());
    let mut there = device(THERE);
    there.take(&access(&Told::default())).unwrap();
    assert!(there.rule_for_us(1, THERE).is_none());
}

#[test]
fn it_is_all_there_after_a_restart() {
    let mut here = device(HERE);
    here.take(&access(&Told::default())).unwrap();
    let mut last = admins(1, None, &[ANN, BOB], 1, &[ANN]);
    here.take(&last).unwrap();
    for version in 2..8 {
        last = admins(version, Some(&last), &[ANN, BOB], 1, &[BOB]);
        here.take(&last).unwrap();
        let mut again = device(HERE);
        assert!(again.restore(&here.to_bytes()));
        assert_eq!(
            (again.mark(), again.versions()),
            (here.mark(), here.versions())
        );
        assert!(again.to_bytes() == here.to_bytes());
        let next = admins(version + 1, Some(&last), &[ANN], 1, &[ANN]);
        assert_eq!(again.take(&next), Ok(Taken::New));
    }
    let bob = identity(BOB);
    for (id, ended) in [([1; 16], false), ([2; 16], false), ([2; 16], true)] {
        let holder = [id[0]; 32];
        let one = Pass {
            ended,
            serial: 1 + u64::from(ended),
            ..pass(&id, &bob, &holder, &ANY)
        };
        here.take(&give(one, BOB)).unwrap();
    }
    let bytes = here.to_bytes();
    let mut again = device(HERE);
    assert!(again.restore(&bytes));
    assert!(again.to_bytes() == bytes);
    assert!(again.pass(&[1; 16]).is_some());
    assert!(!again.wants(Known {
        id: [2; 16],
        serial: 2
    }));
    // Flash can have a little behind it.
    assert!(again.restore(&[&bytes[..], &[0; 3]].concat()));
    assert!(!again.restore(&[&bytes[..], &[0, 0, 0, 7]].concat()));
    // Anything cut short is refused, and changes nothing.
    for cut in [0, 5, 9, 11, 40, bytes.len() - 1] {
        assert!(!again.restore(&bytes[..cut]) || cut == 10);
        assert!(again.to_bytes() == bytes, "cut at {cut}");
    }
}

/// Whatever order papers come in, and however often, all devices go by the same.
#[test]
fn all_end_up_with_the_same() {
    let one = admins(1, None, &[ANN, BOB, CAT], 1, &[ANN]);
    // Two that did not know of each other's, and one that goes on from each.
    let two = admins(2, Some(&one), &[ANN, BOB], 1, &[ANN]);
    let too = admins(2, Some(&one), &[BOB, CAT, ANN], 1, &[CAT]);
    let also = admins(2, Some(&one), &[ANN, CAT, BOB], 1, &[BOB]);
    let mut papers = vec![one, two, too, also];
    for (serial, by) in [(1, ANN), (2, BOB), (2, ANN), (3, CAT), (4, ANN), (9, CAT)] {
        papers.push(access(&Told {
            serial,
            by,
            ..Told::default()
        }));
    }
    let bob = identity(BOB);
    for n in 1..4u8 {
        let id = [n; 16];
        let holder = [n; 32];
        for serial in 1..4 {
            let one = Pass {
                serial,
                ended: serial == 3 && n == 2,
                ..pass(&id, &bob, &holder, &ANY)
            };
            papers.push(give(one, BOB));
        }
    }
    let mut state = 7u64;
    let mut random = |below: usize| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (state >> 33) as usize % below
    };
    let mut same: Option<(u32, (u32, u64), Vec<PassId>)> = None;
    for _ in 0..12 {
        let mut here = device(HERE);
        // Refused at first is asked for again later.
        let mut calm = 0;
        while calm < 400 {
            let new = here.take(&papers[random(papers.len())]) == Ok(Taken::New);
            calm = if new { 0 } else { calm + 1 };
        }
        let mut passes: Vec<PassId> = here.passes_here().collect();
        passes.sort_unstable();
        let now = (here.mark(), here.versions(), passes);
        assert_eq!(now.1, (2, 4), "what Cat said went with her");
        assert_eq!(*same.get_or_insert(now.clone()), now);
    }
    assert_eq!(same.unwrap().2, [[1; 16], [3; 16]]);
}
