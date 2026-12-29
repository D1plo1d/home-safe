//! What devices do for each other, and for whoever has a code
//! (`docs/protocols/access.md`, "One thing after another").
//!
//! When something happens here that a rule of the fleet's admins is about, the device that
//! the rule names is told so, for ten seconds, until it says that it has heard. That one
//! looks the rule up in its own papers: nobody can have it do anything else, and whoever
//! tells it has to be the one the rule is about.

use alloc::string::String;
use alloc::vec::Vec;

use hs_access::{Happening, Here, Use, Who};
use hs_crypto::identity::Fingerprint;
use hs_proto::app::Status;
use hs_proto::cluster::{AccessSay, Follow};

use crate::access::{ON, SWITCH, message};
use crate::app::status;
use crate::{Action, Offer, Shared};

/// For how long a device is told, how often, and how many things at once.
const FOR: u64 = 10_000;
const EVERY: u64 = 1_000;
const AT_ONCE: usize = 16;
/// How old what one is told may be, by both clocks.
const STALE: u64 = 15_000;
/// How many things that were done are told apart from new ones.
const REMEMBERS: usize = 32;
/// The most that one rule does in an hour, if it does not say.
const AN_HOUR: u32 = 60;
const HOUR: u64 = 3_600_000;

/// What happens to a device that is a switch and no more.
const SWITCHED_ON: &str = "device.on";
const SWITCHED_OFF: &str = "device.off";
/// And what it can do.
const SWITCH_ON: &str = "device.switch-on";
const SWITCH_OFF: &str = "device.switch-off";

/// Somebody to be told.
struct Going {
    number: u64,
    rule: u32,
    /// The device, once it is known which one of a cell it is to be.
    device: Option<[u8; 8]>,
    cell: u16,
    at: u64,
    next: u64,
    until: u64,
}

/// Something heard from another device, or that this one is to do for itself.
struct Heard {
    from: Here,
    number: u64,
    rule: u32,
    at: u64,
}

#[derive(Default)]
pub(crate) struct Deeds {
    /// What has happened to a device without a machine.
    switched: Vec<&'static str>,
    going: Vec<Going>,
    heard: Vec<Heard>,
    done: Vec<([u8; 8], u64)>,
    /// Rules, since when, and how often.
    counts: Vec<(u32, u64, u32)>,
}

impl Deeds {
    pub(crate) fn switched(&mut self, on: bool) {
        if ON {
            self.switched.truncate(4);
            self.switched
                .push(if on { SWITCHED_ON } else { SWITCHED_OFF });
        }
    }

    pub(crate) fn hear(&mut self, from: Here, follow: &Follow) {
        if self.heard.len() < AT_ONCE {
            self.heard.push(Heard {
                from,
                number: follow.number,
                rule: follow.rule,
                at: follow.at,
            });
        }
    }

    /// Another device has heard.
    pub(crate) fn followed(&mut self, from: &Fingerprint, number: u64) {
        self.going
            .retain(|one| one.number != number || one.device.is_some_and(|d| from.0[..8] != d));
    }

    /// When there is something to do again.
    pub(crate) fn next_due(&self) -> Option<u64> {
        if !self.switched.is_empty() || !self.heard.is_empty() {
            return Some(0);
        }
        self.going.iter().map(|one| one.next).min()
    }

    /// Whether a rule may do one more now.
    fn counts(&mut self, rule: u32, most: u32, ms: u64) -> bool {
        self.counts.retain(|(_, since, _)| ms < since + HOUR);
        let at = self.counts.iter().position(|(id, ..)| *id == rule);
        let at = at.unwrap_or_else(|| {
            self.counts.push((rule, ms, 0));
            self.counts.len() - 1
        });
        let count = &mut self.counts[at].2;
        *count += 1;
        *count <= if most == 0 { AN_HOUR } else { most }
    }
}

/// What can happen here.
pub(crate) fn events(shared: &Shared) -> Vec<Offer> {
    let of = |what, title| Offer {
        what,
        title,
        needs: "",
        choices: Vec::new(),
    };
    match &shared.machine {
        Some(machine) => machine.events(),
        None => alloc::vec![
            of(SWITCHED_ON, "It is switched on"),
            of(SWITCHED_OFF, "It is switched off"),
        ],
    }
}

/// What this device can do.
pub(crate) fn actions(shared: &Shared) -> Vec<Offer> {
    let of = |what, title| Offer {
        what,
        title,
        needs: SWITCH,
        choices: Vec::new(),
    };
    match &shared.machine {
        Some(machine) => machine.actions(),
        None => alloc::vec![
            of(SWITCH_ON, "Switch it on"),
            of(SWITCH_OFF, "Switch it off"),
        ],
    }
}

fn act(shared: &mut Shared, what: &str, with: &[u8]) -> bool {
    if let Some(machine) = &mut shared.machine {
        return machine.act(what, with);
    }
    let known = [SWITCH_OFF, SWITCH_ON].iter().position(|one| *one == what);
    if let Some(on) = known {
        shared.set_output(on == 1);
    }
    known.is_some()
}

/// Whether this device does it itself, or another.
fn is_us(shared: &Shared, device: &[u8]) -> bool {
    device == &shared.fingerprint.0[..8]
}

/// Does what follows from what has happened and what was heard. What is to be said to
/// others: whom, by the first eight bytes, in which cell, and what.
pub(crate) fn tend(shared: &mut Shared) -> Vec<([u8; 8], u16, Vec<u8>)> {
    let ms = shared.now_ms;
    let mut out = Vec::new();
    let Some(people) = shared.desk.people() else {
        shared.deeds.switched.clear();
        return out;
    };
    // What has happened here.
    let mut happened = core::mem::take(&mut shared.deeds.switched);
    if let Some(machine) = &mut shared.machine {
        happened.clear();
        // A bound, in case it never runs out.
        happened.extend((0..8).map_while(|_| machine.happened()));
    }
    let on = people.borrow().here();
    for event in happened {
        for id in people.borrow().follows(&Happening { on, event }) {
            let people = people.borrow();
            let Some(then) = people.rule(id).and_then(|rule| rule.then) else {
                continue;
            };
            let Ok(cell) = u16::try_from(then.cell) else {
                continue;
            };
            if shared.deeds.going.len() >= AT_ONCE {
                break;
            }
            let mut number = [0; 8];
            (shared.entropy)(&mut number);
            shared.deeds.going.push(Going {
                number: u64::from_be_bytes(number).max(1),
                rule: id,
                device: then.device.try_into().ok(),
                cell,
                at: shared.unix_ms().unwrap_or(0),
                next: ms,
                until: ms + FOR,
            });
        }
    }
    // What others have said, and what this one does for itself.
    let mut heard = core::mem::take(&mut shared.deeds.heard);
    let mut going = core::mem::take(&mut shared.deeds.going);
    going.retain_mut(|one| {
        if one.device.is_none() && one.cell == on.cell {
            // Any of the group does it, and that is this one.
            one.device = Some(on.device);
        }
        if one.device.is_some_and(|device| is_us(shared, &device)) {
            heard.push(Heard {
                from: on,
                number: one.number,
                rule: one.rule,
                at: one.at,
            });
            return false;
        }
        if ms >= one.until {
            return false;
        }
        if ms >= one.next {
            one.next = ms + EVERY;
            let follow = message(AccessSay::Follow(Follow {
                number: one.number,
                rule: one.rule,
                at: one.at,
            }));
            // Which one of another cell, whoever sends it finds out.
            out.push((one.device.unwrap_or_default(), one.cell, follow));
        }
        true
    });
    going.append(&mut shared.deeds.going);
    shared.deeds.going = going;
    for one in heard {
        let ours = is_us(shared, &one.from.device);
        let hear = |out: &mut Vec<_>| {
            if !ours {
                let said = message(AccessSay::Followed(one.number));
                out.push((one.from.device, one.from.cell, said));
            }
        };
        let was = (one.from.device, one.number);
        if shared.deeds.done.contains(&was) {
            hear(&mut out);
            continue;
        }
        let stale = shared
            .unix_ms()
            .is_some_and(|now| one.at != 0 && now > one.at + STALE);
        let deed = {
            let people = people.borrow();
            let rule = people.rule_for_us(one.rule, one.from);
            rule.map(|rule| (String::from(rule.action), rule.with.to_vec(), rule.an_hour))
        };
        // There may be a rule that has not come here yet: it is told again.
        let Some((action, with, an_hour)) = deed else {
            continue;
        };
        if shared.deeds.done.len() >= REMEMBERS {
            shared.deeds.done.remove(0);
        }
        shared.deeds.done.push(was);
        hear(&mut out);
        if !stale && shared.deeds.counts(one.rule, an_hour, ms) {
            act(shared, &action, &with);
        }
    }
    out
}

/// Does what a code is for.
#[cfg_attr(not(feature = "access"), allow(dead_code))]
#[inline(never)]
pub(crate) fn use_code(shared: &mut Shared, who: Who, once: &[u8]) -> Vec<u8> {
    let (Who::Pass(id), Ok(once)) = (who, <&[u8; 16]>::try_from(once)) else {
        return status(Status::BAD_REQUEST);
    };
    let Some(people) = shared.desk.people() else {
        return status(Status::MAY_NOT);
    };
    let deed = {
        let people = people.borrow();
        let Some(asker) = people.asker(who, shared.unix_ms()) else {
            return status(Status::MAY_NOT);
        };
        let Some(deed) = asker.deed() else {
            return status(Status::MAY_NOT);
        };
        let offers = actions(shared);
        let Some(offer) = offers.iter().find(|offer| offer.what == deed.action) else {
            return status(Status::NOT_FOUND);
        };
        if !asker.giver_may(offer.needs) {
            return status(Status::NOT_ALLOWED);
        }
        (String::from(deed.action), deed.with.to_vec())
    };
    let used = people.borrow_mut().use_code(&id, once);
    status(match used {
        Use::Over => Status::TAKEN,
        Use::Again => Status::OK,
        Use::New => {
            // Kept before it is done.
            shared.actions.push_back(Action::PersistAccess);
            if act(shared, &deed.0, &deed.1) {
                Status::OK
            } else {
                people.borrow_mut().take_back_use(&id);
                Status::NOT_FOUND
            }
        }
    })
}
