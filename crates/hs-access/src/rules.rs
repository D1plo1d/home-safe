//! What devices may do on others, and what follows what.

use alloc::vec::Vec;

use hs_proto::access::{For, Place, PlaceIs, Rule};

use crate::asker::given;
use crate::people::{Here, People};

/// Something that happened on a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Happening<'a> {
    /// Where.
    pub on: Here,
    /// What: "printer.done".
    pub event: &'a str,
}

fn is_at(place: Option<Place<'_>>, at: Here) -> bool {
    match place.and_then(|place| place.is) {
        Some(PlaceIs::Cell(cell)) => cell == u32::from(at.cell),
        Some(PlaceIs::Device(device)) => device == at.device,
        None => false,
    }
}

impl People {
    /// Whether another device may do this here because of a role it has. `cell`: which one
    /// its card says that it is in.
    pub fn device_may(&self, from: Here, what: &str, key: &[u8]) -> bool {
        let Some(access) = self.access() else {
            return false;
        };
        let mut roles = access.device.iter().filter(|d| d.device == from.device);
        roles.any(|d| given(self, For::DEVICES, d.given.iter(), self.here(), what, key))
    }

    /// The numbers of the rules that say what follows from something.
    pub fn follows(&self, what: &Happening<'_>) -> Vec<u32> {
        let rules = self.access().into_iter().flat_map(|a| a.rule.iter());
        rules
            .filter(|rule| !rule.off && rule.event == what.event && is_at(rule.when, what.on))
            .map(|rule| rule.id)
            .collect()
    }

    /// The rule with this number, if it is on.
    pub fn rule(&self, id: u32) -> Option<Rule<'_>> {
        self.access()?.rule.iter().find(|r| r.id == id && !r.off)
    }

    /// The rule by which another device has this one do something. `None`: there is none
    /// that says so.
    pub fn rule_for_us(&self, id: u32, from: Here) -> Option<Rule<'_>> {
        let rule = self.rule(id)?;
        (is_at(rule.when, from) && is_at(rule.then, self.here())).then_some(rule)
    }
}
