//! What devices may do on others, and what follows what.

use alloc::vec::Vec;

use hs_proto::access::{For, Rule};

use crate::asker::{given, is_at};
use crate::people::{Here, People};

/// Seeing what devices share.
pub const READ: &str = "data.read";
/// Changing it.
pub const WRITE: &str = "data.write";

/// Something that happened on a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Happening<'a> {
    /// Where.
    pub on: Here,
    /// What: "printer.done".
    pub event: &'a str,
}

impl People {
    /// Whether a device is held to what its roles say of the shared data. One without any
    /// reads and changes all of it, as devices do that nobody has said anything about.
    pub fn is_held(&self, device: &[u8]) -> bool {
        let access = self.access();
        access.is_some_and(|access| access.device.iter().any(|d| d.device == device))
    }

    /// Whether a device may see what is shared under a key.
    pub fn device_reads(&self, device: &[u8], key: &[u8]) -> bool {
        !self.is_held(device) || self.device_has(device, READ, key)
    }

    /// Whether a device may change it.
    pub fn device_writes(&self, device: &[u8], key: &[u8]) -> bool {
        !self.is_held(device) || self.device_has(device, WRITE, key)
    }

    /// Only roles that are for everywhere: all devices have to come to the same.
    fn device_has(&self, device: &[u8], what: &str, key: &[u8]) -> bool {
        let Some(access) = self.access() else {
            return false;
        };
        let roles = access.device.iter().filter(|d| d.device == device);
        let roles = roles.flat_map(|d| d.given.iter().collect::<Vec<_>>());
        let everywhere = roles.filter(|given| given.place.iter().next().is_none());
        given(self, For::DEVICES, everywhere, self.here(), what, key)
    }

    /// The numbers of the rules that say what follows from something.
    pub fn follows(&self, what: &Happening<'_>) -> Vec<u32> {
        let rules = self.access().into_iter().flat_map(|a| a.rule.iter());
        rules
            .filter(|rule| {
                !rule.off
                    && rule.event == what.event
                    && rule.when.is_some_and(|when| is_at(&when, what.on))
            })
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
        (is_at(&rule.when?, from) && is_at(&rule.then?, self.here())).then_some(rule)
    }
}
