//! Somebody who asks for something, and what they may do.

use hs_proto::Repeated;
use hs_proto::access::{Deed, For, Given, Grant, Pass, Place, Role, Somewhere, Sort};

use crate::people::{Here, People, SHARE};
use crate::{Hash, MAX_DEPTH, PassId};

/// Who asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// The owner of a device where no admin has said yet who may do what. They may
    /// everything.
    Owner,
    /// Somebody the admins have named, by the hash of their identity.
    Person(Hash),
    /// Whoever holds this pass.
    Pass(PassId),
}

impl Who {
    /// For a machine that passes a request on to another: `00`, or `01 ‖ identity[32]`, or
    /// `02 ‖ pass[16]`. The other one works out itself what they may.
    pub fn to_bytes(self) -> alloc::vec::Vec<u8> {
        let (first, rest): (u8, &[u8]) = match &self {
            Self::Owner => (0, &[]),
            Self::Person(identity) => (1, identity),
            Self::Pass(id) => (2, id),
        };
        let mut out = alloc::vec![first];
        out.extend_from_slice(rest);
        out
    }

    /// Reads what [`Who::to_bytes`] gave.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        match bytes.split_first()? {
            (0, []) => Some(Self::Owner),
            (1, identity) => Some(Self::Person(identity.try_into().ok()?)),
            (2, id) => Some(Self::Pass(id.try_into().ok()?)),
            _ => None,
        }
    }
}

/// Somebody who asks for something, at one moment.
#[derive(Clone, Copy)]
pub struct Asker<'a> {
    people: Option<&'a People>,
    who: Who,
    unix_ms: Option<u64>,
    /// The device that it is about: this one, or another.
    at: Here,
}

impl core::fmt::Debug for Asker<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Asker").field(&self.who).finish()
    }
}

pub(crate) fn is_at(place: &Place<'_>, at: Here) -> bool {
    if place.device.is_empty() {
        // Without either it is something newer than this, which it cannot tell.
        place.cell != 0 && place.cell == u32::from(at.cell)
    } else {
        place.device == at.device
    }
}

pub(crate) fn covers(mut places: impl Iterator<Item = bool>) -> bool {
    match places.next() {
        // Everywhere.
        None => true,
        Some(first) => first || places.any(|here| here),
    }
}

impl<'a> Asker<'a> {
    /// The owner of a device that no admin has said anything about.
    pub const OWNER: Asker<'static> = Asker {
        people: None,
        who: Who::Owner,
        unix_ms: None,
        at: Here {
            device: [0; 8],
            cell: 0,
        },
    };

    pub(crate) fn new(
        people: &'a People,
        who: Who,
        unix_ms: Option<u64>,
        at: Here,
    ) -> Option<Self> {
        let asker = Self {
            people: Some(people),
            who,
            unix_ms,
            at,
        };
        let there = match who {
            Who::Owner => !people.is_ruled(),
            Who::Person(identity) => people.person(&identity).is_some() && asker.gets_in(),
            Who::Pass(id) => asker.stands(&people.pass(&id)?),
        };
        there.then_some(asker)
    }

    /// The papers it goes by. A firmware without them knows owners only, and has none of what
    /// reads them.
    fn people(&self) -> Option<&'a People> {
        self.people.filter(|_| cfg!(feature = "papers"))
    }

    /// Who it is.
    pub fn who(&self) -> Who {
        self.who
    }

    /// Whether they may do everything, and say who else may do what.
    pub fn is_admin(&self) -> bool {
        match (self.who, self.people()) {
            (Who::Owner, _) => true,
            (Who::Person(identity), Some(people)) => {
                let person = people.person(&identity);
                person.is_some_and(|person| people.is_admin_key(person.key))
            }
            // Whatever it is a part of.
            _ => false,
        }
    }

    /// Whether it is one of the people, not somebody they have given a pass.
    pub fn is_person(&self) -> bool {
        !matches!(self.who, Who::Pass(_))
    }

    /// Without word from its group for too long, a device cannot know who has been sent
    /// away meanwhile.
    fn gets_in(&self) -> bool {
        self.is_admin() || self.people().is_some_and(|people| !people.is_apart())
    }

    /// The pass, if it is one.
    pub fn pass(&self) -> Option<Pass<'a>> {
        match self.who {
            Who::Pass(id) => self.people()?.pass(&id),
            _ => None,
        }
    }

    /// What to call them.
    pub fn name(&self) -> &'a str {
        match self.who {
            Who::Owner => "",
            Who::Person(identity) => {
                let person = self.people().and_then(|people| people.person(&identity));
                person.map_or("", |person| person.name)
            }
            Who::Pass(_) => self.pass().map_or("", |pass| pass.name),
        }
    }

    /// The person whose word it goes back to.
    pub fn for_whom(&self) -> Option<&'a str> {
        let people = self.people()?;
        let mut pass = self.pass()?;
        for _ in 0..=MAX_DEPTH {
            match pass.by.try_into() {
                Ok(above) => pass = people.pass(&above)?,
                Err(_) => return people.person(pass.by).map(|person| person.name),
            }
        }
        None
    }

    /// The identity of the person whose word it goes back to; the person's own, if it is one.
    pub fn person(&self) -> Option<Hash> {
        let people = self.people()?;
        let mut above = match self.who {
            Who::Owner => return None,
            Who::Person(identity) => return Some(identity),
            Who::Pass(_) => self.pass()?,
        };
        for _ in 0..=MAX_DEPTH {
            match above.by.try_into() {
                Ok(id) => above = people.pass(&id)?,
                Err(_) => return above.by.try_into().ok(),
            }
        }
        None
    }

    /// The same one about another device of the fleet, at the same moment.
    pub fn at(&self, at: Here) -> Option<Self> {
        match self.people {
            Some(people) => Self::new(people, self.who, self.unix_ms, at),
            None => Some(*self),
        }
    }

    /// Whether what they may is not the same everywhere, by what is said of them. Of a pass this
    /// does not count whether the person is limited that it goes back to.
    pub fn is_limited(&self) -> bool {
        let Some(people) = self.people() else {
            return false;
        };
        let some = |role| {
            let role = people.role(role);
            role.is_some_and(|role| role.some.iter().next().is_some())
        };
        match self.who {
            Who::Owner => false,
            Who::Person(identity) => people.person(&identity).is_some_and(|person| {
                let mut given = person.given.iter();
                given.any(|given| given.place.iter().next().is_some() || some(given.role))
            }),
            Who::Pass(_) => self.pass().is_some_and(|pass| {
                let above = || self.above(&pass).filter(|above| !above.is_person());
                pass.place.iter().next().is_some()
                    || some(pass.role)
                    || above().is_some_and(|above| above.is_limited())
            }),
        }
    }

    /// The one thing that a pass is about, as its product calls it.
    pub fn thing(&self) -> Option<&'a [u8]> {
        let thing = self.pass()?.thing;
        (!thing.is_empty()).then_some(thing)
    }

    /// The one thing that a code does. Whether whoever has given it may do that is
    /// [`Asker::giver_may`].
    pub fn deed(&self) -> Option<Deed<'a>> {
        self.pass()?.deed
    }

    /// Whether whoever has given a pass may do something, here and now.
    pub fn giver_may(&self, what: &str) -> bool {
        self.pass().is_some_and(|pass| {
            self.stands(&pass) && self.above(&pass).is_some_and(|a| a.may(what))
        })
    }

    fn above(&self, pass: &Pass<'a>) -> Option<Asker<'a>> {
        let who = match pass.by.len() {
            32 => Who::Person(pass.by.try_into().ok()?),
            _ => Who::Pass(pass.by.try_into().ok()?),
        };
        Asker::new(self.people()?, who, self.unix_ms, self.at)
    }

    /// Whether a pass counts now and here, and all that it hangs on.
    fn stands(&self, pass: &Pass<'a>) -> bool {
        // A device that does not know the time cannot tell that one is over.
        let in_time = pass.until == 0 || self.unix_ms.is_some_and(|now| now < pass.until);
        let here = covers(pass.place.iter().map(|place| is_at(&place, self.at)));
        in_time && here && self.above(pass).is_some_and(|above| above.may(SHARE))
    }

    /// Whether they may do this, here and now.
    pub fn may(&self, what: &str) -> bool {
        self.may_with(what, &[])
    }

    /// Whether they may do this with the data at `key`.
    pub fn may_with(&self, what: &str, key: &[u8]) -> bool {
        if self.is_admin() {
            return true;
        }
        let Some(people) = self.people() else {
            return false;
        };
        match self.who {
            Who::Owner => true,
            Who::Person(identity) => {
                let person = people.person(&identity);
                person.is_some_and(|p| {
                    self.gets_in() && given(people, For::PEOPLE, p.given.iter(), self.at, what, key)
                })
            }
            Who::Pass(_) => self.pass().is_some_and(|pass| {
                let granted = pass.may.iter().any(|grant| grants(&grant, what, key))
                    || people.role(pass.role).is_some_and(|role| {
                        role.to == For::AGENTS && allows(&role, self.at, what, key)
                    });
                // Never more than the one it is a part of, as that is now.
                granted
                    && self.stands(&pass)
                    && self
                        .above(&pass)
                        .is_some_and(|above| above.may_with(what, key))
            }),
        }
    }

    /// Whether a pass is an agent's.
    pub fn is_agent(&self) -> bool {
        self.pass().is_some_and(|pass| pass.sort == Sort::AGENT)
    }
}

fn grants(grant: &Grant<'_>, what: &str, key: &[u8]) -> bool {
    grant.what == what && key.starts_with(grant.under)
}

/// Whether a role allows something at a place: everywhere, or there.
fn allows(role: &Role<'_>, here: Here, what: &str, key: &[u8]) -> bool {
    let may = |all: &Repeated<'_, Grant<'_>>| all.iter().any(|grant| grants(&grant, what, key));
    let there = |some: &Somewhere<'_>| some.place.iter().any(|place| is_at(&place, here));
    may(&role.may) || role.some.iter().any(|some| there(&some) && may(&some.may))
}

/// Whether one of these roles allows something at a place.
pub(crate) fn given<'a>(
    people: &People,
    to: For,
    mut given: impl Iterator<Item = Given<'a>>,
    here: Here,
    what: &str,
    key: &[u8],
) -> bool {
    given.any(|given| {
        covers(given.place.iter().map(|place| is_at(&place, here)))
            && people
                .role(given.role)
                .is_some_and(|role| role.to == to && allows(&role, here, what, key))
    })
}
