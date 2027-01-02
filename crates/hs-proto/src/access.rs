//! Made from proto/access.proto by `cargo run -p hs-proto-gen`: change that, not this.

#![allow(missing_docs, clippy::all, unused_imports, unused_variables, unused_mut)]

use alloc::vec::Vec;

use hs_proto::{Message, Numbers, Repeated, Slot, all, all_numbers, begin, bytes, eight, end, find, four, number, put_bytes, put_fixed32, put_fixed64, put_i32, put_length, put_u64, signed, some_bytes, some_u64, unsigned};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kind(pub u32);

impl Kind {
    pub const NONE: Self = Self(0);
    pub const ADMINS: Self = Self(1);
    pub const ACCESS: Self = Self(2);
    pub const PASS: Self = Self(3);
}

/// Whom a role can be given to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct For(pub u32);

impl For {
    pub const PEOPLE: Self = Self(0);
    pub const AGENTS: Self = Self(1);
    pub const DEVICES: Self = Self(2);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sort(pub u32);

impl Sort {
    pub const AGENT: Self = Self(0);
    pub const GUEST: Self = Self(1);
    pub const CODE: Self = Self(2);
}

/// One of the papers below, as it was signed.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Signed<'a> {
    pub kind: Kind,
    /// The bytes of an Admins, an Access or a Pass. Passed on as they came.
    pub body: &'a [u8],
    pub signature: Repeated<'a, Signature<'a>>,
}

impl<'a> Message<'a> for Signed<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 3, |v| Signature::decode(v).is_some())?;
        Some(Self {
            kind: Kind(found[0].number as u32),
            body: found[1].bytes,
            signature: Repeated::In(message, 3),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.kind.0));
        some_bytes(out, 2, self.body);
        self.signature.encode(out, 3);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Signature<'a> {
    /// An ML-DSA-44 public key, 1312 bytes.
    pub key: &'a [u8],
    /// 2420 bytes.
    pub signature: &'a [u8],
}

impl<'a> Message<'a> for Signature<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            key: found[0].bytes,
            signature: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.key);
        some_bytes(out, 2, self.signature);
    }
}

/// Whose word counts. Each one rests on the one before, back to the fleet's own key.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Admins<'a> {
    /// Eight bytes.
    pub fleet: &'a [u8],
    /// One more than the one before. The fleet's key alone is version 0.
    pub version: u32,
    /// SHA-256 of the body of the one before; nothing for version 1.
    pub after: &'a [u8],
    /// The one that has been one longest first.
    pub key: Repeated<'a, Key<'a>>,
    /// How many of them have to sign the next one.
    pub need: u32,
}

impl<'a> Message<'a> for Admins<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), bytes(3, false), number(5, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 4, |v| Key::decode(v).is_some())?;
        Some(Self {
            fleet: found[0].bytes,
            version: found[1].number as u32,
            after: found[2].bytes,
            key: Repeated::In(message, 4),
            need: found[3].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.fleet);
        some_u64(out, 2, u64::from(self.version));
        some_bytes(out, 3, self.after);
        self.key.encode(out, 4);
        some_u64(out, 5, u64::from(self.need));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Key<'a> {
    /// SHA-256 of an ML-DSA-44 public key.
    pub hash: &'a [u8],
}

impl<'a> Message<'a> for Key<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            hash: found[0].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.hash);
    }
}

/// The people, the roles, what devices may do and what follows what: all of it, signed
/// by one admin.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Access<'a> {
    pub fleet: &'a [u8],
    /// Unix milliseconds, or one more than the last if that is later. The highest counts.
    pub serial: u64,
    pub role: Repeated<'a, Role<'a>>,
    pub person: Repeated<'a, Person<'a>>,
    pub device: Repeated<'a, DeviceRole<'a>>,
    pub rule: Repeated<'a, Rule<'a>>,
    /// For how many days a device goes on letting people in who are no admins while it
    /// hears nothing of the others of its group. Zero: 30.
    pub days_apart: u32,
    /// The permissions that there were to choose from when this was signed, so that an app can
    /// show which ones nobody has decided about yet. Devices do not care.
    pub known: Repeated<'a, Grant<'a>>,
}

impl<'a> Message<'a> for Access<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), number(7, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 3, |v| Role::decode(v).is_some())?;
        all(message, 4, |v| Person::decode(v).is_some())?;
        all(message, 5, |v| DeviceRole::decode(v).is_some())?;
        all(message, 6, |v| Rule::decode(v).is_some())?;
        all(message, 8, |v| Grant::decode(v).is_some())?;
        Some(Self {
            fleet: found[0].bytes,
            serial: found[1].number,
            role: Repeated::In(message, 3),
            person: Repeated::In(message, 4),
            device: Repeated::In(message, 5),
            rule: Repeated::In(message, 6),
            days_apart: found[2].number as u32,
            known: Repeated::In(message, 8),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.fleet);
        some_u64(out, 2, self.serial);
        self.role.encode(out, 3);
        self.person.encode(out, 4);
        self.device.encode(out, 5);
        self.rule.encode(out, 6);
        some_u64(out, 7, u64::from(self.days_apart));
        self.known.encode(out, 8);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Role<'a> {
    pub id: u32,
    pub name: &'a str,
    pub to: For,
    /// Wherever they have the role.
    pub may: Repeated<'a, Grant<'a>>,
    /// Only on some devices. A device that does not know this allows less, not more.
    pub some: Repeated<'a, Somewhere<'a>>,
}

impl<'a> Message<'a> for Role<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false), number(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 4, |v| Grant::decode(v).is_some())?;
        all(message, 5, |v| Somewhere::decode(v).is_some())?;
        Some(Self {
            id: found[0].number as u32,
            name: hs_proto::text(found[1].bytes)?,
            to: For(found[2].number as u32),
            may: Repeated::In(message, 4),
            some: Repeated::In(message, 5),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.id));
        some_bytes(out, 2, self.name.as_bytes());
        some_u64(out, 3, u64::from(self.to.0));
        self.may.encode(out, 4);
        self.some.encode(out, 5);
    }
}

/// What a role allows in certain places only.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Somewhere<'a> {
    /// None: nowhere.
    pub place: Repeated<'a, Place<'a>>,
    pub may: Repeated<'a, Grant<'a>>,
}

impl<'a> Message<'a> for Somewhere<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[];
        let mut found = [Slot::default(); 0];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 1, |v| Place::decode(v).is_some())?;
        all(message, 2, |v| Grant::decode(v).is_some())?;
        Some(Self {
            place: Repeated::In(message, 1),
            may: Repeated::In(message, 2),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        self.place.encode(out, 1);
        self.may.encode(out, 2);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Grant<'a> {
    /// What a product calls it: "printer.take-back". What is not named is not allowed.
    pub what: &'a str,
    /// For data: only what begins with this.
    pub under: &'a [u8],
}

impl<'a> Message<'a> for Grant<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            what: hs_proto::text(found[0].bytes)?,
            under: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.what.as_bytes());
        some_bytes(out, 2, self.under);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Person<'a> {
    /// SHA-256 of the ML-KEM key that they open sessions with.
    pub identity: &'a [u8],
    /// SHA-256 of the ML-DSA key that they sign with. An admin is who has one that Admins
    /// names.
    pub key: &'a [u8],
    pub name: &'a str,
    pub given: Repeated<'a, Given<'a>>,
}

impl<'a> Message<'a> for Person<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), bytes(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 4, |v| Given::decode(v).is_some())?;
        Some(Self {
            identity: found[0].bytes,
            key: found[1].bytes,
            name: hs_proto::text(found[2].bytes)?,
            given: Repeated::In(message, 4),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.identity);
        some_bytes(out, 2, self.key);
        some_bytes(out, 3, self.name.as_bytes());
        self.given.encode(out, 4);
    }
}

/// A role, and where.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Given<'a> {
    pub role: u32,
    /// None: everywhere.
    pub place: Repeated<'a, Place<'a>>,
}

impl<'a> Message<'a> for Given<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 2, |v| Place::decode(v).is_some())?;
        Some(Self {
            role: found[0].number as u32,
            place: Repeated::In(message, 2),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.role));
        self.place.encode(out, 2);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Place<'a> {
    /// A device, by the first eight bytes of its identity. None: all of the group.
    pub device: &'a [u8],
    /// A group of devices. With a device, the group where it was last.
    pub cell: u32,
}

impl<'a> Message<'a> for Place<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            device: found[0].bytes,
            cell: found[1].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.device);
        some_u64(out, 2, u64::from(self.cell));
    }
}

/// What a device may do with the data that devices share, by the permissions "data.read" and
/// "data.write", of all of it or what is under a key. One that is not named here may both, as
/// ever. What is its own (`cell/dev/`) every device writes and reads. The roles are for
/// everywhere: one for a place is of no use here.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct DeviceRole<'a> {
    pub device: &'a [u8],
    pub given: Repeated<'a, Given<'a>>,
}

impl<'a> Message<'a> for DeviceRole<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 2, |v| Given::decode(v).is_some())?;
        Some(Self {
            device: found[0].bytes,
            given: Repeated::In(message, 2),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.device);
        self.given.encode(out, 2);
    }
}

/// When something happens on one device, another does something. This is all the
/// permission that either needs for it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rule<'a> {
    pub id: u32,
    pub name: &'a str,
    pub off: bool,
    /// Which device it happens on, and what: "printer.done".
    pub when: Option<Place<'a>>,
    pub event: &'a str,
    /// Who does what. For a place that is a group, one of its devices does it.
    pub then: Option<Place<'a>>,
    pub action: &'a str,
    /// What the action needs to know, as its product says.
    pub with: &'a [u8],
    /// At most so many an hour. Zero: 60.
    pub an_hour: u32,
}

impl<'a> Message<'a> for Rule<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false), number(3, false), bytes(4, false), bytes(5, false), bytes(6, false), bytes(7, false), bytes(8, false), number(9, false)];
        let mut found = [Slot::default(); 9];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].number as u32,
            name: hs_proto::text(found[1].bytes)?,
            off: found[2].number != 0,
            when: if found[3].there { Some(Place::decode(found[3].bytes)?) } else { None },
            event: hs_proto::text(found[4].bytes)?,
            then: if found[5].there { Some(Place::decode(found[5].bytes)?) } else { None },
            action: hs_proto::text(found[6].bytes)?,
            with: found[7].bytes,
            an_hour: found[8].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.id));
        some_bytes(out, 2, self.name.as_bytes());
        some_u64(out, 3, u64::from(self.off));
        if let Some(v) = self.when { let at = begin(out, 4); v.encode(out); end(out, at); }
        some_bytes(out, 5, self.event.as_bytes());
        if let Some(v) = self.then { let at = begin(out, 6); v.encode(out); end(out, at); }
        some_bytes(out, 7, self.action.as_bytes());
        some_bytes(out, 8, self.with);
        some_u64(out, 9, u64::from(self.an_hour));
    }
}

/// Somebody lets somebody else do a part of what they may: an agent, a guest, or whoever
/// has a code.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Pass<'a> {
    pub fleet: &'a [u8],
    /// 16 random bytes.
    pub id: &'a [u8],
    /// As for Access. The highest counts, so a pass can be changed or ended.
    pub serial: u64,
    pub ended: bool,
    /// Whose part it is: a person's identity (32 bytes), or the id of another pass (16).
    pub by: &'a [u8],
    /// What it is called: "Claude", "Vase for Sam".
    pub name: &'a str,
    pub sort: Sort,
    /// SHA-256 of the ML-KEM key that its holder opens sessions with.
    pub holder: &'a [u8],
    /// SHA-256 of the ML-DSA key that it signs passes of its own with, if it may give any.
    pub key: &'a [u8],
    /// An agent's role. What that says then counts, whatever it is by then.
    pub role: u32,
    /// Or these, for the others.
    pub may: Repeated<'a, Grant<'a>>,
    pub place: Repeated<'a, Place<'a>>,
    /// The one thing it is about, as its product calls it: a print.
    pub thing: &'a [u8],
    /// Unix milliseconds. Zero: no end.
    pub until: u64,
    /// The one thing that it does, if it is a code, and how often. Zero: as often as one likes.
    /// One that is counted is for one device, which does the counting.
    pub deed: Option<Deed<'a>>,
    pub times: u32,
}

impl<'a> Message<'a> for Pass<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), number(3, false), number(4, false), bytes(5, false), bytes(6, false), number(7, false), bytes(8, false), bytes(9, false), number(10, false), bytes(13, false), number(14, false), bytes(16, false), number(17, false)];
        let mut found = [Slot::default(); 14];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 11, |v| Grant::decode(v).is_some())?;
        all(message, 12, |v| Place::decode(v).is_some())?;
        Some(Self {
            fleet: found[0].bytes,
            id: found[1].bytes,
            serial: found[2].number,
            ended: found[3].number != 0,
            by: found[4].bytes,
            name: hs_proto::text(found[5].bytes)?,
            sort: Sort(found[6].number as u32),
            holder: found[7].bytes,
            key: found[8].bytes,
            role: found[9].number as u32,
            may: Repeated::In(message, 11),
            place: Repeated::In(message, 12),
            thing: found[10].bytes,
            until: found[11].number,
            deed: if found[12].there { Some(Deed::decode(found[12].bytes)?) } else { None },
            times: found[13].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.fleet);
        some_bytes(out, 2, self.id);
        some_u64(out, 3, self.serial);
        some_u64(out, 4, u64::from(self.ended));
        some_bytes(out, 5, self.by);
        some_bytes(out, 6, self.name.as_bytes());
        some_u64(out, 7, u64::from(self.sort.0));
        some_bytes(out, 8, self.holder);
        some_bytes(out, 9, self.key);
        some_u64(out, 10, u64::from(self.role));
        self.may.encode(out, 11);
        self.place.encode(out, 12);
        some_bytes(out, 13, self.thing);
        some_u64(out, 14, self.until);
        if let Some(v) = self.deed { let at = begin(out, 16); v.encode(out); end(out, at); }
        some_u64(out, 17, u64::from(self.times));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Deed<'a> {
    pub action: &'a str,
    pub with: &'a [u8],
}

impl<'a> Message<'a> for Deed<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            action: hs_proto::text(found[0].bytes)?,
            with: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.action.as_bytes());
        some_bytes(out, 2, self.with);
    }
}
