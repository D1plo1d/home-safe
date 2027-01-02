//! Making papers, for tests: the app does it in JavaScript (`web/bootstrap/www/people.js`).

use alloc::vec::Vec;

use hs_proto::access::{
    Access, Admins, DeviceRole, For, Given, Grant, Key, Kind, Pass, Person, Place, Role, Rule,
    Signed,
};
use hs_proto::{Message, Repeated};

use crate::{Hash, key_hash, sha256, sign};

/// Somebody with a key to sign with, and one to open sessions with.
#[derive(Clone, Copy, Debug)]
pub struct Somebody {
    /// What their signing key is made from.
    pub seed: [u8; 32],
    /// The hash of the key that they open sessions with.
    pub identity: Hash,
    /// Their name.
    pub name: &'static str,
}

/// What an admin says.
#[derive(Clone, Copy, Default)]
pub struct Told<'a> {
    /// The fleet's name.
    pub fleet: [u8; 8],
    /// Its number.
    pub serial: u64,
    /// Roles: number, whose, what they may.
    pub roles: &'a [(u32, For, &'a [&'a str])],
    /// People, their role, and where they have it; nowhere in particular: everywhere.
    pub people: &'a [(Somebody, u32, &'a [Place<'a>])],
    /// Devices, by the first eight bytes of their identity, and their role.
    pub devices: &'a [([u8; 8], u32)],
    /// What follows what.
    pub rules: &'a [Rule<'a>],
}

/// The admins of one version. `after`: the paper of the one before.
pub fn admins(
    fleet: [u8; 8],
    version: u32,
    after: Option<&[u8]>,
    admins: &[&Somebody],
    by: &[&Somebody],
) -> Vec<u8> {
    let hashes: Vec<Hash> = admins.iter().map(|one| key_hash(&one.seed)).collect();
    let keys: Vec<Key<'_>> = hashes.iter().map(|hash| Key { hash }).collect();
    let after = after
        .and_then(Signed::decode)
        .map(|paper| sha256(paper.body));
    let body = Admins {
        fleet: &fleet,
        version,
        after: after.as_ref().map_or(&[], |hash| hash),
        key: Repeated::Of(&keys),
        need: 1,
    };
    let seeds: Vec<_> = by.iter().map(|one| one.seed).collect();
    sign(Kind::ADMINS, &body.to_bytes(), &seeds)
}

/// What an admin says, signed.
pub fn access(told: &Told<'_>, by: &Somebody) -> Vec<u8> {
    let given: Vec<[Given<'_>; 1]> = told
        .people
        .iter()
        .map(|(_, role, place)| {
            let place = Repeated::Of(place);
            [Given { role: *role, place }]
        })
        .collect();
    let keys: Vec<Hash> = told
        .people
        .iter()
        .map(|one| key_hash(&one.0.seed))
        .collect();
    let people = told.people.iter().zip(&keys).zip(&given);
    let people: Vec<Person<'_>> = people
        .map(|((one, key), given)| Person {
            identity: &one.0.identity,
            key,
            name: one.0.name,
            given: Repeated::Of(if given[0].role == 0 { &[] } else { given }),
        })
        .collect();
    let may: Vec<Vec<Grant<'_>>> = told
        .roles
        .iter()
        .map(|(_, _, may)| may.iter().map(|what| Grant { what, under: &[] }).collect())
        .collect();
    let roles = told.roles.iter().zip(&may);
    let roles: Vec<Role<'_>> = roles
        .map(|((id, to, _), may)| Role {
            id: *id,
            name: "",
            to: *to,
            may: Repeated::Of(may),
            some: Repeated::default(),
        })
        .collect();
    let does: Vec<[Given<'_>; 1]> = told
        .devices
        .iter()
        .map(|(_, role)| {
            [Given {
                role: *role,
                place: Repeated::default(),
            }]
        })
        .collect();
    let devices = told.devices.iter().zip(&does);
    let devices: Vec<DeviceRole<'_>> = devices
        .map(|((device, _), given)| DeviceRole {
            device,
            given: Repeated::Of(given),
        })
        .collect();
    let body = Access {
        fleet: &told.fleet,
        serial: told.serial,
        role: Repeated::Of(&roles),
        person: Repeated::Of(&people),
        device: Repeated::Of(&devices),
        rule: Repeated::Of(told.rules),
        days_apart: 0,
        known: Repeated::default(),
    };
    sign(Kind::ACCESS, &body.to_bytes(), &[by.seed])
}

/// A pass, signed. Its fleet is put in.
pub fn pass(fleet: [u8; 8], pass: Pass<'_>, by: &Somebody) -> Vec<u8> {
    let body = Pass {
        fleet: &fleet,
        ..pass
    };
    sign(Kind::PASS, &body.to_bytes(), &[by.seed])
}
