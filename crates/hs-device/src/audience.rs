//! Who can read what a device writes (`docs/protocols/proofs.md`, "Who can read
//! it"): itself, the devices of its group, or every device of its fleet.
//!
//! Copies of a device's data are on devices that are none of the audience, so
//! what is not for all of them is encrypted before it is written, names
//! included. This has the keys: this device's own, made from its root secret, and
//! those that other devices of the group gave it.
//!
//! The key for the group is a number in a row, each made from the one after it
//! by hashing. When a device leaves the group, the next number is used: whoever
//! has that can read all that came before, and whoever has only an earlier one
//! nothing that comes after. So a member needs one key for each writer, and
//! nothing is encrypted again.
//!
//! Members have the keys from each other, over their links. Any member can hand
//! on another's, so what a device wrote can still be read when it is off, by
//! members that were not there before. A key says which roster and revocations
//! it was given out under: a member that has not seen those yet does not take
//! it, as it could hand it on to the very device that was sent away.

// The types are there whatever the firmware is built with.
#![cfg_attr(not(feature = "branches"), allow(dead_code))]

use alloc::vec::Vec;
use core::cell::OnceCell;

use hs_crypto::aead::{TAG_LEN, open, seal};
use hs_crypto::identity::Fingerprint;
use hs_crypto::kdf::{Prk, SymmetricKey, hmac_sha256, sha256};
use hs_proof::Key;
use hs_proto::Message as _;
use hs_proto::cluster::{self as proto, KeysSay as Say, PeerMessageSay};

use crate::fleet::Fleet;
use crate::machine::Member;

/// Numbers in the row of keys, less one: how often the key can change.
const LAST: u16 = 4095;
const SALT: usize = 16;
const AGE: usize = 16;
/// What sealing adds to an item.
const SEALED: usize = 2 + SALT + TAG_LEN;
/// Keys of other devices kept: a group has 16 at most.
const GRANTS: usize = 24;
/// Somebody else is asked after this long, in milliseconds.
const ASK_AGAIN: u64 = 2_000;
/// With nobody left to ask, nobody is for this long.
const GIVE_UP_FOR: u64 = 5_000;
/// Those not needed yet are asked for too, for the day that their writer is
/// off: at first this often, then less and less.
const COLLECT: u64 = 20_000;
const COLLECT_SELDOM: u64 = 3_600_000;

/// Who can read some of the data a device writes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Audience {
    /// This device alone. Copies elsewhere are of no use to anybody else.
    Device = 0,
    /// This device and those it works together with: its cell. Whoever joins can
    /// read what is there; whoever leaves can read nothing written after.
    #[default]
    Group = 1,
    /// Every device of the fleet, those that only hold a copy too.
    Fleet = 2,
}

impl Audience {
    pub(crate) fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Device),
            1 => Some(Self::Group),
            2 => Some(Self::Fleet),
            _ => None,
        }
    }
}

/// What a key was given out under: who was in the group, as far as its writer
/// knew.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Under {
    cell: u16,
    roster: u64,
    revocations: u64,
}

impl Under {
    fn of(fleet: &Fleet) -> Self {
        Self {
            cell: fleet.card.cell,
            roster: fleet.roster_serial(),
            revocations: fleet.revocations.serial,
        }
    }

    /// Whether a device that knows `self` knows all that `other` does.
    fn covers(&self, other: &Self) -> bool {
        self.cell == other.cell
            && self.roster >= other.roster
            && self.revocations >= other.revocations
    }
}

/// What it takes to read what a writer wrote for its group.
#[derive(Clone, PartialEq, Eq)]
struct Grant {
    writer: [u8; 32],
    under: Under,
    /// Where in the row the key is.
    epoch: u16,
    names: [u8; 32],
    key: [u8; 32],
}

const GRANT: usize = 32 + 18 + 2 + 32 + 32;

impl Grant {
    /// As it is in flash.
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.writer);
        out.extend_from_slice(&self.under.cell.to_be_bytes());
        out.extend_from_slice(&self.under.roster.to_be_bytes());
        out.extend_from_slice(&self.under.revocations.to_be_bytes());
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.names);
        out.extend_from_slice(&self.key);
    }

    /// How devices tell each other.
    fn tell(&self) -> proto::Grant<'_> {
        proto::Grant {
            writer: &self.writer,
            cell: self.under.cell.into(),
            roster: self.under.roster,
            revocations: self.under.revocations,
            number: self.epoch.into(),
            names_key: &self.names,
            key: &self.key,
        }
    }

    fn told(grant: &proto::Grant<'_>) -> Option<Self> {
        let epoch = u16::try_from(grant.number).ok()?;
        (epoch <= LAST).then_some(Self {
            writer: grant.writer.try_into().ok()?,
            under: Under {
                cell: grant.cell.try_into().ok()?,
                roster: grant.roster,
                revocations: grant.revocations,
            },
            epoch,
            names: grant.names_key.try_into().ok()?,
            key: grant.key.try_into().ok()?,
        })
    }

    /// As it is in flash.
    fn read(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; GRANT] = bytes.try_into().ok()?;
        let epoch = u16::from_be_bytes(bytes[50..52].try_into().ok()?);
        (epoch <= LAST).then_some(Self {
            writer: bytes[..32].try_into().ok()?,
            under: Under {
                cell: u16::from_be_bytes(bytes[32..34].try_into().ok()?),
                roster: u64::from_be_bytes(bytes[34..42].try_into().ok()?),
                revocations: u64::from_be_bytes(bytes[42..50].try_into().ok()?),
            },
            epoch,
            names: bytes[52..84].try_into().ok()?,
            key: bytes[84..].try_into().ok()?,
        })
    }

    /// Whether this is of the same row as an earlier one, which nobody but
    /// the writer, and whom it gave this to, could make up.
    fn follows(&self, earlier: &Self) -> bool {
        self.names == earlier.names
            && self
                .epoch
                .checked_sub(earlier.epoch)
                .is_some_and(|steps| before(self.key, steps) == earlier.key)
    }
}

/// What there is to say about keys, as a message.
fn message(say: Say<'_>) -> Vec<u8> {
    hs_proto::within(PeerMessageSay::KEYS, &proto::Keys { say: Some(say) })
}

/// A key of another device's, as it is kept.
#[derive(Clone)]
struct Held {
    grant: Grant,
    /// The writer itself gave it, or it follows from one that it did. Any
    /// other may be made up by the member that gave it.
    sure: bool,
    /// Something could not be read with it.
    short: bool,
}

/// The key `steps` before one.
fn before(mut key: [u8; 32], steps: u16) -> [u8; 32] {
    for _ in 0..steps {
        // One block of the hash.
        key = sha256(&[b"home-safe/before/v1", &key]);
    }
    key
}

/// A name as holders see it: they cannot tell what it is, nor try names out.
fn hidden(names: &[u8; 32], what: &[u8], name: &[u8]) -> Key {
    hmac_sha256(names, &[what, name])
}

fn item_key(key: &[u8; 32], salt: &[u8], branch: &Key, item: &Key) -> SymmetricKey {
    let mut label = Vec::with_capacity(4 + 64);
    label.extend_from_slice(b"item");
    label.extend_from_slice(branch);
    label.extend_from_slice(item);
    Prk::extract(salt, &[key]).key(&label)
}

fn short(who: &[u8; 32]) -> Member {
    who[..8].try_into().expect("eight bytes")
}

/// Keys being asked for.
struct Asking {
    writer: Member,
    again_at: u64,
    /// Who has been asked, one after the other.
    tried: Vec<Member>,
}

/// Something of these to keep in flash.
pub(crate) enum Keep {
    /// Which key is in use, and who may have it.
    Mine(Vec<u8>),
    /// Another device's.
    Theirs(Vec<u8>),
}

/// What became of opening an item of another device's.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Opened {
    Plain(Vec<u8>),
    /// Its key is being asked for.
    NotYet,
    /// Nobody there has it.
    NoKey,
    /// It is not for this device.
    NotForMe,
}

/// The keys to a device's data, and to that of its group.
pub(crate) struct Keys {
    me: [u8; 32],
    root: SymmetricKey,
    entropy: fn(&mut [u8]),
    /// Random, and another one in each fleet, or if what is in flash is lost:
    /// all keys are others then, so that one that somebody still has from
    /// before is of no use.
    age: [u8; AGE],
    /// The number of the key in use, and that key once it was needed. Past
    /// [`LAST`] there is none.
    epoch: u16,
    key: OnceCell<[u8; 32]>,
    /// Who may have it: those of the group since it came into use.
    given: Vec<Member>,
    /// The newest revocations there have been.
    revoked: u64,
    /// What the group was last looked at under; `None` inside: no fleet.
    under: Option<Option<Under>>,
    /// The members there are now, without this device.
    group: Vec<Member>,
    /// Those of the group that may not read what is shared, as an admin said: they get no
    /// keys, as if they were not in it, and the others still read what they write.
    withheld: Vec<Member>,
    grants: Vec<Held>,
    asking: Vec<Asking>,
    /// Whose keys nobody had, until when that counts.
    failed: Vec<(Member, u64)>,
    collect_at: u64,
    collect_every: u64,
    /// Members linked with the last time.
    there: Vec<Member>,
    /// This device's key is new, and nobody has been told.
    fresh: bool,
    /// This device's part is in flash, or on its way there.
    begun: bool,
    keep: Vec<Keep>,
    outbox: Vec<(Fingerprint, Vec<u8>)>,
}

impl Keys {
    pub(crate) fn new(root: &[u8; 32], me: Fingerprint, entropy: fn(&mut [u8])) -> Self {
        let mut age = [0; AGE];
        entropy(&mut age);
        Self {
            me: me.0,
            root: Prk::extract(b"home-safe/audience/v1", &[root]).key(b"root"),
            entropy,
            age,
            epoch: 0,
            key: OnceCell::new(),
            given: Vec::new(),
            revoked: 0,
            under: None,
            group: Vec::new(),
            withheld: Vec::new(),
            grants: Vec::new(),
            asking: Vec::new(),
            failed: Vec::new(),
            collect_at: 0,
            collect_every: COLLECT,
            there: Vec::new(),
            fresh: false,
            begun: false,
            keep: Vec::new(),
            outbox: Vec::new(),
        }
    }

    fn secret(&self, label: &[u8]) -> [u8; 32] {
        *Prk::extract(&self.age, &[self.root.expose()])
            .key(label)
            .expose()
    }

    /// What names of this device's data are hidden with.
    fn names(&self, audience: Audience) -> [u8; 32] {
        self.secret(match audience {
            Audience::Group => b"group names",
            _ => b"device names",
        })
    }

    /// This device's key for the group: the last there was, if there are no
    /// more. Thousands of hashes for a new one, so it is kept.
    fn group_key(&self) -> (u16, [u8; 32]) {
        let epoch = self.epoch.min(LAST);
        let make = || before(self.secret(b"group"), LAST - epoch);
        (epoch, *self.key.get_or_init(make))
    }

    /// Whether anything can be written for an audience.
    pub(crate) fn can_seal(&self, audience: Audience) -> bool {
        audience != Audience::Group || self.epoch <= LAST
    }

    /// What a branch of this device's is known by to others.
    pub(crate) fn branch(&self, audience: Audience, name: &[u8]) -> Key {
        match audience {
            Audience::Fleet => hs_proof::checkpoint::branch_of(name),
            _ => hidden(&self.names(audience), b"branch", name),
        }
    }

    /// And items in it.
    pub(crate) fn items(&self, audience: Audience) -> impl Fn(&[u8]) -> Key + use<> {
        let names = (audience != Audience::Fleet).then(|| self.names(audience));
        move |name| match &names {
            Some(names) => hidden(names, b"item", name),
            None => hs_proof::key_of(name),
        }
    }

    /// Encrypts an item of this device's for its audience.
    pub(crate) fn seal(
        &mut self,
        audience: Audience,
        branch: &Key,
        item: &Key,
        mut plain: Vec<u8>,
    ) -> Vec<u8> {
        let (epoch, key) = match audience {
            Audience::Fleet => return plain,
            Audience::Device => (0, self.secret(b"device")),
            Audience::Group => self.group_key(),
        };
        let mut out = Vec::with_capacity(SEALED + plain.len());
        out.extend_from_slice(&epoch.to_be_bytes());
        // A key of its own for each, so there is no number to use twice.
        let mut salt = [0; SALT];
        (self.entropy)(&mut salt);
        out.extend_from_slice(&salt);
        let key = item_key(&key, &salt, branch, item);
        let tag = seal(&key, 0, &self.me, &mut plain);
        out.extend_from_slice(&plain);
        out.extend_from_slice(&tag);
        out
    }

    /// Opens items of one of this device's branches.
    pub(crate) fn opener(
        &self,
        audience: Audience,
        branch: Key,
    ) -> impl Fn(&Key, &[u8]) -> Option<Vec<u8>> + use<> {
        let me = self.me;
        let key = match audience {
            Audience::Fleet => None,
            Audience::Device => Some((0, self.secret(b"device"))),
            Audience::Group => Some(self.group_key()),
        };
        move |item, sealed| match &key {
            None => Some(sealed.to_vec()),
            Some((epoch, key)) => open_item(&me, *epoch, key, &branch, item, sealed),
        }
    }

    // ---- The group ----

    /// Who gets no keys though they are of the group.
    pub(crate) fn withhold(&mut self, from: Vec<Member>) {
        if self.withheld != from {
            self.withheld = from;
            // It is looked at anew.
            self.under = None;
        }
    }

    /// Sees who is in the group now. If somebody is not any more, the next key
    /// comes into use.
    pub(crate) fn settle(&mut self, fleet: Option<&Fleet>) {
        let under = fleet.map(Under::of);
        if self.under == Some(under) {
            return;
        }
        self.under = Some(under);
        let me = short(&self.me);
        let mut group: Vec<Member> = fleet
            .and_then(|fleet| fleet.roster.as_ref())
            .map(|roster| roster.deciders().map(|member| member.0).collect())
            .unwrap_or_default();
        if !group.contains(&me) {
            // One that is not in its own roster is in no group, nor one that only helps.
            group.clear();
        }
        if crate::access::ON {
            group.retain(|member| !self.withheld.contains(member));
        }
        let mut newer = false;
        if let Some(fleet) = fleet {
            let list = &fleet.revocations;
            group.retain(|member| {
                *member != me && !list.revoked.iter().any(|r| short(&r.0) == *member)
            });
            if list.serial < self.revoked {
                // It has forgotten the newest list. Who had the key could
                // stay; of anybody else it does not know.
                group.retain(|member| self.given.contains(member));
            }
            newer = list.serial > self.revoked;
            self.revoked = self.revoked.max(list.serial);
        }
        // The list may void cards by their age, which nothing here shows.
        let left = newer && !self.given.is_empty()
            || self.given.iter().any(|member| !group.contains(member));
        if left {
            self.epoch = self.epoch.saturating_add(1).min(LAST + 1);
            self.key = OnceCell::new();
            self.fresh = true;
        }
        if left || newer || group.len() != self.given.len() {
            self.given.clone_from(&group);
            self.begun = false;
            self.begin();
        }
        self.group = group;
        let mut asking = core::mem::take(&mut self.asking);
        asking.retain(|asking| self.writes_for_it(&asking.writer));
        self.asking = asking;
        self.failed.clear();
        self.collect_soon();
    }

    fn collect_soon(&mut self) {
        self.collect_at = 0;
        self.collect_every = COLLECT;
    }

    fn in_group(&self, who: &Member) -> bool {
        self.group.contains(who)
    }

    /// Whether this device reads what that one writes for the group.
    fn writes_for_it(&self, who: &Member) -> bool {
        self.in_group(who)
            || crate::access::ON && !self.group.is_empty() && self.withheld.contains(who)
    }

    fn knows(&self) -> Option<Under> {
        self.under.flatten()
    }

    /// What a branch of another device's, and an item in it, are known by.
    pub(crate) fn theirs(
        &mut self,
        now: u64,
        writer: &[u8; 32],
        branch: &[u8],
        item: &[u8],
    ) -> Result<[Key; 2], Opened> {
        match self.grants.iter().find(|held| held.grant.writer == *writer) {
            Some(held) => Ok([
                hidden(&held.grant.names, b"branch", branch),
                hidden(&held.grant.names, b"item", item),
            ]),
            None => Err(self.want(now, short(writer))),
        }
    }

    /// Opens an item of another device's. If that takes another key than is
    /// there, it is asked for.
    pub(crate) fn open_theirs(
        &mut self,
        now: u64,
        writer: &[u8; 32],
        branch: &Key,
        item: &Key,
        sealed: &[u8],
    ) -> Opened {
        if let Some(held) = self.grants.iter_mut().find(|h| h.grant.writer == *writer) {
            let grant = &held.grant;
            if let Some(plain) = open_item(writer, grant.epoch, &grant.key, branch, item, sealed) {
                return Opened::Plain(plain);
            }
            held.short = true;
        }
        self.want(now, short(writer))
    }

    /// Nothing was found under the names that another device's key gives.
    /// They may be made up.
    pub(crate) fn not_found(&mut self, now: u64, writer: &[u8; 32]) {
        if let Some(held) = self.grants.iter_mut().find(|h| h.grant.writer == *writer)
            && !held.sure
        {
            held.short = true;
            self.want(now, short(writer));
        }
    }

    /// Asks for the key to what a device writes for the group.
    fn want(&mut self, now: u64, writer: Member) -> Opened {
        if !self.writes_for_it(&writer) {
            return Opened::NotForMe;
        }
        if self
            .failed
            .iter()
            .any(|(w, until)| *w == writer && *until > now)
        {
            return Opened::NoKey;
        }
        if !self.asking.iter().any(|asking| asking.writer == writer) {
            self.asking.push(Asking {
                writer,
                again_at: 0,
                tried: Vec::new(),
            });
        }
        Opened::NotYet
    }

    /// Asks and tells the devices there are links with (`up`) what there is
    /// to. `saved`: who has had this device's key is in flash.
    pub(crate) fn tick(&mut self, now: u64, up: &[Fingerprint], saved: bool) {
        let up: Vec<(Member, Fingerprint)> = up
            .iter()
            .map(|peer| (short(&peer.0), *peer))
            .filter(|(member, _)| self.writes_for_it(member))
            .collect();
        if up.iter().any(|(member, _)| !self.there.contains(member)) {
            self.collect_soon();
        }
        self.there = up.iter().map(|(member, _)| *member).collect();
        if saved && core::mem::take(&mut self.fresh) {
            for (member, peer) in &up {
                if self.in_group(member) {
                    self.give_mine(*peer);
                }
            }
        }
        if now >= self.collect_at {
            self.collect_at = now + self.collect_every;
            self.collect_every = (2 * self.collect_every).min(COLLECT_SELDOM);
            let under = self.knows();
            let missing: Vec<Member> = self
                .group
                .iter()
                .chain(self.withheld.iter().filter(|_| crate::access::ON))
                .filter(|member| {
                    let held = self
                        .grants
                        .iter()
                        .find(|h| short(&h.grant.writer) == **member);
                    held.is_none_or(|held| held.short || Some(held.grant.under) != under)
                })
                .copied()
                .collect();
            if !up.is_empty() {
                for member in missing {
                    self.want(now, member);
                }
            }
        }
        self.failed.retain(|(_, until)| *until > now);
        let mut asking = core::mem::take(&mut self.asking);
        asking.retain_mut(|asking| {
            if now < asking.again_at {
                return true;
            }
            asking.again_at = now + ASK_AGAIN;
            // The writer first, twice; then everybody else, once.
            let times = asking.tried.iter().filter(|m| **m == asking.writer).count();
            let next = up
                .iter()
                .find(|(member, _)| *member == asking.writer && times < 2)
                .or_else(|| up.iter().find(|(member, _)| !asking.tried.contains(member)));
            let Some((member, peer)) = next else {
                self.failed.push((asking.writer, now + GIVE_UP_FOR));
                return false;
            };
            self.outbox.push((*peer, message(Say::Ask(&asking.writer))));
            asking.tried.push(*member);
            true
        });
        self.asking = asking;
    }

    /// When to call [`Keys::tick`], if there is a group.
    pub(crate) fn next_due(&self, saved: bool) -> Option<u64> {
        if self.group.is_empty() {
            return None;
        }
        if self.fresh && saved {
            return Some(0);
        }
        let asking = self.asking.iter().map(|asking| asking.again_at);
        asking.chain([self.collect_at]).min()
    }

    fn give_mine(&mut self, to: Fingerprint) {
        let Some(under) = self.knows().filter(|_| self.epoch <= LAST) else {
            return;
        };
        let (epoch, key) = self.group_key();
        let grant = Grant {
            writer: self.me,
            under,
            epoch,
            names: self.names(Audience::Group),
            key,
        };
        self.give(to, &grant);
    }

    fn give(&mut self, to: Fingerprint, grant: &Grant) {
        self.outbox.push((to, message(Say::Give(grant.tell()))));
    }

    /// What a member of the group says about keys. `saved` as for
    /// [`Keys::tick`].
    pub(crate) fn receive(&mut self, from: Fingerprint, message: &[u8], saved: bool) {
        let from_is = short(&from.0);
        let Some(under) = self.knows().filter(|_| self.writes_for_it(&from_is)) else {
            return;
        };
        match proto::Keys::decode(message).and_then(|keys| keys.say) {
            // Not for one that is not to read.
            Some(Say::Ask(_)) if !self.in_group(&from_is) => {}
            Some(Say::Ask(writer)) => {
                let Ok(writer) = Member::try_from(writer) else {
                    return;
                };
                if writer == short(&self.me) {
                    if saved {
                        self.give_mine(from);
                    }
                } else if self.in_group(&writer)
                    && let Some(held) = self
                        .grants
                        .iter()
                        .find(|held| short(&held.grant.writer) == writer)
                        .filter(|held| under.covers(&held.grant.under))
                {
                    let grant = held.grant.clone();
                    self.give(from, &grant);
                }
            }
            Some(Say::Give(grant)) => {
                if let Some(grant) = Grant::told(&grant)
                    && under.covers(&grant.under)
                    && self.writes_for_it(&short(&grant.writer))
                {
                    self.given(from, grant);
                }
            }
            None => {}
        }
    }

    fn given(&mut self, from: Fingerprint, grant: Grant) {
        let writer = short(&grant.writer);
        let itself = grant.writer == from.0;
        if !itself && !self.asking.iter().any(|asking| asking.writer == writer) {
            return;
        }
        let old = self
            .grants
            .iter()
            .position(|held| held.grant.writer == grant.writer);
        let mut sure = itself;
        if let Some(old) = old {
            let held = &self.grants[old];
            let follows = grant.follows(&held.grant);
            let changes = held.grant != grant;
            let better = if itself {
                changes || !held.sure
            } else {
                changes && (follows || held.short && !held.sure)
            };
            if !better {
                return;
            }
            sure |= held.sure && follows;
            self.grants.swap_remove(old);
        }
        if self.grants.len() >= GRANTS {
            let gone = self
                .grants
                .iter()
                .position(|held| !self.in_group(&short(&held.grant.writer)));
            self.grants.swap_remove(gone.unwrap_or(0));
        }
        self.asking.retain(|asking| asking.writer != writer);
        self.failed.retain(|(failed, _)| *failed != writer);
        let held = Held {
            grant,
            sure,
            short: false,
        };
        self.keep.push(Keep::Theirs(theirs(&held)));
        self.grants.push(held);
    }

    pub(crate) fn poll(&mut self) -> Option<(Fingerprint, Vec<u8>)> {
        self.outbox.pop()
    }

    // ---- In flash ----

    /// What there is to keep since the last time, in this order.
    pub(crate) fn take_new(&mut self) -> Vec<Keep> {
        core::mem::take(&mut self.keep)
    }

    fn mine(&self) -> Vec<u8> {
        let mut out = self.age.to_vec();
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.revoked.to_be_bytes());
        for member in &self.given {
            out.extend_from_slice(member);
        }
        out
    }

    /// All of it, for a new snapshot.
    pub(crate) fn all(&self) -> impl Iterator<Item = Keep> + '_ {
        let grants = self.grants.iter().map(|held| Keep::Theirs(theirs(held)));
        core::iter::once(Keep::Mine(self.mine())).chain(grants)
    }

    /// Something is about to be encrypted: what it takes to read it again is to be
    /// in flash before. Until then there is nothing there.
    pub(crate) fn begin(&mut self) {
        if !self.begun {
            self.begun = true;
            let mine = self.mine();
            self.keep.push(Keep::Mine(mine));
        }
    }

    /// Reads one back.
    pub(crate) fn restore_mine(&mut self, bytes: &[u8]) {
        if let Some((age, rest)) = bytes.split_first_chunk::<AGE>()
            && let Some((epoch, rest)) = rest.split_first_chunk::<2>()
            && let Some((revoked, members)) = rest.split_first_chunk::<8>()
        {
            self.begun = true;
            self.age = *age;
            self.epoch = u16::from_be_bytes(*epoch);
            self.key = OnceCell::new();
            self.revoked = u64::from_be_bytes(*revoked);
            self.given = members.as_chunks::<8>().0.to_vec();
            self.under = None;
        }
    }

    pub(crate) fn restore_theirs(&mut self, bytes: &[u8]) {
        if let Some((&[sure], bytes)) = bytes.split_first_chunk::<1>()
            && let Some(grant) = Grant::read(bytes)
        {
            self.grants.retain(|held| held.grant.writer != grant.writer);
            self.grants.push(Held {
                grant,
                sure: sure == 1,
                short: false,
            });
        }
    }

    /// The device is in another fleet: others' keys are not for it any more,
    /// and it has new ones itself.
    pub(crate) fn forget(&mut self) {
        (self.entropy)(&mut self.age);
        self.epoch = 0;
        self.key = OnceCell::new();
        self.revoked = 0;
        self.given.clear();
        self.under = None;
        self.group.clear();
        self.grants.clear();
        self.asking.clear();
        self.failed.clear();
        self.keep.clear();
        self.outbox.clear();
    }
}

fn theirs(held: &Held) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + GRANT);
    out.push(u8::from(held.sure));
    held.grant.encode(&mut out);
    out
}

fn open_item(
    writer: &[u8; 32],
    epoch: u16,
    key: &[u8; 32],
    branch: &Key,
    item: &Key,
    sealed: &[u8],
) -> Option<Vec<u8>> {
    let (head, rest) = sealed.split_first_chunk::<2>()?;
    let (salt, rest) = rest.split_first_chunk::<SALT>()?;
    let (bytes, tag) = rest.split_last_chunk::<TAG_LEN>()?;
    let steps = epoch.checked_sub(u16::from_be_bytes(*head))?;
    let key = before(*key, steps);
    let mut plain = bytes.to_vec();
    open(
        &item_key(&key, salt, branch, item),
        0,
        writer,
        &mut plain,
        tag,
    )
    .ok()?;
    Some(plain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fleet::CellRoster;

    /// What the message is about keys.
    fn inner(message: &[u8]) -> &[u8] {
        match proto::PeerMessage::decode(message).and_then(|message| message.say) {
            Some(PeerMessageSay::Keys(keys)) => keys,
            other => panic!("{other:?}"),
        }
    }

    fn entropy(out: &mut [u8]) {
        out.fill(7);
    }

    fn who(i: u8) -> Fingerprint {
        Fingerprint([i; 32])
    }

    fn keys(i: u8) -> Keys {
        Keys::new(&[i; 32], who(i), entropy)
    }

    /// What a member knows of its fleet: the roster's number and members, and
    /// who has been sent away.
    fn fleet(serial: u64, members: &[u8], revoked: &[u8]) -> Fleet {
        let owner = hs_card::FleetKey::from_seed(&[9; 32]);
        let card = hs_card::Card {
            identity: who(1),
            transport: [0; 64],
            signer: [0; 32],
            cell: 1,
            issued: 1,
        };
        let card = owner.sign_card(&card);
        let public = owner.public();
        let mut fleet = Fleet::new(public.as_bytes(), &card, &who(1), &[0; 64], None).unwrap();
        fleet.roster = Some(CellRoster {
            serial,
            members: members
                .iter()
                .map(|i| hs_cluster::Replica([*i; 8]))
                .collect(),
            helpers: Vec::new(),
        });
        fleet.revocations.serial = revoked.len() as u64;
        fleet.revocations.revoked = revoked.iter().map(|i| who(*i)).collect();
        fleet
    }

    /// Lets some of them talk until there is nothing to say.
    fn talk(now: u64, all: &mut [&mut Keys]) {
        let up: Vec<_> = all.iter().map(|keys| Fingerprint(keys.me)).collect();
        for keys in all.iter_mut() {
            let me = keys.me;
            let others: Vec<_> = up.iter().filter(|peer| peer.0 != me).copied().collect();
            keys.tick(now, &others, true);
        }
        while let Some((from, (to, message))) = all
            .iter_mut()
            .find_map(|keys| Some((Fingerprint(keys.me), keys.poll()?)))
        {
            if let Some(there) = all.iter_mut().find(|keys| keys.me == to.0) {
                there.receive(from, inner(&message), true);
            }
        }
    }

    /// The first one's item "one" in its branch "jobs".
    fn place(a: &Keys) -> [Key; 2] {
        let group = Audience::Group;
        [a.branch(group, b"jobs"), a.items(group)(b"one")]
    }

    fn write(a: &mut Keys, value: &[u8]) -> Vec<u8> {
        let [branch, item] = place(a);
        a.seal(Audience::Group, &branch, &item, value.to_vec())
    }

    /// Somebody else reads it.
    fn read(now: u64, keys: &mut Keys, a: &Keys, sealed: &[u8]) -> Opened {
        match keys.theirs(now, &a.me, b"jobs", b"one") {
            Ok([branch, item]) => keys.open_theirs(now, &a.me, &branch, &item, sealed),
            Err(why) => why,
        }
    }

    fn plain(value: &[u8]) -> Opened {
        Opened::Plain(value.to_vec())
    }

    #[test]
    fn whoever_leaves_reads_what_there_was_and_nothing_after() {
        let (mut a, mut b, mut c) = (keys(1), keys(2), keys(3));
        let three = fleet(1, &[1, 2, 3], &[]);
        for keys in [&mut a, &mut b, &mut c] {
            keys.settle(Some(&three));
        }
        let first = write(&mut a, b"first");
        assert!(!first.windows(5).any(|w| w == b"first"), "it is encrypted");
        assert_eq!(read(0, &mut b, &a, &first), Opened::NotYet);
        talk(0, &mut [&mut a, &mut b, &mut c]);
        assert_eq!(read(0, &mut b, &a, &first), plain(b"first"));
        assert_eq!(read(0, &mut c, &a, &first), plain(b"first"));
        let [branch, item] = place(&a);
        assert!(
            a.opener(Audience::Group, item)(&branch, &first).is_none(),
            "it is of no use anywhere else"
        );

        // The third leaves, as the first knows and nobody else yet.
        let two = fleet(2, &[1, 2], &[]);
        a.settle(Some(&two));
        let second = write(&mut a, b"second");
        talk(5_000, &mut [&mut a, &mut b, &mut c]);
        assert_ne!(read(5_000, &mut c, &a, &second), plain(b"second"));
        // The second does not take the new key until it knows too: it could
        // hand it on.
        assert_eq!(read(5_000, &mut b, &a, &second), Opened::NotYet);
        assert_eq!(b.grants[0].grant.epoch, 0);
        b.settle(Some(&two));
        for now in [10_000, 20_000, 30_000] {
            talk(now, &mut [&mut a, &mut b, &mut c]);
        }
        assert_eq!(read(30_000, &mut b, &a, &second), plain(b"second"));
        assert_eq!(read(30_000, &mut b, &a, &first), plain(b"first"));
        assert_ne!(read(30_000, &mut c, &a, &second), plain(b"second"));
        assert_eq!(read(30_000, &mut c, &a, &first), plain(b"first"));

        // A new one, while the writer is off, has the key from the second.
        let mut d = keys(4);
        let new = fleet(3, &[1, 2, 4], &[]);
        b.settle(Some(&new));
        d.settle(Some(&new));
        talk(40_000, &mut [&mut b, &mut d]);
        assert_eq!(read(40_000, &mut d, &a, &second), plain(b"second"));
        assert!(
            !d.grants
                .iter()
                .any(|held| held.sure && held.grant.writer == a.me)
        );

        // Sent away altogether: the same, as soon as the writer knows.
        let away = fleet(3, &[1, 2, 4], &[4]);
        a.settle(Some(&new));
        a.settle(Some(&away));
        let third = write(&mut a, b"third");
        b.settle(Some(&away));
        talk(50_000, &mut [&mut a, &mut b, &mut d]);
        assert_ne!(read(50_000, &mut d, &a, &third), plain(b"third"));
        assert_eq!(read(50_000, &mut b, &a, &third), plain(b"third"));

        // After a restart it is the same key, and one that was sent away stays
        // so even if the list of those is lost.
        let mut again = keys(1);
        for kept in a.all() {
            match kept {
                Keep::Mine(bytes) => again.restore_mine(&bytes),
                Keep::Theirs(bytes) => again.restore_theirs(&bytes),
            }
        }
        again.settle(Some(&new));
        assert_eq!((again.epoch, again.given.len()), (a.epoch, 1));
        again.settle(Some(&away));
        assert_eq!(again.epoch, a.epoch);
        let open = again.opener(Audience::Group, branch);
        assert_eq!(open(&item, &first).unwrap(), b"first");
        // Out of the fleet: the next key again.
        again.settle(None);
        assert_eq!(again.epoch, a.epoch + 1);
    }

    #[test]
    fn what_is_for_the_device_alone_is_so() {
        let mut a = keys(1);
        let device = Audience::Device;
        let (branch, item) = (a.branch(device, b"jobs"), a.items(device)(b"one"));
        let sealed = a.seal(device, &branch, &item, b"mine".to_vec());
        assert_eq!(a.opener(device, branch)(&item, &sealed).unwrap(), b"mine");
        assert!(a.opener(Audience::Group, branch)(&item, &sealed).is_none());
        assert_ne!(branch, a.branch(Audience::Group, b"jobs"));
        assert!(keys(2).opener(device, branch)(&item, &sealed).is_none());
    }

    #[test]
    fn a_made_up_key_gives_way_to_the_writers() {
        let (mut a, mut b, mut c) = (keys(1), keys(2), keys(3));
        let three = fleet(1, &[1, 2, 3], &[]);
        for keys in [&mut a, &mut b, &mut c] {
            keys.settle(Some(&three));
        }
        let sealed = write(&mut a, b"first");
        let made_up = |names| Held {
            grant: Grant {
                writer: who(1).0,
                under: Under::of(&three),
                epoch: 9,
                names,
                key: [0; 32],
            },
            sure: true,
            short: false,
        };
        c.grants.push(made_up(a.names(Audience::Group)));
        // The writer is off, and the third says what it likes.
        talk(0, &mut [&mut b, &mut c]);
        assert_eq!(read(0, &mut b, &a, &sealed), Opened::NotYet);
        assert!(!b.grants[0].sure);
        // Then the writer is there.
        talk(5_000, &mut [&mut a, &mut b, &mut c]);
        assert_eq!(read(5_000, &mut b, &a, &sealed), plain(b"first"));
        // From then on nobody else can put another in its place, asked or
        // not.
        b.want(5_000, short(&a.me));
        c.grants.clear();
        c.grants.push(made_up([1; 32]));
        talk(20_000, &mut [&mut b, &mut c]);
        assert_eq!(read(20_000, &mut b, &a, &sealed), plain(b"first"));
    }

    #[test]
    fn in_another_fleet_all_keys_are_new() {
        fn counting(out: &mut [u8]) {
            use core::sync::atomic::{AtomicU8, Ordering};
            static NEXT: AtomicU8 = AtomicU8::new(0);
            out.fill(NEXT.fetch_add(1, Ordering::Relaxed));
        }
        let mut a = Keys::new(&[1; 32], who(1), counting);
        a.settle(Some(&fleet(1, &[1, 2], &[])));
        let (names, key) = (a.names(Audience::Group), a.group_key());
        a.forget();
        a.settle(Some(&fleet(1, &[1, 2], &[])));
        assert_ne!(a.names(Audience::Group), names);
        assert_ne!(a.group_key(), key);
    }

    #[test]
    fn with_no_keys_left_nothing_is_written_for_the_group() {
        let mut a = keys(1);
        a.epoch = LAST;
        a.settle(Some(&fleet(1, &[1, 2], &[])));
        assert!(a.can_seal(Audience::Group));
        a.settle(Some(&fleet(2, &[1], &[])));
        assert!(!a.can_seal(Audience::Group));
        assert!(a.can_seal(Audience::Device));
        a.settle(Some(&fleet(3, &[1, 2], &[])));
        a.tick(0, &[who(2)], true);
        let asks = |message: &[u8]| {
            let keys = proto::Keys::decode(inner(message)).unwrap();
            matches!(keys.say, Some(Say::Ask(_)))
        };
        assert!(a.poll().is_none_or(|(_, message)| asks(&message)));
    }
}
