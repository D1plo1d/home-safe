//! Made from proto/app.proto by `cargo run -p hs-proto-gen`: change that, not this.

#![allow(missing_docs, clippy::all, unused_imports, unused_mut)]

use alloc::vec::Vec;

use crate::{Fields, Message, Repeated, Value, begin, end, put_bytes, put_length, put_u64, some_bytes, some_u64};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StandingState(pub u32);

impl StandingState {
    /// In no cell with others.
    pub const ALONE: Self = Self(0);
    /// Nothing can be decided now.
    pub const UNDECIDED: Self = Self(1);
    pub const DECIDES: Self = Self(2);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JobState(pub u32);

impl JobState {
    pub const OPEN: Self = Self(0);
    pub const CLAIMED: Self = Self(1);
    pub const DONE: Self = Self(2);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UpdatesState(pub u32);

impl UpdatesState {
    pub const IDLE: Self = Self(0);
    pub const FETCHING: Self = Self(1);
    pub const WAITING: Self = Self(2);
    pub const ON_TRIAL: Self = Self(3);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TailscaleState(pub u32);

impl TailscaleState {
    pub const OFF: Self = Self(0);
    pub const STARTING: Self = Self(1);
    pub const SIGN_IN: Self = Self(2);
    pub const JOINED: Self = Self(3);
    pub const TROUBLE: Self = Self(4);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status(pub u32);

impl Status {
    pub const OK: Self = Self(0);
    /// Not understood, or not something this device does.
    pub const BAD_REQUEST: Self = Self(1);
    pub const NOT_A_PROGRAM: Self = Self(2);
    /// The new program would not take the running one's state, which carries on.
    pub const STATE_REFUSED: Self = Self(3);
    pub const PROGRAM_FAILED: Self = Self(4);
    pub const NO_PROGRAM: Self = Self(5);
    /// Only the device's owner may ask that.
    pub const NOT_OWNER: Self = Self(6);
    pub const TOO_MANY: Self = Self(7);
    pub const NOT_FOUND: Self = Self(8);
    pub const TOO_LARGE: Self = Self(9);
    /// A signature that is not the right one, or a card for another device.
    pub const BAD_CARD: Self = Self(10);
    /// Answer.leader says who to ask, if the device knows.
    pub const NOT_LEADER: Self = Self(11);
    /// Someone else holds the job, or it is done: Answer.job.
    pub const TAKEN: Self = Self(12);
    /// Ask again shortly, for the same.
    pub const NOT_YET: Self = Self(13);
    pub const NOT_ALLOWED: Self = Self(14);
    pub const NOT_NEWER: Self = Self(15);
    pub const NO_UPDATES: Self = Self(16);
    /// The device has nowhere to keep data of its own.
    pub const NOT_KEPT: Self = Self(17);
    pub const UNREACHABLE: Self = Self(18);
    /// The item is for other devices than this one.
    pub const NOT_FOR_THIS: Self = Self(19);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct How(pub u32);

impl How {
    pub const REPORT: Self = Self(0);
    pub const ON: Self = Self(1);
    pub const OFF: Self = Self(2);
    pub const TOGGLE: Self = Self(3);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Channel(pub u32);

impl Channel {
    pub const STABLE: Self = Self(0);
    pub const BETA: Self = Self(1);
}

/// Who can read what a device writes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Audience(pub u32);

impl Audience {
    pub const THIS_DEVICE: Self = Self(0);
    pub const CELL: Self = Self(1);
    pub const FLEET: Self = Self(2);
}

/// What `Request::ask` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RequestAsk<'a> {
    /// The device and the web app that it serves: Answer.info.
    Info,
    /// That app: Answer.app.
    App,
    /// Reads or changes the switched output: Answer.output.
    Switch(How),
    /// Where the device can be reached: Answer.addresses.
    Addresses,
    /// Where the device says where it is: Answer.lookup.
    Lookup,
    /// Sets that, or clears it if it is empty. The owner only.
    SetLookup(Lookup<'a>),
    /// Which roots the device has: Answer.roots_version.
    Roots,
    /// Gives it others: Answer.roots_version. The owner only.
    SetRoots(&'a [u8]),
    /// Programs: Answer.programs.
    Programs,
    Install(Install<'a>),
    Follow(Channel),
    /// A request for the program that is running: Answer.called.
    Call(&'a [u8]),
    /// The devices of the fleet that this one knows where to find: Answer.peers.
    Peers,
    /// Who leads the cell: Answer.leader.
    Leader,
    /// Makes the device part of the owner's fleet. The owner only.
    JoinFleet(JoinFleet<'a>),
    /// The owner only.
    LeaveFleet,
    /// Signed by the fleet's key (crates/hs-card). The owner only.
    Revoke(&'a [u8]),
    /// Signed by the fleet's key (crates/hs-card). The owner only.
    Roster(&'a [u8]),
    /// The fingerprint of the key the device signs its data with: Answer.signer.
    Signer,
    /// How the cell stands with its records: Answer.standing.
    Standing,
    /// Goes on without the others: signed by the fleet's key. The owner only.
    CarryOn(&'a [u8]),
    /// Which of two goes on without the other: the first eight bytes of its
    /// identity. The owner only.
    GoesFirst(&'a [u8]),
    /// Shared data, by its key: Answer.value.
    Get(&'a [u8]),
    Set(Item<'a>),
    Delete(&'a [u8]),
    /// Everything whose key starts with this: Answer.items.
    List(&'a [u8]),
    /// Jobs, by their id. To the cell's leader.
    Post(Post<'a>),
    /// Answer.lease_until.
    Claim(&'a [u8]),
    /// Answer.lease_until.
    Renew(&'a [u8]),
    Done(&'a [u8]),
    Release(&'a [u8]),
    /// The device's own data.
    Write(Write<'a>),
    /// Answer.read.
    Read(Read<'a>),
    /// Answer.branches.
    Branches,
    /// Answer.items, as many as make a few kilobytes; none: that was all.
    Items(ItemsAfter<'a>),
    /// Takes a release, a record signed by the release key: Answer.wanted.
    UpdateRecord(&'a [u8]),
    /// Answer.wanted.
    UpdatePiece(UpdatePiece<'a>),
    /// Signed by the fleet's key. The owner only.
    UpdatePolicy(&'a [u8]),
    /// Where updates stand: Answer.updates.
    Updates,
    /// Answer.tailscale, for all three.
    Tailscale,
    /// The owner only.
    TailscaleOn(TailscaleOn<'a>),
    /// The owner only.
    TailscaleOff,
}

/// One request, on a stream of its own.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Request<'a> {
    /// `None`: nothing, or something that is not known.
    pub ask: Option<RequestAsk<'a>>,
}

impl<'a> Message<'a> for Request<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (16, Value::Bytes(_)) => m.ask = Some(RequestAsk::Info),
                (17, Value::Bytes(_)) => m.ask = Some(RequestAsk::App),
                (18, Value::Number(v)) => m.ask = Some(RequestAsk::Switch(How(v as u32))),
                (19, Value::Bytes(_)) => m.ask = Some(RequestAsk::Addresses),
                (20, Value::Bytes(_)) => m.ask = Some(RequestAsk::Lookup),
                (21, Value::Bytes(v)) => m.ask = Some(RequestAsk::SetLookup(Lookup::decode(v)?)),
                (22, Value::Bytes(_)) => m.ask = Some(RequestAsk::Roots),
                (23, Value::Bytes(v)) => m.ask = Some(RequestAsk::SetRoots(v)),
                (24, Value::Bytes(_)) => m.ask = Some(RequestAsk::Programs),
                (25, Value::Bytes(v)) => m.ask = Some(RequestAsk::Install(Install::decode(v)?)),
                (26, Value::Number(v)) => m.ask = Some(RequestAsk::Follow(Channel(v as u32))),
                (27, Value::Bytes(v)) => m.ask = Some(RequestAsk::Call(v)),
                (32, Value::Bytes(_)) => m.ask = Some(RequestAsk::Peers),
                (33, Value::Bytes(_)) => m.ask = Some(RequestAsk::Leader),
                (34, Value::Bytes(v)) => m.ask = Some(RequestAsk::JoinFleet(JoinFleet::decode(v)?)),
                (35, Value::Bytes(_)) => m.ask = Some(RequestAsk::LeaveFleet),
                (36, Value::Bytes(v)) => m.ask = Some(RequestAsk::Revoke(v)),
                (37, Value::Bytes(v)) => m.ask = Some(RequestAsk::Roster(v)),
                (38, Value::Bytes(_)) => m.ask = Some(RequestAsk::Signer),
                (39, Value::Bytes(_)) => m.ask = Some(RequestAsk::Standing),
                (40, Value::Bytes(v)) => m.ask = Some(RequestAsk::CarryOn(v)),
                (41, Value::Bytes(v)) => m.ask = Some(RequestAsk::GoesFirst(v)),
                (48, Value::Bytes(v)) => m.ask = Some(RequestAsk::Get(v)),
                (49, Value::Bytes(v)) => m.ask = Some(RequestAsk::Set(Item::decode(v)?)),
                (50, Value::Bytes(v)) => m.ask = Some(RequestAsk::Delete(v)),
                (51, Value::Bytes(v)) => m.ask = Some(RequestAsk::List(v)),
                (52, Value::Bytes(v)) => m.ask = Some(RequestAsk::Post(Post::decode(v)?)),
                (53, Value::Bytes(v)) => m.ask = Some(RequestAsk::Claim(v)),
                (54, Value::Bytes(v)) => m.ask = Some(RequestAsk::Renew(v)),
                (55, Value::Bytes(v)) => m.ask = Some(RequestAsk::Done(v)),
                (56, Value::Bytes(v)) => m.ask = Some(RequestAsk::Release(v)),
                (64, Value::Bytes(v)) => m.ask = Some(RequestAsk::Write(Write::decode(v)?)),
                (65, Value::Bytes(v)) => m.ask = Some(RequestAsk::Read(Read::decode(v)?)),
                (66, Value::Bytes(_)) => m.ask = Some(RequestAsk::Branches),
                (67, Value::Bytes(v)) => m.ask = Some(RequestAsk::Items(ItemsAfter::decode(v)?)),
                (72, Value::Bytes(v)) => m.ask = Some(RequestAsk::UpdateRecord(v)),
                (73, Value::Bytes(v)) => m.ask = Some(RequestAsk::UpdatePiece(UpdatePiece::decode(v)?)),
                (74, Value::Bytes(v)) => m.ask = Some(RequestAsk::UpdatePolicy(v)),
                (75, Value::Bytes(_)) => m.ask = Some(RequestAsk::Updates),
                (80, Value::Bytes(_)) => m.ask = Some(RequestAsk::Tailscale),
                (81, Value::Bytes(v)) => m.ask = Some(RequestAsk::TailscaleOn(TailscaleOn::decode(v)?)),
                (82, Value::Bytes(_)) => m.ask = Some(RequestAsk::TailscaleOff),
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self.ask {
            None => {}
            Some(RequestAsk::Info) => put_length(out, 16, 0),
            Some(RequestAsk::App) => put_length(out, 17, 0),
            Some(RequestAsk::Switch(v)) => { put_u64(out, 18, u64::from(v.0)); }
            Some(RequestAsk::Addresses) => put_length(out, 19, 0),
            Some(RequestAsk::Lookup) => put_length(out, 20, 0),
            Some(RequestAsk::SetLookup(v)) => { let at = begin(out, 21); v.encode(out); end(out, at); }
            Some(RequestAsk::Roots) => put_length(out, 22, 0),
            Some(RequestAsk::SetRoots(v)) => { put_bytes(out, 23, v); }
            Some(RequestAsk::Programs) => put_length(out, 24, 0),
            Some(RequestAsk::Install(v)) => { let at = begin(out, 25); v.encode(out); end(out, at); }
            Some(RequestAsk::Follow(v)) => { put_u64(out, 26, u64::from(v.0)); }
            Some(RequestAsk::Call(v)) => { put_bytes(out, 27, v); }
            Some(RequestAsk::Peers) => put_length(out, 32, 0),
            Some(RequestAsk::Leader) => put_length(out, 33, 0),
            Some(RequestAsk::JoinFleet(v)) => { let at = begin(out, 34); v.encode(out); end(out, at); }
            Some(RequestAsk::LeaveFleet) => put_length(out, 35, 0),
            Some(RequestAsk::Revoke(v)) => { put_bytes(out, 36, v); }
            Some(RequestAsk::Roster(v)) => { put_bytes(out, 37, v); }
            Some(RequestAsk::Signer) => put_length(out, 38, 0),
            Some(RequestAsk::Standing) => put_length(out, 39, 0),
            Some(RequestAsk::CarryOn(v)) => { put_bytes(out, 40, v); }
            Some(RequestAsk::GoesFirst(v)) => { put_bytes(out, 41, v); }
            Some(RequestAsk::Get(v)) => { put_bytes(out, 48, v); }
            Some(RequestAsk::Set(v)) => { let at = begin(out, 49); v.encode(out); end(out, at); }
            Some(RequestAsk::Delete(v)) => { put_bytes(out, 50, v); }
            Some(RequestAsk::List(v)) => { put_bytes(out, 51, v); }
            Some(RequestAsk::Post(v)) => { let at = begin(out, 52); v.encode(out); end(out, at); }
            Some(RequestAsk::Claim(v)) => { put_bytes(out, 53, v); }
            Some(RequestAsk::Renew(v)) => { put_bytes(out, 54, v); }
            Some(RequestAsk::Done(v)) => { put_bytes(out, 55, v); }
            Some(RequestAsk::Release(v)) => { put_bytes(out, 56, v); }
            Some(RequestAsk::Write(v)) => { let at = begin(out, 64); v.encode(out); end(out, at); }
            Some(RequestAsk::Read(v)) => { let at = begin(out, 65); v.encode(out); end(out, at); }
            Some(RequestAsk::Branches) => put_length(out, 66, 0),
            Some(RequestAsk::Items(v)) => { let at = begin(out, 67); v.encode(out); end(out, at); }
            Some(RequestAsk::UpdateRecord(v)) => { put_bytes(out, 72, v); }
            Some(RequestAsk::UpdatePiece(v)) => { let at = begin(out, 73); v.encode(out); end(out, at); }
            Some(RequestAsk::UpdatePolicy(v)) => { put_bytes(out, 74, v); }
            Some(RequestAsk::Updates) => put_length(out, 75, 0),
            Some(RequestAsk::Tailscale) => put_length(out, 80, 0),
            Some(RequestAsk::TailscaleOn(v)) => { let at = begin(out, 81); v.encode(out); end(out, at); }
            Some(RequestAsk::TailscaleOff) => put_length(out, 82, 0),
        }
    }
}

/// What `Answer::result` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AnswerResult<'a> {
    Info(Info<'a>),
    /// One HTML document.
    App(&'a [u8]),
    Output(bool),
    Addresses(Addresses<'a>),
    /// Empty: the device has none.
    Lookup(Lookup<'a>),
    /// Zero: the device has none.
    RootsVersion(u32),
    Programs(Programs<'a>),
    Called(&'a [u8]),
    Peers(Peers<'a>),
    Leader(Leader<'a>),
    /// 32 bytes, or none: the device signs nothing.
    Signer(&'a [u8]),
    Standing(Standing<'a>),
    Value(&'a [u8]),
    Items(Items<'a>),
    /// With TAKEN.
    Job(Job<'a>),
    /// Unix milliseconds.
    LeaseUntil(u64),
    /// With OK, or with NOT_FOUND: there is no such item.
    Read(ReadItem<'a>),
    Branches(Branches<'a>),
    /// The piece the device wants next. None: it has the whole release.
    Wanted(Wanted),
    Updates(Updates),
    Tailscale(Tailscale<'a>),
}

/// The answer to a request. An empty one says that it was done.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Answer<'a> {
    /// A device from before this file answers any request in it with the one byte
    /// 01, which is not a message.
    pub status: Status,
    /// `None`: nothing, or something that is not known.
    pub result: Option<AnswerResult<'a>>,
}

impl<'a> Message<'a> for Answer<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Number(v)) => m.status = Status(v as u32),
                (16, Value::Bytes(v)) => m.result = Some(AnswerResult::Info(Info::decode(v)?)),
                (17, Value::Bytes(v)) => m.result = Some(AnswerResult::App(v)),
                (18, Value::Number(v)) => m.result = Some(AnswerResult::Output(v != 0)),
                (19, Value::Bytes(v)) => m.result = Some(AnswerResult::Addresses(Addresses::decode(v)?)),
                (20, Value::Bytes(v)) => m.result = Some(AnswerResult::Lookup(Lookup::decode(v)?)),
                (22, Value::Number(v)) => m.result = Some(AnswerResult::RootsVersion(v as u32)),
                (24, Value::Bytes(v)) => m.result = Some(AnswerResult::Programs(Programs::decode(v)?)),
                (27, Value::Bytes(v)) => m.result = Some(AnswerResult::Called(v)),
                (32, Value::Bytes(v)) => m.result = Some(AnswerResult::Peers(Peers::decode(v)?)),
                (33, Value::Bytes(v)) => m.result = Some(AnswerResult::Leader(Leader::decode(v)?)),
                (38, Value::Bytes(v)) => m.result = Some(AnswerResult::Signer(v)),
                (39, Value::Bytes(v)) => m.result = Some(AnswerResult::Standing(Standing::decode(v)?)),
                (48, Value::Bytes(v)) => m.result = Some(AnswerResult::Value(v)),
                (51, Value::Bytes(v)) => m.result = Some(AnswerResult::Items(Items::decode(v)?)),
                (52, Value::Bytes(v)) => m.result = Some(AnswerResult::Job(Job::decode(v)?)),
                (53, Value::Number(v)) => m.result = Some(AnswerResult::LeaseUntil(v)),
                (65, Value::Bytes(v)) => m.result = Some(AnswerResult::Read(ReadItem::decode(v)?)),
                (66, Value::Bytes(v)) => m.result = Some(AnswerResult::Branches(Branches::decode(v)?)),
                (72, Value::Bytes(v)) => m.result = Some(AnswerResult::Wanted(Wanted::decode(v)?)),
                (75, Value::Bytes(v)) => m.result = Some(AnswerResult::Updates(Updates::decode(v)?)),
                (80, Value::Bytes(v)) => m.result = Some(AnswerResult::Tailscale(Tailscale::decode(v)?)),
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.status.0));
        match self.result {
            None => {}
            Some(AnswerResult::Info(v)) => { let at = begin(out, 16); v.encode(out); end(out, at); }
            Some(AnswerResult::App(v)) => { put_bytes(out, 17, v); }
            Some(AnswerResult::Output(v)) => { put_u64(out, 18, u64::from(v)); }
            Some(AnswerResult::Addresses(v)) => { let at = begin(out, 19); v.encode(out); end(out, at); }
            Some(AnswerResult::Lookup(v)) => { let at = begin(out, 20); v.encode(out); end(out, at); }
            Some(AnswerResult::RootsVersion(v)) => { put_u64(out, 22, u64::from(v)); }
            Some(AnswerResult::Programs(v)) => { let at = begin(out, 24); v.encode(out); end(out, at); }
            Some(AnswerResult::Called(v)) => { put_bytes(out, 27, v); }
            Some(AnswerResult::Peers(v)) => { let at = begin(out, 32); v.encode(out); end(out, at); }
            Some(AnswerResult::Leader(v)) => { let at = begin(out, 33); v.encode(out); end(out, at); }
            Some(AnswerResult::Signer(v)) => { put_bytes(out, 38, v); }
            Some(AnswerResult::Standing(v)) => { let at = begin(out, 39); v.encode(out); end(out, at); }
            Some(AnswerResult::Value(v)) => { put_bytes(out, 48, v); }
            Some(AnswerResult::Items(v)) => { let at = begin(out, 51); v.encode(out); end(out, at); }
            Some(AnswerResult::Job(v)) => { let at = begin(out, 52); v.encode(out); end(out, at); }
            Some(AnswerResult::LeaseUntil(v)) => { put_u64(out, 53, v); }
            Some(AnswerResult::Read(v)) => { let at = begin(out, 65); v.encode(out); end(out, at); }
            Some(AnswerResult::Branches(v)) => { let at = begin(out, 66); v.encode(out); end(out, at); }
            Some(AnswerResult::Wanted(v)) => { let at = begin(out, 72); v.encode(out); end(out, at); }
            Some(AnswerResult::Updates(v)) => { let at = begin(out, 75); v.encode(out); end(out, at); }
            Some(AnswerResult::Tailscale(v)) => { let at = begin(out, 80); v.encode(out); end(out, at); }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Info<'a> {
    pub output: bool,
    pub app_length: u32,
    /// SHA-256.
    pub app_hash: &'a [u8],
    pub name: &'a str,
}

impl<'a> Message<'a> for Info<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Number(v)) => m.output = v != 0,
                (2, Value::Number(v)) => m.app_length = v as u32,
                (3, Value::Bytes(v)) => m.app_hash = v,
                (4, Value::Bytes(v)) => m.name = crate::text(v)?,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.output));
        some_u64(out, 2, u64::from(self.app_length));
        some_bytes(out, 3, self.app_hash);
        some_bytes(out, 4, self.name.as_bytes());
    }
}

/// What `Address::host` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AddressHost<'a> {
    /// Such as greenhouse-1.local.
    Name(&'a str),
    /// Four bytes.
    Ipv4(&'a [u8]),
    /// Sixteen bytes.
    Ipv6(&'a [u8]),
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Address<'a> {
    pub port: u32,
    /// `None`: nothing, or something that is not known.
    pub host: Option<AddressHost<'a>>,
}

impl<'a> Message<'a> for Address<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Number(v)) => m.port = v as u32,
                (2, Value::Bytes(v)) => m.host = Some(AddressHost::Name(crate::text(v)?)),
                (3, Value::Bytes(v)) => m.host = Some(AddressHost::Ipv4(v)),
                (4, Value::Bytes(v)) => m.host = Some(AddressHost::Ipv6(v)),
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.port));
        match self.host {
            None => {}
            Some(AddressHost::Name(v)) => { put_bytes(out, 2, v.as_bytes()); }
            Some(AddressHost::Ipv4(v)) => { put_bytes(out, 3, v); }
            Some(AddressHost::Ipv6(v)) => { put_bytes(out, 4, v); }
        }
    }
}

/// The one to try first first.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Addresses<'a> {
    pub address: Repeated<'a, Address<'a>>,
}

impl<'a> Message<'a> for Addresses<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self {
            address: Repeated::In(bytes, 1),
            ..Self::default()
        };
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Bytes(v)) => { Address::decode(v)?; }
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        self.address.encode(out, 1);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Lookup<'a> {
    /// Sixteen bytes. A secret: whoever has it can read the record.
    pub token: &'a [u8],
    pub server: &'a str,
}

impl<'a> Message<'a> for Lookup<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Bytes(v)) => m.token = v,
                (2, Value::Bytes(v)) => m.server = crate::text(v)?,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.token);
        some_bytes(out, 2, self.server.as_bytes());
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Programs<'a> {
    pub following: Channel,
    pub running: bool,
    /// SHA-256 of the program on each channel, or nothing.
    pub stable: &'a [u8],
    pub beta: &'a [u8],
}

impl<'a> Message<'a> for Programs<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Number(v)) => m.following = Channel(v as u32),
                (2, Value::Number(v)) => m.running = v != 0,
                (3, Value::Bytes(v)) => m.stable = v,
                (4, Value::Bytes(v)) => m.beta = v,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.following.0));
        some_u64(out, 2, u64::from(self.running));
        some_bytes(out, 3, self.stable);
        some_bytes(out, 4, self.beta);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Install<'a> {
    pub channel: Channel,
    pub module: &'a [u8],
}

impl<'a> Message<'a> for Install<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Number(v)) => m.channel = Channel(v as u32),
                (2, Value::Bytes(v)) => m.module = v,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.channel.0));
        some_bytes(out, 2, self.module);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Peer<'a> {
    pub identity: &'a [u8],
    /// Heard from in the last ninety seconds.
    pub up: bool,
    /// Where it was last. No bytes: not known.
    pub ipv4: &'a [u8],
    pub port: u32,
}

impl<'a> Message<'a> for Peer<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Bytes(v)) => m.identity = v,
                (2, Value::Number(v)) => m.up = v != 0,
                (3, Value::Bytes(v)) => m.ipv4 = v,
                (4, Value::Number(v)) => m.port = v as u32,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.identity);
        some_u64(out, 2, u64::from(self.up));
        some_bytes(out, 3, self.ipv4);
        some_u64(out, 4, u64::from(self.port));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Peers<'a> {
    pub peer: Repeated<'a, Peer<'a>>,
}

impl<'a> Message<'a> for Peers<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self {
            peer: Repeated::In(bytes, 1),
            ..Self::default()
        };
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Bytes(v)) => { Peer::decode(v)?; }
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        self.peer.encode(out, 1);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Leader<'a> {
    pub term: u64,
    /// Nothing: none is known.
    pub identity: &'a [u8],
    /// It is the device that answers.
    pub here: bool,
}

impl<'a> Message<'a> for Leader<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Number(v)) => m.term = v,
                (2, Value::Bytes(v)) => m.identity = v,
                (3, Value::Number(v)) => m.here = v != 0,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, self.term);
        some_bytes(out, 2, self.identity);
        some_u64(out, 3, u64::from(self.here));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct JoinFleet<'a> {
    pub fleet_key: &'a [u8],
    pub card: &'a [u8],
    /// A device of the fleet to start from.
    pub start: Option<Start<'a>>,
}

impl<'a> Message<'a> for JoinFleet<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Bytes(v)) => m.fleet_key = v,
                (2, Value::Bytes(v)) => m.card = v,
                (3, Value::Bytes(v)) => m.start = Some(Start::decode(v)?),
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.fleet_key);
        some_bytes(out, 2, self.card);
        if let Some(v) = self.start { let at = begin(out, 3); v.encode(out); end(out, at); }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Start<'a> {
    pub identity: &'a [u8],
    pub transport_key: &'a [u8],
    pub addresses: Option<Addresses<'a>>,
}

impl<'a> Message<'a> for Start<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Bytes(v)) => m.identity = v,
                (2, Value::Bytes(v)) => m.transport_key = v,
                (3, Value::Bytes(v)) => m.addresses = Some(Addresses::decode(v)?),
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.identity);
        some_bytes(out, 2, self.transport_key);
        if let Some(v) = self.addresses { let at = begin(out, 3); v.encode(out); end(out, at); }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Standing<'a> {
    pub state: StandingState,
    /// When the cell was last told to go on without some of it.
    pub count: u32,
    pub name: &'a [u8],
    pub member: Repeated<'a, Member<'a>>,
}

impl<'a> Message<'a> for Standing<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self {
            member: Repeated::In(bytes, 4),
            ..Self::default()
        };
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Number(v)) => m.state = StandingState(v as u32),
                (2, Value::Number(v)) => m.count = v as u32,
                (3, Value::Bytes(v)) => m.name = v,
                (4, Value::Bytes(v)) => { Member::decode(v)?; }
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.state.0));
        some_u64(out, 2, u64::from(self.count));
        some_bytes(out, 3, self.name);
        self.member.encode(out, 4);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Member<'a> {
    /// The first eight bytes of its identity.
    pub device: &'a [u8],
    pub linked: bool,
    pub votes: bool,
    /// It is the device that answers.
    pub here: bool,
    /// Has two votes, and of two devices is the one that goes on without the other.
    pub goes_first: bool,
}

impl<'a> Message<'a> for Member<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Bytes(v)) => m.device = v,
                (2, Value::Number(v)) => m.linked = v != 0,
                (3, Value::Number(v)) => m.votes = v != 0,
                (4, Value::Number(v)) => m.here = v != 0,
                (5, Value::Number(v)) => m.goes_first = v != 0,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.device);
        some_u64(out, 2, u64::from(self.linked));
        some_u64(out, 3, u64::from(self.votes));
        some_u64(out, 4, u64::from(self.here));
        some_u64(out, 5, u64::from(self.goes_first));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Item<'a> {
    pub key: &'a [u8],
    pub value: &'a [u8],
}

impl<'a> Message<'a> for Item<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Bytes(v)) => m.key = v,
                (2, Value::Bytes(v)) => m.value = v,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.key);
        some_bytes(out, 2, self.value);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Items<'a> {
    pub item: Repeated<'a, Item<'a>>,
}

impl<'a> Message<'a> for Items<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self {
            item: Repeated::In(bytes, 1),
            ..Self::default()
        };
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Bytes(v)) => { Item::decode(v)?; }
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        self.item.encode(out, 1);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Post<'a> {
    pub id: &'a [u8],
    pub data: &'a [u8],
}

impl<'a> Message<'a> for Post<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Bytes(v)) => m.id = v,
                (2, Value::Bytes(v)) => m.data = v,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.id);
        some_bytes(out, 2, self.data);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Job<'a> {
    pub state: JobState,
    pub holder: &'a [u8],
    /// Unix milliseconds.
    pub lease_until: u64,
    pub data: &'a [u8],
}

impl<'a> Message<'a> for Job<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Number(v)) => m.state = JobState(v as u32),
                (2, Value::Bytes(v)) => m.holder = v,
                (3, Value::Number(v)) => m.lease_until = v,
                (4, Value::Bytes(v)) => m.data = v,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.state.0));
        some_bytes(out, 2, self.holder);
        some_u64(out, 3, self.lease_until);
        some_bytes(out, 4, self.data);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Write<'a> {
    pub audience: Audience,
    pub branch: &'a [u8],
    /// All of them or none.
    pub change: Repeated<'a, Change<'a>>,
}

impl<'a> Message<'a> for Write<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self {
            change: Repeated::In(bytes, 3),
            ..Self::default()
        };
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Number(v)) => m.audience = Audience(v as u32),
                (2, Value::Bytes(v)) => m.branch = v,
                (3, Value::Bytes(v)) => { Change::decode(v)?; }
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.audience.0));
        some_bytes(out, 2, self.branch);
        self.change.encode(out, 3);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Change<'a> {
    pub name: &'a [u8],
    /// Without one, the item is removed.
    pub value: Option<&'a [u8]>,
}

impl<'a> Message<'a> for Change<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Bytes(v)) => m.name = v,
                (2, Value::Bytes(v)) => m.value = Some(v),
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.name);
        if let Some(v) = self.value { put_bytes(out, 2, v); }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Read<'a> {
    /// The identity of the device that wrote it.
    pub writer: &'a [u8],
    pub audience: Audience,
    pub branch: &'a [u8],
    pub name: &'a [u8],
}

impl<'a> Message<'a> for Read<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Bytes(v)) => m.writer = v,
                (2, Value::Number(v)) => m.audience = Audience(v as u32),
                (3, Value::Bytes(v)) => m.branch = v,
                (4, Value::Bytes(v)) => m.name = v,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.writer);
        some_u64(out, 2, u64::from(self.audience.0));
        some_bytes(out, 3, self.branch);
        some_bytes(out, 4, self.name);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ReadItem<'a> {
    /// It is the newest that the writer is known to have said.
    pub newest: bool,
    /// Of the branch.
    pub version: u64,
    /// When the writer signed it, in Unix milliseconds. Zero: it did not know.
    pub time: u64,
    pub value: &'a [u8],
}

impl<'a> Message<'a> for ReadItem<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Number(v)) => m.newest = v != 0,
                (2, Value::Number(v)) => m.version = v,
                (3, Value::Number(v)) => m.time = v,
                (4, Value::Bytes(v)) => m.value = v,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.newest));
        some_u64(out, 2, self.version);
        some_u64(out, 3, self.time);
        some_bytes(out, 4, self.value);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Branch<'a> {
    pub audience: Audience,
    pub name: &'a [u8],
    pub version: u64,
    pub items: u32,
}

impl<'a> Message<'a> for Branch<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Number(v)) => m.audience = Audience(v as u32),
                (2, Value::Bytes(v)) => m.name = v,
                (3, Value::Number(v)) => m.version = v,
                (4, Value::Number(v)) => m.items = v as u32,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.audience.0));
        some_bytes(out, 2, self.name);
        some_u64(out, 3, self.version);
        some_u64(out, 4, u64::from(self.items));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Branches<'a> {
    pub branch: Repeated<'a, Branch<'a>>,
}

impl<'a> Message<'a> for Branches<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self {
            branch: Repeated::In(bytes, 1),
            ..Self::default()
        };
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Bytes(v)) => { Branch::decode(v)?; }
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        self.branch.encode(out, 1);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ItemsAfter<'a> {
    pub audience: Audience,
    pub branch: &'a [u8],
    /// The last name of the answer before, or nothing.
    pub after: &'a [u8],
}

impl<'a> Message<'a> for ItemsAfter<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Number(v)) => m.audience = Audience(v as u32),
                (2, Value::Bytes(v)) => m.branch = v,
                (3, Value::Bytes(v)) => m.after = v,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.audience.0));
        some_bytes(out, 2, self.branch);
        some_bytes(out, 3, self.after);
    }
}

/// docs/protocols/updates.md says what the parts of a release are.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Wanted {
    pub what: u32,
    pub index: u32,
}

impl<'a> Message<'a> for Wanted {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Number(v)) => m.what = v as u32,
                (2, Value::Number(v)) => m.index = v as u32,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.what));
        some_u64(out, 2, u64::from(self.index));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct UpdatePiece<'a> {
    pub what: u32,
    pub index: u32,
    pub content: &'a [u8],
}

impl<'a> Message<'a> for UpdatePiece<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Number(v)) => m.what = v as u32,
                (2, Value::Number(v)) => m.index = v as u32,
                (3, Value::Bytes(v)) => m.content = v,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.what));
        some_u64(out, 2, u64::from(self.index));
        some_bytes(out, 3, self.content);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Updates {
    pub running: u32,
    pub staged: u32,
    pub blocks_written: u32,
    pub blocks: u32,
    pub state: UpdatesState,
    pub policy_serial: u64,
    pub stable: bool,
    pub beta: bool,
    pub hold_at: u32,
}

impl<'a> Message<'a> for Updates {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Number(v)) => m.running = v as u32,
                (2, Value::Number(v)) => m.staged = v as u32,
                (3, Value::Number(v)) => m.blocks_written = v as u32,
                (4, Value::Number(v)) => m.blocks = v as u32,
                (5, Value::Number(v)) => m.state = UpdatesState(v as u32),
                (6, Value::Number(v)) => m.policy_serial = v,
                (7, Value::Number(v)) => m.stable = v != 0,
                (8, Value::Number(v)) => m.beta = v != 0,
                (9, Value::Number(v)) => m.hold_at = v as u32,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.running));
        some_u64(out, 2, u64::from(self.staged));
        some_u64(out, 3, u64::from(self.blocks_written));
        some_u64(out, 4, u64::from(self.blocks));
        some_u64(out, 5, u64::from(self.state.0));
        some_u64(out, 6, self.policy_serial);
        some_u64(out, 7, u64::from(self.stable));
        some_u64(out, 8, u64::from(self.beta));
        some_u64(out, 9, u64::from(self.hold_at));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TailscaleOn<'a> {
    pub host: &'a str,
    pub port: u32,
    pub control_key: &'a [u8],
    /// Used once and not kept.
    pub auth_key: &'a str,
}

impl<'a> Message<'a> for TailscaleOn<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Bytes(v)) => m.host = crate::text(v)?,
                (2, Value::Number(v)) => m.port = v as u32,
                (3, Value::Bytes(v)) => m.control_key = v,
                (4, Value::Bytes(v)) => m.auth_key = crate::text(v)?,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.host.as_bytes());
        some_u64(out, 2, u64::from(self.port));
        some_bytes(out, 3, self.control_key);
        some_bytes(out, 4, self.auth_key.as_bytes());
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Tailscale<'a> {
    pub state: TailscaleState,
    /// With SIGN_IN.
    pub sign_in_url: &'a str,
    /// With JOINED, and what follows.
    pub ipv4: &'a [u8],
    pub name: &'a str,
    pub relay_region: u32,
}

impl<'a> Message<'a> for Tailscale<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut m = Self::default();
        let mut fields = Fields::new(bytes);
        for field in &mut fields {
            match field {
                (1, Value::Number(v)) => m.state = TailscaleState(v as u32),
                (2, Value::Bytes(v)) => m.sign_in_url = crate::text(v)?,
                (3, Value::Bytes(v)) => m.ipv4 = v,
                (4, Value::Bytes(v)) => m.name = crate::text(v)?,
                (5, Value::Number(v)) => m.relay_region = v as u32,
                _ => {}
            }
        }
        fields.whole().then_some(m)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.state.0));
        some_bytes(out, 2, self.sign_in_url.as_bytes());
        some_bytes(out, 3, self.ipv4);
        some_bytes(out, 4, self.name.as_bytes());
        some_u64(out, 5, u64::from(self.relay_region));
    }
}
