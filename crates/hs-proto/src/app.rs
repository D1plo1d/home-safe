//! Made from proto/app.proto by `cargo run -p hs-proto-gen`: change that, not this.

#![allow(missing_docs, clippy::all, unused_imports, unused_variables, unused_mut)]

use alloc::vec::Vec;

use hs_proto::{Message, Numbers, Repeated, Slot, all, all_numbers, begin, bytes, eight, end, find, four, number, put_bytes, put_fixed32, put_fixed64, put_i32, put_length, put_u64, signed, some_bytes, some_u64, unsigned};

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
    /// The one who asks has no permission for that.
    pub const MAY_NOT: Self = Self(20);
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
    /// Whether the device reaches the others of its cell by radio when there is no
    /// network between them: Answer.nearby.
    Nearby,
    /// Whether it is to. The owner only.
    SetNearby(bool),
    /// Call a request out by radio, for a new device near this one or near another of
    /// its cell: Answer.introduction. For a few seconds; asking again with the same goes on
    /// with it. NOT_YET: another request is being called out.
    Introduce(Introduce<'a>),
    /// The Wi-Fi network the device makes while its owner's is gone: Answer.own_wifi.
    OwnWifi,
    /// Whether it is to make one. The owner only. Answer.own_wifi.
    SetOwnWifi(bool),
    /// Be sent the pictures of the machine's camera on this connection, or no longer
    /// (docs/protocols/pictures.md): Answer.watching.
    Watch(bool),
    /// The log of a person's vault (docs/protocols/vault.md), which their browsers leave
    /// with their devices for each other: what there is of it, by its 32-byte name:
    /// Answer.vault_log. NOT_YET: the others are being asked.
    VaultLog(&'a [u8]),
    /// One of its entries: Answer.vault_entry. NOT_YET: it is on its way here.
    VaultEntry(VaultEntry<'a>),
    /// Adds one (crates/hs-card/src/vault.rs). OK: a device has it on its card. NOT_YET: ask
    /// again with the same.
    VaultAdd(&'a [u8]),
    /// Who may do what (docs/protocols/access.md): what the one who asks may, and what
    /// there is that can be allowed. Answer.allowed.
    Allowed,
    /// Takes a paper (access.proto). NOT_ALLOWED: whoever signed it may not. NOT_NEWER: it
    /// is here, or a newer one. NOT_YET: one that it rests on is not here.
    /// TOO_MANY: no room for another pass.
    Paper(&'a [u8]),
    /// Gives one: Answer.paper.
    WhichPaper(&'a [u8]),
    /// Lets somebody new leave letters here. Admins only.
    Invite(&'a [u8]),
    /// Leaves a piece of one.
    Letter(&'a [u8]),
    /// Reads one: Answer.letter. NOT_YET: there is none.
    WhichLetter(&'a [u8]),
    /// Does what a code is for: 16 random bytes, the same if this is asked again. TAKEN: it
    /// has been used as often as it can be. NOT_ALLOWED: whoever gave it may not do that any
    /// more. NOT_FOUND: there is no such thing to do now, and it does not count.
    UseCode(&'a [u8]),
    /// The passes here that whoever asks has given, and for admins all others: Answer.passes.
    Passes,
    /// What brings somebody back who has lost all their phones and has their backup code
    /// (docs/protocols/recovery.md). To one of the people: the mark of what they have left
    /// here. To whoever opens the session with what follows from the backup code: all of
    /// it, and they can ask nothing else. Answer.recovery.
    Recovery,
    /// Leaves that here, in place of what the same person has left before; nothing in it
    /// takes that away. TOO_MANY: others have taken all the room.
    SetRecovery(Recovery<'a>),
    /// Lets another phone in (docs/protocols/join.md). Opens a place where two phones leave
    /// each other letters, for ten minutes and in place of the last one of the same person:
    /// the fingerprint of the identity that follows from the QR code between them. Whoever
    /// opens a session with it can use that place, and ask nothing else. Nothing in it
    /// closes the place. TOO_MANY: others have one.
    Meet(&'a [u8]),
    /// Leaves a letter there, if there is one in it, and reads the next: Answer.letters.
    /// NOT_FOUND: there is no such place any more. NOT_YET: the other one has to read some of
    /// the letters first, and this one is to be left again. TAKEN: somebody else has left
    /// another one with this number.
    Letters(Letters<'a>),
    /// Where another device of the fleet is, for somebody who does not reach it: Answer.where.
    /// NOT_YET: the devices of the fleet are being asked; ask again in a moment. NOT_FOUND:
    /// none of them knows.
    Where(Where<'a>),
}

impl RequestAsk<'_> {
    pub const INFO: u32 = 16;
    pub const APP: u32 = 17;
    pub const SWITCH: u32 = 18;
    pub const ADDRESSES: u32 = 19;
    pub const LOOKUP: u32 = 20;
    pub const SET_LOOKUP: u32 = 21;
    pub const ROOTS: u32 = 22;
    pub const SET_ROOTS: u32 = 23;
    pub const PROGRAMS: u32 = 24;
    pub const INSTALL: u32 = 25;
    pub const FOLLOW: u32 = 26;
    pub const CALL: u32 = 27;
    pub const PEERS: u32 = 32;
    pub const LEADER: u32 = 33;
    pub const JOIN_FLEET: u32 = 34;
    pub const LEAVE_FLEET: u32 = 35;
    pub const REVOKE: u32 = 36;
    pub const ROSTER: u32 = 37;
    pub const SIGNER: u32 = 38;
    pub const STANDING: u32 = 39;
    pub const CARRY_ON: u32 = 40;
    pub const GOES_FIRST: u32 = 41;
    pub const GET: u32 = 48;
    pub const SET: u32 = 49;
    pub const DELETE: u32 = 50;
    pub const LIST: u32 = 51;
    pub const POST: u32 = 52;
    pub const CLAIM: u32 = 53;
    pub const RENEW: u32 = 54;
    pub const DONE: u32 = 55;
    pub const RELEASE: u32 = 56;
    pub const WRITE: u32 = 64;
    pub const READ: u32 = 65;
    pub const BRANCHES: u32 = 66;
    pub const ITEMS: u32 = 67;
    pub const UPDATE_RECORD: u32 = 72;
    pub const UPDATE_PIECE: u32 = 73;
    pub const UPDATE_POLICY: u32 = 74;
    pub const UPDATES: u32 = 75;
    pub const TAILSCALE: u32 = 80;
    pub const TAILSCALE_ON: u32 = 81;
    pub const TAILSCALE_OFF: u32 = 82;
    pub const NEARBY: u32 = 88;
    pub const SET_NEARBY: u32 = 89;
    pub const INTRODUCE: u32 = 90;
    pub const OWN_WIFI: u32 = 91;
    pub const SET_OWN_WIFI: u32 = 92;
    pub const WATCH: u32 = 96;
    pub const VAULT_LOG: u32 = 100;
    pub const VAULT_ENTRY: u32 = 101;
    pub const VAULT_ADD: u32 = 102;
    pub const ALLOWED: u32 = 104;
    pub const PAPER: u32 = 105;
    pub const WHICH_PAPER: u32 = 106;
    pub const INVITE: u32 = 107;
    pub const LETTER: u32 = 108;
    pub const WHICH_LETTER: u32 = 109;
    pub const USE_CODE: u32 = 111;
    pub const PASSES: u32 = 112;
    pub const RECOVERY: u32 = 116;
    pub const SET_RECOVERY: u32 = 117;
    pub const MEET: u32 = 118;
    pub const LETTERS: u32 = 119;
    pub const WHERE: u32 = 120;
}

/// One request, on a stream of its own.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Request<'a> {
    /// `None`: nothing, or something that is not known.
    pub ask: Option<RequestAsk<'a>>,
}

impl<'a> Message<'a> for Request<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(16, true), bytes(17, true), number(18, true), bytes(19, true), bytes(20, true), bytes(21, true), bytes(22, true), bytes(23, true), bytes(24, true), bytes(25, true), number(26, true), bytes(27, true), bytes(32, true), bytes(33, true), bytes(34, true), bytes(35, true), bytes(36, true), bytes(37, true), bytes(38, true), bytes(39, true), bytes(40, true), bytes(41, true), bytes(48, true), bytes(49, true), bytes(50, true), bytes(51, true), bytes(52, true), bytes(53, true), bytes(54, true), bytes(55, true), bytes(56, true), bytes(64, true), bytes(65, true), bytes(66, true), bytes(67, true), bytes(72, true), bytes(73, true), bytes(74, true), bytes(75, true), bytes(80, true), bytes(81, true), bytes(82, true), bytes(88, true), number(89, true), bytes(90, true), bytes(91, true), number(92, true), number(96, true), bytes(100, true), bytes(101, true), bytes(102, true), bytes(104, true), bytes(105, true), bytes(106, true), bytes(107, true), bytes(108, true), bytes(109, true), bytes(111, true), bytes(112, true), bytes(116, true), bytes(117, true), bytes(118, true), bytes(119, true), bytes(120, true)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            ask: match which {
                16 => Some(RequestAsk::Info),
                17 => Some(RequestAsk::App),
                18 => Some(RequestAsk::Switch(How(found[0].number as u32))),
                19 => Some(RequestAsk::Addresses),
                20 => Some(RequestAsk::Lookup),
                21 => Some(RequestAsk::SetLookup(Lookup::decode(found[0].bytes)?)),
                22 => Some(RequestAsk::Roots),
                23 => Some(RequestAsk::SetRoots(found[0].bytes)),
                24 => Some(RequestAsk::Programs),
                25 => Some(RequestAsk::Install(Install::decode(found[0].bytes)?)),
                26 => Some(RequestAsk::Follow(Channel(found[0].number as u32))),
                27 => Some(RequestAsk::Call(found[0].bytes)),
                32 => Some(RequestAsk::Peers),
                33 => Some(RequestAsk::Leader),
                34 => Some(RequestAsk::JoinFleet(JoinFleet::decode(found[0].bytes)?)),
                35 => Some(RequestAsk::LeaveFleet),
                36 => Some(RequestAsk::Revoke(found[0].bytes)),
                37 => Some(RequestAsk::Roster(found[0].bytes)),
                38 => Some(RequestAsk::Signer),
                39 => Some(RequestAsk::Standing),
                40 => Some(RequestAsk::CarryOn(found[0].bytes)),
                41 => Some(RequestAsk::GoesFirst(found[0].bytes)),
                48 => Some(RequestAsk::Get(found[0].bytes)),
                49 => Some(RequestAsk::Set(Item::decode(found[0].bytes)?)),
                50 => Some(RequestAsk::Delete(found[0].bytes)),
                51 => Some(RequestAsk::List(found[0].bytes)),
                52 => Some(RequestAsk::Post(Post::decode(found[0].bytes)?)),
                53 => Some(RequestAsk::Claim(found[0].bytes)),
                54 => Some(RequestAsk::Renew(found[0].bytes)),
                55 => Some(RequestAsk::Done(found[0].bytes)),
                56 => Some(RequestAsk::Release(found[0].bytes)),
                64 => Some(RequestAsk::Write(Write::decode(found[0].bytes)?)),
                65 => Some(RequestAsk::Read(Read::decode(found[0].bytes)?)),
                66 => Some(RequestAsk::Branches),
                67 => Some(RequestAsk::Items(ItemsAfter::decode(found[0].bytes)?)),
                72 => Some(RequestAsk::UpdateRecord(found[0].bytes)),
                73 => Some(RequestAsk::UpdatePiece(UpdatePiece::decode(found[0].bytes)?)),
                74 => Some(RequestAsk::UpdatePolicy(found[0].bytes)),
                75 => Some(RequestAsk::Updates),
                80 => Some(RequestAsk::Tailscale),
                81 => Some(RequestAsk::TailscaleOn(TailscaleOn::decode(found[0].bytes)?)),
                82 => Some(RequestAsk::TailscaleOff),
                88 => Some(RequestAsk::Nearby),
                89 => Some(RequestAsk::SetNearby(found[0].number != 0)),
                90 => Some(RequestAsk::Introduce(Introduce::decode(found[0].bytes)?)),
                91 => Some(RequestAsk::OwnWifi),
                92 => Some(RequestAsk::SetOwnWifi(found[0].number != 0)),
                96 => Some(RequestAsk::Watch(found[0].number != 0)),
                100 => Some(RequestAsk::VaultLog(found[0].bytes)),
                101 => Some(RequestAsk::VaultEntry(VaultEntry::decode(found[0].bytes)?)),
                102 => Some(RequestAsk::VaultAdd(found[0].bytes)),
                104 => Some(RequestAsk::Allowed),
                105 => Some(RequestAsk::Paper(found[0].bytes)),
                106 => Some(RequestAsk::WhichPaper(found[0].bytes)),
                107 => Some(RequestAsk::Invite(found[0].bytes)),
                108 => Some(RequestAsk::Letter(found[0].bytes)),
                109 => Some(RequestAsk::WhichLetter(found[0].bytes)),
                111 => Some(RequestAsk::UseCode(found[0].bytes)),
                112 => Some(RequestAsk::Passes),
                116 => Some(RequestAsk::Recovery),
                117 => Some(RequestAsk::SetRecovery(Recovery::decode(found[0].bytes)?)),
                118 => Some(RequestAsk::Meet(found[0].bytes)),
                119 => Some(RequestAsk::Letters(Letters::decode(found[0].bytes)?)),
                120 => Some(RequestAsk::Where(Where::decode(found[0].bytes)?)),
                _ => None,
            },
        })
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
            Some(RequestAsk::Nearby) => put_length(out, 88, 0),
            Some(RequestAsk::SetNearby(v)) => { put_u64(out, 89, u64::from(v)); }
            Some(RequestAsk::Introduce(v)) => { let at = begin(out, 90); v.encode(out); end(out, at); }
            Some(RequestAsk::OwnWifi) => put_length(out, 91, 0),
            Some(RequestAsk::SetOwnWifi(v)) => { put_u64(out, 92, u64::from(v)); }
            Some(RequestAsk::Watch(v)) => { put_u64(out, 96, u64::from(v)); }
            Some(RequestAsk::VaultLog(v)) => { put_bytes(out, 100, v); }
            Some(RequestAsk::VaultEntry(v)) => { let at = begin(out, 101); v.encode(out); end(out, at); }
            Some(RequestAsk::VaultAdd(v)) => { put_bytes(out, 102, v); }
            Some(RequestAsk::Allowed) => put_length(out, 104, 0),
            Some(RequestAsk::Paper(v)) => { put_bytes(out, 105, v); }
            Some(RequestAsk::WhichPaper(v)) => { put_bytes(out, 106, v); }
            Some(RequestAsk::Invite(v)) => { put_bytes(out, 107, v); }
            Some(RequestAsk::Letter(v)) => { put_bytes(out, 108, v); }
            Some(RequestAsk::WhichLetter(v)) => { put_bytes(out, 109, v); }
            Some(RequestAsk::UseCode(v)) => { put_bytes(out, 111, v); }
            Some(RequestAsk::Passes) => put_length(out, 112, 0),
            Some(RequestAsk::Recovery) => put_length(out, 116, 0),
            Some(RequestAsk::SetRecovery(v)) => { let at = begin(out, 117); v.encode(out); end(out, at); }
            Some(RequestAsk::Meet(v)) => { put_bytes(out, 118, v); }
            Some(RequestAsk::Letters(v)) => { let at = begin(out, 119); v.encode(out); end(out, at); }
            Some(RequestAsk::Where(v)) => { let at = begin(out, 120); v.encode(out); end(out, at); }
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
    Nearby(Nearby),
    Introduction(Introduction<'a>),
    OwnWifi(OwnWifi<'a>),
    /// The key they are encrypted with, 32 bytes, or none: it is not sent any.
    Watching(&'a [u8]),
    VaultLog(VaultLog<'a>),
    VaultEntry(&'a [u8]),
    Allowed(&'a [u8]),
    Paper(&'a [u8]),
    Letter(&'a [u8]),
    /// For each `id[16] ‖ how often it has been used[4]`.
    Passes(&'a [u8]),
    Recovery(Recovery<'a>),
    Letters(Letters<'a>),
    Where(Peer<'a>),
}

impl AnswerResult<'_> {
    pub const INFO: u32 = 16;
    pub const APP: u32 = 17;
    pub const OUTPUT: u32 = 18;
    pub const ADDRESSES: u32 = 19;
    pub const LOOKUP: u32 = 20;
    pub const ROOTS_VERSION: u32 = 22;
    pub const PROGRAMS: u32 = 24;
    pub const CALLED: u32 = 27;
    pub const PEERS: u32 = 32;
    pub const LEADER: u32 = 33;
    pub const SIGNER: u32 = 38;
    pub const STANDING: u32 = 39;
    pub const VALUE: u32 = 48;
    pub const ITEMS: u32 = 51;
    pub const JOB: u32 = 52;
    pub const LEASE_UNTIL: u32 = 53;
    pub const READ: u32 = 65;
    pub const BRANCHES: u32 = 66;
    pub const WANTED: u32 = 72;
    pub const UPDATES: u32 = 75;
    pub const TAILSCALE: u32 = 80;
    pub const NEARBY: u32 = 88;
    pub const INTRODUCTION: u32 = 90;
    pub const OWN_WIFI: u32 = 91;
    pub const WATCHING: u32 = 96;
    pub const VAULT_LOG: u32 = 100;
    pub const VAULT_ENTRY: u32 = 101;
    pub const ALLOWED: u32 = 104;
    pub const PAPER: u32 = 106;
    pub const LETTER: u32 = 109;
    pub const PASSES: u32 = 112;
    pub const RECOVERY: u32 = 116;
    pub const LETTERS: u32 = 119;
    pub const WHERE: u32 = 120;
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(16, true), bytes(17, true), number(18, true), bytes(19, true), bytes(20, true), number(22, true), bytes(24, true), bytes(27, true), bytes(32, true), bytes(33, true), bytes(38, true), bytes(39, true), bytes(48, true), bytes(51, true), bytes(52, true), number(53, true), bytes(65, true), bytes(66, true), bytes(72, true), bytes(75, true), bytes(80, true), bytes(88, true), bytes(90, true), bytes(91, true), bytes(96, true), bytes(100, true), bytes(101, true), bytes(104, true), bytes(106, true), bytes(109, true), bytes(112, true), bytes(116, true), bytes(119, true), bytes(120, true)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            status: Status(found[0].number as u32),
            result: match which {
                16 => Some(AnswerResult::Info(Info::decode(found[1].bytes)?)),
                17 => Some(AnswerResult::App(found[1].bytes)),
                18 => Some(AnswerResult::Output(found[1].number != 0)),
                19 => Some(AnswerResult::Addresses(Addresses::decode(found[1].bytes)?)),
                20 => Some(AnswerResult::Lookup(Lookup::decode(found[1].bytes)?)),
                22 => Some(AnswerResult::RootsVersion(found[1].number as u32)),
                24 => Some(AnswerResult::Programs(Programs::decode(found[1].bytes)?)),
                27 => Some(AnswerResult::Called(found[1].bytes)),
                32 => Some(AnswerResult::Peers(Peers::decode(found[1].bytes)?)),
                33 => Some(AnswerResult::Leader(Leader::decode(found[1].bytes)?)),
                38 => Some(AnswerResult::Signer(found[1].bytes)),
                39 => Some(AnswerResult::Standing(Standing::decode(found[1].bytes)?)),
                48 => Some(AnswerResult::Value(found[1].bytes)),
                51 => Some(AnswerResult::Items(Items::decode(found[1].bytes)?)),
                52 => Some(AnswerResult::Job(Job::decode(found[1].bytes)?)),
                53 => Some(AnswerResult::LeaseUntil(found[1].number)),
                65 => Some(AnswerResult::Read(ReadItem::decode(found[1].bytes)?)),
                66 => Some(AnswerResult::Branches(Branches::decode(found[1].bytes)?)),
                72 => Some(AnswerResult::Wanted(Wanted::decode(found[1].bytes)?)),
                75 => Some(AnswerResult::Updates(Updates::decode(found[1].bytes)?)),
                80 => Some(AnswerResult::Tailscale(Tailscale::decode(found[1].bytes)?)),
                88 => Some(AnswerResult::Nearby(Nearby::decode(found[1].bytes)?)),
                90 => Some(AnswerResult::Introduction(Introduction::decode(found[1].bytes)?)),
                91 => Some(AnswerResult::OwnWifi(OwnWifi::decode(found[1].bytes)?)),
                96 => Some(AnswerResult::Watching(found[1].bytes)),
                100 => Some(AnswerResult::VaultLog(VaultLog::decode(found[1].bytes)?)),
                101 => Some(AnswerResult::VaultEntry(found[1].bytes)),
                104 => Some(AnswerResult::Allowed(found[1].bytes)),
                106 => Some(AnswerResult::Paper(found[1].bytes)),
                109 => Some(AnswerResult::Letter(found[1].bytes)),
                112 => Some(AnswerResult::Passes(found[1].bytes)),
                116 => Some(AnswerResult::Recovery(Recovery::decode(found[1].bytes)?)),
                119 => Some(AnswerResult::Letters(Letters::decode(found[1].bytes)?)),
                120 => Some(AnswerResult::Where(Peer::decode(found[1].bytes)?)),
                _ => None,
            },
        })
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
            Some(AnswerResult::Nearby(v)) => { let at = begin(out, 88); v.encode(out); end(out, at); }
            Some(AnswerResult::Introduction(v)) => { let at = begin(out, 90); v.encode(out); end(out, at); }
            Some(AnswerResult::OwnWifi(v)) => { let at = begin(out, 91); v.encode(out); end(out, at); }
            Some(AnswerResult::Watching(v)) => { put_bytes(out, 96, v); }
            Some(AnswerResult::VaultLog(v)) => { let at = begin(out, 100); v.encode(out); end(out, at); }
            Some(AnswerResult::VaultEntry(v)) => { put_bytes(out, 101, v); }
            Some(AnswerResult::Allowed(v)) => { put_bytes(out, 104, v); }
            Some(AnswerResult::Paper(v)) => { put_bytes(out, 106, v); }
            Some(AnswerResult::Letter(v)) => { put_bytes(out, 109, v); }
            Some(AnswerResult::Passes(v)) => { put_bytes(out, 112, v); }
            Some(AnswerResult::Recovery(v)) => { let at = begin(out, 116); v.encode(out); end(out, at); }
            Some(AnswerResult::Letters(v)) => { let at = begin(out, 119); v.encode(out); end(out, at); }
            Some(AnswerResult::Where(v)) => { let at = begin(out, 120); v.encode(out); end(out, at); }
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false), bytes(3, false), bytes(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            output: found[0].number != 0,
            app_length: found[1].number as u32,
            app_hash: found[2].bytes,
            name: hs_proto::text(found[3].bytes)?,
        })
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

impl AddressHost<'_> {
    pub const NAME: u32 = 2;
    pub const IPV4: u32 = 3;
    pub const IPV6: u32 = 4;
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Address<'a> {
    pub port: u32,
    /// `None`: nothing, or something that is not known.
    pub host: Option<AddressHost<'a>>,
}

impl<'a> Message<'a> for Address<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, true), bytes(3, true), bytes(4, true)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            port: found[0].number as u32,
            host: match which {
                2 => Some(AddressHost::Name(hs_proto::text(found[1].bytes)?)),
                3 => Some(AddressHost::Ipv4(found[1].bytes)),
                4 => Some(AddressHost::Ipv6(found[1].bytes)),
                _ => None,
            },
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[];
        let mut found = [Slot::default(); 0];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 1, |v| Address::decode(v).is_some())?;
        Some(Self {
            address: Repeated::In(message, 1),
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            token: found[0].bytes,
            server: hs_proto::text(found[1].bytes)?,
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false), bytes(3, false), bytes(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            following: Channel(found[0].number as u32),
            running: found[1].number != 0,
            stable: found[2].bytes,
            beta: found[3].bytes,
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            channel: Channel(found[0].number as u32),
            module: found[1].bytes,
        })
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
    /// It is up, and reached by radio, not over the network.
    pub by_radio: bool,
}

impl<'a> Message<'a> for Peer<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), bytes(3, false), number(4, false), number(5, false)];
        let mut found = [Slot::default(); 5];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            identity: found[0].bytes,
            up: found[1].number != 0,
            ipv4: found[2].bytes,
            port: found[3].number as u32,
            by_radio: found[4].number != 0,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.identity);
        some_u64(out, 2, u64::from(self.up));
        some_bytes(out, 3, self.ipv4);
        some_u64(out, 4, u64::from(self.port));
        some_u64(out, 5, u64::from(self.by_radio));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Where<'a> {
    pub identity: &'a [u8],
    /// The cell it is in: its devices write where they are under that.
    pub cell: u32,
}

impl<'a> Message<'a> for Where<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            identity: found[0].bytes,
            cell: found[1].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.identity);
        some_u64(out, 2, u64::from(self.cell));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Peers<'a> {
    pub peer: Repeated<'a, Peer<'a>>,
}

impl<'a> Message<'a> for Peers<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[];
        let mut found = [Slot::default(); 0];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 1, |v| Peer::decode(v).is_some())?;
        Some(Self {
            peer: Repeated::In(message, 1),
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false), number(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            term: found[0].number,
            identity: found[1].bytes,
            here: found[2].number != 0,
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), bytes(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            fleet_key: found[0].bytes,
            card: found[1].bytes,
            start: if found[2].there { Some(Start::decode(found[2].bytes)?) } else { None },
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), bytes(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            identity: found[0].bytes,
            transport_key: found[1].bytes,
            addresses: if found[2].there { Some(Addresses::decode(found[2].bytes)?) } else { None },
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false), bytes(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 4, |v| Member::decode(v).is_some())?;
        Some(Self {
            state: StandingState(found[0].number as u32),
            count: found[1].number as u32,
            name: found[2].bytes,
            member: Repeated::In(message, 4),
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), number(3, false), number(4, false), number(5, false)];
        let mut found = [Slot::default(); 5];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            device: found[0].bytes,
            linked: found[1].number != 0,
            votes: found[2].number != 0,
            here: found[3].number != 0,
            goes_first: found[4].number != 0,
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            key: found[0].bytes,
            value: found[1].bytes,
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[];
        let mut found = [Slot::default(); 0];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 1, |v| Item::decode(v).is_some())?;
        Some(Self {
            item: Repeated::In(message, 1),
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].bytes,
            data: found[1].bytes,
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false), number(3, false), bytes(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            state: JobState(found[0].number as u32),
            holder: found[1].bytes,
            lease_until: found[2].number,
            data: found[3].bytes,
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 3, |v| Change::decode(v).is_some())?;
        Some(Self {
            audience: Audience(found[0].number as u32),
            branch: found[1].bytes,
            change: Repeated::In(message, 3),
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            name: found[0].bytes,
            value: found[1].some(),
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), bytes(3, false), bytes(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            writer: found[0].bytes,
            audience: Audience(found[1].number as u32),
            branch: found[2].bytes,
            name: found[3].bytes,
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false), number(3, false), bytes(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            newest: found[0].number != 0,
            version: found[1].number,
            time: found[2].number,
            value: found[3].bytes,
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false), number(3, false), number(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            audience: Audience(found[0].number as u32),
            name: found[1].bytes,
            version: found[2].number,
            items: found[3].number as u32,
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[];
        let mut found = [Slot::default(); 0];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 1, |v| Branch::decode(v).is_some())?;
        Some(Self {
            branch: Repeated::In(message, 1),
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false), bytes(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            audience: Audience(found[0].number as u32),
            branch: found[1].bytes,
            after: found[2].bytes,
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            what: found[0].number as u32,
            index: found[1].number as u32,
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false), bytes(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            what: found[0].number as u32,
            index: found[1].number as u32,
            content: found[2].bytes,
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false), number(3, false), number(4, false), number(5, false), number(6, false), number(7, false), number(8, false), number(9, false)];
        let mut found = [Slot::default(); 9];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            running: found[0].number as u32,
            staged: found[1].number as u32,
            blocks_written: found[2].number as u32,
            blocks: found[3].number as u32,
            state: UpdatesState(found[4].number as u32),
            policy_serial: found[5].number,
            stable: found[6].number != 0,
            beta: found[7].number != 0,
            hold_at: found[8].number as u32,
        })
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), bytes(3, false), bytes(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            host: hs_proto::text(found[0].bytes)?,
            port: found[1].number as u32,
            control_key: found[2].bytes,
            auth_key: hs_proto::text(found[3].bytes)?,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.host.as_bytes());
        some_u64(out, 2, u64::from(self.port));
        some_bytes(out, 3, self.control_key);
        some_bytes(out, 4, self.auth_key.as_bytes());
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Nearby {
    /// Its radio and its firmware can.
    pub can: bool,
    /// It does.
    pub on: bool,
}

impl<'a> Message<'a> for Nearby {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            can: found[0].number != 0,
            on: found[1].number != 0,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.can));
        some_u64(out, 2, u64::from(self.on));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct OwnWifi<'a> {
    /// The device makes it when it has had no network for a minute.
    pub on: bool,
    /// To join it by. The same for as long as the device has the same owner.
    pub name: &'a str,
    pub password: &'a str,
}

impl<'a> Message<'a> for OwnWifi<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false), bytes(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            on: found[0].number != 0,
            name: hs_proto::text(found[1].bytes)?,
            password: hs_proto::text(found[2].bytes)?,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.on));
        some_bytes(out, 2, self.name.as_bytes());
        some_bytes(out, 3, self.password.as_bytes());
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Introduce<'a> {
    /// The identity of the new device, from its pairing code.
    pub device: &'a [u8],
    /// What would otherwise be played to it: sealed for it.
    pub request: &'a [u8],
}

impl<'a> Message<'a> for Introduce<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            device: found[0].bytes,
            request: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.device);
        some_bytes(out, 2, self.request);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Introduction<'a> {
    /// The new device has it.
    pub heard: bool,
    /// Its sealed answer. None: it has not answered yet.
    pub answer: &'a [u8],
}

impl<'a> Message<'a> for Introduction<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            heard: found[0].number != 0,
            answer: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.heard));
        some_bytes(out, 2, self.answer);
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
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false), bytes(3, false), bytes(4, false), number(5, false)];
        let mut found = [Slot::default(); 5];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            state: TailscaleState(found[0].number as u32),
            sign_in_url: hs_proto::text(found[1].bytes)?,
            ipv4: found[2].bytes,
            name: hs_proto::text(found[3].bytes)?,
            relay_region: found[4].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.state.0));
        some_bytes(out, 2, self.sign_in_url.as_bytes());
        some_bytes(out, 3, self.ipv4);
        some_bytes(out, 4, self.name.as_bytes());
        some_u64(out, 5, u64::from(self.relay_region));
    }
}

/// Which entry of which log.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct VaultEntry<'a> {
    pub log: &'a [u8],
    /// 16 bytes.
    pub entry: &'a [u8],
}

impl<'a> Message<'a> for VaultEntry<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            log: found[0].bytes,
            entry: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.log);
        some_bytes(out, 2, self.entry);
    }
}

/// What somebody's phone leaves with a device, for when they have none any more.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Recovery<'a> {
    /// The fingerprint of the identity key that follows from their backup code: who may
    /// have it.
    pub way: &'a [u8],
    /// 16 bytes that are others when there is something new to leave. They say nothing.
    pub mark: &'a [u8],
    /// Sealed to the backup code; at most 4,000 bytes.
    pub sealed: &'a [u8],
    /// Which of their backup codes this is for, counting from 1, and when it was left. What is
    /// for an older one, or from before, does not take the place of what is there: NOT_NEWER.
    pub code: u32,
    pub at: u64,
    /// By which this device knows what has come from them by way of another: 32 bytes.
    pub key: &'a [u8],
    /// For each device of the cell, at most 16: the first 8 bytes of its fingerprint, and the
    /// first 16 of the HMAC of all this with its `key`.
    pub tags: &'a [u8],
}

impl<'a> Message<'a> for Recovery<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), bytes(3, false), number(4, false), number(5, false), bytes(6, false), bytes(7, false)];
        let mut found = [Slot::default(); 7];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            way: found[0].bytes,
            mark: found[1].bytes,
            sealed: found[2].bytes,
            code: found[3].number as u32,
            at: found[4].number,
            key: found[5].bytes,
            tags: found[6].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.way);
        some_bytes(out, 2, self.mark);
        some_bytes(out, 3, self.sealed);
        some_u64(out, 4, u64::from(self.code));
        some_u64(out, 5, self.at);
        some_bytes(out, 6, self.key);
        some_bytes(out, 7, self.tags);
    }
}

/// Between two phones of which one lets the other in. They are sealed.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Letters<'a> {
    /// At most 3,500 bytes. Counted from 1, by each of the two for theirs.
    pub letter: &'a [u8],
    pub number: u32,
    /// In a request: the last one that it has read. In an answer: that the other one has.
    pub read: u32,
    /// In an answer: the device has room for both of them at once, so they can stay connected.
    pub stay: bool,
}

impl<'a> Message<'a> for Letters<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), number(3, false), number(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            letter: found[0].bytes,
            number: found[1].number as u32,
            read: found[2].number as u32,
            stay: found[3].number != 0,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.letter);
        some_u64(out, 2, u64::from(self.number));
        some_u64(out, 3, u64::from(self.read));
        some_u64(out, 4, u64::from(self.stay));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct VaultLog<'a> {
    /// Devices that have the log on a card, or a card with room for it. None: there is
    /// nowhere to keep it.
    pub keepers: u32,
    /// Of the entries that any of them has, the ids one after the other, 16 bytes each.
    pub entries: &'a [u8],
}

impl<'a> Message<'a> for VaultLog<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            keepers: found[0].number as u32,
            entries: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.keepers));
        some_bytes(out, 2, self.entries);
    }
}

/// What whoever asks may do here.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Allowed<'a> {
    /// Admins have said who may do what. If not, the device has an owner, who may everything.
    pub ruled: bool,
    pub admin: bool,
    /// One of the people, not somebody they have given a pass.
    pub person: bool,
    pub name: &'a str,
    /// For a pass: whose word it goes back to, which it is, and until when it lasts.
    pub from: &'a str,
    pub pass: &'a [u8],
    pub until: u64,
    /// The one thing it is about.
    pub thing: &'a [u8],
    /// What there is to be allowed here, and whether whoever asks may.
    pub permission: Repeated<'a, Permission<'a>>,
    /// What can happen here that others can follow, and what this device can do for others.
    pub event: Repeated<'a, Offered<'a>>,
    pub action: Repeated<'a, Offered<'a>>,
    /// The papers that the device goes by.
    pub admins: u32,
    pub access: u64,
    /// Which device this is, and its group.
    pub device: &'a [u8],
    pub cell: u32,
    /// Four bytes of the hash of both.
    pub mark: u32,
    /// For a code: how often it can still be used, if that is counted.
    pub left: Option<u32>,
}

impl<'a> Message<'a> for Allowed<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false), number(3, false), bytes(4, false), bytes(5, false), bytes(6, false), number(7, false), bytes(8, false), number(13, false), number(14, false), bytes(15, false), number(16, false), four(17, false), number(18, false)];
        let mut found = [Slot::default(); 14];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 10, |v| Permission::decode(v).is_some())?;
        all(message, 11, |v| Offered::decode(v).is_some())?;
        all(message, 12, |v| Offered::decode(v).is_some())?;
        Some(Self {
            ruled: found[0].number != 0,
            admin: found[1].number != 0,
            person: found[2].number != 0,
            name: hs_proto::text(found[3].bytes)?,
            from: hs_proto::text(found[4].bytes)?,
            pass: found[5].bytes,
            until: found[6].number,
            thing: found[7].bytes,
            permission: Repeated::In(message, 10),
            event: Repeated::In(message, 11),
            action: Repeated::In(message, 12),
            admins: found[8].number as u32,
            access: found[9].number,
            device: found[10].bytes,
            cell: found[11].number as u32,
            mark: found[12].number as u32,
            left: if found[13].there { Some(found[13].number as u32) } else { None },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.ruled));
        some_u64(out, 2, u64::from(self.admin));
        some_u64(out, 3, u64::from(self.person));
        some_bytes(out, 4, self.name.as_bytes());
        some_bytes(out, 5, self.from.as_bytes());
        some_bytes(out, 6, self.pass);
        some_u64(out, 7, self.until);
        some_bytes(out, 8, self.thing);
        self.permission.encode(out, 10);
        self.event.encode(out, 11);
        self.action.encode(out, 12);
        some_u64(out, 13, u64::from(self.admins));
        some_u64(out, 14, self.access);
        some_bytes(out, 15, self.device);
        some_u64(out, 16, u64::from(self.cell));
        if self.mark != 0 { put_fixed32(out, 17, self.mark); }
        if let Some(v) = self.left { put_u64(out, 18, u64::from(v)); }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Permission<'a> {
    pub what: &'a str,
    /// In words, such as "Take work back from other printers".
    pub title: &'a str,
    /// Members usually may.
    pub usual: bool,
    pub may: bool,
}

impl<'a> Message<'a> for Permission<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), number(3, false), number(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            what: hs_proto::text(found[0].bytes)?,
            title: hs_proto::text(found[1].bytes)?,
            usual: found[2].number != 0,
            may: found[3].number != 0,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.what.as_bytes());
        some_bytes(out, 2, self.title.as_bytes());
        some_u64(out, 3, u64::from(self.usual));
        some_u64(out, 4, u64::from(self.may));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Offered<'a> {
    pub what: &'a str,
    pub title: &'a str,
    /// What it can be done with, if there is a choice.
    pub choice: Repeated<'a, Choice<'a>>,
}

impl<'a> Message<'a> for Offered<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 3, |v| Choice::decode(v).is_some())?;
        Some(Self {
            what: hs_proto::text(found[0].bytes)?,
            title: hs_proto::text(found[1].bytes)?,
            choice: Repeated::In(message, 3),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.what.as_bytes());
        some_bytes(out, 2, self.title.as_bytes());
        self.choice.encode(out, 3);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Choice<'a> {
    pub title: &'a str,
    pub with: &'a [u8],
}

impl<'a> Message<'a> for Choice<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            title: hs_proto::text(found[0].bytes)?,
            with: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.title.as_bytes());
        some_bytes(out, 2, self.with);
    }
}

/// What `WhichPaper::is` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WhichPaperIs<'a> {
    /// The admins of this version.
    Admins(u32),
    /// What they have said last.
    Access,
    Pass(&'a [u8]),
}

impl WhichPaperIs<'_> {
    pub const ADMINS: u32 = 1;
    pub const ACCESS: u32 = 2;
    pub const PASS: u32 = 3;
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct WhichPaper<'a> {
    /// `None`: nothing, or something that is not known.
    pub is: Option<WhichPaperIs<'a>>,
}

impl<'a> Message<'a> for WhichPaper<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, true), bytes(2, true), bytes(3, true)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            is: match which {
                1 => Some(WhichPaperIs::Admins(found[0].number as u32)),
                2 => Some(WhichPaperIs::Access),
                3 => Some(WhichPaperIs::Pass(found[0].bytes)),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self.is {
            None => {}
            Some(WhichPaperIs::Admins(v)) => { put_u64(out, 1, u64::from(v)); }
            Some(WhichPaperIs::Access) => put_length(out, 2, 0),
            Some(WhichPaperIs::Pass(v)) => { put_bytes(out, 3, v); }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Invite<'a> {
    /// The SHA-256 of the ML-KEM key that the new one opens a session with, once.
    pub identity: &'a [u8],
    /// For how many seconds. Zero: no longer.
    pub seconds: u32,
}

impl<'a> Message<'a> for Invite<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            identity: found[0].bytes,
            seconds: found[1].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.identity);
        some_u64(out, 2, u64::from(self.seconds));
    }
}

/// Sealed for whoever has the invitation, so the device cannot read or change it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Letter<'a> {
    /// The one that it is to or from.
    pub identity: &'a [u8],
    /// From the new one, not to them.
    pub from_them: bool,
    pub piece: u32,
    pub pieces: u32,
    pub content: &'a [u8],
}

impl<'a> Message<'a> for Letter<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), number(3, false), number(4, false), bytes(5, false)];
        let mut found = [Slot::default(); 5];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            identity: found[0].bytes,
            from_them: found[1].number != 0,
            piece: found[2].number as u32,
            pieces: found[3].number as u32,
            content: found[4].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.identity);
        some_u64(out, 2, u64::from(self.from_them));
        some_u64(out, 3, u64::from(self.piece));
        some_u64(out, 4, u64::from(self.pieces));
        some_bytes(out, 5, self.content);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct WhichLetter<'a> {
    pub identity: &'a [u8],
    pub from_them: bool,
    pub piece: u32,
}

impl<'a> Message<'a> for WhichLetter<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), number(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            identity: found[0].bytes,
            from_them: found[1].number != 0,
            piece: found[2].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.identity);
        some_u64(out, 2, u64::from(self.from_them));
        some_u64(out, 3, u64::from(self.piece));
    }
}
