//! Made from proto/cluster.proto by `cargo run -p hs-proto-gen`: change that, not this.

#![allow(missing_docs, clippy::all, unused_imports, unused_variables, unused_mut)]

use alloc::vec::Vec;

use hs_proto::{Message, Numbers, Repeated, Slot, all, all_numbers, begin, bytes, eight, end, find, four, number, put_bytes, put_fixed32, put_fixed64, put_i32, put_length, put_u64, signed, some_bytes, some_u64, unsigned};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VoteKind(pub u32);

impl VoteKind {
    pub const NONE: Self = Self(0);
    /// "Would you vote for me in this term?"
    pub const PRE_VOTE: Self = Self(1);
    pub const PRE_VOTE_REPLY: Self = Self(2);
    pub const REQUEST_VOTE: Self = Self(3);
    pub const VOTE: Self = Self(4);
    /// "I lead this term."
    pub const HEARTBEAT: Self = Self(5);
    pub const HEARTBEAT_SEEN: Self = Self(6);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProposeAnswerOutcome(pub u32);

impl ProposeAnswerOutcome {
    pub const NONE: Self = Self(0);
    pub const DONE: Self = Self(1);
    pub const CHANGED: Self = Self(2);
    pub const FULL: Self = Self(3);
}

/// What `PeerMessage::say` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PeerMessageSay<'a> {
    /// The election of the cell's leader.
    Vote(Vote),
    /// Comparing the shared data.
    Groups(Groups<'a>),
    Buckets(Buckets<'a>),
    Entries(Entries<'a>),
    /// Passing a change to it on.
    Broadcast(Broadcast<'a>),
    /// "I hold this change to a job", to the leader that made it.
    Held(Held<'a>),
    /// Who is linked with whom in the fleet.
    Membership(Membership<'a>),
    /// Finding things in the fleet.
    Dht(Dht<'a>),
    /// Where members of the sender's cell are. Within a cell.
    Members(Devices<'a>),
    /// The cell's roster, passed on.
    Roster(RosterPart<'a>),
    /// Firmware updates.
    Update(&'a [u8]),
    /// Data kept for others.
    Kept(&'a [u8]),
    /// From the sender's machine to the receiver's. Within a cell.
    Machine(&'a [u8]),
    /// Files, fetched and kept for each other.
    File(&'a [u8]),
    /// Keys to what members wrote for the cell. Within a cell.
    Keys(&'a [u8]),
    /// What the cell agrees on. Within a cell.
    Records(&'a [u8]),
    /// Setting up a new device that may be near the receiver. Within a cell.
    Introduce(Introduce<'a>),
    Introduced(Introduced<'a>),
    /// From the sender's machine to the receiver's, of another cell or passed on in the
    /// receiver's own.
    Far(&'a [u8]),
    /// Logs of people's vaults, kept for them.
    Vault(&'a [u8]),
    /// Who may do what, and what devices have each other do.
    Access(&'a [u8]),
    /// What brings people back who have lost all their phones. Within a cell.
    Recovery(&'a [u8]),
}

impl PeerMessageSay<'_> {
    pub const VOTE: u32 = 1;
    pub const GROUPS: u32 = 2;
    pub const BUCKETS: u32 = 3;
    pub const ENTRIES: u32 = 4;
    pub const BROADCAST: u32 = 5;
    pub const HELD: u32 = 6;
    pub const MEMBERSHIP: u32 = 7;
    pub const DHT: u32 = 8;
    pub const MEMBERS: u32 = 9;
    pub const ROSTER: u32 = 10;
    pub const UPDATE: u32 = 11;
    pub const KEPT: u32 = 12;
    pub const MACHINE: u32 = 13;
    pub const FILE: u32 = 14;
    pub const KEYS: u32 = 15;
    pub const RECORDS: u32 = 16;
    pub const INTRODUCE: u32 = 17;
    pub const INTRODUCED: u32 = 18;
    pub const FAR: u32 = 19;
    pub const VAULT: u32 = 20;
    pub const ACCESS: u32 = 21;
    pub const RECOVERY: u32 = 22;
}

/// Everything but a hello, which is `01 ‖ lowest[1] ‖ highest[1]` and then a Hello.
/// Those three bytes are the same in every version, so that devices far apart learn
/// that they cannot talk. No message begins with 01.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PeerMessage<'a> {
    /// `None`: nothing, or something that is not known.
    pub say: Option<PeerMessageSay<'a>>,
}

impl<'a> Message<'a> for PeerMessage<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, true), bytes(2, true), bytes(3, true), bytes(4, true), bytes(5, true), bytes(6, true), bytes(7, true), bytes(8, true), bytes(9, true), bytes(10, true), bytes(11, true), bytes(12, true), bytes(13, true), bytes(14, true), bytes(15, true), bytes(16, true), bytes(17, true), bytes(18, true), bytes(19, true), bytes(20, true), bytes(21, true), bytes(22, true)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            say: match which {
                1 => Some(PeerMessageSay::Vote(Vote::decode(found[0].bytes)?)),
                2 => Some(PeerMessageSay::Groups(Groups::decode(found[0].bytes)?)),
                3 => Some(PeerMessageSay::Buckets(Buckets::decode(found[0].bytes)?)),
                4 => Some(PeerMessageSay::Entries(Entries::decode(found[0].bytes)?)),
                5 => Some(PeerMessageSay::Broadcast(Broadcast::decode(found[0].bytes)?)),
                6 => Some(PeerMessageSay::Held(Held::decode(found[0].bytes)?)),
                7 => Some(PeerMessageSay::Membership(Membership::decode(found[0].bytes)?)),
                8 => Some(PeerMessageSay::Dht(Dht::decode(found[0].bytes)?)),
                9 => Some(PeerMessageSay::Members(Devices::decode(found[0].bytes)?)),
                10 => Some(PeerMessageSay::Roster(RosterPart::decode(found[0].bytes)?)),
                11 => Some(PeerMessageSay::Update(found[0].bytes)),
                12 => Some(PeerMessageSay::Kept(found[0].bytes)),
                13 => Some(PeerMessageSay::Machine(found[0].bytes)),
                14 => Some(PeerMessageSay::File(found[0].bytes)),
                15 => Some(PeerMessageSay::Keys(found[0].bytes)),
                16 => Some(PeerMessageSay::Records(found[0].bytes)),
                17 => Some(PeerMessageSay::Introduce(Introduce::decode(found[0].bytes)?)),
                18 => Some(PeerMessageSay::Introduced(Introduced::decode(found[0].bytes)?)),
                19 => Some(PeerMessageSay::Far(found[0].bytes)),
                20 => Some(PeerMessageSay::Vault(found[0].bytes)),
                21 => Some(PeerMessageSay::Access(found[0].bytes)),
                22 => Some(PeerMessageSay::Recovery(found[0].bytes)),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self.say {
            None => {}
            Some(PeerMessageSay::Vote(v)) => { let at = begin(out, 1); v.encode(out); end(out, at); }
            Some(PeerMessageSay::Groups(v)) => { let at = begin(out, 2); v.encode(out); end(out, at); }
            Some(PeerMessageSay::Buckets(v)) => { let at = begin(out, 3); v.encode(out); end(out, at); }
            Some(PeerMessageSay::Entries(v)) => { let at = begin(out, 4); v.encode(out); end(out, at); }
            Some(PeerMessageSay::Broadcast(v)) => { let at = begin(out, 5); v.encode(out); end(out, at); }
            Some(PeerMessageSay::Held(v)) => { let at = begin(out, 6); v.encode(out); end(out, at); }
            Some(PeerMessageSay::Membership(v)) => { let at = begin(out, 7); v.encode(out); end(out, at); }
            Some(PeerMessageSay::Dht(v)) => { let at = begin(out, 8); v.encode(out); end(out, at); }
            Some(PeerMessageSay::Members(v)) => { let at = begin(out, 9); v.encode(out); end(out, at); }
            Some(PeerMessageSay::Roster(v)) => { let at = begin(out, 10); v.encode(out); end(out, at); }
            Some(PeerMessageSay::Update(v)) => { put_bytes(out, 11, v); }
            Some(PeerMessageSay::Kept(v)) => { put_bytes(out, 12, v); }
            Some(PeerMessageSay::Machine(v)) => { put_bytes(out, 13, v); }
            Some(PeerMessageSay::File(v)) => { put_bytes(out, 14, v); }
            Some(PeerMessageSay::Keys(v)) => { put_bytes(out, 15, v); }
            Some(PeerMessageSay::Records(v)) => { put_bytes(out, 16, v); }
            Some(PeerMessageSay::Introduce(v)) => { let at = begin(out, 17); v.encode(out); end(out, at); }
            Some(PeerMessageSay::Introduced(v)) => { let at = begin(out, 18); v.encode(out); end(out, at); }
            Some(PeerMessageSay::Far(v)) => { put_bytes(out, 19, v); }
            Some(PeerMessageSay::Vault(v)) => { put_bytes(out, 20, v); }
            Some(PeerMessageSay::Access(v)) => { put_bytes(out, 21, v); }
            Some(PeerMessageSay::Recovery(v)) => { put_bytes(out, 22, v); }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Hello<'a> {
    /// Digests of what the sender has of the shared data. The cell's and the jobs' only
    /// to a device of the same cell.
    pub fleet: Option<Root>,
    pub cell: Option<Root>,
    pub jobs: Option<Root>,
    /// "Say hello back at once."
    pub answer: bool,
    /// The sender is on a network, or has one of its own: its radio cannot go to another
    /// channel.
    pub on_network: bool,
    /// Off its network, and in touch with others by radio: the channel they stay on, the
    /// one of them that all go by (the first eight bytes of its identity), and whether that
    /// one says `on_network`.
    pub channel: u32,
    pub anchor: &'a [u8],
    pub anchor_on_network: bool,
}

impl<'a> Message<'a> for Hello<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), bytes(3, false), number(4, false), number(5, false), number(6, false), bytes(7, false), number(8, false)];
        let mut found = [Slot::default(); 8];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            fleet: if found[0].there { Some(Root::decode(found[0].bytes)?) } else { None },
            cell: if found[1].there { Some(Root::decode(found[1].bytes)?) } else { None },
            jobs: if found[2].there { Some(Root::decode(found[2].bytes)?) } else { None },
            answer: found[3].number != 0,
            on_network: found[4].number != 0,
            channel: found[5].number as u32,
            anchor: found[6].bytes,
            anchor_on_network: found[7].number != 0,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if let Some(v) = self.fleet { let at = begin(out, 1); v.encode(out); end(out, at); }
        if let Some(v) = self.cell { let at = begin(out, 2); v.encode(out); end(out, at); }
        if let Some(v) = self.jobs { let at = begin(out, 3); v.encode(out); end(out, at); }
        some_u64(out, 4, u64::from(self.answer));
        some_u64(out, 5, u64::from(self.on_network));
        some_u64(out, 6, u64::from(self.channel));
        some_bytes(out, 7, self.anchor);
        some_u64(out, 8, u64::from(self.anchor_on_network));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Root {
    pub digest: u64,
    /// This copy has been in touch with others lately: it knows what was deleted.
    pub in_touch: bool,
}

impl<'a> Message<'a> for Root {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[eight(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            digest: found[0].number,
            in_touch: found[1].number != 0,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.digest != 0 { put_fixed64(out, 1, self.digest); }
        some_u64(out, 2, u64::from(self.in_touch));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Vote {
    pub kind: VoteKind,
    pub term: u64,
    pub granted: bool,
}

impl<'a> Message<'a> for Vote {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false), number(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            kind: VoteKind(found[0].number as u32),
            term: found[1].number,
            granted: found[2].number != 0,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.kind.0));
        some_u64(out, 2, self.term);
        some_u64(out, 3, u64::from(self.granted));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Groups<'a> {
    pub scope: u32,
    /// Sixteen, of eight bytes each.
    pub digests: &'a [u8],
}

impl<'a> Message<'a> for Groups<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            scope: found[0].number as u32,
            digests: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.scope));
        some_bytes(out, 2, self.digests);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Buckets<'a> {
    pub scope: u32,
    pub group: u32,
    /// Sixteen, of eight bytes each.
    pub digests: &'a [u8],
}

impl<'a> Message<'a> for Buckets<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false), bytes(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            scope: found[0].number as u32,
            group: found[1].number as u32,
            digests: found[2].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.scope));
        some_u64(out, 2, u64::from(self.group));
        some_bytes(out, 3, self.digests);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Entries<'a> {
    pub scope: u32,
    pub bucket: u32,
    /// There are no more in this bucket.
    pub last: bool,
    /// "Answer with those of yours that I do not have."
    pub answer: bool,
    pub change: Repeated<'a, Change<'a>>,
}

impl<'a> Message<'a> for Entries<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false), number(3, false), number(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 5, |v| Change::decode(v).is_some())?;
        Some(Self {
            scope: found[0].number as u32,
            bucket: found[1].number as u32,
            last: found[2].number != 0,
            answer: found[3].number != 0,
            change: Repeated::In(message, 5),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.scope));
        some_u64(out, 2, u64::from(self.bucket));
        some_u64(out, 3, u64::from(self.last));
        some_u64(out, 4, u64::from(self.answer));
        self.change.encode(out, 5);
    }
}

/// A change to the shared data: the later one to a key wins.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Change<'a> {
    pub time: u64,
    /// The device that made it: the first eight bytes of its identity.
    pub replica: &'a [u8],
    pub key: &'a [u8],
    /// None: it was deleted.
    pub value: Option<&'a [u8]>,
}

impl<'a> Message<'a> for Change<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false), bytes(3, false), bytes(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            time: found[0].number,
            replica: found[1].bytes,
            key: found[2].bytes,
            value: found[3].some(),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, self.time);
        some_bytes(out, 2, self.replica);
        some_bytes(out, 3, self.key);
        if let Some(v) = self.value { put_bytes(out, 4, v); }
    }
}

/// What `Broadcast::what` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum BroadcastWhat<'a> {
    Gossip(Gossip<'a>),
    /// The ids of changes that the sender has, eight bytes each.
    Have(&'a [u8]),
    /// "Send me these."
    Want(&'a [u8]),
    /// "Do not send me whole ones."
    Prune,
}

impl BroadcastWhat<'_> {
    pub const GOSSIP: u32 = 2;
    pub const HAVE: u32 = 3;
    pub const WANT: u32 = 4;
    pub const PRUNE: u32 = 5;
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Broadcast<'a> {
    pub scope: u32,
    /// `None`: nothing, or something that is not known.
    pub what: Option<BroadcastWhat<'a>>,
}

impl<'a> Message<'a> for Broadcast<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, true), bytes(3, true), bytes(4, true), bytes(5, true)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            scope: found[0].number as u32,
            what: match which {
                2 => Some(BroadcastWhat::Gossip(Gossip::decode(found[1].bytes)?)),
                3 => Some(BroadcastWhat::Have(found[1].bytes)),
                4 => Some(BroadcastWhat::Want(found[1].bytes)),
                5 => Some(BroadcastWhat::Prune),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.scope));
        match self.what {
            None => {}
            Some(BroadcastWhat::Gossip(v)) => { let at = begin(out, 2); v.encode(out); end(out, at); }
            Some(BroadcastWhat::Have(v)) => { put_bytes(out, 3, v); }
            Some(BroadcastWhat::Want(v)) => { put_bytes(out, 4, v); }
            Some(BroadcastWhat::Prune) => put_length(out, 5, 0),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Gossip<'a> {
    pub hops: u32,
    /// A Change, as whoever made it wrote it: it is known by a hash of these bytes.
    pub change: &'a [u8],
}

impl<'a> Message<'a> for Gossip<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            hops: found[0].number as u32,
            change: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.hops));
        some_bytes(out, 2, self.change);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Held<'a> {
    pub time: u64,
    pub key: &'a [u8],
}

impl<'a> Message<'a> for Held<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            time: found[0].number,
            key: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, self.time);
        some_bytes(out, 2, self.key);
    }
}

/// How to reach a device of the fleet.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Device<'a> {
    pub identity: &'a [u8],
    pub transport_key: &'a [u8],
    /// None: not known.
    pub ipv4: &'a [u8],
    pub port: u32,
}

impl<'a> Message<'a> for Device<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), bytes(3, false), number(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            identity: found[0].bytes,
            transport_key: found[1].bytes,
            ipv4: found[2].bytes,
            port: found[3].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.identity);
        some_bytes(out, 2, self.transport_key);
        some_bytes(out, 3, self.ipv4);
        some_u64(out, 4, u64::from(self.port));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Devices<'a> {
    pub device: Repeated<'a, Device<'a>>,
}

impl<'a> Message<'a> for Devices<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[];
        let mut found = [Slot::default(); 0];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 1, |v| Device::decode(v).is_some())?;
        Some(Self {
            device: Repeated::In(message, 1),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        self.device.encode(out, 1);
    }
}

/// What `Membership::what` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum MembershipWhat<'a> {
    Join,
    /// Word of a new device.
    ForwardJoin(ForwardJoin<'a>),
    Joined,
    Disconnect,
    /// "Will you link with me?" True: it has to.
    Neighbor(bool),
    /// Whether it will.
    NeighborReply(bool),
    /// Names to swap.
    Shuffle(Shuffle<'a>),
    /// The other half.
    ShuffleReply(ShuffleReply<'a>),
}

impl MembershipWhat<'_> {
    pub const JOIN: u32 = 1;
    pub const FORWARD_JOIN: u32 = 2;
    pub const JOINED: u32 = 3;
    pub const DISCONNECT: u32 = 4;
    pub const NEIGHBOR: u32 = 5;
    pub const NEIGHBOR_REPLY: u32 = 6;
    pub const SHUFFLE: u32 = 7;
    pub const SHUFFLE_REPLY: u32 = 8;
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Membership<'a> {
    /// `None`: nothing, or something that is not known.
    pub what: Option<MembershipWhat<'a>>,
}

impl<'a> Message<'a> for Membership<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, true), bytes(2, true), bytes(3, true), bytes(4, true), number(5, true), number(6, true), bytes(7, true), bytes(8, true)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            what: match which {
                1 => Some(MembershipWhat::Join),
                2 => Some(MembershipWhat::ForwardJoin(ForwardJoin::decode(found[0].bytes)?)),
                3 => Some(MembershipWhat::Joined),
                4 => Some(MembershipWhat::Disconnect),
                5 => Some(MembershipWhat::Neighbor(found[0].number != 0)),
                6 => Some(MembershipWhat::NeighborReply(found[0].number != 0)),
                7 => Some(MembershipWhat::Shuffle(Shuffle::decode(found[0].bytes)?)),
                8 => Some(MembershipWhat::ShuffleReply(ShuffleReply::decode(found[0].bytes)?)),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self.what {
            None => {}
            Some(MembershipWhat::Join) => put_length(out, 1, 0),
            Some(MembershipWhat::ForwardJoin(v)) => { let at = begin(out, 2); v.encode(out); end(out, at); }
            Some(MembershipWhat::Joined) => put_length(out, 3, 0),
            Some(MembershipWhat::Disconnect) => put_length(out, 4, 0),
            Some(MembershipWhat::Neighbor(v)) => { put_u64(out, 5, u64::from(v)); }
            Some(MembershipWhat::NeighborReply(v)) => { put_u64(out, 6, u64::from(v)); }
            Some(MembershipWhat::Shuffle(v)) => { let at = begin(out, 7); v.encode(out); end(out, at); }
            Some(MembershipWhat::ShuffleReply(v)) => { let at = begin(out, 8); v.encode(out); end(out, at); }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ForwardJoin<'a> {
    pub device: Option<Device<'a>>,
    pub ttl: u32,
}

impl<'a> Message<'a> for ForwardJoin<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            device: if found[0].there { Some(Device::decode(found[0].bytes)?) } else { None },
            ttl: found[1].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if let Some(v) = self.device { let at = begin(out, 1); v.encode(out); end(out, at); }
        some_u64(out, 2, u64::from(self.ttl));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Shuffle<'a> {
    pub id: u32,
    pub origin: Option<Device<'a>>,
    pub device: Repeated<'a, Device<'a>>,
    pub ttl: u32,
}

impl<'a> Message<'a> for Shuffle<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, false), bytes(2, false), number(4, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 3, |v| Device::decode(v).is_some())?;
        Some(Self {
            id: found[0].number as u32,
            origin: if found[1].there { Some(Device::decode(found[1].bytes)?) } else { None },
            device: Repeated::In(message, 3),
            ttl: found[2].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.id != 0 { put_fixed32(out, 1, self.id); }
        if let Some(v) = self.origin { let at = begin(out, 2); v.encode(out); end(out, at); }
        self.device.encode(out, 3);
        some_u64(out, 4, u64::from(self.ttl));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ShuffleReply<'a> {
    pub id: u32,
    pub device: Repeated<'a, Device<'a>>,
}

impl<'a> Message<'a> for ShuffleReply<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, false)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 2, |v| Device::decode(v).is_some())?;
        Some(Self {
            id: found[0].number as u32,
            device: Repeated::In(message, 2),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.id != 0 { put_fixed32(out, 1, self.id); }
        self.device.encode(out, 2);
    }
}

/// What `Dht::what` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum DhtWhat<'a> {
    Ping(u32),
    Pong(u32),
    Find(Find<'a>),
    Found(Found<'a>),
    Store(Store<'a>),
}

impl DhtWhat<'_> {
    pub const PING: u32 = 1;
    pub const PONG: u32 = 2;
    pub const FIND: u32 = 3;
    pub const FOUND: u32 = 4;
    pub const STORE: u32 = 5;
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Dht<'a> {
    /// `None`: nothing, or something that is not known.
    pub what: Option<DhtWhat<'a>>,
}

impl<'a> Message<'a> for Dht<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, true), four(2, true), bytes(3, true), bytes(4, true), bytes(5, true)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            what: match which {
                1 => Some(DhtWhat::Ping(found[0].number as u32)),
                2 => Some(DhtWhat::Pong(found[0].number as u32)),
                3 => Some(DhtWhat::Find(Find::decode(found[0].bytes)?)),
                4 => Some(DhtWhat::Found(Found::decode(found[0].bytes)?)),
                5 => Some(DhtWhat::Store(Store::decode(found[0].bytes)?)),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self.what {
            None => {}
            Some(DhtWhat::Ping(v)) => { put_fixed32(out, 1, v); }
            Some(DhtWhat::Pong(v)) => { put_fixed32(out, 2, v); }
            Some(DhtWhat::Find(v)) => { let at = begin(out, 3); v.encode(out); end(out, at); }
            Some(DhtWhat::Found(v)) => { let at = begin(out, 4); v.encode(out); end(out, at); }
            Some(DhtWhat::Store(v)) => { let at = begin(out, 5); v.encode(out); end(out, at); }
        }
    }
}

/// "Who is nearest this?"
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Find<'a> {
    pub id: u32,
    pub target: &'a [u8],
    /// "And what is under it?"
    pub value: bool,
}

impl<'a> Message<'a> for Find<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, false), bytes(2, false), number(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].number as u32,
            target: found[1].bytes,
            value: found[2].number != 0,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.id != 0 { put_fixed32(out, 1, self.id); }
        some_bytes(out, 2, self.target);
        some_u64(out, 3, u64::from(self.value));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Found<'a> {
    pub id: u32,
    pub device: Repeated<'a, Device<'a>>,
    /// As many as fit.
    pub entry: Repeated<'a, Entry<'a>>,
}

impl<'a> Message<'a> for Found<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, false)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 2, |v| Device::decode(v).is_some())?;
        all(message, 3, |v| Entry::decode(v).is_some())?;
        Some(Self {
            id: found[0].number as u32,
            device: Repeated::In(message, 2),
            entry: Repeated::In(message, 3),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.id != 0 { put_fixed32(out, 1, self.id); }
        self.device.encode(out, 2);
        self.entry.encode(out, 3);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Store<'a> {
    pub key: &'a [u8],
    pub entry: Option<Entry<'a>>,
}

impl<'a> Message<'a> for Store<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            key: found[0].bytes,
            entry: if found[1].there { Some(Entry::decode(found[1].bytes)?) } else { None },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.key);
        if let Some(v) = self.entry { let at = begin(out, 2); v.encode(out); end(out, at); }
    }
}

/// Only its writer stores one.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Entry<'a> {
    /// An identity.
    pub writer: &'a [u8],
    pub stamp: u64,
    /// In seconds.
    pub ttl: u32,
    /// Of a cell's key a Device; of a release's or a policy's a Holder.
    pub data: &'a [u8],
}

impl<'a> Message<'a> for Entry<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), number(3, false), bytes(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            writer: found[0].bytes,
            stamp: found[1].number,
            ttl: found[2].number as u32,
            data: found[3].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.writer);
        some_u64(out, 2, self.stamp);
        some_u64(out, 3, u64::from(self.ttl));
        some_bytes(out, 4, self.data);
    }
}

/// Who has a firmware release whole, or an update policy, and which.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Holder<'a> {
    pub device: Option<Device<'a>>,
    /// The release's id, or the policy's SHA-256.
    pub id: &'a [u8],
    /// The release's version, or the policy's serial.
    pub version: u64,
    /// The release is a beta.
    pub beta: bool,
}

impl<'a> Message<'a> for Holder<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), number(3, false), number(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            device: if found[0].there { Some(Device::decode(found[0].bytes)?) } else { None },
            id: found[1].bytes,
            version: found[2].number,
            beta: found[3].number != 0,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if let Some(v) = self.device { let at = begin(out, 1); v.encode(out); end(out, at); }
        some_bytes(out, 2, self.id);
        some_u64(out, 3, self.version);
        some_u64(out, 4, u64::from(self.beta));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RosterPart<'a> {
    pub serial: u64,
    pub piece: u32,
    /// How many there are. Zero: "that is the newest I have".
    pub pieces: u32,
    pub content: &'a [u8],
}

impl<'a> Message<'a> for RosterPart<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false), number(3, false), bytes(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            serial: found[0].number,
            piece: found[1].number as u32,
            pieces: found[2].number as u32,
            content: found[3].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, self.serial);
        some_u64(out, 2, u64::from(self.piece));
        some_u64(out, 3, u64::from(self.pieces));
        some_bytes(out, 4, self.content);
    }
}

/// What `Update::say` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum UpdateSay<'a> {
    Ask,
    Piece(&'a [u8]),
    /// "I do not have that."
    None,
}

impl UpdateSay<'_> {
    pub const ASK: u32 = 4;
    pub const PIECE: u32 = 5;
    pub const NONE: u32 = 6;
}

/// docs/protocols/updates.md says what the parts of a release are.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Update<'a> {
    /// The release's id, or the policy's SHA-256.
    pub object: &'a [u8],
    pub what: u32,
    pub index: u32,
    /// `None`: nothing, or something that is not known.
    pub say: Option<UpdateSay<'a>>,
}

impl<'a> Message<'a> for Update<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), number(3, false), bytes(4, true), bytes(5, true), bytes(6, true)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            object: found[0].bytes,
            what: found[1].number as u32,
            index: found[2].number as u32,
            say: match which {
                4 => Some(UpdateSay::Ask),
                5 => Some(UpdateSay::Piece(found[3].bytes)),
                6 => Some(UpdateSay::None),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.object);
        some_u64(out, 2, u64::from(self.what));
        some_u64(out, 3, u64::from(self.index));
        match self.say {
            None => {}
            Some(UpdateSay::Ask) => put_length(out, 4, 0),
            Some(UpdateSay::Piece(v)) => { put_bytes(out, 5, v); }
            Some(UpdateSay::None) => put_length(out, 6, 0),
        }
    }
}

/// What `Kept::say` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum KeptSay<'a> {
    /// One that fits.
    Whole(&'a [u8]),
    /// "I have one of this many bytes for you."
    Offer(Offer),
    Ask(Ask),
    Piece(Piece<'a>),
    /// "That is all", or "I do not want it".
    Done(u32),
}

impl KeptSay<'_> {
    pub const WHOLE: u32 = 1;
    pub const OFFER: u32 = 2;
    pub const ASK: u32 = 3;
    pub const PIECE: u32 = 4;
    pub const DONE: u32 = 5;
}

/// How a ShardMessage gets there (docs/protocols/proofs.md), in pieces if it has to.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Kept<'a> {
    /// `None`: nothing, or something that is not known.
    pub say: Option<KeptSay<'a>>,
}

impl<'a> Message<'a> for Kept<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, true), bytes(2, true), bytes(3, true), bytes(4, true), four(5, true)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            say: match which {
                1 => Some(KeptSay::Whole(found[0].bytes)),
                2 => Some(KeptSay::Offer(Offer::decode(found[0].bytes)?)),
                3 => Some(KeptSay::Ask(Ask::decode(found[0].bytes)?)),
                4 => Some(KeptSay::Piece(Piece::decode(found[0].bytes)?)),
                5 => Some(KeptSay::Done(found[0].number as u32)),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self.say {
            None => {}
            Some(KeptSay::Whole(v)) => { put_bytes(out, 1, v); }
            Some(KeptSay::Offer(v)) => { let at = begin(out, 2); v.encode(out); end(out, at); }
            Some(KeptSay::Ask(v)) => { let at = begin(out, 3); v.encode(out); end(out, at); }
            Some(KeptSay::Piece(v)) => { let at = begin(out, 4); v.encode(out); end(out, at); }
            Some(KeptSay::Done(v)) => { put_fixed32(out, 5, v); }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Offer {
    pub id: u32,
    pub length: u32,
}

impl<'a> Message<'a> for Offer {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].number as u32,
            length: found[1].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.id != 0 { put_fixed32(out, 1, self.id); }
        some_u64(out, 2, u64::from(self.length));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Ask {
    pub id: u32,
    pub index: u32,
}

impl<'a> Message<'a> for Ask {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].number as u32,
            index: found[1].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.id != 0 { put_fixed32(out, 1, self.id); }
        some_u64(out, 2, u64::from(self.index));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Piece<'a> {
    pub id: u32,
    pub index: u32,
    pub content: &'a [u8],
}

impl<'a> Message<'a> for Piece<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, false), number(2, false), bytes(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].number as u32,
            index: found[1].number as u32,
            content: found[2].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.id != 0 { put_fixed32(out, 1, self.id); }
        some_u64(out, 2, u64::from(self.index));
        some_bytes(out, 3, self.content);
    }
}

/// What `ShardMessage::say` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ShardMessageSay<'a> {
    /// "Keep this head": from its writer.
    PushHead(Head<'a>),
    /// "Keep this shard": from its writer.
    PushShard(PushShard<'a>),
    GetHead(GetHead<'a>),
    HeadIs(HeadIs<'a>),
    Read(ReadShard<'a>),
    ReadIs(ReadIs<'a>),
    /// "Send me this shard afresh": to its writer.
    Fresh(ShardName<'a>),
    PushChanges(PushChanges<'a>),
    /// "My shard is at this version: its witness now?" To its writer.
    Witness(Witness<'a>),
    /// "Which key does this writer sign with?" An identity.
    GetSigner(&'a [u8]),
    SignerIs(SignerIs<'a>),
}

impl ShardMessageSay<'_> {
    pub const PUSH_HEAD: u32 = 1;
    pub const PUSH_SHARD: u32 = 2;
    pub const GET_HEAD: u32 = 3;
    pub const HEAD_IS: u32 = 4;
    pub const READ: u32 = 5;
    pub const READ_IS: u32 = 6;
    pub const FRESH: u32 = 7;
    pub const PUSH_CHANGES: u32 = 8;
    pub const WITNESS: u32 = 9;
    pub const GET_SIGNER: u32 = 10;
    pub const SIGNER_IS: u32 = 11;
}

/// Checkpoints, shards, updates and proofs are hashed or signed, so they have forms of
/// their own: docs/protocols/proofs.md. Here they are bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ShardMessage<'a> {
    /// `None`: nothing, or something that is not known.
    pub say: Option<ShardMessageSay<'a>>,
}

impl<'a> Message<'a> for ShardMessage<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, true), bytes(2, true), bytes(3, true), bytes(4, true), bytes(5, true), bytes(6, true), bytes(7, true), bytes(8, true), bytes(9, true), bytes(10, true), bytes(11, true)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            say: match which {
                1 => Some(ShardMessageSay::PushHead(Head::decode(found[0].bytes)?)),
                2 => Some(ShardMessageSay::PushShard(PushShard::decode(found[0].bytes)?)),
                3 => Some(ShardMessageSay::GetHead(GetHead::decode(found[0].bytes)?)),
                4 => Some(ShardMessageSay::HeadIs(HeadIs::decode(found[0].bytes)?)),
                5 => Some(ShardMessageSay::Read(ReadShard::decode(found[0].bytes)?)),
                6 => Some(ShardMessageSay::ReadIs(ReadIs::decode(found[0].bytes)?)),
                7 => Some(ShardMessageSay::Fresh(ShardName::decode(found[0].bytes)?)),
                8 => Some(ShardMessageSay::PushChanges(PushChanges::decode(found[0].bytes)?)),
                9 => Some(ShardMessageSay::Witness(Witness::decode(found[0].bytes)?)),
                10 => Some(ShardMessageSay::GetSigner(found[0].bytes)),
                11 => Some(ShardMessageSay::SignerIs(SignerIs::decode(found[0].bytes)?)),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self.say {
            None => {}
            Some(ShardMessageSay::PushHead(v)) => { let at = begin(out, 1); v.encode(out); end(out, at); }
            Some(ShardMessageSay::PushShard(v)) => { let at = begin(out, 2); v.encode(out); end(out, at); }
            Some(ShardMessageSay::GetHead(v)) => { let at = begin(out, 3); v.encode(out); end(out, at); }
            Some(ShardMessageSay::HeadIs(v)) => { let at = begin(out, 4); v.encode(out); end(out, at); }
            Some(ShardMessageSay::Read(v)) => { let at = begin(out, 5); v.encode(out); end(out, at); }
            Some(ShardMessageSay::ReadIs(v)) => { let at = begin(out, 6); v.encode(out); end(out, at); }
            Some(ShardMessageSay::Fresh(v)) => { let at = begin(out, 7); v.encode(out); end(out, at); }
            Some(ShardMessageSay::PushChanges(v)) => { let at = begin(out, 8); v.encode(out); end(out, at); }
            Some(ShardMessageSay::Witness(v)) => { let at = begin(out, 9); v.encode(out); end(out, at); }
            Some(ShardMessageSay::GetSigner(v)) => { put_bytes(out, 10, v); }
            Some(ShardMessageSay::SignerIs(v)) => { let at = begin(out, 11); v.encode(out); end(out, at); }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Branch<'a> {
    /// An identity.
    pub writer: &'a [u8],
    pub branch: &'a [u8],
}

impl<'a> Message<'a> for Branch<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            writer: found[0].bytes,
            branch: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.writer);
        some_bytes(out, 2, self.branch);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Head<'a> {
    pub checkpoint: &'a [u8],
    /// How many bits of a key name its shard.
    pub depth: u32,
    /// Oldest first.
    pub update: Repeated<'a, HeadUpdate<'a>>,
}

impl<'a> Message<'a> for Head<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 3, |v| HeadUpdate::decode(v).is_some())?;
        Some(Self {
            checkpoint: found[0].bytes,
            depth: found[1].number as u32,
            update: Repeated::In(message, 3),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.checkpoint);
        some_u64(out, 2, u64::from(self.depth));
        self.update.encode(out, 3);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct HeadUpdate<'a> {
    pub version: u64,
    pub update: &'a [u8],
}

impl<'a> Message<'a> for HeadUpdate<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            version: found[0].number,
            update: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, self.version);
        some_bytes(out, 2, self.update);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PushShard<'a> {
    pub checkpoint: &'a [u8],
    pub shard: &'a [u8],
}

impl<'a> Message<'a> for PushShard<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            checkpoint: found[0].bytes,
            shard: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.checkpoint);
        some_bytes(out, 2, self.shard);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GetHead<'a> {
    pub id: u32,
    pub branch: Option<Branch<'a>>,
    /// "I have the updates up to this version."
    pub since: u64,
    /// The version of the newest checkpoint it has.
    pub have: u64,
}

impl<'a> Message<'a> for GetHead<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, false), bytes(2, false), number(3, false), number(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].number as u32,
            branch: if found[1].there { Some(Branch::decode(found[1].bytes)?) } else { None },
            since: found[2].number,
            have: found[3].number,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.id != 0 { put_fixed32(out, 1, self.id); }
        if let Some(v) = self.branch { let at = begin(out, 2); v.encode(out); end(out, at); }
        some_u64(out, 3, self.since);
        some_u64(out, 4, self.have);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct HeadIs<'a> {
    pub id: u32,
    /// None: it is not here, or
    pub head: Option<Head<'a>>,
    /// yours is the newest.
    pub same: bool,
}

impl<'a> Message<'a> for HeadIs<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, false), bytes(2, false), number(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].number as u32,
            head: if found[1].there { Some(Head::decode(found[1].bytes)?) } else { None },
            same: found[2].number != 0,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.id != 0 { put_fixed32(out, 1, self.id); }
        if let Some(v) = self.head { let at = begin(out, 2); v.encode(out); end(out, at); }
        some_u64(out, 3, u64::from(self.same));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ReadShard<'a> {
    pub id: u32,
    pub branch: Option<Branch<'a>>,
    pub key: &'a [u8],
    /// How deep the reader thinks that the branch is cut.
    pub depth: u32,
    /// How deep it knows the way to the key, at this version.
    pub known: u32,
    pub version: u64,
}

impl<'a> Message<'a> for ReadShard<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, false), bytes(2, false), bytes(3, false), number(4, false), number(5, false), number(6, false)];
        let mut found = [Slot::default(); 6];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].number as u32,
            branch: if found[1].there { Some(Branch::decode(found[1].bytes)?) } else { None },
            key: found[2].bytes,
            depth: found[3].number as u32,
            known: found[4].number as u32,
            version: found[5].number,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.id != 0 { put_fixed32(out, 1, self.id); }
        if let Some(v) = self.branch { let at = begin(out, 2); v.encode(out); end(out, at); }
        some_bytes(out, 3, self.key);
        some_u64(out, 4, u64::from(self.depth));
        some_u64(out, 5, u64::from(self.known));
        some_u64(out, 6, self.version);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ReadIs<'a> {
    pub id: u32,
    /// None: it is not held here.
    pub item: Option<ProvedItem<'a>>,
}

impl<'a> Message<'a> for ReadIs<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].number as u32,
            item: if found[1].there { Some(ProvedItem::decode(found[1].bytes)?) } else { None },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.id != 0 { put_fixed32(out, 1, self.id); }
        if let Some(v) = self.item { let at = begin(out, 2); v.encode(out); end(out, at); }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ProvedItem<'a> {
    /// None: the one that the reader asked at.
    pub checkpoint: Option<&'a [u8]>,
    /// None: there is no such item.
    pub value: Option<&'a [u8]>,
    pub proof: &'a [u8],
}

impl<'a> Message<'a> for ProvedItem<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), bytes(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            checkpoint: found[0].some(),
            value: found[1].some(),
            proof: found[2].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if let Some(v) = self.checkpoint { put_bytes(out, 1, v); }
        if let Some(v) = self.value { put_bytes(out, 2, v); }
        some_bytes(out, 3, self.proof);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ShardName<'a> {
    pub branch: Option<Branch<'a>>,
    /// The first bits of the keys in it, and how many of them count.
    pub prefix: &'a [u8],
    pub bits: u32,
}

impl<'a> Message<'a> for ShardName<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), number(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            branch: if found[0].there { Some(Branch::decode(found[0].bytes)?) } else { None },
            prefix: found[1].bytes,
            bits: found[2].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if let Some(v) = self.branch { let at = begin(out, 1); v.encode(out); end(out, at); }
        some_bytes(out, 2, self.prefix);
        some_u64(out, 3, u64::from(self.bits));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PushChanges<'a> {
    pub shard: Option<ShardName<'a>>,
    pub base: u64,
    pub version: u64,
    /// At `version`.
    pub root: &'a [u8],
    pub witness: &'a [u8],
    pub change: Repeated<'a, ItemChange<'a>>,
}

impl<'a> Message<'a> for PushChanges<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), number(3, false), bytes(4, false), bytes(5, false)];
        let mut found = [Slot::default(); 5];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 6, |v| ItemChange::decode(v).is_some())?;
        Some(Self {
            shard: if found[0].there { Some(ShardName::decode(found[0].bytes)?) } else { None },
            base: found[1].number,
            version: found[2].number,
            root: found[3].bytes,
            witness: found[4].bytes,
            change: Repeated::In(message, 6),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if let Some(v) = self.shard { let at = begin(out, 1); v.encode(out); end(out, at); }
        some_u64(out, 2, self.base);
        some_u64(out, 3, self.version);
        some_bytes(out, 4, self.root);
        some_bytes(out, 5, self.witness);
        self.change.encode(out, 6);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ItemChange<'a> {
    pub key: &'a [u8],
    /// None: it was removed.
    pub value: Option<&'a [u8]>,
}

impl<'a> Message<'a> for ItemChange<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            key: found[0].bytes,
            value: found[1].some(),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.key);
        if let Some(v) = self.value { put_bytes(out, 2, v); }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Witness<'a> {
    pub id: u32,
    pub shard: Option<ShardName<'a>>,
    pub since: u64,
}

impl<'a> Message<'a> for Witness<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, false), bytes(2, false), number(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].number as u32,
            shard: if found[1].there { Some(ShardName::decode(found[1].bytes)?) } else { None },
            since: found[2].number,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.id != 0 { put_fixed32(out, 1, self.id); }
        if let Some(v) = self.shard { let at = begin(out, 2); v.encode(out); end(out, at); }
        some_u64(out, 3, self.since);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SignerIs<'a> {
    pub writer: &'a [u8],
    /// None: it is not held here.
    pub record: &'a [u8],
}

impl<'a> Message<'a> for SignerIs<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            writer: found[0].bytes,
            record: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.writer);
        some_bytes(out, 2, self.record);
    }
}

/// What `File::say` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum FileSay<'a> {
    Want(Want<'a>),
    Packet(FilePacket<'a>),
    /// "I do not have that": its short id.
    NotHere(&'a [u8]),
    Ask(FileAsk<'a>),
    Have(Have<'a>),
    AskMap(MapAsk<'a>),
    Map(MapPart<'a>),
    Keep(Keep<'a>),
    Forget(Forget<'a>),
}

impl FileSay<'_> {
    pub const WANT: u32 = 1;
    pub const PACKET: u32 = 2;
    pub const NOT_HERE: u32 = 3;
    pub const ASK: u32 = 4;
    pub const HAVE: u32 = 5;
    pub const ASK_MAP: u32 = 6;
    pub const MAP: u32 = 7;
    pub const KEEP: u32 = 8;
    pub const FORGET: u32 = 9;
}

/// docs/protocols/files.md. A file's `id` is 32 bytes, its `short_id` the first eight.
/// Sets of pieces are sixteen bytes, the highest first.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct File<'a> {
    /// `None`: nothing, or something that is not known.
    pub say: Option<FileSay<'a>>,
}

impl<'a> Message<'a> for File<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, true), bytes(2, true), bytes(3, true), bytes(4, true), bytes(5, true), bytes(6, true), bytes(7, true), bytes(8, true), bytes(9, true)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            say: match which {
                1 => Some(FileSay::Want(Want::decode(found[0].bytes)?)),
                2 => Some(FileSay::Packet(FilePacket::decode(found[0].bytes)?)),
                3 => Some(FileSay::NotHere(found[0].bytes)),
                4 => Some(FileSay::Ask(FileAsk::decode(found[0].bytes)?)),
                5 => Some(FileSay::Have(Have::decode(found[0].bytes)?)),
                6 => Some(FileSay::AskMap(MapAsk::decode(found[0].bytes)?)),
                7 => Some(FileSay::Map(MapPart::decode(found[0].bytes)?)),
                8 => Some(FileSay::Keep(Keep::decode(found[0].bytes)?)),
                9 => Some(FileSay::Forget(Forget::decode(found[0].bytes)?)),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self.say {
            None => {}
            Some(FileSay::Want(v)) => { let at = begin(out, 1); v.encode(out); end(out, at); }
            Some(FileSay::Packet(v)) => { let at = begin(out, 2); v.encode(out); end(out, at); }
            Some(FileSay::NotHere(v)) => { put_bytes(out, 3, v); }
            Some(FileSay::Ask(v)) => { let at = begin(out, 4); v.encode(out); end(out, at); }
            Some(FileSay::Have(v)) => { let at = begin(out, 5); v.encode(out); end(out, at); }
            Some(FileSay::AskMap(v)) => { let at = begin(out, 6); v.encode(out); end(out, at); }
            Some(FileSay::Map(v)) => { let at = begin(out, 7); v.encode(out); end(out, at); }
            Some(FileSay::Keep(v)) => { let at = begin(out, 8); v.encode(out); end(out, at); }
            Some(FileSay::Forget(v)) => { let at = begin(out, 9); v.encode(out); end(out, at); }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Want<'a> {
    pub id: &'a [u8],
    pub first: u32,
    /// Bit i: packet first + i.
    pub wanted: u32,
}

impl<'a> Message<'a> for Want<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), number(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].bytes,
            first: found[1].number as u32,
            wanted: found[2].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.id);
        some_u64(out, 2, u64::from(self.first));
        some_u64(out, 3, u64::from(self.wanted));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct FilePacket<'a> {
    pub short_id: &'a [u8],
    pub number: u32,
    pub sealed: &'a [u8],
}

impl<'a> Message<'a> for FilePacket<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), bytes(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            short_id: found[0].bytes,
            number: found[1].number as u32,
            sealed: found[2].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.short_id);
        some_u64(out, 2, u64::from(self.number));
        some_bytes(out, 3, self.sealed);
    }
}

/// "What do you have of it?"
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct FileAsk<'a> {
    pub id: &'a [u8],
    /// "Go on keeping it until then": Unix milliseconds, or zero.
    pub until: u64,
}

impl<'a> Message<'a> for FileAsk<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].bytes,
            until: found[1].number,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.id);
        some_u64(out, 2, self.until);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Have<'a> {
    pub short_id: &'a [u8],
    pub pieces: &'a [u8],
    /// Those that it is fetching.
    pub coming: &'a [u8],
    /// Its machine has all of it.
    pub whole: bool,
    pub map: bool,
    /// In kilobytes.
    pub room: u32,
}

impl<'a> Message<'a> for Have<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), bytes(3, false), number(4, false), number(5, false), number(6, false)];
        let mut found = [Slot::default(); 6];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            short_id: found[0].bytes,
            pieces: found[1].bytes,
            coming: found[2].bytes,
            whole: found[3].number != 0,
            map: found[4].number != 0,
            room: found[5].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.short_id);
        some_bytes(out, 2, self.pieces);
        some_bytes(out, 3, self.coming);
        some_u64(out, 4, u64::from(self.whole));
        some_u64(out, 5, u64::from(self.map));
        some_u64(out, 6, u64::from(self.room));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct MapAsk<'a> {
    pub id: &'a [u8],
    pub part: u32,
}

impl<'a> Message<'a> for MapAsk<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].bytes,
            part: found[1].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.id);
        some_u64(out, 2, u64::from(self.part));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct MapPart<'a> {
    pub short_id: &'a [u8],
    pub part: u32,
    pub content: &'a [u8],
}

impl<'a> Message<'a> for MapPart<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), bytes(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            short_id: found[0].bytes,
            part: found[1].number as u32,
            content: found[2].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.short_id);
        some_u64(out, 2, u64::from(self.part));
        some_bytes(out, 3, self.content);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Keep<'a> {
    pub id: &'a [u8],
    pub until: u64,
    pub pieces: &'a [u8],
    pub length: u32,
}

impl<'a> Message<'a> for Keep<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), bytes(3, false), number(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].bytes,
            until: found[1].number,
            pieces: found[2].bytes,
            length: found[3].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.id);
        some_u64(out, 2, self.until);
        some_bytes(out, 3, self.pieces);
        some_u64(out, 4, u64::from(self.length));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Forget<'a> {
    pub id: &'a [u8],
    pub secret: &'a [u8],
}

impl<'a> Message<'a> for Forget<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].bytes,
            secret: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.id);
        some_bytes(out, 2, self.secret);
    }
}

/// What `Keys::say` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum KeysSay<'a> {
    /// "Whose key do you have?" The first eight bytes of an identity.
    Ask(&'a [u8]),
    Give(Grant<'a>),
}

impl KeysSay<'_> {
    pub const ASK: u32 = 1;
    pub const GIVE: u32 = 2;
}

/// docs/protocols/proofs.md, "Who can read it".
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Keys<'a> {
    /// `None`: nothing, or something that is not known.
    pub say: Option<KeysSay<'a>>,
}

impl<'a> Message<'a> for Keys<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, true), bytes(2, true)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            say: match which {
                1 => Some(KeysSay::Ask(found[0].bytes)),
                2 => Some(KeysSay::Give(Grant::decode(found[0].bytes)?)),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self.say {
            None => {}
            Some(KeysSay::Ask(v)) => { put_bytes(out, 1, v); }
            Some(KeysSay::Give(v)) => { let at = begin(out, 2); v.encode(out); end(out, at); }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Grant<'a> {
    pub writer: &'a [u8],
    pub cell: u32,
    /// What the writer knew when it gave the key out.
    pub roster: u64,
    pub revocations: u64,
    /// Which of the writer's keys it is.
    pub number: u32,
    pub names_key: &'a [u8],
    pub key: &'a [u8],
}

impl<'a> Message<'a> for Grant<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), number(3, false), number(4, false), number(5, false), bytes(6, false), bytes(7, false)];
        let mut found = [Slot::default(); 7];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            writer: found[0].bytes,
            cell: found[1].number as u32,
            roster: found[2].number,
            revocations: found[3].number,
            number: found[4].number as u32,
            names_key: found[5].bytes,
            key: found[6].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.writer);
        some_u64(out, 2, u64::from(self.cell));
        some_u64(out, 3, self.roster);
        some_u64(out, 4, self.revocations);
        some_u64(out, 5, u64::from(self.number));
        some_bytes(out, 6, self.names_key);
        some_bytes(out, 7, self.key);
    }
}

/// Messages of any size, in order: the pieces of a RecordsMessage.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Packet<'a> {
    /// The numbers of the two ends. `to` is zero from one that does not know the other.
    pub from: u32,
    pub to: u32,
    /// Everything before this one has come.
    pub expected: u32,
    pub number: u32,
    /// It is the last of a message.
    pub last: bool,
    /// None: there is only the rest to say.
    pub content: Option<&'a [u8]>,
}

impl<'a> Message<'a> for Packet<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, false), four(2, false), number(3, false), number(4, false), number(5, false), bytes(6, false)];
        let mut found = [Slot::default(); 6];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            from: found[0].number as u32,
            to: found[1].number as u32,
            expected: found[2].number as u32,
            number: found[3].number as u32,
            last: found[4].number != 0,
            content: found[5].some(),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.from != 0 { put_fixed32(out, 1, self.from); }
        if self.to != 0 { put_fixed32(out, 2, self.to); }
        some_u64(out, 3, u64::from(self.expected));
        some_u64(out, 4, u64::from(self.number));
        some_u64(out, 5, u64::from(self.last));
        if let Some(v) = self.content { put_bytes(out, 6, v); }
    }
}

/// What `RecordsMessage::say` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RecordsMessageSay<'a> {
    /// Why the sender's era is what it is: signed by an admin.
    Statement(&'a [u8]),
    Ledger(&'a [u8]),
}

impl RecordsMessageSay<'_> {
    pub const STATEMENT: u32 = 1;
    pub const LEDGER: u32 = 2;
}

/// docs/protocols/records.md.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RecordsMessage<'a> {
    /// `None`: nothing, or something that is not known.
    pub say: Option<RecordsMessageSay<'a>>,
}

impl<'a> Message<'a> for RecordsMessage<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, true), bytes(2, true)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            say: match which {
                1 => Some(RecordsMessageSay::Statement(found[0].bytes)),
                2 => Some(RecordsMessageSay::Ledger(found[0].bytes)),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self.say {
            None => {}
            Some(RecordsMessageSay::Statement(v)) => { put_bytes(out, 1, v); }
            Some(RecordsMessageSay::Ledger(v)) => { put_bytes(out, 2, v); }
        }
    }
}

/// What `LedgerMessage::say` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LedgerMessageSay<'a> {
    Hello(Era<'a>),
    Ask(LedgerAsk),
    /// The answer.
    Have(TermState<'a>),
    /// "This is how it is."
    Follow(TermState<'a>),
    Write(LedgerWrite<'a>),
    /// "I have saved everything up to this."
    Saved(Saved),
    Counts(Counts),
    Propose(Propose<'a>),
    Answer(ProposeAnswer),
    /// From one of a lower era: "this is what I have".
    Mine(State<'a>),
    /// "That is in here now, and this is how it is."
    Taken(State<'a>),
    /// "I follow a later term": this one.
    Later(u64),
    /// "This one is to have the second vote."
    Prefer(&'a [u8]),
}

impl LedgerMessageSay<'_> {
    pub const HELLO: u32 = 1;
    pub const ASK: u32 = 2;
    pub const HAVE: u32 = 3;
    pub const FOLLOW: u32 = 4;
    pub const WRITE: u32 = 5;
    pub const SAVED: u32 = 6;
    pub const COUNTS: u32 = 7;
    pub const PROPOSE: u32 = 8;
    pub const ANSWER: u32 = 9;
    pub const MINE: u32 = 10;
    pub const TAKEN: u32 = 11;
    pub const LATER: u32 = 12;
    pub const PREFER: u32 = 13;
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct LedgerMessage<'a> {
    /// `None`: nothing, or something that is not known.
    pub say: Option<LedgerMessageSay<'a>>,
}

impl<'a> Message<'a> for LedgerMessage<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, true), bytes(2, true), bytes(3, true), bytes(4, true), bytes(5, true), bytes(6, true), bytes(7, true), bytes(8, true), bytes(9, true), bytes(10, true), bytes(11, true), number(12, true), bytes(13, true)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            say: match which {
                1 => Some(LedgerMessageSay::Hello(Era::decode(found[0].bytes)?)),
                2 => Some(LedgerMessageSay::Ask(LedgerAsk::decode(found[0].bytes)?)),
                3 => Some(LedgerMessageSay::Have(TermState::decode(found[0].bytes)?)),
                4 => Some(LedgerMessageSay::Follow(TermState::decode(found[0].bytes)?)),
                5 => Some(LedgerMessageSay::Write(LedgerWrite::decode(found[0].bytes)?)),
                6 => Some(LedgerMessageSay::Saved(Saved::decode(found[0].bytes)?)),
                7 => Some(LedgerMessageSay::Counts(Counts::decode(found[0].bytes)?)),
                8 => Some(LedgerMessageSay::Propose(Propose::decode(found[0].bytes)?)),
                9 => Some(LedgerMessageSay::Answer(ProposeAnswer::decode(found[0].bytes)?)),
                10 => Some(LedgerMessageSay::Mine(State::decode(found[0].bytes)?)),
                11 => Some(LedgerMessageSay::Taken(State::decode(found[0].bytes)?)),
                12 => Some(LedgerMessageSay::Later(found[0].number)),
                13 => Some(LedgerMessageSay::Prefer(found[0].bytes)),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self.say {
            None => {}
            Some(LedgerMessageSay::Hello(v)) => { let at = begin(out, 1); v.encode(out); end(out, at); }
            Some(LedgerMessageSay::Ask(v)) => { let at = begin(out, 2); v.encode(out); end(out, at); }
            Some(LedgerMessageSay::Have(v)) => { let at = begin(out, 3); v.encode(out); end(out, at); }
            Some(LedgerMessageSay::Follow(v)) => { let at = begin(out, 4); v.encode(out); end(out, at); }
            Some(LedgerMessageSay::Write(v)) => { let at = begin(out, 5); v.encode(out); end(out, at); }
            Some(LedgerMessageSay::Saved(v)) => { let at = begin(out, 6); v.encode(out); end(out, at); }
            Some(LedgerMessageSay::Counts(v)) => { let at = begin(out, 7); v.encode(out); end(out, at); }
            Some(LedgerMessageSay::Propose(v)) => { let at = begin(out, 8); v.encode(out); end(out, at); }
            Some(LedgerMessageSay::Answer(v)) => { let at = begin(out, 9); v.encode(out); end(out, at); }
            Some(LedgerMessageSay::Mine(v)) => { let at = begin(out, 10); v.encode(out); end(out, at); }
            Some(LedgerMessageSay::Taken(v)) => { let at = begin(out, 11); v.encode(out); end(out, at); }
            Some(LedgerMessageSay::Later(v)) => { put_u64(out, 12, v); }
            Some(LedgerMessageSay::Prefer(v)) => { put_bytes(out, 13, v); }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Era<'a> {
    pub count: u32,
    pub name: &'a [u8],
}

impl<'a> Message<'a> for Era<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            count: found[0].number as u32,
            name: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.count));
        some_bytes(out, 2, self.name);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Version {
    pub term: u64,
    pub count: u32,
}

impl<'a> Message<'a> for Version {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            term: found[0].number,
            count: found[1].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, self.term);
        some_u64(out, 2, u64::from(self.count));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct State<'a> {
    pub version: Option<Version>,
    pub split: Option<Version>,
    pub voters: Option<Voters<'a>>,
    pub record: Repeated<'a, Record<'a>>,
}

impl<'a> Message<'a> for State<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), bytes(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        all(message, 4, |v| Record::decode(v).is_some())?;
        Some(Self {
            version: if found[0].there { Some(Version::decode(found[0].bytes)?) } else { None },
            split: if found[1].there { Some(Version::decode(found[1].bytes)?) } else { None },
            voters: if found[2].there { Some(Voters::decode(found[2].bytes)?) } else { None },
            record: Repeated::In(message, 4),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if let Some(v) = self.version { let at = begin(out, 1); v.encode(out); end(out, at); }
        if let Some(v) = self.split { let at = begin(out, 2); v.encode(out); end(out, at); }
        if let Some(v) = self.voters { let at = begin(out, 3); v.encode(out); end(out, at); }
        self.record.encode(out, 4);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Voters<'a> {
    /// Eight bytes each.
    pub devices: &'a [u8],
    /// The first has two votes.
    pub casting: bool,
}

impl<'a> Message<'a> for Voters<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            devices: found[0].bytes,
            casting: found[1].number != 0,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.devices);
        some_u64(out, 2, u64::from(self.casting));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Record<'a> {
    pub key: &'a [u8],
    pub version: Option<Version>,
    /// None: it was deleted.
    pub value: Option<&'a [u8]>,
}

impl<'a> Message<'a> for Record<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), bytes(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            key: found[0].bytes,
            version: if found[1].there { Some(Version::decode(found[1].bytes)?) } else { None },
            value: found[2].some(),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.key);
        if let Some(v) = self.version { let at = begin(out, 2); v.encode(out); end(out, at); }
        if let Some(v) = self.value { put_bytes(out, 3, v); }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TermState<'a> {
    pub term: u64,
    pub state: Option<State<'a>>,
}

impl<'a> Message<'a> for TermState<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            term: found[0].number,
            state: if found[1].there { Some(State::decode(found[1].bytes)?) } else { None },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, self.term);
        if let Some(v) = self.state { let at = begin(out, 2); v.encode(out); end(out, at); }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct LedgerAsk {
    pub term: u64,
    pub new: bool,
}

impl<'a> Message<'a> for LedgerAsk {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            term: found[0].number,
            new: found[1].number != 0,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, self.term);
        some_u64(out, 2, u64::from(self.new));
    }
}

/// What `LedgerWrite::change` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LedgerWriteChange<'a> {
    Record(RecordChange<'a>),
    Voters(Voters<'a>),
}

impl LedgerWriteChange<'_> {
    pub const RECORD: u32 = 3;
    pub const VOTERS: u32 = 4;
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct LedgerWrite<'a> {
    pub term: u64,
    pub version: Option<Version>,
    /// `None`: nothing, or something that is not known.
    pub change: Option<LedgerWriteChange<'a>>,
}

impl<'a> Message<'a> for LedgerWrite<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false), bytes(3, true), bytes(4, true)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            term: found[0].number,
            version: if found[1].there { Some(Version::decode(found[1].bytes)?) } else { None },
            change: match which {
                3 => Some(LedgerWriteChange::Record(RecordChange::decode(found[2].bytes)?)),
                4 => Some(LedgerWriteChange::Voters(Voters::decode(found[2].bytes)?)),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, self.term);
        if let Some(v) = self.version { let at = begin(out, 2); v.encode(out); end(out, at); }
        match self.change {
            None => {}
            Some(LedgerWriteChange::Record(v)) => { let at = begin(out, 3); v.encode(out); end(out, at); }
            Some(LedgerWriteChange::Voters(v)) => { let at = begin(out, 4); v.encode(out); end(out, at); }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RecordChange<'a> {
    pub key: &'a [u8],
    /// None: it is deleted.
    pub value: Option<&'a [u8]>,
}

impl<'a> Message<'a> for RecordChange<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            key: found[0].bytes,
            value: found[1].some(),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.key);
        if let Some(v) = self.value { put_bytes(out, 2, v); }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Saved {
    pub term: u64,
    pub version: Option<Version>,
}

impl<'a> Message<'a> for Saved {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            term: found[0].number,
            version: if found[1].there { Some(Version::decode(found[1].bytes)?) } else { None },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, self.term);
        if let Some(v) = self.version { let at = begin(out, 2); v.encode(out); end(out, at); }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Counts {
    pub term: u64,
    pub version: Option<Version>,
    /// What every device of the group has saved.
    pub all: Option<Version>,
}

impl<'a> Message<'a> for Counts {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), bytes(2, false), bytes(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            term: found[0].number,
            version: if found[1].there { Some(Version::decode(found[1].bytes)?) } else { None },
            all: if found[2].there { Some(Version::decode(found[2].bytes)?) } else { None },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, self.term);
        if let Some(v) = self.version { let at = begin(out, 2); v.encode(out); end(out, at); }
        if let Some(v) = self.all { let at = begin(out, 3); v.encode(out); end(out, at); }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Propose<'a> {
    pub id: u32,
    pub key: &'a [u8],
    /// None: there is to be no such record.
    pub was: Option<Version>,
    /// None: it is to be deleted.
    pub value: Option<&'a [u8]>,
}

impl<'a> Message<'a> for Propose<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, false), bytes(2, false), bytes(3, false), bytes(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].number as u32,
            key: found[1].bytes,
            was: if found[2].there { Some(Version::decode(found[2].bytes)?) } else { None },
            value: found[3].some(),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.id != 0 { put_fixed32(out, 1, self.id); }
        some_bytes(out, 2, self.key);
        if let Some(v) = self.was { let at = begin(out, 3); v.encode(out); end(out, at); }
        if let Some(v) = self.value { put_bytes(out, 4, v); }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ProposeAnswer {
    pub id: u32,
    pub outcome: ProposeAnswerOutcome,
}

impl<'a> Message<'a> for ProposeAnswer {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[four(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].number as u32,
            outcome: ProposeAnswerOutcome(found[1].number as u32),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.id != 0 { put_fixed32(out, 1, self.id); }
        some_u64(out, 2, u64::from(self.outcome.0));
    }
}

/// "Call this request out by radio, for a few seconds": again and again while it is wanted.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Introduce<'a> {
    /// By which the new device sees that it is for it: four bytes.
    pub hint: &'a [u8],
    /// Sealed for the new device.
    pub request: &'a [u8],
}

impl<'a> Message<'a> for Introduce<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            hint: found[0].bytes,
            request: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.hint);
        some_bytes(out, 2, self.request);
    }
}

/// The new device has it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Introduced<'a> {
    /// Which request: the first four bytes of a hash of it.
    pub id: &'a [u8],
    /// Its sealed answer. None: it has not answered yet.
    pub answer: &'a [u8],
}

impl<'a> Message<'a> for Introduced<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            id: found[0].bytes,
            answer: found[1].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.id);
        some_bytes(out, 2, self.answer);
    }
}

/// What `Vault::say` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum VaultSay<'a> {
    Has(VaultHas<'a>),
    Want(VaultWant<'a>),
    Part(VaultPart<'a>),
}

impl VaultSay<'_> {
    pub const HAS: u32 = 1;
    pub const WANT: u32 = 2;
    pub const PART: u32 = 3;
}

/// docs/protocols/vault.md. A `log` is 32 bytes, an `entry` 16.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Vault<'a> {
    /// `None`: nothing, or something that is not known.
    pub say: Option<VaultSay<'a>>,
}

impl<'a> Message<'a> for Vault<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, true), bytes(2, true), bytes(3, true)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            say: match which {
                1 => Some(VaultSay::Has(VaultHas::decode(found[0].bytes)?)),
                2 => Some(VaultSay::Want(VaultWant::decode(found[0].bytes)?)),
                3 => Some(VaultSay::Part(VaultPart::decode(found[0].bytes)?)),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self.say {
            None => {}
            Some(VaultSay::Has(v)) => { let at = begin(out, 1); v.encode(out); end(out, at); }
            Some(VaultSay::Want(v)) => { let at = begin(out, 2); v.encode(out); end(out, at); }
            Some(VaultSay::Part(v)) => { let at = begin(out, 3); v.encode(out); end(out, at); }
        }
    }
}

/// "This is what I have of it. And you?"
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct VaultHas<'a> {
    pub log: &'a [u8],
    /// Ids, one after the other.
    pub entries: &'a [u8],
    /// The sender has a card.
    pub card: bool,
    /// And room on it, if it has nothing of the log.
    pub room: bool,
    /// "Please keep it too."
    pub keep: bool,
    /// This is an answer, and wants none.
    pub answer: bool,
    /// A browser has just asked for it.
    pub used: bool,
}

impl<'a> Message<'a> for VaultHas<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), number(3, false), number(4, false), number(5, false), number(6, false), number(7, false)];
        let mut found = [Slot::default(); 7];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            log: found[0].bytes,
            entries: found[1].bytes,
            card: found[2].number != 0,
            room: found[3].number != 0,
            keep: found[4].number != 0,
            answer: found[5].number != 0,
            used: found[6].number != 0,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.log);
        some_bytes(out, 2, self.entries);
        some_u64(out, 3, u64::from(self.card));
        some_u64(out, 4, u64::from(self.room));
        some_u64(out, 5, u64::from(self.keep));
        some_u64(out, 6, u64::from(self.answer));
        some_u64(out, 7, u64::from(self.used));
    }
}

/// "The kilobyte with this number of that entry, please."
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct VaultWant<'a> {
    pub log: &'a [u8],
    pub entry: &'a [u8],
    pub part: u32,
}

impl<'a> Message<'a> for VaultWant<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), number(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            log: found[0].bytes,
            entry: found[1].bytes,
            part: found[2].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.log);
        some_bytes(out, 2, self.entry);
        some_u64(out, 3, u64::from(self.part));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct VaultPart<'a> {
    pub entry: &'a [u8],
    pub part: u32,
    /// Of the whole entry. Zero: "I do not have that".
    pub length: u32,
    pub content: &'a [u8],
}

impl<'a> Message<'a> for VaultPart<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), number(3, false), bytes(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            entry: found[0].bytes,
            part: found[1].number as u32,
            length: found[2].number as u32,
            content: found[3].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.entry);
        some_u64(out, 2, u64::from(self.part));
        some_u64(out, 3, u64::from(self.length));
        some_bytes(out, 4, self.content);
    }
}

/// What `Recovery::say` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RecoverySay<'a> {
    Have(RecoveryHave<'a>),
    Ask(RecoveryWhich<'a>),
    Part(RecoveryPart<'a>),
}

impl RecoverySay<'_> {
    pub const HAVE: u32 = 1;
    pub const ASK: u32 = 2;
    pub const PART: u32 = 3;
}

/// docs/protocols/recovery.md, "From device to device".
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Recovery<'a> {
    /// `None`: nothing, or something that is not known.
    pub say: Option<RecoverySay<'a>>,
}

impl<'a> Message<'a> for Recovery<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, true), bytes(2, true), bytes(3, true)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            say: match which {
                1 => Some(RecoverySay::Have(RecoveryHave::decode(found[0].bytes)?)),
                2 => Some(RecoverySay::Ask(RecoveryWhich::decode(found[0].bytes)?)),
                3 => Some(RecoverySay::Part(RecoveryPart::decode(found[0].bytes)?)),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self.say {
            None => {}
            Some(RecoverySay::Have(v)) => { let at = begin(out, 1); v.encode(out); end(out, at); }
            Some(RecoverySay::Ask(v)) => { let at = begin(out, 2); v.encode(out); end(out, at); }
            Some(RecoverySay::Part(v)) => { let at = begin(out, 3); v.encode(out); end(out, at); }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RecoveryHave<'a> {
    /// For each person who has left something: the first 8 bytes of their fingerprint, the
    /// number of their backup code (4) and the time (8).
    pub all: &'a [u8],
    /// "Tell me the same."
    pub answer: bool,
}

impl<'a> Message<'a> for RecoveryHave<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            all: found[0].bytes,
            answer: found[1].number != 0,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.all);
        some_u64(out, 2, u64::from(self.answer));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RecoveryWhich<'a> {
    /// As in `all`.
    pub which: &'a [u8],
    pub piece: u32,
}

impl<'a> Message<'a> for RecoveryWhich<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            which: found[0].bytes,
            piece: found[1].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.which);
        some_u64(out, 2, u64::from(self.piece));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RecoveryPart<'a> {
    pub which: &'a [u8],
    pub piece: u32,
    pub pieces: u32,
    pub content: &'a [u8],
}

impl<'a> Message<'a> for RecoveryPart<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), number(3, false), bytes(4, false)];
        let mut found = [Slot::default(); 4];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            which: found[0].bytes,
            piece: found[1].number as u32,
            pieces: found[2].number as u32,
            content: found[3].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.which);
        some_u64(out, 2, u64::from(self.piece));
        some_u64(out, 3, u64::from(self.pieces));
        some_bytes(out, 4, self.content);
    }
}

/// What `Access::say` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AccessSay<'a> {
    Have(HavePapers),
    Ask(PaperAsk<'a>),
    Part(PaperPart<'a>),
    Passes(PassList<'a>),
    Follow(Follow),
    /// "That is done, or it is not to be": Follow.number.
    Followed(u64),
}

impl AccessSay<'_> {
    pub const HAVE: u32 = 1;
    pub const ASK: u32 = 2;
    pub const PART: u32 = 3;
    pub const PASSES: u32 = 4;
    pub const FOLLOW: u32 = 5;
    pub const FOLLOWED: u32 = 6;
}

/// docs/protocols/access.md. The papers themselves are in access.proto.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Access<'a> {
    /// `None`: nothing, or something that is not known.
    pub say: Option<AccessSay<'a>>,
}

impl<'a> Message<'a> for Access<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, true), bytes(2, true), bytes(3, true), bytes(4, true), bytes(5, true), eight(6, true)];
        let mut found = [Slot::default(); 1];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            say: match which {
                1 => Some(AccessSay::Have(HavePapers::decode(found[0].bytes)?)),
                2 => Some(AccessSay::Ask(PaperAsk::decode(found[0].bytes)?)),
                3 => Some(AccessSay::Part(PaperPart::decode(found[0].bytes)?)),
                4 => Some(AccessSay::Passes(PassList::decode(found[0].bytes)?)),
                5 => Some(AccessSay::Follow(Follow::decode(found[0].bytes)?)),
                6 => Some(AccessSay::Followed(found[0].number)),
                _ => None,
            },
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self.say {
            None => {}
            Some(AccessSay::Have(v)) => { let at = begin(out, 1); v.encode(out); end(out, at); }
            Some(AccessSay::Ask(v)) => { let at = begin(out, 2); v.encode(out); end(out, at); }
            Some(AccessSay::Part(v)) => { let at = begin(out, 3); v.encode(out); end(out, at); }
            Some(AccessSay::Passes(v)) => { let at = begin(out, 4); v.encode(out); end(out, at); }
            Some(AccessSay::Follow(v)) => { let at = begin(out, 5); v.encode(out); end(out, at); }
            Some(AccessSay::Followed(v)) => { put_fixed64(out, 6, v); }
        }
    }
}

/// What the sender goes by.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct HavePapers {
    /// The version of its admins.
    pub admins: u32,
    /// The serial of what they have said.
    pub access: u64,
    /// Four bytes of the hash of both.
    pub mark: u32,
    /// And of the passes that are for both the sender and the receiver.
    pub passes: u32,
    /// "Tell me the same."
    pub answer: bool,
}

impl<'a> Message<'a> for HavePapers {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[number(1, false), number(2, false), four(3, false), four(4, false), number(5, false)];
        let mut found = [Slot::default(); 5];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            admins: found[0].number as u32,
            access: found[1].number,
            mark: found[2].number as u32,
            passes: found[3].number as u32,
            answer: found[4].number != 0,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_u64(out, 1, u64::from(self.admins));
        some_u64(out, 2, self.access);
        if self.mark != 0 { put_fixed32(out, 3, self.mark); }
        if self.passes != 0 { put_fixed32(out, 4, self.passes); }
        some_u64(out, 5, u64::from(self.answer));
    }
}

/// What `WhichPaper::is` is one of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WhichPaperIs<'a> {
    /// The admins of this version.
    Admins(u32),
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
pub struct PaperAsk<'a> {
    pub which: Option<WhichPaper<'a>>,
    pub piece: u32,
}

impl<'a> Message<'a> for PaperAsk<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false)];
        let mut found = [Slot::default(); 2];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            which: if found[0].there { Some(WhichPaper::decode(found[0].bytes)?) } else { None },
            piece: found[1].number as u32,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if let Some(v) = self.which { let at = begin(out, 1); v.encode(out); end(out, at); }
        some_u64(out, 2, u64::from(self.piece));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PaperPart<'a> {
    pub which: Option<WhichPaper<'a>>,
    pub piece: u32,
    pub pieces: u32,
    /// Four bytes of the hash of the whole.
    pub mark: u32,
    pub content: &'a [u8],
}

impl<'a> Message<'a> for PaperPart<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), number(2, false), number(3, false), four(4, false), bytes(5, false)];
        let mut found = [Slot::default(); 5];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            which: if found[0].there { Some(WhichPaper::decode(found[0].bytes)?) } else { None },
            piece: found[1].number as u32,
            pieces: found[2].number as u32,
            mark: found[3].number as u32,
            content: found[4].bytes,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if let Some(v) = self.which { let at = begin(out, 1); v.encode(out); end(out, at); }
        some_u64(out, 2, u64::from(self.piece));
        some_u64(out, 3, u64::from(self.pieces));
        if self.mark != 0 { put_fixed32(out, 4, self.mark); }
        some_bytes(out, 5, self.content);
    }
}

/// Each `id[16] ‖ serial[8]`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PassList<'a> {
    /// Those that are for both.
    pub here: &'a [u8],
    /// Those that are over.
    pub over: &'a [u8],
    /// "What do you have?"
    pub answer: bool,
}

impl<'a> Message<'a> for PassList<'a> {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[bytes(1, false), bytes(2, false), number(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            here: found[0].bytes,
            over: found[1].bytes,
            answer: found[2].number != 0,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        some_bytes(out, 1, self.here);
        some_bytes(out, 2, self.over);
        some_u64(out, 3, u64::from(self.answer));
    }
}

/// Something happened on the sender's side, and a rule says that the receiver does something.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Follow {
    pub number: u64,
    pub rule: u32,
    /// When, in Unix milliseconds. Zero: the sender does not know the time.
    pub at: u64,
}

impl<'a> Message<'a> for Follow {
    fn decode(message: &'a [u8]) -> Option<Self> {
        const FIELDS: &[u16] = &[eight(1, false), number(2, false), number(3, false)];
        let mut found = [Slot::default(); 3];
        let which = find(message, FIELDS, &mut found)?;
        Some(Self {
            number: found[0].number,
            rule: found[1].number as u32,
            at: found[2].number,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if self.number != 0 { put_fixed64(out, 1, self.number); }
        some_u64(out, 2, u64::from(self.rule));
        some_u64(out, 3, self.at);
    }
}
