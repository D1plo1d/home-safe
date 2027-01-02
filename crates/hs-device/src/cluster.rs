//! Devices of one owner's fleet, and of one cell within it.
//!
//! The owner's app gives each device the fleet's key, a membership card
//! signed with it, and its cell's roster ([`JoinFleet`](hs_proto::app::JoinFleet),
//! [`Roster`](hs_proto::app::RequestAsk::Roster)), and names a device of the
//! fleet to start from. A device links with any device that shows a card of
//! the same fleet, and with nobody else. It finds its cell's members through
//! the DHT and from each other, and keeps where they are in flash.
//!
//! Two devices do not keep a connection open. A C5 has room for one, and a
//! browser should always find it free. Instead:
//!
//! 1. **A short handshake.** One device dials the other over QUIC, with the
//!    application protocol `hs-peer`, pinning the other's transport key as a
//!    raw public key. On the first stream the two run the same post-quantum
//!    session handshake a browser runs (`hs-session`), the dialler in the
//!    browser's place, each identity checked against the card shown. Then
//!    the QUIC connection is closed. It takes about a second, and is
//!    repeated about once an hour, or when a peer has gone quiet.
//! 2. **Sealed datagrams.** The handshake leaves each side with the
//!    session's datagram keys. From then on the two exchange small messages
//!    as plain UDP packets on the device's port, sealed with those keys:
//!
//!    ```text
//!    00 ‖ link id[8] ‖ number[8] ‖ ciphertext ‖ tag[16]
//!    ```
//!
//!    No QUIC packet starts with a zero byte (QUIC sets the second bit of
//!    every first byte), so the two kinds of packet share the port. The link
//!    id says which peer, and which of the two possible handshakes (who
//!    dialled whom), the keys come from. It is a hash of the two
//!    fingerprints, so an onlooker on the network can tell that the same two
//!    devices are talking, and nothing about what they say. A packet that
//!    is forged, altered, repeated or very late is dropped.
//!
//! Of two devices, the one whose fingerprint is lower is the one that
//! dials: for the first handshake, for renewing keys, and after the other
//! has gone quiet. If both dialled at once they would collide, because two
//! devices use the same port both to listen and to dial. The other device,
//! when it has no keys (after a restart, say), sends a nudge instead:
//!
//! ```text
//! 00 ‖ nudge id[8]
//! ```
//!
//! nine bytes that ask to be dialled. A nudge carries no proof, so it can
//! only bring a handshake forward, at most once every thirty seconds per
//! peer, and the handshake itself proves who is who.
//!
//! A peer whose sealed packet arrives from a new address has moved, and is
//! answered there from then on.
//!
//! Every thirty seconds each device says hello, which is what "up" means:
//! heard from in the last ninety. A hello says which versions of these
//! messages the device speaks, whether its copy of the shared store is in
//! touch, and the store's root digest ([`hs_cluster::store`]). A device
//! whose root differs sends its group digests; the other answers with the
//! bucket digests of each group that differs; the first sends the entries
//! of each bucket that differs, and the other merges them and answers with
//! whatever of its own the first lacks. Changes are deltas that merge in
//! any order, so nothing waits for anything: a lost packet just leaves a
//! difference that the next hello finds. A change made on a device is
//! broadcast down a tree of links, so that every device receives it about
//! once (`hs_cluster::broadcast`). A device also keeps links with a handful
//! of members outside its cell (`hs_cluster::membership`), and finds things
//! in the fleet through a DHT (`hs_cluster::dht`).
//! The election comes next and travels the same way.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use embedded_quic::{Config, Event, Instant, PeerAuth, StreamId};
use hs_access::People;
use hs_card::CARD_LEN;
use hs_cert::{TRANSPORT_PUBLIC_LEN, TransportPublic};
use hs_cluster::broadcast::{self, Broadcast};
use hs_cluster::dht::{self, Dht};
use hs_cluster::election::Message as Vote;
use hs_cluster::membership::{self, Membership};
use hs_cluster::store::{Change, GROUP_BUCKETS, GROUPS, Stamp, Store};
use hs_cluster::{Replica, wire};
use hs_crypto::identity::{Fingerprint, IdentityPublic, PUBLIC_LEN};
use hs_crypto::kdf::sha256;
use hs_proto::cluster as proto;
use hs_proto::cluster::{PeerMessage, PeerMessageSay as Say};
use hs_proto::{Message as _, Repeated};
use hs_session::{
    CLIENT_FINISH_LEN, CLIENT_HELLO_LEN, ClientHandshake, DATAGRAM_OVERHEAD, DEVICE_REPLY_LEN,
    DatagramOpener, DatagramSealer, DeviceHandshake, Session, client_start, device_accept,
};

#[cfg(feature = "far")]
use crate::Far;
use crate::Shared;
use crate::transport::Conn;

/// The QUIC application protocol two devices speak.
pub const PEER_ALPN: &[u8] = b"hs-peer";

/// The most peers a device keeps. Each is about a hundred bytes of flash.
pub const MAX_PEERS: usize = hs_card::MAX_MEMBERS;

/// First byte of a sealed packet between peers.
const SEALED: u8 = 0;
const LINK_ID_LEN: usize = 8;
/// The largest message content a sealed packet carries: what fits in one
/// unfragmented UDP packet on any network.
pub(crate) const MAX_MESSAGE_LEN: usize = 1200 - 1 - LINK_ID_LEN - DATAGRAM_OVERHEAD;

/// The oldest version of these messages this device speaks.
pub const PROTOCOL_LOWEST: u8 = 4;
/// The newest.
pub const PROTOCOL_HIGHEST: u8 = 4;

/// How many scopes of shared data there are: the fleet's, the cell's,
/// and the cell's jobs.
pub(crate) const SCOPES: usize = 3;
/// Data every device of the fleet holds.
pub(crate) const FLEET: usize = 0;
/// Data the devices of one cell hold: keys that start `cell/`.
pub(crate) const CELL: usize = 1;
/// The cell's jobs, which only its leader changes: keys that start `job/`
/// ([`crate::claims`]). Held by the cell's devices only.
pub(crate) const CLAIMS: usize = 2;

/// The scope a key belongs to.
pub(crate) fn scope_of(key: &[u8]) -> usize {
    if key.starts_with(b"cell/") {
        CELL
    } else if key.starts_with(b"job/") {
        CLAIMS
    } else {
        FLEET
    }
}

/// "I am here": `01 ‖ lowest[1] ‖ highest[1]` and then a [`proto::Hello`]. Those
/// three bytes are the same in every version, so that devices far apart in version
/// still learn they cannot talk. Everything else devices say is a [`PeerMessage`],
/// and none of those begins with this byte.
const MESSAGE_HELLO: u8 = 1;
/// Whether this build can reach devices by radio. In one that cannot, what is only for
/// that is left out: the smallest images have no room for it.
const NEARBY: bool = cfg!(feature = "nearby");
/// Bytes of a roster in one packet.
const ROSTER_PIECE: usize = 1024;
/// Bytes that a [`proto::Device`] takes in a message, at most.
const DEVICE: usize = 113;
/// And what is around the key and the value of a [`proto::Change`].
const AROUND_CHANGE: usize = 30;
/// And around the data of a [`proto::Entry`].
const AROUND_ENTRY: usize = 60;
/// A device writes where it is under its cell's key this often, and the
/// entry lasts twice as long.
const REGISTER_EVERY: u64 = 1_200_000;
/// How long after it the first writes are followed by another. A device
/// that has just joined knows few others, and its first entry can go to
/// devices nobody looks on; it writes again as it gets to know the fleet.
const REGISTER_AGAIN: [u64; 3] = [15_000, 60_000, 300_000];
/// A device looks its cell's members up this often once it knows where
/// all of them are, and every fifteen seconds while it does not.
const LOOK_UP_EVERY: u64 = 3_600_000;
const LOOK_UP_SOON: u64 = 15_000;
/// How long it is remembered where the devices of another cell are, how long it is looked for
/// at most, and of how many cells.
#[cfg(feature = "far")]
const CELL_FOR: u64 = 600 * SECOND;
#[cfg(feature = "far")]
const CELL_WITHIN: u64 = 30 * SECOND;
#[cfg(feature = "far")]
const CELLS: usize = 8;
/// Messages kept for devices not linked with yet, at most.
const MAX_WAITING: usize = 16;
/// A device starts comparing with a peer at most this often.
const ASK_EVERY: u64 = SECOND;
/// Buckets being answered at once, per peer, at most.
const MAX_ANSWERING: usize = 16;

const SECOND: u64 = 1_000_000;
/// How often a device says hello to each peer it has keys for.
const HELLO_EVERY: u64 = 30 * SECOND;
/// A peer heard from within this long is up.
const UP_FOR: u64 = 90 * SECOND;
/// Keys older than this are replaced by a fresh handshake.
const REKEY_AFTER: u64 = 3600 * SECOND;
/// A dial that has not finished by then is given up.
const DIAL_FOR: u64 = 10 * SECOND;
/// The same by radio, where the other is there or is not. The connection
/// itself is given up then too.
pub(crate) const NEAR_DIAL_FOR: u64 = 4 * SECOND;
/// A nudge brings a handshake forward at most this often.
const NUDGE_HEEDED_EVERY: u64 = 30 * SECOND;
/// A nudge heard by radio is heeded sooner: whoever sends it has no other way.
const NEAR_HEEDED_EVERY: u64 = 5 * SECOND;
/// A peer not heard from for this long over the network is looked for by
/// radio: two hellos have not come, and there is time left before it counts
/// as down.
const QUIET_AFTER: u64 = 65 * SECOND;
/// The same for one that was last heard by radio.
const NEAR_QUIET_AFTER: u64 = 16 * SECOND;
/// By radio, hellos are this far apart: who is there decides which channel to be
/// on, and should be known soon.
const NEAR_HELLO_EVERY: u64 = 5 * SECOND;
/// A device goes by those it has heard by radio this lately when it chooses one.
const MET_WITHIN: u64 = 11 * SECOND;
/// And by what one of those said of where the rest are, for long enough to go
/// there and hear them.
const TOLD_WITHIN: u64 = 5 * SECOND;
/// What arrives by radio does not move a peer that was heard from over the
/// network this lately.
const NETWORK_WINS_FOR: u64 = 2 * SECOND;
/// The first calls for a peer by radio are this far apart, each wait twice the
/// last, up to [`CALL_AT_MOST`].
const CALL_FIRST: u64 = 2 * SECOND;
const CALL_AT_MOST: u64 = 60 * SECOND;
/// How often a peer that is reached by radio is tried over the network, while
/// this device is on one.
const PROBE_EVERY: u64 = 60 * SECOND;
/// After a failed dial, or a nudge that was not answered, wait this long,
/// doubling with each failure in a row, up to [`RETRY_AT_MOST`].
const RETRY_FIRST: u64 = 5 * SECOND;
const RETRY_AT_MOST: u64 = 600 * SECOND;

/// The step on the handshake stream that asks the other side who it is.
const ASK: u8 = 1;
/// The responder's last word: the session is in place.
const ACCEPTED: u8 = 1;

/// A device's address as the platform knows it, with what the cluster
/// needs: to dial a peer at an IPv4 address it was told, and to remember
/// where a peer was last heard from. A platform whose addresses have no
/// IPv4 meaning keeps the defaults, and its devices never dial.
pub trait Address: Copy + PartialEq {
    /// The address for this IPv4 address and UDP port.
    fn from_ipv4(_ip: [u8; 4], _port: u16) -> Option<Self> {
        None
    }

    /// This address as IPv4 and a UDP port, if it is one.
    fn ipv4(&self) -> Option<([u8; 4], u16)> {
        None
    }

    /// The address of a device within radio reach, by its radio's own
    /// address (or [`crate::near::EVERYONE`]). See [`crate::near`].
    fn from_radio(_mac: [u8; 6]) -> Option<Self> {
        None
    }

    /// This address as a radio's, if it is one.
    fn radio(&self) -> Option<[u8; 6]> {
        None
    }
}

impl Address for core::net::SocketAddr {
    fn from_ipv4(ip: [u8; 4], port: u16) -> Option<Self> {
        Some(core::net::SocketAddr::from((ip, port)))
    }

    fn ipv4(&self) -> Option<([u8; 4], u16)> {
        match self {
            core::net::SocketAddr::V4(v4) => Some((v4.ip().octets(), v4.port())),
            core::net::SocketAddr::V6(_) => None,
        }
    }

    // As IPv6 makes a link-local address of one, at port 0, where nothing
    // else is.
    fn from_radio([a, b, c, d, e, f]: [u8; 6]) -> Option<Self> {
        let ip = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, a, b, c, 0xff, 0xfe, d, e, f];
        NEARBY.then(|| core::net::SocketAddr::from((ip, 0)))
    }

    fn radio(&self) -> Option<[u8; 6]> {
        let core::net::SocketAddr::V6(v6) = self else {
            return None;
        };
        if !NEARBY {
            return None;
        }
        match (v6.ip().octets(), v6.port()) {
            ([0xfe, 0x80, 0, 0, 0, 0, 0, 0, a, b, c, 0xff, 0xfe, d, e, f], 0) => {
                Some([a, b, c, d, e, f])
            }
            _ => None,
        }
    }
}

/// For tests and platforms whose addresses are only labels.
impl Address for u8 {}

/// A device of the fleet this one knows where to find. Kept in flash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    /// Its post-quantum identity, from its pairing code.
    pub identity: Fingerprint,
    /// Its transport key, from its pairing code: what its QUIC side
    /// presents.
    pub transport: TransportPublic,
    /// Where it was last known to be, as IPv4 and its UDP port.
    pub address: Option<([u8; 4], u16)>,
}

impl Peer {
    /// Whether it is the one that machines know by this name.
    #[cfg(feature = "far")]
    fn is(&self, name: crate::Member) -> bool {
        self.identity.0[..8] == name
    }

    /// Bytes in the stored form.
    pub(crate) const LEN: usize = 32 + TRANSPORT_PUBLIC_LEN + 1 + 6;

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.identity.0);
        out.extend_from_slice(&self.transport.0);
        match self.address {
            None => out.extend_from_slice(&[0; 7]),
            Some((ip, port)) => {
                out.push(1);
                out.extend_from_slice(&ip);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
    }

    pub(crate) fn read(bytes: &[u8; Self::LEN]) -> Option<Self> {
        let (identity, rest) = bytes.split_at(32);
        let (transport, rest) = rest.split_at(TRANSPORT_PUBLIC_LEN);
        let address = match rest {
            [0, 0, 0, 0, 0, 0, 0] => None,
            [1, a, b, c, d, p, q] => Some(([*a, *b, *c, *d], u16::from_be_bytes([*p, *q]))),
            _ => return None,
        };
        Some(Self {
            identity: Fingerprint(identity.try_into().ok()?),
            transport: TransportPublic(transport.try_into().ok()?),
            address,
        })
    }
}

impl Peer {
    /// How devices describe it to each other.
    pub(crate) fn tell(&self) -> proto::Device<'_> {
        proto::Device {
            identity: &self.identity.0,
            transport_key: &self.transport.0,
            ipv4: self.address.as_ref().map_or(&[], |(ip, _)| ip),
            port: self.address.map_or(0, |(_, port)| port.into()),
        }
    }

    /// What another device has said of it.
    pub(crate) fn told(device: &proto::Device<'_>) -> Option<Self> {
        Some(Self {
            identity: Fingerprint(device.identity.try_into().ok()?),
            transport: TransportPublic(device.transport_key.try_into().ok()?),
            address: match device.ipv4 {
                [] => None,
                ip => Some((ip.try_into().ok()?, device.port.try_into().ok()?)),
            },
        })
    }
}

/// What a browser is told about a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerStatus {
    /// Which peer.
    pub identity: Fingerprint,
    /// Heard from in the last ninety seconds.
    pub up: bool,
    /// How long ago it was last heard from, if ever since this device
    /// started.
    pub heard_ago_secs: Option<u32>,
}

/// The SHA-256 of a P-256 transport key as a DER SubjectPublicKeyInfo: what
/// QUIC compares when it pins a raw public key.
pub(crate) fn transport_pin(public: &TransportPublic) -> [u8; 32] {
    // id-ecPublicKey with prime256v1, then an uncompressed point.
    const PREFIX: [u8; 27] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    ];
    sha256(&[&PREFIX, &public.0])
}

/// The id on packets `sender` seals with the keys of the handshake in
/// which `initiator` dialled `responder`.
fn link_id(sender: &Fingerprint, initiator: &Fingerprint, responder: &Fingerprint) -> [u8; 8] {
    let hash = sha256(&[
        b"home-safe/peer-link/v1",
        &initiator.0,
        &responder.0,
        &sender.0,
    ]);
    hash[..LINK_ID_LEN].try_into().expect("eight bytes")
}

/// The id of a nudge `sender` sends `receiver`.
fn nudge_id(sender: &Fingerprint, receiver: &Fingerprint) -> [u8; 8] {
    let hash = sha256(&[b"home-safe/peer-nudge/v1", &sender.0, &receiver.0]);
    hash[..LINK_ID_LEN].try_into().expect("eight bytes")
}

/// A nudge: "I have no keys for you. Dial me."
fn nudge(sender: &Fingerprint, receiver: &Fingerprint) -> Vec<u8> {
    let mut packet = alloc::vec![SEALED];
    packet.extend_from_slice(&nudge_id(sender, receiver));
    packet
}

/// Whether `me` is the one of the two that dials.
fn dials(me: &Fingerprint, them: &Fingerprint) -> bool {
    me.0 < them.0
}

/// What a peer has sent of a bucket: each key, with its stamp.
type Sent = Vec<(Vec<u8>, Stamp)>;

/// The keys one handshake left.
struct Keys {
    sealer: DatagramSealer,
    opener: DatagramOpener,
    send_id: [u8; 8],
    receive_id: [u8; 8],
    since: Instant,
    /// Something sealed with these keys has arrived from the peer.
    heard: bool,
}

/// A device that others go by when they choose a channel, and the channel it is
/// on. The least goes first: one on a network, which cannot leave its channel,
/// and then the one with the lowest identity.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Anchor {
    off_network: bool,
    who: [u8; 8],
    channel: u8,
}

/// What a device knows about a peer while it runs.
struct Link<A> {
    peer: Fingerprint,
    /// Keys from the handshake this device dialled, and from the one the
    /// peer dialled. Both may exist: two devices may dial each other at
    /// once. The newer is used for sending.
    keys: [Option<Keys>; 2],
    /// Where it was last heard from.
    at: Option<A>,
    heard: Option<Instant>,
    /// By radio: where it is, going by what it has sealed, or by a nudge until
    /// it has.
    near: Option<A>,
    /// While it is reached by radio, or the network is gone: where it was on
    /// the network; and when it was last heard from there.
    home: Option<A>,
    heard_home: Option<Instant>,
    /// When it was last heard from by radio.
    heard_near: Option<Instant>,
    /// When to call for it by radio next, if it is quiet by then, and how often
    /// that has been done in a row.
    next_call: Instant,
    calls: u32,
    /// When to try it over the network again next.
    next_probe: Instant,
    /// It asked by radio to be dialled there.
    dial_near: bool,
    /// The channel it was last heard on by radio, and whether it is on a network
    /// (and so cannot leave that channel).
    channel: u8,
    networked: bool,
    /// What it said it goes by itself, and when.
    goes_by: Option<(Anchor, Instant)>,
    next_hello: Instant,
    /// When to dial or nudge next, at the earliest.
    retry_at: Instant,
    failures: u32,
    /// When a nudge from it last brought a handshake forward.
    nudged: Option<Instant>,
    /// Dial at the next chance, whatever the keys' age: it has none.
    wanted: bool,
    /// When this device last started comparing with it, for each scope.
    asked: [Option<Instant>; SCOPES],
    /// The version of these messages the two speak, once its hello says.
    speaks: Option<u8>,
    /// Buckets whose entries are arriving and are to be answered: what
    /// the peer has sent of each so far.
    answering: Vec<(usize, u8, Sent)>,
    /// Its next hello from this device asks for one back at once.
    answer_me: bool,
    /// This device has said hello under the current keys.
    said_hello: bool,
    /// The card it was let in on: kept while it is up
    /// and the card stands.
    card: Option<hs_card::Card>,
    /// The number of the cell's roster it says it has.
    roster: u64,
}

impl<A> Link<A> {
    fn new(peer: Fingerprint, now: Instant) -> Self {
        Self {
            peer,
            keys: [None, None],
            at: None,
            heard: None,
            near: None,
            home: None,
            heard_home: None,
            heard_near: None,
            next_call: now.add_us(CALL_FIRST),
            calls: 0,
            next_probe: now,
            dial_near: false,
            channel: 0,
            networked: false,
            goes_by: None,
            next_hello: now,
            retry_at: now,
            failures: 0,
            nudged: None,
            wanted: false,
            asked: [None; SCOPES],
            speaks: None,
            answering: Vec::new(),
            answer_me: false,
            said_hello: false,
            card: None,
            roster: 0,
        }
    }

    /// Whether this link needs a handshake: it has never had one, or the
    /// peer has gone quiet for longer than the keys are old (it may have
    /// restarted and lost them), or the keys are old.
    fn stale(&self, now: Instant) -> bool {
        match self.newest_since() {
            None => true,
            Some(since) => {
                let age = now.as_micros().saturating_sub(since);
                (!self.up(now) && age > UP_FOR) || age > REKEY_AFTER
            }
        }
    }

    fn back_off(&mut self, now: Instant) {
        let wait = (RETRY_FIRST << self.failures.min(16)).min(RETRY_AT_MOST);
        self.failures += 1;
        // Up to half as long again, differing from device to device, so
        // that two devices dialling each other, or many dialling one, do
        // not keep trying in step.
        let mut stir =
            now.as_micros() ^ u64::from_le_bytes(self.peer.0[..8].try_into().expect("8"));
        stir ^= stir >> 33;
        stir = stir.wrapping_mul(0xff51_afd7_ed55_8ccd);
        stir ^= stir >> 33;
        let jitter = stir % (wait / 2 + 1);
        self.retry_at = Instant::from_micros(now.as_micros() + wait + jitter);
    }

    fn newest(&mut self) -> Option<&mut Keys> {
        let [mine, theirs] = &mut self.keys;
        match (mine, theirs) {
            (Some(a), Some(b)) => Some(if a.since.as_micros() >= b.since.as_micros() {
                a
            } else {
                b
            }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn newest_since(&self) -> Option<u64> {
        self.keys
            .iter()
            .flatten()
            .map(|keys| keys.since.as_micros())
            .max()
    }

    fn up(&self, now: Instant) -> bool {
        self.heard_within(UP_FOR, now)
    }

    fn heard_within(&self, micros: u64, now: Instant) -> bool {
        self.heard
            .is_some_and(|heard| now.as_micros() < heard.as_micros() + micros)
    }

    fn near_within(&self, micros: u64, now: Instant) -> bool {
        self.heard_near
            .is_some_and(|heard| now.as_micros() < heard.as_micros() + micros)
    }

    /// Something of its own came by radio, from there.
    fn heard_by_radio(&mut self, from: A, channel: u8, now: Instant) {
        self.near = Some(from);
        self.heard_near = Some(now);
        self.channel = channel;
    }

    /// Whether it should have been heard from by now.
    fn quiet(&self, now: Instant) -> bool
    where
        A: Address,
    {
        match self.at {
            None => true,
            Some(at) if at.radio().is_some() => !self.near_within(NEAR_QUIET_AFTER, now),
            Some(_) => !self.heard_within(QUIET_AFTER, now),
        }
    }
}

/// A device's view of its cluster while it runs.
pub(crate) struct Cluster<A> {
    links: Vec<Link<A>>,
    /// The peer being dialled, and when to give up.
    dialing: Option<(Fingerprint, Instant)>,
    /// Sealed packets to send, and where.
    outbox: VecDeque<(A, Vec<u8>)>,
    /// The QUIC configuration for dialling each peer, made once per peer:
    /// a connection borrows its configuration for as long as it lives.
    configs: Vec<([u8; 32], &'static Config<'static>)>,
    /// Who this device keeps in touch with in its fleet, once it has one.
    membership: Option<Membership<Peer>>,
    /// Passing changes on to every device, each about once: the fleet's
    /// over every link, the cell's over links within the cell.
    broadcast: [Broadcast<[u8; 32]>; SCOPES],
    held: Held,
    /// Devices of the fleet to link with: the active view, and any a
    /// message waits for.
    fleet_peers: Vec<Peer>,
    /// Messages for devices not linked with yet.
    waiting: VecDeque<([u8; 32], Vec<u8>)>,
    /// Finding things in the fleet, once this device has one.
    dht: Option<Dht<Peer>>,
    /// When to write where this device is under its cell's key next, and
    /// when to look the cell's members up next.
    next_register: u64,
    /// How often it has written since it started.
    registered: usize,
    next_look_up: u64,
    /// Devices of this device's cell found in the DHT, since last asked.
    pub(crate) found: Vec<Peer>,
    /// When a device alone in its fleet's membership next joins again.
    next_rejoin: u64,
    /// When to see to it that the DHT has contacts.
    next_table_join: u64,
    /// How many members of its cell this device knew when it last told
    /// the cell.
    members_told: usize,
    /// Links with members of this device's cell.
    cell_links: Vec<Fingerprint>,
    /// Other cells that there was something to say to.
    #[cfg(feature = "far")]
    cells: Vec<Elsewhere>,
    /// Cell peers whose jobs were found the same as this device's, since
    /// last asked.
    pub(crate) matched: Vec<Fingerprint>,
    /// DHT lookups made for others (updates): lookup → their tag.
    tagged: Vec<(u32, u32)>,
    /// What those lookups found, since last asked: tag, entries.
    pub(crate) tagged_found: Vec<(u32, Vec<dht::Entry>)>,
    /// Lookups for the devices nearest a key made for others (holding):
    /// lookup → their tag; and what they found, since last asked.
    finding: Vec<(u32, u32)>,
    pub(crate) nearest: Vec<(u32, Vec<Peer>)>,
    /// The same for files, and with the highest bit of the tag set for vaults' logs.
    #[cfg(any(feature = "files", vaults))]
    pub(crate) nearest_files: Vec<(u32, Vec<Peer>)>,
    #[cfg(any(feature = "files", vaults))]
    finding_files: Vec<(u32, u32)>,
    /// A roster that is arriving: its number, and the pieces so far.
    roster: Option<(u64, Vec<Option<Vec<u8>>>)>,
    /// This device is on its network.
    online: bool,
    /// It may reach its cell by radio ([`crate::near`]).
    radio: bool,
    /// The channel its radio is on.
    pub(crate) channel: u8,
    /// It was not on a network when it began to keep in touch with its fleet,
    /// so the fleet was not told where it is.
    placeless: bool,
}

impl membership::Node for Peer {
    type Id = [u8; 32];
    fn id(&self) -> [u8; 32] {
        self.identity.0
    }
}

/// A fleet's membership settings: the paper's views; names swapped every
/// five minutes, which keeps a quiet device near fifty bytes a second
/// (`hs-cluster`'s fleet simulation).
const MEMBERSHIP: membership::Config = membership::Config {
    shuffle_every: 300_000,
    ..membership::Config::DEFAULT
};

/// Broadcast settings: messages kept for asking peers at most 32 (each at
/// most one change, under 600 bytes).
const BROADCAST: broadcast::Config = broadcast::Config {
    keep_at_most: 32,
    ..broadcast::Config::DEFAULT
};

fn millis(now: Instant) -> u64 {
    now.as_micros() / 1000
}

/// What to dial: a peer, where, and how.
pub(crate) struct Dial<A> {
    pub(crate) peer: Fingerprint,
    pub(crate) to: A,
    pub(crate) config: &'static Config<'static>,
}

static PEER_ALPNS: [&[u8]; 1] = [PEER_ALPN];

impl<A: Address> Cluster<A> {
    pub(crate) fn new() -> Self {
        Self {
            links: Vec::new(),
            dialing: None,
            outbox: VecDeque::new(),
            configs: Vec::new(),
            membership: None,
            broadcast: core::array::from_fn(|_| Broadcast::new(BROADCAST)),
            held: Held::default(),
            fleet_peers: Vec::new(),
            #[cfg(feature = "far")]
            cells: Vec::new(),
            waiting: VecDeque::new(),
            matched: Vec::new(),
            dht: None,
            next_register: 0,
            registered: 0,
            next_look_up: 0,
            found: Vec::new(),
            next_rejoin: 0,
            next_table_join: 0,
            members_told: 0,
            cell_links: Vec::new(),
            tagged: Vec::new(),
            tagged_found: Vec::new(),
            finding: Vec::new(),
            nearest: Vec::new(),
            #[cfg(any(feature = "files", vaults))]
            nearest_files: Vec::new(),
            #[cfg(any(feature = "files", vaults))]
            finding_files: Vec::new(),
            roster: None,
            online: false,
            radio: false,
            channel: 0,
            placeless: false,
        }
    }

    /// Says which ways this device has to its peers now: its network, and the
    /// radio.
    pub(crate) fn ways(&mut self, now: Instant, online: bool, radio: bool) {
        let radio = radio && NEARBY;
        if (online, radio) == (self.online, self.radio) {
            return;
        }
        let back = online && !self.online;
        (self.online, self.radio) = (online, radio);
        for link in &mut self.links {
            let by_radio = link.at.is_some_and(|at| at.radio().is_some());
            if !by_radio && !online {
                link.home = link.at.take().or(link.home);
                link.at = link.near;
            }
            if !radio {
                link.near = None;
                if by_radio {
                    link.at = None;
                }
            }
            if online && link.at.is_none() {
                link.at = link.home;
            }
            link.next_hello = now;
            link.next_call = now;
            link.calls = 0;
            link.next_probe = now;
        }
        if back && core::mem::take(&mut self.placeless) {
            // Now there is something to tell the fleet: begin again.
            self.forget_fleet();
        }
    }

    /// Calls for every quiet peer now, whenever that was next to be done: the
    /// radio has just gone to another channel.
    pub(crate) fn call_now(&mut self, now: Instant) {
        for link in &mut self.links {
            link.next_call = now;
        }
    }

    /// What there is to go by for the choice of a channel, for a device on no
    /// network.
    pub(crate) fn met(
        &self,
        now: Instant,
        me: &Fingerprint,
        peers: &[Peer],
        fleet: &crate::fleet::Fleet,
    ) -> crate::near::Met {
        let first = self.anchor(now, fleet, true);
        let missing = peers.iter().any(|peer| {
            fleet.in_cell(&peer.identity)
                && self
                    .links
                    .iter()
                    .find(|link| link.peer == peer.identity)
                    .is_none_or(|link| link.quiet(now))
        });
        crate::near::Met {
            anchor: first.map(|anchor| anchor.channel),
            me: first.is_some_and(|anchor| anchor.off_network && me.0[..8] < anchor.who[..]),
            missing,
            busy: false,
        }
    }

    /// Of the cell's devices heard by radio lately, the one to go by; `told`: or
    /// that one of them goes by.
    fn anchor(&self, now: Instant, fleet: &crate::fleet::Fleet, told: bool) -> Option<Anchor> {
        let links = self.links.iter().filter(|link| {
            fleet.in_cell(&link.peer)
                && link.at.is_some_and(|at| at.radio().is_some())
                && link.near_within(MET_WITHIN, now)
        });
        links
            .flat_map(|link| {
                let itself = Anchor {
                    off_network: !link.networked,
                    who: link.peer.0[..8].try_into().expect("eight bytes"),
                    channel: link.channel,
                };
                let its = link
                    .goes_by
                    .filter(|(_, at)| told && now.as_micros() < at.as_micros() + TOLD_WITHIN);
                [Some(itself), its.map(|(anchor, _)| anchor)]
            })
            .flatten()
            .min()
    }

    /// The peers that are reached by radio at the moment.
    pub(crate) fn near(&self, now: Instant) -> Vec<Fingerprint> {
        self.links
            .iter()
            .filter(|_| NEARBY)
            .filter(|link| link.up(now) && link.at.is_some_and(|at| at.radio().is_some()))
            .map(|link| link.peer)
            .collect()
    }

    /// Whether a device of the cell may open a connection by radio: one is
    /// missing, or has just asked for one. Otherwise nobody has reason to, and
    /// connections are few.
    pub(crate) fn expects_near(&self, now: Instant, fleet: &crate::fleet::Fleet) -> bool {
        NEARBY
            && self.radio
            && self.links.iter().any(|link| {
                fleet.in_cell(&link.peer)
                    && (link.quiet(now)
                        || link.at.is_some_and(|at| at.radio().is_some())
                        || link.nudged.is_some_and(|at| {
                            now.as_micros() < at.as_micros() + NUDGE_HEEDED_EVERY
                        }))
            })
    }

    fn forget_fleet(&mut self) {
        self.membership = None;
        self.dht = None;
        self.finding.clear();
        self.nearest.clear();
        self.fleet_peers.clear();
        #[cfg(feature = "far")]
        self.cells.clear();
        self.waiting.clear();
    }

    /// Nothing more to do with the devices of the fleet that this one was in.
    pub(crate) fn leave_others(&mut self) {
        self.forget_fleet();
        self.dialing = None;
        for link in self.links.drain(..) {
            for broadcast in &mut self.broadcast {
                broadcast.down(link.peer.0);
            }
        }
    }

    /// This device is somewhere else now, and is to write that down for the fleet.
    pub(crate) fn moved(&mut self) {
        self.next_register = 0;
        self.registered = 0;
    }

    /// Looks the devices nearest `key` up in the fleet's DHT; they come
    /// back in [`Cluster::nearest`] with `tag`.
    pub(crate) fn dht_find(&mut self, now: Instant, key: dht::Key, tag: u32) {
        match &mut self.dht {
            Some(table) => {
                let lookup = table.find(millis(now), key);
                self.finding.push((lookup, tag));
            }
            None => self.nearest.push((tag, Vec::new())),
        }
    }

    /// The same for files and logs; they come back in [`Cluster::nearest_files`].
    #[cfg(any(feature = "files", vaults))]
    pub(crate) fn dht_find_file(&mut self, now: Instant, id: dht::Key, tag: u32) {
        match &mut self.dht {
            Some(table) => {
                let lookup = table.find(millis(now), id);
                self.finding_files.push((lookup, tag));
            }
            None => self.nearest_files.push((tag, Vec::new())),
        }
    }

    /// Those of [`Cluster::nearest_files`] that are for files, or for logs.
    #[cfg(any(feature = "files", vaults))]
    pub(crate) fn take_nearest(&mut self, logs: bool) -> Vec<(u32, Vec<Peer>)> {
        let all = core::mem::take(&mut self.nearest_files);
        let (these, others) = all
            .into_iter()
            .partition(|(tag, _)| (tag >> 31 == 1) == logs);
        self.nearest_files = others;
        these
    }

    /// Looks `key` up in the fleet's DHT for someone else; what it finds
    /// comes back in [`Cluster::tagged_found`] with `tag`.
    pub(crate) fn dht_get(&mut self, now: Instant, key: dht::Key, tag: u32) {
        if let Some(table) = &mut self.dht {
            let lookup = table.get(millis(now), key);
            if self.tagged.len() >= 16 {
                self.tagged.remove(0);
            }
            self.tagged.push((lookup, tag));
        }
    }

    /// What has been found so far of what [`Cluster::dht_get`] looks up with `tag`.
    pub(crate) fn so_far(&self, tag: u32) -> &[dht::Entry] {
        let lookup = self.tagged.iter().find(|(_, t)| *t == tag);
        match (&self.dht, lookup) {
            (Some(table), Some((lookup, _))) => table.so_far(*lookup),
            _ => &[],
        }
    }

    /// Writes this device's entry under `key` in the fleet's DHT.
    pub(crate) fn dht_put(
        &mut self,
        now: Instant,
        me: &Fingerprint,
        wall: u64,
        key: dht::Key,
        data: Vec<u8>,
        ttl: u32,
    ) {
        if let Some(table) = &mut self.dht {
            let ms = millis(now);
            table.put(
                ms,
                key,
                dht::Entry {
                    writer: me.0,
                    stamp: wall.max(ms),
                    ttl,
                    data,
                },
            );
        }
    }

    fn link(&mut self, peer: &Fingerprint, now: Instant) -> &mut Link<A> {
        let index = match self.links.iter().position(|link| link.peer == *peer) {
            Some(index) => index,
            None => {
                self.links.push(Link::new(*peer, now));
                self.links.len() - 1
            }
        };
        &mut self.links[index]
    }

    /// The peers heard from recently.
    pub(crate) fn up(&self, now: Instant) -> Vec<Fingerprint> {
        self.links
            .iter()
            .filter(|link| link.up(now))
            .map(|link| link.peer)
            .collect()
    }

    /// Those that are up and understand this one, and the cell that their card names.
    pub(crate) fn understood(&self, now: Instant) -> Vec<(Fingerprint, u16)> {
        let links = self
            .links
            .iter()
            .filter(|link| link.up(now) && link.speaks.is_some());
        links
            .filter_map(|link| Some((link.peer, link.card.as_ref()?.cell)))
            .collect()
    }

    /// How each peer is doing.
    pub(crate) fn status(&self, peers: &[Peer], now: Instant) -> Vec<PeerStatus> {
        peers
            .iter()
            .map(|peer| {
                let link = self.links.iter().find(|link| link.peer == peer.identity);
                let heard = link.and_then(|link| link.heard);
                PeerStatus {
                    identity: peer.identity,
                    up: link.is_some_and(|link| link.up(now)),
                    heard_ago_secs: heard.map(|heard| {
                        (now.as_micros().saturating_sub(heard.as_micros()) / SECOND) as u32
                    }),
                }
            })
            .collect()
    }

    /// Puts the keys a handshake produced in place, and says hello at once.
    pub(crate) fn established(&mut self, me: &Fingerprint, linked: Linked, at: A, now: Instant) {
        let Linked {
            peer,
            dialled,
            session,
            card,
        } = linked;
        let (initiator, responder) = if dialled { (me, &peer) } else { (&peer, me) };
        let send_id = link_id(me, initiator, responder);
        let receive_id = link_id(&peer, initiator, responder);
        if dialled && self.dialing.is_some_and(|(dialing, _)| dialing == peer) {
            self.dialing = None;
        }
        let channel = self.channel;
        let link = self.link(&peer, now);
        link.keys[usize::from(!dialled)] = Some(Keys {
            sealer: session.datagrams_out,
            opener: session.datagrams_in,
            send_id,
            receive_id,
            since: now,
            heard: false,
        });
        if at.radio().is_some() {
            link.heard_by_radio(at, channel, now);
        }
        link.at = Some(at);
        link.card = card;
        // New keys: the other side may have started afresh, and drops
        // anything before this side's hello.
        link.said_hello = false;
        link.failures = 0;
        link.wanted = false;
        link.retry_at = now;
        // The dialler speaks first: it knows the other side has the keys,
        // because the other side has said so. The other side answers as
        // soon as it hears it.
        if dialled {
            link.next_hello = now;
        }
    }

    /// A dial that did not lead to keys.
    pub(crate) fn dial_failed(&mut self, peer: &Fingerprint, now: Instant) {
        if self.dialing.is_some_and(|(dialing, _)| dialing == *peer) {
            self.dialing = None;
        }
        self.link(peer, now).back_off(now);
    }

    /// A dial was dropped before it was answered, for someone who is there.
    /// That says nothing against the peer: it is tried again shortly.
    pub(crate) fn dial_gave_way(&mut self, peer: &Fingerprint, now: Instant) {
        if self.dialing.is_some_and(|(dialing, _)| dialing == *peer) {
            self.dialing = None;
        }
        self.link(peer, now).retry_at = now.add_us(SECOND);
    }

    /// Handles a packet that starts with a zero byte. Returns the peer and
    /// its new address if it has moved, so that the move can be kept.
    // Everything a packet may touch, passed in rather than held.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn receive(
        &mut self,
        now: Instant,
        me: &Fingerprint,
        peers: &[Peer],
        fleet: Option<&crate::fleet::Fleet>,
        stores: &mut [Store; SCOPES],
        wall: u64,
        from: A,
        packet: &mut [u8],
    ) -> Received {
        let mut received = Received::default();
        let Some((head, sealed)) = packet.split_at_mut_checked(1 + LINK_ID_LEN) else {
            return received;
        };
        if head[0] != SEALED {
            return received;
        }
        let Ok(id) = <[u8; 8]>::try_from(&head[1..]) else {
            return received;
        };
        if sealed.is_empty() {
            self.nudged(now, me, peers, from, &id);
            return received;
        }
        let Some(index) = self
            .links
            .iter()
            .position(|link| link.keys.iter().flatten().any(|keys| keys.receive_id == id))
        else {
            return received;
        };
        let link = &mut self.links[index];
        let Some(keys) = link
            .keys
            .iter_mut()
            .flatten()
            .find(|keys| keys.receive_id == id)
        else {
            return received;
        };
        let Ok(message) = keys.opener.open_datagram(sealed) else {
            return received;
        };
        // The first word under new keys gets an answer at once.
        if !core::mem::replace(&mut keys.heard, true) {
            link.next_hello = now;
        }
        // Authentic. Whatever it says, the peer is up and is where it was
        // heard from.
        link.heard = Some(now);
        link.calls = 0;
        let by_radio = from.radio().is_some();
        if by_radio {
            link.heard_by_radio(from, self.channel, now);
        } else {
            link.heard_home = Some(now);
        }
        // Something sent by radio while the two were finding each other over
        // the network again does not take them off it.
        let stays = by_radio
            && link.at.is_some_and(|at| at.radio().is_none())
            && link
                .heard_home
                .is_some_and(|at| now.as_micros() < at.as_micros() + NETWORK_WINS_FOR);
        if link.at != Some(from) && !stays {
            if by_radio && let Some(at) = link.at.filter(|at| at.radio().is_none()) {
                link.home = Some(at);
            }
            if by_radio {
                link.next_probe = now.add_us(PROBE_EVERY);
            }
            link.at = Some(from);
            received.moved = from.ipv4().map(|(ip, port)| (link.peer, ip, port));
        }
        let peer = link.peer;
        // A device of the same cell, by its roster.
        let cell = fleet.is_some_and(|fleet| fleet.in_cell(&peer));
        match message {
            [MESSAGE_HELLO, lowest, highest, rest @ ..] => {
                let speaks = PROTOCOL_HIGHEST.min(*highest);
                let link = &mut self.links[index];
                if speaks < PROTOCOL_LOWEST.max(*lowest) {
                    link.speaks = None;
                    for broadcast in &mut self.broadcast {
                        broadcast.down(peer.0);
                    }
                    return received;
                }
                if link.speaks.replace(speaks).is_none() {
                    self.ready(now, peer, cell);
                    // Tell a member of the cell where the others are, and
                    // keep where it is: it may have found this device
                    // without this one having found it.
                    if cell {
                        self.tell_members(&peer, peers, fleet);
                        self.found.extend(self.descriptor(index, peers));
                    }
                }
                let hello = proto::Hello::decode(rest).unwrap_or_default();
                let link = &mut self.links[index];
                link.networked = hello.on_network;
                link.goes_by = (|| {
                    let anchor = Anchor {
                        off_network: !hello.anchor_on_network,
                        who: hello.anchor.try_into().ok()?,
                        channel: hello.channel.try_into().ok()?,
                    };
                    // What it says is this device is no news.
                    let news = anchor.channel != 0 && anchor.who != me.0[..8];
                    news.then_some((anchor, now))
                })();
                if hello.answer {
                    self.links[index].next_hello = now;
                }
                // Those of the cell are only for its devices.
                let theirs = [hello.fleet, hello.cell, hello.jobs];
                let theirs = theirs.iter().enumerate();
                for (scope, root) in theirs.take(if cell { SCOPES } else { 1 }) {
                    let (Some(root), store) = (root, &mut stores[scope]) else {
                        continue;
                    };
                    let both = self.held.both(me, &peer, scope, store);
                    self.hello(
                        now,
                        index,
                        scope,
                        store,
                        both.as_ref(),
                        wall,
                        root.in_touch,
                        root.digest,
                    );
                }
            }
            _ if self.links[index].speaks.is_none() => {}
            // What later versions say besides is skipped.
            _ => match PeerMessage::decode(message).and_then(|message| message.say) {
                None => {}
                Some(Say::Machine(message)) => {
                    if cell {
                        received.machine = Some((peer, message.to_vec()));
                    }
                }
                // Whoever is linked with has shown a card of the fleet.
                #[cfg(feature = "far")]
                Some(Say::Far(message)) => received.far = Some((peer, message.to_vec())),
                #[cfg(feature = "nearby")]
                Some(Say::Introduce(asked)) => {
                    if cell && let Ok(hint) = asked.hint.try_into() {
                        received.introduce = Some((peer, hint, asked.request.to_vec()));
                    }
                }
                #[cfg(feature = "nearby")]
                Some(Say::Introduced(told)) => {
                    if cell && let Ok(id) = told.id.try_into() {
                        received.introduced = Some((id, told.answer.to_vec()));
                    }
                }
                #[cfg(not(feature = "nearby"))]
                Some(Say::Introduce(_) | Say::Introduced(_)) => {}
                Some(Say::Roster(part)) => {
                    if let Some(fleet) = fleet {
                        received.roster = self.roster_piece(index, fleet.roster_serial(), &part);
                    }
                }
                Some(Say::Groups(groups)) => {
                    if let Some(scope) = shared_with(groups.scope, cell)
                        && let Some(theirs) = read_digests::<GROUPS>(groups.digests)
                    {
                        let both = self.held.both(me, &peer, scope, &stores[scope]);
                        let store = both.as_ref().unwrap_or(&stores[scope]);
                        for (group, theirs) in theirs.iter().enumerate() {
                            if store.group(group) != *theirs {
                                let buckets = Say::Buckets(proto::Buckets {
                                    scope: groups.scope,
                                    group: group as u32,
                                    digests: &digests(&store.group_buckets(group)),
                                });
                                self.send(&peer, &peer_message(buckets));
                            }
                        }
                    }
                }
                Some(Say::Buckets(buckets)) => {
                    let group = buckets.group as usize;
                    if group < GROUPS
                        && let Some(scope) = shared_with(buckets.scope, cell)
                        && let Some(theirs) = read_digests::<GROUP_BUCKETS>(buckets.digests)
                    {
                        let both = self.held.both(me, &peer, scope, &stores[scope]);
                        let store = both.as_ref().unwrap_or(&stores[scope]);
                        let mine = store.group_buckets(group);
                        for i in 0..GROUP_BUCKETS {
                            if mine[i] != theirs[i] {
                                let bucket = (group * GROUP_BUCKETS + i) as u8;
                                let changes: Vec<Change> = store.bucket_changes(bucket).collect();
                                self.send_entries(&peer, scope, bucket, true, &changes);
                            }
                        }
                    }
                }
                Some(Say::Entries(entries)) => {
                    let changes = entries.change.each(read_change);
                    if let Some(scope) = shared_with(entries.scope, cell)
                        && let Ok(bucket) = entries.bucket.try_into()
                        && let Some(mut changes) = changes
                    {
                        changes.retain(|change| {
                            acceptable(change, scope, &peer, wall)
                                && self.held.takes(me, &peer, scope, change)
                        });
                        self.entries(
                            now,
                            index,
                            scope,
                            me,
                            &mut stores[scope],
                            bucket,
                            (entries.last, entries.answer),
                            changes,
                            &mut received,
                        );
                    }
                }
                Some(Say::Membership(message)) => {
                    let from = self.descriptor(index, peers);
                    if let (Some(membership), Some(message), Some(from)) =
                        (&mut self.membership, read_membership(&message), from)
                    {
                        membership.receive(millis(now), from, message);
                    }
                }
                Some(Say::Broadcast(message)) => {
                    if let Some(scope) = shared_with(message.scope, cell)
                        && let Some(message) = read_broadcast(&message)
                        && !self.held.between(&peer, scope)
                    {
                        self.broadcast[scope].receive(millis(now), peer.0, message);
                        while let Some(payload) = self.broadcast[scope].poll_delivered() {
                            if let Some(change) =
                                proto::Change::decode(&payload).and_then(read_change)
                                && scope_of(&change.key) == scope
                                && acceptable(&change, scope, &peer, wall)
                                && self.held.takes(me, &peer, scope, &change)
                                && stores[scope].merge(change.clone())
                            {
                                received.news.push(change);
                            }
                        }
                    }
                }
                Some(Say::Dht(message)) => {
                    let from = self.descriptor(index, peers);
                    if let (Some(table), Some(message), Some(from)) =
                        (&mut self.dht, read_dht(&message), from)
                    {
                        table.receive(millis(now), from, message);
                    }
                }
                Some(Say::Members(devices)) => {
                    if cell {
                        for device in devices.device.iter() {
                            self.found.extend(Peer::told(&device));
                        }
                    }
                }
                Some(Say::Held(held)) => {
                    if cell {
                        received.acks.push((peer, held.key.to_vec(), held.time));
                    }
                }
                Some(Say::Vote(vote)) => {
                    received.election = read_vote(vote).map(|vote| (peer, vote));
                }
                Some(Say::Update(message)) => {
                    received.update = Some((peer, message.to_vec()));
                }
                #[cfg(feature = "files")]
                Some(Say::File(message)) => {
                    received.files = Some((peer, message.to_vec()));
                }
                Some(Say::Access(message)) => {
                    if crate::access::ON {
                        received.access = Some((peer, message.to_vec()));
                    }
                }
                #[cfg(recovery)]
                Some(Say::Recovery(message)) => {
                    if cell {
                        received.recovery = Some((peer, message.to_vec()));
                    }
                }
                #[cfg(vaults)]
                Some(Say::Vault(message)) => {
                    received.vaults = Some((peer, message.to_vec()));
                }
                Some(Say::Kept(message)) => {
                    received.shards = Some((peer, message.to_vec()));
                }
                #[cfg(feature = "branches")]
                Some(Say::Keys(message)) => {
                    if cell {
                        received.keys = Some((peer, message.to_vec()));
                    }
                }
                #[cfg(feature = "records")]
                Some(Say::Records(message)) => {
                    if cell {
                        received.records = Some((peer, message.to_vec()));
                    }
                }
                #[allow(unreachable_patterns)]
                Some(_) => {}
            },
        }
        // Tell the leader that made them that this device holds the
        // changes to jobs that arrived.
        let me = &stores[CLAIMS];
        let held: Vec<Change> = received
            .news
            .iter()
            .filter(|change| scope_of(&change.key) == CLAIMS && me.holds(change))
            .cloned()
            .collect();
        for change in held {
            let Some(maker) = self
                .links
                .iter()
                .find(|link| link.peer.0[..8] == change.stamp.replica.0)
                .map(|link| link.peer)
            else {
                continue;
            };
            let (time, key) = (change.stamp.time, &change.key[..]);
            let held = peer_message(Say::Held(proto::Held { time, key }));
            self.send(&maker, &held);
        }
        self.pump(now);
        received
    }

    /// Says hello to every peer at once: this device has just become its
    /// cell's leader and wants to compare jobs with them.
    pub(crate) fn hello_all(&mut self, now: Instant) {
        for link in &mut self.links {
            link.next_hello = now;
            link.asked = [None; SCOPES];
            link.answer_me = true;
        }
    }

    /// A peer's hello: compares roots, and starts finding what differs if
    /// they are not the same.
    #[allow(clippy::too_many_arguments)]
    fn hello(
        &mut self,
        now: Instant,
        index: usize,
        scope: usize,
        store: &mut Store,
        both: Option<&Store>,
        wall: u64,
        in_touch: bool,
        root: u64,
    ) {
        // Back after so long that the others may have forgotten deleting
        // what this copy still holds: start again from one that stayed.
        // The jobs' stamps are terms, not times: they are never forgotten
        // by age, so there is nothing to rejoin.
        if scope != CLAIMS && in_touch && store.out_of_touch(wall) {
            store.rejoin(wall);
        }
        if both.unwrap_or(store).root() == root {
            if scope == CLAIMS {
                self.matched.push(self.links[index].peer);
            } else {
                store.synced(wall);
            }
            return;
        }
        let link = &mut self.links[index];
        if link.asked[scope].is_some_and(|asked| now.as_micros() < asked.as_micros() + ASK_EVERY) {
            return;
        }
        link.asked[scope] = Some(now);
        let peer = link.peer;
        let groups = Say::Groups(proto::Groups {
            scope: scope as u32,
            digests: &digests(&both.unwrap_or(store).groups()),
        });
        self.send(&peer, &peer_message(groups));
        // The peer starts too when it hears this device's root, so that
        // both ends learn what the other has.
        self.links[index].next_hello = now;
    }

    /// A bucket's entries from a peer: merges them, and if asked, answers
    /// with this device's entries the peer did not send.
    #[allow(clippy::too_many_arguments)]
    fn entries(
        &mut self,
        now: Instant,
        index: usize,
        scope: usize,
        me: &Fingerprint,
        store: &mut Store,
        bucket: u8,
        (last, answer): (bool, bool),
        changes: Vec<Change>,
        received: &mut Received,
    ) {
        let link = &mut self.links[index];
        if answer {
            let at = match link
                .answering
                .iter()
                .position(|(s, b, _)| (*s, *b) == (scope, bucket))
            {
                Some(at) => at,
                None => {
                    if link.answering.len() >= MAX_ANSWERING {
                        link.answering.remove(0);
                    }
                    link.answering.push((scope, bucket, Vec::new()));
                    link.answering.len() - 1
                }
            };
            link.answering[at].2.extend(
                changes
                    .iter()
                    .map(|change| (change.key.clone(), change.stamp)),
            );
        }
        let peer = self.links[index].peer;
        for change in changes {
            if change.bucket() == bucket
                && scope_of(&change.key) == scope
                && store.merge(change.clone())
            {
                // It has told only those it is linked with.
                if self.held.between(&peer, scope) && owner_of(&change.key).is_none() {
                    let payload = tell_change(&change).to_bytes();
                    self.broadcast[scope].broadcast(millis(now), payload);
                }
                received.news.push(change);
            }
        }
        if !(last && answer) {
            return;
        }
        let link = &mut self.links[index];
        let Some(at) = link
            .answering
            .iter()
            .position(|(s, b, _)| (*s, *b) == (scope, bucket))
        else {
            return;
        };
        let (_, _, sent) = link.answering.remove(at);
        let peer = link.peer;
        let missing: Vec<Change> = store
            .bucket_changes(bucket)
            .filter(|change| self.held.shows(me, &peer, scope, &change.key))
            .filter(|change| {
                !sent
                    .iter()
                    .any(|(key, stamp)| *key == change.key && *stamp == change.stamp)
            })
            .collect();
        if !missing.is_empty() {
            self.send_entries(&peer, scope, bucket, false, &missing);
        }
    }

    /// Sends a bucket's entries in as many packets as they need, the last
    /// marked so.
    fn send_entries(
        &mut self,
        peer: &Fingerprint,
        scope: usize,
        bucket: u8,
        answer: bool,
        changes: &[Change],
    ) {
        // As many in each as fit. One too large for any packet cannot be made
        // (keys and values are limited well below it).
        let size = |change: &Change| {
            AROUND_CHANGE + change.key.len() + change.value.as_ref().map_or(0, Vec::len)
        };
        let mut rest = changes;
        loop {
            let mut room = MAX_MESSAGE_LEN - 20;
            let fits = rest.iter().take_while(|change| {
                let size = size(change);
                let fits = size <= room;
                room = room.saturating_sub(size);
                fits
            });
            let (these, after) = rest.split_at(fits.count().max(1).min(rest.len()));
            let these: Vec<_> = these.iter().map(tell_change).collect();
            let entries = Say::Entries(proto::Entries {
                scope: scope as u32,
                bucket: bucket.into(),
                last: after.is_empty(),
                answer,
                change: Repeated::Of(&these),
            });
            self.send(peer, &peer_message(entries));
            if after.is_empty() {
                return;
            }
            rest = after;
        }
    }

    /// Who may do what with what is shared may have changed.
    pub(crate) fn hold(&mut self, me: &Fingerprint, people: Option<Rc<RefCell<People>>>) {
        if !crate::access::ON {
            return;
        }
        let mut held = Held::default();
        if let Some(people) = &people {
            let people = people.borrow();
            let access = people.access();
            let named = access.iter().flat_map(|access| access.device.iter());
            held.devices = named.filter_map(|one| one.device.try_into().ok()).collect();
        }
        held.all = held.devices.iter().any(|one| me.0[..8] == *one);
        // Nobody is, almost always.
        held.people = people.filter(|_| !held.devices.is_empty());
        let was = core::mem::replace(&mut self.held, held);
        for index in 0..self.links.len() {
            let link = &self.links[index];
            let (peer, ready) = (link.peer, link.speaks.is_some());
            let scopes = 1 + usize::from(self.cell_links.contains(&peer));
            for scope in [FLEET, CELL].into_iter().take(scopes) {
                match (was.is(&peer), self.held.is(&peer)) {
                    (false, true) => self.broadcast[scope].down(peer.0),
                    (true, false) if ready => self.broadcast[scope].up(peer.0),
                    _ => {}
                }
            }
        }
        self.greet_held(Instant::from_micros(0));
    }

    /// Those that are held to a role are not told of each change: they compare.
    pub(crate) fn greet_held(&mut self, now: Instant) {
        if !crate::access::ON {
            return;
        }
        for link in &mut self.links {
            if self.held.is(&link.peer) {
                link.next_hello = now;
                (link.asked[FLEET], link.asked[CELL]) = (None, None);
            }
        }
    }

    /// Passes changes made on this device on to every device.
    pub(crate) fn push(&mut self, now: Instant, changes: &[Change]) {
        // Keys that belong to this device are taken only from it, so its
        // cell's members must hear them from it, not through a relay: it
        // says hello to each at once, and they compare.
        if changes.iter().any(|change| owner_of(&change.key).is_some()) {
            for link in &mut self.links {
                if self.cell_links.contains(&link.peer) {
                    link.next_hello = now;
                    link.asked[CELL] = None;
                }
            }
        }
        self.greet_held(now);
        for change in changes {
            let payload = tell_change(change).to_bytes();
            self.broadcast[scope_of(&change.key)].broadcast(millis(now), payload);
        }
        self.pump(now);
    }

    /// A link now has keys and a version both sides speak: messages for
    /// it may go, and news passes over it.
    fn ready(&mut self, now: Instant, peer: Fingerprint, cell: bool) {
        if !self.held.is(&peer) {
            self.broadcast[FLEET].up(peer.0);
        }
        if cell {
            if !self.held.is(&peer) {
                self.broadcast[CELL].up(peer.0);
            }
            self.broadcast[CLAIMS].up(peer.0);
            if !self.cell_links.contains(&peer) {
                self.cell_links.push(peer);
            }
        }
        self.flush(&peer);
        self.pump(now);
    }

    /// Tells a member of the cell where the other members this device knows
    /// are.
    fn tell_members(
        &mut self,
        to: &Fingerprint,
        peers: &[Peer],
        fleet: Option<&crate::fleet::Fleet>,
    ) {
        let known: Vec<Peer> = peers
            .iter()
            .filter(|p| p.identity != *to && fleet.is_some_and(|f| f.in_cell(&p.identity)))
            .cloned()
            .collect();
        for chunk in known.chunks((MAX_MESSAGE_LEN - 4) / DEVICE) {
            let devices: Vec<_> = chunk.iter().map(Peer::tell).collect();
            let device = Repeated::Of(&devices);
            let members = Say::Members(proto::Devices { device });
            self.send(to, &peer_message(members));
        }
    }

    /// Sends what was waiting for a link, once both sides have said hello.
    fn flush(&mut self, peer: &Fingerprint) {
        let ready = self
            .links
            .iter()
            .any(|link| link.peer == *peer && link.speaks.is_some() && link.said_hello);
        if !ready {
            return;
        }
        let mut kept = VecDeque::new();
        let mut now_sendable = Vec::new();
        while let Some((to, message)) = self.waiting.pop_front() {
            if to == peer.0 {
                now_sendable.push(message);
            } else {
                kept.push_back((to, message));
            }
        }
        self.waiting = kept;
        for message in now_sendable {
            self.send(peer, &message);
        }
    }

    /// How to reach the device on a link, as membership describes devices.
    fn descriptor(&self, index: usize, peers: &[Peer]) -> Option<Peer> {
        let link = &self.links[index];
        let transport = match &link.card {
            Some(card) => TransportPublic(card.transport),
            None => peers.iter().find(|p| p.identity == link.peer)?.transport,
        };
        Some(Peer {
            identity: link.peer,
            transport,
            address: [link.at, link.home]
                .into_iter()
                .flatten()
                .find_map(|at| at.ipv4()),
        })
    }

    /// Sends a message to a device of the fleet, linking with it first if
    /// need be.
    pub(crate) fn send_to(&mut self, now: Instant, to: &Peer, message: Vec<u8>) {
        let ready = self
            .links
            .iter()
            .any(|link| link.peer == to.identity && link.speaks.is_some() && link.at.is_some());
        if ready {
            self.send(&to.identity, &message);
            return;
        }
        if self.waiting.len() >= MAX_WAITING {
            self.waiting.pop_front();
        }
        self.waiting.push_back((to.identity.0, message));
        if !self.fleet_peers.iter().any(|p| p.identity == to.identity) {
            self.fleet_peers.push(to.clone());
        }
        let link = self.link(&to.identity, now);
        link.wanted = true;
    }

    /// Sends what membership and broadcast have to send.
    fn pump(&mut self, now: Instant) {
        if let Some(membership) = &mut self.membership {
            let mut out = Vec::new();
            while let Some(next) = membership.poll() {
                out.push(next);
            }
            let mut events = Vec::new();
            while let Some(event) = membership.poll_event() {
                events.push(event);
            }
            for event in events {
                match event {
                    membership::Event::Up(peer) => {
                        if !self.fleet_peers.iter().any(|p| p.identity == peer.identity) {
                            self.fleet_peers.push(peer.clone());
                        }
                        self.link(&peer.identity, now).wanted = true;
                    }
                    membership::Event::Down(id) => {
                        let waited = self.waiting.iter().any(|(to, _)| *to == id);
                        if !waited {
                            self.fleet_peers.retain(|p| p.identity.0 != id);
                        }
                    }
                }
            }
            for (to, message) in out {
                self.send_to(now, &to, tell_membership(&message));
            }
        }
        if let Some(table) = &mut self.dht {
            #[cfg(feature = "far")]
            let mut elsewhere = Vec::new();
            let mut out = Vec::new();
            while let Some(next) = table.poll() {
                out.push(next);
            }
            let mut entries = Vec::new();
            while let Some(event) = table.poll_event() {
                match event {
                    #[cfg(feature = "far")]
                    dht::Event::Entries {
                        lookup,
                        entries: found,
                    } if self.cells.iter().any(|known| known.lookup == lookup) => {
                        elsewhere.push((lookup, found));
                    }
                    dht::Event::Entries {
                        lookup,
                        entries: found,
                    } => match self.tagged.iter().position(|(l, _)| *l == lookup) {
                        Some(at) => {
                            let (_, tag) = self.tagged.swap_remove(at);
                            self.tagged_found.push((tag, found));
                        }
                        None => entries.extend(found),
                    },
                    dht::Event::Nodes { lookup, nodes } => {
                        #[cfg(any(feature = "files", vaults))]
                        if let Some(at) = self.finding_files.iter().position(|(l, _)| *l == lookup)
                        {
                            let (_, tag) = self.finding_files.swap_remove(at);
                            self.nearest_files.push((tag, nodes));
                            continue;
                        }
                        if let Some(at) = self.finding.iter().position(|(l, _)| *l == lookup) {
                            let (_, tag) = self.finding.swap_remove(at);
                            self.nearest.push((tag, nodes));
                        }
                    }
                    dht::Event::Up(_) | dht::Event::Down(_) => {}
                }
            }
            for (to, message) in out {
                self.send_to(now, &to, tell_dht(&message));
            }
            self.found.extend(entries.iter().filter_map(told_by));
            #[cfg(feature = "far")]
            for (lookup, entries) in elsewhere {
                let there = self.cells.iter_mut().find(|known| known.lookup == lookup);
                let Some(there) = there else { continue };
                there.peers = entries.iter().filter_map(told_by).collect();
                let waiting = core::mem::take(&mut there.waiting);
                let peers = there.peers.clone();
                // Each to another one.
                for (message, peer) in waiting.into_iter().zip(peers.iter().cycle()) {
                    self.send_to(now, peer, message);
                }
            }
        }
        for scope in 0..SCOPES {
            while let Some((to, message)) = self.broadcast[scope].poll() {
                let message = tell_broadcast(scope, &message);
                self.send(&Fingerprint(to), &message);
            }
        }
    }

    /// Starts or stops keeping in touch with a fleet, as this device joins
    /// or leaves one; tells membership which links have failed; runs the
    /// timers of membership and broadcast.
    fn tend_fleet(&mut self, now: Instant, shared: &Shared) {
        let ms = millis(now);
        match (&shared.fleet, &self.membership, shared.connected()) {
            (Some(fleet), None, true) => {
                let me = me_again(shared, fleet);
                self.placeless = me.address.is_none();
                let mut seed = [0u8; 8];
                (shared.entropy)(&mut seed);
                let mut membership = Membership::new(me, MEMBERSHIP, u64::from_le_bytes(seed));
                // Join through the devices known to begin with: the one the
                // app gave, and the cell's members found since.
                membership.hear_of(shared.state.peers.iter().cloned());
                if let Some(start) = shared.state.peers.first() {
                    membership.join(start.clone());
                }
                self.membership = Some(membership);
                // A question may need a dial and a handshake first.
                let config = dht::Config {
                    answer_within: 10_000,
                    again_after: 2_000,
                    ..dht::Config::DEFAULT
                };
                let mut table = Dht::new(
                    me_again(shared, fleet),
                    config,
                    u64::from_le_bytes(seed) ^ 1,
                );
                if let Some(start) = shared.state.peers.first() {
                    table.join(ms, start.clone());
                }
                for known in shared.state.peers.iter().skip(1) {
                    table.join(ms, known.clone());
                }
                self.dht = Some(table);
                self.next_register = ms;
                self.registered = 0;
                self.next_look_up = ms;
            }
            (None, Some(_), _) => self.forget_fleet(),
            _ => {}
        }
        // Alone in the fleet's membership: join again, every thirty
        // seconds, through a device known.
        if let Some(membership) = &mut self.membership
            && membership.active().is_empty()
            && ms >= self.next_rejoin
            && !shared.state.peers.is_empty()
        {
            self.next_rejoin = ms + 30_000;
            membership.hear_of(shared.state.peers.iter().cloned());
            let at = (ms / 30_000) as usize % shared.state.peers.len();
            membership.join(shared.state.peers[at].clone());
        }
        if let Some(membership) = &mut self.membership {
            let failed: Vec<[u8; 32]> = membership
                .active()
                .iter()
                .filter(|peer| {
                    self.links
                        .iter()
                        .find(|link| link.peer == peer.identity)
                        .is_none_or(|link| {
                            let revoked = link.card.as_ref().is_some_and(|card| {
                                shared
                                    .fleet
                                    .as_ref()
                                    .is_some_and(|fleet| !fleet.revocations.allows(card))
                            });
                            revoked || link.failures >= 3 || (link.heard.is_some() && !link.up(now))
                        })
                })
                .map(|peer| peer.identity.0)
                .collect();
            for id in failed {
                membership.failed(ms, id);
            }
            if membership.next_due() <= ms {
                membership.tick(ms);
            }
        }
        for broadcast in &mut self.broadcast {
            if broadcast.next_due().is_some_and(|due| due <= ms) {
                broadcast.tick(ms);
            }
        }
        if let (Some(table), Some(fleet)) = (&mut self.dht, &shared.fleet) {
            if table.next_due() <= ms {
                table.tick(ms);
            }
            // Few contacts left: start again from the devices linked with,
            // or, without any, from one after the other of those known.
            if ms >= self.next_table_join {
                self.next_table_join = ms + 30_000;
                let known: Vec<[u8; 32]> = table.contacts().map(|p| p.identity.0).collect();
                if known.len() < dht::Config::DEFAULT.bucket {
                    let linked = self.membership.iter().flat_map(|m| m.active());
                    let linked: Vec<Peer> = linked
                        .filter(|peer| !known.contains(&peer.identity.0))
                        .cloned()
                        .collect();
                    let peers = &shared.state.peers;
                    if linked.is_empty() && known.is_empty() && !peers.is_empty() {
                        let at = (ms / 30_000) as usize % peers.len();
                        table.join(ms, peers[at].clone());
                    }
                    for peer in linked {
                        table.join(ms, peer);
                    }
                }
            }
            let key = cell_key(fleet.public.id(), fleet.card.cell);
            // Where it is: nowhere, while it is not on a network.
            if ms >= self.next_register && shared.reachable.is_some() {
                let wait = REGISTER_AGAIN.get(self.registered);
                self.next_register = ms + wait.unwrap_or(&REGISTER_EVERY);
                self.registered += 1;
                let data = me_again(shared, fleet).tell().to_bytes();
                table.put(
                    ms,
                    key,
                    dht::Entry {
                        writer: shared.fingerprint.0,
                        stamp: shared.wall_millis.max(ms),
                        ttl: (2 * REGISTER_EVERY / 1000) as u32,
                        data,
                    },
                );
            }
            if ms >= self.next_look_up {
                // Sooner while some member of the cell is not known.
                let missing = fleet.roster.as_ref().is_some_and(|roster| {
                    roster.members.iter().any(|member| {
                        member.0[..] != shared.fingerprint.0[..8]
                            && !shared
                                .state
                                .peers
                                .iter()
                                .any(|p| p.identity.0[..8] == member.0[..])
                    })
                });
                self.next_look_up = ms + if missing { LOOK_UP_SOON } else { LOOK_UP_EVERY };
                table.get(ms, key);
            }
        }
        self.pump(now);
    }

    /// Calls by radio for the devices of the cell that have gone quiet, and
    /// tries those that are reached by radio over the network again.
    ///
    /// A call goes to everyone in reach: a hello sealed for the one it is for,
    /// if the two have keys, and a nudge if they have none or the hellos go
    /// unanswered. Whoever it is for answers, and each then knows where the
    /// other is. Nobody else learns more from it than from any other packet
    /// (`docs/protocols/nearby.md`).
    fn call_quiet(
        &mut self,
        now: Instant,
        me: &Fingerprint,
        peers: &[Peer],
        fleet: &crate::fleet::Fleet,
        hello: &dyn Fn(&Fingerprint, bool) -> Vec<u8>,
    ) {
        let Some(everyone) = A::from_radio(crate::near::EVERYONE) else {
            return;
        };
        let ours = |id: &Fingerprint| fleet.in_cell(id) && peers.iter().any(|p| p.identity == *id);
        for link in self.links.iter_mut().filter(|link| !ours(&link.peer)) {
            // Only the cell's devices look for each other this way.
            link.next_call = now.add_us(CALL_AT_MOST);
            link.next_probe = link.next_call;
        }
        for peer in peers.iter().filter(|peer| fleet.in_cell(&peer.identity)) {
            let online = self.online;
            let link = self.link(&peer.identity, now);
            let by_radio = link.at.is_some_and(|at| at.radio().is_some());
            if by_radio
                && online
                && link.next_probe.as_micros() <= now.as_micros()
                && let Some(home) = link.home
            {
                link.next_probe = now.add_us(PROBE_EVERY);
                self.send_at(&peer.identity, &hello(&peer.identity, true), Some(home));
                continue;
            }
            if link.next_call.as_micros() > now.as_micros() || !link.quiet(now) {
                continue;
            }
            let wait = (CALL_FIRST << link.calls.min(8)).min(CALL_AT_MOST);
            // Off its network it has nothing better to do.
            link.next_call = now.add_us(if online { wait } else { CALL_FIRST });
            link.calls = link.calls.saturating_add(1);
            let (calls, keys) = (link.calls, link.keys.iter().any(Option::is_some));
            if keys {
                self.link(&peer.identity, now).said_hello = true;
                self.send_at(&peer.identity, &hello(&peer.identity, true), Some(everyone));
            }
            if !keys || calls > 2 {
                self.outbox.push_back((everyone, nudge(me, &peer.identity)));
            }
        }
    }

    /// The devices of the fleet this device keeps links with.
    pub(crate) fn fleet_links(&self) -> usize {
        self.membership.as_ref().map_or(0, |m| m.active().len())
    }

    /// A peer with no keys asks to be dialled.
    fn nudged(&mut self, now: Instant, me: &Fingerprint, peers: &[Peer], from: A, id: &[u8; 8]) {
        let by_radio = from.radio().is_some();
        if by_radio && !self.radio {
            return;
        }
        let Some(peer) = peers.iter().find(|peer| {
            (by_radio || dials(me, &peer.identity)) && nudge_id(&peer.identity, me) == *id
        }) else {
            return;
        };
        let every = if by_radio {
            NEAR_HEEDED_EVERY
        } else {
            NUDGE_HEEDED_EVERY
        };
        let link = self.link(&peer.identity, now);
        if link
            .nudged
            .is_some_and(|last| now.as_micros() < last.as_micros() + every)
        {
            return;
        }
        link.nudged = Some(now);
        if by_radio {
            link.near = Some(from);
            if !dials(me, &peer.identity) {
                // The other is the one that dials, and does not know where: it
                // hears that by being nudged from there.
                self.outbox.push_back((from, nudge(me, &peer.identity)));
                return;
            }
            link.dial_near = true;
        }
        link.wanted = true;
        link.retry_at = now;
        // A nudge proves nothing, so it does not move a peer whose address
        // is known; but it is the best guess for one whose address is not.
        if link.at.is_none() && peer.address.is_none() {
            link.at = Some(from);
        }
    }

    /// Takes a piece of a roster another device passes on, or its word that it
    /// has one. Returns the roster once it is whole; whether it is any good is
    /// for the caller to see.
    fn roster_piece(
        &mut self,
        index: usize,
        mine: u64,
        part: &proto::RosterPart<'_>,
    ) -> Option<Vec<u8>> {
        let (serial, bytes) = (part.serial, part.content);
        if part.pieces == 0 {
            self.links[index].roster = serial;
            return None;
        }
        let (piece, count) = (part.piece as usize, part.pieces as usize);
        if piece >= count || count > 8 || bytes.len() > ROSTER_PIECE {
            return None;
        }
        if serial <= mine {
            self.links[index].roster = serial;
            self.have_roster(index, mine);
            return None;
        }
        let whole = match &mut self.roster {
            Some((arriving, pieces)) if *arriving == serial && pieces.len() == count => pieces,
            // An older one than what is arriving already.
            Some((arriving, _)) if *arriving > serial => return None,
            arriving => &mut arriving.insert((serial, alloc::vec![None; count])).1,
        };
        whole[piece] = Some(bytes.to_vec());
        if whole.iter().any(Option::is_none) {
            return None;
        }
        self.links[index].roster = serial;
        let (_, pieces) = self.roster.take()?;
        Some(pieces.into_iter().flatten().flatten().collect())
    }

    /// Tells a peer which roster this device has.
    fn have_roster(&mut self, index: usize, serial: u64) {
        let peer = self.links[index].peer;
        let have = Say::Roster(proto::RosterPart {
            serial,
            ..Default::default()
        });
        self.send(&peer, &peer_message(have));
    }

    /// The cell has other members now: those that there is a link with already are kept as
    /// what they are, as is done with others when a link is made.
    pub(crate) fn members_changed(&mut self, peers: &[Peer], fleet: &crate::fleet::Fleet) {
        for index in 0..self.links.len() {
            let peer = self.links[index].peer;
            let is_known = peers.iter().any(|known| known.identity == peer);
            if fleet.in_cell(&peer) && !is_known {
                self.found.extend(self.descriptor(index, peers));
            }
            // What is the cell's goes over that link too from now on.
            let link = &self.links[index];
            let ready = link.speaks.is_some() && link.said_hello;
            if fleet.in_cell(&peer) && ready && !self.cell_links.contains(&peer) {
                self.cell_links.push(peer);
                if !self.held.is(&peer) {
                    self.broadcast[CELL].up(peer.0);
                }
                self.broadcast[CLAIMS].up(peer.0);
            }
        }
        // And the rest are looked for at once.
        self.next_look_up = 0;
    }

    /// Tells every device of the cell that this device has taken a new roster,
    /// and passes it on.
    pub(crate) fn pass_roster_on(&mut self, fleet: &crate::fleet::Fleet) {
        let peers: Vec<Fingerprint> = self.links.iter().map(|link| link.peer).collect();
        for peer in peers {
            self.give_roster(&peer, fleet);
        }
    }

    /// Gives a peer of the cell, or one that just was, the roster this device
    /// has, unless it says that it has it.
    fn give_roster(&mut self, peer: &Fingerprint, fleet: &crate::fleet::Fleet) {
        let serial = fleet.roster_serial();
        let Some(index) = self.links.iter().position(|link| link.peer == *peer) else {
            return;
        };
        let link = &self.links[index];
        let ours = fleet.in_cell(peer)
            || link
                .card
                .as_ref()
                .is_some_and(|card| card.cell == fleet.card.cell);
        if !ours || link.speaks.is_none() || link.roster >= serial {
            return;
        }
        self.have_roster(index, serial);
        // Not known from before a restart: whoever has it whole gives it.
        let Some(bytes) = &fleet.roster_bytes else {
            return;
        };
        let count = bytes.len().div_ceil(ROSTER_PIECE);
        for (piece, bytes) in bytes.chunks(ROSTER_PIECE).enumerate() {
            let part = Say::Roster(proto::RosterPart {
                serial,
                piece: piece as u32,
                pieces: count as u32,
                content: bytes,
            });
            self.send(peer, &peer_message(part));
        }
    }

    /// Says something to the machine of another device of the cell.
    pub(crate) fn say(&mut self, to: [u8; 8], message: &[u8], fleet: &crate::fleet::Fleet) {
        let Some(peer) = self
            .links
            .iter()
            .map(|link| link.peer)
            .find(|peer| peer.0[..8] == to && fleet.in_cell(peer))
        else {
            return;
        };
        self.send(&peer, &peer_message(Say::Machine(message)));
    }

    /// Tells something to a device of the fleet that may be of another cell (`crate::deeds`).
    /// If it is not known where it is, that is looked for, and it is to be told again. Without
    /// a name it is told to one of that cell.
    pub(crate) fn tell(
        &mut self,
        now: Instant,
        device: [u8; 8],
        cell: u16,
        message: Vec<u8>,
        fleet: &crate::fleet::Fleet,
    ) {
        if !crate::access::ON {
            return;
        }
        let up = self.up(now);
        let any = device == [0; 8];
        if let Some(peer) = up.iter().find(|peer| !any && peer.0[..8] == device) {
            return self.send(peer, &message);
        }
        #[cfg(feature = "far")]
        {
            if cell == fleet.card.cell {
                return;
            }
            self.look_for_cell(now, cell, fleet);
            let there = self.cells.iter().find(|known| known.cell == cell);
            let mut peers = there.iter().flat_map(|there| &there.peers);
            if let Some(peer) = peers.find(|peer| any || peer.is(device)).cloned() {
                self.send_to(now, &peer, message);
            }
        }
        #[cfg(not(feature = "far"))]
        let _ = (cell, fleet);
    }

    /// Says something to machines of other cells. `random`: another number each time.
    #[cfg(feature = "far")]
    pub(crate) fn say_far(
        &mut self,
        now: Instant,
        to: Far,
        message: Vec<u8>,
        fleet: &crate::fleet::Fleet,
        random: usize,
    ) {
        let message = peer_message(Say::Far(&message));
        let up = self.up(now);
        let outside = |who: &Fingerprint| !fleet.in_cell(who);
        match to {
            Far::Near => {
                for peer in up.iter().filter(|peer| outside(peer)) {
                    self.send(peer, &message);
                }
            }
            Far::Device(member) => {
                if let Some(peer) = up.iter().find(|peer| peer.0[..8] == member) {
                    self.send(peer, &message);
                } else if let Some(peer) = self.fleet_peers.iter().find(|p| p.is(member)).cloned() {
                    self.send_to(now, &peer, message);
                }
            }
            Far::Anyone => {
                // One with a link costs nothing; but these are always the same few.
                let linked: Vec<&Fingerprint> = up.iter().filter(|peer| outside(peer)).collect();
                if random.is_multiple_of(2) && !linked.is_empty() {
                    let peer = *linked[random / 2 % linked.len()];
                    return self.send(&peer, &message);
                }
                let friends = self.membership.iter().flat_map(|m| m.passive());
                let contacts = self.dht.iter().flat_map(|table| table.contacts());
                let known = friends.chain(contacts).filter(|p| outside(&p.identity));
                let known: Vec<&Peer> = known.collect();
                if let Some(peer) = known.get(random / 2 % known.len().max(1)) {
                    let peer = (*peer).clone();
                    self.send_to(now, &peer, message);
                }
            }
            Far::Cell(cell) => {
                if cell == fleet.card.cell {
                    return;
                }
                self.look_for_cell(now, cell, fleet);
                let there = self.cells.iter_mut().find(|known| known.cell == cell);
                let Some(there) = there else { return };
                match there.peers.is_empty() {
                    true if there.waiting.len() < CELLS => there.waiting.push(message),
                    true => {}
                    false => {
                        // One that is there, if there is a link that says so.
                        let mut linked = there.peers.iter().filter(|p| up.contains(&p.identity));
                        let any = &there.peers[random / 2 % there.peers.len()];
                        let linked = linked.next().filter(|_| random.is_multiple_of(2));
                        let peer = linked.unwrap_or(any).clone();
                        self.send_to(now, &peer, message);
                    }
                }
            }
        }
    }

    /// Finds out where the devices of another cell are, unless that is known.
    #[cfg(feature = "far")]
    pub(crate) fn look_for_cell(&mut self, now: Instant, cell: u16, fleet: &crate::fleet::Fleet) {
        let us = now.as_micros();
        self.cells.retain(|known| {
            let long = if known.peers.is_empty() {
                CELL_WITHIN
            } else {
                CELL_FOR
            };
            us < known.since + long
        });
        if self.cells.iter().any(|known| known.cell == cell) {
            return;
        }
        let Some(table) = &mut self.dht else { return };
        let lookup = table.get(millis(now), cell_key(fleet.public.id(), cell));
        if self.cells.len() >= CELLS {
            self.cells.remove(0);
        }
        self.cells.push(Elsewhere {
            cell,
            since: us,
            lookup,
            peers: Vec::new(),
            waiting: Vec::new(),
        });
    }

    /// Where the devices of a cell are that was looked for, once that is known.
    #[cfg(feature = "files")]
    pub(crate) fn cell_found(&self, cell: u16) -> Option<&[Peer]> {
        let there = self.cells.iter().find(|known| known.cell == cell)?;
        (!there.peers.is_empty()).then_some(&there.peers)
    }

    /// Whether there is anything to send.
    pub(crate) fn has_to_send(&self) -> bool {
        !self.outbox.is_empty()
    }

    /// Seals a message to a peer, if there are keys for it.
    pub(crate) fn send(&mut self, peer: &Fingerprint, message: &[u8]) {
        self.send_at(peer, message, None);
    }

    /// The same, to somewhere other than where the peer was last heard from.
    fn send_at(&mut self, peer: &Fingerprint, message: &[u8], to: Option<A>) {
        let Some(link) = self.links.iter_mut().find(|link| link.peer == *peer) else {
            return;
        };
        if message.len() > MAX_MESSAGE_LEN {
            return;
        }
        // Anything but a hello waits until both sides have said hello: the
        // other side drops what comes before this side's hello, and this
        // side does not know which version to speak before the other's.
        if message.first() != Some(&MESSAGE_HELLO) && (link.speaks.is_none() || !link.said_hello) {
            if self.waiting.len() >= MAX_WAITING {
                self.waiting.pop_front();
            }
            self.waiting.push_back((peer.0, message.to_vec()));
            return;
        }
        let Some(at) = to.or(link.at) else { return };
        let Some(keys) = link.newest() else { return };
        let mut packet = alloc::vec![0u8; 1 + LINK_ID_LEN + message.len() + DATAGRAM_OVERHEAD];
        packet[0] = SEALED;
        packet[1..1 + LINK_ID_LEN].copy_from_slice(&keys.send_id);
        if keys
            .sealer
            .seal_datagram(message, &mut packet[1 + LINK_ID_LEN..])
            .is_ok()
        {
            self.outbox.push_back((at, packet));
        }
    }

    /// The next sealed packet to send.
    pub(crate) fn poll_send(&mut self) -> Option<(A, Vec<u8>)> {
        self.outbox.pop_front()
    }

    /// When [`Cluster::tick`] next has something to do.
    pub(crate) fn next_due(&self, peers: &[Peer]) -> Option<Instant> {
        let hellos = self
            .links
            .iter()
            .filter(|link| link.at.is_some() && link.keys.iter().any(Option::is_some))
            .map(|link| link.next_hello.as_micros());
        let radio = NEARBY && self.radio;
        let calls = self.links.iter().filter(|_| radio).map(|link| {
            // Once it would be quiet; and, by radio, when to try the network.
            let after = match link.at {
                None => 0,
                Some(at) if at.radio().is_some() => NEAR_QUIET_AFTER,
                Some(_) => QUIET_AFTER,
            };
            let heard = match link.at {
                Some(at) if at.radio().is_some() => link.heard_near,
                _ => link.heard,
            };
            let quiet = heard.map_or(0, |heard| heard.as_micros() + after);
            let call = link.next_call.as_micros().max(quiet);
            match link.at {
                Some(at) if at.radio().is_some() && self.online && link.home.is_some() => {
                    call.min(link.next_probe.as_micros())
                }
                _ => call,
            }
        });
        let retries = peers.iter().chain(&self.fleet_peers).map(|peer| {
            self.links
                .iter()
                .find(|link| link.peer == peer.identity)
                .map_or(0, |link| link.retry_at.as_micros())
        });
        let give_up = self.dialing.map(|(_, until)| until.as_micros());
        let membership = self.membership.as_ref().map(|m| m.next_due() * 1000);
        let table = self.dht.as_ref().map(|table| {
            table
                .next_due()
                .min(self.next_register)
                .min(self.next_look_up)
                * 1000
        });
        let broadcast = self
            .broadcast
            .iter()
            .filter_map(Broadcast::next_due)
            .min()
            .map(|due| due * 1000);
        hellos
            .chain(calls)
            .chain(retries)
            .chain(give_up)
            .chain(membership)
            .chain(table)
            .chain(broadcast)
            .min()
            .map(Instant::from_micros)
    }

    /// Says hello where it is time to, gives up a dial that has taken too
    /// long, nudges peers that should dial this device, and says which peer
    /// to dial next, if any. `free` is whether a connection could be opened
    /// now.
    pub(crate) fn tick(&mut self, now: Instant, shared: &Shared, free: bool) -> Option<Dial<A>> {
        let me = &shared.fingerprint;
        let peers = &shared.state.peers[..];
        let stores = &shared.stores;
        let wall = shared.wall_millis;
        let fleet = shared.fleet.as_ref();
        self.tend_fleet(now, shared);
        // Knowing of more members than last told: tell the cell.
        let members_known = peers
            .iter()
            .filter(|p| fleet.is_some_and(|f| f.in_cell(&p.identity)))
            .count();
        if members_known != self.members_told {
            self.members_told = members_known;
            let cell_links: Vec<Fingerprint> = self
                .links
                .iter()
                .filter(|l| l.speaks.is_some() && fleet.is_some_and(|f| f.in_cell(&l.peer)))
                .map(|l| l.peer)
                .collect();
            for to in cell_links {
                self.tell_members(&to, peers, fleet);
            }
        }
        // Peers forgotten since: nothing more to say to them. A peer let in
        // on its card stays while it keeps in touch.
        let fleet_peers = &self.fleet_peers;
        let broadcasts = &mut self.broadcast;
        self.links.retain(|link| {
            let keep = (|| {
                // A card revoked since cuts the link, whoever it is.
                let stands = |card| fleet.is_some_and(|fleet| fleet.revocations.allows(card));
                if let Some(card) = &link.card
                    && !stands(card)
                {
                    return false;
                }
                // Not linked yet, or linked on a card that stands.
                peers.iter().any(|peer| peer.identity == link.peer)
                    || fleet_peers.iter().any(|peer| peer.identity == link.peer)
                    || (link.card.is_some()
                        && (link.up(now) || link.heard.is_none() && !link.stale(now)))
            })();
            if !keep {
                for broadcast in broadcasts.iter_mut() {
                    broadcast.down(link.peer.0);
                }
            }
            keep
        });
        if self.dialing.is_some_and(|(dialing, _)| {
            !peers
                .iter()
                .chain(&self.fleet_peers)
                .any(|peer| peer.identity == dialing)
        }) {
            self.dialing = None;
        }

        let due: Vec<Fingerprint> = self
            .links
            .iter()
            .filter(|link| {
                link.at.is_some()
                    && link.keys.iter().any(Option::is_some)
                    && link.next_hello.as_micros() <= now.as_micros()
            })
            .map(|link| link.peer)
            .collect();
        let held = if crate::access::ON {
            self.held.clone()
        } else {
            Held::default()
        };
        let root = |peer: &Fingerprint, scope: usize| {
            let both = held.both(me, peer, scope, &stores[scope]);
            Some(proto::Root {
                digest: both.as_ref().unwrap_or(&stores[scope]).root(),
                in_touch: !stores[scope].out_of_touch(wall),
            })
        };
        // Only what this device has heard itself, or word of one that is long
        // gone would go round for ever.
        let anchor = fleet
            .filter(|_| NEARBY && !self.online)
            .and_then(|fleet| self.anchor(now, fleet, false));
        let hello = |peer: &Fingerprint, answer: bool| {
            // The cell's only to devices of the cell.
            let cell = fleet.is_some_and(|fleet| fleet.in_cell(peer));
            let hello = proto::Hello {
                fleet: root(peer, FLEET),
                cell: root(peer, CELL).filter(|_| cell),
                jobs: root(peer, CLAIMS).filter(|_| cell),
                answer,
                on_network: shared.radio_is_fixed(),
                channel: anchor.map_or(0, |anchor| anchor.channel.into()),
                anchor: anchor.as_ref().map_or(&[], |anchor| &anchor.who),
                anchor_on_network: anchor.is_some_and(|anchor| !anchor.off_network),
            };
            let mut message = alloc::vec![MESSAGE_HELLO, PROTOCOL_LOWEST, PROTOCOL_HIGHEST];
            hello.encode(&mut message);
            message
        };
        if let Some(fleet) = fleet.filter(|_| NEARBY && self.radio) {
            self.call_quiet(now, me, peers, fleet, &hello);
        }
        for peer in due {
            let answer = core::mem::take(&mut self.link(&peer, now).answer_me);
            self.send(&peer, &hello(&peer, answer));
            let link = self.link(&peer, now);
            let by_radio = link.at.is_some_and(|at| at.radio().is_some());
            let every = if by_radio {
                NEAR_HELLO_EVERY
            } else {
                HELLO_EVERY
            };
            link.next_hello = now.add_us(every);
            link.said_hello = true;
            self.flush(&peer);
            if let Some(fleet) = fleet {
                self.give_roster(&peer, fleet);
            }
        }

        if let Some((peer, until)) = self.dialing
            && until.as_micros() <= now.as_micros()
        {
            self.dial_failed(&peer, now);
        }

        let mut dial = None;
        let (online, radio) = (self.online, NEARBY && self.radio);
        let everyone: Vec<Peer> = peers.iter().chain(&self.fleet_peers).cloned().collect();
        for peer in &everyone {
            let link = self.link(&peer.identity, now);
            if link.retry_at.as_micros() > now.as_micros() || !(link.wanted || link.stale(now)) {
                continue;
            }
            let address = peer.address.filter(|_| online);
            let address = address.and_then(|(ip, port)| A::from_ipv4(ip, port));
            let asked = link.near.filter(|_| link.dial_near);
            // By radio, only one that has just been heard: it may have gone to
            // another channel, and a dial takes the radio and a connection for
            // seconds. Whoever is there answers a call.
            let there = |at: &A| at.radio().is_none() || !link.quiet(now);
            let Some(to) = asked.or(link.at.filter(there)).or(address) else {
                if radio || !online {
                    link.retry_at = now.add_us(RETRY_FIRST);
                }
                continue;
            };
            // Only the lower fingerprint dials a device both know, and the
            // other nudges. A device found by membership or the DHT may not
            // know this one and would ignore its nudges, so it is dialled;
            // so is one whose nudges go unanswered twice.
            let known = peers.iter().any(|p| p.identity == peer.identity);
            if !dials(me, &peer.identity) && known && !(fleet.is_some() && link.failures >= 2) {
                // Ask to be dialled, less and less often until it works.
                link.back_off(now);
                self.outbox.push_back((to, nudge(me, &peer.identity)));
                continue;
            }
            if dial.is_none() && self.dialing.is_none() && free {
                dial = Some((peer.clone(), to));
            }
        }
        let (peer, to) = dial?;
        self.link(&peer.identity, now).dial_near = false;
        let config = self.config(&peer);
        let within = if to.radio().is_some() {
            NEAR_DIAL_FOR
        } else {
            DIAL_FOR
        };
        self.dialing = Some((peer.identity, now.add_us(within)));
        Some(Dial {
            peer: peer.identity,
            to,
            config,
        })
    }

    fn config(&mut self, peer: &Peer) -> &'static Config<'static> {
        let pin = transport_pin(&peer.transport);
        if let Some((_, config)) = self.configs.iter().find(|(known, _)| *known == pin) {
            return config;
        }
        let pins: &'static [[u8; 32]] = Box::leak(Box::new([pin]));
        let mut config = Config::new(&PEER_ALPNS);
        config.peer_auth = PeerAuth::Pinned(pins);
        let config: &'static Config<'static> = Box::leak(Box::new(config));
        self.configs.push((pin, config));
        config
    }
}

/// What a sealed packet did.
#[derive(Default)]
pub(crate) struct Received {
    /// The peer was heard from a new address: who, and where.
    pub(crate) moved: Option<(Fingerprint, [u8; 4], u16)>,
    /// Changes from it that were news here.
    pub(crate) news: Vec<Change>,
    /// It holds these changes to jobs this device made: who, key, time.
    pub(crate) acks: Vec<(Fingerprint, Vec<u8>, u64)>,
    /// Something it said about the election.
    pub(crate) election: Option<(Fingerprint, Vote)>,
    /// What it said about updates (after the kind byte).
    pub(crate) update: Option<(Fingerprint, Vec<u8>)>,
    /// What it said about data kept for others (after the kind byte).
    pub(crate) shards: Option<(Fingerprint, Vec<u8>)>,
    /// Keys to what it wrote for its cell, or a question for some.
    #[cfg(feature = "branches")]
    pub(crate) keys: Option<(Fingerprint, Vec<u8>)>,
    /// Something about what the cell agrees on.
    #[cfg(feature = "records")]
    pub(crate) records: Option<(Fingerprint, Vec<u8>)>,
    /// What it wants of this device's files, or gives (after the kind byte).
    #[cfg(feature = "files")]
    pub(crate) files: Option<(Fingerprint, Vec<u8>)>,
    /// Something about who may do what.
    pub(crate) access: Option<(Fingerprint, Vec<u8>)>,
    /// What people have left with it for when they have lost all their phones.
    #[cfg(recovery)]
    pub(crate) recovery: Option<(Fingerprint, Vec<u8>)>,
    /// What it has of a vault's log, or wants, or gives.
    #[cfg(vaults)]
    pub(crate) vaults: Option<(Fingerprint, Vec<u8>)>,
    /// What its machine said to this one's.
    pub(crate) machine: Option<(Fingerprint, Vec<u8>)>,
    /// The same, not only for the cell.
    #[cfg(feature = "far")]
    pub(crate) far: Option<(Fingerprint, Vec<u8>)>,
    /// A roster it passed on, not looked at yet.
    pub(crate) roster: Option<Vec<u8>>,
    /// It asks for a request to be called out: the hint, and the request.
    #[cfg(feature = "nearby")]
    pub(crate) introduce: Option<(Fingerprint, [u8; 4], Vec<u8>)>,
    /// What became of one: which, and the answer.
    #[cfg(feature = "nearby")]
    pub(crate) introduced: Option<([u8; 4], Vec<u8>)>,
}

/// A message, as the content of a packet.
pub(crate) fn peer_message(say: Say<'_>) -> Vec<u8> {
    PeerMessage { say: Some(say) }.to_bytes()
}

/// An election message.
pub(crate) fn tell_vote(vote: Vote) -> Vec<u8> {
    use proto::VoteKind as Kind;
    let (kind, term, granted) = match vote {
        Vote::PreVote { term } => (Kind::PRE_VOTE, term, false),
        Vote::PreVoteReply { term, granted } => (Kind::PRE_VOTE_REPLY, term, granted),
        Vote::RequestVote { term } => (Kind::REQUEST_VOTE, term, false),
        Vote::Vote { term, granted } => (Kind::VOTE, term, granted),
        Vote::Heartbeat { term } => (Kind::HEARTBEAT, term, false),
        Vote::HeartbeatSeen { term } => (Kind::HEARTBEAT_SEEN, term, false),
    };
    peer_message(Say::Vote(proto::Vote {
        kind,
        term,
        granted,
    }))
}

fn read_vote(vote: proto::Vote) -> Option<Vote> {
    use proto::VoteKind as Kind;
    let (term, granted) = (vote.term, vote.granted);
    Some(match vote.kind {
        Kind::PRE_VOTE => Vote::PreVote { term },
        Kind::PRE_VOTE_REPLY => Vote::PreVoteReply { term, granted },
        Kind::REQUEST_VOTE => Vote::RequestVote { term },
        Kind::VOTE => Vote::Vote { term, granted },
        Kind::HEARTBEAT => Vote::Heartbeat { term },
        Kind::HEARTBEAT_SEEN => Vote::HeartbeatSeen { term },
        _ => return None,
    })
}

/// The outcome of a handshake that worked.
pub(crate) struct Linked {
    pub(crate) peer: Fingerprint,
    /// This device dialled.
    pub(crate) dialled: bool,
    pub(crate) session: Session,
    /// The peer's membership card.
    pub(crate) card: Option<hs_card::Card>,
}

enum Step {
    /// Dialler: waiting for the connection, then for the peer's identity.
    Asking,
    /// Dialler: has the peer's identity; is the card section next?
    PeerCardFlag(Box<[u8; PUBLIC_LEN]>),
    /// Dialler: waiting for the peer's card.
    PeerCard(Box<[u8; PUBLIC_LEN]>),
    /// Dialler: hello sent, waiting for the reply.
    Hello(Box<ClientHandshake>),
    /// Dialler: finish sent, waiting for the peer to accept it.
    Finished(Box<Session>),
    /// Responder: waiting to be asked.
    Waiting,
    /// Responder: asked, waiting for the dialler's card.
    DiallerCard,
    /// Responder: identity sent, waiting for the hello.
    Introduced,
    /// Responder: reply sent, waiting for the finish.
    Replied(Box<DeviceHandshake>),
    /// Over, one way or the other.
    Over,
}

/// The handshake two devices run on the first stream of a short QUIC
/// connection:
///
/// ```text
/// dialler -> peer : 01 ‖ card section
/// peer -> dialler : identity public key ‖ card section
/// dialler -> peer : session hello            (the dialler as client)
/// peer -> dialler : session reply
/// dialler -> peer : session finish
/// peer -> dialler : 01, and the end of the stream
/// ```
pub(crate) struct Handshake {
    /// The peer this side expects, when it dialled.
    expect: Option<Fingerprint>,
    step: Step,
    stream: Option<StreamId>,
    received: Vec<u8>,
    pending: Vec<u8>,
    /// The handshake worked: the keys, to be taken.
    pub(crate) linked: Option<Linked>,
    /// The handshake worked.
    pub(crate) succeeded: bool,
    /// This side should close the connection now.
    pub(crate) over: bool,
    /// The card the other side showed, if any.
    peer_card: Option<Vec<u8>>,
}

/// `00`, or `01 ‖ card`: this device's membership card, if it has one.
fn card_section(shared: &Shared) -> Vec<u8> {
    match &shared.fleet {
        Some(fleet) => {
            let mut out = alloc::vec![1];
            out.extend_from_slice(&fleet.card_bytes);
            out
        }
        None => alloc::vec![0],
    }
}

impl Handshake {
    /// This device dialled `peer`.
    pub(crate) fn dialler(peer: Fingerprint) -> Self {
        Self::new(Some(peer), Step::Asking)
    }

    /// A peer dialled this device.
    pub(crate) fn responder() -> Self {
        Self::new(None, Step::Waiting)
    }

    fn new(expect: Option<Fingerprint>, step: Step) -> Self {
        Self {
            expect,
            step,
            stream: None,
            received: Vec::new(),
            pending: Vec::new(),
            linked: None,
            succeeded: false,
            over: false,
            peer_card: None,
        }
    }

    /// The peer this side dialled, if it did.
    pub(crate) fn dialled(&self) -> Option<Fingerprint> {
        self.expect
    }

    #[inline(never)]
    pub(crate) fn on_event(&mut self, conn: &mut Conn, shared: &mut Shared, event: Event) {
        match event {
            Event::Connected => {
                if matches!(self.step, Step::Asking) && self.stream.is_none() {
                    match conn.open_bidi() {
                        Ok(id) => {
                            self.stream = Some(id);
                            self.pending.push(ASK);
                            self.pending.extend_from_slice(&card_section(shared));
                        }
                        Err(_) => self.fail(),
                    }
                }
            }
            Event::StreamOpened(id) | Event::StreamReadable(id) => {
                if self.stream.is_none() && matches!(self.step, Step::Waiting) {
                    self.stream = Some(id);
                }
                if self.stream == Some(id) {
                    let mut chunk = alloc::vec![0u8; 1024];
                    let mut fin = false;
                    while let Ok((n, end)) = conn.stream_read(id, &mut chunk) {
                        self.received.extend_from_slice(&chunk[..n]);
                        fin |= end;
                        if n == 0 || end {
                            break;
                        }
                    }
                    self.advance(shared);
                    if fin && !matches!(self.step, Step::Over) {
                        self.fail();
                    }
                }
            }
            Event::StreamReset { .. } | Event::StopSending { .. } | Event::Closed(_)
                if !matches!(self.step, Step::Over) =>
            {
                self.fail();
            }
            _ => {}
        }
        self.flush(conn);
    }

    fn flush(&mut self, conn: &mut Conn) {
        let Some(id) = self.stream else { return };
        while !self.pending.is_empty() {
            match conn.stream_write(id, &self.pending, false) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    self.pending.drain(..n);
                }
            }
        }
        if self.pending.is_empty() && matches!(self.step, Step::Over) && self.succeeded {
            let _ = conn.stream_finish(id);
        }
    }

    fn fail(&mut self) {
        self.step = Step::Over;
        self.over = true;
    }

    /// Takes exactly `n` received bytes, once that many have arrived.
    fn take<const N: usize>(&mut self) -> Option<Box<[u8; N]>> {
        if self.received.len() < N {
            return None;
        }
        let mut out = Box::new([0u8; N]);
        out.copy_from_slice(&self.received[..N]);
        self.received.drain(..N);
        Some(out)
    }

    /// The card the peer was let in on.
    fn admitted(&self, shared: &Shared, peer: &Fingerprint) -> Option<hs_card::Card> {
        let (fleet, card) = shared.fleet.as_ref().zip(self.peer_card.as_ref())?;
        fleet.admits(card, peer)
    }

    /// Dialler: the peer has said who it is. Starts the session handshake
    /// if it is the device dialled and showed a card of this device's
    /// fleet.
    fn hello(&mut self, shared: &Shared, public: &[u8; PUBLIC_LEN]) -> Step {
        let expect = self.expect.expect("a dialler knows whom it dialled");
        if self.admitted(shared, &expect).is_none() {
            self.over = true;
            return Step::Over;
        }
        self.start(shared, public, expect)
    }

    // This and the four after it are functions of their own that are never
    // merged into `advance`: the cryptography they call needs most of a
    // small chip's stack, and should have only its own step under it.
    #[inline(never)]
    fn start(&mut self, shared: &Shared, public: &[u8; PUBLIC_LEN], expect: Fingerprint) -> Step {
        let Ok(peer) = IdentityPublic::from_bytes_pinned(public, &expect) else {
            self.over = true;
            return Step::Over;
        };
        let entropy = shared.entropy;
        let mut entropy = |dest: &mut [u8]| entropy(dest);
        let mut hello = Box::new([0u8; CLIENT_HELLO_LEN]);
        let handshake = client_start(&peer, &shared.identity, &mut entropy, &mut hello);
        self.pending.extend_from_slice(&hello[..]);
        Step::Hello(Box::new(handshake))
    }

    /// Answers a dialler's hello, if it proves an identity that has a card
    /// of this device's fleet.
    #[inline(never)]
    fn answer(&mut self, shared: &Shared, hello: &[u8; CLIENT_HELLO_LEN]) -> Option<Step> {
        let entropy = shared.entropy;
        let mut entropy = |dest: &mut [u8]| entropy(dest);
        let mut reply = Box::new([0u8; DEVICE_REPLY_LEN]);
        let (fleet, card) = (&shared.fleet, &self.peer_card);
        let handshake = device_accept(
            &shared.identity,
            &shared.fingerprint,
            |who| {
                fleet
                    .as_ref()
                    .zip(card.as_ref())
                    .is_some_and(|(fleet, card)| fleet.admits(card, who).is_some())
            },
            hello,
            &mut entropy,
            &mut reply,
        )
        .ok()?;
        self.pending.extend_from_slice(&reply[..]);
        Some(Step::Replied(Box::new(handshake)))
    }

    /// The dialler has confirmed: the session is there.
    #[inline(never)]
    fn confirmed(
        &mut self,
        handshake: DeviceHandshake,
        finish: &[u8; CLIENT_FINISH_LEN],
    ) -> Option<(Box<Session>, Fingerprint)> {
        let (session, peer) = handshake.finish(finish).ok()?;
        Some((Box::new(session), peer))
    }

    /// The device dialled has answered: the session is there once it has
    /// accepted.
    #[inline(never)]
    fn answered(
        &mut self,
        shared: &Shared,
        handshake: ClientHandshake,
        reply: &[u8; DEVICE_REPLY_LEN],
    ) -> Option<Step> {
        let (session, finish) = handshake.finish(&shared.identity, reply).ok()?;
        self.pending.extend_from_slice(&finish);
        Some(Step::Finished(Box::new(session)))
    }

    /// Done: the peer's card, once more, says what it may do.
    #[inline(never)]
    fn link(&mut self, session: Box<Session>, peer: Fingerprint, card: Option<hs_card::Card>) {
        self.linked = Some(Linked {
            peer,
            dialled: self.expect.is_some(),
            session: *session,
            card,
        });
        self.succeeded = true;
    }

    fn advance(&mut self, shared: &mut Shared) {
        loop {
            let step = core::mem::replace(&mut self.step, Step::Over);
            self.step = match step {
                Step::Waiting => match self.take::<2>() {
                    Some(ask) if ask[0] == ASK && ask[1] <= 1 => {
                        if ask[1] == 1 {
                            Step::DiallerCard
                        } else {
                            self.pending.extend_from_slice(&shared.identity_public[..]);
                            self.pending.extend_from_slice(&card_section(shared));
                            Step::Introduced
                        }
                    }
                    Some(_) => return self.fail(),
                    None => {
                        self.step = Step::Waiting;
                        return;
                    }
                },
                Step::DiallerCard => match self.take::<CARD_LEN>() {
                    Some(card) => {
                        self.peer_card = Some(card.to_vec());
                        self.pending.extend_from_slice(&shared.identity_public[..]);
                        self.pending.extend_from_slice(&card_section(shared));
                        Step::Introduced
                    }
                    None => {
                        self.step = Step::DiallerCard;
                        return;
                    }
                },
                Step::Introduced => match self.take::<CLIENT_HELLO_LEN>() {
                    Some(hello) => {
                        let Some(step) = self.answer(shared, &hello) else {
                            return self.fail();
                        };
                        step
                    }
                    None => {
                        self.step = Step::Introduced;
                        return;
                    }
                },
                Step::Replied(handshake) => match self.take::<CLIENT_FINISH_LEN>() {
                    Some(finish) => {
                        let Some((session, peer)) = self.confirmed(*handshake, &finish) else {
                            return self.fail();
                        };
                        self.pending.push(ACCEPTED);
                        let card = self.admitted(shared, &peer);
                        // The dialler closes the connection once it has
                        // read the acceptance.
                        self.link(session, peer, card);
                        return;
                    }
                    None => {
                        self.step = Step::Replied(handshake);
                        return;
                    }
                },
                Step::Asking => match self.take::<PUBLIC_LEN>() {
                    Some(public) => Step::PeerCardFlag(public),
                    None => {
                        self.step = Step::Asking;
                        return;
                    }
                },
                Step::PeerCardFlag(public) => match self.take::<1>() {
                    Some(flag) if flag[0] == 0 => self.hello(shared, &public),
                    Some(flag) if flag[0] == 1 => Step::PeerCard(public),
                    Some(_) => return self.fail(),
                    None => {
                        self.step = Step::PeerCardFlag(public);
                        return;
                    }
                },
                Step::PeerCard(public) => match self.take::<CARD_LEN>() {
                    Some(card) => {
                        self.peer_card = Some(card.to_vec());
                        self.hello(shared, &public)
                    }
                    None => {
                        self.step = Step::PeerCard(public);
                        return;
                    }
                },
                Step::Hello(handshake) => match self.take::<DEVICE_REPLY_LEN>() {
                    Some(reply) => {
                        let Some(step) = self.answered(shared, *handshake, &reply) else {
                            return self.fail();
                        };
                        step
                    }
                    None => {
                        self.step = Step::Hello(handshake);
                        return;
                    }
                },
                Step::Finished(session) => match self.take::<1>() {
                    Some(accepted) if accepted[0] == ACCEPTED => {
                        let peer = self.expect.expect("a dialler knows whom it dialled");
                        let card = self.admitted(shared, &peer);
                        self.link(session, peer, card);
                        self.over = true;
                        return;
                    }
                    Some(_) => return self.fail(),
                    None => {
                        self.step = Step::Finished(session);
                        return;
                    }
                },
                Step::Over => return,
            };
        }
    }
}

/// The scope with this number, if the shared data in it is for the sender: a device
/// of this one's cell, or not.
fn shared_with(scope: u32, cell: bool) -> Option<usize> {
    let scope = scope as usize;
    (scope == FLEET || cell && scope < SCOPES).then_some(scope)
}

/// Digests as bytes.
fn digests(digests: &[u64]) -> Vec<u8> {
    digests
        .iter()
        .flat_map(|digest| digest.to_be_bytes())
        .collect()
}

/// Exactly `N` digests.
fn read_digests<const N: usize>(bytes: &[u8]) -> Option<[u64; N]> {
    if bytes.len() != 8 * N {
        return None;
    }
    Some(core::array::from_fn(|i| {
        u64::from_be_bytes(bytes[8 * i..8 * i + 8].try_into().expect("eight bytes"))
    }))
}

fn tell_change(change: &Change) -> proto::Change<'_> {
    proto::Change {
        time: change.stamp.time,
        replica: &change.stamp.replica.0,
        key: &change.key,
        value: change.value.as_deref(),
    }
}

/// A change, unless it has a key or a value longer than there can be.
fn read_change(change: proto::Change<'_>) -> Option<Change> {
    let fits = change.key.len() <= wire::MAX_KEY_LEN
        && change
            .value
            .is_none_or(|value| value.len() <= wire::MAX_VALUE_LEN);
    Some(Change {
        stamp: Stamp {
            time: change.time,
            replica: Replica(change.replica.try_into().ok().filter(|_| fits)?),
        },
        key: change.key.to_vec(),
        value: change.value.map(<[u8]>::to_vec),
    })
}

fn tell_all(nodes: &[Peer]) -> Vec<proto::Device<'_>> {
    nodes.iter().map(Peer::tell).collect()
}

/// All of them, or none if one is not right.
fn read_all<'a>(nodes: Repeated<'a, proto::Device<'a>>) -> Option<Vec<Peer>> {
    nodes.each(|device| Peer::told(&device))
}

/// A message of the fleet's membership.
fn tell_membership(message: &membership::Message<Peer>) -> Vec<u8> {
    use membership::Message as M;
    use proto::MembershipWhat as What;
    let devices;
    let what = match message {
        M::Join => What::Join,
        M::ForwardJoin { node, ttl } => What::ForwardJoin(proto::ForwardJoin {
            device: Some(node.tell()),
            ttl: (*ttl).into(),
        }),
        M::Joined => What::Joined,
        M::Disconnect => What::Disconnect,
        M::Neighbor { high } => What::Neighbor(*high),
        M::NeighborReply { accepted } => What::NeighborReply(*accepted),
        M::Shuffle {
            id,
            origin,
            nodes,
            ttl,
        } => {
            devices = tell_all(nodes);
            What::Shuffle(proto::Shuffle {
                id: *id,
                origin: Some(origin.tell()),
                device: Repeated::Of(&devices),
                ttl: (*ttl).into(),
            })
        }
        M::ShuffleReply { id, nodes } => {
            devices = tell_all(nodes);
            What::ShuffleReply(proto::ShuffleReply {
                id: *id,
                device: Repeated::Of(&devices),
            })
        }
    };
    peer_message(Say::Membership(proto::Membership { what: Some(what) }))
}

fn read_membership(message: &proto::Membership<'_>) -> Option<membership::Message<Peer>> {
    use membership::Message as M;
    use proto::MembershipWhat as What;
    Some(match message.what? {
        What::Join => M::Join,
        What::ForwardJoin(join) => M::ForwardJoin {
            node: Peer::told(&join.device?)?,
            ttl: join.ttl.try_into().ok()?,
        },
        What::Joined => M::Joined,
        What::Disconnect => M::Disconnect,
        What::Neighbor(high) => M::Neighbor { high },
        What::NeighborReply(accepted) => M::NeighborReply { accepted },
        What::Shuffle(shuffle) => M::Shuffle {
            id: shuffle.id,
            origin: Peer::told(&shuffle.origin?)?,
            nodes: read_all(shuffle.device)?,
            ttl: shuffle.ttl.try_into().ok()?,
        },
        What::ShuffleReply(reply) => M::ShuffleReply {
            id: reply.id,
            nodes: read_all(reply.device)?,
        },
    })
}

/// A broadcast message.
fn tell_broadcast(scope: usize, message: &broadcast::Message) -> Vec<u8> {
    use broadcast::Message as M;
    use proto::BroadcastWhat as What;
    let some = |ids: &[broadcast::Id]| ids[..ids.len().min((MAX_MESSAGE_LEN - 16) / 8)].concat();
    let ids;
    let what = match message {
        M::Gossip { hops, payload } => What::Gossip(proto::Gossip {
            hops: (*hops).into(),
            change: payload,
        }),
        M::IHave(have) => {
            ids = some(have);
            What::Have(&ids)
        }
        M::Graft(want) => {
            ids = some(want);
            What::Want(&ids)
        }
        M::Prune => What::Prune,
    };
    peer_message(Say::Broadcast(proto::Broadcast {
        scope: scope as u32,
        what: Some(what),
    }))
}

fn read_broadcast(message: &proto::Broadcast<'_>) -> Option<broadcast::Message> {
    use broadcast::Message as M;
    use proto::BroadcastWhat as What;
    let ids = |ids: &[u8]| -> Option<Vec<broadcast::Id>> {
        let (chunks, tail) = ids.as_chunks::<8>();
        tail.is_empty().then(|| chunks.to_vec())
    };
    Some(match message.what? {
        What::Gossip(gossip) => M::Gossip {
            hops: gossip.hops.try_into().ok()?,
            payload: gossip.change.to_vec(),
        },
        What::Have(have) => M::IHave(ids(have)?),
        What::Want(want) => M::Graft(ids(want)?),
        What::Prune => M::Prune,
    })
}

/// The devices that are held to a role with what is shared (`docs/protocols/access.md`):
/// they get only what they may see, and what they write counts only where they may. They
/// take no part in passing on what others wrote, so that they can change nothing of it; they
/// compare with each device instead, what both of them may see.
///
/// Jobs are not among it: who leads the cell sees to those.
#[derive(Clone, Default)]
pub(crate) struct Held {
    /// By the first eight bytes of their identities. If this one is, then all others are.
    devices: Vec<[u8; 8]>,
    all: bool,
    people: Option<Rc<RefCell<People>>>,
}

impl Held {
    fn is(&self, peer: &Fingerprint) -> bool {
        crate::access::ON && (self.all || self.devices.iter().any(|one| peer.0[..8] == *one))
    }

    #[inline(always)]
    fn between(&self, peer: &Fingerprint, scope: usize) -> bool {
        scope != CLAIMS && self.is(peer)
    }

    /// Whether both of two devices may see what is under a key.
    fn shows(&self, me: &Fingerprint, peer: &Fingerprint, scope: usize, key: &[u8]) -> bool {
        let Some(people) = self.people.as_ref().filter(|_| self.between(peer, scope)) else {
            return true;
        };
        let people = people.borrow();
        may_see(&people, &me.0, key) && may_see(&people, &peer.0, key)
    }

    /// What this one and another compare, if that is not all there is.
    fn both(
        &self,
        me: &Fingerprint,
        peer: &Fingerprint,
        scope: usize,
        store: &Store,
    ) -> Option<Store> {
        self.between(peer, scope)
            .then(|| store.only(|key| self.shows(me, peer, scope, key)))
    }

    /// Whether a change that `from` has sent is to be taken, as far as roles go.
    fn takes(&self, me: &Fingerprint, from: &Fingerprint, scope: usize, change: &Change) -> bool {
        let ruled = crate::access::ON && scope != CLAIMS;
        let Some(people) = self.people.as_ref().filter(|_| ruled) else {
            return true;
        };
        let people = people.borrow();
        let by = &change.stamp.replica.0;
        // One that is held to a role speaks for itself only.
        (*by == from.0[..8] || !people.is_held(&from.0[..8]))
            && may_change(&people, by, &change.key)
            && may_see(&people, &me.0, &change.key)
    }
}

/// Whether a device may see what is shared under a key. When it is another one's turn to
/// restart, all may.
pub(crate) fn may_see(people: &People, device: &[u8], key: &[u8]) -> bool {
    owner_of(key)
        .is_some_and(|owner| device[..8] == owner || key == crate::update::turn_key(&owner))
        || people.device_reads(&device[..8], key)
}

/// Whether it may change it.
pub(crate) fn may_change(people: &People, device: &[u8], key: &[u8]) -> bool {
    owner_of(key).is_some_and(|owner| device[..8] == owner)
        || people.device_writes(&device[..8], key)
}

/// How far ahead of this device's clock a change may be stamped, in
/// milliseconds. A change stamped later would win over every other change
/// to its key until then; a device with a clock that far ahead is wrong, or
/// lying.
const MAX_AHEAD_MILLIS: u64 = 5 * 60 * 1000;

/// The prefix of keys that belong to one device of the cell:
/// `cell/dev/` ‖ its replica name[8] ‖ `/` ‖ anything.
pub(crate) const DEVICE_KEYS: &[u8] = b"cell/dev/";

/// The device a key belongs to, if it is one of the keys only that device
/// writes.
pub(crate) fn owner_of(key: &[u8]) -> Option<[u8; 8]> {
    let rest = key.strip_prefix(DEVICE_KEYS)?;
    rest.get(..8)?.try_into().ok()
}

/// Whether to take a change in from `from`:
/// - not stamped more than five minutes ahead of this device's clock (when
///   it knows the time; jobs are stamped with terms, not times);
/// - a key that belongs to one device only from that device, made by it,
///   over a link with it: devices of a cell all link with each other, so
///   that device's own changes reach every member without passing through
///   another that could alter them.
fn acceptable(change: &Change, scope: usize, from: &Fingerprint, wall: u64) -> bool {
    if scope != CLAIMS && wall != 0 && change.stamp.time > wall + MAX_AHEAD_MILLIS {
        return false;
    }
    match owner_of(&change.key) {
        Some(owner) => owner == change.stamp.replica.0 && from.0[..8] == owner,
        None => true,
    }
}

/// How this device describes itself to its fleet.
pub(crate) fn me_again(shared: &Shared, fleet: &crate::fleet::Fleet) -> Peer {
    Peer {
        identity: shared.fingerprint,
        transport: TransportPublic(fleet.card.transport),
        address: shared.reachable,
    }
}

/// The DHT key a cell's members write where they are under.
pub(crate) fn cell_key(fleet: hs_card::FleetId, cell: u16) -> dht::Key {
    let mut name = b"cell/".to_vec();
    name.extend_from_slice(&fleet.0);
    name.extend_from_slice(&cell.to_be_bytes());
    dht::key_of(&name)
}

/// Where a device is, as it has written itself.
pub(crate) fn told_by(entry: &dht::Entry) -> Option<Peer> {
    let peer = proto::Device::decode(&entry.data).and_then(|device| Peer::told(&device))?;
    (peer.identity.0 == entry.writer).then_some(peer)
}

/// Another cell of the fleet.
#[cfg(feature = "far")]
struct Elsewhere {
    cell: u16,
    /// When it was looked for, and the lookup.
    since: u64,
    lookup: u32,
    /// Its devices, once they are known.
    peers: Vec<Peer>,
    /// What is to be said to one of them.
    waiting: Vec<Vec<u8>>,
}

/// A DHT message. An answer carries as many entries as fit a packet.
fn tell_dht(message: &dht::Message<Peer>) -> Vec<u8> {
    use dht::Message as M;
    use proto::DhtWhat as What;
    fn tell(entry: &dht::Entry) -> proto::Entry<'_> {
        proto::Entry {
            writer: &entry.writer,
            stamp: entry.stamp,
            ttl: entry.ttl,
            data: &entry.data,
        }
    }
    let (devices, told);
    let what = match message {
        M::Ping { id } => What::Ping(*id),
        M::Pong { id } => What::Pong(*id),
        M::Find { id, target, value } => What::Find(proto::Find {
            id: *id,
            target,
            value: *value,
        }),
        M::Found { id, nodes, entries } => {
            let mut room = (MAX_MESSAGE_LEN - 16).saturating_sub(nodes.len() * DEVICE);
            let fit = entries.iter().map_while(|entry| {
                room = room.checked_sub(AROUND_ENTRY + entry.data.len())?;
                Some(tell(entry))
            });
            told = fit.collect::<Vec<_>>();
            devices = tell_all(nodes);
            What::Found(proto::Found {
                id: *id,
                device: Repeated::Of(&devices),
                entry: Repeated::Of(&told),
            })
        }
        M::Store { key, entry } => What::Store(proto::Store {
            key,
            entry: Some(tell(entry)),
        }),
    };
    peer_message(Say::Dht(proto::Dht { what: Some(what) }))
}

fn read_dht(message: &proto::Dht<'_>) -> Option<dht::Message<Peer>> {
    use dht::Message as M;
    use proto::DhtWhat as What;
    let read = |entry: proto::Entry<'_>| {
        Some(dht::Entry {
            writer: entry.writer.try_into().ok()?,
            stamp: entry.stamp,
            ttl: entry.ttl,
            data: entry.data.to_vec(),
        })
    };
    Some(match message.what? {
        What::Ping(id) => M::Ping { id },
        What::Pong(id) => M::Pong { id },
        What::Find(find) => M::Find {
            id: find.id,
            target: find.target.try_into().ok()?,
            value: find.value,
        },
        What::Found(found) => M::Found {
            id: found.id,
            nodes: read_all(found.device)?,
            entries: found.entry.each(read)?,
        },
        What::Store(store) => M::Store {
            key: store.key.try_into().ok()?,
            entry: read(store.entry?)?,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::{CELL, CLAIMS, FLEET, acceptable};
    use hs_cluster::Replica;
    use hs_cluster::store::{Change, Stamp};
    use hs_crypto::identity::Fingerprint;

    fn change(key: &[u8], time: u64, by: [u8; 8]) -> Change {
        Change {
            key: key.to_vec(),
            value: Some(b"v".to_vec()),
            stamp: Stamp {
                time,
                replica: Replica(by),
            },
        }
    }

    #[test]
    fn changes_from_the_future_or_in_anothers_name_are_refused() {
        let now = 1_765_000_000_000;
        let a = Fingerprint([1; 32]);
        let b = Fingerprint([2; 32]);
        // Five minutes ahead is tolerated; more is not; jobs are exempt.
        assert!(acceptable(
            &change(b"x", now + 300_000, [2; 8]),
            FLEET,
            &b,
            now
        ));
        assert!(!acceptable(
            &change(b"x", now + 300_001, [2; 8]),
            FLEET,
            &b,
            now
        ));
        assert!(acceptable(
            &change(b"job/x", u64::MAX, [2; 8]),
            CLAIMS,
            &b,
            now
        ));
        // A clock not yet known checks nothing.
        assert!(acceptable(&change(b"x", u64::MAX, [2; 8]), FLEET, &b, 0));
        // A's own key: only from A, made by A.
        let mut key = b"cell/dev/".to_vec();
        key.extend_from_slice(&[1; 8]);
        key.extend_from_slice(b"/temperature");
        assert!(acceptable(&change(&key, now, [1; 8]), CELL, &a, now));
        assert!(
            !acceptable(&change(&key, now, [1; 8]), CELL, &b, now),
            "relayed by B"
        );
        assert!(
            !acceptable(&change(&key, now, [2; 8]), CELL, &b, now),
            "made by B"
        );
        assert!(
            !acceptable(&change(&key, now, [2; 8]), CELL, &a, now),
            "made by B, from A"
        );
    }

    use super::*;

    #[test]
    fn the_pin_is_what_quic_computes() {
        let secret = hs_cert::TransportSecret::from_seed(&[7; 32]);
        let identity = embedded_quic::Identity::from_p256_secret(secret.expose()).unwrap();
        assert_eq!(transport_pin(&secret.public()), identity.spki_sha256());
    }

    #[test]
    fn a_peer_is_stored_and_read_back() {
        for address in [None, Some(([192, 168, 1, 23], 443))] {
            let peer = Peer {
                identity: Fingerprint([3; 32]),
                transport: TransportPublic([5; TRANSPORT_PUBLIC_LEN]),
                address,
            };
            let mut bytes = Vec::new();
            peer.write(&mut bytes);
            assert_eq!(bytes.len(), Peer::LEN);
            assert_eq!(Peer::read(bytes[..].try_into().unwrap()), Some(peer));
        }
    }

    #[test]
    fn link_ids_differ_by_sender_and_by_who_dialled() {
        let (a, b) = (Fingerprint([1; 32]), Fingerprint([2; 32]));
        let ids = [
            link_id(&a, &a, &b),
            link_id(&b, &a, &b),
            link_id(&a, &b, &a),
            link_id(&b, &b, &a),
        ];
        for i in 0..4 {
            for j in i + 1..4 {
                assert_ne!(ids[i], ids[j]);
            }
        }
    }

    #[test]
    fn no_quic_packet_looks_sealed() {
        // QUIC version 1 sets the "fixed bit" in every first byte.
        for first in 0..=255u8 {
            if first & 0x40 != 0 {
                assert_ne!(first, SEALED);
            }
        }
        const { assert!(MAX_MESSAGE_LEN > 1100) };
    }
}
