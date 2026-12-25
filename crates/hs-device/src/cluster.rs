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
use alloc::vec::Vec;

use embedded_quic::{Config, Event, Instant, PeerAuth, StreamId};
use hs_card::CARD_LEN;
use hs_cert::{TRANSPORT_PUBLIC_LEN, TransportPublic};
use hs_cluster::broadcast::{self, Broadcast};
use hs_cluster::dht::{self, Dht};
use hs_cluster::election::Message as Vote;
use hs_cluster::membership::{self, Membership};
use hs_cluster::store::{Change, GROUP_BUCKETS, GROUPS, Stamp, Store};
use hs_cluster::wire;
use hs_crypto::identity::{Fingerprint, IdentityPublic, PUBLIC_LEN};
use hs_crypto::kdf::sha256;
use hs_session::{
    CLIENT_FINISH_LEN, CLIENT_HELLO_LEN, ClientHandshake, DATAGRAM_OVERHEAD, DEVICE_REPLY_LEN,
    DatagramOpener, DatagramSealer, DeviceHandshake, Session, client_start, device_accept,
};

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
pub const PROTOCOL_LOWEST: u8 = 3;
/// The newest.
pub const PROTOCOL_HIGHEST: u8 = 3;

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

/// Message: "I am here": `01 ‖ lowest[1] ‖ highest[1] ‖ in touch[1] ‖
/// fleet root[8]`, and `‖ cell root[8]` to a device of the same cell.
/// `in touch` has a bit per scope. Its first three bytes are the same in
/// every version, so that devices far apart in version still learn they
/// cannot talk.
const MESSAGE_HELLO: u8 = 1;
/// In a hello's `in touch` byte: "say hello back at once".
const ANSWER_ME: u8 = 0x80;
/// Message: the sender's group digests: `02 ‖ scope[1] ‖ digest[8] × 16`.
const MESSAGE_GROUPS: u8 = 2;
/// Message: the sender's bucket digests in one group:
/// `03 ‖ scope[1] ‖ group[1] ‖ digest[8] × 16`.
const MESSAGE_BUCKETS: u8 = 3;
/// Message: entries of one bucket:
/// `04 ‖ scope[1] ‖ bucket[1] ‖ flags[1] ‖ changes`.
/// Flag 1: the last of them; flag 2: answer with what is missing.
const MESSAGE_ENTRIES: u8 = 4;
const LAST: u8 = 1;
const ANSWER: u8 = 2;
/// Message: membership of a fleet: `07 ‖ kind[1] ‖ …` (see
/// [`encode_membership`]).
const MESSAGE_MEMBERSHIP: u8 = 7;
/// Message: passing news on: `08 ‖ scope[1] ‖ kind[1] ‖ …` (see
/// [`encode_broadcast`]).
const MESSAGE_BROADCAST: u8 = 8;
/// Message: "I hold this change to a job": `09 ‖ time[8] ‖ key`, to the
/// cell's leader that made it.
const MESSAGE_ACK: u8 = 9;
/// Message: where devices of the sender's cell are, as far as it knows:
/// `0b ‖ device × n`, to a device of the same cell when they link.
const MESSAGE_MEMBERS: u8 = 11;
/// Message: something for the other device's machine, which must be of the same
/// cell: `0e ‖ message`.
const MESSAGE_MACHINE: u8 = 14;
/// Message: the cell's roster, to pass on: `0f ‖ 01 ‖ serial[8] ‖ piece[1] ‖
/// pieces[1] ‖ bytes`, answered `0f ‖ 02 ‖ serial[8]`: the newest I have.
const MESSAGE_ROSTER: u8 = 15;
/// Bytes of a roster in one packet.
const ROSTER_PIECE: usize = 1024;
/// Message: the DHT: `0a ‖ kind[1] ‖ …` (see [`encode_dht`]).
const MESSAGE_DHT: u8 = 10;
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
/// Messages kept for devices not linked with yet, at most.
const MAX_WAITING: usize = 16;
/// Message: the election: `06 ‖ kind[1] ‖ term[8] ‖ granted[1]`.
const MESSAGE_ELECTION: u8 = 6;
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
/// A nudge brings a handshake forward at most this often.
const NUDGE_HEEDED_EVERY: u64 = 30 * SECOND;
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
        self.heard
            .is_some_and(|heard| now.as_micros() < heard.as_micros() + UP_FOR)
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
    /// The same for files.
    #[cfg(feature = "files")]
    pub(crate) nearest_files: Vec<(u32, Vec<Peer>)>,
    #[cfg(feature = "files")]
    finding_files: Vec<(u32, u32)>,
    /// A roster that is arriving: its number, and the pieces so far.
    roster: Option<(u64, Vec<Option<Vec<u8>>>)>,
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
            fleet_peers: Vec::new(),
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
            #[cfg(feature = "files")]
            nearest_files: Vec::new(),
            #[cfg(feature = "files")]
            finding_files: Vec::new(),
            roster: None,
        }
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

    /// The same for files; they come back in [`Cluster::nearest_files`].
    #[cfg(feature = "files")]
    pub(crate) fn dht_find_file(&mut self, now: Instant, id: dht::Key, tag: u32) {
        match &mut self.dht {
            Some(table) => {
                let lookup = table.find(millis(now), id);
                self.finding_files.push((lookup, tag));
            }
            None => self.nearest_files.push((tag, Vec::new())),
        }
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
        let link = self.link(&peer, now);
        link.keys[usize::from(!dialled)] = Some(Keys {
            sealer: session.datagrams_out,
            opener: session.datagrams_in,
            send_id,
            receive_id,
            since: now,
            heard: false,
        });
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
        if link.at != Some(from) {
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
                if let [in_touch, ..] = rest
                    && in_touch & ANSWER_ME != 0
                {
                    self.links[index].next_hello = now;
                }
                if let [in_touch, roots @ ..] = rest {
                    let (chunks, tail) = roots.as_chunks::<8>();
                    if tail.is_empty() {
                        for (scope, root) in chunks.iter().enumerate().take(SCOPES) {
                            if scope != FLEET && !cell {
                                break;
                            }
                            self.hello(
                                now,
                                index,
                                scope,
                                &mut stores[scope],
                                wall,
                                in_touch & (1 << scope) != 0,
                                u64::from_be_bytes(*root),
                            );
                        }
                    }
                }
            }
            _ if self.links[index].speaks.is_none() => {}
            [MESSAGE_MACHINE, rest @ ..] if cell => {
                received.machine = Some((peer, rest.to_vec()));
            }
            [MESSAGE_ROSTER, rest @ ..] => {
                if let Some(fleet) = fleet {
                    received.roster = self.roster_piece(index, fleet.roster_serial(), rest);
                }
            }
            [MESSAGE_GROUPS, scope, ..]
            | [MESSAGE_BUCKETS, scope, ..]
            | [MESSAGE_ENTRIES, scope, ..]
                if usize::from(*scope) >= SCOPES || (usize::from(*scope) != FLEET && !cell) => {}
            [MESSAGE_GROUPS, scope, digests @ ..] => {
                let scope = usize::from(*scope);
                let store = &stores[scope];
                if let Some(theirs) = read_digests::<GROUPS>(digests) {
                    for (group, theirs) in theirs.iter().enumerate() {
                        if store.group(group) != *theirs {
                            let mut message =
                                alloc::vec![MESSAGE_BUCKETS, scope as u8, group as u8];
                            write_digests(&store.group_buckets(group), &mut message);
                            self.send(&peer, &message);
                        }
                    }
                }
            }
            [MESSAGE_BUCKETS, scope, group, digests @ ..] => {
                let scope = usize::from(*scope);
                let group = usize::from(*group);
                if group < GROUPS
                    && let Some(theirs) = read_digests::<GROUP_BUCKETS>(digests)
                {
                    let mine = stores[scope].group_buckets(group);
                    for i in 0..GROUP_BUCKETS {
                        if mine[i] != theirs[i] {
                            let bucket = (group * GROUP_BUCKETS + i) as u8;
                            let changes: Vec<Change> =
                                stores[scope].bucket_changes(bucket).collect();
                            self.send_entries(&peer, scope, bucket, ANSWER, &changes);
                        }
                    }
                }
            }
            [MESSAGE_ENTRIES, scope, bucket, flags, changes @ ..] => {
                let scope = usize::from(*scope);
                if let Some(changes) = wire::read_changes(changes) {
                    let changes = changes
                        .into_iter()
                        .filter(|change| acceptable(change, scope, &peer, wall))
                        .collect();
                    self.entries(
                        index,
                        scope,
                        &mut stores[scope],
                        *bucket,
                        *flags,
                        changes,
                        &mut received,
                    );
                }
            }
            [MESSAGE_MEMBERSHIP, rest @ ..] => {
                let from = self.descriptor(index, peers);
                if let (Some(membership), Some(message), Some(from)) =
                    (&mut self.membership, decode_membership(rest), from)
                {
                    membership.receive(millis(now), from, message);
                }
            }
            [MESSAGE_BROADCAST, scope, rest @ ..]
                if usize::from(*scope) < SCOPES && (usize::from(*scope) == FLEET || cell) =>
            {
                let scope = usize::from(*scope);
                if let Some(message) = decode_broadcast(rest) {
                    self.broadcast[scope].receive(millis(now), peer.0, message);
                    while let Some(payload) = self.broadcast[scope].poll_delivered() {
                        for change in wire::read_changes(&payload).unwrap_or_default() {
                            if scope_of(&change.key) == scope
                                && acceptable(&change, scope, &peer, wall)
                                && stores[scope].merge(change.clone())
                            {
                                received.news.push(change);
                            }
                        }
                    }
                }
            }
            [MESSAGE_DHT, rest @ ..] => {
                let from = self.descriptor(index, peers);
                if let (Some(table), Some(message), Some(from)) =
                    (&mut self.dht, decode_dht(rest), from)
                {
                    table.receive(millis(now), from, message);
                }
            }
            [MESSAGE_MEMBERS, rest @ ..] if cell => {
                let (devices, tail) = rest.as_chunks::<{ Peer::LEN }>();
                if tail.is_empty() {
                    self.found.extend(devices.iter().filter_map(Peer::read));
                }
            }
            [MESSAGE_ACK, rest @ ..] if cell => {
                if let Some((time, key)) = rest.split_first_chunk::<8>() {
                    received
                        .acks
                        .push((peer, key.to_vec(), u64::from_be_bytes(*time)));
                }
            }
            [MESSAGE_ELECTION, vote @ ..] => {
                received.election = decode_vote(vote).map(|vote| (peer, vote));
            }
            [crate::update::MESSAGE_UPDATE, rest @ ..] => {
                received.update = Some((peer, rest.to_vec()));
            }
            #[cfg(feature = "files")]
            [crate::files::MESSAGE_FILES, rest @ ..] => {
                received.files = Some((peer, rest.to_vec()));
            }
            [crate::holding::MESSAGE_SHARDS, rest @ ..] => {
                received.shards = Some((peer, rest.to_vec()));
            }
            #[cfg(feature = "branches")]
            [crate::audience::MESSAGE_KEYS, rest @ ..] if cell => {
                received.keys = Some((peer, rest.to_vec()));
            }
            #[cfg(feature = "records")]
            [crate::records::MESSAGE_RECORDS, rest @ ..] if cell => {
                received.records = Some((peer, rest.to_vec()));
            }
            // Kinds from later versions are ignored.
            _ => {}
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
            let mut ack = alloc::vec![MESSAGE_ACK];
            ack.extend_from_slice(&change.stamp.time.to_be_bytes());
            ack.extend_from_slice(&change.key);
            self.send(&maker, &ack);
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
        if store.root() == root {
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
        let mut message = alloc::vec![MESSAGE_GROUPS, scope as u8];
        write_digests(&store.groups(), &mut message);
        self.send(&peer, &message);
        // The peer starts too when it hears this device's root, so that
        // both ends learn what the other has.
        self.links[index].next_hello = now;
    }

    /// A bucket's entries from a peer: merges them, and if asked, answers
    /// with this device's entries the peer did not send.
    #[allow(clippy::too_many_arguments)]
    fn entries(
        &mut self,
        index: usize,
        scope: usize,
        store: &mut Store,
        bucket: u8,
        flags: u8,
        changes: Vec<Change>,
        received: &mut Received,
    ) {
        let link = &mut self.links[index];
        if flags & ANSWER != 0 {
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
        for change in changes {
            if change.bucket() == bucket
                && scope_of(&change.key) == scope
                && store.merge(change.clone())
            {
                received.news.push(change);
            }
        }
        if flags & (ANSWER | LAST) != ANSWER | LAST {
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
            .filter(|change| {
                !sent
                    .iter()
                    .any(|(key, stamp)| *key == change.key && *stamp == change.stamp)
            })
            .collect();
        if !missing.is_empty() {
            self.send_entries(&peer, scope, bucket, 0, &missing);
        }
    }

    /// Sends a bucket's entries in as many packets as they need, the last
    /// marked so.
    fn send_entries(
        &mut self,
        peer: &Fingerprint,
        scope: usize,
        bucket: u8,
        flags: u8,
        changes: &[Change],
    ) {
        let mut messages = split(&[MESSAGE_ENTRIES, scope as u8, bucket, flags], changes);
        if let Some(last) = messages.last_mut() {
            last[3] |= LAST;
        }
        for message in messages {
            self.send(peer, &message);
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
        for change in changes {
            let mut payload = Vec::new();
            wire::write_change(change, &mut payload);
            self.broadcast[scope_of(&change.key)].broadcast(millis(now), payload);
        }
        self.pump(now);
    }

    /// A link now has keys and a version both sides speak: messages for
    /// it may go, and news passes over it.
    fn ready(&mut self, now: Instant, peer: Fingerprint, cell: bool) {
        self.broadcast[FLEET].up(peer.0);
        if cell {
            self.broadcast[CELL].up(peer.0);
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
        for chunk in known.chunks((MAX_MESSAGE_LEN - 1) / Peer::LEN) {
            let mut message = alloc::vec![MESSAGE_MEMBERS];
            for p in chunk {
                p.write(&mut message);
            }
            self.send(to, &message);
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
            address: link.at.and_then(|at| at.ipv4()),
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
                self.send_to(now, &to, encode_membership(&message));
            }
        }
        if let Some(table) = &mut self.dht {
            let mut out = Vec::new();
            while let Some(next) = table.poll() {
                out.push(next);
            }
            let mut entries = Vec::new();
            while let Some(event) = table.poll_event() {
                match event {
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
                        #[cfg(feature = "files")]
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
                self.send_to(now, &to, encode_dht(&message));
            }
            for entry in entries {
                if let Some(peer) = entry.data.as_slice().try_into().ok().and_then(Peer::read)
                    && peer.identity.0 == entry.writer
                {
                    self.found.push(peer);
                }
            }
        }
        for scope in 0..SCOPES {
            while let Some((to, message)) = self.broadcast[scope].poll() {
                let message = encode_broadcast(scope, &message);
                self.send(&Fingerprint(to), &message);
            }
        }
    }

    /// Starts or stops keeping in touch with a fleet, as this device joins
    /// or leaves one; tells membership which links have failed; runs the
    /// timers of membership and broadcast.
    fn tend_fleet(&mut self, now: Instant, shared: &Shared) {
        let ms = millis(now);
        match (&shared.fleet, &self.membership, shared.reachable) {
            (Some(fleet), None, Some(address)) => {
                let me = Peer {
                    identity: shared.fingerprint,
                    transport: TransportPublic(fleet.card.transport),
                    address: Some(address),
                };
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
                    me_again(shared, fleet, address),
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
            (None, Some(_), _) => {
                self.membership = None;
                self.dht = None;
                self.finding.clear();
                self.nearest.clear();
                self.fleet_peers.clear();
                self.waiting.clear();
            }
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
        if let (Some(table), Some(fleet), Some(address)) =
            (&mut self.dht, &shared.fleet, shared.reachable)
        {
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
            let key = cell_key(fleet);
            if ms >= self.next_register {
                let wait = REGISTER_AGAIN.get(self.registered);
                self.next_register = ms + wait.unwrap_or(&REGISTER_EVERY);
                self.registered += 1;
                let me = me_again(shared, fleet, address);
                let mut data = Vec::with_capacity(Peer::LEN);
                me.write(&mut data);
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

    /// The devices of the fleet this device keeps links with.
    pub(crate) fn fleet_links(&self) -> usize {
        self.membership.as_ref().map_or(0, |m| m.active().len())
    }

    /// A peer with no keys asks to be dialled.
    fn nudged(&mut self, now: Instant, me: &Fingerprint, peers: &[Peer], from: A, id: &[u8; 8]) {
        let Some(peer) = peers
            .iter()
            .find(|peer| dials(me, &peer.identity) && nudge_id(&peer.identity, me) == *id)
        else {
            return;
        };
        let link = self.link(&peer.identity, now);
        if link
            .nudged
            .is_some_and(|last| now.as_micros() < last.as_micros() + NUDGE_HEEDED_EVERY)
        {
            return;
        }
        link.nudged = Some(now);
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
    fn roster_piece(&mut self, index: usize, mine: u64, message: &[u8]) -> Option<Vec<u8>> {
        let (&kind, rest) = message.split_first()?;
        let (serial, rest) = rest.split_first_chunk::<8>()?;
        let serial = u64::from_be_bytes(*serial);
        if kind == 2 {
            self.links[index].roster = serial;
            return None;
        }
        let [piece, count, bytes @ ..] = rest else {
            return None;
        };
        let (piece, count) = (usize::from(*piece), usize::from(*count));
        if kind != 1 || piece >= count || count > 8 || bytes.len() > ROSTER_PIECE {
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
        let mut message = alloc::vec![MESSAGE_ROSTER, 2];
        message.extend_from_slice(&serial.to_be_bytes());
        let peer = self.links[index].peer;
        self.send(&peer, &message);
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
            let mut message = alloc::vec![MESSAGE_ROSTER, 1];
            message.extend_from_slice(&serial.to_be_bytes());
            message.extend_from_slice(&[piece as u8, count as u8]);
            message.extend_from_slice(bytes);
            self.send(peer, &message);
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
        let mut whole = alloc::vec![MESSAGE_MACHINE];
        whole.extend_from_slice(message);
        self.send(&peer, &whole);
    }

    /// Whether there is anything to send.
    pub(crate) fn has_to_send(&self) -> bool {
        !self.outbox.is_empty()
    }

    /// Seals a message to a peer, if there are keys for it.
    pub(crate) fn send(&mut self, peer: &Fingerprint, message: &[u8]) {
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
        let Some(at) = link.at else { return };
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
            .filter(|link| link.keys.iter().any(Option::is_some))
            .map(|link| link.next_hello.as_micros());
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
                link.keys.iter().any(Option::is_some)
                    && link.next_hello.as_micros() <= now.as_micros()
            })
            .map(|link| link.peer)
            .collect();
        let in_touch = (0..SCOPES)
            .filter(|&scope| !stores[scope].out_of_touch(wall))
            .fold(0u8, |bits, scope| bits | 1 << scope);
        let mut hello = alloc::vec![MESSAGE_HELLO, PROTOCOL_LOWEST, PROTOCOL_HIGHEST, in_touch];
        hello.extend_from_slice(&stores[FLEET].root().to_be_bytes());
        for peer in due {
            // The cell's root only to devices of the cell.
            let mut hello = hello.clone();
            let link = self.link(&peer, now);
            if core::mem::take(&mut link.answer_me) {
                hello[3] |= ANSWER_ME;
            }
            if fleet.is_some_and(|fleet| fleet.in_cell(&peer)) {
                hello.extend_from_slice(&stores[CELL].root().to_be_bytes());
                hello.extend_from_slice(&stores[CLAIMS].root().to_be_bytes());
            }
            self.send(&peer, &hello);
            let link = self.link(&peer, now);
            link.next_hello = Instant::from_micros(now.as_micros() + HELLO_EVERY);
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
        let everyone: Vec<Peer> = peers.iter().chain(&self.fleet_peers).cloned().collect();
        for peer in &everyone {
            let link = self.link(&peer.identity, now);
            if link.retry_at.as_micros() > now.as_micros() || !(link.wanted || link.stale(now)) {
                continue;
            }
            let Some(to) = link
                .at
                .or_else(|| peer.address.and_then(|(ip, port)| A::from_ipv4(ip, port)))
            else {
                continue;
            };
            // Only the lower fingerprint dials a device both know, and the
            // other nudges. A device found by membership or the DHT may not
            // know this one and would ignore its nudges, so it is dialled;
            // so is one whose nudges go unanswered twice.
            let known = peers.iter().any(|p| p.identity == peer.identity);
            if !dials(me, &peer.identity) && known && !(fleet.is_some() && link.failures >= 2) {
                // Ask to be dialled, less and less often until it works.
                let mut packet = alloc::vec![SEALED];
                packet.extend_from_slice(&nudge_id(me, &peer.identity));
                link.back_off(now);
                self.outbox.push_back((to, packet));
                continue;
            }
            if dial.is_none() && self.dialing.is_none() && free {
                dial = Some((peer.clone(), to));
            }
        }
        let (peer, to) = dial?;
        let config = self.config(&peer);
        self.dialing = Some((
            peer.identity,
            Instant::from_micros(now.as_micros() + DIAL_FOR),
        ));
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
    /// What its machine said to this one's.
    pub(crate) machine: Option<(Fingerprint, Vec<u8>)>,
    /// A roster it passed on, not looked at yet.
    pub(crate) roster: Option<Vec<u8>>,
}

/// An election message as bytes, after its kind byte.
pub(crate) fn encode_vote(vote: Vote) -> [u8; 11] {
    let (kind, term, granted) = match vote {
        Vote::PreVote { term } => (1, term, false),
        Vote::PreVoteReply { term, granted } => (2, term, granted),
        Vote::RequestVote { term } => (3, term, false),
        Vote::Vote { term, granted } => (4, term, granted),
        Vote::Heartbeat { term } => (5, term, false),
        Vote::HeartbeatSeen { term } => (6, term, false),
    };
    let mut out = [0u8; 11];
    out[0] = MESSAGE_ELECTION;
    out[1] = kind;
    out[2..10].copy_from_slice(&term.to_be_bytes());
    out[10] = u8::from(granted);
    out
}

fn decode_vote(bytes: &[u8]) -> Option<Vote> {
    let [kind, t0, t1, t2, t3, t4, t5, t6, t7, granted] = bytes else {
        return None;
    };
    let term = u64::from_be_bytes([*t0, *t1, *t2, *t3, *t4, *t5, *t6, *t7]);
    let granted = match granted {
        0 => false,
        1 => true,
        _ => return None,
    };
    Some(match kind {
        1 => Vote::PreVote { term },
        2 => Vote::PreVoteReply { term, granted },
        3 => Vote::RequestVote { term },
        4 => Vote::Vote { term, granted },
        5 => Vote::Heartbeat { term },
        6 => Vote::HeartbeatSeen { term },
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

/// Digests as bytes.
fn write_digests(digests: &[u64], out: &mut Vec<u8>) {
    for digest in digests {
        out.extend_from_slice(&digest.to_be_bytes());
    }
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

/// Changes as messages that each fit a packet, each starting with `head`.
/// A change too large for any packet cannot be made (keys and values are
/// limited well below it).
fn split(head: &[u8], changes: &[Change]) -> Vec<Vec<u8>> {
    let mut messages: Vec<Vec<u8>> = Vec::new();
    for change in changes {
        let len = wire::change_len(change.key.len(), change.value.as_ref().map(Vec::len));
        if messages
            .last()
            .is_none_or(|message| message.len() + len > MAX_MESSAGE_LEN)
        {
            messages.push(head.to_vec());
        }
        wire::write_change(change, messages.last_mut().expect("one message at least"));
    }
    if messages.is_empty() {
        messages.push(head.to_vec());
    }
    messages
}

/// A membership message as bytes, kind byte first:
///
/// ```text
/// 07 01                                         join
/// 07 02 ‖ ttl[1] ‖ device                       word of a new device
/// 07 03                                         joined
/// 07 04                                         disconnect
/// 07 05 ‖ high[1]                               will you link?
/// 07 06 ‖ accepted[1]                           the answer
/// 07 07 ‖ id[4] ‖ ttl[1] ‖ origin ‖ count[1] ‖ device × count   swap
/// 07 08 ‖ id[4] ‖ count[1] ‖ device × count     the other half
/// device = identity[32] ‖ transport key[64] ‖ 00 ‖ 0[6], or 01 ‖ IPv4[4] ‖ port[2]
/// ```
fn encode_membership(message: &membership::Message<Peer>) -> Vec<u8> {
    use membership::Message as M;
    let mut out = alloc::vec![MESSAGE_MEMBERSHIP];
    match message {
        M::Join => out.push(1),
        M::ForwardJoin { node, ttl } => {
            out.extend_from_slice(&[2, *ttl]);
            node.write(&mut out);
        }
        M::Joined => out.push(3),
        M::Disconnect => out.push(4),
        M::Neighbor { high } => out.extend_from_slice(&[5, u8::from(*high)]),
        M::NeighborReply { accepted } => out.extend_from_slice(&[6, u8::from(*accepted)]),
        M::Shuffle {
            id,
            origin,
            nodes,
            ttl,
        } => {
            out.push(7);
            out.extend_from_slice(&id.to_be_bytes());
            out.push(*ttl);
            origin.write(&mut out);
            out.push(nodes.len() as u8);
            for node in nodes {
                node.write(&mut out);
            }
        }
        M::ShuffleReply { id, nodes } => {
            out.push(8);
            out.extend_from_slice(&id.to_be_bytes());
            out.push(nodes.len() as u8);
            for node in nodes {
                node.write(&mut out);
            }
        }
    }
    out
}

fn read_devices(count: usize, bytes: &[u8]) -> Option<Vec<Peer>> {
    if bytes.len() != count * Peer::LEN {
        return None;
    }
    let (chunks, rest) = bytes.as_chunks::<{ Peer::LEN }>();
    if !rest.is_empty() {
        return None;
    }
    chunks.iter().map(Peer::read).collect()
}

fn decode_membership(bytes: &[u8]) -> Option<membership::Message<Peer>> {
    use membership::Message as M;
    let one = |rest: &[u8]| Peer::read(rest.try_into().ok()?);
    Some(match bytes {
        [1] => M::Join,
        [2, ttl, rest @ ..] => M::ForwardJoin {
            node: one(rest)?,
            ttl: *ttl,
        },
        [3] => M::Joined,
        [4] => M::Disconnect,
        [5, high] => M::Neighbor { high: *high == 1 },
        [6, accepted] => M::NeighborReply {
            accepted: *accepted == 1,
        },
        [7, i0, i1, i2, i3, ttl, rest @ ..] => {
            let (origin, rest) = rest.split_at_checked(Peer::LEN)?;
            let (&count, rest) = rest.split_first()?;
            M::Shuffle {
                id: u32::from_be_bytes([*i0, *i1, *i2, *i3]),
                origin: one(origin)?,
                nodes: read_devices(usize::from(count), rest)?,
                ttl: *ttl,
            }
        }
        [8, i0, i1, i2, i3, count, rest @ ..] => M::ShuffleReply {
            id: u32::from_be_bytes([*i0, *i1, *i2, *i3]),
            nodes: read_devices(usize::from(*count), rest)?,
        },
        _ => return None,
    })
}

/// A broadcast message as bytes, after `08 ‖ scope[1]`:
///
/// ```text
/// 01 ‖ hops[1] ‖ payload     a whole message (one change)
/// 02 ‖ id[8] × n             ids of messages the sender has
/// 03 ‖ id[8] × n             send me these
/// 04                         prune
/// ```
fn encode_broadcast(scope: usize, message: &broadcast::Message) -> Vec<u8> {
    use broadcast::Message as M;
    let mut out = alloc::vec![MESSAGE_BROADCAST, scope as u8];
    match message {
        M::Gossip { hops, payload } => {
            out.extend_from_slice(&[1, *hops]);
            out.extend_from_slice(payload);
        }
        M::IHave(ids) | M::Graft(ids) => {
            out.push(if matches!(message, M::IHave(_)) { 2 } else { 3 });
            for id in ids.iter().take((MAX_MESSAGE_LEN - 3) / 8) {
                out.extend_from_slice(id);
            }
        }
        M::Prune => out.push(4),
    }
    out
}

fn decode_broadcast(bytes: &[u8]) -> Option<broadcast::Message> {
    use broadcast::Message as M;
    let ids = |rest: &[u8]| -> Option<Vec<broadcast::Id>> {
        let (chunks, tail) = rest.as_chunks::<8>();
        tail.is_empty().then(|| chunks.to_vec())
    };
    Some(match bytes {
        [1, hops, payload @ ..] => M::Gossip {
            hops: *hops,
            payload: payload.to_vec(),
        },
        [2, rest @ ..] => M::IHave(ids(rest)?),
        [3, rest @ ..] => M::Graft(ids(rest)?),
        [4] => M::Prune,
        _ => return None,
    })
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
pub(crate) fn me_again(
    shared: &Shared,
    fleet: &crate::fleet::Fleet,
    address: ([u8; 4], u16),
) -> Peer {
    Peer {
        identity: shared.fingerprint,
        transport: TransportPublic(fleet.card.transport),
        address: Some(address),
    }
}

/// The DHT key a cell's members write where they are under.
fn cell_key(fleet: &crate::fleet::Fleet) -> dht::Key {
    let mut name = b"cell/".to_vec();
    name.extend_from_slice(&fleet.public.id().0);
    name.extend_from_slice(&fleet.card.cell.to_be_bytes());
    dht::key_of(&name)
}

/// A DHT message as bytes, after `0a`:
///
/// ```text
/// 01 ‖ id[4]                                  are you there?
/// 02 ‖ id[4]                                  yes
/// 03 ‖ id[4] ‖ target[32] ‖ value[1]          who is nearest this? (and what is under it?)
/// 04 ‖ id[4] ‖ count[1] ‖ device × count ‖ entry × n   the answer
/// 05 ‖ key[32] ‖ entry                        keep this
/// entry = writer[32] ‖ stamp[8] ‖ ttl[4] ‖ length[2] ‖ data
/// ```
///
/// An answer carries as many entries as fit a packet.
fn encode_dht(message: &dht::Message<Peer>) -> Vec<u8> {
    use dht::Message as M;
    let mut out = alloc::vec![MESSAGE_DHT];
    let entry = |entry: &dht::Entry, out: &mut Vec<u8>| {
        out.extend_from_slice(&entry.writer);
        out.extend_from_slice(&entry.stamp.to_be_bytes());
        out.extend_from_slice(&entry.ttl.to_be_bytes());
        out.extend_from_slice(&(entry.data.len() as u16).to_be_bytes());
        out.extend_from_slice(&entry.data);
    };
    match message {
        M::Ping { id } => {
            out.push(1);
            out.extend_from_slice(&id.to_be_bytes());
        }
        M::Pong { id } => {
            out.push(2);
            out.extend_from_slice(&id.to_be_bytes());
        }
        M::Find { id, target, value } => {
            out.push(3);
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(target);
            out.push(u8::from(*value));
        }
        M::Found { id, nodes, entries } => {
            out.push(4);
            out.extend_from_slice(&id.to_be_bytes());
            out.push(nodes.len() as u8);
            for node in nodes {
                node.write(&mut out);
            }
            for e in entries {
                if out.len() + 46 + e.data.len() > MAX_MESSAGE_LEN {
                    break;
                }
                entry(e, &mut out);
            }
        }
        M::Store { key, entry: e } => {
            out.push(5);
            out.extend_from_slice(key);
            entry(e, &mut out);
        }
    }
    out
}

fn decode_dht(bytes: &[u8]) -> Option<dht::Message<Peer>> {
    use dht::Message as M;
    let entry = |bytes: &[u8]| -> Option<(dht::Entry, usize)> {
        let (head, rest) = bytes.split_at_checked(46)?;
        let len = usize::from(u16::from_be_bytes([head[44], head[45]]));
        Some((
            dht::Entry {
                writer: head[..32].try_into().ok()?,
                stamp: u64::from_be_bytes(head[32..40].try_into().ok()?),
                ttl: u32::from_be_bytes(head[40..44].try_into().ok()?),
                data: rest.get(..len)?.to_vec(),
            },
            46 + len,
        ))
    };
    let id = |b: &[u8]| -> Option<u32> { Some(u32::from_be_bytes(b.get(..4)?.try_into().ok()?)) };
    Some(match bytes {
        [1, rest @ ..] if rest.len() == 4 => M::Ping { id: id(rest)? },
        [2, rest @ ..] if rest.len() == 4 => M::Pong { id: id(rest)? },
        [3, rest @ ..] if rest.len() == 37 => M::Find {
            id: id(rest)?,
            target: rest[4..36].try_into().ok()?,
            value: rest[36] == 1,
        },
        [4, rest @ ..] => {
            let (&count, mut rest) = rest.get(4..)?.split_first()?;
            let mut nodes = Vec::new();
            for _ in 0..count {
                let (node, tail) = rest.split_at_checked(Peer::LEN)?;
                nodes.push(Peer::read(node.try_into().ok()?)?);
                rest = tail;
            }
            let mut entries = Vec::new();
            while !rest.is_empty() {
                let (e, taken) = entry(rest)?;
                entries.push(e);
                rest = &rest[taken..];
            }
            M::Found {
                id: id(&bytes[1..])?,
                nodes,
                entries,
            }
        }
        [5, rest @ ..] => {
            let (key, rest) = rest.split_at_checked(32)?;
            let (e, taken) = entry(rest)?;
            (taken == rest.len()).then_some(M::Store {
                key: key.try_into().ok()?,
                entry: e,
            })?
        }
        _ => return None,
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
