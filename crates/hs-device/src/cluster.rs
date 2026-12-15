//! Devices that know one another: a cluster.
//!
//! The owner introduces devices to each other from a browser
//! ([`app::OP_INTRODUCE`](crate::app::OP_INTRODUCE)). A device then accepts
//! exactly the peers it has been introduced to, and nobody else.
//!
//! Two devices do not keep a connection open. A C5 has room for one, and a
//! browser should always find it free. Instead:
//!
//! 1. **A short handshake.** One device dials the other over QUIC, with the
//!    application protocol `hs-peer`, pinning the other's transport key as a
//!    raw public key. On the first stream the two run the same post-quantum
//!    session handshake a browser runs (`hs-session`), the dialler in the
//!    browser's place, each identity checked against the introduction. Then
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
//! heard from in the last ninety. A hello carries the summary of the
//! device's copy of the shared store: how many changes from each device it
//! has seen. A device that finds its peer behind sends what it is missing,
//! in a batch of one or more packets; one that finds itself behind says
//! hello back at once, which has the same effect the other way. A batch is
//! applied only once all of it has arrived, because the summary it carries
//! vouches for everything in it; a batch that loses a packet is dropped and
//! sent again after the next hello. The election comes next and travels
//! the same way.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use embedded_quic::{Config, Event, Instant, PeerAuth, StreamId};
use hs_cert::{TRANSPORT_PUBLIC_LEN, TransportPublic};
use hs_cluster::election::Message as Vote;
use hs_cluster::store::{Store, Summary};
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
pub const MAX_PEERS: usize = 8;

/// First byte of a sealed packet between peers.
const SEALED: u8 = 0;
const LINK_ID_LEN: usize = 8;
/// The largest message content a sealed packet carries: what fits in one
/// unfragmented UDP packet on any network.
pub(crate) const MAX_MESSAGE_LEN: usize = 1200 - 1 - LINK_ID_LEN - DATAGRAM_OVERHEAD;

/// Message: "I am here, and this is what I have seen": `01 ‖ summary`.
const MESSAGE_HELLO: u8 = 1;
/// Message: part of a batch of store changes:
/// `02 ‖ batch[4] ‖ index[1] ‖ total[1] ‖ part`. The parts, in order, are
/// the sender's summary and then the changes.
const MESSAGE_CHANGES: u8 = 2;
const CHANGES_HEADER: usize = 1 + 4 + 1 + 1;
/// Message: the election: `03 ‖ kind[1] ‖ term[8] ‖ granted[1]`.
const MESSAGE_ELECTION: u8 = 3;
/// The most packets a batch may take.
const MAX_PARTS: usize = 16;
/// A device answers a peer that is ahead of it at most this often.
const ASK_EVERY: u64 = SECOND;
/// A batch not complete by then is dropped.
const BATCH_FOR: u64 = 10 * SECOND;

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

/// A device this one has been introduced to. Kept in flash.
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

/// The parts of a batch received so far, in order.
type Parts = Vec<Option<Vec<u8>>>;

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
    /// When this device last said hello because the peer was ahead.
    asked: Option<Instant>,
    /// A batch of changes arriving from the peer: its number, when it
    /// started, and the parts so far.
    batch: Option<(u32, Instant, Parts)>,
    /// The number of the next batch to send it.
    next_batch: u32,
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
            asked: None,
            batch: None,
            next_batch: 0,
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
        self.retry_at = Instant::from_micros(now.as_micros() + wait);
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

    /// Handles a packet that starts with a zero byte. Returns the peer and
    /// its new address if it has moved, so that the move can be kept.
    pub(crate) fn receive(
        &mut self,
        now: Instant,
        me: &Fingerprint,
        peers: &[Peer],
        store: &mut Store,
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
        match message {
            [MESSAGE_HELLO, summary @ ..] => {
                if let Some((theirs, _)) = wire::read_summary(summary) {
                    self.compare(now, &peer, store, &theirs);
                }
            }
            [MESSAGE_CHANGES, part @ ..] => {
                let part = part.to_vec();
                received.store_changed = self.part(now, index, store, &part);
            }
            [MESSAGE_ELECTION, vote @ ..] => {
                received.election = decode_vote(vote).map(|vote| (peer, vote));
            }
            // Kinds from later versions are ignored.
            _ => {}
        }
        received
    }

    /// A peer has said what it has seen. Sends what it lacks, and asks for
    /// what this device lacks by saying hello back.
    fn compare(&mut self, now: Instant, peer: &Fingerprint, store: &Store, theirs: &Summary) {
        let mine = store.summary();
        let behind = |a: &Summary, b: &Summary| {
            b.iter()
                .any(|(replica, &count)| a.get(replica).copied().unwrap_or(0) < count)
        };
        if behind(theirs, mine) {
            self.send_changes(peer, store, theirs);
        }
        if behind(mine, theirs)
            && let Some(link) = self.links.iter_mut().find(|link| link.peer == *peer)
            && link
                .asked
                .is_none_or(|asked| now.as_micros() >= asked.as_micros() + ASK_EVERY)
        {
            link.asked = Some(now);
            link.next_hello = now;
        }
    }

    /// Sends a peer the changes it has not seen, with this device's
    /// summary, as one batch.
    fn send_changes(&mut self, peer: &Fingerprint, store: &Store, theirs: &Summary) {
        let room = MAX_MESSAGE_LEN - CHANGES_HEADER;
        let mut parts = alloc::vec![Vec::new()];
        wire::write_summary(store.summary(), &mut parts[0]);
        for change in store.changes_since(theirs) {
            let len = wire::change_len(change.key.len(), change.value.as_ref().map(Vec::len));
            if parts.last().is_some_and(|part| part.len() + len > room) {
                parts.push(Vec::new());
            }
            wire::write_change(&change, parts.last_mut().expect("one part at least"));
        }
        // More than a batch can carry: send nothing rather than a part.
        // (A device's own writes are limited to well under this.)
        if parts.len() > MAX_PARTS {
            return;
        }
        let Some(link) = self.links.iter_mut().find(|link| link.peer == *peer) else {
            return;
        };
        let batch = link.next_batch;
        link.next_batch = link.next_batch.wrapping_add(1);
        let total = parts.len() as u8;
        for (index, part) in parts.iter().enumerate() {
            let mut message = alloc::vec![MESSAGE_CHANGES];
            message.extend_from_slice(&batch.to_be_bytes());
            message.extend_from_slice(&[index as u8, total]);
            message.extend_from_slice(part);
            self.send(peer, &message);
        }
    }

    /// Part of a batch has arrived. Applies the batch once it is whole;
    /// returns whether that changed the store.
    fn part(&mut self, now: Instant, index: usize, store: &mut Store, part: &[u8]) -> bool {
        let [b0, b1, b2, b3, at, total, body @ ..] = part else {
            return false;
        };
        let (batch, at, total) = (
            u32::from_be_bytes([*b0, *b1, *b2, *b3]),
            usize::from(*at),
            usize::from(*total),
        );
        if total == 0 || total > MAX_PARTS || at >= total {
            return false;
        }
        let link = &mut self.links[index];
        let fresh = match &link.batch {
            Some((number, started, parts)) => {
                *number != batch
                    || parts.len() != total
                    || now.as_micros() >= started.as_micros() + BATCH_FOR
            }
            None => true,
        };
        if fresh {
            link.batch = Some((batch, now, alloc::vec![None; total]));
        }
        let Some((_, _, parts)) = &mut link.batch else {
            return false;
        };
        parts[at] = Some(body.to_vec());
        if parts.iter().any(Option::is_none) {
            return false;
        }
        let Some((_, _, parts)) = link.batch.take() else {
            return false;
        };
        let mut parts = parts.into_iter().flatten();
        let Some(first) = parts.next() else {
            return false;
        };
        let Some((theirs, taken)) = wire::read_summary(&first) else {
            return false;
        };
        let mut changes = Vec::new();
        for body in core::iter::once(first[taken..].to_vec()).chain(parts) {
            let mut rest = &body[..];
            while !rest.is_empty() {
                let Some((change, taken)) = wire::read_change(rest) else {
                    return false;
                };
                changes.push(change);
                rest = &rest[taken..];
            }
        }
        let before = store.summary().clone();
        store.merge(changes, &theirs);
        *store.summary() != before
    }

    /// Says hello to every peer now: the store has changed here.
    pub(crate) fn announce(&mut self, now: Instant) {
        for link in &mut self.links {
            link.next_hello = now;
        }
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

    /// Seals a message to a peer, if there are keys for it.
    pub(crate) fn send(&mut self, peer: &Fingerprint, message: &[u8]) {
        let Some(link) = self.links.iter_mut().find(|link| link.peer == *peer) else {
            return;
        };
        if message.len() > MAX_MESSAGE_LEN {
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
        let retries = peers.iter().map(|peer| {
            self.links
                .iter()
                .find(|link| link.peer == peer.identity)
                .map_or(0, |link| link.retry_at.as_micros())
        });
        let give_up = self.dialing.map(|(_, until)| until.as_micros());
        hellos
            .chain(retries)
            .chain(give_up)
            .min()
            .map(Instant::from_micros)
    }

    /// Says hello where it is time to, gives up a dial that has taken too
    /// long, nudges peers that should dial this device, and says which peer
    /// to dial next, if any. `free` is whether a connection could be opened
    /// now.
    pub(crate) fn tick(
        &mut self,
        now: Instant,
        me: &Fingerprint,
        peers: &[Peer],
        store: &Store,
        free: bool,
    ) -> Option<Dial<A>> {
        // Peers forgotten since: nothing more to say to them.
        self.links
            .retain(|link| peers.iter().any(|peer| peer.identity == link.peer));
        if self
            .dialing
            .is_some_and(|(dialing, _)| !peers.iter().any(|peer| peer.identity == dialing))
        {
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
        let mut hello = alloc::vec![MESSAGE_HELLO];
        wire::write_summary(store.summary(), &mut hello);
        for peer in due {
            self.send(&peer, &hello);
            let link = self.link(&peer, now);
            link.next_hello = Instant::from_micros(now.as_micros() + HELLO_EVERY);
        }

        if let Some((peer, until)) = self.dialing
            && until.as_micros() <= now.as_micros()
        {
            self.dial_failed(&peer, now);
        }

        let mut dial = None;
        for peer in peers {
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
            if !dials(me, &peer.identity) {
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
    /// A batch of changes from it changed the store.
    pub(crate) store_changed: bool,
    /// Something it said about the election.
    pub(crate) election: Option<(Fingerprint, Vote)>,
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
}

enum Step {
    /// Dialler: waiting for the connection, then for the peer's identity.
    Asking,
    /// Dialler: hello sent, waiting for the reply.
    Hello(Box<ClientHandshake>),
    /// Dialler: finish sent, waiting for the peer to accept it.
    Finished(Box<Session>),
    /// Responder: waiting to be asked.
    Waiting,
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
/// dialler -> peer : 01
/// peer -> dialler : identity public key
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
        }
    }

    /// The peer this side dialled, if it did.
    pub(crate) fn dialled(&self) -> Option<Fingerprint> {
        self.expect
    }

    pub(crate) fn on_event(&mut self, conn: &mut Conn, shared: &mut Shared, event: Event) {
        match event {
            Event::Connected => {
                if matches!(self.step, Step::Asking) && self.stream.is_none() {
                    match conn.open_bidi() {
                        Ok(id) => {
                            self.stream = Some(id);
                            self.pending.push(ASK);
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
                    let mut chunk = [0u8; 1024];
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

    fn advance(&mut self, shared: &mut Shared) {
        let entropy = shared.entropy;
        let mut entropy = |dest: &mut [u8]| entropy(dest);
        loop {
            let step = core::mem::replace(&mut self.step, Step::Over);
            self.step = match step {
                Step::Waiting => match self.take::<1>() {
                    Some(ask) if ask[0] == ASK => {
                        self.pending.extend_from_slice(&shared.identity_public[..]);
                        Step::Introduced
                    }
                    Some(_) => return self.fail(),
                    None => {
                        self.step = Step::Waiting;
                        return;
                    }
                },
                Step::Introduced => match self.take::<CLIENT_HELLO_LEN>() {
                    Some(hello) => {
                        let mut reply = Box::new([0u8; DEVICE_REPLY_LEN]);
                        let peers = &shared.state.peers;
                        let Ok(handshake) = device_accept(
                            &shared.identity,
                            &shared.fingerprint,
                            |who| peers.iter().any(|peer| peer.identity == *who),
                            &hello,
                            &mut entropy,
                            &mut reply,
                        ) else {
                            return self.fail();
                        };
                        self.pending.extend_from_slice(&reply[..]);
                        Step::Replied(Box::new(handshake))
                    }
                    None => {
                        self.step = Step::Introduced;
                        return;
                    }
                },
                Step::Replied(handshake) => match self.take::<CLIENT_FINISH_LEN>() {
                    Some(finish) => {
                        let Ok((session, peer)) = handshake.finish(&finish) else {
                            return self.fail();
                        };
                        self.pending.push(ACCEPTED);
                        self.linked = Some(Linked {
                            peer,
                            dialled: false,
                            session,
                        });
                        // The dialler closes the connection once it has
                        // read the acceptance.
                        self.succeeded = true;
                        return;
                    }
                    None => {
                        self.step = Step::Replied(handshake);
                        return;
                    }
                },
                Step::Asking => match self.take::<PUBLIC_LEN>() {
                    Some(public) => {
                        let expect = self.expect.expect("a dialler knows whom it dialled");
                        let Ok(peer) = IdentityPublic::from_bytes_pinned(&public, &expect) else {
                            return self.fail();
                        };
                        let mut hello = Box::new([0u8; CLIENT_HELLO_LEN]);
                        let handshake =
                            client_start(&peer, &shared.identity, &mut entropy, &mut hello);
                        self.pending.extend_from_slice(&hello[..]);
                        Step::Hello(Box::new(handshake))
                    }
                    None => {
                        self.step = Step::Asking;
                        return;
                    }
                },
                Step::Hello(handshake) => match self.take::<DEVICE_REPLY_LEN>() {
                    Some(reply) => {
                        let Ok((session, finish)) = handshake.finish(&shared.identity, &reply)
                        else {
                            return self.fail();
                        };
                        self.pending.extend_from_slice(&finish);
                        Step::Finished(Box::new(session))
                    }
                    None => {
                        self.step = Step::Hello(handshake);
                        return;
                    }
                },
                Step::Finished(session) => match self.take::<1>() {
                    Some(accepted) if accepted[0] == ACCEPTED => {
                        self.linked = Some(Linked {
                            peer: self.expect.expect("a dialler knows whom it dialled"),
                            dialled: true,
                            session: *session,
                        });
                        self.succeeded = true;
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

#[cfg(test)]
mod tests {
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
