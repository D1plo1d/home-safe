//! Firmware updates over the air (`docs/protocols/updates.md`).
//!
//! - **What to install.** Releases are signed by the project's release key
//!   (`hs-release`), whose public half the firmware has built in. A fleet's
//!   admins choose, in an update policy signed with the fleet key
//!   (`hs_card::UpdatePolicy`), which channels its devices take and whether
//!   to hold them at a version. Without a policy a device takes stable
//!   releases.
//! - **Finding releases.** Every device that holds a release (the one it
//!   runs, or one it has fetched) says so in the DHT under its chip's key,
//!   and the policy under the fleet's. A device looks there hourly.
//! - **Fetching.** From any device that holds it, a kilobyte at a time:
//!   the record, the block hashes, each block's chunk hashes, the chunks.
//!   Each piece is checked before anything is written; nothing is trusted
//!   because of who sent it. A browser may hand a release over too.
//! - **Installing.** The image goes into the idle app slot. In a cell, the
//!   members take turns: one restarts at a time, the leader last, each
//!   waiting until the one before has confirmed its new firmware.
//! - **Confirming.** A new image confirms itself once it has been up a
//!   minute, on its network and, in a cell, linked with another member.
//!   One that has not confirmed within ten minutes, or that restarts three
//!   times before confirming, goes back to the image before.
//!
//! No I/O of its own: what the platform must do comes out as
//! [`crate::Action`]s, messages to other devices and DHT lookups as
//! [`Out`]s that `lib.rs` carries.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use hs_card::{FleetPublic, POLICY_LEN, UpdatePolicy};
use hs_cluster::dht;
use hs_crypto::identity::Fingerprint;
use hs_proto::Message as _;
use hs_proto::cluster::{self as proto, PeerMessageSay, UpdateSay as Say};
use hs_release::{
    BLOCK_CHUNKS, CHUNK, Channel, Chip, Product, RECORD_LEN, Release, ReleasePublic, block_hash,
    chunk_hash,
};
use sha2::{Digest, Sha256};

use crate::cluster::Peer;

/// What the running firmware is, as built.
#[derive(Clone, Copy, Debug)]
pub struct Firmware {
    /// The chip it runs on.
    pub chip: Chip,
    /// What it makes of the device: releases of any other product are refused.
    pub product: Product,
    /// Its version, as its release will say.
    pub version: u32,
    /// The project's public release key.
    pub release_key: &'static [u8],
}

/// Which app slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageSlot {
    /// The one running.
    Running,
    /// The other, where updates go.
    Idle,
}

/// What the platform says about the image it booted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boot {
    /// The running image is confirmed (or was flashed over USB).
    Confirmed,
    /// The running image is new and not yet confirmed.
    OnTrial,
}

/// What part of an object a piece is.
const WHAT_RECORD: u8 = 0;
const WHAT_BLOCKS: u8 = 1;
const WHAT_CHUNK_HASHES: u8 = 2;
const WHAT_CHUNK: u8 = 3;
const WHAT_POLICY: u8 = 4;

/// How often to look for releases and policies, in milliseconds.
const LOOK_EVERY: u64 = 60 * 60 * 1000;
/// How soon to look again when a cell member has something newer.
const LOOK_AGAIN: u64 = 2 * 60 * 1000;
/// How soon after joining a network to look first.
const LOOK_FIRST: u64 = 60 * 1000;
/// How long a DHT entry saying "I hold this" lasts, in seconds.
pub(crate) const ANNOUNCE_TTL: u32 = 2 * 60 * 60;
/// How long to wait for a piece before asking another.
const PIECE_WITHIN: u64 = 3_000;
/// Pieces asked for at once.
const WINDOW: usize = 4;
/// How long a new image must be up before it confirms itself.
const CONFIRM_AFTER: u64 = 60_000;
/// How long a new image has to confirm itself before going back.
const CONFIRM_WITHIN: u64 = 10 * 60_000;
/// Restarts of a new image, unconfirmed, before going back.
const TRIAL_BOOTS: u8 = 3;
/// How long another member's restart may keep the turn.
const TURN_FOR: u64 = 10 * 60_000;
/// How long the leader waits for the rest of its cell to update first.
const LEADER_WAITS: u64 = 30 * 60_000;
/// Questions from others waiting to be served, at most.
const SERVING_AT_MOST: usize = 8;

/// A release this device holds or is fetching.
#[derive(Clone, Debug)]
struct Held {
    record: Vec<u8>,
    release: Release,
    /// The block hashes laid end to end, once known.
    blocks: Vec<u8>,
    /// Blocks written and checked.
    written: u32,
}

impl Held {
    fn id(&self) -> [u8; 32] {
        self.release.id()
    }

    fn complete(&self) -> bool {
        !self.blocks.is_empty() && self.written == self.release.block_count()
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.record);
        out.extend_from_slice(&(self.blocks.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.blocks);
        out.extend_from_slice(&self.written.to_be_bytes());
    }

    fn decode(bytes: &[u8]) -> Option<(Held, &[u8])> {
        let (record, rest) = bytes.split_at_checked(RECORD_LEN)?;
        let release = Release::read(record)?;
        let (len, rest) = rest.split_first_chunk::<2>()?;
        let (blocks, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
        let (written, rest) = rest.split_first_chunk::<4>()?;
        let held = Held {
            record: record.to_vec(),
            release,
            blocks: blocks.to_vec(),
            written: u32::from_be_bytes(*written).min(release.block_count()),
        };
        Some((held, rest))
    }
}

/// A fetch under way: the staged release's next pieces.
#[derive(Debug, Default)]
struct Fetch {
    /// Devices that hold it.
    sources: Vec<Peer>,
    /// Which source to ask next.
    next_source: usize,
    /// Questions out: (what, index, asked at).
    asked: Vec<(u8, u32, u64)>,
    /// Pieces of the record or the block list so far.
    pieces: Vec<Option<Vec<u8>>>,
    /// The chunk hashes of the block being fetched.
    chunk_hashes: Option<Vec<u8>>,
    /// Chunks of the block that arrived ahead of their turn.
    ahead: Vec<(u32, Vec<u8>)>,
    /// The next chunk to write.
    next_chunk: u32,
    /// Timeouts in a row.
    failures: u32,
}

/// What a device asked us for, waiting for flash reads.
#[derive(Debug)]
struct Serving {
    to: Fingerprint,
    object: [u8; 32],
    what: u8,
    index: u32,
    slot: ImageSlot,
    /// For chunk hashes: the hashes so far.
    hashes: Vec<u8>,
    /// The read out, by tag.
    reading: Option<u32>,
}

/// Pieces of an object gathered so far, by index.
type Pieces = Vec<Option<Vec<u8>>>;

/// What `lib.rs` carries for updates.
#[derive(Debug)]
pub(crate) enum Out {
    /// Send to a device (linking first if need be).
    Send(Peer, Vec<u8>),
    /// Answer a device linked with this one.
    Reply(Fingerprint, Vec<u8>),
    /// Look a key up in the DHT, and hand the entries back with this tag.
    Get(dht::Key, u32),
    /// Say in the DHT that this device holds something.
    Put(dht::Key, Vec<u8>),
}

/// Why a release was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Not signed by the release key, or not for this chip and product, or
    /// malformed.
    BadRecord,
    /// The fleet's policy does not take it.
    NotAllowed,
    /// Not newer than what the device has.
    NotNewer,
    /// Updates are not set up on this device.
    Off,
}

/// The update state of one device.
pub(crate) struct Updates {
    firmware: Option<Firmware>,
    /// The release of the running image, once it came by update.
    running: Option<Held>,
    /// A release fetched, or being fetched, into the idle slot.
    staged: Option<Held>,
    /// The release installed and booted, not yet confirmed.
    installing: Option<Held>,
    /// Releases that failed on trial, not to be tried again.
    refused: Vec<[u8; 32]>,
    policy: Option<(UpdatePolicy, Vec<u8>)>,
    /// The platform's word on the running image, once given.
    boot: Option<Boot>,
    trial_boots: u8,
    /// When this boot's image may confirm, or must go back by.
    booted_at: Option<u64>,
    fetch: Fetch,
    serving: VecDeque<Serving>,
    next_tag: u32,
    next_look: Option<u64>,
    /// DHT lookups out: tag → whether for the policy (else releases).
    looking: Vec<(u32, bool)>,
    /// A release seen in the DHT whose record is being fetched: its id, and
    /// the record's pieces.
    candidate: Option<([u8; 32], Pieces)>,
    /// A newer policy seen in the DHT: its digest, its pieces, and who holds it.
    policy_fetch: Option<([u8; 32], Pieces, Vec<Peer>)>,
    /// A policy fetched whole, for `lib.rs` to check against the fleet key.
    policy_arrived: Option<Vec<u8>>,
    /// How this device describes itself, for its announcements.
    me: Option<Peer>,
    /// When this device said it was ready to restart, and the turn it last
    /// wrote.
    ready_since: Option<u64>,
    /// When to install, once it has said it is restarting.
    install_at: Option<u64>,
    fleet: Option<hs_card::FleetId>,
    last_tick: u64,
    /// When it last looked.
    looked: u64,
    out: VecDeque<Out>,
    actions: VecDeque<crate::Action>,
}

/// What [`Updates::tick`] needs to know of the device.
pub(crate) struct Context {
    /// Milliseconds since boot.
    pub now: u64,
    /// Unix milliseconds, or 0.
    pub wall: u64,
    /// This device as its fleet knows it, once on a network in a fleet.
    pub me: Option<Peer>,
    /// Whether it is on its network.
    pub online: bool,
    /// The fleet, if any.
    pub fleet: Option<hs_card::FleetId>,
    /// This device's replica name.
    pub replica: [u8; 8],
    /// The cell's members by roster, this device included.
    pub members: Vec<[u8; 8]>,
    /// Whether this device leads its cell.
    pub leading: bool,
    /// Whether it is linked with another member of its cell.
    pub linked: bool,
    /// Whether restarting now would do harm.
    pub busy: bool,
    /// Whether writing much to flash now would.
    pub keeps_time: bool,
    /// The members' turns as written in the cell's store: replica, value.
    pub turns: Vec<([u8; 8], Vec<u8>)>,
}

/// A member's turn, as written under `cell/dev/<replica>/update`:
/// `state[1] ‖ version[4] ‖ time[8] ‖ kind[4]`.
const READY: u8 = 1;
const RESTARTING: u8 = 2;
const CONFIRMED: u8 = 3;

/// The key of this device's turn.
pub(crate) fn turn_key(replica: &[u8; 8]) -> Vec<u8> {
    [crate::cluster::DEVICE_KEYS, replica, b"/update"].concat()
}

/// Which releases a member takes, in four bytes: those of a cell can be
/// different products on different chips, and then their versions have
/// nothing to do with one another.
fn kind(firmware: &Firmware) -> [u8; 4] {
    let key = release_key(firmware.chip, firmware.product);
    let mut out = [0; 4];
    out.copy_from_slice(&digest(&key)[..4]);
    out
}

struct Turn {
    state: u8,
    version: u32,
    /// When it was written, in Unix milliseconds.
    time: u64,
    kind: [u8; 4],
}

impl Turn {
    fn encode(&self) -> Vec<u8> {
        let mut out = alloc::vec![self.state];
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.time.to_be_bytes());
        out.extend_from_slice(&self.kind);
        out
    }

    fn read(value: &[u8]) -> Option<Turn> {
        let (state, rest) = value.split_first()?;
        let (version, rest) = rest.split_first_chunk()?;
        let (time, rest) = rest.split_first_chunk()?;
        Some(Turn {
            state: *state,
            version: u32::from_be_bytes(*version),
            time: u64::from_be_bytes(*time),
            kind: rest.try_into().ok()?,
        })
    }
}

/// The DHT key under which devices say they hold releases of `product` for
/// `chip`.
fn release_key(chip: Chip, product: Product) -> dht::Key {
    dht::key_of(&[b"release/".as_slice(), &[chip as u8], product.as_bytes()].concat())
}

/// The DHT key under which devices of a fleet say they hold its policy.
fn policy_key(fleet: hs_card::FleetId) -> dht::Key {
    dht::key_of(&[b"update-policy/".as_slice(), &fleet.0].concat())
}

/// What a DHT entry says: a device, which has to be the one that wrote it, the id of
/// what it holds, its version, and whether it is a beta.
fn holder(entry: &dht::Entry) -> Option<(Peer, [u8; 32], u64, bool)> {
    let holder = proto::Holder::decode(&entry.data)?;
    let peer = Peer::told(&holder.device?).filter(|peer| peer.identity.0 == entry.writer)?;
    Some((
        peer,
        holder.id.try_into().ok()?,
        holder.version,
        holder.beta,
    ))
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Pieces of `len` bytes, a kilobyte each.
fn pieces(len: usize) -> usize {
    len.div_ceil(CHUNK)
}

fn piece_of(bytes: &[u8], index: u32) -> Option<&[u8]> {
    let start = (index as usize).checked_mul(CHUNK)?;
    let piece = bytes.get(start..)?;
    (!piece.is_empty()).then(|| &piece[..piece.len().min(CHUNK)])
}

/// Something about a part of an object.
fn message(object: &[u8; 32], what: u8, index: u32, say: Say<'_>) -> Vec<u8> {
    let update = proto::Update {
        object,
        what: what.into(),
        index,
        say: Some(say),
    };
    hs_proto::within(PeerMessageSay::UPDATE, &update)
}

fn ask(object: &[u8; 32], what: u8, index: u32) -> Vec<u8> {
    message(object, what, index, Say::Ask)
}

/// The piece, or that it is not here.
fn answer(object: &[u8; 32], what: u8, index: u32, piece: Option<&[u8]>) -> Vec<u8> {
    message(object, what, index, piece.map_or(Say::None, Say::Piece))
}

impl Updates {
    pub(crate) fn new() -> Self {
        Self {
            firmware: None,
            running: None,
            staged: None,
            installing: None,
            refused: Vec::new(),
            policy: None,
            boot: None,
            trial_boots: 0,
            booted_at: None,
            fetch: Fetch::default(),
            serving: VecDeque::new(),
            next_tag: 0,
            next_look: None,
            looking: Vec::new(),
            candidate: None,
            policy_fetch: None,
            policy_arrived: None,
            me: None,
            ready_since: None,
            install_at: None,
            fleet: None,
            last_tick: 0,
            looked: 0,
            out: VecDeque::new(),
            actions: VecDeque::new(),
        }
    }

    pub(crate) fn poll(&mut self) -> Option<Out> {
        self.out.pop_front()
    }

    pub(crate) fn poll_action(&mut self) -> Option<crate::Action> {
        self.actions.pop_front()
    }

    fn persist(&mut self) {
        if !self.actions.contains(&crate::Action::PersistUpdates) {
            self.actions.push_back(crate::Action::PersistUpdates);
        }
    }

    fn tag(&mut self) -> u32 {
        self.next_tag = self.next_tag.wrapping_add(1);
        self.next_tag
    }

    // --- Set up and restored ---------------------------------------------

    pub(crate) fn set_firmware(&mut self, firmware: Firmware) {
        self.firmware = Some(firmware);
    }

    /// The version running.
    pub(crate) fn version(&self) -> u32 {
        let built = self.firmware.map_or(0, |f| f.version);
        match (&self.installing, self.boot) {
            (Some(installing), Some(Boot::OnTrial)) => installing.release.version,
            _ => self
                .running
                .as_ref()
                .map_or(built, |running| running.release.version.max(built)),
        }
    }

    /// What is kept in flash:
    ///
    /// ```text
    /// updates = 01 ‖ held running ‖ held staged ‖ held installing ‖ policy
    ///           ‖ trial boots[1] ‖ count[1] ‖ refused[32] × count
    /// held    = 00 | 01 ‖ record[2475] ‖ length[2] ‖ block hashes ‖ written[4]
    /// policy  = 00 | 01 ‖ policy[2442]
    /// ```
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = alloc::vec![1];
        for held in [&self.running, &self.staged, &self.installing] {
            match held {
                None => out.push(0),
                Some(held) => {
                    out.push(1);
                    held.encode(&mut out);
                }
            }
        }
        match &self.policy {
            None => out.push(0),
            Some((_, bytes)) => {
                out.push(1);
                out.extend_from_slice(bytes);
            }
        }
        out.push(self.trial_boots);
        out.push(self.refused.len() as u8);
        for id in &self.refused {
            out.extend_from_slice(id);
        }
        out
    }

    /// Takes back what [`Updates::to_bytes`] kept; the policy is checked
    /// against the fleet's key again.
    pub(crate) fn restore(&mut self, bytes: &[u8], fleet: Option<&FleetPublic>) -> bool {
        let Some((&1, mut rest)) = bytes.split_first() else {
            return false;
        };
        let mut held: [Option<Held>; 3] = [None, None, None];
        for slot in &mut held {
            let (&flag, after) = match rest.split_first() {
                Some(split) => split,
                None => return false,
            };
            rest = after;
            if flag == 1 {
                let Some((h, after)) = Held::decode(rest) else {
                    return false;
                };
                *slot = Some(h);
                rest = after;
            }
        }
        let Some((&flag, after)) = rest.split_first() else {
            return false;
        };
        rest = after;
        let mut policy = None;
        if flag == 1 {
            let Some((bytes, after)) = rest.split_at_checked(POLICY_LEN) else {
                return false;
            };
            rest = after;
            policy = fleet
                .and_then(|fleet| UpdatePolicy::verify(bytes, fleet))
                .map(|p| (p, bytes.to_vec()));
        }
        let Some((&trial_boots, after)) = rest.split_first() else {
            return false;
        };
        let Some((&count, after)) = after.split_first() else {
            return false;
        };
        let (ids, _) = after.as_chunks::<32>();
        let [running, staged, installing] = held;
        self.running = running;
        self.staged = staged;
        self.installing = installing;
        self.policy = policy;
        self.trial_boots = trial_boots;
        self.refused = ids.iter().take(usize::from(count)).copied().collect();
        true
    }

    /// What the platform says about the image it started, early in boot,
    /// after [`Updates::restore`].
    pub(crate) fn booted(&mut self, now: u64, boot: Boot) {
        self.boot = Some(boot);
        self.booted_at = Some(now);
        match (boot, &self.installing) {
            (Boot::OnTrial, Some(_)) => {
                self.trial_boots = self.trial_boots.saturating_add(1);
                self.persist();
                if self.trial_boots > TRIAL_BOOTS {
                    self.give_up_trial();
                }
            }
            (Boot::Confirmed, Some(installing)) => {
                // Back on the image before: the new one did not take.
                let id = installing.id();
                self.refuse(id);
                self.installing = None;
                self.trial_boots = 0;
                self.persist();
            }
            _ => {}
        }
    }

    fn refuse(&mut self, id: [u8; 32]) {
        if !self.refused.contains(&id) {
            if self.refused.len() >= 8 {
                self.refused.remove(0);
            }
            self.refused.push(id);
        }
    }

    fn give_up_trial(&mut self) {
        if let Some(installing) = self.installing.take() {
            let id = installing.id();
            self.refuse(id);
        }
        self.staged = None;
        self.trial_boots = 0;
        self.persist();
        self.actions.push_back(crate::Action::RollBack);
    }

    // --- Policy -----------------------------------------------------------

    fn policy(&self) -> UpdatePolicy {
        self.policy
            .as_ref()
            .map_or(UpdatePolicy::DEFAULT, |(policy, _)| *policy)
    }

    /// Takes a policy signed by the fleet's key, if newer.
    pub(crate) fn take_policy(&mut self, bytes: &[u8], fleet: &FleetPublic) -> bool {
        let Some(policy) = UpdatePolicy::verify(bytes, fleet) else {
            return false;
        };
        if self
            .policy
            .as_ref()
            .is_some_and(|(held, _)| held.serial >= policy.serial)
        {
            return true;
        }
        self.policy = Some((policy, bytes.to_vec()));
        self.persist();
        // A release now held back or no longer allowed is dropped.
        if let Some(staged) = &self.staged
            && !self.allowed(&staged.release)
        {
            self.staged = None;
            self.fetch = Fetch::default();
        }
        true
    }

    fn allowed(&self, release: &Release) -> bool {
        self.policy()
            .allows(release.version, release.channel == Channel::Beta)
    }

    // --- Taking a release -------------------------------------------------

    /// The newest version held, running or staged.
    fn newest(&self) -> u32 {
        self.staged
            .as_ref()
            .map_or(0, |staged| staged.release.version)
            .max(self.version())
    }

    /// Starts fetching the release with this signed record into the idle
    /// slot, from `sources` (none: a browser is handing it over).
    pub(crate) fn take_record(&mut self, record: &[u8], sources: Vec<Peer>) -> Result<(), Refused> {
        let firmware = self.firmware.ok_or(Refused::Off)?;
        let key = ReleasePublic::from_bytes(firmware.release_key).ok_or(Refused::Off)?;
        let release = Release::verify(record, &key).ok_or(Refused::BadRecord)?;
        if release.chip != firmware.chip
            || release.product != firmware.product
            || release.lowest > u16::from(crate::cluster::PROTOCOL_HIGHEST)
            || self.refused.contains(&release.id())
        {
            return Err(Refused::BadRecord);
        }
        if !self.allowed(&release) {
            return Err(Refused::NotAllowed);
        }
        if let Some(staged) = &self.staged
            && staged.id() == release.id()
        {
            self.fetch.sources.extend(sources);
            return Ok(());
        }
        if release.version <= self.newest() || self.installing.is_some() {
            return Err(Refused::NotNewer);
        }
        self.staged = Some(Held {
            record: record.to_vec(),
            release,
            blocks: Vec::new(),
            written: 0,
        });
        self.fetch = Fetch {
            sources,
            ..Fetch::default()
        };
        self.persist();
        Ok(())
    }

    /// What the fetch wants next, if anything: (what, index).
    fn wanted(&self) -> Vec<(u8, u32)> {
        let Some(staged) = &self.staged else {
            return Vec::new();
        };
        if staged.complete() {
            return Vec::new();
        }
        if staged.blocks.is_empty() {
            let count = pieces(32 * staged.release.block_count() as usize);
            return (0..count as u32)
                .filter(|i| {
                    self.fetch
                        .pieces
                        .get(*i as usize)
                        .is_none_or(Option::is_none)
                })
                .map(|i| (WHAT_BLOCKS, i))
                .collect();
        }
        let block = staged.written;
        if self.fetch.chunk_hashes.is_none() {
            return alloc::vec![(WHAT_CHUNK_HASHES, block)];
        }
        let first = block * BLOCK_CHUNKS as u32;
        let end = first + staged.release.chunks_in(block) as u32;
        (self.fetch.next_chunk.max(first)..end)
            .filter(|c| !self.fetch.ahead.iter().any(|(at, _)| at == c))
            .map(|c| (WHAT_CHUNK, c))
            .collect()
    }

    /// The next piece a browser should hand over; none when the release is
    /// complete.
    pub(crate) fn next_wanted(&self) -> Option<hs_proto::app::Wanted> {
        let wanted = self.wanted();
        wanted.first().map(|&(what, index)| hs_proto::app::Wanted {
            what: what.into(),
            index,
        })
    }

    /// A piece of the staged release, from anyone; `false` if it did not
    /// check out.
    pub(crate) fn take_piece(&mut self, what: u8, index: u32, bytes: &[u8]) -> bool {
        let Some(mut staged) = self.staged.take() else {
            return false;
        };
        let (taken, complete) = self.take_piece_into(&mut staged, what, index, bytes);
        let release = staged.release;
        self.staged = Some(staged);
        if complete {
            self.announce(release.chip, release.product);
        }
        taken
    }

    /// [`Updates::take_piece`], with the staged release out of `self`:
    /// whether it was taken, and whether that completed the release.
    fn take_piece_into(
        &mut self,
        staged: &mut Held,
        what: u8,
        index: u32,
        bytes: &[u8],
    ) -> (bool, bool) {
        self.fetch
            .asked
            .retain(|(w, i, _)| !(*w == what && *i == index));
        self.fetch.failures = 0;
        let release = staged.release;
        match what {
            WHAT_BLOCKS if staged.blocks.is_empty() => {
                let total = 32 * release.block_count() as usize;
                let count = pieces(total);
                let expected = (total - index as usize * CHUNK).min(CHUNK);
                if index as usize >= count || bytes.len() != expected {
                    return (false, false);
                }
                self.fetch.pieces.resize(count, None);
                self.fetch.pieces[index as usize] = Some(bytes.to_vec());
                if self.fetch.pieces.iter().all(Option::is_some) {
                    let all: Vec<u8> = self.fetch.pieces.drain(..).flatten().flatten().collect();
                    if !release.check_blocks(&all) {
                        // Some source lied: start the list again.
                        return (false, false);
                    }
                    staged.blocks = all;
                    self.persist();
                }
                (true, false)
            }
            WHAT_CHUNK_HASHES if index == staged.written && self.fetch.chunk_hashes.is_none() => {
                let block = index as usize;
                let expected = staged.blocks.get(32 * block..32 * block + 32);
                if bytes.len() != 32 * release.chunks_in(index)
                    || expected != Some(&block_hash(index, bytes)[..])
                {
                    return (false, false);
                }
                self.fetch.chunk_hashes = Some(bytes.to_vec());
                self.fetch.next_chunk = index * BLOCK_CHUNKS as u32;
                (true, false)
            }
            WHAT_CHUNK => {
                let Some(hashes) = &self.fetch.chunk_hashes else {
                    return (false, false);
                };
                let first = staged.written * BLOCK_CHUNKS as u32;
                let Some(at) = index.checked_sub(first).map(|at| at as usize) else {
                    return (false, false);
                };
                if at >= release.chunks_in(staged.written)
                    || index < self.fetch.next_chunk
                    || bytes.len() != release.chunk_len(index)
                    || hashes[32 * at..32 * at + 32] != chunk_hash(index, bytes)
                {
                    return (false, false);
                }
                if !self.fetch.ahead.iter().any(|(c, _)| *c == index) {
                    self.fetch.ahead.push((index, bytes.to_vec()));
                }
                // Written in order: flash is erased ahead of what is written.
                while let Some(position) = self
                    .fetch
                    .ahead
                    .iter()
                    .position(|(c, _)| *c == self.fetch.next_chunk)
                {
                    let (c, chunk) = self.fetch.ahead.swap_remove(position);
                    self.actions.push_back(crate::Action::WriteImage {
                        offset: c * CHUNK as u32,
                        bytes: chunk,
                    });
                    self.fetch.next_chunk += 1;
                }
                let end = first + release.chunks_in(staged.written) as u32;
                if self.fetch.next_chunk == end {
                    staged.written += 1;
                    self.fetch.chunk_hashes = None;
                    self.fetch.ahead.clear();
                    self.persist();
                    return (true, staged.complete());
                }
                (true, false)
            }
            _ => (false, false),
        }
    }

    // --- Serving others ----------------------------------------------------

    /// The release, held whole or in part, with this id, and its slot.
    fn holding(&self, object: &[u8; 32]) -> Option<(&Held, ImageSlot)> {
        let running = match (&self.installing, self.boot) {
            (Some(installing), Some(Boot::OnTrial)) => Some(installing),
            _ => self.running.as_ref(),
        };
        if let Some(running) = running
            && running.id() == *object
        {
            return Some((running, ImageSlot::Running));
        }
        match &self.staged {
            Some(staged) if staged.id() == *object && self.installing.is_none() => {
                Some((staged, ImageSlot::Idle))
            }
            _ => None,
        }
    }

    /// What a device of the fleet says about updates.
    pub(crate) fn receive(&mut self, from: Fingerprint, message: &[u8]) {
        let Some(update) = proto::Update::decode(message) else {
            return;
        };
        let (Ok(object), Ok(what)) = (update.object.try_into(), u8::try_from(update.what)) else {
            return;
        };
        let object: &[u8; 32] = object;
        let index = update.index;
        match update.say {
            Some(Say::Ask) => self.serve(from, *object, what, index),
            Some(Say::Piece(bytes)) => {
                let ours = self.staged.as_ref().is_some_and(|s| s.id() == *object);
                if what == WHAT_RECORD {
                    self.take_record_piece(object, index, bytes);
                } else if what == WHAT_POLICY {
                    self.take_policy_piece(object, index, bytes);
                } else if ours {
                    self.take_piece(what, index, bytes);
                }
            }
            Some(Say::None) => {
                // That source has no such piece: try another.
                self.fetch
                    .asked
                    .retain(|(w, i, _)| !(*w == what && *i == index));
                self.fetch.next_source = self.fetch.next_source.wrapping_add(1);
            }
            None => {}
        }
    }

    fn serve(&mut self, to: Fingerprint, object: [u8; 32], what: u8, index: u32) {
        let piece = match (what, self.holding(&object)) {
            (WHAT_POLICY, _) => match &self.policy {
                Some((_, bytes)) if digest(bytes) == object => piece_of(bytes, index),
                _ => None,
            },
            (WHAT_RECORD, Some((held, _))) => piece_of(&held.record, index),
            (WHAT_BLOCKS, Some((held, _))) => piece_of(&held.blocks, index),
            (WHAT_CHUNK_HASHES | WHAT_CHUNK, Some((held, slot))) => {
                let block = if what == WHAT_CHUNK {
                    index / BLOCK_CHUNKS as u32
                } else {
                    index
                };
                if block < held.written && self.serving.len() < SERVING_AT_MOST {
                    self.serving.push_back(Serving {
                        to,
                        object,
                        what,
                        index,
                        slot,
                        hashes: Vec::new(),
                        reading: None,
                    });
                    self.read_next();
                    return;
                }
                None
            }
            _ => None,
        };
        let reply = answer(&object, what, index, piece);
        self.out.push_back(Out::Reply(to, reply));
    }

    /// Asks the platform for the next read the first question served
    /// needs.
    fn read_next(&mut self) {
        let tag = self.tag();
        let Some(serving) = self.serving.front() else {
            return;
        };
        if serving.reading.is_some() {
            return;
        }
        let object = serving.object;
        let Some((held, _)) = self.holding(&object) else {
            self.serving.pop_front();
            return;
        };
        let release = held.release;
        let serving = self.serving.front_mut().expect("there");
        let chunk = match serving.what {
            WHAT_CHUNK => serving.index,
            _ => serving.index * BLOCK_CHUNKS as u32 + (serving.hashes.len() / 32) as u32,
        };
        serving.reading = Some(tag);
        self.actions.push_back(crate::Action::ReadImage {
            slot: serving.slot,
            offset: chunk * CHUNK as u32,
            len: release.chunk_len(chunk) as u32,
            tag,
        });
    }

    /// Bytes the platform read for [`crate::Action::ReadImage`].
    pub(crate) fn image_read(&mut self, tag: u32, bytes: &[u8]) {
        let Some(serving) = self.serving.front_mut() else {
            return;
        };
        if serving.reading != Some(tag) {
            return;
        }
        serving.reading = None;
        let object = serving.object;
        let Some((held, _)) = self.holding(&object) else {
            self.serving.pop_front();
            self.read_next();
            return;
        };
        let release = held.release;
        let serving = self.serving.front_mut().expect("there");
        match serving.what {
            WHAT_CHUNK => {
                let reply = answer(&object, WHAT_CHUNK, serving.index, Some(bytes));
                let to = serving.to;
                self.serving.pop_front();
                self.out.push_back(Out::Reply(to, reply));
            }
            _ => {
                let chunk =
                    serving.index * BLOCK_CHUNKS as u32 + (serving.hashes.len() / 32) as u32;
                serving.hashes.extend_from_slice(&chunk_hash(chunk, bytes));
                if serving.hashes.len() / 32 == release.chunks_in(serving.index) {
                    let reply = answer(
                        &object,
                        WHAT_CHUNK_HASHES,
                        serving.index,
                        Some(&serving.hashes),
                    );
                    let to = serving.to;
                    self.serving.pop_front();
                    self.out.push_back(Out::Reply(to, reply));
                }
            }
        }
        self.read_next();
    }

    // --- Policies from others ------------------------------------------------

    fn take_policy_piece(&mut self, object: &[u8; 32], index: u32, bytes: &[u8]) {
        let Some((want, pieces_so_far, _)) = &mut self.policy_fetch else {
            return;
        };
        if want != object || index as usize >= pieces(POLICY_LEN) || bytes.len() > CHUNK {
            return;
        }
        pieces_so_far.resize(pieces(POLICY_LEN), None);
        pieces_so_far[index as usize] = Some(bytes.to_vec());
        if pieces_so_far.iter().all(Option::is_some) {
            let all: Vec<u8> = pieces_so_far.drain(..).flatten().flatten().collect();
            self.policy_fetch = None;
            if digest(&all) == *object {
                self.policy_arrived = Some(all);
            }
        }
    }

    /// When [`Updates::tick`] next has something to do, in milliseconds
    /// since boot.
    pub(crate) fn next_due(&self) -> Option<u64> {
        self.firmware?;
        let busy = !self.fetch.asked.is_empty()
            || self.install_at.is_some()
            || self.ready_since.is_some()
            || (self.boot == Some(Boot::OnTrial) && self.installing.is_some())
            || self
                .staged
                .as_ref()
                // One that is whole waits for a moment to restart.
                .is_some_and(|s| s.complete() || !self.fetch.sources.is_empty())
            || self.candidate.is_some();
        let soon = self.booted_at.unwrap_or(0) + 500;
        match (busy, self.next_look) {
            (true, _) => Some(soon.max(self.last_tick + 500)),
            (false, Some(look)) => Some(look),
            (false, None) => None,
        }
    }

    /// A policy fetched whole from another device, to check.
    pub(crate) fn take_arrived_policy(&mut self) -> Option<Vec<u8>> {
        self.policy_arrived.take()
    }

    // --- Announcing and looking ------------------------------------------------

    /// Says in the DHT which release this device holds whole (the newest of
    /// the running and the staged one), and its fleet's policy.
    fn announce(&mut self, chip: Chip, product: Product) {
        let Some(me) = self.me.clone() else {
            return;
        };
        let running = match (&self.installing, self.boot) {
            (Some(installing), Some(Boot::OnTrial)) => Some(installing),
            _ => self.running.as_ref(),
        };
        let staged = self.staged.as_ref().filter(|staged| staged.complete());
        let newest = [running, staged]
            .into_iter()
            .flatten()
            .max_by_key(|held| held.release.version);
        if let Some(held) = newest {
            let data = proto::Holder {
                device: Some(me.tell()),
                id: &held.id(),
                version: held.release.version.into(),
                beta: held.release.channel == Channel::Beta,
            };
            let data = data.to_bytes();
            self.out
                .push_back(Out::Put(release_key(chip, product), data));
        }
        if let (Some((policy, bytes)), Some(fleet)) = (&self.policy, self.fleet) {
            let data = proto::Holder {
                device: Some(me.tell()),
                id: &digest(bytes),
                version: policy.serial,
                beta: false,
            };
            let data = data.to_bytes();
            self.out.push_back(Out::Put(policy_key(fleet), data));
        }
    }

    /// The entries a DHT lookup this asked for found.
    pub(crate) fn found(&mut self, tag: u32, entries: &[dht::Entry]) {
        let Some(at) = self.looking.iter().position(|(t, _)| *t == tag) else {
            return;
        };
        let (_, for_policy) = self.looking.swap_remove(at);
        if for_policy {
            let have = self.policy.as_ref().map_or(0, |(p, _)| p.serial);
            let mut best: Option<(u64, [u8; 32])> = None;
            let mut holders: Vec<(Peer, [u8; 32])> = Vec::new();
            for entry in entries {
                let Some((peer, id, serial, _)) = holder(entry) else {
                    continue;
                };
                holders.push((peer, id));
                if serial > have && best.is_none_or(|(b, _)| serial > b) {
                    best = Some((serial, id));
                }
            }
            if let Some((_, id)) = best {
                let sources = holders
                    .into_iter()
                    .filter(|(_, held)| *held == id)
                    .map(|(peer, _)| peer)
                    .collect();
                self.policy_fetch = Some((id, Vec::new(), sources));
            }
            return;
        }
        let newest = self.newest();
        let mut best: Option<(u32, [u8; 32])> = None;
        let mut holders: Vec<(Peer, [u8; 32])> = Vec::new();
        for entry in entries {
            let Some((peer, id, version, beta)) = holder(entry) else {
                continue;
            };
            let Ok(version) = u32::try_from(version) else {
                continue;
            };
            if self.refused.contains(&id) {
                continue;
            }
            holders.push((peer, id));
            if version > newest
                && self.policy().allows(version, beta)
                && best.is_none_or(|(b, _)| version > b)
            {
                best = Some((version, id));
            }
        }
        let Some((_, id)) = best else {
            // Nothing newer: but more holders of what is being fetched.
            if let Some(staged) = &self.staged {
                let id = staged.id();
                let more: Vec<Peer> = holders
                    .into_iter()
                    .filter(|(_, held)| *held == id)
                    .map(|(peer, _)| peer)
                    .collect();
                for peer in more {
                    if !self
                        .fetch
                        .sources
                        .iter()
                        .any(|s| s.identity == peer.identity)
                    {
                        self.fetch.sources.push(peer);
                    }
                }
                self.fetch.failures = 0;
            }
            return;
        };
        if self.installing.is_some() {
            return;
        }
        let sources: Vec<Peer> = holders
            .into_iter()
            .filter(|(_, held)| *held == id)
            .map(|(peer, _)| peer)
            .collect();
        self.fetch = Fetch {
            sources,
            ..Fetch::default()
        };
        self.candidate = Some((id, Vec::new()));
    }

    /// Sends `message` to the source whose turn it is.
    fn ask_source(&mut self, sources: &[Peer], message: Vec<u8>) -> bool {
        if sources.is_empty() {
            return false;
        }
        let at = self.fetch.next_source % sources.len();
        self.fetch.next_source = self.fetch.next_source.wrapping_add(1);
        self.out.push_back(Out::Send(sources[at].clone(), message));
        true
    }

    // --- Time ----------------------------------------------------------------

    /// Runs timers; returns this device's turn to write to the cell's
    /// store, if it changed.
    pub(crate) fn tick(&mut self, ctx: &Context) -> Option<Vec<u8>> {
        let firmware = self.firmware?;
        if ctx.me.is_some() {
            self.me.clone_from(&ctx.me);
        }
        self.fleet = ctx.fleet;
        let now = ctx.now;
        self.last_tick = now;
        let mut write = None;
        let kind = kind(&firmware);
        let turn = |state, version, time| {
            Turn {
                state,
                version,
                time,
                kind,
            }
            .encode()
        };

        // A new image on trial: confirm it, or go back.
        if let (Some(Boot::OnTrial), Some(installing), Some(booted)) =
            (self.boot, &self.installing, self.booted_at)
        {
            let alone = ctx.members.len() <= 1;
            if now >= booted + CONFIRM_AFTER && ctx.online && (alone || ctx.linked) {
                let version = installing.release.version;
                self.running = self.installing.take();
                self.boot = Some(Boot::Confirmed);
                self.trial_boots = 0;
                self.staged = None;
                self.fetch = Fetch::default();
                self.persist();
                self.actions.push_back(crate::Action::ConfirmImage);
                self.announce(firmware.chip, firmware.product);
                write = Some(turn(CONFIRMED, version, ctx.wall));
            } else if now >= booted + CONFIRM_WITHIN {
                self.give_up_trial();
                return None;
            }
        }

        // Looking, hourly, once in a fleet and on a network; and soon, when
        // another member of the cell says it has a newer version.
        if ctx.me.is_some() && ctx.fleet.is_some() {
            let newest = self.newest();
            let newer = ctx.turns.iter().any(|(replica, value)| {
                *replica != ctx.replica
                    && Turn::read(value).is_some_and(|t| t.kind == kind && t.version > newest)
            });
            if newer
                && self.candidate.is_none()
                && self.next_look.is_some_and(|look| look > now + LOOK_AGAIN)
                && now >= self.looked + LOOK_AGAIN
            {
                self.next_look = Some(now);
            }
            let due = *self.next_look.get_or_insert(now + LOOK_FIRST);
            if now >= due {
                self.next_look = Some(now + LOOK_EVERY);
                self.looked = now;
                self.announce(firmware.chip, firmware.product);
                let tag = self.tag();
                self.looking.push((tag, false));
                let key = release_key(firmware.chip, firmware.product);
                self.out.push_back(Out::Get(key, tag));
                if let Some(fleet) = ctx.fleet {
                    let tag = self.tag();
                    self.looking.push((tag, true));
                    self.out.push_back(Out::Get(policy_key(fleet), tag));
                }
            }
        }

        self.ask_pieces(now, ctx.keeps_time);

        // Taking turns to restart into a release fetched whole.
        let ready = !ctx.busy
            && self.installing.is_none()
            && self
                .staged
                .as_ref()
                .is_some_and(|staged| staged.complete() && self.allowed(&staged.release));
        if !ready {
            self.install_at = None;
            if self.ready_since.take().is_some() && self.installing.is_none() {
                // It has got something better to do than restart, for who knows
                // how long: the others need not wait for it.
                write = Some(turn(CONFIRMED, self.version(), ctx.wall));
            }
            return write;
        }
        let version = self.staged.as_ref().map_or(0, |s| s.release.version);
        if let Some(at) = self.install_at {
            if now >= at {
                self.install_at = None;
                self.installing = self.staged.take();
                self.trial_boots = 0;
                self.persist();
                self.actions.push_back(crate::Action::InstallImage);
            }
            return write;
        }
        if ctx.members.len() <= 1 {
            self.install_at = Some(now);
            return write;
        }
        let since = *self.ready_since.get_or_insert_with(|| {
            write = Some(turn(READY, version, ctx.wall));
            now
        });
        // Give the others a moment to hear that this one is ready.
        if now < since + 10_000 || write.is_some() {
            return write;
        }
        let others = || {
            ctx.turns
                .iter()
                .filter(|(replica, _)| *replica != ctx.replica && ctx.members.contains(replica))
                .filter_map(|(replica, value)| Some((*replica, Turn::read(value)?)))
        };
        let busy = others().any(|(_, turn)| {
            turn.state == RESTARTING && ctx.wall.saturating_sub(turn.time) < TURN_FOR
        });
        if busy {
            return write;
        }
        // The lowest ready member goes first; the leader goes last.
        let waiting: Vec<[u8; 8]> = others()
            .filter(|(_, turn)| {
                // One that was switched off while it waited is not waited for.
                turn.state == READY && ctx.wall.saturating_sub(turn.time) < LEADER_WAITS
            })
            .map(|(replica, _)| replica)
            .collect();
        let first = waiting.iter().all(|other| *other > ctx.replica);
        if !ctx.leading && !first {
            return write;
        }
        // The leader waits until every other member runs this version (or, if
        // it is another product, is not waiting to restart itself), or half an
        // hour has gone by (a member that never gets it does not
        // hold the cell back for ever).
        if ctx.leading {
            let behind = ctx
                .members
                .iter()
                .filter(|member| **member != ctx.replica)
                .any(|member| {
                    !ctx.turns.iter().any(|(replica, value)| {
                        replica == member
                            && Turn::read(value).is_some_and(|turn| {
                                turn.state == CONFIRMED
                                    && (turn.kind != kind || turn.version >= version)
                            })
                    })
                });
            if behind && now < since + LEADER_WAITS {
                return write;
            }
        }
        // Say so, and give it two seconds to reach the others.
        self.install_at = Some(now + 2_000);
        Some(turn(RESTARTING, version, ctx.wall))
    }

    /// Asks for what the fetch, the record of a release seen, or a policy
    /// seen, needs next; gives up on questions not answered in time.
    fn ask_pieces(&mut self, now: u64, keeps_time: bool) {
        let before = self.fetch.asked.len();
        self.fetch
            .asked
            .retain(|(_, _, at)| now < at + PIECE_WITHIN);
        if self.fetch.asked.len() < before {
            self.fetch.failures += 1;
        }
        let sources = self.fetch.sources.clone();
        if self.fetch.failures > 3 * sources.len().max(1) as u32 {
            // Nobody answers: wait for the next look.
            self.fetch.sources.clear();
            self.fetch.failures = 0;
            self.candidate = None;
            return;
        }
        if let Some((id, pieces_so_far)) = &self.candidate {
            let id = *id;
            let missing: Vec<u32> = (0..pieces(RECORD_LEN) as u32)
                .filter(|i| pieces_so_far.get(*i as usize).is_none_or(Option::is_none))
                .collect();
            for index in missing {
                if self.fetch.asked.len() >= WINDOW {
                    break;
                }
                if self
                    .fetch
                    .asked
                    .iter()
                    .any(|(w, i, _)| *w == WHAT_RECORD && *i == index)
                {
                    continue;
                }
                if self.ask_source(&sources, ask(&id, WHAT_RECORD, index)) {
                    self.fetch.asked.push((WHAT_RECORD, index, now));
                }
            }
            return;
        }
        if let Some((id, _, holders)) = &self.policy_fetch {
            let (id, holders) = (*id, holders.clone());
            for index in 0..pieces(POLICY_LEN) as u32 {
                if !holders.is_empty() {
                    let at = (index as usize + self.fetch.next_source) % holders.len();
                    self.out
                        .push_back(Out::Send(holders[at].clone(), ask(&id, WHAT_POLICY, index)));
                }
            }
            // Asked once; another look asks again if it did not come.
            self.policy_fetch = Some((id, Vec::new(), Vec::new()));
        }
        let Some(staged) = &self.staged else {
            return;
        };
        if keeps_time {
            // An image is much to write.
            return;
        }
        let id = staged.id();
        for (what, index) in self.wanted() {
            if self.fetch.asked.len() >= WINDOW {
                break;
            }
            if self
                .fetch
                .asked
                .iter()
                .any(|(w, i, _)| *w == what && *i == index)
            {
                continue;
            }
            if self.ask_source(&sources, ask(&id, what, index)) {
                self.fetch.asked.push((what, index, now));
            }
        }
    }

    /// A piece of a record seen in the DHT.
    fn take_record_piece(&mut self, object: &[u8; 32], index: u32, bytes: &[u8]) {
        let Some((id, pieces_so_far)) = &mut self.candidate else {
            return;
        };
        if id != object || index as usize >= pieces(RECORD_LEN) {
            return;
        }
        self.fetch
            .asked
            .retain(|(w, i, _)| !(*w == WHAT_RECORD && *i == index));
        pieces_so_far.resize(pieces(RECORD_LEN), None);
        pieces_so_far[index as usize] = Some(bytes.to_vec());
        if pieces_so_far.iter().all(Option::is_some) {
            let record: Vec<u8> = pieces_so_far.drain(..).flatten().flatten().collect();
            let id = *id;
            self.candidate = None;
            let sources = core::mem::take(&mut self.fetch.sources);
            let ok = Release::read(&record).is_some_and(|r| r.id() == id)
                && self.take_record(&record, sources.clone()).is_ok();
            if !ok {
                self.fetch.sources = sources;
            }
        }
    }

    /// What it stands at, for the app.
    pub(crate) fn status(&self) -> hs_proto::app::Updates {
        use hs_proto::app::{Updates, UpdatesState};

        let staged = self.staged.as_ref();
        let policy = self.policy();
        Updates {
            running: self.version(),
            staged: staged.map_or(0, |s| s.release.version),
            blocks_written: staged.map_or(0, |s| s.written),
            blocks: staged.map_or(0, |s| s.release.block_count()),
            state: if self.boot == Some(Boot::OnTrial) && self.installing.is_some() {
                UpdatesState::ON_TRIAL
            } else if staged.is_some_and(Held::complete) {
                UpdatesState::WAITING
            } else if staged.is_some() {
                UpdatesState::FETCHING
            } else {
                UpdatesState::IDLE
            },
            policy_serial: policy.serial,
            stable: policy.stable,
            beta: policy.beta,
            hold_at: policy.hold_at,
        }
    }
}
