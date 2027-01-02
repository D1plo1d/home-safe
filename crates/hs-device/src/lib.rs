//! Everything a Home Secure device does, with no I/O of its own.
//!
//! A [`Device`] is given what arrives (UDP packets, microphone samples, the
//! time) and asked what to send (UDP packets, speaker samples) and what to
//! do ([`Action`]s such as joining a network). The firmware for a chip and
//! the simulator used in tests are both thin shells around it, so what is
//! tested on a host is what runs on the device.
//!
//! Inside:
//!
//! - **First contact.** A sealed request gives the device its network, its
//!   name and its owner. It arrives as sound on the microphone, over
//!   Bluetooth, or over a Wi-Fi network the device makes itself, and the
//!   answer goes back the same way (`hs-provision`, `hs-modem`).
//! - **Connections.** QUIC, HTTP/3 and WebTransport, with the certificate
//!   the browser has pinned (`embedded-quic`, `hs-webtransport`, `hs-cert`).
//! - **The session.** Nothing is served until the user has been
//!   authenticated end to end (`hs-session`).
//! - **The app.** The device's own web app, sent to the browser on request,
//!   and the requests that app makes (see [`app`]).
//!
//! Two small helpers for the platform's network code live here too, because
//! they are protocol logic worth testing on a host: answering for the
//! device's name ([`mdns`]) and asking the time ([`sntp`]).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod access;
pub mod app;
mod audience;
mod claims;
mod cluster;
mod deeds;
#[cfg(feature = "files")]
mod depot;
#[cfg(feature = "files")]
mod files;
mod fleet;
mod holding;
mod hosting;
mod https;
#[cfg(feature = "nearby")]
mod introduce;
pub mod journal;
mod light;
mod lookup;
mod machine;
pub mod mdns;
mod meeting;
pub mod near;
mod own;
#[cfg(feature = "pictures")]
mod pictures;
mod provision;
#[cfg(feature = "records")]
mod records;
#[cfg(recovery)]
mod recovery;
pub mod sntp;
mod state;
#[cfg(feature = "tailscale")]
pub mod tailnet;
mod transport;
mod update;
#[cfg(vaults)]
mod vaults;
mod whereabouts;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use embedded_quic::{Config, Event, Identity};
use hs_cert::{Period, TransportSecret};
use hs_crypto::identity::{Fingerprint, IdentitySecret, PUBLIC_LEN};
use hs_crypto::kdf::sha256;
use hs_provision::{DeviceSecrets, PairingCode, ProvisionRequest, ReplySealer};

pub use access::{CAMERA, DATA, PROGRAMS, Permission, SHARE, SWITCH};
pub use cluster::{Address, MAX_PEERS, PEER_ALPN, Peer, PeerStatus};
pub use fleet::FLEET_BYTES;
pub use holding::Room;
pub use hs_access::{Asker, Here, People, Who};
pub use hs_card::FleetId;
pub use hs_cluster::shards::{self, Shelved};
pub use hs_cluster::wire::{MAX_KEY_LEN, MAX_VALUE_LEN};

/// The most bytes the shared store may take in its stored form
/// ([`Device::store_bytes`]), so that it fits a 4 kB sector of flash with
/// room to spare. A write that would pass it is refused.
pub const MAX_STORE_BYTES: usize = 3584;
pub use audience::Audience;
#[cfg(feature = "files")]
pub use depot::DepotRoom;
pub use embedded_quic::Instant;
#[cfg(feature = "files")]
pub use files::FileNaming;
#[cfg(feature = "pictures")]
pub use hs_film as film;
pub use hs_lookup::{Host, Lookup};
pub use hs_proto as proto;
pub use hs_provision::{Onboarding, ProvisionStatus, nearby};
pub use hs_release::{Channel, Chip, Product};
#[cfg(feature = "nearby")]
pub use introduce::VISIT_MS;
pub use journal::Flash;
pub use light::{AddressCode, Colour, Light, Showing};
#[cfg(feature = "pictures")]
pub use machine::Watched;
pub use machine::{
    Cell, Far, Fetch, FetchProblem, FileId, FileKey, FileProblem, FileRef, Files,
    MAX_MACHINE_EVENT, MAX_MACHINE_MESSAGE, MAX_MACHINE_REQUEST, Machine, Member, Offer, Outcome,
    Proposal, Setup, Standing, Version,
};
pub use own::{MAX_BRANCH_NAME, MAX_BRANCHES, MAX_ITEM_NAME, MAX_ITEM_VALUE, NotWritten, Write};
#[cfg(feature = "pictures")]
pub use pictures::MAX_PICTURE;
pub use provision::{AUDIO_RATE, Heard, Hearing};
pub use state::{Network, State};
pub use update::{Boot, Firmware, ImageSlot, Refused};
#[cfg(vaults)]
pub use vaults::VaultRoom;

use cluster::Cluster;
use provision::{Provisioning, Via};
use transport::{Conn, MAX_REMOTE_BIDI_STREAMS, MAX_REMOTE_UNI_STREAMS, Wt};

/// The UDP port a device listens on unless told otherwise: the port a
/// browser uses for `https://name.local/`.
pub const DEFAULT_PORT: u16 = 443;

/// How long a connection may take to authenticate before it is dropped.
const AUTHENTICATION_DEADLINE_MICROS: u64 = 10_000_000;

/// How long a connection that has asked for the device to be set up may
/// wait for the answer: longer than joining a network can take.
const SETUP_DEADLINE_MICROS: u64 = 60_000_000;

/// How long the device goes on offering its own Wi-Fi and Bluetooth after
/// it has been set up, so that its answer arrives.
const SETUP_LINGER_MICROS: u64 = 5_000_000;

/// How many different weeks' certificates the device will make for
/// connections over its own Wi-Fi while it does not know the date. Each
/// stays in memory until it restarts, and anyone near can ask.
const MAX_SETUP_PERIODS: usize = 8;

/// A device's name in the store and the election: the start of its
/// identity fingerprint.
fn replica(fingerprint: &Fingerprint) -> hs_cluster::Replica {
    hs_cluster::Replica(fingerprint.0[..8].try_into().expect("eight bytes"))
}

/// What a device speaks over QUIC: HTTP/3 (WebTransport) to browsers, and
/// its own short handshake to other devices of its cluster.
static ALPN: [&[u8]; 2] = [b"h3", cluster::PEER_ALPN];

/// Where the device stands with its network.
#[derive(Clone, Copy)]
enum Link {
    /// It knows of none.
    Down,
    /// It is trying one.
    Joining,
    /// It is on one.
    Up,
    /// The last one it tried did not work.
    Refused(ProvisionStatus),
}

/// How long after joining a network the light goes on telling a camera
/// the device's address, if no browser is let in sooner. Long enough for
/// somebody who has just set the device up, or just switched it on, to be
/// told to point a phone at it and to do so.
pub const TELLING_MS: u64 = 5 * 60 * 1000;

/// A beat of the provisioning music, which the light keeps time with:
/// four hits of the hi-hat.
const BEAT_MS: u64 = (hs_modem::score::HIT_S * hs_modem::score::BEAT_HITS as f32 * 1000.0) as u64;
/// How long the light says that something unusable was heard.
const STUMBLE_MS: u64 = 30_000;

/// Something the device needs its platform to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Join this network and announce this name. Report the outcome with
    /// [`Device::network_joined`] or [`Device::network_failed`].
    JoinNetwork(Network),
    /// Store [`Device::state`] (as [`State::to_bytes`]); it has changed.
    Persist,
    /// Drive the switched output.
    SetOutput(bool),
    /// Store [`Device::fleet_bytes`]: the device has joined a fleet, or
    /// left one (no bytes).
    PersistFleet,
    /// Store [`Device::access_bytes`]: who may do what has changed.
    PersistAccess,
    /// Store [`Device::recovery_bytes`]: what brings somebody back has changed.
    PersistRecovery,
    /// Store [`Device::revocations_bytes`]: a newer list has arrived.
    PersistRevocations,
    /// Store [`Device::store_bytes`]: the shared store has changed.
    PersistStore,
    /// Store the program on this channel ([`Device::program`]); it is new.
    #[cfg(feature = "programs")]
    StoreProgram(hs_programs::Channel),
    /// Look this DNS name up and give its IPv4 address to
    /// [`Device::resolved`]: the device has something to send its lookup
    /// server, and sends it itself, over its UDP socket.
    Resolve(alloc::string::String),
    /// Open a TCP connection for Tailscale (feature `tailscale`): to
    /// `ipv4` if given, otherwise to `host` looked up, at `port`. Report
    /// with [`Device::tcp_connected`] or [`Device::tcp_closed`]; then pass
    /// what arrives to [`Device::tcp_received`] and send what
    /// [`Device::poll_tcp`] gives.
    #[cfg(feature = "tailscale")]
    Connect {
        /// Which connection.
        conn: tailnet::TcpConn,
        /// Host name, for looking up and for nothing else.
        host: alloc::string::String,
        /// The address, if known.
        ipv4: Option<[u8; 4]>,
        /// The port.
        port: u16,
    },
    /// Close this TCP connection (feature `tailscale`).
    #[cfg(feature = "tailscale")]
    Close(tailnet::TcpConn),
    /// Write these bytes at this offset of the idle app slot, erasing each
    /// 4 kB sector before its first write (writes come in order).
    WriteImage {
        /// From the start of the slot.
        offset: u32,
        /// At most a kilobyte.
        bytes: Vec<u8>,
    },
    /// Read `len` bytes at `offset` of an app slot and hand them to
    /// [`Device::image_read`] with `tag`.
    ReadImage {
        /// Which slot.
        slot: ImageSlot,
        /// From the start of the slot.
        offset: u32,
        /// How many.
        len: u32,
        /// To hand back.
        tag: u32,
    },
    /// Boot the idle slot next, as a new image on trial, and restart.
    InstallImage,
    /// The running image works: keep it.
    ConfirmImage,
    /// The running image did not work: boot the other slot and restart.
    RollBack,
    /// Store [`Device::updates_bytes`].
    PersistUpdates,
    /// Save the device's own data with [`Device::save_data`]. Before
    /// anything is sent: it may say that something was written.
    #[cfg(feature = "branches")]
    SaveData,
    /// If there is an SD card, open the store on it with
    /// [`Device::card_key`] and say what is there with
    /// [`Device::card_opened`]. Without one, do nothing; none of the other
    /// card actions come then.
    OpenCard,
    /// The device has left its fleet: it has no more use for the card.
    CloseCard,
    /// Keep this on the card under `name`, in place of what is there. If
    /// there turns out to be less room, say so with [`Device::card_room`];
    /// if the card is gone, with [`Device::card_lost`].
    CardKeep {
        /// Under which name.
        name: Vec<u8>,
        /// To give back with the name when the card is next opened.
        note: Vec<u8>,
        /// What to keep.
        contents: Vec<u8>,
    },
    /// Take what is under this name off the card.
    CardForget(Vec<u8>),
    /// Hand what the card has under this name to [`Device::card_read`].
    CardRead(Vec<u8>),
}

/// What every connection shares.
pub(crate) struct Shared {
    /// Boxed: with the matrix it keeps, it is about 8 kB.
    identity: Box<IdentitySecret>,
    identity_public: Box<[u8; PUBLIC_LEN]>,
    fingerprint: Fingerprint,
    state: State,
    app: &'static [u8],
    app_hash: [u8; 32],
    entropy: fn(&mut [u8]),
    actions: VecDeque<Action>,
    /// The output changed and connections have not been told yet.
    output_changed: bool,
    /// The address and UDP port the device has on its network, once the
    /// platform has reported them.
    reachable: Option<([u8; 4], u16)>,
    /// The peers heard from recently, as of the last look.
    peers_up: Vec<Fingerprint>,
    /// Those of them that are reached by radio.
    peers_near: Vec<Fingerprint>,
    /// The platform can send to devices by radio, with no network between.
    radio: bool,
    /// A request it calls out for a new device near it.
    #[cfg(feature = "nearby")]
    calling: Option<introduce::Calling>,
    /// Its own Wi-Fi network while the owner's is gone, and what the password of that
    /// comes from.
    pub(crate) hosting: hosting::Hosting,
    backup_key: [u8; 32],
    /// The leader of the cluster as far as this device knows, and the
    /// election's term.
    leader: Option<Fingerprint>,
    term: u64,
    /// This device's copies of the data its fleet shares and the data its
    /// cell shares (keys starting `cell/`).
    stores: [hs_cluster::store::Store; cluster::SCOPES],
    /// Changes made here, to pass on to peers at once.
    outgoing: Vec<hs_cluster::store::Change>,
    /// When deletions were last looked at, to forget the old ones.
    tidied: u64,
    /// The fleet, if the owner has made this device part of one.
    fleet: Option<fleet::Fleet>,
    /// Who may do what here.
    pub(crate) desk: access::Desk,
    deeds: deeds::Deeds,
    /// What people have left here for when they have lost all their phones.
    #[cfg(recovery)]
    pub(crate) recoveries: recovery::Recoveries,
    pub(crate) meetings: meeting::Meetings,
    pub(crate) whereabouts: whereabouts::Whereabouts,
    /// Updates over the air.
    pub(crate) updates: update::Updates,
    /// Its part in the data the fleet's devices keep: its own, and what it
    /// holds for others.
    pub(crate) holding: holding::Holding,
    /// Handing out the cell's jobs, while this device leads it.
    claims: claims::Claims,
    /// This device's transport key, raw (X ‖ Y), as cards name it.
    transport_public: [u8; 64],
    /// The store changed: browsers are to be told.
    store_changed: bool,
    /// Telling the lookup server where the device is.
    publishing: lookup::Publishing,
    /// The wall clock in milliseconds as of the last event, or zero if the
    /// device does not know the time. What changes to the store are
    /// stamped with.
    wall_millis: u64,
    /// What the device is, beyond a switched output.
    machine: Option<Box<dyn Machine>>,
    /// Where the app is that its QR code leads to, and what the machine was told last of
    /// being set up: whether there was a link, and what the light said.
    app_address: String,
    told_setup: Option<(bool, Showing)>,
    /// When the machine is to be told the time of day next.
    tell_clock: u64,
    /// The browser whose request is being answered wants to watch, under this key, or no
    /// longer.
    #[cfg(feature = "pictures")]
    pub(crate) watch: Option<Option<[u8; 32]>>,
    #[cfg(feature = "pictures")]
    purse: pictures::Purse,
    /// The cell as the machine was last told of it, and when to look next.
    cell: Option<Cell>,
    cell_look: u64,
    /// Files the machine shares with those of other devices.
    #[cfg(feature = "files")]
    sharing: files::Sharing,
    /// Logs of people's vaults that it keeps for them.
    #[cfg(vaults)]
    pub(crate) vaults: vaults::Vaults,
    /// What the cell's machines agree on.
    #[cfg(feature = "records")]
    pub(crate) records: records::Records,
    /// The owner gave this device a roster: it is to be passed on.
    pub(crate) new_roster: bool,
    /// The fleet it was in is not its own any more, and the links with its devices are to go.
    pub(crate) left: bool,
    #[cfg(feature = "programs")]
    programs: hs_programs::Programs,
    /// The Tailscale node, while Tailscale is on.
    #[cfg(feature = "tailscale")]
    tailnet: Option<tailnet::Tailnet>,
    /// Its keys, from the root secret.
    #[cfg(feature = "tailscale")]
    tailnet_keys: hs_tailnet::node::Keys,
    /// Logging out: drop the node once it has stopped, or at this time.
    #[cfg(feature = "tailscale")]
    leaving: Option<u64>,
    /// Milliseconds as of the last event.
    now_ms: u64,
    /// Roots given for tests, kept for a node made later.
    #[cfg(feature = "tailscale")]
    tailnet_test_roots: Vec<u8>,
}

fn no_stores(me: &Fingerprint) -> [hs_cluster::store::Store; cluster::SCOPES] {
    core::array::from_fn(|_| {
        hs_cluster::store::Store::new(hs_cluster::Replica(
            me.0[..8].try_into().expect("eight bytes"),
        ))
    })
}

impl Shared {
    /// Out of its fleet: what the devices there share stays with them, and this one has nothing
    /// more to do with them. Otherwise it would take that along to those of its next fleet.
    fn leave_others(&mut self) {
        self.stores = no_stores(&self.fingerprint);
        self.outgoing.clear();
        self.state.peers.clear();
        self.left = true;
        self.actions.push_back(Action::PersistStore);
        self.actions.push_back(Action::Persist);
    }

    /// Whether this device may use its radio to reach the others of its cell.
    pub(crate) fn uses_radio(&self) -> bool {
        cfg!(feature = "nearby") && self.radio && !self.state.radio_off && self.fleet.is_some()
    }

    /// Whether there is any way to other devices.
    pub(crate) fn connected(&self) -> bool {
        self.reachable.is_some() || self.uses_radio()
    }

    /// Asks the platform to save the device's own data, if there is
    /// something to.
    pub(crate) fn save_own(&mut self) {
        #[cfg(feature = "branches")]
        {
            #[allow(unused_mut)]
            let mut asks = self.holding.asks_to_save();
            #[cfg(feature = "records")]
            {
                asks |= self.records.asks_to_save();
            }
            if asks {
                self.actions.push_back(Action::SaveData);
            }
        }
    }

    fn set_output(&mut self, on: bool) {
        if self.state.output != on {
            self.state.output = on;
            self.actions.push_back(Action::SetOutput(on));
            self.actions.push_back(Action::Persist);
            self.output_changed = true;
            self.deeds.switched(on);
        }
    }
}

/// Puts the members of a group in order. There are sixteen at most, and the library's way is
/// for many: it takes 20 kB of flash.
fn sort_few<T: Ord>(all: &mut [T]) {
    for end in 1..all.len() {
        for at in (0..end).rev() {
            if all[at] <= all[at + 1] {
                break;
            }
            all.swap(at, at + 1);
        }
    }
}

struct Slot<A> {
    peer: A,
    conn: Box<Conn>,
    wt: Wt,
    /// The handshake with another device of the cluster, when that is what
    /// this connection is for.
    link: Option<cluster::Handshake>,
    /// The request to the lookup server, when that is what this connection
    /// is for.
    upload: Option<https::Exchange>,
    /// Over the device's own Wi-Fi, to set it up.
    setup: bool,
    /// When an unauthenticated connection is given up on.
    deadline: Instant,
}

/// Who votes for a leader.
#[derive(PartialEq, Eq)]
struct Electorate {
    members: Vec<hs_cluster::Replica>,
    /// The one of them that has two votes, if one has.
    casting: Option<hs_cluster::Replica>,
    /// What this rests on, if they have agreed on it themselves (`records`).
    era: Option<hs_cluster::ledger::Era>,
}

/// A device. `A` is whatever the platform uses for a peer's address.
pub struct Device<A> {
    shared: Shared,
    secrets: DeviceSecrets,
    transport: TransportSecret,
    tls: Option<(Period, &'static Config<'static>)>,
    /// The key all its certificates are for, once needed.
    tls_identity: Option<&'static Identity>,
    /// Certificates for connections over its own Wi-Fi, by week.
    setup_tls: Vec<(Period, &'static Config<'static>)>,
    /// Until when the device goes on offering its own Wi-Fi and Bluetooth,
    /// having just been set up.
    lingering: Option<Instant>,
    /// The next ticket for a request on a stream.
    tickets: u32,
    slots: Vec<Slot<A>>,
    max_connections: usize,
    /// Boxed: listening needs about 5 kB.
    provisioning: Box<Provisioning>,
    /// The request that came by radio, from a device near it.
    #[cfg(feature = "nearby")]
    taken: introduce::Taken,
    listening: bool,
    /// A moment at which the time of day was known.
    clock: Option<(Instant, u64)>,
    link: Link,
    /// The music the light keeps time with: when its first beat was, and
    /// when it will be over.
    music: Option<(Instant, Instant)>,
    /// When something unusable was last heard, and which kind. The light
    /// says so for a while afterwards.
    stumbled: Option<(Instant, Showing)>,
    /// Since when the light has been telling a camera the device's address,
    /// while it is.
    telling: Option<Instant>,
    /// The other devices of its cluster, while it runs.
    cluster: Cluster<A>,
    /// Which channel its radio is on while there is no network.
    tuner: near::Tuner,
    /// Its part in choosing the cluster's leader, and the members it was
    /// made for.
    election: Option<(hs_cluster::election::Election, Electorate)>,
}

/// The device's identity and its public half as bytes, on the heap. A
/// function of its own, never merged into [`Device::new`]: what it needs on
/// the way would otherwise lie under the key generation it calls, which
/// takes most of a small chip's stack.
#[inline(never)]
fn expand_identity(secrets: &DeviceSecrets) -> (Box<IdentitySecret>, Box<[u8; PUBLIC_LEN]>) {
    let identity = Box::new(secrets.identity());
    let public = Box::new(identity.public().to_bytes());
    (identity, public)
}

/// Where the app is that sets devices up, unless
/// [`Device::set_app_address`] says otherwise.
pub const DEFAULT_APP_ADDRESS: &str = "https://d1plo1d.github.io/home-safe/";

impl<A: Address> Device<A> {
    /// Brings a device up.
    ///
    /// - `root` is the device's root secret, generated once and kept in
    ///   encrypted flash.
    /// - `stored` is what [`State::to_bytes`] last produced, if anything.
    /// - `web_app` is the web app this device serves to browsers.
    /// - `entropy` fills a buffer from the hardware random number generator.
    /// - `max_connections` bounds memory: each connection is about 110 kB.
    pub fn new(
        root: &[u8; 32],
        stored: Option<&[u8]>,
        web_app: &'static [u8],
        entropy: fn(&mut [u8]),
        max_connections: usize,
    ) -> Self {
        let secrets = DeviceSecrets::from_root(root);
        let (identity, identity_public) = expand_identity(&secrets);
        let fingerprint = secrets.pairing_code().identity;
        let state = stored.and_then(State::from_bytes).unwrap_or_default();
        #[allow(unused_mut)]
        let mut device = Self {
            listening: state.users.is_empty(),
            // A device that knows a network is on its way back to it.
            link: if state.network.is_some() {
                Link::Joining
            } else {
                Link::Down
            },
            music: None,
            stumbled: None,
            telling: None,
            shared: Shared {
                fingerprint,
                identity_public,
                identity,
                state,
                app: web_app,
                app_hash: sha256(&[web_app]),
                entropy,
                actions: VecDeque::new(),
                output_changed: false,
                reachable: None,
                peers_up: Vec::new(),
                peers_near: Vec::new(),
                radio: false,
                #[cfg(feature = "nearby")]
                calling: None,
                hosting: hosting::Hosting::default(),
                backup_key: *secrets.backup_key(),
                stores: no_stores(&fingerprint),
                outgoing: Vec::new(),
                tidied: 0,
                fleet: None,
                updates: update::Updates::new(),
                holding: holding::Holding::new(root, fingerprint, entropy),
                claims: claims::Claims::default(),
                transport_public: secrets.transport().public().0,
                leader: None,
                term: 0,
                store_changed: false,
                publishing: lookup::Publishing::default(),
                wall_millis: 0,
                machine: None,
                app_address: DEFAULT_APP_ADDRESS.into(),
                told_setup: None,
                tell_clock: 0,
                #[cfg(feature = "pictures")]
                watch: None,
                #[cfg(feature = "pictures")]
                purse: pictures::Purse::default(),
                cell: None,
                cell_look: 0,
                #[cfg(feature = "files")]
                sharing: files::Sharing::default(),
                #[cfg(vaults)]
                vaults: vaults::Vaults::default(),
                #[cfg(feature = "records")]
                records: records::Records::new(fingerprint),
                new_roster: false,
                left: false,
                desk: access::Desk::default(),
                deeds: deeds::Deeds::default(),
                #[cfg(recovery)]
                recoveries: recovery::Recoveries::default(),
                meetings: meeting::Meetings::new(max_connections > 1),
                whereabouts: whereabouts::Whereabouts::default(),
                #[cfg(feature = "programs")]
                programs: hs_programs::Programs::new(),
                #[cfg(feature = "tailscale")]
                tailnet: None,
                #[cfg(feature = "tailscale")]
                tailnet_keys: tailnet::keys(root),
                #[cfg(feature = "tailscale")]
                leaving: None,
                now_ms: 0,
                #[cfg(feature = "tailscale")]
                tailnet_test_roots: Vec::new(),
            },
            transport: secrets.transport(),
            secrets,
            tls: None,
            tls_identity: None,
            setup_tls: Vec::new(),
            lingering: None,
            tickets: 0,
            slots: Vec::new(),
            max_connections,
            cluster: Cluster::new(),
            tuner: near::Tuner::new(fingerprint.0[16..20].try_into().expect("four bytes")),
            election: None,
            provisioning: Provisioning::new(),
            #[cfg(feature = "nearby")]
            taken: introduce::Taken::default(),
            clock: None,
        };
        #[cfg(feature = "tailscale")]
        tailnet::start(&mut device.shared);
        device
    }

    /// Says how this device can be set up: which of a microphone, Wi-Fi of
    /// its own and Bluetooth the platform has. The pairing code carries it.
    /// Sound alone unless this is called. Call it before
    /// [`Device::pairing_code`].
    pub fn set_onboarding(&mut self, ways: Onboarding) {
        self.secrets.set_onboarding(ways);
        self.shared.told_setup = None;
    }

    /// Has the device's QR code lead to the app at another address than
    /// [`DEFAULT_APP_ADDRESS`].
    pub fn set_app_address(&mut self, address: &str) {
        self.shared.app_address = address.into();
        self.shared.told_setup = None;
    }

    /// What to draw as this device's QR code: a link to the app, with the
    /// [pairing code](Device::pairing_code) where no web server is told of it.
    pub fn setup_link(&self) -> String {
        let code = self.secrets.pairing_code().to_text();
        alloc::format!("{}#{}", self.shared.app_address, code.as_str())
    }

    /// The same without what it takes to set the device up, so that it can be shown to anybody,
    /// also once the device has an owner: it says only how to know this device. With it and their
    /// backup code somebody comes back who has lost all their phones.
    pub fn link_back(&self) -> String {
        let code = self.secrets.pairing_code().without_secret().to_text();
        alloc::format!("{}#{}", self.shared.app_address, code.as_str())
    }

    /// What the device calls itself while it waits to be set up: its Wi-Fi
    /// network's name and its Bluetooth name.
    pub fn local_name(&self) -> [u8; nearby::LOCAL_NAME_LEN] {
        nearby::local_name(&self.shared.fingerprint)
    }

    /// Whether the platform should be offering the device's own Wi-Fi and
    /// Bluetooth now: while it listens for a request, and for a moment
    /// after one has worked, so that the answer arrives.
    pub fn offers_setup(&self, now: Instant) -> bool {
        self.listening || self.lingering.is_some_and(|until| now < until)
    }

    /// Says that the platform can send to devices by radio, with no network
    /// between them: it sends what [`Device::poll_udp`] has for a
    /// [radio's address](Address::radio) there, and hands what it receives
    /// that way to [`Device::handle_udp`]. It then has to say when the network
    /// is gone ([`Device::network_lost`]) and to go where [`Device::tune`]
    /// says. Needs the feature `nearby`.
    pub fn set_radio(&mut self, radio: bool) {
        self.shared.radio = radio;
    }

    /// The channel the access point of the network just joined is on.
    pub fn on_channel(&mut self, channel: u8) {
        self.tuner.on(channel);
        self.cluster.channel = channel;
    }

    /// The channel the radio has to be on now, to be asked for often (every
    /// 20 ms or so) while the device is on no network and is not joining one.
    /// `None`: it does not matter.
    pub fn tune(&mut self, now: Instant) -> Option<u8> {
        if self.shared.reachable.is_some() || !self.shared.uses_radio() {
            return None;
        }
        let shared = &self.shared;
        let mut met = shared
            .fleet
            .as_ref()
            .map_or_else(Default::default, |fleet| {
                let (me, peers) = (&shared.fingerprint, &shared.state.peers);
                self.cluster.met(now, me, peers, fleet)
            });
        // The others come to it.
        if let Some(channel) = shared.hosting.channel {
            self.cluster.channel = channel;
            return Some(channel);
        }
        met.busy = self.slots.iter().any(|slot| slot.peer.radio().is_some());
        let (channel, came) = self.tuner.tune(now, met);
        self.cluster.channel = channel;
        if came {
            self.cluster.call_now(now);
        }
        Some(channel)
    }

    /// How many devices are reached by radio at the moment. While there are
    /// some, looking for the network again takes the radio away from them: it
    /// is better done less often.
    pub fn near(&self, now: Instant) -> usize {
        self.cluster.near(now).len()
    }

    /// The pairing code to show as this device's QR code.
    pub fn pairing_code(&self) -> &PairingCode {
        self.secrets.pairing_code()
    }

    /// What the device would store.
    pub fn state(&self) -> &State {
        &self.shared.state
    }

    /// Puts back a program that was stored before a restart. Call it for
    /// each stored program before anything else; the device then follows
    /// the channel it followed before. Returns whether the program was
    /// accepted.
    #[cfg(feature = "programs")]
    pub fn restore_program(&mut self, channel: hs_programs::Channel, wasm: &[u8]) -> bool {
        let installed = self.shared.programs.install(channel, wasm.to_vec()).is_ok();
        if self.shared.state.beta {
            // Fails until the beta program has been put back; that is fine.
            let _ = self.shared.programs.follow(hs_programs::Channel::Beta);
        }
        installed
    }

    /// The program installed on a channel, for storing.
    #[cfg(feature = "programs")]
    pub fn program(&self, channel: hs_programs::Channel) -> Option<&[u8]> {
        self.shared.programs.bytes(channel)
    }

    /// Answers a request as if an authenticated browser had sent it.
    ///
    /// This is what the transport calls once a connection has proved who
    /// it is. It is public so that a platform can offer the same requests
    /// over something it trusts by other means, such as a serial console,
    /// and so that tests can reach the handler without a network. It does
    /// no authentication of its own, and acts for the owner.
    pub fn request(&mut self, request: &[u8]) -> Vec<u8> {
        let owner = self.shared.state.users.first().copied();
        self.request_from(owner.as_ref(), request)
    }

    /// The same, for a request that is not in bytes yet: what a product asks of
    /// the device it is in. The answer is a [`proto::app::Answer`].
    pub fn ask(&mut self, ask: proto::app::RequestAsk<'_>) -> Vec<u8> {
        let request = proto::app::Request { ask: Some(ask) };
        self.request(&proto::Message::to_bytes(&request))
    }

    /// The same as [`Device::request`], for a given user (who must be one the device has let in
    /// for the answer to mean anything), or for nobody.
    pub fn request_from(&mut self, user: Option<&Fingerprint>, request: &[u8]) -> Vec<u8> {
        let reply = match app::handle(&mut self.shared, user, request) {
            app::Reply::Bytes(bytes) => bytes,
            app::Reply::App(mut bytes) => {
                bytes.extend_from_slice(self.shared.app);
                bytes
            }
        };
        self.announce_output();
        // A request may have started or fed an update.
        while let Some(action) = self.shared.updates.poll_action() {
            self.shared.actions.push_back(action);
        }
        reply
    }

    /// Whether whoever opens a session with this identity is let in now.
    pub fn lets_in(&self, who: &Fingerprint) -> bool {
        self.shared.caller(who).is_some()
    }

    /// The next thing the platform should do, if anything.
    pub fn poll_action(&mut self) -> Option<Action> {
        #[cfg(feature = "tailscale")]
        if let Some(action) = tailnet::poll_action(&mut self.shared) {
            return Some(action);
        }
        self.shared.actions.pop_front()
    }

    /// Tells the device the time of day, from a network time source. The
    /// device cannot accept connections until it knows the time, because
    /// its certificate is chosen by date.
    pub fn set_unix_time(&mut self, now: Instant, unix_seconds: u64) {
        self.clock = Some((now, unix_seconds));
        self.shared.wall_millis = self.wall_millis(now);
        self.shared.now_ms = now.as_micros() / 1000;
        self.shared.tell_clock = 0;
    }

    /// The time of day, if the device knows it.
    pub fn unix_time(&self, now: Instant) -> Option<u64> {
        let (then, unix) = self.clock?;
        Some(unix + now.as_micros().saturating_sub(then.as_micros()) / 1_000_000)
    }

    /// The wall clock in milliseconds, or zero if the time is not known.
    fn wall_millis(&self, now: Instant) -> u64 {
        self.clock.map_or(0, |(then, unix)| {
            unix * 1000 + now.as_micros().saturating_sub(then.as_micros()) / 1000
        })
    }

    /// The shared store as bytes, to keep in flash when
    /// [`Action::PersistStore`] asks. At most [`MAX_STORE_BYTES`].
    pub fn store_bytes(&self) -> Vec<u8> {
        // length[2] ‖ store, for each scope but the last; then the last.
        let mut out = Vec::new();
        let last = self.shared.stores.len() - 1;
        for (scope, store) in self.shared.stores.iter().enumerate() {
            let bytes = store.to_bytes();
            if scope != last {
                out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            }
            out.extend_from_slice(&bytes);
        }
        out
    }

    /// The fleet's key and this device's card, to keep in flash when
    /// [`Action::PersistFleet`] asks; empty when the device has left its
    /// fleet. At most [`fleet::FLEET_BYTES`].
    pub fn fleet_bytes(&self) -> Vec<u8> {
        self.shared
            .fleet
            .as_ref()
            .map_or_else(Vec::new, fleet::Fleet::to_bytes)
    }

    /// Puts back what [`Device::fleet_bytes`] gave. Returns whether the
    /// bytes were a fleet with a good card for this device.
    pub fn restore_fleet(&mut self, bytes: &[u8]) -> bool {
        let shared = &mut self.shared;
        shared.fleet = fleet::Fleet::from_bytes(
            bytes,
            &shared.fingerprint,
            &shared.transport_public,
            shared.holding.signer(),
        );
        shared
            .desk
            .settle(&shared.fingerprint, shared.fleet.as_ref());
        shared.fleet.is_some()
    }

    /// Who may do what here, to keep in flash when [`Action::PersistAccess`] asks; empty if
    /// the device is in no fleet.
    pub fn access_bytes(&self) -> Vec<u8> {
        let people = self.shared.desk.people();
        people.map_or_else(Vec::new, |people| people.borrow().to_bytes())
    }

    /// Puts back what [`Device::access_bytes`] gave, after [`Device::restore_fleet`]. Returns
    /// whether it was of this fleet.
    pub fn restore_access(&mut self, bytes: &[u8]) -> bool {
        let people = self.shared.desk.people();
        people.is_some_and(|people| people.borrow_mut().restore(bytes))
    }

    /// What people have left for when they have lost all their phones, to keep in flash when
    /// [`Action::PersistRecovery`] asks: some 2 kB for each of them. Nothing where there is no room
    /// for that (`build.rs`).
    pub fn recovery_bytes(&self) -> Vec<u8> {
        #[cfg(recovery)]
        return self.shared.recoveries.to_bytes();
        #[cfg(not(recovery))]
        Vec::new()
    }

    /// Puts back what [`Device::recovery_bytes`] gave. Returns whether it was that.
    pub fn restore_recovery(&mut self, bytes: &[u8]) -> bool {
        #[cfg(recovery)]
        if let Some(recoveries) = recovery::Recoveries::from_bytes(bytes) {
            self.shared.recoveries = recoveries;
            return true;
        }
        let _ = bytes;
        false
    }

    /// The fleet this device belongs to and its cell in it, if any.
    pub fn fleet(&self) -> Option<(hs_card::FleetId, u16)> {
        let fleet = self.shared.fleet.as_ref()?;
        Some((fleet.public.id(), fleet.card.cell))
    }

    /// How many devices of its fleet this device keeps links with, besides
    /// its cell's members: at most five, however large the fleet.
    pub fn fleet_links(&self) -> usize {
        self.cluster.fleet_links()
    }

    /// The newest list of revocations, to keep in flash when
    /// [`Action::PersistRevocations`] asks.
    pub fn revocations_bytes(&self) -> Vec<u8> {
        self.shared
            .fleet
            .as_ref()
            .and_then(|fleet| fleet.revocations_bytes.clone())
            .unwrap_or_default()
    }

    /// Sets what the firmware is, which turns updates on: its chip, its
    /// version, and the release key it trusts.
    pub fn set_firmware(&mut self, firmware: Firmware) {
        self.shared.updates.set_firmware(firmware);
    }

    /// What [`Action::PersistUpdates`] asks to store.
    pub fn updates_bytes(&self) -> Vec<u8> {
        self.shared.updates.to_bytes()
    }

    /// Takes back what [`Device::updates_bytes`] gave, after
    /// [`Device::restore_fleet`] (the fleet's policy is checked again).
    pub fn restore_updates(&mut self, bytes: &[u8]) -> bool {
        let fleet = self.shared.fleet.as_ref().map(|fleet| &fleet.public);
        self.shared.updates.restore(bytes, fleet)
    }

    /// Tells the device whether the image it runs is confirmed or new, at
    /// boot, after [`Device::restore_updates`].
    pub fn booted(&mut self, now: Instant, boot: Boot) {
        self.shared.updates.booted(now.as_micros() / 1000, boot);
        self.carry_updates(now);
    }

    /// The bytes read for [`Action::ReadImage`].
    pub fn image_read(&mut self, now: Instant, tag: u32, bytes: &[u8]) {
        self.shared.updates.image_read(tag, bytes);
        self.carry_updates(now);
    }

    /// The version of the firmware running.
    pub fn firmware_version(&self) -> u32 {
        self.shared.updates.version()
    }

    /// Sets how much the device keeps for others of its fleet, before
    /// anything else is done with it. [`Room::DEFAULT`] unless set.
    pub fn set_room(&mut self, room: Room) {
        self.shared.holding.set_room(room);
    }

    /// What the store on an SD card is to be sealed with; `None`: the
    /// device is in no fleet and has no use for one. It differs from
    /// device to device and from fleet to fleet.
    pub fn card_key(&self) -> Option<hs_crypto::kdf::SymmetricKey> {
        self.shared.holding.card_key()
    }

    /// What the machine's files on an SD card are to be sealed with
    /// ([`Machine::files`]). It differs from device to device.
    pub fn files_key(&self) -> hs_crypto::kdf::SymmetricKey {
        self.shared.holding.files_key()
    }

    /// The card is open, after [`Action::OpenCard`] or because one was put
    /// in: it has `room` bytes, and this is on it.
    pub fn card_opened(&mut self, now: Instant, room: usize, found: Vec<Shelved>) {
        self.shared
            .holding
            .card_opened(now.as_micros() / 1000, room, found);
        self.carry_holding(now);
    }

    /// The card has only this much room after all; the device takes what is
    /// too much off it.
    pub fn card_room(&mut self, now: Instant, room: usize) {
        if let Some(shards) = self.shared.holding.shards() {
            shards.shelf_room(room);
        }
        self.carry_holding(now);
    }

    /// The card was taken out, or no longer works. The device goes on with
    /// what it has in memory.
    pub fn card_lost(&mut self, now: Instant) {
        if let Some(shards) = self.shared.holding.shards() {
            shards.unshelve(now.as_micros() / 1000);
        }
        self.carry_holding(now);
    }

    /// What [`Action::CardRead`] asked for; `None`: it is not there.
    pub fn card_read(&mut self, now: Instant, name: &[u8], contents: Option<Vec<u8>>) {
        if let Some(shards) = self.shared.holding.shards() {
            shards.fetched(now.as_micros() / 1000, name, contents);
        }
        self.carry_holding(now);
    }

    /// This device's part in keeping its fleet's data, to look at. `None`:
    /// it is in no fleet. After changing anything there, call
    /// [`Device::handle_timeout`].
    #[cfg(feature = "branches")]
    pub fn shards(&mut self) -> Option<&mut shards::Shards> {
        self.shared.holding.shards()
    }

    /// The fingerprint of the key this device signs its data with, which
    /// its card has to name for other devices to take that data; zeros if
    /// this firmware writes none.
    pub fn signer(&self) -> [u8; 32] {
        self.shared.holding.signer().unwrap_or_default()
    }

    /// Gives the device somewhere to keep data of its own, and reads back
    /// what is there. Call it before anything else; without it, the device
    /// keeps none and refuses to be given any.
    #[cfg(feature = "branches")]
    pub fn restore_data(&mut self, flash: &mut impl Flash) {
        #[cfg(feature = "records")]
        {
            let Shared {
                holding, records, ..
            } = &mut self.shared;
            holding.restore(flash, |kind, body| records.restore(kind, body));
            records.restored();
        }
        #[cfg(not(feature = "records"))]
        self.shared.holding.restore(flash, |_, _| {});
    }

    /// Saves the device's own data, when [`Action::SaveData`] asks, in the
    /// flash it was restored from. Returns whether it worked; if not, the
    /// device asks again later.
    #[cfg(feature = "branches")]
    pub fn save_data(&mut self, now: Instant, flash: &mut impl Flash) -> bool {
        let ms = now.as_micros() / 1000;
        #[cfg(feature = "records")]
        {
            let Shared {
                holding, records, ..
            } = &mut self.shared;
            let done = holding.save(ms, flash, records.changes(), records.all());
            // If not, the platform is asked again.
            if done {
                records.saved();
            }
            // What waited for this can go out now.
            self.carry_records(now);
            done
        }
        #[cfg(not(feature = "records"))]
        {
            let (more, all) = (Some(Vec::new()), core::iter::empty());
            self.shared.holding.save(ms, flash, more, all)
        }
    }

    /// Tells the device how to find out how many bytes of heap are free, so
    /// that it signs its data only when there is room to: that takes about
    /// 34 kB for a moment.
    #[cfg(feature = "branches")]
    pub fn set_spare(&mut self, spare: fn() -> usize) {
        self.shared.holding.set_spare(spare);
    }

    /// Writes to the device's own data, as the app does with a request.
    #[cfg(feature = "branches")]
    pub fn write(&mut self, write: Write) -> Result<(), NotWritten> {
        let result = self.shared.holding.write(write, self.shared.fleet.as_ref());
        self.shared.save_own();
        result
    }

    /// Writes what the machine has to.
    fn write_for_machine(&mut self) {
        #[cfg(feature = "branches")]
        if self.shared.holding.keeps_own() {
            // A bound, in case it never runs out.
            for _ in 0..4 {
                let Some(write) = self.shared.machine.as_mut().and_then(|m| m.write()) else {
                    return;
                };
                let outcome = self.write(write);
                if let Some(machine) = &mut self.shared.machine {
                    machine.written(outcome);
                }
            }
        }
    }

    /// Runs the timers of the data the fleet's devices keep.
    fn tend_holding(&mut self, now: Instant) {
        self.write_for_machine();
        let (ms, shared) = (now.as_micros() / 1000, &mut self.shared);
        shared.holding.tend(ms, shared.fleet.as_ref());
        shared
            .holding
            .tick(ms, shared.wall_millis, shared.fleet.as_ref());
        #[cfg(feature = "branches")]
        shared.holding.tend_keys(ms, &self.cluster.up(now));
        shared.save_own();
        self.carry_holding(now);
    }

    /// Carries what holding wants sent, looked up and done.
    fn carry_holding(&mut self, now: Instant) {
        let ms = now.as_micros() / 1000;
        for (tag, nodes) in core::mem::take(&mut self.cluster.nearest) {
            self.shared.holding.found(ms, tag, nodes);
        }
        {
            let shared = &mut self.shared;
            shared
                .holding
                .pump(ms, shared.wall_millis, shared.fleet.as_ref());
        }
        while let Some(out) = self.shared.holding.poll() {
            match out {
                holding::Out::Send(peer, message) => self.cluster.send_to(now, &peer, message),
                holding::Out::Reply(peer, message) => self.cluster.send(&peer, &message),
                holding::Out::Find(key, tag) => self.cluster.dht_find(now, key, tag),
            }
        }
        while let Some(action) = self.shared.holding.poll_action() {
            self.shared.actions.push_back(action);
        }
    }

    /// Runs the updates' timers and carries what they want done.
    fn tend_updates(&mut self, now: Instant) {
        let shared = &self.shared;
        let me = match (&shared.fleet, shared.reachable) {
            (Some(fleet), Some(_)) => Some(cluster::me_again(shared, fleet)),
            _ => None,
        };
        let replica: [u8; 8] = shared.fingerprint.0[..8].try_into().expect("eight bytes");
        let members: Vec<[u8; 8]> = shared
            .fleet
            .as_ref()
            .and_then(|fleet| fleet.roster.as_ref())
            .map(|roster| roster.members.iter().map(|m| m.0).collect())
            .unwrap_or_default();
        let linked = shared
            .peers_up
            .iter()
            .any(|peer| peer.0[..8] != replica && members.iter().any(|m| m[..] == peer.0[..8]));
        let turns = members
            .iter()
            .filter_map(|m| {
                let key = update::turn_key(m);
                let value = shared.stores[cluster::scope_of(&key)].get(&key)?;
                Some((*m, value.to_vec()))
            })
            .collect();
        let ctx = update::Context {
            now: now.as_micros() / 1000,
            wall: shared.wall_millis,
            me,
            online: shared.reachable.is_some(),
            fleet: shared.fleet.as_ref().map(|fleet| fleet.public.id()),
            replica,
            members,
            leading: shared.leader == Some(shared.fingerprint),
            linked,
            busy: shared.machine.as_ref().is_some_and(|m| m.busy()),
            keeps_time: shared.machine.as_ref().is_some_and(|m| m.keeps_time()),
            turns,
        };
        if let Some(value) = self.shared.updates.tick(&ctx) {
            let key = update::turn_key(&replica);
            let wall = self.shared.wall_millis;
            let change = self.shared.stores[cluster::scope_of(&key)].set(wall, &key, &value);
            self.shared.outgoing.push(change);
            self.shared.store_changed = true;
            self.shared.actions.push_back(Action::PersistStore);
        }
        self.carry_updates(now);
    }

    /// Cuts the links of a fleet that it has left, before anything more is heard or said there.
    fn leave_others(&mut self) {
        if core::mem::take(&mut self.shared.left) {
            self.cluster.leave_others();
        }
    }

    /// Looks up where devices are that somebody asks for.
    fn carry_whereabouts(&mut self, now: Instant) {
        let shared = &mut self.shared;
        if let Some(fleet) = &shared.fleet
            && let Some((cell, tag)) = shared.whereabouts.begin()
        {
            let key = cluster::cell_key(fleet.public.id(), cell);
            self.cluster.dht_get(now, key, tag);
        }
        if let Some(tag) = shared.whereabouts.late(now.as_micros() / 1000) {
            let entries = self.cluster.so_far(tag);
            shared.whereabouts.found(tag, entries, false);
        }
    }

    /// Carries what updates want sent, looked up and done.
    fn carry_updates(&mut self, now: Instant) {
        for (tag, entries) in core::mem::take(&mut self.cluster.tagged_found) {
            if tag & whereabouts::TAG != 0 {
                self.shared.whereabouts.found(tag, &entries, true);
                continue;
            }
            self.shared.updates.found(tag, &entries);
        }
        if let Some(policy) = self.shared.updates.take_arrived_policy()
            && let Some(fleet) = &self.shared.fleet
        {
            let public = fleet.public.clone();
            self.shared.updates.take_policy(&policy, &public);
        }
        let me = self.shared.fingerprint;
        let wall = self.shared.wall_millis;
        while let Some(out) = self.shared.updates.poll() {
            match out {
                update::Out::Send(peer, message) => self.cluster.send_to(now, &peer, message),
                update::Out::Reply(peer, message) => self.cluster.send(&peer, &message),
                update::Out::Get(key, tag) => self.cluster.dht_get(now, key, tag),
                update::Out::Put(key, data) => {
                    self.cluster
                        .dht_put(now, &me, wall, key, data, update::ANNOUNCE_TTL)
                }
            }
        }
        while let Some(action) = self.shared.updates.poll_action() {
            self.shared.actions.push_back(action);
        }
    }

    /// Puts back what [`Device::revocations_bytes`] gave, after
    /// [`Device::restore_fleet`]. Returns whether it was a list of the
    /// fleet.
    pub fn restore_revocations(&mut self, bytes: &[u8]) -> bool {
        self.shared
            .fleet
            .as_mut()
            .is_some_and(|fleet| fleet.revoke(bytes))
    }

    /// Puts back the shared store [`Device::store_bytes`] gave. Returns
    /// whether the bytes were a store.
    pub fn restore_store(&mut self, bytes: &[u8]) -> bool {
        let replica = hs_cluster::Replica(
            self.shared.fingerprint.0[..8]
                .try_into()
                .expect("eight bytes"),
        );
        use hs_cluster::store::Store;
        let mut stores = Vec::new();
        let mut rest = bytes;
        let last = self.shared.stores.len() - 1;
        for scope in 0..=last {
            let this = if scope == last {
                core::mem::take(&mut rest)
            } else {
                let Some((len, tail)) = rest.split_first_chunk::<2>() else {
                    return false;
                };
                let Some((this, tail)) =
                    tail.split_at_checked(usize::from(u16::from_be_bytes(*len)))
                else {
                    return false;
                };
                rest = tail;
                this
            };
            match Store::from_bytes(replica, this) {
                Some(store) => stores.push(store),
                None => return false,
            }
        }
        match stores.try_into() {
            Ok(stores) => {
                self.shared.stores = stores;
                true
            }
            Err(_) => false,
        }
    }

    /// Whether the device is listening for a provisioning request. It does
    /// from new until it has an owner.
    pub fn is_listening(&self) -> bool {
        self.listening
    }

    /// Starts or stops listening for a provisioning request, for a
    /// platform with a button that puts the device back into that mode.
    pub fn set_listening(&mut self, listening: bool) {
        self.listening = listening;
    }

    /// Sets the switched output from the device's side, as a physical
    /// button would. Connected browsers are told.
    pub fn set_output(&mut self, on: bool) {
        self.shared.set_output(on);
        self.announce_output();
    }

    /// Says whether the device has a speaker. One that has answers a
    /// request aloud as well as with its light; one that has not (the
    /// usual case) is found by the browser on the network.
    pub fn set_speaker(&mut self, speaker: bool) {
        self.provisioning.speaker = speaker;
    }

    /// What the status light should show now. Ask often (every 20 ms is
    /// plenty): the patterns are made of time.
    pub fn light(&self, now: Instant) -> Light {
        let ms = now.as_micros() / 1000;
        if let Some((since, showing)) = self.stumbled
            && now.since(since) < STUMBLE_MS * 1000
        {
            return Light::at(showing, now.since(since) / 1000);
        }
        if let Some((first_beat, over)) = self.music
            && now < over
        {
            return Light::at(Showing::Hearing, now.since(first_beat) / 1000 % BEAT_MS);
        }
        let showing = match self.link {
            Link::Joining => Showing::Joining,
            Link::Refused(ProvisionStatus::AuthenticationFailed) => Showing::WrongPassword,
            Link::Refused(_) => Showing::NetworkNotFound,
            Link::Up if !self.listening => match (self.telling, self.shared.reachable) {
                (Some(since), Some((ipv4, port))) if now.since(since) < TELLING_MS * 1000 => {
                    let code = AddressCode::new(ipv4, port);
                    return Light::address(&code, now.since(since) / 1000);
                }
                _ => Showing::Online,
            },
            Link::Up | Link::Down => Showing::Waiting,
        };
        Light::at(showing, ms)
    }

    /// Feeds microphone samples at [`AUDIO_RATE`]. `now` is when the last
    /// of them was heard.
    pub fn push_audio(&mut self, now: Instant, samples: &[i16]) {
        if !self.listening {
            return;
        }
        let before = self.provisioning.heard();
        let finishing = self.provisioning.asker_is_finishing();
        let heard = self.provisioning.hear(&self.secrets, samples);
        let micros = |samples: usize| samples as u64 * 1_000_000 / u64::from(AUDIO_RATE);

        // Keep time with a request while it is arriving: its first hit was
        // this long ago, and a beat is four hits. Once it has arrived the
        // light has something else to say (joining, or what was wrong),
        // and says it at once, though the music has an ending still to play.
        self.music = self.provisioning.frame_position().map(|position| {
            let first_beat = Instant::from_micros(now.as_micros().saturating_sub(micros(position)));
            (first_beat, now.add_us(BEAT_MS * 1000))
        });
        if self.music.is_some() && !finishing {
            // A new attempt: whatever the light was saying about the last
            // one is over.
            self.stumbled = None;
        }
        // Something that could not be used: say so, and stop keeping time.
        let after = self.provisioning.heard();
        if after.not_for_this_device != before.not_for_this_device {
            self.stumble(now, Showing::NotForThisDevice);
        } else if finishing {
            // One ending in sixty or so sounds like another beginning for a
            // moment. The light has what came of the request to say.
            self.music = None;
        } else if (after.false_starts, after.damaged) != (before.false_starts, before.damaged) {
            self.stumble(now, Showing::Garbled);
        }

        if let Some((request, sealer)) = heard {
            self.take_request(now, request, sealer, Via::Sound);
        }
    }

    /// Takes a value written to the Bluetooth characteristic
    /// [`nearby::BLUETOOTH_REQUEST`]. `false` means it is refused, which
    /// the platform reports as a failed write: the device is not listening,
    /// or the request was not for it.
    pub fn bluetooth_write(&mut self, now: Instant, value: &[u8]) -> bool {
        if !self.listening {
            return false;
        }
        match self.provisioning.assemble(value) {
            Ok(Some(frame)) => self.take_frame(now, &frame, Via::Bluetooth),
            Ok(None) => true,
            Err(_) => false,
        }
    }

    /// The next notification to send from [`nearby::BLUETOOTH_REPLY`].
    pub fn poll_bluetooth(&mut self) -> Option<Vec<u8>> {
        self.provisioning.notifications.pop_front()
    }

    /// Takes a sealed request that arrived whole. Returns whether it was
    /// for this device.
    fn take_frame(&mut self, now: Instant, frame: &[u8], via: Via) -> bool {
        match self.provisioning.open(&self.secrets, frame) {
            Some((request, sealer)) => {
                self.stumbled = None;
                self.take_request(now, request, sealer, via);
                true
            }
            None => {
                self.stumble(now, Showing::NotForThisDevice);
                false
            }
        }
    }

    /// Acts on a request sealed for this device, however it came.
    fn take_request(
        &mut self,
        now: Instant,
        request: ProvisionRequest,
        mut sealer: ReplySealer,
        via: Via,
    ) {
        // A device belongs to its first owner until it is reset.
        if self
            .shared
            .state
            .users
            .first()
            .is_some_and(|owner| *owner != request.owner)
        {
            let status = ProvisionStatus::AlreadyOwned;
            self.provisioning
                .answer(&mut sealer, via, &status, self.shared.entropy);
            self.stumble(now, Showing::NotForThisDevice);
            return;
        }
        // The request carries the time. Never move the clock backwards on
        // the strength of one, since an old request could be played again.
        if self
            .unix_time(now)
            .is_none_or(|known| known < request.unix_time)
        {
            self.set_unix_time(now, request.unix_time);
        }
        self.shared.actions.push_back(Action::JoinNetwork(Network {
            ssid: request.ssid,
            secret: request.wifi_secret.clone(),
            hostname: request.hostname,
        }));
        self.provisioning.pending = Some((request, sealer, via));
        self.link = Link::Joining;
    }

    /// Something was heard that could not be used.
    fn stumble(&mut self, now: Instant, showing: Showing) {
        self.music = None;
        self.stumbled = Some((now, showing));
    }

    /// Takes speaker samples at [`AUDIO_RATE`]. Returns how many were
    /// written; zero means silence.
    pub fn poll_audio(&mut self, out: &mut [i16]) -> usize {
        self.provisioning.play(out)
    }

    /// What the device's ear is doing right now.
    pub fn hearing(&self) -> Hearing {
        if self.listening {
            self.provisioning.hearing()
        } else {
            Hearing::Off
        }
    }

    /// What has been heard since the device started, as counts.
    pub fn heard(&self) -> Heard {
        self.provisioning.heard()
    }

    /// True while the device has more of an answer to play.
    pub fn speaking(&self) -> bool {
        self.provisioning.speaking()
    }

    /// Reports that the device is on its network, with the address and UDP
    /// port it can be reached at there.
    ///
    /// Call it when the network asked for by [`Action::JoinNetwork`] has
    /// been joined, and again whenever the device joins the network it
    /// already knows: after a restart, after losing the network, and when
    /// its address changes. Browsers that connect are told the latest
    /// ([`RequestAsk::Addresses`](hs_proto::app::RequestAsk::Addresses)), which is how they find the device next
    /// time.
    ///
    /// From `now` the light tells a camera the address, until a browser has
    /// been let in or [`TELLING_MS`] have passed.
    pub fn network_joined(&mut self, now: Instant, ipv4: [u8; 4], port: u16) {
        self.link = Link::Up;
        if self.shared.reachable.replace((ipv4, port)) != Some((ipv4, port)) {
            self.cluster.moved();
        }
        self.see_ways(now);
        #[cfg(feature = "tailscale")]
        if let Some(tn) = self.shared.tailnet.as_mut() {
            tn.node.set_lan(ipv4, port);
        }
        self.telling = Some(now);
        let Some((request, mut sealer, via)) = self.provisioning.pending.take() else {
            return;
        };
        let state = &mut self.shared.state;
        state.network = Some(Network {
            ssid: request.ssid,
            secret: request.wifi_secret,
            hostname: request.hostname,
        });
        if state.users.is_empty() {
            state.users.push(request.owner);
        }
        // A lookup with the request replaces the one the device had; a
        // request without one leaves it be.
        if request.lookup.is_some() {
            state.lookup = request.lookup;
            state.published.clear();
            self.shared.publishing.now();
        }
        self.shared.actions.push_back(Action::Persist);
        self.listening = false;
        self.lingering = Some(now.add_us(SETUP_LINGER_MICROS));
        let status = ProvisionStatus::Joined { ipv4, port };
        self.provisioning
            .answer(&mut sealer, via, &status, self.shared.entropy);
    }

    /// Reports that the device is off its network: it did not leave, but the
    /// network is gone or out of reach. The platform goes on trying to join it.
    pub fn network_lost(&mut self, now: Instant) {
        if self.shared.reachable.take().is_none() {
            return;
        }
        self.link = Link::Joining;
        self.telling = None;
        // Nothing more comes of what was connected through it, and
        // connections are few.
        for slot in &mut self.slots {
            if !slot.setup && slot.peer.radio().is_none() {
                slot.conn.close(now, 0, "the network is gone");
                if let Some(peer) = slot.link.as_ref().and_then(|link| link.dialled()) {
                    self.cluster.dial_gave_way(&peer, now);
                }
            }
        }
        self.see_ways(now);
    }

    /// Tells the cluster which ways there are to other devices.
    fn see_ways(&mut self, now: Instant) {
        let shared = &self.shared;
        self.cluster
            .ways(now, shared.reachable.is_some(), shared.uses_radio());
    }

    /// Reports that the network could not be joined, and why. The device
    /// says so with its light (and over sound, if it has a speaker) and
    /// keeps listening.
    pub fn network_failed(&mut self, status: ProvisionStatus) {
        self.link = Link::Refused(status);
        if let Some((_, mut sealer, via)) = self.provisioning.pending.take() {
            self.provisioning
                .answer(&mut sealer, via, &status, self.shared.entropy);
        }
    }

    /// Answers [`Action::Resolve`]: the name's IPv4 address, or `None` if it
    /// has none or could not be looked up.
    pub fn resolved(&mut self, now: Instant, name: &str, ipv4: Option<[u8; 4]>) {
        lookup::resolved(&mut self.shared, now, name, ipv4);
        self.tend_upload(now);
    }

    /// Opens a connection for the request to the lookup server, if one is
    /// ready and a connection is free. A browser comes first: the request
    /// waits for a free connection until its time is up.
    fn tend_upload(&mut self, now: Instant) {
        if self.slots.len() >= self.max_connections {
            return;
        }
        let Some((ipv4, port, config, exchange)) = lookup::ready(&mut self.shared) else {
            return;
        };
        let Some(to) = A::from_ipv4(ipv4, port) else {
            lookup::sent(&mut self.shared, now, None);
            return;
        };
        let mut conn = Conn::new_boxed();
        if conn.connect(config, now, self.shared.entropy).is_err() {
            lookup::sent(&mut self.shared, now, None);
            return;
        }
        self.slots.push(Slot {
            peer: to,
            conn,
            wt: Wt::new(),
            link: None,
            upload: Some(exchange),
            setup: false,
            deadline: Instant::from_micros(now.as_micros() + lookup::ATTEMPT_MICROS),
        });
    }

    /// How many connections are open.
    pub fn connections(&self) -> usize {
        self.slots.len()
    }

    /// This week's TLS configuration, made on first use each week.
    fn tls(&mut self, now: Instant) -> Option<&'static Config<'static>> {
        let period = Period::at(self.unix_time(now)?);
        if let Some((current, config)) = self.tls
            && current == period
        {
            return Some(config);
        }
        let config = self.tls_for(period)?;
        self.tls = Some((period, config));
        Some(config)
    }

    /// The TLS configuration for a connection over the device's own Wi-Fi,
    /// made to the port that asks for `period`'s certificate.
    fn setup_tls(&mut self, now: Instant, period: Period) -> Option<&'static Config<'static>> {
        // The device's clock can be behind (it may have been unplugged for
        // months) but not ahead, so a week long past is not a browser's.
        if self
            .unix_time(now)
            .is_some_and(|unix| period.0 + 1 < Period::at(unix).0)
        {
            return None;
        }
        if let Some((_, config)) = self.setup_tls.iter().find(|(made, _)| *made == period) {
            return Some(config);
        }
        if self.setup_tls.len() >= MAX_SETUP_PERIODS {
            return None;
        }
        let config = self.tls_for(period)?;
        self.setup_tls.push((period, config));
        Some(config)
    }

    fn tls_for(&mut self, period: Period) -> Option<&'static Config<'static>> {
        // A connection borrows its configuration for as long as it lives,
        // and connections outlive the week they started in. Each week's
        // configuration (under 1 kB) is therefore never freed.
        let identity = match self.tls_identity {
            Some(identity) => identity,
            None => {
                let identity = Identity::from_p256_secret(self.transport.expose())?;
                let identity: &'static Identity = Box::leak(Box::new(identity));
                self.tls_identity = Some(identity);
                identity
            }
        };
        let certificate = hs_cert::certificate(&self.transport.public(), period);
        let certificate: &'static [u8] = Box::leak(certificate.as_der().into());
        let mut config = Config::new(&ALPN);
        config.identity = Some(identity);
        config.x509_certificate = Some(certificate);
        // A browser refuses to connect at all unless it may open its three
        // HTTP/3 unidirectional streams.
        config.max_remote_uni_streams = MAX_REMOTE_UNI_STREAMS;
        config.max_remote_bidi_streams = MAX_REMOTE_BIDI_STREAMS;
        Some(Box::leak(Box::new(config)))
    }

    /// Handles a UDP packet that arrived on the device's port, or one that
    /// came by radio ([`Device::set_radio`]). The packet is decrypted in place.
    pub fn handle_udp(&mut self, now: Instant, from: A, packet: &mut [u8]) {
        self.shared.wall_millis = self.wall_millis(now);
        self.shared.now_ms = now.as_micros() / 1000;
        #[cfg(feature = "tailscale")]
        if self.shared.tailnet.is_some() && tailnet::is_tailnet_packet(packet) {
            if let Some(address) = from.ipv4() {
                let entropy = self.shared.entropy;
                let now_ms = tailnet::millis(now);
                self.shared.now_ms = now_ms;
                if let Some(tn) = self.shared.tailnet.as_mut() {
                    tn.with(now_ms, |node, sink| {
                        node.udp(now_ms, address, packet, &mut |b| entropy(b), sink)
                    });
                }
                self.tailnet_inner(now);
            }
            return;
        }
        #[cfg(feature = "nearby")]
        if from.radio().is_some() && packet.first() == Some(&introduce::FIRST) {
            if self.shared.radio {
                self.introduction(now, packet);
            }
            return;
        }
        if from.radio().is_some() && !self.shared.uses_radio() {
            return;
        }
        // A sealed message from another device of the cluster.
        if packet.first() == Some(&0) {
            let me = self.shared.fingerprint;
            self.shared.wall_millis = self.wall_millis(now);
            self.shared.now_ms = now.as_micros() / 1000;
            self.leave_others();
            let received = self.cluster.receive(
                now,
                &me,
                &self.shared.state.peers,
                self.shared.fleet.as_ref(),
                &mut self.shared.stores,
                self.shared.wall_millis,
                from,
                packet,
            );
            // Broadcast has already passed the news on.
            if !received.news.is_empty() {
                self.cluster.greet_held(now);
                self.shared.store_changed = true;
                self.shared.actions.push_back(Action::PersistStore);
                self.announce_store();
            }
            if !received.acks.is_empty() {
                let mut claims = core::mem::take(&mut self.shared.claims);
                for (peer, key, time) in &received.acks {
                    claims.acked(&self.shared, *peer, key, *time);
                }
                self.shared.claims = claims;
            }
            if let Some((peer, vote)) = received.election {
                self.vote(now, peer, vote);
            }
            if let Some(roster) = received.roster
                && let Some(fleet) = &mut self.shared.fleet
                && fleet.take_roster(&roster)
            {
                self.shared.actions.push_back(Action::PersistFleet);
                self.roster_changed(now);
            }
            #[cfg(feature = "nearby")]
            {
                if let Some((peer, hint, request)) = received.introduce {
                    self.asked_by(peer, hint, &request);
                }
                if let Some((id, answer)) = received.introduced {
                    self.told_by(id, &answer);
                }
            }
            if let Some((peer, message)) = received.machine
                && let Some(machine) = &mut self.shared.machine
            {
                let from = peer.0[..8].try_into().expect("eight bytes");
                machine.hear(from, &message);
            }
            #[cfg(feature = "far")]
            if let Some((peer, message)) = received.far
                && let Some(machine) = &mut self.shared.machine
            {
                let from = peer.0[..8].try_into().expect("eight bytes");
                machine.hear_far(from, &message);
            }
            #[cfg(feature = "records")]
            if let Some((peer, packet)) = received.records {
                let shared = &mut self.shared;
                let fleet = shared.fleet.as_ref();
                shared.records.receive(peer, &packet, fleet, shared.entropy);
                self.carry_records(now);
            }
            #[cfg(feature = "files")]
            if let Some((peer, message)) = received.files {
                let ms = now.as_micros() / 1000;
                let shared = &mut self.shared;
                let far = shared.fleet.as_ref().is_none_or(|f| !f.in_cell(&peer));
                let mut none = machine::NoMachine;
                let machine = shared.machine.as_deref_mut().unwrap_or(&mut none);
                let wall = shared.wall_millis;
                shared
                    .sharing
                    .receive(ms, peer, far, wall, &message, machine);
            }
            if access::ON
                && let Some((peer, message)) = received.access
                && let Some(said) = <proto::cluster::Access<'_> as proto::Message>::decode(&message)
                && let Some(say) = said.say
            {
                use proto::cluster::AccessSay as Say;
                let cells = self.cluster.understood(now);
                let cell = cells.iter().find(|(who, _)| *who == peer);
                match (say, cell) {
                    (Say::Follow(follow), Some((_, cell))) => {
                        let from = access::place(&peer, *cell);
                        self.shared.deeds.hear(from, &follow);
                        self.carry_deeds(now);
                    }
                    (Say::Follow(_), None) => {}
                    (Say::Followed(number), _) => self.shared.deeds.followed(&peer, number),
                    (say, _) => self.shared.desk.receive(peer, say),
                }
                self.carry_access(now);
            }
            #[cfg(all(recovery, not(feature = "no-fleet")))]
            if let Some((peer, message)) = received.recovery {
                let me = self.shared.fingerprint;
                if self.shared.recoveries.hear(&me, peer, &message) {
                    self.shared.actions.push_back(Action::PersistRecovery);
                }
            }
            #[cfg(vaults)]
            if let Some((peer, message)) = received.vaults {
                let (ms, wall) = (now.as_micros() / 1000, self.shared.wall_millis);
                self.shared.vaults.receive(ms, wall, peer, &message);
            }
            if let Some((peer, message)) = received.update {
                self.shared.updates.receive(peer, &message);
                self.carry_updates(now);
            }
            #[cfg(feature = "branches")]
            if let Some((peer, message)) = received.keys {
                let shared = &mut self.shared;
                shared
                    .holding
                    .receive_keys(peer, &message, shared.fleet.as_ref());
                self.shared.save_own();
                self.carry_holding(now);
            }
            if let Some((peer, message)) = received.shards {
                self.shared
                    .holding
                    .receive(now.as_micros() / 1000, peer, &message);
                self.carry_holding(now);
            } else if !self.cluster.nearest.is_empty() {
                self.carry_holding(now);
            }
            if let Some((peer, ip, port)) = received.moved
                && let Some(known) = self
                    .shared
                    .state
                    .peers
                    .iter_mut()
                    .find(|known| known.identity == peer)
                && known.address != Some((ip, port))
            {
                // It has moved. Keep where it went.
                known.address = Some((ip, port));
                self.shared.actions.push_back(Action::Persist);
            }
            self.shared.peers_up = self.cluster.up(now);
            self.shared.peers_near = self.cluster.near(now);
            return;
        }
        // By radio, connections are for the cell's devices alone, and only
        // while one of them has reason to make one.
        if from.radio().is_some()
            && !self.slots.iter().any(|slot| slot.peer == from)
            && !self
                .shared
                .fleet
                .as_ref()
                .is_some_and(|fleet| self.cluster.expects_near(now, fleet))
        {
            return;
        }
        self.connection_packet(now, from, packet, None);
    }

    /// Handles a UDP packet that arrived over the device's own Wi-Fi, at
    /// `port`, which says which week's certificate the browser will accept
    /// ([`nearby::setup_port`]). What the device sends back must come from
    /// the same port.
    ///
    /// Only a request to set the device up can come of such a connection
    /// while the device is new; for its owner it is a connection like any
    /// other, which is what its backup network ([`Device::hosting`]) is for.
    pub fn handle_setup_udp(&mut self, now: Instant, from: A, port: u16, packet: &mut [u8]) {
        if !self.offers_setup(now) && self.shared.hosting.channel.is_none() {
            return;
        }
        if let Some(period) = nearby::setup_period(port) {
            self.shared.wall_millis = self.wall_millis(now);
            self.shared.now_ms = now.as_micros() / 1000;
            self.connection_packet(now, from, packet, Some(period));
        }
    }

    /// Hands a packet to its connection, or opens one. `setup` is the week
    /// asked for by a browser on the device's own Wi-Fi.
    fn connection_packet(
        &mut self,
        now: Instant,
        from: A,
        packet: &mut [u8],
        setup: Option<Period>,
    ) {
        // The newest connection with this peer: an older one may still be
        // closing (a request to the lookup server, sent again from a new
        // address before the last one's connection is quite gone).
        let index = match self.slots.iter().rposition(|slot| slot.peer == from) {
            Some(index) => {
                self.slots[index].conn.handle_datagram(now, packet);
                index
            }
            None => {
                if self.slots.len() >= self.max_connections && !self.give_way(now, packet) {
                    return;
                }
                let config = match setup {
                    Some(period) => self.setup_tls(now, period),
                    // Devices pin each other's keys, not this week's
                    // certificate: one that does not know the date is as good.
                    None if from.radio().is_some() && self.clock.is_none() => {
                        self.setup_tls(now, Period::at(0))
                    }
                    None => self.tls(now),
                };
                let Some(config) = config else {
                    return;
                };
                let mut conn = Conn::new_boxed();
                let entropy = self.shared.entropy;
                if conn.accept(config, now, packet, None, entropy).is_err() {
                    return;
                }
                let within = match from.radio() {
                    Some(_) => cluster::NEAR_DIAL_FOR,
                    None => AUTHENTICATION_DEADLINE_MICROS,
                };
                self.slots.push(Slot {
                    peer: from,
                    conn,
                    wt: Wt::new(),
                    link: None,
                    upload: None,
                    setup: setup.is_some(),
                    deadline: now.add_us(within),
                });
                self.slots.len() - 1
            }
        };
        self.pump(now, index);
    }

    /// Frees a connection for whoever sent `packet`, if it opens one and
    /// one here is only a dial that nobody has answered. Whether it was.
    ///
    /// Without this, devices with one connection each that dial one another
    /// in a circle all wait for a device that is waiting itself, until every
    /// dial has failed; and a browser is not heard while a device dials one
    /// that is switched off.
    fn give_way(&mut self, now: Instant, packet: &[u8]) -> bool {
        // The start of a QUIC connection: a long header of type Initial, in
        // a datagram as large as the first always is.
        if packet.len() < 1200 || packet[0] & 0xf0 != 0xc0 {
            return false;
        }
        let Some((index, peer)) = self.slots.iter().enumerate().find_map(|(index, slot)| {
            let peer = slot.link.as_ref()?.dialled()?;
            (slot.conn.stats().packets_received == 0).then_some((index, peer))
        }) else {
            return false;
        };
        self.slots.remove(index);
        self.cluster.dial_gave_way(&peer, now);
        true
    }

    /// Lets one connection react to what has happened to it.
    fn pump(&mut self, now: Instant, index: usize) {
        let unix = self.unix_time(now);
        let slot = &mut self.slots[index];
        if let Some(exchange) = &mut slot.upload {
            while let Some(event) = slot.conn.poll_event() {
                // Nothing is sent to a server whose certificates the device
                // cannot trust.
                if matches!(event, Event::Connected) {
                    let chain: Vec<&[u8]> = slot.conn.peer_certificates().collect();
                    if !lookup::trusted(&self.shared, &chain, unix) {
                        exchange.fail();
                    }
                }
                exchange.on_event(&mut slot.conn, event);
            }
            if let Some(status) = exchange.outcome() {
                lookup::sent(&mut self.shared, now, status);
                slot.conn.close(now, https::H3_NO_ERROR, "done");
            }
            return;
        }
        let was_in = slot.wt.user.is_some();
        while let Some(event) = slot.conn.poll_event() {
            // Another device, dialling this one: the connection is for the
            // cluster's handshake, not for a browser.
            if slot.link.is_none()
                && matches!(event, Event::Connected)
                && slot.conn.alpn() == cluster::PEER_ALPN
            {
                slot.link = Some(cluster::Handshake::responder());
            }
            // Browsers have no such radio.
            if slot.link.is_none()
                && matches!(event, Event::Connected)
                && slot.peer.radio().is_some()
            {
                slot.conn.close(now, 0, "for devices only");
                break;
            }
            match &mut slot.link {
                Some(link) => link.on_event(&mut slot.conn, &mut self.shared, event),
                None => slot.wt.on_event(&mut slot.conn, &mut self.shared, event),
            }
        }
        if let Some(link) = &mut slot.link {
            if let Some(linked) = link.linked.take() {
                self.cluster
                    .established(&self.shared.fingerprint, linked, slot.peer, now);
            }
            if core::mem::take(&mut link.over) {
                if let Some(peer) = link.dialled()
                    && !link.succeeded
                {
                    self.cluster.dial_failed(&peer, now);
                }
                slot.conn.close(now, 0, "the handshake is over");
            }
            return;
        }
        // A browser that leaves ends its session and may keep the
        // connection underneath for a while. The device has few to give,
        // so it closes one that can no longer be used.
        if core::mem::take(&mut slot.wt.over) {
            slot.conn.close(now, 0, "the session ended");
        }
        // A browser that is let in knows where the device is. The light can stop
        // saying so. One that was in before the device got another address knows
        // only the old one.
        if !was_in && slot.wt.user.is_some() {
            self.telling = None;
        }
        // A request to set the device up. The answer comes when the network
        // has been tried.
        if let Some(frame) = slot.wt.asked.take() {
            let ticket = self.tickets;
            self.tickets = self.tickets.wrapping_add(1);
            slot.wt.ticket = Some(ticket);
            slot.deadline = now.add_us(SETUP_DEADLINE_MICROS);
            if !self.listening || !self.take_frame(now, &frame, Via::Stream(ticket)) {
                let slot = &mut self.slots[index];
                slot.wt.refuse(&mut slot.conn);
            }
        }
        self.answer_streams(now);
        self.announce_output();
        self.announce_store();
    }

    /// Sends the answer to a request that came on a stream.
    fn answer_streams(&mut self, now: Instant) {
        let Some((ticket, frame)) = self.provisioning.stream_answer.take() else {
            return;
        };
        for slot in &mut self.slots {
            if slot.wt.ticket == Some(ticket) {
                slot.wt.answer(&mut slot.conn, &self.shared, &frame);
                slot.deadline = now.add_us(AUTHENTICATION_DEADLINE_MICROS);
            }
        }
    }

    /// Tells every authenticated connection that the shared store has
    /// changed, if it has since they were last told.
    fn announce_store(&mut self) {
        if !core::mem::take(&mut self.shared.store_changed) {
            return;
        }
        for slot in &mut self.slots {
            if self.shared.is_person(slot.wt.user.as_ref()) {
                slot.wt.send_datagram(&mut slot.conn, &[app::EVENT_STORE]);
            }
        }
    }

    /// Makes the device a product of its own: requests `60` go to `machine`,
    /// and what it has to say goes to every browser.
    pub fn set_machine(&mut self, mut machine: Box<dyn Machine>) {
        machine.random(self.shared.entropy);
        self.shared.machine = Some(machine);
        self.shared.desk.replaced = true;
        self.shared.told_setup = None;
        #[cfg(feature = "records")]
        self.shared.records.new_machine();
    }

    /// The owner, or another device of the cell, has given this one a new roster:
    /// it goes on to the others.
    fn roster_changed(&mut self, now: Instant) {
        if let Some(fleet) = &self.shared.fleet {
            self.cluster.pass_roster_on(fleet);
            self.cluster
                .members_changed(&self.shared.state.peers, fleet);
        }
        self.note_found();
        self.tell_machine_of_cell(now, true);
    }

    /// Tells the machine who the other devices of its cell are, if that has
    /// changed.
    fn tell_machine_of_cell(&mut self, now: Instant, at_once: bool) {
        let shared = &mut self.shared;
        let ms = now.as_micros() / 1000;
        if shared.machine.is_none() || (ms < shared.cell_look && !at_once) {
            return;
        }
        shared.cell_look = ms + 500;
        let short = |peer: &Fingerprint| -> Member { peer.0[..8].try_into().expect("eight bytes") };
        let up: Vec<Member> = self.cluster.up(now).iter().map(short).collect();
        let me = short(&shared.fingerprint);
        let members = shared
            .fleet
            .as_ref()
            .and_then(|fleet| fleet.roster.as_ref())
            // One that is not in its own roster any more shares with nobody.
            .filter(|roster| roster.members.iter().any(|member| member.0 == me));
        let others = |helpers: bool| {
            let all = members.iter().flat_map(|roster| {
                let helps = |member| roster.helpers.contains(member) == helpers;
                roster.members.iter().filter(move |member| helps(member))
            });
            let others = all.map(|member| member.0).filter(|member| *member != me);
            let mut others: Vec<(Member, bool)> = others
                .map(|member| (member, up.contains(&member)))
                .collect();
            sort_few(&mut others);
            others
        };
        let cell = Cell {
            me,
            others: others(false),
            helpers: others(true),
            number: members
                .and(shared.fleet.as_ref())
                .map(|fleet| fleet.card.cell),
        };
        if shared.cell.as_ref() == Some(&cell) {
            return;
        }
        let mut random = [0; 8];
        (shared.entropy)(&mut random);
        if let Some(machine) = &mut shared.machine {
            machine.cell(&cell, u64::from_le_bytes(random));
        }
        shared.cell = Some(cell);
    }

    /// Carries what the machine says to those of the other devices, once what is
    /// to be sent already has gone.
    fn carry_machine(&mut self, now: Instant) {
        if core::mem::take(&mut self.shared.new_roster) {
            self.roster_changed(now);
        }
        self.tell_machine_of_cell(now, false);
        let shared = &mut self.shared;
        let (Some(machine), Some(fleet)) = (&mut shared.machine, &shared.fleet) else {
            return;
        };
        if self.cluster.has_to_send() {
            return;
        }
        // A bound, in case it never runs out.
        for _ in 0..4 {
            let Some((to, message)) = machine.say() else {
                break;
            };
            if message.len() <= MAX_MACHINE_MESSAGE {
                self.cluster.say(to, &message, fleet);
            }
        }
        #[cfg(feature = "far")]
        if let Some((to, message)) = machine.say_far()
            && message.len() <= MAX_MACHINE_MESSAGE
        {
            let mut random = [0; 4];
            (shared.entropy)(&mut random);
            let random = u32::from_be_bytes(random) as usize;
            self.cluster.say_far(now, to, message, fleet, random);
        }
    }

    /// Sees to files: what the machine wants, what others want, and what this
    /// device keeps for them, once what is to be sent already has gone.
    #[cfg(feature = "files")]
    fn carry_files(&mut self, now: Instant) {
        let ms = now.as_micros() / 1000;
        for (tag, nodes) in self.cluster.take_nearest(false) {
            let me = self.shared.fingerprint;
            self.shared.sharing.found(ms, &me, tag, nodes);
        }
        if let Some(cell) = self.shared.sharing.waits_for_cell()
            && let Some(there) = self.cluster.cell_found(cell)
        {
            self.shared.sharing.found_cell(there.to_vec());
        }
        let shared = &mut self.shared;
        if shared.fleet.is_none() || self.cluster.has_to_send() || shared.sharing.next_due() > ms {
            return;
        }
        // Not by radio: a file would take it from everything else.
        let near = self.cluster.near(now);
        let mut up = self.cluster.up(now);
        up.retain(|peer| !near.contains(peer));
        let around = files::Around {
            now: ms,
            wall: shared.wall_millis,
            me: shared.fingerprint,
            up: &up,
        };
        let mut none = machine::NoMachine;
        let machine = shared.machine.as_deref_mut().unwrap_or(&mut none);
        shared.sharing.tick(&around, machine);
        while let Some(out) = shared.sharing.poll() {
            match out {
                files::Out::Send(to, message) => self.cluster.send(&to, &message),
                files::Out::Reach(to, message) => self.cluster.send_to(now, &to, message),
                files::Out::Find(id, tag) => self.cluster.dht_find_file(now, id, tag),
                files::Out::FindCell(cell) => {
                    if let Some(fleet) = &shared.fleet {
                        self.cluster.look_for_cell(now, cell, fleet);
                    }
                }
            }
        }
    }

    /// Sees to people's logs, like files.
    /// Passes on what brings people back, within the cell.
    #[cfg(all(recovery, not(feature = "no-fleet")))]
    fn carry_recovery(&mut self, now: Instant) {
        let Some(fleet) = &self.shared.fleet else {
            return;
        };
        if self.cluster.has_to_send() {
            return;
        }
        let mut up = self.cluster.understood(now);
        up.retain(|(who, _)| fleet.in_cell(who));
        let up: Vec<Fingerprint> = up.iter().map(|(who, _)| *who).collect();
        let recoveries = &mut self.shared.recoveries;
        recoveries.tick(now.as_micros() / 1000, &up);
        while let Some((to, message)) = recoveries.poll() {
            self.cluster.send(&to, &message);
        }
    }

    fn recovery_due(&self) -> Option<Instant> {
        #[cfg(all(recovery, not(feature = "no-fleet")))]
        if self.shared.fleet.is_some() {
            let due = self.shared.recoveries.next_due();
            return Some(Instant::from_micros(due.saturating_mul(1000)));
        }
        None
    }

    #[cfg(vaults)]
    fn carry_vaults(&mut self, now: Instant) {
        const LOGS: u32 = 1 << 31;
        let ms = now.as_micros() / 1000;
        for (tag, nodes) in self.cluster.take_nearest(true) {
            let me = self.shared.fingerprint;
            self.shared.vaults.found(ms, &me, tag & !LOGS, nodes);
        }
        let shared = &mut self.shared;
        if shared.fleet.is_none() || self.cluster.has_to_send() || shared.vaults.next_due() > ms {
            return;
        }
        let near = self.cluster.near(now);
        let mut up = self.cluster.up(now);
        up.retain(|peer| !near.contains(peer));
        shared.vaults.tick(&vaults::Around {
            now: ms,
            wall: shared.wall_millis,
            me: shared.fingerprint,
            up: &up,
        });
        while let Some(out) = shared.vaults.poll() {
            match out {
                vaults::Out::Send(to, message) => self.cluster.send(&to, &message),
                vaults::Out::Reach(to, message) => self.cluster.send_to(now, &to, message),
                vaults::Out::Find(id, tag) => self.cluster.dht_find_file(now, id, tag | LOGS),
            }
        }
    }

    fn vaults_due(&self) -> Option<Instant> {
        #[cfg(vaults)]
        if self.shared.fleet.is_some() {
            let due = if self.cluster.nearest_files.is_empty() {
                self.shared.vaults.next_due()
            } else {
                0
            };
            return Some(Instant::from_micros(due.saturating_mul(1000)));
        }
        None
    }

    /// Lets the device keep the logs of people's vaults on a card, for their browsers
    /// (`docs/protocols/vault.md`). `files` has to be for nothing else.
    #[cfg(vaults)]
    pub fn set_vaults(&mut self, files: Box<dyn Files>, room: VaultRoom) {
        self.shared.vaults.set_shelf(files, room);
    }

    /// What seals them there.
    #[cfg(vaults)]
    pub fn vaults_key(&self) -> hs_crypto::kdf::SymmetricKey {
        self.shared.holding.vaults_key()
    }

    /// How many people's logs it keeps, and how many entries of them.
    #[cfg(vaults)]
    pub fn vaults(&self) -> (usize, usize) {
        self.shared.vaults.keeps()
    }

    /// Has the cell's devices agree, and tells the machine on what.
    #[cfg(feature = "records")]
    fn carry_records(&mut self, now: Instant) {
        let ms = now.as_micros() / 1000;
        let (up, free) = (self.cluster.up(now), !self.cluster.has_to_send());
        let Shared {
            records,
            holding,
            fleet,
            machine,
            entropy,
            ..
        } = &mut self.shared;
        let election = self.election.as_mut().map(|(election, _)| election);
        let cluster = &mut self.cluster;
        records.tick(
            ms,
            fleet.as_ref(),
            &up,
            free,
            holding.keeps_own(),
            *entropy,
            election,
            machine.as_deref_mut().unwrap_or(&mut machine::NoMachine),
            |to, message| cluster.send(to, message),
        );
        self.shared.save_own();
    }

    #[cfg(not(feature = "nearby"))]
    fn introduction_due(&self) -> Option<Instant> {
        None
    }

    fn records_due(&self) -> Option<Instant> {
        #[cfg(feature = "records")]
        if let Some(ms) = self.shared.records.next_due() {
            return Some(Instant::from_micros(ms.saturating_mul(1000)));
        }
        None
    }

    /// How many bytes of [records](machine::Machine::propose) the cell's machines may
    /// agree on, 8 kB unless this says otherwise: the same in all of them. To be
    /// called before [`Device::restore_data`].
    #[cfg(feature = "records")]
    pub fn set_records_room(&mut self, bytes: usize) {
        self.shared.records.set_room(bytes);
    }

    /// When files want something done.
    fn files_due(&self) -> Option<Instant> {
        #[cfg(feature = "files")]
        if self.shared.fleet.is_some() {
            if !self.cluster.nearest_files.is_empty() {
                return Some(Instant::from_micros(0));
            }
            let due = self.shared.sharing.next_due();
            return Some(Instant::from_micros(due * 1000));
        }
        None
    }

    /// Lets the device keep pieces of its fleet's files on a card, so that they outlive
    /// the devices they are from
    /// (`docs/protocols/files.md`). `files` has to be for nothing else.
    #[cfg(feature = "files")]
    pub fn set_depot(&mut self, files: Box<dyn Files>, room: DepotRoom) {
        self.shared.sharing.set_depot(files, room);
    }

    /// What seals them there.
    #[cfg(feature = "files")]
    pub fn depot_key(&self) -> hs_crypto::kdf::SymmetricKey {
        self.shared.holding.depot_key()
    }

    /// What it keeps for its fleet: how many bytes, of how many files.
    #[cfg(feature = "files")]
    pub fn depot(&self) -> (u64, usize) {
        self.shared.sharing.keeps()
    }

    /// What the machine wants kept across restarts, if that has changed.
    pub fn machine_keeps(&mut self) -> Option<Vec<u8>> {
        self.shared.machine.as_mut()?.keep()
    }

    /// Tells the machine how the device stands with being set up, if that has changed.
    fn tell_machine_of_setup(&mut self, now: Instant) {
        if self.shared.machine.is_none() {
            return;
        }
        let new = self.shared.state.users.is_empty();
        let showing = self.light(now).showing;
        if self.shared.told_setup == Some((new, showing)) {
            return;
        }
        self.shared.told_setup = Some((new, showing));
        let link = new.then(|| self.setup_link());
        let way_back = self.link_back();
        if let Some(machine) = &mut self.shared.machine {
            machine.setup(&Setup {
                link: link.as_deref(),
                way_back: &way_back,
                showing,
            });
        }
    }

    fn tell_machine_of_clock(&mut self, now: Instant) {
        let ms = now.as_micros() / 1000;
        let unix_ms = self.wall_millis(now);
        if unix_ms > 0
            && ms >= self.shared.tell_clock
            && let Some(machine) = &mut self.shared.machine
        {
            machine.clock(unix_ms);
            self.shared.tell_clock = ms + 60_000;
        }
    }

    fn access_due(&self) -> Option<Instant> {
        if !access::ON {
            return None;
        }
        let (papers, deeds) = (self.shared.desk.next_due(), self.shared.deeds.next_due());
        let first = papers.into_iter().chain(deeds).min()?;
        Some(Instant::from_micros(first * 1000))
    }

    /// Has other devices do what follows from what has happened here, and does what they say.
    fn carry_deeds(&mut self, now: Instant) {
        let ms = now.as_micros() / 1000;
        let shared = &mut self.shared;
        let waits = shared.deeds.next_due().is_none_or(|due| due > ms);
        if !access::ON || waits && shared.machine.is_none() {
            return;
        }
        shared.now_ms = ms;
        let out = deeds::tend(&mut self.shared);
        let shared = &mut self.shared;
        let Some(fleet) = shared.fleet.as_ref().filter(|_| !out.is_empty()) else {
            return;
        };
        for (device, cell, message) in out {
            self.cluster.tell(now, device, cell, message, fleet);
        }
    }

    /// Sees to who may do what: passes papers on, and lets go of those who may not be here
    /// any more.
    fn carry_access(&mut self, now: Instant) {
        let ms = now.as_micros() / 1000;
        let shared = &mut self.shared;
        if !access::ON {
            return;
        }
        let waits = shared.desk.next_due().is_none_or(|due| due > ms);
        if waits && !shared.desk.changed && !shared.desk.replaced {
            return;
        }
        let me = shared.fingerprint;
        shared.desk.settle(&me, shared.fleet.as_ref());
        let unix = shared.unix_ms();
        let (cluster, fleet) = (&self.cluster, &shared.fleet);
        let keep = shared.desk.look(ms, unix, || {
            let roster = fleet.as_ref().and_then(|fleet| fleet.roster.as_ref());
            let deciders: Vec<_> = roster.iter().flat_map(|r| r.deciders()).collect();
            let up = cluster.up(now);
            let there = |one: &&&hs_cluster::Replica| {
                one.0 == me.0[..8] || up.iter().any(|peer| one.0 == peer.0[..8])
            };
            let heard = deciders.iter().filter(there).count();
            (deciders.len() > 1, 2 * heard > deciders.len())
        });
        if core::mem::take(&mut shared.desk.unsaved) || keep {
            shared.actions.push_back(Action::PersistAccess);
        }
        if !self.cluster.has_to_send() {
            shared.desk.tick(ms, &self.cluster.understood(now));
            while let Some((to, message)) = shared.desk.poll() {
                self.cluster.send(&to, &message);
            }
        }
        if core::mem::take(&mut shared.desk.replaced) {
            let people = shared.desk.people();
            self.cluster.hold(&me, people.clone());
            #[cfg(feature = "branches")]
            shared
                .holding
                .withhold(people.as_ref().map(|p| p.borrow()).as_deref());
            let people = people.as_ref().map(|people| people.borrow());
            // What it may not see any more does not stay.
            if let Some(people) = people.as_ref().filter(|p| p.is_held(&me.0[..8])) {
                let [fleet, cell, _] = &mut shared.stores;
                let mut fewer = false;
                for store in [fleet, cell] {
                    fewer |= store.keep_only(|key| cluster::may_see(people, &me.0, key));
                }
                if fewer {
                    shared.store_changed = true;
                    shared.actions.push_back(Action::PersistStore);
                }
            }
            if let Some(machine) = &mut shared.machine {
                machine.people(people.as_deref());
            }
        }
        if core::mem::take(&mut shared.desk.changed) {
            for slot in &mut self.slots {
                let gone = |user| shared.caller(user).is_none();
                slot.wt.over |= slot.wt.user.as_ref().is_some_and(gone);
                #[cfg(feature = "pictures")]
                if slot.wt.watcher.is_some()
                    && !shared.hears(slot.wt.user.as_ref(), |machine, asker| {
                        machine.may_watch(asker)
                    })
                {
                    slot.wt.watcher = None;
                }
            }
        }
    }

    /// Tells those who are connected and may know what the machine has to say.
    fn announce_machine(&mut self) {
        // A bound, in case it never runs out.
        for _ in 0..4 {
            let Some(event) = self.shared.machine.as_mut().and_then(|m| m.event()) else {
                return;
            };
            if event.len() > MAX_MACHINE_EVENT {
                continue;
            }
            let mut datagram = alloc::vec![app::EVENT_MACHINE];
            datagram.extend_from_slice(&event);
            for slot in &mut self.slots {
                if self.shared.hears(slot.wt.user.as_ref(), |machine, asker| {
                    asker.is_admin() || machine.may_hear(asker, &event)
                }) {
                    slot.wt.send_datagram(&mut slot.conn, &datagram);
                }
            }
        }
    }

    /// Tells every authenticated connection the output's state, if it has
    /// changed since they were last told.
    fn announce_output(&mut self) {
        if !core::mem::take(&mut self.shared.output_changed) {
            return;
        }
        let event = [app::EVENT_OUTPUT, u8::from(self.shared.state.output)];
        for slot in &mut self.slots {
            if self.shared.is_person(slot.wt.user.as_ref()) {
                slot.wt.send_datagram(&mut slot.conn, &event);
            }
        }
    }

    /// Lets the machine go on with what it does, without anything being sent. For when packets
    /// do not get away: [`Device::poll_udp`] does this too, and is then not called.
    pub fn tend_machine(&mut self, now: Instant) {
        self.tell_machine_of_setup(now);
        self.tell_machine_of_clock(now);
        self.announce_machine();
        self.carry_machine(now);
    }

    /// The next UDP packet to send, and to whom.
    pub fn poll_udp(&mut self, now: Instant, out: &mut [u8]) -> Option<(usize, A)> {
        self.leave_others();
        self.carry_access(now);
        self.carry_deeds(now);
        self.tend_machine(now);
        self.carry_whereabouts(now);
        #[cfg(feature = "files")]
        self.carry_files(now);
        #[cfg(vaults)]
        self.carry_vaults(now);
        #[cfg(all(recovery, not(feature = "no-fleet")))]
        self.carry_recovery(now);
        #[cfg(feature = "records")]
        self.carry_records(now);
        #[cfg(feature = "tailscale")]
        if let Some(sent) = self.tailnet_udp(now, out) {
            return Some(sent);
        }
        #[cfg(feature = "nearby")]
        if let Some(sent) = self.poll_introduction(now, out) {
            return Some(sent);
        }
        if let Some((to, packet)) = self.cluster.poll_send()
            && let Some(slot) = out.get_mut(..packet.len())
        {
            slot.copy_from_slice(&packet);
            return Some((packet.len(), to));
        }
        self.answer_streams(now);
        #[cfg(feature = "pictures")]
        self.show_pictures(now);
        let mut index = 0;
        while index < self.slots.len() {
            let slot = &mut self.slots[index];
            if let Some(n) = slot.conn.poll_transmit(now, out) {
                // To a tailnet address: through the tunnel.
                #[cfg(feature = "tailscale")]
                if let Some((ip, port)) = slot.peer.ipv4()
                    && tailnet::is_tailnet_address(ip)
                    && self.shared.tailnet.is_some()
                {
                    let unix_nanos = self.unix_time(now).unwrap_or(0) * 1_000_000_000;
                    let entropy = self.shared.entropy;
                    let now_ms = tailnet::millis(now);
                    if let Some(tn) = self.shared.tailnet.as_mut() {
                        tn.with(now_ms, |node, sink| {
                            node.send(
                                now_ms,
                                unix_nanos,
                                ip,
                                port,
                                &out[..n],
                                &mut |b| entropy(b),
                                sink,
                            )
                        });
                    }
                    if let Some(sent) = self.tailnet_udp(now, out) {
                        return Some(sent);
                    }
                    continue;
                }
                return Some((n, slot.peer));
            }
            // A closed connection is kept until its last packet has gone.
            if slot.conn.is_closed() {
                // A request that somehow never ended has no answer.
                if slot
                    .upload
                    .as_ref()
                    .is_some_and(|exchange| !exchange.finished())
                {
                    lookup::sent(&mut self.shared, now, None);
                }
                self.slots.swap_remove(index);
            } else {
                index += 1;
            }
        }
        // The platform has its turn, and then pictures may go on.
        #[cfg(feature = "pictures")]
        {
            self.shared.purse.in_a_row = 0;
        }
        None
    }

    /// Queues the next pieces of the machine's pictures for the browsers that watch.
    #[cfg(feature = "pictures")]
    fn show_pictures(&mut self, now: Instant) {
        for slot in &mut self.slots {
            let said = core::mem::take(&mut slot.wt.said);
            if let Some(watcher) = &mut slot.wt.watcher {
                for said in &said {
                    watcher.hear(now, said);
                }
                // What they may watch can be over any moment: a print that is done, say.
                let user = slot.wt.user.as_ref();
                let shared = &self.shared;
                let may = !watcher.is_due(now)
                    || shared.hears(user, |machine, asker| machine.may_watch(asker));
                if !may || watcher.is_gone(now) {
                    slot.wt.watcher = None;
                }
            }
        }
        let watchers = self.slots.iter().filter_map(|s| s.wt.watcher.as_ref());
        let watched = Watched {
            watchers: watchers.clone().count(),
            gets: watchers.map(pictures::Watcher::gets).max().unwrap_or(0),
        };
        let Shared { machine, purse, .. } = &mut self.shared;
        let Some(machine) = machine.as_deref_mut().filter(|_| watched.watchers > 0) else {
            return;
        };
        purse.fill(now, machine.picture_room().unwrap_or(0));
        for slot in &mut self.slots {
            // One at a time beside an answer, so that both get on.
            let most = if slot.wt.is_answering() {
                1
            } else {
                pictures::AT_ONCE
            };
            for _ in 0..most {
                if !purse.has_some() {
                    return;
                }
                let sent = slot.wt.send_piece(&mut slot.conn, now, machine, &watched);
                let Some(sent) = sent else { break };
                purse.spend(sent);
            }
        }
    }

    /// Whether somebody watches the machine's pictures: the platform's loop then comes round
    /// more often than it would otherwise need to.
    #[cfg(feature = "pictures")]
    pub fn is_watched(&self) -> bool {
        self.slots.iter().any(|slot| slot.wt.watcher.is_some())
    }

    /// When [`Device::handle_timeout`] next needs calling, if at all.
    pub fn poll_timeout(&self) -> Option<Instant> {
        let connected = self.shared.connected().then_some(());
        let cluster = connected.and_then(|()| self.cluster.next_due(&self.shared.state.peers));
        self.slots
            .iter()
            .flat_map(|slot| {
                let unauthenticated = slot.wt.user.is_none().then_some(slot.deadline);
                [slot.conn.poll_timeout(), unauthenticated]
            })
            .flatten()
            .chain(cluster)
            .chain(self.lingering)
            // A change to the store is told to peers at once.
            .chain((!self.shared.outgoing.is_empty()).then_some(Instant::from_micros(0)))
            .chain(lookup::due(&self.shared, self.clock.is_some()))
            .chain(self.tailnet_due())
            .chain(self.files_due())
            .chain(self.vaults_due())
            .chain(self.recovery_due())
            .chain(self.shared.meetings.next_due())
            .chain(self.access_due())
            .chain(self.records_due())
            .chain(self.introduction_due())
            .chain(lookup::deadline(
                &self.shared,
                self.slots.len() < self.max_connections,
            ))
            .chain(
                self.shared
                    .updates
                    .next_due()
                    .map(|ms| Instant::from_micros(ms * 1000)),
            )
            .chain(
                self.shared
                    .holding
                    .next_due(self.shared.fleet.is_some())
                    .map(|ms| Instant::from_micros(ms * 1000)),
            )
            .chain((!self.cluster.nearest.is_empty()).then_some(Instant::from_micros(0)))
            .chain(connected.map(|()| match &self.election {
                Some((election, _)) => Instant::from_micros(election.next_due() * 1000),
                // Not made yet: make it at the next chance.
                None => Instant::from_micros(0),
            }))
            .min_by_key(|instant| instant.as_micros())
    }

    /// Runs whatever timers are due.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.leave_others();
        self.shared.wall_millis = self.wall_millis(now);
        self.shared.now_ms = now.as_micros() / 1000;
        self.shared.meetings.tend(self.shared.now_ms);
        // Its own Wi-Fi is about to go, and with it the connections there.
        if self.lingering.is_some_and(|until| until <= now) {
            self.lingering = None;
            for slot in self.slots.iter_mut().filter(|slot| slot.setup) {
                slot.conn.close(now, 0, "the device is set up");
            }
        }
        for index in 0..self.slots.len() {
            let slot = &mut self.slots[index];
            if slot.wt.user.is_none() && slot.deadline.as_micros() <= now.as_micros() {
                if let Some(exchange) = &mut slot.upload {
                    exchange.fail();
                }
                slot.conn.close(now, 0, "not authenticated in time");
                // Closing is done; do not close again on the next call.
                slot.deadline = Instant::from_micros(u64::MAX);
            }
            if slot
                .conn
                .poll_timeout()
                .is_some_and(|deadline| deadline.as_micros() <= now.as_micros())
            {
                slot.conn.handle_timeout(now);
            }
            self.pump(now, index);
        }
        self.tend_cluster(now);
        let wall = self.wall_millis(now);
        lookup::tend(&mut self.shared, now, wall);
        self.tend_upload(now);
        #[cfg(feature = "tailscale")]
        self.tend_tailnet(now);
    }

    /// When the Tailscale node next wants a tick.
    fn tailnet_due(&self) -> Option<Instant> {
        #[cfg(feature = "tailscale")]
        if let Some(tn) = &self.shared.tailnet {
            return Some(Instant::from_micros((tn.ticked + 1000) * 1000));
        }
        None
    }

    /// The next datagram the Tailscale node has for the wire.
    #[cfg(feature = "tailscale")]
    fn tailnet_udp(&mut self, _now: Instant, out: &mut [u8]) -> Option<(usize, A)> {
        let tn = self.shared.tailnet.as_mut()?;
        while let Some((ip, port, bytes)) = tn.udp_out.pop_front() {
            let (Some(to), Some(slot)) = (A::from_ipv4(ip, port), out.get_mut(..bytes.len()))
            else {
                continue;
            };
            slot.copy_from_slice(&bytes);
            return Some((bytes.len(), to));
        }
        None
    }

    /// Datagrams out of the tunnel, handled as from their tailnet
    /// addresses.
    #[cfg(feature = "tailscale")]
    fn tailnet_inner(&mut self, now: Instant) {
        let inner = match self.shared.tailnet.as_mut() {
            Some(tn) => core::mem::take(&mut tn.inner),
            None => return,
        };
        for (ip, port, mut payload) in inner {
            if let Some(from) = A::from_ipv4(ip, port) {
                self.handle_udp(now, from, &mut payload);
            }
        }
        self.announce_tailscale();
    }

    /// The node's timers, its state told to browsers, and leaving.
    #[cfg(feature = "tailscale")]
    fn tend_tailnet(&mut self, now: Instant) {
        let now_ms = tailnet::millis(now);
        self.shared.now_ms = now_ms;
        let entropy = self.shared.entropy;
        if let Some(tn) = self.shared.tailnet.as_mut()
            && now_ms >= tn.ticked + 1000
        {
            tn.ticked = now_ms;
            tn.with(now_ms, |node, sink| {
                node.tick(now_ms, &mut |b| entropy(b), sink)
            });
        }
        tailnet::tend_leaving(&mut self.shared, now_ms);
        self.tailnet_inner(now);
    }

    /// Tells every authenticated connection that the Tailscale state has
    /// changed, if it has.
    #[cfg(feature = "tailscale")]
    fn announce_tailscale(&mut self) {
        let status = tailnet::status(&self.shared);
        let Some(tn) = self.shared.tailnet.as_mut() else {
            return;
        };
        if tn.told == status {
            return;
        }
        tn.told = status;
        for slot in &mut self.slots {
            if slot.wt.user.is_some() {
                slot.wt
                    .send_datagram(&mut slot.conn, &[tailnet::EVENT_TAILSCALE]);
            }
        }
    }

    /// A TCP connection the device asked for ([`Action::Connect`]) is open.
    #[cfg(feature = "tailscale")]
    pub fn tcp_connected(&mut self, now: Instant, conn: tailnet::TcpConn) {
        let now_ms = tailnet::millis(now);
        let entropy = self.shared.entropy;
        if let Some(tn) = self.shared.tailnet.as_mut() {
            tn.with(now_ms, |node, sink| {
                node.connected(conn.into(), now_ms, &mut |b| entropy(b), sink)
            });
        }
        self.announce_tailscale();
    }

    /// Bytes arrived on a TCP connection.
    #[cfg(feature = "tailscale")]
    pub fn tcp_received(&mut self, now: Instant, conn: tailnet::TcpConn, bytes: &[u8]) {
        let now_ms = tailnet::millis(now);
        self.shared.now_ms = now_ms;
        let unix = self.unix_time(now).unwrap_or(0);
        let entropy = self.shared.entropy;
        let device_roots = self.shared.state.roots.clone();
        let Some(tn) = self.shared.tailnet.as_mut() else {
            return;
        };
        let extra = tn.extra_roots.clone();
        let mut anchors = Vec::new();
        for bundle in [&device_roots, &extra] {
            if let Ok(a) = hs_chain::Anchors::new(bundle) {
                anchors.push(a);
            }
        }
        let open = tn.with(now_ms, |node, sink| {
            node.tcp(
                conn.into(),
                now_ms,
                unix,
                bytes,
                &anchors,
                &mut |b| entropy(b),
                sink,
            )
        });
        if !open {
            tn.tcp_out.retain(|(c, _)| *c != conn);
            tn.closes.push_back(conn);
        }
        self.tailnet_inner(now);
    }

    /// A TCP connection closed, or could not be opened.
    #[cfg(feature = "tailscale")]
    pub fn tcp_closed(&mut self, now: Instant, conn: tailnet::TcpConn) {
        let now_ms = tailnet::millis(now);
        if let Some(tn) = self.shared.tailnet.as_mut() {
            tn.tcp_out.retain(|(c, _)| *c != conn);
            tn.with(now_ms, |node, _| node.closed(conn.into(), now_ms));
        }
        self.announce_tailscale();
    }

    /// The next bytes to send on a TCP connection.
    #[cfg(feature = "tailscale")]
    pub fn poll_tcp(&mut self) -> Option<(tailnet::TcpConn, Vec<u8>)> {
        self.shared.tailnet.as_mut()?.tcp_out.pop_front()
    }

    /// Roots the relay's certificate may also chain to: for tests.
    #[cfg(feature = "tailscale")]
    pub fn set_tailnet_roots(&mut self, bundle: Vec<u8>) {
        if let Some(tn) = self.shared.tailnet.as_mut() {
            tn.extra_roots = bundle.clone();
        }
        self.shared.tailnet_test_roots = bundle;
    }

    /// Forgets old deletions, once an hour at most.
    fn tidy_store(&mut self) {
        const HOUR_MILLIS: u64 = 3600 * 1000;
        let wall = self.shared.wall_millis;
        if wall == 0 || wall < self.shared.tidied + HOUR_MILLIS {
            return;
        }
        self.shared.tidied = wall;
        let alone = self.shared.state.peers.is_empty();
        let mut tidied = false;
        // Jobs are stamped with terms, not times, and are not tidied.
        for (scope, store) in self.shared.stores.iter_mut().enumerate() {
            if scope != cluster::CLAIMS {
                tidied |= store.tidy(wall, alone);
            }
        }
        if tidied {
            self.shared.actions.push_back(Action::PersistStore);
        }
    }

    /// Says hello to peers and dials one when it is time to. Only on a
    /// network, and only with a connection free: a browser comes first.
    fn tend_cluster(&mut self, now: Instant) {
        // The fleet or the owner's wish may have changed since.
        self.see_ways(now);
        self.shared.peers_up = self.cluster.up(now);
        self.shared.peers_near = self.cluster.near(now);
        self.tend_election(now);
        self.note_found();
        let matched = core::mem::take(&mut self.cluster.matched);
        let mut claims = core::mem::take(&mut self.shared.claims);
        if claims.tend(&self.shared, matched) {
            self.cluster.hello_all(now);
        }
        claims.tick(&mut self.shared);
        self.shared.claims = claims;
        let outgoing = core::mem::take(&mut self.shared.outgoing);
        if !outgoing.is_empty() {
            self.cluster.push(now, &outgoing);
        }
        self.tidy_store();
        self.tend_updates(now);
        self.tend_holding(now);
        if !self.shared.connected() {
            return;
        }
        let free = self.slots.len() < self.max_connections;
        let Some(dial) = self.cluster.tick(now, &self.shared, free) else {
            return;
        };
        let mut conn = Conn::new_boxed();
        if conn.connect(dial.config, now, self.shared.entropy).is_err() {
            self.cluster.dial_failed(&dial.peer, now);
            return;
        }
        let within = match dial.to.radio() {
            Some(_) => cluster::NEAR_DIAL_FOR,
            None => AUTHENTICATION_DEADLINE_MICROS,
        };
        self.slots.push(Slot {
            peer: dial.to,
            conn,
            wt: Wt::new(),
            link: Some(cluster::Handshake::dialler(dial.peer)),
            upload: None,
            setup: false,
            deadline: now.add_us(within),
        });
    }

    /// Keeps where the cell's members are, as the DHT finds them: they are
    /// the devices this one links with first, and joins its fleet through
    /// after a restart.
    fn note_found(&mut self) {
        let found = core::mem::take(&mut self.cluster.found);
        let Some(fleet) = &self.shared.fleet else {
            return;
        };
        let me = self.shared.fingerprint;
        let peers = &mut self.shared.state.peers;
        let mut changed = false;
        for peer in found {
            if peer.identity == me || !fleet.in_cell(&peer.identity) {
                continue;
            }
            match peers
                .iter_mut()
                .find(|known| known.identity == peer.identity)
            {
                // Said while it was on no network: what is known stands.
                Some(known) if peer.address.is_none() && known.transport == peer.transport => {}
                Some(known) => {
                    if known.transport != peer.transport || known.address != peer.address {
                        *known = peer;
                        changed = true;
                    }
                }
                None => {
                    if peers.len() >= MAX_PEERS {
                        // A device outside the cell makes room.
                        let Some(at) = peers.iter().position(|p| !fleet.in_cell(&p.identity))
                        else {
                            continue;
                        };
                        peers.remove(at);
                    }
                    peers.push(peer);
                    changed = true;
                }
            }
        }
        if changed {
            self.shared.actions.push_back(Action::Persist);
        }
    }

    /// The election: made for the cluster's members as they are now, and
    /// ticked when due.
    fn tend_election(&mut self, now: Instant) {
        use hs_cluster::election::{Election, Timing};

        if !self.shared.connected() {
            return;
        }
        let millis = now.as_micros() / 1000;
        // The cell's members by its roster, but for those that only help; one of those
        // leads itself, and so does a device with no roster yet.
        let me = replica(&self.shared.fingerprint);
        let mut members: Vec<hs_cluster::Replica> = self
            .shared
            .fleet
            .as_ref()
            .and_then(|fleet| fleet.roster.as_ref())
            .map(|roster| roster.deciders().copied().collect())
            .unwrap_or_default();
        if !members.contains(&me) {
            members = Vec::from([me]);
        }
        #[cfg(feature = "records")]
        if let Some(voters) = self.shared.records.voters() {
            members = voters.to_vec();
        }
        #[cfg(feature = "records")]
        let (casting, era) = (self.shared.records.casting(), self.shared.records.era());
        #[cfg(not(feature = "records"))]
        let (casting, era) = (None, None);
        sort_few(&mut members);
        let members = Electorate {
            members,
            casting,
            era,
        };
        if let Some((election, made_for)) = &mut self.election
            && era.is_some()
            && made_for.era == era
            && *made_for != members
        {
            // They changed it one vote at a time, and whoever leads goes on.
            election.change(&members.members, casting, millis);
            *made_for = members;
            return self.tick_election(millis);
        }
        let current = self.election.as_ref().map(|(election, made_for)| {
            (*made_for == members)
                .then_some(())
                .ok_or(election.to_store())
        });
        match current {
            Some(Ok(())) => {}
            // New members: a new election, carrying on from the term and
            // vote of the old one, or from the stored ceiling.
            other => {
                let stored = match other {
                    Some(Err((term, vote))) => (term.max(self.shared.state.election_ceiling), vote),
                    _ => (self.shared.state.election_ceiling, None),
                };
                let seed =
                    u64::from_be_bytes(self.shared.fingerprint.0[8..16].try_into().expect("8"));
                let timing = Timing {
                    heartbeat_millis: 1000,
                    timeout_millis: 3000,
                };
                let election = Election::new(me, &members.members, Some(stored), millis, seed)
                    .with_casting(casting)
                    .with_timing(timing, millis);
                self.election = Some((election, members));
            }
        }
        self.tick_election(millis);
    }

    fn tick_election(&mut self, millis: u64) {
        let Some((election, _)) = &mut self.election else {
            return;
        };
        #[cfg(feature = "records")]
        if !self.shared.records.votes() {
            return;
        }
        if election.next_due() <= millis {
            let out = election.tick(millis);
            self.election_sent(out);
        }
    }

    /// A peer said something about the election.
    fn vote(&mut self, now: Instant, peer: Fingerprint, vote: hs_cluster::election::Message) {
        #[cfg(feature = "records")]
        if self.shared.records.is_apart_from(&peer) {
            return;
        }
        let Some((election, _)) = &mut self.election else {
            return;
        };
        let out = election.receive(now.as_micros() / 1000, replica(&peer), vote);
        self.election_sent(out);
    }

    /// Keeps the ceiling ahead of the term, and sends what the election
    /// has to say. The ceiling is stored ([`Action::Persist`]) before the
    /// messages go out, because platforms carry out actions before they
    /// send.
    fn election_sent(&mut self, out: Vec<(hs_cluster::Replica, hs_cluster::election::Message)>) {
        let Some((election, _)) = &self.election else {
            return;
        };
        if let Some(ceiling) = election.ceiling_to_store(self.shared.state.election_ceiling) {
            self.shared.state.election_ceiling = ceiling;
            self.shared.actions.push_back(Action::Persist);
        }
        self.shared.term = election.term();
        // Members are known by the start of their identity; the full one
        // comes from the devices this one knows.
        let me = self.shared.fingerprint;
        let full = |r: hs_cluster::Replica| {
            core::iter::once(me)
                .chain(self.shared.state.peers.iter().map(|peer| peer.identity))
                .find(|identity| replica(identity) == r)
        };
        self.shared.leader = election.leader().and_then(full);
        for (to, vote) in out {
            if let Some(peer) = full(to) {
                self.cluster.send(&peer, &cluster::tell_vote(vote));
            }
        }
    }

    /// The leader of this device's cluster, as far as it knows: the one
    /// device that may decide what cannot be merged. A device in no cluster
    /// leads itself.
    pub fn leader(&self) -> Option<Fingerprint> {
        self.shared.leader
    }

    /// How each device of this one's cluster is doing.
    pub fn peers(&self, now: Instant) -> Vec<PeerStatus> {
        self.cluster.status(&self.shared.state.peers, now)
    }
}
