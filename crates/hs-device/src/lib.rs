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
//! - **First contact over sound.** A sealed request heard on the microphone
//!   gives the device its network, its name and its owner; the answer is
//!   played back (`hs-provision`, `hs-modem`).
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

pub mod app;
pub mod mdns;
mod provision;
pub mod sntp;
mod state;
mod transport;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use embedded_quic::{Config, Identity};
use hs_cert::{Period, TransportSecret};
use hs_crypto::identity::{Fingerprint, IdentitySecret, PUBLIC_LEN};
use hs_crypto::kdf::sha256;
use hs_provision::{DeviceSecrets, PairingCode};

pub use embedded_quic::Instant;
pub use hs_provision::ProvisionStatus;
pub use provision::{AUDIO_RATE, Heard, Hearing};
pub use state::{Network, State};

use provision::Provisioning;
use transport::{Conn, MAX_REMOTE_BIDI_STREAMS, MAX_REMOTE_UNI_STREAMS, Wt};

/// The UDP port a device listens on unless told otherwise: the port a
/// browser uses for `https://name.local/`.
pub const DEFAULT_PORT: u16 = 443;

/// How long a connection may take to authenticate before it is dropped.
const AUTHENTICATION_DEADLINE_MICROS: u64 = 10_000_000;

static ALPN: [&[u8]; 1] = [b"h3"];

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
    /// Store the program on this channel ([`Device::program`]); it is new.
    #[cfg(feature = "programs")]
    StoreProgram(hs_programs::Channel),
}

/// What every connection shares.
pub(crate) struct Shared {
    identity: IdentitySecret,
    identity_public: Box<[u8; PUBLIC_LEN]>,
    fingerprint: Fingerprint,
    state: State,
    app: &'static [u8],
    app_hash: [u8; 32],
    entropy: fn(&mut [u8]),
    actions: VecDeque<Action>,
    /// The output changed and connections have not been told yet.
    output_changed: bool,
    #[cfg(feature = "programs")]
    programs: hs_programs::Programs,
}

impl Shared {
    fn set_output(&mut self, on: bool) {
        if self.state.output != on {
            self.state.output = on;
            self.actions.push_back(Action::SetOutput(on));
            self.actions.push_back(Action::Persist);
            self.output_changed = true;
        }
    }
}

struct Slot<A> {
    peer: A,
    conn: Box<Conn>,
    wt: Wt,
    /// When an unauthenticated connection is given up on.
    deadline: Instant,
}

/// A device. `A` is whatever the platform uses for a peer's address.
pub struct Device<A> {
    shared: Shared,
    secrets: DeviceSecrets,
    transport: TransportSecret,
    tls: Option<(Period, &'static Config<'static>)>,
    slots: Vec<Slot<A>>,
    max_connections: usize,
    provisioning: Provisioning,
    listening: bool,
    /// A moment at which the time of day was known.
    clock: Option<(Instant, u64)>,
}

impl<A: Copy + PartialEq> Device<A> {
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
        let identity = secrets.identity();
        let public = identity.public();
        let state = stored.and_then(State::from_bytes).unwrap_or_default();
        Self {
            listening: state.users.is_empty(),
            shared: Shared {
                fingerprint: public.fingerprint(),
                identity_public: Box::new(public.to_bytes()),
                identity,
                state,
                app: web_app,
                app_hash: sha256(&[web_app]),
                entropy,
                actions: VecDeque::new(),
                output_changed: false,
                #[cfg(feature = "programs")]
                programs: hs_programs::Programs::new(),
            },
            transport: secrets.transport(),
            secrets,
            tls: None,
            slots: Vec::new(),
            max_connections,
            provisioning: Provisioning::new(),
            clock: None,
        }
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
    /// no authentication of its own.
    pub fn request(&mut self, request: &[u8]) -> Vec<u8> {
        let reply = match app::handle(&mut self.shared, request) {
            app::Reply::Bytes(bytes) => bytes,
            app::Reply::App => {
                let mut bytes = alloc::vec![app::STATUS_OK];
                bytes.extend_from_slice(self.shared.app);
                bytes
            }
        };
        self.announce_output();
        reply
    }

    /// The next thing the platform should do, if anything.
    pub fn poll_action(&mut self) -> Option<Action> {
        self.shared.actions.pop_front()
    }

    /// Tells the device the time of day, from a network time source. The
    /// device cannot accept connections until it knows the time, because
    /// its certificate is chosen by date.
    pub fn set_unix_time(&mut self, now: Instant, unix_seconds: u64) {
        self.clock = Some((now, unix_seconds));
    }

    /// The time of day, if the device knows it.
    pub fn unix_time(&self, now: Instant) -> Option<u64> {
        let (then, unix) = self.clock?;
        Some(unix + now.as_micros().saturating_sub(then.as_micros()) / 1_000_000)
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

    /// Feeds microphone samples at [`AUDIO_RATE`].
    pub fn push_audio(&mut self, now: Instant, samples: &[i16]) {
        if !self.listening {
            return;
        }
        let Some((request, mut sealer)) = self.provisioning.hear(&self.secrets, samples) else {
            return;
        };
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
                .answer(&mut sealer, &status, self.shared.entropy);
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
        self.provisioning.pending = Some((request, sealer));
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

    /// Reports that the network asked for by [`Action::JoinNetwork`] was
    /// joined, with the address and UDP port the device can be reached at.
    pub fn network_joined(&mut self, ipv4: [u8; 4], port: u16) {
        let Some((request, mut sealer)) = self.provisioning.pending.take() else {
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
        self.shared.actions.push_back(Action::Persist);
        self.listening = false;
        let status = ProvisionStatus::Joined { ipv4, port };
        self.provisioning
            .answer(&mut sealer, &status, self.shared.entropy);
    }

    /// Reports that the network could not be joined, and why. The device
    /// says so over sound and keeps listening.
    pub fn network_failed(&mut self, status: ProvisionStatus) {
        if let Some((_, mut sealer)) = self.provisioning.pending.take() {
            self.provisioning
                .answer(&mut sealer, &status, self.shared.entropy);
        }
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
        // A connection borrows its configuration for as long as it lives,
        // and connections outlive the week they started in. Each week's
        // configuration (under 1 kB) is therefore never freed.
        let identity = Identity::from_p256_secret(self.transport.expose())?;
        let identity: &'static Identity = Box::leak(Box::new(identity));
        let certificate = hs_cert::certificate(&self.transport.public(), period);
        let certificate: &'static [u8] = Box::leak(certificate.as_der().into());
        let mut config = Config::new(&ALPN);
        config.identity = Some(identity);
        config.x509_certificate = Some(certificate);
        // A browser refuses to connect at all unless it may open its three
        // HTTP/3 unidirectional streams.
        config.max_remote_uni_streams = MAX_REMOTE_UNI_STREAMS;
        config.max_remote_bidi_streams = MAX_REMOTE_BIDI_STREAMS;
        let config: &'static Config<'static> = Box::leak(Box::new(config));
        self.tls = Some((period, config));
        Some(config)
    }

    /// Handles a UDP packet that arrived on the device's port. The packet
    /// is decrypted in place.
    pub fn handle_udp(&mut self, now: Instant, from: A, packet: &mut [u8]) {
        let index = match self.slots.iter().position(|slot| slot.peer == from) {
            Some(index) => {
                self.slots[index].conn.handle_datagram(now, packet);
                index
            }
            None => {
                if self.slots.len() >= self.max_connections {
                    return;
                }
                let Some(config) = self.tls(now) else {
                    return;
                };
                let mut conn = Conn::new_boxed();
                let entropy = self.shared.entropy;
                if conn.accept(config, now, packet, None, entropy).is_err() {
                    return;
                }
                self.slots.push(Slot {
                    peer: from,
                    conn,
                    wt: Wt::new(),
                    deadline: Instant::from_micros(
                        now.as_micros() + AUTHENTICATION_DEADLINE_MICROS,
                    ),
                });
                self.slots.len() - 1
            }
        };
        self.pump(index);
    }

    /// Lets one connection react to what has happened to it.
    fn pump(&mut self, index: usize) {
        let slot = &mut self.slots[index];
        while let Some(event) = slot.conn.poll_event() {
            slot.wt.on_event(&mut slot.conn, &mut self.shared, event);
        }
        self.announce_output();
    }

    /// Tells every authenticated connection the output's state, if it has
    /// changed since they were last told.
    fn announce_output(&mut self) {
        if !core::mem::take(&mut self.shared.output_changed) {
            return;
        }
        let event = [app::EVENT_OUTPUT, u8::from(self.shared.state.output)];
        for slot in &mut self.slots {
            slot.wt.send_datagram(&mut slot.conn, &event);
        }
    }

    /// The next UDP packet to send, and to whom.
    pub fn poll_udp(&mut self, now: Instant, out: &mut [u8]) -> Option<(usize, A)> {
        let mut index = 0;
        while index < self.slots.len() {
            let slot = &mut self.slots[index];
            if let Some(n) = slot.conn.poll_transmit(now, out) {
                return Some((n, slot.peer));
            }
            // A closed connection is kept until its last packet has gone.
            if slot.conn.is_closed() {
                self.slots.swap_remove(index);
            } else {
                index += 1;
            }
        }
        None
    }

    /// When [`Device::handle_timeout`] next needs calling, if at all.
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.slots
            .iter()
            .flat_map(|slot| {
                let unauthenticated = slot.wt.user.is_none().then_some(slot.deadline);
                [slot.conn.poll_timeout(), unauthenticated]
            })
            .flatten()
            .min_by_key(|instant| instant.as_micros())
    }

    /// Runs whatever timers are due.
    pub fn handle_timeout(&mut self, now: Instant) {
        for index in 0..self.slots.len() {
            let slot = &mut self.slots[index];
            if slot.wt.user.is_none() && slot.deadline.as_micros() <= now.as_micros() {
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
            self.pump(index);
        }
    }
}
