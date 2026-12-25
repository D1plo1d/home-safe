//! What a device has to remember across restarts.

use alloc::vec::Vec;

use hs_crypto::identity::Fingerprint;
use hs_lookup::Lookup;
use hs_provision::{Hostname, Ssid, WifiSecret};

use crate::cluster::{MAX_PEERS, Peer};

const VERSION: u8 = 1;

/// The network a device was told to join, and the name to announce there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    /// Network name.
    pub ssid: Ssid,
    /// Its credential.
    pub secret: WifiSecret,
    /// The device's mDNS name, without `.local`.
    pub hostname: Hostname,
}

/// Everything the device keeps in flash besides its root secret.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The network to join. `None` until the device has been provisioned.
    pub network: Option<Network>,
    /// Identities allowed to open a session. The first is the owner.
    pub users: Vec<Fingerprint>,
    /// The state of the device's switched output.
    pub output: bool,
    /// Whether the device follows the beta channel for its programs.
    pub beta: bool,
    /// Devices of its fleet this one knows where to find: its cell's
    /// members, found through the DHT and from each other, and any device
    /// the owner's app named to start from.
    pub peers: Vec<Peer>,
    /// An election term this device has not reached: after a restart it
    /// starts there, above any term it may have voted in.
    pub election_ceiling: u64,
    /// Where the device says where it is, if anywhere: a lookup server and
    /// the token its record is made from.
    pub lookup: Option<Lookup>,
    /// What the lookup server last accepted from this device (its
    /// addresses, as the Addresses request lists them), so that a restart
    /// at the same address sends nothing. Empty if nothing.
    pub published: Vec<u8>,
    /// The roots the lookup server's certificate is checked against, as a
    /// bundle (`hs_chain`) from a browser. Empty if none: then the
    /// certificate is not checked.
    pub roots: Vec<u8>,
    /// The owner's tailnet, if Tailscale is on (feature `tailscale`).
    pub tailscale: Option<TailscaleSettings>,
    /// The owner does not want its radio used to reach the others of its cell
    /// (feature `nearby`).
    pub radio_off: bool,
    /// It is to make a Wi-Fi network of its own whenever the owner's is gone.
    pub hosts: bool,
}

/// Where the device's tailnet is: its control server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailscaleSettings {
    /// The control server's host name or address.
    pub host: alloc::string::String,
    /// Its port (plain HTTP; 80 for Tailscale's own).
    pub port: u16,
    /// Its Noise public key.
    pub key: [u8; 32],
}

impl TailscaleSettings {
    fn write(&self, out: &mut Vec<u8>) {
        out.push(self.host.len() as u8);
        out.extend_from_slice(self.host.as_bytes());
        out.extend_from_slice(&self.port.to_be_bytes());
        out.extend_from_slice(&self.key);
    }
}

impl State {
    /// Encodes the state for storage. The result contains the Wi-Fi
    /// credential and belongs in encrypted flash.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(VERSION);
        out.push(u8::from(self.output) | u8::from(self.beta) << 1);
        out.push(self.users.len() as u8);
        for user in &self.users {
            out.extend_from_slice(&user.0);
        }
        match &self.network {
            None => out.push(0),
            Some(network) => {
                out.push(1);
                for field in [
                    network.ssid.as_bytes(),
                    network.secret.expose(),
                    network.hostname.as_str().as_bytes(),
                ] {
                    out.push(field.len() as u8);
                    out.extend_from_slice(field);
                }
            }
        }
        // Added after the first devices were made, each after the last.
        // State written before one ends where it begins, and reads back
        // without it; a later one needs everything before it written.
        let ways = self.radio_off || self.hosts;
        let tailscale = self.tailscale.is_some() || ways;
        let roots = !self.roots.is_empty() || tailscale;
        let lookup = self.lookup.is_some() || !self.published.is_empty() || roots;
        if !self.peers.is_empty() || self.election_ceiling != 0 || lookup {
            out.push(self.peers.len() as u8);
            for peer in &self.peers {
                peer.write(&mut out);
            }
        }
        if self.election_ceiling != 0 || lookup {
            out.extend_from_slice(&self.election_ceiling.to_be_bytes());
        }
        if lookup {
            let field = self
                .lookup
                .as_ref()
                .map(Lookup::to_bytes)
                .unwrap_or_default();
            out.push(field.len() as u8);
            out.extend_from_slice(&field);
            out.push(self.published.len() as u8);
            out.extend_from_slice(&self.published);
        }
        if roots {
            // A bundle is at most hs_chain::MAX_BUNDLE_LEN, under 64 kB.
            // Empty (length zero) only before a later field.
            out.extend_from_slice(&(self.roots.len() as u16).to_be_bytes());
            out.extend_from_slice(&self.roots);
        }
        match &self.tailscale {
            Some(settings) => settings.write(&mut out),
            // No host: only before a later field.
            None if ways => out.push(0),
            None => {}
        }
        if ways {
            out.push(u8::from(self.radio_off) | u8::from(self.hosts) << 1);
        }
        out
    }

    /// Decodes stored state. Returns `None` for anything this version did
    /// not write, in which case the device starts unprovisioned.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut rest = bytes;
        let mut take = |n: usize| {
            let (head, tail) = rest.split_at_checked(n)?;
            rest = tail;
            Some(head)
        };
        if take(1)? != [VERSION] {
            return None;
        }
        let flags = take(1)?[0];
        if flags > 3 {
            return None;
        }
        let (output, beta) = (flags & 1 != 0, flags & 2 != 0);
        let count = usize::from(take(1)?[0]);
        let mut users = Vec::with_capacity(count);
        for _ in 0..count {
            users.push(Fingerprint(take(32)?.try_into().ok()?));
        }
        let network = match take(1)?[0] {
            0 => None,
            1 => {
                let mut field = || {
                    let len = usize::from(take(1)?[0]);
                    take(len)
                };
                let ssid = Ssid::new(field()?).ok()?;
                let secret = WifiSecret::new(field()?).ok()?;
                let hostname = Hostname::new(core::str::from_utf8(field()?).ok()?).ok()?;
                Some(Network {
                    ssid,
                    secret,
                    hostname,
                })
            }
            _ => return None,
        };
        let mut peers = Vec::new();
        // Nothing more is state from before peers existed.
        if let Some(count) = take(1) {
            let count = usize::from(count[0]);
            if count > MAX_PEERS {
                return None;
            }
            for _ in 0..count {
                peers.push(Peer::read(take(Peer::LEN)?.try_into().ok()?)?);
            }
        }
        let (election_ceiling, more) = match take(8) {
            Some(ceiling) => (u64::from_be_bytes(ceiling.try_into().ok()?), true),
            None => (0, false),
        };
        let (mut lookup, mut published, mut roots, mut tailscale) =
            (None, Vec::new(), Vec::new(), None);
        let mut ways = 0;
        // Taking nothing unless the ceiling was whole: what is left over
        // from a ceiling cut short must make the state unreadable.
        if let Some(len) = more.then(|| take(1)).flatten() {
            let field = take(usize::from(len[0]))?;
            lookup = match field {
                [] => None,
                field => Some(Lookup::from_bytes(field).ok()?),
            };
            let len = usize::from(take(1)?[0]);
            published = take(len)?.to_vec();
            if let Some(len) = take(2) {
                let len = u16::from_be_bytes(len.try_into().ok()?);
                roots = take(usize::from(len))?.to_vec();
                // Tailscale's settings, if any follow.
                match take(1) {
                    Some([0]) => {
                        ways = take(1)?[0];
                        if !(1..=3).contains(&ways) {
                            return None;
                        }
                    }
                    Some(host_len) => {
                        let host = core::str::from_utf8(take(usize::from(host_len[0]))?).ok()?;
                        let port = u16::from_be_bytes(take(2)?.try_into().ok()?);
                        let key: [u8; 32] = take(32)?.try_into().ok()?;
                        tailscale = Some(TailscaleSettings {
                            host: host.into(),
                            port,
                            key,
                        });
                        if let Some(more) = take(1) {
                            ways = more[0];
                            if !(1..=3).contains(&ways) {
                                return None;
                            }
                        }
                    }
                    None if len == 0 => return None,
                    None => {}
                }
            }
        }
        rest.is_empty().then_some(Self {
            network,
            users,
            output,
            beta,
            peers,
            election_ceiling,
            lookup,
            published,
            roots,
            tailscale,
            radio_off: ways & 1 != 0,
            hosts: ways & 2 != 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> State {
        State {
            network: Some(Network {
                ssid: Ssid::new(b"Attic Network").unwrap(),
                secret: WifiSecret::new(b"correct horse").unwrap(),
                hostname: Hostname::new("greenhouse-1").unwrap(),
            }),
            users: alloc::vec![Fingerprint([7; 32]), Fingerprint([9; 32])],
            output: true,
            beta: true,
            peers: alloc::vec![Peer {
                identity: Fingerprint([4; 32]),
                transport: hs_cert::TransportPublic([6; hs_cert::TRANSPORT_PUBLIC_LEN]),
                address: Some(([10, 0, 0, 7], 443)),
            }],
            election_ceiling: 48,
            lookup: Some(Lookup {
                token: [5; hs_lookup::TOKEN_LEN],
                host: hs_lookup::Host::new(b"lookup.example.net").unwrap(),
            }),
            published: alloc::vec![2, 1, 187, 4, 10, 0, 0, 7],
            roots: alloc::vec![0, 0, 0, 1, 0],
            tailscale: None,
            radio_off: false,
            hosts: false,
        }
    }

    #[test]
    fn the_ways_to_be_reached_read_back() {
        let tailscale = TailscaleSettings {
            host: "control.example.net".into(),
            port: 80,
            key: [3; 32],
        };
        for (radio_off, hosts) in [(true, false), (false, true), (true, true)] {
            for tailscale in [None, Some(tailscale.clone())] {
                for before in [State::default(), sample()] {
                    let state = State {
                        radio_off,
                        hosts,
                        tailscale: tailscale.clone(),
                        ..before
                    };
                    let bytes = state.to_bytes();
                    assert_eq!(State::from_bytes(&bytes), Some(state));
                    let mut wrong = bytes;
                    *wrong.last_mut().unwrap() = 0;
                    assert_eq!(State::from_bytes(&wrong), None);
                }
            }
        }
    }

    #[test]
    fn a_lookup_alone_reads_back() {
        let state = State {
            lookup: sample().lookup,
            ..State::default()
        };
        assert_eq!(State::from_bytes(&state.to_bytes()), Some(state));
        // And what was published without a lookup (one was cleared).
        let state = State {
            published: alloc::vec![1, 2, 3],
            ..State::default()
        };
        assert_eq!(State::from_bytes(&state.to_bytes()), Some(state));
    }

    #[test]
    fn roots_alone_read_back() {
        let state = State {
            roots: alloc::vec![9; 300],
            ..State::default()
        };
        assert_eq!(State::from_bytes(&state.to_bytes()), Some(state));
    }

    #[test]
    fn a_ceiling_without_peers_reads_back() {
        let state = State {
            election_ceiling: 16,
            ..State::default()
        };
        assert_eq!(State::from_bytes(&state.to_bytes()), Some(state));
    }

    #[test]
    fn state_saved_before_peers_existed_still_reads() {
        let mut old = sample();
        old.peers.clear();
        old.election_ceiling = 0;
        old.lookup = None;
        old.published.clear();
        old.roots.clear();
        let bytes = old.to_bytes();
        // Exactly what the first version wrote: nothing after the network.
        assert_eq!(bytes.last(), Some(&b'1'));
        assert_eq!(State::from_bytes(&bytes), Some(old));
    }

    #[test]
    fn round_trip() {
        for state in [State::default(), sample()] {
            assert_eq!(State::from_bytes(&state.to_bytes()), Some(state));
        }
    }

    #[test]
    fn anything_else_is_refused() {
        let bytes = sample().to_bytes();
        assert_eq!(State::from_bytes(&[]), None);
        // Cut just before the peers, it is state from before peers existed;
        // cut before the ceiling, it is state from before elections; cut
        // before the lookup, from before lookups; before the roots, from
        // before roots.
        let sample = sample();
        let lookup_len =
            2 + sample.lookup.as_ref().unwrap().to_bytes().len() + sample.published.len();
        let before_roots = bytes.len() - 2 - sample.roots.len();
        let before_lookup = before_roots - lookup_len;
        let before_ceiling = before_lookup - 8;
        let before_peers = before_ceiling - 1 - Peer::LEN;
        let ends = [before_peers, before_ceiling, before_lookup, before_roots];
        for cut in (0..bytes.len()).filter(|cut| !ends.contains(cut)) {
            assert_eq!(State::from_bytes(&bytes[..cut]), None, "cut at {cut}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(State::from_bytes(&longer), None);
        let mut other_version = bytes;
        other_version[0] = 2;
        assert_eq!(State::from_bytes(&other_version), None);
    }
}
