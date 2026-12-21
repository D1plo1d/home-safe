//! What the device keeps of the control server's map: its own address,
//! the peers that may reach it, and where the DERP relays are. Read from
//! the map stream as it arrives, in fixed tables; the rest of each map
//! response (host details, DNS, user profiles, capabilities) is skipped
//! without being stored.

use crate::json::{Malformed, Token, Tokenizer};

/// Endpoints kept a peer: its IPv4 addresses that might reach it directly.
pub const ENDPOINTS: usize = 4;
/// Longest DERP host name kept.
pub const HOST: usize = 40;
/// Longest own DNS name kept.
pub const NAME: usize = 64;

/// A peer on the tailnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Peer {
    /// The control server's id for it.
    pub id: i64,
    /// Its WireGuard key.
    pub key: [u8; 32],
    /// Its disco key.
    pub disco: [u8; 32],
    /// Its tailnet IPv4 address.
    pub ipv4: [u8; 4],
    /// Its home DERP region.
    pub home_derp: u16,
    /// IPv4 endpoints, address and port.
    pub endpoints: [([u8; 4], u16); ENDPOINTS],
    /// How many endpoints are set.
    pub endpoint_count: u8,
    /// Whether control says it is online.
    pub online: bool,
    stale: bool,
}

impl Peer {
    const EMPTY: Self = Self {
        id: 0,
        key: [0; 32],
        disco: [0; 32],
        ipv4: [0; 4],
        home_derp: 0,
        endpoints: [([0; 4], 0); ENDPOINTS],
        endpoint_count: 0,
        online: false,
        stale: false,
    };
}

/// A DERP region and the first relay in it this side can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    /// Region id.
    pub id: u16,
    /// Relay host name.
    pub host: [u8; HOST],
    /// Its length.
    pub host_len: u8,
    /// Relay IPv4 address, if given.
    pub ipv4: [u8; 4],
    /// TLS port (443 unless said).
    pub derp_port: u16,
    /// STUN port (3478 unless said, 0 for none).
    pub stun_port: u16,
}

impl Default for Region {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl Region {
    const EMPTY: Self = Self {
        id: 0,
        host: [0; HOST],
        host_len: 0,
        ipv4: [0; 4],
        derp_port: 0,
        stun_port: 0,
    };

    /// The host name.
    pub fn host(&self) -> &str {
        core::str::from_utf8(&self.host[..self.host_len as usize]).unwrap_or("")
    }
}

/// The map as this side keeps it.
pub struct Netmap<const PEERS: usize, const REGIONS: usize> {
    /// This node's tailnet IPv4 address.
    pub ipv4: Option<[u8; 4]>,
    /// This node's DNS name, as control gave it.
    pub name: [u8; NAME],
    /// Its length.
    pub name_len: u8,
    /// Peers.
    pub peers: [Peer; PEERS],
    /// How many.
    pub peer_count: usize,
    /// Peers left out because the table was full.
    pub peers_dropped: usize,
    /// DERP regions.
    pub regions: [Region; REGIONS],
    /// How many.
    pub region_count: usize,
    /// Map responses read.
    pub responses: u32,
}

impl<const PEERS: usize, const REGIONS: usize> Default for Netmap<PEERS, REGIONS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const PEERS: usize, const REGIONS: usize> Netmap<PEERS, REGIONS> {
    /// An empty map.
    pub const fn new() -> Self {
        Self {
            ipv4: None,
            name: [0; NAME],
            name_len: 0,
            peers: [Peer::EMPTY; PEERS],
            peer_count: 0,
            peers_dropped: 0,
            regions: [Region::EMPTY; REGIONS],
            region_count: 0,
            responses: 0,
        }
    }
}

impl<const PEERS: usize, const REGIONS: usize> Netmap<PEERS, REGIONS> {
    /// The peers.
    pub fn peers(&self) -> &[Peer] {
        &self.peers[..self.peer_count]
    }

    /// The regions.
    pub fn regions(&self) -> &[Region] {
        &self.regions[..self.region_count]
    }

    /// A peer by its WireGuard key.
    pub fn peer_by_key(&self, key: &[u8; 32]) -> Option<&Peer> {
        self.peers().iter().find(|p| &p.key == key)
    }

    /// A peer by its disco key.
    pub fn peer_by_disco(&self, disco: &[u8; 32]) -> Option<&Peer> {
        self.peers().iter().find(|p| &p.disco == disco)
    }

    /// A peer by its tailnet address.
    pub fn peer_by_ip(&self, ip: [u8; 4]) -> Option<&Peer> {
        self.peers().iter().find(|p| p.ipv4 == ip)
    }

    fn upsert(&mut self, peer: Peer) {
        if let Some(p) = self.peers[..self.peer_count]
            .iter_mut()
            .find(|p| p.id == peer.id)
        {
            *p = peer;
        } else if self.peer_count < PEERS {
            self.peers[self.peer_count] = peer;
            self.peer_count += 1;
        } else {
            self.peers_dropped += 1;
        }
    }

    fn remove(&mut self, keep: impl Fn(&Peer) -> bool) {
        let mut w = 0;
        for r in 0..self.peer_count {
            if keep(&self.peers[r]) {
                self.peers[w] = self.peers[r];
                w += 1;
            }
        }
        self.peer_count = w;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ctx {
    Skip,
    Root,
    SelfNode,
    SelfAddresses,
    Peers,
    PeersChanged,
    Peer,
    PeerAddresses,
    PeerEndpoints,
    Removed,
    Patches,
    Patch,
    PatchEndpoints,
    DerpMap,
    Regions,
    Region,
    DerpNodes,
    DerpNode,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum K {
    Other,
    Node,
    Peers,
    PeersChanged,
    PeersRemoved,
    PeersChangedPatch,
    DerpMap,
    Regions,
    Nodes,
    Addresses,
    Endpoints,
    Key,
    DiscoKey,
    Id,
    NodeId,
    HomeDerp,
    Derp,
    DerpRegion,
    Online,
    Name,
    HostName,
    Ipv4,
    RegionId,
    StunPort,
    DerpPort,
    StunOnly,
    KeepAlive,
}

fn key_of(k: &[u8]) -> K {
    match k {
        b"Node" => K::Node,
        b"Peers" => K::Peers,
        b"PeersChanged" => K::PeersChanged,
        b"PeersRemoved" => K::PeersRemoved,
        b"PeersChangedPatch" => K::PeersChangedPatch,
        b"DERPMap" => K::DerpMap,
        b"Regions" => K::Regions,
        b"Nodes" => K::Nodes,
        b"Addresses" => K::Addresses,
        b"Endpoints" => K::Endpoints,
        b"Key" => K::Key,
        b"DiscoKey" => K::DiscoKey,
        b"ID" => K::Id,
        b"NodeID" => K::NodeId,
        b"HomeDERP" => K::HomeDerp,
        b"DERP" => K::Derp,
        b"DERPRegion" => K::DerpRegion,
        b"Online" => K::Online,
        b"Name" => K::Name,
        b"HostName" => K::HostName,
        b"IPv4" => K::Ipv4,
        b"RegionID" => K::RegionId,
        b"STUNPort" => K::StunPort,
        b"DERPPort" => K::DerpPort,
        b"STUNOnly" => K::StunOnly,
        b"KeepAlive" => K::KeepAlive,
        _ => K::Other,
    }
}

#[derive(Clone, Copy)]
struct DerpNode {
    region: u16,
    host: [u8; HOST],
    host_len: u8,
    ipv4: [u8; 4],
    derp_port: u16,
    stun_port: u16,
    stun_only: bool,
}

impl Default for DerpNode {
    fn default() -> Self {
        Self::FRESH
    }
}

impl DerpNode {
    const EMPTY: Self = Self {
        region: 0,
        host: [0; HOST],
        host_len: 0,
        ipv4: [0; 4],
        derp_port: 0,
        stun_port: 0,
        stun_only: false,
    };
    const FRESH: Self = Self {
        derp_port: 443,
        stun_port: 3478,
        ..Self::EMPTY
    };
}

/// Reads map responses: a four-byte little-endian length, then that much
/// JSON, again and again.
pub struct Reader<const PEERS: usize, const REGIONS: usize> {
    json: Tokenizer,
    length: [u8; 4],
    length_have: usize,
    left: usize,
    stack: [Ctx; 32],
    key: K,
    peer: Peer,
    patch_endpoints_set: bool,
    /// From the patch: 0 not said, 1 offline, 2 online.
    patch_online: u8,
    node: DerpNode,
    region_id: u16,
    /// The last response asked only to keep the stream alive.
    pub keep_alive: bool,
}

impl<const PEERS: usize, const REGIONS: usize> Default for Reader<PEERS, REGIONS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const PEERS: usize, const REGIONS: usize> Reader<PEERS, REGIONS> {
    /// Ready for the first response.
    pub const fn new() -> Self {
        Self {
            json: Tokenizer::new(),
            length: [0; 4],
            length_have: 0,
            left: 0,
            stack: [Ctx::Skip; 32],
            key: K::Other,
            peer: Peer::EMPTY,
            patch_endpoints_set: false,
            patch_online: 0,
            node: DerpNode::EMPTY,
            region_id: 0,
            keep_alive: false,
        }
    }

    /// Feeds bytes of the stream. Returns how many responses finished.
    pub fn feed(
        &mut self,
        mut input: &[u8],
        map: &mut Netmap<PEERS, REGIONS>,
    ) -> Result<u32, Malformed> {
        let mut finished = 0;
        while !input.is_empty() {
            if self.left == 0 {
                let take = (4 - self.length_have).min(input.len());
                self.length[self.length_have..self.length_have + take]
                    .copy_from_slice(&input[..take]);
                self.length_have += take;
                input = &input[take..];
                if self.length_have == 4 {
                    self.length_have = 0;
                    self.left = u32::from_le_bytes(self.length) as usize;
                    self.json = Tokenizer::new();
                    self.keep_alive = false;
                    if self.left == 0 {
                        return Err(Malformed);
                    }
                }
                continue;
            }
            let take = self.left.min(input.len());
            let (chunk, rest) = input.split_at(take);
            input = rest;
            self.left -= take;
            let mut json = core::mem::take(&mut self.json);
            let mut failed = false;
            json.feed(chunk, &mut |t, d| {
                if self.token(t, d, map).is_err() {
                    failed = true;
                }
            })?;
            if self.left == 0 {
                json.end(&mut |t, d| {
                    if self.token(t, d, map).is_err() {
                        failed = true;
                    }
                })?;
                map.responses += 1;
                finished += 1;
            }
            self.json = json;
            if failed {
                return Err(Malformed);
            }
        }
        Ok(finished)
    }

    fn token(
        &mut self,
        t: Token<'_>,
        d: u8,
        map: &mut Netmap<PEERS, REGIONS>,
    ) -> Result<(), Malformed> {
        let depth = depth_of(&t, d as usize);
        let here = if depth == 0 {
            Ctx::Skip
        } else {
            self.stack[depth - 1]
        };
        match t {
            Token::Key(k, whole) => {
                self.key = if whole { key_of(k) } else { K::Other };
                // A region's key is its id.
                if here == Ctx::Regions {
                    self.region_id = number(k).unwrap_or(0) as u16;
                }
            }
            Token::BeginObject | Token::BeginArray => {
                let child = self.child(here, depth == 0);
                self.enter(child, map);
                // `depth` counted the container just opened.
                self.stack[depth.min(31)] = child;
                self.key = K::Other;
            }
            Token::EndObject | Token::EndArray => {
                let closing = self.stack[depth];
                self.leave(closing, map);
            }
            Token::Str(s, whole) => {
                if whole {
                    self.string(here, s, map);
                }
                self.key = K::Other;
            }
            Token::Number(n) => {
                if let Some(v) = number(n) {
                    self.number(here, v, map);
                }
                self.key = K::Other;
            }
            Token::Bool(b) => {
                match (here, self.key) {
                    (Ctx::Peer, K::Online) => self.peer.online = b,
                    (Ctx::Patch, K::Online) => self.patch_online = 1 + b as u8,
                    (Ctx::DerpNode, K::StunOnly) => self.node.stun_only = b,
                    (Ctx::Root, K::KeepAlive) => self.keep_alive = b,
                    _ => {}
                }
                self.key = K::Other;
            }
            Token::Null => self.key = K::Other,
        }
        Ok(())
    }

    fn child(&self, parent: Ctx, top: bool) -> Ctx {
        if top {
            return Ctx::Root;
        }
        match (parent, self.key) {
            (Ctx::Root, K::Node) => Ctx::SelfNode,
            (Ctx::Root, K::Peers) => Ctx::Peers,
            (Ctx::Root, K::PeersChanged) => Ctx::PeersChanged,
            (Ctx::Root, K::PeersRemoved) => Ctx::Removed,
            (Ctx::Root, K::PeersChangedPatch) => Ctx::Patches,
            (Ctx::Root, K::DerpMap) => Ctx::DerpMap,
            (Ctx::SelfNode, K::Addresses) => Ctx::SelfAddresses,
            (Ctx::Peers | Ctx::PeersChanged, _) => Ctx::Peer,
            (Ctx::Peer, K::Addresses) => Ctx::PeerAddresses,
            (Ctx::Peer, K::Endpoints) => Ctx::PeerEndpoints,
            (Ctx::Patches, _) => Ctx::Patch,
            (Ctx::Patch, K::Endpoints) => Ctx::PatchEndpoints,
            (Ctx::DerpMap, K::Regions) => Ctx::Regions,
            (Ctx::Regions, _) => Ctx::Region,
            (Ctx::Region, K::Nodes) => Ctx::DerpNodes,
            (Ctx::DerpNodes, _) => Ctx::DerpNode,
            _ => Ctx::Skip,
        }
    }

    fn enter(&mut self, ctx: Ctx, map: &mut Netmap<PEERS, REGIONS>) {
        match ctx {
            Ctx::Peers => {
                for p in map.peers[..map.peer_count].iter_mut() {
                    p.stale = true;
                }
            }
            Ctx::Peer => self.peer = Peer::default(),
            Ctx::Patch => {
                self.peer = Peer::default();
                self.patch_endpoints_set = false;
                self.patch_online = 0;
            }
            Ctx::PeerEndpoints | Ctx::PatchEndpoints => {
                self.peer.endpoint_count = 0;
                if ctx == Ctx::PatchEndpoints {
                    self.patch_endpoints_set = true;
                }
            }
            Ctx::Regions => map.region_count = 0,
            Ctx::DerpNode => self.node = DerpNode::FRESH,
            _ => {}
        }
    }

    fn leave(&mut self, ctx: Ctx, map: &mut Netmap<PEERS, REGIONS>) {
        match ctx {
            Ctx::Peer => {
                if self.peer.key != [0; 32] {
                    map.upsert(self.peer);
                }
            }
            Ctx::Peers => map.remove(|p| !p.stale),
            Ctx::Patch => {
                let patch = self.peer;
                let endpoints = self.patch_endpoints_set;
                if let Some(p) = map.peers[..map.peer_count]
                    .iter_mut()
                    .find(|p| p.id == patch.id)
                {
                    if patch.home_derp != 0 {
                        p.home_derp = patch.home_derp;
                    }
                    if patch.disco != [0; 32] {
                        p.disco = patch.disco;
                    }
                    if patch.key != [0; 32] {
                        p.key = patch.key;
                    }
                    if endpoints {
                        p.endpoints = patch.endpoints;
                        p.endpoint_count = patch.endpoint_count;
                    }
                    if self.patch_online != 0 {
                        p.online = self.patch_online == 2;
                    }
                }
            }
            Ctx::DerpNode => {
                let n = self.node;
                let region = if n.region != 0 {
                    n.region
                } else {
                    self.region_id
                };
                let known = map.regions[..map.region_count]
                    .iter()
                    .any(|r| r.id == region);
                if !n.stun_only && n.host_len > 0 && !known && map.region_count < REGIONS {
                    map.regions[map.region_count] = Region {
                        id: region,
                        host: n.host,
                        host_len: n.host_len,
                        ipv4: n.ipv4,
                        derp_port: n.derp_port,
                        stun_port: n.stun_port,
                    };
                    map.region_count += 1;
                }
            }
            _ => {}
        }
    }

    fn string(&mut self, here: Ctx, s: &[u8], map: &mut Netmap<PEERS, REGIONS>) {
        match (here, self.key) {
            (Ctx::SelfAddresses, _) => {
                if let Some((ip, 32)) = prefix_v4(s) {
                    map.ipv4 = Some(ip);
                }
            }
            (Ctx::SelfNode, K::Name) => {
                let n = s.len().min(NAME);
                map.name[..n].copy_from_slice(&s[..n]);
                map.name_len = n as u8;
            }
            (Ctx::Peer | Ctx::Patch, K::Key) => {
                if let Some(k) = hex_key(s, b"nodekey:") {
                    self.peer.key = k;
                }
            }
            (Ctx::Peer | Ctx::Patch, K::DiscoKey) => {
                if let Some(k) = hex_key(s, b"discokey:") {
                    self.peer.disco = k;
                }
            }
            (Ctx::Peer, K::Derp) => {
                // Legacy form: "127.3.3.40:<region>".
                if let Some(r) = s.strip_prefix(b"127.3.3.40:").and_then(number)
                    && self.peer.home_derp == 0
                {
                    self.peer.home_derp = r as u16;
                }
            }
            (Ctx::PeerAddresses, _) => {
                if let Some((ip, 32)) = prefix_v4(s) {
                    self.peer.ipv4 = ip;
                }
            }
            (Ctx::PeerEndpoints | Ctx::PatchEndpoints, _) => {
                if let Some(ep) = endpoint_v4(s) {
                    let i = self.peer.endpoint_count as usize;
                    if i < ENDPOINTS {
                        self.peer.endpoints[i] = ep;
                        self.peer.endpoint_count += 1;
                    }
                }
            }
            (Ctx::DerpNode, K::HostName) => {
                if s.len() <= HOST {
                    self.node.host[..s.len()].copy_from_slice(s);
                    self.node.host_len = s.len() as u8;
                }
            }
            (Ctx::DerpNode, K::Ipv4) => {
                if let Some(ip) = ipv4(s) {
                    self.node.ipv4 = ip;
                }
            }
            _ => {}
        }
    }

    fn number(&mut self, here: Ctx, v: i64, map: &mut Netmap<PEERS, REGIONS>) {
        match (here, self.key) {
            (Ctx::Peer, K::Id) | (Ctx::Patch, K::NodeId) => self.peer.id = v,
            (Ctx::Peer, K::HomeDerp) | (Ctx::Patch, K::DerpRegion) => {
                self.peer.home_derp = v as u16
            }
            (Ctx::Removed, _) => map.remove(|p| p.id != v),
            (Ctx::DerpNode, K::RegionId) => self.node.region = v as u16,
            (Ctx::DerpNode, K::DerpPort) if v > 0 => self.node.derp_port = v as u16,
            (Ctx::DerpNode, K::StunPort) => {
                self.node.stun_port = if v < 0 {
                    0
                } else if v == 0 {
                    3478
                } else {
                    v as u16
                }
            }
            _ => {}
        }
    }
}

/// The tokenizer reports depth after the token; this gives the index of
/// the container the token concerns.
fn depth_of(t: &Token<'_>, d: usize) -> usize {
    match t {
        // The new container, already counted.
        Token::BeginObject | Token::BeginArray => d - 1,
        // The closed container sat at index d.
        _ => d,
    }
}

fn number(s: &[u8]) -> Option<i64> {
    let (neg, digits) = match s.split_first()? {
        (b'-', rest) => (true, rest),
        _ => (false, s),
    };
    if digits.is_empty() {
        return None;
    }
    let mut v: i64 = 0;
    for &c in digits {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((c - b'0') as i64)?;
    }
    Some(if neg { -v } else { v })
}

fn hex_key(s: &[u8], prefix: &[u8]) -> Option<[u8; 32]> {
    let hex = s.strip_prefix(prefix)?;
    if hex.len() != 64 {
        return None;
    }
    let mut k = [0u8; 32];
    for i in 0..32 {
        let hi = (hex[2 * i] as char).to_digit(16)?;
        let lo = (hex[2 * i + 1] as char).to_digit(16)?;
        k[i] = (hi << 4 | lo) as u8;
    }
    Some(k)
}

fn ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let mut ip = [0u8; 4];
    let mut parts = s.split(|&c| c == b'.');
    for slot in ip.iter_mut() {
        let p = parts.next()?;
        let v = number(p)?;
        if !(0..=255).contains(&v) || p.len() > 3 {
            return None;
        }
        *slot = v as u8;
    }
    parts.next().is_none().then_some(ip)
}

fn prefix_v4(s: &[u8]) -> Option<([u8; 4], u8)> {
    let slash = s.iter().position(|&c| c == b'/')?;
    Some((ipv4(&s[..slash])?, number(&s[slash + 1..])? as u8))
}

fn endpoint_v4(s: &[u8]) -> Option<([u8; 4], u16)> {
    let colon = s.iter().rposition(|&c| c == b':')?;
    let port = number(&s[colon + 1..])?;
    Some((ipv4(&s[..colon])?, u16::try_from(port).ok()?))
}
