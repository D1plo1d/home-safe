//! A Tailscale control server and DERP relay for tests. It speaks enough of
//! the real protocols for Tailscale's own Rust client and for this
//! project's device to join a tailnet, sign in, see each other in their
//! maps, and talk through the relay.
//!
//! - Control, on one TCP port: `GET /key` (the server's key, plain HTTP),
//!   the sign-in page `GET /a/<id>` with an "Approve" button
//!   (`POST /a/<id>/approve`), and `POST /ts2021`: the Noise channel with
//!   HTTP/2 inside it for `/machine/register` and `/machine/map`.
//! - A DERP relay over TLS (the RSA test chain for `localhost` in
//!   `tools/test-certs`) and a STUN responder.
//!
//! Every node of every account is in one tailnet, and every node may
//! reach every other. **Never for real use**: no persistence, no access
//! rules, keys made up at start.

#![allow(clippy::too_many_lines)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::BytesMut;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, mpsc};
use tokio_util::codec::{Decoder, Encoder};

use hs_tailnet::crypto;

/// The capability version the server speaks.
pub const CAPABILITY_VERSION: u16 = 130;
/// The auth key every test server accepts.
pub const AUTH_KEY: &str = "tskey-auth-test-0123456789";

/// Who is connected to the relay, by node key.
type Hub = Arc<Mutex<HashMap<[u8; 32], mpsc::UnboundedSender<Vec<u8>>>>>;

const CERTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/test-certs");

/// A node as the server knows it.
#[derive(Clone, Debug)]
pub struct NodeInfo {
    /// Its id.
    pub id: i64,
    /// Its WireGuard key.
    pub node_key: [u8; 32],
    /// Its disco key, once it has sent one.
    pub disco_key: Option<[u8; 32]>,
    /// The name it asked for.
    pub hostname: String,
    /// Its tailnet address.
    pub ip: Ipv4Addr,
    /// Endpoints it reported.
    pub endpoints: Vec<String>,
    /// Its home relay region (0 if it has not said).
    pub home_derp: u16,
    /// Whether it is let in.
    pub authorized: bool,
    /// The id in its sign-in address.
    pub auth_id: String,
}

#[derive(Default)]
struct State {
    nodes: Vec<NodeInfo>,
    next_id: i64,
}

/// A running test server.
#[derive(Clone)]
pub struct Server {
    /// Control's address (plain HTTP).
    pub control: SocketAddr,
    /// The relay's address (TLS).
    pub relay: SocketAddr,
    /// The STUN responder's address.
    pub stun: SocketAddr,
    /// Control's Noise public key.
    pub control_public: [u8; 32],
    control_private: [u8; 32],
    relay_private: [u8; 32],
    state: Arc<Mutex<State>>,
    changed: broadcast::Sender<()>,
}

impl Server {
    /// Starts everything on `ip`, on ports the system picks.
    pub async fn start(ip: IpAddr) -> std::io::Result<Self> {
        let control = TcpListener::bind((ip, 0)).await?;
        let relay = TcpListener::bind((ip, 0)).await?;
        let stun = UdpSocket::bind((ip, 0)).await?;
        let control_private = [0x51; 32];
        let (changed, _) = broadcast::channel(64);
        let server = Self {
            control: control.local_addr()?,
            relay: relay.local_addr()?,
            stun: stun.local_addr()?,
            control_public: crypto::public(&control_private),
            control_private,
            relay_private: [0x52; 32],
            state: Arc::new(Mutex::new(State {
                nodes: vec![],
                next_id: 1,
            })),
            changed,
        };
        let s = server.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = control.accept().await {
                let s = s.clone();
                tokio::spawn(async move {
                    let _ = s.control_connection(tcp).await;
                });
            }
        });
        let s = server.clone();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(relay_config()));
        tokio::spawn(async move {
            let hub = Arc::new(Mutex::new(HashMap::<
                [u8; 32],
                mpsc::UnboundedSender<Vec<u8>>,
            >::new()));
            while let Ok((tcp, _)) = relay.accept().await {
                let (s, tls, hub) = (s.clone(), tls.clone(), hub.clone());
                tokio::spawn(async move {
                    if let Ok(stream) = tls.accept(tcp).await {
                        let _ = s.relay_connection(stream, hub).await;
                    }
                });
            }
        });
        tokio::spawn(stun_responder(stun));
        Ok(server)
    }

    /// The nodes it knows.
    pub fn nodes(&self) -> Vec<NodeInfo> {
        self.state.lock().unwrap().nodes.clone()
    }

    /// Lets in the node with this sign-in id, as the sign-in page does.
    pub fn approve(&self, auth_id: &str) -> bool {
        let found = {
            let mut st = self.state.lock().unwrap();
            let node = st.nodes.iter_mut().find(|n| n.auth_id == auth_id);
            node.map(|n| n.authorized = true).is_some()
        };
        let _ = self.changed.send(());
        found
    }

    /// The bundle of roots a device needs to trust the relay's
    /// certificate (`hs_chain` format).
    pub fn relay_roots() -> Vec<u8> {
        let der = std::fs::read(format!("{CERTS}/rsa-root.der")).expect("the test root");
        let mut out = 1u32.to_be_bytes().to_vec();
        out.push(1);
        out.extend_from_slice(&anchor(&der));
        out
    }

    // ---- Control --------------------------------------------------------

    async fn control_connection(&self, mut tcp: TcpStream) -> std::io::Result<()> {
        let (head, rest) = read_head(&mut tcp).await?;
        let first = head.lines().next().unwrap_or("");
        let mut parts = first.split(' ');
        let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        // Some clients send the absolute form: http://host:port/path.
        let path = match path.strip_prefix("http://") {
            Some(rest) => rest.find('/').map_or("/", |i| &rest[i..]),
            None => path,
        };
        let path_only = path.split('?').next().unwrap_or("");
        match (method, path_only) {
            ("GET", "/key") => {
                let body = json!({
                    "legacyPublicKey": format!("mkey:{}", hex(&[0x53; 32])),
                    "publicKey": format!("mkey:{}", hex(&self.control_public)),
                })
                .to_string();
                respond(&mut tcp, "200 OK", "application/json", &body).await
            }
            ("GET", p) if p.starts_with("/a/") => {
                let id = &p[3..];
                let known = self
                    .state
                    .lock()
                    .unwrap()
                    .nodes
                    .iter()
                    .any(|n| n.auth_id == id);
                let page = if known {
                    format!(
                        "<!doctype html><meta name=viewport content='width=device-width'><title>Test tailnet</title>\
                         <h1>Add a device to the test tailnet</h1><form method=post action='/a/{id}/approve'>\
                         <button id=approve>Approve</button></form>"
                    )
                } else {
                    "<!doctype html><title>Test tailnet</title><p>No such sign-in.".into()
                };
                respond(&mut tcp, "200 OK", "text/html", &page).await
            }
            ("POST", p) if p.starts_with("/a/") && p.ends_with("/approve") => {
                let id = &p[3..p.len() - 8];
                let ok = self.approve(id);
                let page = if ok {
                    "<!doctype html><title>Test tailnet</title><h1 id=done>Approved. You can close this window.</h1>"
                } else {
                    "no such sign-in"
                };
                respond(&mut tcp, "200 OK", "text/html", page).await
            }
            ("POST", "/ts2021") => self.ts2021(tcp, &head, rest).await,
            _ => {
                eprintln!("test control: no route for {first:?}");
                respond(&mut tcp, "404 Not Found", "text/plain", "not found").await
            }
        }
    }

    async fn ts2021(&self, mut tcp: TcpStream, head: &str, rest: Vec<u8>) -> std::io::Result<()> {
        let b64 = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("X-Tailscale-Handshake")
                    .then(|| v.trim().to_string())
            })
            .ok_or_else(|| std::io::Error::other("no handshake"))?;
        let init = unbase64(&b64);
        if init.len() < 5 {
            return Err(std::io::Error::other("short handshake"));
        }
        let version = u16::from_be_bytes([init[0], init[1]]);
        let mut packet = init[5..].to_vec();
        let pair = ts_keys::X25519KeyPair {
            private: x25519_dalek::StaticSecret::from(self.control_private),
            public: x25519_dalek::PublicKey::from(self.control_public),
        };
        let prologue = format!("Tailscale Control Protocol v{version}");
        let received =
            ts_noise::ik::ReceivedHandshake::new(&mut packet, prologue.as_bytes(), &pair)
                .ok_or_else(|| std::io::Error::other("bad handshake"))?;
        let mut resp = vec![0u8; ts_noise::ik::ReceivedHandshake::RESP_SIZE];
        let session = received.finish(&mut resp);
        tcp.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\n\r\n").await?;
        tcp.write_all(&[2, 0, resp.len() as u8]).await?;
        tcp.write_all(&resp).await?;

        // Records between TCP and a plaintext pipe for HTTP/2.
        let (plain_server, plain_pump) = tokio::io::duplex(1 << 16);
        let codec = Arc::new(Mutex::new(ts_control_noise::BiCodec::from(session)));
        let (mut tcp_rd, mut tcp_wr) = tcp.into_split();
        let (mut pump_rd, mut pump_wr) = tokio::io::split(plain_pump);
        let c1 = codec.clone();
        tokio::spawn(async move {
            let mut buf = BytesMut::from(&rest[..]);
            loop {
                loop {
                    let plain = c1.lock().unwrap().decode(&mut buf);
                    match plain {
                        Ok(Some(p)) => {
                            if pump_wr.write_all(&p).await.is_err() {
                                return;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => return,
                    }
                }
                let mut chunk = [0u8; 4096];
                match tcp_rd.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
        });
        tokio::spawn(async move {
            loop {
                let mut chunk = [0u8; 3000];
                let n = match pump_rd.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                let mut out = BytesMut::new();
                if codec.lock().unwrap().encode(&chunk[..n], &mut out).is_err() {
                    return;
                }
                if tcp_wr.write_all(&out).await.is_err() {
                    return;
                }
            }
        });
        let mut conn = h2::server::handshake(plain_server)
            .await
            .map_err(std::io::Error::other)?;
        while let Some(request) = conn.accept().await {
            let Ok((request, respond)) = request else {
                break;
            };
            let s = self.clone();
            tokio::spawn(async move {
                let _ = s.request(request, respond).await;
            });
        }
        Ok(())
    }

    async fn request(
        &self,
        request: http::Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<bytes::Bytes>,
    ) -> Result<(), h2::Error> {
        let path = request.uri().path().to_string();
        let mut body = request.into_body();
        let mut got = vec![];
        while let Some(chunk) = body.data().await {
            let chunk = chunk?;
            let _ = body.flow_control().release_capacity(chunk.len());
            got.extend_from_slice(&chunk);
        }
        let req: Value = serde_json::from_slice(&got).unwrap_or(Value::Null);
        let ok = http::Response::builder()
            .status(200)
            .body(())
            .expect("a response");
        match path.as_str() {
            "/machine/register" => {
                let answer = self.register(&req).await;
                let mut send = respond.send_response(ok, false)?;
                send.send_data(answer.to_string().into(), true)?;
            }
            "/machine/map" => {
                let Some(key) = req["NodeKey"]
                    .as_str()
                    .and_then(|k| parse_key(k, "nodekey:"))
                else {
                    respond.send_response(
                        http::Response::builder()
                            .status(400)
                            .body(())
                            .expect("a response"),
                        true,
                    )?;
                    return Ok(());
                };
                {
                    let mut st = self.state.lock().unwrap();
                    if let Some(n) = st.nodes.iter_mut().find(|n| n.node_key == key) {
                        if let Some(d) = req["DiscoKey"]
                            .as_str()
                            .and_then(|k| parse_key(k, "discokey:"))
                        {
                            n.disco_key = Some(d);
                        }
                        if let Some(eps) = req["Endpoints"].as_array() {
                            n.endpoints = eps
                                .iter()
                                .filter_map(|e| e.as_str().map(String::from))
                                .collect();
                        }
                        if let Some(p) = req["Hostinfo"]["NetInfo"]["PreferredDERP"].as_u64() {
                            n.home_derp = p as u16;
                        }
                    }
                }
                let _ = self.changed.send(());
                let stream = req["Stream"].as_bool().unwrap_or(false);
                let mut send = respond.send_response(ok, false)?;
                let mut changed = self.changed.subscribe();
                loop {
                    let Some(map) = self.map_for(&key, !stream) else {
                        send.send_data(bytes::Bytes::new(), true)?;
                        return Ok(());
                    };
                    send.send_data(frame(&map).into(), !stream)?;
                    if !stream {
                        return Ok(());
                    }
                    // Wait for a change, or send a keep-alive.
                    loop {
                        match tokio::time::timeout(Duration::from_secs(30), changed.recv()).await {
                            Ok(Ok(())) | Ok(Err(broadcast::error::RecvError::Lagged(_))) => break,
                            Ok(Err(_)) => return Ok(()),
                            Err(_) => {
                                send.send_data(frame(&json!({"KeepAlive": true})).into(), false)?
                            }
                        }
                    }
                    // Let a burst of changes settle.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    while changed.try_recv().is_ok() {}
                }
            }
            _ => {
                respond.send_response(
                    http::Response::builder()
                        .status(404)
                        .body(())
                        .expect("a response"),
                    true,
                )?;
            }
        }
        Ok(())
    }

    async fn register(&self, req: &Value) -> Value {
        let Some(key) = req["NodeKey"]
            .as_str()
            .and_then(|k| parse_key(k, "nodekey:"))
        else {
            return json!({"Error": "no node key", "User": {"ID": 0}, "Login": {"ID": 0, "Provider": "", "LoginName": ""}, "NodeKeyExpired": false, "MachineAuthorized": false, "AuthURL": ""});
        };
        let hostname = req["Hostinfo"]["Hostname"]
            .as_str()
            .unwrap_or("node")
            .to_string();
        // An expiry in the past: log out.
        if req["Expiry"]
            .as_str()
            .is_some_and(|e| e.starts_with("19") || e.starts_with("0001"))
        {
            self.state
                .lock()
                .unwrap()
                .nodes
                .retain(|n| n.node_key != key);
            let _ = self.changed.send(());
            return register_answer(false, "", true);
        }
        let auth_key = req["Auth"]["AuthKey"].as_str().unwrap_or("");
        let followup = req["Followup"].as_str().unwrap_or("").to_string();
        let (authorized, auth_id) = {
            let mut st = self.state.lock().unwrap();
            if let Some(n) = st.nodes.iter_mut().find(|n| n.node_key == key) {
                if auth_key == AUTH_KEY {
                    n.authorized = true;
                }
                n.hostname = hostname.clone();
                (n.authorized, n.auth_id.clone())
            } else {
                let id = st.next_id;
                st.next_id += 1;
                let auth_id = format!(
                    "{:016x}",
                    u64::from_le_bytes(key[..8].try_into().unwrap_or([0; 8])) ^ id as u64
                );
                st.nodes.push(NodeInfo {
                    id,
                    node_key: key,
                    disco_key: None,
                    hostname,
                    ip: Ipv4Addr::new(100, 64, (id >> 8) as u8, id as u8),
                    endpoints: vec![],
                    home_derp: 0,
                    authorized: auth_key == AUTH_KEY,
                    auth_id: auth_id.clone(),
                });
                (auth_key == AUTH_KEY, auth_id)
            }
        };
        if authorized {
            let _ = self.changed.send(());
            return self.authorized_answer();
        }
        let url = format!("http://{}/a/{auth_id}", self.control);
        if !followup.is_empty() {
            // Hold the answer until someone approves, or a while passes.
            let mut changed = self.changed.subscribe();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                if self
                    .state
                    .lock()
                    .unwrap()
                    .nodes
                    .iter()
                    .any(|n| n.node_key == key && n.authorized)
                {
                    return self.authorized_answer();
                }
                if tokio::time::timeout_at(deadline, changed.recv())
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
        register_answer(false, &url, false)
    }

    fn authorized_answer(&self) -> Value {
        register_answer(true, "", false)
    }

    fn map_for(&self, key: &[u8; 32], omit_peers: bool) -> Option<Value> {
        let st = self.state.lock().unwrap();
        let me = st
            .nodes
            .iter()
            .find(|n| n.node_key == *key && n.authorized)?;
        let peers: Vec<Value> = st
            .nodes
            .iter()
            .filter(|n| n.authorized && n.node_key != *key)
            .map(node_json)
            .collect();
        let mut map = json!({
            "MapSessionHandle": "test",
            "Seq": 1,
            "Node": node_json(me),
            "DERPMap": self.derp_map(),
            "Domain": "test.ts.net",
            "PacketFilter": [{"SrcIPs": ["100.64.0.0/10"], "DstPorts": [{"IP": "100.64.0.0/10", "Ports": {"First": 0, "Last": 65535}}]}],
            "UserProfiles": [{"ID": 1, "LoginName": "owner@example.com", "DisplayName": "Owner"}],
            "DNSConfig": {"Domains": ["test.ts.net"]},
        });
        if !omit_peers {
            map["Peers"] = Value::Array(peers);
        }
        Some(map)
    }

    fn derp_map(&self) -> Value {
        json!({"Regions": {"1": {
            "RegionID": 1,
            "RegionCode": "test",
            "RegionName": "Test",
            "Nodes": [{
                "Name": "1a",
                "RegionID": 1,
                "HostName": "localhost",
                "IPv4": self.relay.ip().to_string(),
                "DERPPort": self.relay.port(),
                "STUNPort": self.stun.port(),
                "InsecureForTests": true,
            }],
        }}})
    }

    // ---- The relay --------------------------------------------------------

    async fn relay_connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: S,
        hub: Hub,
    ) -> std::io::Result<()> {
        let (mut rd, mut wr) = tokio::io::split(stream);
        // HTTP requests until one upgrades: latency checks
        // (/derp/latency-check, /derp/probe) keep the connection open.
        let head = loop {
            let mut head = vec![];
            while !head.ends_with(b"\r\n\r\n") {
                let mut b = [0u8; 1];
                if rd.read(&mut b).await? == 0 {
                    return Ok(());
                }
                head.push(b[0]);
                if head.len() > 4096 {
                    return Ok(());
                }
            }
            let head = String::from_utf8_lossy(&head).to_string();
            let target = head.split(' ').nth(1).unwrap_or("");
            let path = match target
                .strip_prefix("https://")
                .or_else(|| target.strip_prefix("http://"))
            {
                Some(rest) => rest.find('/').map_or("/", |i| &rest[i..]),
                None => target,
            };
            let upgrade = head
                .lines()
                .any(|l| l.to_ascii_lowercase().starts_with("upgrade:"));
            if path == "/derp" && upgrade {
                break head;
            }
            wr.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await?;
        };
        let fast = head
            .lines()
            .any(|l| l.to_ascii_lowercase().starts_with("derp-fast-start: 1"));
        let relay_public = crypto::public(&self.relay_private);
        if !fast {
            wr.write_all(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nDerp-Version: 2\r\nDerp-Public-Key: {}\r\n\r\n",
                    hex(&relay_public)
                )
                .as_bytes(),
            )
            .await?;
        }
        let mut key_frame = vec![1u8, 0, 0, 0, 40];
        key_frame.extend_from_slice(&hs_tailnet::derp::MAGIC);
        key_frame.extend_from_slice(&relay_public);
        wr.write_all(&key_frame).await?;
        // Client info.
        let (kind, body) = read_frame(&mut rd).await?;
        if kind != 2 || body.len() < 72 {
            return Ok(());
        }
        let client: [u8; 32] = body[..32].try_into().unwrap_or([0; 32]);
        let nonce: [u8; 24] = body[32..56].try_into().unwrap_or([0; 24]);
        let tag: [u8; 16] = body[56..72].try_into().unwrap_or([0; 16]);
        let mut text = body[72..].to_vec();
        let shared = crypto::box_key(&self.relay_private, &client);
        if !crypto::secretbox_open(&shared, &nonce, &mut text, &tag) {
            return Ok(());
        }
        // Server info, boxed back.
        let mut info = br#"{"version":2}"#.to_vec();
        let reply_nonce = [0x33u8; 24];
        let tag = crypto::secretbox_seal(&shared, &reply_nonce, &mut info);
        let mut frame = vec![3u8];
        frame.extend_from_slice(&((24 + 16 + info.len()) as u32).to_be_bytes());
        frame.extend_from_slice(&reply_nonce);
        frame.extend_from_slice(&tag);
        frame.extend_from_slice(&info);
        wr.write_all(&frame).await?;

        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        hub.lock().unwrap().insert(client, tx);
        let writer = tokio::spawn(async move {
            let mut keepalive = tokio::time::interval(Duration::from_secs(60));
            loop {
                tokio::select! {
                    f = rx.recv() => match f {
                        Some(f) => if wr.write_all(&f).await.is_err() { return },
                        None => return,
                    },
                    _ = keepalive.tick() => if wr.write_all(&[6, 0, 0, 0, 0]).await.is_err() { return },
                }
            }
        });
        let result: std::io::Result<()> = async {
            loop {
                let (kind, body) = read_frame(&mut rd).await?;
                match kind {
                    // Send packet: to a key, from this client.
                    4 if body.len() >= 32 => {
                        let to: [u8; 32] = body[..32].try_into().unwrap_or([0; 32]);
                        let mut out = vec![5u8];
                        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
                        out.extend_from_slice(&client);
                        out.extend_from_slice(&body[32..]);
                        let delivered = hub
                            .lock()
                            .unwrap()
                            .get(&to)
                            .map(|dest| dest.send(out).is_ok());
                        if std::env::var_os("HS_TESTCONTROL_LOG").is_some() {
                            eprintln!(
                                "relay: {} -> {} {} bytes, delivered {delivered:?}",
                                hex(&client[..4]),
                                hex(&to[..4]),
                                body.len() - 32
                            );
                        }
                    }
                    // Ping: pong.
                    0x12 if body.len() == 8 => {
                        let mut out = vec![0x13u8, 0, 0, 0, 8];
                        out.extend_from_slice(&body);
                        if let Some(me) = hub.lock().unwrap().get(&client) {
                            let _ = me.send(out);
                        }
                    }
                    _ => {}
                }
            }
        }
        .await;
        hub.lock().unwrap().remove(&client);
        writer.abort();
        result
    }
}

/// A register response with every field Tailscale's client requires.
fn register_answer(authorized: bool, auth_url: &str, expired: bool) -> Value {
    json!({
        "User": {"ID": 1, "DisplayName": "Owner", "LoginName": "owner@example.com"},
        "Login": {"ID": 1, "Provider": "test", "LoginName": "owner@example.com", "DisplayName": "Owner"},
        "NodeKeyExpired": expired,
        "MachineAuthorized": authorized,
        "AuthURL": auth_url,
        "Error": "",
    })
}

fn node_json(n: &NodeInfo) -> Value {
    let ip = n.ip.octets();
    json!({
        "ID": n.id,
        "StableID": format!("n{}CNTRL", n.id),
        "Name": format!("{}.test.ts.net.", n.hostname),
        "User": 1,
        "Key": format!("nodekey:{}", hex(&n.node_key)),
        "KeyExpiry": "2030-01-01T00:00:00Z",
        "DiscoKey": n.disco_key.map(|d| format!("discokey:{}", hex(&d))),
        "Addresses": [format!("{}/32", n.ip), format!("fd7a:115c:a1e0::{:x}{:02x}/128", ip[2], ip[3])],
        "AllowedIPs": [format!("{}/32", n.ip), format!("fd7a:115c:a1e0::{:x}{:02x}/128", ip[2], ip[3])],
        "Endpoints": n.endpoints,
        "HomeDERP": if n.home_derp == 0 { 1 } else { n.home_derp },
        "Hostinfo": {"Hostname": n.hostname},
        "Created": "2026-01-01T00:00:00Z",
        "Cap": CAPABILITY_VERSION,
        "Online": true,
        "MachineAuthorized": true,
        "ComputedName": n.hostname,
        "ComputedNameWithHost": n.hostname,
    })
}

fn frame(v: &Value) -> Vec<u8> {
    let text = v.to_string();
    let mut out = (text.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(text.as_bytes());
    out
}

async fn read_frame<R: AsyncRead + Unpin>(rd: &mut R) -> std::io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    rd.read_exact(&mut header).await?;
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > 1 << 16 {
        return Err(std::io::Error::other("frame too large"));
    }
    let mut body = vec![0u8; len];
    rd.read_exact(&mut body).await?;
    Ok((header[0], body))
}

async fn read_head(tcp: &mut TcpStream) -> std::io::Result<(String, Vec<u8>)> {
    let mut buf = vec![];
    let mut chunk = [0u8; 2048];
    loop {
        let n = tcp.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::Error::other("closed"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_string();
            let mut rest = buf[end + 4..].to_vec();
            // A small body (the approve form) comes after the head.
            if let Some(len) = head.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())?
            }) {
                while rest.len() < len {
                    let n = tcp.read(&mut chunk).await?;
                    if n == 0 {
                        break;
                    }
                    rest.extend_from_slice(&chunk[..n]);
                }
                rest.clear();
            }
            return Ok((head, rest));
        }
        if buf.len() > 16384 {
            return Err(std::io::Error::other("head too long"));
        }
    }
}

async fn respond(tcp: &mut TcpStream, status: &str, kind: &str, body: &str) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
        body.len()
    );
    tcp.write_all(head.as_bytes()).await?;
    tcp.write_all(body.as_bytes()).await?;
    tcp.shutdown().await
}

async fn stun_responder(socket: UdpSocket) {
    let mut buf = [0u8; 1500];
    while let Ok((n, from)) = socket.recv_from(&mut buf).await {
        if n < 20 || buf[..2] != [0, 1] {
            continue;
        }
        let SocketAddr::V4(v4) = from else { continue };
        let mut resp = vec![1u8, 1, 0, 12, 0x21, 0x12, 0xa4, 0x42];
        resp.extend_from_slice(&buf[8..20]);
        let port = v4.port() ^ 0x2112;
        let ip = v4.ip().octets();
        resp.extend_from_slice(&[0, 0x20, 0, 8, 0, 1]);
        resp.extend_from_slice(&port.to_be_bytes());
        resp.extend_from_slice(&[ip[0] ^ 0x21, ip[1] ^ 0x12, ip[2] ^ 0xa4, ip[3] ^ 0x42]);
        let _ = socket.send_to(&resp, from).await;
    }
}

fn relay_config() -> rustls::ServerConfig {
    use rustls_pki_types::pem::PemObject;
    let chain: Vec<rustls_pki_types::CertificateDer<'static>> =
        rustls_pki_types::CertificateDer::pem_file_iter(format!("{CERTS}/rsa-server-chain.pem"))
            .expect("the test chain")
            .map(|c| c.expect("a certificate"))
            .collect();
    let key = rustls_pki_types::PrivateKeyDer::from_pem_file(format!("{CERTS}/rsa-server-key.pem"))
        .expect("the test key");
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("a usable key")
}

/// An anchor for a root (hs-chain's long form when needed).
fn anchor(root_der: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 1024];
    let n = hs_chain::anchor_from_root(root_der, &mut out).expect("a usable root");
    out.truncate(n);
    out
}

/// Lowercase hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn parse_key(s: &str, prefix: &str) -> Option<[u8; 32]> {
    let h = s.strip_prefix(prefix)?;
    if h.len() != 64 {
        return None;
    }
    let mut k = [0u8; 32];
    for (i, slot) in k.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(k)
}

fn unbase64(s: &str) -> Vec<u8> {
    let a = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut bits, mut n, mut out) = (0u32, 0, vec![]);
    for c in s.bytes().filter(|&c| c != b'=') {
        let Some(v) = a.iter().position(|&x| x == c) else {
            continue;
        };
        bits = bits << 6 | v as u32;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    out
}
