//! Tailscale (feature `tailscale`): the device as a node on its owner's
//! tailnet, so a phone with Tailscale on reaches it from anywhere.
//!
//! **A prototype to measure what it costs**, built and never run, like the
//! rest of this crate. It joins with an auth key and the control server's
//! key given at build time (`HS_TAILSCALE_AUTH_KEY`,
//! `HS_TAILSCALE_CONTROL_KEY` in hex); the app's sign-in flow and fetching
//! the control key are not wired up. Direct paths only: no DERP relay yet
//! (see `docs/tailscale-on-device.md` for what that adds).
//!
//! The node's keys come from the root secret, so they survive restarts
//! without a flash record of their own.

use embassy_net::dns::DnsQueryType;
use embassy_net::tcp::TcpSocket;
use embassy_net::{IpAddress, IpEndpoint, Stack};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_time::{Duration, Timer, with_timeout};
use hs_tailnet::crypto;
use hs_tailnet::node::{Control, Keys, Node};

/// Peers kept from the map, and relay regions.
pub type TailNode = Node<32, 8>;

/// The node, shared by the control task and the main loop.
pub static NODE: Mutex<CriticalSectionRawMutex, TailNode> = Mutex::new(TailNode::empty());

/// The WireGuard and disco port.
pub const PORT: u16 = 41641;
/// Tailscale's capability version this node speaks.
const CAPABILITY_VERSION: u16 = 130;
const CONTROL_HOST: &str = "controlplane.tailscale.com";
const CONTROL_KEY: Option<&str> = option_env!("HS_TAILSCALE_CONTROL_KEY");
const AUTH_KEY: Option<&str> = option_env!("HS_TAILSCALE_AUTH_KEY");

/// Whether this build joins a tailnet.
pub fn configured() -> bool {
    CONTROL_KEY.is_some_and(|k| parse_key(k).is_some())
}

fn parse_key(hex: &str) -> Option<[u8; 32]> {
    let hex = hex.strip_prefix("mkey:").unwrap_or(hex).as_bytes();
    if hex.len() != 64 {
        return None;
    }
    let mut k = [0u8; 32];
    for (i, pair) in hex.chunks(2).enumerate() {
        let s = core::str::from_utf8(pair).ok()?;
        k[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(k)
}

/// Sets the node up from the device's root secret.
pub async fn start(root: &[u8; 32], hostname: &'static str, server_port: u16) {
    let keys = Keys {
        machine: crypto::hash(&[root, b"home secure tailscale machine"]),
        node: crypto::hash(&[root, b"home secure tailscale node"]),
        disco: crypto::hash(&[root, b"home secure tailscale disco"]),
    };
    // In place: the node is too large to build on the stack and move.
    NODE.lock()
        .await
        .reset(keys, hostname, CAPABILITY_VERSION, server_port, AUTH_KEY);
}

/// Keeps the control channel up: the map, and with it the peers.
#[embassy_executor::task]
pub async fn control(stack: Stack<'static>) -> ! {
    let Some(control_key) = CONTROL_KEY.and_then(parse_key) else {
        loop {
            Timer::after(Duration::from_secs(3600)).await;
        }
    };
    let mut rx = [0u8; 2048];
    let mut tx = [0u8; 1024];
    let mut buf = [0u8; 1024];
    let mut out = [0u8; 2048];
    loop {
        stack.wait_config_up().await;
        let server = with_timeout(
            Duration::from_secs(10),
            stack.dns_query(CONTROL_HOST, DnsQueryType::A),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .and_then(|a| a.first().copied());
        if let Some(server) = server {
            let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
            socket.set_timeout(Some(Duration::from_secs(120)));
            if socket.connect(IpEndpoint::new(server, 80)).await.is_ok() {
                let mut ephemeral = [0u8; 32];
                crate::entropy(&mut ephemeral);
                let n = NODE
                    .lock()
                    .await
                    .control_start(CONTROL_HOST, &control_key, &ephemeral, &mut out)
                    .unwrap_or(0);
                let mut ok = write_all(&mut socket, &out[..n]).await;
                while ok {
                    let Ok(r) = socket.read(&mut buf).await else {
                        break;
                    };
                    if r == 0 {
                        break;
                    }
                    let (n, failed) = {
                        let mut node = NODE.lock().await;
                        let n = node.control_bytes(&buf[..r], &mut out);
                        (n, node.control == Control::Failed)
                    };
                    ok = !failed && write_all(&mut socket, &out[..n]).await;
                }
            }
            socket.abort();
        }
        Timer::after(Duration::from_secs(30)).await;
    }
}

async fn write_all(socket: &mut TcpSocket<'_>, mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        match socket.write(bytes).await {
            Ok(0) | Err(_) => return false,
            Ok(n) => bytes = &bytes[n..],
        }
    }
    true
}

/// Whether an address is on the tailnet (100.64.0.0/10).
pub fn is_tailnet(ip: [u8; 4]) -> bool {
    ip[0] == 100 && ip[1] & 0xc0 == 64
}

/// The address the tunnel's peers see for a given endpoint.
pub fn endpoint(ip: IpAddress, port: u16) -> ([u8; 4], u16) {
    match ip {
        IpAddress::Ipv4(v4) => (v4.octets(), port),
        #[allow(unreachable_patterns)]
        _ => ([0; 4], 0),
    }
}
