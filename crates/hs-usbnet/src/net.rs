//! The device's end of the cable: a network stack of its own, beside the one that is on the
//! owner's network. Nothing goes from one to the other but what a product takes across.

use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{Config, IpEndpoint, Ipv4Address, Ipv4Cidr, Stack, StaticConfigV4};

use crate::lease::{self, LEN, PORTS};

/// The device's address there, in a network that homes seldom have.
pub const DEVICE: Ipv4Address = Ipv4Address::new(10, 72, 84, 1);
/// The host's.
pub const HOST: Ipv4Address = Ipv4Address::new(10, 72, 84, 2);

/// How the stack is to be set up.
pub fn config() -> Config {
    Config::ipv4_static(StaticConfigV4 {
        address: Ipv4Cidr::new(DEVICE, 24),
        gateway: None,
        dns_servers: Default::default(),
    })
}

/// Gives the host its address, for as long as the device runs.
pub async fn serve(stack: Stack<'_>) -> ! {
    let (mut rx_meta, mut tx_meta) = ([PacketMetadata::EMPTY; 4], [PacketMetadata::EMPTY; 4]);
    let (mut rx, mut tx) = ([0; 1200], [0; 2 * LEN]);
    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
    socket.bind(PORTS.0).expect("a free port");
    let everybody = IpEndpoint::new(Ipv4Address::BROADCAST.into(), PORTS.1);
    let (mut message, mut out) = ([0; 600], [0; LEN]);
    loop {
        // One that is too long is no question of a host's.
        let Ok((len, _)) = socket.recv_from(&mut message).await else {
            continue;
        };
        if lease::answer(&message[..len], DEVICE.octets(), HOST.octets(), &mut out) {
            let _ = socket.send_to(&out, everybody).await;
        }
    }
}
