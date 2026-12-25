//! Radio between simulated devices on one computer: every packet goes to a few
//! loopback ports, and is heard by those that are on its channel.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Instant;

use hs_device::near::EVERYONE;

/// How many devices can share an air.
const MOST: u16 = 8;
/// The channel of the network that all of them join.
const NETWORK: u8 = 6;
/// The channel of a device's own Wi-Fi.
const OWN: u8 = 1;
/// Where a device can go to listen.
pub const CHANNELS: &[u8] = &[1, 6, 11, 2, 3, 4, 5, 7, 8, 9, 10];

pub struct Air {
    socket: UdpSocket,
    first_port: u16,
    mac: [u8; 6],
    channel: u8,
    visiting: Option<(u8, Instant)>,
}

impl Air {
    /// Takes a place in the air that begins at `first_port`.
    pub fn new(first_port: u16, root: &[u8; 32]) -> Option<Self> {
        let socket = (first_port..first_port + MOST)
            .find_map(|port| UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).ok())?;
        socket.set_nonblocking(true).ok()?;
        Some(Self {
            socket,
            first_port,
            mac: [2, root[0], root[1], root[2], root[3], root[4]],
            channel: OWN,
            visiting: None,
        })
    }

    pub fn on_network(&mut self, online: bool) {
        self.channel = if online { NETWORK } else { OWN };
        if online {
            self.visiting = None;
        }
    }

    pub fn tune(&mut self, channel: u8) {
        self.channel = channel;
    }

    pub fn visit(&mut self, channel: u8, until: Instant) {
        self.visiting = Some((channel, until));
    }

    fn channel(&self) -> u8 {
        match self.visiting {
            Some((channel, until)) if Instant::now() < until => channel,
            _ => self.channel,
        }
    }

    pub fn send(&self, to: [u8; 6], packet: &[u8]) {
        let mut frame = vec![self.channel()];
        frame.extend_from_slice(&self.mac);
        frame.extend_from_slice(&to);
        frame.extend_from_slice(packet);
        for port in self.first_port..self.first_port + MOST {
            let _ = self
                .socket
                .send_to(&frame, SocketAddr::from(([127, 0, 0, 1], port)));
        }
    }

    /// The next packet for this device, and whose it is.
    pub fn receive(&self) -> Option<([u8; 6], Vec<u8>)> {
        let mut frame = [0u8; 1600];
        // A port nobody has gives an error, once, for a packet sent there.
        for _ in 0..64 {
            let n = match self.socket.recv_from(&mut frame) {
                Ok((n, _)) => n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return None,
                Err(_) => continue,
            };
            let (Some((head, packet)), true) = (frame[..n].split_first_chunk::<13>(), n > 13)
            else {
                continue;
            };
            let from: [u8; 6] = head[1..7].try_into().expect("six bytes");
            let to: [u8; 6] = head[7..].try_into().expect("six bytes");
            if head[0] == self.channel() && from != self.mac && (to == EVERYONE || to == self.mac) {
                return Some((from, packet.to_vec()));
            }
        }
        None
    }
}
