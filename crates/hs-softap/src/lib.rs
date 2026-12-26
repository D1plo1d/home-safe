//! The network a device makes for a phone to set it up over.
//!
//! A device waiting to be set up can be a Wi-Fi access point. A phone that
//! joins it needs three things of a network: an address (DHCP), the
//! device's link address (ARP), and its UDP packets carried. That is all
//! there is here, as a function from Ethernet frames to Ethernet frames
//! with no I/O and no allocation, so that it can be tested on a host.
//!
//! It is not a general network stack, and there are two reasons not to use
//! one. The device answers at ten thousand UDP ports, because the port says
//! which week's certificate the browser will accept (`hs_provision::nearby`),
//! where a stack wants a socket for each. And the device's ordinary stack
//! is busy joining the owner's network at the same moment.
//!
//! The network leads nowhere and says so at once: every name asked of it
//! does not exist. A phone then decides quickly that there is no internet
//! here and asks its owner whether to stay, instead of leaving the question
//! open and sending the browser's packets over mobile data meanwhile.
#![no_std]
#![forbid(unsafe_code)]

pub mod cable;

/// An IPv4 address and a UDP port.
pub type Endpoint = ([u8; 4], u16);

/// How many phones can be on the network at once.
pub const MAX_CLIENTS: usize = 8;

/// The longest Ethernet frame, without its check sequence.
pub const MAX_FRAME_LEN: usize = 1514;

const ETHERNET: usize = 14;
const IPV4: usize = 20;
const UDP: usize = 8;
/// Where a UDP payload starts in a frame sent from here.
const PAYLOAD: usize = ETHERNET + IPV4 + UDP;

const TYPE_IPV4: [u8; 2] = [0x08, 0x00];
const TYPE_ARP: [u8; 2] = [0x08, 0x06];
const PROTOCOL_UDP: u8 = 17;
const BROADCAST_MAC: [u8; 6] = [0xff; 6];
const BROADCAST_IP: [u8; 4] = [0xff; 4];

const DNS_PORT: u16 = 53;
const DHCP_SERVER: u16 = 67;
const DHCP_CLIENT: u16 = 68;
const DHCP_COOKIE: [u8; 4] = [99, 130, 83, 99];
/// Offset of the cookie in a DHCP message, and the least a message holds.
const DHCP_FIXED: usize = 236;
/// The least a DHCP message should be padded to, for old clients.
const DHCP_LEN: usize = 300;
/// An hour: far longer than setting a device up takes.
const LEASE_SECONDS: u32 = 3600;

/// What came of a frame.
#[derive(Debug, PartialEq, Eq)]
pub enum Received<'a> {
    /// Nothing to do.
    Nothing,
    /// This many bytes of the output buffer are a frame to send.
    Reply(usize),
    /// A UDP packet for the device.
    Udp {
        /// Who sent it.
        from: Endpoint,
        /// Which of the device's ports it was sent to.
        port: u16,
        /// What it holds.
        payload: &'a mut [u8],
    },
}

#[derive(Clone, Copy)]
struct Client {
    mac: [u8; 6],
    /// The port of the device it last sent a packet to: what goes back must
    /// come from there.
    port: u16,
}

/// The network, from the device's end.
pub struct SoftAp {
    mac: [u8; 6],
    ip: [u8; 4],
    /// Who has which address: the first has the one after the device's.
    clients: [Option<Client>; MAX_CLIENTS],
    /// Whose address to take back next when all are given out.
    oldest: usize,
}

impl SoftAp {
    /// A network where the device is at `ip`, in a network of 256
    /// addresses with room for [`MAX_CLIENTS`] after it, and `mac` is its
    /// link address.
    pub fn new(mac: [u8; 6], ip: [u8; 4]) -> Self {
        assert!(usize::from(ip[3]) + MAX_CLIENTS < 255, "room for clients");
        Self {
            mac,
            ip,
            clients: [None; MAX_CLIENTS],
            oldest: 0,
        }
    }

    /// Whether `ip` is an address this network gives out.
    pub fn is_client(&self, ip: [u8; 4]) -> bool {
        self.slot(ip).is_some()
    }

    /// Takes a frame that arrived. What to send back at once, if anything,
    /// is written to `out`.
    pub fn receive<'a>(&mut self, frame: &'a mut [u8], out: &mut [u8]) -> Received<'a> {
        self.handle(frame, out).unwrap_or(Received::Nothing)
    }

    /// Makes the frame that carries `payload` to a phone, from the port of
    /// the device's it last sent to. `None` if it is not on this network
    /// or the packet is too long for it.
    pub fn send(&self, to: Endpoint, payload: &[u8], out: &mut [u8]) -> Option<usize> {
        let client = self.clients[self.slot(to.0)?]?;
        out.get_mut(PAYLOAD..PAYLOAD + payload.len())?
            .copy_from_slice(payload);
        self.udp(client.mac, to, client.port, payload.len(), out)
    }

    fn slot(&self, ip: [u8; 4]) -> Option<usize> {
        let slot = usize::from(ip[3]).checked_sub(usize::from(self.ip[3]) + 1)?;
        (ip[..3] == self.ip[..3] && slot < MAX_CLIENTS).then_some(slot)
    }

    fn address(&self, slot: usize) -> [u8; 4] {
        let [a, b, c, d] = self.ip;
        [a, b, c, d + 1 + slot as u8]
    }

    fn handle<'a>(&mut self, frame: &'a mut [u8], out: &mut [u8]) -> Option<Received<'a>> {
        let to: [u8; 6] = *frame.first_chunk()?;
        if to != self.mac && to != BROADCAST_MAC {
            return None;
        }
        let source: [u8; 6] = frame.get(6..12)?.try_into().ok()?;
        match frame.get(12..14)?.try_into().ok()? {
            TYPE_ARP => self.arp(&frame[ETHERNET..], out),
            TYPE_IPV4 => self.ipv4(source, &mut frame[ETHERNET..], out),
            _ => None,
        }
    }

    /// Answers "who has the device's address?".
    fn arp(&self, packet: &[u8], out: &mut [u8]) -> Option<Received<'static>> {
        let packet = packet.first_chunk::<28>()?;
        // Ethernet and IPv4, a request.
        if packet[..8] != [0, 1, 8, 0, 6, 4, 0, 1] || packet[24..28] != self.ip {
            return None;
        }
        let out = out.get_mut(..ETHERNET + 28)?;
        out[..6].copy_from_slice(&packet[8..14]);
        out[6..12].copy_from_slice(&self.mac);
        out[12..14].copy_from_slice(&TYPE_ARP);
        out[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
        out[22..28].copy_from_slice(&self.mac);
        out[28..32].copy_from_slice(&self.ip);
        out[32..42].copy_from_slice(&packet[8..18]);
        Some(Received::Reply(out.len()))
    }

    fn ipv4<'a>(
        &mut self,
        mac: [u8; 6],
        packet: &'a mut [u8],
        out: &mut [u8],
    ) -> Option<Received<'a>> {
        let header = usize::from(packet.first()? & 15) * 4;
        let total = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
        if packet[0] >> 4 != 4 || header < IPV4 || total < header + UDP {
            return None;
        }
        // Frames are padded; the packet says where it ends.
        let packet = packet.get_mut(..total)?;
        // No fragments: neither QUIC nor DHCP makes them.
        let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff;
        let to: [u8; 4] = packet[16..20].try_into().ok()?;
        if packet[9] != PROTOCOL_UDP || fragment != 0 || (to != self.ip && to != BROADCAST_IP) {
            return None;
        }
        let from_ip: [u8; 4] = packet[12..16].try_into().ok()?;
        let udp = &mut packet[header..];
        let from_port = u16::from_be_bytes([udp[0], udp[1]]);
        let port = u16::from_be_bytes([udp[2], udp[3]]);
        let length = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
        let payload = udp.get_mut(UDP..length)?;
        if port == DHCP_SERVER {
            return self.dhcp(payload, out);
        }
        if to != self.ip {
            return None;
        }
        // Only from who has the address, and answers go to them.
        let slot = self.slot(from_ip)?;
        let client = self.clients[slot].get_or_insert(Client { mac, port });
        if client.mac != mac {
            return None;
        }
        let from = (from_ip, from_port);
        if port == DNS_PORT {
            return self.no_such_name(mac, from, payload, out);
        }
        client.port = port;
        Some(Received::Udp {
            from,
            port,
            payload,
        })
    }

    /// Answers any question about a name: it does not exist.
    fn no_such_name(
        &self,
        mac: [u8; 6],
        to: Endpoint,
        query: &[u8],
        out: &mut [u8],
    ) -> Option<Received<'static>> {
        // A query with one question; what is after the question (options)
        // is left out of the answer.
        if query.len() < 12 || query[2] & 0xf8 != 0 || query[4..6] != [0, 1] {
            return None;
        }
        let mut end = 12;
        loop {
            let label = usize::from(*query.get(end)?);
            end += 1 + label;
            if label == 0 {
                break;
            }
            // Names in questions are not compressed.
            if label > 63 {
                return None;
            }
        }
        let question = query.get(12..end + 4)?;
        let length = 12 + question.len();
        let answer = out.get_mut(PAYLOAD..PAYLOAD + length)?;
        answer[..12].copy_from_slice(&[
            query[0],
            query[1],
            0x84 | query[2] & 1,
            0x83,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
        ]);
        answer[12..].copy_from_slice(question);
        self.udp(mac, to, DNS_PORT, length, out)
            .map(Received::Reply)
    }

    /// Gives a phone an address.
    fn dhcp(&mut self, message: &[u8], out: &mut [u8]) -> Option<Received<'static>> {
        // A request (1) from an Ethernet address (1, 6).
        if message.len() < DHCP_FIXED + 4
            || message[..3] != [1, 1, 6]
            || message[DHCP_FIXED..DHCP_FIXED + 4] != DHCP_COOKIE
        {
            return None;
        }
        let mac: [u8; 6] = message[28..34].try_into().ok()?;
        let (mut kind, mut wanted, mut server) = (0, None, None);
        let mut options = &message[DHCP_FIXED + 4..];
        while let [code, rest @ ..] = options {
            match code {
                0 => options = rest,
                255 => break,
                _ => {
                    let (&length, rest) = rest.split_first()?;
                    let (value, rest) = rest.split_at_checked(usize::from(length))?;
                    match (code, value) {
                        (53, &[value]) => kind = value,
                        (50, value) => wanted = value.try_into().ok(),
                        (54, value) => server = <[u8; 4]>::try_from(value).ok(),
                        _ => {}
                    }
                    options = rest;
                }
            }
        }
        // A client renewing names its address here instead.
        let current: [u8; 4] = message[12..16].try_into().ok()?;
        let wanted = wanted.or((current != [0; 4]).then_some(current));

        const DISCOVER: u8 = 1;
        const OFFER: u8 = 2;
        const REQUEST: u8 = 3;
        const ACK: u8 = 5;
        const NAK: u8 = 6;
        let (reply, given) = match kind {
            DISCOVER => (OFFER, self.lease(mac, wanted)),
            // It has chosen another server.
            REQUEST if server.is_some_and(|server| server != self.ip) => return None,
            REQUEST => {
                let given = self.lease(mac, wanted);
                if wanted == Some(given) {
                    (ACK, given)
                } else {
                    // An address from some other network: ask again.
                    (NAK, [0; 4])
                }
            }
            _ => return None,
        };

        let answer = out.get_mut(PAYLOAD..PAYLOAD + DHCP_LEN)?;
        answer.fill(0);
        answer[..3].copy_from_slice(&[2, 1, 6]);
        // Which exchange this is, and whether it can only hear broadcasts.
        answer[4..8].copy_from_slice(&message[4..8]);
        answer[10..12].copy_from_slice(&message[10..12]);
        answer[16..20].copy_from_slice(&given);
        answer[28..34].copy_from_slice(&mac);
        answer[DHCP_FIXED..DHCP_FIXED + 4].copy_from_slice(&DHCP_COOKIE);
        let mut at = DHCP_FIXED + 4;
        let mut option = |code: u8, value: &[u8]| {
            answer[at] = code;
            answer[at + 1] = value.len() as u8;
            answer[at + 2..at + 2 + value.len()].copy_from_slice(value);
            at += 2 + value.len();
        };
        option(53, &[reply]);
        option(54, &self.ip);
        if reply != NAK {
            option(51, &LEASE_SECONDS.to_be_bytes());
            option(1, &[255, 255, 255, 0]);
            // The device leads nowhere, but a phone given no router and no
            // name server does not count itself as connected at all.
            option(3, &self.ip);
            option(6, &self.ip);
        }
        answer[at] = 255;

        let broadcast = reply == NAK || message[10] & 0x80 != 0;
        let (to_mac, to_ip) = if broadcast {
            (BROADCAST_MAC, BROADCAST_IP)
        } else {
            (mac, given)
        };
        self.udp(to_mac, (to_ip, DHCP_CLIENT), DHCP_SERVER, DHCP_LEN, out)
            .map(Received::Reply)
    }

    /// The address for a phone: the one it has, else the one it asks for if
    /// that is free, else any free one, else the one given longest ago.
    fn lease(&mut self, mac: [u8; 6], wanted: Option<[u8; 4]>) -> [u8; 4] {
        let has = |client: &Option<Client>| client.is_some_and(|client| client.mac == mac);
        if let Some(slot) = self.clients.iter().position(has) {
            return self.address(slot);
        }
        let slot = wanted
            .and_then(|ip| self.slot(ip))
            .filter(|&slot| self.clients[slot].is_none())
            .or_else(|| self.clients.iter().position(Option::is_none))
            .unwrap_or_else(|| {
                let slot = self.oldest;
                self.oldest = (slot + 1) % MAX_CLIENTS;
                slot
            });
        self.clients[slot] = Some(Client { mac, port: 0 });
        self.address(slot)
    }

    /// Puts the headers before a payload already in place in `out`. Returns
    /// the length of the frame.
    fn udp(
        &self,
        mac: [u8; 6],
        to: Endpoint,
        from_port: u16,
        length: usize,
        out: &mut [u8],
    ) -> Option<usize> {
        let frame = out.get_mut(..PAYLOAD + length)?;
        if frame.len() > MAX_FRAME_LEN {
            return None;
        }
        frame[..6].copy_from_slice(&mac);
        frame[6..12].copy_from_slice(&self.mac);
        frame[12..14].copy_from_slice(&TYPE_IPV4);

        let packet = &mut frame[ETHERNET..];
        let total = packet.len() as u16;
        // No fragments, 64 hops.
        packet[..12].copy_from_slice(&[0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, PROTOCOL_UDP, 0, 0]);
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        packet[12..16].copy_from_slice(&self.ip);
        packet[16..20].copy_from_slice(&to.0);
        let check = !sum(0, &packet[..IPV4]);
        packet[10..12].copy_from_slice(&check.to_be_bytes());

        let udp_length = (UDP + length) as u16;
        let udp = &mut packet[IPV4..];
        udp[..2].copy_from_slice(&from_port.to_be_bytes());
        udp[2..4].copy_from_slice(&to.1.to_be_bytes());
        udp[4..6].copy_from_slice(&udp_length.to_be_bytes());
        udp[6..8].fill(0);
        let mut pseudo = [0u8; 12];
        pseudo[..4].copy_from_slice(&self.ip);
        pseudo[4..8].copy_from_slice(&to.0);
        pseudo[9] = PROTOCOL_UDP;
        pseudo[10..].copy_from_slice(&udp_length.to_be_bytes());
        // Zero would mean "not checked".
        let check = match !sum(sum(0, &pseudo), udp) {
            0 => u16::MAX,
            check => check,
        };
        udp[6..8].copy_from_slice(&check.to_be_bytes());
        Some(frame.len())
    }
}

/// The internet checksum's sum of `bytes`, on top of `start`.
fn sum(start: u16, bytes: &[u8]) -> u16 {
    let mut sum = u32::from(start);
    for pair in bytes.chunks(2) {
        sum += u32::from(u16::from_be_bytes([
            pair[0],
            pair.get(1).copied().unwrap_or(0),
        ]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}
