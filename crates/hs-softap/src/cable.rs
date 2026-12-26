//! Whether a network cable leads to a network.
//!
//! A device with both a cable and Wi-Fi is to use the cable, but only if there is a network
//! at its other end: it may just as well lead to another device and nowhere else, or to a
//! switch that nothing is on. Being plugged in says nothing about that. So before it leaves
//! its Wi-Fi, a device asks on the cable whether anybody gives out addresses there, and
//! waits for an offer. It does not take that offer up: once somebody is known to be there,
//! the device's ordinary network stack goes over and asks anew.

use crate::{
    BROADCAST_IP, BROADCAST_MAC, DHCP_CLIENT, DHCP_COOKIE, DHCP_FIXED, DHCP_LEN, DHCP_SERVER,
    ETHERNET, IPV4, MAX_FRAME_LEN, PAYLOAD, PROTOCOL_UDP, SoftAp, TYPE_IPV4, UDP,
};

/// Milliseconds between two questions at first, and once some have gone unanswered: a
/// router may have been switched on at the same moment, and takes a minute or two.
const SOON_MS: u64 = 1000;
const LATER_MS: u64 = 10_000;
const SOON: u32 = 8;

/// What is known about a cable. `now` is in milliseconds.
#[derive(Debug, Default)]
pub struct Cable {
    plugged: bool,
    leads: bool,
    question: u32,
    asked: u32,
    next: u64,
}

impl Cable {
    /// Whether something is at the other end, as the socket sees it.
    pub fn plugged(&mut self, now: u64, plugged: bool) {
        if self.plugged != plugged {
            self.plugged = plugged;
            self.begin(now);
        }
    }

    /// The network at its other end did not turn out to be one: nobody gave the device an
    /// address after all, or took it away. It is asked for again.
    pub fn doubt(&mut self, now: u64) {
        self.begin(now);
        // Not at once: whoever offers and then does not give would have the device go
        // back and forth.
        self.next = now + LATER_MS;
    }

    fn begin(&mut self, now: u64) {
        (self.leads, self.asked, self.next) = (false, 0, now);
    }

    /// Whether it is plugged in at both ends.
    pub fn is_plugged(&self) -> bool {
        self.plugged
    }

    /// Whether it leads to a network.
    pub fn leads(&self) -> bool {
        self.plugged && self.leads
    }

    /// Writes the next question to `out` if it is time for one, and returns how long that
    /// frame is. `random` makes this device's questions different from others'.
    pub fn ask(&mut self, now: u64, mac: [u8; 6], random: u32, out: &mut [u8]) -> Option<usize> {
        if !self.plugged || self.leads || now < self.next {
            return None;
        }
        self.asked = self.asked.saturating_add(1);
        self.next = now + if self.asked < SOON { SOON_MS } else { LATER_MS };
        self.question = random;
        discover(mac, random, out)
    }

    /// Looks at a frame that came over the cable. Returns whether it was the answer.
    pub fn hear(&mut self, mac: [u8; 6], frame: &[u8]) -> bool {
        let answers = self.plugged
            && self.asked > 0
            && !self.leads
            && is_offer(frame, mac, self.question).unwrap_or(false);
        self.leads |= answers;
        answers
    }
}

/// A DHCP client's first question, to everybody.
fn discover(mac: [u8; 6], question: u32, out: &mut [u8]) -> Option<usize> {
    let message = out.get_mut(PAYLOAD..PAYLOAD + DHCP_LEN)?;
    message.fill(0);
    message[..3].copy_from_slice(&[1, 1, 6]);
    message[4..8].copy_from_slice(&question.to_be_bytes());
    // It has no address yet, so it is to be answered to everybody.
    message[10] = 0x80;
    message[28..34].copy_from_slice(&mac);
    message[DHCP_FIXED..DHCP_FIXED + 4].copy_from_slice(&DHCP_COOKIE);
    message[DHCP_FIXED + 4..DHCP_FIXED + 8].copy_from_slice(&[53, 1, 1, 255]);
    // From nowhere yet.
    SoftAp::new(mac, [0; 4]).udp(
        BROADCAST_MAC,
        (BROADCAST_IP, DHCP_SERVER),
        DHCP_CLIENT,
        DHCP_LEN,
        out,
    )
}

/// Whether a frame offers this device an address, as an answer to that question.
fn is_offer(frame: &[u8], mac: [u8; 6], question: u32) -> Option<bool> {
    if frame.len() > MAX_FRAME_LEN || frame.get(12..14)? != TYPE_IPV4 {
        return Some(false);
    }
    let packet = frame.get(ETHERNET..)?;
    let header = usize::from(*packet.first()? & 15) * 4;
    if *packet.first()? >> 4 != 4 || header < IPV4 || *packet.get(9)? != PROTOCOL_UDP {
        return Some(false);
    }
    let udp = packet.get(header..)?;
    if udp.get(..2)? != DHCP_SERVER.to_be_bytes() || udp.get(2..4)? != DHCP_CLIENT.to_be_bytes() {
        return Some(false);
    }
    let message = udp.get(UDP..)?;
    if message.first()? != &2
        || message.get(4..8)? != question.to_be_bytes()
        || message.get(28..34)? != mac
        || message.get(DHCP_FIXED..DHCP_FIXED + 4)? != DHCP_COOKIE
    {
        return Some(false);
    }
    let mut options = &message[DHCP_FIXED + 4..];
    while let [code, rest @ ..] = options {
        match code {
            0 => options = rest,
            255 => break,
            _ => {
                let (&length, rest) = rest.split_first()?;
                let (value, rest) = rest.split_at_checked(usize::from(length))?;
                if *code == 53 {
                    return Some(value == [2]);
                }
                options = rest;
            }
        }
    }
    Some(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Received;

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 7];

    fn ask(cable: &mut Cable, now: u64) -> Option<([u8; MAX_FRAME_LEN], usize)> {
        let mut out = [0; MAX_FRAME_LEN];
        let length = cable.ask(now, MAC, now as u32 ^ 0xabcd, &mut out)?;
        Some((out, length))
    }

    #[test]
    fn a_router_at_the_other_end_is_noticed() {
        let mut router = SoftAp::new([2, 0, 0, 0, 0, 1], [192, 168, 1, 1]);
        let mut cable = Cable::default();
        assert!(ask(&mut cable, 0).is_none(), "nothing is plugged in");
        cable.plugged(5, true);
        assert!(cable.is_plugged() && !cable.leads());
        let (mut question, length) = ask(&mut cable, 5).unwrap();
        let mut answer = [0; MAX_FRAME_LEN];
        let Received::Reply(n) = router.receive(&mut question[..length], &mut answer) else {
            panic!("a router answers");
        };
        // Not an offer to somebody else, nor to another question.
        let mut other = answer;
        other[PAYLOAD + 28] ^= 1;
        assert!(!cable.hear(MAC, &other[..n]));
        let mut other = answer;
        other[PAYLOAD + 4] ^= 1;
        assert!(!cable.hear(MAC, &other[..n]));
        for short in 0..n {
            assert!(
                !Cable {
                    ..Default::default()
                }
                .hear(MAC, &answer[..short])
            );
            let _ = is_offer(&answer[..short], MAC, 1);
        }
        assert!(cable.hear(MAC, &answer[..n]));
        assert!(cable.leads());
        assert!(ask(&mut cable, 60_000).is_none(), "it knows");
        cable.plugged(61_000, false);
        assert!(!cable.leads());
        cable.plugged(62_000, true);
        assert!(!cable.leads() && ask(&mut cable, 62_000).is_some());
    }

    #[test]
    fn another_device_is_no_network() {
        // Two devices on one cable ask each other for ever, and less often after a while.
        let (mut one, mut two) = (Cable::default(), Cable::default());
        one.plugged(0, true);
        two.plugged(0, true);
        let mut asked = 0;
        for now in 0..100_000 {
            if let Some((frame, length)) = ask(&mut one, now) {
                asked += 1;
                assert!(!two.hear([2, 0, 0, 0, 0, 8], &frame[..length]));
                // Not even one that looks like its own question.
                assert!(!one.hear(MAC, &frame[..length]));
            }
        }
        assert!((15..=20).contains(&asked), "{asked}");
    }

    #[test]
    fn a_network_that_gives_no_address_is_left_for_a_while() {
        let mut cable = Cable::default();
        cable.plugged(0, true);
        cable.leads = true;
        cable.doubt(1000);
        assert!(!cable.leads());
        assert!(ask(&mut cable, 5000).is_none());
        assert!(ask(&mut cable, 11_000).is_some());
    }
}
