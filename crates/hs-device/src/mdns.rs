//! Answering for the device's name on the local network (multicast DNS).
//!
//! Browsers find a device at `https://<name>.local/`. This is the small
//! part of mDNS that makes that work: recognising a question for the
//! device's name and answering with its address. The platform sends and
//! receives the packets, on UDP port 5353 of group 224.0.0.251.

use alloc::vec::Vec;

/// The multicast group mDNS uses.
pub const GROUP: [u8; 4] = [224, 0, 0, 251];
/// The UDP port mDNS uses.
pub const PORT: u16 = 5353;

const TYPE_A: u16 = 1;
const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;
/// How long others may remember the answer, in seconds.
const TTL: u32 = 120;

/// Compares the name at `at` in `packet` with `<hostname>.local`, ignoring
/// case. Returns where the name ends, or `None` if the packet is malformed.
fn name_matches(packet: &[u8], mut at: usize, hostname: &str) -> Option<(bool, usize)> {
    let wanted = [hostname.as_bytes(), b"local"];
    let mut matches = true;
    let mut label = 0;
    let mut end = None;
    // A name may continue elsewhere in the packet. Bound the hops.
    for _ in 0..32 {
        let len = usize::from(*packet.get(at)?);
        match len {
            0 => return Some((matches && label == wanted.len(), end.unwrap_or(at + 1))),
            1..=63 => {
                let text = packet.get(at + 1..at + 1 + len)?;
                matches &= wanted
                    .get(label)
                    .is_some_and(|want| want.eq_ignore_ascii_case(text));
                label += 1;
                at += 1 + len;
            }
            0xc0..=0xff => {
                let low = usize::from(*packet.get(at + 1)?);
                end.get_or_insert(at + 2);
                at = (len & 0x3f) << 8 | low;
            }
            _ => return None,
        }
    }
    None
}

/// The packet that says `<hostname>.local` is at `ipv4`. Send it to the
/// group when the device joins a network, and whenever [`answer`] says so.
pub fn announcement(hostname: &str, ipv4: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + hostname.len());
    // No id; an authoritative response; one answer.
    out.extend_from_slice(&[0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
    for label in [hostname.as_bytes(), b"local"] {
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
    out.extend_from_slice(&TYPE_A.to_be_bytes());
    // Class IN, with the bit that tells others to replace what they knew.
    out.extend_from_slice(&(CLASS_IN | 0x8000).to_be_bytes());
    out.extend_from_slice(&TTL.to_be_bytes());
    out.extend_from_slice(&[0, 4]);
    out.extend_from_slice(&ipv4);
    out
}

/// Looks at a packet received on the mDNS port. If it asks for the address
/// of `<hostname>.local`, returns the packet to send to the group.
pub fn answer(packet: &[u8], hostname: &str, ipv4: [u8; 4]) -> Option<Vec<u8>> {
    let header = packet.first_chunk::<12>()?;
    // A query, not a response.
    if header[2] & 0x80 != 0 {
        return None;
    }
    let questions = u16::from_be_bytes([header[4], header[5]]);
    let mut at = 12;
    for _ in 0..questions {
        let (matches, end) = name_matches(packet, at, hostname)?;
        let fixed = packet.get(end..end + 4)?;
        let kind = u16::from_be_bytes([fixed[0], fixed[1]]);
        // The top bit of the class asks for a direct reply; answering the
        // group is always allowed.
        let class = u16::from_be_bytes([fixed[2], fixed[3]]) & 0x7fff;
        if matches && class == CLASS_IN && (kind == TYPE_A || kind == TYPE_ANY) {
            return Some(announcement(hostname, ipv4));
        }
        at = end + 4;
    }
    None
}

/// Asks who `<hostname>.local` is, for the group. From another port than [`PORT`] the answer
/// comes back to that alone. `None` if no name can be like that.
pub fn question(hostname: &str) -> Option<Vec<u8>> {
    if hostname.is_empty() || hostname.len() > 63 || hostname.contains('.') {
        return None;
    }
    let mut out = Vec::with_capacity(24 + hostname.len());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in [hostname.as_bytes(), b"local"] {
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
    out.extend_from_slice(&TYPE_A.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    Some(out)
}

/// The address of `<hostname>.local`, if a packet says it.
pub fn address(packet: &[u8], hostname: &str) -> Option<[u8; 4]> {
    let header = packet.first_chunk::<12>()?;
    if header[2] & 0x80 == 0 {
        return None;
    }
    let count = |at: usize| u16::from_be_bytes([header[at], header[at + 1]]);
    let mut at = 12;
    for _ in 0..count(4) {
        at = name_matches(packet, at, hostname)?.1 + 4;
    }
    for _ in 0..u32::from(count(6)) + u32::from(count(8)) + u32::from(count(10)) {
        let (matches, end) = name_matches(packet, at, hostname)?;
        let fixed = packet.get(end..end + 10)?;
        let kind = u16::from_be_bytes([fixed[0], fixed[1]]);
        let len = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
        let data = packet.get(end + 10..end + 10 + len)?;
        if matches && kind == TYPE_A {
            return data.try_into().ok();
        }
        at = end + 10 + len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(names: &[&[&str]], kind: u16) -> Vec<u8> {
        let mut out = alloc::vec![0x12, 0x34, 0, 0, 0, names.len() as u8, 0, 0, 0, 0, 0, 0];
        for name in names {
            for label in *name {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
            out.push(0);
            out.extend_from_slice(&kind.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
        }
        out
    }

    const IP: [u8; 4] = [192, 168, 1, 23];

    #[test]
    fn answers_for_its_own_name() {
        let reply = answer(&query(&[&["greenhouse-1", "local"]], 1), "greenhouse-1", IP).unwrap();
        assert_eq!(reply, announcement("greenhouse-1", IP));
        // Header: response, authoritative, one answer.
        assert_eq!(reply[..12], [0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
        // The name, then A, IN with cache flush, a TTL, four bytes, the address.
        let name = b"\x0cgreenhouse-1\x05local\x00";
        assert_eq!(&reply[12..12 + name.len()], name);
        assert_eq!(
            reply[12 + name.len()..],
            [0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 23]
        );
    }

    #[test]
    fn finds_somebody_elses_address() {
        let asked = question("U1").unwrap();
        assert_eq!(answer(&asked, "u1", IP), Some(announcement("u1", IP)));
        assert_eq!(address(&announcement("u1", IP), "U1"), Some(IP));
        assert_eq!(address(&announcement("u2", IP), "U1"), None);
        assert_eq!(address(&asked, "U1"), None);
        assert!(question("").is_none() && question("a.b").is_none());
        // As others answer: with the question, and something else before the address.
        let mut packet = asked.clone();
        packet[2] = 0x84;
        packet[7] = 2;
        let of = |kind: u8, data: &[u8]| {
            let mut out = alloc::vec![0xc0, 12, 0, kind, 0, 1, 0, 0, 0, 120, 0, data.len() as u8];
            out.extend_from_slice(data);
            out
        };
        packet.extend(of(28, &[0; 16]));
        packet.extend(of(1, &IP));
        assert_eq!(address(&packet, "u1"), Some(IP));
        for cut in 0..packet.len() {
            assert_eq!(address(&packet[..cut], "u1"), None, "cut at {cut}");
        }
    }

    #[test]
    fn names_are_compared_without_case_and_any_is_answered() {
        assert!(answer(&query(&[&["GreenHouse-1", "LOCAL"]], 1), "greenhouse-1", IP).is_some());
        assert!(
            answer(
                &query(&[&["greenhouse-1", "local"]], 255),
                "greenhouse-1",
                IP
            )
            .is_some()
        );
    }

    #[test]
    fn stays_quiet_otherwise() {
        let ours = "greenhouse-1";
        // Someone else's name, a longer name, a shorter one, another record type.
        assert!(answer(&query(&[&["greenhouse-2", "local"]], 1), ours, IP).is_none());
        assert!(answer(&query(&[&["greenhouse-1", "local", "lan"]], 1), ours, IP).is_none());
        assert!(answer(&query(&[&["greenhouse-1"]], 1), ours, IP).is_none());
        assert!(answer(&query(&[&["greenhouse-1", "local"]], 28), ours, IP).is_none());
        // A response is not a question.
        let mut response = query(&[&["greenhouse-1", "local"]], 1);
        response[2] = 0x84;
        assert!(answer(&response, ours, IP).is_none());
    }

    #[test]
    fn finds_its_name_among_several_questions() {
        let packet = query(&[&["printer", "local"], &["greenhouse-1", "local"]], 1);
        assert!(answer(&packet, "greenhouse-1", IP).is_some());
    }

    #[test]
    fn follows_a_name_that_continues_elsewhere() {
        // Second question: "greenhouse-1" then a pointer to "local" in the first.
        let mut packet = query(&[&["printer", "local"]], 1);
        packet[5] = 2;
        let local_at = 12 + 1 + "printer".len();
        packet.extend_from_slice(b"\x0cgreenhouse-1");
        packet.extend_from_slice(&[0xc0, local_at as u8, 0, 1, 0, 1]);
        assert!(answer(&packet, "greenhouse-1", IP).is_some());
    }

    #[test]
    fn malformed_packets_are_ignored() {
        let good = query(&[&["greenhouse-1", "local"]], 1);
        for cut in 0..good.len() {
            assert!(
                answer(&good[..cut], "greenhouse-1", IP).is_none(),
                "cut at {cut}"
            );
        }
        // A name that points at itself for ever.
        let mut looping = alloc::vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        looping.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        assert!(answer(&looping, "greenhouse-1", IP).is_none());
        // A label length that is not allowed.
        let mut bad = good.clone();
        bad[12] = 0x80;
        assert!(answer(&bad, "greenhouse-1", IP).is_none());
    }
}
