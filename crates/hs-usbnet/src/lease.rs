//! Giving the one host at the other end its address: as much of DHCP as that takes.
//!
//! It is always the same address. The host is told of no router and no name server, so
//! whatever else it is connected to stays its way to everywhere else.

/// The ports that DHCP is spoken on: the device's and the host's.
pub const PORTS: (u16, u16) = (67, 68);
/// How long an answer is.
pub const LEN: usize = 300;

const COOKIE: [u8; 4] = [99, 130, 83, 99];
/// Where the cookie is in a message.
const FIXED: usize = 236;
/// An hour. The host asks again at half of that.
const SECONDS: u32 = 3600;

const DISCOVER: u8 = 1;
const OFFER: u8 = 2;
const REQUEST: u8 = 3;
const ACK: u8 = 5;
const NAK: u8 = 6;

/// Answers a message to the first of [`PORTS`]. `device` and `host`: their addresses, in a
/// network of 256. The answer is in `out` if this is true, and goes to everybody
/// (255.255.255.255), as the host has no address yet.
pub fn answer(message: &[u8], device: [u8; 4], host: [u8; 4], out: &mut [u8; LEN]) -> bool {
    reply(message, device, host, out).is_some()
}

fn reply(message: &[u8], device: [u8; 4], host: [u8; 4], out: &mut [u8; LEN]) -> Option<()> {
    // A request (1) from an Ethernet address (1, 6).
    if message.get(..3)? != [1, 1, 6] || message.get(FIXED..FIXED + 4)? != COOKIE {
        return None;
    }
    let (mut kind, mut wanted, mut server) = (0, None, None);
    let mut options = &message[FIXED + 4..];
    while let [code, rest @ ..] = options {
        match code {
            0 => options = rest,
            255 => break,
            _ => {
                let (&length, rest) = rest.split_first()?;
                let (value, rest) = rest.split_at_checked(usize::from(length))?;
                match (code, value) {
                    (53, &[value]) => kind = value,
                    (50, value) => wanted = Some(value),
                    (54, value) => server = Some(value),
                    _ => {}
                }
                options = rest;
            }
        }
    }
    // Who renews an address says it here instead.
    let current = &message[12..16];
    let wanted = wanted.or((current != [0; 4]).then_some(current));
    let kind = match kind {
        DISCOVER => OFFER,
        // It has chosen somebody else, whoever that may be.
        REQUEST if server.is_some_and(|server| server != device) => return None,
        REQUEST if wanted == Some(&host) => ACK,
        // An address from another network: it is to ask anew.
        REQUEST => NAK,
        _ => return None,
    };
    out.fill(0);
    out[..3].copy_from_slice(&[2, 1, 6]);
    out[4..8].copy_from_slice(&message[4..8]);
    out[10..12].copy_from_slice(&message[10..12]);
    if kind != NAK {
        out[16..20].copy_from_slice(&host);
    }
    out[28..34].copy_from_slice(&message[28..34]);
    out[FIXED..FIXED + 4].copy_from_slice(&COOKIE);
    let mut at = FIXED + 4;
    let mut option = |code: u8, value: &[u8]| {
        out[at] = code;
        out[at + 1] = value.len() as u8;
        out[at + 2..at + 2 + value.len()].copy_from_slice(value);
        at += 2 + value.len();
    };
    option(53, &[kind]);
    option(54, &device);
    if kind != NAK {
        option(51, &SECONDS.to_be_bytes());
        option(1, &[255, 255, 255, 0]);
    }
    out[at] = 255;
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    const DEVICE: [u8; 4] = [10, 72, 84, 1];
    const HOST: [u8; 4] = [10, 72, 84, 2];

    fn message(options: &[&[u8]], current: [u8; 4]) -> Vec<u8> {
        let mut out = alloc::vec![0; FIXED];
        out[..3].copy_from_slice(&[1, 1, 6]);
        out[4..8].copy_from_slice(&[9, 8, 7, 6]);
        out[12..16].copy_from_slice(&current);
        out[28..34].copy_from_slice(&[0, 1, 2, 3, 4, 5]);
        out.extend_from_slice(&COOKIE);
        for option in options {
            out.extend_from_slice(option);
        }
        out.push(255);
        out
    }

    fn ask(options: &[&[u8]], current: [u8; 4]) -> Option<(u8, [u8; 4], Vec<u8>)> {
        let message = message(options, current);
        let mut out = [0; LEN];
        if !answer(&message, DEVICE, HOST, &mut out) {
            return None;
        }
        assert_eq!(out[..3], [2, 1, 6]);
        assert_eq!(out[4..8], [9, 8, 7, 6]);
        assert_eq!(out[28..34], [0, 1, 2, 3, 4, 5]);
        let options = out[FIXED + 4..].to_vec();
        assert_eq!(options[..2], [53, 1]);
        Some((options[2], out[16..20].try_into().unwrap(), options))
    }

    #[test]
    fn the_host_gets_its_address_and_no_way_out() {
        let (kind, given, options) = ask(&[&[53, 1, DISCOVER]], [0; 4]).unwrap();
        assert_eq!((kind, given), (OFFER, HOST));
        let mut at = 0;
        while options[at] != 255 {
            assert!(
                ![3, 6, 121].contains(&options[at]),
                "no router, no name server"
            );
            at += 2 + usize::from(options[at + 1]);
        }
        let request: &[&[u8]] = &[
            &[53, 1, 3],
            &[50, 4, 10, 72, 84, 2],
            &[54, 4, 10, 72, 84, 1],
        ];
        assert_eq!(ask(request, [0; 4]).unwrap().0, ACK);
        // It keeps it.
        assert_eq!(ask(&[&[53, 1, REQUEST]], HOST).unwrap().0, ACK);
    }

    #[test]
    fn an_address_from_elsewhere_is_not_confirmed() {
        let request: &[&[u8]] = &[&[53, 1, 3], &[50, 4, 192, 168, 1, 9]];
        let (kind, given, _) = ask(request, [0; 4]).unwrap();
        assert_eq!((kind, given), (NAK, [0; 4]));
        let other: &[&[u8]] = &[&[53, 1, 3], &[50, 4, 10, 72, 84, 2], &[54, 4, 1, 1, 1, 1]];
        assert!(ask(other, [0; 4]).is_none());
    }

    #[test]
    fn nonsense_is_passed_over() {
        let good = message(&[&[53, 1, DISCOVER]], [0; 4]);
        let mut out = [0; LEN];
        for cut in 0..FIXED + 6 {
            assert!(!answer(&good[..cut], DEVICE, HOST, &mut out), "{cut}");
        }
        let mut answered = good.clone();
        answered[0] = 2;
        assert!(!answer(&answered, DEVICE, HOST, &mut out));
        // An option that says that it is longer than what there is.
        assert!(ask(&[&[53, 200, 1]], [0; 4]).is_none());
    }

    #[test]
    fn linux_takes_the_hosts_address_for_a_real_one() {
        let ends = crate::Ends::of([0x40, 0x4c, 0xca, 1, 2, 7]);
        assert_eq!(ends.theirs[0] & 2, 0);
        assert_eq!(ends.ours[0] & 2, 2);
        assert_ne!(ends.ours, ends.theirs);
    }
}
