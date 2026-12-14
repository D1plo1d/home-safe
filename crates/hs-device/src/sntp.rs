//! Asking a time server what time it is (SNTP, RFC 4330).
//!
//! The device needs the date to choose its certificate. Network time is not
//! authenticated, so someone on the path can lie about it. What they gain
//! is that browsers stop recognising the device's certificate until the
//! clock is right again: they can already stop the device being reached by
//! dropping its packets, and the session inside does not depend on the
//! time.

/// The UDP port time servers listen on.
pub const PORT: u16 = 123;
/// Length of a request and of the shortest valid answer.
pub const PACKET_LEN: usize = 48;

/// Seconds between 1900, where network time starts, and 1970.
const UNIX_OFFSET: u64 = 2_208_988_800;
/// No answer earlier than this is believed: 1 January 2026.
const EARLIEST: u64 = 1_767_225_600;

/// A request. `nonce` is eight fresh random bytes; the answer has to carry
/// them back, which stops anyone who cannot see the request from answering.
pub fn request(nonce: [u8; 8]) -> [u8; PACKET_LEN] {
    let mut packet = [0u8; PACKET_LEN];
    // No leap warning, version 4, client.
    packet[0] = 0x23;
    packet[40..].copy_from_slice(&nonce);
    packet
}

/// Reads an answer to the request made with `nonce`. Returns the time in
/// seconds since 1970.
pub fn parse(packet: &[u8], nonce: [u8; 8]) -> Option<u64> {
    let packet = packet.first_chunk::<PACKET_LEN>()?;
    let mode = packet[0] & 7;
    let stratum = packet[1];
    // A server's answer, from a server that knows the time, to our request.
    if mode != 4 || stratum == 0 || stratum > 15 || packet[24..32] != nonce {
        return None;
    }
    let seconds = u64::from(u32::from_be_bytes(packet[40..44].try_into().ok()?));
    // The 32-bit count wraps in 2036; times before 1968 are after the wrap.
    let seconds = if seconds < 0x8000_0000 {
        seconds + (1 << 32)
    } else {
        seconds
    };
    let unix = seconds.checked_sub(UNIX_OFFSET)?;
    (unix >= EARLIEST).then_some(unix)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    fn reply(unix: u64) -> [u8; PACKET_LEN] {
        let mut packet = [0u8; PACKET_LEN];
        packet[0] = 0x24; // version 4, server
        packet[1] = 2;
        packet[24..32].copy_from_slice(&NONCE);
        packet[40..44].copy_from_slice(&((unix + UNIX_OFFSET) as u32).to_be_bytes());
        packet
    }

    #[test]
    fn request_shape() {
        let packet = request(NONCE);
        assert_eq!(packet[0], 0x23);
        assert_eq!(packet[40..], NONCE);
        assert!(packet[1..40].iter().all(|&b| b == 0));
    }

    #[test]
    fn reads_the_time() {
        assert_eq!(
            parse(&reply(1_765_584_000 + 86_400 * 30), NONCE),
            Some(1_768_176_000)
        );
        // Past the 2036 wrap of the 32-bit count.
        let in_2040 = 2_208_988_800u64;
        assert_eq!(parse(&reply(in_2040), NONCE), Some(in_2040));
    }

    #[test]
    fn refuses_what_is_not_an_answer_to_us() {
        let good = reply(1_800_000_000);
        assert!(parse(&good, NONCE).is_some());
        assert_eq!(parse(&good, [9; 8]), None, "someone else's request");
        assert_eq!(parse(&good[..47], NONCE), None, "too short");
        let mut client = good;
        client[0] = 0x23;
        assert_eq!(parse(&client, NONCE), None, "not from a server");
        let mut unsynchronised = good;
        unsynchronised[1] = 0;
        assert_eq!(
            parse(&unsynchronised, NONCE),
            None,
            "the server does not know the time"
        );
        assert_eq!(
            parse(&reply(1_600_000_000), NONCE),
            None,
            "a time in the past"
        );
    }
}
