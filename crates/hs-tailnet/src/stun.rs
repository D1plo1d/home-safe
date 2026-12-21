//! STUN binding requests, as Tailscale sends them to its relays to learn
//! the address the internet sees: software "tailnode" and a fingerprint.

/// The magic cookie in every STUN header.
const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
/// A request's length.
pub const REQUEST_LEN: usize = 20 + 12 + 8;

/// Writes a binding request with transaction id `tx`.
pub fn request(tx: &[u8; 12], out: &mut [u8; REQUEST_LEN]) {
    out[..2].copy_from_slice(&[0x00, 0x01]);
    out[2..4].copy_from_slice(&((REQUEST_LEN - 20) as u16).to_be_bytes());
    out[4..8].copy_from_slice(&COOKIE);
    out[8..20].copy_from_slice(tx);
    // SOFTWARE "tailnode"
    out[20..24].copy_from_slice(&[0x80, 0x22, 0x00, 0x08]);
    out[24..32].copy_from_slice(b"tailnode");
    // FINGERPRINT: CRC-32 of everything before it, the length already
    // counting it, XOR "STUN".
    out[32..36].copy_from_slice(&[0x80, 0x28, 0x00, 0x04]);
    let crc = crc32(&out[..32]) ^ 0x5354_554e;
    out[36..40].copy_from_slice(&crc.to_be_bytes());
}

/// Reads a binding success response to `tx`: the IPv4 address and port
/// it reports.
pub fn response(tx: &[u8; 12], msg: &[u8]) -> Option<([u8; 4], u16)> {
    if msg.len() < 20 || msg[..2] != [0x01, 0x01] || msg[4..8] != COOKIE || &msg[8..20] != tx {
        return None;
    }
    let len = u16::from_be_bytes([msg[2], msg[3]]) as usize;
    let mut attrs = msg.get(20..20 + len)?;
    let mut plain = None;
    while attrs.len() >= 4 {
        let kind = u16::from_be_bytes([attrs[0], attrs[1]]);
        let alen = u16::from_be_bytes([attrs[2], attrs[3]]) as usize;
        let value = attrs.get(4..4 + alen)?;
        if value.len() >= 8 && value[1] == 1 {
            let port = u16::from_be_bytes([value[2], value[3]]);
            let ip: [u8; 4] = value[4..8].try_into().ok()?;
            match kind {
                0x0020 | 0x8020 => {
                    let port = port ^ 0x2112;
                    let ip = core::array::from_fn(|i| ip[i] ^ COOKIE[i]);
                    return Some((ip, port));
                }
                0x0001 => plain = Some((ip, port)),
                _ => {}
            }
        }
        attrs = attrs.get((4 + alen).next_multiple_of(4)..).unwrap_or(&[]);
    }
    plain
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}
