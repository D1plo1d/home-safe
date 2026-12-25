//! The ways to reach a device that has no network yet, and what each needs
//! agreed between the device and the app.
//!
//! Every way carries the same two frames: the sealed request
//! ([`seal_request`](crate::seal_request)) and the sealed status that
//! answers it. A way is only a pipe. None is trusted with anything, and
//! which one was used changes nothing about who can read or forge what.

use hs_crypto::identity::Fingerprint;

use crate::{Error, MAX_REQUEST_FRAME_LEN};

/// The ways a device can be set up, as its pairing code says.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Onboarding(u8);

impl Onboarding {
    /// It has a microphone and hears a request as music.
    pub const SOUND: Self = Self(1);
    /// It makes a Wi-Fi network of its own, called [`local_name`], and
    /// answers WebTransport there at [`SETUP_IPV4`].
    pub const WIFI: Self = Self(2);
    /// It takes a request over Bluetooth Low Energy.
    pub const BLUETOOTH: Self = Self(4);
    /// It hears a request that a device near it, which is set up already,
    /// calls out by radio.
    pub const NEIGHBOUR: Self = Self(8);
    /// It is on its owner's network already, by a cable, and answers there at its
    /// [`cable_name`], as it does once it is set up. The request says [`CABLE`]
    /// where others have a Wi-Fi network.
    pub const CABLE: Self = Self(16);

    /// As the pairing code carries it. Bits without a meaning yet are kept.
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// As the pairing code carries it.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// These ways and those.
    pub const fn and(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether all of `ways` are among these.
    pub const fn includes(self, ways: Self) -> bool {
        self.0 & ways.0 == ways.0
    }
}

impl core::fmt::Debug for Onboarding {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Onboarding({:#05b})", self.0)
    }
}

/// Length of [`local_name`].
pub const LOCAL_NAME_LEN: usize = 16;

/// What a device waiting to be set up calls itself, as a Wi-Fi network and
/// over Bluetooth: `Home Secure 3F2A`. The digits are the start of its
/// identity fingerprint, so that the app knows the name from the pairing
/// code and a person can tell two devices apart. It is not a proof of
/// anything: only the holder of the device's keys can open the request.
pub fn local_name(identity: &Fingerprint) -> [u8; LOCAL_NAME_LEN] {
    let mut name = *b"Home Secure 0000";
    for (i, digit) in name[12..].iter_mut().enumerate() {
        let nibble = identity.0[i / 2] >> (4 * (1 - i % 2)) & 15;
        *digit = b"0123456789ABCDEF"[usize::from(nibble)];
    }
    name
}

/// What a request has for the network's name, to a device that is on one by a cable.
pub const CABLE: &str = "cable";

/// The name that a device on a cable answers to until it is set up and gets one:
/// `home-secure-3f2a`, its [`local_name`] as names on a network are written.
pub fn cable_name(identity: &Fingerprint) -> [u8; LOCAL_NAME_LEN] {
    local_name(identity).map(|byte| match byte {
        b' ' => b'-',
        byte => byte.to_ascii_lowercase(),
    })
}

/// Length of [`backup_name`].
pub const BACKUP_NAME_LEN: usize = LOCAL_NAME_LEN + 7;

/// What the Wi-Fi network is called that a device makes while its owner's is gone:
/// `Home Secure 3F2A backup`. Not the [`local_name`], whose network has no password:
/// a phone that remembers one would trip over the other.
pub fn backup_name(identity: &Fingerprint) -> [u8; BACKUP_NAME_LEN] {
    let mut name = *b"Home Secure 0000 backup";
    name[..LOCAL_NAME_LEN].copy_from_slice(&local_name(identity));
    name
}

/// The device's address on the Wi-Fi network it makes. Chosen to be one
/// that home routers do not use, so that a phone still on its owner's
/// network does not mistake the router for the device.
pub const SETUP_IPV4: [u8; 4] = [10, 72, 83, 1];

/// The first of the UDP ports a device answers at on its own network.
///
/// A browser accepts a device's certificate only while it is in date, and a
/// device that has never been on a network does not know the date. The
/// browser does, and tells it by the port it connects to: this one plus the
/// certificate period (the week, [`hs_cert::Period`]) it wants.
///
/// That is no authority to set a clock by, and the device does not: it only
/// picks the certificate for that connection. The device holds the key for
/// every week's certificate anyway.
pub const SETUP_PORT_BASE: u16 = 20_000;

/// The port for a certificate period, if there is one (until the year
/// 2161).
pub fn setup_port(period: hs_cert::Period) -> Option<u16> {
    let offset = u16::try_from(period.0).ok().filter(|&n| n < 10_000)?;
    Some(SETUP_PORT_BASE + offset)
}

/// The certificate period a port asks for.
pub fn setup_period(port: u16) -> Option<hs_cert::Period> {
    let offset = port.checked_sub(SETUP_PORT_BASE).filter(|&n| n < 10_000)?;
    Some(hs_cert::Period(u64::from(offset)))
}

/// The Bluetooth service a device waiting to be set up offers:
/// `7d5c0001-6b1e-4f0a-9a53-486f6d655365`.
pub const BLUETOOTH_SERVICE: u128 = 0x7d5c0001_6b1e_4f0a_9a53_486f6d655365;
/// The characteristic a request is written to, a [`chunks`] at a time.
pub const BLUETOOTH_REQUEST: u128 = 0x7d5c0002_6b1e_4f0a_9a53_486f6d655365;
/// The characteristic whose notifications carry the status, a [`chunks`]
/// at a time.
pub const BLUETOOTH_REPLY: u128 = 0x7d5c0003_6b1e_4f0a_9a53_486f6d655365;

/// The most a Bluetooth write or notification can carry whatever the two
/// ends have agreed. A web page is not told what that is, so this is what
/// is used.
pub const CHUNK_LEN: usize = 20;
/// Set in the header of a frame's last chunk.
const LAST: u8 = 0x80;

/// Cuts a frame into chunks for Bluetooth: a byte with the chunk's number
/// (from 0, with the top bit set on the last), then up to nineteen bytes.
/// Each comes as a buffer and how much of it is used.
pub fn chunks(frame: &[u8]) -> impl Iterator<Item = ([u8; CHUNK_LEN], usize)> + '_ {
    let count = frame.len().div_ceil(CHUNK_LEN - 1);
    frame
        .chunks(CHUNK_LEN - 1)
        .enumerate()
        .map(move |(i, part)| {
            let mut chunk = [0u8; CHUNK_LEN];
            chunk[0] = i as u8 | if i + 1 == count { LAST } else { 0 };
            chunk[1..=part.len()].copy_from_slice(part);
            (chunk, part.len() + 1)
        })
}

/// Puts a frame's chunks back together.
#[derive(Clone)]
pub struct Assembler {
    frame: [u8; MAX_REQUEST_FRAME_LEN],
    len: usize,
    next: u8,
}

impl Default for Assembler {
    fn default() -> Self {
        Self::new()
    }
}

impl Assembler {
    /// Nothing received yet.
    pub const fn new() -> Self {
        Self {
            frame: [0; MAX_REQUEST_FRAME_LEN],
            len: 0,
            next: 0,
        }
    }

    /// Takes the next chunk. Returns the frame when it was the last. A
    /// chunk numbered 0 starts a new frame whatever came before; one that
    /// is out of order or too much is refused, and so is what follows until
    /// the next 0.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Option<&[u8]>, Error> {
        let (&header, part) = chunk.split_first().ok_or(Error::Rejected)?;
        let number = header & !LAST;
        if number == 0 {
            self.len = 0;
            self.next = 0;
        }
        let end = self.len + part.len();
        if number != self.next || part.is_empty() || end > self.frame.len() {
            self.next = u8::MAX;
            return Err(Error::Rejected);
        }
        self.frame[self.len..end].copy_from_slice(part);
        self.len = end;
        if header & LAST == 0 {
            self.next += 1;
            return Ok(None);
        }
        self.next = u8::MAX;
        Ok(Some(&self.frame[..end]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_from_the_fingerprint() {
        let mut fingerprint = [0u8; 32];
        fingerprint[..2].copy_from_slice(&[0x3f, 0x2a]);
        assert_eq!(&local_name(&Fingerprint(fingerprint)), b"Home Secure 3F2A");
        assert_eq!(
            &backup_name(&Fingerprint(fingerprint)),
            b"Home Secure 3F2A backup"
        );
    }

    #[test]
    fn a_port_names_a_week() {
        // The week of 21 December 2026.
        let period = hs_cert::Period::at(1_797_900_000);
        let port = setup_port(period).unwrap();
        assert_eq!(port, 22_972);
        assert_eq!(setup_period(port), Some(period));
        assert_eq!(setup_period(443), None);
        assert_eq!(setup_period(30_000), None);
        assert_eq!(setup_port(hs_cert::Period(10_000)), None);
    }

    #[test]
    fn frames_survive_being_cut_up() {
        let frame: [u8; MAX_REQUEST_FRAME_LEN] = core::array::from_fn(|i| i as u8);
        let mut assembler = Assembler::new();
        for len in [1, 18, 19, 20, 38, 41, 176, MAX_REQUEST_FRAME_LEN] {
            let mut whole = None;
            for (chunk, used) in chunks(&frame[..len]) {
                assert!(whole.is_none(), "only the last chunk completes it");
                whole = assembler.push(&chunk[..used]).unwrap().map(<[u8]>::len);
            }
            assert_eq!(whole, Some(len));
            assert_eq!(assembler.frame[..len], frame[..len]);
        }
    }

    #[test]
    fn chunks_out_of_order_are_refused_until_a_new_start() {
        let mut assembler = Assembler::new();
        assert!(assembler.push(&[]).is_err());
        assert!(assembler.push(&[1, 9]).is_err());
        assert_eq!(assembler.push(&[0, 9]), Ok(None));
        assert!(assembler.push(&[2, 9]).is_err());
        assert!(assembler.push(&[1, 9]).is_err());
        assert_eq!(assembler.push(&[0, 1]), Ok(None));
        assert_eq!(assembler.push(&[LAST | 1, 2]), Ok(Some(&[1u8, 2][..])));
        // Finished: another needs a start.
        assert!(assembler.push(&[LAST | 2, 2]).is_err());
        // Never more than the largest request.
        let long = [0u8; 200];
        assert_eq!(assembler.push(&long), Ok(None));
        let mut second = long;
        second[0] = 1;
        assert!(assembler.push(&second).is_err());
    }
}
