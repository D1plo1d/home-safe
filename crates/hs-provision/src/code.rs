//! The pairing code carried by the device's QR code.

use hs_cert::{TRANSPORT_PUBLIC_LEN, TransportPublic};
use hs_crypto::dh::DhPublic;
use hs_crypto::identity::Fingerprint;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;
use crate::nearby::Onboarding;

/// Length of the binary pairing code of a device set up by sound alone
/// (version 1).
pub const PAIRING_CODE_LEN: usize = 1 + 32 + 32 + 32 + TRANSPORT_PUBLIC_LEN;
/// Length of the longest binary pairing code: version 2, which ends with
/// the ways the device can be set up.
pub const MAX_PAIRING_CODE_LEN: usize = PAIRING_CODE_LEN + 1;
/// Length of the longest pairing code as URL-safe text (unpadded
/// base64url). A version 1 code is one character shorter.
pub const MAX_PAIRING_TEXT_LEN: usize = (MAX_PAIRING_CODE_LEN * 4).div_ceil(3);

/// Sound is the only way to set the device up.
const VERSION_SOUND: u8 = 1;
/// The ways to set the device up are the last byte.
const VERSION_ROUTES: u8 = 2;

const _: () = assert!(PAIRING_CODE_LEN == 161 && MAX_PAIRING_TEXT_LEN == 216);

/// Everything a browser needs to provision a device and later recognise it.
///
/// It is small enough (161 or 162 bytes) for a low-density QR code. The intended QR
/// content is a URL to the static bootstrap app with the code in the
/// *fragment* (`https://<app>/#<text>`), so a phone camera opens the app
/// directly and the code is never sent to the web server.
///
/// The code contains a secret. Anyone who has seen it and is within earshot
/// while the device is in provisioning mode can provision the device, exactly
/// like anyone who can press its reset button. See the threat model in
/// `docs/protocols/provisioning.md`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PairingCode {
    /// The device's static X25519 key for sealed provisioning requests.
    #[zeroize(skip)]
    pub provision_key: DhPublic,
    /// 256-bit secret mixed into every provisioning key. This is what keeps
    /// the audio exchange confidential against a quantum adversary.
    pub pairing_secret: [u8; 32],
    /// Commitment to the device's long-term post-quantum identity.
    #[zeroize(skip)]
    pub identity: Fingerprint,
    /// The device's transport key, from which the browser works out the
    /// device's current WebTransport certificate.
    #[zeroize(skip)]
    pub transport: TransportPublic,
    /// The ways this device can be set up. Advice, not a secret and not
    /// authenticated: every way carries the same sealed request.
    #[zeroize(skip)]
    pub onboarding: Onboarding,
}

impl core::fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PairingCode")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl PairingCode {
    /// Binary encoding: how many bytes of the buffer are the code, and the
    /// buffer.
    fn encode(&self) -> (usize, [u8; MAX_PAIRING_CODE_LEN]) {
        let mut out = [0u8; MAX_PAIRING_CODE_LEN];
        out[1..33].copy_from_slice(&self.provision_key.0);
        out[33..65].copy_from_slice(&self.pairing_secret);
        out[65..97].copy_from_slice(&self.identity.0);
        out[97..161].copy_from_slice(&self.transport.0);
        // A device set up by sound alone keeps the code it always had, so
        // that apps from before there were other ways can read it.
        if self.onboarding == Onboarding::SOUND {
            out[0] = VERSION_SOUND;
            (PAIRING_CODE_LEN, out)
        } else {
            out[0] = VERSION_ROUTES;
            out[161] = self.onboarding.bits();
            (MAX_PAIRING_CODE_LEN, out)
        }
    }

    /// Parses the binary encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let onboarding = match (bytes.first(), bytes.len()) {
            (Some(&VERSION_SOUND), PAIRING_CODE_LEN) => Onboarding::SOUND,
            // Sound alone is written as version 1, so that a code has one
            // way of being written. Ways this version does not know are
            // kept and ignored.
            (Some(&VERSION_ROUTES), MAX_PAIRING_CODE_LEN) => {
                match Onboarding::from_bits(bytes[161]) {
                    Onboarding::SOUND => return Err(Error::InvalidCode),
                    routes => routes,
                }
            }
            _ => return Err(Error::InvalidCode),
        };
        let field = |i: usize| -> [u8; 32] { bytes[1 + 32 * i..33 + 32 * i].try_into().unwrap() };
        Ok(Self {
            provision_key: DhPublic(field(0)),
            pairing_secret: field(1),
            identity: Fingerprint(field(2)),
            transport: TransportPublic(bytes[97..161].try_into().unwrap()),
            onboarding,
        })
    }

    /// The same device's code without what it takes to set it up: zeros, which
    /// is a key that [`seal_request`](crate::seal_request) refuses. What is
    /// left says how to know the device and is no secret.
    pub fn without_secret(&self) -> Self {
        Self {
            provision_key: DhPublic([0; 32]),
            pairing_secret: [0; 32],
            ..self.clone()
        }
    }

    /// URL-safe text encoding (unpadded base64url), for the QR code.
    pub fn to_text(&self) -> PairingText {
        let (len, mut bytes) = self.encode();
        let mut out = [0u8; MAX_PAIRING_TEXT_LEN];
        let len = base64url_encode(&bytes[..len], &mut out);
        bytes.zeroize();
        PairingText { len, text: out }
    }

    /// Parses the text encoding. Rejects anything that is not the canonical
    /// encoding of a pairing code.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let mut bytes = [0u8; MAX_PAIRING_CODE_LEN];
        let result = base64url_decode(text.as_bytes(), &mut bytes)
            .and_then(|len| Self::from_bytes(&bytes[..len]));
        bytes.zeroize();
        result
    }
}

/// A pairing code in its text form. Wiped when dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PairingText {
    len: usize,
    text: [u8; MAX_PAIRING_TEXT_LEN],
}

impl PairingText {
    /// The text, guaranteed to be ASCII from the base64url alphabet.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.text[..self.len]).expect("base64url output is ASCII")
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Returns how many characters it wrote.
fn base64url_encode(input: &[u8], out: &mut [u8; MAX_PAIRING_TEXT_LEN]) -> usize {
    let mut o = 0;
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let symbols = chunk.len() + 1;
        for i in 0..symbols {
            out[o] = ALPHABET[((n >> (18 - 6 * i)) & 63) as usize];
            o += 1;
        }
    }
    o
}

fn sextet(c: u8) -> Result<u32, Error> {
    Ok(u32::from(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        _ => return Err(Error::InvalidCode),
    }))
}

/// Returns how many bytes it wrote.
fn base64url_decode(text: &[u8], out: &mut [u8; MAX_PAIRING_CODE_LEN]) -> Result<usize, Error> {
    // One character over a multiple of four carries no whole byte.
    if text.len() > MAX_PAIRING_TEXT_LEN || text.len() % 4 == 1 {
        return Err(Error::InvalidCode);
    }
    let mut o = 0;
    for chunk in text.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= sextet(c)? << (18 - 6 * i);
        }
        let bytes = chunk.len() - 1;
        // Canonical encodings have zero bits beyond the last whole byte.
        if n & ((1u32 << (24 - 8 * bytes)) - 1) != 0 {
            return Err(Error::InvalidCode);
        }
        for i in 0..bytes {
            out[o] = (n >> (16 - 8 * i)) as u8;
            o += 1;
        }
    }
    Ok(o)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> PairingCode {
        let mut k = [0u8; 32];
        let mut s = [0u8; 32];
        let mut f = [0u8; 32];
        for i in 0..32 {
            k[i] = i as u8;
            s[i] = 0xff - i as u8;
            f[i] = (i as u8).wrapping_mul(37);
        }
        PairingCode {
            provision_key: DhPublic(k),
            pairing_secret: s,
            identity: Fingerprint(f),
            transport: TransportPublic(core::array::from_fn(|i| (i as u8).wrapping_mul(91))),
            onboarding: Onboarding::SOUND,
        }
    }

    #[test]
    fn binary_round_trip() {
        let code = sample();
        let (len, bytes) = code.encode();
        assert_eq!((len, bytes[0]), (161, 1));
        assert_eq!(PairingCode::from_bytes(&bytes[..len]).unwrap(), code);
    }

    #[test]
    fn the_ways_to_set_a_device_up_travel_in_the_code() {
        let sound = sample();
        for bits in 0..=255u8 {
            let mut code = sample();
            code.onboarding = Onboarding::from_bits(bits);
            let text = code.to_text();
            assert_eq!(PairingCode::from_text(text.as_str()).unwrap(), code);
            if bits != 1 {
                assert_eq!(text.as_str().len(), 216);
                // The keys are written the same whatever the ways: the app
                // relies on it to tell that two codes are of one device.
                assert_eq!(text.as_str()[4..212], sound.to_text().as_str()[4..212]);
            }
        }
        // Sound alone has one way of being written.
        let (_, mut bytes) = sound.encode();
        bytes[0] = 2;
        bytes[161] = 1;
        assert!(PairingCode::from_bytes(&bytes).is_err());
        // Neither version in the other's length.
        bytes[161] = 7;
        assert!(PairingCode::from_bytes(&bytes).is_ok());
        assert!(PairingCode::from_bytes(&bytes[..161]).is_err());
        bytes[0] = 1;
        assert!(PairingCode::from_bytes(&bytes).is_err());
    }

    #[test]
    fn text_round_trip_and_alphabet() {
        let code = sample();
        let text = code.to_text();
        assert_eq!(text.as_str().len(), 215);
        assert!(
            text.as_str()
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        );
        assert_eq!(PairingCode::from_text(text.as_str()).unwrap(), code);
    }

    #[test]
    fn base64url_matches_rfc4648_vectors() {
        // RFC 4648 section 10 vectors, checked through the fixed-size codec
        // by embedding them at the start of a pairing-code-sized buffer.
        let mut input = [0u8; PAIRING_CODE_LEN];
        input[..6].copy_from_slice(b"foobar");
        let mut out = [0u8; MAX_PAIRING_TEXT_LEN];
        base64url_encode(&input, &mut out);
        assert_eq!(&out[..8], b"Zm9vYmFy");
        // 0xfb 0xff exercises the URL-safe characters '-' and '_'.
        input[..3].copy_from_slice(&[0xfb, 0xff, 0xfe]);
        base64url_encode(&input, &mut out);
        assert_eq!(&out[..4], b"-__-");
    }

    #[test]
    fn rejects_malformed() {
        let code = sample();
        let (len, mut bytes) = code.encode();
        bytes[0] = 3;
        assert_eq!(
            PairingCode::from_bytes(&bytes[..len]),
            Err(Error::InvalidCode)
        );
        assert_eq!(
            PairingCode::from_bytes(&bytes[..160]),
            Err(Error::InvalidCode)
        );

        let text = code.to_text();
        let s = text.as_str();
        assert_eq!(PairingCode::from_text(&s[..214]), Err(Error::InvalidCode));
        let mut bad = [0u8; 215];
        bad.copy_from_slice(s.as_bytes());
        bad[5] = b'+';
        assert_eq!(
            PairingCode::from_text(core::str::from_utf8(&bad).unwrap()),
            Err(Error::InvalidCode)
        );
        // Non-canonical trailing bits must be rejected.
        bad.copy_from_slice(s.as_bytes());
        let last = bad[214];
        bad[214] = ALPHABET[(sextet(last).unwrap() | 1) as usize];
        assert_ne!(bad[214], last);
        assert_eq!(
            PairingCode::from_text(core::str::from_utf8(&bad).unwrap()),
            Err(Error::InvalidCode)
        );
    }
}
