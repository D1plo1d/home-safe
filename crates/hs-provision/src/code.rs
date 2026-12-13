//! The pairing code carried by the device's QR code.

use hs_cert::{TRANSPORT_PUBLIC_LEN, TransportPublic};
use hs_crypto::dh::DhPublic;
use hs_crypto::identity::Fingerprint;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;

/// Length of the binary pairing code.
pub const PAIRING_CODE_LEN: usize = 1 + 32 + 32 + 32 + TRANSPORT_PUBLIC_LEN;
/// Length of the pairing code as URL-safe text (unpadded base64url).
pub const PAIRING_TEXT_LEN: usize = PAIRING_CODE_LEN.div_ceil(3) * 4 - 2;

const VERSION: u8 = 1;

// The text length formula above assumes one trailing byte.
const _: () = assert!(PAIRING_CODE_LEN % 3 == 1 && PAIRING_TEXT_LEN == 174);

/// Everything a browser needs to provision a device and later recognise it.
///
/// It is small enough (130 bytes) for a low-density QR code. The intended QR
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
}

impl core::fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PairingCode")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl PairingCode {
    /// Binary encoding.
    pub fn to_bytes(&self) -> [u8; PAIRING_CODE_LEN] {
        let mut out = [0u8; PAIRING_CODE_LEN];
        out[0] = VERSION;
        out[1..33].copy_from_slice(&self.provision_key.0);
        out[33..65].copy_from_slice(&self.pairing_secret);
        out[65..97].copy_from_slice(&self.identity.0);
        out[97..].copy_from_slice(&self.transport.to_bytes());
        out
    }

    /// Parses the binary encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: &[u8; PAIRING_CODE_LEN] = bytes.try_into().map_err(|_| Error::InvalidCode)?;
        if bytes[0] != VERSION {
            return Err(Error::InvalidCode);
        }
        let field = |i: usize| -> [u8; 32] { bytes[1 + 32 * i..33 + 32 * i].try_into().unwrap() };
        Ok(Self {
            provision_key: DhPublic(field(0)),
            pairing_secret: field(1),
            identity: Fingerprint(field(2)),
            transport: TransportPublic::from_bytes(bytes[97..].try_into().unwrap())
                .map_err(|_| Error::InvalidCode)?,
        })
    }

    /// URL-safe text encoding (unpadded base64url), for the QR code.
    pub fn to_text(&self) -> PairingText {
        let mut bytes = self.to_bytes();
        let mut out = [0u8; PAIRING_TEXT_LEN];
        base64url_encode(&bytes, &mut out);
        bytes.zeroize();
        PairingText(out)
    }

    /// Parses the text encoding. Rejects anything that is not the canonical
    /// encoding of a pairing code.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let text: &[u8; PAIRING_TEXT_LEN] =
            text.as_bytes().try_into().map_err(|_| Error::InvalidCode)?;
        let mut bytes = [0u8; PAIRING_CODE_LEN];
        let result = base64url_decode(text, &mut bytes).and_then(|()| Self::from_bytes(&bytes));
        bytes.zeroize();
        result
    }
}

/// A pairing code in its text form. Wiped when dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PairingText([u8; PAIRING_TEXT_LEN]);

impl PairingText {
    /// The text, guaranteed to be ASCII from the base64url alphabet.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).expect("base64url output is ASCII")
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(input: &[u8; PAIRING_CODE_LEN], out: &mut [u8; PAIRING_TEXT_LEN]) {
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
    debug_assert_eq!(o, PAIRING_TEXT_LEN);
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

fn base64url_decode(
    text: &[u8; PAIRING_TEXT_LEN],
    out: &mut [u8; PAIRING_CODE_LEN],
) -> Result<(), Error> {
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
    debug_assert_eq!(o, PAIRING_CODE_LEN);
    Ok(())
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
            transport: hs_cert::TransportSecret::from_seed(&k).public(),
        }
    }

    #[test]
    fn binary_round_trip() {
        let code = sample();
        assert_eq!(PairingCode::from_bytes(&code.to_bytes()).unwrap(), code);
    }

    #[test]
    fn text_round_trip_and_alphabet() {
        let code = sample();
        let text = code.to_text();
        assert_eq!(text.as_str().len(), 174);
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
        let mut out = [0u8; PAIRING_TEXT_LEN];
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
        let mut bytes = code.to_bytes();
        bytes[0] = 2;
        assert_eq!(PairingCode::from_bytes(&bytes), Err(Error::InvalidCode));
        assert_eq!(
            PairingCode::from_bytes(&bytes[..129]),
            Err(Error::InvalidCode)
        );
        // The transport key has to be a point on the curve.
        let mut bytes = code.to_bytes();
        bytes[97] = 4;
        assert_eq!(PairingCode::from_bytes(&bytes), Err(Error::InvalidCode));

        let text = code.to_text();
        let s = text.as_str();
        assert_eq!(PairingCode::from_text(&s[..173]), Err(Error::InvalidCode));
        let mut bad = [0u8; 174];
        bad.copy_from_slice(s.as_bytes());
        bad[5] = b'+';
        assert_eq!(
            PairingCode::from_text(core::str::from_utf8(&bad).unwrap()),
            Err(Error::InvalidCode)
        );
        // Non-canonical trailing bits must be rejected.
        bad.copy_from_slice(s.as_bytes());
        let last = bad[173];
        bad[173] = ALPHABET[(sextet(last).unwrap() | 1) as usize];
        assert_ne!(bad[173], last);
        assert_eq!(
            PairingCode::from_text(core::str::from_utf8(&bad).unwrap()),
            Err(Error::InvalidCode)
        );
    }
}
