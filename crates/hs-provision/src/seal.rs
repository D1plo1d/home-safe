//! Sealing and opening provisioning frames.
//!
//! Key schedule (all lengths fixed, `||` is concatenation):
//!
//! ```text
//! context = SHA-256("home-safe/provision/v1" || device_key || identity || eph_key)
//! prk     = HKDF-Extract(salt = context, ikm = X25519(eph, device) || pairing_secret)
//! k_req   = HKDF-Expand(prk, "request")
//! k_reply = HKDF-Expand(prk, "reply" || salt)      one key per reply
//!
//! request = eph_key[32] || ChaCha20-Poly1305(k_req,   n=0, aad=context, padded request)
//! reply   = salt[16]    || ChaCha20-Poly1305(k_reply, n=0, aad=context, status)
//! ```
//!
//! Every key encrypts exactly one message, so nonces cannot repeat. In
//! particular a *replayed* request cannot make the device reuse a reply key,
//! because each reply key depends on a fresh random salt.

use hs_crypto::dh::{DhPublic, DhSecret};
use hs_crypto::identity::Fingerprint;
use hs_crypto::kdf::{Prk, SymmetricKey, sha256};
use hs_crypto::{Entropy, aead};
use zeroize::Zeroizing;

use crate::Error;
use crate::code::PairingCode;
use crate::device::DeviceSecrets;
use crate::message::{
    MAX_REQUEST_PLAINTEXT_LEN, ProvisionRequest, ProvisionStatus, REQUEST_PAD_BLOCK,
    STATUS_PLAINTEXT_LEN,
};

const LABEL: &[u8] = b"home-safe/provision/v1";
const EPH_LEN: usize = 32;
const SALT_LEN: usize = 16;

/// Largest sealed request frame.
pub const MAX_REQUEST_FRAME_LEN: usize = EPH_LEN + MAX_REQUEST_PLAINTEXT_LEN + aead::TAG_LEN;
/// Exact length of every sealed reply frame.
pub const REPLY_FRAME_LEN: usize = SALT_LEN + STATUS_PLAINTEXT_LEN + aead::TAG_LEN;

/// Replies carry a one-byte sequence number.
const MAX_REPLIES: u16 = 256;

struct Session {
    context: [u8; 32],
    prk: Prk,
}

impl Session {
    fn new(
        device_key: &DhPublic,
        identity: &Fingerprint,
        eph_key: &DhPublic,
        dh: &[u8; 32],
        pairing_secret: &[u8; 32],
    ) -> Self {
        let context = sha256(&[LABEL, &device_key.0, &identity.0, &eph_key.0]);
        let prk = Prk::extract(&context, &[dh, pairing_secret]);
        Self { context, prk }
    }

    fn request_key(&self) -> SymmetricKey {
        self.prk.key(b"request")
    }

    fn reply_key(&self, salt: &[u8; SALT_LEN]) -> SymmetricKey {
        let mut label = [0u8; 5 + SALT_LEN];
        label[..5].copy_from_slice(b"reply");
        label[5..].copy_from_slice(salt);
        self.prk.key(&label)
    }
}

/// Browser side: encrypts `request` to the device identified by `code`.
///
/// Writes the frame to send over audio into `out` and returns its length,
/// together with the [`ReplyOpener`] for the device's answers.
pub fn seal_request(
    code: &PairingCode,
    request: &ProvisionRequest,
    entropy: &mut impl Entropy,
    out: &mut [u8],
) -> Result<(usize, ReplyOpener), Error> {
    let eph = DhSecret::generate(entropy);
    let eph_key = eph.public();
    let dh = eph
        .diffie_hellman(&code.provision_key)
        .map_err(|_| Error::InvalidCode)?;
    let session = Session::new(
        &code.provision_key,
        &code.identity,
        &eph_key,
        &dh,
        &code.pairing_secret,
    );

    let mut plain = Zeroizing::new([0u8; MAX_REQUEST_PLAINTEXT_LEN]);
    let n = request.encode(&mut plain);
    let total = EPH_LEN + n + aead::TAG_LEN;
    let out = out.get_mut(..total).ok_or(Error::BufferTooSmall)?;

    let (head, rest) = out.split_at_mut(EPH_LEN);
    let (body, tag) = rest.split_at_mut(n);
    head.copy_from_slice(&eph_key.0);
    body.copy_from_slice(&plain[..n]);
    tag.copy_from_slice(&aead::seal(
        &session.request_key(),
        0,
        &session.context,
        body,
    ));

    Ok((
        total,
        ReplyOpener {
            session,
            next_seq: 0,
        },
    ))
}

impl DeviceSecrets {
    /// Device side: decrypts a request frame received over audio.
    ///
    /// Returns the request and a [`ReplySealer`] bound to the same session.
    /// Any failure is reported as [`Error::Rejected`] without detail.
    pub fn open_request(&self, frame: &[u8]) -> Result<(ProvisionRequest, ReplySealer), Error> {
        let body_len = frame
            .len()
            .checked_sub(EPH_LEN + aead::TAG_LEN)
            .ok_or(Error::Rejected)?;
        if body_len == 0
            || body_len % REQUEST_PAD_BLOCK != 0
            || body_len > MAX_REQUEST_PLAINTEXT_LEN
        {
            return Err(Error::Rejected);
        }
        let eph_key = DhPublic(frame[..EPH_LEN].try_into().unwrap());
        let tag: [u8; aead::TAG_LEN] = frame[EPH_LEN + body_len..].try_into().unwrap();

        let dh = self.provision_dh.diffie_hellman(&eph_key)?;
        let code = self.pairing_code();
        let session = Session::new(
            &code.provision_key,
            &code.identity,
            &eph_key,
            &dh,
            &code.pairing_secret,
        );

        let mut plain = Zeroizing::new([0u8; MAX_REQUEST_PLAINTEXT_LEN]);
        let plain = &mut plain[..body_len];
        plain.copy_from_slice(&frame[EPH_LEN..EPH_LEN + body_len]);
        aead::open(&session.request_key(), 0, &session.context, plain, &tag)?;
        let request = ProvisionRequest::decode(plain)?;

        Ok((
            request,
            ReplySealer {
                session,
                next_seq: 0,
            },
        ))
    }
}

/// Device side: encrypts status reports for the browser that sent a request.
pub struct ReplySealer {
    session: Session,
    next_seq: u16,
}

impl ReplySealer {
    /// Encrypts `status` into a frame to send over audio.
    ///
    /// May be called repeatedly (for example to resend, or to report a
    /// different outcome after a retry); each frame supersedes earlier ones.
    pub fn seal(
        &mut self,
        status: &ProvisionStatus,
        entropy: &mut impl Entropy,
    ) -> Result<[u8; REPLY_FRAME_LEN], Error> {
        if self.next_seq >= MAX_REPLIES {
            return Err(Error::Exhausted);
        }
        let salt: [u8; SALT_LEN] = entropy.array();
        let mut plain = status.encode(self.next_seq as u8);
        let tag = aead::seal(
            &self.session.reply_key(&salt),
            0,
            &self.session.context,
            &mut plain,
        );
        self.next_seq += 1;

        let mut out = [0u8; REPLY_FRAME_LEN];
        out[..SALT_LEN].copy_from_slice(&salt);
        out[SALT_LEN..SALT_LEN + STATUS_PLAINTEXT_LEN].copy_from_slice(&plain);
        out[SALT_LEN + STATUS_PLAINTEXT_LEN..].copy_from_slice(&tag);
        Ok(out)
    }
}

impl core::fmt::Debug for ReplySealer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReplySealer(..)")
    }
}

/// Browser side: decrypts the device's status reports.
pub struct ReplyOpener {
    session: Session,
    next_seq: u16,
}

impl ReplyOpener {
    /// Decrypts a reply frame received over audio.
    ///
    /// Frames from other sessions, forged frames, and replays of a reply
    /// already accepted (or older) are all rejected.
    pub fn open(&mut self, frame: &[u8]) -> Result<ProvisionStatus, Error> {
        let frame: &[u8; REPLY_FRAME_LEN] = frame.try_into().map_err(|_| Error::Rejected)?;
        let salt: [u8; SALT_LEN] = frame[..SALT_LEN].try_into().unwrap();
        let mut plain: [u8; STATUS_PLAINTEXT_LEN] = frame
            [SALT_LEN..SALT_LEN + STATUS_PLAINTEXT_LEN]
            .try_into()
            .unwrap();
        let tag: [u8; aead::TAG_LEN] = frame[SALT_LEN + STATUS_PLAINTEXT_LEN..].try_into().unwrap();
        aead::open(
            &self.session.reply_key(&salt),
            0,
            &self.session.context,
            &mut plain,
            &tag,
        )?;
        let (seq, status) = ProvisionStatus::decode(&plain)?;
        if u16::from(seq) < self.next_seq {
            return Err(Error::Rejected);
        }
        self.next_seq = u16::from(seq) + 1;
        Ok(status)
    }
}

impl core::fmt::Debug for ReplyOpener {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReplyOpener(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{Hostname, Ssid, WifiSecret};

    fn entropy(seed: u64) -> impl Entropy {
        // SplitMix64: deterministic test randomness only.
        let mut state = seed;
        move |dest: &mut [u8]| {
            for b in dest {
                state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                *b = (z ^ (z >> 31)) as u8;
            }
        }
    }

    fn request() -> ProvisionRequest {
        ProvisionRequest {
            unix_time: 1_797_000_000,
            owner: Fingerprint([0xab; 32]),
            ssid: Ssid::new(b"Attic Network").unwrap(),
            wifi_secret: WifiSecret::new(b"correct horse battery staple").unwrap(),
            hostname: Hostname::new("greenhouse-1").unwrap(),
            lookup: None,
        }
    }

    fn device() -> DeviceSecrets {
        DeviceSecrets::from_root(&[0x42; 32])
    }

    const JOINED: ProvisionStatus = ProvisionStatus::Joined {
        ipv4: [192, 168, 4, 27],
        port: 4433,
    };

    #[test]
    fn full_exchange() {
        let device = device();
        let code = device.pairing_code();
        let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
        let (n, mut opener) = seal_request(code, &request(), &mut entropy(1), &mut frame).unwrap();
        assert_eq!(n, 32 + 128 + 16);

        let (got, mut sealer) = device.open_request(&frame[..n]).unwrap();
        assert_eq!(got, request());

        let reply = sealer.seal(&JOINED, &mut entropy(2)).unwrap();
        assert_eq!(opener.open(&reply).unwrap(), JOINED);
    }

    #[test]
    fn frame_does_not_contain_plaintext() {
        let device = device();
        let code = device.pairing_code();
        let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
        let (n, _) = seal_request(code, &request(), &mut entropy(1), &mut frame).unwrap();
        for needle in [&b"Attic"[..], b"horse", b"greenhouse"] {
            assert!(!frame[..n].windows(needle.len()).any(|w| w == needle));
        }
    }

    #[test]
    fn every_single_bit_flip_is_rejected() {
        let device = device();
        let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
        let (n, _) = seal_request(
            device.pairing_code(),
            &request(),
            &mut entropy(1),
            &mut frame,
        )
        .unwrap();
        for byte in 0..n {
            for bit in 0..8 {
                let mut bad = frame;
                bad[byte] ^= 1 << bit;
                assert_eq!(
                    device.open_request(&bad[..n]).unwrap_err(),
                    Error::Rejected,
                    "flip at byte {byte} bit {bit}"
                );
            }
        }
    }

    #[test]
    fn rejects_bad_lengths() {
        let device = device();
        let mut frame = [0u8; MAX_REQUEST_FRAME_LEN + 64];
        let (n, _) = seal_request(
            device.pairing_code(),
            &request(),
            &mut entropy(1),
            &mut frame,
        )
        .unwrap();
        for len in [
            0,
            1,
            47,
            48,
            79,
            n - 1,
            n + 1,
            n - 32,
            MAX_REQUEST_FRAME_LEN + 32,
        ] {
            assert_eq!(
                device.open_request(&frame[..len]).unwrap_err(),
                Error::Rejected,
                "len {len}"
            );
        }
        let mut small = [0u8; 100];
        assert_eq!(
            seal_request(
                device.pairing_code(),
                &request(),
                &mut entropy(1),
                &mut small
            )
            .unwrap_err(),
            Error::BufferTooSmall
        );
    }

    /// Someone who photographed nothing but overheard everything, or who has
    /// a code for a different device, gets nowhere.
    #[test]
    fn wrong_pairing_secret_or_device_is_rejected() {
        let device = device();
        let mut code = device.pairing_code().clone();
        code.pairing_secret[0] ^= 1;
        let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
        let (n, _) = seal_request(&code, &request(), &mut entropy(1), &mut frame).unwrap();
        assert_eq!(
            device.open_request(&frame[..n]).unwrap_err(),
            Error::Rejected
        );

        let other = DeviceSecrets::from_root(&[0x43; 32]);
        let (n, _) = seal_request(
            other.pairing_code(),
            &request(),
            &mut entropy(1),
            &mut frame,
        )
        .unwrap();
        assert_eq!(
            device.open_request(&frame[..n]).unwrap_err(),
            Error::Rejected
        );

        // A code whose identity fingerprint was swapped is a different
        // context, even with the right keys.
        let mut code = device.pairing_code().clone();
        code.identity.0[0] ^= 1;
        let (n, _) = seal_request(&code, &request(), &mut entropy(1), &mut frame).unwrap();
        assert_eq!(
            device.open_request(&frame[..n]).unwrap_err(),
            Error::Rejected
        );
    }

    #[test]
    fn low_order_device_key_is_an_invalid_code() {
        let mut code = device().pairing_code().clone();
        code.provision_key = DhPublic([0u8; 32]);
        let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
        assert_eq!(
            seal_request(&code, &request(), &mut entropy(1), &mut frame).unwrap_err(),
            Error::InvalidCode
        );
    }

    #[test]
    fn replies_are_ordered_and_replay_protected() {
        let device = device();
        let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
        let (n, mut opener) = seal_request(
            device.pairing_code(),
            &request(),
            &mut entropy(1),
            &mut frame,
        )
        .unwrap();
        let (_, mut sealer) = device.open_request(&frame[..n]).unwrap();
        let mut rng = entropy(2);

        let first = sealer
            .seal(&ProvisionStatus::AuthenticationFailed, &mut rng)
            .unwrap();
        let second = sealer.seal(&JOINED, &mut rng).unwrap();
        let third = sealer.seal(&JOINED, &mut rng).unwrap();

        // A lost frame is fine; going backwards or repeating is not.
        assert_eq!(opener.open(&second).unwrap(), JOINED);
        assert_eq!(opener.open(&first).unwrap_err(), Error::Rejected);
        assert_eq!(opener.open(&second).unwrap_err(), Error::Rejected);
        assert_eq!(opener.open(&third).unwrap(), JOINED);

        for byte in 0..REPLY_FRAME_LEN {
            let mut bad = sealer.seal(&JOINED, &mut rng).unwrap();
            bad[byte] ^= 0x10;
            assert_eq!(opener.open(&bad).unwrap_err(), Error::Rejected);
        }
        assert_eq!(opener.open(&third[..40]).unwrap_err(), Error::Rejected);
    }

    #[test]
    fn replies_from_another_session_are_rejected() {
        let device = device();
        let code = device.pairing_code();
        let mut f1 = [0u8; MAX_REQUEST_FRAME_LEN];
        let mut f2 = [0u8; MAX_REQUEST_FRAME_LEN];
        let (n1, mut opener1) = seal_request(code, &request(), &mut entropy(1), &mut f1).unwrap();
        let (n2, _) = seal_request(code, &request(), &mut entropy(9), &mut f2).unwrap();
        let (_, _sealer1) = device.open_request(&f1[..n1]).unwrap();
        let (_, mut sealer2) = device.open_request(&f2[..n2]).unwrap();
        let reply = sealer2.seal(&JOINED, &mut entropy(3)).unwrap();
        assert_eq!(opener1.open(&reply).unwrap_err(), Error::Rejected);
    }

    /// A replayed request restarts the device's sequence counter. The reply
    /// keys must still be distinct, or two different statuses would be
    /// encrypted under one key and nonce.
    #[test]
    fn replayed_request_never_reuses_a_reply_key() {
        let device = device();
        let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
        let (n, _) = seal_request(
            device.pairing_code(),
            &request(),
            &mut entropy(1),
            &mut frame,
        )
        .unwrap();
        let (_, mut a) = device.open_request(&frame[..n]).unwrap();
        let (_, mut b) = device.open_request(&frame[..n]).unwrap();
        let mut rng = entropy(7);
        let ra = a.seal(&JOINED, &mut rng).unwrap();
        let rb = b.seal(&JOINED, &mut rng).unwrap();
        // Same plaintext, same sequence number, different salt: if the key
        // were shared the ciphertext bodies would be identical.
        assert_ne!(ra[..SALT_LEN], rb[..SALT_LEN]);
        assert_ne!(ra[SALT_LEN..], rb[SALT_LEN..]);
    }

    #[test]
    fn reply_sequence_exhausts_cleanly() {
        let device = device();
        let mut frame = [0u8; MAX_REQUEST_FRAME_LEN];
        let (n, mut opener) = seal_request(
            device.pairing_code(),
            &request(),
            &mut entropy(1),
            &mut frame,
        )
        .unwrap();
        let (_, mut sealer) = device.open_request(&frame[..n]).unwrap();
        let mut rng = entropy(2);
        let mut last = [0u8; REPLY_FRAME_LEN];
        for _ in 0..256 {
            last = sealer.seal(&ProvisionStatus::NoAddress, &mut rng).unwrap();
        }
        assert_eq!(
            sealer
                .seal(&ProvisionStatus::NoAddress, &mut rng)
                .unwrap_err(),
            Error::Exhausted
        );
        assert_eq!(opener.open(&last).unwrap(), ProvisionStatus::NoAddress);
        assert_eq!(opener.open(&last).unwrap_err(), Error::Rejected);
    }
}
