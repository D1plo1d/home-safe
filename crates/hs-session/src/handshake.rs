//! The three-message handshake.

use hs_crypto::identity::{
    CIPHERTEXT_LEN, Fingerprint, IdentityPublic, IdentitySecret, PUBLIC_LEN,
};
use hs_crypto::kdf::{Prk, SymmetricKey, sha256};
use hs_crypto::{Entropy, aead};

use crate::Error;
use crate::record::Session;

const VERSION: u8 = 1;
const LABEL: &[u8] = b"home-safe/session/v1";
const TAG: usize = aead::TAG_LEN;

/// Length of the client's first message.
pub const CLIENT_HELLO_LEN: usize = 1 + PUBLIC_LEN + CIPHERTEXT_LEN + PUBLIC_LEN + TAG;
/// Length of the device's reply.
pub const DEVICE_REPLY_LEN: usize = 2 * CIPHERTEXT_LEN + TAG;
/// Length of the client's final message.
pub const CLIENT_FINISH_LEN: usize = TAG;

// Offsets within the hello.
const EPH: usize = 1;
const CT_DEVICE: usize = EPH + PUBLIC_LEN;
const SEALED_ID: usize = CT_DEVICE + CIPHERTEXT_LEN;
const ID_TAG: usize = SEALED_ID + PUBLIC_LEN;

/// The key that hides the client's identity key in the hello. It depends on
/// the shared secret only the device can recover, and on everything sent
/// before the identity.
fn identity_key(
    device: &Fingerprint,
    hello_prefix: &[u8],
    to_device: &SymmetricKey,
) -> SymmetricKey {
    let salt = sha256(&[LABEL, b"/hello", &device.0, hello_prefix]);
    Prk::extract(&salt, &[to_device.expose()]).key(b"client identity")
}

/// Everything both sides have seen, bound into every key.
fn transcript(device: &Fingerprint, hello: &[u8], reply_ciphertexts: &[u8]) -> [u8; 32] {
    sha256(&[LABEL, b"/transcript", &device.0, hello, reply_ciphertexts])
}

fn schedule(
    transcript: &[u8; 32],
    to_device: &SymmetricKey,
    to_ephemeral: &SymmetricKey,
    to_client: &SymmetricKey,
) -> Prk {
    Prk::extract(
        transcript,
        &[
            to_device.expose(),
            to_ephemeral.expose(),
            to_client.expose(),
        ],
    )
}

fn confirmation(prk: &Prk, label: &[u8], transcript: &[u8; 32]) -> [u8; TAG] {
    aead::seal(&prk.key(label), 0, transcript, &mut [])
}

fn check_confirmation(
    prk: &Prk,
    label: &[u8],
    transcript: &[u8; 32],
    tag: &[u8; TAG],
) -> Result<(), Error> {
    aead::open(&prk.key(label), 0, transcript, &mut [], tag).map_err(|_| Error::Rejected)
}

/// A handshake the client has started and not yet finished.
pub struct ClientHandshake {
    ephemeral: IdentitySecret,
    device: Fingerprint,
    to_device: SymmetricKey,
    hello_hash: [u8; 32],
}

/// Client: starts a handshake with the device whose identity is `device`.
///
/// `device` must already have been checked against the fingerprint from the
/// QR code ([`IdentityPublic::from_bytes_pinned`]). Writes the hello to send
/// into `hello`.
pub fn client_start(
    device: &IdentityPublic,
    client: &IdentitySecret,
    entropy: &mut impl Entropy,
    hello: &mut [u8; CLIENT_HELLO_LEN],
) -> ClientHandshake {
    let device_fingerprint = device.fingerprint();
    let ephemeral = IdentitySecret::generate(entropy);
    let (ct_device, to_device) = device.encapsulate(entropy);

    hello[0] = VERSION;
    hello[EPH..CT_DEVICE].copy_from_slice(&ephemeral.public().to_bytes());
    hello[CT_DEVICE..SEALED_ID].copy_from_slice(&ct_device);
    let (prefix, rest) = hello.split_at_mut(SEALED_ID);
    let (identity, tag) = rest.split_at_mut(PUBLIC_LEN);
    identity.copy_from_slice(&client.public().to_bytes());
    let key = identity_key(&device_fingerprint, prefix, &to_device);
    tag.copy_from_slice(&aead::seal(&key, 0, &[], identity));

    ClientHandshake {
        ephemeral,
        device: device_fingerprint,
        to_device,
        // The hello is large; keep its hash, not a copy.
        hello_hash: sha256(&[&hello[..]]),
    }
}

impl ClientHandshake {
    /// Client: checks the device's reply.
    ///
    /// On success the device is authenticated. Returns the session and the
    /// final message to send; the device will not accept data before it
    /// arrives.
    pub fn finish(
        self,
        client: &IdentitySecret,
        reply: &[u8; DEVICE_REPLY_LEN],
    ) -> Result<(Session, [u8; CLIENT_FINISH_LEN]), Error> {
        let (ciphertexts, confirm) = reply.split_at(2 * CIPHERTEXT_LEN);
        let ct_ephemeral: &[u8; CIPHERTEXT_LEN] = ciphertexts[..CIPHERTEXT_LEN].try_into().unwrap();
        let ct_client: &[u8; CIPHERTEXT_LEN] = ciphertexts[CIPHERTEXT_LEN..].try_into().unwrap();

        let to_ephemeral = self.ephemeral.decapsulate(ct_ephemeral);
        let to_client = client.decapsulate(ct_client);
        let transcript = transcript(&self.device, &self.hello_hash, ciphertexts);
        let prk = schedule(&transcript, &self.to_device, &to_ephemeral, &to_client);

        check_confirmation(
            &prk,
            b"device confirm",
            &transcript,
            confirm.try_into().unwrap(),
        )?;
        let finish = confirmation(&prk, b"client confirm", &transcript);
        Ok((Session::new(prk, true), finish))
    }
}

impl core::fmt::Debug for ClientHandshake {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ClientHandshake(..)")
    }
}

/// A handshake the device has answered and is waiting to see confirmed.
pub struct DeviceHandshake {
    prk: Prk,
    transcript: [u8; 32],
    client: Fingerprint,
}

/// Device: answers a client's hello.
///
/// `authorize` is asked whether the user with a given identity fingerprint
/// is enrolled on this device; nothing is sent to users who are not. Writes
/// the reply to send into `reply`.
///
/// The client is **not** authenticated until [`DeviceHandshake::finish`]
/// succeeds. Until then anyone could have copied an enrolled user's public
/// key into a hello.
pub fn device_accept(
    device: &IdentitySecret,
    device_fingerprint: &Fingerprint,
    authorize: impl FnOnce(&Fingerprint) -> bool,
    hello: &[u8; CLIENT_HELLO_LEN],
    entropy: &mut impl Entropy,
    reply: &mut [u8; DEVICE_REPLY_LEN],
) -> Result<DeviceHandshake, Error> {
    if hello[0] != VERSION {
        return Err(Error::Rejected);
    }
    let to_device = device.decapsulate(hello[CT_DEVICE..SEALED_ID].try_into().unwrap());

    let mut client_key = [0u8; PUBLIC_LEN];
    client_key.copy_from_slice(&hello[SEALED_ID..ID_TAG]);
    let key = identity_key(device_fingerprint, &hello[..SEALED_ID], &to_device);
    aead::open(
        &key,
        0,
        &[],
        &mut client_key,
        hello[ID_TAG..].try_into().unwrap(),
    )
    .map_err(|_| Error::Rejected)?;
    let client = IdentityPublic::from_bytes(&client_key).map_err(|_| Error::Rejected)?;
    let client_fingerprint = client.fingerprint();
    if !authorize(&client_fingerprint) {
        return Err(Error::Rejected);
    }
    let ephemeral = IdentityPublic::from_bytes(hello[EPH..CT_DEVICE].try_into().unwrap())
        .map_err(|_| Error::Rejected)?;

    let (ct_ephemeral, to_ephemeral) = ephemeral.encapsulate(entropy);
    let (ct_client, to_client) = client.encapsulate(entropy);
    let (ciphertexts, confirm) = reply.split_at_mut(2 * CIPHERTEXT_LEN);
    ciphertexts[..CIPHERTEXT_LEN].copy_from_slice(&ct_ephemeral);
    ciphertexts[CIPHERTEXT_LEN..].copy_from_slice(&ct_client);

    let transcript = transcript(device_fingerprint, &sha256(&[&hello[..]]), ciphertexts);
    let prk = schedule(&transcript, &to_device, &to_ephemeral, &to_client);
    confirm.copy_from_slice(&confirmation(&prk, b"device confirm", &transcript));

    Ok(DeviceHandshake {
        prk,
        transcript,
        client: client_fingerprint,
    })
}

impl DeviceHandshake {
    /// The identity the client claims. Proven only once
    /// [`finish`](Self::finish) succeeds.
    pub fn claimed_client(&self) -> Fingerprint {
        self.client
    }

    /// Device: checks the client's final message.
    ///
    /// On success the user is authenticated as the returned fingerprint.
    pub fn finish(self, finish: &[u8; CLIENT_FINISH_LEN]) -> Result<(Session, Fingerprint), Error> {
        check_confirmation(&self.prk, b"client confirm", &self.transcript, finish)?;
        Ok((Session::new(self.prk, false), self.client))
    }
}

impl core::fmt::Debug for DeviceHandshake {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DeviceHandshake(..)")
    }
}
