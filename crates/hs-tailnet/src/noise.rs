//! The Noise state both of Tailscale's handshakes use: IK for the control
//! channel, IKpsk2 for WireGuard. BLAKE2s, ChaCha20-Poly1305, X25519.

use crate::crypto::{self, Key, TAG};

/// The running hash and chaining key of a handshake.
#[derive(Clone)]
pub struct Symmetric {
    /// Running hash, the additional data of each handshake encryption.
    pub h: Key,
    /// Chaining key.
    pub ck: Key,
}

impl Symmetric {
    /// Starts a handshake named `protocol` (longer than 32 bytes, so hashed).
    pub fn new(protocol: &[u8]) -> Self {
        let h = crypto::hash(&[protocol]);
        Self { h, ck: h }
    }

    /// Mixes data into the running hash.
    pub fn mix_hash(&mut self, parts: &[&[u8]]) {
        let mut all: [&[u8]; 4] = [&self.h, &[], &[], &[]];
        all[1..=parts.len()].copy_from_slice(parts);
        self.h = crypto::hash(&all[..=parts.len()]);
    }

    /// Mixes input into the chaining key alone.
    pub fn mix_chain(&mut self, input: &[u8]) {
        let [ck] = crypto::kdf::<1>(&self.ck, input);
        self.ck = ck;
    }

    /// Mixes a Diffie-Hellman result in and returns the key for the next
    /// encryption.
    pub fn mix_key(&mut self, input: &[u8]) -> Key {
        let [ck, k] = crypto::kdf::<2>(&self.ck, input);
        self.ck = ck;
        k
    }

    /// Mixes a pre-shared key in (IKpsk2).
    pub fn mix_psk(&mut self, psk: &Key) -> Key {
        let [ck, t, k] = crypto::kdf::<3>(&self.ck, psk);
        self.ck = ck;
        self.mix_hash(&[&t]);
        k
    }

    /// Encrypts `buf` in place under `k`, with the running hash as
    /// additional data, then mixes the ciphertext in.
    pub fn encrypt(&mut self, k: &Key, buf: &mut [u8], tag: &mut [u8; TAG]) {
        *tag = crypto::seal(k, 0, &self.h, buf);
        self.mix_hash(&[buf, tag]);
    }

    /// The reverse of [`Self::encrypt`].
    pub fn decrypt(&mut self, k: &Key, buf: &mut [u8], tag: &[u8; TAG]) -> bool {
        let h = self.h;
        self.mix_hash(&[buf, tag]);
        crypto::open(k, 0, &h, buf, tag)
    }

    /// The two transport keys: initiator to responder, then back.
    pub fn split(&self) -> (Key, Key) {
        let [a, b] = crypto::kdf::<2>(&self.ck, &[]);
        (a, b)
    }
}

/// The IK protocol name Tailscale's control channel uses.
pub const IK: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";

/// Size of an IK initiation: ephemeral key, sealed static key, empty
/// payload's tag.
pub const IK_INIT: usize = 32 + 32 + TAG + TAG;
/// Size of an IK response: ephemeral key and an empty payload's tag.
pub const IK_RESP: usize = 32 + TAG;

/// An IK handshake the initiator has sent and waits to finish.
pub struct IkSent {
    state: Symmetric,
    ephemeral: Key,
}

impl IkSent {
    /// Writes the initiation into `out`.
    pub fn start(
        static_private: &Key,
        ephemeral_private: &Key,
        responder: &Key,
        prologue: &[u8],
        out: &mut [u8; IK_INIT],
    ) -> Self {
        let mut s = Symmetric::new(IK);
        s.mix_hash(&[prologue]);
        s.mix_hash(&[responder]);
        let e = crypto::public(ephemeral_private);
        out[..32].copy_from_slice(&e);
        s.mix_hash(&[&e]);
        let k = s.mix_key(&crypto::dh(ephemeral_private, responder));
        let (static_part, rest) = out[32..].split_at_mut(32);
        static_part.copy_from_slice(&crypto::public(static_private));
        let mut tag = [0u8; TAG];
        s.encrypt(&k, static_part, &mut tag);
        rest[..TAG].copy_from_slice(&tag);
        let k = s.mix_key(&crypto::dh(static_private, responder));
        s.encrypt(&k, &mut [], &mut tag);
        rest[TAG..].copy_from_slice(&tag);
        Self {
            state: s,
            ephemeral: *ephemeral_private,
        }
    }

    /// Checks the response; gives (send, receive) keys.
    pub fn finish(mut self, static_private: &Key, response: &[u8; IK_RESP]) -> Option<(Key, Key)> {
        let re: Key = response[..32].try_into().ok()?;
        self.state.mix_hash(&[&re]);
        let _ = self.state.mix_key(&crypto::dh(&self.ephemeral, &re));
        let k = self.state.mix_key(&crypto::dh(static_private, &re));
        let tag: [u8; TAG] = response[32..].try_into().ok()?;
        if !self.state.decrypt(&k, &mut [], &tag) {
            return None;
        }
        Some(self.state.split())
    }
}

/// The responder's side of IK, for tests and for a device that answers.
pub struct IkReceived {
    state: Symmetric,
    initiator_ephemeral: Key,
    /// The initiator's static key.
    pub initiator: Key,
}

impl IkReceived {
    /// Checks an initiation.
    pub fn read(static_private: &Key, prologue: &[u8], init: &[u8; IK_INIT]) -> Option<Self> {
        let mut s = Symmetric::new(IK);
        s.mix_hash(&[prologue]);
        s.mix_hash(&[&crypto::public(static_private)]);
        let e: Key = init[..32].try_into().ok()?;
        s.mix_hash(&[&e]);
        let k = s.mix_key(&crypto::dh(static_private, &e));
        let mut initiator: Key = init[32..64].try_into().ok()?;
        let tag: [u8; TAG] = init[64..80].try_into().ok()?;
        if !s.decrypt(&k, &mut initiator, &tag) {
            return None;
        }
        let k = s.mix_key(&crypto::dh(static_private, &initiator));
        let tag: [u8; TAG] = init[80..96].try_into().ok()?;
        if !s.decrypt(&k, &mut [], &tag) {
            return None;
        }
        Some(Self {
            state: s,
            initiator_ephemeral: e,
            initiator,
        })
    }

    /// Writes the response; gives (initiator-to-responder,
    /// responder-to-initiator) keys.
    pub fn answer(mut self, ephemeral_private: &Key, out: &mut [u8; IK_RESP]) -> (Key, Key) {
        let e = crypto::public(ephemeral_private);
        out[..32].copy_from_slice(&e);
        self.state.mix_hash(&[&e]);
        let _ = self
            .state
            .mix_key(&crypto::dh(ephemeral_private, &self.initiator_ephemeral));
        let k = self
            .state
            .mix_key(&crypto::dh(ephemeral_private, &self.initiator));
        let mut tag = [0u8; TAG];
        self.state.encrypt(&k, &mut [], &mut tag);
        out[32..].copy_from_slice(&tag);
        self.state.split()
    }
}
