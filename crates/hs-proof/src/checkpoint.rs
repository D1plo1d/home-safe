//! Signed checkpoints: a writer's word for a branch's root at a version.
//!
//! Each device has a signing key (ML-DSA-44, FIPS 204) made from a seed
//! derived from its root secret, so nothing new is stored. Its card names
//! the key by [`SignerPublic::fingerprint`]; the key itself, 1,312 bytes,
//! is fetched from anyone and checked against that.
//!
//! ```text
//! checkpoint = 01 ‖ writer[32] ‖ branch[32] ‖ version[8] ‖ time[8] ‖ count[8] ‖ root[32]
//!              ‖ signature[2420]
//! branch     = SHA-256("home-safe/proof/branch/v1" ‖ name)
//! ```
//!
//! `writer` is the device's identity fingerprint, `version` goes up with
//! every checkpoint of the branch, `time` is Unix milliseconds and `count`
//! the number of items. The signature is over the bytes before it, with
//! the context `home-safe/checkpoint/v1`, made with the deterministic
//! variant. Numbers are big endian.

use alloc::boxed::Box;
use alloc::vec::Vec;

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::Hash;
use crate::codec::Reader;

/// Bytes in a signing key's public half.
pub const PUBLIC_LEN: usize = 1312;
/// Bytes in a signature.
pub const SIGNATURE_LEN: usize = 2420;
/// Bytes in a checkpoint before its signature.
pub const BODY_LEN: usize = 1 + 32 + 32 + 8 + 8 + 8 + 32;
/// Bytes in a checkpoint.
pub const CHECKPOINT_LEN: usize = BODY_LEN + SIGNATURE_LEN;

const VERSION: u8 = 1;
const CONTEXT: &[u8] = b"home-safe/checkpoint/v1";

/// The id of the branch called `name`.
pub fn branch_of(name: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"home-safe/proof/branch/v1");
    hash.update(name);
    hash.finalize().into()
}

/// A device's signing key, which never leaves it.
///
/// Expanded, the key takes about 41 kB; a small device can keep only the
/// seed and make one of these when it signs.
pub struct Signer {
    key: Box<ml_dsa::ExpandedSigningKey<MlDsa44>>,
}

impl Signer {
    /// The key made from a 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: Box::new(ml_dsa::ExpandedSigningKey::from_seed(&(*seed).into())),
        }
    }

    /// Its public half.
    pub fn public(&self) -> SignerPublic {
        let encoded = self.key.verifying_key().encode();
        SignerPublic::from_bytes(&encoded[..]).expect("1312 bytes")
    }

    /// Signs `checkpoint`.
    pub fn sign(&self, checkpoint: &Checkpoint) -> Vec<u8> {
        let mut out = checkpoint.body().to_vec();
        let signature = self
            .key
            .sign_deterministic(&out, CONTEXT)
            .expect("a short context always signs");
        out.extend_from_slice(&signature.encode()[..]);
        out
    }
}

/// A device's public signing key.
#[derive(Clone)]
pub struct SignerPublic {
    bytes: [u8; PUBLIC_LEN],
    key: Box<VerifyingKey<MlDsa44>>,
}

impl SignerPublic {
    /// The key from its bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: [u8; PUBLIC_LEN] = bytes.try_into().ok()?;
        let encoded = EncodedVerifyingKey::<MlDsa44>::try_from(&bytes[..]).ok()?;
        Some(Self {
            bytes,
            key: Box::new(VerifyingKey::<MlDsa44>::decode(&encoded)),
        })
    }

    /// The key as bytes.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_LEN] {
        &self.bytes
    }

    /// What a card says to name this key.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"home-safe/signer/v1");
        hash.update(self.bytes);
        hash.finalize().into()
    }
}

/// What a checkpoint says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// The writer's identity fingerprint.
    pub writer: [u8; 32],
    /// The branch, from [`branch_of`].
    pub branch: [u8; 32],
    /// Goes up with every checkpoint of the branch.
    pub version: u64,
    /// When, in Unix milliseconds.
    pub time: u64,
    /// How many items the branch holds.
    pub count: u64,
    /// The branch's root hash.
    pub root: Hash,
}

impl Checkpoint {
    fn body(&self) -> [u8; BODY_LEN] {
        let mut out = [0; BODY_LEN];
        out[0] = VERSION;
        out[1..33].copy_from_slice(&self.writer);
        out[33..65].copy_from_slice(&self.branch);
        out[65..73].copy_from_slice(&self.version.to_be_bytes());
        out[73..81].copy_from_slice(&self.time.to_be_bytes());
        out[81..89].copy_from_slice(&self.count.to_be_bytes());
        out[89..121].copy_from_slice(&self.root);
        out
    }

    /// What `bytes` says, without checking the signature: for choosing
    /// which of several to check.
    pub fn read(bytes: &[u8]) -> Option<Checkpoint> {
        if bytes.len() != CHECKPOINT_LEN {
            return None;
        }
        let mut reader = Reader(bytes);
        if reader.u8()? != VERSION {
            return None;
        }
        Some(Checkpoint {
            writer: reader.array()?,
            branch: reader.array()?,
            version: reader.u64()?,
            time: reader.u64()?,
            count: reader.u64()?,
            root: reader.array()?,
        })
    }

    /// What `bytes` says, if `key` signed it.
    pub fn verify(bytes: &[u8], key: &SignerPublic) -> Option<Checkpoint> {
        let checkpoint = Self::read(bytes)?;
        let (body, signature) = bytes.split_at(BODY_LEN);
        let encoded = EncodedSignature::<MlDsa44>::try_from(signature).ok()?;
        let signature = Signature::<MlDsa44>::decode(&encoded)?;
        key.key
            .verify_with_context(body, CONTEXT, &signature)
            .then_some(checkpoint)
    }
}
