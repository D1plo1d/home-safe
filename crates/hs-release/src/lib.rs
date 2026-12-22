//! Firmware releases: what a device checks before it installs an image,
//! whoever it got the image from.
//!
//! The project signs each release with its release key (ML-DSA-44), kept
//! offline; devices have the public half built in. A release says which
//! chip and channel it is for, its version, and the hashes of its image,
//! arranged so that every 1 kB piece can be checked as it arrives:
//!
//! ```text
//! record      = 01 ‖ chip[1] ‖ channel[1] ‖ version[4] ‖ size[4] ‖ blocks[32]
//!               ‖ lowest[2] ‖ highest[2] ‖ time[8] ‖ signature[2420]
//! chunk hash  = SHA-256("home-safe/release/chunk/v1" ‖ index[4] ‖ chunk)
//! block hash  = SHA-256("home-safe/release/block/v1" ‖ block[4] ‖ chunk hash × up to 32)
//! blocks      = SHA-256("home-safe/release/blocks/v1" ‖ size[4] ‖ block hash × count)
//! ```
//!
//! The image is cut into chunks of [`CHUNK`] bytes (the last may be
//! shorter), 32 chunks to a block. A device fetches the list of block
//! hashes and checks it against `blocks`; for each block, its 32 chunk
//! hashes (exactly one kilobyte) and checks them against the block's hash;
//! then each chunk against its hash. Nothing larger than a kilobyte moves
//! at once, and nothing is written to flash unchecked.
//!
//! `lowest` and `highest` are the cluster protocol versions the release
//! speaks, so a device does not install an image that could not talk to
//! the rest of its cell. `time` is when it was signed, in Unix
//! milliseconds. The signature is over the bytes before it, with the
//! context `home-safe/release/v1`, deterministic variant. Numbers are big
//! endian.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Bytes in a chunk: the most that moves at once.
pub const CHUNK: usize = 1024;
/// Chunks in a block.
pub const BLOCK_CHUNKS: usize = 32;
/// Bytes in a block.
pub const BLOCK: usize = CHUNK * BLOCK_CHUNKS;
/// Bytes in a release key's public half.
pub const PUBLIC_LEN: usize = 1312;
/// Bytes in a signature.
pub const SIGNATURE_LEN: usize = 2420;
/// Bytes in a record before its signature.
pub const BODY_LEN: usize = 1 + 1 + 1 + 4 + 4 + 32 + 2 + 2 + 8;
/// Bytes in a record.
pub const RECORD_LEN: usize = BODY_LEN + SIGNATURE_LEN;
/// The largest image: 4 MB.
pub const MAX_SIZE: u32 = 4 << 20;

const VERSION: u8 = 1;
const CONTEXT: &[u8] = b"home-safe/release/v1";

/// Decodes a key. Its own function, as the two below are: each of the three
/// steps needs 10 to 25 kB of stack for a moment, and merged into one
/// function, or into its caller, they would take it all at once.
#[inline(never)]
fn decode_key(encoded: &EncodedVerifyingKey<MlDsa44>) -> Box<VerifyingKey<MlDsa44>> {
    Box::new(VerifyingKey::<MlDsa44>::decode(encoded))
}

/// Decodes a signature (see [`decode_key`]).
#[inline(never)]
fn decode_signature(bytes: &[u8]) -> Option<Box<Signature<MlDsa44>>> {
    let encoded: &EncodedSignature<MlDsa44> = bytes.try_into().ok()?;
    Signature::<MlDsa44>::decode(encoded).map(Box::new)
}

/// Whether `key` made `signature` (see [`decode_key`]).
#[inline(never)]
fn check(
    key: &VerifyingKey<MlDsa44>,
    body: &[u8],
    context: &[u8],
    signature: &Signature<MlDsa44>,
) -> bool {
    key.verify_with_context(body, context, signature)
}

/// Which chip an image runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Chip {
    /// The ESP32-C5.
    C5 = 1,
    /// The ESP32-S31.
    S31 = 2,
    /// The classic ESP32 (as on the ESP32-WROOM-32D module).
    Esp32 = 3,
    /// The simulated device (`tools/device-sim`), for tests.
    Simulator = 0x7f,
}

impl Chip {
    /// The chip with this number.
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Chip::C5),
            2 => Some(Chip::S31),
            3 => Some(Chip::Esp32),
            0x7f => Some(Chip::Simulator),
            _ => None,
        }
    }
}

/// Which channel a release is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Channel {
    /// For everyone.
    Stable = 0,
    /// For fleets whose admins asked for it.
    Beta = 1,
}

/// What a release record says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Release {
    /// The chip it runs on.
    pub chip: Chip,
    /// Its channel.
    pub channel: Channel,
    /// Its version; higher is newer.
    pub version: u32,
    /// Bytes in the image.
    pub size: u32,
    /// The hash over its blocks' hashes.
    pub blocks: [u8; 32],
    /// The lowest cluster protocol version it speaks.
    pub lowest: u16,
    /// The highest.
    pub highest: u16,
    /// When it was signed, in Unix milliseconds.
    pub time: u64,
}

impl Release {
    /// How many chunks its image has.
    pub fn chunks(&self) -> u32 {
        self.size.div_ceil(CHUNK as u32)
    }

    /// How many blocks.
    pub fn block_count(&self) -> u32 {
        self.size.div_ceil(BLOCK as u32)
    }

    /// Bytes in chunk `index`.
    pub fn chunk_len(&self, index: u32) -> usize {
        let start = index as usize * CHUNK;
        (self.size as usize).saturating_sub(start).min(CHUNK)
    }

    /// How many chunks block `block` has.
    pub fn chunks_in(&self, block: u32) -> usize {
        let first = block as usize * BLOCK_CHUNKS;
        (self.chunks() as usize)
            .saturating_sub(first)
            .min(BLOCK_CHUNKS)
    }

    fn body(&self) -> [u8; BODY_LEN] {
        let mut out = [0; BODY_LEN];
        out[0] = VERSION;
        out[1] = self.chip as u8;
        out[2] = self.channel as u8;
        out[3..7].copy_from_slice(&self.version.to_be_bytes());
        out[7..11].copy_from_slice(&self.size.to_be_bytes());
        out[11..43].copy_from_slice(&self.blocks);
        out[43..45].copy_from_slice(&self.lowest.to_be_bytes());
        out[45..47].copy_from_slice(&self.highest.to_be_bytes());
        out[47..55].copy_from_slice(&self.time.to_be_bytes());
        out
    }

    /// What a record says, without checking its signature.
    pub fn read(bytes: &[u8]) -> Option<Release> {
        if bytes.len() != RECORD_LEN || bytes[0] != VERSION {
            return None;
        }
        let release = Release {
            chip: Chip::from_byte(bytes[1])?,
            channel: match bytes[2] {
                0 => Channel::Stable,
                1 => Channel::Beta,
                _ => return None,
            },
            version: u32::from_be_bytes(bytes[3..7].try_into().ok()?),
            size: u32::from_be_bytes(bytes[7..11].try_into().ok()?),
            blocks: bytes[11..43].try_into().ok()?,
            lowest: u16::from_be_bytes([bytes[43], bytes[44]]),
            highest: u16::from_be_bytes([bytes[45], bytes[46]]),
            time: u64::from_be_bytes(bytes[47..55].try_into().ok()?),
        };
        (release.size > 0 && release.size <= MAX_SIZE).then_some(release)
    }

    /// What a record says, if `key` signed it.
    pub fn verify(bytes: &[u8], key: &ReleasePublic) -> Option<Release> {
        let release = Self::read(bytes)?;
        let (body, signature) = bytes.split_at(BODY_LEN);
        let signature = decode_signature(signature)?;
        check(&key.key, body, CONTEXT, &signature).then_some(release)
    }

    /// The release's id: the hash of its record's body, what devices
    /// announce they hold.
    pub fn id(&self) -> [u8; 32] {
        Sha256::digest(self.body()).into()
    }

    /// Whether `hashes`, the block hashes laid end to end, are this
    /// release's.
    pub fn check_blocks(&self, hashes: &[u8]) -> bool {
        hashes.len() == 32 * self.block_count() as usize
            && blocks_hash(self.size, hashes) == self.blocks
    }
}

/// The hash of chunk `index`.
pub fn chunk_hash(index: u32, chunk: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"home-safe/release/chunk/v1");
    hash.update(index.to_be_bytes());
    hash.update(chunk);
    hash.finalize().into()
}

/// The hash of block `block`, from its chunks' hashes laid end to end.
pub fn block_hash(block: u32, chunk_hashes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"home-safe/release/block/v1");
    hash.update(block.to_be_bytes());
    hash.update(chunk_hashes);
    hash.finalize().into()
}

/// The hash over all block hashes of an image of `size` bytes.
pub fn blocks_hash(size: u32, block_hashes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"home-safe/release/blocks/v1");
    hash.update(size.to_be_bytes());
    hash.update(block_hashes);
    hash.finalize().into()
}

/// The chunk hashes of block `block` of `image`, laid end to end.
pub fn chunk_hashes(image: &[u8], block: u32) -> Vec<u8> {
    let first = block as usize * BLOCK_CHUNKS;
    let mut out = Vec::with_capacity(32 * BLOCK_CHUNKS);
    for (i, chunk) in image[(first * CHUNK).min(image.len())..]
        .chunks(CHUNK)
        .take(BLOCK_CHUNKS)
        .enumerate()
    {
        out.extend_from_slice(&chunk_hash((first + i) as u32, chunk));
    }
    out
}

/// The block hashes of `image`, laid end to end.
pub fn block_hashes(image: &[u8]) -> Vec<u8> {
    let blocks = image.len().div_ceil(BLOCK);
    let mut out = Vec::with_capacity(32 * blocks);
    for block in 0..blocks as u32 {
        out.extend_from_slice(&block_hash(block, &chunk_hashes(image, block)));
    }
    out
}

/// The project's public release key, which devices have built in.
#[derive(Clone)]
pub struct ReleasePublic {
    bytes: [u8; PUBLIC_LEN],
    key: Box<VerifyingKey<MlDsa44>>,
}

impl ReleasePublic {
    /// The key from its bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            bytes: bytes.try_into().ok()?,
            key: decode_key(bytes.try_into().ok()?),
        })
    }

    /// The key as bytes.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_LEN] {
        &self.bytes
    }
}

/// The project's release key, kept offline.
#[cfg(feature = "sign")]
pub struct ReleaseKey {
    key: ml_dsa::ExpandedSigningKey<MlDsa44>,
}

#[cfg(feature = "sign")]
impl ReleaseKey {
    /// The key made from 32 random bytes, which are all that need keeping.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: ml_dsa::ExpandedSigningKey::from_seed(&(*seed).into()),
        }
    }

    /// Its public half.
    pub fn public(&self) -> ReleasePublic {
        let encoded = self.key.verifying_key().encode();
        ReleasePublic::from_bytes(&encoded[..]).expect("1312 bytes")
    }

    /// The signed record of `release`.
    pub fn sign(&self, release: &Release) -> Vec<u8> {
        let mut out = release.body().to_vec();
        let signature = self
            .key
            .sign_deterministic(&out, CONTEXT)
            .expect("a short context always signs");
        out.extend_from_slice(&signature.encode()[..]);
        out
    }
}

/// The seed of the development release key, which is public: firmware
/// built without `HS_RELEASE_KEY` trusts releases signed with it, so it
/// must never reach a device in someone's home.
pub const DEVELOPMENT_SEED: [u8; 32] = *b"home-safe development not secret";

#[cfg(test)]
mod tests {
    use super::*;

    fn image(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 + i / 1000) as u8).collect()
    }

    fn release(image: &[u8]) -> Release {
        Release {
            chip: Chip::C5,
            channel: Channel::Beta,
            version: 12,
            size: image.len() as u32,
            blocks: blocks_hash(image.len() as u32, &block_hashes(image)),
            lowest: 3,
            highest: 3,
            time: 1_766_300_000_000,
        }
    }

    #[test]
    fn records_verify_only_as_signed() {
        let key = ReleaseKey::from_seed(&[3; 32]);
        let image = image(100_000);
        let release = release(&image);
        let record = key.sign(&release);
        assert_eq!(record.len(), RECORD_LEN);
        assert_eq!(Release::verify(&record, &key.public()), Some(release));
        let other = ReleaseKey::from_seed(&[4; 32]).public();
        assert_eq!(Release::verify(&record, &other), None);
        for at in [0, 3, 20, 50, 100, RECORD_LEN - 1] {
            let mut bent = record.clone();
            bent[at] ^= 1;
            assert_eq!(Release::verify(&bent, &key.public()), None, "byte {at}");
        }
    }

    #[test]
    fn every_piece_checks_against_the_record() {
        let image = image(BLOCK * 3 + CHUNK * 5 + 17);
        let release = release(&image);
        assert_eq!(release.chunks(), 32 * 3 + 6);
        assert_eq!(release.block_count(), 4);
        assert_eq!(release.chunks_in(3), 6);
        assert_eq!(release.chunk_len(release.chunks() - 1), 17);
        let blocks = block_hashes(&image);
        assert!(release.check_blocks(&blocks));
        for block in 0..release.block_count() {
            let hashes = chunk_hashes(&image, block);
            assert_eq!(hashes.len(), 32 * release.chunks_in(block));
            assert_eq!(
                block_hash(block, &hashes),
                blocks[32 * block as usize..][..32]
            );
        }
        // One bit wrong anywhere is caught.
        let mut bent = image.clone();
        bent[BLOCK + 5] ^= 1;
        assert_ne!(block_hashes(&bent), blocks);
        let mut short = blocks.clone();
        short.truncate(64);
        assert!(!release.check_blocks(&short));
    }
}
