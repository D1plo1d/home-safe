//! Proofs for data held by others: a device's data in hash trees, cut into
//! shards that any device can hold, and signed checkpoints, so a reader can
//! check one value from anyone's copy.
//!
//! # Trees
//!
//! Each writing device keeps its data in *branches* (its settings, its
//! status, a day of print jobs), and each branch is a sparse Merkle tree:
//! an item's place is the hash of its name ([`key_of`]), read bit by bit
//! from the top, so a place never moves however many items come and go.
//! A subtree's hash is
//!
//! - nothing (32 zero bytes) when it holds no items;
//! - its one item's leaf hash, `SHA-256(00 ‖ key ‖ SHA-256(value))`, when it
//!   holds exactly one, wherever below it the item sits;
//! - `SHA-256(01 ‖ left ‖ right)` otherwise.
//!
//! Collapsing a lone item upwards keeps paths about `log₂ n` long for `n`
//! items, though places are 256 bits deep. The root hash, with a version
//! and the time, is what the writer signs: a [`checkpoint`].
//!
//! # Shards
//!
//! A branch too large for one device is cut into [`Shard`]s, each the
//! items under one [`Prefix`] of their keys. A shard's holder keeps its
//! items and its *witness*: the hashes of the subtrees beside its path to
//! the root, one per bit of its prefix. From those it computes every hash
//! inside its shard, so it can prove any of its items, or that a name is
//! not there, with a [`Proof`], and the witness is shared by all of them.
//! Shards split in two when they grow too large, and splitting needs
//! nothing from anyone.
//!
//! # Updates
//!
//! When the writer changes items it publishes an [`Update`]: for each
//! changed key, the new hashes along its path down to where it ends. A
//! change anywhere changes exactly one hash of any other shard's witness,
//! the one where the two paths part, and that hash is on the changed path;
//! so every holder brings its witness up to date from the updates alone,
//! and checks the result against the newest signed root. Holders apply
//! them when someone asks, not as they come.
//!
//! # Readers
//!
//! A reader asks for an item at a version and gets the value and a proof:
//! one hash per level of the tree. A [`Known`] keeps the hashes a reader
//! has already checked under one root, so later proofs from the same
//! branch can stop where they meet them.
//!
//! Everything here is hashing; nothing depends on the hardness of
//! factoring or discrete logarithms, so nothing here is broken by a quantum
//! computer. The design needs outside cryptographic review.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use sha2::{Digest, Sha256};

pub mod checkpoint;
mod codec;
mod known;
mod proof;
pub mod shard;
mod trie;
mod update;

pub use known::Known;
pub use proof::Proof;
pub use shard::{Change, Shard, Stale};
pub use update::Update;

/// An item's place: the hash of its name.
pub type Key = [u8; 32];
/// A hash.
pub type Hash = [u8; 32];

/// The deepest a path goes. Two keys that agree on 255 bits would be a
/// break of SHA-256.
pub const MAX_DEPTH: usize = 255;

/// The place of the item called `name`.
pub fn key_of(name: &[u8]) -> Key {
    let mut hash = Sha256::new();
    hash.update(b"home-safe/proof/key/v1");
    hash.update(name);
    hash.finalize().into()
}

/// The hash of a value, as it goes into its leaf.
pub fn value_hash(value: &[u8]) -> Hash {
    let mut hash = Sha256::new();
    hash.update(b"home-safe/proof/value/v1");
    hash.update(value);
    hash.finalize().into()
}

fn leaf_hash(key: &Key, value: &Hash) -> Hash {
    let mut hash = Sha256::new();
    hash.update([0]);
    hash.update(key);
    hash.update(value);
    hash.finalize().into()
}

fn inner_hash(left: &Hash, right: &Hash) -> Hash {
    let mut hash = Sha256::new();
    hash.update([1]);
    hash.update(left);
    hash.update(right);
    hash.finalize().into()
}

/// Bit `depth` of `key`, from the top: which way its path turns there.
pub fn bit(key: &Key, depth: usize) -> usize {
    ((key[depth / 8] >> (7 - depth % 8)) & 1) as usize
}

/// How many bits, from the top, `a` and `b` share.
pub fn common_bits(a: &Key, b: &Key) -> usize {
    for (i, (x, y)) in a.iter().zip(b).enumerate() {
        let differ = x ^ y;
        if differ != 0 {
            return i * 8 + differ.leading_zeros() as usize;
        }
    }
    256
}

/// A subtree, as far as hashing it goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Node {
    /// No items.
    Empty,
    /// Exactly one item.
    Leaf {
        /// Its key.
        key: Key,
        /// The hash of its value.
        value: Hash,
    },
    /// Two or more items; only the hash is known.
    Inner(Hash),
}

impl Node {
    /// Its hash.
    pub fn hash(&self) -> Hash {
        match self {
            Node::Empty => [0; 32],
            Node::Leaf { key, value } => leaf_hash(key, value),
            Node::Inner(hash) => *hash,
        }
    }

    /// The subtree with these two halves.
    pub fn join(left: Node, right: Node) -> Node {
        match (left, right) {
            (Node::Empty, Node::Empty) => Node::Empty,
            (Node::Empty, leaf @ Node::Leaf { .. }) | (leaf @ Node::Leaf { .. }, Node::Empty) => {
                leaf
            }
            (left, right) => Node::Inner(inner_hash(&left.hash(), &right.hash())),
        }
    }

    /// `this` joined with the subtree beside it, `this` being on side
    /// `side` (0 for left).
    fn join_beside(this: Node, beside: Node, side: usize) -> Node {
        if side == 0 {
            Node::join(this, beside)
        } else {
            Node::join(beside, this)
        }
    }

    fn is_inner(&self) -> bool {
        matches!(self, Node::Inner(_))
    }
}

/// The top bits of a key: a subtree's place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Prefix {
    bits: Key,
    len: u8,
}

impl Prefix {
    /// No bits: the whole tree.
    pub const ALL: Prefix = Prefix {
        bits: [0; 32],
        len: 0,
    };

    /// The first `len` bits of `key`.
    ///
    /// # Panics
    ///
    /// If `len` is more than [`MAX_DEPTH`].
    pub fn of(key: &Key, len: usize) -> Prefix {
        assert!(len <= MAX_DEPTH, "prefixes are at most 255 bits");
        let mut bits = [0; 32];
        let whole = len / 8;
        bits[..whole].copy_from_slice(&key[..whole]);
        if !len.is_multiple_of(8) {
            bits[whole] = key[whole] & (0xff << (8 - len % 8));
        }
        Prefix {
            bits,
            len: len as u8,
        }
    }

    /// How many bits.
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// Whether it is [`Prefix::ALL`].
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bits, the rest zero.
    pub fn bits(&self) -> &Key {
        &self.bits
    }

    /// Whether `key` is under it.
    pub fn contains(&self, key: &Key) -> bool {
        common_bits(&self.bits, key) >= self.len()
    }

    /// Whether `other` is it or under it.
    pub fn covers(&self, other: &Prefix) -> bool {
        other.len >= self.len && self.contains(&other.bits)
    }

    /// One bit longer, going to `side`.
    ///
    /// # Panics
    ///
    /// If it is already [`MAX_DEPTH`] bits.
    pub fn child(&self, side: usize) -> Prefix {
        let mut bits = self.bits;
        let at = self.len();
        assert!(at < MAX_DEPTH, "prefixes are at most 255 bits");
        if side == 1 {
            bits[at / 8] |= 0x80 >> (at % 8);
        }
        Prefix {
            bits,
            len: self.len + 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_and_prefixes() {
        let key = [0b1010_0000; 32];
        assert_eq!(bit(&key, 0), 1);
        assert_eq!(bit(&key, 1), 0);
        assert_eq!(bit(&key, 2), 1);
        assert_eq!(common_bits(&key, &key), 256);
        let mut other = key;
        other[1] ^= 0x01;
        assert_eq!(common_bits(&key, &other), 15);
        let prefix = Prefix::of(&key, 3);
        assert_eq!(prefix.bits()[0], 0b1010_0000);
        assert!(prefix.contains(&key));
        assert!(!prefix.contains(&[0; 32]));
        assert_eq!(Prefix::of(&key, 2).child(1), prefix);
        assert!(Prefix::of(&key, 2).covers(&prefix));
        assert!(!prefix.covers(&Prefix::of(&key, 2)));
    }

    #[test]
    fn a_lone_item_rises() {
        let leaf = Node::Leaf {
            key: [1; 32],
            value: [2; 32],
        };
        assert_eq!(Node::join(leaf, Node::Empty), leaf);
        assert_eq!(Node::join(Node::Empty, leaf), leaf);
        assert!(Node::join(leaf, leaf).is_inner());
        let inner = Node::join(leaf, leaf);
        assert!(Node::join(inner, Node::Empty).is_inner());
        assert_ne!(
            Node::join(inner, Node::Empty),
            Node::join(Node::Empty, inner)
        );
    }
}
