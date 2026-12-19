//! What a reader has already checked under one root.

use alloc::collections::BTreeMap;

use crate::{Hash, Key, MAX_DEPTH, Prefix};

/// The subtrees a reader has checked under one signed root, so that later
/// proofs from the same branch need only reach the nearest of them.
///
/// Ask with [`Known::depth_for`] how much of a key's path is known, ask
/// the holder for a proof trimmed to that depth, and check it with
/// [`crate::Proof::check`]. Reading many items of one shard then costs
/// the full path once and only the part inside the shard after that.
#[derive(Clone, Debug)]
pub struct Known {
    root: Hash,
    nodes: BTreeMap<Prefix, Hash>,
    at_most: usize,
}

impl Known {
    /// Nothing known yet but `root`, keeping at most `at_most` subtrees
    /// (past that, it starts again from the root).
    pub fn new(root: Hash, at_most: usize) -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(Prefix::ALL, root);
        Self {
            root,
            nodes,
            at_most: at_most.max(1),
        }
    }

    /// The root it is for.
    pub fn root(&self) -> &Hash {
        &self.root
    }

    /// How many subtrees it holds.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether it holds only the root.
    pub fn is_empty(&self) -> bool {
        self.nodes.len() <= 1
    }

    /// How deep along `key`'s path it knows the subtree.
    pub fn depth_for(&self, key: &Key) -> usize {
        let mut depth = 0;
        while depth < MAX_DEPTH && self.nodes.contains_key(&Prefix::of(key, depth + 1)) {
            depth += 1;
        }
        depth
    }

    pub(crate) fn get(&self, depth: usize, key: &Key) -> Option<Hash> {
        self.nodes.get(&Prefix::of(key, depth)).copied()
    }

    pub(crate) fn learn(&mut self, prefix: Prefix, hash: Hash) {
        if self.nodes.len() >= self.at_most && !self.nodes.contains_key(&prefix) {
            self.nodes.clear();
            self.nodes.insert(Prefix::ALL, self.root);
            if prefix.is_empty() {
                return;
            }
        }
        self.nodes.insert(prefix, hash);
    }
}
