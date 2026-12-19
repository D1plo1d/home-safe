//! Proving one item, or its absence, against a root.

use alloc::vec::Vec;

use crate::codec::{EMPTY, LEAF, Reader, put_hash, put_node};
use crate::{Hash, Key, MAX_DEPTH, Node, Prefix, bit, common_bits, value_hash};

const ITEM: u8 = 3;

/// Where a key's path ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Terminal {
    /// At the item asked for.
    Item,
    /// At nothing: no item there.
    Empty,
    /// At another, lone item: none there either.
    Other { key: Key, value: Hash },
}

/// That a key holds a value under a root, or holds nothing: the subtrees
/// beside its path, deepest first, as far up as the reader needs.
///
/// ```text
/// proof    = depth[1] ‖ from[1] ‖ terminal ‖ sibling × (depth − from)
/// terminal = 03 (the item) | 00 (nothing) | 02 ‖ key[32] ‖ value hash[32] (another item)
/// sibling  = 00 | 01 ‖ hash[32] | 02 ‖ key[32] ‖ value hash[32]
/// ```
///
/// A sibling is given whole (`02`) only where it is a lone item beside
/// nothing, which is the one case its key is needed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub(crate) terminal: Terminal,
    /// The shallowest depth given; the reader knows the rest.
    pub(crate) from: usize,
    /// `siblings[i]`: the subtree beside the path at depth `from + i`.
    pub(crate) siblings: Vec<Node>,
}

impl Proof {
    /// How deep the key's path goes.
    pub fn depth(&self) -> usize {
        self.from + self.siblings.len()
    }

    /// The shallowest depth it gives; above it, the reader must know the
    /// subtree already.
    pub fn from(&self) -> usize {
        self.from
    }

    /// Whether it proves the key holds an item.
    pub fn is_present(&self) -> bool {
        self.terminal == Terminal::Item
    }

    /// Leaves out everything above `depth`, for a reader that already
    /// knows the subtree there.
    pub fn trim(&mut self, depth: usize) {
        let depth = depth.min(self.depth());
        if depth > self.from {
            self.siblings.drain(..depth - self.from);
            self.from = depth;
        }
    }

    /// The subtrees along `key`'s path, from the deepest up to `from`, if
    /// it fits `value` (`None`: nothing there).
    fn climb(&self, key: &Key, value: Option<&[u8]>) -> Option<Vec<Node>> {
        let depth = self.depth();
        if depth > MAX_DEPTH {
            return None;
        }
        let mut node = match (self.terminal, value) {
            (Terminal::Item, Some(value)) => Node::Leaf {
                key: *key,
                value: value_hash(value),
            },
            (Terminal::Empty, None) => Node::Empty,
            (Terminal::Other { key: there, value }, None) => {
                if there == *key || common_bits(&there, key) < depth {
                    return None;
                }
                Node::Leaf { key: there, value }
            }
            _ => return None,
        };
        let mut path = Vec::with_capacity(self.siblings.len() + 1);
        path.push(node);
        for (i, beside) in self.siblings.iter().enumerate().rev() {
            let at = self.from + i;
            if let Node::Leaf { key: there, .. } = beside
                && common_bits(there, key) != at
            {
                return None;
            }
            node = Node::join_beside(node, *beside, bit(key, at));
            path.push(node);
        }
        Some(path)
    }

    /// Whether this proves that, under `root`, `key` holds `value`
    /// (`None`: holds nothing). A trimmed proof needs [`Proof::check`].
    pub fn verify(&self, root: &Hash, key: &Key, value: Option<&[u8]>) -> bool {
        self.from == 0
            && self
                .climb(key, value)
                .is_some_and(|path| path.last().map(Node::hash) == Some(*root))
    }

    /// As [`Proof::verify`], against what `known` holds for its root, and
    /// teaching it the subtrees this proof shows.
    pub fn check(&self, known: &mut crate::Known, key: &Key, value: Option<&[u8]>) -> bool {
        let Some(path) = self.climb(key, value) else {
            return false;
        };
        let top = path.last().expect("at least the terminal").hash();
        if known.get(self.from, key) != Some(top) {
            return false;
        }
        let depth = self.depth();
        for (i, node) in path.iter().enumerate() {
            known.learn(Prefix::of(key, depth - i), node.hash());
        }
        for (i, beside) in self.siblings.iter().enumerate() {
            let at = self.from + i;
            known.learn(Prefix::of(key, at).child(1 - bit(key, at)), beside.hash());
        }
        true
    }

    /// The proof as bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + 33 * self.siblings.len());
        out.push(self.depth() as u8);
        out.push(self.from as u8);
        let mut empty = match self.terminal {
            Terminal::Item => {
                out.push(ITEM);
                false
            }
            Terminal::Empty => {
                out.push(EMPTY);
                true
            }
            Terminal::Other { key, value } => {
                put_node(&mut out, &Node::Leaf { key, value });
                false
            }
        };
        for beside in self.siblings.iter().rev() {
            if empty {
                put_node(&mut out, beside);
            } else {
                put_hash(&mut out, beside);
            }
            empty &= *beside == Node::Empty;
        }
        out
    }

    /// Bytes in [`Proof::encode`].
    pub fn encoded_len(&self) -> usize {
        self.encode().len()
    }

    /// A proof from [`Proof::encode`].
    pub fn decode(bytes: &[u8]) -> Option<Proof> {
        let mut reader = Reader(bytes);
        let depth = reader.u8()? as usize;
        let from = reader.u8()? as usize;
        if from > depth {
            return None;
        }
        let terminal = match reader.u8()? {
            ITEM => Terminal::Item,
            EMPTY => Terminal::Empty,
            LEAF => Terminal::Other {
                key: reader.array()?,
                value: reader.array()?,
            },
            _ => return None,
        };
        let mut siblings = (0..depth - from)
            .map(|_| reader.node())
            .collect::<Option<Vec<_>>>()?;
        siblings.reverse();
        reader.is_done().then_some(Proof {
            terminal,
            from,
            siblings,
        })
    }
}
