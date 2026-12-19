//! The hashes of a shard's subtrees, kept so a change rehashes one path.

use alloc::boxed::Box;

use crate::{Hash, Key, Node, bit};

/// A subtree whose hashes are all kept. An `Inner` always holds two or
/// more items; a subtree of one is its `Leaf`, of none `Empty`.
#[derive(Clone, Debug)]
pub(crate) enum Trie {
    Empty,
    Leaf { key: Key, value: Hash },
    Inner { hash: Hash, kids: Box<[Trie; 2]> },
}

fn rehash(kids: &[Trie; 2]) -> Hash {
    Node::join(kids[0].node(), kids[1].node()).hash()
}

impl Trie {
    pub fn node(&self) -> Node {
        match self {
            Trie::Empty => Node::Empty,
            Trie::Leaf { key, value } => Node::Leaf {
                key: *key,
                value: *value,
            },
            Trie::Inner { hash, .. } => Node::Inner(*hash),
        }
    }

    /// The subtree at `depth` of these items, sorted by key and all under
    /// one prefix of that length.
    pub fn from_sorted(items: &[(Key, Hash)], depth: usize) -> Trie {
        match items {
            [] => Trie::Empty,
            [(key, value)] => Trie::Leaf {
                key: *key,
                value: *value,
            },
            _ => {
                let split = items.partition_point(|(key, _)| bit(key, depth) == 0);
                let kids = [
                    Trie::from_sorted(&items[..split], depth + 1),
                    Trie::from_sorted(&items[split..], depth + 1),
                ];
                Trie::Inner {
                    hash: rehash(&kids),
                    kids: Box::new(kids),
                }
            }
        }
    }

    /// Puts `key` at `value`, this being the subtree at `depth` on its
    /// path.
    pub fn set(&mut self, key: Key, value: Hash, depth: usize) {
        match self {
            Trie::Empty => *self = Trie::Leaf { key, value },
            Trie::Leaf {
                key: there,
                value: old,
            } if *there == key => *old = value,
            Trie::Leaf {
                key: there,
                value: old,
            } => {
                let (there, old) = (*there, *old);
                let mut kids = [Trie::Empty, Trie::Empty];
                kids[bit(&there, depth)] = Trie::Leaf {
                    key: there,
                    value: old,
                };
                kids[bit(&key, depth)].set(key, value, depth + 1);
                *self = Trie::Inner {
                    hash: rehash(&kids),
                    kids: Box::new(kids),
                };
            }
            Trie::Inner { hash, kids } => {
                kids[bit(&key, depth)].set(key, value, depth + 1);
                *hash = rehash(kids);
            }
        }
    }

    /// Takes `key` out, this being the subtree at `depth` on its path.
    pub fn remove(&mut self, key: &Key, depth: usize) {
        match self {
            Trie::Empty => {}
            Trie::Leaf { key: there, .. } => {
                if there == key {
                    *self = Trie::Empty;
                }
            }
            Trie::Inner { hash, kids } => {
                kids[bit(key, depth)].remove(key, depth + 1);
                match (&kids[0], &kids[1]) {
                    (Trie::Empty, Trie::Empty) => *self = Trie::Empty,
                    (Trie::Empty, Trie::Leaf { key, value })
                    | (Trie::Leaf { key, value }, Trie::Empty) => {
                        *self = Trie::Leaf {
                            key: *key,
                            value: *value,
                        }
                    }
                    _ => *hash = rehash(kids),
                }
            }
        }
    }
}

/// A subtree seen from above: one kept in a trie, or a lone item or
/// nothing, which look the same at every depth below where they are kept.
#[derive(Clone, Copy)]
pub(crate) enum View<'a> {
    Kept(&'a Trie),
    Plain(Node),
}

impl<'a> View<'a> {
    pub fn node(&self) -> Node {
        match self {
            View::Kept(trie) => trie.node(),
            View::Plain(node) => *node,
        }
    }

    /// Its two halves, it being at `depth`.
    pub fn kids(&self, depth: usize) -> [View<'a>; 2] {
        match self {
            View::Kept(Trie::Inner { kids, .. }) => [View::Kept(&kids[0]), View::Kept(&kids[1])],
            View::Kept(Trie::Leaf { key, value }) => Self::split_leaf(
                Node::Leaf {
                    key: *key,
                    value: *value,
                },
                depth,
            ),
            View::Plain(leaf @ Node::Leaf { .. }) => Self::split_leaf(*leaf, depth),
            View::Kept(Trie::Empty) | View::Plain(_) => {
                [View::Plain(Node::Empty), View::Plain(Node::Empty)]
            }
        }
    }

    fn split_leaf(leaf: Node, depth: usize) -> [View<'a>; 2] {
        let Node::Leaf { key, .. } = leaf else {
            unreachable!("only leaves split this way")
        };
        let mut kids = [View::Plain(Node::Empty), View::Plain(Node::Empty)];
        kids[bit(&key, depth)] = View::Plain(leaf);
        kids
    }
}
