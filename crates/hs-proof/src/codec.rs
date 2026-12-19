//! Bytes in and out.

use alloc::vec::Vec;

use crate::Node;

pub(crate) const EMPTY: u8 = 0;
pub(crate) const HASH: u8 = 1;
pub(crate) const LEAF: u8 = 2;

pub(crate) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    pub fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.array()?))
    }

    pub fn is_done(&self) -> bool {
        self.0.is_empty()
    }

    /// A node, in full.
    pub fn node(&mut self) -> Option<Node> {
        match self.u8()? {
            EMPTY => Some(Node::Empty),
            HASH => Some(Node::Inner(self.array()?)),
            LEAF => Some(Node::Leaf {
                key: self.array()?,
                value: self.array()?,
            }),
            _ => None,
        }
    }
}

/// A node, in full: a leaf with its key and value hash, so it can rise.
pub(crate) fn put_node(out: &mut Vec<u8>, node: &Node) {
    match node {
        Node::Empty => out.push(EMPTY),
        Node::Inner(hash) => {
            out.push(HASH);
            out.extend_from_slice(hash);
        }
        Node::Leaf { key, value } => {
            out.push(LEAF);
            out.extend_from_slice(key);
            out.extend_from_slice(value);
        }
    }
}

/// A node beside something that is not empty, where only its hash
/// matters.
pub(crate) fn put_hash(out: &mut Vec<u8>, node: &Node) {
    match node {
        Node::Empty => out.push(EMPTY),
        other => {
            out.push(HASH);
            out.extend_from_slice(&other.hash());
        }
    }
}

pub(crate) fn node_len(node: &Node) -> usize {
    match node {
        Node::Empty => 1,
        Node::Inner(_) => 33,
        Node::Leaf { .. } => 65,
    }
}
