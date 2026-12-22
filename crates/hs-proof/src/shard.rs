//! A shard: the items under one prefix, and the hashes beside its path.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::codec::{Reader, node_len, put_node};
use crate::proof::{Proof, Terminal};
use crate::trie::{Trie, View};
use crate::update::{Entry, Update};
use crate::{Hash, Key, MAX_DEPTH, Node, Prefix, bit, common_bits, value_hash};

/// A change to one item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// The item at this key now holds this value.
    Set(Key, Vec<u8>),
    /// There is no longer an item at this key.
    Remove(Key),
}

impl Change {
    fn key(&self) -> &Key {
        match self {
            Change::Set(key, _) | Change::Remove(key) => key,
        }
    }
}

/// Whether `witness` has an entry for each bit of `prefix`, and each lone
/// item in it is on its side.
fn witness_fits(prefix: &Prefix, witness: &[Node]) -> bool {
    witness.len() == prefix.len()
        && witness.iter().enumerate().all(|(depth, node)| match node {
            Node::Leaf { key, .. } => Prefix::of(prefix.bits(), depth)
                .child(1 - bit(prefix.bits(), depth))
                .contains(key),
            _ => true,
        })
}

/// Why an update could not be applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stale {
    /// It changed items in this shard; their new values come from the
    /// writer, with a fresh witness.
    Inside,
    /// It stops above where this shard needs it (see [`Update::limit`]):
    /// ask the writer for a fresh witness.
    Shallow,
    /// It is not well formed.
    Malformed,
}

/// The items under one prefix of a branch, and the witness that ties them
/// to its root.
///
/// The writer holds its branch as one shard under [`Prefix::ALL`] (or, if
/// it is too large, the shards it is writing to); holders hold the shards
/// they were given.
#[derive(Clone, Debug)]
pub struct Shard {
    prefix: Prefix,
    /// `witness[j]`: the subtree beside the path at depth `j`, i.e. the
    /// one at the prefix's first `j` bits and then the other way.
    witness: Vec<Node>,
    trie: Trie,
    values: BTreeMap<Key, Vec<u8>>,
}

impl Default for Shard {
    fn default() -> Self {
        Self::new()
    }
}

/// A map of these, put in one by one: `collect` would sort them first, which
/// takes 4 kB of a chip's flash for every type it is used with.
pub fn by_key<V>(items: impl IntoIterator<Item = (Key, V)>) -> BTreeMap<Key, V> {
    let mut map = BTreeMap::new();
    for (key, value) in items {
        map.insert(key, value);
    }
    map
}

impl Shard {
    /// A whole branch, empty.
    pub fn new() -> Self {
        Self {
            prefix: Prefix::ALL,
            witness: Vec::new(),
            trie: Trie::Empty,
            values: BTreeMap::new(),
        }
    }

    /// A shard from its parts, if they fit together: a witness entry for
    /// each bit of the prefix, each lone item in it on its side, and every
    /// item under the prefix.
    pub fn from_parts(
        prefix: Prefix,
        witness: Vec<Node>,
        items: impl IntoIterator<Item = (Key, Vec<u8>)>,
    ) -> Option<Self> {
        if !witness_fits(&prefix, &witness) {
            return None;
        }
        let values = by_key(items);
        if !values.keys().all(|key| prefix.contains(key)) {
            return None;
        }
        let hashed: Vec<(Key, Hash)> = values
            .iter()
            .map(|(key, value)| (*key, value_hash(value)))
            .collect();
        Some(Self {
            trie: Trie::from_sorted(&hashed, prefix.len()),
            prefix,
            witness,
            values,
        })
    }

    /// Its prefix.
    pub fn prefix(&self) -> Prefix {
        self.prefix
    }

    /// Its witness: the subtree beside its path at each depth.
    pub fn witness(&self) -> &[Node] {
        &self.witness
    }

    /// How many items it holds.
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// The value at `key`.
    pub fn get(&self, key: &Key) -> Option<&[u8]> {
        self.values.get(key).map(Vec::as_slice)
    }

    /// Its items, by key.
    pub fn items(&self) -> impl Iterator<Item = (&Key, &[u8])> {
        self.values
            .iter()
            .map(|(key, value)| (key, value.as_slice()))
    }

    /// The subtree at its prefix.
    pub fn node(&self) -> Node {
        self.trie.node()
    }

    /// The branch's root, from this shard and its witness.
    pub fn root(&self) -> Node {
        self.upper()[0]
    }

    /// The subtrees along its prefix, from the root (`[0]`) down to its
    /// own (`[len]`).
    fn upper(&self) -> Vec<Node> {
        let len = self.prefix.len();
        let mut upper = alloc::vec![Node::Empty; len + 1];
        upper[len] = self.node();
        for depth in (0..len).rev() {
            upper[depth] = Node::join_beside(
                upper[depth + 1],
                self.witness[depth],
                bit(self.prefix.bits(), depth),
            );
        }
        upper
    }

    /// Makes `changes`, all to keys under its prefix, and returns the
    /// update that brings every other shard's witness to the new root.
    /// If any key is not under its prefix, changes nothing.
    pub fn write(&mut self, changes: impl IntoIterator<Item = Change>) -> Option<Update> {
        let changes: Vec<Change> = changes.into_iter().collect();
        if !changes
            .iter()
            .all(|change| self.prefix.contains(change.key()))
        {
            return None;
        }
        let depth = self.prefix.len();
        let mut keys = Vec::with_capacity(changes.len());
        for change in changes {
            keys.push(*change.key());
            match change {
                Change::Set(key, value) => {
                    self.trie.set(key, value_hash(&value), depth);
                    self.values.insert(key, value);
                }
                Change::Remove(key) => {
                    self.trie.remove(&key, depth);
                    self.values.remove(&key);
                }
            }
        }
        keys.sort_unstable();
        keys.dedup();
        let upper = self.upper();
        let mut entries: Vec<Entry> = Vec::with_capacity(keys.len());
        for key in keys {
            let path = self.path(&key, &upper);
            let to = path.len() - 1;
            let from = match entries.last() {
                None => 1,
                Some(last) => common_bits(&last.key, &key).min(last.to as usize) + 1,
            };
            let nodes = if from <= to {
                path[from..].to_vec()
            } else {
                Vec::new()
            };
            entries.push(Entry {
                key,
                from: from as u8,
                to: to as u8,
                nodes,
            });
        }
        Some(Update { entries })
    }

    /// The subtrees along `key`'s path from the root (`[0]`) down to the
    /// first below the root that is empty or a lone item. `key` is under
    /// the prefix.
    fn path(&self, key: &Key, upper: &[Node]) -> Vec<Node> {
        let len = self.prefix.len();
        let mut path = Vec::with_capacity(len + 8);
        for (depth, node) in upper.iter().enumerate() {
            path.push(*node);
            if depth >= 1 && !node.is_inner() {
                return path;
            }
        }
        let mut view = View::Kept(&self.trie);
        let mut depth = len;
        loop {
            view = view.kids(depth)[bit(key, depth)];
            depth += 1;
            let node = view.node();
            path.push(node);
            if !node.is_inner() || depth >= MAX_DEPTH {
                return path;
            }
        }
    }

    /// Brings the witness up to date with `update`, which follows the
    /// last one applied. The caller then compares [`Shard::root`] with
    /// the newest signed root.
    ///
    /// An update that changes items in this shard is applied to the
    /// witness all the same, but those items stay as they were: their new
    /// values come with a fresh copy of the shard.
    pub fn apply(&mut self, update: &Update) -> Result<(), Stale> {
        let len = self.prefix.len();
        let mut witness = self.witness.clone();
        let mut inside = false;
        // `path[d]`: the subtree at depth `d` along the current entry's
        // key, as far as the entries so far say.
        let mut path: Vec<Node> = alloc::vec![Node::Empty];
        for entry in &update.entries {
            let (from, to) = (entry.from as usize, entry.to as usize);
            if path.len() < from {
                return Err(Stale::Malformed);
            }
            path.truncate(from);
            path.extend_from_slice(&entry.nodes);
            if path.len() < to + 1 {
                return Err(Stale::Malformed);
            }
            path.truncate(to + 1);
            let parted = common_bits(self.prefix.bits(), &entry.key);
            if parted >= len {
                inside = true;
                continue;
            }
            let beside = if parted < to {
                path[parted + 1]
            } else {
                match path[to] {
                    Node::Empty => Node::Empty,
                    Node::Leaf { key, .. } if common_bits(&key, &entry.key) > parted => path[to],
                    Node::Leaf { .. } => Node::Empty,
                    Node::Inner(_) => return Err(Stale::Shallow),
                }
            };
            witness[parted] = beside;
        }
        self.witness = witness;
        if inside { Err(Stale::Inside) } else { Ok(()) }
    }

    /// A proof that `key` holds its value here, or that nothing is there;
    /// `None` if `key` is not under this shard's prefix.
    pub fn prove(&self, key: &Key) -> Option<Proof> {
        if !self.prefix.contains(key) {
            return None;
        }
        let mut siblings = self.witness.clone();
        let mut view = View::Kept(&self.trie);
        let mut depth = self.prefix.len();
        while view.node().is_inner() {
            let kids = view.kids(depth);
            let side = bit(key, depth);
            siblings.push(kids[1 - side].node());
            view = kids[side];
            depth += 1;
        }
        let terminal = match view.node() {
            Node::Leaf { key: there, .. } if there == *key => Terminal::Item,
            Node::Leaf { key, value } => Terminal::Other { key, value },
            _ => Terminal::Empty,
        };
        Some(Proof {
            terminal,
            from: 0,
            siblings,
        })
    }

    /// The shard under `prefix`, which must be this one's or under it,
    /// with its witness.
    pub fn cut(&self, prefix: Prefix) -> Option<Shard> {
        if !self.prefix.covers(&prefix) {
            return None;
        }
        let mut witness = self.witness.clone();
        let mut view = View::Kept(&self.trie);
        for depth in self.prefix.len()..prefix.len() {
            let kids = view.kids(depth);
            let side = bit(prefix.bits(), depth);
            witness.push(kids[1 - side].node());
            view = kids[side];
        }
        let trie = match view {
            View::Kept(trie) => trie.clone(),
            View::Plain(Node::Leaf { key, value }) => Trie::Leaf { key, value },
            View::Plain(_) => Trie::Empty,
        };
        let values = by_key(
            self.values
                .iter()
                .filter(|(key, _)| prefix.contains(key))
                .map(|(key, value)| (*key, value.clone())),
        );
        Some(Shard {
            prefix,
            witness,
            trie,
            values,
        })
    }

    /// Its two halves.
    pub fn split(&self) -> Option<[Shard; 2]> {
        if self.prefix.len() >= MAX_DEPTH {
            return None;
        }
        Some([
            self.cut(self.prefix.child(0))?,
            self.cut(self.prefix.child(1))?,
        ])
    }

    /// The shard as bytes:
    ///
    /// ```text
    /// shard = bits[1] ‖ prefix[⌈bits/8⌉] ‖ node × bits ‖ count[4] ‖ item × count
    /// item  = key[32] ‖ length[2] ‖ value
    /// node  = 00 | 01 ‖ hash[32] | 02 ‖ key[32] ‖ value hash[32]
    /// ```
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        let len = self.prefix.len();
        out.push(len as u8);
        out.extend_from_slice(&self.prefix.bits()[..len.div_ceil(8)]);
        for node in &self.witness {
            put_node(&mut out, node);
        }
        out.extend_from_slice(&(self.values.len() as u32).to_be_bytes());
        for (key, value) in &self.values {
            out.extend_from_slice(key);
            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
            out.extend_from_slice(value);
        }
        out
    }

    /// Bytes in [`Shard::encode`].
    pub fn encoded_len(&self) -> usize {
        1 + self.prefix.len().div_ceil(8)
            + self.witness.iter().map(node_len).sum::<usize>()
            + 4
            + self
                .values
                .values()
                .map(|value| 34 + value.len())
                .sum::<usize>()
    }

    /// Replaces the witness with one sent by the writer, if it has an entry
    /// for each bit of the prefix and each lone item in it is on its side.
    pub fn set_witness(&mut self, witness: Vec<Node>) -> bool {
        if !witness_fits(&self.prefix, &witness) {
            return false;
        }
        self.witness = witness;
        true
    }

    /// The witness as bytes: each node as in [`Shard::encode`].
    pub fn encode_witness(witness: &[Node], out: &mut Vec<u8>) {
        for node in witness {
            put_node(out, node);
        }
    }

    /// `count` witness nodes from the front of `bytes`, and what follows.
    pub fn decode_witness(bytes: &[u8], count: usize) -> Option<(Vec<Node>, &[u8])> {
        let mut reader = Reader(bytes);
        let witness = (0..count)
            .map(|_| reader.node())
            .collect::<Option<Vec<_>>>()?;
        Some((witness, reader.0))
    }

    /// Bytes of witness: what holding these items costs beyond the items.
    pub fn witness_len(&self) -> usize {
        self.witness.iter().map(node_len).sum()
    }

    /// A shard from [`Shard::encode`].
    pub fn decode(bytes: &[u8]) -> Option<Shard> {
        let mut reader = Reader(bytes);
        let len = reader.u8()? as usize;
        if len > MAX_DEPTH {
            return None;
        }
        let mut bits = [0; 32];
        let head = reader.take(len.div_ceil(8))?;
        bits[..head.len()].copy_from_slice(head);
        let prefix = Prefix::of(&bits, len);
        if prefix.bits() != &bits {
            return None;
        }
        let witness = (0..len)
            .map(|_| reader.node())
            .collect::<Option<Vec<_>>>()?;
        let count = u32::from_be_bytes(reader.array()?) as usize;
        let mut items = Vec::with_capacity(count.min(bytes.len() / 34));
        let mut last: Option<Key> = None;
        for _ in 0..count {
            let key: Key = reader.array()?;
            if last.is_some_and(|last| last >= key) {
                return None;
            }
            last = Some(key);
            let size = reader.u16()? as usize;
            items.push((key, reader.take(size)?.to_vec()));
        }
        if !reader.is_done() {
            return None;
        }
        Shard::from_parts(prefix, witness, items)
    }
}
