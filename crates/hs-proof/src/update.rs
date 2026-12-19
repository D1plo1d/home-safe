//! What a write changed, for holders of other shards.

use alloc::vec::Vec;

use crate::codec::{Reader, node_len, put_node};
use crate::{Key, MAX_DEPTH, Node};

/// The new subtrees along each changed key's path, from just below the
/// root to where the path ends (an empty subtree or a lone item). Paths
/// are sorted by key, and each leaves out the depths it shares with the
/// one before.
///
/// ```text
/// update = count[2] ‖ entry × count
/// entry  = key[32] ‖ from[1] ‖ to[1] ‖ node × (to − from + 1, or none)
/// node   = 00 | 01 ‖ hash[32] | 02 ‖ key[32] ‖ value hash[32]
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Update {
    pub(crate) entries: Vec<Entry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub key: Key,
    /// The first depth given; shallower ones are the previous entry's.
    pub from: u8,
    /// Where the path ends.
    pub to: u8,
    pub nodes: Vec<Node>,
}

impl Update {
    /// How many keys it changed.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it changed nothing.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The keys it changed.
    pub fn keys(&self) -> impl Iterator<Item = &Key> {
        self.entries.iter().map(|entry| &entry.key)
    }

    /// Leaves out the path below `depth`, which only holders of shards
    /// deeper than that need: they get [`crate::shard::Stale::Shallow`] and
    /// ask the writer for a fresh witness. Most of an update is the bottom
    /// of each path, inside the shard that changed, whose holders get the
    /// shard itself.
    pub fn limit(&mut self, depth: usize) {
        let depth = depth.clamp(1, MAX_DEPTH);
        for entry in &mut self.entries {
            let (from, to) = (entry.from as usize, entry.to as usize);
            if to <= depth {
                continue;
            }
            let keep = (depth + 1).saturating_sub(from);
            entry.nodes.truncate(keep);
            entry.from = from.min(depth + 1) as u8;
            entry.to = depth as u8;
        }
    }

    /// The update as bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(&(self.entries.len() as u16).to_be_bytes());
        for entry in &self.entries {
            out.extend_from_slice(&entry.key);
            out.push(entry.from);
            out.push(entry.to);
            for node in &entry.nodes {
                put_node(&mut out, node);
            }
        }
        out
    }

    /// Bytes in [`Update::encode`].
    pub fn encoded_len(&self) -> usize {
        2 + self
            .entries
            .iter()
            .map(|entry| 34 + entry.nodes.iter().map(node_len).sum::<usize>())
            .sum::<usize>()
    }

    /// An update from [`Update::encode`].
    pub fn decode(bytes: &[u8]) -> Option<Update> {
        let mut reader = Reader(bytes);
        let count = reader.u16()? as usize;
        let mut entries = Vec::with_capacity(count.min(bytes.len() / 34));
        for index in 0..count {
            let key: Key = reader.array()?;
            let from = reader.u8()?;
            let to = reader.u8()?;
            if from == 0 || to == 0 || to as usize > MAX_DEPTH || (index == 0 && from != 1) {
                return None;
            }
            let given = (to as usize + 1).saturating_sub(from as usize);
            let nodes = (0..given)
                .map(|_| reader.node())
                .collect::<Option<Vec<_>>>()?;
            entries.push(Entry {
                key,
                from,
                to,
                nodes,
            });
        }
        reader.is_done().then_some(Update { entries })
    }
}
