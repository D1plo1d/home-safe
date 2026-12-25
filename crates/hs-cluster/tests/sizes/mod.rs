//! What messages take on the air, as `proto/cluster.proto` has them.
#![allow(dead_code)]

use hs_cluster::{broadcast, dht, membership};

/// What a sealed packet costs besides its content: its kind, the link's id, its tag
/// and UDP's framing.
pub const PACKET: u64 = 34;

/// A `Device` in another message: an identity, a transport key, an address.
pub const DEVICE: u64 = field(field(32) + field(64) + field(4) + 1 + 3);

/// A number of four bytes.
const FIXED: u64 = 5;

/// A field with this many bytes in it.
pub const fn field(len: u64) -> u64 {
    1 + number(len) + len
}

const fn number(number: u64) -> u64 {
    let bits = 64 - (number | 1).leading_zeros() as u64;
    bits.div_ceil(7)
}

/// A packet with a `PeerMessage` of this one.
fn packet(message: u64) -> u64 {
    PACKET + field(message)
}

pub fn membership<N>(message: &membership::Message<N>) -> u64 {
    use membership::Message as M;
    packet(match message {
        M::Join | M::Joined | M::Disconnect => field(0),
        M::Neighbor { .. } | M::NeighborReply { .. } => 2,
        M::ForwardJoin { .. } => field(DEVICE + 2),
        M::Shuffle { nodes, .. } => field(FIXED + DEVICE * (1 + nodes.len() as u64) + 2),
        M::ShuffleReply { nodes, .. } => field(FIXED + DEVICE * nodes.len() as u64),
    })
}

pub fn broadcast(message: &broadcast::Message) -> u64 {
    use broadcast::Message as M;
    // And the scope.
    packet(match message {
        M::Gossip { payload, .. } => 2 + field(2 + field(payload.len() as u64)),
        M::IHave(ids) | M::Graft(ids) => 2 + field(8 * ids.len() as u64),
        M::Prune => 2 + field(0),
    })
}

fn entry(entry: &dht::Entry) -> u64 {
    let numbers = 1 + number(entry.stamp) + 1 + number(entry.ttl.into());
    field(field(entry.writer.len() as u64) + numbers + field(entry.data.len() as u64))
}

pub fn dht<N>(message: &dht::Message<N>) -> u64 {
    use dht::Message as M;
    packet(match message {
        M::Ping { .. } | M::Pong { .. } => FIXED,
        M::Find { value, .. } => field(FIXED + field(32) + 2 * u64::from(*value)),
        M::Found { nodes, entries, .. } => {
            let entries: u64 = entries.iter().map(entry).sum();
            field(FIXED + DEVICE * nodes.len() as u64 + entries)
        }
        M::Store { entry: one, .. } => field(field(32) + entry(one)),
    })
}
