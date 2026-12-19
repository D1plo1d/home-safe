//! The tree, its shards, updates and proofs, against a branch rebuilt from
//! scratch after every change.

use std::collections::BTreeMap;

use hs_proof::{Change, Key, Known, Node, Prefix, Proof, Shard, Update, key_of};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn name(i: usize) -> Key {
    key_of(format!("job/{i}").as_bytes())
}

fn value(i: usize, round: usize) -> Vec<u8> {
    format!("job {i}, round {round}").into_bytes()
}

/// The root of these items, built from nothing.
fn fresh(items: &BTreeMap<Key, Vec<u8>>) -> Node {
    Shard::from_parts(Prefix::ALL, Vec::new(), items.clone())
        .unwrap()
        .root()
}

/// Prefixes that cover every key: those of `bits` bits.
fn prefixes(bits: usize) -> Vec<Prefix> {
    let mut all = vec![Prefix::ALL];
    for _ in 0..bits {
        all = all
            .into_iter()
            .flat_map(|p| [p.child(0), p.child(1)])
            .collect();
    }
    all
}

#[test]
fn small_trees() {
    let mut branch = Shard::new();
    assert_eq!(branch.root(), Node::Empty);
    let one = name(1);
    branch.write([Change::Set(one, b"a".to_vec())]).unwrap();
    assert!(matches!(branch.root(), Node::Leaf { key, .. } if key == one));
    branch.write([Change::Set(name(2), b"b".to_vec())]).unwrap();
    assert!(matches!(branch.root(), Node::Inner(_)));
    branch.write([Change::Remove(name(2))]).unwrap();
    assert!(matches!(branch.root(), Node::Leaf { key, .. } if key == one));
    branch.write([Change::Remove(one)]).unwrap();
    assert_eq!(branch.root(), Node::Empty);

    // A lone item, proved from a shard far below where it sits.
    branch.write([Change::Set(one, b"a".to_vec())]).unwrap();
    let root = branch.root().hash();
    let deep = branch.cut(Prefix::of(&one, 12)).unwrap();
    assert_eq!(deep.root().hash(), root);
    let proof = deep.prove(&one).unwrap();
    assert!(proof.verify(&root, &one, Some(b"a")));
    assert!(!proof.verify(&root, &one, Some(b"b")));
    assert!(!proof.verify(&root, &one, None));
    // And a shard beside it, holding nothing, proving it holds nothing.
    let beside_prefix = Prefix::of(&one, 3).child(1 - hs_proof::bit(&one, 3));
    let beside = branch.cut(beside_prefix).unwrap();
    assert_eq!(beside.root().hash(), root);
    let mut absent = *beside_prefix.bits();
    absent[31] ^= 1;
    let proof = beside.prove(&absent).unwrap();
    assert!(proof.verify(&root, &absent, None));
    assert!(!proof.verify(&root, &absent, Some(b"a")));
}

#[test]
fn shards_holders_and_proofs_agree_with_a_fresh_tree() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let mut items: BTreeMap<Key, Vec<u8>> = BTreeMap::new();
    let mut branch = Shard::new();

    // Holders of every shard at four bits, made at the start and kept up
    // to date only by updates.
    let mut holders: Vec<Shard> = prefixes(4)
        .into_iter()
        .map(|p| branch.cut(p).unwrap())
        .collect();

    for round in 0..60 {
        let mut changes = Vec::new();
        for _ in 0..1 + rng.below(12) {
            let i = rng.below(300);
            if rng.below(4) == 0 {
                changes.push(Change::Remove(name(i)));
                items.remove(&name(i));
            } else {
                changes.push(Change::Set(name(i), value(i, round)));
                items.insert(name(i), value(i, round));
            }
        }
        let update = branch.write(changes).unwrap();
        let update = Update::decode(&update.encode()).unwrap();
        let root = branch.root();
        assert_eq!(root, fresh(&items), "round {round}");

        for holder in &mut holders {
            let touched = update.keys().any(|key| holder.prefix().contains(key));
            let applied = holder.apply(&update);
            assert_eq!(applied.is_err(), touched);
            if touched {
                // Its own items changed: the writer sends it afresh.
                *holder = branch.cut(holder.prefix()).unwrap();
            }
            assert_eq!(holder.root(), root, "round {round}, {:?}", holder.prefix());
            assert_eq!(
                holder.witness(),
                branch.cut(holder.prefix()).unwrap().witness()
            );
        }

        // Every name proves present or absent, from its holder, against the
        // root alone.
        let root = root.hash();
        for i in 0..300 {
            let key = name(i);
            let holder = holders.iter().find(|h| h.prefix().contains(&key)).unwrap();
            let proof = Proof::decode(&holder.prove(&key).unwrap().encode()).unwrap();
            let expected = items.get(&key).map(Vec::as_slice);
            assert!(
                proof.verify(&root, &key, expected),
                "round {round}, item {i}"
            );
            assert_eq!(proof.is_present(), expected.is_some());
            assert!(!proof.verify(&root, &key, Some(b"forged")));
            if expected.is_some() {
                assert!(!proof.verify(&root, &key, None));
                assert!(!proof.verify(&root, &name(i + 1000), expected));
            }
        }
    }
}

#[test]
fn deep_and_uneven_shards_follow_updates() {
    let mut rng = Rng(0xfeed_beef_0bad_cafe);
    let mut branch = Shard::new();
    let seed: Vec<Change> = (0..200)
        .map(|i| Change::Set(name(i), value(i, 0)))
        .collect();
    branch.write(seed).unwrap();
    // Shards cut where items are, at depths from 1 to 14.
    let mut holders: Vec<Shard> = (0..40)
        .map(|_| {
            let key = name(rng.below(400));
            branch.cut(Prefix::of(&key, 1 + rng.below(14))).unwrap()
        })
        .collect();
    for round in 1..200 {
        let i = rng.below(400);
        let change = if rng.below(3) == 0 {
            Change::Remove(name(i))
        } else {
            Change::Set(name(i), value(i, round))
        };
        let update = branch.write([change]).unwrap();
        for holder in &mut holders {
            if holder.apply(&update).is_err() {
                *holder = branch.cut(holder.prefix()).unwrap();
            }
            assert_eq!(holder.root(), branch.root(), "round {round}");
        }
    }
}

#[test]
fn updates_apply_in_turn_after_a_gap() {
    let mut branch = Shard::new();
    branch
        .write((0..500).map(|i| Change::Set(name(i), value(i, 0))))
        .unwrap();
    let quiet = Prefix::of(&name(7), 6);
    let mut holder = branch.cut(quiet).unwrap();
    let mut log = Vec::new();
    for round in 1..30 {
        let i = (round * 37) % 500;
        if quiet.contains(&name(i)) {
            continue;
        }
        log.push(
            branch
                .write([Change::Set(name(i), value(i, round))])
                .unwrap(),
        );
    }
    // Asked for a read at the newest version, it catches up then.
    for update in &log {
        holder.apply(update).unwrap();
    }
    assert_eq!(holder.root(), branch.root());
}

#[test]
fn splitting_needs_nothing_from_the_writer() {
    let mut branch = Shard::new();
    branch
        .write((0..1000).map(|i| Change::Set(name(i), value(i, 0))))
        .unwrap();
    let root = branch.root();
    let shard = branch.cut(Prefix::of(&name(3), 2)).unwrap();
    let [left, right] = shard.split().unwrap();
    assert_eq!(left.len() + right.len(), shard.len());
    assert_eq!(left.root(), root);
    assert_eq!(right.root(), root);
    assert_eq!(left.witness(), branch.cut(left.prefix()).unwrap().witness());
}

#[test]
fn shards_round_trip_and_refuse_bad_parts() {
    let mut branch = Shard::new();
    branch
        .write((0..100).map(|i| Change::Set(name(i), value(i, 0))))
        .unwrap();
    let shard = branch.cut(Prefix::of(&name(5), 3)).unwrap();
    let bytes = shard.encode();
    assert_eq!(bytes.len(), shard.encoded_len());
    let back = Shard::decode(&bytes).unwrap();
    assert_eq!(back.root(), branch.root());
    assert_eq!(back.len(), shard.len());
    // An item outside the prefix, or bytes left over, are refused.
    let outside = (0..100)
        .map(name)
        .find(|k| !shard.prefix().contains(k))
        .unwrap();
    assert!(
        Shard::from_parts(
            shard.prefix(),
            shard.witness().to_vec(),
            [(outside, vec![1])]
        )
        .is_none()
    );
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(Shard::decode(&longer).is_none());
    // Writing outside the shard changes nothing.
    let mut copy = shard.clone();
    assert!(copy.write([Change::Set(outside, vec![1])]).is_none());
    assert_eq!(copy.root(), branch.root());
}

#[test]
fn absence_cannot_be_claimed_for_an_item_that_is_there() {
    // One item, so the root is its leaf: a proof claiming the item is a
    // lone item beside an empty place where it should be must fail.
    let mut branch = Shard::new();
    let key = name(1);
    branch.write([Change::Set(key, b"x".to_vec())]).unwrap();
    let root = branch.root().hash();
    let Node::Leaf { value, .. } = branch.root() else {
        panic!("one item")
    };
    // depth 1, from 0, terminal empty, sibling: the item itself, whole.
    let mut forged = vec![1, 0, 0, 2];
    forged.extend_from_slice(&key);
    forged.extend_from_slice(&value);
    let forged = Proof::decode(&forged).unwrap();
    assert!(!forged.verify(&root, &key, None));
    // The honest proof says it is there.
    assert!(branch.prove(&key).unwrap().verify(&root, &key, Some(b"x")));
}

#[test]
fn readers_reuse_what_they_have_checked() {
    let mut branch = Shard::new();
    branch
        .write((0..10_000).map(|i| Change::Set(name(i), value(i, 0))))
        .unwrap();
    let root = branch.root().hash();
    let shard = branch.cut(Prefix::of(&name(42), 7)).unwrap();
    let mut known = Known::new(root, 4096);
    let keys: Vec<Key> = shard.items().map(|(k, _)| *k).take(20).collect();
    let mut sizes = Vec::new();
    for key in &keys {
        let mut proof = shard.prove(key).unwrap();
        proof.trim(known.depth_for(key));
        sizes.push(proof.encoded_len());
        let proof = Proof::decode(&proof.encode()).unwrap();
        assert!(proof.check(&mut known, key, shard.get(key)));
        assert!(!proof.check(&mut known, key, Some(b"forged")));
    }
    assert!(
        sizes[0] > 300,
        "the first read pays the whole path: {sizes:?}"
    );
    let later: usize = sizes[1..].iter().sum::<usize>() / (sizes.len() - 1);
    assert!(later * 2 < sizes[0], "later reads pay less: {sizes:?}");
    // A trimmed proof checked against a root it does not know fails.
    let mut stranger = Known::new([9; 32], 16);
    let mut proof = shard.prove(&keys[1]).unwrap();
    proof.trim(9);
    assert!(!proof.check(&mut stranger, &keys[1], shard.get(&keys[1])));
}

#[test]
fn sizes() {
    for (n, shard_bits) in [(1_000usize, 4usize), (100_000, 11)] {
        let mut branch = Shard::new();
        branch
            .write((0..n).map(|i| Change::Set(name(i), value(i, 0))))
            .unwrap();
        let root = branch.root().hash();
        let proof = branch.prove(&name(n / 2)).unwrap();
        assert!(proof.verify(&root, &name(n / 2), Some(&value(n / 2, 0))));
        let shard = branch.cut(Prefix::of(&name(n / 2), shard_bits)).unwrap();
        let one = branch.write([Change::Set(name(1), value(1, 1))]).unwrap();
        let batch = branch
            .write((0..16).map(|i| Change::Set(name(i * 7), value(i * 7, 2))))
            .unwrap();
        println!(
            "{n} items: proof {} B (depth {}); shard of {} items has {} B of witness; \
             update for one change {} B, for sixteen {} B",
            proof.encoded_len(),
            proof.depth(),
            shard.len(),
            shard.witness_len(),
            one.encoded_len(),
            batch.encoded_len()
        );
        assert!(proof.depth() < 2 * (usize::BITS - n.leading_zeros()) as usize + 4);
    }
}

#[test]
fn updates_cut_short_serve_shallow_shards() {
    let mut branch = Shard::new();
    branch
        .write((0..5000).map(|i| Change::Set(name(i), value(i, 0))))
        .unwrap();
    let mut shallow: Vec<Shard> = prefixes(6)
        .into_iter()
        .map(|p| branch.cut(p).unwrap())
        .collect();
    let mut deep = branch.cut(Prefix::of(&name(9), 10)).unwrap();
    let mut full = 0;
    let mut cut = 0;
    for round in 1..40 {
        let i = (round * 131) % 5000;
        let mut update = branch
            .write([Change::Set(name(i), value(i, round))])
            .unwrap();
        full += update.encoded_len();
        update.limit(7);
        let update = Update::decode(&update.encode()).unwrap();
        cut += update.encoded_len();
        for holder in &mut shallow {
            if holder.apply(&update).is_err() {
                *holder = branch.cut(holder.prefix()).unwrap();
            }
            assert_eq!(holder.root(), branch.root());
        }
        match deep.apply(&update) {
            Ok(()) => assert_eq!(deep.root(), branch.root()),
            Err(_) => deep = branch.cut(deep.prefix()).unwrap(),
        }
    }
    println!("updates: {full} B in full, {cut} B cut to seven bits");
    assert!(cut * 3 < full * 2);
}
