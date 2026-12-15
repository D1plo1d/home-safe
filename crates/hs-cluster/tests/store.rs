//! Copies of the shared data, changed apart and brought together.

use hs_cluster::Replica;
use hs_cluster::store::Store;

const A: Replica = Replica(*b"device-a");
const B: Replica = Replica(*b"device-b");
const C: Replica = Replica(*b"device-c");

fn contents(store: &Store) -> Vec<(Vec<u8>, Vec<u8>)> {
    store
        .iter()
        .map(|(k, v)| (k.to_vec(), v.to_vec()))
        .collect()
}

/// Both ways.
fn sync(x: &mut Store, y: &mut Store) {
    x.pull_from(y);
    y.pull_from(x);
}

#[test]
fn a_change_reaches_every_copy() {
    let (mut a, mut b, mut c) = (Store::new(A), Store::new(B), Store::new(C));
    a.set(1000, b"lamp", b"on");
    b.pull_from(&a);
    c.pull_from(&b); // through B, never having met A
    assert_eq!(c.get(b"lamp"), Some(&b"on"[..]));
    assert_eq!(contents(&a), contents(&c));
}

#[test]
fn the_later_change_wins_everywhere() {
    let (mut a, mut b) = (Store::new(A), Store::new(B));
    a.set(1000, b"mode", b"eco");
    b.set(2000, b"mode", b"boost");
    sync(&mut a, &mut b);
    assert_eq!(a.get(b"mode"), Some(&b"boost"[..]));
    assert_eq!(b.get(b"mode"), Some(&b"boost"[..]));

    // At the very same clock reading, both still agree.
    let (mut a, mut b) = (Store::new(A), Store::new(B));
    a.set(5000, b"mode", b"from a");
    b.set(5000, b"mode", b"from b");
    sync(&mut a, &mut b);
    assert_eq!(a.get(b"mode"), b.get(b"mode"));
    assert_eq!(
        a.get(b"mode"),
        Some(&b"from b"[..]),
        "the larger name breaks the tie"
    );
}

#[test]
fn a_change_made_after_seeing_another_wins_even_with_a_slow_clock() {
    let (mut a, mut b) = (Store::new(A), Store::new(B));
    a.set(9_000_000, b"mode", b"eco");
    b.pull_from(&a);
    // B does not know the time at all.
    b.set(0, b"mode", b"boost");
    sync(&mut a, &mut b);
    assert_eq!(a.get(b"mode"), Some(&b"boost"[..]));
}

#[test]
fn deletions_are_changes_too() {
    let (mut a, mut b) = (Store::new(A), Store::new(B));
    a.set(1000, b"guest", b"allowed");
    sync(&mut a, &mut b);

    // B deletes; A, not knowing, had written earlier. The deletion wins.
    a.set(1500, b"guest", b"still allowed");
    b.delete(2000, b"guest");
    sync(&mut a, &mut b);
    assert_eq!(a.get(b"guest"), None);
    assert_eq!(b.get(b"guest"), None);
    assert!(contents(&a).is_empty());

    // A later write brings the key back.
    a.set(3000, b"guest", b"allowed again");
    sync(&mut a, &mut b);
    assert_eq!(b.get(b"guest"), Some(&b"allowed again"[..]));
}

#[test]
fn only_what_is_missing_is_sent() {
    let (mut a, mut b) = (Store::new(A), Store::new(B));
    for i in 0..10u8 {
        a.set(1000 + u64::from(i), &[i], b"x");
    }
    assert_eq!(a.changes_since(b.summary()).len(), 10);
    b.pull_from(&a);
    assert_eq!(a.changes_since(b.summary()).len(), 0);
    a.set(5000, b"new", b"y");
    a.set(5001, &[3], b"changed");
    let missing = a.changes_since(b.summary());
    assert_eq!(missing.len(), 2);
    // Taking the same changes in twice is harmless.
    b.merge(missing.clone(), a.summary());
    b.merge(missing, a.summary());
    assert_eq!(contents(&a), contents(&b));
}

/// Three devices write and delete at random and meet in pairs at random,
/// one way at a time. Whatever the order, once everyone has met everyone
/// the copies are identical.
#[test]
fn copies_converge_whatever_the_order() {
    let mut random = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move |bound: u64| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        random % bound
    };
    for round in 0..200 {
        let mut stores = [Store::new(A), Store::new(B), Store::new(C)];
        // Clocks that disagree: one fast, one slow, one with no idea.
        let clock = |device: usize, step: u64| match device {
            0 => 1_000_000 + step * 10,
            1 => 900_000 + step * 7,
            _ => 0,
        };
        for step in 0..60 {
            let device = next(3) as usize;
            match next(10) {
                0..=4 => {
                    let key = [next(6) as u8];
                    let value = [round as u8, step as u8];
                    stores[device].set(clock(device, step), &key, &value);
                }
                5 => {
                    let key = [next(6) as u8];
                    stores[device].delete(clock(device, step), &key);
                }
                _ => {
                    let other = (device + 1 + next(2) as usize) % 3;
                    let (changes, summary) = {
                        let from = &stores[other];
                        (
                            from.changes_since(stores[device].summary()),
                            from.summary().clone(),
                        )
                    };
                    stores[device].merge(changes, &summary);
                }
            }
        }
        // Everyone meets everyone, twice round.
        for _ in 0..2 {
            for (x, y) in [(0, 1), (1, 2), (0, 2)] {
                let (left, right) = stores.split_at_mut(y);
                sync(&mut left[x], &mut right[0]);
            }
        }
        assert_eq!(contents(&stores[0]), contents(&stores[1]), "round {round}");
        assert_eq!(contents(&stores[1]), contents(&stores[2]), "round {round}");
        assert_eq!(stores[0].summary(), stores[2].summary(), "round {round}");
    }
}

#[test]
fn a_copy_kept_in_flash_comes_back_the_same() {
    let mut a = Store::new(Replica([1; 8]));
    let mut b = Store::new(Replica([2; 8]));
    a.set(1000, b"porch", b"on at dusk");
    a.set(1001, b"path", b"off");
    b.set(900, b"porch", b"older");
    b.delete(1002, b"path");
    a.pull_from(&b);

    let bytes = a.to_bytes();
    assert_eq!(bytes.len(), a.stored_len());
    let back = Store::from_bytes(Replica([1; 8]), &bytes).expect("reads back");
    assert_eq!(back.to_bytes(), bytes);
    assert_eq!(back.get(b"porch"), Some(&b"on at dusk"[..]));
    assert_eq!(back.get(b"path"), None);
    assert_eq!(back.summary(), a.summary());

    // It carries on where it left off: its next change is later than any
    // it had seen, and numbered after its last.
    let mut back = back;
    back.set(0, b"porch", b"newer");
    b.pull_from(&back);
    assert_eq!(b.get(b"porch"), Some(&b"newer"[..]));

    for cut in 0..bytes.len() {
        assert!(
            Store::from_bytes(Replica([1; 8]), &bytes[..cut]).is_none(),
            "cut at {cut}"
        );
    }
}

#[test]
fn the_size_of_a_change_is_known_before_it_is_made() {
    let mut store = Store::new(Replica([1; 8]));
    for (key, value) in [
        (&b"a"[..], Some(10)),
        (b"a", Some(3)),
        (b"b", None),
        (b"a", None),
    ] {
        let predicted = store.stored_len_with(key, value);
        match value {
            Some(len) => store.set(5, key, &vec![0; len]),
            None => store.delete(5, key),
        }
        assert_eq!(store.stored_len(), predicted);
    }
}
