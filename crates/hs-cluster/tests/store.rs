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
fn only_what_differs_is_found_and_sent() {
    let (mut a, mut b) = (Store::new(A), Store::new(B));
    for i in 0..100u8 {
        a.set(1000 + u64::from(i), &[i], b"x");
    }
    assert_eq!(b.pull_from(&a), 100);
    assert_eq!(a.root(), b.root());
    assert!(a.differing(&b).is_empty());
    let new = a.set(5000, b"new", b"y");
    let changed = a.set(5001, &[3], b"changed");
    let differing = a.differing(&b);
    assert!(differing.len() <= 2, "{differing:?}");
    assert!(differing.contains(&new.bucket()) && differing.contains(&changed.bucket()));
    assert_eq!(b.pull_from(&a), 2);
    // Taking the same change in twice is harmless, and not news.
    assert!(!b.merge(new.clone()));
    assert!(!b.merge(new));
    assert_eq!(contents(&a), contents(&b));
    assert_eq!(a.root(), b.root());
}

/// Changes are deltas: in any order, any number of times, the result is
/// the same.
#[test]
fn changes_merge_in_any_order() {
    let mut writer = Store::new(A);
    let mut changes = Vec::new();
    for i in 0..40u64 {
        let key = [(i % 7) as u8];
        changes.push(if i % 5 == 4 {
            writer.delete(1000 + i, &key)
        } else {
            writer.set(1000 + i, &key, &i.to_be_bytes())
        });
    }
    let mut random = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..50 {
        let mut shuffled = changes.clone();
        shuffled.extend(changes.iter().take(10).cloned());
        for i in (1..shuffled.len()).rev() {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            shuffled.swap(i, (random % (i as u64 + 1)) as usize);
        }
        let mut copy = Store::new(B);
        for change in shuffled {
            copy.merge(change);
        }
        assert_eq!(copy.root(), writer.root());
        assert_eq!(contents(&copy), contents(&writer));
    }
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
                    let (left, right) = if other < device {
                        let (l, r) = stores.split_at_mut(device);
                        (&mut r[0], &l[other])
                    } else {
                        let (l, r) = stores.split_at_mut(other);
                        (&mut l[device], &r[0])
                    };
                    left.pull_from(right);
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
        assert_eq!(stores[0].root(), stores[2].root(), "round {round}");
    }
}

const DAY: u64 = 24 * 3600 * 1000;
const START: u64 = 1_765_000_000_000;

#[test]
fn deletions_are_forgotten_after_thirty_days_while_in_touch() {
    let (mut a, mut b) = (Store::new(A), Store::new(B));
    a.set(START, b"guest", b"allowed");
    a.delete(START + 1, b"guest");
    sync(&mut a, &mut b);
    a.synced(START + 2);
    assert!(!a.tidy(START + 29 * DAY, false), "too soon");
    a.synced(START + 29 * DAY);
    assert!(a.tidy(START + 31 * DAY, false));
    assert_ne!(a.root(), b.root());

    // A copy that never matched another keeps its deletions, unless it
    // has no one to match.
    let mut lonely = Store::new(C);
    lonely.delete(START, b"x");
    assert!(!lonely.tidy(START + 40 * DAY, false));
    assert!(lonely.tidy(START + 40 * DAY, true));
}

/// A device away for longer than deletions are remembered must not bring
/// back what was deleted while it was gone.
#[test]
fn a_device_back_after_months_brings_back_nothing_deleted() {
    let (mut a, mut b) = (Store::new(A), Store::new(B));
    a.set(START, b"old guest", b"allowed");
    a.set(START, b"porch", b"on");
    sync(&mut a, &mut b);
    a.synced(START + 1);
    b.synced(START + 1);

    // A goes away. B deletes, and in time forgets deleting.
    b.delete(START + DAY, b"old guest");
    b.synced(START + 60 * DAY); // it has other peers
    assert!(b.tidy(START + 60 * DAY, false));
    // A, away, makes a change of its own.
    a.set(START + 50 * DAY, b"note", b"written while away");

    let now = START + 61 * DAY;
    assert!(a.out_of_touch(now));
    assert!(!a.tidy(now, false), "an out-of-touch copy forgets nothing");
    a.rejoin(now);
    sync(&mut a, &mut b);
    assert_eq!(a.get(b"old guest"), None);
    assert_eq!(b.get(b"old guest"), None);
    assert_eq!(a.get(b"porch"), Some(&b"on"[..]));
    assert_eq!(b.get(b"note"), Some(&b"written while away"[..]));
    assert_eq!(a.root(), b.root());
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

    a.synced(START);

    let bytes = a.to_bytes();
    assert_eq!(bytes.len(), a.stored_len());
    let back = Store::from_bytes(Replica([1; 8]), &bytes).expect("reads back");
    assert_eq!(back.to_bytes(), bytes);
    assert_eq!(back.get(b"porch"), Some(&b"on at dusk"[..]));
    assert_eq!(back.get(b"path"), None);
    assert_eq!(back.root(), a.root());
    assert!(back.out_of_touch(START + 31 * DAY));

    // It carries on where it left off: its next change is later than any
    // it had seen.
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
        };
        assert_eq!(store.stored_len(), predicted);
    }
}

/// After a power cut a device's clock can be hours behind what it was.
#[test]
fn a_clock_that_went_back_does_not_put_a_copy_out_of_touch() {
    let mut a = Store::new(A);
    a.synced(START + DAY);
    assert!(!a.out_of_touch(START));
    assert!(!a.tidy(START, false));
    assert!(!a.out_of_touch(START + 29 * DAY));
    assert!(a.out_of_touch(START + 32 * DAY));
}
