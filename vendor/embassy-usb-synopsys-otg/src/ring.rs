//! Packets on their way from the interrupt handler to a task, one behind the other in memory
//! that is used in a circle. (Home Secure's addition: `vendor/README.md`.)
//!
//! One side only puts packets in, the other only takes them out. Each packet begins with a
//! word that says how long it is; one that does not fit before the end of the memory begins
//! at its start again.

use core::cell::UnsafeCell;

use portable_atomic::{AtomicBool, AtomicUsize, Ordering};

/// In place of a length: nothing more before the end.
const WRAP: u32 = u32::MAX;
/// With a length: this packet goes on with the last.
const MORE: u32 = 1 << 31;

pub(crate) struct Ring {
    words: UnsafeCell<*mut u32>,
    len: UnsafeCell<usize>,
    /// Where the next packet goes, and the next to be taken is. The same: there is none.
    head: AtomicUsize,
    tail: AtomicUsize,
    /// Something did not arrive, or had no room, since this was last asked.
    lost: AtomicBool,
    /// The next packet goes on with the last.
    more: AtomicBool,
    pub(crate) open: AtomicBool,
}

// SAFETY: the memory between `tail` and `head` belongs to who takes, the rest to who puts,
// and each moves only its own end, after it is done with the memory.
unsafe impl Sync for Ring {}
unsafe impl Send for Ring {}

impl Ring {
    pub(crate) const fn new() -> Self {
        Self {
            words: UnsafeCell::new(core::ptr::null_mut()),
            len: UnsafeCell::new(0),
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            lost: AtomicBool::new(false),
            more: AtomicBool::new(false),
            open: AtomicBool::new(false),
        }
    }

    /// # Safety
    /// The interrupt handler must not run meanwhile, and `memory` has to be left alone until
    /// after [`close`](Self::close).
    pub(crate) unsafe fn open(&self, memory: &mut [u32]) {
        unsafe {
            *self.words.get() = memory.as_mut_ptr();
            *self.len.get() = memory.len();
        }
        self.head.store(0, Ordering::Relaxed);
        self.tail.store(0, Ordering::Relaxed);
        self.lost.store(false, Ordering::Relaxed);
        self.more.store(false, Ordering::Relaxed);
        self.open.store(true, Ordering::Release);
    }

    /// The memory is not touched again, if the interrupt handler does not run meanwhile.
    pub(crate) fn close(&self) {
        self.open.store(false, Ordering::Release);
        unsafe {
            *self.words.get() = core::ptr::null_mut();
            *self.len.get() = 0;
        }
    }

    pub(crate) fn lose(&self) {
        self.lost.store(true, Ordering::Release);
    }

    pub(crate) fn next_is_first(&self) {
        self.more.store(false, Ordering::Relaxed);
    }

    pub(crate) fn has_lost(&self) -> bool {
        self.lost.swap(false, Ordering::AcqRel)
    }

    /// Puts a packet of so many bytes in, word by word as `next` gives them. Without room
    /// for it, `next` is called as often all the same, and the packet is lost.
    pub(crate) fn put(&self, bytes: usize, mut next: impl FnMut() -> u32) {
        let words = bytes.div_ceil(4);
        let more = if self.more.swap(true, Ordering::Relaxed) { MORE } else { 0 };
        let (memory, len) = unsafe { (*self.words.get(), *self.len.get()) };
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        // One word always stays free, so that full is not the same as empty.
        let at = if head >= tail {
            if head + words + 1 < len || (head + words + 1 == len && tail > 0) {
                Some(head)
            } else if words + 1 < tail {
                Some(0)
            } else {
                None
            }
        } else {
            (head + words + 1 < tail).then_some(head)
        };
        let Some(at) = at.filter(|_| !memory.is_null()) else {
            for _ in 0..words {
                next();
            }
            self.lose();
            return;
        };
        // SAFETY: from `at` on there is room for all of it before `tail` or the end, and
        // nobody else is there.
        unsafe {
            if at != head && head < len {
                memory.add(head).write(WRAP);
            }
            memory.add(at).write(bytes as u32 | more);
            for i in 0..words {
                memory.add(at + 1 + i).write(next());
            }
        }
        let end = at + 1 + words;
        self.head.store(if end == len { 0 } else { end }, Ordering::Release);
    }

    /// Shows the next packet to `with`: as words, how many bytes of them count, and whether
    /// it is the first of its time slot.
    pub(crate) fn take<R>(&self, with: impl FnOnce(&[u32], usize, bool) -> R) -> Option<R> {
        let (memory, len) = unsafe { (*self.words.get(), *self.len.get()) };
        let mut tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if memory.is_null() || tail == head {
            return None;
        }
        // SAFETY: between `tail` and `head` there are packets, which nobody else touches.
        let result = unsafe {
            if memory.add(tail).read() == WRAP {
                tail = 0;
                if head == 0 {
                    self.tail.store(0, Ordering::Release);
                    return None;
                }
            }
            let head = memory.add(tail).read();
            let bytes = (head & !MORE) as usize;
            let words = bytes.div_ceil(4);
            let packet = core::slice::from_raw_parts(memory.add(tail + 1), words);
            tail += 1 + words;
            with(packet, bytes, head & MORE == 0)
        };
        self.tail.store(if tail == len { 0 } else { tail }, Ordering::Release);
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// A packet whose bytes tell which it is.
    fn put(ring: &Ring, number: u32, bytes: usize) {
        if number % 3 == 0 {
            ring.next_is_first();
        }
        let mut word = 0u32;
        ring.put(bytes, || {
            word += 1;
            number * 1000 + word
        });
    }

    fn take(ring: &Ring) -> Option<(u32, usize)> {
        ring.take(|words, bytes, is_first| {
            assert_eq!(words.len(), bytes.div_ceil(4));
            let number = words.first().map_or(0, |word| word / 1000);
            assert!(is_first == (number % 3 == 0) || number == 1);
            for (i, word) in words.iter().enumerate() {
                assert_eq!(*word, number * 1000 + i as u32 + 1);
            }
            (number, bytes)
        })
    }

    #[test]
    fn packets_come_out_as_they_went_in() {
        for size in [8, 9, 13, 64, 300] {
            let mut memory = vec![0; size];
            let ring = Ring::new();
            unsafe { ring.open(&mut memory) };
            let (mut random, mut number) = (1u32, 0);
            let mut waiting: std::collections::VecDeque<(u32, usize)> = Default::default();
            let mut lost = 0;
            for _ in 0..200_000 {
                random = random.wrapping_mul(1_103_515_245).wrapping_add(12345);
                let r = random >> 16;
                if r % 5 < 3 {
                    number = number % 100_000 + 1;
                    let bytes = 1 + (r as usize / 5) % (size * 2);
                    put(&ring, number, bytes);
                    if ring.has_lost() {
                        lost += 1;
                    } else {
                        waiting.push_back((number, bytes));
                    }
                } else {
                    let got = take(&ring).or_else(|| take(&ring));
                    assert_eq!(got, waiting.pop_front());
                }
            }
            assert!(lost > 100 && lost < 110_000, "{size}: {lost}");
        }
    }

    #[test]
    fn it_works_between_two_threads() {
        let mut memory = vec![0; 200];
        let ring = Ring::new();
        unsafe { ring.open(&mut memory) };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for number in 1..=300_000 {
                    put(&ring, number, 1 + number as usize % 90);
                    if number % 64 == 0 {
                        std::thread::yield_now();
                    }
                }
            });
            let mut last = 0;
            let mut quiet = Vec::new();
            while last < 300_000 && quiet.len() < 3_000_000 {
                let Some((number, bytes)) = take(&ring) else {
                    quiet.push(());
                    if quiet.len() % 1000 == 0 {
                        std::thread::sleep(std::time::Duration::from_micros(50));
                    }
                    continue;
                };
                quiet.clear();
                assert!(number > last && bytes == 1 + number as usize % 90);
                last = number;
            }
            assert!(last > 1000);
        });
    }

    #[test]
    fn closed_it_takes_nothing() {
        let ring = Ring::new();
        put(&ring, 1, 8);
        assert!(ring.has_lost() && take(&ring).is_none());
        let mut memory = [0; 20];
        unsafe { ring.open(&mut memory) };
        put(&ring, 1, 8);
        ring.close();
        put(&ring, 2, 8);
        assert!(take(&ring).is_none());
        assert_eq!(memory[..3], [8, 1001, 1002]);
    }
}
