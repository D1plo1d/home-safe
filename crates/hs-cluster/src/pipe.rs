//! Messages of any size between two devices, in order, each once, over packets that
//! get lost: what [`crate::ledger`] needs under it.
//!
//! One of the two *dials*: which one is settled between them beforehand, by their
//! names, say. Each end has a number, a new one whenever it begins anew, and every
//! packet says from which and to which it is. So when one of them has restarted, the
//! other notices, and both begin anew: [`Event::Linked`]. What was under way before
//! may have arrived or not.
//!
//! ```text
//! packet = from[4] ‖ to[4] ‖ next expected[4] ‖ number[4] ‖ flags[1] ‖ bytes
//! flags  = 1: carries bytes, 2: they are the last of a message
//! ```
//!
//! The one that dials sends `to = 0` until it is answered. The other one does too, to say
//! that it does not know who that is, and from its start until it is dialled: the one
//! that dials may have nothing to send, and not know that it has to begin anew. A few packets are under way at a time; if one
//! is lost, all from there on are sent again.
//!
//! No I/O, no clock and nothing secret: the packets are to go through something that
//! seals them.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// Bytes before those of the message.
pub const HEAD: usize = 17;
/// Packets under way at most.
const WINDOW: usize = 4;
/// The longest message.
pub const MAX_MESSAGE: usize = 60_000;
/// How long to wait before sending again, in milliseconds, at first and at most.
const AGAIN: u64 = 300;
const AGAIN_MOST: u64 = 3_000;
const DATA: u8 = 1;
const LAST: u8 = 2;

/// What came of a packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The two begin anew.
    Linked,
    /// A message.
    Message(Vec<u8>),
}

/// One end.
pub struct Pipe {
    dials: bool,
    /// Bytes of a message in a packet.
    part: usize,
    mine: u32,
    theirs: Option<u32>,
    /// Messages to send, and how much of the first is under way.
    queue: VecDeque<Vec<u8>>,
    taken: usize,
    /// Packets under way, the first of them number `base`, `sent` of them sent since
    /// something was last missing.
    flight: VecDeque<(u8, Vec<u8>)>,
    base: u32,
    sent: usize,
    wait: u64,
    again_at: u64,
    /// The number of the next packet to come, and the message so far.
    expected: u32,
    partial: Vec<u8>,
    /// It has something to answer, or does not know who asks.
    owes: bool,
    lost: bool,
}

impl Pipe {
    /// `packet`: the most bytes in one. `number`: a random one.
    pub fn new(dials: bool, packet: usize, number: u32) -> Self {
        Self {
            dials,
            part: packet - HEAD,
            mine: number.max(1),
            theirs: None,
            queue: VecDeque::new(),
            taken: 0,
            flight: VecDeque::new(),
            base: 0,
            sent: 0,
            wait: AGAIN,
            again_at: 0,
            expected: 0,
            partial: Vec::new(),
            owes: false,
            lost: false,
        }
    }

    fn anew(&mut self, number: u32, theirs: Option<u32>) {
        *self = Self::new(self.dials, self.part + HEAD, number);
        self.theirs = theirs;
    }

    /// Whether there is another end, and nothing waits to be sent.
    pub fn is_idle(&self) -> bool {
        self.theirs.is_some() && self.queue.is_empty()
    }

    /// Sends a message. Whatever is given before [`Event::Linked`] is lost.
    pub fn push(&mut self, message: Vec<u8>) {
        if self.theirs.is_some() && !message.is_empty() {
            self.queue.push_back(message);
        }
    }

    /// Takes a packet. `number`: a random one, in case it is to begin anew.
    pub fn receive(&mut self, packet: &[u8], number: u32, mut each: impl FnMut(Event)) {
        let Some((head, bytes)) = packet.split_first_chunk::<HEAD>() else {
            return;
        };
        let word = |at: usize| u32::from_be_bytes(head[at..at + 4].try_into().expect("four"));
        let (from, to) = (word(0), word(4));
        let known = self.theirs == Some(from);
        if self.dials {
            match self.theirs {
                None if to == self.mine => {
                    self.theirs = Some(from);
                    each(Event::Linked);
                }
                Some(_) if to == self.mine && known => {}
                // It has begun anew, and does not know this one.
                Some(_) if (to == self.mine || to == 0) && !known => {
                    self.anew(number, None);
                    return;
                }
                _ => return,
            }
        } else if to == 0 {
            if !known {
                let mine = match self.theirs {
                    None => self.mine,
                    Some(_) => number,
                };
                self.anew(mine, Some(from));
                each(Event::Linked);
            }
            self.owes = true;
            return;
        } else if to != self.mine || !known {
            self.lost = true;
            return;
        }
        // The other end has everything before this one.
        let done = word(8).wrapping_sub(self.base) as usize;
        if done > 0 && done <= self.flight.len() {
            self.flight.drain(..done);
            self.base = word(8);
            self.sent = self.sent.saturating_sub(done);
            self.wait = AGAIN;
            self.again_at = 0;
        }
        let flags = head[16];
        if flags & DATA == 0 {
            return;
        }
        self.owes = true;
        if word(12) != self.expected {
            return;
        }
        self.expected = self.expected.wrapping_add(1);
        self.partial.extend_from_slice(bytes);
        if flags & LAST != 0 {
            each(Event::Message(core::mem::take(&mut self.partial)));
        } else if self.partial.len() > MAX_MESSAGE {
            // Nobody says that much.
            self.partial = Vec::new();
        }
    }

    fn packet(&self, to: u32, number: u32, flags: u8, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEAD + bytes.len());
        for word in [self.mine, to, self.expected, number] {
            out.extend_from_slice(&word.to_be_bytes());
        }
        out.push(flags);
        out.extend_from_slice(bytes);
        out
    }

    /// The next packet to send, if it is time for one.
    pub fn poll(&mut self, now_millis: u64) -> Option<Vec<u8>> {
        if core::mem::take(&mut self.lost) {
            return Some(self.packet(0, 0, 0, &[]));
        }
        let Some(theirs) = self.theirs else {
            if now_millis < self.again_at {
                return None;
            }
            self.again_at = now_millis + self.wait;
            self.wait = (self.wait * 2).min(AGAIN_MOST);
            return Some(self.packet(0, 0, 0, &[]));
        };
        while self.flight.len() < WINDOW
            && let Some(message) = self.queue.front()
        {
            let end = message.len().min(self.taken + self.part);
            let last = if end == message.len() { LAST } else { 0 };
            let part = message[self.taken..end].to_vec();
            self.flight.push_back((DATA | last, part));
            self.taken = end;
            if last != 0 {
                self.queue.pop_front();
                self.taken = 0;
            }
        }
        if !self.flight.is_empty() && self.sent > 0 && now_millis >= self.again_at {
            if self.again_at > 0 {
                self.sent = 0;
                self.wait = (self.wait * 2).min(AGAIN_MOST);
            }
            self.again_at = now_millis + self.wait;
        }
        if let Some((flags, bytes)) = self.flight.get(self.sent) {
            let number = self.base.wrapping_add(self.sent as u32);
            let packet = self.packet(theirs, number, *flags, bytes);
            if self.sent == 0 {
                self.again_at = now_millis + self.wait;
            }
            self.sent += 1;
            self.owes = false;
            return Some(packet);
        }
        core::mem::take(&mut self.owes).then(|| self.packet(theirs, 0, 0, &[]))
    }

    /// When to call [`Pipe::poll`] next, if nothing arrives.
    pub fn next_due(&self) -> u64 {
        let to_send = self.sent < self.flight.len()
            || !self.queue.is_empty() && self.flight.len() < WINDOW
            || self.owes && self.theirs.is_some();
        if self.lost || to_send {
            0
        } else if self.theirs.is_none() || !self.flight.is_empty() {
            self.again_at
        } else {
            u64::MAX
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;

    use super::*;

    /// Messages, and how many of them have come.
    type Sent = (Vec<Vec<u8>>, usize);

    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, below: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005) + 1;
            (self.0 >> 33) % below
        }
    }

    /// Neither has anything to say. That one of them has restarted they notice all the
    /// same.
    #[test]
    fn an_end_that_restarts_is_dialled_though_nobody_has_anything_to_send() {
        for restarts in 0..2 {
            for lost in 0..4 {
                let mut ends = [Pipe::new(true, 60, 11), Pipe::new(false, 60, 12)];
                let mut linked = [0; 2];
                let mut sent = 0;
                for now in (0..20_000).step_by(20) {
                    if now == 10_000 {
                        assert_eq!(linked, [1, 1]);
                        assert!(ends.iter().all(|end| end.next_due() > now));
                        ends[restarts] = Pipe::new(restarts == 0, 60, 13);
                        sent = 0;
                    }
                    for i in 0..2 {
                        while let Some(packet) = ends[i].poll(now) {
                            sent += 1;
                            if now < 10_000 || sent > lost {
                                let number = 100 + now as u32;
                                ends[1 - i].receive(&packet, number, |event| {
                                    linked[1 - i] += u32::from(event == Event::Linked);
                                });
                            }
                        }
                    }
                }
                assert_eq!(linked, [2, 2], "{restarts} {lost}");
                assert!(
                    ends[0].theirs == Some(ends[1].mine) && ends[1].theirs == Some(ends[0].mine)
                );
                assert!(sent < 40, "it goes quiet again: {sent}");
            }
        }
    }

    /// Two ends, messages both ways, a network that loses, delays and doubles, and
    /// ends that restart: between two times that they link, the messages that arrive
    /// are the first of those sent, in order.
    #[test]
    fn messages_arrive_in_order_or_both_ends_begin_anew() {
        let mut arrived = 0;
        for run in 0..2000u64 {
            let mut dice = Dice(run * 2 + 1);
            let restarts = run % 3 == 0;
            let mut ends = [Pipe::new(true, 60, 11), Pipe::new(false, 60, 12)];
            let mut number = 100;
            // What was sent from which number to which, and how much of it has come.
            let mut sent: BTreeMap<(u32, u32), Sent> = BTreeMap::new();
            let mut air: Vec<(u64, usize, Vec<u8>)> = Vec::new();
            for now in (0..60_000).step_by(20) {
                let calm = now > 40_000;
                if restarts && !calm && dice.roll(200) == 0 {
                    let i = dice.roll(2) as usize;
                    number += 1;
                    ends[i] = Pipe::new(i == 0, 60, number);
                }
                let mut i = 0;
                while i < air.len() {
                    if air[i].0 > now {
                        i += 1;
                        continue;
                    }
                    let (_, to, packet) = air.remove(i);
                    number += 1;
                    let mut events = Vec::new();
                    ends[to].receive(&packet, number, |event| events.push(event));
                    let link = (ends[to].theirs.unwrap_or(0), ends[to].mine);
                    for event in events {
                        if let Event::Message(message) = event {
                            let (sent, come) = sent.get_mut(&link).unwrap();
                            assert_eq!(message, sent[*come], "run {run}");
                            *come += 1;
                            arrived += 1;
                        }
                    }
                }
                for (i, end) in ends.iter_mut().enumerate() {
                    if end.is_idle() && dice.roll(10) == 0 {
                        let len = 1 + dice.roll(400) as usize;
                        let message = alloc::vec![dice.roll(256) as u8; len];
                        let link = (end.mine, end.theirs.unwrap());
                        sent.entry(link).or_default().0.push(message.clone());
                        end.push(message);
                    }
                    if end.next_due() > now {
                        assert_eq!(end.poll(now), None);
                    }
                    while let Some(packet) = end.poll(now) {
                        let copies = match dice.roll(20) {
                            _ if calm => 1,
                            0..3 => 0,
                            3 => 2,
                            _ => 1,
                        };
                        for _ in 0..copies {
                            let late = if calm { 20 } else { 10 + dice.roll(150) };
                            air.push((now + late, 1 - i, packet.clone()));
                        }
                    }
                }
            }
            // All that was sent since is there, or on its way.
            let [one, two] = &ends;
            assert_eq!((one.theirs, two.theirs), (Some(two.mine), Some(one.mine)));
            for link in [(one.mine, two.mine), (two.mine, one.mine)] {
                let (sent, come) = &sent[&link];
                assert!(come + 3 >= sent.len(), "run {run}");
            }
        }
        assert!(arrived > 250_000, "{arrived}");
    }
}
