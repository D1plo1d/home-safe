//! Reaching devices by radio alone, with no network between them.
//!
//! Devices of a cell talk over the owner's network. When that is gone, or one
//! of them is out of its reach, they go on by radio: the platform sends what is
//! for a radio's address ([`Address::radio`](crate::Address::radio)) straight to
//! that radio (on Espressif's chips over ESP-NOW), and hands what arrives that
//! way to [`Device::handle_udp`](crate::Device::handle_udp) as from there. It is
//! one more kind of address and nothing else: the handshake, the sealed packets
//! and all that is in them are the same, so nothing here is trusted with
//! anything. `docs/protocols/nearby.md` has the whole of it.
//!
//! The one thing radios have to agree on is the channel. A device on a network
//! is on its access point's and stays there. One that is off it goes looking
//! (`Tuner`).

use embedded_quic::Instant;

/// The radio address that is every device in reach.
pub const EVERYONE: [u8; 6] = [0xff; 6];

/// The most bytes in one packet by radio: what ESP-NOW carries in its second
/// version. Everything the device core sends is shorter.
pub const MAX_PACKET: usize = 1470;

/// The channels where a device looks for others: those anyone may send on
/// anywhere.
const CHANNELS: u8 = 11;
/// Where devices that know of no channel meet.
const MEETING: u8 = 6;
/// How long a device listens on a channel before it tries the next.
const DWELL: u64 = 400_000;
/// While some of the cell are missing, a device that has met others goes to look
/// on another channel for one such stay this often: at first, and at most.
const AWAY_FIRST: u64 = 4_000_000;
const AWAY_EVERY: u64 = 15_000_000;

/// What a device knows of the others when it chooses a channel.
#[derive(Clone, Copy, Default)]
pub(crate) struct Met {
    /// Of those heard by radio lately, the one that the others go by, and the
    /// channel it was on.
    pub(crate) anchor: Option<u8>,
    /// They go by this device: none of those it has met ranks before it.
    pub(crate) me: bool,
    /// Some of the cell are not heard from.
    pub(crate) missing: bool,
    /// Keys are being agreed on by radio at this moment.
    pub(crate) busy: bool,
}

/// Which channel to be on while there is no network to say.
///
/// **Alone**, a device spends half of the time on the channel the network was
/// on: the others were on it too, and those that have not lost it still are.
/// The other half goes to channels picked at random, in no order that two
/// devices could share, or they would follow one another around and never meet.
///
/// **Once it has met others**, it stays, and all of them go by one: a device
/// that is on the network, which cannot move, or else the one with the lowest
/// identity. Those that do not go by themselves look on the other channels in
/// turn, for a moment at a time, while anyone is missing. Without that a cell
/// can come to rest as two groups on two channels, each content.
pub(crate) struct Tuner {
    home: u8,
    at: u8,
    since: Option<Instant>,
    step: u32,
    draw: u32,
    /// Where it stays, having met others.
    hold: Option<u8>,
    /// It is off looking.
    away: bool,
    next_away: Instant,
    /// How often it has been.
    been: u32,
}

impl Tuner {
    pub(crate) fn new(seed: [u8; 4]) -> Self {
        Self {
            home: MEETING,
            at: MEETING,
            since: None,
            step: 0,
            draw: u32::from_le_bytes(seed) | 1,
            hold: None,
            away: false,
            next_away: Instant::from_micros(0),
            been: 0,
        }
    }

    /// The channel the network was on.
    pub(crate) fn home(&self) -> u8 {
        self.home
    }

    /// The device is on a network, on this channel.
    pub(crate) fn on(&mut self, channel: u8) {
        self.home = channel;
        self.at = channel;
        self.since = None;
        self.hold = None;
        self.away = false;
    }

    /// Where to be now, and whether to call for the others there: it has just
    /// come.
    pub(crate) fn tune(&mut self, now: Instant, met: Met) -> (u8, bool) {
        let Some(since) = self.since else {
            (self.since, self.at, self.step) = (Some(now), self.home, 0);
            return (self.at, true);
        };
        let stayed = now.as_micros() >= since.as_micros() + DWELL;
        let Some(anchor) = met.anchor else {
            self.hold = None;
            self.away = false;
            if met.busy || !stayed {
                return (self.at, false);
            }
            self.step = self.step.wrapping_add(1);
            let to = if self.step.is_multiple_of(2) {
                self.home
            } else {
                1 + (self.random() % u32::from(CHANNELS)) as u8
            };
            return self.go(now, to);
        };
        let hold = match self.hold {
            Some(hold) if met.me => hold,
            _ => anchor,
        };
        if self.hold != Some(hold) {
            self.hold = Some(hold);
            self.away = false;
            self.been = 0;
            self.next_away = now.add_us(AWAY_FIRST);
            return self.go(now, hold);
        }
        if self.away {
            if met.busy || !stayed {
                return (self.at, false);
            }
            self.away = false;
            self.at = hold;
            return (hold, false);
        }
        if !met.missing {
            self.been = 0;
            self.next_away = now.add_us(AWAY_FIRST);
        }
        if met.me || met.busy || now.as_micros() < self.next_away.as_micros() {
            return (hold, false);
        }
        self.away = true;
        let wait = (AWAY_FIRST << self.been.min(4)).min(AWAY_EVERY);
        // Not in step with the others.
        let jitter = u64::from(self.random()) % (wait / 4);
        self.next_away = now.add_us(wait + jitter);
        // The network's channel first, then each in turn.
        let to = match self.been {
            0 if self.home != hold => self.home,
            _ => {
                let next = 1 + (self.step % u32::from(CHANNELS)) as u8;
                self.step = self.step.wrapping_add(1 + u32::from(next == hold));
                if next == hold {
                    1 + next % CHANNELS
                } else {
                    next
                }
            }
        };
        self.been = self.been.saturating_add(1);
        self.go(now, to)
    }

    fn go(&mut self, now: Instant, to: u8) -> (u8, bool) {
        self.since = Some(now);
        self.at = to;
        (to, true)
    }

    fn random(&mut self) -> u32 {
        // xorshift32
        self.draw ^= self.draw << 13;
        self.draw ^= self.draw >> 17;
        self.draw ^= self.draw << 5;
        self.draw
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOBODY: Met = Met {
        anchor: None,
        me: false,
        missing: true,
        busy: false,
    };

    fn at(ms: u64) -> Instant {
        Instant::from_micros(ms * 1000)
    }

    #[test]
    fn alone_it_is_home_half_of_the_time_and_everywhere_else_in_turn() {
        let mut tuner = Tuner::new([1, 2, 3, 4]);
        tuner.on(9);
        let mut heard = [0u32; 12];
        for ms in (0..80_000).step_by(20) {
            let (channel, _) = tuner.tune(at(ms), NOBODY);
            heard[usize::from(channel)] += 1;
        }
        let all: u32 = heard.iter().sum();
        assert!((45..65).contains(&(100 * heard[9] / all)), "{heard:?}");
        assert!(heard[1..].iter().all(|&n| n > 0), "{heard:?}");
        assert_eq!(heard[0], 0);
    }

    #[test]
    fn it_stays_while_keys_are_agreed_on() {
        let mut tuner = Tuner::new([9; 4]);
        assert_eq!(tuner.tune(at(0), NOBODY), (MEETING, true));
        let busy = Met {
            busy: true,
            ..NOBODY
        };
        for ms in (20..9_000).step_by(20) {
            assert_eq!(tuner.tune(at(ms), busy), (MEETING, false));
        }
        assert!(tuner.tune(at(9_000), NOBODY).1);
    }

    #[test]
    fn it_goes_by_the_anchor_and_looks_for_the_rest_everywhere() {
        let mut tuner = Tuner::new([9; 4]);
        tuner.on(4);
        let met = Met {
            anchor: Some(8),
            ..NOBODY
        };
        let (mut seen, mut there) = ([false; 12], 0);
        for ms in (0..240_000).step_by(20) {
            let (channel, _) = tuner.tune(at(ms), met);
            seen[usize::from(channel)] = true;
            there += u32::from(channel == 8);
        }
        assert!(seen[1..].iter().all(|&seen| seen), "{seen:?}");
        // And is where it can be reached nearly all of the time.
        assert!(there > 12_000 * 95 / 100, "{there}");
        // With nobody missing, always.
        let all = Met {
            missing: false,
            ..met
        };
        for ms in (241_000..300_000).step_by(20) {
            assert_eq!(tuner.tune(at(ms), all).0, 8);
        }
        // The one the others go by does not move, whoever is missing.
        let mut tuner = Tuner::new([9; 4]);
        let me = Met { me: true, ..met };
        for ms in (40..60_000).step_by(20) {
            assert_eq!(tuner.tune(at(ms), me).0 == 8, ms > 40);
        }
    }

    #[test]
    fn two_that_know_different_channels_meet_within_seconds() {
        // Started at any moment, with any luck.
        let mut longest = 0;
        for seed in 0..200u8 {
            let mut a = Tuner::new([seed, 1, 2, 3]);
            let mut b = Tuner::new([3, seed, 77, 1]);
            a.on(1);
            b.on(11);
            let offset = u64::from(seed) * 7 % 400;
            let met = (0..600_000).step_by(20).find(|&ms| {
                let (on_a, a_came) = a.tune(at(ms), NOBODY);
                let (on_b, b_came) = b.tune(at(ms + offset), NOBODY);
                // One calls as it arrives, and the other is there.
                on_a == on_b && (a_came || b_came)
            });
            longest = longest.max(met.expect("they meet"));
        }
        assert!(longest < 60_000, "{longest} ms");
    }
}
