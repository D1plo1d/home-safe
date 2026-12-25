//! Setting up a new device through one that is near it.
//!
//! A person whose devices are set up already has a page connected to one of
//! them. The page gives it the sealed request it would otherwise play as sound
//! ([`RequestAsk::Introduce`](hs_proto::app::RequestAsk::Introduce)); it, and
//! the other devices of its cell, call that out by radio; the new device hears
//! it, does as it says, and calls the sealed answer back. Those between carry
//! two sealed frames and learn nothing from them.
//! `docs/protocols/provisioning.md` has what is sent.
//!
//! The devices that are set up are on a network, so their radios cannot leave its
//! channel. The new one goes looking ([`Device::visit`]).

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use embedded_quic::Instant;
use hs_crypto::identity::Fingerprint;
use hs_crypto::kdf::sha256;
use hs_proto::cluster::{self as proto, PeerMessageSay as Say};
use hs_provision::{MAX_REQUEST_FRAME_LEN, REPLY_FRAME_LEN};

use crate::cluster::peer_message;
use crate::near::EVERYONE;
use crate::provision::Via;
use crate::{Address, Device, Link, Shared};

/// The first byte of these packets, which nothing else sent by radio begins
/// with.
pub(crate) const FIRST: u8 = 1;
/// What the second byte says.
const REQUEST: u8 = 1;
const HEARD: u8 = 2;
const ANSWER: u8 = 3;
const GOT: u8 = 4;

/// How long the platform stays on a channel that [`Device::visit`] names, in
/// milliseconds.
pub const VISIT_MS: u64 = 120;
/// How often a new device goes to listen on another channel.
const VISIT_EVERY: u64 = 250;
/// How often the request is called out: twice in a visit. By those asked by
/// another device, half as often.
const CALL_EVERY: u64 = 50;
/// The same once the new device has it, until its answer comes.
const CALL_HEARD_EVERY: u64 = 500;
/// How often the others of the cell are asked to call too.
const PASS_EVERY: u64 = 1000;
/// It ends this long after it was last asked for.
const ASKED_WITHIN: u64 = 3000;
/// How often, and for how long, the answer is called out until somebody has it.
const ANSWER_EVERY: u64 = 50;
const ANSWER_FOR: u64 = 8000;

/// Which request a packet is about.
type Id = [u8; 4];

fn id_of(request: &[u8]) -> Id {
    first(&[b"home-safe/introduce/v1", request])
}

/// By which a device sees that a request is for it, without trying to open each.
fn hint_of(device: &Fingerprint, id: Id) -> [u8; 4] {
    first(&[b"home-safe/introduce-to/v1", &device.0, &id])
}

fn first(parts: &[&[u8]]) -> [u8; 4] {
    sha256(parts)[..4].try_into().expect("four bytes")
}

/// A request being called out for somebody.
pub(crate) struct Calling {
    id: Id,
    hint: [u8; 4],
    request: Vec<u8>,
    /// The device that asked for it. `None`: a page did.
    whose: Option<Fingerprint>,
    heard: bool,
    answer: Vec<u8>,
    /// All in milliseconds.
    asked: u64,
    call: u64,
    pass: u64,
}

/// How a request that is being called out is doing.
pub(crate) enum Progress<'a> {
    /// Another is: this one has to wait.
    Busy,
    /// Whether the new device has it, and its answer (empty: none yet).
    Going(bool, &'a [u8]),
}

/// Asked to call a request out, or asked again, which keeps it going.
pub(crate) fn ask<'a>(
    calling: &'a mut Option<Calling>,
    now: u64,
    hint: impl FnOnce(Id) -> [u8; 4],
    request: &[u8],
    whose: Option<Fingerprint>,
) -> Progress<'a> {
    let id = id_of(request);
    let live = |calling: &Calling| now < calling.asked + ASKED_WITHIN;
    match calling {
        // A page asking makes it this device's own.
        Some(same) if same.id == id => {
            if whose.is_none() {
                same.whose = None;
            }
            same.asked = now;
        }
        Some(other) if live(other) => return Progress::Busy,
        _ => {
            *calling = Some(Calling {
                id,
                hint: hint(id),
                request: request.to_vec(),
                whose,
                heard: false,
                answer: Vec::new(),
                asked: now,
                call: now,
                pass: now,
            });
        }
    }
    let calling = calling.as_ref().expect("it is there now");
    Progress::Going(calling.heard, &calling.answer)
}

/// The page asks for it: see [`ask`].
pub(crate) fn ask_for<'a>(
    shared: &'a mut Shared,
    device: &Fingerprint,
    request: &[u8],
) -> Option<Progress<'a>> {
    let fits = !request.is_empty() && request.len() <= MAX_REQUEST_FRAME_LEN;
    fits.then(|| {
        let hint = |id| hint_of(device, id);
        ask(&mut shared.calling, shared.now_ms, hint, request, None)
    })
}

/// What a new device knows of a request that reached it this way.
#[derive(Default)]
pub(crate) struct Taken {
    id: Option<Id>,
    /// The channel it came on, if the radio was only visiting it.
    channel: Option<u8>,
    /// The channel the radio is visiting, and until when.
    visiting: Option<(u8, u64)>,
    next_visit: u64,
    turn: usize,
    answer: Option<Vec<u8>>,
    answer_until: u64,
    next_answer: u64,
    /// To be sent at once.
    out: VecDeque<[u8; 6]>,
}

fn short(what: u8, id: Id) -> [u8; 6] {
    [FIRST, what, id[0], id[1], id[2], id[3]]
}

impl<A: Address> Device<A> {
    /// The channel the radio has to go and listen on now, for
    /// [`VISIT_MS`], while it otherwise stays where the device's own Wi-Fi is;
    /// what [`Device::poll_udp`] gives for a radio meanwhile is to be sent on
    /// that channel. To be asked for often (every 20 ms or so) while the device is on no
    /// network and is not joining one. `channels` are those the radio can
    /// go to.
    ///
    /// This is how a device that is being set up hears one that is on the
    /// owner's network. It stays where it is while a phone is connected to it.
    pub fn visit(&mut self, now: Instant, channels: &[u8]) -> Option<u8> {
        let ms = now.as_micros() / 1000;
        self.shared.now_ms = ms;
        let answering = self.taken.answer.is_some() && ms < self.taken.answer_until;
        if !self.shared.radio
            || self.shared.reachable.is_some()
            || matches!(self.link, Link::Joining)
            || !self.slots.is_empty()
            || !(self.listening || answering)
            || ms < self.taken.next_visit
        {
            return None;
        }
        let taken = &mut self.taken;
        let channel = if answering {
            taken.channel?
        } else {
            let channel = *channels.get(taken.turn % channels.len().max(1))?;
            taken.turn = taken.turn.wrapping_add(1);
            channel
        };
        taken.next_visit = ms + VISIT_EVERY;
        taken.visiting = Some((channel, ms + VISIT_MS));
        Some(channel)
    }

    /// A packet of this kind arrived by radio.
    pub(crate) fn introduction(&mut self, now: Instant, packet: &[u8]) {
        let ms = now.as_micros() / 1000;
        let Some((&[_, what, ref id @ ..], rest)) = packet.split_first_chunk::<6>() else {
            return;
        };
        let id: Id = *id;
        match what {
            REQUEST => self.called(now, id, rest),
            GOT => {
                if self.taken.id == Some(id) {
                    self.taken.answer_until = 0;
                }
            }
            _ => {
                let Some(calling) = &mut self.shared.calling else {
                    return;
                };
                if calling.id != id {
                    return;
                }
                let before = (calling.heard, !calling.answer.is_empty());
                calling.heard = true;
                if what == ANSWER && rest.len() == REPLY_FRAME_LEN {
                    calling.answer = rest.to_vec();
                    self.taken.out.push_back(short(GOT, id));
                }
                calling.call = calling.call.max(ms + CALL_HEARD_EVERY);
                // Tell the one that asked.
                if before != (true, !calling.answer.is_empty()) {
                    self.tell_asker();
                }
            }
        }
    }

    fn tell_asker(&mut self) {
        let Some(calling) = &self.shared.calling else {
            return;
        };
        if let Some(asker) = calling.whose
            && calling.heard
        {
            let message = peer_message(Say::Introduced(proto::Introduced {
                id: &calling.id,
                answer: &calling.answer,
            }));
            self.cluster.send(&asker, &message);
        }
    }

    /// Another device is calling a request out. It may be for this one.
    fn called(&mut self, now: Instant, id: Id, rest: &[u8]) {
        let ms = now.as_micros() / 1000;
        let taken = &mut self.taken;
        if taken.id == Some(id) {
            // It did not hear that this one has it, or the answer.
            taken.out.clear();
            taken.out.push_back(short(HEARD, id));
            if taken.answer.is_some() && ms >= taken.answer_until {
                taken.answer_until = ms + ANSWER_EVERY;
                taken.next_answer = ms;
            }
            return;
        }
        let Some((hint, request)) = rest.split_first_chunk::<4>() else {
            return;
        };
        if !self.listening
            || self.provisioning.pending.is_some()
            || *hint != hint_of(&self.shared.fingerprint, id)
            || id != id_of(request)
        {
            return;
        }
        let Some((request, sealer)) = self.provisioning.open(&self.secrets, request) else {
            return;
        };
        self.taken.id = Some(id);
        self.taken.answer = None;
        self.taken.channel = self
            .taken
            .visiting
            .filter(|(_, until)| ms < *until)
            .map(|(channel, _)| channel);
        self.taken.out.push_back(short(HEARD, id));
        self.stumbled = None;
        self.take_request(now, request, sealer, Via::Radio);
    }

    /// The next packet of this kind to send, to everyone in reach.
    pub(crate) fn poll_introduction(&mut self, now: Instant, out: &mut [u8]) -> Option<(usize, A)> {
        let ms = now.as_micros() / 1000;
        let everyone = A::from_radio(EVERYONE)?;
        let mut put = |parts: &[&[u8]]| {
            let mut n = 0;
            for part in parts {
                out.get_mut(n..n + part.len())?.copy_from_slice(part);
                n += part.len();
            }
            Some((n, everyone))
        };
        if let Some(short) = self.taken.out.pop_front() {
            return put(&[&short]);
        }
        // The answer of a device that has just been set up.
        let taken = &mut self.taken;
        if let Some(answer) = self.provisioning.radio_answer.take() {
            taken.answer = Some(answer);
            taken.answer_until = ms + ANSWER_FOR;
            taken.next_answer = ms;
            taken.next_visit = ms;
        }
        // Where the others are: on this network, or on the channel it left.
        let there = self.shared.reachable.is_some()
            || taken.channel.is_none()
            || taken.visiting.is_some_and(|(_, until)| ms < until);
        if let (Some(answer), Some(id)) = (&taken.answer, taken.id)
            && there
            && ms < taken.answer_until
            && ms >= taken.next_answer
        {
            taken.next_answer = ms + ANSWER_EVERY;
            return put(&[&short(ANSWER, id), answer]);
        }
        // A request somebody asked to be called out.
        let calling = self.shared.calling.as_mut()?;
        if ms >= calling.asked + ASKED_WITHIN {
            self.shared.calling = None;
            return None;
        }
        if !calling.answer.is_empty() {
            return None;
        }
        if calling.whose.is_none() && ms >= calling.pass {
            calling.pass = ms + PASS_EVERY;
            let message = peer_message(Say::Introduce(proto::Introduce {
                hint: &calling.hint,
                request: &calling.request,
            }));
            for peer in &self.shared.peers_up {
                if self.shared.fleet.as_ref().is_some_and(|f| f.in_cell(peer)) {
                    self.cluster.send(peer, &message);
                }
            }
        }
        if ms < calling.call || !self.shared.radio || self.shared.state.radio_off {
            return None;
        }
        calling.call = ms
            + match (calling.heard, calling.whose) {
                (true, _) => CALL_HEARD_EVERY,
                (false, None) => CALL_EVERY,
                (false, Some(_)) => 2 * CALL_EVERY,
            };
        put(&[&short(REQUEST, calling.id), &calling.hint, &calling.request])
    }

    /// Another device of the cell asks this one to call a request out too.
    pub(crate) fn asked_by(&mut self, peer: Fingerprint, hint: [u8; 4], request: &[u8]) {
        if !self.shared.radio
            || self.shared.state.radio_off
            || request.is_empty()
            || request.len() > MAX_REQUEST_FRAME_LEN
        {
            return;
        }
        let now = self.shared.now_ms;
        ask(&mut self.shared.calling, now, |_| hint, request, Some(peer));
        // It may not have heard what became of it.
        self.tell_asker();
    }

    /// One that was asked says what became of it.
    pub(crate) fn told_by(&mut self, id: Id, answer: &[u8]) {
        if let Some(calling) = &mut self.shared.calling
            && calling.id == id
        {
            calling.heard = true;
            if answer.len() == REPLY_FRAME_LEN {
                calling.answer = answer.to_vec();
            }
        }
    }

    /// When [`Device::poll_udp`] next has something of this to send.
    pub(crate) fn introduction_due(&self) -> Option<Instant> {
        let taken = &self.taken;
        let answer = (taken.answer.is_some() && taken.next_answer < taken.answer_until)
            .then_some(taken.next_answer);
        let calling = self.shared.calling.as_ref();
        let call = calling
            .filter(|calling| calling.answer.is_empty())
            .map(|calling| calling.call.min(calling.asked + ASKED_WITHIN));
        let next = answer.into_iter().chain(call).min()?;
        Some(Instant::from_micros(next * 1000))
    }
}
