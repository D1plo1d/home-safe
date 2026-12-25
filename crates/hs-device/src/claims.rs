//! Jobs a cell hands out exactly once: the cell's leader decides, and a
//! majority of the cell confirms.
//!
//! A job is a key `job/<id>` in the cell's jobs scope. Only the leader
//! writes it, and it stamps each write with its term (the term times 2²⁴,
//! plus a count), so a later leader's writes always win over an earlier
//! one's, whatever the clocks say. A write counts once a majority of the
//! cell holds it: each device that receives a change to a job tells the
//! leader so ([`crate::cluster`], message `09`). Until then the answer to a
//! request is "not yet", and the one who asked asks again.
//!
//! A new leader first compares jobs with a majority of the cell; any two
//! majorities share a device, so it then holds every write that counted.
//! A write it holds from an earlier term may never have reached a majority,
//! so it does not count until the new leader has written it again.
//!
//! A claim is a lease: it lapses [`LEASE_MILLIS`] after it was made or last
//! renewed, and the job is open again.
//!
//! ```text
//! value = state[1] ‖ holder[32] ‖ lease until[8] ‖ data
//! state = 00 open, 01 claimed, 02 done
//! ```

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use hs_crypto::identity::Fingerprint;

use crate::cluster::CLAIMS;
use crate::{Action, Shared};

/// How long a claim lasts unless renewed, in milliseconds.
pub const LEASE_MILLIS: u64 = 30_000;
/// A write not confirmed within this long is given up; asking again
/// writes it again.
const PENDING_FOR_MILLIS: u64 = 10_000;
/// Confirmed writes remembered, at most.
const COMMITTED_AT_MOST: usize = 64;
/// The longest job id.
pub const MAX_JOB_ID: usize = 56;

const OPEN: u8 = 0;
const CLAIMED: u8 = 1;
const DONE: u8 = 2;
const HEAD: usize = 1 + 32 + 8;

struct Pending {
    key: Vec<u8>,
    time: u64,
    holders: Vec<Fingerprint>,
    since: u64,
}

/// The leader's side of the jobs.
#[derive(Default)]
pub(crate) struct Claims {
    /// The term the rest belongs to.
    term: u64,
    leading: bool,
    /// Cell peers whose jobs matched this device's since it began to lead.
    caught_up: Vec<Fingerprint>,
    pending: Vec<Pending>,
    committed: VecDeque<(Vec<u8>, u64)>,
}

/// What a job's value says.
pub(crate) struct Job<'a> {
    pub state: u8,
    pub holder: Fingerprint,
    pub lease: u64,
    pub data: &'a [u8],
}

pub(crate) fn read(value: &[u8]) -> Option<Job<'_>> {
    let (head, data) = value.split_at_checked(HEAD)?;
    Some(Job {
        state: head[0],
        holder: Fingerprint(head[1..33].try_into().ok()?),
        lease: u64::from_be_bytes(head[33..41].try_into().ok()?),
        data,
    })
}

fn value(state: u8, holder: &Fingerprint, lease: u64, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEAD + data.len());
    out.push(state);
    out.extend_from_slice(&holder.0);
    out.extend_from_slice(&lease.to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// Whether this device and these [`others` that decide](decides) are more than half:
/// of the cell's roster, a device with none being a cell of one; or of those that its
/// machines' records rest on, which can be fewer if an admin said that some go on without
/// the others, and of which one of two has two votes.
fn is_enough(shared: &Shared, others: &[Fingerprint]) -> bool {
    #[cfg(feature = "records")]
    if let Some(enough) = shared.records.is_enough(others) {
        return enough;
    }
    let Some(roster) = shared.fleet.as_ref().and_then(|f| f.roster.as_ref()) else {
        return true;
    };
    // Who only helps the others decides nothing, whatever it holds.
    let me = crate::replica(&shared.fingerprint);
    !roster.helpers.contains(&me) && (others.len() + 1) * 2 > roster.deciders().count()
}

fn decides(shared: &Shared, peer: &Fingerprint) -> bool {
    #[cfg(feature = "records")]
    if let Some(voters) = shared.records.voters() {
        return voters.contains(&crate::replica(peer));
    }
    shared.fleet.as_ref().is_some_and(|f| f.decides(peer))
}

/// What to do with a job.
#[derive(Clone, Copy)]
pub(crate) enum What<'a> {
    /// Post it, with this in it.
    Post(&'a [u8]),
    /// Claim it for whoever asks.
    Claim,
    /// Renew the lease.
    Renew,
    /// It is done.
    Done,
    /// Give it back.
    Release,
}

/// How it went.
pub(crate) enum Answer {
    /// Done, and confirmed; and until when the lease is, if there is one.
    Ok(Option<u64>),
    /// Not this device: ask the leader (if one is known).
    NotLeader,
    /// Someone else has it, or it is done: its value.
    Taken(Vec<u8>),
    /// Written, or about to be; ask again shortly.
    NotYet,
    /// No such job.
    NotFound,
}

impl Claims {
    /// Keeps up with the election, and notes peers whose jobs match.
    /// Returns whether this device has just begun to lead, so that it
    /// should compare jobs with every peer at once.
    pub(crate) fn tend(&mut self, shared: &Shared, matched: Vec<Fingerprint>) -> bool {
        let leading = shared.leader == Some(shared.fingerprint);
        let began = leading && (!self.leading || shared.term != self.term);
        if began || !leading {
            self.caught_up.clear();
            self.pending.clear();
            self.committed.clear();
        }
        self.leading = leading;
        self.term = shared.term;
        if leading {
            for peer in matched {
                if !self.caught_up.contains(&peer) && decides(shared, &peer) {
                    self.caught_up.push(peer);
                }
            }
        }
        began
    }

    /// Whether this device may decide: it leads, and has compared jobs
    /// with a majority of the cell since it began to.
    fn ready(&self, shared: &Shared) -> bool {
        self.leading && is_enough(shared, &self.caught_up)
    }

    /// A cell peer holds a change this device made.
    pub(crate) fn acked(&mut self, shared: &Shared, peer: Fingerprint, key: &[u8], time: u64) {
        let Some(at) = self
            .pending
            .iter()
            .position(|p| p.key == key && p.time == time)
        else {
            return;
        };
        let pending = &mut self.pending[at];
        if !pending.holders.contains(&peer) && decides(shared, &peer) {
            pending.holders.push(peer);
        }
        if is_enough(shared, &pending.holders) {
            let done = self.pending.remove(at);
            self.commit(done.key, done.time);
        }
    }

    fn commit(&mut self, key: Vec<u8>, time: u64) {
        self.committed.retain(|(k, _)| *k != key);
        if self.committed.len() >= COMMITTED_AT_MOST {
            self.committed.pop_front();
        }
        self.committed.push_back((key, time));
    }

    fn committed(&self, key: &[u8], time: u64) -> bool {
        self.committed.iter().any(|(k, t)| k == key && *t == time)
    }

    fn pending(&self, key: &[u8]) -> bool {
        self.pending.iter().any(|p| p.key == key)
    }

    /// Writes a job's value as this term's leader. `None` if this device
    /// has seen writes of a later term, and so is not really leading.
    fn write(&mut self, shared: &mut Shared, key: &[u8], value: &[u8]) -> Option<u64> {
        let store = &mut shared.stores[CLAIMS];
        let floor = self.term.checked_mul(1 << 24)?;
        if store.clock() >= floor + (1 << 24) - 1 {
            return None;
        }
        let change = store.set(floor, key, value);
        let time = change.stamp.time;
        shared.outgoing.push(change);
        shared.store_changed = true;
        shared.actions.push_back(Action::PersistStore);
        self.pending.retain(|p| p.key != key);
        if is_enough(shared, &[]) {
            self.commit(key.to_vec(), time);
        } else {
            self.pending.push(Pending {
                key: key.to_vec(),
                time,
                holders: Vec::new(),
                since: shared.wall_millis,
            });
        }
        Some(time)
    }

    /// Makes sure a job's value is `desired`, as far as `same` judges it:
    /// confirmed already (`Ok`), on its way (`NotYet`), or written now.
    fn settle(
        &mut self,
        shared: &mut Shared,
        key: &[u8],
        desired: &[u8],
        same: impl Fn(&[u8]) -> bool,
        ok: impl Fn(&[u8]) -> Option<u64>,
    ) -> Answer {
        let current = shared.stores[CLAIMS]
            .stamped(key)
            .map(|(value, time)| (value.to_vec(), time));
        if let Some((value, time)) = current
            && !value.is_empty()
            && same(&value)
        {
            if self.committed(key, time) {
                return Answer::Ok(ok(&value));
            }
            if self.pending(key) {
                return Answer::NotYet;
            }
        }
        match self.write(shared, key, desired) {
            Some(time) if self.committed(key, time) => Answer::Ok(ok(desired)),
            Some(_) => Answer::NotYet,
            None => Answer::NotLeader,
        }
    }

    /// Gives up writes that a majority never confirmed, and opens jobs
    /// whose lease has lapsed.
    pub(crate) fn tick(&mut self, shared: &mut Shared) {
        let now = shared.wall_millis;
        self.pending
            .retain(|p| now == 0 || now < p.since + PENDING_FOR_MILLIS);
        if !self.ready(shared) || now == 0 {
            return;
        }
        let lapsed: Vec<(Vec<u8>, Vec<u8>)> = shared.stores[CLAIMS]
            .iter()
            .filter_map(|(key, stored)| {
                let job = read(stored)?;
                (job.state == CLAIMED && job.lease < now && !self.pending(key)).then(|| {
                    (
                        key.to_vec(),
                        value(OPEN, &Fingerprint([0; 32]), 0, job.data),
                    )
                })
            })
            .collect();
        for (key, open) in lapsed {
            self.write(shared, &key, &open);
        }
    }

    /// A request about a job.
    pub(crate) fn request(
        &mut self,
        shared: &mut Shared,
        user: &Fingerprint,
        what: What<'_>,
        id: &[u8],
    ) -> Answer {
        if !self.leading {
            return Answer::NotLeader;
        }
        let now = shared.wall_millis;
        if !self.ready(shared) || now == 0 {
            return Answer::NotYet;
        }
        let mut key = b"job/".to_vec();
        key.extend_from_slice(id);
        let current = shared.stores[CLAIMS].get(&key).map(<[u8]>::to_vec);
        let job = current.as_deref().and_then(read);
        let lease = now + LEASE_MILLIS;
        let lease_of = |value: &[u8]| read(value).map(|job| job.lease);
        match (what, job) {
            (What::Post(data), None) => {
                let open = value(OPEN, &Fingerprint([0; 32]), 0, data);
                let wanted = open.clone();
                self.settle(shared, &key, &open, |v| v == wanted, |_| None)
            }
            (What::Post(data), Some(job)) if job.state == OPEN && job.data == data => {
                let open = current.clone().unwrap_or_default();
                let wanted = open.clone();
                self.settle(shared, &key, &open, |v| v == wanted, |_| None)
            }
            (What::Post(_), Some(_)) => Answer::Taken(current.unwrap_or_default()),
            (_, None) => Answer::NotFound,
            (What::Claim, Some(job))
                if job.state == OPEN || (job.state == CLAIMED && job.lease < now) =>
            {
                let claimed = value(CLAIMED, user, lease, job.data);
                let me = *user;
                self.settle(
                    shared,
                    &key,
                    &claimed,
                    |v| read(v).is_some_and(|j| j.state == CLAIMED && j.holder == me),
                    lease_of,
                )
            }
            (What::Claim, Some(job)) if job.state == CLAIMED && job.holder == *user => {
                let claimed = value(CLAIMED, user, lease, job.data);
                let me = *user;
                self.settle(
                    shared,
                    &key,
                    &claimed,
                    |v| read(v).is_some_and(|j| j.state == CLAIMED && j.holder == me),
                    lease_of,
                )
            }
            (What::Renew, Some(job)) if job.state == CLAIMED && job.holder == *user => {
                // Renewed within the last half lease: that renewal stands.
                let me = *user;
                let fresh = now + LEASE_MILLIS / 2;
                let claimed = value(CLAIMED, user, lease, job.data);
                self.settle(
                    shared,
                    &key,
                    &claimed,
                    |v| {
                        read(v).is_some_and(|j| {
                            j.state == CLAIMED && j.holder == me && j.lease >= fresh
                        })
                    },
                    lease_of,
                )
            }
            (What::Done, Some(job))
                if (job.state == CLAIMED || job.state == DONE) && job.holder == *user =>
            {
                let done = value(DONE, user, 0, job.data);
                let wanted = done.clone();
                self.settle(shared, &key, &done, |v| v == wanted, |_| None)
            }
            (What::Release, Some(job)) if job.state == CLAIMED && job.holder == *user => {
                let open = value(OPEN, &Fingerprint([0; 32]), 0, job.data);
                let wanted = open.clone();
                self.settle(shared, &key, &open, |v| v == wanted, |_| None)
            }
            _ => Answer::Taken(current.unwrap_or_default()),
        }
    }
}
