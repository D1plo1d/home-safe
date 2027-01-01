//! What brings somebody back who has lost all their phones (`docs/protocols/recovery.md`).
//!
//! Each of a person's phones leaves it with every device that it opens: who they are, and
//! their vault's key, sealed to their backup code. The device cannot read it. It gives it
//! to whoever opens a session with the identity that follows from that code, and to nobody
//! else; and they can ask for nothing else.
//!
//! It counts only while the person who left it may use the device.

use alloc::vec::Vec;

use hs_crypto::identity::Fingerprint;
use hs_proto::app::{AnswerResult, Recovery, RequestAsk, Status};

use crate::Shared;
use crate::app::{done, status};

/// What is sealed, at most.
const MAX_SEALED: usize = 4000;
/// People who can have left something.
const PEOPLE: usize = if cfg!(feature = "compact") { 4 } else { 6 };
const MARK: usize = 16;
const VERSION: u8 = 1;
const HEAD: usize = 32 + 32 + MARK + 2;

// As [`crate::Device::recovery_bytes`] says, and the firmware has room for in flash.
const _: () = assert!(PEOPLE * (HEAD + MAX_SEALED) < 28_000);

/// What one person has left.
struct Left {
    user: Fingerprint,
    /// Who may have it.
    way: Fingerprint,
    mark: [u8; MARK],
    sealed: Vec<u8>,
}

#[derive(Default)]
pub(crate) struct Recoveries(Vec<Left>);

impl Recoveries {
    /// Whose it is that somebody with this identity may have.
    pub(crate) fn whose(&self, way: &Fingerprint) -> Option<&Fingerprint> {
        let left = self.0.iter().find(|left| left.way == *way)?;
        Some(&left.user)
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(VERSION);
        for left in &self.0 {
            out.extend_from_slice(&left.user.0);
            out.extend_from_slice(&left.way.0);
            out.extend_from_slice(&left.mark);
            out.extend_from_slice(&(left.sealed.len() as u16).to_be_bytes());
            out.extend_from_slice(&left.sealed);
        }
        out
    }

    /// `None` for anything that this version did not write.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut rest = bytes.strip_prefix(&[VERSION])?;
        let mut all = Vec::new();
        while !rest.is_empty() {
            let (head, more) = rest.split_first_chunk::<HEAD>()?;
            let (user, head) = head.split_first_chunk::<32>()?;
            let (way, head) = head.split_first_chunk::<32>()?;
            let (mark, len) = head.split_first_chunk::<MARK>()?;
            let len = usize::from(u16::from_be_bytes(len.try_into().ok()?));
            let (sealed, more) = more.split_at_checked(len)?;
            if len > MAX_SEALED || all.len() == PEOPLE {
                return None;
            }
            all.push(Left {
                user: Fingerprint(*user),
                way: Fingerprint(*way),
                mark: *mark,
                sealed: sealed.to_vec(),
            });
            rest = more;
        }
        Some(Self(all))
    }
}

/// Answers one of the people.
#[inline(never)]
pub(crate) fn request(
    shared: &mut Shared,
    user: &Fingerprint,
    ask: RequestAsk<'_>,
) -> Option<Vec<u8>> {
    match ask {
        RequestAsk::Recovery => {
            let mut all = shared.recoveries.0.iter();
            let left = all.find(|left| left.user == *user);
            let recovery = left.map_or_else(Recovery::default, |left| Recovery {
                way: &left.way.0,
                mark: &left.mark,
                sealed: &[],
            });
            Some(done(AnswerResult::Recovery(recovery)))
        }
        RequestAsk::SetRecovery(new) => Some(status(set(shared, user, &new))),
        _ => None,
    }
}

fn set(shared: &mut Shared, user: &Fingerprint, new: &Recovery<'_>) -> Status {
    let is_theirs = |left: &Left| left.user == *user;
    if new.sealed.is_empty() {
        let before = shared.recoveries.0.len();
        shared.recoveries.0.retain(|left| !is_theirs(left));
        if shared.recoveries.0.len() != before {
            shared.actions.push_back(crate::Action::PersistRecovery);
        }
        return Status::OK;
    }
    let (Ok(way), Ok(mark)) = (new.way.try_into(), new.mark.try_into()) else {
        return Status::BAD_REQUEST;
    };
    if new.sealed.len() > MAX_SEALED {
        return Status::TOO_LARGE;
    }
    let way = Fingerprint(way);
    // Nobody can take the place of somebody else: of who is let in, or of who comes back.
    let others = shared.recoveries.whose(&way).is_some_and(|who| who != user);
    if others || shared.known(&way).is_some() {
        return Status::NOT_ALLOWED;
    }
    let theirs = shared.recoveries.0.iter().position(is_theirs);
    if theirs.is_none() && shared.recoveries.0.len() >= PEOPLE {
        // What those have left who may not use the device any more is of no use.
        let all = core::mem::take(&mut shared.recoveries.0).into_iter();
        let all = all.filter(|left| shared.known(&left.user).is_some());
        let all = all.collect();
        shared.recoveries.0 = all;
        if shared.recoveries.0.len() >= PEOPLE {
            return Status::TOO_MANY;
        }
    }
    let left = Left {
        user: *user,
        way,
        mark,
        sealed: new.sealed.to_vec(),
    };
    match theirs {
        Some(at) => shared.recoveries.0[at] = left,
        None => shared.recoveries.0.push(left),
    }
    shared.actions.push_back(crate::Action::PersistRecovery);
    Status::OK
}

/// Answers somebody who has shown that they have the backup code.
#[inline(never)]
pub(crate) fn from_returning(
    shared: &mut Shared,
    way: &Fingerprint,
    ask: RequestAsk<'_>,
) -> Vec<u8> {
    if ask != RequestAsk::Recovery {
        return status(Status::MAY_NOT);
    }
    let mut all = shared.recoveries.0.iter();
    match all.find(|left| left.way == *way) {
        Some(left) => done(AnswerResult::Recovery(Recovery {
            way: &left.way.0,
            mark: &left.mark,
            sealed: &left.sealed,
        })),
        None => status(Status::NOT_FOUND),
    }
}
