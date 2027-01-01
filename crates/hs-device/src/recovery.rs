//! What brings somebody back who has lost all their phones (`docs/protocols/recovery.md`).
//!
//! Each of a person's phones leaves it with every device that it opens: who they are, and
//! their vault's key, sealed to their backup code. The device cannot read it. It gives it
//! to whoever opens a session with the identity that follows from that code, and to nobody
//! else; and they can ask for nothing else.
//!
//! It counts only while the person who left it may use the device.
//!
//! The devices of a cell pass it on to each other, so that a new backup code counts at all of
//! them once one has heard of it. They need not be trusted for that: the phone puts a tag to it
//! for each of them, made with a key that only the two of them know.

use alloc::vec::Vec;

use hs_crypto::identity::Fingerprint;
#[cfg(not(feature = "no-fleet"))]
use hs_crypto::{ct_eq, kdf::hmac_sha256};
use hs_proto::app::{AnswerResult, Recovery, RequestAsk, Status};
#[cfg(not(feature = "no-fleet"))]
use hs_proto::cluster::{
    self as wire, PeerMessageSay, RecoveryHave, RecoveryPart, RecoverySay as Say, RecoveryWhich,
};

use crate::Shared;
use crate::app::{done, status};

/// What is sealed, at most.
const MAX_SEALED: usize = 4000;
/// Devices that it can be for.
const DEVICES: usize = 16;
/// The first bytes of a device's fingerprint, and of the HMAC that is for it.
const TAG: usize = 8 + 16;
/// People who can have left something.
const PEOPLE: usize = if cfg!(feature = "compact") { 4 } else { 6 };
const VERSION: u8 = 2;
/// What it is: who may have it, the mark, the number of the backup code and the time; then how
/// many tags there are.
const SAYS: usize = 32 + 16 + 4 + 8;
const MAX_LEFT: usize = SAYS + 1 + DEVICES * TAG + MAX_SEALED;
/// Whose, the key, and how long the rest is.
const HEAD: usize = 32 + 32 + 2;

// As [`crate::Device::recovery_bytes`] says, and the firmware has room for in flash.
const _: () = assert!(PEOPLE * (HEAD + MAX_LEFT) < 28_000);

/// What one person has left.
struct Left {
    user: Fingerprint,
    key: [u8; 32],
    /// [`SAYS`] ‖ how many tags ‖ the tags ‖ what is sealed.
    bytes: Vec<u8>,
}

impl Left {
    /// `None` if it is not as it has to be.
    fn new(user: Fingerprint, key: [u8; 32], bytes: Vec<u8>) -> Option<Self> {
        let tags = usize::from(*bytes.get(SAYS)?);
        let sealed = bytes.len().checked_sub(SAYS + 1 + tags * TAG)?;
        let good = tags <= DEVICES && (1..=MAX_SEALED).contains(&sealed);
        good.then_some(Self { user, key, bytes })
    }

    /// Who may have it.
    fn way(&self) -> &[u8] {
        &self.bytes[..32]
    }

    fn mark(&self) -> &[u8] {
        &self.bytes[32..48]
    }

    /// The number of the backup code, and the time: what comes later is greater.
    fn rank(&self) -> [u8; 12] {
        self.bytes[48..SAYS].try_into().expect("twelve bytes")
    }

    fn tags(&self) -> (&[[u8; TAG]], &[u8]) {
        let (tags, sealed) = self.bytes[SAYS + 1..].split_at(usize::from(self.bytes[SAYS]) * TAG);
        (tags.as_chunks().0, sealed)
    }

    fn code_and_time(&self) -> (u32, u64) {
        let rank = self.rank();
        let (code, at) = rank.split_first_chunk::<4>().expect("twelve bytes");
        (
            u32::from_be_bytes(*code),
            u64::from_be_bytes(at.try_into().expect("eight bytes")),
        )
    }

    /// Whether it is from the person, for the device called `me`, as the key says that the
    /// two of them share.
    #[cfg(not(feature = "no-fleet"))]
    fn is_from_them(&self, me: &Fingerprint) -> bool {
        let (tags, sealed) = self.tags();
        let Some(tag) = tags.iter().find(|tag| tag[..8] == me.0[..8]) else {
            return false;
        };
        let says = &self.bytes[..SAYS];
        ct_eq(&tag[8..], &tag_of(&self.key, &self.user, says, sealed))
    }
}

/// The HMAC that a person's phone puts to what it leaves, for one device.
#[cfg(not(feature = "no-fleet"))]
fn tag_of(key: &[u8; 32], user: &Fingerprint, says: &[u8], sealed: &[u8]) -> [u8; 16] {
    const LABEL: &[u8] = b"home-secure/recovery/passed-on/v1";
    let tag = hmac_sha256(key, &[LABEL, &user.0, says, sealed]);
    *tag.first_chunk().expect("32 bytes")
}

#[derive(Default)]
pub(crate) struct Recoveries {
    all: Vec<Left>,
    #[cfg(not(feature = "no-fleet"))]
    pub(crate) passing: Passing,
}

impl Recoveries {
    /// Whose it is that somebody with this identity may have.
    pub(crate) fn whose(&self, way: &Fingerprint) -> Option<&Fingerprint> {
        let left = self.all.iter().find(|left| left.way() == way.0)?;
        Some(&left.user)
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(VERSION);
        for left in &self.all {
            out.extend_from_slice(&left.user.0);
            out.extend_from_slice(&left.key);
            out.extend_from_slice(&(left.bytes.len() as u16).to_be_bytes());
            out.extend_from_slice(&left.bytes);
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
            let (key, len) = head.split_first_chunk::<32>()?;
            let len = usize::from(u16::from_be_bytes(len.try_into().ok()?));
            let (left, more) = more.split_at_checked(len)?;
            if all.len() == PEOPLE {
                return None;
            }
            all.push(Left::new(Fingerprint(*user), *key, left.to_vec())?);
            rest = more;
        }
        Some(Self {
            all,
            #[cfg(not(feature = "no-fleet"))]
            passing: Passing::default(),
        })
    }

    fn put(&mut self, left: Left) {
        match self.all.iter_mut().find(|there| there.user == left.user) {
            Some(there) => *there = left,
            None => self.all.push(left),
        }
        #[cfg(not(feature = "no-fleet"))]
        self.passing.news();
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
            let mut all = shared.recoveries.all.iter();
            let left = all.find(|left| left.user == *user);
            Some(tell(left, false))
        }
        RequestAsk::SetRecovery(new) => Some(status(set(shared, user, &new))),
        _ => None,
    }
}

fn tell(left: Option<&Left>, whole: bool) -> Vec<u8> {
    let recovery = left.map_or_else(Recovery::default, |left| {
        let (code, at) = left.code_and_time();
        Recovery {
            way: left.way(),
            mark: left.mark(),
            sealed: if whole { left.tags().1 } else { &[] },
            code,
            at,
            ..Recovery::default()
        }
    });
    done(AnswerResult::Recovery(recovery))
}

fn set(shared: &mut Shared, user: &Fingerprint, new: &Recovery<'_>) -> Status {
    let (Ok(way), 16, Ok(key)) = (new.way.try_into(), new.mark.len(), new.key.try_into()) else {
        return Status::BAD_REQUEST;
    };
    if new.sealed.len() > MAX_SEALED || new.tags.len() > DEVICES * TAG {
        return Status::TOO_LARGE;
    }
    let mut bytes = Vec::with_capacity(SAYS + 1 + new.tags.len() + new.sealed.len());
    bytes.extend_from_slice(new.way);
    bytes.extend_from_slice(new.mark);
    bytes.extend_from_slice(&new.code.to_be_bytes());
    bytes.extend_from_slice(&new.at.to_be_bytes());
    bytes.push((new.tags.len() / TAG) as u8);
    bytes.extend_from_slice(new.tags);
    bytes.extend_from_slice(new.sealed);
    let whole = new.tags.len().is_multiple_of(TAG);
    let Some(left) = Left::new(*user, key, bytes).filter(|_| whole) else {
        return Status::BAD_REQUEST;
    };
    // Nobody can take the place of somebody else: of who is let in, or of who comes back.
    let way = Fingerprint(way);
    let others = shared.recoveries.whose(&way).is_some_and(|who| who != user);
    if others || shared.known(&way).is_some() {
        return Status::NOT_ALLOWED;
    }
    match shared.recoveries.all.iter().find(|left| left.user == *user) {
        Some(there) if there.rank() >= left.rank() => return Status::NOT_NEWER,
        Some(_) => {}
        None if shared.recoveries.all.len() >= PEOPLE => {
            // What those have left who may not use the device any more is of no use.
            let all = core::mem::take(&mut shared.recoveries.all).into_iter();
            let all = all.filter(|left| shared.known(&left.user).is_some());
            let all = all.collect();
            shared.recoveries.all = all;
            if shared.recoveries.all.len() >= PEOPLE {
                return Status::TOO_MANY;
            }
        }
        None => {}
    }
    shared.recoveries.put(left);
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
    let mut all = shared.recoveries.all.iter();
    match all.find(|left| left.way() == way.0) {
        Some(left) => tell(Some(left), true),
        None => status(Status::NOT_FOUND),
    }
}

// ---- From device to device ----

/// Whose and which, as devices tell it to each other.
#[cfg(not(feature = "no-fleet"))]
const WHICH: usize = 8 + 12;
/// As much as fits a packet.
#[cfg(not(feature = "no-fleet"))]
const PIECE: usize = 1000;
#[cfg(not(feature = "no-fleet"))]
const PIECES: usize = MAX_LEFT.div_ceil(PIECE);
/// How long to wait for a piece, and how often to ask for it.
#[cfg(not(feature = "no-fleet"))]
const ASK_AGAIN_MS: u64 = 700;
#[cfg(not(feature = "no-fleet"))]
const TRIES: u8 = 10;
/// What they have is told when that changes, to whoever is new, and every two minutes, in
/// case a packet was lost or somebody was away for a moment.
#[cfg(not(feature = "no-fleet"))]
const TELL_MS: u64 = 120_000;
/// After something new, or somebody new, it is told a few times more at this interval.
#[cfg(not(feature = "no-fleet"))]
const TELL_SOON_MS: u64 = 4_000;
#[cfg(not(feature = "no-fleet"))]
const TELL_SOON: u8 = 3;
#[cfg(not(feature = "no-fleet"))]
const IDLE: usize = 3;

#[cfg(not(feature = "no-fleet"))]
#[derive(Default)]
pub(crate) struct Passing {
    /// Members of the cell that have been told what is here.
    told: Vec<Fingerprint>,
    tell_at: u64,
    /// How many times more soon.
    soon: u8,
    fetching: Option<Fetching>,
    /// Those that said they had something newer, which, and it was nothing, or never came. They
    /// are not asked for that again for a while, and for no more than [`IDLE`] such things, so
    /// that one of them cannot keep the others from it.
    idle: Vec<(Fingerprint, [u8; WHICH])>,
    out: Vec<(Fingerprint, Vec<u8>)>,
}

#[cfg(not(feature = "no-fleet"))]
struct Fetching {
    from: Fingerprint,
    which: [u8; WHICH],
    bytes: Vec<u8>,
    got: usize,
    ask_at: u64,
    tries: u8,
}

#[cfg(not(feature = "no-fleet"))]
fn message(say: Say<'_>) -> Vec<u8> {
    hs_proto::within(PeerMessageSay::RECOVERY, &wire::Recovery { say: Some(say) })
}

#[cfg(not(feature = "no-fleet"))]
impl Passing {
    fn news(&mut self) {
        self.told.clear();
    }

    fn tell_soon(&mut self, now: u64) {
        (self.soon, self.tell_at) = (TELL_SOON, now + TELL_SOON_MS);
    }
}

#[cfg(not(feature = "no-fleet"))]
impl Recoveries {
    fn which(left: &Left) -> [u8; WHICH] {
        let mut which = [0; WHICH];
        which[..8].copy_from_slice(&left.user.0[..8]);
        which[8..].copy_from_slice(&left.rank());
        which
    }

    fn have(&self, answer: bool) -> Vec<u8> {
        let mut all = Vec::with_capacity(self.all.len() * WHICH);
        for left in &self.all {
            all.extend_from_slice(&Self::which(left));
        }
        message(Say::Have(RecoveryHave { all: &all, answer }))
    }

    fn of(&self, which: &[u8; WHICH]) -> Option<&Left> {
        self.all.iter().find(|left| left.user.0[..8] == which[..8])
    }

    /// When there is something to do again, in a cell with somebody else in it.
    pub(crate) fn next_due(&self) -> u64 {
        if !self.passing.out.is_empty() {
            return 0;
        }
        let fetching = self.passing.fetching.as_ref();
        let fetching = fetching.map_or(u64::MAX, |fetching| fetching.ask_at);
        match self.passing.told.is_empty() {
            true => fetching,
            false => fetching.min(self.passing.tell_at),
        }
    }

    /// `up`: the members of this device's cell that it is linked with now.
    #[inline(never)]
    pub(crate) fn tick(&mut self, now: u64, up: &[Fingerprint]) {
        self.passing.told.retain(|who| up.contains(who));
        if self.all.is_empty() {
            return;
        }
        if now >= self.passing.tell_at {
            let passing = &mut self.passing;
            if passing.soon == 0 {
                passing.idle.clear();
            }
            passing.soon = passing.soon.saturating_sub(1);
            passing.tell_at = now
                + if passing.soon == 0 {
                    TELL_MS
                } else {
                    TELL_SOON_MS
                };
            for who in &self.passing.told {
                self.passing.out.push((*who, self.have(true)));
            }
        }
        for who in up {
            if !self.passing.told.contains(who) {
                self.passing.told.push(*who);
                self.passing.tell_soon(now);
                let have = self.have(true);
                self.passing.out.push((*who, have));
            }
        }
        if let Some(fetching) = &mut self.passing.fetching
            && now >= fetching.ask_at
        {
            if fetching.tries == TRIES || !up.contains(&fetching.from) {
                self.passing.idle.push((fetching.from, fetching.which));
                self.passing.fetching = None;
                // Somebody else may have it.
                self.passing.told.clear();
                return;
            }
            fetching.tries += 1;
            fetching.ask_at = now + ASK_AGAIN_MS;
            let ask = message(Say::Ask(RecoveryWhich {
                which: &fetching.which,
                piece: fetching.got as u32,
            }));
            self.passing.out.push((fetching.from, ask));
        }
    }

    pub(crate) fn poll(&mut self) -> Option<(Fingerprint, Vec<u8>)> {
        self.passing.out.pop()
    }

    /// Hears another member of the cell. Returns whether something has to be kept in flash.
    #[inline(never)]
    pub(crate) fn hear(&mut self, me: &Fingerprint, from: Fingerprint, said: &[u8]) -> bool {
        let said = <wire::Recovery<'_> as hs_proto::Message>::decode(said);
        match said.and_then(|said| said.say) {
            Some(Say::Have(have)) => {
                for which in have.all.as_chunks::<WHICH>().0.iter().take(PEOPLE) {
                    let Some(ours) = self.of(which) else {
                        continue;
                    };
                    let ours = Self::which(ours);
                    let passing = &self.passing;
                    let idle = passing.idle.iter().filter(|(who, _)| *who == from).count();
                    let asks = passing.fetching.is_none()
                        && idle < IDLE
                        && !passing.idle.contains(&(from, *which));
                    if ours < *which && asks {
                        self.passing.fetching = Some(Fetching {
                            from,
                            which: *which,
                            bytes: Vec::new(),
                            got: 0,
                            ask_at: 0,
                            tries: 0,
                        });
                    }
                }
                // An answer is not answered, so that two of them cannot go on for ever.
                if have.answer {
                    let have = self.have(false);
                    self.passing.out.push((from, have));
                }
                false
            }
            Some(Say::Ask(ask)) => {
                let Ok(which) = <&[u8; WHICH]>::try_from(ask.which) else {
                    return false;
                };
                let left = self.of(which).filter(|left| Self::which(left) == *which);
                let pieces = left.map(|left| left.bytes.chunks(PIECE));
                let Some(mut pieces) = pieces else {
                    return false;
                };
                let count = pieces.len() as u32;
                if let Some(content) = pieces.nth(ask.piece as usize) {
                    let part = message(Say::Part(RecoveryPart {
                        which,
                        piece: ask.piece,
                        pieces: count,
                        content,
                    }));
                    self.passing.out.push((from, part));
                }
                false
            }
            Some(Say::Part(part)) => self.part(me, from, &part),
            None => false,
        }
    }

    fn part(&mut self, me: &Fingerprint, from: Fingerprint, part: &RecoveryPart<'_>) -> bool {
        let Some(fetching) = &mut self.passing.fetching else {
            return false;
        };
        if fetching.from != from
            || fetching.which[..] != *part.which
            || fetching.got != part.piece as usize
        {
            return false;
        }
        fetching.bytes.extend_from_slice(part.content);
        fetching.got += 1;
        (fetching.ask_at, fetching.tries) = (0, 0);
        let pieces = part.pieces as usize;
        if fetching.got < pieces && pieces <= PIECES && fetching.bytes.len() <= MAX_LEFT {
            return false;
        }
        let Some(fetched) = self.passing.fetching.take() else {
            return false;
        };
        let Some(ours) = self.of(&fetched.which) else {
            return false;
        };
        let (user, key, rank) = (ours.user, ours.key, ours.rank());
        // Only from the person, and only what comes after what is here.
        let new = Left::new(user, key, fetched.bytes)
            .filter(|new| new.rank() > rank && new.is_from_them(me));
        // As in `set`: nobody takes the place of another. Those who are let in have no say in
        // what `way` is, and it is looked up after them (`Shared::caller`).
        let Some(new) = new.filter(|new| {
            let taken = |left: &Left| left.user != user && left.way() == new.way();
            !self.all.iter().any(taken)
        }) else {
            self.passing.idle.push((from, fetched.which));
            self.passing.told.clear();
            return false;
        };
        self.put(new);
        true
    }
}
