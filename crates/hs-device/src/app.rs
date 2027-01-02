//! The requests a device answers once a session is up.
//!
//! A request is the content of a stream the client opens; the response is
//! what comes back on it. Both are messages of `proto/app.proto`, which says what
//! there is ([`hs_proto::app`]); what each does is in `docs/protocols/app.md`.
//!
//! What a product's machine and its app say to each other is their own affair and
//! not in there: such a request is [`OP_MACHINE`] and then theirs, and the answer is
//! the machine's. A message never begins with that byte.

use alloc::vec::Vec;

use hs_crypto::identity::Fingerprint;
use hs_proto::Message;
use hs_proto::app::{
    Address, AddressHost, Addresses, Answer, AnswerResult, Info, Item, Items, Request, RequestAsk,
    Status,
};

use crate::Shared;
#[cfg(feature = "nearby")]
use crate::introduce;

/// An address that is a DNS name, such as `greenhouse-1.local`, in the list that a
/// device gives its lookup server (`docs/protocols/lookup.md`).
pub const ADDRESS_NAME: u8 = 1;
/// An address there that is four bytes of IPv4.
pub const ADDRESS_IPV4: u8 = 2;
/// An address there that is sixteen bytes of IPv6. No device reports one yet.
pub const ADDRESS_IPV6: u8 = 3;

/// A request for the machine the device is ([`crate::Machine`]), if it is one:
/// `60 ‖ request`. The answer is the machine's.
pub const OP_MACHINE: u8 = 0x60;

/// The largest program that can be installed.
pub const MAX_PROGRAM_LEN: usize = 64 * 1024;

/// A machine's answer starts with this when it did what it was asked.
pub const STATUS_OK: u8 = 0;
/// A machine's answer when it did not understand; and any device's, to bytes that
/// are neither for a machine nor a message.
pub const STATUS_BAD_REQUEST: u8 = 1;
/// A machine's answer when only the device's owner may ask that.
pub const STATUS_NOT_OWNER: u8 = 6;
/// A machine's answer when there is no such thing.
pub const STATUS_NOT_FOUND: u8 = 8;

/// First byte of the datagram a device sends when its output changes,
/// followed by the new state.
pub const EVENT_OUTPUT: u8 = b'E';
/// The datagram a device sends when the data the cluster shares has
/// changed, here or on another device: this byte alone.
pub const EVENT_STORE: u8 = b'S';
/// First byte of a datagram with something the machine has to say.
pub const EVENT_MACHINE: u8 = b'M';
/// First byte of a datagram the device answers with the same content
/// behind [`DATAGRAM_PONG`].
pub const DATAGRAM_PING: u8 = b'P';
/// First byte of a datagram in which a browser says which pictures have come
/// (`docs/protocols/pictures.md`).
pub const DATAGRAM_SEEN: u8 = b'S';
/// First byte of the answer to a ping.
pub const DATAGRAM_PONG: u8 = b'p';

/// What to send back.
pub(crate) enum Reply {
    /// These bytes.
    Bytes(Vec<u8>),
    /// These bytes and then the device's web app.
    App(Vec<u8>),
}

/// The longest request, of which these are the first bytes (two are enough).
pub(crate) fn max_request_len(start: [Option<u8>; 2]) -> usize {
    /// How a message begins that has a program to install in it.
    const INSTALL: [Option<u8>; 2] = [Some(0xca), Some(0x01)];
    /// And one that has an entry of a vault's log in it.
    const VAULT_ADD: [Option<u8>; 2] = [Some(0xb2), Some(0x06)];
    /// And one that has a paper in it.
    const PAPER: [Option<u8>; 2] = [Some(0xca), Some(0x06)];
    if cfg!(feature = "programs") && start == INSTALL {
        // And what is around the program.
        MAX_PROGRAM_LEN + 16
    } else if cfg!(vaults) && start == VAULT_ADD {
        hs_card::vault::MAX_ENTRY_LEN + 16
    } else if start == PAPER {
        hs_access::MAX_PAPER + 16
    } else if start[0] == Some(OP_MACHINE) {
        crate::MAX_MACHINE_REQUEST + 1
    } else {
        4096
    }
}

/// An answer that says no more than how it went.
#[inline(never)]
pub(crate) fn status(status: Status) -> Vec<u8> {
    let result = None;
    Answer { status, result }.to_bytes()
}

/// The answer to what was done, with this in it.
pub(crate) fn done(result: AnswerResult<'_>) -> Vec<u8> {
    answer(Status::OK, result)
}

#[inline(never)]
pub(crate) fn answer(status: Status, result: AnswerResult<'_>) -> Vec<u8> {
    let result = Some(result);
    Answer { status, result }.to_bytes()
}

#[cfg(feature = "programs")]
#[inline(never)]
fn programs(shared: &mut Shared, ask: RequestAsk<'_>) -> Option<Vec<u8>> {
    use hs_programs::{Channel, Error};
    use hs_proto::app::{Channel as Named, Install, Programs};

    let outcome = |result: Result<(), Error>| {
        Some(status(match result {
            Ok(()) => Status::OK,
            Err(Error::NotAProgram) => Status::NOT_A_PROGRAM,
            Err(Error::StateRefused) => Status::STATE_REFUSED,
            Err(Error::Failed) => Status::PROGRAM_FAILED,
            Err(Error::Missing) => Status::NO_PROGRAM,
        }))
    };
    let known = |channel: Named| Channel::from_byte(u8::try_from(channel.0).ok()?);
    match ask {
        RequestAsk::Programs => {
            let programs = &shared.programs;
            let (stable, beta) = (programs.hash(Channel::Stable), programs.hash(Channel::Beta));
            Some(done(AnswerResult::Programs(Programs {
                following: Named(programs.following().to_byte().into()),
                running: programs.is_running(),
                stable: stable.as_ref().map_or(&[], |hash| hash),
                beta: beta.as_ref().map_or(&[], |hash| hash),
            })))
        }
        RequestAsk::Install(Install { channel, module }) => {
            let channel = known(channel)?;
            let result = shared.programs.install(channel, module.to_vec());
            if result.is_ok() {
                shared
                    .actions
                    .push_back(crate::Action::StoreProgram(channel));
            }
            outcome(result)
        }
        RequestAsk::Follow(channel) => {
            let channel = known(channel)?;
            let result = shared.programs.follow(channel);
            if result.is_ok() && shared.state.beta != (channel == Channel::Beta) {
                shared.state.beta = channel == Channel::Beta;
                shared.actions.push_back(crate::Action::Persist);
            }
            outcome(result)
        }
        RequestAsk::Call(payload) => {
            let mut output = shared.state.output;
            match shared.programs.call(&mut output, payload) {
                Ok(response) => {
                    shared.set_output(output);
                    Some(done(AnswerResult::Called(&response)))
                }
                Err(error) => outcome(Err(error)),
            }
        }
        _ => None,
    }
}

/// The first IPv4 address and port in a list of them, or `None` if there is none.
/// `Err` if that is not one.
fn first_ipv4(list: &Addresses<'_>) -> Result<Option<([u8; 4], u16)>, ()> {
    let first = list.address.iter().find_map(|address| match address.host {
        Some(AddressHost::Ipv4(ip)) => Some((ip, address.port)),
        _ => None,
    });
    let Some((ip, port)) = first else {
        return Ok(None);
    };
    match (ip.try_into(), port.try_into()) {
        (Ok(ip), Ok(port)) => Ok(Some((ip, port))),
        _ => Err(()),
    }
}

/// The answer that says which piece of a release is wanted next.
#[inline(never)]
fn wanted(shared: &Shared) -> Vec<u8> {
    match shared.updates.next_wanted() {
        Some(wanted) => done(AnswerResult::Wanted(wanted)),
        None => status(Status::OK),
    }
}

#[inline(never)]
fn cluster(shared: &mut Shared, owner: bool, ask: RequestAsk<'_>) -> Option<Vec<u8>> {
    use crate::{Action, MAX_PEERS, Peer};
    use hs_cert::TransportPublic;
    use hs_proto::app::{JoinFleet, Leader, Peer as Told, Peers, UpdatePiece};

    let status = |how: Status| Some(status(how));
    match ask {
        RequestAsk::UpdateRecord(record) => {
            use crate::update::Refused;
            match shared.updates.take_record(record, Vec::new()) {
                Ok(()) => Some(wanted(shared)),
                Err(Refused::BadRecord) => status(Status::BAD_CARD),
                Err(Refused::NotAllowed) => status(Status::NOT_ALLOWED),
                Err(Refused::NotNewer) => status(Status::NOT_NEWER),
                Err(Refused::Off) => status(Status::NO_UPDATES),
            }
        }
        RequestAsk::UpdatePiece(UpdatePiece {
            what,
            index,
            content,
        }) => {
            let what = u8::try_from(what).ok()?;
            if !shared.updates.take_piece(what, index, content) {
                return status(Status::BAD_REQUEST);
            }
            Some(wanted(shared))
        }
        RequestAsk::UpdatePolicy(policy) => {
            if !owner {
                return status(Status::NOT_OWNER);
            }
            let Some(fleet) = &shared.fleet else {
                return status(Status::BAD_CARD);
            };
            let public = fleet.public.clone();
            if shared.updates.take_policy(policy, &public) {
                status(Status::OK)
            } else {
                status(Status::BAD_CARD)
            }
        }
        RequestAsk::Updates => Some(done(AnswerResult::Updates(shared.updates.status()))),
        RequestAsk::LeaveFleet => {
            if !owner {
                return status(Status::NOT_OWNER);
            }
            if shared.fleet.take().is_some() {
                shared.actions.push_back(Action::PersistFleet);
                shared.actions.push_back(Action::PersistRevocations);
                shared.leave_others();
            }
            status(Status::OK)
        }
        RequestAsk::JoinFleet(JoinFleet {
            fleet_key,
            card,
            start,
        }) => {
            if !owner {
                return status(Status::NOT_OWNER);
            }
            if fleet_key.len() != hs_card::FLEET_PUBLIC_LEN || card.len() != hs_card::CARD_LEN {
                return status(Status::BAD_REQUEST);
            }
            let start = match start {
                None => None,
                Some(start) => Some(Peer {
                    identity: Fingerprint(start.identity.try_into().ok()?),
                    transport: TransportPublic(start.transport_key.try_into().ok()?),
                    address: first_ipv4(&start.addresses.unwrap_or_default()).ok()?,
                }),
            };
            match crate::fleet::Fleet::new(
                fleet_key,
                card,
                &shared.fingerprint,
                &shared.transport_public,
                shared.holding.signer(),
            ) {
                Some(mut fleet) => {
                    let id = fleet.public.id();
                    if shared
                        .fleet
                        .as_ref()
                        .is_some_and(|old| old.public.id() != id)
                    {
                        shared.leave_others();
                    }
                    if let Some(start) = start
                        && start.identity != shared.fingerprint
                        && !shared
                            .state
                            .peers
                            .iter()
                            .any(|p| p.identity == start.identity)
                    {
                        if shared.state.peers.len() >= MAX_PEERS {
                            shared.state.peers.remove(0);
                        }
                        shared.state.peers.push(start);
                        shared.actions.push_back(Action::Persist);
                    }
                    // The same fleet keeps its revocations, and its roster
                    // if the cell is the same.
                    if let Some(old) = shared.fleet.take()
                        && old.public.id() == fleet.public.id()
                    {
                        fleet.revocations = old.revocations;
                        fleet.revocations_bytes = old.revocations_bytes;
                        if old.card.cell == fleet.card.cell {
                            fleet.roster = old.roster;
                        }
                    } else {
                        shared.actions.push_back(Action::PersistRevocations);
                    }
                    shared.fleet = Some(fleet);
                    shared.actions.push_back(Action::PersistFleet);
                    status(Status::OK)
                }
                None => status(Status::BAD_CARD),
            }
        }
        RequestAsk::Signer => {
            let signer = shared.holding.signer();
            Some(done(AnswerResult::Signer(
                signer.as_ref().map_or(&[], |signer| signer),
            )))
        }
        RequestAsk::Roster(roster) => {
            if !owner {
                return status(Status::NOT_OWNER);
            }
            if shared
                .fleet
                .as_mut()
                .is_some_and(|fleet| fleet.take_roster(roster))
            {
                shared.new_roster = true;
                shared.actions.push_back(Action::PersistFleet);
                status(Status::OK)
            } else {
                status(Status::BAD_CARD)
            }
        }
        #[cfg(feature = "records")]
        RequestAsk::Standing => {
            let up = &shared.peers_up;
            Some(shared.records.told(shared.fleet.as_ref(), up))
        }
        #[cfg(feature = "records")]
        RequestAsk::CarryOn(statement) => {
            if !owner {
                return status(Status::NOT_OWNER);
            }
            let Some(fleet) = &shared.fleet else {
                return status(Status::BAD_CARD);
            };
            if shared.records.carry_on(statement, fleet) {
                shared.save_own();
                status(Status::OK)
            } else {
                status(Status::NOT_NEWER)
            }
        }
        #[cfg(feature = "records")]
        RequestAsk::GoesFirst(who) => {
            if !owner {
                return status(Status::NOT_OWNER);
            }
            let Ok(who) = who.try_into() else {
                return status(Status::BAD_REQUEST);
            };
            if shared.records.prefer(who) {
                shared.save_own();
                status(Status::OK)
            } else {
                status(Status::NOT_YET)
            }
        }
        RequestAsk::Revoke(list) => {
            if !owner {
                return status(Status::NOT_OWNER);
            }
            if shared
                .fleet
                .as_mut()
                .is_some_and(|fleet| fleet.revoke(list))
            {
                shared.actions.push_back(Action::PersistRevocations);
                status(Status::OK)
            } else {
                status(Status::BAD_CARD)
            }
        }
        RequestAsk::Leader => {
            let leader = shared.leader;
            Some(done(AnswerResult::Leader(Leader {
                term: shared.term,
                identity: leader.as_ref().map_or(&[], |leader| &leader.0),
                here: leader == Some(shared.fingerprint),
            })))
        }
        RequestAsk::Peers => {
            let peers = shared.state.peers.iter();
            let peers: Vec<_> = peers
                .map(|peer| Told {
                    identity: &peer.identity.0,
                    up: shared.peers_up.contains(&peer.identity),
                    ipv4: peer.address.as_ref().map_or(&[], |(ip, _)| ip),
                    port: peer.address.map_or(0, |(_, port)| port.into()),
                    by_radio: shared.peers_near.contains(&peer.identity),
                })
                .collect();
            let peer = hs_proto::Repeated::Of(&peers);
            Some(done(AnswerResult::Peers(Peers { peer })))
        }
        _ => None,
    }
}

/// The data the cluster shares: any user of the device may read and write
/// it. Every device of the cluster holds a copy.
#[inline(never)]
fn store(shared: &mut Shared, ask: RequestAsk<'_>) -> Option<Vec<u8>> {
    use crate::{Action, MAX_KEY_LEN, MAX_STORE_BYTES, MAX_VALUE_LEN};

    use crate::cluster::{CLAIMS, owner_of, scope_of};

    let status = |how: Status| Some(status(how));
    // Both copies together must fit where they are kept.
    let room = |shared: &Shared, key: &[u8], value: Option<usize>| {
        let scope = scope_of(key);
        let other: usize = (0..shared.stores.len())
            .filter(|&s| s != scope)
            .map(|s| shared.stores[s].stored_len())
            .sum();
        2 + other + shared.stores[scope].stored_len_with(key, value) <= MAX_STORE_BYTES
    };
    if let RequestAsk::Set(Item { key, .. }) | RequestAsk::Delete(key) = ask {
        // Jobs change only through their own requests, and a key that belongs to
        // another device is written on that device.
        let others = |owner: &[u8]| owner != &shared.fingerprint.0[..8];
        if scope_of(key) == CLAIMS || owner_of(key).is_some_and(|owner| others(&owner)) {
            return status(Status::BAD_REQUEST);
        }
        // What it may not change, the others would not take from it.
        if crate::access::ON
            && let Some(people) = shared.desk.people()
            && !crate::cluster::may_change(&people.borrow(), &shared.fingerprint.0, key)
        {
            return status(Status::MAY_NOT);
        }
    }
    match ask {
        RequestAsk::Get(key) => match shared.stores[scope_of(key)].get(key) {
            Some(value) => Some(done(AnswerResult::Value(value))),
            None => status(Status::NOT_FOUND),
        },
        RequestAsk::Set(Item { key, value }) => {
            if key.is_empty()
                || key.len() > MAX_KEY_LEN
                || value.len() > MAX_VALUE_LEN
                || !room(shared, key, Some(value.len()))
            {
                return status(Status::TOO_LARGE);
            }
            let change = shared.stores[scope_of(key)].set(shared.wall_millis, key, value);
            shared.outgoing.push(change);
            shared.store_changed = true;
            shared.actions.push_back(Action::PersistStore);
            status(Status::OK)
        }
        RequestAsk::Delete(key) => {
            if key.is_empty() || key.len() > MAX_KEY_LEN {
                return status(Status::TOO_LARGE);
            }
            if shared.stores[scope_of(key)].get(key).is_some() {
                // A deletion is remembered, so it takes room too.
                if !room(shared, key, None) {
                    return status(Status::TOO_LARGE);
                }
                let change = shared.stores[scope_of(key)].delete(shared.wall_millis, key);
                shared.outgoing.push(change);
                shared.store_changed = true;
                shared.actions.push_back(Action::PersistStore);
            }
            status(Status::OK)
        }
        RequestAsk::List(prefix) => {
            let all = shared.stores.iter().flat_map(|store| store.iter());
            let items: Vec<_> = all
                .filter(|(key, _)| key.starts_with(prefix))
                .map(|(key, value)| Item { key, value })
                .collect();
            let item = hs_proto::Repeated::Of(&items);
            Some(done(AnswerResult::Items(Items { item })))
        }
        _ => None,
    }
}

/// The data devices write each for themselves and keep for each other
/// ([`crate::own`]): any user of the device may read all of it, and write
/// this device's.
#[cfg(feature = "branches")]
#[inline(never)]
fn own(shared: &mut Shared, user: Option<&Fingerprint>, ask: RequestAsk<'_>) -> Option<Vec<u8>> {
    use hs_proto::app::{Audience as Named, Branch, Branches, ItemsAfter, Read, ReadItem};

    use crate::audience::Audience;
    use crate::holding::Answer;
    use crate::own::{NotWritten, Write, read_item};

    /// Bytes of items in one answer, about.
    const PAGE: usize = 3 * 1024;

    if !matches!(
        ask,
        RequestAsk::Write(_) | RequestAsk::Read(_) | RequestAsk::Branches | RequestAsk::Items(_)
    ) {
        return None;
    }
    if user.is_none() {
        return Some(status(Status::NOT_OWNER));
    }
    let known = |audience: Named| Audience::from_byte(u8::try_from(audience.0).ok()?);
    match ask {
        RequestAsk::Write(write) => {
            let changes = write.change.iter();
            let write = Write {
                audience: known(write.audience)?,
                branch: write.branch.to_vec(),
                changes: changes
                    .map(|change| (change.name.to_vec(), change.value.map(<[u8]>::to_vec)))
                    .collect(),
            };
            let outcome = shared.holding.write(write, shared.fleet.as_ref());
            shared.save_own();
            Some(status(match outcome {
                Ok(()) => Status::OK,
                Err(NotWritten::NotKept) => Status::NOT_KEPT,
                Err(NotWritten::TooLarge) => Status::TOO_LARGE,
                Err(NotWritten::TooMany) => Status::TOO_MANY,
            }))
        }
        RequestAsk::Read(Read {
            writer,
            audience,
            branch,
            name,
        }) => {
            let (now, wall) = (shared.now_ms, shared.wall_millis);
            let branch = (known(audience)?, branch);
            let writer = writer.try_into().ok()?;
            Some(match shared.holding.read(now, wall, writer, branch, name) {
                Answer::NotYet => status(Status::NOT_YET),
                Answer::Unreachable => status(Status::UNREACHABLE),
                Answer::NotForThis => status(Status::NOT_FOR_THIS),
                Answer::Found {
                    value,
                    newest,
                    version,
                    time,
                } => {
                    let status = if value.is_some() {
                        Status::OK
                    } else {
                        Status::NOT_FOUND
                    };
                    let item = ReadItem {
                        newest,
                        version,
                        time,
                        value: value.as_deref().unwrap_or_default(),
                    };
                    answer(status, AnswerResult::Read(item))
                }
            })
        }
        RequestAsk::Branches => {
            let branches: Vec<_> = shared.holding.branches().collect();
            let branches: Vec<_> = branches
                .iter()
                .map(|(audience, name, version, items)| Branch {
                    audience: Named(*audience as u32),
                    name,
                    version: *version,
                    items: *items as u32,
                })
                .collect();
            let branch = hs_proto::Repeated::Of(&branches);
            Some(done(AnswerResult::Branches(Branches { branch })))
        }
        RequestAsk::Items(ItemsAfter {
            audience,
            branch,
            after,
        }) => {
            let audience = known(audience)?;
            let Some(all) = shared.holding.items(audience, branch, after) else {
                return Some(status(Status::NOT_FOUND));
            };
            let (mut items, mut room) = (Vec::new(), PAGE);
            for item in all {
                let (key, value) = read_item(&item)?;
                let size = key.len() + value.len() + 8;
                if !items.is_empty() && size > room {
                    break;
                }
                room = room.saturating_sub(size);
                items.push(item);
            }
            let items: Option<Vec<_>> = items
                .iter()
                .map(|item| read_item(item).map(|(key, value)| Item { key, value }))
                .collect();
            let item = hs_proto::Repeated::Of(&items?);
            Some(done(AnswerResult::Items(Items { item })))
        }
        _ => None,
    }
}

/// The logs of people's vaults, for their browsers (`docs/protocols/vault.md`). Whoever the
/// device has let in may ask for any and add to any that they have the key of.
#[cfg(vaults)]
#[inline(never)]
fn vaults(shared: &mut Shared, user: Option<&Fingerprint>, ask: RequestAsk<'_>) -> Option<Vec<u8>> {
    use hs_proto::app::VaultLog;

    use crate::vaults::{Added, Told};

    let (now, wall, alone) = (shared.now_ms, shared.wall_millis, shared.fleet.is_none());
    let vaults = &mut shared.vaults;
    match ask {
        RequestAsk::VaultLog(_) | RequestAsk::VaultEntry(_) | RequestAsk::VaultAdd(_)
            if user.is_none() =>
        {
            Some(status(Status::NOT_OWNER))
        }
        RequestAsk::VaultLog(log) => {
            Some(match vaults.log(now, wall, alone, log.try_into().ok()?) {
                Told::Yes((keepers, entries)) => done(AnswerResult::VaultLog(VaultLog {
                    keepers: keepers as u32,
                    entries: &entries,
                })),
                _ => status(Status::NOT_YET),
            })
        }
        RequestAsk::VaultEntry(wanted) => {
            let (log, id) = (wanted.log.try_into().ok()?, wanted.entry.try_into().ok()?);
            Some(match vaults.entry(now, log, id) {
                Told::Yes(entry) => done(AnswerResult::VaultEntry(&entry)),
                Told::NotYet => status(Status::NOT_YET),
                Told::No => status(Status::NOT_FOUND),
            })
        }
        RequestAsk::VaultAdd(entry) => Some(status(match vaults.add(now, wall, alone, entry) {
            Added::Kept => Status::OK,
            Added::NotYet => Status::NOT_YET,
            Added::Wrong => Status::BAD_CARD,
            Added::Full => Status::TOO_MANY,
            Added::Nowhere => Status::NOT_KEPT,
        })),
        _ => None,
    }
}

/// Answers one request from an authenticated browser.
///
/// The groups of requests are functions of their own that are never merged
/// into this one: some check signatures, which needs most of a small chip's
/// stack, and should not have the others' variables under them.
pub(crate) fn handle(shared: &mut Shared, user: Option<&Fingerprint>, request: &[u8]) -> Reply {
    use crate::access::{self, Caller};

    // As things are now, not as they were when the session began.
    let caller = user.and_then(|user| shared.caller(user));
    if caller.is_none() && shared.is_ruled() {
        return Reply::Bytes(status(Status::MAY_NOT));
    }
    if let [OP_MACHINE, request @ ..] = request {
        return Reply::Bytes(match caller {
            Some(Caller::Known(who)) => to_machine(shared, who, request),
            // Nobody that a session is opened with.
            None if user.is_some() && shared.machine.is_some() => {
                alloc::vec![STATUS_NOT_OWNER]
            }
            // From users only: a machine can do more than a switch can.
            _ => alloc::vec![STATUS_BAD_REQUEST],
        });
    }
    // What was asked in bytes before there were messages, or nonsense.
    if request.first().is_none_or(|&first| first < 0x80) {
        return Reply::Bytes(alloc::vec![STATUS_BAD_REQUEST]);
    }
    let Some(ask) = Request::decode(request).and_then(|request| request.ask) else {
        return Reply::Bytes(status(Status::BAD_REQUEST));
    };
    let who = match caller {
        Some(Caller::New(new)) => return Reply::Bytes(access::from_new(shared, &new, ask)),
        #[cfg(recovery)]
        Some(Caller::Returning(way)) => {
            return Reply::Bytes(crate::recovery::from_returning(shared, &way, ask));
        }
        Some(Caller::Meeting(guest)) => {
            return Reply::Bytes(crate::meeting::from_guest(shared, &guest, ask));
        }
        Some(Caller::Known(who)) => Some(who),
        None => None,
    };
    let mut owner = false;
    if let Some(who) = who {
        // Apart from what is asked, as that can change who may do what.
        let people = shared.desk.people();
        let people = people.as_ref().map(|people| people.borrow());
        let Some(asker) = asker(people.as_deref(), who, shared.unix_ms()) else {
            return Reply::Bytes(status(Status::MAY_NOT));
        };
        if let Some(why) = access::refusal(&asker, &ask) {
            return Reply::Bytes(status(why));
        }
        owner = asker.is_admin();
        if let Some(answer) = access::request(shared, &asker, ask) {
            return Reply::Bytes(answer);
        }
    }
    #[cfg(feature = "access")]
    if let (Some(who), RequestAsk::UseCode(once)) = (who, ask) {
        return Reply::Bytes(crate::deeds::use_code(shared, who, once));
    }
    #[cfg(feature = "access")]
    if let RequestAsk::Paper(paper) = ask {
        return Reply::Bytes(access::paper(shared, paper));
    }
    if ask == RequestAsk::App {
        let mut start = Vec::new();
        // It is too long to be put into an answer in memory.
        hs_proto::put_length(&mut start, AnswerResult::APP, shared.app.len());
        return Reply::App(start);
    }
    // One after the other, as each knows its own.
    let reply = cluster(shared, owner, ask);
    let reply = reply.or_else(|| jobs(shared, user, ask));
    let reply = reply.or_else(|| store(shared, ask));
    #[cfg(feature = "branches")]
    let reply = reply.or_else(|| own(shared, user, ask));
    #[cfg(vaults)]
    let reply = reply.or_else(|| vaults(shared, user, ask));
    #[cfg(recovery)]
    let reply = reply.or_else(|| crate::recovery::request(shared, user?, ask));
    let reply = reply.or_else(|| crate::meeting::request(shared, user?, ask));
    let reply = reply.or_else(|| crate::whereabouts::request(shared, ask));
    #[cfg(feature = "programs")]
    let reply = reply.or_else(|| programs(shared, ask));
    #[cfg(feature = "tailscale")]
    let reply = reply.or_else(|| crate::tailnet::request(shared, owner, ask));
    let reply = reply.or_else(|| itself(shared, user, owner, ask));
    // It may be in a fleet now, or in another cell.
    shared
        .desk
        .settle(&shared.fingerprint, shared.fleet.as_ref());
    Reply::Bytes(reply.unwrap_or_else(|| status(Status::BAD_REQUEST)))
}

/// Who asks, by the papers that are here, if there are any.
pub(crate) fn asker(
    people: Option<&hs_access::People>,
    who: hs_access::Who,
    unix_ms: Option<u64>,
) -> Option<hs_access::Asker<'_>> {
    match people {
        Some(people) => people.asker(who, unix_ms),
        None if who == hs_access::Who::Owner => Some(hs_access::Asker::OWNER),
        None => None,
    }
}

#[inline(never)]
fn to_machine(shared: &mut Shared, who: hs_access::Who, request: &[u8]) -> Vec<u8> {
    let unix_ms = shared.unix_ms();
    let people = shared.desk.people();
    let people = people.as_ref().map(|people| people.borrow());
    let asker = asker(people.as_deref(), who, unix_ms);
    match (&mut shared.machine, asker) {
        (Some(machine), Some(asker)) => machine.request_from(&asker, request),
        _ => alloc::vec![STATUS_BAD_REQUEST],
    }
}

/// What every device answers.
#[inline(never)]
fn itself(
    shared: &mut Shared,
    user: Option<&Fingerprint>,
    owner: bool,
    ask: RequestAsk<'_>,
) -> Option<Vec<u8>> {
    use hs_proto::app::{How, Lookup};

    // Only some of what a device can have has to know.
    let _ = user;

    match ask {
        RequestAsk::Info => {
            let network = shared.state.network.as_ref();
            Some(done(AnswerResult::Info(Info {
                output: shared.state.output,
                app_length: shared.app.len() as u32,
                app_hash: &shared.app_hash,
                name: network.map_or("", |network| network.hostname.as_str()),
            })))
        }
        RequestAsk::Addresses => {
            let known = crate::lookup::reachable_at(shared);
            let known: Vec<_> = known
                .iter()
                .map(|(host, port)| Address {
                    port: (*port).into(),
                    host: Some(match host {
                        crate::lookup::At::Ipv4(ip) => AddressHost::Ipv4(ip),
                        crate::lookup::At::Name(name) => AddressHost::Name(name),
                    }),
                })
                .collect();
            let address = hs_proto::Repeated::Of(&known);
            Some(done(AnswerResult::Addresses(Addresses { address })))
        }
        // Anyone the device has let in may learn its lookup: that is how
        // a second person's browser comes to find the device as the
        // first's does.
        RequestAsk::Lookup => {
            let lookup = shared.state.lookup.as_ref();
            Some(done(AnswerResult::Lookup(lookup.map_or_else(
                Lookup::default,
                |lookup| Lookup {
                    token: &lookup.token,
                    server: lookup.host.as_str(),
                },
            ))))
        }
        // Where the device reports to is its owner's to say.
        RequestAsk::SetLookup(given) => {
            if !owner {
                return Some(status(Status::NOT_OWNER));
            }
            let lookup = if given == Lookup::default() {
                None
            } else {
                Some(hs_lookup::Lookup {
                    token: given.token.try_into().ok()?,
                    host: hs_lookup::Host::new(given.server.as_bytes()).ok()?,
                })
            };
            // Set again, or set anew: either way, tell the server now. That
            // is how a browser that has just claimed the record gets it
            // filled.
            shared.state.lookup = lookup;
            shared.state.published.clear();
            shared.publishing.now();
            shared.actions.push_back(crate::Action::Persist);
            Some(status(Status::OK))
        }
        #[cfg(feature = "nearby")]
        RequestAsk::Nearby => Some(done(AnswerResult::Nearby(hs_proto::app::Nearby {
            can: shared.radio,
            on: shared.radio && !shared.state.radio_off,
        }))),
        // Anyone let in may: the new device is whose the request says.
        #[cfg(feature = "nearby")]
        RequestAsk::Introduce(asked) => {
            let device = Fingerprint(asked.device.try_into().ok()?);
            Some(match introduce::ask_for(shared, &device, asked.request)? {
                introduce::Progress::Busy => status(Status::NOT_YET),
                introduce::Progress::Going(heard, answer) => {
                    done(AnswerResult::Introduction(hs_proto::app::Introduction {
                        heard,
                        answer,
                    }))
                }
            })
        }
        #[cfg(feature = "nearby")]
        RequestAsk::SetNearby(on) => {
            if !owner {
                return Some(status(Status::NOT_OWNER));
            }
            if shared.state.radio_off == on {
                shared.state.radio_off = !on;
                shared.actions.push_back(crate::Action::Persist);
            }
            Some(status(Status::OK))
        }
        #[cfg(feature = "pictures")]
        RequestAsk::Watch(on) => {
            let shows = shared.machine.as_ref()?.picture_room().is_some();
            if !shows || user.is_none() {
                return None;
            }
            if on && !shared.hears(user, |machine, asker| machine.may_watch(asker)) {
                return Some(status(Status::MAY_NOT));
            }
            if !on {
                shared.watch = Some(None);
                return Some(done(AnswerResult::Watching(&[])));
            }
            let mut key = [0; 32];
            (shared.entropy)(&mut key);
            shared.watch = Some(Some(key));
            Some(done(AnswerResult::Watching(&key)))
        }
        RequestAsk::OwnWifi => Some(own_wifi(shared)),
        RequestAsk::SetOwnWifi(on) => {
            if !owner {
                return Some(status(Status::NOT_OWNER));
            }
            if shared.hosting.can && shared.state.hosts != on {
                shared.state.hosts = on;
                shared.actions.push_back(crate::Action::Persist);
            }
            Some(own_wifi(shared))
        }
        #[cfg(feature = "certificates")]
        RequestAsk::Roots => Some(roots(shared)),
        // Whoever chooses the roots can pose as the lookup server to the
        // device: only its owner may. A bundle from the owner replaces the
        // one the device has, whatever their versions (the app only gives
        // one newer than the device's, so there is no going back by
        // accident, and no bundle can lock its owner out).
        #[cfg(feature = "certificates")]
        RequestAsk::SetRoots(given) => {
            if user.is_none() || !owner {
                return Some(status(Status::NOT_OWNER));
            }
            hs_chain::Anchors::new(given).ok()?;
            if shared.state.roots != given {
                shared.state.roots = given.to_vec();
                shared.actions.push_back(crate::Action::Persist);
            }
            Some(roots(shared))
        }
        RequestAsk::Switch(how) => {
            let on = match how {
                How::REPORT => shared.state.output,
                How::ON => true,
                How::OFF => false,
                How::TOGGLE => !shared.state.output,
                _ => return None,
            };
            shared.set_output(on);
            Some(done(AnswerResult::Output(on)))
        }
        _ => None,
    }
}

/// The version of the roots the device has.
#[cfg(feature = "certificates")]
fn roots(shared: &Shared) -> Vec<u8> {
    let version = crate::lookup::roots_version(shared);
    done(AnswerResult::RootsVersion(version))
}

/// Jobs the cell hands out exactly once ([`crate::claims`]).
#[inline(never)]
fn jobs(shared: &mut Shared, user: Option<&Fingerprint>, ask: RequestAsk<'_>) -> Option<Vec<u8>> {
    use hs_proto::app::{Job, JobState, Leader, Post};

    use crate::claims::{Answer, MAX_JOB_ID, What};

    let (what, id) = match ask {
        RequestAsk::Post(Post { id, data }) => (What::Post(data), id),
        RequestAsk::Claim(id) => (What::Claim, id),
        RequestAsk::Renew(id) => (What::Renew, id),
        RequestAsk::Done(id) => (What::Done, id),
        RequestAsk::Release(id) => (What::Release, id),
        _ => return None,
    };
    let too_long = matches!(what, What::Post(data) if data.len() > crate::MAX_VALUE_LEN - 41);
    if id.is_empty() || id.len() > MAX_JOB_ID || too_long {
        return Some(status(Status::BAD_REQUEST));
    }
    let Some(user) = user.copied() else {
        return Some(status(Status::NOT_OWNER));
    };
    let mut claims = core::mem::take(&mut shared.claims);
    let outcome = claims.request(shared, &user, what, id);
    shared.claims = claims;
    Some(match outcome {
        Answer::Ok(None) => status(Status::OK),
        Answer::Ok(Some(lease)) => done(AnswerResult::LeaseUntil(lease)),
        Answer::NotLeader => {
            let leader = shared.leader.filter(|leader| *leader != shared.fingerprint);
            let leader = Leader {
                term: shared.term,
                identity: leader.as_ref().map_or(&[], |leader| &leader.0),
                here: false,
            };
            answer(Status::NOT_LEADER, AnswerResult::Leader(leader))
        }
        Answer::Taken(value) => match crate::claims::read(&value) {
            Some(job) => {
                let job = Job {
                    state: JobState(job.state.into()),
                    holder: &job.holder.0,
                    lease_until: job.lease,
                    data: job.data,
                };
                answer(Status::TAKEN, AnswerResult::Job(job))
            }
            None => status(Status::TAKEN),
        },
        Answer::NotYet => status(Status::NOT_YET),
        Answer::NotFound => status(Status::NOT_FOUND),
    })
}

/// The network the device makes while its owner's is gone. `BAD_REQUEST` from a
/// device that cannot.
fn own_wifi(shared: &Shared) -> Vec<u8> {
    let Some((name, password)) = shared.backup_wifi().filter(|_| shared.hosting.can) else {
        return status(Status::BAD_REQUEST);
    };
    let text = |bytes| core::str::from_utf8(bytes).unwrap_or_default();
    done(AnswerResult::OwnWifi(hs_proto::app::OwnWifi {
        on: shared.state.hosts,
        name: text(&name),
        password: text(&password),
    }))
}
