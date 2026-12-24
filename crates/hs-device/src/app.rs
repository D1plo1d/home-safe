//! The requests a device answers once a session is up.
//!
//! A request is the content of a stream the client opens; the response is
//! what comes back on it. Specified in `docs/protocols/app.md`.

use alloc::vec::Vec;

use hs_crypto::identity::Fingerprint;

use crate::Shared;

/// Describe the device and the web app it serves.
pub const OP_INFO: u8 = 1;
/// Send the device's web app.
pub const OP_APP: u8 = 2;
/// Read or change the switched output.
pub const OP_SWITCH: u8 = 3;
/// List the addresses the device can be reached at, the one to try first
/// first.
pub const OP_ADDRESSES: u8 = 4;

/// The device's lookup: where it says where it is. Ask with nothing to
/// hear it; give a token and a server to set it (the owner only); give a
/// single zero to clear it (the owner only).
pub const OP_LOOKUP: u8 = 5;
/// The roots the device checks its lookup server's certificate against:
/// `06` asks for the version of the bundle it has (zero for none); anyone
/// it has let in may ask. `06 ‖ bundle` gives it a bundle, which replaces
/// the one it has: the owner only, since whoever chooses the roots can
/// pose as the lookup server. Answered `STATUS_OK ‖ version[4]`. A device
/// built without certificate checking answers `STATUS_BAD_REQUEST`.
pub const OP_ROOTS: u8 = 6;

/// An address that is a DNS name, such as `greenhouse-1.local`.
pub const ADDRESS_NAME: u8 = 1;
/// An address that is four bytes of IPv4.
pub const ADDRESS_IPV4: u8 = 2;
/// An address that is sixteen bytes of IPv6. No device reports one yet.
pub const ADDRESS_IPV6: u8 = 3;

/// Introduce another device to this one, so that the two form a cluster.
/// List the devices of the fleet this device knows where to find (its
/// cell's members, and any it was told to start from), and which are up.
pub const OP_PEERS: u8 = 0x22;
/// Who leads the cluster, as far as this device knows.
pub const OP_LEADER: u8 = 0x23;
/// Post a job to the cell: `34 ‖ id length[1] ‖ id ‖ data`. To the cell's
/// leader; any user.
pub const OP_POST: u8 = 0x34;
/// Claim a job for the asking user: `35 ‖ id`. To the cell's leader.
/// Answered `00 ‖ lease until[8]` once a majority of the cell confirms.
pub const OP_CLAIM: u8 = 0x35;
/// Renew a claim's lease: `36 ‖ id`. The holder only.
pub const OP_RENEW: u8 = 0x36;
/// Mark a claimed job done: `37 ‖ id`. The holder only.
pub const OP_DONE: u8 = 0x37;
/// Give a claimed job back: `38 ‖ id`. The holder only.
pub const OP_RELEASE: u8 = 0x38;
/// Make this device part of the owner's fleet: `24 ‖ fleet public key ‖
/// card`, and optionally `‖ identity[32] ‖ transport key[64] ‖ addresses`
/// of a device of the fleet to start from. `24` alone: leave the fleet. The
/// owner only.
pub const OP_FLEET: u8 = 0x24;
/// A newer list of revocations, signed with the fleet key. The owner only.
pub const OP_REVOKE: u8 = 0x25;
/// The roster of this device's cell, signed with the fleet key: `27 ‖
/// roster`. The owner only.
pub const OP_ROSTER: u8 = 0x27;

/// The fingerprint of the key this device signs its data with, for its card
/// to name: `28`, answered `00 ‖ fingerprint[32]`; zeros: it writes none.
pub const OP_SIGNER: u8 = 0x28;

/// How this device's cell stands with what its machines agree on (feature `records`,
/// `docs/protocols/records.md`): `2a`, answered `00 ‖ state[1] ‖ count[4] ‖ name[32] ‖
/// (device[8] ‖ flags[1]) × n`.
pub const OP_STANDING: u8 = 0x2a;
/// This device goes on without the others of its cell that are gone: `2b ‖ statement`
/// ([`hs_card::CarryOn`], signed with the fleet key). The owner only.
/// [`STATUS_NOT_NEWER`]: it is not for the cell as it is now; look again.
pub const OP_CARRY_ON: u8 = 0x2b;
/// If this device's cell is of two, which of them goes on without the other when they
/// lose touch: `2c ‖ device[8]`, by the first bytes of its identity. The owner only.
/// [`STATUS_NOT_YET`]: both have to be there for that. `00` says that it is being done:
/// [`OP_STANDING`] says when it is.
pub const OP_FIRST: u8 = 0x2c;

/// Write to one branch of this device's own data: `70 ‖ audience[1] ‖ name
/// length[1] ‖ branch ‖ change × n`, all of it or nothing. `audience` is who
/// can read it: this device alone (`00`), its cell too (`01`), or the whole
/// fleet (`02`). A change sets an item, `01 ‖
/// name length[1] ‖ name ‖ value length[2] ‖ value`, or removes one, `00 ‖
/// name length[1] ‖ name`. Any user. Answered once it is kept.
pub const OP_WRITE: u8 = 0x70;
/// Read an item of a device's own data, this one's or any other's of the
/// fleet: `71 ‖ writer[32] ‖ audience[1] ‖ name length[1] ‖ branch ‖ name`.
/// [`STATUS_NOT_FOR_THIS`]: this device is none of the audience. Answered
/// `00 ‖ as of ‖ value`, or `08 ‖ as of`: there is no such item. For another
/// device's it is [`STATUS_NOT_YET`] at first: ask again shortly.
///
/// `as of = newest[1] ‖ version[8] ‖ time[8]`: whether this is the newest
/// the writer is known to have said, which version of the branch, and when
/// (Unix milliseconds, or zero: unknown).
pub const OP_READ: u8 = 0x71;
/// List this device's own branches: answered `00 ‖ (audience[1] ‖ name
/// length[1] ‖ name ‖ version[8] ‖ items[4]) × n`.
pub const OP_BRANCHES: u8 = 0x72;
/// List the items of one of them: `73 ‖ audience[1] ‖ name length[1] ‖ branch ‖ after`,
/// `after` being the last name of the previous answer, or nothing. Answered
/// `00 ‖ (name length[1] ‖ name ‖ value length[2] ‖ value) × n`, as many as
/// make a few kilobytes; none: that was all.
pub const OP_ITEMS: u8 = 0x73;

/// Hand this device a firmware release: `50 ‖ record` (signed by the
/// project's release key). Answered `00 ‖ what[1] ‖ index[4]`, the piece it
/// wants first (nothing: it has the whole release), or a status. Any user;
/// the release key and the fleet's policy decide.
pub const OP_UPDATE_RECORD: u8 = 0x50;
/// A piece of the release handed over: `51 ‖ what[1] ‖ index[4] ‖ bytes`
/// (`docs/protocols/updates.md`). Answered `00 ‖ what[1] ‖ index[4]`, the
/// next piece it wants, or `00` alone once it has the whole release;
/// `01` if the piece did not check out.
pub const OP_UPDATE_PIECE: u8 = 0x51;
/// The fleet's update policy, signed with the fleet key: `52 ‖ policy`.
/// The owner only.
pub const OP_UPDATE_POLICY: u8 = 0x52;
/// Where updates stand: answered `00 ‖ status` (`docs/protocols/updates.md`).
pub const OP_UPDATES: u8 = 0x53;

/// A request for the machine the device is ([`crate::Machine`]), if it is one:
/// `60 ‖ request`. The answer is the machine's.
pub const OP_MACHINE: u8 = 0x60;

/// Read a key of the data the cluster shares.
pub const OP_GET: u8 = 0x30;
/// Set a key of the data the cluster shares.
pub const OP_SET: u8 = 0x31;
/// Delete a key of the data the cluster shares.
pub const OP_DELETE: u8 = 0x32;
/// List the keys of the data the cluster shares that start with a prefix,
/// with their values.
pub const OP_LIST: u8 = 0x33;

/// List the programs on the device.
pub const OP_PROGRAMS: u8 = 0x10;
/// Install a program on a channel.
pub const OP_INSTALL: u8 = 0x11;
/// Follow a channel.
pub const OP_FOLLOW: u8 = 0x12;
/// Pass a request to the running program.
pub const OP_CALL: u8 = 0x13;

/// The largest program that can be installed.
pub const MAX_PROGRAM_LEN: usize = 64 * 1024;

/// The response starts with this when the request was carried out.
pub const STATUS_OK: u8 = 0;
/// The response is this byte alone when the request was not understood.
pub const STATUS_BAD_REQUEST: u8 = 1;

/// What was sent is not a program this device can run.
pub const STATUS_NOT_A_PROGRAM: u8 = 2;
/// The new program would not take over the running one's state. The
/// running one carries on.
pub const STATUS_STATE_REFUSED: u8 = 3;
/// The program failed to answer.
pub const STATUS_PROGRAM_FAILED: u8 = 4;
/// There is no program there.
pub const STATUS_NO_PROGRAM: u8 = 5;
/// Only the device's owner may ask that.
pub const STATUS_NOT_OWNER: u8 = 6;
/// The device already has as many peers as it can keep.
pub const STATUS_TOO_MANY: u8 = 7;
/// The key has no value.
pub const STATUS_NOT_FOUND: u8 = 8;
/// The key or value is too long, or the store has no room for it.
pub const STATUS_TOO_LARGE: u8 = 9;
/// The card is not signed by that fleet key or is not for this device; or
/// the list of revocations is not signed by the fleet's key, or is not
/// newer than the one the device has; or the device has no fleet.
pub const STATUS_BAD_CARD: u8 = 10;
/// This device does not lead its cell: `0b ‖ 00`, or `0b ‖ 01 ‖ identity[32]`
/// of the leader to ask.
pub const STATUS_NOT_LEADER: u8 = 11;
/// Someone else holds the job, or it is done: `0c ‖ the job's value`.
pub const STATUS_TAKEN: u8 = 12;
/// Not yet confirmed by a majority of the cell (or the leader is catching
/// up): ask again shortly.
pub const STATUS_NOT_YET: u8 = 13;
/// A release the fleet's update policy does not take.
pub const STATUS_NOT_ALLOWED: u8 = 14;
/// A release no newer than what the device has.
pub const STATUS_NOT_NEWER: u8 = 15;
/// Updates are not set up on this device (its firmware did not say what
/// it is).
pub const STATUS_NO_UPDATES: u8 = 16;

/// This device has nowhere to keep data of its own.
pub const STATUS_NOT_KEPT: u8 = 17;
/// Nobody that has the item, or the key to it, answered with anything that
/// checked out.
pub const STATUS_UNREACHABLE: u8 = 18;
/// The item is for other devices than this one.
pub const STATUS_NOT_FOR_THIS: u8 = 19;

/// Leave the output as it is and report it.
pub const SWITCH_GET: u8 = 0;
/// Turn the output on.
pub const SWITCH_ON: u8 = 1;
/// Turn the output off.
pub const SWITCH_OFF: u8 = 2;
/// Flip the output.
pub const SWITCH_TOGGLE: u8 = 3;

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
/// First byte of the answer to a ping.
pub const DATAGRAM_PONG: u8 = b'p';

/// What to send back.
pub(crate) enum Reply {
    /// These bytes.
    Bytes(Vec<u8>),
    /// A success status followed by the device's web app.
    App,
}

/// The longest request that starts with this byte.
pub(crate) fn max_request_len(first: u8) -> usize {
    if cfg!(feature = "programs") && first == OP_INSTALL {
        MAX_PROGRAM_LEN + 2
    } else if first == OP_MACHINE {
        crate::MAX_MACHINE_REQUEST + 1
    } else {
        4096
    }
}

#[cfg(feature = "programs")]
fn programs(shared: &mut Shared, request: &[u8]) -> Option<Vec<u8>> {
    use hs_programs::{Channel, Error};

    let status = |result: Result<(), Error>| {
        alloc::vec![match result {
            Ok(()) => STATUS_OK,
            Err(Error::NotAProgram) => STATUS_NOT_A_PROGRAM,
            Err(Error::StateRefused) => STATUS_STATE_REFUSED,
            Err(Error::Failed) => STATUS_PROGRAM_FAILED,
            Err(Error::Missing) => STATUS_NO_PROGRAM,
        }]
    };
    Some(match request {
        [OP_PROGRAMS] => {
            let programs = &shared.programs;
            let mut out = alloc::vec![
                STATUS_OK,
                programs.following().to_byte(),
                u8::from(programs.is_running()),
            ];
            for channel in [Channel::Stable, Channel::Beta] {
                match programs.hash(channel) {
                    Some(hash) => {
                        out.push(1);
                        out.extend_from_slice(&hash);
                    }
                    None => out.push(0),
                }
            }
            out
        }
        [OP_INSTALL, channel, wasm @ ..] => {
            let channel = Channel::from_byte(*channel)?;
            let result = shared.programs.install(channel, wasm.to_vec());
            if result.is_ok() {
                shared
                    .actions
                    .push_back(crate::Action::StoreProgram(channel));
            }
            status(result)
        }
        [OP_FOLLOW, channel] => {
            let channel = Channel::from_byte(*channel)?;
            let result = shared.programs.follow(channel);
            if result.is_ok() && shared.state.beta != (channel == Channel::Beta) {
                shared.state.beta = channel == Channel::Beta;
                shared.actions.push_back(crate::Action::Persist);
            }
            status(result)
        }
        [OP_CALL, payload @ ..] => {
            let mut output = shared.state.output;
            match shared.programs.call(&mut output, payload) {
                Ok(response) => {
                    shared.set_output(output);
                    let mut out = alloc::vec![STATUS_OK];
                    out.extend_from_slice(&response);
                    out
                }
                Err(error) => status(Err(error)),
            }
        }
        _ => return None,
    })
}

/// The first IPv4 address and port in a list of addresses in the form
/// [`OP_ADDRESSES`] answers with, or `None` if there is none. `Err` if the
/// list is malformed.
fn first_ipv4(mut list: &[u8]) -> Result<Option<([u8; 4], u16)>, ()> {
    let mut found = None;
    while let [kind, p, q, len, rest @ ..] = list {
        let (host, tail) = rest.split_at_checked(usize::from(*len)).ok_or(())?;
        if *kind == ADDRESS_IPV4 && found.is_none() {
            found = Some((
                host.try_into().map_err(|_| ())?,
                u16::from_be_bytes([*p, *q]),
            ));
        }
        list = tail;
    }
    if list.is_empty() { Ok(found) } else { Err(()) }
}

#[inline(never)]
fn cluster(shared: &mut Shared, user: Option<&Fingerprint>, request: &[u8]) -> Option<Vec<u8>> {
    use crate::{Action, MAX_PEERS, Peer};
    use hs_cert::{TRANSPORT_PUBLIC_LEN, TransportPublic};

    let owner = user.is_some() && shared.state.users.first() == user;
    let status = |status: u8| Some(alloc::vec![status]);
    match request {
        [OP_UPDATE_RECORD, record @ ..] => {
            use crate::update::Refused;
            match shared.updates.take_record(record, Vec::new()) {
                Ok(()) => {
                    let mut out = alloc::vec![STATUS_OK];
                    out.extend_from_slice(&shared.updates.next_wanted());
                    Some(out)
                }
                Err(Refused::BadRecord) => status(STATUS_BAD_CARD),
                Err(Refused::NotAllowed) => status(STATUS_NOT_ALLOWED),
                Err(Refused::NotNewer) => status(STATUS_NOT_NEWER),
                Err(Refused::Off) => status(STATUS_NO_UPDATES),
            }
        }
        [OP_UPDATE_PIECE, what, i0, i1, i2, i3, bytes @ ..] => {
            let index = u32::from_be_bytes([*i0, *i1, *i2, *i3]);
            if !shared.updates.take_piece(*what, index, bytes) {
                return status(STATUS_BAD_REQUEST);
            }
            let mut out = alloc::vec![STATUS_OK];
            out.extend_from_slice(&shared.updates.next_wanted());
            Some(out)
        }
        [OP_UPDATE_POLICY, policy @ ..] => {
            if !owner {
                return status(STATUS_NOT_OWNER);
            }
            let Some(fleet) = &shared.fleet else {
                return status(STATUS_BAD_CARD);
            };
            let public = fleet.public.clone();
            if shared.updates.take_policy(policy, &public) {
                status(STATUS_OK)
            } else {
                status(STATUS_BAD_CARD)
            }
        }
        [OP_UPDATES] => {
            let mut out = alloc::vec![STATUS_OK];
            out.extend_from_slice(&shared.updates.status());
            Some(out)
        }
        [OP_FLEET, rest @ ..] => {
            if !owner {
                return status(STATUS_NOT_OWNER);
            }
            if rest.is_empty() {
                if shared.fleet.take().is_some() {
                    shared.actions.push_back(Action::PersistFleet);
                    shared.actions.push_back(Action::PersistRevocations);
                }
                return status(STATUS_OK);
            }
            let (public, rest) = rest.split_at_checked(hs_card::FLEET_PUBLIC_LEN)?;
            let (card, start) = rest.split_at_checked(hs_card::CARD_LEN)?;
            let start = if start.is_empty() {
                None
            } else {
                let (identity, rest) = start.split_at_checked(32)?;
                let (transport, addresses) = rest.split_at_checked(TRANSPORT_PUBLIC_LEN)?;
                let Ok(address) = first_ipv4(addresses) else {
                    return status(STATUS_BAD_REQUEST);
                };
                Some(Peer {
                    identity: Fingerprint(identity.try_into().ok()?),
                    transport: TransportPublic(transport.try_into().ok()?),
                    address,
                })
            };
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
            match crate::fleet::Fleet::new(
                public,
                card,
                &shared.fingerprint,
                &shared.transport_public,
                shared.holding.signer(),
            ) {
                Some(mut fleet) => {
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
                    status(STATUS_OK)
                }
                None => status(STATUS_BAD_CARD),
            }
        }
        [OP_SIGNER] => {
            let mut out = alloc::vec![STATUS_OK];
            out.extend_from_slice(&shared.holding.signer().unwrap_or_default());
            Some(out)
        }
        [OP_ROSTER, roster @ ..] => {
            if !owner {
                return status(STATUS_NOT_OWNER);
            }
            if shared
                .fleet
                .as_mut()
                .is_some_and(|fleet| fleet.take_roster(roster))
            {
                shared.new_roster = true;
                shared.actions.push_back(Action::PersistFleet);
                status(STATUS_OK)
            } else {
                status(STATUS_BAD_CARD)
            }
        }
        #[cfg(feature = "records")]
        [OP_STANDING] => {
            let mut out = alloc::vec![STATUS_OK];
            let up = &shared.peers_up;
            out.extend_from_slice(&shared.records.status(shared.fleet.as_ref(), up));
            Some(out)
        }
        #[cfg(feature = "records")]
        [OP_CARRY_ON, statement @ ..] => {
            if !owner {
                return status(STATUS_NOT_OWNER);
            }
            let Some(fleet) = &shared.fleet else {
                return status(STATUS_BAD_CARD);
            };
            if shared.records.carry_on(statement, fleet) {
                shared.save_own();
                status(STATUS_OK)
            } else {
                status(STATUS_NOT_NEWER)
            }
        }
        #[cfg(feature = "records")]
        [OP_FIRST, who @ ..] => {
            if !owner {
                return status(STATUS_NOT_OWNER);
            }
            let Ok(who) = who.try_into() else {
                return status(STATUS_BAD_REQUEST);
            };
            if shared.records.prefer(who) {
                shared.save_own();
                status(STATUS_OK)
            } else {
                status(STATUS_NOT_YET)
            }
        }
        [OP_REVOKE, list @ ..] => {
            if !owner {
                return status(STATUS_NOT_OWNER);
            }
            if shared
                .fleet
                .as_mut()
                .is_some_and(|fleet| fleet.revoke(list))
            {
                shared.actions.push_back(Action::PersistRevocations);
                status(STATUS_OK)
            } else {
                status(STATUS_BAD_CARD)
            }
        }
        [OP_LEADER] => {
            let mut out = alloc::vec![STATUS_OK];
            out.extend_from_slice(&shared.term.to_be_bytes());
            match shared.leader {
                None => out.push(0),
                Some(leader) if leader == shared.fingerprint => out.push(1),
                Some(leader) => {
                    out.push(2);
                    out.extend_from_slice(&leader.0);
                }
            }
            Some(out)
        }
        [OP_PEERS] => {
            let mut out = alloc::vec![STATUS_OK];
            for peer in &shared.state.peers {
                out.extend_from_slice(&peer.identity.0);
                out.push(u8::from(shared.peers_up.contains(&peer.identity)));
                match peer.address {
                    None => out.extend_from_slice(&[0; 7]),
                    Some((ip, port)) => {
                        out.push(1);
                        out.extend_from_slice(&ip);
                        out.extend_from_slice(&port.to_be_bytes());
                    }
                }
            }
            Some(out)
        }
        _ => None,
    }
}

/// The data the cluster shares: any user of the device may read and write
/// it. Every device of the cluster holds a copy.
#[inline(never)]
fn store(shared: &mut Shared, request: &[u8]) -> Option<Vec<u8>> {
    use crate::{Action, MAX_KEY_LEN, MAX_STORE_BYTES, MAX_VALUE_LEN};

    use crate::cluster::scope_of;

    let status = |status: u8| Some(alloc::vec![status]);
    // Both copies together must fit where they are kept.
    let room = |shared: &Shared, key: &[u8], value: Option<usize>| {
        let scope = scope_of(key);
        let other: usize = (0..shared.stores.len())
            .filter(|&s| s != scope)
            .map(|s| shared.stores[s].stored_len())
            .sum();
        2 + other + shared.stores[scope].stored_len_with(key, value) <= MAX_STORE_BYTES
    };
    match request {
        [OP_GET, key @ ..] => Some(match shared.stores[scope_of(key)].get(key) {
            Some(value) => {
                let mut out = alloc::vec![STATUS_OK];
                out.extend_from_slice(value);
                out
            }
            None => alloc::vec![STATUS_NOT_FOUND],
        }),
        // Jobs change only through their own requests.
        [OP_SET | OP_DELETE, ..]
            if request.get(1..).is_some_and(|rest| {
                let key = if request[0] == OP_SET {
                    rest.get(1..).unwrap_or_default()
                } else {
                    rest
                };
                scope_of(key) == crate::cluster::CLAIMS
            }) =>
        {
            status(STATUS_BAD_REQUEST)
        }
        // A key that belongs to another device is written on that device.
        [OP_SET | OP_DELETE, ..]
            if request.get(1..).is_some_and(|rest| {
                let key = if request[0] == OP_SET {
                    rest.get(1..).unwrap_or_default()
                } else {
                    rest
                };
                crate::cluster::owner_of(key)
                    .is_some_and(|owner| owner != shared.fingerprint.0[..8])
            }) =>
        {
            status(STATUS_BAD_REQUEST)
        }
        [OP_SET, key_len, rest @ ..] => {
            let (key, value) = rest.split_at_checked(usize::from(*key_len))?;
            if key.is_empty()
                || key.len() > MAX_KEY_LEN
                || value.len() > MAX_VALUE_LEN
                || !room(shared, key, Some(value.len()))
            {
                return status(STATUS_TOO_LARGE);
            }
            let change = shared.stores[scope_of(key)].set(shared.wall_millis, key, value);
            shared.outgoing.push(change);
            shared.store_changed = true;
            shared.actions.push_back(Action::PersistStore);
            status(STATUS_OK)
        }
        [OP_DELETE, key @ ..] => {
            if key.is_empty() || key.len() > MAX_KEY_LEN {
                return status(STATUS_TOO_LARGE);
            }
            if shared.stores[scope_of(key)].get(key).is_some() {
                // A deletion is remembered, so it takes room too.
                if !room(shared, key, None) {
                    return status(STATUS_TOO_LARGE);
                }
                let change = shared.stores[scope_of(key)].delete(shared.wall_millis, key);
                shared.outgoing.push(change);
                shared.store_changed = true;
                shared.actions.push_back(Action::PersistStore);
            }
            status(STATUS_OK)
        }
        [OP_LIST, prefix @ ..] => {
            let mut out = alloc::vec![STATUS_OK];
            for (key, value) in shared
                .stores
                .iter()
                .flat_map(|store| store.iter())
                .filter(|(key, _)| key.starts_with(prefix))
            {
                out.push(key.len() as u8);
                out.extend_from_slice(key);
                out.extend_from_slice(&(value.len() as u16).to_be_bytes());
                out.extend_from_slice(value);
            }
            Some(out)
        }
        _ => None,
    }
}

/// The data devices write each for themselves and keep for each other
/// ([`crate::own`]): any user of the device may read all of it, and write
/// this device's.
#[cfg(feature = "branches")]
#[inline(never)]
fn own(shared: &mut Shared, user: Option<&Fingerprint>, request: &[u8]) -> Option<Vec<u8>> {
    use crate::audience::Audience;
    use crate::holding::Answer;
    use crate::own::{NotWritten, read_item, read_write};

    fn audience(rest: &[u8]) -> Option<(Audience, &[u8])> {
        let (&byte, rest) = rest.split_first()?;
        Some((Audience::from_byte(byte)?, rest))
    }

    /// Bytes of items in one answer, about.
    const PAGE: usize = 3 * 1024;

    let (&op, rest) = request.split_first()?;
    if !(OP_WRITE..=OP_ITEMS).contains(&op) {
        return None;
    }
    if user.is_none() {
        return Some(alloc::vec![STATUS_NOT_OWNER]);
    }
    match op {
        OP_WRITE => {
            let outcome = shared
                .holding
                .write(read_write(rest)?, shared.fleet.as_ref());
            shared.save_own();
            Some(alloc::vec![match outcome {
                Ok(()) => STATUS_OK,
                Err(NotWritten::NotKept) => STATUS_NOT_KEPT,
                Err(NotWritten::TooLarge) => STATUS_TOO_LARGE,
                Err(NotWritten::TooMany) => STATUS_TOO_MANY,
            }])
        }
        OP_READ => {
            let (writer, rest) = rest.split_first_chunk::<32>()?;
            let (audience, rest) = audience(rest)?;
            let (branch, name) = read_item(rest)?;
            let (now, wall) = (shared.now_ms, shared.wall_millis);
            let answer = shared
                .holding
                .read(now, wall, *writer, (audience, branch), name);
            Some(match answer {
                Answer::NotYet => alloc::vec![STATUS_NOT_YET],
                Answer::Unreachable => alloc::vec![STATUS_UNREACHABLE],
                Answer::NotForThis => alloc::vec![STATUS_NOT_FOR_THIS],
                Answer::Found {
                    value,
                    newest,
                    version,
                    time,
                } => {
                    let status = if value.is_some() {
                        STATUS_OK
                    } else {
                        STATUS_NOT_FOUND
                    };
                    let mut out = alloc::vec![status, u8::from(newest)];
                    out.extend_from_slice(&version.to_be_bytes());
                    out.extend_from_slice(&time.to_be_bytes());
                    out.extend_from_slice(value.as_deref().unwrap_or_default());
                    out
                }
            })
        }
        OP_BRANCHES if rest.is_empty() => {
            let mut out = alloc::vec![STATUS_OK];
            for (audience, name, version, items) in shared.holding.branches() {
                out.extend_from_slice(&[audience as u8, name.len() as u8]);
                out.extend_from_slice(name);
                out.extend_from_slice(&version.to_be_bytes());
                out.extend_from_slice(&(items as u32).to_be_bytes());
            }
            Some(out)
        }
        OP_ITEMS => {
            let (audience, rest) = audience(rest)?;
            let (branch, after) = read_item(rest)?;
            let Some(items) = shared.holding.items(audience, branch, after) else {
                return Some(alloc::vec![STATUS_NOT_FOUND]);
            };
            let mut out = alloc::vec![STATUS_OK];
            for item in items {
                let (name, value) = read_item(&item)?;
                if out.len() > 1 && out.len() + 3 + name.len() + value.len() > PAGE {
                    break;
                }
                out.push(name.len() as u8);
                out.extend_from_slice(name);
                out.extend_from_slice(&(value.len() as u16).to_be_bytes());
                out.extend_from_slice(value);
            }
            Some(out)
        }
        _ => None,
    }
}

/// Answers one request from an authenticated browser.
///
/// The groups of requests are functions of their own that are never merged
/// into this one: some check signatures, which needs most of a small chip's
/// stack, and should not have the others' variables under them.
pub(crate) fn handle(shared: &mut Shared, user: Option<&Fingerprint>, request: &[u8]) -> Reply {
    if let Some(reply) = cluster(shared, user, request) {
        return Reply::Bytes(reply);
    }
    if let Some(reply) = jobs(shared, user, request) {
        return Reply::Bytes(reply);
    }
    if let Some(reply) = store(shared, request) {
        return Reply::Bytes(reply);
    }
    #[cfg(feature = "branches")]
    if let Some(reply) = own(shared, user, request) {
        return Reply::Bytes(reply);
    }
    #[cfg(feature = "programs")]
    if let Some(reply) = programs(shared, request) {
        return Reply::Bytes(reply);
    }
    #[cfg(feature = "tailscale")]
    if let Some(reply) = crate::tailnet::request(shared, user, request) {
        return Reply::Bytes(reply);
    }
    let bad = || Reply::Bytes(alloc::vec![STATUS_BAD_REQUEST]);
    match request {
        [OP_INFO] => {
            let mut out = alloc::vec![STATUS_OK, u8::from(shared.state.output)];
            out.extend_from_slice(&(shared.app.len() as u32).to_be_bytes());
            out.extend_from_slice(&shared.app_hash);
            if let Some(network) = &shared.state.network {
                out.extend_from_slice(network.hostname.as_str().as_bytes());
            }
            Reply::Bytes(out)
        }
        [OP_APP] => Reply::App,
        [OP_ADDRESSES] => {
            let mut out = alloc::vec![STATUS_OK];
            out.extend_from_slice(&crate::lookup::addresses(shared));
            Reply::Bytes(out)
        }
        // Anyone the device has let in may learn its lookup: that is how
        // a second person's browser comes to find the device as the
        // first's does.
        [OP_LOOKUP] => {
            let mut out = alloc::vec![STATUS_OK];
            if let Some(lookup) = &shared.state.lookup {
                out.extend_from_slice(&lookup.to_bytes());
            }
            Reply::Bytes(out)
        }
        // Where the device reports to is its owner's to say.
        [OP_LOOKUP, given @ ..] => {
            if user != shared.state.users.first() {
                return Reply::Bytes(alloc::vec![STATUS_NOT_OWNER]);
            }
            let lookup = match given {
                [0] => None,
                given => match hs_lookup::Lookup::from_bytes(given) {
                    Ok(lookup) => Some(lookup),
                    Err(_) => return bad(),
                },
            };
            // Set again, or set anew: either way, tell the server now. That
            // is how a browser that has just claimed the record gets it
            // filled.
            shared.state.lookup = lookup;
            shared.state.published.clear();
            shared.publishing.now();
            shared.actions.push_back(crate::Action::Persist);
            Reply::Bytes(alloc::vec![STATUS_OK])
        }
        // Whoever chooses the roots can pose as the lookup server to the
        // device: only its owner may. A bundle from the owner replaces the
        // one the device has, whatever their versions (the app only gives
        // one newer than the device's, so there is no going back by
        // accident, and no bundle can lock its owner out).
        #[cfg(feature = "certificates")]
        [OP_ROOTS, given @ ..] => {
            if !given.is_empty() {
                if user.is_none() || user != shared.state.users.first() {
                    return Reply::Bytes(alloc::vec![STATUS_NOT_OWNER]);
                }
                if hs_chain::Anchors::new(given).is_err() {
                    return bad();
                }
                if shared.state.roots != given {
                    shared.state.roots = given.to_vec();
                    shared.actions.push_back(crate::Action::Persist);
                }
            }
            let mut out = alloc::vec![STATUS_OK];
            out.extend_from_slice(&crate::lookup::roots_version(shared).to_be_bytes());
            Reply::Bytes(out)
        }
        // From users only: a machine can do more than a switch can.
        [OP_MACHINE, request @ ..] if user.is_some() => {
            let owner = user == shared.state.users.first();
            match &mut shared.machine {
                Some(machine) => Reply::Bytes(machine.request(owner, request)),
                None => bad(),
            }
        }
        [OP_SWITCH, how] => {
            let on = match *how {
                SWITCH_GET => shared.state.output,
                SWITCH_ON => true,
                SWITCH_OFF => false,
                SWITCH_TOGGLE => !shared.state.output,
                _ => return bad(),
            };
            shared.set_output(on);
            Reply::Bytes(alloc::vec![STATUS_OK, u8::from(on)])
        }
        _ => bad(),
    }
}

/// Jobs the cell hands out exactly once ([`crate::claims`]).
#[inline(never)]
fn jobs(shared: &mut Shared, user: Option<&Fingerprint>, request: &[u8]) -> Option<Vec<u8>> {
    use crate::claims::{Answer, MAX_JOB_ID};

    let (&op, rest) = request.split_first()?;
    if !(OP_POST..=OP_RELEASE).contains(&op) {
        return None;
    }
    let (id, data) = if op == OP_POST {
        let (&len, rest) = rest.split_first()?;
        rest.split_at_checked(usize::from(len))?
    } else {
        (rest, &[][..])
    };
    if id.is_empty() || id.len() > MAX_JOB_ID || data.len() > crate::MAX_VALUE_LEN - 41 {
        return Some(alloc::vec![STATUS_BAD_REQUEST]);
    }
    let Some(user) = user.copied() else {
        return Some(alloc::vec![STATUS_NOT_OWNER]);
    };
    let mut claims = core::mem::take(&mut shared.claims);
    let answer = claims.request(shared, &user, op, id, data);
    shared.claims = claims;
    Some(match answer {
        Answer::Ok(bytes) => {
            let mut out = alloc::vec![STATUS_OK];
            out.extend_from_slice(&bytes);
            out
        }
        Answer::NotLeader => {
            let mut out = alloc::vec![STATUS_NOT_LEADER];
            match shared.leader {
                Some(leader) if leader != shared.fingerprint => {
                    out.push(1);
                    out.extend_from_slice(&leader.0);
                }
                _ => out.push(0),
            }
            out
        }
        Answer::Taken(value) => {
            let mut out = alloc::vec![STATUS_TAKEN];
            out.extend_from_slice(&value);
            out
        }
        Answer::NotYet => alloc::vec![STATUS_NOT_YET],
        Answer::NotFound => alloc::vec![STATUS_NOT_FOUND],
    })
}
