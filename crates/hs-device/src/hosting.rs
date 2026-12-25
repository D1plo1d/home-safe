//! A Wi-Fi network of the device's own while the owner's is gone, for those it lets
//! in to reach it all the same.
//!
//! It is the network a new device makes to be set up over, with a password, and
//! what comes over it is a session like any other
//! ([`Device::handle_setup_udp`]). Off unless the owner switches it on.
//! `docs/protocols/nearby.md` has the whole of it.

use embedded_quic::Instant;
use hs_provision::nearby;

use crate::{Address, Device};

/// The owner's network has to be gone this long: a router that restarts is back
/// sooner, more or less.
const GONE_FOR: u64 = 60_000_000;
/// Once there is no more need, a phone that is connected may stay this long.
const LEAVE_WITHIN: u64 = 5 * 60_000_000;

/// What the device knows for this.
#[derive(Default)]
pub(crate) struct Hosting {
    /// The platform can make a network.
    pub(crate) can: bool,
    /// The channel it is on, while it is there.
    pub(crate) channel: Option<u8>,
    /// Since when the owner's network has been gone.
    gone: Option<Instant>,
    /// Since when it has only been there for whoever is connected.
    ending: Option<Instant>,
}

/// A channel that the device may make a network on anywhere: the one the owner's
/// was on, unless that is one it would have to watch for radar first.
fn allowed(channel: u8) -> u8 {
    match channel {
        1..=11 | 36 | 40 | 44 | 48 | 149 | 153 | 157 | 161 => channel,
        _ => 6,
    }
}

impl<A: Address> Device<A> {
    /// Says that the platform can make a Wi-Fi network: [`Device::hosting`] then
    /// says when.
    pub fn set_hosting(&mut self, can: bool) {
        self.shared.hosting.can = can;
    }

    /// The channel to have the device's backup network on now, or `None` for none.
    /// To be asked for often (every 20 ms or so). It is called
    /// [`Device::backup_wifi`], and packets from it go to
    /// [`Device::handle_setup_udp`]. Meanwhile the platform goes on looking for the
    /// owner's network, without leaving that channel while there are
    /// [`Device::guests`].
    pub fn hosting(&mut self, now: Instant) -> Option<u8> {
        let hosting = &mut self.shared.hosting;
        if self.shared.reachable.is_some() || self.shared.state.network.is_none() {
            hosting.gone = None;
        } else {
            hosting.gone.get_or_insert(now);
        }
        let gone = hosting.gone.is_some_and(|gone| now.since(gone) >= GONE_FOR);
        let can = hosting.can && self.shared.state.hosts;
        let (guests, setup) = (self.guests(), self.offers_setup(now));
        let wanted = can && gone && !setup;
        let hosting = &mut self.shared.hosting;
        if wanted {
            hosting.ending = None;
            hosting
                .channel
                .get_or_insert_with(|| allowed(self.tuner.home()));
        } else if hosting.channel.is_some() {
            let since = *hosting.ending.get_or_insert(now);
            // Being set up again takes the radio's one network of its own.
            if guests == 0 || setup || now.since(since) >= LEAVE_WITHIN {
                hosting.channel = None;
                for slot in self.slots.iter_mut().filter(|slot| slot.setup) {
                    slot.conn.close(now, 0, "its own Wi-Fi is closing");
                }
            }
        }
        self.shared.hosting.channel
    }

    /// How many phones are connected over the device's own network.
    pub fn guests(&self) -> usize {
        let guest = |slot: &&crate::Slot<A>| slot.setup && slot.wt.user.is_some();
        self.slots.iter().filter(guest).count()
    }

    /// The name and password of the backup network. Nobody has them but who is let
    /// in, and they are the same for as long as the device has the same owner.
    pub fn backup_wifi(
        &self,
    ) -> Option<(
        [u8; nearby::BACKUP_NAME_LEN],
        [u8; hs_provision::BACKUP_PASSWORD_LEN],
    )> {
        self.shared.backup_wifi()
    }
}

impl crate::Shared {
    pub(crate) fn backup_wifi(
        &self,
    ) -> Option<(
        [u8; nearby::BACKUP_NAME_LEN],
        [u8; hs_provision::BACKUP_PASSWORD_LEN],
    )> {
        let owner = self.state.users.first()?;
        let password = hs_provision::backup_password(&self.backup_key, owner);
        Some((nearby::backup_name(&self.fingerprint), password))
    }

    /// Whether its radio has to stay on the channel it is on.
    pub(crate) fn radio_is_fixed(&self) -> bool {
        self.reachable.is_some() || self.hosting.channel.is_some()
    }
}
