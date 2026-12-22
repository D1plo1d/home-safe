//! An SD card, for what the device keeps for others of its fleet (feature
//! `sd-card`; `docs/protocols/card.md`).
//!
//! The card is on the chip's second SPI bus, as any plain card holder is
//! wired. It is looked for once, when the device is first in a fleet; a
//! device without one, or whose card fails or is taken out, goes on keeping
//! a little in memory, and finds a card put in later when it next starts.
//!
//! Reading and writing are done in the main loop, like flash: a shard takes
//! some tens of milliseconds.
//!
//! **Never run on a chip**, like the rest of this firmware. What is above
//! the SPI bus (the file on the card, and the store in it) is `hs-shelf`,
//! which is tested on a computer.

use alloc::vec::Vec;

use embedded_hal_bus::spi::ExclusiveDevice;
use esp_hal::Blocking;
use esp_hal::delay::Delay;
use esp_hal::gpio::Output;
use esp_hal::spi::master::{Config, Spi};
use esp_hal::time::Rate;
use hs_device::{Action, Device, Instant, Shelved};
use hs_shelf::Found;
use hs_shelf::card::embedded_sdmmc::SdCard;
use hs_shelf::card::{Card, Problem};

use crate::board;

/// What a card has to be started at.
pub const START: Rate = Rate::from_khz(400);
/// What any card manages after that, on short wires.
const FAST: Rate = Rate::from_mhz(20);

type Bus = Spi<'static, Blocking>;
type Blocks = SdCard<ExclusiveDevice<Bus, Output<'static>, Delay>, Delay>;

/// How a card is talked to: SPI mode 0, at `rate`.
pub fn config(rate: Rate) -> Config {
    Config::default().with_frequency(rate)
}

/// Where a card may be.
pub enum Slot {
    /// Not looked yet.
    Unknown(Bus, Output<'static>),
    /// There is one.
    Open(Card<Blocks>),
    /// There is none, or it is of no use.
    Empty,
}

impl Slot {
    /// `bus`: with its pins, at [`START`]; `select`: high.
    pub fn new(bus: Bus, select: Output<'static>) -> Self {
        Self::Unknown(bus, select)
    }

    /// Does what the device core asks of the card. Anything but a card
    /// action is left alone.
    pub fn act(
        &mut self,
        device: &mut Device<core::net::SocketAddr>,
        now: Instant,
        entropy: fn(&mut [u8]),
        action: Action,
    ) {
        let done = match action {
            Action::OpenCard => {
                let Some(key) = device.card_key() else {
                    return;
                };
                let found = match core::mem::replace(self, Self::Empty) {
                    Self::Unknown(bus, select) => start(bus, select).and_then(|blocks| {
                        Card::open(blocks, board::CARD_BYTES, board::ROOM.copies, key, entropy)
                    }),
                    Self::Open(mut card) => card.open_again(key).map(|found| (card, found)),
                    Self::Empty => return,
                };
                found.map(|(card, found)| {
                    device.card_opened(now, card.room(), shelved(found));
                    *self = Self::Open(card);
                })
            }
            // What is there stays, sealed; another fleet's key does not
            // open it, and its room is used again.
            Action::CloseCard => return,
            Action::CardKeep {
                name,
                note,
                contents,
            } => {
                let Self::Open(card) = self else { return };
                card.put(&name, &note, &contents).map(|kept| {
                    if !kept {
                        // Somebody's own files have taken the rest.
                        device.card_room(now, card.room());
                    }
                })
            }
            Action::CardForget(name) => {
                let Self::Open(card) = self else { return };
                card.remove(&name)
            }
            Action::CardRead(name) => {
                let Self::Open(card) = self else { return };
                card.get(&name)
                    .map(|contents| device.card_read(now, &name, contents))
            }
            _ => return,
        };
        if done.is_err() {
            *self = Self::Empty;
            device.card_lost(now);
        }
    }
}

fn shelved(found: Vec<Found>) -> Vec<Shelved> {
    found
        .into_iter()
        .map(|found| Shelved {
            name: found.name,
            note: found.note,
            len: found.len,
        })
        .collect()
}

/// Starts the card, if there is one.
fn start(mut bus: Bus, select: Output<'static>) -> Result<Blocks, Problem> {
    // A card needs 74 clocks to itself, not selected, before the first
    // command.
    bus.write(&[0xff; 10]).map_err(|_| Problem::Gone)?;
    let device = ExclusiveDevice::new(bus, select, Delay::new()).map_err(|_| Problem::Gone)?;
    let card = SdCard::new(device, Delay::new());
    card.num_bytes().map_err(|_| Problem::Gone)?;
    card.spi(|device| device.bus_mut().apply_config(&config(FAST)))
        .map_err(|_| Problem::Gone)?;
    Ok(card)
}
