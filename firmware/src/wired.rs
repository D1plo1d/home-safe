//! A network cable beside Wi-Fi, on the ESP32-S31 (feature `ethernet`). `cable.rs` is for a
//! chip that has nothing but the cable.
//!
//! The device uses the cable if it leads to a network, and Wi-Fi if not (`hs_softap::cable`
//! finds out which). The network stack sees one [`Interface`] that changes from one to the
//! other. To the stack that is as if a cable had been pulled out and put in again, so it
//! asks for an address anew.
//!
//! Whether or not it leads to a network, a product's machine can reach another of its
//! devices over the cable directly, past the network stack and the device core, with frames
//! of its own: [`send`] and [`on_lane`]. They are for what `hs-lane` has sealed. **Nothing
//! else may go there:** nobody but the product looks at what comes.
//!
//! [`carry`] is what moves the frames. Most of the time it has nothing to do. A product that
//! cannot wait for what else its core is doing runs it above that ([`Port::by_product`]).

use core::cell::RefCell;
use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};

use embassy_futures::select::select;
use embassy_net_driver::{Capabilities, Driver, HardwareAddress, LinkState, RxToken as _};
use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::waitqueue::AtomicWaker;
use embassy_time::{Duration, Instant, Timer};
use esp_hal::Async;
use esp_hal::delay::Delay;
use esp_hal::efuse::base_mac_address;
use esp_hal::ethernet::clock::ExternalRefClock;
use esp_hal::ethernet::phy::generic::GenericPhy;
use esp_hal::ethernet::{Ethernet, EthernetDmaStorage, RgmiiPinBundle, RmiiPinBundle};
use esp_hal::gpio::{AnyPin, Level, Output, OutputConfig};
use esp_hal::peripherals::{
    ETH, GPIO8, GPIO9, GPIO10, GPIO11, GPIO12, GPIO13, GPIO14, GPIO15, GPIO16, GPIO17, GPIO18,
    GPIO19,
};
use esp_radio::wifi;
use hs_softap::MAX_FRAME_LEN;
use hs_softap::cable::Cable;
use static_cell::StaticCell;

/// What of the chip is for the cable.
pub struct Port {
    /// The chip's half.
    pub ethernet: ETH<'static>,
    /// The other half is a chip for the cable, and this is how it is wired.
    pub wires: Wires,
    /// To talk to that chip: clock and data.
    pub control: (AnyPin<'static>, AnyPin<'static>),
    /// Low to start it anew.
    pub reset: AnyPin<'static>,
    /// The product runs [`carry`] itself. If not, it runs beside everything else.
    pub by_product: bool,
}

/// How the chip for the cable is wired. The ESP32-S31 has few pins for it.
#[allow(missing_docs, reason = "the names are those on both chips")]
pub enum Wires {
    /// A gigabit one, such as the YT8531 on Espressif's ESP32-S31-Function-CoreBoard-1. Beside
    /// external RAM it runs at 100 Mbit/s: what makes the clock of both cannot make 125 MHz.
    Rgmii {
        rx_clock: GPIO14<'static>,
        rx_control: GPIO15<'static>,
        rx: (
            GPIO19<'static>,
            GPIO18<'static>,
            GPIO17<'static>,
            GPIO16<'static>,
        ),
        tx_clock: GPIO13<'static>,
        tx_control: GPIO12<'static>,
        tx: (
            GPIO8<'static>,
            GPIO9<'static>,
            GPIO10<'static>,
            GPIO11<'static>,
        ),
    },
    /// One for 100 Mbit/s with a 50 MHz clock of its own, such as an IP101 or a LAN8720, which
    /// needs five pins fewer.
    Rmii {
        clock: GPIO13<'static>,
        rx_valid: GPIO15<'static>,
        rx: (GPIO19<'static>, GPIO18<'static>),
        tx_enable: GPIO12<'static>,
        tx: (GPIO8<'static>, GPIO9<'static>),
    },
}

/// What marks a frame of the lane, where others say that they are IPv4: the number that
/// IEEE 802 keeps for whatever somebody does on a network of their own.
const LANE: [u8; 2] = [0x88, 0xb5];
/// Whom a frame is to, from, and what it is.
const HEADER: usize = 14;
/// The most that a frame of the lane may hold.
pub const MOST_ON_LANE: usize = 512;
/// A cable pads what is shorter than this, so a frame of the lane has to be at least this
/// long, or who gets it does not know where it ends.
pub const LEAST_ON_LANE: usize = 46;

/// Frames the chip has room for by itself, each way.
const FRAMES: usize = 8;
/// Frames for the network stack that wait until it has time.
const WAITING: usize = 8;
/// How often to look at the socket and the clock when nothing comes.
const LOOK: Duration = Duration::from_millis(250);

/// What the lane's frames are given to: whom one is from, and what is in it.
pub type OnLane = fn([u8; 6], &mut [u8]);

struct Wire {
    chip: Ethernet<'static, Async, GenericPhy>,
    mac: [u8; 6],
    cable: Cable,
    /// Whether it led to a network when that was last told.
    told: bool,
    on_lane: Option<OnLane>,
    /// For the network stack: how long each is, which is the oldest and how many there are.
    waiting: &'static mut [([u8; MAX_FRAME_LEN], usize); WAITING],
    first: usize,
    count: usize,
}

// SAFETY: the chip's half of it is registers and memory that belong to nobody else, and both
// cores reach both.
unsafe impl Send for Wire {}

static WIRE: Mutex<CriticalSectionRawMutex, RefCell<Option<Wire>>> = Mutex::new(RefCell::new(None));
/// Rung when there is something for the network stack, or room for something of its own.
static STACK: AtomicWaker = AtomicWaker::new();
/// Rung when the cable has begun or ceased to lead to a network.
static CHANGED: AtomicWaker = AtomicWaker::new();
/// The stack has something to send and there was no room.
static WANTS_ROOM: AtomicBool = AtomicBool::new(false);

/// Does something with the socket, for some microseconds: interrupts are off. `None` if there
/// is no socket.
fn wire<R>(f: impl FnOnce(&mut Wire) -> R) -> Option<R> {
    WIRE.lock(|wire| wire.borrow_mut().as_mut().map(f))
}

/// Starts the socket. `false` if the chip for the cable does not answer: the device then does
/// without.
pub fn start(port: Port) -> bool {
    let mut reset = Output::new(port.reset, Level::Low, OutputConfig::default());
    Delay::new().delay_millis(10);
    reset.set_high();
    Delay::new().delay_millis(50);
    // It stays as it is for as long as the device runs.
    core::mem::forget(reset);

    static STORAGE: StaticCell<EthernetDmaStorage<FRAMES, FRAMES>> = StaticCell::new();
    let storage = STORAGE.init_with(EthernetDmaStorage::new);
    let mut mac = [0; 6];
    mac.copy_from_slice(base_mac_address().as_bytes());
    // Not the radio's, or a switch would not know where the device is. Each chip has four
    // addresses to itself, and Espressif's own software takes the last for this too.
    mac[5] = mac[5].wrapping_add(3);
    let phy = GenericPhy::new_auto();
    let (mdc, mdio) = port.control;
    let chip = match port.wires {
        Wires::Rgmii {
            rx_clock,
            rx_control,
            rx,
            tx_clock,
            tx_control,
            tx,
        } => {
            let pins = RgmiiPinBundle {
                rx_clk: rx_clock,
                tx_clk: tx_clock,
                rx_ctl: rx_control,
                tx_ctl: tx_control,
                rxd0: rx.0,
                rxd1: rx.1,
                rxd2: rx.2,
                rxd3: rx.3,
                txd0: tx.0,
                txd1: tx.1,
                txd2: tx.2,
                txd3: tx.3,
                mdc,
                mdio,
            };
            Ethernet::new(port.ethernet, storage, mac, phy, pins)
        }
        Wires::Rmii {
            clock,
            rx_valid,
            rx,
            tx_enable,
            tx,
        } => {
            let pins = RmiiPinBundle {
                clock: ExternalRefClock::new(clock),
                rxd0: rx.0,
                rxd1: rx.1,
                rx_dv: rx_valid,
                txd0: tx.0,
                txd1: tx.1,
                tx_en: tx_enable,
                mdc,
                mdio,
            };
            Ethernet::new(port.ethernet, storage, mac, phy, pins)
        }
    };
    let Ok(chip) = chip else {
        return false;
    };
    static ROOM: StaticCell<[([u8; MAX_FRAME_LEN], usize); WAITING]> = StaticCell::new();
    let wire = Wire {
        chip: chip.into_async(),
        mac,
        cable: Cable::default(),
        told: false,
        on_lane: None,
        waiting: ROOM.init_with(|| [([0; MAX_FRAME_LEN], 0); WAITING]),
        first: 0,
        count: 0,
    };
    WIRE.lock(|place| *place.borrow_mut() = Some(wire));
    true
}

fn now_ms() -> u64 {
    Instant::now().as_millis()
}

/// Whether the cable leads to a network.
pub fn leads() -> bool {
    wire(|wire| wire.cable.leads()).unwrap_or(false)
}

/// Waits until the cable begins or ceases to lead to a network.
pub async fn changes_from(was: bool) {
    poll_fn(|cx| {
        CHANGED.register(cx.waker());
        if leads() == was {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
}

/// Nobody there gave the device an address: Wi-Fi again, and the cable is asked later.
pub fn doubt() {
    wire(|wire| wire.cable.doubt(now_ms()));
    CHANGED.wake();
    STACK.wake();
}

/// The socket's address on the cable, while that is plugged in at both ends. It is what
/// [`send`] at the other end needs.
pub fn address() -> Option<[u8; 6]> {
    wire(|wire| wire.cable.is_plugged().then_some(wire.mac)).flatten()
}

/// What to do with frames of the lane. It is called by [`carry`], so it has to be quick, and
/// must not trust what it gets.
pub fn on_lane(then: OnLane) {
    wire(|wire| wire.on_lane = Some(then));
}

/// Puts a frame of the lane on the cable: from anywhere, an interrupt included, and at once,
/// but for a frame that is going out just then. `false` if it could not.
pub fn send(to: [u8; 6], what: &[u8]) -> bool {
    if !(LEAST_ON_LANE..=MOST_ON_LANE).contains(&what.len()) {
        return false;
    }
    let mut frame = [0; HEADER + MOST_ON_LANE];
    frame[..6].copy_from_slice(&to);
    frame[12..HEADER].copy_from_slice(&LANE);
    let length = HEADER + what.len();
    frame[HEADER..length].copy_from_slice(what);
    wire(|wire| {
        frame[6..12].copy_from_slice(&wire.mac);
        wire.cable.is_plugged() && wire.chip.transmit(&frame[..length]).is_ok()
    })
    .unwrap_or(false)
}

/// What came of a frame.
enum Came {
    /// There is none.
    Nothing,
    /// It has been seen to.
    Done,
    /// It is the lane's: whom it is from, how long it is, and who wants it.
    Lane([u8; 6], usize, OnLane),
}

/// Moves what comes over the cable to where it belongs, for good.
pub async fn carry() -> ! {
    let mut held = [0; MOST_ON_LANE];
    let mut random = Instant::now().as_ticks() as u32 | 1;
    let mut next_look = Instant::now();
    loop {
        poll_fn(|cx| {
            loop {
                match wire(|wire| wire.take(cx, &mut held)).unwrap_or(Came::Nothing) {
                    Came::Nothing => break,
                    Came::Done => STACK.wake(),
                    // With interrupts on again.
                    Came::Lane(from, length, then) => then(from, &mut held[..length]),
                }
            }
            if WANTS_ROOM.swap(false, Ordering::Relaxed) {
                STACK.wake();
            }
            // Woken by the socket: once around, for the rest.
            Poll::Ready(())
        })
        .await;
        if Instant::now() >= next_look {
            next_look = Instant::now() + LOOK;
            random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            if wire(|wire| wire.look(random)) == Some(true) {
                CHANGED.wake();
                STACK.wake();
            }
        }
        // Until something comes, or it is time to look at the socket.
        let something = poll_fn(|cx| {
            let there = wire(|wire| Driver::receive(&mut wire.chip, cx).is_some());
            if there == Some(true) || WANTS_ROOM.load(Ordering::Relaxed) && has_room(cx) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        select(something, Timer::at(next_look)).await;
    }
}

fn has_room(cx: &mut Context<'_>) -> bool {
    wire(|wire| Driver::transmit(&mut wire.chip, cx).is_some()).unwrap_or(true)
}

impl Wire {
    fn take(&mut self, cx: &mut Context<'_>, held: &mut [u8]) -> Came {
        let Some((token, _)) = Driver::receive(&mut self.chip, cx) else {
            return Came::Nothing;
        };
        let (mac, cable, on_lane) = (self.mac, &mut self.cable, self.on_lane);
        let place = (self.first + self.count) % WAITING;
        let (room, length) = &mut self.waiting[place];
        let (came, kept) = token.consume(|frame| {
            let Some((header, rest)) = frame.split_first_chunk::<HEADER>() else {
                return (Came::Done, false);
            };
            if header[12..] == LANE {
                let from = [
                    header[6], header[7], header[8], header[9], header[10], header[11],
                ];
                return match on_lane {
                    Some(then) if header[..6] == mac && rest.len() <= held.len() => {
                        held[..rest.len()].copy_from_slice(rest);
                        (Came::Lane(from, rest.len(), then), false)
                    }
                    _ => (Came::Done, false),
                };
            }
            if !cable.leads() {
                cable.hear(mac, frame);
                return (Came::Done, false);
            }
            // No room: lost, as frames can be.
            if self.count == WAITING || frame.len() > room.len() {
                return (Came::Done, false);
            }
            room[..frame.len()].copy_from_slice(frame);
            *length = frame.len();
            (Came::Done, true)
        });
        self.count += usize::from(kept);
        came
    }

    /// Looks at the socket, and asks at the other end if need be. Returns whether the cable
    /// has begun or ceased to lead to a network since it was asked last.
    fn look(&mut self, random: u32) -> bool {
        let now = now_ms();
        // This also sets the chip to the speed that both ends agreed on.
        let mut nobody = Context::from_waker(Waker::noop());
        let up = Driver::link_state(&mut self.chip, &mut nobody) == LinkState::Up;
        self.cable.plugged(now, up);
        let mut question = [0; 400];
        if let Some(length) = self.cable.ask(now, self.mac, random, &mut question) {
            let _ = self.chip.transmit(&question[..length]);
        }
        let leads = self.cable.leads();
        core::mem::replace(&mut self.told, leads) != leads
    }
}

/// What the network stack sends and hears through: the cable if that leads to a network, and
/// the radio if not.
pub struct Interface {
    radio: wifi::Interface,
    /// Which it is now.
    on_cable: bool,
}

impl Interface {
    /// Begins with the radio.
    pub fn new(radio: wifi::Interface) -> Self {
        Self {
            radio,
            on_cable: false,
        }
    }
}

/// See [`Driver`].
pub enum RxToken<'a> {
    #[doc(hidden)]
    Radio(<wifi::Interface as Driver>::RxToken<'a>),
    #[doc(hidden)]
    Cable,
}

/// See [`Driver`].
pub enum TxToken<'a> {
    #[doc(hidden)]
    Radio(<wifi::Interface as Driver>::TxToken<'a>),
    #[doc(hidden)]
    Cable,
}

impl embassy_net_driver::RxToken for RxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, f: F) -> R {
        if let Self::Radio(token) = self {
            return token.consume(f);
        }
        // Copied out, so that interrupts are not off while the stack looks at it.
        let mut frame = [0; MAX_FRAME_LEN];
        let length = wire(|wire| {
            let (oldest, length) = &wire.waiting[wire.first];
            let length = if wire.count > 0 { *length } else { 0 };
            frame[..length].copy_from_slice(&oldest[..length]);
            if wire.count > 0 {
                wire.first = (wire.first + 1) % WAITING;
                wire.count -= 1;
            }
            length
        });
        f(&mut frame[..length.unwrap_or(0)])
    }
}

impl embassy_net_driver::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, length: usize, f: F) -> R {
        if let Self::Radio(token) = self {
            return token.consume(length, f);
        }
        let mut frame = [0; MAX_FRAME_LEN];
        let length = length.min(MAX_FRAME_LEN);
        let result = f(&mut frame[..length]);
        // If the lane has just taken the last room, it is lost, as frames can be.
        wire(|wire| wire.chip.transmit(&frame[..length]));
        result
    }
}

impl Driver for Interface {
    type RxToken<'a>
        = RxToken<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = TxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, cx: &mut Context<'_>) -> Option<(RxToken<'_>, TxToken<'_>)> {
        if !self.on_cable {
            let (rx, tx) = Driver::receive(&mut self.radio, cx)?;
            return Some((RxToken::Radio(rx), TxToken::Radio(tx)));
        }
        STACK.register(cx.waker());
        let there = wire(|wire| wire.count > 0) == Some(true);
        there.then_some((RxToken::Cable, TxToken::Cable))
    }

    fn transmit(&mut self, cx: &mut Context<'_>) -> Option<TxToken<'_>> {
        if !self.on_cable {
            return Driver::transmit(&mut self.radio, cx).map(TxToken::Radio);
        }
        STACK.register(cx.waker());
        if wire(|wire| wire.chip.tx_has_capacity()) == Some(true) {
            return Some(TxToken::Cable);
        }
        WANTS_ROOM.store(true, Ordering::Relaxed);
        None
    }

    fn link_state(&mut self, cx: &mut Context<'_>) -> LinkState {
        STACK.register(cx.waker());
        let on_cable = leads();
        if on_cable != self.on_cable {
            self.on_cable = on_cable;
            // Gone for a moment, so that the stack begins anew on the other.
            cx.waker().wake_by_ref();
            return LinkState::Down;
        }
        if on_cable {
            LinkState::Up
        } else {
            Driver::link_state(&mut self.radio, cx)
        }
    }

    fn capabilities(&self) -> Capabilities {
        // Those of the radio, which leaves all checksums to the stack: the cable's chip puts
        // its own in their place, which are the same.
        Driver::capabilities(&self.radio)
    }

    fn hardware_address(&self) -> HardwareAddress {
        let cable = self.on_cable.then(|| wire(|wire| wire.mac)).flatten();
        cable.map_or_else(
            || Driver::hardware_address(&self.radio),
            HardwareAddress::Ethernet,
        )
    }
}
