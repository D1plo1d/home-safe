//! Being a USB webcam that makes H.264: what the ESP32-P4 is to an ESP32-S31, or to any
//! computer, that it is plugged into (UVC 1.5).
//!
//! It offers one size, in the "frame based" format, over a bulk endpoint: the bus sends again
//! what got damaged, and whoever reads takes it when they have time for it. A picture that
//! needs no other is made whenever that is asked for, which is what a time lapse wants.

use alloc::boxed::Box;
use alloc::vec;
use core::cell::Cell;

use embassy_futures::select::{Either, select};
use embassy_usb::class::uvc::device::{Camera, Config, Format, Frame as Size, PixelFormat, State};
use embassy_usb::control::{OutResponse, Recipient, Request, RequestType};
use embassy_usb::driver::Driver;
use embassy_usb::{Builder, Handler, UsbDeviceSpeed};
use hs_film::Frame;

/// What the film is like.
#[derive(Debug, Clone, Copy)]
pub struct Looks {
    /// In pixels.
    pub width: u16,
    /// In pixels.
    pub height: u16,
    /// Pictures a second.
    pub a_second: u8,
}

/// What it is called on the bus.
#[derive(Debug, Clone, Copy)]
pub struct Name {
    /// The numbers of who made it, and of what it is.
    pub numbers: (u16, u16),
    /// Who made it.
    pub maker: &'static str,
    /// What it is.
    pub product: &'static str,
}

/// Where the film comes from.
pub trait Source {
    /// The picture to send to somebody who was sent the one with this number last, or none
    /// yet ([`hs_film::Reel::after`]). It goes on being made as long as this is asked for.
    fn after(&self, last: Option<u32>) -> Option<Frame>;

    /// Has it make a picture that needs no other, as soon as it can.
    fn want_key(&self);

    /// The time on the clock that its pictures have theirs from, in milliseconds.
    fn now(&self) -> u64;

    /// Waits for a few milliseconds.
    fn pause(&self) -> impl Future<Output = ()>;
}

/// A picture that is older is of no use to whoever looks live. They stop reading while
/// nobody needs them, and what waited for them meanwhile is old.
const OLD: u64 = 1000;
/// Whoever does not ask for pictures that need no other gets one this often.
const KEY_EVERY: u64 = 2000;
/// What carries the pictures is the second interface: the first is for what can be set.
const STREAMING: u16 = 1;
/// The most that it takes from the port that it is plugged into, in milliamperes.
const POWER: u16 = 500;
const SET_CUR: u8 = 1;
const KEY_FRAME: u16 = 7 << 8;

/// Hears when the host asks for a key frame, which the library does not know about.
struct Asks<'a>(&'a Cell<bool>);

impl Handler for Asks<'_> {
    fn control_out(&mut self, request: Request, _: &[u8]) -> Option<OutResponse> {
        let is_key = request.request_type == RequestType::Class
            && request.recipient == Recipient::Interface
            && request.index & 0xff == STREAMING
            && (request.request, request.value) == (SET_CUR, KEY_FRAME);
        is_key.then(|| {
            self.0.set(true);
            OutResponse::Accepted
        })
    }
}

/// Which pictures go to the host, so that it can always show what it gets.
#[derive(Debug, Default)]
struct Follower {
    last: Option<u32>,
    /// One was left out: the next has to be one that needs no other.
    broken: bool,
}

impl Follower {
    /// The next one, if there is one.
    fn next(&mut self, source: &impl Source) -> Option<Frame> {
        loop {
            let frame = source.after(self.last)?;
            let follows = self
                .last
                .is_some_and(|last| frame.number == last.wrapping_add(1));
            self.last = Some(frame.number);
            let is_old = source.now().saturating_sub(frame.ms) > OLD;
            self.broken |= is_old || !follows;
            if !is_old && (frame.kind.is_whole() || !self.broken) {
                self.broken = false;
                return Some(frame);
            }
            source.want_key();
        }
    }
}

/// Is a webcam, for as long as the device runs.
pub async fn run<D: Driver<'static>>(
    driver: D,
    name: Name,
    looks: Looks,
    source: &impl Source,
) -> ! {
    let mut config = embassy_usb::Config::new(name.numbers.0, name.numbers.1);
    config.manufacturer = Some(name.maker);
    config.product = Some(name.product);
    config.max_power = POWER;
    // All of this is for good.
    let interval = 10_000_000 / u32::from(looks.a_second.max(1));
    let intervals = vec![interval].leak();
    let sizes = vec![Size::new(looks.width, looks.height, intervals)].leak();
    let formats = vec![Format::new(PixelFormat::H264, sizes)].leak();
    let asked: &'static Cell<bool> = Box::leak(Box::new(Cell::new(false)));

    let mut builder = Builder::new(
        driver,
        config,
        vec![0; 256].leak(),
        vec![0; 64].leak(),
        &mut [],
        vec![0; 64].leak(),
    );
    // Before the camera, which would say that there is no such thing.
    builder.handler(Box::leak(Box::new(Asks(asked))));
    let bulk = Config::bulk(formats, UsbDeviceSpeed::High);
    let mut camera = Camera::new(&mut builder, Box::leak(Box::new(State::new())), bulk);
    let mut device = builder.build();

    let send = async {
        loop {
            camera.wait_streaming().await;
            let mut follower = Follower::default();
            // Whoever begins needs one, and not one of before.
            source.want_key();
            let mut key_at = source.now();
            loop {
                let now = source.now();
                if asked.take() || now.saturating_sub(key_at) > KEY_EVERY {
                    key_at = now;
                    source.want_key();
                }
                let Some(frame) = follower.next(source) else {
                    source.pause().await;
                    continue;
                };
                if frame.kind.is_whole() {
                    key_at = now;
                }
                if camera.write_frame(&frame.bytes).await.is_err() {
                    // It was unplugged, or begins again.
                    break;
                }
            }
            source.pause().await;
        }
    };
    match select(device.run(), send).await {
        Either::First(never) | Either::Second(never) => never,
    }
}
