//! A webcam on the chip's USB port: `hs_uvc` has the protocol, and this the port.
//!
//! Its pictures are in a [`hs_film::Reel`], which the product's machine shows to who watches
//! and takes what it records from. Nothing is encoded here: the camera makes H.264, or JPEGs
//! if it can do no better, and they go on as they are.
//!
//! The camera is only read while somebody needs it. Then the USB port interrupts the core
//! that does the networking 8000 times a second, for some microseconds each: that is the
//! price of a device that has something to send in every microframe. The other core has no
//! part in it.

use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, Ref, RefCell, RefMut};

use embassy_executor::{SpawnError, Spawner};
use embassy_futures::select::{Either, select};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use embassy_usb_driver::Speed;
use embassy_usb_driver::host::pipe::{Bulk, Control, In, InOut, Isochronous};
use embassy_usb_driver::host::{
    AddressSet, DeviceEvent, UsbHostAllocator, UsbHostController, UsbPipe,
};
use embassy_usb_synopsys_otg::SharedRawMutex;
use embassy_usb_synopsys_otg::host::{Channel, Next, OtgHostAllocator};
use esp_hal::usb::otg::Usb;
use esp_hal::usb::otg::embassy_usb_host::Driver;
use hs_film::Reel;
use hs_uvc::offer::Want;
use hs_uvc::talk::{ADDRESS, Agreed, BULK, Fault, Link, Reading, greet, source};
use hs_uvc::{Film, Got};

/// How the camera stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stands {
    /// None is plugged in.
    None,
    /// One is being set up.
    Begins,
    /// It sends this, or would if anybody needed it.
    Works(Agreed),
    /// It is of no use, and why.
    Fails(Fault),
}

struct Seen {
    reel: Reel,
    stands: Stands,
    /// When somebody last had a use for its pictures.
    needed: Option<Instant>,
    /// What is wanted of the camera, and whether that is news to it.
    want: Want,
    changed: bool,
    /// What was wanted at first.
    first: Want,
}

/// The camera, as the product's machine has it. Every copy is the same one.
#[derive(Clone)]
pub struct UsbCamera(Rc<RefCell<Seen>>);

/// What a camera may send before its packets are looked at: about four milliseconds of the
/// most that there is room for on the bus, in words.
const WAITING: usize = 8 * 1024;
/// How often they are looked at.
const OFTEN: Duration = Duration::from_millis(1);
/// The largest picture. A JPEG of 1080p seldom has a quarter of it.
const LARGEST: usize = 1 << 20;
/// How long it goes on after the last use of it.
const LINGER: Duration = Duration::from_secs(10);
/// A camera that sends nothing for so long is started again.
const SILENCE: Duration = Duration::from_secs(3);

impl UsbCamera {
    /// Starts looking for a camera. Only once the heap is there, so from where the machine
    /// is made. `room`: how many bytes of pictures are kept for who watches; some seconds of
    /// H.264 take one or two million.
    pub fn start(
        spawner: Spawner,
        usb: esp_hal::peripherals::USB_HS<'static>,
        want: Want,
        room: usize,
    ) -> Result<Self, SpawnError> {
        let camera = Self(Rc::new(RefCell::new(Seen {
            reel: Reel::new(room),
            stands: Stands::None,
            needed: None,
            want,
            changed: false,
            first: want,
        })));
        spawner.spawn(run(usb, camera.clone())?);
        Ok(camera)
    }

    /// How it stands.
    pub fn stands(&self) -> Stands {
        self.0.borrow().stands
    }

    /// Its last pictures. They keep coming for ten seconds after this was last asked for.
    pub fn film(&self) -> RefMut<'_, Reel> {
        let mut seen = self.0.borrow_mut();
        seen.needed = Some(Instant::now());
        RefMut::map(seen, |seen| &mut seen.reel)
    }

    /// Its last pictures, without a need for more.
    pub fn film_so_far(&self) -> Ref<'_, Reel> {
        Ref::map(self.0.borrow(), |seen| &seen.reel)
    }

    /// Wants something else of the camera from now on: JPEGs, say, which this chip can look at
    /// itself. That takes a second or two. Nothing happens if it is what was wanted before.
    pub fn ask_for(&self, want: Want) {
        let mut seen = self.0.borrow_mut();
        if seen.want != want {
            (seen.want, seen.changed) = (want, true);
        }
    }

    /// Whether it is to go on as it does.
    fn is_needed(&self) -> bool {
        let seen = self.0.borrow();
        let needed = seen.needed.is_some_and(|at| at.elapsed() < LINGER);
        needed && !seen.changed
    }

    /// What is wanted of it. After that it is no news.
    fn wants(&self) -> Want {
        let mut seen = self.0.borrow_mut();
        seen.changed = false;
        seen.want
    }

    fn stand(&self, stands: Stands) {
        let mut seen = self.0.borrow_mut();
        seen.stands = stands;
        if !matches!(stands, Stands::Works(_)) {
            seen.reel.clear();
        }
    }

    fn take(&self, got: Got) {
        let mut seen = self.0.borrow_mut();
        match got {
            Got::Nothing => {}
            Got::Lost => seen.reel.lost(),
            Got::Picture(kind, bytes) => {
                seen.reel.push(kind, Instant::now().as_millis(), bytes);
            }
        }
    }
}

#[embassy_executor::task]
async fn run(usb: esp_hal::peripherals::USB_HS<'static>, camera: UsbCamera) -> ! {
    let mut driver = Driver::new(Usb::new_hs(usb));
    let allocator = driver.allocator();
    // For as long as the device runs.
    let mut memory: Option<&'static mut [u32]> = Some(vec![0; WAITING].leak());
    let mut plugged = None;
    loop {
        let Some(speed) = plugged else {
            camera.stand(Stands::None);
            if let DeviceEvent::Connected(speed) = driver.wait_for_device_event().await {
                plugged = Some(speed);
            }
            continue;
        };
        camera.stand(Stands::Begins);
        let gone = Cell::new(false);
        let fault = {
            let work = tend(&allocator, speed, &camera, &mut memory, &gone);
            let mut work = core::pin::pin!(work);
            loop {
                match select(driver.wait_for_device_event(), work.as_mut()).await {
                    Either::First(DeviceEvent::Disconnected) => {
                        // It ends by itself, and gives back what it has.
                        gone.set(true);
                        let mut removed = AddressSet::new();
                        removed.insert(ADDRESS);
                        allocator.device_removed(removed);
                        plugged = None;
                        break work.await;
                    }
                    Either::First(_) => {}
                    Either::Second(fault) => break fault,
                }
            }
        };
        if plugged.is_none() {
            continue;
        }
        camera.stand(Stands::Fails(fault));
        // Again after a little, unless that would change nothing.
        let hopeless = matches!(fault, Fault::NoCamera | Fault::NoWay | Fault::Slow);
        let pause = Duration::from_secs(if hopeless { 3600 } else { 2 });
        if let Either::First(DeviceEvent::Disconnected) =
            select(driver.wait_for_device_event(), Timer::after(pause)).await
        {
            plugged = None;
            continue;
        }
        driver.bus_reset().await;
    }
}

/// Sets a camera up, and reads it whenever that is needed. Returns when it no longer works.
async fn tend<'d, M: SharedRawMutex + 'd>(
    allocator: &OtgHostAllocator<'d, M>,
    speed: Speed,
    camera: &UsbCamera,
    memory: &mut Option<&'static mut [u32]>,
    gone: &Cell<bool>,
) -> Fault {
    let pause = async |ms| Timer::after(Duration::from_millis(u64::from(ms))).await;
    let mut link = match greet(allocator, speed, pause).await {
        Ok(link) => link,
        Err(fault) => return fault,
    };
    let first = camera.0.borrow().first;
    loop {
        // Even if nobody needs it yet: to know what it can do.
        let mut agreed = link.agree(&camera.wants()).await;
        if let Err(Fault::NoWay) = agreed {
            // Not what it was asked for lately. What it could do before it still can.
            agreed = link.agree(&first).await;
        }
        let agreed = match agreed {
            Ok(agreed) => agreed,
            Err(fault) => return fault,
        };
        camera.stand(Stands::Works(agreed));
        let reads = async {
            if camera.is_needed() {
                read(allocator, &mut link, &agreed, camera, memory, gone).await?;
            }
            link.rest(&agreed).await
        };
        if let Err(fault) = reads.await {
            return fault;
        }
        while !camera.is_needed() && !camera.0.borrow().changed {
            Timer::after(Duration::from_millis(50)).await;
            if gone.get() {
                return Fault::Gone;
            }
        }
    }
}

/// Takes what the camera sends, for as long as somebody needs it.
async fn read<'d, M: SharedRawMutex + 'd>(
    allocator: &OtgHostAllocator<'d, M>,
    link: &mut Link<Channel<'d, Control, InOut, M>>,
    agreed: &Agreed,
    camera: &UsbCamera,
    memory: &mut Option<&'static mut [u32]>,
    gone: &Cell<bool>,
) -> Result<(), Fault> {
    let mut film = Film::new(agreed.way.coding, LARGEST);
    let mut can_be_asked = true;
    let endpoint = source(&agreed.setting);
    // Whether it can still be asked for a picture that needs no other.
    let mut ask = async |film_needs_one: bool| {
        if film_needs_one && can_be_asked {
            can_be_asked = link.key_frame(agreed).await.is_ok();
        }
    };
    if !agreed.setting.isochronous {
        let mut pipe = allocator.alloc_pipe::<Bulk, In>(ADDRESS, &endpoint, None)?;
        let mut buffer = vec![0; BULK];
        let mut reading = Reading::new(agreed);
        while camera.is_needed() {
            let asked = reading.ask();
            let transfer = pipe.request_in(&mut buffer[..asked]);
            let len = match with_timeout(SILENCE, transfer).await {
                Ok(result) => result?,
                Err(_) => return Err(Fault::Usb),
            };
            reading.take(&buffer[..len], &mut film, |got| camera.take(got));
            let wants = camera.0.borrow_mut().reel.wants_key();
            ask(wants).await;
        }
        return Ok(());
    }
    let mut pipe = allocator.alloc_pipe::<Isochronous, In>(ADDRESS, &endpoint, None)?;
    let mut stream = pipe.stream(memory.take().ok_or(Fault::Usb)?);
    let mut packet = Vec::new();
    // How often in a row there was nothing.
    let mut quiet = 0;
    let result = loop {
        let next = stream.next(|words, len, is_first| {
            packet.clear();
            packet.extend(words.iter().flat_map(|word| word.to_le_bytes()));
            packet.truncate(len);
            film.take(&packet, is_first)
        });
        match next {
            Next::Packet(got) => {
                quiet = 0;
                camera.take(got);
                continue;
            }
            Next::Lost => {
                film.lost();
                continue;
            }
            Next::Gone => break Err(Fault::Gone),
            Next::Nothing => {}
        }
        quiet += 1;
        // The rest of a time slot might have been on its way.
        if quiet > 1 {
            camera.take(film.rest());
        }
        if gone.get() {
            break Err(Fault::Gone);
        }
        if quiet > SILENCE.as_millis() / OFTEN.as_millis() {
            break Err(Fault::Usb);
        }
        if !camera.is_needed() {
            break Ok(());
        }
        let wants = camera.0.borrow_mut().reel.wants_key();
        ask(wants).await;
        Timer::after(OFTEN).await;
    };
    *memory = Some(stream.stop());
    result
}
