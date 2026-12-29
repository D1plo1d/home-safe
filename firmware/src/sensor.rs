//! A sensor on the camera port of the ESP32-P4, and what the chip's own encoder makes of it:
//! H.264, from an OV5647 (`esp32p4_camera`).
//!
//! Its pictures are in a [`hs_film::Reel`], which the product's machine shows to who watches
//! and takes what it records from. The sensor sees only while somebody needs that.

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::{RefCell, RefMut};

use embassy_executor::{SpawnError, Spawner};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use esp_hal::Blocking;
use esp_hal::delay::Delay;
use esp_hal::gpio::AnyPin;
use esp_hal::i2c::master::{Config, Error, I2c};
use esp_hal::peripherals::I2C0;
use esp_hal::time::Rate;
pub use esp32p4_camera::ov5647::Mode;
use esp32p4_camera::{csi, h264, ov5647};
use hs_film::{Governor, Kind, Reel};
use hs_see::Grey;

use crate::board::Eye;

/// How the camera stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stands {
    /// It is being started.
    Begins,
    /// It sees, or would if anybody needed it to.
    Works,
    /// Nothing answers where the sensor should be.
    NoSensor,
    /// Another sensor than an OV5647.
    Other,
    /// The sensor answers, but no pictures come.
    Silent,
    /// There is no memory for it.
    Memory,
}

struct Seen {
    reel: Reel,
    stands: Stands,
    /// When somebody last had a use for its pictures.
    needed: Option<Instant>,
    /// See [`SensorCamera::turn`].
    gets: u32,
    records: bool,
    /// See [`SensorCamera::allow`].
    sees: bool,
    /// Since when a picture is wanted before it is encoded, and that.
    wants: Option<Instant>,
    grey: Option<(Instant, Grey)>,
}

/// The camera, as the product's machine has it. Every copy is the same one.
#[derive(Clone)]
pub struct SensorCamera(Rc<RefCell<Seen>>);

/// How long it goes on after the last use of it.
const LINGER: Duration = Duration::from_secs(10);
/// How long to wait for a picture before starting the sensor anew.
const SILENCE: Duration = Duration::from_millis(1500);

/// From when the sensor begins to see a picture until all of it is here, and a little more.
const SEES: Duration = Duration::from_millis(80);

/// Bytes a second that its film takes at most.
const fn most(mode: Mode) -> u32 {
    match mode {
        Mode::FullHd => 750_000,
        Mode::Wide => 500_000,
    }
}

impl SensorCamera {
    /// Starts looking for the sensor. Only once the heap is there, so from where the machine
    /// is made. `room`: how many bytes of pictures are kept for who watches and records.
    pub fn start(
        spawner: Spawner,
        parts: Eye,
        mode: Mode,
        room: usize,
    ) -> Result<Self, SpawnError> {
        let camera = Self(Rc::new(RefCell::new(Seen {
            reel: Reel::new(room),
            stands: Stands::Begins,
            needed: None,
            gets: 0,
            records: false,
            sees: false,
            wants: None,
            grey: None,
        })));
        #[cfg(feature = "webcam")]
        spawner.spawn(crate::webcam::run(parts.usb, camera.clone(), mode)?);
        let wires = (parts.i2c, parts.data, parts.clock);
        spawner.spawn(run(wires, camera.clone(), mode)?);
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

    /// How many bytes a second get through to who watches, 0 if nobody does, and whether it
    /// is recorded: then it makes no less than a third of the most, whoever watches.
    pub fn turn(&self, gets: u32, records: bool) {
        let mut seen = self.0.borrow_mut();
        (seen.gets, seen.records) = (gets, records);
    }

    /// Whether the owner lets it see. Until this says so nothing goes out over USB.
    pub fn allow(&self, sees: bool) {
        self.0.borrow_mut().sees = sees;
    }

    /// How bright each dot of a picture is that the sensor began to see after `since`, once
    /// there is one. To be asked until there is.
    pub fn grey(&self, since: Instant) -> Option<Grey> {
        let mut seen = self.0.borrow_mut();
        seen.needed = Some(Instant::now());
        let good = |(taken, _): &mut (Instant, Grey)| *taken >= since + SEES;
        if let Some((_, grey)) = seen.grey.take_if(good) {
            seen.wants = None;
            return Some(grey);
        }
        seen.wants = Some(since);
        None
    }

    /// Its last pictures, if the owner lets it see: for whoever is on the cable.
    #[cfg(feature = "webcam")]
    pub(crate) fn film_if_allowed(&self) -> Option<RefMut<'_, Reel>> {
        let sees = self.0.borrow().sees;
        sees.then(|| self.film())
    }

    fn is_needed(&self) -> bool {
        let needed = self.0.borrow().needed;
        needed.is_some_and(|at| at.elapsed() < LINGER)
    }

    fn stand(&self, stands: Stands) {
        let mut seen = self.0.borrow_mut();
        seen.stands = stands;
        if stands != Stands::Works {
            seen.reel.clear();
        }
    }
}

/// What the sensor is told things by: the unit, and its data and clock.
type Wires = (I2C0<'static>, AnyPin<'static>, AnyPin<'static>);

/// The sensor's registers.
struct Wire(I2c<'static, Blocking>);

impl ov5647::Bus for Wire {
    type Error = Error;

    fn write(&mut self, register: u16, value: u8) -> Result<(), Error> {
        let [high, low] = register.to_be_bytes();
        self.0.write(ov5647::ADDRESS, &[high, low, value])
    }

    fn read(&mut self, register: u16) -> Result<u8, Error> {
        let mut value = [0];
        self.0
            .write_read(ov5647::ADDRESS, &register.to_be_bytes(), &mut value)?;
        Ok(value[0])
    }

    fn wait(&mut self, ms: u32) {
        Delay::new().delay_millis(ms);
    }
}

#[embassy_executor::task]
async fn run(wires: Wires, camera: SensorCamera, mode: Mode) -> ! {
    let (i2c, data, clock) = wires;
    let config = Config::default().with_frequency(Rate::from_khz(400));
    let i2c = I2c::new(i2c, config).expect("a valid speed");
    let mut wire = Wire(i2c.with_sda(data).with_scl(clock));
    let made = csi::Camera::new(mode).ok().zip(
        // As many bits as bytes it may make, times eight.
        h264::Encoder::new(mode.size(), mode.a_second(), most(mode) * 8).ok(),
    );
    let Some((mut port, mut encoder)) = made else {
        camera.stand(Stands::Memory);
        core::future::pending().await
    };
    // Whether there is a sensor, also if nobody needs it yet.
    let mut stands = see(&mut wire, &mut port, &mut encoder, &camera, mode, true).await;
    loop {
        camera.stand(stands);
        if stands != Stands::Works {
            Timer::after(Duration::from_secs(5)).await;
        }
        while !camera.is_needed() {
            Timer::after(Duration::from_millis(50)).await;
        }
        stands = see(&mut wire, &mut port, &mut encoder, &camera, mode, false).await;
    }
}

/// Makes a film for as long as somebody needs one. `looks`: only sees whether it could.
async fn see(
    wire: &mut Wire,
    port: &mut csi::Camera,
    encoder: &mut h264::Encoder,
    camera: &SensorCamera,
    mode: Mode,
    looks: bool,
) -> Stands {
    match ov5647::start(wire, mode) {
        Ok(()) if looks => return Stands::Works,
        Ok(()) => {}
        Err(ov5647::Fault::Bus(_)) => return Stands::NoSensor,
        Err(ov5647::Fault::Other(_)) => return Stands::Other,
    }
    // The port has to be there before the sensor sends.
    if port.start().is_err() || ov5647::send(wire, true).is_err() {
        port.stop();
        return Stands::NoSensor;
    }
    camera.stand(Stands::Works);
    let stands = film(port, encoder, camera, mode).await;
    // If it does not hear this either, it is started anew next time.
    let _ = ov5647::send(wire, false);
    port.stop();
    stands
}

async fn film(
    port: &mut csi::Camera,
    encoder: &mut h264::Encoder,
    camera: &SensorCamera,
    mode: Mode,
) -> Stands {
    let most = most(mode);
    let mut governor = Governor::new(most / 20, most);
    encoder.set_rate(governor.rate() * 8);
    // Whatever was before is another film.
    let mut key = true;
    while camera.is_needed() {
        let Ok(picture) = with_timeout(SILENCE, port.next()).await else {
            return Stands::Silent;
        };
        let now = Instant::now();
        let ms = now.as_millis();
        let wants = camera.0.borrow().wants;
        if wants.is_some_and(|since| now >= since + SEES) {
            let grey = bright(picture.bytes(), mode.size());
            let mut seen = camera.0.borrow_mut();
            seen.wants = None;
            seen.grey = grey.map(|grey| (now, grey));
        }
        {
            let mut seen = camera.0.borrow_mut();
            key |= seen.reel.wants_key();
            let least = if seen.records { most / 3 } else { 0 };
            let gets = match seen.gets {
                0 => 0,
                gets => gets.max(least * 10 / 7),
            };
            if let Some(rate) = governor.turn(ms, gets, u32::MAX) {
                encoder.set_rate(rate * 8);
            }
        }
        let encoded = encoder.encode(&picture, core::mem::take(&mut key)).await;
        drop(picture);
        let mut seen = camera.0.borrow_mut();
        match encoded {
            Ok(encoded) => {
                let kind = match encoded.is_key {
                    true => Kind::Key,
                    false => Kind::Follows,
                };
                seen.reel.push(kind, ms, encoded.bytes);
            }
            Err(_) => {
                seen.reel.lost();
                key = true;
            }
        }
    }
    Stands::Works
}

/// How bright the dots of a picture are, as the port packs them: a byte of colour before each two.
fn bright(bytes: &[u8], (width, height): (u16, u16)) -> Option<Grey> {
    let mut dots = Vec::new();
    let count = usize::from(width) * usize::from(height);
    // Two million bytes: if there is no room for them, the camera goes on without.
    dots.try_reserve_exact(count).ok()?;
    let (threes, _) = bytes.as_chunks::<3>();
    dots.extend(threes.iter().flat_map(|[_, a, b]| [*a, *b]));
    Grey::new(width.into(), height.into(), dots)
}
