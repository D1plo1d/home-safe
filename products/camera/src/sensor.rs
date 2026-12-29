//! The ESP32-P4's own camera port, with an OV5647 on it, and its H.264 encoder.

use embassy_executor::Spawner;
use esp_hal::time::Instant;
use hs_camera::{Eye, Sees, Stands};
use hs_film::Reel;
use hs_firmware::board;
use hs_firmware::sensor::{Mode, SensorCamera, Stands as Sensor};
use hs_see::Grey;

/// 1920×1080, 28 times a second. `Mode::Wide` sees more of a room, in 1280×960.
const MODE: Mode = Mode::FullHd;

pub fn start(spawner: Spawner, on: board::Eye, room: usize) -> Option<impl Eye> {
    SensorCamera::start(spawner, on, MODE, room).ok().map(Port)
}

struct Port(SensorCamera);

impl Eye for Port {
    fn now(&self) -> u64 {
        Instant::now().duration_since_epoch().as_millis()
    }

    fn stands(&self) -> Stands {
        let (width, height) = MODE.size();
        match self.0.stands() {
            Sensor::Begins => Stands::Begins,
            Sensor::Works => Stands::Works(Sees {
                width,
                height,
                a_second: MODE.a_second(),
                is_film: true,
            }),
            Sensor::NoSensor => Stands::None,
            Sensor::Other => Stands::Fails("It is not an OV5647, the only one this knows.".into()),
            Sensor::Silent => {
                Stands::Fails("It answers, but sends no pictures. Look at its cable.".into())
            }
            Sensor::Memory => Stands::Fails("There is no memory for its pictures.".into()),
        }
    }

    fn with_reel(&mut self, look: &mut dyn FnMut(&mut Reel)) {
        look(&mut self.0.film());
    }

    fn turn(&mut self, gets: u32, records: bool) {
        self.0.turn(gets, records);
    }

    fn has_grey(&self) -> bool {
        true
    }

    fn grey(&mut self, since: u64) -> Option<Grey> {
        self.0.grey(embassy_time::Instant::from_millis(since))
    }

    fn allow(&mut self, sees: bool) {
        self.0.allow(sees);
    }
}
