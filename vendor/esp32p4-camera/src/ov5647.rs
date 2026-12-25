//! The OV5647: the sensor of the first Raspberry Pi camera and of most that fit its
//! connector. Five megapixels, of which this uses two or a binned one. It sets its exposure
//! and its white balance by itself.
//!
//! After Espressif's `esp_cam_sensor/sensors/ov5647`, whose settings the tables are.

/// Where it is on the bus (I2C, up to 400 kHz).
pub const ADDRESS: u8 = 0x36;

/// Its registers, and time. `Error` is the bus's.
pub trait Bus {
    /// Why a register could not be read or written.
    type Error;
    /// Writes a register: its number, the higher byte first, and the value.
    fn write(&mut self, register: u16, value: u8) -> Result<(), Self::Error>;
    /// Reads one.
    fn read(&mut self, register: u16) -> Result<u8, Self::Error>;
    /// Waits for some milliseconds.
    fn wait(&mut self, ms: u32);
}

/// What it can make of what it sees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// 1920 by 1080 dots, 28 a second: the middle two thirds of what it sees.
    FullHd,
    /// 1280 by 960 dots, 30 a second: all of what it sees, and better in the dark.
    Wide,
}

/// Why it cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault<E> {
    /// Nothing answers.
    Bus(E),
    /// Something else does. What it says it is.
    Other(u16),
}

impl<E> From<E> for Fault<E> {
    fn from(error: E) -> Self {
        Self::Bus(error)
    }
}

impl Mode {
    /// Dots across and down.
    pub const fn size(self) -> (u16, u16) {
        match self {
            Self::FullHd => (1920, 1080),
            Self::Wide => (1280, 960),
        }
    }

    /// Pictures a second.
    pub const fn a_second(self) -> u8 {
        match self {
            Self::FullHd => 28,
            Self::Wide => 30,
        }
    }

    /// Bits a second on each of the two lanes, in millions.
    pub const fn lane(self) -> u32 {
        // Ten bits a dot, on two lanes.
        (self.clock() * 10 / 2 / 1_000_000) as u32
    }

    /// Dots a second, those between lines and pictures included: 24 MHz into the sensor, a
    /// third of it times what its table says, and a tenth of that.
    const fn clock(self) -> u64 {
        24_000_000 / 3 * self.setting(0x3036) as u64 / 10
    }

    const fn table(self) -> &'static [(u16, u8)] {
        match self {
            Self::FullHd => &FULL_HD,
            Self::Wide => &WIDE,
        }
    }

    const fn setting(self, register: u16) -> u8 {
        let table = self.table();
        let mut at = 0;
        while at < table.len() {
            if table[at].0 == register {
                return table[at].1;
            }
            at += 1;
        }
        panic!("it is in both tables");
    }

    /// Lines a second.
    const fn lines(self) -> u32 {
        let across = (self.setting(0x380c) as u64) << 8 | self.setting(0x380d) as u64;
        (self.clock() / across) as u32
    }
}

/// How bright a picture is to be on average, of 255.
const BRIGHT: u8 = 0x50;

/// Sets the sensor up. It sends nothing yet.
pub fn start<B: Bus>(bus: &mut B, mode: Mode) -> Result<(), Fault<B::Error>> {
    let is = u16::from_be_bytes([bus.read(0x300a)?, bus.read(0x300b)?]);
    if is != 0x5647 {
        return Err(Fault::Other(is));
    }
    bus.write(0x0100, 0)?;
    bus.write(0x0103, 1)?;
    bus.wait(10);
    // The lanes rest until it sends.
    bus.write(0x4800, 1)?;
    for &(register, value) in mode.table() {
        bus.write(register, value)?;
    }
    let mut two = |register: u16, value: u32| -> Result<(), B::Error> {
        bus.write(register, (value >> 8) as u8)?;
        bus.write(register + 1, value as u8)
    };
    // Lines a picture: as many as make the pictures a second that are wanted.
    let down = mode.lines() / u32::from(mode.a_second());
    two(0x380e, down)?;
    // Lamps flicker, with 50 or 60 Hz twice in each, so light is gathered for whole flickers.
    let (at_50, at_60) = (mode.lines() / 100, mode.lines() / 120);
    two(0x3a08, at_50)?;
    two(0x3a0a, at_60)?;
    bus.write(0x3a0e, ((down - 4) / at_50) as u8)?;
    bus.write(0x3a0d, ((down - 4) / at_60) as u8)?;
    // Between these it leaves the exposure as it is; outside the wider ones it hurries.
    let (low, high) = (BRIGHT / 25 * 23, BRIGHT / 25 * 27);
    for (register, value) in [
        (0x3a0f, high),
        (0x3a10, low),
        (0x3a1b, high),
        (0x3a1e, low),
        (0x3a11, high * 2),
        (0x3a1f, low / 2),
    ] {
        bus.write(register, value)?;
    }
    send(bus, false).map_err(Fault::Bus)
}

/// Has it send pictures, or stop.
pub fn send<B: Bus>(bus: &mut B, on: bool) -> Result<(), B::Error> {
    // The clock's lane rests between lines, and altogether when nothing is sent.
    bus.write(0x4800, if on { 0x24 } else { 0x25 })?;
    bus.write(0x0100, on.into())
}

/// Turns what it sees upside down, for a camera that hangs from a ceiling.
pub fn turn<B: Bus>(bus: &mut B, over: bool) -> Result<(), B::Error> {
    for register in [0x3820, 0x3821] {
        let was = bus.read(register)?;
        bus.write(register, was & !2 | u8::from(over) << 1)?;
    }
    Ok(())
}

/// 1920 by 1080 dots, one for one, from the middle of the sensor.
#[rustfmt::skip]
const FULL_HD: [(u16, u8); 85] = [
    (0x3034, 0x1a), (0x3035, 0x21), (0x3036, 0x62), (0x303c, 0x11), (0x3106, 0xf5), (0x3821, 0x02),
    (0x3820, 0x00), (0x3827, 0xec), (0x370c, 0x03), (0x3612, 0x5b), (0x3618, 0x04), (0x5000, 0xff),
    (0x583e, 0xf0), (0x583f, 0x4f), (0x5003, 0x08), (0x5a00, 0x08), (0x3000, 0x00), (0x3001, 0x00),
    (0x3002, 0x00), (0x3016, 0x08), (0x3017, 0xe0), (0x3018, 0x44), (0x301c, 0xf8), (0x301d, 0xf0),
    (0x3a18, 0x03), (0x3a19, 0xff), (0x3c00, 0x40), (0x3b07, 0x0c), (0x380c, 0x08), (0x380d, 0xdf),
    (0x380e, 0x04), (0x380f, 0xaf), (0x3814, 0x11), (0x3815, 0x11), (0x3708, 0x64), (0x3709, 0x12),
    (0x3808, 0x07), (0x3809, 0x80), (0x380a, 0x04), (0x380b, 0x38), (0x3800, 0x01), (0x3801, 0x5c),
    (0x3802, 0x01), (0x3803, 0xb2), (0x3804, 0x08), (0x3805, 0xe3), (0x3806, 0x05), (0x3807, 0xf1),
    (0x3811, 0x04), (0x3813, 0x02), (0x3630, 0x2e), (0x3632, 0xe2), (0x3633, 0x23), (0x3634, 0x44),
    (0x3636, 0x06), (0x3620, 0x64), (0x3621, 0xe0), (0x3600, 0x37), (0x3704, 0xa0), (0x3703, 0x5a),
    (0x3715, 0x78), (0x3717, 0x01), (0x3731, 0x02), (0x370b, 0x60), (0x3705, 0x1a), (0x3f05, 0x02),
    (0x3f06, 0x10), (0x3f01, 0x0a), (0x3a08, 0x01), (0x3a09, 0x4b), (0x3a0a, 0x01), (0x3a0b, 0x13),
    (0x3a0d, 0x04), (0x3a0e, 0x03), (0x3a0f, 0x58), (0x3a10, 0x50), (0x3a1b, 0x58), (0x3a1e, 0x50),
    (0x3a11, 0x60), (0x3a1f, 0x28), (0x4001, 0x02), (0x4004, 0x04), (0x4000, 0x09), (0x4837, 0x19),
    (0x4800, 0x24),
];

/// 1280 by 960 dots of nearly all of the sensor, each of four of its own.
#[rustfmt::skip]
const WIDE: [(u16, u8); 84] = [
    (0x3034, 0x1a), (0x3035, 0x21), (0x3036, 0x6a), (0x303c, 0x11), (0x3106, 0xf5), (0x3820, 0x01),
    (0x3821, 0x03), (0x3827, 0xec), (0x370c, 0x03), (0x3612, 0x59), (0x3618, 0x00), (0x5000, 0xff),
    (0x583e, 0xf0), (0x583f, 0x40), (0x5003, 0x08), (0x5a00, 0x08), (0x3000, 0x00), (0x3001, 0x00),
    (0x3002, 0x00), (0x3016, 0x08), (0x3017, 0xe0), (0x3018, 0x44), (0x301c, 0xf8), (0x301d, 0xf0),
    (0x3a18, 0x03), (0x3a19, 0xff), (0x3c00, 0x40), (0x3b07, 0x0c), (0x380c, 0x07), (0x380d, 0x04),
    (0x380e, 0x04), (0x380f, 0x45), (0x3814, 0x31), (0x3815, 0x31), (0x3808, 0x05), (0x3809, 0x00),
    (0x380a, 0x03), (0x380b, 0xc0), (0x3800, 0x00), (0x3801, 0x18), (0x3802, 0x00), (0x3803, 0x0c),
    (0x3804, 0x0a), (0x3805, 0x27), (0x3806, 0x07), (0x3807, 0x97), (0x3811, 0x04), (0x3813, 0x02),
    (0x3630, 0x2e), (0x3632, 0xe2), (0x3633, 0x23), (0x3634, 0x44), (0x3636, 0x06), (0x3620, 0x64),
    (0x3621, 0xe0), (0x3600, 0x37), (0x3704, 0xa0), (0x3703, 0x5a), (0x3715, 0x78), (0x3717, 0x01),
    (0x3731, 0x02), (0x370b, 0x60), (0x3705, 0x1a), (0x3f05, 0x02), (0x3f06, 0x10), (0x3f01, 0x0a),
    (0x3a08, 0x01), (0x3a09, 0x28), (0x3a0a, 0x00), (0x3a0b, 0xf6), (0x3a0d, 0x08), (0x3a0e, 0x06),
    (0x3a0f, 0x58), (0x3a10, 0x50), (0x3a1b, 0x58), (0x3a1e, 0x50), (0x3a11, 0x60), (0x3a1f, 0x28),
    (0x4001, 0x02), (0x4004, 0x04), (0x4000, 0x09), (0x4837, 0x16), (0x4800, 0x24), (0x3212, 0xa0),
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Sensor {
        is: BTreeMap<u16, u8>,
        gone: bool,
    }

    impl Bus for Sensor {
        type Error = ();
        fn write(&mut self, register: u16, value: u8) -> Result<(), ()> {
            self.is.insert(register, value);
            if self.gone { Err(()) } else { Ok(()) }
        }
        fn read(&mut self, register: u16) -> Result<u8, ()> {
            if self.gone {
                return Err(());
            }
            Ok(self.is.get(&register).copied().unwrap_or(0))
        }
        fn wait(&mut self, _: u32) {}
    }

    fn sensor() -> Sensor {
        Sensor {
            is: [(0x300a, 0x56), (0x300b, 0x47)].into(),
            gone: false,
        }
    }

    #[test]
    fn it_is_set_as_the_mode_says() {
        for mode in [Mode::FullHd, Mode::Wide] {
            let mut sensor = sensor();
            start(&mut sensor, mode).unwrap();
            let two = |at: u16| u32::from(sensor.is[&at]) << 8 | u32::from(sensor.is[&(at + 1)]);
            assert_eq!(
                (two(0x3808), two(0x380a)),
                (mode.size().0.into(), mode.size().1.into())
            );
            // What there is time for in a picture: all its lines, and some more.
            assert!(
                two(0x380e) > u32::from(mode.size().1) + 20,
                "{}",
                two(0x380e)
            );
            let a_second = mode.lines() / two(0x380e);
            assert_eq!(a_second, mode.a_second().into());
            // Light is gathered for less than a picture.
            assert!(two(0x3a08) * u32::from(sensor.is[&0x3a0e]) < two(0x380e));
            assert!(two(0x3a0a) * u32::from(sensor.is[&0x3a0d]) < two(0x380e));
            assert!((390..430).contains(&mode.lane()), "{}", mode.lane());
            assert_eq!((sensor.is[&0x0100], sensor.is[&0x4800]), (0, 0x25));
            send(&mut sensor, true).unwrap();
            assert_eq!((sensor.is[&0x0100], sensor.is[&0x4800]), (1, 0x24));
        }
        // As Espressif's driver has it.
        assert_eq!(
            (Mode::FullHd.lines() / 100, Mode::FullHd.lines() / 120),
            (345, 287)
        );
    }

    #[test]
    fn it_hangs_from_the_ceiling() {
        let mut sensor = sensor();
        start(&mut sensor, Mode::Wide).unwrap();
        let was = (sensor.is[&0x3820], sensor.is[&0x3821]);
        turn(&mut sensor, true).unwrap();
        assert_eq!((sensor.is[&0x3820] & 2, sensor.is[&0x3821] & 2), (2, 2));
        turn(&mut sensor, false).unwrap();
        assert_eq!(
            (sensor.is[&0x3820], sensor.is[&0x3821]),
            (was.0 & !2, was.1 & !2)
        );
    }

    #[test]
    fn another_sensor_is_told_from_it() {
        let mut other = Sensor::default();
        other.is.insert(0x300a, 0x56);
        other.is.insert(0x300b, 0x40);
        assert_eq!(start(&mut other, Mode::Wide), Err(Fault::Other(0x5640)));
        other.gone = true;
        assert_eq!(start(&mut other, Mode::Wide), Err(Fault::Bus(())));
    }
}
