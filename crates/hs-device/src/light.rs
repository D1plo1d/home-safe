//! The status light.
//!
//! Most devices have no speaker, and all of them can have a light. It is
//! how a device answers a person: that it is waiting to be set up, that it
//! can hear the song (it flashes on the beat, in time with the music), that
//! it is joining the network, that it is online, or what went wrong.
//!
//! Every state has its own colour, so that "what colour is it?" is enough
//! to tell what the device thinks is happening. The colours are the seven
//! that a red, a green and a blue light make by being on or off, so nothing
//! needs dimming. Every state also has its own rhythm, for a light of one
//! colour and for people who cannot tell the colours apart.
//!
//! | Showing | Colour | Rhythm |
//! |---|---|---|
//! | waiting to be set up | blue | a blip every two seconds |
//! | hearing a request arrive | white | a flash on every beat of its music |
//! | joining the network | amber | a fast flicker |
//! | online, and telling a camera where | green | a long flash, then a flurry |
//! | online | green | steady |
//! | the network refused the password | red | three short flashes, a pause |
//! | the network was not found | magenta | two long flashes, a pause |
//! | heard something too faint or cut off | cyan | one long flash, a pause |
//! | heard a request that was not for it | cyan | a long flash and two short, a pause |
//!
//! Nothing that went wrong is shown once and gone: a pattern that says so
//! repeats until the next attempt (the two about the network) or for half
//! a minute (the two about what was heard), so that it is still there when
//! somebody looks.
//!
//! # Telling a camera where the device is
//!
//! A phone that cannot look the device's name up has no way to learn its
//! address over the network, and most devices have no speaker to say it.
//! So for a while after it joins a network the device says it with the
//! light, for the phone's camera to read: see [`AddressCode`]. The light is
//! only switched on and off for this, so one colour is enough, and it stays
//! green, because the device is online.

/// What the light is saying.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Showing {
    /// Not set up, or put back into listening: ready to hear a request.
    Waiting,
    /// A request is arriving by sound. The light keeps time with it.
    Hearing,
    /// Joining the network a request named, or one it knew before.
    Joining,
    /// On the network, and blinking its address there for a camera.
    Address,
    /// On the network.
    Online,
    /// The network was there and refused the password.
    WrongPassword,
    /// The network was not found, or gave no address.
    NetworkNotFound,
    /// The start of a request was heard and the rest could not be read:
    /// too faint, too noisy or cut off. Shown for half a minute.
    Garbled,
    /// A request arrived whole and was not this device's to act on: made
    /// from another device's QR code, or from someone who is not the
    /// owner. Shown for half a minute.
    NotForThisDevice,
}

impl Showing {
    /// A word for it, for logs and tests.
    pub fn name(self) -> &'static str {
        match self {
            Showing::Waiting => "waiting",
            Showing::Hearing => "hearing",
            Showing::Joining => "joining",
            Showing::Address => "address",
            Showing::Online => "online",
            Showing::WrongPassword => "wrong-password",
            Showing::NetworkNotFound => "network-not-found",
            Showing::Garbled => "garbled",
            Showing::NotForThisDevice => "not-for-this-device",
        }
    }
}

/// The colours of the light: every one that a red, a green and a blue
/// light make by being on or off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Colour {
    /// Blue alone.
    Blue,
    /// Red, green and blue together.
    White,
    /// Red and green.
    Amber,
    /// Green alone.
    Green,
    /// Red alone.
    Red,
    /// Red and blue.
    Magenta,
    /// Green and blue.
    Cyan,
}

impl Colour {
    /// Which of red, green and blue are lit.
    pub fn parts(self) -> [bool; 3] {
        match self {
            Colour::Blue => [false, false, true],
            Colour::White => [true, true, true],
            Colour::Amber => [true, true, false],
            Colour::Green => [false, true, false],
            Colour::Red => [true, false, false],
            Colour::Magenta => [true, false, true],
            Colour::Cyan => [false, true, true],
        }
    }

    /// A word for it, for logs and tests.
    pub fn name(self) -> &'static str {
        match self {
            Colour::Blue => "blue",
            Colour::White => "white",
            Colour::Amber => "amber",
            Colour::Green => "green",
            Colour::Red => "red",
            Colour::Magenta => "magenta",
            Colour::Cyan => "cyan",
        }
    }
}

/// A device's address as a pattern of light, for a camera to read.
///
/// Time is cut into units of [`AddressCode::UNIT_MS`]. The pattern is a
/// start mark, on for six units and off for two, and then the bits, two
/// units each: a one is on then off, a zero is off then on. Then it starts
/// again. Nothing else in the pattern stays on for six units, so the mark
/// cannot be mistaken, and every bit holds a change, which is what lets a
/// camera with its own idea of brightness read it.
///
/// The bits, the first sent first:
///
/// | Address | Bits |
/// |---|---|
/// | 192.168.c.d | `0`, c, d |
/// | 10.b.c.d | `10`, b, c, d |
/// | 172.16.c.d to 172.31.c.d | `110`, the low four bits of the second byte, c, d |
/// | any other | `1110`, all four bytes |
/// | any, on a port other than 443 | `1111`, all four bytes, the port |
///
/// and then eight check bits: a CRC-8 (polynomial `07`, starting from `ff`)
/// of the four bytes of the address and the two of the port, high byte
/// first. Numbers are sent high bit first. A home address in 192.168 is
/// twenty-five bits, and the whole pattern lasts 5.8 seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressCode {
    /// The bits, the first to be sent highest.
    bits: u64,
    /// How many there are.
    len: u32,
}

impl AddressCode {
    /// How long the light holds still: a tenth of a second, which a camera
    /// taking fifteen pictures a second can still follow.
    pub const UNIT_MS: u64 = 100;
    /// The start mark: on for this many units,
    const MARK_ON: u64 = 6;
    /// and then off for this many.
    const MARK_OFF: u64 = 2;

    /// The pattern for a device at `ipv4`, listening on UDP `port`.
    pub fn new(ipv4: [u8; 4], port: u16) -> Self {
        let mut code = Self { bits: 0, len: 0 };
        let whole = u64::from(u32::from_be_bytes(ipv4));
        match ipv4 {
            _ if port != crate::DEFAULT_PORT => {
                code.put(0b1111, 4);
                code.put(whole, 32);
                code.put(u64::from(port), 16);
            }
            [192, 168, ..] => {
                code.put(0b0, 1);
                code.put(whole & 0xffff, 16);
            }
            [10, ..] => {
                code.put(0b10, 2);
                code.put(whole & 0xff_ffff, 24);
            }
            [172, 16..=31, ..] => {
                code.put(0b110, 3);
                code.put(whole & 0xf_ffff, 20);
            }
            _ => {
                code.put(0b1110, 4);
                code.put(whole, 32);
            }
        }
        let [high, low] = port.to_be_bytes();
        let check =
            [ipv4[0], ipv4[1], ipv4[2], ipv4[3], high, low]
                .iter()
                .fold(0xffu8, |crc, byte| {
                    (0..8).fold(crc ^ byte, |crc, _| {
                        if crc & 0x80 != 0 {
                            (crc << 1) ^ 0x07
                        } else {
                            crc << 1
                        }
                    })
                });
        code.put(u64::from(check), 8);
        code
    }

    fn put(&mut self, value: u64, bits: u32) {
        self.bits = (self.bits << bits) | value;
        self.len += bits;
    }

    /// How long the pattern takes before it starts again.
    pub fn period_ms(&self) -> u64 {
        (Self::MARK_ON + Self::MARK_OFF + 2 * u64::from(self.len)) * Self::UNIT_MS
    }

    /// Whether the light is on, `ms` milliseconds after the pattern first
    /// started.
    pub fn on(&self, ms: u64) -> bool {
        let unit = ms % self.period_ms() / Self::UNIT_MS;
        match unit.checked_sub(Self::MARK_ON + Self::MARK_OFF) {
            None => unit < Self::MARK_ON,
            Some(unit) => {
                let bit = self.bits >> (u64::from(self.len) - 1 - unit / 2) & 1 == 1;
                // A one is on first, a zero is on second.
                bit == (unit % 2 == 0)
            }
        }
    }
}

/// The light at one moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Light {
    /// What it is saying.
    pub showing: Showing,
    /// Its colour.
    pub colour: Colour,
    /// How bright, for a light that can be dimmed.
    pub level: u8,
}

impl Light {
    /// Whether a light that is only on or off is on.
    pub fn on(&self) -> bool {
        self.level >= 128
    }

    /// Which of a red, a green and a blue light are on.
    pub fn parts(&self) -> [bool; 3] {
        self.colour.parts().map(|part| part && self.on())
    }

    /// The light of a device telling a camera where it is, `ms`
    /// milliseconds after it began.
    pub fn address(code: &AddressCode, ms: u64) -> Self {
        Self {
            showing: Showing::Address,
            colour: Colour::Green,
            level: if code.on(ms) { 255 } else { 0 },
        }
    }

    /// The light for `showing`, `ms` milliseconds into its pattern. For
    /// [`Showing::Hearing`] that is milliseconds since the last beat.
    /// [`Showing::Address`] has no pattern without an address and is
    /// steady here: see [`Light::address`].
    ///
    /// [`Device::light`](crate::Device::light) is the usual way to get a
    /// light. This is for a platform that knows what the device is doing
    /// while it cannot ask it: in the middle of joining a network, say.
    pub fn at(showing: Showing, ms: u64) -> Self {
        // A flash that is full for `on` milliseconds and has faded out by
        // twice that: a light that dims gets the fade, and one that does
        // not is on for `on`.
        let flash = |since: u64, on: u64| match since {
            t if t < on / 2 => 255,
            t if t < 2 * on => (255 * (2 * on - t) / (on * 3 / 2)).min(255) as u8,
            _ => 0,
        };
        let (colour, level) = match showing {
            Showing::Waiting => (Colour::Blue, flash(ms % 2000, 80)),
            Showing::Hearing => (Colour::White, flash(ms, 120)),
            Showing::Joining => (Colour::Amber, if ms % 200 < 100 { 255 } else { 0 }),
            Showing::Address | Showing::Online => (Colour::Green, 255),
            Showing::WrongPassword => {
                let t = ms % 2000;
                (Colour::Red, if t < 720 { flash(t % 240, 80) } else { 0 })
            }
            Showing::NetworkNotFound => {
                let t = ms % 2400;
                (
                    Colour::Magenta,
                    if t < 1600 && t % 800 < 500 { 255 } else { 0 },
                )
            }
            Showing::Garbled => (Colour::Cyan, if ms % 3000 < 1000 { 255 } else { 0 }),
            Showing::NotForThisDevice => {
                // Long, short, short.
                let t = ms % 3000;
                let on = t < 700 || (900..1050).contains(&t) || (1250..1400).contains(&t);
                (Colour::Cyan, if on { 255 } else { 0 })
            }
        };
        Self {
            showing,
            colour,
            level,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pattern as a plain light shows it: one character for every
    /// 20 ms.
    fn drawn(showing: Showing, ms: u64) -> alloc::string::String {
        (0..ms / 20)
            .map(|i| {
                if Light::at(showing, i * 20).on() {
                    '#'
                } else {
                    '.'
                }
            })
            .collect()
    }

    /// How many times a plain light comes on in `ms`.
    fn flashes(showing: Showing, ms: u64) -> usize {
        drawn(showing, ms)
            .split('.')
            .filter(|run| !run.is_empty())
            .count()
    }

    #[test]
    fn a_plain_light_tells_every_pattern_apart() {
        // Over six seconds: how often it comes on, and for how much of the
        // time it is on.
        let lit = |showing| drawn(showing, 6000).matches('#').count() * 20;
        assert_eq!(
            (flashes(Showing::Waiting, 6000), lit(Showing::Waiting)),
            (3, 300)
        );
        assert_eq!(flashes(Showing::Joining, 6000), 30);
        assert_eq!(
            (flashes(Showing::Online, 6000), lit(Showing::Online)),
            (1, 6000)
        );
        assert_eq!(flashes(Showing::WrongPassword, 6000), 9);
        assert_eq!(flashes(Showing::NetworkNotFound, 6000), 6);
        // Threes and twos, with a gap after each group.
        assert!(
            drawn(Showing::WrongPassword, 2000).starts_with("#####.......#####.......#####.......")
        );
        assert!(drawn(Showing::WrongPassword, 2000).ends_with(&".".repeat(60)));
        assert!(drawn(Showing::NetworkNotFound, 2400).ends_with(&".".repeat(55)));
    }

    #[test]
    fn no_two_rhythms_are_alike_with_the_colour_taken_away() {
        // What somebody who cannot tell the colours apart has to go on: how
        // many times the light comes on in six seconds, the longest it
        // stays on, and the longest it stays off. No two states agree on
        // all three. (The beat is left out: it is the only one that keeps
        // time with music that is playing.)
        let shape = |showing| {
            let drawn = drawn(showing, 6000);
            let longest = |c: char| {
                let other = if c == '#' { '.' } else { '#' };
                drawn.split(other).map(str::len).max().unwrap_or(0) * 20
            };
            (flashes(showing, 6000), longest('#'), longest('.'))
        };
        let all = [
            Showing::Waiting,
            Showing::Joining,
            Showing::Online,
            Showing::WrongPassword,
            Showing::NetworkNotFound,
            Showing::Garbled,
            Showing::NotForThisDevice,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(shape(*a), shape(*b), "{a:?} and {b:?}");
            }
        }
        // And the differences are not subtle ones.
        assert_eq!(shape(Showing::Waiting), (3, 100, 1900));
        assert_eq!(shape(Showing::Joining), (30, 100, 100));
        assert_eq!(shape(Showing::Online), (1, 6000, 0));
        assert_eq!(shape(Showing::WrongPassword), (9, 100, 1420));
        assert_eq!(shape(Showing::NetworkNotFound), (6, 500, 1100));
        assert_eq!(shape(Showing::Garbled), (2, 1000, 2000));
        assert_eq!(shape(Showing::NotForThisDevice), (6, 700, 1600));
    }

    /// An address pattern as a plain light shows it: one character for
    /// every unit.
    fn told(ipv4: [u8; 4], port: u16) -> alloc::string::String {
        let code = AddressCode::new(ipv4, port);
        (0..code.period_ms() / AddressCode::UNIT_MS)
            .map(|unit| {
                if Light::address(&code, unit * AddressCode::UNIT_MS + 50).on() {
                    '#'
                } else {
                    '.'
                }
            })
            .collect()
    }

    #[test]
    fn an_address_is_a_mark_and_then_two_units_a_bit() {
        // 192.168.1.23 on port 443: a zero, then 1 and 23, then the check.
        // The mark is `######..`; a one is `#.` and a zero is `.#`.
        let drawn = told([192, 168, 1, 23], 443);
        assert_eq!(drawn.len(), 8 + 2 * 25);
        assert_eq!(
            drawn,
            concat!(
                "######..",
                ".#",
                ".#.#.#.#.#.#.##.",
                ".#.#.##..##.#.#.",
                ".##..#.#.#.#.#.#"
            )
        );
    }

    #[test]
    fn the_patterns_are_the_ones_the_page_is_tested_against() {
        // The page's reader is tested against the same file, which was
        // written by a third encoder made from the table alone.
        let vectors = include_str!("../../../web/bootstrap/tests/blink-vectors.json");
        let field = |entry: &str, name: &str| {
            let rest = &entry[entry.find(name).expect(name) + name.len()..];
            let rest = rest.trim_start_matches([':', ' ', '"']);
            alloc::string::String::from(&rest[..rest.find(['"', ',', '\n']).unwrap()])
        };
        let mut checked = 0;
        for entry in vectors.split('{').skip(1) {
            let mut ipv4 = [0u8; 4];
            for (byte, part) in ipv4.iter_mut().zip(field(entry, "\"ipv4\"").split('.')) {
                *byte = part.parse().unwrap();
            }
            let port = field(entry, "\"port\"").parse().unwrap();
            assert_eq!(told(ipv4, port), field(entry, "\"light\""), "{ipv4:?}");
            checked += 1;
        }
        assert_eq!(checked, 7);
    }

    #[test]
    fn an_address_pattern_can_be_told_from_everything_else() {
        for ipv4 in [[192, 168, 0, 0], [192, 168, 255, 255], [10, 85, 170, 85]] {
            let drawn = told(ipv4, 443);
            // The mark is the only place the light stays on for more than
            // two units, and it never stays off for more than three.
            let longest = |c: char| {
                let other = if c == '#' { '.' } else { '#' };
                drawn.split(other).map(str::len).max().unwrap_or(0)
            };
            let after_mark = &drawn[8..];
            assert!(drawn.starts_with("######.."));
            assert!(!after_mark.contains("###"), "{drawn}");
            assert!(longest('.') <= 3, "{drawn}");
            // It repeats.
            let code = AddressCode::new(ipv4, 443);
            assert_eq!(code.on(50), code.on(code.period_ms() + 50));
        }
        // The check bits depend on the port, so a pattern read with the
        // wrong idea of the port does not pass.
        assert_ne!(
            told([192, 168, 1, 23], 443),
            told([192, 168, 1, 23], 444)[..58]
        );
    }

    #[test]
    fn the_beat_is_a_flash_at_the_start_of_each_beat() {
        // A beat is 480 ms. On for the first part of it, dark for the rest.
        assert!(Light::at(Showing::Hearing, 0).on());
        assert!(Light::at(Showing::Hearing, 100).on());
        assert!(!Light::at(Showing::Hearing, 200).on());
        assert_eq!(Light::at(Showing::Hearing, 300).level, 0);
        // A light that dims fades between the two.
        let fading = Light::at(Showing::Hearing, 150).level;
        assert!(fading > 0 && fading < 255, "{fading}");
    }

    #[test]
    fn colours() {
        assert_eq!(Light::at(Showing::Online, 0).colour, Colour::Green);
        assert_eq!(
            Light::at(Showing::WrongPassword, 0).parts(),
            [true, false, false]
        );
        assert_eq!(Light::at(Showing::Waiting, 0).parts(), [false, false, true]);
        assert_eq!(Light::at(Showing::Hearing, 0).parts(), [true, true, true]);
        // Dark is dark, whatever the colour.
        assert_eq!(Light::at(Showing::Hearing, 300).parts(), [false; 3]);
        // No two states share both a colour and a rhythm, and the four that
        // last each have a colour to themselves.
        let lasting = [
            Showing::Waiting,
            Showing::Joining,
            Showing::Online,
            Showing::WrongPassword,
            Showing::NetworkNotFound,
        ];
        for (i, a) in lasting.iter().enumerate() {
            for b in &lasting[i + 1..] {
                assert_ne!(
                    Light::at(*a, 0).colour,
                    Light::at(*b, 0).colour,
                    "{a:?} {b:?}"
                );
            }
        }
        assert_eq!(flashes(Showing::Garbled, 3000), 1);
        assert_eq!(flashes(Showing::NotForThisDevice, 3000), 3);
    }
}
