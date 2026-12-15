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

/// What the light is saying.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Showing {
    /// Not set up, or put back into listening: ready to hear a request.
    Waiting,
    /// A request is arriving by sound. The light keeps time with it.
    Hearing,
    /// Joining the network a request named, or one it knew before.
    Joining,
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

    /// The light for `showing`, `ms` milliseconds into its pattern. For
    /// [`Showing::Hearing`] that is milliseconds since the last beat.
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
            Showing::Online => (Colour::Green, 255),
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
