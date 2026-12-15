//! What the device is hearing, as a line of text.

use hs_device::{Colour, Heard, Hearing, Light, Showing};

/// Cells in the loudness bar.
const CELLS: usize = 20;
/// The quietest the bar shows, in decibels below full scale.
const FLOOR_DB: f64 = -60.0;

/// A bar for a loudness in decibels below full scale: empty at -60 dB and
/// quieter, full at 0 dB.
fn bar(db: f64) -> String {
    let filled = if db.is_finite() {
        ((db - FLOOR_DB) / -FLOOR_DB * CELLS as f64)
            .round()
            .clamp(0.0, CELLS as f64) as usize
    } else {
        0
    };
    "█".repeat(filled) + &"░".repeat(CELLS - filled)
}

/// What the ear is doing, in a few words.
pub fn doing(hearing: Hearing, answering: bool) -> String {
    if answering {
        return "answering through the speakers".into();
    }
    match hearing {
        Hearing::Off => "not listening: the device is set up".into(),
        Hearing::Listening {
            resemblance,
            needed,
        } => {
            format!("listening · count-in {resemblance}% (needs {needed}%)")
        }
        Hearing::Receiving { expected: None, .. } => "count-in heard · reading the header".into(),
        Hearing::Receiving {
            received,
            expected: Some(expected),
        } => format!("receiving a message · {received} of {expected} bytes"),
    }
}

/// The light, as a line of a log would put it: colour, rhythm, meaning.
pub fn light_in_words(showing: Showing) -> &'static str {
    match showing {
        Showing::Waiting => "blue, a blip every two seconds (waiting to be set up)",
        Showing::Hearing => "white, flashing on the beat (hearing the music)",
        Showing::Joining => "amber, flickering (joining the network)",
        Showing::Address => "green, a long flash and a flurry (online, telling a camera where)",
        Showing::Online => "green, steady (online)",
        Showing::WrongPassword => "red, three short flashes (the network refused the password)",
        Showing::NetworkNotFound => "magenta, two long flashes (the network was not found)",
        Showing::Garbled => {
            "cyan, one long flash (heard the start of a request and could not read the rest)"
        }
        Showing::NotForThisDevice => {
            "cyan, a long flash and two short (heard a request that was not for this device)"
        }
    }
}

/// The light as a dot: filled and coloured when it is on, hollow when it
/// is dark.
fn dot(light: Light) -> String {
    if !light.on() {
        return "○".to_string();
    }
    let code = match light.colour {
        Colour::Blue => 94,
        Colour::White => 97,
        Colour::Amber => 93,
        Colour::Green => 92,
        Colour::Red => 91,
        Colour::Magenta => 95,
        Colour::Cyan => 96,
    };
    format!("\x1b[{code}m●\x1b[0m")
}

/// The live line: the device's light, how loud the microphone is and what
/// the ear is doing. Fits an 80-column terminal.
pub fn line(light: Light, db: f64, peak: f32, hearing: Hearing, answering: bool) -> String {
    let loudness = if !db.is_finite() {
        "silent".to_string()
    } else if peak >= 0.99 {
        // The microphone is overloaded: turn something down.
        "TOO LOUD".to_string()
    } else {
        format!("{db:>4.0} dB")
    };
    format!(
        "{} mic ▕{}▏ {loudness:<8} {}",
        dot(light),
        bar(db),
        doing(hearing, answering)
    )
}

/// What to say about what has been heard since `before`, a line each.
pub fn news(before: Heard, now: Heard) -> Vec<&'static str> {
    let mut lines = Vec::new();
    if now.false_starts != before.false_starts {
        lines.push(
            "heard the count-in, but could not read what came next (too faint, too noisy or cut off)",
        );
    }
    if now.damaged != before.damaged {
        lines.push("a message arrived, but too damaged to read (too faint, too noisy or cut off)");
    }
    if now.not_for_this_device != before.not_for_this_device {
        lines.push("a message arrived intact, but it was not made from this device's QR code");
    }
    if now.requests != before.requests {
        lines.push("a request arrived intact and was decrypted");
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A light that is off: a hollow dot.
    const DARK: Light = Light {
        showing: Showing::Waiting,
        colour: Colour::Blue,
        level: 0,
    };

    #[test]
    fn the_bar_runs_from_minus_sixty_to_full_scale() {
        assert_eq!(bar(f64::NEG_INFINITY), "░".repeat(20));
        assert_eq!(bar(-80.0), "░".repeat(20));
        assert_eq!(bar(-30.0), "█".repeat(10) + &"░".repeat(10));
        assert_eq!(bar(0.0), "█".repeat(20));
        assert_eq!(bar(3.0), "█".repeat(20));
    }

    #[test]
    fn every_line_fits_an_eighty_column_terminal() {
        let states = [
            Hearing::Off,
            Hearing::Listening {
                resemblance: 100,
                needed: 20,
            },
            Hearing::Receiving {
                received: 7,
                expected: None,
            },
            Hearing::Receiving {
                received: 650,
                expected: Some(650),
            },
        ];
        for hearing in states {
            for answering in [false, true] {
                for (db, peak) in [(f64::NEG_INFINITY, 0.0), (-42.4, 0.02), (-1.0, 1.0)] {
                    let line = line(DARK, db, peak, hearing, answering);
                    assert!(line.chars().count() < 80, "{line}");
                }
            }
        }
    }

    #[test]
    fn every_light_has_its_words() {
        let all = [
            Showing::Waiting,
            Showing::Hearing,
            Showing::Joining,
            Showing::Online,
            Showing::WrongPassword,
            Showing::NetworkNotFound,
            Showing::Garbled,
            Showing::NotForThisDevice,
        ];
        for (i, a) in all.iter().enumerate() {
            // Colour, then rhythm, then what it means.
            assert!(light_in_words(*a).contains(", ") && light_in_words(*a).ends_with(')'));
            for b in &all[i + 1..] {
                assert_ne!(light_in_words(*a), light_in_words(*b));
            }
        }
    }

    #[test]
    fn the_line_says_how_loud_and_what_is_happening() {
        let listening = Hearing::Listening {
            resemblance: 4,
            needed: 20,
        };
        assert_eq!(
            line(DARK, -30.2, 0.1, listening, false),
            format!(
                "○ mic ▕{}{}▏  -30 dB  listening · count-in 4% (needs 20%)",
                "█".repeat(10),
                "░".repeat(10)
            )
        );
        assert!(line(DARK, f64::NEG_INFINITY, 0.0, listening, false).contains("silent"));
        assert!(line(DARK, -2.0, 1.0, listening, false).contains("TOO LOUD"));
        let receiving = Hearing::Receiving {
            received: 57,
            expected: Some(242),
        };
        assert!(
            line(DARK, -20.0, 0.3, receiving, false)
                .ends_with("receiving a message · 57 of 242 bytes")
        );
        assert!(
            line(DARK, -20.0, 0.3, Hearing::Off, true).ends_with("answering through the speakers")
        );
        // The light is the first thing on the line: a coloured dot when it is on.
        let green = Light {
            showing: Showing::Online,
            colour: Colour::Green,
            level: 255,
        };
        assert!(line(green, -20.0, 0.3, Hearing::Off, false).starts_with("\x1b[92m●\x1b[0m mic"));
    }

    #[test]
    fn news_is_one_line_for_each_kind_of_thing_heard() {
        let before = Heard::default();
        assert!(news(before, before).is_empty());
        let now = Heard {
            false_starts: 2,
            damaged: 1,
            not_for_this_device: 1,
            requests: 1,
        };
        assert_eq!(news(before, now).len(), 4);
        let only_request = Heard {
            requests: 1,
            ..before
        };
        assert_eq!(
            news(before, only_request),
            ["a request arrived intact and was decrypted"]
        );
    }
}
