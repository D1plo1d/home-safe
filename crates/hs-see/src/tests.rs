//! Pictures of things that are where the test put them, as bad as a webcam makes them: a little
//! out of focus, noisy, brighter on one side, and as JPEGs.

extern crate std;

use super::*;
use alloc::format;
use alloc::vec;

/// Numbers that look random, and are the same each time.
struct Dice(u64);

impl Dice {
    fn next(&mut self) -> f32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 40) as f32 / (1u64 << 24) as f32
    }

    fn of(&mut self, low: f32, high: f32) -> f32 {
        low + self.next() * (high - low)
    }
}

/// How many as many runs as `RUNS` says, or a few.
fn runs(usual: u32) -> u32 {
    std::env::var("RUNS").map_or(usual, |runs| runs.parse().unwrap())
}

const W: usize = 640;
const H: usize = 480;

/// A picture of what `bright` says is at each place, seen by a webcam.
fn taken(dice: &mut Dice, noise: f32, bright: impl Fn(f32, f32) -> f32) -> Grey {
    let mut sharp = vec![0.0f32; W * H];
    for (i, dot) in sharp.iter_mut().enumerate() {
        let (x, y) = ((i % W) as f32, (i / W) as f32);
        // Four places in each dot.
        let all = [(-0.25, -0.25), (0.25, -0.25), (-0.25, 0.25), (0.25, 0.25)];
        *dot = all.map(|(a, b)| bright(x + a, y + b)).iter().sum::<f32>() / 4.0;
    }
    let at = |x: usize, y: usize| sharp[y.min(H - 1) * W + x.min(W - 1)];
    let mut dots = vec![0u8; W * H];
    for (i, dot) in dots.iter_mut().enumerate() {
        let (x, y) = (i % W, i / W);
        let soft = (at(x, y) * 4.0
            + 2.0
                * (at(x + 1, y)
                    + at(x.saturating_sub(1), y)
                    + at(x, y + 1)
                    + at(x, y.saturating_sub(1)))
            + at(x + 1, y + 1)
            + at(x.saturating_sub(1), y + 1)
            + at(x + 1, y.saturating_sub(1))
            + at(x.saturating_sub(1), y.saturating_sub(1)))
            / 16.0;
        let hiss = (dice.next() + dice.next() + dice.next() - 1.5) * 2.0 * noise;
        *dot = (soft + hiss).clamp(0.0, 255.0) as u8;
    }
    webcam(&dots)
}

fn webcam(dots: &[u8]) -> Grey {
    let rgb: Vec<u8> = dots.iter().flat_map(|v| [*v; 3]).collect();
    let mut out = Vec::new();
    let mut encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 85);
    encoder
        .encode(&rgb, W as u32, H as u32, image::ExtendedColorType::Rgb8)
        .unwrap();
    jpeg::grey(&out, W * H).unwrap()
}

/// Whether a place is in a box, and how it lies there, from its middle.
fn inside([x, y]: [f32; 2], at: [f32; 2], turn: f32) -> [f32; 2] {
    let (sin, cos) = turn.to_radians().sin_cos();
    let (u, v) = (x - at[0], y - at[1]);
    [u * cos + v * sin, v * cos - u * sin]
}

/// The nearest of the turns that look the same.
fn off(a: f32, b: f32) -> f32 {
    (a - b + 45.0).rem_euclid(90.0) - 45.0
}

#[test]
fn a_jpeg_is_as_bright_as_others_read_it() {
    let mut dice = Dice(7);
    for (width, height, quality) in [(64, 48, 90), (57, 33, 60), (8, 8, 30), (200, 121, 99)] {
        let rgb: Vec<u8> = (0..width * height)
            .flat_map(|i| {
                let (x, y) = (i % width, i / width);
                let hiss = (dice.next() * 40.0) as u32;
                [x * 3 + hiss, y * 4 + hiss, (x ^ y) * 2].map(|v| (v % 256) as u8)
            })
            .collect();
        let mut out = Vec::new();
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality)
            .encode(&rgb, width, height, image::ExtendedColorType::Rgb8)
            .unwrap();
        let mine = jpeg::grey(&out, 1 << 20).unwrap();
        let theirs = image::load_from_memory(&out).unwrap().to_rgb8();
        assert_eq!(
            (mine.width(), mine.height()),
            (width as usize, height as usize)
        );
        let mut most = 0.0f32;
        for (mine, theirs) in mine.dots().iter().zip(theirs.pixels()) {
            let [r, g, b] = theirs.0.map(f32::from);
            // Colours that are cut off say nothing of how bright it was.
            if theirs.0.iter().all(|v| (1..255).contains(v)) {
                let bright = 0.299 * r + 0.587 * g + 0.114 * b;
                most = most.max((bright - f32::from(*mine)).abs());
            }
        }
        assert!(most < 2.6, "{width} x {height}: {most}");
        assert_eq!(jpeg::grey(&out, 63), Err(jpeg::Wrong::TooLarge));
        // Damaged anywhere it is read or refused, and nothing else.
        for _ in 0..runs(300) {
            let mut bad = out.clone();
            for _ in 0..1 + (dice.next() * 4.0) as usize {
                let at = (dice.next() * bad.len() as f32) as usize;
                bad[at] = (dice.next() * 256.0) as u8;
            }
            bad.truncate((dice.of(0.2, 1.3) * bad.len() as f32) as usize);
            let _ = jpeg::grey(&bad, 1 << 16);
        }
    }
}

#[test]
fn round_marks_are_found_to_a_fraction_of_a_dot() {
    let mut dice = Dice(3);
    let mut worst = 0.0f32;
    for n in 0..runs(60) {
        let wide = dice.of(9.0, 90.0);
        let near = [dice.of(150.0, 490.0), dice.of(140.0, 340.0)];
        let reach = 60.0;
        let (turn, far) = (dice.of(0.0, core::f32::consts::TAU), dice.of(0.0, 55.0));
        let at = [near[0] + far * turn.cos(), near[1] + far * turn.sin()];
        let (mark, board) = match n % 2 {
            0 => (dice.of(150.0, 230.0), dice.of(40.0, 100.0)),
            _ => (dice.of(10.0, 60.0), dice.of(110.0, 200.0)),
        };
        // A track that runs by, and a square that is no mark.
        let track = at[1] + wide * 1.4;
        let square = [at[0] - wide * 2.2, at[1]];
        let slope = dice.of(-0.05, 0.05);
        let noise = dice.of(0.0, 9.0);
        let picture = taken(&mut dice, noise, |x, y| {
            let out = (x - at[0]).hypot(y - at[1]);
            let is_square = (x - square[0]).abs().max((y - square[1]).abs()) < wide * 0.45;
            let is_track = (y - track).abs() < 4.0;
            let on = if out < wide / 2.0 || is_track || is_square {
                mark
            } else {
                board
            };
            on + (x - 320.0) * slope
        });
        // Whoever says how wide it is may be off by a tenth.
        let said = wide * dice.of(0.9, 1.1);
        let found = round(&picture, said, &Place { at: near, reach });
        let found = found.unwrap_or_else(|| panic!("{n}: {wide} wide at {at:?} was not found"));
        let miss = (found.at[0] - at[0]).hypot(found.at[1] - at[1]);
        worst = worst.max(miss);
        assert!(miss < 0.35, "{n}: {wide} wide, off by {miss}: {found:?}");
        assert!(
            (found.size[0] - wide).abs() < 1.2,
            "{n}: {wide} wide, not {found:?}"
        );
        assert!(found.sure > 0.5);
    }
    std::println!("off by {worst} dots at most");
}

#[test]
fn where_there_is_no_mark_none_is_found() {
    let mut dice = Dice(11);
    for n in 0..runs(40) {
        let wide = dice.of(12.0, 60.0);
        let kind = n % 4;
        let (a, b) = (dice.of(0.0, core::f32::consts::TAU), dice.of(20.0, 120.0));
        let noise = dice.of(0.0, 9.0);
        let picture = taken(&mut dice, noise, |x, y| {
            let (u, v) = (x * a.cos() + y * a.sin(), y * a.cos() - x * a.sin());
            match kind {
                0 => b,
                // An edge, stripes and squares.
                1 => {
                    if u > 60.0 {
                        b
                    } else {
                        b + 100.0
                    }
                }
                2 => {
                    if (u / wide) as i32 % 2 == 0 {
                        b
                    } else {
                        b + 80.0
                    }
                }
                _ => {
                    let is = |t: f32| t.rem_euclid(wide * 2.5) < wide;
                    if is(u) && is(v) { b + 90.0 } else { b }
                }
            }
        });
        let place = Place {
            at: picture.middle(),
            reach: 80.0,
        };
        let found = round(&picture, wide, &place);
        assert_eq!(found, None, "{n}: {kind}, {wide} wide");
    }
}

/// Parts as they hang on a needle, seen from below.
#[derive(Clone, Copy, Debug)]
enum Part {
    /// Two bright ends and a body.
    Chip,
    /// Legs on two sides, and a body as dark as what is behind it.
    Legs,
    /// Three legs, as a small transistor has.
    Three,
    /// A dark box without anything bright.
    Dark,
}

impl Part {
    fn bright(self, [u, v]: [f32; 2], [long, wide]: [f32; 2], behind: f32) -> f32 {
        let (a, b) = (u.abs() / long * 2.0, v.abs() / wide * 2.0);
        if a > 1.0 || b > 1.0 {
            return behind;
        }
        match self {
            Self::Chip if a > 0.55 => 215.0,
            Self::Chip => 120.0,
            Self::Dark => 8.0,
            Self::Legs => {
                let leg = (u / long + 0.5) * 4.0;
                match (b > 0.62, (leg.fract() - 0.5).abs() < 0.24) {
                    (true, true) => 205.0,
                    (true, false) => behind,
                    _ => behind + 5.0,
                }
            }
            Self::Three => {
                let is_leg = match v > 0.0 {
                    true => (a - 0.75).abs() < 0.25,
                    false => a < 0.25,
                };
                match (b > 0.55, is_leg) {
                    (true, true) => 210.0,
                    (true, false) => behind,
                    _ => 25.0,
                }
            }
        }
    }
}

#[test]
fn a_part_on_a_needle_is_found_with_how_it_is_turned() {
    let mut dice = Dice(5);
    let mut far = 0;
    for n in 0..runs(80) {
        let part = [Part::Chip, Part::Legs, Part::Three, Part::Dark][n as usize % 4];
        let size = match part {
            Part::Chip => [dice.of(40.0, 150.0), dice.of(22.0, 70.0)],
            Part::Three => [dice.of(90.0, 130.0), dice.of(80.0, 110.0)],
            _ => [dice.of(80.0, 170.0), dice.of(80.0, 170.0)],
        };
        let place = Place {
            at: [320.0, 240.0],
            reach: 45.0,
        };
        let at = [320.0 + dice.of(-30.0, 30.0), 240.0 + dice.of(-30.0, 30.0)];
        let turn = dice.of(-44.0, 44.0);
        // A plate with its lamp, and the needle with its holder, which are there before too.
        let behind = if matches!(part, Part::Dark) {
            120.0
        } else {
            dice.of(12.0, 45.0)
        };
        let wobble = dice.of(-1.0, 1.0);
        let scene = |x: f32, y: f32, moved: f32| {
            let out = (x - 320.0 - moved).hypot(y - 240.0);
            let plate = behind + (x - 320.0) * 0.03;
            match out {
                0.0..8.0 => behind + 40.0,
                8.0..20.0 => behind + 90.0,
                20.0..60.0 => behind + 25.0,
                _ => plate,
            }
        };
        let noise = dice.of(0.0, 6.0);
        let before = taken(&mut dice, noise, |x, y| scene(x, y, 0.0));
        // The camera has made all of it brighter since, or darker.
        let (gain, more) = (dice.of(0.85, 1.15), dice.of(-8.0, 8.0));
        let now = taken(&mut dice, noise, |x, y| {
            let [u, v] = inside([x, y], at, turn);
            let is_on = 2.0 * u.abs() <= size[0] && 2.0 * v.abs() <= size[1];
            let there = scene(x, y, wobble);
            let bright = if is_on {
                part.bright([u, v], size, behind)
            } else {
                there
            };
            bright * gain + more
        });
        let large = size[0].hypot(size[1]) * dice.of(1.05, 1.5);
        let found = thing(&now, &before, large, &place);
        let Some(found) = found else {
            std::println!("{n}: {part:?} {size:?} was not found");
            far += 1;
            continue;
        };
        let miss = (found.at[0] - at[0]).hypot(found.at[1] - at[1]);
        let lean = off(found.turn, turn).abs();
        let what = format!("{n}: {part:?} {size:?} at {at:?} turned {turn}: {found:?}");
        std::println!("{miss:.2} dots, {lean:.2}°  {what}");
        assert!(
            miss < 4.0 && lean < 3.0,
            "off by {miss} and {lean}°. {what}"
        );
        far += u32::from(miss > 0.7 || lean > 0.7);
        // With nothing on it there is nothing.
        let empty = taken(&mut dice, noise, |x, y| scene(x, y, wobble) * gain + more);
        let none = thing(&empty, &before, large, &place);
        assert_eq!(none, None, "{n}: an empty needle, {noise}");
    }
    // In one or two of a hundred the needle's own edge is taken for one of the part's.
    assert!(
        far * 25 <= runs(80),
        "{far} were off by more than 0.7, or missed"
    );
    std::println!("{far} missed");
}

#[test]
fn how_a_camera_sees_a_machine_is_worked_out() {
    let mut dice = Dice(2);
    for _ in 0..runs(200) {
        // It may stand any way round, and see it as in a mirror.
        let (scale, turn) = (dice.of(0.01, 0.1), dice.of(0.0, core::f32::consts::TAU));
        let mirror = if dice.next() < 0.5 { -1.0 } else { 1.0 };
        let (sin, cos) = turn.sin_cos();
        let real = Map {
            of: [
                [scale * cos, -scale * sin * mirror],
                [scale * sin, scale * cos * mirror],
            ],
        };
        let zero = [dice.of(0.0, 640.0), dice.of(0.0, 480.0)];
        let seen: Vec<([f32; 2], [f32; 2])> = [[0.0, 0.0], [1.0, 0.0], [0.0, 1.0], [-1.0, -1.0]]
            .into_iter()
            .map(|at: [f32; 2]| {
                let dots = real.back(at).unwrap();
                (at, [0, 1].map(|i| zero[i] + dots[i] + dice.of(-0.1, 0.1)))
            })
            .collect();
        let (map, at, worst) = Map::fit(&seen).unwrap();
        assert!(map.is_sound() && worst < 0.3 * scale);
        assert!((at[0] - zero[0]).hypot(at[1] - zero[1]) < 0.2);
        let [a, b] = [map, real].map(|map| map.go([30.0, -20.0]));
        assert!(
            (a[0] - b[0]).hypot(a[1] - b[1]) < 1.5 * scale,
            "{a:?} {b:?}"
        );
        let turned = [map, real].map(|map| map.turn(33.0));
        assert!((turned[0] - turned[1] + 180.0).rem_euclid(360.0) - 180.0 < 2.0);
    }
    // All in a line says nothing of what is beside it.
    let line = [0.0, 1.0, 2.0].map(|x| ([x, x], [10.0 * x, 5.0 * x]));
    assert_eq!(Map::fit(&line), None);
}

#[test]
fn whatever_is_asked_it_ends() {
    let mut dice = Dice(9);
    let odd = [f32::NAN, f32::INFINITY, -1.0, 0.0, 1e9, -1e9, 5.0, 700.0];
    let pick = |dice: &mut Dice| odd[(dice.next() * 8.0) as usize];
    for n in 0..runs(400) {
        let (w, h) = (1 + n as usize % 40, 1 + n as usize % 29);
        let mut some = || (0..w * h).map(|_| (dice.next() * 256.0) as u8).collect();
        let (a, b) = (
            Grey::new(w, h, some()).unwrap(),
            Grey::new(w, h, some()).unwrap(),
        );
        let place = Place {
            at: [pick(&mut dice), pick(&mut dice)],
            reach: pick(&mut dice),
        };
        let wide = pick(&mut dice);
        let _ = round(&a, wide, &place);
        let _ = thing(&a, &b, wide, &place);
        let near = Place {
            at: a.middle(),
            reach: 20.0,
        };
        let _ = round(&a, 8.0, &near);
        let _ = thing(&a, &b, 30.0, &near);
    }
}
