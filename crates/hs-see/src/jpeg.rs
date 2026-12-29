//! How bright a JPEG is. Webcams make the simplest kind there is (ITU-T T.81, baseline), and
//! that is the only one read here. Colours are stepped over.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use crate::Grey;

/// Why a picture cannot be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrong {
    /// It is no JPEG, or it is damaged.
    Damaged,
    /// It is a JPEG of another kind than webcams make.
    OtherKind,
    /// It has more dots than allowed.
    TooLarge,
}

/// In which order the 64 numbers of a square come.
const ORDER: [u8; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

/// How many bits of a code are looked up at once.
const QUICK: u32 = 9;

/// What codes stand for.
struct Table {
    /// By the next [`QUICK`] bits: the value, and how long its code is. 0 for a longer one.
    quick: [(u8, u8); 1 << QUICK],
    /// The first code of each length, of the ones that are longer the value's place less the code,
    /// and the last code of each length plus one, with as many bits as that has.
    first: [i32; 17],
    last: [i32; 17],
    values: [u8; 256],
}

impl Table {
    fn read(counts: &[u8], values: &[u8]) -> Option<Box<Self>> {
        let mut table = Box::new(Self {
            quick: [(0, 0); 1 << QUICK],
            first: [0; 17],
            last: [0; 17],
            values: [0; 256],
        });
        table
            .values
            .get_mut(..values.len())?
            .copy_from_slice(values);
        let (mut code, mut at) = (0i32, 0usize);
        for len in 1..=16u32 {
            let count = usize::from(counts[len as usize - 1]);
            table.first[len as usize] = at as i32 - code;
            for _ in 0..count {
                if len <= QUICK {
                    let from = (code as usize) << (QUICK - len);
                    let all = table.quick.get_mut(from..from + (1 << (QUICK - len)))?;
                    all.fill((*values.get(at)?, len as u8));
                }
                (code, at) = (code + 1, at + 1);
            }
            if code > 1 << len {
                return None;
            }
            table.last[len as usize] = code;
            code <<= 1;
        }
        Some(table)
    }
}

/// The bits of the picture itself.
struct Bits<'a> {
    bytes: &'a [u8],
    at: usize,
    held: u32,
    count: u32,
}

impl Bits<'_> {
    /// Has at least 25 bits there. What is behind the end, or behind a mark, is zeros.
    fn fill(&mut self) {
        while self.count <= 24 {
            let byte = match self.bytes.get(self.at) {
                Some(0xff) => match self.bytes.get(self.at + 1) {
                    Some(0) => {
                        self.at += 2;
                        0xff
                    }
                    _ => 0,
                },
                Some(byte) => {
                    self.at += 1;
                    *byte
                }
                None => 0,
            };
            self.held |= u32::from(byte) << (24 - self.count);
            self.count += 8;
        }
    }

    fn drop(&mut self, count: u32) {
        self.held <<= count;
        self.count -= count;
    }

    fn value(&mut self, table: &Table) -> Option<u8> {
        self.fill();
        let (value, len) = table.quick[(self.held >> (32 - QUICK)) as usize];
        if len > 0 {
            self.drop(len.into());
            return Some(value);
        }
        for len in QUICK + 1..=16 {
            let code = (self.held >> (32 - len)) as i32;
            if code < table.last[len as usize] {
                self.drop(len);
                let at = usize::try_from(code + table.first[len as usize]).ok()?;
                return table.values.get(at).copied();
            }
        }
        None
    }

    /// A number of so many bits, at most 15.
    fn number(&mut self, count: u32) -> i32 {
        if count == 0 {
            return 0;
        }
        self.fill();
        let value = (self.held >> (32 - count)) as i32;
        self.drop(count);
        match value < 1 << (count - 1) {
            true => value - (1 << count) + 1,
            false => value,
        }
    }

    /// Goes to behind the next mark that says to begin anew.
    fn restart(&mut self) -> Option<()> {
        (self.held, self.count) = (0, 0);
        loop {
            match self.bytes.get(self.at..self.at + 2)? {
                [0xff, 0xd0..=0xd7] => {
                    self.at += 2;
                    return Some(());
                }
                // The end, or the next picture.
                [0xff, 0xd8..=0xfe] => return None,
                _ => self.at += 1,
            }
        }
    }
}

/// One of the picture's colours, or how bright it is.
#[derive(Clone, Copy, Default)]
struct Part {
    name: u8,
    /// How many squares of it there are in a unit, across and down.
    squares: [usize; 2],
    /// Which table of steps it goes by, and which codes.
    steps: usize,
    dc: usize,
    ac: usize,
    /// The last one's.
    before: i32,
}

/// How bright a JPEG is, dot by dot. `most`: how many dots it may have.
pub fn grey(bytes: &[u8], most: usize) -> Result<Grey, Wrong> {
    use Wrong::{Damaged, OtherKind, TooLarge};
    if bytes.get(..2) != Some(&[0xff, 0xd8]) {
        return Err(Damaged);
    }
    let mut at = 2;
    let mut steps = [[0u16; 64]; 4];
    let mut tables: [Option<Box<Table>>; 8] = Default::default();
    let mut parts: Vec<Part> = Vec::new();
    let (mut size, mut every) = ([0usize; 2], 0usize);
    loop {
        let &[0xff, mark] = bytes.get(at..at + 2).ok_or(Damaged)? else {
            return Err(Damaged);
        };
        if mark == 0xff {
            at += 1;
            continue;
        }
        let len = bytes.get(at + 2..at + 4).ok_or(Damaged)?;
        let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
        let mut part = bytes.get(at + 4..at + 2 + len.max(2)).ok_or(Damaged)?;
        at += 2 + len;
        match mark {
            // How large the steps are.
            0xdb => {
                while let [head, rest @ ..] = part {
                    let wide = head >> 4 != 0;
                    let count = if wide { 128 } else { 64 };
                    let (all, rest) = rest.split_at_checked(count).ok_or(Damaged)?;
                    let table = steps.get_mut(usize::from(head & 15)).ok_or(Damaged)?;
                    for (i, step) in table.iter_mut().enumerate() {
                        *step = match wide {
                            true => u16::from_be_bytes([all[2 * i], all[2 * i + 1]]),
                            false => all[i].into(),
                        };
                    }
                    part = rest;
                }
            }
            // What codes stand for.
            0xc4 => {
                while let [head, rest @ ..] = part {
                    let (counts, rest) = rest.split_at_checked(16).ok_or(Damaged)?;
                    let sum = counts.iter().map(|n| usize::from(*n)).sum();
                    let (values, rest) = rest.split_at_checked(sum).ok_or(Damaged)?;
                    let which = usize::from(head & 15) * 2 + usize::from(head >> 4);
                    let table = tables.get_mut(which).ok_or(Damaged)?;
                    *table = Some(Table::read(counts, values).ok_or(Damaged)?);
                    part = rest;
                }
            }
            // How large it is, and what it consists of.
            0xc0 | 0xc1 => {
                let &[8, h1, h0, w1, w0, count, ref rest @ ..] = part else {
                    return Err(OtherKind);
                };
                size = [[w1, w0], [h1, h0]].map(|two| u16::from_be_bytes(two).into());
                if size.contains(&0) {
                    return Err(Damaged);
                }
                if size[0] * size[1] > most {
                    return Err(TooLarge);
                }
                parts = rest
                    .as_chunks::<3>()
                    .0
                    .iter()
                    .map(|part| Part {
                        name: part[0],
                        squares: [part[1] >> 4, part[1] & 15].map(usize::from),
                        steps: part[2].into(),
                        ..Part::default()
                    })
                    .collect();
                let odd = |part: &Part| {
                    part.steps > 3 || part.squares.iter().any(|n| !(1..=4).contains(n))
                };
                if parts.is_empty() || parts.len() != count.into() || parts.iter().any(odd) {
                    return Err(Damaged);
                }
                // It is the brightness that has the most dots.
                let first = parts[0].squares;
                if parts.len() > 3
                    || parts
                        .iter()
                        .any(|p| (0..2).any(|i| p.squares[i] > first[i]))
                {
                    return Err(OtherKind);
                }
                if let [only] = &mut parts[..] {
                    only.squares = [1; 2];
                }
            }
            0xc2..=0xcf => return Err(OtherKind),
            0xdd => {
                every = part
                    .get(..2)
                    .map_or(0, |n| u16::from_be_bytes([n[0], n[1]]).into())
            }
            // And here it is.
            0xda => {
                let (count, rest) = part.split_first().ok_or(Damaged)?;
                if parts.is_empty() || usize::from(*count) != parts.len() {
                    return Err(OtherKind);
                }
                for (part, which) in parts.iter_mut().zip(rest.as_chunks::<2>().0) {
                    if part.name != which[0] {
                        return Err(OtherKind);
                    }
                    part.dc = usize::from(which[1] >> 4) * 2;
                    part.ac = usize::from(which[1] & 15) * 2 + 1;
                }
                break;
            }
            0xd0..=0xd9 | 0 | 1 => return Err(Damaged),
            _ => {}
        }
    }
    let bits = Bits {
        bytes: &bytes[at..],
        at: 0,
        held: 0,
        count: 0,
    };
    unpack(bits, parts, &steps, &tables, size, every).ok_or(Damaged)
}

fn unpack(
    mut bits: Bits<'_>,
    mut parts: Vec<Part>,
    steps: &[[u16; 64]; 4],
    tables: &[Option<Box<Table>>; 8],
    [width, height]: [usize; 2],
    every: usize,
) -> Option<Grey> {
    let table = |which: usize| tables.get(which)?.as_deref();
    let unit = parts[0].squares.map(|n| 8 * n);
    let units = [width.div_ceil(unit[0]), height.div_ceil(unit[1])];
    let mut dots = vec![0u8; width * height];
    let mut square = [0i32; 64];
    for n in 0..units[0] * units[1] {
        if every > 0 && n > 0 && n % every == 0 {
            bits.restart()?;
            parts.iter_mut().for_each(|part| part.before = 0);
        }
        let corner = [n % units[0] * unit[0], n / units[0] * unit[1]];
        for (which, part) in parts.iter_mut().enumerate() {
            let (dc, ac) = (table(part.dc)?, table(part.ac)?);
            let steps = &steps[part.steps];
            for k in 0..part.squares[0] * part.squares[1] {
                let size = bits.value(dc)?;
                if size > 11 {
                    return None;
                }
                part.before += bits.number(size.into());
                let mut i = 1;
                let mut last = 0;
                if which == 0 {
                    square = [0; 64];
                    square[0] = part.before * i32::from(steps[0]);
                }
                while i < 64 {
                    let both = bits.value(ac)?;
                    let (zeros, size) = (usize::from(both >> 4), u32::from(both & 15));
                    if size == 0 {
                        // The rest is zeros, or sixteen of them are.
                        if zeros < 15 {
                            break;
                        }
                        i += 16;
                        continue;
                    }
                    i += zeros;
                    let value = bits.number(size);
                    if which == 0 {
                        let place = usize::from(*ORDER.get(i)?);
                        square[place] = value * i32::from(steps[i]);
                        last = i;
                    }
                    i += 1;
                }
                if which > 0 {
                    continue;
                }
                let x = corner[0] + 8 * (k % part.squares[0]);
                let y = corner[1] + 8 * (k / part.squares[0]);
                if x >= width || y >= height {
                    continue;
                }
                let wide = (width - x).min(8);
                let rows = dots[y * width..].chunks_mut(width).take(8);
                if last == 0 {
                    // All of it as bright.
                    let bright = level((square[0] + 4) >> 3);
                    rows.for_each(|row| row[x..x + wide].fill(bright));
                    continue;
                }
                turn(&mut square);
                for (row, from) in rows.zip(square.as_chunks::<8>().0) {
                    for (dot, value) in row[x..x + wide].iter_mut().zip(from) {
                        *dot = level(*value);
                    }
                }
            }
        }
    }
    Grey::new(width, height, dots)
}

fn level(value: i32) -> u8 {
    (value + 128).clamp(0, 255) as u8
}

/// From waves to dots: the inverse cosine transform, by the method of Loeffler, Ligtenberg and
/// Moschytz, in whole numbers of 13 bits behind the point.
fn turn(square: &mut [i32; 64]) {
    // More than any picture has, so that nothing here runs over.
    square
        .iter_mut()
        .for_each(|v| *v = (*v).clamp(-16_384, 16_383));
    for i in 0..8 {
        let column: [i32; 8] = core::array::from_fn(|k| square[8 * k + i]);
        if column[1..] == [0; 7] {
            (0..8).for_each(|k| square[8 * k + i] = column[0] << 2);
            continue;
        }
        let out = wave(column);
        (0..8).for_each(|k| square[8 * k + i] = out[k].wrapping_add(1 << 10) >> 11);
    }
    for row in square.as_chunks_mut::<8>().0 {
        let out = wave(core::array::from_fn(|k| row[k]));
        (0..8).for_each(|k| row[k] = out[k].wrapping_add(1 << 17) >> 18);
    }
}

fn wave(v: [i32; 8]) -> [i32; 8] {
    // The cosines, times 8192. What runs over was damaged, and comes to some dots or other.
    let times = |a: i32, b: i32| a.wrapping_mul(b);
    let sum = |all: [i32; 3]| all[0].wrapping_add(all[1]).wrapping_add(all[2]);
    let z = times(v[2].wrapping_add(v[6]), 4433);
    let (t2, t3) = (
        sum([z, times(v[6], -15_137), 0]),
        sum([z, times(v[2], 6270), 0]),
    );
    let (t0, t1) = (
        v[0].wrapping_add(v[4]).wrapping_shl(13),
        v[0].wrapping_sub(v[4]).wrapping_shl(13),
    );
    let even = [
        t0.wrapping_add(t3),
        t1.wrapping_add(t2),
        t1.wrapping_sub(t2),
        t0.wrapping_sub(t3),
    ];

    let (a, b, c, d) = (v[7], v[5], v[3], v[1]);
    let (ac, bd) = (a.wrapping_add(c), b.wrapping_add(d));
    let all = times(ac.wrapping_add(bd), 9633);
    let z1 = times(a.wrapping_add(d), -7373);
    let z2 = times(b.wrapping_add(c), -20_995);
    let z3 = times(ac, -16_069).wrapping_add(all);
    let z4 = times(bd, -3196).wrapping_add(all);
    let odd = [
        sum([times(d, 12_299), z1, z4]),
        sum([times(c, 25_172), z2, z3]),
        sum([times(b, 16_819), z2, z4]),
        sum([times(a, 2446), z1, z3]),
    ];
    core::array::from_fn(|k| match k {
        0..4 => even[k].wrapping_add(odd[k]),
        _ => even[7 - k].wrapping_sub(odd[7 - k]),
    })
}
