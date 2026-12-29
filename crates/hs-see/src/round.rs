//! Round marks: a dot of copper, a hole, the holes along a tape.

use alloc::vec;
use alloc::vec::Vec;

use crate::{Found, Grey, Place, median};

/// Lines from the middle outwards on which its edge is looked for.
const RAYS: usize = 48;
/// How many places are looked at closely.
const CLOSELY: usize = 6;
/// How much darker or brighter it has to be than what is round it, of 255.
const DIFFERS: f32 = 10.0;

/// Finds a round mark that is about so many dots wide, whether it is brighter or darker than what
/// is round it. Of several that are as clear the one that is nearest to where it should be.
pub fn round(picture: &Grey, wide: f32, place: &Place) -> Option<Found> {
    let radius = wide / 2.0;
    if !(radius >= 3.0 && radius <= picture.width.max(picture.height) as f32) {
        return None;
    }
    let [across, down] = picture.window(&Place {
        reach: place.reach + 2.0 * radius,
        ..*place
    })?;
    // Smaller, so that the mark is some ten dots wide: that is enough to see where it could be.
    let by = ((radius / 5.0) as usize).max(1);
    let small = Sums::new(picture, across, down, by);
    let r = radius / by as f32;
    // A square as large as the mark, and one round it that is as far out again.
    let (inner, gap, outer) = (r * 0.75, r * 1.3, r * 1.8);
    let mut all: Vec<(f32, [f32; 2])> = Vec::new();
    let [w, h] = small.size;
    let limit = place.reach + 1.0;
    let mut row: Vec<f32> = vec![0.0; w];
    let mut rows: [Vec<f32>; 2] = [vec![0.0; w], vec![0.0; w]];
    for y in 0..h {
        for (x, score) in row.iter_mut().enumerate() {
            let at = [across[0] + x * by + by / 2, down[0] + y * by + by / 2].map(|v| v as f32);
            let off = libm::hypotf(at[0] - place.at[0], at[1] - place.at[1]);
            *score = match off <= limit {
                true => small.differs([x, y], inner, gap, outer),
                false => 0.0,
            };
        }
        // Where it differs more than anywhere near: of three rows the middle one.
        if y >= 2 {
            for x in 1..w.saturating_sub(1) {
                let here = rows[1][x];
                let more = |v: &f32| *v > here;
                let near = [&rows[0], &row]
                    .iter()
                    .any(|r| r[x - 1..=x + 1].iter().any(more));
                if here > DIFFERS && !near && here >= rows[1][x - 1] && here > rows[1][x + 1] {
                    let at = [across[0] + x * by, down[0] + (y - 1) * by];
                    let at = at.map(|v| v as f32 + by as f32 / 2.0);
                    // What is nearer counts more, but not by much.
                    let off = libm::hypotf(at[0] - place.at[0], at[1] - place.at[1]);
                    all.push((here * (1.0 - 0.3 * off / limit), at));
                }
            }
        }
        rows.swap(0, 1);
        core::mem::swap(&mut rows[1], &mut row);
    }
    all.sort_unstable_by(|a, b| b.0.total_cmp(&a.0));
    let mut near: Vec<(f32, [f32; 2])> = Vec::new();
    for (score, at) in all {
        let apart = |other: &(f32, [f32; 2])| {
            libm::hypotf(other.1[0] - at[0], other.1[1] - at[1]) > radius * 0.6
        };
        if near.iter().all(apart) {
            near.push((score, at));
        }
        if near.len() == CLOSELY {
            break;
        }
    }
    let seen = near
        .iter()
        .filter_map(|(_, at)| closely(picture, radius, *at));
    let within = |found: &Found| {
        libm::hypotf(found.at[0] - place.at[0], found.at[1] - place.at[1]) <= place.reach
    };
    let worth = |found: &Found| {
        let off = libm::hypotf(found.at[0] - place.at[0], found.at[1] - place.at[1]);
        found.sure - 0.25 * off / place.reach.max(1.0)
    };
    seen.filter(within)
        .max_by(|a, b| worth(a).total_cmp(&worth(b)))
}

/// Follows its edge all the way round.
fn closely(picture: &Grey, radius: f32, about: [f32; 2]) -> Option<Found> {
    let mut at = about;
    let mut found = None;
    // It is often less wide than was said, or more.
    let mut r = radius;
    for turn in 0..6 {
        let far = if turn < 2 { 0.45 } else { 0.25 } * radius;
        let edge = edges(picture, at, r, far.max(2.0))?;
        let (middle, wide, off) = circle(&edge)?;
        let moved = libm::hypotf(middle[0] - at[0], middle[1] - at[1]);
        if !(0.6 * radius..1.5 * radius).contains(&wide) || moved > radius {
            return None;
        }
        (at, r) = (middle, wide);
        let share = edge.len() as f32 / RAYS as f32;
        // The edge of a square wanders by a sixteenth of its size.
        let even = 1.0 - ((off - 0.2).max(0.0) / (0.05 * r + 0.1)).min(1.0);
        found = Some(Found {
            at,
            size: [2.0 * r; 2],
            turn: 0.0,
            sure: (share * share * even).min(1.0),
        });
        if turn >= 2 && moved < 0.01 {
            break;
        }
    }
    found.filter(|found| found.sure >= 0.5)
}

/// Where it gets darker or brighter most, on lines outwards from the middle. All in the way that
/// most of them do.
fn edges(picture: &Grey, at: [f32; 2], radius: f32, far: f32) -> Option<Vec<[f32; 2]>> {
    const STEP: f32 = 0.5;
    let count = (2.0 * far / STEP) as usize + 1;
    let from = (radius - far).max(0.5);
    // Of each line the sharpest step up and the sharpest down, and where.
    let mut best = [[(0.0f32, 0.0f32); 2]; RAYS];
    let mut line = vec![0.0f32; count + 4];
    for (ray, best) in best.iter_mut().enumerate() {
        let (sin, cos) = libm::sincosf(ray as f32 * core::f32::consts::TAU / RAYS as f32);
        for (i, value) in line.iter_mut().enumerate() {
            let out = from + (i as f32 - 2.0) * STEP;
            *value = picture.between(at[0] + cos * out, at[1] + sin * out);
        }
        // Over two dots, so that a single one that is off does not count.
        let step = |i: usize| line[i + 4] + line[i + 3] - line[i + 1] - line[i];
        for i in 0..count {
            let here = step(i);
            for (up, best) in best.iter_mut().enumerate() {
                let here = if up == 0 { here } else { -here };
                if here > best.0 {
                    // Between the steps, by a bow through three of them.
                    let sign = if up == 0 { 1.0 } else { -1.0 };
                    let (a, c) = match i > 0 && i + 1 < count {
                        true => (sign * step(i - 1), sign * step(i + 1)),
                        false => (here, here),
                    };
                    let bow = a - 2.0 * here + c;
                    let part = if bow < 0.0 { 0.5 * (a - c) / bow } else { 0.0 };
                    let at = i as f32 + part.clamp(-0.5, 0.5);
                    *best = (here, from + at * STEP);
                }
            }
        }
    }
    let sum = |up: usize| best.iter().map(|b| b[up].0).sum::<f32>();
    let up = usize::from(sum(1) > sum(0));
    let mut sharp: Vec<f32> = best.iter().map(|b| b[up].0).collect();
    let usual = median(&mut sharp)?;
    if usual < DIFFERS {
        return None;
    }
    let mut outs: Vec<f32> = best.iter().map(|b| b[up].1).collect();
    let middle = median(&mut outs)?;
    let rays = best.iter().enumerate();
    let good = rays.filter(|(_, b)| {
        b[up].0 > usual * 0.35 && libm::fabsf(b[up].1 - middle) < (0.35 * radius).max(2.0)
    });
    let good = good.map(|(ray, b)| {
        let (sin, cos) = libm::sincosf(ray as f32 * core::f32::consts::TAU / RAYS as f32);
        [at[0] + cos * b[up].1, at[1] + sin * b[up].1]
    });
    Some(good.collect())
}

/// The circle through some places: its middle, its radius, and how far they are off it (the root
/// of the mean square). Those that are far off are left out.
fn circle(edge: &[[f32; 2]]) -> Option<([f32; 2], f32, f32)> {
    let mut all: Vec<[f32; 2]> = edge.to_vec();
    let mut best = None;
    for _ in 0..3 {
        if all.len() < RAYS / 2 {
            return best;
        }
        let count = all.len() as f32;
        let mean = [0, 1].map(|i| all.iter().map(|p| p[i]).sum::<f32>() / count);
        // Kåsa: x² + y² = 2ax + 2by + c, from the middle of them all.
        let [mut xx, mut xy, mut yy, mut xz, mut yz, mut zz] = [0.0f32; 6];
        for p in &all {
            let (x, y) = (p[0] - mean[0], p[1] - mean[1]);
            let z = x * x + y * y;
            (xx, xy, yy) = (xx + x * x, xy + x * y, yy + y * y);
            (xz, yz, zz) = (xz + x * z, yz + y * z, zz + z);
        }
        let whole = xx * yy - xy * xy;
        if whole <= 1e-3 * xx * yy {
            return best;
        }
        let a = (xz * yy - yz * xy) / (2.0 * whole);
        let b = (yz * xx - xz * xy) / (2.0 * whole);
        let r = libm::sqrtf(zz / count + a * a + b * b);
        let middle = [mean[0] + a, mean[1] + b];
        let off = |p: &[f32; 2]| libm::hypotf(p[0] - middle[0], p[1] - middle[1]) - r;
        let square = all.iter().map(|p| off(p) * off(p)).sum::<f32>() / count;
        let usual = libm::sqrtf(square);
        best = Some((middle, r, usual));
        let before = all.len();
        all.retain(|p| libm::fabsf(off(p)) <= (2.0 * usual).max(0.3));
        if all.len() == before {
            break;
        }
    }
    best
}

/// A smaller picture, as sums of all that is above and to the left.
struct Sums {
    size: [usize; 2],
    sums: Vec<u32>,
}

impl Sums {
    fn new(picture: &Grey, across: [usize; 2], down: [usize; 2], by: usize) -> Self {
        let size = [across, down].map(|[from, to]| (to - from) / by);
        let [w, h] = size;
        let mut sums = vec![0u32; (w + 1) * (h + 1)];
        for y in 0..h {
            let mut line = 0;
            // Every other row is enough of many.
            let step = if by > 3 { 2 } else { 1 };
            for x in 0..w {
                let (mut sum, mut count) = (0, 0);
                for k in (0..by).step_by(step) {
                    let from = across[0] + x * by;
                    let row = &picture.row(down[0] + y * by + k)[from..from + by];
                    sum += row.iter().map(|v| u32::from(*v)).sum::<u32>();
                    count += by as u32;
                }
                line += sum / count;
                sums[(y + 1) * (w + 1) + x + 1] = sums[y * (w + 1) + x + 1] + line;
            }
        }
        Self { size, sums }
    }

    /// How bright it is on average in a square round a place, and how many dots that has.
    fn square(&self, [x, y]: [usize; 2], half: f32) -> (f32, f32) {
        let half = half as usize;
        let [w, h] = self.size;
        let (x0, x1) = (x.saturating_sub(half), (x + half + 1).min(w));
        let (y0, y1) = (y.saturating_sub(half), (y + half + 1).min(h));
        let at = |x: usize, y: usize| self.sums[y * (w + 1) + x];
        let sum = at(x1, y1).wrapping_sub(at(x0, y1)).wrapping_sub(at(x1, y0));
        let sum = sum.wrapping_add(at(x0, y0));
        (sum as f32, ((x1 - x0) * (y1 - y0)) as f32)
    }

    /// By how much the middle differs from what is round it.
    fn differs(&self, at: [usize; 2], inner: f32, gap: f32, outer: f32) -> f32 {
        let (middle, n) = self.square(at, inner);
        let (near, m) = self.square(at, gap);
        let (all, k) = self.square(at, outer.max(gap + 1.0));
        match k > m {
            true => libm::fabsf(middle / n - (all - near) / (k - m)),
            false => 0.0,
        }
    }
}
