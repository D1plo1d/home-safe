//! What is there that was not there before: a part on a needle.

use alloc::vec;
use alloc::vec::Vec;

use crate::{Found, Grey, Place, median};

/// By how much it has to differ from what was there before, of 255.
const DIFFERS: f32 = 14.0;

/// How many dots wide it is at least. Less is noise.
const LEAST: f32 = 6.0;

/// Finds what has come into a picture since another one was taken of the same place, the smallest
/// box that it fits in. `large`: how many dots it is wide at most, corner to corner. The camera may
/// have made all of the picture brighter or darker since.
pub fn thing(picture: &Grey, before: &Grey, large: f32, place: &Place) -> Option<Found> {
    if [picture.width, picture.height] != [before.width, before.height] {
        return None;
    }
    let reach = place.reach + large / 2.0;
    let [across, down] = picture.window(&Place { reach, ..*place })?;
    let size = [across[1] - across[0], down[1] - down[0]];
    let differs = differs(picture, before, across, down)?;
    let level = level(&differs)?;
    // Where it differs, without lines and dots that are thinner than three.
    let mut mask: Vec<bool> = differs.iter().map(|d| f32::from(*d) >= level).collect();
    thin(&mut mask, size, false);
    thin(&mut mask, size, true);
    let edge = outline(
        &mask,
        size,
        large,
        [place.at[0] - across[0] as f32, place.at[1] - down[0] as f32],
    )?;
    let hull = hull(edge);
    let rough = smallest_box(&hull)?;
    if rough.size[0].min(rough.size[1]) < LEAST {
        return None;
    }
    let seen = Differs {
        size,
        all: &differs,
    };
    // Without sides it is only something that has moved a little, or a shadow.
    let found = seen.sharpen(rough, level)?;
    // What goes over the edge of the picture has more to it than is seen.
    let corners = corners(&found);
    let from = [across[0], down[0]].map(|v| v as f32);
    let end = [picture.width, picture.height].map(|n| n as f32 - 1.0);
    let is_whole = corners
        .iter()
        .all(|p| (0..2).all(|i| p[i] + from[i] >= 1.0 && p[i] + from[i] <= end[i] - 1.0));
    let at = [found.at[0] + from[0], found.at[1] + from[1]];
    let off = libm::hypotf(at[0] - place.at[0], at[1] - place.at[1]);
    let long = libm::hypotf(found.size[0], found.size[1]);
    (is_whole && off <= place.reach && long <= large * 1.1).then_some(Found { at, ..found })
}

/// How much each dot of a window differs from before, once both are as bright.
fn differs(picture: &Grey, before: &Grey, across: [usize; 2], down: [usize; 2]) -> Option<Vec<u8>> {
    // What most dots of the whole picture have in common says how bright it is now: a line
    // through the middles of the darker and of the brighter half.
    let every = (picture.dots.len() / 4000).max(1) | 1;
    let pairs = picture.dots.iter().zip(&before.dots).step_by(every);
    let mut pairs: Vec<(u8, u8)> = pairs.map(|(now, was)| (*was, *now)).collect();
    pairs.sort_unstable();
    let (dark, bright) = pairs.split_at(pairs.len() / 2);
    let middle = |half: &[(u8, u8)]| -> Option<[f32; 2]> {
        let mut was: Vec<f32> = half.iter().map(|p| f32::from(p.0)).collect();
        let mut now: Vec<f32> = half.iter().map(|p| f32::from(p.1)).collect();
        Some([median(&mut was)?, median(&mut now)?])
    };
    let ([a, b], [c, d]) = (middle(dark)?, middle(bright)?);
    let slope = match c - a > 20.0 {
        true => ((d - b) / (c - a)).clamp(0.7, 1.4),
        false => 1.0,
    };
    let shift = ((b + d) - slope * (a + c)) / 2.0;
    let as_now: [i32; 256] = core::array::from_fn(|was| (was as f32 * slope + shift) as i32);
    let as_now = |was: u8| as_now[usize::from(was)].clamp(0, 255) as u8;
    // What was there may have moved by a dot: the needle is never quite where it was. So only
    // what is darker or brighter than all that was near counts.
    let near = |y: usize, x: usize| {
        let rows = y.saturating_sub(1)..=(y + 1).min(before.height - 1);
        let from = x.saturating_sub(1);
        let to = (x + 2).min(before.width);
        rows.fold([u8::MAX, u8::MIN], |ends, y| {
            before.row(y)[from..to]
                .iter()
                .fold(ends, |[low, high], was| [low.min(*was), high.max(*was)])
        })
    };
    let mut out = Vec::with_capacity((across[1] - across[0]) * (down[1] - down[0]));
    for y in down[0]..down[1] {
        for (x, now) in (across[0]..).zip(&picture.row(y)[across[0]..across[1]]) {
            let is = before.row(y)[x];
            // Most dots are as before, and need no closer look.
            let off = now.abs_diff(as_now(is));
            out.push(match f32::from(off) < DIFFERS {
                true => off / 2,
                false => {
                    let [low, high] = near(y, x).map(as_now);
                    low.saturating_sub(*now).max(now.saturating_sub(high))
                }
            });
        }
    }
    Some(out)
}

/// From where on something differs: between what is only noise and what is not (Otsu).
fn level(differs: &[u8]) -> Option<f32> {
    let mut counts = [0u32; 256];
    differs.iter().for_each(|d| counts[usize::from(*d)] += 1);
    let all = differs.len() as f32;
    let sum: f32 = counts
        .iter()
        .enumerate()
        .map(|(d, n)| d as f32 * *n as f32)
        .sum();
    let (mut below, mut under) = (0.0f32, 0.0f32);
    let mut best = (0.0f32, 0.0f32);
    for (d, count) in counts.iter().enumerate() {
        below += *count as f32;
        under += d as f32 * *count as f32;
        if below == 0.0 || below == all {
            continue;
        }
        let apart = under / below - (sum - under) / (all - below);
        let worth = below * (all - below) * apart * apart;
        if worth > best.0 {
            best = (worth, d as f32 + 1.0);
        }
    }
    // The half that is dark counts as well as the half that is bright.
    let level = (best.1 * 0.7).max(DIFFERS);
    let there = differs.iter().any(|d| f32::from(*d) >= level);
    there.then_some(level)
}

/// Takes away a dot all round, or adds one.
fn thin(mask: &mut [bool], [w, h]: [usize; 2], grow: bool) {
    if w < 3 || h < 3 {
        return;
    }
    // Along the rows, and then along the columns.
    for row in mask.chunks_exact_mut(w) {
        let mut before = row[0];
        for x in 1..w - 1 {
            let here = row[x];
            let three = [before, here, row[x + 1]];
            row[x] = match grow {
                true => three.contains(&true),
                false => !three.contains(&false),
            };
            before = here;
        }
        if !grow {
            (row[0], row[w - 1]) = (false, false);
        }
    }
    let mut above: Vec<bool> = mask[..w].to_vec();
    for y in 1..h - 1 {
        for (x, above) in above.iter_mut().enumerate() {
            let here = mask[y * w + x];
            let three = [*above, here, mask[(y + 1) * w + x]];
            mask[y * w + x] = match grow {
                true => three.contains(&true),
                false => !three.contains(&false),
            };
            *above = here;
        }
    }
    if !grow {
        mask[..w].fill(false);
        mask[(h - 1) * w..].fill(false);
    }
}

/// The ends of the rows of all that belongs together: patches near the largest one, such as the
/// legs of a part whose body is as dark as what is behind it.
fn outline(
    mask: &[bool],
    [w, h]: [usize; 2],
    large: f32,
    about: [f32; 2],
) -> Option<Vec<[f32; 2]>> {
    // Every patch, found row by row as pieces of rows that touch.
    let mut pieces: Vec<[usize; 3]> = Vec::new();
    let mut patch: Vec<usize> = Vec::new();
    let mut last = 0..0;
    for y in 0..h {
        let from = pieces.len();
        let row = &mask[y * w..(y + 1) * w];
        let mut x = 0;
        while let Some(begins) = row[x..].iter().position(|m| *m) {
            let begins = x + begins;
            let ends = row[begins..]
                .iter()
                .position(|m| !*m)
                .map_or(w, |n| begins + n);
            let me = pieces.len();
            pieces.push([y, begins, ends]);
            patch.push(me);
            for other in last.clone() {
                let [_, b, e] = pieces[other];
                if b <= ends && begins <= e {
                    let (a, b) = (root(&mut patch, other), root(&mut patch, me));
                    patch[a.max(b)] = a.min(b);
                }
            }
            x = ends;
            // More than any part has: this is noise.
            if pieces.len() > 60_000 {
                return None;
            }
        }
        last = from..pieces.len();
    }
    // How large each is, and where its middle is.
    let mut sums = vec![[0.0f32; 3]; pieces.len()];
    for (i, [y, begins, ends]) in pieces.iter().enumerate() {
        let of = root(&mut patch, i);
        let count = (ends - begins) as f32;
        let sum = &mut sums[of];
        sum[0] += count;
        sum[1] += count * (begins + ends - 1) as f32 / 2.0;
        sum[2] += count * *y as f32;
    }
    let middle = |sum: &[f32; 3]| [sum[1] / sum[0], sum[2] / sum[0]];
    // The largest near where it should be.
    let near = |sum: &[f32; 3]| {
        let at = middle(sum);
        libm::hypotf(at[0] - about[0], at[1] - about[1]) <= large
    };
    let most = sums
        .iter()
        .filter(|sum| sum[0] >= LEAST * LEAST / 2.0 && near(sum));
    let most = *most.max_by(|a, b| a[0].total_cmp(&b[0]))?;
    // And all that is not too small beside it, nor too far away to belong to it.
    let belongs = |sum: &[f32; 3]| {
        let (at, to) = (middle(sum), middle(&most));
        sum[0] >= (0.04 * most[0]).max(6.0) && libm::hypotf(at[0] - to[0], at[1] - to[1]) <= large
    };
    let mut out = Vec::new();
    for (i, [y, begins, ends]) in pieces.iter().enumerate() {
        if belongs(&sums[root(&mut patch, i)]) {
            out.push([*begins as f32, *y as f32]);
            out.push([(ends - 1) as f32, *y as f32]);
        }
    }
    (out.len() > 4).then_some(out)
}

fn root(patch: &mut [usize], mut at: usize) -> usize {
    while patch[at] != at {
        patch[at] = patch[patch[at]];
        at = patch[at];
    }
    at
}

fn side(a: [f32; 2], b: [f32; 2], c: [f32; 2]) -> f32 {
    (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])
}

/// The corners of what a band round them all would touch.
fn hull(mut all: Vec<[f32; 2]>) -> Vec<[f32; 2]> {
    all.sort_unstable_by(|a, b| a[0].total_cmp(&b[0]).then(a[1].total_cmp(&b[1])));
    all.dedup();
    let mut out: Vec<[f32; 2]> = Vec::new();
    let mut half = |points: &mut dyn Iterator<Item = [f32; 2]>| {
        let from = out.len();
        for p in points {
            while out.len() >= from + 2 && side(out[out.len() - 2], out[out.len() - 1], p) <= 0.0 {
                out.pop();
            }
            out.push(p);
        }
        out.pop();
    };
    half(&mut all.iter().copied());
    half(&mut all.iter().rev().copied());
    out
}

/// The smallest box round them.
fn smallest_box(hull: &[[f32; 2]]) -> Option<Found> {
    let mut best: Option<(f32, Found)> = None;
    for (i, a) in hull.iter().enumerate() {
        let b = hull[(i + 1) % hull.len()];
        let long = libm::hypotf(b[0] - a[0], b[1] - a[1]);
        if long < 1e-3 {
            continue;
        }
        let along = [(b[0] - a[0]) / long, (b[1] - a[1]) / long];
        let found = around(hull, along);
        let area = found.size[0] * found.size[1];
        if best.is_none_or(|(least, _)| area < least) {
            best = Some((area, found));
        }
    }
    best.map(|(_, found)| found)
}

/// The box round some places whose first side goes this way.
fn around(all: &[[f32; 2]], along: [f32; 2]) -> Found {
    let ends = |way: [f32; 2]| {
        all.iter().fold([f32::MAX, f32::MIN], |[low, high], p| {
            let at = p[0] * way[0] + p[1] * way[1];
            [low.min(at), high.max(at)]
        })
    };
    let [a, b] = ends(along);
    let [c, d] = ends([-along[1], along[0]]);
    let (u, v) = ((a + b) / 2.0, (c + d) / 2.0);
    found(
        [u * along[0] - v * along[1], u * along[1] + v * along[0]],
        // From the middle of the first dot to the middle of the last there is one dot less.
        [b - a + 1.0, d - c + 1.0],
        libm::atan2f(along[1], along[0]).to_degrees(),
    )
}

/// With the side first that is nearer to the horizontal.
fn found(at: [f32; 2], [a, b]: [f32; 2], turn: f32) -> Found {
    let quarters = libm::roundf(turn / 90.0);
    let is_odd = quarters as i32 % 2 != 0;
    Found {
        at,
        size: if is_odd { [b, a] } else { [a, b] },
        turn: turn - 90.0 * quarters,
        sure: 0.5,
    }
}

fn corners(of: &Found) -> [[f32; 2]; 4] {
    let (sin, cos) = libm::sincosf(of.turn.to_radians());
    [(-1.0, -1.0), (1.0, -1.0), (1.0, 1.0), (-1.0, 1.0)].map(|(a, b)| {
        let (u, v) = (a * of.size[0] / 2.0, b * of.size[1] / 2.0);
        [of.at[0] + u * cos - v * sin, of.at[1] + u * sin + v * cos]
    })
}

struct Differs<'a> {
    size: [usize; 2],
    all: &'a [u8],
}

impl Differs<'_> {
    fn between(&self, x: f32, y: f32) -> f32 {
        let [w, h] = self.size;
        if !(x >= 0.0 && y >= 0.0 && x < (w - 1) as f32 && y < (h - 1) as f32) {
            return 0.0;
        }
        let (i, k) = (x as usize, y as usize);
        let (u, v) = (x - i as f32, y - k as f32);
        let at = |i: usize, k: usize| f32::from(self.all[k * w + i]);
        (at(i, k) * (1.0 - u) + at(i + 1, k) * u) * (1.0 - v)
            + (at(i, k + 1) * (1.0 - u) + at(i + 1, k + 1) * u) * v
    }

    /// Looks for each side of a box more closely than dot by dot: where on the way in it differs
    /// half as much as further in. Sides with legs have gaps, and those do not count.
    fn sharpen(&self, rough: Found, level: f32) -> Option<Found> {
        let mut now = rough;
        let mut share = 0.0;
        for turn in 0..3 {
            let far = [3.5, 2.5, 2.0][turn];
            let (sin, cos) = libm::sincosf(now.turn.to_radians());
            let axes = [[cos, sin], [-sin, cos]];
            let mut lines = [[0.0f32; 2]; 4];
            let mut good = 0.0;
            let mut shares = [0.0f32; 4];
            for (k, line) in lines.iter_mut().enumerate() {
                // The sides across the first axis, and then across the second.
                let (out, along) = (axes[k / 2], axes[1 - k / 2]);
                let sign = if k % 2 == 0 { -1.0 } else { 1.0 };
                let out = out.map(|v| v * sign);
                let half = [now.size[k / 2] / 2.0, now.size[1 - k / 2] / 2.0];
                let (found, part) = self.edge(now.at, out, along, half, far, level)?;
                (*line, good, shares[k]) = (found, good + part / 4.0, part);
            }
            share = good;
            // By how much each side leans, the long ones counting more.
            let weigh = |k: usize| {
                let seen = now.size[1 - k / 2] * shares[k];
                seen * seen
            };
            let lean = (0..4).map(|k| {
                // A line that is across the first axis leans the other way round.
                let sign = if (k / 2 == 0) == (k % 2 == 0) {
                    1.0
                } else {
                    -1.0
                };
                sign * lines[k][1] * weigh(k)
            });
            let lean = lean.sum::<f32>() / (0..4).map(weigh).sum::<f32>();
            let ends: [f32; 4] = core::array::from_fn(|k| lines[k][0]);
            let shift = [(ends[1] - ends[0]) / 2.0, (ends[3] - ends[2]) / 2.0];
            let at = [0, 1].map(|i| now.at[i] + shift[0] * axes[0][i] + shift[1] * axes[1][i]);
            let size = [ends[0] + ends[1], ends[2] + ends[3]];
            let grown = (0..2)
                .any(|i| libm::fabsf(size[i] - rough.size[i]) > (0.25 * rough.size[i]).max(4.0));
            if grown {
                return None;
            }
            now = Found {
                at,
                size,
                turn: now.turn + libm::atanf(lean).to_degrees().clamp(-8.0, 8.0),
                sure: 0.0,
            };
        }
        let mut out = found(now.at, now.size, now.turn);
        out.sure = (0.5 + 0.5 * share).min(1.0);
        Some(out)
    }

    /// Where a side is: how far out from the middle at half its length, by how much it leans (how
    /// much further out for each dot along), and on how much of its length it was seen.
    fn edge(
        &self,
        at: [f32; 2],
        out: [f32; 2],
        along: [f32; 2],
        half: [f32; 2],
        far: f32,
        level: f32,
    ) -> Option<([f32; 2], f32)> {
        const STEP: f32 = 0.5;
        let count = ((half[1] * 1.8) as usize).clamp(5, 120);
        let steps = (2.0 * far / STEP) as usize + 1;
        let mut seen: Vec<[f32; 2]> = Vec::with_capacity(count);
        for i in 0..count {
            // Not where it is round at the corners.
            let s = ((i as f32 + 0.5) / count as f32 * 2.0 - 1.0) * half[1] * 0.85;
            let value = |r: f32| {
                self.between(
                    at[0] + out[0] * r + along[0] * s,
                    at[1] + out[1] * r + along[1] * s,
                )
            };
            // How much it differs just inside.
            let inside = value(half[0] - far).max(value(half[0] - far - 1.0));
            if inside < level {
                continue;
            }
            let wanted = inside / 2.0;
            let mut before = value(half[0] + far);
            for k in 1..steps {
                let r = half[0] + far - k as f32 * STEP;
                let here = value(r);
                if here >= wanted {
                    if before < wanted {
                        let part = (here - wanted) / (here - before);
                        seen.push([s, r + part * STEP]);
                    }
                    break;
                }
                before = here;
            }
        }
        // The line that most of them are on: some are the needle's edge, and none of the part's.
        let mut line = (0.0, 0.0);
        let mut most = 0;
        let some = (seen.len() / 12).max(1);
        for a in seen.iter().step_by(some) {
            for b in seen.iter().step_by(some) {
                let long = b[0] - a[0];
                if long < (0.1 * half[1]).max(3.0) {
                    continue;
                }
                let steep = (b[1] - a[1]) / long;
                let high = a[1] - steep * a[0];
                let on = |p: &&[f32; 2]| libm::fabsf(p[1] - high - steep * p[0]) < 0.35;
                let count = seen.iter().filter(on).count();
                if libm::fabsf(steep) < 0.12 && count > most {
                    (line, most) = ((high, steep), count);
                }
            }
        }
        seen.retain(|p| libm::fabsf(p[1] - line.0 - line.1 * p[0]) < 0.5);
        let share = seen.len() as f32 / count as f32;
        if most < 4 || share < 0.12 {
            return None;
        }
        let line = straight(&seen)?;
        Some(([line.0, line.1], share.min(1.0)))
    }
}

/// The straight line through some places: how high it is at zero, and how steep.
fn straight(all: &[[f32; 2]]) -> Option<(f32, f32)> {
    let count = all.len() as f32;
    let mean = [0, 1].map(|i| all.iter().map(|p| p[i]).sum::<f32>() / count);
    let square: f32 = all
        .iter()
        .map(|p| (p[0] - mean[0]) * (p[0] - mean[0]))
        .sum();
    let both: f32 = all
        .iter()
        .map(|p| (p[0] - mean[0]) * (p[1] - mean[1]))
        .sum();
    let steep = if square > 1e-3 { both / square } else { 0.0 };
    let high = mean[1] - steep * mean[0];
    high.is_finite().then_some((high, steep))
}
