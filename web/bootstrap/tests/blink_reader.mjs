// The page's reader of a device's blinking light, against a model of a
// phone camera. No browser and no device: the patterns come from
// blink-vectors.json, which the device's own encoder is tested against too.
//
//   node web/bootstrap/tests/blink_reader.mjs <www or dist dir> [--quick]
//
// The model is a camera that takes a frame every so often, each one an
// exposure over some of the time since the last, with its own idea of when
// that was; held by a hand that shakes; in front of a wall that is not
// evenly lit, with or without a window in the picture; looking at a light
// that may be small and far or close and glaring. It is a model. What a
// real phone makes of a real light is still to be found out.

import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const [dir, ...flags] = process.argv.slice(2);
if (!dir) {
  console.error("usage: blink_reader.mjs <www or dist dir> [--quick]");
  process.exit(2);
}
const quick = flags.includes("--quick");
const { BlinkReader, UNIT_MS } = await import(pathToFileURL(resolve(dir, "blink.js")));
const vectors = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "blink-vectors.json"), "utf8"));

// A random number generator that gives the same numbers every time.
function random(seed) {
  let state = seed >>> 0 || 1;
  const next = () => {
    state ^= state << 13; state >>>= 0;
    state ^= state >>> 17;
    state ^= state << 5; state >>>= 0;
    return state / 4294967296;
  };
  next.normal = () => Math.sqrt(-2 * Math.log(next() || 1e-9)) * Math.cos(2 * Math.PI * next());
  return next;
}

const WIDTH = 320;
const HEIGHT = 240;

// What the camera sees. `light(ms)` says whether the light is on.
function* camera(light, {
  seed = 1, fps = 30, exposure = 0.5, jitter = 4, dropped = 0, seconds = 45,
  shake = 0, size = 3, glare = 900, at = [0.5, 0.5], window = false, wall = 90, noise = 4, flicker = 0,
  colour = [0.15, 1, 0.15], adapt = 0, tick = 0,
}) {
  const rng = random(seed);
  const margin = 48;
  // The wall behind: uneven, with some texture, and perhaps a window.
  const wide = WIDTH + 2 * margin;
  const high = HEIGHT + 2 * margin;
  const scene = new Float32Array(wide * high);
  for (let y = 0; y < high; y++) {
    for (let x = 0; x < wide; x++) {
      let value = wall * (0.7 + 0.5 * x / wide) + 14 * Math.sin(x / 9) * Math.cos(y / 13) + noise * rng.normal();
      if (window && x > wide * 0.62 && x < wide * 0.9 && y > high * 0.1 && y < high * 0.55) value = 255;
      scene[y * wide + x] = value;
    }
  }
  const period = 1000 / fps;
  const phase = rng() * 20000;
  let dx = 0;
  let dy = 0;
  // How far the camera has turned itself down for the light.
  let dimmed = 0;
  const frame = new Uint8ClampedArray(WIDTH * HEIGHT * 4);
  for (let n = 0; n * period < seconds * 1000; n++) {
    const t = n * period;
    // A hand: a slow wander with a tremor on top, kept within the margin.
    dx = Math.max(-margin + 2, Math.min(margin - 2, dx * 0.97 + shake * rng.normal()));
    dy = Math.max(-margin + 2, Math.min(margin - 2, dy * 0.97 + shake * rng.normal()));
    if (rng() < dropped) continue;
    // How much of this frame's exposure the light was on for.
    const open = period * exposure;
    let lit = 0;
    for (let k = 0; k < 16; k++) {
      // A device that only sets its light every so often is that late.
      const when = phase + t - open + (k + 0.5) * open / 16;
      lit += light(tick ? Math.floor(when / tick) * tick - tick / 2 : when) ? 1 / 16 : 0;
    }
    // A camera that sets its own brightness turns down when the light
    // comes on and up again when it goes off, a quarter of a second late.
    dimmed += (adapt * lit - dimmed) * Math.min(1, period / 250);
    const room = (1 + flicker * Math.sin(2 * Math.PI * (t / 1000) * 3.7)) * (1 - dimmed);
    const ox = Math.round(dx) + margin;
    const oy = Math.round(dy) + margin;
    const cx = at[0] * WIDTH - dx;
    const cy = at[1] * HEIGHT - dy;
    for (let y = 0; y < HEIGHT; y++) {
      for (let x = 0, i = y * WIDTH * 4; x < WIDTH; x++, i += 4) {
        const back = scene[(y + oy) * wide + x + ox] * room;
        const far = ((x - cx) ** 2 + (y - cy) ** 2) / (2 * size * size);
        const glow = far < 12 ? glare * lit * (1 - dimmed) * Math.exp(-far) : 0;
        frame[i] = back + glow * colour[0];
        frame[i + 1] = back + glow * colour[1];
        frame[i + 2] = back + glow * colour[2];
        frame[i + 3] = 255;
      }
    }
    // The time the browser gives the frame: about right.
    yield { rgba: frame, t: 5000 + t + jitter * rng.normal() };
  }
}

const pattern = (drawn) => (ms) => drawn[Math.floor((((ms % (drawn.length * UNIT_MS)) + drawn.length * UNIT_MS) % (drawn.length * UNIT_MS)) / UNIT_MS)] === "#";

// Runs a camera over a light. Returns what was read and after how long.
function watch(light, options) {
  const reader = new BlinkReader(WIDTH, HEIGHT);
  let first;
  for (const { rgba, t } of camera(light, options)) {
    first ??= t;
    const address = reader.push(rgba, t);
    if (address) return { address, seconds: (t - first) / 1000 };
  }
  return { address: null, seconds: options.seconds ?? 45 };
}

let failed = 0;
const check = (condition, what) => {
  if (condition) return;
  failed++;
  console.log(`FAILED  ${what}`);
};

// 1. Every address is read, by an ordinary camera in an ordinary room.
for (const vector of vectors) {
  const { address, seconds } = watch(pattern(vector.light), { seed: 7 });
  const period = vector.light.length * UNIT_MS / 1000;
  check(address && address.host === vector.ipv4 && address.port === vector.port, `${vector.ipv4}:${vector.port} read as ${JSON.stringify(address)}`);
  // One turn of the pattern has to pass in front of the camera, wherever
  // in it the camera came in, and the first bits after a mark.
  check(seconds <= period + 1.5, `${vector.ipv4} took ${seconds.toFixed(1)} s (a pattern is ${period} s)`);
}
console.log("ok  every address in the vectors is read back, within a turn and a half of its pattern");

// 2. Cameras and rooms. The home address and the longest pattern, each
// with several hands.
const cameras = [
  ["30 frames a second", {}],
  ["60 frames a second", { fps: 60 }],
  ["24 frames a second", { fps: 24 }],
  ["15 frames a second, long exposures (a dim room)", { fps: 15, exposure: 1 }],
  ["frames stamped late or early by ten milliseconds, one in twenty lost", { jitter: 10, dropped: 0.05 }],
  ["a shaking hand", { shake: 1.6 }],
  ["a badly shaking hand", { shake: 3.5 }],
  ["a window in the picture", { window: true }],
  ["a window in the picture and a shaking hand", { window: true, shake: 1.6 }],
  ["a bright room", { wall: 170 }],
  ["room lights that flicker", { flicker: 0.06 }],
  ["a small light, far off, that does not glare", { size: 1.2, glare: 150, wall: 60 }],
  ["a light that fills a tenth of the picture", { size: 14, glare: 1500 }],
  ["a light near the corner", { at: [0.12, 0.85] }],
  ["a camera that turns itself down by a third when the light is on", { adapt: 0.35, size: 8, wall: 150 }],
  ["the same, with a window in the picture and a shaking hand", { adapt: 0.35, size: 8, window: true, shake: 1.6 }],
  ["a light of one colour: red", { colour: [1, 0.1, 0.1] }],
  ["a light set only every 20 ms, as the firmware sets its own", { tick: 20 }],
  ["a light set only every 50 ms", { tick: 50, fps: 24 }],
  ["15 frames a second and a shaking hand", { fps: 15, exposure: 1, shake: 1.6 }],
];
// What the model shows the reader cannot do. These are run and reported,
// and are not failures: they are here so that the limit is on the record.
const limits = [
  ["LIMIT: a light fainter than the wall behind it", { size: 2, glare: 60, wall: 70 }],
];
const seeds = quick ? [1, 2] : [1, 2, 3, 4, 5, 6];
// The address most homes have (a pattern of 5.8 s) and the longest
// pattern there is (12.8 s).
const lights = [vectors[0], vectors[4]];
const table = [];
for (const [name, options] of [...cameras, ...limits]) {
  const row = [name];
  for (const vector of lights) {
    let read = 0;
    let wrong = 0;
    let total = 0;
    for (const seed of seeds) {
      const { address, seconds } = watch(pattern(vector.light), { seed, ...options });
      if (address && address.host === vector.ipv4 && address.port === vector.port) { read++; total += seconds; } else if (address) wrong++;
    }
    row.push(`${read}/${seeds.length}${read ? ` ${(total / read).toFixed(1).padStart(5)} s` : "        "}${wrong ? ` WRONG ${wrong}` : ""}`);
    check(wrong === 0, `${name}: read an address that was not there`);
    if (!name.startsWith("LIMIT")) check(read === seeds.length, `${name}: read ${read} of ${seeds.length} (${vector.ipv4})`);
  }
  table.push(row);
}
console.log("\n  camera and room                                                          home address   longest pattern");
for (const [name, home, longest] of table) console.log(`  ${name.padEnd(72)} ${home.padEnd(14)} ${longest}`);
console.log("\nok  the reader copes with each camera and room in the model");

// 3. Nothing is read where no address is being told.
const still = [
  ["a steady light", () => true],
  ["no light", () => false],
  ["a light joining a network (five flickers a second)", (ms) => ms % 200 < 100],
  ["a light waiting to be set up", (ms) => ms % 2000 < 80],
  ["two long flashes and a pause", (ms) => ms % 2400 < 1600 && ms % 800 < 500],
  ["a light switched at random", (() => { const rng = random(99); const bits = Array.from({ length: 4096 }, () => rng() < 0.5); return (ms) => bits[Math.floor(ms / UNIT_MS) & 4095]; })()],
  ["a light switched at random, with marks", (() => { const rng = random(5); const bits = Array.from({ length: 4096 }, (_, i) => (i % 40 < 6 ? true : i % 40 < 8 ? false : rng() < 0.5)); return (ms) => bits[Math.floor(ms / UNIT_MS) & 4095]; })()],
];
for (const [name, light] of still) {
  for (const options of [{ seed: 3 }, { seed: 4, shake: 3.5, window: true }]) {
    const { address } = watch(light, { ...options, seconds: quick ? 30 : 90 });
    check(address === null, `${name}: read ${JSON.stringify(address)}`);
  }
}
console.log("ok  nothing is read from a light that is not telling an address");

process.exit(failed ? 1 : 0);
