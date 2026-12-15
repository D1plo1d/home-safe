// Reading a device's address from its light, through the camera.
//
// A phone that cannot look a device's name up has no way to learn where it
// is over the network. So for a few minutes after a device joins a network
// its light blinks the address, and this reads it. The pattern is defined
// in crates/hs-device/src/light.rs (`AddressCode`) and described in
// docs/protocols/provisioning.md ("The light tells a camera the address").
//
// This file is fetched only when somebody needs it. Nothing in it touches
// the page, so the tests run it as it is.

// How long the light holds still.
export const UNIT_MS = 100;
const MARK_OFF = 2;
// How many cells across a square is.
const SPAN = 4;
const DEFAULT_PORT = 443;

function crc8(bytes) {
  let crc = 0xff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let i = 0; i < 8; i++) crc = crc & 0x80 ? ((crc << 1) ^ 0x07) & 0xff : (crc << 1) & 0xff;
  }
  return crc;
}

// How many bits a pattern has in all, from its first four, or 0 when there
// are not yet enough to say.
export function patternLength(bits) {
  if (bits.length < 1) return 0;
  if (!bits[0]) return 1 + 16 + 8;
  if (bits.length < 2) return 0;
  if (!bits[1]) return 2 + 24 + 8;
  if (bits.length < 3) return 0;
  if (!bits[2]) return 3 + 20 + 8;
  if (bits.length < 4) return 0;
  return bits[3] ? 4 + 32 + 16 + 8 : 4 + 32 + 8;
}

// The address a whole pattern's bits spell, or null if they spell none:
// the check bits must agree, and each address has one way of being written.
export function addressFromBits(bits) {
  const length = patternLength(bits);
  if (!length || bits.length !== length) return null;
  const number = (from, count) => {
    let value = 0;
    for (let i = from; i < from + count; i++) value = value * 2 + bits[i];
    return value;
  };
  let ipv4;
  let port = DEFAULT_PORT;
  if (length === 25) ipv4 = [192, 168, number(1, 8), number(9, 8)];
  else if (length === 34) ipv4 = [10, number(2, 8), number(10, 8), number(18, 8)];
  else if (length === 31) ipv4 = [172, 16 + number(3, 4), number(7, 8), number(15, 8)];
  else {
    ipv4 = [number(4, 8), number(12, 8), number(20, 8), number(28, 8)];
    if (length === 60) port = number(36, 16);
    const short = (ipv4[0] === 192 && ipv4[1] === 168) || ipv4[0] === 10 || (ipv4[0] === 172 && (ipv4[1] & 0xf0) === 16);
    if (length === 60 ? port === DEFAULT_PORT || !port : short) return null;
  }
  if (crc8([...ipv4, port >> 8, port & 0xff]) !== number(length - 8, 8)) return null;
  return { host: ipv4.join("."), port };
}

// One brightness over time: how bright one part of the picture was in each
// frame. `read` looks through it for a whole pattern.
class Trace {
  constructor() {
    this.t = [];
    this.v = [];
    // Start marks already read to the end, by the time of their falling edge.
    this.done = -Infinity;
    // When a start mark was last seen here.
    this.marked = -Infinity;
  }

  push(t, v) {
    this.t.push(t);
    this.v.push(v);
    // A pattern is thirteen seconds at most, and one that was already
    // under way when the camera opened is of no use: keep one and a bit.
    while (this.t[0] < t - 15000) { this.t.shift(); this.v.shift(); }
  }

  // The brightness around time `at`, weighing the frames nearest to it.
  // The light changes between units, and a frame taken across a change is
  // a mixture, so what counts is the middle of the unit.
  level(at) {
    const { t, v } = this;
    let lo = 0;
    let hi = t.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (t[mid] < at) lo = mid + 1; else hi = mid; }
    let sum = 0;
    let weight = 0;
    for (let i = lo - 1; i >= 0 && at - t[i] < UNIT_MS / 2; i--) { const w = 1 - (at - t[i]) / (UNIT_MS / 2); sum += w * v[i]; weight += w; }
    for (let i = lo; i < t.length && t[i] - at < UNIT_MS / 2; i++) { const w = 1 - (t[i] - at) / (UNIT_MS / 2); sum += w * v[i]; weight += w; }
    if (weight > 0.25) return sum / weight;
    // Frames are missing just here: go by the two either side.
    if (lo === 0 || lo === t.length) return null;
    if (t[lo] - t[lo - 1] > 2 * UNIT_MS) return null;
    return v[lo - 1] + (v[lo] - v[lo - 1]) * (at - t[lo - 1]) / (t[lo] - t[lo - 1]);
  }

  // Looks for a start mark followed by a whole pattern. `floor` is the
  // least difference between light and dark worth believing.
  read(floor) {
    const { t, v } = this;
    const n = t.length;
    if (n < 8) return null;
    // Most of the picture never changes. Do not look closely at those parts.
    let darkest = Infinity;
    let brightest = -Infinity;
    for (let i = 0; i < n; i++) { if (v[i] < darkest) darkest = v[i]; if (v[i] > brightest) brightest = v[i]; }
    if (brightest - darkest < floor) return null;
    // Light or dark, frame by frame, against what is around it: within a
    // little over a second there is always some of each while a pattern
    // is playing, wherever the camera has set its own brightness.
    const near = 600;
    const on = new Uint8Array(n);
    const half = new Float64Array(n);
    let from = 0;
    let to = 0;
    for (let i = 0; i < n; i++) {
      while (t[from] < t[i] - near) from++;
      while (to < n && t[to] <= t[i] + near) to++;
      let lowest = Infinity;
      let highest = -Infinity;
      for (let j = from; j < to; j++) { if (v[j] < lowest) lowest = v[j]; if (v[j] > highest) highest = v[j]; }
      half[i] = (lowest + highest) / 2;
      on[i] = highest - lowest >= floor && v[i] > half[i] ? 1 : 0;
    }
    // Every time the light goes out after being on for most of a mark. A
    // mark whose pattern did not read is not tried again, unless an
    // earlier one is still waiting for its pattern to finish.
    let waitingSince = Infinity;
    let failed = this.done;
    for (let i = 1; i < n; i++) {
      if (!on[i - 1] || on[i]) continue;
      let start = i - 1;
      while (start > 0 && on[start - 1]) start--;
      // Where the light went out, between the last frame that had it on
      // and the first that did not.
      const span = v[i - 1] - v[i];
      const part = span > 0 ? Math.min(1, Math.max(0, (v[i - 1] - half[i]) / span)) : 1;
      const edge = t[i - 1] + (t[i] - t[i - 1]) * part;
      if (edge - t[start] < 4.4 * UNIT_MS || edge <= this.done) continue;
      this.marked = Math.max(this.marked, edge);
      // The frames may be stamped a little early or late: try the pattern
      // where it should be and a little to either side.
      let waiting = false;
      for (const shift of [0, -20, 20, -40, 40]) {
        const result = this.bits(edge + MARK_OFF * UNIT_MS + shift, floor);
        if (result === "wait") { waiting = true; break; }
        if (result) { this.done = edge; return result; }
      }
      if (waiting) waitingSince = Math.min(waitingSince, edge);
      else if (edge < waitingSince) failed = edge;
    }
    this.done = failed;
    return null;
  }

  // Reads the bits of a pattern whose first begins at `start`.
  //
  // The pattern repeats, so the camera does not have to wait for it to
  // come round to its beginning: a bit that has not been shown yet since
  // this mark was shown one turn ago, before it. Whichever way the camera
  // came in, one turn of watching is enough.
  bits(start, floor) {
    const first = this.t[0];
    const last = this.t[this.t.length - 1];
    const bits = [];
    const lit = [];
    const dark = [];
    // The end of the mark itself: lit, lit, lit, lit, dark, dark.
    if (start > last) return "wait";
    for (let unit = -6; unit < 0; unit++) {
      const level = this.level(start + (unit + 0.5) * UNIT_MS);
      if (level === null) return null;
      (unit < -MARK_OFF ? lit : dark).push(level);
    }
    let turn = 0;
    for (let length = 4; bits.length < length; ) {
      let at = start + bits.length * 2 * UNIT_MS;
      if (at + 2 * UNIT_MS > last) {
        if (!turn) return "wait";
        at -= turn;
        if (at - UNIT_MS / 2 < first) return "wait";
      }
      const one = this.level(at + UNIT_MS / 2);
      const other = this.level(at + 3 * UNIT_MS / 2);
      // A bit is a change. Where there is none, this is not a pattern, or
      // the light left the picture.
      if (one === null || other === null || Math.abs(one - other) < floor) return null;
      bits.push(one > other ? 1 : 0);
      lit.push(Math.max(one, other));
      dark.push(Math.min(one, other));
      length = patternLength(bits) || 4;
      if (patternLength(bits)) turn = (8 + 2 * length) * UNIT_MS;
    }
    // A light is on or off. Something that merely varies (a window's edge
    // in a shaking hand, a television) has every brightness in between,
    // and now and then its ups and downs spell something. So every lit
    // unit must be brighter than every dark one, by a clear step.
    lit.sort((a, b) => a - b);
    dark.sort((a, b) => a - b);
    const step = lit[lit.length >> 1] - dark[dark.length >> 1];
    if (lit[0] - dark[dark.length - 1] < Math.max(floor, 0.3 * step)) return null;
    return addressFromBits(bits);
  }
}

// Finds a blinking light somewhere in the camera's picture and reads it.
//
// Nobody holds a phone still, the light may be small, and there may be a
// window or a lamp behind it. So the picture is cut into squares that
// overlap by three quarters, and each is watched in two ways: its brightest
// point, which a small light owns unless something else in the square is
// as bright, and how much of it is bright, which a light adds to even
// beside a window. Whichever square and way gives a pattern that passes
// its check wins. The squares overlap that much so that, wherever the
// light is, one of them holds it well inside and holds little else: a
// window's edge wandering in and out of a square as the hand shakes spoils
// that square.
export class BlinkReader {
  // The picture is `width` by `height`. A square is a quarter of the width
  // across: four cells by four, and there is one at every cell.
  constructor(width, height) {
    this.width = width;
    this.height = height;
    this.cell = Math.max(4, Math.round(width / 16));
    this.columns = Math.ceil(width / this.cell);
    this.rows = Math.ceil(height / this.cell);
    this.peak = new Float64Array(this.columns * this.rows);
    this.bright = new Float64Array(this.columns * this.rows);
    // Which column of cells each column of the picture is in.
    this.columnOf = Uint16Array.from({ length: width }, (_, x) => Math.floor(x / this.cell));
    this.traces = [];
    const squares = Math.max(0, this.columns - SPAN + 1) * Math.max(0, this.rows - SPAN + 1);
    for (let i = 0; i < 2 * (squares + 1); i++) this.traces.push(new Trace());
    this.frames = 0;
    this.lastRead = -Infinity;
  }

  // Whether a start mark has been seen in the last few seconds: something
  // is blinking an address, whether or not it has been read yet.
  get reading() {
    const now = this.now ?? 0;
    return this.traces.some((trace) => now - trace.marked < 3000);
  }

  // Takes one frame (`rgba`, four bytes a pixel) from time `t` in
  // milliseconds. Returns the address once one has been read.
  push(rgba, t) {
    const { width, height, cell, columns, rows, peak, bright, columnOf } = this;
    peak.fill(0);
    bright.fill(0);
    for (let y = 0; y < height; y++) {
      const row = Math.floor(y / cell) * columns;
      for (let x = 0, at = y * width * 4; x < width; x++, at += 4) {
        const r = rgba[at];
        const g = rgba[at + 1];
        const b = rgba[at + 2];
        const value = r > g ? (r > b ? r : b) : (g > b ? g : b);
        const index = row + columnOf[x];
        if (value > peak[index]) peak[index] = value;
        if (value > 200) bright[index] += value - 200;
      }
    }
    // Each square's two traces, then the whole picture's.
    let trace = 0;
    let highest = 0;
    let total = 0;
    for (let i = 0; i < peak.length; i++) { if (peak[i] > highest) highest = peak[i]; total += bright[i]; }
    for (let row = 0; row + SPAN <= rows; row++) {
      for (let column = 0; column + SPAN <= columns; column++) {
        let top = 0;
        let sum = 0;
        for (let y = row; y < row + SPAN; y++) {
          for (let i = y * columns + column; i < y * columns + column + SPAN; i++) {
            if (peak[i] > top) top = peak[i];
            sum += bright[i];
          }
        }
        this.traces[trace++].push(t, top);
        this.traces[trace++].push(t, sum);
      }
    }
    this.traces[trace++].push(t, highest);
    this.traces[trace++].push(t, total);
    this.now = t;
    this.frames++;
    // Looking through every trace is more work than taking a frame, and a
    // pattern does not end more often than a bit does.
    if (t - this.lastRead < 2 * UNIT_MS) return null;
    this.lastRead = t;
    for (let i = 0; i < this.traces.length; i++) {
      // The brightest point runs from 0 to 255; a tenth of that is a light
      // going on and off, and less is the picture's own noise. How much of
      // a square is bright has no such scale: a few pixels' worth.
      const address = this.traces[i].read(i % 2 ? 120 : 24);
      if (address) return address;
    }
    return null;
  }
}

// Opens the camera on the back of the phone, shows its picture in `video`,
// and resolves to the address of the first device whose light it reads.
// `seen(reading)` is told when a blinking light comes into view or leaves
// it. Stops, and rejects, when `signal` aborts.
export async function watch(video, signal, seen = () => {}) {
  const stream = await navigator.mediaDevices.getUserMedia({
    audio: false,
    video: { facingMode: { ideal: "environment" }, width: { ideal: 640 }, height: { ideal: 480 }, frameRate: { ideal: 30 } },
  });
  const stop = () => stream.getTracks().forEach((track) => track.stop());
  try {
    video.srcObject = stream;
    await video.play();
    // A picture 320 across is enough to find a light in, and small enough
    // to look through thirty times a second on a slow phone.
    const width = 320;
    const height = Math.max(8, Math.round(width * video.videoHeight / (video.videoWidth || width)) || 240);
    const canvas = new OffscreenCanvas(width, height);
    const context = canvas.getContext("2d", { willReadFrequently: true });
    const reader = new BlinkReader(width, height);
    let reading = false;
    return await new Promise((resolve, reject) => {
      signal.addEventListener("abort", () => reject(new DOMException("Stopped", "AbortError")), { once: true });
      const frame = (now, metadata) => {
        if (signal.aborted) return;
        context.drawImage(video, 0, 0, width, height);
        // When the camera took the frame, where the browser says; when it
        // was shown, where it does not.
        const t = metadata?.captureTime ?? metadata?.expectedDisplayTime ?? now;
        const address = reader.push(context.getImageData(0, 0, width, height).data, t);
        if (address) return resolve(address);
        if (reader.reading !== reading) seen((reading = reader.reading));
        next();
      };
      const next = () => (video.requestVideoFrameCallback ? video.requestVideoFrameCallback(frame) : requestAnimationFrame(frame));
      next();
    });
  } finally {
    stop();
    video.srcObject = null;
  }
}
