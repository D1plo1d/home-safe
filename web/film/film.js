// Films for the apps of devices that have a camera: shown live, read from files, and made
// into MP4s that everything else can play. An app is one file, so a product's build puts
// this into its page; it needs nothing else. docs/protocols/pictures.md

/** What a picture is: a JPEG, H.264 to begin with, or H.264 that needs the one before it. */
export const JPEG = 0, KEY = 1, FOLLOWS = 2;

// ---- H.264 ----

/** The parts of a picture's H.264, without their start codes. */
export function parts(bytes) {
  const starts = [];
  for (let i = 0; i + 2 < bytes.length; i += 1) {
    if (bytes[i + 2] > 1) i += 2;
    else if (bytes[i] === 0 && bytes[i + 1] === 0 && bytes[i + 2] === 1) { starts.push(i); i += 2; }
  }
  return starts.map((from, i) => {
    let end = starts[i + 1] ?? bytes.length;
    while (end > from + 3 && bytes[end - 1] === 0) end -= 1;
    return bytes.subarray(from + 3, end);
  }).filter((part) => part.length);
}

/** What a sequence parameter set says: `{ codec, width, height }` (ITU-T H.264, 7.3.2.1.1). */
export function sequence(set) {
  // Without the bytes that keep start codes out of it.
  const raw = [];
  for (let i = 1; i < set.length; i += 1) if (!(set[i] === 3 && set[i - 1] === 0 && set[i - 2] === 0 && i > 3)) raw.push(set[i]);
  let at = 24;
  const bit = () => { const b = (raw[at >> 3] >> (7 - (at & 7))) & 1; at += 1; return b; };
  const number = () => { let zeros = 0; while (!bit() && zeros < 32) zeros += 1; let n = 1; while (zeros--) n = n * 2 + bit(); return n - 1; };
  const signed = () => { const n = number(); return n & 1 ? (n + 1) / 2 : -n / 2; };
  const profile = raw[0];
  let chroma = 1;
  number();
  if ([100, 110, 122, 244, 44, 83, 86, 118, 128].includes(profile)) {
    chroma = number();
    if (chroma === 3) bit();
    number(); number(); bit();
    if (bit()) for (let list = 0; list < (chroma === 3 ? 12 : 8); list += 1) {
      if (!bit()) continue;
      for (let i = 0, last = 8, next = 8; i < (list < 6 ? 16 : 64); i += 1) { if (next) next = (last + signed() + 256) % 256; last = next || last; }
    }
  }
  number();
  const order = number();
  if (order === 0) number();
  else if (order === 1) { bit(); signed(); signed(); for (let n = number(); n > 0; n -= 1) signed(); }
  number(); bit();
  let width = (number() + 1) * 16;
  const map = number() + 1, whole = bit();
  let height = map * 16 * (whole ? 1 : 2);
  if (!whole) bit();
  bit();
  if (bit()) {
    const across = chroma === 0 || chroma === 3 ? 1 : 2, down = (chroma === 1 ? 2 : 1) * (whole ? 1 : 2);
    width -= (number() + number()) * across;
    height -= (number() + number()) * down;
  }
  const hex = (n) => n.toString(16).padStart(2, "0");
  return { codec: `avc1.${hex(raw[0])}${hex(raw[1])}${hex(raw[2])}`, width, height };
}

const setOf = (bytes) => { const set = parts(bytes).find((part) => (part[0] & 31) === 7); return set && sequence(set); };

// ---- Live ----

/** Draws pictures on a canvas as they come. `broke` is told when it needs to begin anew. */
export class Screen {
  constructor(canvas, broke = () => {}) { Object.assign(this, { canvas, broke, decoder: null, codec: "", quiet: false, waiting: [], begun: false }); }

  draw(picture) {
    // Only decoded, as others need it.
    if (this.quiet) return picture.close();
    const { canvas } = this, wide = picture.displayWidth ?? picture.width, high = picture.displayHeight ?? picture.height;
    if (canvas.width !== wide || canvas.height !== high) Object.assign(canvas, { width: wide, height: high });
    canvas.getContext("2d").drawImage(picture, 0, 0);
    picture.close();
  }

  /** Shows one. Resolves when it is on the canvas, or never will be. */
  async show(bytes, kind, number) {
    if (kind === JPEG) return this.draw(await createImageBitmap(new Blob([bytes], { type: "image/jpeg" })));
    if (typeof VideoDecoder === "undefined") throw new Error("This browser cannot show this camera's film. Chrome, Edge, Safari and Firefox on a computer can.");
    if (kind === KEY) {
      const { codec } = setOf(new Uint8Array(bytes)) ?? {};
      if (!this.decoder || this.decoder.state === "closed" || codec !== this.codec) {
        this.close();
        this.codec = codec;
        this.decoder = new VideoDecoder({
          output: (picture) => { this.draw(picture); this.waiting.shift()?.(); },
          error: () => { this.close(); this.broke(); },
        });
        this.decoder.configure({ codec, optimizeForLatency: true });
      }
      this.begun = true;
    }
    if (!this.begun) return;
    return new Promise((resolve) => {
      this.waiting.push(resolve);
      this.decoder.decode(new EncodedVideoChunk({ type: kind === KEY ? "key" : "delta", timestamp: number * 1000, data: bytes }));
    });
  }

  close() {
    if (this.decoder && this.decoder.state !== "closed") this.decoder.close();
    this.decoder = null;
    this.begun = false;
    for (const resolve of this.waiting.splice(0)) resolve();
  }
}

/**
 * The camera of the device that this app is from, on a canvas, or `camera`: another device
 * that helps this one, by the first 8 bytes of its identity in hex. `failed` is told in words
 * when there is nothing to see. Returns what stops it.
 */
export function live(canvas, failed = () => {}, camera = "") {
  const ask = (on) => new Promise((resolve, reject) => {
    const id = `watch ${Math.random()}`;
    const hear = (e) => {
      if (e.source !== parent || e.data?.id !== id) return;
      removeEventListener("message", hear);
      e.data.error ? reject(new Error(e.data.error)) : resolve();
    };
    addEventListener("message", hear);
    parent.postMessage({ homeSecure: 1, id, ...(camera ? { see: on ? camera : "" } : { watch: on }) }, "*");
  });
  let over = false, again = 0;
  const begin = () => ask(true).catch((error) => { if (!over) failed(error.message); });
  // Not over and over, should this browser not be able to show it.
  const screen = new Screen(canvas, () => { again += 1; if (again < 5) begin(); else failed("This browser cannot show this camera's film."); });
  const hear = async (e) => {
    if (e.source === parent && e.data?.unseen && camera && !over) return failed("The camera cannot be reached any more.");
    if (e.source !== parent || !e.data?.shown || over) return;
    const { shown, number, kind = JPEG } = e.data;
    await screen.show(shown, kind, number).catch((error) => failed(error.message));
    parent.postMessage({ homeSecure: 1, saw: number }, "*");
  };
  addEventListener("message", hear);
  begin();
  return () => { over = true; removeEventListener("message", hear); screen.close(); ask(false).catch(() => {}); };
}

// ---- Files ----

/** The frames of a film's file: `{ kind, ms, bytes }`. One that was cut short ends earlier. */
export function frames(file) {
  if (String.fromCharCode(...file.subarray(0, 8)) !== "HSFILM1\n") throw new Error("This is not a film");
  const view = new DataView(file.buffer, file.byteOffset, file.length), all = [];
  for (let at = 8; at + 9 <= file.length;) {
    const kind = file[at], length = view.getUint32(at + 1), ms = view.getUint32(at + 5);
    if (kind > FOLLOWS || !length || at + 9 + length > file.length) break;
    all.push({ kind, ms, bytes: file.subarray(at + 9, at + 9 + length) });
    at += 9 + length;
  }
  return all;
}

const text = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0));
const u16 = (...all) => Uint8Array.from(all.flatMap((n) => [(n >> 8) & 255, n & 255]));
const u32 = (...all) => { const out = new Uint8Array(4 * all.length), view = new DataView(out.buffer); all.forEach((n, i) => view.setUint32(4 * i, n)); return out; };
const join = (pieces) => { const out = new Uint8Array(pieces.reduce((n, p) => n + p.length, 0)); let at = 0; for (const p of pieces) { out.set(p, at); at += p.length; } return out; };
const box = (name, ...inside) => { const all = join(inside); return join([u32(all.length + 8), text(name), all]); };

/**
 * An MP4 of H.264 frames, without encoding anything again. With `apart`, every picture is
 * shown for so many milliseconds, whenever it was taken: a time lapse. (ISO/IEC 14496-12,
 * -15.)
 */
export function mp4(all, apart = 0) {
  const from = all.findIndex(({ kind }) => kind === KEY);
  if (from < 0) throw new Error("There is nothing in this film to begin with");
  const film = all.slice(from), sets = parts(film[0].bytes), first = (kind) => sets.find((part) => (part[0] & 31) === kind);
  const sps = first(7), pps = first(8), { width, height } = sequence(sps);
  const samples = film.map(({ bytes }) => join(parts(bytes).filter((part) => ![7, 8, 9, 12].includes(part[0] & 31)).flatMap((part) => [u32(part.length), part])));
  // How long each is shown: until the next.
  const usual = film.length > 1 ? Math.max(1, Math.round((film.at(-1).ms - film[0].ms) / (film.length - 1))) : 1000;
  const lasts = film.map(({ ms }, i) => apart || (i + 1 < film.length ? Math.max(1, film[i + 1].ms - ms) : usual));
  const long = lasts.reduce((a, b) => a + b, 0);
  const runs = [];
  for (const last of lasts) { if (runs.at(-1)?.[1] === last) runs.at(-1)[0] += 1; else runs.push([1, last]); }
  const keys = film.flatMap(({ kind }, i) => (kind === KEY ? [i + 1] : []));
  const square = u32(0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000);
  const entry = box("avc1", new Uint8Array(6), u16(1), new Uint8Array(16), u16(width, height), u32(0x480000, 0x480000, 0), u16(1), new Uint8Array(32), u16(0x18, 0xffff),
    box("avcC", Uint8Array.of(1, sps[1], sps[2], sps[3], 0xff, 0xe1), u16(sps.length), sps, Uint8Array.of(1), u16(pps.length), pps,
      ...([100, 110, 122, 144].includes(sps[1]) ? [Uint8Array.of(0xfd, 0xf8, 0xf8, 0)] : [])));
  const head = (at) => join([box("ftyp", text("isom"), u32(512), text("isomiso2avc1mp41")), box("moov",
    box("mvhd", u32(0, 0, 0, 1000, long, 0x10000), u16(0x100, 0), u32(0, 0), square, new Uint8Array(24), u32(2)),
    box("trak", box("tkhd", u32(3, 0, 0, 1, 0, long, 0, 0, 0, 0), square, u32(width * 65536, height * 65536)),
      box("mdia", box("mdhd", u32(0, 0, 0, 1000, long), u16(0x55c4, 0)), box("hdlr", u32(0, 0), text("vide"), new Uint8Array(12), text("Film\0")),
        box("minf", box("vmhd", u32(1, 0, 0)), box("dinf", box("dref", u32(0, 1), box("url ", u32(1)))),
          box("stbl", box("stsd", u32(0, 1), entry), box("stts", u32(0, runs.length, ...runs.flat())), box("stss", u32(0, keys.length, ...keys)),
            box("stsc", u32(0, 1, 1, samples.length, 1)), box("stsz", u32(0, 0, samples.length, ...samples.map((s) => s.length))), box("stco", u32(0, 1, at)))))))]);
  const begins = head(0).length + 8;
  return join([head(begins), u32(8 + samples.reduce((n, s) => n + s.length, 0)), text("mdat"), ...samples]);
}

/** H.264 frames of a film that is JPEGs, for `mp4`. `progress` is told how far it is, to 1. */
export async function encoded(all, apart = 0, progress = () => {}) {
  if (typeof VideoEncoder === "undefined") throw new Error("This browser cannot make videos. Chrome, Edge and Safari can.");
  const out = [], a = await createImageBitmap(new Blob([all[0].bytes], { type: "image/jpeg" }));
  // Even, as half of them have colours.
  const width = a.width & ~1, height = a.height & ~1, canvas = new OffscreenCanvas(width, height), pen = canvas.getContext("2d");
  let failed = null;
  const encoder = new VideoEncoder({
    output: (chunk) => { const bytes = new Uint8Array(chunk.byteLength); chunk.copyTo(bytes); out.push({ kind: chunk.type === "key" ? KEY : FOLLOWS, ms: chunk.timestamp / 1000, bytes }); },
    error: (error) => { failed = error; },
  });
  const rate = apart ? 1000 / apart : 30, config = (codec) => ({ codec, width, height, bitrate: Math.round(width * height * rate * 0.12), framerate: rate, avc: { format: "annexb" } });
  let use;
  for (const codec of ["avc1.640028", "avc1.4d0028", "avc1.42e028"]) if (!use && (await VideoEncoder.isConfigSupported(config(codec))).supported) use = config(codec);
  if (!use) throw new Error("This browser cannot make videos of this size.");
  encoder.configure(use);
  for (const [i, { bytes, ms }] of all.entries()) {
    const picture = await createImageBitmap(new Blob([bytes], { type: "image/jpeg" }));
    pen.drawImage(picture, 0, 0);
    picture.close();
    const frame = new VideoFrame(canvas, { timestamp: (apart ? i * apart : ms - all[0].ms) * 1000 });
    encoder.encode(frame, { keyFrame: i % 60 === 0 });
    frame.close();
    while (encoder.encodeQueueSize > 4 && !failed) await new Promise((r) => setTimeout(r, 5));
    if (failed) throw failed;
    progress((i + 1) / all.length);
  }
  await encoder.flush();
  encoder.close();
  return out;
}

/** A film as an MP4, whatever it is made of. */
export async function video(file, apart = 0, progress = () => {}) {
  const all = frames(file);
  if (!all.length) throw new Error("There is nothing in this film yet");
  return mp4(all[0].kind === JPEG ? await encoded(all.filter(({ kind }) => kind === JPEG), apart, progress) : all, apart);
}
