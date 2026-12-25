// What a device's camera sees, picture after picture: docs/protocols/pictures.md. Pieces
// come as datagrams, in any order, and some do not. Here they are put together, asked for
// again, decrypted, and given to the device's app. Fetched when an app first wants to watch.

const PIECE = 1120, HEAD = 11, CHUNK = 16384, TAG = 16, LARGEST = (4 << 20) + 4096;
// How long before the last pieces of a picture are missed, in ms.
const QUIET = 40;
// What a picture is: a JPEG, H.264 that a decoder can begin with, or H.264 that needs the
// picture before it.
const JPEG = 0, KEY = 1, FOLLOWS = 2;
// How many are put together at a time, as the device holds no more.
const JPEGS = 2, FRAMES = 32;
// Pictures that the app may be behind before it is given no more until it can begin anew.
const BEHIND = 20;

/**
 * Puts pictures together. `say(whole, missing)` tells the device, `done(number, sealed, kind)`
 * has one: of JPEGs every later one, of H.264 one that needs none or that needs the last.
 */
export class Pieces {
  constructor(say, done) { Object.assign(this, { say, done, whole: 0, coming: new Map(), back: 25 }); }

  /** A datagram from the device, `now` in ms. */
  take(datagram, now) {
    if (datagram.length <= HEAD) return;
    const view = new DataView(datagram.buffer, datagram.byteOffset, datagram.length);
    const number = view.getUint32(1), kind = view.getUint8(5), total = view.getUint32(5) & 0xffffff, index = view.getUint16(9);
    if (number <= this.whole || total > LARGEST || kind > FOLLOWS) return;
    let one = this.coming.get(number);
    if (!one) {
      // It does not go back to one that it gave up.
      const most = kind === JPEG ? JPEGS : FRAMES;
      if ([...this.coming.keys()].filter((other) => other > number).length >= most) return;
      const count = Math.ceil(total / PIECE);
      one = { number, kind, sealed: new Uint8Array(total), has: new Uint8Array(count), asked: new Float64Array(count).fill(-1e9), left: count, end: 0, last: now };
      this.coming.set(number, one);
      for (const other of [...this.coming.keys()].sort((a, b) => a - b).slice(0, -most)) this.coming.delete(other);
    }
    if (one.sealed.length !== total || one.kind !== kind || index >= one.has.length || one.has[index]) return;
    if (datagram.length - HEAD !== Math.min(PIECE, total - index * PIECE)) return;
    // How long one takes that was asked for: twice that, and it is asked for again.
    if (one.asked[index] > 0) this.back += (Math.min(400, now - one.asked[index]) - this.back) / 8;
    one.sealed.set(datagram.subarray(HEAD), index * PIECE);
    one.has[index] = 1;
    one.left -= 1;
    one.last = now;
    one.end = Math.max(one.end, index + 1);
    if (one.left) return this.miss(now, false);
    const was = this.whole, whole = [];
    // This one, if it can be shown now, and those that waited for it.
    for (let ready = one; ready && !ready.left && (ready.kind !== FOLLOWS || ready.number === this.whole + 1); ready = this.coming.get(this.whole + 1)) {
      this.whole = ready.number;
      whole.push(ready);
    }
    for (const other of this.coming.keys()) if (other <= this.whole) this.coming.delete(other);
    if (this.whole > was) this.say(this.whole, []);
    for (const ready of whole) this.done(ready.number, ready.sealed, ready.kind);
    if (this.coming.size) this.miss(now, false);
  }

  /** Asks for what should have come by now. To be called now and then too. */
  miss(now, idle = true) {
    const missing = [], newest = Math.max(...this.coming.keys()), again = Math.max(20, 2 * this.back);
    // What comes before one that a decoder can begin with is not worth waiting for.
    const key = Math.max(0, ...[...this.coming.values()].filter((one) => one.kind === KEY).map((one) => one.number));
    for (const one of [...this.coming.values()].sort((a, b) => a.number - b.number)) {
      if (one.number < key || !one.left) continue;
      // After the last piece that came nothing is known to be missing, but if it has gone
      // quiet or a later picture is coming, that was all.
      const end = one.number < newest || now - one.last > QUIET ? one.has.length : one.end;
      for (let from = 0; from < end && missing.length < 8; from += 1) {
        if (one.has[from] || now - one.asked[from] < again) continue;
        let to = from;
        while (to < end && !one.has[to] && now - one.asked[to] >= again) one.asked[to++] = now;
        missing.push([one.number, from, to]);
        from = to;
      }
    }
    if (missing.length || idle) this.say(this.whole, missing);
  }
}

/** What is said to the device: the newest picture that is whole, and pieces of later ones that are missing. */
export function said(whole, missing) {
  const bytes = new Uint8Array(5 + 8 * missing.length), view = new DataView(bytes.buffer);
  bytes[0] = 0x53;
  view.setUint32(1, whole);
  missing.forEach(([number, from, to], i) => { view.setUint32(5 + 8 * i, number); view.setUint16(9 + 8 * i, from); view.setUint16(11 + 8 * i, to); });
  return bytes;
}

/** Decrypts a picture. Fails if a bit of it is not what the device sent. */
export async function open(key, number, sealed, kind = JPEG) {
  const count = Math.ceil(sealed.length / (CHUNK + TAG)), length = sealed.length - count * TAG;
  const plain = new Uint8Array(length), whole = new Uint8Array(4);
  new DataView(whole.buffer).setUint32(0, kind * 2 ** 24 + length);
  await Promise.all(Array.from({ length: count }, async (_, i) => {
    const iv = new Uint8Array(12), view = new DataView(iv.buffer);
    view.setUint32(0, number);
    view.setUint32(4, i);
    const chunk = sealed.subarray(i * (CHUNK + TAG), (i + 1) * (CHUNK + TAG));
    plain.set(new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: whole }, key, chunk)), i * CHUNK);
  }));
  return plain;
}

/**
 * Watches over a connection. `show(picture, number, kind)` is given each picture as an
 * ArrayBuffer: a JPEG only when the app has said that it saw the last one, and H.264 at once,
 * in order, unless the app is far behind. One that is slow to draw misses some, and does not
 * fall further back.
 */
export function watcher(connection, show) {
  let wanted = false, pieces = null, timer, next = null, out = 0, given = 0, turn = Promise.resolve();
  const give = (picture, number, kind) => { out += 1; given = number; show(picture.buffer, number, kind); };
  const hand = () => {
    if (out || !next || !wanted) return;
    const last = next;
    next = null;
    give(...last);
  };
  const stop = () => { clearInterval(timer); connection.onPiece = null; pieces = next = null; out = given = 0; };
  const begin = async (on) => {
    stop();
    const { watching } = await connection.ask({ watch: on });
    if (!on) return true;
    if (watching?.length !== 32) throw new Error("This device has no camera to show");
    const key = await crypto.subtle.importKey("raw", watching, "AES-GCM", false, ["decrypt"]);
    connection.makeRoom();
    let opened = Promise.resolve(), newest = 0;
    const mine = pieces = new Pieces((whole, missing) => connection.sendDatagram(said(whole, missing)), (number, sealed, kind) => {
      const picture = open(key, number, sealed, kind).catch(() => null);
      // Decrypted at the same time, and given in their order.
      opened = opened.then(async () => {
        const plain = await picture;
        if (!plain || mine !== pieces || !wanted || number <= newest) return;
        newest = number;
        if (kind === JPEG) { next = [plain, number, kind]; hand(); }
        else if (out < BEHIND ? kind === KEY || number === given + 1 : kind === KEY && out < 2 * BEHIND) give(plain, number, kind);
      });
    });
    connection.onPiece = (piece) => mine.take(piece, performance.now());
    let beats = 0;
    timer = setInterval(() => { beats += 1; if (mine.coming.size || beats % 40 === 0) mine.miss(performance.now(), beats % 40 === 0); }, 25);
    return true;
  };
  // One after the other, however quickly somebody changes their mind.
  const turnTo = (on) => (turn = turn.catch(() => {}).then(() => begin(on)));
  // Nobody sees a page that is behind another.
  document.addEventListener("visibilitychange", () => { if (wanted) turnTo(!document.hidden).catch(() => {}); });
  return {
    watch: (on) => { wanted = on; return turnTo(on && !document.hidden); },
    // At once, without telling the device: the connection goes too.
    drop: () => { wanted = false; stop(); },
    saw: () => { out = Math.max(0, out - 1); hand(); },
  };
}
