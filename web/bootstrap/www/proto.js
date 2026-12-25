// Reads and writes Protocol Buffers: the messages of messages.js, which is made
// from proto/app.proto, and those of a product's app.
//
// A message is an object with its fields by name. What is read has all of them, those
// that were not there as zero, false, "", no bytes or []; but of a oneof only the one
// that is there, and an optional field only if it is. What is written need not have
// them all. Fields that are not known are skipped. Numbers are exact up to 2 ** 53.

const utf8 = new TextEncoder(), text = new TextDecoder("utf-8", { fatal: true });
const NONE = { number: 0, signed: 0, float: 0, fixed: 0, bool: false, text: "", bytes: new Uint8Array() };
// How each kind of number is written; all else is bytes, which is 2.
const WIRE = { number: 0, signed: 0, bool: 0, float: 5, fixed: 5 };

function varint(n) {
  const out = [];
  for (; n >= 128; n = Math.floor(n / 128)) out.push((n % 128) | 128);
  return Uint8Array.from([...out, n]);
}

// One after the other.
export function joined(parts) {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  parts.reduce((at, part) => { out.set(part, at); return at + part.length; }, 0);
  return out;
}

function numeral(of, value) {
  let n = Number(value);
  if (WIRE[of] === 5) {
    const four = new DataView(new ArrayBuffer(4));
    if (of === "float") four.setFloat32(0, n, true); else four.setUint32(0, n, true);
    return new Uint8Array(four.buffer);
  }
  n = Math.trunc(n);
  if (of === "signed") n = n < 0 ? -2 * n - 1 : 2 * n;
  if (!(n >= 0)) throw new Error(`${value} cannot be a number in a message`);
  return varint(n);
}

export function encode(type, message) {
  const parts = [], known = new Set();
  for (const [number, [name, kind, kept]] of Object.entries(type)) {
    known.add(name);
    const value = message[name], list = Array.isArray(kind), of = list ? kind[0] : kind;
    if (value === undefined || value === null) continue;
    const wire = WIRE[of] ?? 2;
    if (wire !== 2 && !list) {
      if (Number(value) !== 0 || kept) parts.push(varint(number * 8 + wire), numeral(of, value));
      continue;
    }
    // Many numbers are one field.
    const all = wire !== 2 ? [joined(value.map((one) => numeral(of, one)))]
      : (list ? value : [value]).map((one) => of === "bytes" ? one : of === "text" ? utf8.encode(one) : encode(of, one));
    for (const bytes of all) {
      if (bytes.length || kept || (list && wire === 2)) parts.push(varint(number * 8 + 2), varint(bytes.length), bytes);
    }
  }
  const wrong = Object.keys(message).find((name) => !known.has(name));
  if (wrong) throw new Error(`There is no field "${wrong}" in this message`);
  return joined(parts);
}

export function decode(type, bytes) {
  const message = {};
  for (const [name, kind, kept] of Object.values(type)) {
    if (!kept) message[name] = Array.isArray(kind) ? [] : NONE[kind];
  }
  let at = 0;
  const take = (count) => {
    if (at + count > bytes.length) throw new Error("A message was cut short");
    at += count;
    return bytes.slice(at - count, at);
  };
  const number = () => {
    for (let n = 0, scale = 1, i = 0; i < 10; i += 1, scale *= 128) {
      const [byte] = take(1);
      n += (byte & 127) * scale;
      if (byte < 128) return n;
    }
    throw new Error("Not a message");
  };
  // What is next, if that is a number of this kind.
  const next = (of) => {
    if (WIRE[of] === 5) {
      const four = new DataView(take(4).buffer);
      return of === "float" ? four.getFloat32(0, true) : four.getUint32(0, true);
    }
    const n = number();
    return of === "bool" ? n !== 0 : of !== "signed" ? n : n % 2 ? -(n + 1) / 2 : n / 2;
  };
  while (at < bytes.length) {
    const tag = number(), wire = tag % 8, field = type[Math.floor(tag / 8)];
    if (![0, 1, 2, 5].includes(wire)) throw new Error("Not a message");
    const [name, kind] = field ?? [], list = Array.isArray(kind), of = list ? kind[0] : kind;
    const put = (value) => { if (list) message[name].push(value); else message[name] = value; };
    if (field && wire === (WIRE[of] ?? 2)) {
      if (wire !== 2) { put(next(of)); continue; }
      const value = take(number());
      put(of === "text" ? text.decode(value) : of === "bytes" ? value : decode(of, value));
    } else if (field && list && wire === 2) {
      const end = number() + at;
      if (end > bytes.length) throw new Error("A message was cut short");
      while (at < end) put(next(of));
      if (at > end) throw new Error("Not a message");
    } else if (wire === 0) number();
    // Not known, or of another type than it should be: as if it were not.
    else take(wire === 2 ? number() : wire === 1 ? 8 : 4);
  }
  return message;
}
