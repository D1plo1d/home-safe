// Reads and writes Protocol Buffers: the messages of messages.js, which is made
// from proto/app.proto.
//
// A message is an object with its fields by name. What is read has all of them, those
// that were not there as zero, false, "", no bytes or []; but of a oneof only the one
// that is there, and an optional field only if it is. What is written need not have
// them all. Fields that are not known are skipped. Numbers are exact up to 2 ** 53.

const utf8 = new TextEncoder(), text = new TextDecoder("utf-8", { fatal: true });
const NONE = { number: 0, bool: false, text: "", bytes: new Uint8Array() };

function varint(n) {
  const out = [];
  for (; n >= 128; n = Math.floor(n / 128)) out.push((n % 128) | 128);
  return Uint8Array.from([...out, n]);
}

export function encode(type, message) {
  const parts = [], known = new Set();
  for (const [number, [name, kind, kept]] of Object.entries(type)) {
    known.add(name);
    const value = message[name], list = Array.isArray(kind), of = list ? kind[0] : kind;
    if (value === undefined || value === null) continue;
    for (const one of list ? value : [value]) {
      if (of === "number" || of === "bool") {
        if (one || kept) parts.push(varint(number * 8), varint(Number(one)));
        continue;
      }
      const bytes = of === "bytes" ? one : of === "text" ? utf8.encode(one) : encode(of, one);
      if (bytes.length || kept || list) parts.push(varint(number * 8 + 2), varint(bytes.length), bytes);
    }
  }
  const wrong = Object.keys(message).find((name) => !known.has(name));
  if (wrong) throw new Error(`There is no field "${wrong}" in this message`);
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  parts.reduce((at, part) => { out.set(part, at); return at + part.length; }, 0);
  return out;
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
  while (at < bytes.length) {
    const tag = number(), wire = tag % 8, field = type[Math.floor(tag / 8)];
    let value;
    if (wire === 0) value = number();
    else if (wire === 2) value = take(number());
    else if (wire === 1 || wire === 5) take(wire === 1 ? 8 : 4);
    else throw new Error("Not a message");
    if (!field || value === undefined) continue;
    const [name, kind] = field, list = Array.isArray(kind), of = list ? kind[0] : kind;
    // Of another type than it should be: as if it were not known.
    if ((of === "number" || of === "bool") !== (wire === 0)) continue;
    if (of === "bool") value = value !== 0;
    else if (of === "text") value = text.decode(value);
    else if (typeof of === "object") value = decode(of, value);
    if (list) message[name].push(value); else message[name] = value;
  }
  return message;
}
