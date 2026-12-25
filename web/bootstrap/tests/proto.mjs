// The page reads and writes messages (www/proto.js) as another library does, from
// messages with anything in them:
//
//   cargo run -q -p hs-proto-gen --example vectors > vectors.txt
//   node web/bootstrap/tests/proto.mjs vectors.txt
//
// And what it asks devices from before there were messages is what they understand
// (www/older.js).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { decode, encode } from "../www/proto.js";
import * as home from "../www/messages.js";
import { Every } from "./every.js";
import { ask } from "../www/older.js";

const messages = { ...home, Every };
const hex = (bytes) => Buffer.from(bytes).toString("hex");

// JSON as proto.js has messages: with bytes for base64, and with what is not in
// JSON because it is zero.
function filled(type, json) {
  const out = {};
  for (const [name, kind, kept] of Object.values(type)) {
    const list = Array.isArray(kind), of = list ? kind[0] : kind;
    const one = (value) => of === "bytes" ? new Uint8Array(Buffer.from(value, "base64"))
      : typeof of === "object" ? filled(of, value) : value;
    if (name in json) out[name] = list ? json[name].map(one) : one(json[name]);
    else if (!kept) out[name] = list ? [] : { number: 0, signed: 0, float: 0, fixed: 0, bool: false, text: "", bytes: new Uint8Array() }[of];
  }
  return out;
}

let count = 0;
for (const line of readFileSync(process.argv[2], "utf8").trim().split("\n")) {
  const [name, bytes] = line.split(" ", 2), type = messages[name];
  const message = filled(type, JSON.parse(line.slice(name.length + bytes.length + 2)));
  assert.deepEqual(decode(type, new Uint8Array(Buffer.from(bytes, "hex"))), message);
  assert.deepEqual(decode(type, encode(type, message)), message);
  assert.equal(hex(encode(type, message)), bytes);
  count += 1;
}
assert.ok(count >= 6000);
console.log(`ok   ${count} messages read and written as another library does`);

const { Request, Answer } = messages;
assert.equal(hex(encode(Request, { info: {} })), "820100");
assert.throws(() => encode(Request, { inf: {} }));
assert.throws(() => decode(Answer, new Uint8Array([0x82, 1, 5, 1])));
assert.throws(() => decode(Answer, new Uint8Array([1])));
assert.deepEqual(decode(Answer, new Uint8Array()), { status: 0 });
console.log("ok   what is not a message is refused");

const from = (text) => new Uint8Array(Buffer.from(text.replaceAll(" ", ""), "hex"));
// Many numbers one by one, all in one, and in several.
assert.deepEqual(decode(Every, from("a80605 aa060301ac02 a80607 aa0600")).numbers, [5, 1, 300, 7]);
assert.throws(() => decode(Every, from("aa060180")));
assert.throws(() => decode(Every, from("aa0605 01")));
// Of another type than it should be: as if it were not there.
assert.deepEqual(decode(Every, from("3801 c80601 0a0178")), decode(Every, new Uint8Array()));
// From a page's own fields, numbers can come as text.
assert.equal(hex(encode(Every, { number: "150", signed: "-2", flag: 1, long: "9780201379624", perhapsFlag: "0" })), "089601" + "10a8aeb78bd29c02" + "1803" + "3001" + "980200");
assert.throws(() => encode(Every, { number: -1 }));
assert.throws(() => encode(Every, { number: "x" }));
console.log("ok   numbers of all kinds");

// An older device: what it is sent, and what it says to that.
const older = async (request, sent, reply) => {
  const answer = await ask(async (bytes) => { assert.equal(hex(bytes), sent); return new Uint8Array(Buffer.from(reply, "hex")); }, request, (bytes) => ({ bytes: hex(bytes) }));
  // Whatever it gives back could have been an answer in messages.
  if (!answer.addresses) assert.deepEqual(decode(Answer, encode(Answer, answer)), answer);
  return answer;
};
const id = "11".repeat(8), hash = "22".repeat(32);
assert.equal((await older({ info: {} }, "01", `000100000102${hash}6c616d70`)).info.name, "lamp");
assert.equal(hex((await older({ app: {} }, "02", "003c623e")).app), "3c623e");
assert.equal((await older({ addresses: {} }, "04", "000201bb040a000007")).addresses.bytes, "0201bb040a000007");
assert.equal((await older({ roots: {} }, "06", "0000000009")).rootsVersion, 9);
assert.equal((await older({ goesFirst: new Uint8Array(8).fill(17) }, `2c${id}`, "0d")).status, messages.Status.NOT_YET);
const { standing } = await older({ standing: {} }, "2a", `000200000003${hash}${id}0d`);
assert.deepEqual([standing.state, standing.count, standing.member.map((m) => [m.linked, m.votes, m.here, m.goesFirst])], [2, 3, [[true, false, true, true]]]);
assert.equal((await older({ tailscale: {} }, "40", "0003640000070568656c6c6f0001")).tailscale.name, "hello");
assert.equal((await older({ tailscale: {} }, "40", "0002036162 63".replace(" ", ""))).tailscale.signInUrl, "abc");
assert.equal((await older({ lookup: {} }, "05", "00")).lookup.server, "");
const start = { identity: new Uint8Array(2).fill(1), transportKey: new Uint8Array(2).fill(2), addresses: { address: [{ port: 443, ipv4: new Uint8Array([10, 0, 0, 7]) }, { port: 443, name: "a.local" }] } };
await older({ joinFleet: { fleetKey: new Uint8Array([3]), card: new Uint8Array([4]), start } }, "24030401010202" + "0201bb040a000007" + "0101bb07612e6c6f63616c", "00");
await older({ leaveFleet: {} }, "24", "00");
console.log("ok   older devices are asked in their own way");
