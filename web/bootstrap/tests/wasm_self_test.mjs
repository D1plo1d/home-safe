// Loads the bootstrap WebAssembly module in Node, checks that it works and
// enforces the size budget. Run by CI after the wasm32 release build:
//
//   node web/bootstrap/tests/wasm_self_test.mjs <path/to/hs_bootstrap.wasm>
//
// The full behaviour is tested in a browser by e2e.mjs. This is the quick
// check that the module loads on its own and computes a known answer.

import { readFileSync } from "node:fs";
import { brotliCompressSync, gzipSync, constants } from "node:zlib";

// Compressed size is what a phone actually downloads. Raise this only on
// purpose, in a commit that says what the bytes bought.
const BUDGET_GZIP_BYTES = 64 * 1024;

const path = process.argv[2];
if (!path) {
  console.error("usage: wasm_self_test.mjs <module.wasm>");
  process.exit(2);
}
const bytes = readFileSync(path);

const module = new WebAssembly.Module(bytes);
const imports = WebAssembly.Module.imports(module);
if (imports.length !== 0) {
  console.error("module must not import anything, but imports:", imports);
  process.exit(1);
}
const wasm = new WebAssembly.Instance(module, {}).exports;
const call = (op, input) => {
  const at = wasm.hs_input(input.length);
  new Uint8Array(wasm.memory.buffer, at, input.length).set(input);
  const length = wasm.hs_call(op);
  return length < 0 ? null : Buffer.from(new Uint8Array(wasm.memory.buffer, wasm.hs_output(), length));
};

const failures = [];
const expect = (what, condition) => { if (!condition) failures.push(what); };

// A pairing code around the transport key of docs/protocols/certificates.md.
const transportKey = Buffer.from(
  "84928bd3491ffde7ad42a11aa13f1d5870b1966234ef02f7fe427b242c5fde45" +
  "fb5da83741a48081a7ae2f7451fa0154a786e846485e73e52bb9e145d0e05993", "hex");
const pairing = Buffer.from(Buffer.concat([Buffer.from([1]), Buffer.alloc(96, 7), transportKey]).toString("base64url"));
expect("a pairing code from before there were other ways says sound", call(1, pairing)?.toString() === "\x01Home Secure 0707");
const everyWay = Buffer.from(Buffer.concat([Buffer.from([2]), Buffer.alloc(96, 7), transportKey, Buffer.from([7])]).toString("base64url"));
expect("one that lists the ways to set a device up", call(1, everyWay)?.toString() === "\x07Home Secure 0707");
expect("a malformed pairing code is refused", call(1, pairing.subarray(1)) === null);
expect("an unknown operation is refused", call(999, Buffer.alloc(0)) === null);

// The certificate hashes for period 2924: the middle one is the known answer.
const time = Buffer.alloc(8);
time.writeBigUInt64BE(2924n * 604800n + 5n);
const hashes = call(3, Buffer.concat([time, pairing]));
expect("three certificate hashes", hashes?.length === 96);
expect("the certificate known answer",
  hashes?.subarray(32, 64).toString("hex") === "23cf344b595a437969f0ad81dffc1993aeaf5e8de784f771bee94d591856dba5");

// An identity fingerprint is 32 bytes and depends on the seed.
const a = call(2, Buffer.alloc(64, 1));
const b = call(2, Buffer.alloc(64, 2));
expect("identity fingerprints", a?.length === 32 && b?.length === 32 && !a.equals(b));

// A provisioning request becomes a piece of music of about fifteen seconds,
// with the hi-hat (the part that carries it) over a couple of seconds
// before the end.
const field = (s) => { const f = Buffer.alloc(2 + s.length); f.writeUInt16BE(s.length); f.set(Buffer.from(s), 2); return f; };
const rate = Buffer.alloc(4);
rate.writeUInt32BE(48000);
const sound = call(4, Buffer.concat([rate, time, Buffer.alloc(32, 3), Buffer.alloc(64, 1),
  field(pairing), field("Attic Network"), field("correct horse battery"), field("greenhouse-1")]));
const seconds = sound && (sound.length - 4) / 2 / 48000;
const hiHat = sound && sound.readUInt32BE(0) / 48000;
expect("a provisioning request is turned into sound", sound && seconds > 12 && seconds < 17);
expect("the hi-hat ends before the piece does", sound && hiHat > 9 && hiHat < seconds - 1.5);
const samples = sound && new Int16Array(sound.buffer.slice(sound.byteOffset + 4, sound.byteOffset + sound.length));
const loudest = samples && samples.reduce((m, s) => Math.max(m, Math.abs(s)), 0);
expect("at a sensible level, ending in silence", samples && loudest > 20000 && loudest < 27000 && samples.at(-1) === 0);
expect("silence is not an answer", call(5, Buffer.alloc(9600))?.length === 0);
// At a rate of zero it stays a sealed frame; only the device could answer.
const frame = call(4, Buffer.concat([Buffer.alloc(4), time, Buffer.alloc(32, 3), Buffer.alloc(64, 1),
  field(everyWay), field("Attic Network"), field("correct horse battery"), field("greenhouse-1")]));
expect("a provisioning request as it is", frame?.length === 144);
expect("a forged answer is refused", call(5, Buffer.alloc(41)) === null);

// No session yet: nothing that needs one works.
expect("no streams without a session", call(9, Buffer.alloc(0)) === null);
expect("no datagrams without a session", call(13, Buffer.from("x")) === null);

const gzip = gzipSync(bytes, { level: 9 }).length;
const brotli = brotliCompressSync(bytes, {
  params: { [constants.BROTLI_PARAM_QUALITY]: 11 },
}).length;
const kb = (n) => `${(n / 1024).toFixed(1)} kB`;

console.log(`module: ${failures.length ? "FAIL" : "pass"}`);
for (const failure of failures) console.log(`  failed: ${failure}`);
console.log(`size: raw ${kb(bytes.length)}, gzip ${kb(gzip)}, brotli ${kb(brotli)}`);
console.log(`budget: gzip ${kb(BUDGET_GZIP_BYTES)}`);

if (failures.length) process.exit(1);
if (gzip > BUDGET_GZIP_BYTES) {
  console.error("over the size budget");
  process.exit(1);
}
