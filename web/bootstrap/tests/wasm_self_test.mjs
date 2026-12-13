// Loads the bootstrap WebAssembly module in Node, runs its self-test and
// enforces the size budget. Run by CI after the wasm32 release build:
//
//   node web/bootstrap/tests/wasm_self_test.mjs <path/to/hs_bootstrap.wasm>

import { readFileSync } from "node:fs";
import { brotliCompressSync, gzipSync, constants } from "node:zlib";

// Compressed size is what a phone actually downloads. Raise this only on
// purpose, in a commit that says what the bytes bought.
//
// Baseline (December 2026, whole crypto + provisioning + modem core):
// 130.4 kB raw, 48.0 kB gzip, 40.8 kB brotli.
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

const started = performance.now();
const { exports } = new WebAssembly.Instance(module, {});
const ok = exports.hs_self_test() === 1;
const millis = performance.now() - started;

const gzip = gzipSync(bytes, { level: 9 }).length;
const brotli = brotliCompressSync(bytes, {
  params: { [constants.BROTLI_PARAM_QUALITY]: 11 },
}).length;
const kb = (n) => `${(n / 1024).toFixed(1)} kB`;

console.log(`self-test: ${ok ? "pass" : "FAIL"} (${millis.toFixed(0)} ms)`);
console.log(`size: raw ${kb(bytes.length)}, gzip ${kb(gzip)}, brotli ${kb(brotli)}`);
console.log(`budget: gzip ${kb(BUDGET_GZIP_BYTES)}`);

if (!ok) process.exit(1);
if (gzip > BUDGET_GZIP_BYTES) {
  console.error("over the size budget");
  process.exit(1);
}
