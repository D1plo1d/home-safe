// Asks a real Chrome which pinned certificates it accepts for WebTransport.
//
//   cargo build --release && node chrome_probe.mjs
//
// Needs Playwright (`npm i playwright-core`, or a global `playwright`) and a
// Chrome binary (set CHROME to override /usr/bin/google-chrome).

import { spawn } from "node:child_process";
import http from "node:http";
import { createRequire } from "node:module";
import { createInterface } from "node:readline";

const require = createRequire(import.meta.url);
function loadPlaywright() {
  for (const name of ["playwright-core", "playwright", "/opt/npm-tools/node_modules/playwright"]) {
    try {
      return require(name);
    } catch {}
  }
  throw new Error("Playwright not found: npm i playwright-core");
}
const { chromium } = loadPlaywright();

// 1. Start the echo servers and read where they listen.
// The server to probe: this tool's certificate variants by default, or any
// binary that prints the same one-line JSON manifest (such as tools/wt-host).
const binary = process.argv[2] || new URL("./target/release/wt-probe", import.meta.url).pathname;
const server = spawn(binary, { stdio: ["ignore", "pipe", "inherit"] });
const cases = await new Promise((resolve, reject) => {
  createInterface({ input: server.stdout }).once("line", (line) => resolve(JSON.parse(line)));
  server.once("exit", (code) => reject(new Error(`server exited early (${code})`)));
});

// 2. WebTransport needs a secure context; http://localhost counts as one.
const page_server = http
  .createServer((_, res) => res.end("<!doctype html><title>wt-probe</title>"))
  .listen(0, "127.0.0.1");
await new Promise((r) => page_server.once("listening", r));

const browser = await chromium.launch({
  executablePath: process.env.CHROME || "/usr/bin/google-chrome",
  // Set NETLOG=/path/to/file.json to capture Chrome's network log, which
  // records the exact reason a QUIC connection was refused or closed.
  args: ["--no-sandbox", ...(process.env.NETLOG ? [`--log-net-log=${process.env.NETLOG}`] : [])],
});
const page = await browser.newPage();
await page.goto(`http://localhost:${page_server.address().port}/`);

// 3. In the page: connect with the hash pinned, echo a stream and a datagram.
// A case pins one hash (`sha256`) or several (`sha256s`).
async function probe({ port, sha256, sha256s }) {
  const text = (s) => new TextEncoder().encode(s);
  const hashes = (sha256s || [sha256]).map((hex) => ({
    algorithm: "sha-256",
    value: Uint8Array.from(hex.match(/../g).map((h) => parseInt(h, 16))),
  }));
  const deadline = new Promise((_, reject) => setTimeout(() => reject(new Error("timed out")), 8000));
  try {
    const wt = new WebTransport(`https://127.0.0.1:${port}/`, {
      serverCertificateHashes: hashes,
    });
    await Promise.race([wt.ready, deadline]);

    const stream = await wt.createBidirectionalStream();
    const writer = stream.writable.getWriter();
    await writer.write(text("hello stream"));
    await writer.close();
    let echoed = "";
    const reader = stream.readable.getReader();
    for (;;) {
      const { value, done } = await Promise.race([reader.read(), deadline]);
      if (done) break;
      echoed += new TextDecoder().decode(value);
    }
    if (echoed !== "hello stream") return { ok: false, detail: `stream echoed ${JSON.stringify(echoed)}` };

    const datagrams = wt.datagrams.writable.getWriter();
    await datagrams.write(text("hello datagram"));
    const { value } = await Promise.race([wt.datagrams.readable.getReader().read(), deadline]);
    if (new TextDecoder().decode(value) !== "hello datagram") return { ok: false, detail: "datagram mismatch" };

    wt.close();
    return { ok: true, detail: "stream and datagram echoed" };
  } catch (error) {
    return { ok: false, detail: String(error.message || error) };
  }
}

console.log(`Chrome ${browser.version()}\n`);
console.log("| Certificate | Accepted | Detail |");
console.log("|---|---|---|");
// The first case is the one that must work. A case may also say what it
// expects (`expect: true` or `false`), and then it must come out that way.
let baseline = false;
let surprises = 0;
for (const c of cases) {
  if (c.unavailable) {
    console.log(`| ${c.about} | not tested | server side: ${c.unavailable} |`);
    continue;
  }
  const result = await page.evaluate(probe, c);
  if (c === cases[0]) baseline = result.ok;
  if (c.expect !== undefined && c.expect !== result.ok) surprises += 1;
  console.log(`| ${c.about} | ${result.ok ? "yes" : "no"} | ${result.detail} |`);
}

await browser.close();
page_server.close();
server.kill();
process.exit(baseline && surprises === 0 ? 0 : 1);
