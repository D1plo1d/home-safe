// A phone that cannot look a device's name up, in a real Chrome, finds the
// device through the lookup server, with no camera.
//
//   node web/bootstrap/tests/lookup.mjs <dist dir> <device-sim binary>
//
// Everything is real but the sign-in: the simulated device is the real
// device core, and it sends its updates over HTTPS on HTTP/3 to the real
// lookup server (services/lookup) run locally by wrangler with a local KV
// store, behind an HTTP/3 front (services/lookup/test/h3front.py, which
// needs aioquic) standing in for Cloudflare's edge; `npm ci` in
// services/lookup first. The page gives the device the test root
// (tools/test-certs) in place of the app's roots, so the device checks the
// front's certificate chain as it would Cloudflare's. Signing in is the server's
// test-only provider. Nothing here answers to a `.local` name, and the page
// is told that names do not work on this phone.

import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";
import { createServer } from "node:net";

const [dist, simulator] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: lookup.mjs <dist dir> <device-sim binary>");
  process.exit(2);
}
function loadPlaywright() {
  for (const base of [import.meta.url, "file:///opt/npm-tools/node_modules/", "file:///usr/lib/node_modules/"]) {
    for (const name of ["playwright-core", "playwright"]) {
      try { return createRequire(base)(name); } catch {}
    }
  }
  throw new Error("Playwright not found: npm i playwright-core");
}
const { chromium } = loadPlaywright();

const steps = [];
const step = (name) => { steps.push(name); console.log(`ok  ${name}`); };
const check = (condition, what) => { if (!condition) throw new Error(`failed: ${what}`); };

// A device. There are two in this test, one after the other: `sim`, `room`
// and `device` are whichever is running.
let device;
let sim;
let room;
async function startDevice() {
  device?.kill();
  device = spawn(simulator, ["--no-speaker"], { stdio: ["ignore", "pipe", "inherit"] });
  const running = device;
  sim = await new Promise((resolve, reject) => {
    createInterface({ input: running.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    running.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
  });
  room = `http://127.0.0.1:${sim.control_port}`;
}
await startDevice();
const deviceState = async () => (await fetch(`${room}/state`)).json();

// The static site.
const types = { ".html": "text/html", ".js": "text/javascript", ".wasm": "application/wasm" };
const site = http.createServer((request, response) => {
  const path = new URL(request.url, "http://x").pathname;
  const file = path === "/" ? "index.html" : path.slice(1);
  try {
    const body = readFileSync(join(dist, file));
    response.writeHead(200, { "Content-Type": types[file.slice(file.lastIndexOf("."))] || "application/octet-stream" });
    response.end(body);
  } catch {
    response.writeHead(404).end();
  }
}).listen(0, "127.0.0.1");
await new Promise((r) => site.once("listening", r));
const origin = `http://localhost:${site.address().port}`;

// A passkey that can derive keys, as phones have, for one page. Chrome's
// virtual authenticator only speaks to the page's own CDP session, and has
// to exist before the page asks for a passkey.
async function passkeys(context, page) {
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
    },
  });
}

// The lookup server, allowing this page's origin.
const { startServer } = await import(new URL("../../../services/lookup/test/lookup.mjs", import.meta.url));
const lookupPort = await new Promise((resolve) => {
  const probe = createServer().listen(0, "127.0.0.1", () => { const { port } = probe.address(); probe.close(() => resolve(port)); });
});
const server = await startServer(lookupPort, origin);

const browser = await chromium.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome", args: ["--no-sandbox"] });
let failed = false;
let page;
// `hinted`: the link says where the device is, as the simulator's own does.
let hinted = false;
// The test root, for the page to give devices in place of the app's roots.
const testRoots = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "../../../tools/test-certs/roots.hex"), "utf8").trim();
const query = () => `lookup=${encodeURIComponent(server.base)}&roots=${testRoots}`;
const link = () => `${origin}/?room=${encodeURIComponent(room)}${hinted ? `&at=127.0.0.1:${sim.udp_port}` : ""}&${query()}#${sim.pairing}`;
const counters = () => page.evaluate(() => window.homeSecure.counters);
const lookup = () => page.evaluate(() => window.homeSecure.lookup());
const pause = (ms) => new Promise((r) => setTimeout(r, ms));
// A phone that cannot use names, and knows it.
const noNames = () => { try { localStorage.setItem("home-secure/names/v1", JSON.stringify({ works: false, at: Date.now() })); } catch {} };
async function newVault(context) {
  page = await context.newPage();
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  await page.addInitScript(noNames);
  await passkeys(context, page);
  await page.goto(link());
  await page.click("#passkey");
  await page.waitForSelector("#backupCode");
  await page.check("#savedCode");
  await page.click("#saved");
  await page.waitForSelector("#network");
}
async function fillAndSend() {
  await page.fill("#network", "Attic Network");
  await page.fill("#password", "correct horse battery");
  await page.fill("#name", "greenhouse-1");
  await page.click("#send");
}
try {
  console.log(`Chrome ${browser.version()}\n`);
  const context = await browser.newContext();

  // 1. Sign in from the setup form: a pop-up, and back.
  await newVault(context);
  await page.waitForSelector('[data-sign-in="dev"]', { timeout: 10000 });
  const [popup] = await Promise.all([context.waitForEvent("page"), page.click('[data-sign-in="dev"]')]);
  await popup.waitForEvent("close", { timeout: 10000 }).catch(() => {});
  await page.waitForSelector("#finding .note >> text=Phones you sign in on", { timeout: 10000 });
  check(await page.evaluate(() => window.homeSecure.devices()) === 0, "signing in kept the form as it was");
  step("signing in from the setup form: a pop-up that hands the page a session and closes");

  // 2. Set up. The token goes in the song; the device joins and tells the
  // server where it is; the page, which cannot use names, reads that and
  // connects at the number, with no camera.
  await fillAndSend();
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 40000 });
  let state = await deviceState();
  check(state.owned && state.connections === 1, "the device is set up and connected");
  const first = await counters();
  check(first.lookedUp === `127.0.0.1:${sim.udp_port} greenhouse-1.local:${sim.udp_port}`, `the server said where the device was (${first.lookedUp})`);
  check(first.dials === 1, `one connection attempt, at the address the server gave (${first.dials})`);
  check(!first.addressRead, "no camera");
  const kept = await lookup();
  check(kept?.claimed && kept.token.length === 32, "the device's lookup is in the vault, claimed");
  await page.waitForFunction(() => window.homeSecure.counters.rootsGiven === 1, null, { timeout: 10000 });
  step("a phone that cannot use names finds a new device through the lookup server, with no camera");

  // 3. The device's address changes. (The server takes an update every ten
  // seconds at most: wait that out first.) It tells the server; the page
  // reads the new address and goes straight there.
  await pause(10500);
  check((await fetch(`${room}/address?ipv4=127.0.0.2`, { method: "POST" })).ok, "the simulator takes another address");
  check((await fetch(`${room}/address?drop=127.0.0.1`, { method: "POST" })).ok, "and gives up the first");
  await pause(1500);
  await page.goto(`${origin}/?${query()}`);
  await page.click("#unlock");
  // Nothing opens by itself: the person picks the device.
  await page.click("#device0");
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  const moved = await counters();
  check(moved.lookedUp?.startsWith(`127.0.0.2:${sim.udp_port}`), `the server has the new address (${moved.lookedUp})`);
  check(moved.tried.join(" ") === "127.0.0.2", `and the page went straight there (${moved.tried})`);
  step("when the device's address changes, the page learns the new one from the server and goes straight there");

  // 4. A device set up before signing in. Once its owner signs in, the
  // page gives it a lookup the next time it connects, claims it, and the
  // device tells the server where it is.
  await startDevice();
  const later = await browser.newContext();
  hinted = true;
  await newVault(later);
  await fillAndSend();
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 40000 });
  check(!(await lookup()), "set up without signing in: no lookup");
  const [signInPopup] = await Promise.all([later.waitForEvent("page"), page.evaluate(() => window.homeSecure.signIn("dev"))]);
  void signInPopup;
  await page.goto(`${origin}/?${query()}`);
  await page.click("#unlock");
  // Nothing opens by itself: the person picks the device.
  await page.click("#device0");
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  await page.waitForFunction(() => window.homeSecure.counters.linked, null, { timeout: 10000 });
  check((await lookup())?.claimed, "signed in, the device is given a lookup and it is claimed");
  await pause(1500);
  await page.goto(`${origin}/?${query()}`);
  await page.click("#unlock");
  // Nothing opens by itself: the person picks the device.
  await page.click("#device0");
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  check((await counters()).lookedUp === `127.0.0.1:${sim.udp_port} greenhouse-1.local:${sim.udp_port}`, `and the device has told the server where it is (${(await counters()).lookedUp})`);
  step("a device set up before signing in is linked the next time its owner connects");

  // 5. A server that is not the real one, with a certificate from a root
  // the device was not given: the device's next update never reaches it.
  await server.startFront({ impostor: true });
  const puts = () => (server.log().match(/h3front: PUT/g) || []).length;
  const before = puts();
  await pause(10500);
  check((await fetch(`${room}/address?ipv4=127.0.0.2`, { method: "POST" })).ok, "the simulator takes another address");
  await pause(4000);
  check(puts() === before, `nothing reached the impostor (${puts() - before} updates)`);
  step("a server whose certificate the device's roots do not vouch for is told nothing");

  // 6. The server gone: everything else still works. The page waits a
  // moment for it, and finds the device by what it already knows.
  server.stop();
  await page.goto(`${origin}/?${query()}`);
  const started = Date.now();
  await page.click("#unlock");
  // Nothing opens by itself: the person picks the device.
  await page.click("#device0");
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  check((await counters()).tried.join(" ") === "127.0.0.1", `found where it was last (${(await counters()).tried})`);
  console.log(`    (with the server gone, unlocking to the device's page took ${((Date.now() - started) / 1000).toFixed(1)} s)`);
  step("with the server gone, the device is found as before");
} catch (error) {
  failed = true;
  console.error(`\nFAILED after ${steps.length} steps: ${error.message}\n${server.log().slice(-1500)}`);
  if (page) await page.screenshot({ path: "lookup-failure.png" }).catch(() => {});
} finally {
  await browser.close();
  site.close();
  device?.kill();
  server.stop();
}
process.exit(failed ? 1 : 0);
