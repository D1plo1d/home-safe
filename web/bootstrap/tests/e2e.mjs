// End to end, in a real Chrome: the single-page app against a simulated
// device (the real device core on a host).
//
//   node web/bootstrap/tests/e2e.mjs <dist dir> <device-sim binary>
//
// What is real: Chrome, its WebTransport and passkey code (with a virtual
// authenticator), the page, the WebAssembly module, the device core and
// the QUIC stack. What is simulated: the room the sound travels through,
// and the device's Wi-Fi.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: e2e.mjs <dist dir> <device-sim binary>");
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
// Waits a few seconds for something that takes a moment to become true.
const soon = async (condition, what) => {
  for (let tries = 0; !(await condition()); tries += 1) {
    check(tries < 50, what);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
};

// The device.
const device = spawn(simulator, { stdio: ["ignore", "pipe", "inherit"] });
const sim = await new Promise((resolve, reject) => {
  createInterface({ input: device.stdout }).once("line", (line) => resolve(JSON.parse(line)));
  device.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
});
const room = `http://127.0.0.1:${sim.control_port}`;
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

const browser = await chromium.launch({
  executablePath: process.env.CHROME || "/usr/bin/google-chrome",
  args: ["--no-sandbox", ...(process.env.NETLOG ? [`--log-net-log=${process.env.NETLOG}`] : [])],
});
let failed = false;
let page;
try {
  const context = await browser.newContext();
  page = await context.newPage();
  page.on("console", (m) => { if (m.type() === "error") console.log(`    page error: ${m.text()}`); });
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));

  await passkeys(context, page);
  console.log(`Chrome ${browser.version()}\n`);

  // 1. Scan the QR code: the page opens with the pairing code in the fragment.
  await page.goto(`${origin}/?room=${encodeURIComponent(room)}&at=127.0.0.1:${sim.udp_port}#${sim.pairing}`);
  await page.waitForSelector("#passkey");
  check(!page.url().includes(sim.pairing), "the pairing code is removed from the address bar");
  step("the page loads and takes the pairing code out of the address bar");

  // 2. Lock the vault with a passkey. The page shows a backup code and
  // will not go on until the user says it is saved.
  await page.click("#passkey");
  await page.waitForSelector("#backupCode");
  const backupCode = await page.textContent("#backupCode");
  check(/^([0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}$/.test(backupCode), `a backup code is shown (${backupCode.length} characters)`);
  await page.click("#saved");
  await page.waitForSelector("#status.error");
  check(await page.$("#network") === null, "no way on without confirming the code is saved");
  const [download] = await Promise.all([page.waitForEvent("download"), page.click("#download")]);
  const downloaded = readFileSync(await download.path(), "utf8");
  check(download.suggestedFilename() === "home-secure-backup.json" && JSON.parse(downloaded).backup, "a backup file can be saved");
  check(!downloaded.includes(backupCode) && !downloaded.includes(backupCode.replaceAll("-", "")), "the backup file does not contain the code");
  await page.check("#savedCode");
  await page.click("#saved");
  await page.waitForSelector("#network");
  step("a passkey with key derivation creates the vault, and the backup code must be saved to go on");

  // 3. Send the Wi-Fi details by sound; the device joins and answers.
  check((await deviceState()).owned === false, "the device starts without an owner");
  await page.fill("#network", "Attic Network");
  await page.fill("#password", "correct horse battery");
  await page.fill("#name", "greenhouse-1");
  await page.click("#send");

  // 4. The page connects, authenticates, fetches the device's app and runs it.
  const app = page.frameLocator("#app");
  await app.locator("#switch", { hasText: "Off" }).waitFor({ timeout: 30000 });
  let state = await deviceState();
  check(state.owned && state.users === 1 && state.hostname === "greenhouse-1", "the device is provisioned");
  check(state.connections === 1, "one connection is open");
  step("the request crosses the simulated room and the device joins and answers");
  step("WebTransport with pinned hashes, then the inner handshake");
  check(await app.locator("#name").textContent() === "greenhouse-1", "the app shows the device's name");
  check(await page.evaluate(() => window.homeSecure.counters.appDownloads) === 1, "the app was downloaded once");
  step("the device's app is downloaded, checked against its hash and run");

  // 5. A command from the app reaches the device.
  await app.locator("#switch").click();
  await app.locator("#switch", { hasText: "On" }).waitFor();
  check((await deviceState()).output === true, "the device's output is on");
  step("a tap in the app switches the device's output on");

  // 6. A change made at the device reaches the app.
  await fetch(`${room}/button`, { method: "POST" });
  await app.locator("#switch", { hasText: "Off" }).waitFor();
  step("pressing the device's button updates the app (datagram event)");

  // 6b. The page keeps a large file for the app, and puts a label on paper or into a file.
  const lend = (message) => app.locator("body").evaluate((_, message) => new Promise((done) => {
    const id = Math.random() + 1;
    const heard = (e) => { if (e.data?.id !== id) return; removeEventListener("message", heard); done(e.data.error ? `error: ${e.data.error}` : e.data.response && [...e.data.response].slice(0, 9)); };
    addEventListener("message", heard);
    for (const key of ["keep", "picture"]) if (message[key]) message[key] = Uint8Array.from(message[key]);
    parent.postMessage({ homeSecure: 1, id, ...message }, "*");
  }), message);
  const file = Uint8Array.from({ length: 5000 }, (_, i) => i * 7), named = createHash("sha256").update(file).digest("hex");
  check(await lend({ kept: named }) === null, "nothing is kept yet");
  await lend({ keep: [...file] });
  check(String(await lend({ kept: named })) === String([...file.slice(0, 9)]), "a file that was kept comes back");
  check(/^error/.test(await lend({ kept: "../app" })), "by its hash and nothing else");
  // Somebody has changed what is there.
  await page.evaluate(async (name) => (await caches.open("home-secure-kept")).put(`/kept/${name}`, new Response("no")), named);
  check(await lend({ kept: named }) === null, "and only if it is what it should be");
  for (let i = 0; i < 14; i += 1) await lend({ keep: [i, 1, 2] });
  check(await page.evaluate(async () => (await (await caches.open("home-secure-kept")).keys()).length) === 12, "the oldest make room");
  const png = [...Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAAAAAA6fptVAAAACklEQVR4nGNgAAAAAgABSK+kcQAAAABJRU5ErkJggg==", "base64")];
  await page.evaluate(() => { window.printed = 0; window.print = () => { window.printed += 1; }; });
  const label = { picture: png, name: "Roll K7QM/../x", width: 62, height: 29 };
  await app.locator("#name").click();
  check(!/^error/.test(await lend({ ...label, how: "print" })), "a label is printed");
  check(await page.evaluate(() => window.printed) === 1, "in the browser's own way");
  const paper = (await page.pdf({ preferCSSPageSize: true, printBackground: true })).toString("latin1");
  const box = /MediaBox \[0 0 ([\d.]+) ([\d.]+)\]/.exec(paper).slice(1).map((v) => Math.round((v / 72) * 25.4));
  check(String(box) === "62,29" && paper.match(/\/Type \/Page\b/g).length === 1, `on one page of its size (${box})`);
  await app.locator("#name").click();
  const [saved] = await Promise.all([page.waitForEvent("download"), lend({ ...label, how: "save" })]);
  check(saved.suggestedFilename() === "Roll K7QMx.png", `or saved (${saved.suggestedFilename()})`);
  check(/^error/.test(await lend({ ...label, picture: [60, 104, 49], how: "print" })), "nothing but a picture");
  await app.locator("#name").click();
  const settings = { picture: [...Buffer.from("[service::connect]\nport = 1\n")], name: "prusa_printer_settings", how: "save" };
  const [ini] = await Promise.all([page.waitForEvent("download"), lend(settings)]);
  check(ini.suggestedFilename() === "prusa_printer_settings.ini", `settings for a USB stick are saved (${ini.suggestedFilename()})`);
  await app.locator("#name").click();
  const [table] = await Promise.all([page.waitForEvent("download"), lend({ picture: [...Buffer.from("#time,accel_x\n0.5,-1.25\n0.6,1.5e+03\n")], name: "raw_data_x_1", how: "save" })]);
  check(table.suggestedFilename() === "raw_data_x_1.csv", `and a table of numbers (${table.suggestedFilename()})`);
  for (const other of ["#!/bin/sh\n", "[a]\n\u0007", "MZ", "a,b\n1,=cmd()\n", "a,b\n1,c\n", "A1\n1\n"]) check(/^error/.test(await lend({ ...settings, picture: [...Buffer.from(other)] })), "and nothing that somebody could run");
  check(await app.locator("#switch").isVisible(), "and the app is still there");
  step("the page keeps large files for the app, and prints or saves a label for it");

  // 7. Nothing readable is left in storage.
  const stored = await page.evaluate(() => JSON.stringify(Object.entries(localStorage)));
  for (const secret of [sim.pairing, "Attic Network", "correct horse battery", "greenhouse-1", backupCode, backupCode.replaceAll("-", "")]) {
    check(!stored.includes(secret), `storage does not contain ${JSON.stringify(secret)} in the clear`);
  }
  check(stored.includes("home-secure/vault/v1"), "the vault is stored");
  step("what the page stores is encrypted");

  // 8. Come back later: unlock, reconnect, and run the app from the cache.
  await page.goto(`${origin}/`);
  // The page that was open has gone, and Chrome keeps the connection under
  // it for a while. The device does not wait for that: it may have room
  // for one connection only, and the person is about to want it back.
  await soon(async () => (await deviceState()).connections === 0, "the device lets go of a connection whose page has left");
  await page.click("#unlock");
  // Nothing opens by itself: the person picks the device.
  await page.click("#device0");
  await app.locator("#switch", { hasText: "Off" }).waitFor({ timeout: 30000 });
  check(await page.evaluate(() => window.homeSecure.counters.appDownloads) === 0, "the app came from the cache");
  await app.locator("#switch").click();
  await app.locator("#switch", { hasText: "On" }).waitFor();
  check((await deviceState()).output === true, "the device's output is on again");
  step("leaving the page frees the device's connection; after a reload the passkey unlocks the vault and the cached app runs");

  // 9. Someone else with the QR code, but not enrolled, gets nowhere.
  const stranger = await browser.newContext();
  const other = await stranger.newPage();
  await passkeys(stranger, other);
  await other.goto(`${origin}/?room=${encodeURIComponent(room)}#${sim.pairing}`);
  await other.click("#passkey");
  await other.waitForSelector("#backupCode");
  await other.check("#savedCode");
  await other.click("#saved");
  await other.waitForSelector("#network");
  await other.fill("#network", "Evil Network");
  await other.fill("#password", "password123");
  await other.fill("#name", "mine-now");
  // An owned device is not listening at all: it says nothing, and nothing
  // by the name the stranger chose appears on the network. The app asks
  // what the device's light is doing, and the honest answer (steady green:
  // it is somebody's, and online) leads nowhere.
  await other.click("#send");
  await other.waitForSelector("#light0", { timeout: 30000 });
  check((await other.textContent("h1")).includes("What is its light doing?"), "the app asks about the light");
  check((await deviceState()).light === "online", "the owned device's light is steady");
  await other.locator(".lights button", { hasText: "Green: flickering or steady" }).click();
  await other.waitForSelector("#act");
  check((await other.textContent("h1")).includes("cannot find it"), "advice for a green light");
  // Even put back into listening mode by its button, it refuses a new owner,
  // and its light says so; the app explains that light.
  await fetch(`${room}/listen`, { method: "POST" });
  await other.click("#back");
  await other.click("#light0");
  await other.click("#act");
  await other.waitForSelector("#light0", { timeout: 30000 });
  check((await deviceState()).light === "not-for-this-device", `the light says it was not for this device (${(await deviceState()).light})`);
  await other.locator(".lights button", { hasText: "two short" }).click();
  await other.waitForSelector("#act");
  const refusal = await other.textContent("#panel");
  check(refusal.includes("already belongs to someone"), `the stranger is told the device may be owned (got ${JSON.stringify(refusal)})`);
  state = await deviceState();
  check(state.users === 1 && state.hostname === "greenhouse-1", "the device is unchanged");
  step("a second person with the QR code cannot take the device over");

  // 10. The phone is lost. On a new one, with a backup file saved after the
  // device was added and the backup code, the user is back: same identity,
  // same devices, no need to touch the device.
  const backupFile = await page.evaluate(() => localStorage.getItem("home-secure/vault/v1"));
  const replacement = await browser.newContext();
  const phone = await replacement.newPage();
  await passkeys(replacement, phone);
  await phone.goto(`${origin}/`);
  await phone.click("#restore");
  await phone.click("#file");
  const asFile = (contents) => ({ name: "home-secure-backup.json", mimeType: "application/json", buffer: Buffer.from(contents) });
  await phone.setInputFiles("#backupFile", asFile(backupFile));
  // A wrong code opens nothing and stores nothing.
  const wrongCode = backupCode.slice(0, -1) + (backupCode.endsWith("0") ? "1" : "0");
  await phone.fill("#code", wrongCode);
  await phone.click("#recover");
  await phone.waitForSelector("#status.error");
  check((await phone.textContent("#status")).includes("not this vault's backup code"), "a wrong backup code is refused");
  check(await phone.evaluate(() => localStorage.length) === 0, "nothing is stored until the backup opens");
  // The right code, typed the way people type: lower case, with spaces.
  await phone.fill("#code", backupCode.toLowerCase().replaceAll("-", " "));
  await phone.click("#recover");
  await phone.click("#lost");
  check((await phone.textContent("#panel")).includes("Your backup code stays the same"), "the code stays the same");
  await phone.click("#passkey");
  await phone.click("#device0");
  const restored = phone.frameLocator("#app");
  await restored.locator("#switch", { hasText: "On" }).waitFor({ timeout: 30000 });
  await restored.locator("#switch").click();
  await restored.locator("#switch", { hasText: "Off" }).waitFor();
  check((await deviceState()).output === false, "the restored phone controls the device");
  check((await deviceState()).users === 1, "the device still has one user: the same identity");
  // The same code opens what the new phone stores: there is nothing new to write down.
  const again = await phone.evaluate(() => localStorage.getItem("home-secure/vault/v1"));
  check(!again.includes(backupCode) && !(await phone.evaluate(() => JSON.stringify(localStorage))).includes(backupCode), "the code is nowhere to be read");
  const third = await (await browser.newContext()).newPage();
  await third.goto(`${origin}/`);
  await third.click("#restore");
  await third.click("#file");
  await third.setInputFiles("#backupFile", asFile(again));
  await third.fill("#code", backupCode);
  await third.click("#recover");
  await third.waitForSelector("#passkey");
  step("a lost phone: a backup file and the backup code restore identity and devices on a new one");

  // 11. Below the page: what the device does for a connection that has
  // not authenticated. The hashes are computed here with the same module.
  const wasm = (await WebAssembly.instantiate(readFileSync(join(dist, "hs_bootstrap.wasm")), {})).instance.exports;
  const input = Buffer.concat([Buffer.alloc(4), Buffer.alloc(4), Buffer.from(sim.pairing)]);
  input.writeUInt32BE(Math.floor(Date.now() / 1000), 4);
  const at = wasm.hs_input(input.length);
  new Uint8Array(wasm.memory.buffer, at, input.length).set(input);
  check(wasm.hs_call(3) === 96, "the module computes three hashes");
  const hashes = Array.from(new Uint8Array(wasm.memory.buffer, wasm.hs_output(), 96));
  const raw = await other.evaluate(async ({ port, hashes }) => {
    const pin = (bytes) => ({ serverCertificateHashes: [{ algorithm: "sha-256", value: Uint8Array.from(bytes) }] });
    const url = `https://127.0.0.1:${port}/`;
    const out = {};
    // A hash that is not the device's certificate.
    out.wrongHash = await new WebTransport(url, pin(hashes.slice(0, 32).map((b) => b ^ 1))).ready.then(() => "connected", () => "refused");
    // The right hash, and then no handshake.
    const transport = new WebTransport(url, pin(hashes.slice(32, 64)));
    await transport.ready;
    const exchange = async (bytes) => {
      const stream = await transport.createBidirectionalStream();
      const writer = stream.writable.getWriter();
      writer.write(Uint8Array.from(bytes)).catch(() => {});
      writer.close().catch(() => {});
      const reader = stream.readable.getReader();
      let received = 0;
      try {
        for (;;) {
          const { value, done } = await reader.read();
          if (done) return `closed after ${received} bytes`;
          received += value.length;
        }
      } catch { return `reset after ${received} bytes`; }
    };
    out.identity = await exchange([2]);
    // A request on a record stream, as the app would send it, unencrypted.
    out.request = await exchange([1, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 1, 3, ...new Array(16).fill(0)]);
    out.unknown = await exchange([9, 9, 9]);
    transport.close();
    return out;
  }, { port: sim.udp_port, hashes });
  check(raw.wrongHash === "refused", `Chrome refuses a certificate whose hash is not pinned (${raw.wrongHash})`);
  check(raw.identity === "closed after 1184 bytes", `anyone may read the public identity key (${raw.identity})`);
  check(raw.request === "reset after 0 bytes", `a request without a session gets nothing (${raw.request})`);
  check(raw.unknown === "reset after 0 bytes", `an unknown stream gets nothing (${raw.unknown})`);
  check((await deviceState()).output === false, "the device's output is untouched");
  step("without the handshake, a connection gets the public key and nothing else");

  // 12. The address book. The network gives the device a second address;
  // the page hears of it the next time it connects, at the address it
  // already knew. Then the first address stops working, and the page finds
  // the device at the one it was told about.
  const book = async () => {
    await page.goto(`${origin}/`);
    await page.click("#unlock");
    // Nothing opens by itself: the person picks the device.
    await page.click("#device0");
    await app.locator("#switch").waitFor({ timeout: 30000 });
    await page.waitForFunction(() => window.homeSecure.counters.reachedAt);
    return page.evaluate(() => window.homeSecure.counters);
  };
  check((await fetch(`${room}/address?ipv4=127.0.0.2`, { method: "POST" })).ok, "the simulator takes a second address");
  let known = await book();
  check(known.reachedAt === `127.0.0.1:${sim.udp_port}`, `reached where it was before (${known.reachedAt})`);
  check(known.addresses === 3, `the book holds where it was reached, its new address and its name (${known.addresses})`);
  check((await fetch(`${room}/address?drop=127.0.0.1`, { method: "POST" })).ok, "the simulator gives up its first address");
  known = await book();
  check(known.reachedAt === `127.0.0.2:${sim.udp_port}`, `reached at the address the device reported (${known.reachedAt})`);
  check(known.addresses === 2, `the address it no longer reports is forgotten (${known.addresses})`);
  const was = (await deviceState()).output;
  await app.locator("#switch").click();
  await app.locator("#switch", { hasText: was ? "Off" : "On" }).waitFor();
  check((await deviceState()).output === !was, "the device answers at its new address");
  check(!(await page.evaluate(() => JSON.stringify(Object.entries(localStorage)))).includes("127.0.0."), "addresses are stored encrypted");
  step("the device says where it is, and the page finds it there when the address it knew stops working");

  // 13. There is no lesser mode. A browser without passkeys is turned
  // away, and nothing asks anyone to make up a passphrase.
  const old = await (await browser.newContext()).newPage();
  await old.addInitScript(() => { delete window.PublicKeyCredential; });
  await old.goto(`${origin}/#${sim.pairing}`);
  await old.waitForSelector("h1");
  check((await old.textContent("h1")) === "This browser can't be used", "a browser without passkeys is told it cannot be used");
  check((await old.locator("button:visible, input:visible").count()) === 0, "and is offered nothing to do");
  const fresh = await (await browser.newContext()).newPage();
  await fresh.goto(`${origin}/#${sim.pairing}`);
  await fresh.waitForSelector("#passkey");
  check((await fresh.locator("input").count()) === 0 && !(await fresh.textContent("#panel")).toLowerCase().includes("passphrase"),
    "setting up offers a passkey and no passphrase");
  // A vault from when there were passphrases opens with its backup code.
  const before = await (await browser.newContext()).newPage();
  await before.addInitScript(() => localStorage.setItem("home-secure/vault/v1",
    JSON.stringify({ kind: "passphrase", salt: "", wrapped: {}, backup: { salt: "" }, iv: "", data: "" })));
  await before.goto(`${origin}/`);
  await before.waitForSelector("#code");
  check((await before.textContent("#panel")).includes("no longer supported"), "an old passphrase vault is sent to its backup code");
  step("no passphrase anywhere: passkeys or nothing, and old passphrase vaults open with their backup code");
} catch (error) {
  failed = true;
  console.error(`\nFAILED after ${steps.length} steps: ${error.message}`);
  const status = await page?.textContent("#status").catch(() => null);
  const panel = await page?.textContent("#panel").catch(() => null);
  console.error(`the page says: ${JSON.stringify(status)}; it shows: ${JSON.stringify(panel)}`);
} finally {
  await browser.close();
  site.close();
  device.kill();
}
process.exit(failed ? 1 : 0);
