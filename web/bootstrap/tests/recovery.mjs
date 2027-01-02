// Somebody who has lost all their phones comes back with the QR code on a device and their backup
// code, in a real Chrome: no account, no server, no backup file. First with one device that has no SD
// card, then with two of which one has. Then a new backup code, which two groups of devices hear of.
// (www/recovery.js, docs/protocols/recovery.md)
//
//   node web/bootstrap/tests/recovery.mjs <dist dir> <device-sim binary> [pictures dir]

import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator, pictures] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: node recovery.mjs <dist dir> <device-sim binary> [pictures dir]");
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

// Each with its own simulated room, and one with a card.
const kept = mkdtempSync(join(tmpdir(), "recovery-"));
const card = join(kept, "card.img");
async function startDevice(state, env = {}) {
  const child = spawn(simulator, ["--no-speaker", "--state", join(kept, state)], { env: { ...process.env, HS_APP_GROUP: "lamps", ...env }, stdio: ["ignore", "pipe", "inherit"] });
  const sim = await new Promise((resolve, reject) => {
    createInterface({ input: child.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    child.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
  });
  return { child, sim, room: `http://127.0.0.1:${sim.control_port}` };
}
let attic = await startDevice("attic");
const cellar = await startDevice("cellar", { HS_CARD: card });
let shed = await startDevice("shed");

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
  args: ["--no-sandbox"],
});
let failed = false;
const phones = [];
const pause = (ms) => new Promise((r) => setTimeout(r, ms));
const picture = async (page, name) => { if (!pictures) return; await pause(700); await page.screenshot({ path: join(pictures, `${name}.png`), fullPage: true }); };
// The code that a device with an owner can show: without the 64 bytes that set it up.
const owned = (device) => ({ ...device, sim: { ...device.sim, pairing: Buffer.from(device.sim.pairing, "base64url").fill(0, 1, 65).toString("base64url") } });
const link = ({ sim, room }) => `${origin}/?room=${encodeURIComponent(room)}&at=127.0.0.1:${sim.udp_port}#${sim.pairing}`;

async function phone() {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  await passkeys(context, page);
  phones.push(page);
  return page;
}
async function name(page, called) {
  await page.fill("#name", called);
  if (await page.isVisible("#network")) {
    await page.fill("#network", "Attic Network");
    await page.fill("#password", "correct horse battery");
  }
  await page.click("#send");
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 60000 });
}
const home = async (page) => {
  await page.goto(origin);
  await page.click("#unlock");
  await page.waitForSelector("#panel .devices");
};
const open = async (page, called) => {
  await home(page);
  await page.locator(".devices li .open", { hasText: called }).click();
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
};
// Opens a device and waits until the vault has been shared through it.
const visit = async (page, called) => {
  await open(page, called);
  const from = Date.now();
  const state = await page.evaluate(() => window.homeSecure.locally());
  console.log(`    ${called}: ${state} after ${((Date.now() - from) / 1000).toFixed(1)} s`);
  return state;
};
const names = (page) => page.$$eval(".devices li .open", (items) => items.map((b) => b.textContent.trim()).join(","));
const fromApp = (page, message) => page.frames().find((f) => f !== page.mainFrame()).evaluate((message) => new Promise((resolve) => {
  const id = Math.random();
  addEventListener("message", (e) => { if (e.data?.id === id) resolve(e.data.error || [...e.data.response]); });
  parent.postMessage({ homeSecure: 1, id, ...message }, "*");
}), message);
const settings = async (page) => { await home(page); await page.click("#settings"); return page.textContent("#panel"); };

// What a device has of this, as it keeps it in its flash.
// Who may ask each device for what it has, in the order of the bytes after the version, whose and the key.
const waysAt = (state) => left(state).slice(2 + 2 * (32 + 32 + 2)).slice(0, 64);
const left = (state) => /^recovery (.*)$/m.exec(readFileSync(join(kept, state), "utf8"))[1];

// A new phone, with the code on `device` scanned: as far as the passkey.
async function comesBack(device, code) {
  const page = await phone();
  await page.goto(link(device));
  await page.click("#restore, #code");
  await page.fill("#code", code);
  await page.click("#go");
  await page.waitForSelector("#passkey", { timeout: 30000 });
  return page;
}

try {
  // 1. One phone and one device, without a card.
  const a = await phone();
  await a.goto(link(attic));
  await a.click("#passkey");
  await a.waitForSelector("#backupCode");
  const code = await a.textContent("#backupCode");
  await picture(a, "backup-code");
  await a.check("#savedCode");
  await a.click("#saved");
  await name(a, "attic");
  check(left("attic").length === 2, "nothing is left there yet");
  await visit(a, "attic");
  check(await a.evaluate(() => window.homeSecure.counters.recovery) === "there", "the phone has left something with the device");
  const first = left("attic");
  check(first.length > 2000, `and the device keeps it (${first.length / 2} bytes)`);
  await visit(a, "attic");
  check(left("attic") === first, "once: the same is not left again");
  check((await settings(a)).includes("scan the code on any of your devices"), "Settings says so");
  await picture(a, "settings");
  const flash = Buffer.from(first, "hex");
  for (const secret of ["attic", code, code.replaceAll("-", ""), "identity"]) check(!flash.includes(secret), `no ${secret.slice(0, 8)} in the clear`);
  step("a phone leaves what brings its person back with a device it opens, sealed and once");

  // 2. The phone is gone, and the device has restarted since. A new one is told to scan a device's code.
  attic.child.kill();
  await pause(500);
  attic = await startDevice("attic");
  const b = await phone();
  await b.goto(origin);
  await b.click("#restore");
  await b.getByText("Scan the code on any of your devices").waitFor({ timeout: 10000 });
  await picture(b, "scan");
  await b.goto(link(attic));
  await b.waitForSelector("#code");
  await b.fill("#code", "123");
  await b.click("#go");
  await b.getByText("32 letters and digits").waitFor({ timeout: 10000 });
  await b.fill("#code", `${code[0] === "0" ? "1" : "0"}${code.slice(1)}`);
  await b.click("#go");
  await b.getByText("does not know that backup code").waitFor({ timeout: 30000 });
  await picture(b, "wrong-code");
  await b.fill("#code", code.toLowerCase());
  await b.click("#go");
  await b.waitForSelector("#passkey", { timeout: 30000 });
  await picture(b, "passkey");
  check(!(await b.evaluate(() => JSON.stringify(localStorage))).includes(code), "the code is not kept where it can be read");
  await b.click("#passkey");
  await b.waitForSelector("#device0");
  check(await names(b) === "attic", `the device is in the list, by its name (${await names(b)})`);
  await b.click("#device0 .open, #device0");
  await b.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  await b.evaluate(() => window.homeSecure.locally());
  step("with a device's code and the backup code a new phone is let in again, with nothing else");

  // 3. Two devices that work together, one with a card.
  await b.goto(link(cellar));
  await b.click("#unlock");
  await name(b, "cellar");
  const over = fromApp(b, { share: true });
  await b.getByRole("switch", { name: "Work together with attic" }).click();
  await b.getByText("attic and cellar work together now.").waitFor({ timeout: 30000 });
  await b.click("#done");
  await over;
  let shared;
  for (let i = 0; i < 20 && shared !== "shared"; i += 1) { if (i) await pause(3000); shared = await visit(b, "attic"); }
  check(shared === "shared", `the vault is kept on the card (${shared})`);
  const second = left("attic");
  check(second !== first, "what is left says that the device is in a fleet now");

  // That phone is lost too. The third knows both from what either of them has, and the rest from the log.
  const c = await comesBack(attic, code);
  await c.click("#passkey");
  await c.waitForSelector("#device0");
  check(await names(c) === "attic,cellar", `both devices at once (${await names(c)})`);
  check(await visit(c, "attic") === "shared", "the third phone shares the vault");
  check(left("attic") !== second, "the vault has a new key since, and that is left there");
  await home(c);
  check((await c.textContent("#status")).includes("If you have lost a phone, remove it in Settings"), `and says that there are other phones (${await c.textContent("#status")})`);
  await picture(c, "others");
  await settings(c);
  await home(c);
  check(!(await c.textContent("#status")).includes("If you have lost"), "until they have looked there");
  await c.locator(".devices li .open", { hasText: "cellar" }).click();
  await c.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  await c.evaluate(() => window.homeSecure.locally());
  check(left("cellar").length > 2000, "each device has its own");
  step("where a device has a card, everything else comes back as well");

  // 4. Once more, from the other device, after the vault got a new key.
  // This time by the code that it can show though it has an owner.
  const d = await comesBack(owned(cellar), code);
  await d.click("#passkey");
  await d.waitForSelector("#device0");
  check(await names(d) === "attic,cellar", `both (${await names(d)})`);
  check(await visit(d, "cellar") === "shared", "it is in the vault's log as it is now");
  await home(d);
  check(await names(d) === "attic,cellar", `and has each once (${await names(d)})`);
  // The one before is still in, and hears of this one.
  check(await visit(c, "attic") === "shared", "the third phone goes along");
  step("any of the devices will do, also after the vault got a new key");

  // 5. A device that is not there.
  const e = await phone();
  await e.goto(link({ ...attic, sim: { ...attic.sim, udp_port: 9 } }));
  await e.click("#restore");
  await e.fill("#code", code);
  await e.click("#go");
  await e.waitForSelector("#again", { timeout: 60000 });
  await picture(e, "not-found");
  await e.click("#back");
  check(await e.inputValue("#code") === code, "the code need not be typed again");
  await e.click("#file");
  await e.waitForSelector("#backupFile");
  step("a device that cannot be found: what to do, and a backup file as the other way");

  // 6. That code sets nothing up.
  await d.goto(link(owned(shed)));
  await d.click("#unlock");
  await d.getByText("That device has an owner already").waitFor({ timeout: 10000 });
  await d.goto(link(shed));
  await d.click("#unlock");
  await name(d, "shed");
  await visit(d, "shed");
  check(left("shed").length > 2000, "it has its own");
  step("the code of a device with an owner sets nothing up");

  // 7. A new backup code, while a device of its own cannot be reached.
  check(await visit(c, "attic") === "shared", "the other phone is in step");
  shed.child.kill();
  const old = waysAt("attic");
  check(waysAt("cellar") === old && waysAt("shed") === old, "all take the one code");
  await settings(d);
  await d.click("#newCode");
  await picture(d, "new-code");
  await d.click("#yes");
  await d.waitForSelector("#backupCode");
  const newer = await d.textContent("#backupCode");
  await d.check("#savedCode");
  await d.click("#saved");
  await d.getByText("Takes only the new one").waitFor({ timeout: 60000 });
  await picture(d, "telling");
  await d.waitForSelector("#again", { timeout: 120000 });
  await picture(d, "told");
  check((await d.$$eval("#groups b", (all) => all.map((b) => b.textContent).join("|"))) === "attic and cellar|shed", "by group");
  check((await d.$$eval("#groups small", (all) => all.map((b) => b.textContent).join("|"))) === "Takes only the new one|Could not be reached. Still takes the old one", "how each is");
  for (let i = 0; i < 20 && (waysAt("attic") === old || waysAt("cellar") === old); i += 1) await pause(1000);
  check(waysAt("attic") !== old && waysAt("cellar") === waysAt("attic"), "one of the two was told, and both know");
  check(waysAt("shed") === old, "the one that is off does not");
  await d.click("#done");
  await d.waitForSelector("#stale");
  check((await d.textContent("#stale")).includes("shed"), "Settings says which");
  await picture(d, "settings-after");
  await home(d);
  check((await d.textContent("#status")).includes("Your old backup code still works with shed"), `and so does the list (${await d.textContent("#status")})`);
  await picture(d, "list-after");
  step("a new backup code reaches a whole group by one device, and the app says where the old one still works");

  // The old one is of no use where that is so.
  const f = await phone();
  await f.goto(link(owned(cellar)));
  await f.fill("#code", code);
  await f.click("#go");
  await f.getByText("does not know that backup code").waitFor({ timeout: 30000 });
  await f.fill("#code", newer);
  await f.click("#go");
  await f.waitForSelector("#passkey", { timeout: 30000 });
  step("with the old code nobody gets in there any more, and with the new one they do");

  // 8. The last one is back.
  shed = await startDevice("shed");
  await settings(d);
  await d.click("#stale");
  await d.getByText("Takes only the new one").waitFor({ timeout: 60000 });
  check(waysAt("shed") !== old, "it has heard");
  await d.click("#done");
  check(!await d.$("#stale"), "nothing left to say");
  await home(d);
  check(!(await d.textContent("#status")).includes("old backup code"), "on the list neither");
  step("once the last device has heard, nothing more is said");

  // 9. The other phone, which has the vault from before.
  await visit(c, "cellar");
  check(waysAt("cellar") !== old, "it does not bring the old code back");
  await home(c);
  check((await c.textContent("#status")).includes("Another of your phones or computers made a new backup code"), `it says why it is not in step (${await c.textContent("#status")})`);
  await settings(c);
  await c.click("#left");
  await picture(c, "catch-up");
  await c.fill("#code", code);
  await c.click("#catchUp");
  await c.getByText("That is not your new backup code").waitFor({ timeout: 30000 });
  await c.fill("#code", newer);
  await c.click("#catchUp");
  await c.getByText("This one is back in step").waitFor({ timeout: 60000 });
  // The third one, which was added since, may have got here already.
  const listed = (await names(c)).split(",");
  check(new Set(listed).size === listed.length && ["attic", "cellar"].every((name) => listed.includes(name)), `with each once (${listed})`);
  check(await visit(c, "cellar") === "shared", "and shares the vault");
  check(await visit(d, "attic") === "shared", "as does the one that made the new code");
  check(await visit(c, "attic") === "shared", "still");
  await home(c);
  check(!(await c.textContent("#status")).includes("made a new backup code"), "nothing to say any more");
  check((await names(c)).split(",").sort().join() === "attic,cellar,shed", `and it has what was added since (${await names(c)})`);
  step("the person's other phone comes along with the new code");

  console.log(`\nAll ${steps.length} steps passed.`);
} catch (error) {
  failed = true;
  console.log(`FAILED after "${steps.at(-1) || "nothing"}": ${error.stack || error}`);
  for (const [i, page] of phones.entries()) {
    console.log(`    phone ${i}: ${(await page.textContent("#panel").catch(() => "")).replace(/\s+/g, " ").slice(0, 300)} | ${await page.evaluate(() => JSON.stringify(window.homeSecure?.counters)).catch(() => "")}`);
  }
} finally {
  await browser.close();
  site.close();
  for (const { child } of [attic, cellar, shed]) child.kill();
}
process.exit(failed ? 1 : 0);
