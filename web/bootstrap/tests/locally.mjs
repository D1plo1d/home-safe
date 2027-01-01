// Two phones that share one vault through their devices alone, in a real Chrome: no account,
// no server. Of two devices that work together, only one has an SD card; the
// phones only ever open the other. (www/log.js, docs/protocols/vault.md)
//
//   node web/bootstrap/tests/locally.mjs <dist dir> <device-sim binary> [pictures dir]

import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator, pictures] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: node locally.mjs <dist dir> <device-sim binary> [pictures dir]");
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
const kept = mkdtempSync(join(tmpdir(), "locally-"));
const card = join(kept, "card.img");
async function startDevice(state, env = {}) {
  const child = spawn(simulator, ["--no-speaker", "--state", join(kept, state)], { env: { ...process.env, HS_APP_GROUP: "lamps", ...env }, stdio: ["ignore", "pipe", "inherit"] });
  const sim = await new Promise((resolve, reject) => {
    createInterface({ input: child.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    child.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
  });
  return { child, sim, room: `http://127.0.0.1:${sim.control_port}` };
}
const attic = await startDevice("attic");
let cellar = await startDevice("cellar", { HS_CARD: card });
const shed = await startDevice("shed");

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
let a;
let b;
let c;
const pause = (ms) => new Promise((r) => setTimeout(r, ms));
const picture = async (page, name) => { if (!pictures) return; await pause(700); await page.screenshot({ path: join(pictures, `${name}.png`), fullPage: true }); };
const link = ({ sim, room }) => `${origin}/?room=${encodeURIComponent(room)}&at=127.0.0.1:${sim.udp_port}#${sim.pairing}`;

async function phone() {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  await passkeys(context, page);
  return { context, page };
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

try {
  // 1. One phone, one device without a card.
  a = await phone();
  await a.page.goto(link(attic));
  await a.page.click("#passkey");
  await a.page.waitForSelector("#backupCode");
  const code = await a.page.textContent("#backupCode");
  await a.page.check("#savedCode");
  await a.page.click("#saved");
  await name(a.page, "attic");
  check(await visit(a.page, "attic") === "none", "a device without a card has nowhere to keep anything");
  check(!(await settings(a.page)).includes("In step"), "and nothing is said of it");
  // What a second phone starts from: it knows of one device.
  const backup = await a.page.evaluate(() => localStorage.getItem("home-secure/vault/v1"));
  step("without an SD card anywhere there is no such thing, and nobody is told of it");

  // 2. A second device, with a card, that works together with the first.
  await a.page.goto(link(cellar));
  await a.page.click("#unlock");
  await name(a.page, "cellar");
  const over = fromApp(a.page, { share: true });
  await a.page.getByRole("switch", { name: "Work together with attic" }).click();
  await a.page.getByText("attic and cellar work together now.").waitFor({ timeout: 30000 });
  await a.page.click("#done");
  await over;
  let shared;
  for (let i = 0; i < 20 && shared !== "shared"; i += 1) { if (i) await pause(3000); shared = await visit(a.page, "attic"); }
  check(shared === "shared", `through the device without a card (${shared})`);
  check((await settings(a.page)).includes("In step through your devices"), "Settings says so");
  await picture(a.page, "in-step");
  step("once a device of the group has a card, the vault is kept there by itself");

  // 3. A second phone, from the old backup file, the code and a passkey of its own.
  b = await phone();
  await b.page.goto(origin);
  await b.page.click("#restore");
  await b.page.click("#file");
  await b.page.setInputFiles("#backupFile", { name: "home-secure-backup.json", mimeType: "application/json", buffer: Buffer.from(backup) });
  await b.page.fill("#code", code);
  await b.page.click("#recover");
  await b.page.waitForSelector("#lost");
  await picture(b.page, "second-phone");
  check((await b.page.textContent("#panel")).includes("Your backup code stays the same"), "and keep the code");
  await b.page.click("#passkey");
  await b.page.waitForSelector("#device0");
  check(await names(b.page) === "attic", `it starts with what the file has (${await names(b.page)})`);
  const first = await a.page.evaluate(() => JSON.parse(localStorage.getItem("home-secure/log/v1")).id);
  check(await visit(b.page, "attic") === "shared", "the second phone shares too");
  check(await b.page.evaluate(() => JSON.parse(localStorage.getItem("home-secure/log/v1")).id) !== first, "and the vault has a new key");
  await home(b.page);
  check(await names(b.page) === "attic,cellar", `it has learned of the other device (${await names(b.page)})`);
  await b.page.locator(".devices li .open", { hasText: "cellar" }).click();
  await b.page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  step("a second phone with an old backup file learns the rest from the devices, and opens them");

  // 4. The second one sets a device up; the first gets it, and hears of the second.
  await b.page.goto(link(shed));
  await b.page.click("#unlock");
  await name(b.page, "shed");
  check(await visit(b.page, "attic") === "shared", "the second phone leaves its change");
  check(await visit(a.page, "attic") === "shared", "the first phone comes by");
  await home(a.page);
  check(await names(a.page) === "attic,cellar,shed", `the first phone has the new device (${await names(a.page)})`);
  await a.page.locator(".devices li .open", { hasText: "shed" }).click();
  await a.page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  step("the first phone comes along to the new key by itself, and has what the second one set up");

  // 5. Both change something while the other does not know, and the device with the card
  // restarts in between.
  const remove = async (page, called) => {
    await home(page);
    await page.click("#edit");
    await page.locator(".devices li", { hasText: called }).locator(".minus").click();
    await page.waitForFunction((called) => ![...document.querySelectorAll(".devices li .open")].some((b) => b.textContent.trim() === called), called);
    await pause(500);
  };
  await remove(b.page, "shed");
  check(await visit(b.page, "attic") === "shared", "the second phone leaves that it is gone");
  cellar.child.kill();
  await pause(500);
  cellar = await startDevice("cellar", { HS_CARD: card });
  for (let i = 0; i < 40; i += 1) {
    await visit(a.page, "attic");
    await home(a.page);
    if (await names(a.page) === "attic,cellar") break;
    await pause(3000);
  }
  check(await names(a.page) === "attic,cellar", `the first phone no longer has it (${await names(a.page)})`);
  step("the card outlasts a restart of its device, and what one removes is gone from the other");

  // 6. Nothing of it can be read on the card, or by a device.
  const image = readFileSync(card);
  const entries = await a.page.evaluate(() => JSON.parse(localStorage.getItem("home-secure/log/v1")).bodies);
  check(entries.length > 0, "there are entries");
  for (const secret of ["attic", "Attic Network", "correct horse battery", attic.sim.pairing, code]) {
    check(!image.includes(secret) && !entries.some((entry) => Buffer.from(entry, "base64").includes(secret)), `no ${secret.slice(0, 12)} in the clear`);
  }
  step("the card and the entries hold nothing that can be read");

  // 7. The first phone is lost. A third one comes back with the old file, which knows of no
  // other: the vault gets a new key, and the lost phone is told nothing after that.
  const vaultKey = (page) => page.evaluate(() => JSON.parse(localStorage.getItem("home-secure/log/v1")).id);
  const before = await vaultKey(a.page);
  check(before === await vaultKey(b.page), "both are in the same log");
  c = await phone();
  await c.page.goto(origin);
  await c.page.click("#restore");
  await c.page.click("#file");
  await c.page.setInputFiles("#backupFile", { name: "home-secure-backup.json", mimeType: "application/json", buffer: Buffer.from(backup) });
  await c.page.fill("#code", code);
  await c.page.click("#recover");
  await c.page.click("#lost");
  await picture(c.page, "lost-phone");
  await c.page.click("#passkey");
  await c.page.waitForSelector("#device0");
  const everything = await c.page.evaluate(() => JSON.stringify(localStorage));
  check(!everything.includes(code), "the code is not kept where it can be read");
  check(await visit(c.page, "attic") === "shared", "the third phone shares");
  check(await vaultKey(c.page) !== before && await c.page.evaluate(() => localStorage.getItem("home-secure/back")) === null, "under a new key, and the code is forgotten");
  await home(c.page);
  check(await names(c.page) === "attic,cellar", `with all there was (${await names(c.page)})`);
  check(await visit(a.page, "attic") === "left", "the lost phone is left out");
  await home(a.page);
  check((await a.page.textContent("#status")).includes("was removed with your backup code"), `and says so (${await a.page.textContent("#status")})`);
  await picture(a.page, "left-out");
  step("a lost phone: the vault goes on under a new key, and it is left out");

  // 8. The second phone came after that file was saved. The backup code had let it in, and not the
  // lost one, so it comes along by itself, with what it changed meanwhile.
  await b.page.goto(link(shed));
  await b.page.click("#unlock");
  await name(b.page, "shed");
  check(await visit(b.page, "attic") === "shared" && await vaultKey(b.page) === await vaultKey(c.page), "it is in step");
  check((await visit(c.page, "attic")) === "shared", "the third comes by");
  await home(c.page);
  check(await names(c.page) === "attic,cellar,shed", `and has what the second one set up (${await names(c.page)})`);
  await visit(a.page, "attic");
  await home(a.page);
  check(await names(a.page) === "attic,cellar", `the lost one never hears of it (${await names(a.page)})`);
  step("the others carry on by themselves, and the lost phone hears of nothing that came after");

  // 9. The lost phone is found, and comes back with the backup code.
  await settings(a.page);
  await a.page.click("#left");
  await picture(a.page, "bring-back");
  await a.page.fill("#code", code.slice(0, -1) + (code.endsWith("0") ? "1" : "0"));
  await a.page.click("#catchUp");
  await a.page.waitForSelector("#status.error");
  await a.page.fill("#code", code);
  await a.page.click("#catchUp");
  await a.page.waitForSelector("#device0");
  check(await visit(a.page, "attic") === "shared" && await vaultKey(a.page) === await vaultKey(c.page), "it is back in step");
  await home(a.page);
  check(await names(a.page) === "attic,cellar,shed", `with all there is (${await names(a.page)})`);
  for (const { page } of [b, c]) check(await visit(page, "attic") === "shared", "the others hear of it");
  step("a phone that is found again comes back with the backup code");

  // 10. One phone removes another, in Settings, with nothing but its passkey.
  const list = async (page) => { await settings(page); await page.click("#others"); await page.waitForSelector("#who .row"); return page.$$eval("#who .row", (rows) => rows.map((row) => row.textContent)); };
  check((await list(c.page)).length === 3, `all three are listed (${await list(c.page)})`);
  await picture(c.page, "phones");
  await c.page.evaluate(() => { window.asked = 0; const get = navigator.credentials.get.bind(navigator.credentials); navigator.credentials.get = (o) => { window.asked += 1; return get(o); }; });
  const earlier = await vaultKey(c.page);
  await c.page.locator("#who .link").last().click();
  check(!(await c.page.isVisible("#code")), "it takes no backup code");
  await picture(c.page, "remove");
  await c.page.click("#yes");
  await c.page.waitForFunction(() => document.querySelectorAll("#who .row").length === 2);
  check(await c.page.evaluate(() => window.asked) === 1, "but the passkey, given right then");
  await picture(c.page, "removed");
  check(await visit(c.page, "attic") === "shared" && await vaultKey(c.page) !== earlier, "the vault has a new key");
  // Whichever of the two it was: they have the same name here.
  const states = [await visit(a.page, "attic"), await visit(b.page, "attic")];
  check([...states].sort().join() === "left,shared", `one of the others is out, the other comes along (${states})`);
  const [out, still] = states[0] === "left" ? [a, b] : [b, a];
  check(await vaultKey(still.page) === await vaultKey(c.page), "by itself");
  await home(out.page);
  check((await out.page.textContent("#status")).includes("removed this one"), `the one that is out says so (${await out.page.textContent("#status")})`);
  await home(still.page);
  step("any phone removes another with its passkey, and the rest go along by themselves");

  // 11. It was somebody else who did that: the backup code outranks the phone.
  await settings(out.page);
  await out.page.click("#left");
  await picture(out.page, "not-me");
  await out.page.fill("#code", code);
  await out.page.click("#notMe");
  await out.page.waitForSelector("#yes");
  await picture(out.page, "take-back");
  await out.page.click("#yes");
  await out.page.waitForSelector("#device0");
  check(await visit(out.page, "attic") === "shared", "it is in again");
  check(await visit(c.page, "attic") === "left", "the one that removed it is out");
  check(await visit(still.page, "attic") === "shared" && await vaultKey(still.page) === await vaultKey(out.page), "and the third goes with the backup code");
  check((await list(still.page)).length === 2 && (await list(out.page)).length === 2, "two are left on both");
  step("whoever has the backup code takes the vault back from a phone that removed the others");
} catch (error) {
  failed = true;
  console.error(error);
  for (const [who, phone] of Object.entries({ a, b, c })) {
    if (!phone) continue;
    console.error(who, (await phone.page.textContent("body").catch(() => "")).replace(/\s+/g, " ").slice(0, 600));
    console.error(who, await phone.page.evaluate(() => JSON.stringify(window.homeSecure?.counters)).catch(() => ""));
    console.error(who, "left:", await phone.page.evaluate(() => localStorage.getItem("home-secure/left")).catch(() => ""));
  }
}
await browser.close();
site.close();
for (const { child } of [attic, cellar, shed]) child.kill();
console.log(failed ? "FAILED" : `${steps.length} steps passed`);
process.exit(failed ? 1 : 0);
