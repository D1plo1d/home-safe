
// Two phones sharing one list of devices through the person's account, in
// a real Chrome: the second phone takes the vault from the account with the
// backup code and a passkey of its own, both edit the list (one of them
// offline), and both end up with the same list. The lookup server is run
// locally by wrangler (needs `npm ci` in services/lookup, and aioquic).
//
//   node web/bootstrap/tests/sync.mjs <dist dir> <device-sim binary>

import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { createServer } from "node:net";

const [dist, simulator] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: node sync.mjs <dist dir> <device-sim binary>");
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

// Two devices, each with its own simulated room.
async function startDevice() {
  const child = spawn(simulator, ["--no-speaker"], { stdio: ["ignore", "pipe", "inherit"] });
  const sim = await new Promise((resolve, reject) => {
    createInterface({ input: child.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    child.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
  });
  const room = `http://127.0.0.1:${sim.control_port}`;
  return { child, sim, room, state: async () => (await fetch(`${room}/state`)).json() };
}
const devices = [await startDevice(), await startDevice()];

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
const { startServer } = await import(new URL("../../../services/lookup/test/lookup.mjs", import.meta.url));
const lookupPort = await new Promise((resolve) => {
  const probe = createServer().listen(0, "127.0.0.1", () => { const { port } = probe.address(); probe.close(() => resolve(port)); });
});
const server = await startServer(lookupPort, origin);
const query = `lookup=${encodeURIComponent(server.base)}`;

let failed = false;
let a;
let b;
const pause = (ms) => new Promise((r) => setTimeout(r, ms));
const link = ({ sim, room }) => `${origin}/?${query}&room=${encodeURIComponent(room)}&at=127.0.0.1:${sim.udp_port}#${sim.pairing}`;
const names = (page) => page.$$eval(".devices li .open", (items) => items.map((b) => b.textContent.trim()).join(","));

async function phone() {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  await passkeys(context, page);
  return { context, page };
}
async function setUp(page, device, name) {
  await page.goto(link(device));
  await page.waitForSelector("#unlock, #name");
  if (await page.isVisible("#unlock")) await page.click("#unlock");
  await page.fill("#name", name);
  // Asked once: after that the page has them.
  if (await page.isVisible("#network")) {
    await page.fill("#network", "Attic Network");
    await page.fill("#password", "correct horse battery");
  }
  await page.click("#send");
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 60000 });
}
async function signIn(phone) {
  const [popup] = await Promise.all([phone.context.waitForEvent("page"), phone.page.click('[data-sign-in="dev"]')]);
  await popup.waitForEvent("close", { timeout: 10000 }).catch(() => {});
}
const home = async (page) => {
  await page.goto(`${origin}/?${query}`);
  await page.click("#unlock");
  await page.waitForSelector("#panel .devices");
};

try {
  // 1. The first phone sets two devices up and signs in: its vault goes to
  // the account.
  a = await phone();
  await a.page.goto(link(devices[0]));
  await a.page.click("#passkey");
  await a.page.waitForSelector("#backupCode");
  const code = await a.page.textContent("#backupCode");
  await a.page.check("#savedCode");
  await a.page.click("#saved");
  await a.page.waitForSelector("#network");
  await setUp(a.page, devices[0], "attic");
  await setUp(a.page, devices[1], "garage");
  await home(a.page);
  // The account is in Settings, behind the gear.
  await a.page.click("#settings");
  await a.page.waitForSelector('[data-sign-in="dev"]');
  await signIn(a);
  await a.page.waitForSelector("#finding .note >> text=Signed in", { timeout: 10000 });
  await a.page.click("#done");
  check(await a.page.evaluate(() => window.homeSecure.sync()) === "shared", "the first phone's vault is shared");
  step("a signed-in phone shares its vault through the account");

  // 2. A second phone takes it from the account: sign in, the backup code,
  // a passkey of its own. It is the same person to the devices.
  b = await phone();
  await b.page.goto(`${origin}/?${query}`);
  await b.page.click("#fromAccount");
  const [popup] = await Promise.all([b.context.waitForEvent("page"), b.page.click("#with-dev")]);
  await popup.waitForEvent("close", { timeout: 10000 }).catch(() => {});
  // It offers to be let in by scanning first (join.mjs).
  await b.page.click("#useCode");
  await b.page.waitForSelector("#code");
  await b.page.fill("#code", "AAAA-BBBB");
  await b.page.click("#join");
  await b.page.waitForSelector("#status.error");
  await b.page.fill("#code", code);
  await b.page.click("#join");
  await b.page.waitForSelector("#device1");
  check(await names(b.page) === "attic,garage", `the second phone has both devices (${await names(b.page)})`);
  await b.page.click("#device1");
  await b.page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  // Its own passkey opens it after a reload, and the first phone's still
  // opens the first phone's.
  await home(b.page);
  check(await names(b.page) === "attic,garage", "after a reload, with its own passkey");
  await home(a.page);
  check(await a.page.evaluate(() => window.homeSecure.sync()) === "shared", "the first phone still shares");
  step("another phone takes the devices from the account with the backup code and a passkey of its own, and is let in");

  // 3. Both change the list, the second offline: once it is back, both
  // have both changes.
  await b.context.setOffline(true);
  await b.page.click("#edit");
  await b.page.focus("#handle1");
  await b.page.keyboard.press("ArrowUp");
  await b.page.click("#edit");
  check(await names(b.page) === "garage,attic", "offline, the second phone's change is made at once");
  await home(a.page);
  await a.page.click("#edit");
  await a.page.click("#minus0");
  await a.page.waitForFunction(() => document.querySelectorAll(".devices li").length === 1);
  await a.page.click("#edit");
  check(await a.page.evaluate(() => window.homeSecure.sync()) === "shared", "the first phone's change is shared");
  // Still offline: kept across a reload.
  await b.page.reload();
  await b.page.click("#unlock");
  await b.page.waitForSelector("#panel .devices");
  check(await names(b.page) === "garage,attic", "and kept on the phone while it is offline");
  await b.context.setOffline(false);
  check(await b.page.evaluate(() => window.homeSecure.sync()) === "shared", "back online, the second phone shares");
  await b.page.waitForFunction(() => document.querySelectorAll(".devices li").length === 1, null, { timeout: 5000 });
  check(await names(b.page) === "garage", `the second phone has the first's removal (${await names(b.page)})`);
  check(await a.page.evaluate(() => window.homeSecure.sync()) === "shared", "and the first fetches again");
  await home(a.page);
  check(await names(a.page) === "garage", `and the first phone has the same list (${await names(a.page)})`);
  step("changes made on two phones, one offline, end up on both");

  // The Wi-Fi for new devices goes along, and so does forgetting it.
  const wifi = (page) => page.evaluate(() => window.homeSecure.homeWifi()?.network ?? null);
  check(await wifi(b.page) === "Attic Network", "the second phone knows the Wi-Fi the first gave");
  await a.page.click("#settings");
  await a.page.click("#forget");
  await a.page.waitForFunction(() => document.querySelector("#forget").textContent === "Undo");
  check(await a.page.evaluate(() => window.homeSecure.sync()) === "shared", "shared");
  check(await b.page.evaluate(() => window.homeSecure.sync()) === "shared", "fetched");
  check(await wifi(b.page) === null, "forgotten on both");
  await home(b.page);
  check(await wifi(b.page) === null, "and after a reload");
  await home(a.page);
  step("the Wi-Fi for new devices is shared, and forgotten on both when it is on one");

  // 4. A phone set up on its own (another vault, another identity) that
  // signs in to the same account leaves the account's copy alone.
  const c = await phone();
  await c.page.goto(link(devices[1]));
  await c.page.click("#passkey");
  await c.page.waitForSelector("#backupCode");
  await c.page.check("#savedCode");
  await c.page.click("#saved");
  await c.page.waitForSelector('[data-sign-in="dev"]', { timeout: 10000 });
  await signIn(c);
  check(await c.page.evaluate(() => window.homeSecure.sync()) === "other", "the account keeps another vault: this one is not shared");
  check(await a.page.evaluate(() => window.homeSecure.sync()) === "shared", "and the shared one is untouched");
  await home(a.page);
  check(await names(a.page) === "garage", "with its list as it was");
  step("a phone with a vault of its own does not overwrite the account's");
} catch (error) {
  failed = true;
  console.log(`\nFAILED after ${steps.length} steps: ${error.message}`);
  for (const [who, p] of [["first", a], ["second", b]]) {
    if (p) console.log(`${who} phone says: ${JSON.stringify(await p.page.textContent("#status").catch(() => ""))}; shows: ${JSON.stringify((await p.page.textContent("#panel").catch(() => "")).slice(0, 400))}`);
  }
  console.log(server.log().slice(-1500));
} finally {
  await browser.close();
  devices.forEach((d) => d.child.kill());
  site.close();
  server.stop();
}
process.exit(failed ? 1 : 0);
