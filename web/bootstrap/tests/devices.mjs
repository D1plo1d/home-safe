
// The list of devices in a real Chrome, with two simulated devices: the
// page connects to nothing until a device is picked, and the list can be
// put in order and have devices taken off it, which is kept in the vault
// as changes (www/changes.js; their merging is tested by changes.mjs).
//
//   node web/bootstrap/tests/devices.mjs <dist dir> <device-sim binary>

import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: node devices.mjs <dist dir> <device-sim binary>");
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
let failed = false;
let page;
const pause = (ms) => new Promise((r) => setTimeout(r, ms));
const link = ({ sim, room }) => `${origin}/?room=${encodeURIComponent(room)}&at=127.0.0.1:${sim.udp_port}#${sim.pairing}`;
const names = () => page.$$eval(".devices li .open", (items) => items.map((b) => b.textContent.trim()));
// Gestures, as a finger would make them (the mouse stands in for it).
async function hold(selector, dy) {
  const box = await page.locator(selector).boundingBox();
  const x = box.x + box.width / 2;
  const y = box.y + box.height / 2;
  await page.mouse.move(x, y);
  await page.mouse.down();
  await pause(550);
  for (let i = 1; i <= 10; i++) await page.mouse.move(x, y + (dy * i) / 10);
  await page.mouse.up();
  await pause(400);
}
// The Remove a short swipe uncovers, at the row's right end.
async function uncovered(n) {
  const behind = page.locator(`#list li:nth-child(${n}) .behind`);
  const box = await behind.boundingBox();
  await behind.click({ position: { x: box.width - 30, y: box.height / 2 } });
  await pause(300);
}
async function swipe(selector, fraction) {
  const box = await page.locator(selector).boundingBox();
  const y = box.y + box.height / 2;
  const x = box.x + box.width * 0.8;
  await page.mouse.move(x, y);
  await page.mouse.down();
  for (let i = 1; i <= 10; i++) await page.mouse.move(x - (box.width * fraction * i) / 10, y);
  await page.mouse.up();
  await pause(400);
}
const connections = async () => (await Promise.all(devices.map((d) => d.state()))).map((s) => s.connections);

async function setUp(device, name, first) {
  await page.goto(link(device));
  if (first) {
    await page.click("#passkey");
    await page.waitForSelector("#backupCode");
    await page.check("#savedCode");
    await page.click("#saved");
  } else {
    await page.click("#unlock");
  }
  await page.fill("#name", name);
  // Asked once: after that the page has them.
  if (await page.isVisible("#network")) {
    await page.fill("#network", "Attic Network");
    await page.fill("#password", "correct horse battery");
  }
  await page.click("#send");
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 60000 });
}

try {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  page = await context.newPage();
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  await passkeys(context, page);
  await setUp(devices[0], "attic", true);
  await setUp(devices[1], "garage", false);

  // 1. Opening the app lists the devices and connects to none of them.
  await page.goto(`${origin}/`);
  await page.click("#unlock");
  await page.waitForSelector("#device1");
  check((await names()).join(",") === "attic,garage", `both are listed, in the order they were added (${await names()})`);
  check((await page.textContent("#hint")).includes("Hold a device to move it"), "the gestures are said, the first time there are two");
  check(!(await page.$("#download")) && (await page.$$("#panel .actions button")).length === 0, "the list holds devices and nothing else");
  // The backup file is in Settings, behind the gear.
  await page.click("#settings");
  check((await page.textContent("#panel h1")) === "Settings" && !(await page.isVisible("#settings")), "the gear opens Settings");
  const [download] = await Promise.all([page.waitForEvent("download"), page.click("#download")]);
  check(download.suggestedFilename() === "home-secure-backup.json", "where the backup file is saved");
  await page.click("#done");
  await page.waitForSelector("#device1");
  await pause(3000);
  check(!(await page.evaluate(() => window.homeSecure.counters.dials)), "the page connects to nothing");
  // The two get to know each other just after they were set up, which is over soon.
  for (let i = 0; i < 60 && (await connections()).some((n) => n); i += 1) await pause(500);
  check((await connections()).every((n) => n === 0), `nothing is connected to (${await connections()})`);
  await page.click("#device1");
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  check((await devices[1].state()).connections === 1 && (await devices[0].state()).connections === 0, "picking a device connects to that one");
  step("the list connects to nothing until a device is picked, and holds nothing but devices");

  // 2. Put in order by holding a device and dragging it: garage first.
  // Kept after a reload.
  await page.goto(`${origin}/`);
  await page.click("#unlock");
  await page.waitForSelector("#device1");
  const rowHeight = (await page.locator("#device0").boundingBox()).height;
  await hold("#device1", -rowHeight);
  check((await names()).join(",") === "garage,attic", `held and dragged up (${await names()})`);
  check(await page.isVisible("#device0") && (await page.textContent("#panel h1")) === "Your devices", "with no new screen");
  check((await connections()).every((n) => n === 0), "and nothing opened by the press");
  await page.goto(`${origin}/`);
  await page.click("#unlock");
  await page.waitForSelector("#device1");
  check((await names()).join(",") === "garage,attic", `and kept (${await names()})`);
  check(!(await page.textContent("#hint")), "and not again");
  // The same with Edit: a handle that the arrow keys move.
  await page.click("#edit");
  await page.focus("#handle1");
  await page.keyboard.press("ArrowUp");
  check((await names()).join(",") === "attic,garage", `moved with the keys (${await names()})`);
  await page.keyboard.press("ArrowDown");
  check((await names()).join(",") === "garage,attic", "and back");
  await page.click("#edit");
  check((await page.textContent("#edit")) === "Edit", "Done leaves editing");
  step("devices are put in order by holding and dragging them, or with Edit, and the order is kept");

  // 3. Taken away by a swipe, with a moment to undo; then for good.
  await swipe("#device1", 0.7);
  check((await names()).join(",") === "garage", `swiped away (${await names()})`);
  check((await page.textContent("#toast")).includes("attic removed") && await page.isVisible("#undo"), "and it says so, with Undo");
  await page.click("#undo");
  await page.waitForSelector("#device1");
  check((await names()).join(",") === "garage,attic", `undone, back in its place (${await names()})`);
  // A short swipe shows Remove and waits.
  await swipe("#device1", 0.3);
  check((await names()).join(",") === "garage,attic", "a short swipe takes nothing away");
  await uncovered(2);
  check((await names()).join(",") === "garage", "its Remove does");
  await pause(6500);
  check(!(await page.isVisible("#toast")), "the word goes after a few seconds");
  await page.goto(`${origin}/`);
  await page.click("#unlock");
  await page.waitForSelector("#device0");
  check((await names()).join(",") === "garage", "and gone after a reload");
  // What is stored is changes, encrypted like the rest.
  const stored = await page.evaluate(() => localStorage.getItem("home-secure/vault/v1"));
  check(!stored.includes("garage") && !stored.includes("attic"), "the stored vault names no device");
  const kept = await page.evaluate(() => window.homeSecure.changes());
  check(kept.some((c) => c.k === "remove") && kept.every((c) => c.t && c.p), `the vault holds the changes, a removal among them (${kept.length})`);
  step("a device is swiped away, with Undo for a few seconds, and stays away");

  // 4. Added back by scanning its code again: it still knows this person.
  await setUp(devices[0], "attic", false);
  await page.goto(`${origin}/`);
  await page.click("#unlock");
  await page.waitForSelector("#device1");
  check((await names()).join(",") === "garage,attic", `added back, at the end (${await names()})`);
  // Edit's minus takes one away too.
  await page.click("#edit");
  await page.click("#minus1");
  await pause(400);
  check((await names()).join(",") === "garage", "Edit's minus removes");
  await page.click("#undo");
  await page.waitForSelector("#device1");
  if (process.env.SHOTS) {
    await pause(800);
    await page.screenshot({ path: `${process.env.SHOTS}/list.png` });
    await page.click("#settings");
    await pause(600);
    await page.screenshot({ path: `${process.env.SHOTS}/settings.png` });
    await page.click("#done");
    await pause(600);
    await page.click("#edit");
    await pause(500);
    await page.screenshot({ path: `${process.env.SHOTS}/edit.png` });
    await page.click("#edit");
    const box = await page.locator("#device1").boundingBox();
    await page.mouse.move(box.x + 60, box.y + box.height / 2);
    await page.mouse.down();
    await pause(550);
    await page.mouse.move(box.x + 60, box.y + box.height / 2 - 40, { steps: 5 });
    await pause(250);
    await page.screenshot({ path: `${process.env.SHOTS}/held.png` });
    await page.mouse.move(box.x + 60, box.y + box.height / 2, { steps: 5 });
    await page.mouse.up();
    await pause(400);
    await swipe("#device1", 0.3);
    await page.screenshot({ path: `${process.env.SHOTS}/swiped.png` });
    await uncovered(2);
    await page.screenshot({ path: `${process.env.SHOTS}/undo.png` });
  }
  step("a device taken off is added back by setting it up again");
} catch (error) {
  failed = true;
  console.log(`\nFAILED after ${steps.length} steps: ${error.message}`);
  if (page) console.log(`the page says: ${JSON.stringify(await page.textContent("#status").catch(() => ""))}; it shows: ${JSON.stringify(await page.textContent("#panel").catch(() => ""))}`);
} finally {
  await browser.close();
  devices.forEach((d) => d.child.kill());
  site.close();
}
process.exit(failed ? 1 : 0);
