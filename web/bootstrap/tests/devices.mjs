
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
const names = () => page.$$eval(".devices li", (items) => items.map((li) => (li.querySelector("span") || li).textContent.trim()));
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
  await page.fill("#network", "Attic Network");
  await page.fill("#password", "correct horse battery");
  await page.fill("#name", name);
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
  await pause(3000);
  check((await connections()).every((n) => n === 0), `nothing is connected to (${await connections()})`);
  await page.click("#device1");
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  check((await devices[1].state()).connections === 1 && (await devices[0].state()).connections === 0, "picking a device connects to that one");
  step("the list connects to nothing until a device is picked");

  // 2. Put in order: garage first. Kept after a reload.
  await page.goto(`${origin}/`);
  await page.click("#unlock");
  await page.click("#edit");
  check(await page.isDisabled("#up0") && await page.isDisabled("#down1"), "the first cannot go up nor the last down");
  await page.click("#up1");
  await page.waitForFunction(() => document.getElementById("name0")?.textContent === "garage");
  check((await names()).join(",") === "garage,attic", `moved (${await names()})`);
  await page.click("#done");
  await page.goto(`${origin}/`);
  await page.click("#unlock");
  await page.waitForSelector("#device1");
  check((await names()).join(",") === "garage,attic", `and kept (${await names()})`);
  step("devices can be put in order, and the order is kept");

  // 3. Taking one off, after asking.
  await page.click("#edit");
  await page.click("#remove1");
  check((await page.textContent("#panel h1")).includes("Remove attic?"), "it asks first");
  await page.click("#keep");
  check((await names()).join(",") === "garage,attic", "keeping it changes nothing");
  await page.click("#remove1");
  await page.click("#remove");
  await page.waitForFunction(() => !document.getElementById("name1"));
  check((await names()).join(",") === "garage", `removed (${await names()})`);
  await page.click("#done");
  await page.goto(`${origin}/`);
  await page.click("#unlock");
  await page.waitForSelector("#device0");
  check((await names()).join(",") === "garage", "and gone after a reload");
  // What is stored is changes, encrypted like the rest.
  const stored = await page.evaluate(() => localStorage.getItem("home-secure/vault/v1"));
  check(!stored.includes("garage") && !stored.includes("attic"), "the stored vault names no device");
  const kept = await page.evaluate(() => window.homeSecure.changes());
  check(kept.some((c) => c.k === "remove") && kept.every((c) => c.t && c.p), `the vault holds the changes, a removal among them (${kept.length})`);
  step("a device can be taken off the list, after asking, and stays off");

  // 4. Added back by scanning its code again: it still knows this person.
  await setUp(devices[0], "attic", false);
  await page.goto(`${origin}/`);
  await page.click("#unlock");
  await page.waitForSelector("#device1");
  check((await names()).join(",") === "garage,attic", `added back, at the end (${await names()})`);
  if (process.env.SHOTS) {
    await pause(800);
    await page.screenshot({ path: `${process.env.SHOTS}/list.png` });
    await page.click("#edit");
    await pause(800);
    await page.screenshot({ path: `${process.env.SHOTS}/edit.png` });
    await page.click("#remove0");
    await pause(800);
    await page.screenshot({ path: `${process.env.SHOTS}/remove.png` });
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
