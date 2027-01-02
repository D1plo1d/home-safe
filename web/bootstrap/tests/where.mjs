// Where a device is that has moved (www/where.js), in a real Chrome with simulated devices:
// whichever device of the group the phone reaches tells it, with no server.
//
//   node web/bootstrap/tests/where.mjs <dist dir> <device-sim binary> [pictures dir]

import { decode, encode } from "../www/proto.js";
import { Answer, Request } from "../www/messages.js";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: node where.mjs <dist dir> <device-sim binary>");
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

// Two devices that can work together, each with its own simulated room.
const kept = mkdtempSync(join(tmpdir(), "where-"));
async function startDevice(kind, state) {
  const child = spawn(simulator, ["--no-speaker", ...(state ? ["--state", join(kept, state)] : [])], { env: { ...process.env, HS_APP_GROUP: kind }, stdio: ["ignore", "pipe", "inherit"] });
  const sim = await new Promise((resolve, reject) => {
    createInterface({ input: child.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    child.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
  });
  const room = `http://127.0.0.1:${sim.control_port}`;
  return { child, sim, room, state: async () => (await fetch(`${room}/state`)).json() };
}
const devices = [await startDevice("lamps"), await startDevice("lamps")];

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
const pictures = process.argv[4];
const picture = async (name) => { if (pictures) await page.screenshot({ path: join(pictures, `${name}.png`) }); };
const link = ({ sim, room }) => `${origin}/?room=${encodeURIComponent(room)}&at=127.0.0.1:${sim.udp_port}#${sim.pairing}`;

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


// Has the open device's app ask the page for something, as an app would.
const fromApp = (message) => page.frames().find((f) => f !== page.mainFrame()).evaluate((message) => new Promise((resolve) => {
  const id = Math.random();
  addEventListener("message", (e) => { if (e.data?.id === id) resolve(e.data.error || [...e.data.response]); });
  parent.postMessage({ homeSecure: 1, id, ...message }, "*");
}), message);
// The answer to a request of proto/app.proto.
const asked = async (request) => decode(Answer, Uint8Array.from(await fromApp({ request: [...encode(Request, request)] })));
// The devices this one knows of its group: how many, and how many are up.
async function others() {
  return (await asked({ peers: {} })).peers.peer.map((one) => Number(one.up));
}
async function until(what, test, seconds = 40) {
  for (let i = 0; i < seconds * 4; i += 1) { if (await test()) return; await pause(250); }
  throw new Error(`failed: ${what}`);
}
const toggle = (name) => page.getByRole("switch", { name: `Work together with ${name}` });

// The router gives a device another address, and takes the one before away.
const move = async ({ room }, from, to) => {
  for (const how of [`ipv4=127.0.0.${to}`, `drop=127.0.0.${from}`]) {
    check((await fetch(`${room}/address?${how}`, { method: "POST" })).ok, `the device moves from ${from} to ${to}`);
  }
};
const pick = async (name) => {
  await page.goto(origin);
  await page.click("#unlock");
  await page.locator(".devices li .open", { hasText: name }).click();
};
const counters = () => page.evaluate(() => window.homeSecure.counters);
const isOpen = (seconds) => page.frameLocator("#app").locator("#switch").waitFor({ timeout: seconds * 1000 });

try {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  page = await context.newPage();
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  await passkeys(context, page);
  await setUp(devices[1], "bo", true);
  await setUp(devices[0], "ada", false);
  const over = fromApp({ share: true });
  await toggle("bo").click();
  await page.getByText("bo and ada work together now.").waitFor({ timeout: 30000 });
  await page.click("#done");
  await over;
  const inTouch = () => until("the two are in touch", async () => (await others()).join() === "1");
  await inTouch();
  step("two devices are a group");

  const port = devices[1].sim.udp_port;
  const wherePeerIs = async () => { const [{ ipv4 }] = (await asked({ peers: {} })).peers.peer; return [...ipv4].join("."); };
  await move(devices[1], 1, 2);
  await until("the first one has noticed", async () => await wherePeerIs() === "127.0.0.2");
  await pick("ada");
  await isOpen(30);
  await page.waitForFunction(() => window.homeSecure.counters.heardOf);
  await pick("bo");
  await isOpen(30);
  let now = await counters();
  check(now.tried.join() === "127.0.0.2" && !now.askedOthers, `found at once where the other one had said (${now.tried})`);
  step("opening one device is enough to know where the other has gone: it is found at the first attempt");

  await pick("ada");
  await isOpen(30);
  await move(devices[1], 2, 3);
  await until("the first one has noticed again", async () => await wherePeerIs() === "127.0.0.3");
  const began = Date.now();
  await pick("bo");
  await isOpen(60);
  // The page has been at the other one too, to ask.
  await page.waitForFunction((at) => window.homeSecure.counters.reachedAt === at, `127.0.0.3:${port}`, { timeout: 20000 });
  now = await counters();
  check(now.askedOthers === 1, `the other one said where (${now.reachedAt}, ${now.tried})`);
  step(`a device that is nowhere this phone knows of is found through the other (${((Date.now() - began) / 1000).toFixed(1)} s)`);

  devices[1].child.kill();
  await pick("bo");
  await page.getByRole("heading", { name: "Could not reach bo" }).waitFor({ timeout: 60000 });
  await picture("gone");
  now = await counters();
  check(!now.askedOthers && now.tried.length === 2, `nowhere else was tried (${now.tried})`);
  step("one that is switched off is not looked for anywhere else");

  devices[0].child.kill();
  const before = Date.now();
  await pick("bo");
  await page.getByRole("heading", { name: "Could not reach bo" }).waitFor({ timeout: 60000 });
  step(`with none of them there it gives up (${((Date.now() - before) / 1000).toFixed(1)} s)`);
} catch (error) {
  failed = true;
  console.log(`FAILED: ${error.message}`);
  await picture("failed").catch(() => {});
} finally {
  await browser.close();
  site.close();
  devices.forEach((d) => d.child.kill());
}
process.exit(failed ? 1 : 0);
