// Devices of a product that shares its work from the start (www/groups.js, `together`), in a real Chrome
// with simulated devices: each joins the others by itself once it is set up, and stays out once it was taken out.
//
//   node web/bootstrap/tests/together.mjs <dist dir> <device-sim binary> [pictures dir]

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
  console.error("usage: node together.mjs <dist dir> <device-sim binary>");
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

// Three devices whose app says that they work together from the start, each with its own simulated room.
const kept = mkdtempSync(join(tmpdir(), "together-"));
async function startDevice(kind, state) {
  const child = spawn(simulator, ["--no-speaker", ...(state ? ["--state", join(kept, state)] : [])], { env: { ...process.env, HS_APP_GROUP: kind, HS_APP_TOGETHER: "1" }, stdio: ["ignore", "pipe", "inherit"] });
  const sim = await new Promise((resolve, reject) => {
    createInterface({ input: child.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    child.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
  });
  const room = `http://127.0.0.1:${sim.control_port}`;
  return { child, sim, room, state: async () => (await fetch(`${room}/state`)).json() };
}
const devices = [];
for (let i = 0; i < 3; i += 1) devices.push(await startDevice("lamps"));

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

async function setUp(device, name, first, choose = async () => {}) {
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
  await choose();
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

const pick = async (name) => {
  await page.goto(origin);
  await page.click("#unlock");
  await page.locator(".devices li .open", { hasText: name }).click();
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
};
const settings = async () => {
  await page.goto(origin);
  await page.click("#unlock");
  await page.click("#settings");
};
const done = () => page.click("#done");
const inTouch = (count) => until(`in touch with ${count}`, async () => (await others()).filter((up) => up === 1).length === count, 60);
const row = (name) => page.locator("#groups .row", { hasText: name });
const device = (name) => page.locator("#devices li", { hasText: name });

try {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  page = await context.newPage();
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  await passkeys(context, page);
  const members = async () => (await asked({ standing: {} })).standing?.member?.length ?? 0;
  await setUp(devices[0], "ada", true);
  await setUp(devices[1], "bo", false);
  await until("the second works with the first", async () => (await members()) === 2);
  check(await page.evaluate(() => window.homeSecure.counters.together) === 1, "it joined by itself");
  step("the second device of a kind shares its work with the first, with nothing to say or switch on");
  await setUp(devices[2], "cy", false);
  await until("the third works with both", async () => (await members()) === 3);
  step("so does the third");

  fromApp({ share: true }).catch(() => {});
  const ada = page.getByRole("switch", { name: "Work together with ada" });
  await ada.waitFor();
  check(await ada.isChecked(), "the page says so");
  await ada.click();
  await until("it is taken out", async () => !(await ada.isChecked()) && !(await ada.isDisabled()));
  await done();
  await until("two are left", async () => (await members()) === 2);
  await pick("ada");
  await pause(6000);
  check((await members()) < 2 && !(await page.evaluate(() => window.homeSecure.counters.together)), "it stays by itself");
  step("one that somebody has taken out does not come back by itself");
  await pick("bo");
  await until("the others go on", async () => (await members()) === 2);
  fromApp({ share: true }).catch(() => {});
  await ada.waitFor();
  await ada.click();
  await until("it is back", async () => (await ada.isChecked()) && !(await ada.isDisabled()));
  await done();
  await until("all three", async () => (await members()) === 3);
  step("it comes back once somebody says so");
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
