// A person's fleets, which the app calls groups (www/fleets.js), in a real Chrome with simulated
// devices: a new one goes into the usual one by itself, or into another that was chosen for it.
//
//   node web/bootstrap/tests/fleets.mjs <dist dir> <device-sim binary> [pictures dir]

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
  console.error("usage: node fleets.mjs <dist dir> <device-sim binary>");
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

// Four devices that can work together, each with its own simulated room.
const kept = mkdtempSync(join(tmpdir(), "fleets-"));
async function startDevice(kind, state) {
  const child = spawn(simulator, ["--no-speaker", ...(state ? ["--state", join(kept, state)] : [])], { env: { ...process.env, HS_APP_GROUP: kind }, stdio: ["ignore", "pipe", "inherit"] });
  const sim = await new Promise((resolve, reject) => {
    createInterface({ input: child.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    child.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
  });
  const room = `http://127.0.0.1:${sim.control_port}`;
  return { child, sim, room, state: async () => (await fetch(`${room}/state`)).json() };
}
const devices = [];
for (let i = 0; i < 4; i += 1) devices.push(await startDevice("lamps"));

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
  await setUp(devices[0], "ada", true, async () => check(!(await page.isVisible("#groupKnown")), "the first device has no group to choose"));
  await until("the first one is in a fleet", async () => (await asked({ leader: {} })).status !== undefined && (await page.evaluate(() => window.homeSecure.counters.reachedAt)));
  await setUp(devices[1], "bo", false, async () => {
    await page.waitForSelector("#groupKnown");
    check((await page.textContent("#groupName")) === "My devices", "it says where the next one goes");
    await picture("setup");
  });
  await inTouch(1);
  step("two devices know each other right after they are set up, with nothing to switch on");

  fromApp({ share: true }).catch(() => {});
  const toggle = page.getByRole("switch", { name: "Work together with ada" });
  await toggle.waitFor();
  check(!(await toggle.isChecked()), "and do not share their work");
  step("they do not work together until somebody says so");

  await setUp(devices[2], "cy", false, async () => {
    await page.click("#otherGroup");
    check(await page.isVisible("#newGroup"), "with one group, another is a new one");
    await page.fill("#newGroup", "my devices");
    await page.click("#send");
    await page.getByText("There is a group with that name already").waitFor();
    await page.fill("#newGroup", "Workshop");
    await picture("setup-new");
  });
  await page.waitForFunction(() => window.homeSecure.counters.reachedAt);
  await pause(3000);
  check((await others()).every((up) => up !== 1), "it is in touch with none of the others");
  step("a device is put into a new group while it is set up, and the others do not know it");

  await settings();
  await page.getByText("Sorted into 2 groups").waitFor();
  await picture("settings");
  await page.click("#groups");
  await row("Workshop").waitFor();
  check((await row("Workshop").textContent()).includes("cy") && (await row("My devices").textContent()).includes("ada and bo"), "who is where");
  await picture("groups");
  await row("Workshop").click();
  await picture("group");
  check(await page.locator("#first").isEnabled() && !(await page.isVisible("#remove")), "another one than the usual, with a device in it");
  await page.click("#first");
  await page.waitForFunction(() => document.querySelector("#first")?.disabled && document.querySelector("#first").checked);
  await page.fill("#name", "Shed");
  await done();
  await row("Shed").waitFor();
  step("the settings say which devices are in which group; one is renamed, and is the one for new devices");

  await setUp(devices[3], "dee", false, async () => { await page.waitForSelector("#groupKnown"); check((await page.textContent("#groupName")) === "Shed", "the next one goes there"); });
  await inTouch(1);
  step("a new device goes there, and meets the one that is there");

  await settings();
  await page.click("#groups");
  await row("My devices").click();
  await device("cy").locator("input").click();
  await page.waitForFunction(() => [...document.querySelectorAll("#devices li")].find((li) => li.textContent.includes("cy")).querySelector("input").checked && !document.querySelector("#done").disabled, null, { timeout: 60000 });
  check((await page.textContent("#message").catch(() => "")) !== "error", "no complaint");
  await picture("moved");
  await done();
  check((await row("My devices").textContent()).includes("3 devices in it") || (await row("My devices").textContent()).includes("cy"), "it has moved");
  await pick("cy");
  // It keeps in touch with some of them, and looks the others up when it has to.
  const ports = async () => (await asked({ peers: {} })).peers.peer.filter((one) => one.up).map((one) => one.port);
  await until("in touch with one there", async () => (await ports()).some((port) => [0, 1].includes(devices.findIndex(({ sim }) => sim.udp_port === port))), 60);
  step("a device moves to another group, and is in touch with the devices there");
  await pick("dee");
  await until("the one that is left misses it", async () => (await others()).filter((up) => up === 1).length === 0, 150);
  step("the one that it left no longer knows it");

  await settings();
  await page.click("#people");
  await page.waitForSelector("#group");
  check((await page.locator("#group option").allTextContents()).join() === "Shed,My devices", "who may use them is asked for each group");
  await picture("people");
  await page.selectOption("#group", { label: "My devices" });
  await page.waitForFunction(() => document.querySelector("#group")?.selectedOptions[0].textContent === "My devices");
  step("people are decided for each group");

  await settings();
  await page.click("#groups");
  await page.click("#new");
  await page.fill("#name", "Garden");
  await page.click("#make");
  await page.click("#remove");
  await page.getByText("Garden is gone.").waitFor();
  check((await page.locator("#groups .row").count()) === 2, "it is not there any more");
  await page.getByRole("button", { name: "Undo" }).click();
  await row("Garden").waitFor();
  step("a group with nothing in it can be taken away, and had back");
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
