// More devices that work together than one cell takes (www/groups.js), in a real Chrome
// with simulated devices: they are spread over cells of one team. A cell is taken for full
// here with two, so that five devices make three.
//
//   node web/bootstrap/tests/teams.mjs <dist dir> <device-sim binary> [pictures dir]

import { decode, encode } from "../www/proto.js";
import { Answer, Request, StandingState } from "../www/messages.js";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: node teams.mjs <dist dir> <device-sim binary>");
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

// Each with its own simulated room.
const kept = mkdtempSync(join(tmpdir(), "teams-"));
async function startDevice(kind, state) {
  const child = spawn(simulator, ["--no-speaker", ...(state ? ["--state", join(kept, state)] : [])], { env: { ...process.env, HS_APP_GROUP: kind }, stdio: ["ignore", "pipe", "inherit"] });
  const sim = await new Promise((resolve, reject) => {
    createInterface({ input: child.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    child.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
  });
  const room = `http://127.0.0.1:${sim.control_port}`;
  return { child, sim, room, state: async () => (await fetch(`${room}/state`)).json() };
}
const names = ["ada", "bo", "cy", "dee", "eve"];
const devices = [];
for (const name of names) devices.push(await startDevice("lamps", name));

// The static site.
const types = { ".html": "text/html", ".js": "text/javascript", ".wasm": "application/wasm" };
const site = http.createServer((request, response) => {
  const path = new URL(request.url, "http://x").pathname;
  const file = path === "/" ? "index.html" : path.slice(1);
  try {
    let body = readFileSync(join(dist, file));
    if (file === "groups.js") {
      const small = String(body).replace("FULL = 12,", "FULL = 2,");
      if (small === String(body)) throw new Error("groups.js has no FULL any more");
      body = small;
    }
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
async function until(what, test, seconds = 40) {
  for (let i = 0; i < seconds * 4; i += 1) { if (await test()) return; await pause(250); }
  throw new Error(`failed: ${what}`);
}
const toggle = (name) => page.getByRole("switch", { name: `Work together with ${name}` });

try {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  page = await context.newPage();
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  await passkeys(context, page);
  for (const [i, name] of names.entries()) await setUp(devices[i], name, i === 0);
  await page.goto(origin);
  await page.click("#unlock");
  const open = async (name) => {
    await page.goto(origin);
    await page.click("#unlock");
    await page.locator(".devices li .open", { hasText: name }).click();
    await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  };
  await open("ada");
  fromApp({ share: true }).catch(() => {});
  await page.getByRole("button", { name: "Add all 4" }).click();
  await page.getByText("They all work together now.").waitFor({ timeout: 120000 });
  await picture("all");
  for (const name of names.slice(1)) check(await toggle(name).isChecked(), `${name} is in`);
  check(!(await page.locator("#all").isVisible()), "there is nobody left to add");
  step("five devices are put together with one button");

  // Who agrees with whom. The newcomers have to find the others of their cells first.
  const cells = new Map();
  await pause(45000);
  for (const name of names) {
    await open(name);
    await until(`${name} decides`, async () => (await asked({ standing: {} })).standing?.state === StandingState.DECIDES, 90);
    const ids = (await asked({ standing: {} })).standing.member.map((one) => [...one.device].join()).sort();
    cells.set(name, ids.join(" "));
  }
  const sizes = [...new Set(cells.values())].map((cell) => cell.split(" ").length).sort();
  check(sizes.join() === "1,2,2", `three cells (${sizes})`);
  step("they are in cells that each decide for themselves, one of a single device too");

  // One of another cell is taken out from here: its cell has to hear of it, not this one.
  await open("ada");
  const far = names.find((name) => cells.get(name) !== cells.get("ada") && [...cells.values()].filter((c) => c === cells.get(name)).length === 2);
  const partner = names.find((name) => name !== far && cells.get(name) === cells.get(far));
  fromApp({ share: true }).catch(() => {});
  await toggle(far).waitFor();
  await toggle(far).click();
  await page.getByText(`${far} is on its own again.`).waitFor({ timeout: 60000 });
  await open(partner);
  await until("the one left decides alone", async () => {
    const { standing } = await asked({ standing: {} });
    return standing.state === StandingState.DECIDES && standing.member.length === 1;
  }, 90);
  step("one of another cell is taken out, and the one that it was with goes on");

  // The next one goes where there is room.
  await open("ada");
  fromApp({ share: true }).catch(() => {});
  await toggle(far).click();
  await page.getByText(`${far} and ada work together now.`).waitFor({ timeout: 60000 });
  await open(far);
  await until("it is with another one", async () => (await asked({ standing: {} })).standing?.member.length === 2, 90);
  step("and joins again where there is room");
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
