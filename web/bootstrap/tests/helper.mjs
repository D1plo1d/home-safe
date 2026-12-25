// A camera that looks at what another device does (www/groups.js, `camera`), in a real
// Chrome with a simulated switch and a simulated camera: the switch's app asks for one, its
// owner picks it, and the app shows what it sees, straight from the camera.
//
//   node web/bootstrap/tests/helper.mjs <dist dir> <directory of the simulators> [pictures dir]

import { decode, encode } from "../www/proto.js";
import { Answer, Request } from "../www/messages.js";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulators] = process.argv.slice(2);
if (!dist || !simulators) {
  console.error("usage: node helper.mjs <dist dir> <directory of the simulators>");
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

const kept = mkdtempSync(join(tmpdir(), "helper-"));
async function startDevice(program, more, env) {
  const child = spawn(join(simulators, program), ["--no-speaker", ...more], { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "ignore"] });
  const sim = await new Promise((resolve, reject) => {
    createInterface({ input: child.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    child.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
  });
  return { child, sim, room: `http://127.0.0.1:${sim.control_port}` };
}
const lamp = await startDevice("device-sim", [], { HS_APP_GROUP: "lamps" });
const other = await startDevice("device-sim", [], { HS_APP_GROUP: "lamps" });
const eye = await startDevice("camera-sim", [], { HS_CAMERA: "640x360x10", HS_CARD: join(kept, "card.img"), HS_CARD_MB: "200" });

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

async function setUp(device, name, first, shows = "#switch") {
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
  await page.frameLocator("#app").locator(shows).waitFor({ timeout: 60000 });
}


// Has the open device's app ask the page for something, as an app would.
const fromApp = (message) => page.frames().find((f) => f !== page.mainFrame()).evaluate((message) => new Promise((resolve) => {
  const id = Math.random();
  addEventListener("message", (e) => { if (e.data?.id === id) resolve(e.data.error ? { error: e.data.error } : { response: e.data.response instanceof Uint8Array ? [...e.data.response] : e.data.response }); });
  parent.postMessage({ homeSecure: 1, id, ...message }, "*");
}), message);
const asked = async (request) => decode(Answer, Uint8Array.from((await fromApp({ request: [...encode(Request, request)] })).response));
async function until(what, test, seconds = 40) {
  for (let i = 0; i < seconds * 4; i += 1) { if (await test()) return; await pause(250); }
  throw new Error(`failed: ${what}`);
}
const choice = (name) => page.locator(".choice", { hasText: name });

try {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  page = await context.newPage();
  page.on("pageerror", (e) => { failed = true; console.log(`    page exception: ${e.message}`); });
  await passkeys(context, page);
  await setUp(eye, "front-door", true, "#picture");
  await setUp(other, "bo", false);
  await setUp(lamp, "ada", false);

  let over = fromApp({ camera: { of: "Ada's bed", now: "" } });
  await page.getByRole("heading", { name: "Which camera looks at Ada's bed?" }).waitFor();
  check(await choice("front-door").isVisible() && !(await choice("bo").count()) && !(await choice("None").count()), "cameras, and only those");
  await picture("cameras");
  await page.click("#back");
  check((await over).response === null, "nothing was chosen");
  over = fromApp({ camera: { of: "Ada's bed", now: "" } });
  await choice("front-door").click();
  const { response: chosen } = await over;
  check(/^[0-9a-f]{16}$/.test(chosen?.id) && chosen.name === "front-door", `the camera (${JSON.stringify(chosen)})`);
  await page.frameLocator("#app").locator("#switch").waitFor();
  step("the owner picks a camera from a device's app, with one tap");

  await until("they are in touch", async () => (await asked({ peers: {} })).peers.peer.some((one) => one.up));
  const { leader } = await asked({ leader: {} });
  const { info } = await asked({ info: {} });
  check(info && leader, "it answers");
  step("the two are in touch");

  // What it sees gets to the app, which says that it saw each.
  await page.frames().find((f) => f !== page.mainFrame()).evaluate(() => {
    window.got = [];
    addEventListener("message", (e) => {
      if (e.data?.shown) { got.push([e.data.number, e.data.kind, e.data.shown.byteLength]); parent.postMessage({ homeSecure: 1, saw: e.data.number }, "*"); }
      if (e.data?.unseen) got.push("unseen");
    });
  });
  const got = () => page.frames().find((f) => f !== page.mainFrame()).evaluate(() => got);
  check((await fromApp({ see: chosen.id })).response === true, "it is shown");
  await until("pictures come", async () => (await got()).length > 30, 20);
  const pictures = await got();
  check(pictures[0][1] === 1 && pictures.slice(1, 10).every((one, i) => one[0] === pictures[i][0] + 1), `a film (${JSON.stringify(pictures.slice(0, 5))})`);
  await fromApp({ see: "" });
  await pause(500);
  const count = (await got()).length;
  await pause(1000);
  check((await got()).length === count, "no more once nobody looks");
  step("its app shows what the camera sees, over the camera's own connection");
  check((await fromApp({ see: "0011223344556677" })).error.includes("does not know that camera"), "another is refused");

  check((await fromApp({ see: chosen.id })).response === true, "it is shown again");
  eye.child.kill();
  await until("it says that the camera is gone", async () => (await got()).at(-1) === "unseen", 60);
  check((await asked({ info: {} })).info, "and the device's own app goes on");
  step("a camera that is switched off is missed, and nothing else is");

  over = fromApp({ camera: { of: "Ada's bed", now: chosen.id } });
  check(await choice("front-door").locator("input").isChecked(), "the one that it has");
  await choice("None").click();
  check((await over).response.id === "", "none");
  step("it can be let go of, even if it is off");
} catch (error) {
  failed = true;
  console.log(`FAILED: ${error.message}`);
  await page?.screenshot({ path: "helper-failure.png" }).catch(() => {});
} finally {
  await browser.close();
  site.close();
  for (const one of [lamp, other, eye]) one.child.kill();
}
process.exit(failed ? 1 : 0);
