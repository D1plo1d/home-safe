// A phone that cannot look a device's name up, in a real Chrome: the
// device's light tells its address, and the page reads it with the camera.
//
//   node web/bootstrap/tests/blink.mjs <dist dir> <device-sim binary>
//
// The simulated device is the real device core, and what its light will do
// is asked of the simulator (`GET /light`). That is filmed: drawn as a
// light on a wall, frame by frame, into a video file that Chrome plays as
// its camera. The page is not told where the simulator is (no `at=`), and
// nothing in the workspace answers to a `.local` name, so the light is the
// only way the page can learn the address.

import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: blink.mjs <dist dir> <device-sim binary>");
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

// A device. There are two in this test, one after the other: `sim`, `room`
// and `device` are whichever is running.
let device;
let sim;
let room;
async function startDevice() {
  device?.kill();
  device = spawn(simulator, ["--no-speaker"], { stdio: ["ignore", "pipe", "inherit"] });
  const running = device;
  sim = await new Promise((resolve, reject) => {
    createInterface({ input: running.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    running.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
  });
  room = `http://127.0.0.1:${sim.control_port}`;
}
await startDevice();
const deviceState = async () => (await fetch(`${room}/state`)).json();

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

// What the camera sees: the simulator's light for one turn of its pattern,
// as a video that Chrome loops. A grey wall, uneven, and a light on it
// that glares when it is on. Each frame is an exposure over the whole of
// its thirtieth of a second.
const film = join(mkdtempSync(join(tmpdir(), "blink-")), "camera.y4m");
const WIDTH = 320;
const HEIGHT = 240;
const FPS = 30;
async function filmTheLight() {
  const telling = await (await fetch(`${room}/light?ms=100`)).json();
  check(telling.showing === "address" && telling.turn_ms > 0, `the light is telling its address (${telling.showing})`);
  const { on } = await (await fetch(`${room}/light?ms=${telling.turn_ms}`)).json();
  const frames = Math.round(telling.turn_ms * FPS / 1000);
  const header = Buffer.from(`YUV4MPEG2 W${WIDTH} H${HEIGHT} F${FPS}:1 Ip A1:1 C420jpeg\n`);
  const size = WIDTH * HEIGHT * 3 / 2;
  const out = Buffer.alloc(header.length + frames * (6 + size), 128);
  header.copy(out);
  for (let n = 0; n < frames; n++) {
    // How much of this frame the light was on for (`on` is every 10 ms).
    const from = Math.round(n * 100 / FPS);
    const to = Math.round((n + 1) * 100 / FPS);
    let lit = 0;
    for (let i = from; i < to; i++) lit += on[i] === "1" ? 1 / (to - from) : 0;
    const at = header.length + n * (6 + size);
    out.write("FRAME\n", at);
    for (let y = 0; y < HEIGHT; y++) {
      for (let x = 0; x < WIDTH; x++) {
        const wall = 70 + 40 * x / WIDTH + 10 * Math.sin(x / 9) * Math.cos(y / 13);
        const far = ((x - 190) ** 2 + (y - 100) ** 2) / (2 * 4 * 4);
        out[at + 6 + y * WIDTH + x] = Math.min(255, wall + (far < 12 ? 900 * lit * Math.exp(-far) : 0));
      }
    }
  }
  writeFileSync(film, out);
  return telling.turn_ms;
}

const browser = await chromium.launch({
  executablePath: process.env.CHROME || "/usr/bin/google-chrome",
  args: ["--no-sandbox", "--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream", `--use-file-for-fake-video-capture=${film}`],
});
let failed = false;
let page;
// No `at=`: this page has to find the device as a phone would.
const link = () => `${origin}/?room=${encodeURIComponent(room)}#${sim.pairing}`;
const counters = () => page.evaluate(() => window.homeSecure.counters);
const names = () => page.evaluate(() => window.homeSecure.names());
// A new vault, and the Wi-Fi details sent by sound.
async function setUp(context) {
  await passkeys(context, page);
  await page.goto(link());
  await page.click("#passkey");
  await page.waitForSelector("#backupCode");
  await page.check("#savedCode");
  await page.click("#saved");
  await page.waitForSelector("#network");
  await page.fill("#network", "Attic Network");
  await page.fill("#password", "correct horse battery");
  await page.fill("#name", "greenhouse-1");
  await page.click("#send");
  await page.waitForSelector("#light0", { timeout: 40000 });
}
try {
  const context = await browser.newContext();
  page = await context.newPage();
  page.on("console", (m) => { if (m.type() === "error" && !/ERR_NAME_NOT_RESOLVED|ERR_TUNNEL|WebTransport|404/.test(m.text())) console.log(`    page error: ${m.text()}`); });
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  console.log(`Chrome ${browser.version()}\n`);

  // 1. Set up by sound. The device joins its network and says nothing (it
  // has no speaker). The page looks for it by name, which nothing here
  // answers to, and asks what its light is doing.
  await setUp(context);
  let state = await deviceState();
  check(state.owned && state.connections === 0, "the device is set up, and nobody has reached it");
  check((await counters()).dials === 2, `the page looked for it twice, by name (${(await counters()).dials})`);
  check(await names() === undefined, "whether names work on this phone is not known yet");
  check(state.light === "address" && state.colour === "green", `its light is green and telling its address (${state.light})`);
  step("a device that joins its network tells its address with its light, and the page, unable to find it by name, asks about the light");

  // 2. Green: the camera reads the address, and the page connects there.
  const turn = await filmTheLight();
  await page.locator(".lights button", { hasText: "Green: flickering or steady" }).click();
  await page.waitForSelector("#act");
  check((await page.textContent("#act")) === "Use the camera", "green leads to the camera");
  const started = Date.now();
  await page.click("#act");
  // Green means the device is there, so its name gets one more try first.
  await page.waitForSelector("#eye", { timeout: 20000 });
  check((await counters()).dials === 3, `one more look by name, now that the device is known to be there (${(await counters()).dials})`);
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 60000 });
  const took = (Date.now() - started) / 1000;
  check((await counters()).addressRead === `127.0.0.1:${sim.udp_port}`, `the camera read the device's address (${(await counters()).addressRead})`);
  state = await deviceState();
  check(state.connections === 1, "and the page is connected there");
  check(await page.evaluate(() => window.homeSecure.devices()) === 1, "and keeps the device");
  await page.waitForFunction(() => window.homeSecure.counters.reachedAt);
  check((await counters()).reachedAt === `127.0.0.1:${sim.udp_port}`, "the address is in its book");
  check((await deviceState()).light === "online", "the device, having let a browser in, stops telling: steady green");
  check(await names() === false, "a name that failed where a number then worked: names do not work on this phone");
  console.log(`    (a turn of this pattern is ${turn / 1000} s; from pressing the button to the device's page took ${took.toFixed(1)} s)`);
  step("the camera reads the address from the light, and the page connects to it");

  // 3. Later the device's address changes, and this phone still cannot
  // use its name. The page cannot reach it, says so, and offers the
  // camera. The device, having joined again, is telling its new address.
  check((await fetch(`${room}/address?ipv4=127.0.0.2`, { method: "POST" })).ok, "the simulator takes another address");
  // The page is still connected at the first. That does not count as having found it at this one.
  await page.frameLocator("#app").locator("#switch").click();
  await page.waitForTimeout(500);
  check((await deviceState()).light === "address", "it tells where it is now, whoever is connected from before");
  check((await fetch(`${room}/address?drop=127.0.0.1`, { method: "POST" })).ok, "and gives up the first");
  await filmTheLight();
  await page.goto(`${origin}/`);
  await page.click("#unlock");
  // Nothing opens by itself: the person picks the device.
  await page.click("#device0");
  await page.waitForSelector("#camera", { timeout: 60000 });
  check((await page.textContent("#panel h1")).includes("Could not reach greenhouse-1"), "the page says it could not reach the device");
  check((await counters()).tried.join(" ") === "127.0.0.1 greenhouse-1.local", `numbers first and the name last, on a phone where names do not work (${(await counters()).tried})`);
  await page.click("#camera");
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 60000 });
  check((await counters()).addressRead === `127.0.0.2:${sim.udp_port}`, `the camera read the new address (${(await counters()).addressRead})`);
  await page.waitForFunction(() => window.homeSecure.counters.reachedAt);
  const book = await counters();
  check(book.reachedAt === `127.0.0.2:${sim.udp_port}`, "the page is connected at the new address");
  check(book.addresses === 2, `and its book holds the new address and the name, not the old address (${book.addresses})`);
  step("a device whose address has changed is found again by its light");

  // 4. Where names do work, the name comes first: it is right when a
  // number has gone stale. (Nothing here answers to a name, so this phone
  // is only told that they do. It finds out otherwise, and says so.)
  await page.evaluate(() => localStorage.setItem("home-secure/names/v1", JSON.stringify({ works: true, at: Date.now() })));
  await page.goto(`${origin}/`);
  await page.click("#unlock");
  // Nothing opens by itself: the person picks the device.
  await page.click("#device0");
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  check((await counters()).tried.join(" ") === "greenhouse-1.local 127.0.0.2", `the name first, where names work (${(await counters()).tried})`);
  check(await names() === false, "and a name that fails where a number works is learned from");
  step("the name is tried first where names work, and last where they do not");

  // 5. A second device, on a phone that already knows it cannot use
  // names. It makes no attempt that is bound to fail: after the music it
  // waits for the device to join and asks about the light, and green
  // goes straight to the camera.
  await startDevice();
  const second = await browser.newContext();
  page = await second.newPage();
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  // (The device's own page is in a frame that has no storage: hence the try.)
  await page.addInitScript(() => { try { localStorage.setItem("home-secure/names/v1", JSON.stringify({ works: false, at: Date.now() })); } catch {} });
  await setUp(second);
  check((await counters()).dials === undefined, `no attempt was made by name (${(await counters()).dials})`);
  check((await deviceState()).light === "address", "the device is telling its address");
  await filmTheLight();
  await page.locator(".lights button", { hasText: "Green: flickering or steady" }).click();
  await page.click("#act");
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 60000 });
  check((await counters()).dials === 1, `the only attempt was at the address the camera read (${(await counters()).dials})`);
  check((await counters()).addressRead === `127.0.0.1:${sim.udp_port}`, "which was the device's");
  step("a phone that knows it cannot use names does not try them: after the music, the light and the camera");
} catch (error) {
  failed = true;
  console.error(`\nFAILED after ${steps.length} steps: ${error.message}`);
  if (page) await page.screenshot({ path: "blink-failure.png" }).catch(() => {});
} finally {
  await browser.close();
  site.close();
  device.kill();
  rmSync(join(film, ".."), { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
