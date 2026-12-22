// End to end, in a real Chrome: setting a device up with access from
// anywhere, against the simulated device and a test Tailscale control
// server and relay (crates/hs-testcontrol).
//
//   node web/bootstrap/tests/tailscale.mjs <dist dir> <device-sim binary> <hs-testcontrol binary> [screenshot dir]
//
// What is real: Chrome, the page, the device core, its Tailscale node (the
// Noise control channel, the map, TLS to the relay). What is a stand-in:
// Tailscale's servers, and the person signing in, who presses Approve on
// the test server's page. This Chrome has no Tailscale, so the page finds
// that it does not reach the device there, which is the case to test: the
// common one, and the one where the page has to say what to do.

import { spawn } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator, testcontrol, shots] = process.argv.slice(2);
if (!dist || !simulator || !testcontrol) {
  console.error("usage: tailscale.mjs <dist dir> <device-sim binary> <hs-testcontrol binary> [screenshot dir]");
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
const firstLine = (child) => new Promise((resolve, reject) => {
  createInterface({ input: child.stdout }).once("line", (line) => resolve(JSON.parse(line)));
  child.once("exit", (code) => reject(new Error(`${child.spawnfile} exited early (${code})`)));
});

// Tailscale's servers, then the device, which trusts the test relay.
const control = spawn(testcontrol, { stdio: ["ignore", "pipe", "inherit"] });
const ts = await firstLine(control);
const device = spawn(simulator, ["--tailnet-roots", ts.relayRoots], { stdio: ["ignore", "pipe", "inherit"] });
const sim = await firstLine(device);
const room = `http://127.0.0.1:${sim.control_port}`;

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
const query = `tailscale=${encodeURIComponent(ts.control)}&tailscaleKey=${ts.controlKey}`;

if (shots) mkdirSync(shots, { recursive: true });
let shot = 0;
const snap = async (page, name) => {
  // After the screen has finished arriving.
  await page.bringToFront();
  await page.waitForTimeout(500);
  if (shots) await page.screenshot({ path: join(shots, `${String(++shot).padStart(2, "0")}-${name}.png`) });
};

const browser = await chromium.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome", args: ["--no-sandbox"] });
let failed = false;
let page;
try {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2 });
  page = await context.newPage();
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
    },
  });

  // Set up as usual.
  await page.goto(`${origin}/?room=${encodeURIComponent(room)}&at=127.0.0.1:${sim.udp_port}&${query}#${sim.pairing}`);
  await page.click("#passkey");
  await page.waitForSelector("#backupCode");
  await page.check("#savedCode");
  await page.click("#saved");
  await page.fill("#network", "Attic Network");
  await page.fill("#password", "correct horse battery");
  await page.fill("#name", "greenhouse-1");
  await page.click("#send");

  // 1. Then how to reach it, with the simple choice made already.
  await page.waitForSelector("[name=reach]", { timeout: 30000 });
  check(await page.isChecked("[value=local]"), "local access only is chosen to begin with");
  check((await page.textContent("#go")) === "Open greenhouse-1", "the button opens the device");
  await snap(page, "choice");
  await page.click("text=Access from anywhere with Tailscale");
  check((await page.textContent("#go")) === "Set up Tailscale", "choosing Tailscale changes the button");
  await snap(page, "choice-tailscale");
  step("after setup, the page asks how to reach the device, with local access only chosen");

  // 2. Sign in: a window opens at the device's sign-in address; approving
  // there moves the page on by itself.
  await page.click("#go");
  await page.waitForSelector("#continue");
  await snap(page, "sign-in");
  const [popup] = await Promise.all([context.waitForEvent("page"), page.click("#continue")]);
  await popup.waitForURL((url) => url.href.startsWith(`${ts.control}/a/`), { timeout: 30000 });
  await page.waitForSelector("#progress");
  await snap(page, "approve");
  await popup.click("#approve");
  // The page closes the Tailscale window once the device is approved.
  await popup.waitForEvent("close", { timeout: 30000 });
  step("the device's sign-in address opens in a window, and approving it there is all it takes");

  // 3. Joined; this Chrome has no Tailscale, so the page says what to do.
  await page.waitForSelector("#check", { timeout: 40000 });
  check((await page.textContent("h1")) === "Now this phone", "the page asks for Tailscale on this phone");
  await snap(page, "this-phone");
  check(await page.evaluate(() => window.homeSecure.onTailnet(0)), "the device has said its tailnet address");
  check(await page.evaluate(() => window.homeSecure.tailnet()) === undefined, "this phone is not taken to reach the tailnet");
  await page.click("#home");
  const app = page.frameLocator("#app");
  await app.locator("#switch").waitFor({ timeout: 30000 });
  step("the device joins the tailnet; the page checks this phone once and lets it go on at home");

  // 4. The list says where each device can be reached.
  await page.goto(`${origin}/?${query}`);
  await page.click("#unlock");
  await page.waitForSelector("#device0");
  check((await page.textContent("#device0 small")) === "Anywhere", "the list says the device is reachable from anywhere");
  await snap(page, "list");
  // At home, the home address comes first: the page did not try the
  // tailnet when this phone cannot reach it.
  await page.click("#device0");
  await app.locator("#switch").waitFor({ timeout: 30000 });
  await page.waitForFunction(() => window.homeSecure.counters.reachedAt);
  const counters = await page.evaluate(() => window.homeSecure.counters);
  check(!counters.tried[0].startsWith("100."), `the home address is tried first (${counters.tried})`);
  step("the list says Anywhere, and a phone without Tailscale tries the home address first");

  // 5. Settings: off, then on again with an auth key.
  await page.goto(`${origin}/?${query}`);
  await page.click("#unlock");
  await page.click("#settings");
  check((await page.textContent("#away")).includes("On for your device"), "Settings says Tailscale is on");
  await snap(page, "settings");
  await page.click("#away");
  await page.waitForSelector("#switches input");
  check(await page.isChecked("#switches input"), "the device's switch is on");
  await snap(page, "away-from-home");
  await page.click("#switches label");
  await page.waitForFunction(() => document.querySelector("#status")?.textContent.includes("reachable at home only"), null, { timeout: 30000 });
  check(!(await page.isChecked("#switches input")), "switched off");
  check(!(await page.evaluate(() => window.homeSecure.onTailnet(0))), "the device's tailnet addresses are forgotten");
  step("switched off in Settings, the device leaves the tailnet");

  await page.click("#switches label");
  await page.waitForSelector("#key", { timeout: 30000 });
  await page.click("#key");
  await page.fill("#authKey", "not a key");
  await page.click("#add");
  await page.waitForSelector("#status.error");
  await snap(page, "auth-key");
  await page.fill("#authKey", ts.authKey);
  await page.click("#add");
  await page.waitForSelector("#check", { timeout: 40000 });
  await page.click("#home");
  await page.waitForSelector("#switches input");
  check(await page.isChecked("#switches input"), "on again");
  step("an auth key puts it back on the tailnet with no sign-in");

  // 6. A phone with Tailscale on. This Chrome has none, so a stand-in:
  // connections to the tailnet go to the device's home address, as
  // Tailscale would carry them.
  await page.addInitScript(() => {
    const Real = window.WebTransport;
    window.WebTransport = function (url, options) {
      return new Real(url.replace(/^https:\/\/100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+:/, "https://127.0.0.1:"), options);
    };
  });
  await page.goto(`${origin}/?${query}`);
  await page.click("#unlock");
  await page.click("#settings");
  await page.click("#away");
  await page.click("#switches label");
  await page.waitForFunction(() => document.querySelector("#status")?.textContent.includes("reachable at home only"), null, { timeout: 30000 });
  await page.click("#switches label");
  await page.waitForSelector("#continue", { timeout: 30000 });
  const [again] = await Promise.all([context.waitForEvent("page"), page.click("#continue")]);
  await again.waitForURL((url) => url.href.startsWith(`${ts.control}/a/`), { timeout: 30000 });
  await again.click("#approve");
  await again.waitForEvent("close", { timeout: 30000 });
  await page.waitForSelector("#open", { timeout: 40000 });
  check((await page.textContent("h1")) === "Reachable from anywhere", "this phone reaches the device through Tailscale");
  check(/^100\./.test(await page.textContent("#tsAddress")), "the page shows its tailnet address");
  await snap(page, "reachable");
  check(await page.evaluate(() => window.homeSecure.tailnet()) === true, "this phone is known to reach the tailnet");
  await page.click("#open");
  await page.waitForSelector("#switches input");
  await page.goto(`${origin}/?${query}`);
  await page.click("#unlock");
  await page.click("#device0");
  await app.locator("#switch").waitFor({ timeout: 30000 });
  await page.waitForFunction(() => window.homeSecure.counters.reachedAt);
  const tried = await page.evaluate(() => window.homeSecure.counters.tried);
  check(tried[0].startsWith("100."), `a phone that reaches the tailnet tries it first (${tried})`);
  step("a phone with Tailscale is checked once, told it reaches the device from anywhere, and tries Tailscale first");

  // 7. A device on the tailnet that cannot be reached at all: the page
  // says to turn Tailscale on.
  device.kill();
  await page.goto(`${origin}/?${query}`);
  await page.click("#unlock");
  await page.click("#device0");
  await page.waitForSelector("#retry", { timeout: 90000 });
  check((await page.textContent("h1")) === "Turn on Tailscale to reach greenhouse-1", "the page says to turn Tailscale on");
  await snap(page, "not-reachable");
  step("away and unreachable, the page says to turn Tailscale on");
} catch (error) {
  failed = true;
  console.error(`\nFAILED after ${steps.length} steps: ${error.message}`);
  const status = await page?.textContent("#status").catch(() => null);
  const panel = await page?.textContent("#panel").catch(() => null);
  console.error(`the page says: ${JSON.stringify(status)}; it shows: ${JSON.stringify(panel)}`);
  await snap(page, "failure").catch(() => {});
} finally {
  await browser.close();
  site.close();
  device.kill();
  control.kill();
}
process.exit(failed ? 1 : 0);
