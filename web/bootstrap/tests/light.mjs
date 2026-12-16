// A device with no speaker, in a real Chrome: it answers with its light,
// and the app finds it on the network.
//
//   node web/bootstrap/tests/light.mjs <dist dir> <device-sim binary>
//
// The simulated device is the real device core; its light is read from the
// simulator's state. Its Wi-Fi refuses the password "wrong-password" and
// has no network called "nowhere". A real device is found by its name on
// port 443; the simulator cannot have either, so the page is told where it
// is (`at=`), as the simulator's own link does.

import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: light.mjs <dist dir> <device-sim binary>");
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

// The device.
const device = spawn(simulator, ["--no-speaker"], { stdio: ["ignore", "pipe", "inherit"] });
const sim = await new Promise((resolve, reject) => {
  createInterface({ input: device.stdout }).once("line", (line) => resolve(JSON.parse(line)));
  device.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
});
const room = `http://127.0.0.1:${sim.control_port}`;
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

const browser = await chromium.launch({
  executablePath: process.env.CHROME || "/usr/bin/google-chrome",
  args: ["--no-sandbox"],
});
let failed = false;
let page;
const at = `127.0.0.1:${sim.udp_port}`;
const link = `${origin}/?room=${encodeURIComponent(room)}&at=${at}#${sim.pairing}`;
const light = async () => (await deviceState()).light;
const pause = (ms) => new Promise((r) => setTimeout(r, ms));
const title = (p) => p.textContent("#panel h1:not([hidden] h1)");
async function newVault(context, p) {
  await passkeys(context, p);
  await p.goto(link);
  await p.click("#passkey");
  await p.waitForSelector("#backupCode");
  await p.check("#savedCode");
  await p.click("#saved");
  await p.waitForSelector("#network");
}
try {
  const context = await browser.newContext();
  page = await context.newPage();
  page.on("console", (m) => { if (m.type() === "error") console.log(`    page error: ${m.text()}`); });
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  console.log(`Chrome ${browser.version()}\n`);

  // 1. A new device blinks blue, and the app says to expect that.
  await newVault(context, page);
  check(await light() === "waiting" && (await deviceState()).colour === "blue", "a new device's light is waiting, blue");
  const expected = page.locator("#asking .expect");
  check((await expected.textContent()).includes("short blue blink every two seconds"), "the form says what the light should be doing");
  check(await expected.locator('.light[data-light="waiting"]').count() === 1, "and draws it");
  step("a new device blinks blue, and the app shows and says what to look for");

  // 1b. The device does not hear the music (here, the music goes to a room
  // it is not in). Once the music is over the person can say its light is
  // still blue, and is told what to do, without waiting for the search.
  {
    // A phone of its own: this one has a vault already.
    const other = await browser.newContext();
    const deaf = await other.newPage();
    await passkeys(other, deaf);
    await deaf.goto(link.replace(/room=[^&#]*/, `room=${encodeURIComponent(origin)}`));
    await deaf.click("#passkey");
    await deaf.waitForSelector("#backupCode");
    await deaf.check("#savedCode");
    await deaf.click("#saved");
    await deaf.waitForSelector("#network");
    check(!(await deaf.isVisible("#unheard")), "no such button before the music");
    await deaf.fill("#network", "Attic Network");
    await deaf.fill("#password", "correct horse battery");
    await deaf.fill("#name", "greenhouse-1");
    await deaf.click("#send");
    await deaf.waitForSelector("#unheard", { state: "visible", timeout: 10000 });
    // It can be pressed at once, while the page is still looking.
    check(await deaf.isEnabled("#unheard"), "the way out can be pressed while the page looks");
    await deaf.click("#unheard", { timeout: 1000 });
    await deaf.waitForSelector("#act");
    check((await title(deaf)).includes("It did not hear the music"), `straight to what a blue light means (${await title(deaf)})`);
    check(await light() === "waiting", "and the device is still waiting");
    // Nothing found later takes the page away from that.
    await pause(9000);
    check((await title(deaf)).includes("It did not hear the music"), "and the page stays there");
    await other.close();
  }
  step("when the device did not hear the music, a tap after it says so and leads back to playing it");

  // 2. The wrong password. The device says nothing (it cannot); its light
  // turns red and stays red. The app looks for it, does not find it, and
  // asks what the light is doing.
  await page.fill("#network", "Attic Network");
  await page.fill("#password", "wrong-password");
  await page.fill("#name", "greenhouse-1");
  await page.click("#send");
  await page.waitForSelector("#light0", { timeout: 30000 });
  check(await light() === "wrong-password" && (await deviceState()).colour === "red", "the light says the password was refused");
  check((await page.textContent("#panel h1")).includes("What is its light doing?"), "the app asks about the light");
  check((await page.textContent("#panel p")).includes("greenhouse-1"), "and names the device");
  const options = await page.locator(".lights button").allTextContents();
  check(options.length === 8 && options.every((o) => /^[A-Z][a-z ]+[:,] /.test(o.trim())), `every choice names a colour and a rhythm (${options.join(" | ")})`);
  await page.locator(".lights button", { hasText: "Red: three quick flashes" }).click();
  await page.waitForSelector("#act");
  check((await page.textContent("#panel h1")) === "The Wi-Fi password was wrong", "red means the password");
  check((await page.textContent("#act")) === "Change the password", "and the way on is to change it");
  await page.click("#act");
  await page.waitForSelector("#network");
  check(await page.inputValue("#network") === "Attic Network" && await page.inputValue("#name") === "greenhouse-1", "the rest of the form is as it was");
  check(await page.evaluate(() => document.activeElement.id) === "password", "and the password is ready to retype");
  check(await light() === "wrong-password", "the light is still red: it stays until the next attempt");
  step("a wrong password: a red light that stays, and the app asks about the light and leads back to the password");

  // 3. A network that is not there: magenta.
  await page.fill("#password", "correct horse battery");
  await page.fill("#network", "nowhere");
  await page.click("#send");
  await page.waitForSelector("#light0", { timeout: 30000 });
  check(await light() === "network-not-found" && (await deviceState()).colour === "magenta", "the light says the network was not found");
  await page.locator(".lights button", { hasText: "Pink: two long flashes" }).click();
  await page.waitForSelector("#act");
  check((await page.textContent("#act")) === "Change the network name", "pink leads to the network's name");
  await page.click("#act");
  check(await page.evaluate(() => document.activeElement.id) === "network", "which is ready to retype");
  step("a network that is not there: a pink light, and the app leads back to its name");

  // 4. Everything right. Nothing is said; the app finds the device, is let
  // in, and only then calls it connected and keeps it.
  await page.fill("#network", "Attic Network");
  await page.click("#send");
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  const state = await deviceState();
  check(state.owned && state.hostname === "greenhouse-1" && state.connections === 1, "the device is set up and connected");
  check(["hearing", "online"].includes(state.light), `its light keeps time to the end of the music, then is steady (${state.light})`);
  await new Promise((r) => setTimeout(r, 4000));
  check(await light() === "online" && (await deviceState()).colour === "green", "steady green");
  step("the right details: no answer by sound, the app finds the device and is let in");

  // 5. A stranger with the QR code can find the device (it is on the
  // network) but is not let in, so is never told it is connected and
  // keeps nothing.
  await fetch(`${room}/listen`, { method: "POST" });
  const stranger = await browser.newContext();
  const other = await stranger.newPage();
  await newVault(stranger, other);
  await other.fill("#network", "Evil Network");
  await other.fill("#password", "password123");
  await other.fill("#name", "mine-now");
  await other.click("#send");
  await other.waitForSelector("#status.error", { timeout: 30000 });
  check(await other.isVisible("#network"), "the stranger is back at the form");
  check(await other.evaluate(() => window.homeSecure.devices()) === 0, "with no device kept");
  const after = await deviceState();
  check(after.users === 1 && after.hostname === "greenhouse-1", "and the device is unchanged");
  check(after.light === "not-for-this-device" && after.colour === "cyan", `its light says it heard a request that was not its owner's (${after.light})`);
  step("a stranger who finds the device is not let in, is not told otherwise, and keeps nothing");
} catch (error) {
  failed = true;
  console.error(`\nFAILED after ${steps.length} steps: ${error.message}`);
  if (page) await page.screenshot({ path: "light-failure.png" }).catch(() => {});
} finally {
  await browser.close();
  site.close();
  device.kill();
}
process.exit(failed ? 1 : 0);
