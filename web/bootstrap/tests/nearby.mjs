// The ways to set a device up other than by sound, in a real Chrome: over
// Bluetooth, over the device's own Wi-Fi, and through a device near it that is
// set up already.
//
//   node web/bootstrap/tests/nearby.mjs <dist dir> <device-sim binary>
//
// The simulated device is the real device core. Its own Wi-Fi network is
// this computer's loopback at the ports the device would have there, and it
// does not know the date, as a new device does not: the port tells it.
// Bluetooth is a stand-in for the browser's `navigator.bluetooth` that
// carries each write and notification to the simulator over HTTP, and is as
// strict as the real one about what a page may do. Devices hear each other's radio
// over this computer's loopback, if they are on the same channel at that moment.

import { spawn } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: nearby.mjs <dist dir> <device-sim binary>");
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
const pause = (ms) => new Promise((r) => setTimeout(r, ms));

const running = [];
async function device(ways, ...more) {
  const child = spawn(simulator, ["--no-speaker", "--onboarding", ways, ...more], { stdio: ["ignore", "pipe", process.env.VERBOSE ? "inherit" : "ignore"] });
  running.push(child);
  const sim = await new Promise((resolve, reject) => {
    createInterface({ input: child.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    child.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
  });
  const room = `http://127.0.0.1:${sim.control_port}`;
  // The name it goes by, from the fingerprint in its code.
  const code = Buffer.from(sim.pairing, "base64url");
  const name = `Home Secure ${code.subarray(65, 67).toString("hex").toUpperCase()}`;
  return {
    ...sim, room, code, name,
    state: async () => (await fetch(`${room}/state`)).json(),
    stop: () => child.kill(),
  };
}

const types = { ".html": "text/html", ".js": "text/javascript", ".wasm": "application/wasm" };
// Whether the page's server can be reached: not from a device's own Wi-Fi.
let internet = true;
const site = http.createServer((request, response) => {
  if (!internet) return request.socket.destroy();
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

// Stands in for the browser's Bluetooth. `nearby` is the devices in range:
// name and simulator. `window.radio` is what happened, and lets a test
// close the browser's list without choosing.
function standIn(nearby) {
  const SERVICE = "7d5c0001-6b1e-4f0a-9a53-486f6d655365";
  const radio = window.radio = { asked: [], writes: 0, dismiss: false, connected: 0 };
  const fail = (name, message) => { throw new DOMException(message, name); };
  class Characteristic extends EventTarget {
    constructor(uuid, device, room) { super(); Object.assign(this, { uuid, device, room, value: null }); }
    async writeValueWithResponse(value) {
      if (!this.device.gatt.connected) fail("NetworkError", "GATT Server is disconnected.");
      if (!this.uuid.startsWith("7d5c0002")) fail("NotSupportedError", "GATT operation not permitted.");
      if (value.byteLength > 20) fail("InvalidModificationError", "more than a link may carry");
      radio.writes += 1;
      const { status } = await fetch(`${this.room}/bluetooth`, { method: "POST", body: value });
      if (status === 400) fail("NotSupportedError", "GATT Error Unknown.");
      if (status !== 204) fail("NetworkError", "out of range");
    }
    async startNotifications() {
      if (!this.uuid.startsWith("7d5c0003")) fail("NotSupportedError", "GATT operation not permitted.");
      const poll = async () => {
        while (this.device.gatt.connected) {
          const answer = await fetch(`${this.room}/bluetooth`);
          if (answer.status === 200) {
            this.value = new DataView(await answer.arrayBuffer());
            this.dispatchEvent(new Event("characteristicvaluechanged"));
          } else await new Promise((r) => setTimeout(r, 30));
        }
      };
      poll().catch(() => {});
      return this;
    }
  }
  const bluetooth = {
    getAvailability: async () => true,
    async requestDevice({ filters, optionalServices }) {
      if (!navigator.userActivation.isActive) fail("SecurityError", "Must be handling a user gesture to show a permission request.");
      radio.asked.push(filters);
      const found = nearby.find(({ name }) => filters.some((filter) => filter.name === name));
      if (radio.dismiss || !found) fail("NotFoundError", "User cancelled the requestDevice() chooser.");
      const device = Object.assign(new EventTarget(), { name: found.name });
      device.gatt = {
        connected: false,
        async connect() { this.connected = true; radio.connected += 1; return this; },
        disconnect() { if (this.connected) { this.connected = false; radio.connected -= 1; } },
        async getPrimaryService(uuid) {
          if (!optionalServices?.includes(uuid)) fail("SecurityError", "Origin is not allowed to access the service.");
          if (uuid !== SERVICE) fail("NotFoundError", "No Services matching UUID found in Device.");
          return { getCharacteristic: async (id) => new Characteristic(id, device, found.room) };
        },
      };
      return device;
    },
  };
  Object.defineProperty(Navigator.prototype, "bluetooth", { configurable: true, get: () => bluetooth });
}

const browser = await chromium.launch({
  executablePath: process.env.CHROME || "/usr/bin/google-chrome",
  args: ["--no-sandbox"],
});
console.log(`Chrome ${browser.version()}\n`);

let page;
const shots = process.env.SHOTS;
if (shots) mkdirSync(shots, { recursive: true });
const shot = async (name) => { if (shots) await page.screenshot({ path: join(shots, `${name}.png`) }); };

// A phone that has just scanned `target`'s code, at the first screen of
// connecting it. `radios` is what its Bluetooth finds, if it has Bluetooth.
async function phone(target, { radios = null, query = "" } = {}) {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  page = await context.newPage();
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  if (radios) await page.addInitScript(standIn, radios.map(({ name, room }) => ({ name, room })));
  else await page.addInitScript(() => { delete Navigator.prototype.bluetooth; });
  await page.addInitScript(() => {
    window.played = 0;
    const start = AudioBufferSourceNode.prototype.start;
    AudioBufferSourceNode.prototype.start = function (...args) { window.played += 1; return start.apply(this, args); };
  });
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
    },
  });
  await page.goto(`${origin}/?room=${encodeURIComponent(target.room)}${query}#${target.pairing}`);
  return context;
}
async function newVault() {
  await page.click("#passkey");
  await page.waitForSelector("#backupCode");
  await page.check("#savedCode");
  await page.click("#saved");
  await page.waitForSelector("#network");
}
const fill = async (password = "correct horse battery", network = "Attic Network") => {
  if (await page.isVisible("#useAnother")) await page.click("#useAnother");
  await page.fill("#network", network);
  await page.fill("#password", password);
  await page.fill("#name", "greenhouse-1");
};
const opened = () => page.frameLocator("#app").locator("#switch").waitFor({ timeout: 40000 });
const error = async () => { await page.waitForSelector("#status.error", { timeout: 20000 }); return page.textContent("#status"); };
const focused = () => page.evaluate(() => document.activeElement.id);
const route = () => page.evaluate(() => window.homeSecure.route());

let failed = false;
try {
  // 1. Both have Bluetooth: straight to it, with nothing to choose.
  {
    const all = await device("sound,wifi,bluetooth");
    check(all.code[0] === 2 && all.code.length === 162 && all.code[161] === 7, "the code lists the three ways");
    const context = await phone(all, { radios: [all], query: "&setup=127.0.0.1" });
    await newVault();
    check(await route() === "bluetooth", `Bluetooth is taken without asking (${await route()})`);
    check((await page.textContent("#asking p")).includes("over Bluetooth"), "the form says how the details go");
    check(!(await page.isVisible("#another")), "and offers no other way");
    await shot("bluetooth-form");
    step("a device with every way, a browser with Bluetooth: Bluetooth, without being asked");

    // The browser's list closed without choosing.
    await fill("wrong-password");
    await page.evaluate(() => { window.radio.dismiss = true; });
    await page.click("#send");
    check((await error()).includes(`Choose ${all.name}`), "closing the list says what to choose");
    check((await page.evaluate(() => window.radio.asked))[0][0].name === all.name, "the list was only ever of this device");
    check(await page.inputValue("#network") === "Attic Network", "the form is as it was");
    check((await page.textContent("#another")) === "Use sound instead", "now another way is offered");
    await shot("bluetooth-dismissed");
    step("closing the browser's list without choosing: back at the form, with another way offered");

    // The wrong password: the device says so itself.
    await page.evaluate(() => { window.radio.dismiss = false; });
    await page.click("#send");
    check((await error()).includes("password was refused"), `the device's own answer (${await page.textContent("#status")})`);
    check(await focused() === "password", "the password is ready to retype");
    check(await page.evaluate(() => window.radio.connected) === 0, "the Bluetooth connection is closed");
    check((await all.state()).light === "wrong-password", "the light says it too");
    await shot("bluetooth-wrong-password");
    step("a wrong password comes back in words over Bluetooth, with no question about the light");

    await page.fill("#password", "correct horse battery");
    await page.click("#send");
    await page.waitForSelector("#air", { state: "visible" });
    await shot("bluetooth-sending");
    await opened();
    const state = await all.state();
    check(state.owned && state.hostname === "greenhouse-1" && state.connections === 1, "the device is set up and connected");
    const after = await page.evaluate(() => ({ played: window.played, dials: window.homeSecure.counters.dials }));
    check(after.played === 0, "no music was played");
    check(after.dials === 1, `one connection was tried: the device said where it is (${after.dials})`);
    step("set up over Bluetooth: no sound, and found at the first attempt because it said where it is");
    await context.close();

    // Someone else with the code, once it has an owner.
    await fetch(`${all.room}/listen`, { method: "POST" });
    const stranger = await phone(all, { radios: [all] });
    await newVault();
    await fill();
    await page.click("#send");
    check((await error()).includes("already belongs to someone"), "a stranger is told it has an owner");
    check(await page.evaluate(() => window.homeSecure.devices()) === 0, "and keeps nothing");
    check((await all.state()).users === 1, "and the device is unchanged");
    step("a stranger is told over Bluetooth that the device has an owner");
    await stranger.close();
    all.stop();
  }

  // 2. No Bluetooth in the browser: sound before the device's own Wi-Fi.
  {
    const all = await device("sound,wifi,bluetooth");
    const context = await phone(all, { query: `&at=127.0.0.1:${all.udp_port}&setup=127.0.0.1` });
    await newVault();
    check(await route() === "sound", `sound, not its Wi-Fi (${await route()})`);
    await fill();
    await page.click("#send");
    await opened();
    step("the same device, a browser without Bluetooth: sound, since its own Wi-Fi is the last resort");
    await context.close();
    all.stop();
  }

  // 3. Its own Wi-Fi is the only way both have.
  {
    const wifi = await device("wifi,bluetooth");
    const context = await phone(wifi, { query: "&setup=127.0.0.1" });
    await newVault();
    check(await route() === "wifi", `its own Wi-Fi (${await route()})`);
    await shot("wifi-form");
    await fill("wrong-password");
    await page.click("#send");
    await page.waitForSelector("#onIt");
    check((await page.textContent(".plan")).includes(`Join ${wifi.name}`), "the page says which network to join");
    check(!(await page.isVisible("#another")), "there is no other way to offer");
    await shot("wifi-join");
    // Nothing yet has told the device the date.
    await page.click("#onIt");
    check((await error()).includes("password was refused"), `the device's own answer (${await page.textContent("#status")})`);
    check(await focused() === "password", "the password is ready to retype");
    await shot("wifi-wrong-password");
    step("only its own Wi-Fi in common: the page says what to join, and a device that does not know the date is reached there");

    // Still on its Wi-Fi: not asked to join it again.
    await page.fill("#password", "correct horse battery");
    await page.click("#send");
    await page.waitForFunction(() => document.querySelector("#airTitle")?.textContent === "Almost there", null, { timeout: 15000 });
    await shot("wifi-almost");
    await opened();
    const state = await wifi.state();
    check(state.owned && state.connections === 1, "set up, and connected on the owner's network");
    check(await page.evaluate(() => window.homeSecure.counters.dials) === 3, "three connections: two on its Wi-Fi, one at home");
    step("the right password, sent without joining again; then found on the owner's network");
    await context.close();

    // Set up and past the last moments of its own Wi-Fi: nobody is answered there.
    await pause(5500);
    const late = await phone(wifi, { query: "&setup=127.0.0.1" });
    await newVault();
    await fill();
    await page.click("#send");
    await page.click("#onIt");
    check((await error()).includes(`This phone is not on ${wifi.name} yet`), "a phone that is not on it is told so");
    await shot("wifi-not-joined");
    step("a device that has been set up no longer answers there, and a phone that is not on its Wi-Fi is told what to do");
    await late.close();
    wifi.stop();
  }

  // 4. Coming back to the page from the Wi-Fi settings goes on by itself.
  {
    const wifi = await device("wifi");
    const context = await phone(wifi, { query: "&setup=127.0.0.1" });
    await newVault();
    await fill();
    await page.click("#send");
    await page.waitForSelector("#onIt");
    await page.evaluate(() => {
      const show = (state) => {
        Object.defineProperty(document, "visibilityState", { configurable: true, get: () => state });
        document.dispatchEvent(new Event("visibilitychange"));
      };
      show("hidden");
      show("visible");
    });
    await opened();
    step("coming back to the page from the Wi-Fi settings carries on with nothing to press");
    await context.close();
    wifi.stop();
  }

  // A device with a socket for a network cable, and Wi-Fi: whichever it is on.
  {
    const wired = await device("cable,sound,bluetooth");
    let context = await phone(wired, { radios: [wired], query: `&at=127.0.0.1:${wired.udp_port}` });
    await page.click("#passkey");
    await page.waitForSelector("#backupCode");
    await page.check("#savedCode");
    await page.click("#saved");
    await page.waitForSelector("#name");
    check(await route() === "cable", `its cable is in: found on the network (${await route()})`);
    check(!(await page.isVisible("#network")), "and nobody is asked for a Wi-Fi network");
    await page.fill("#name", "greenhouse-1");
    await page.click("#send");
    await opened();
    check((await wired.state()).owned, "it is set up");
    step("a device with a socket for a cable, and one in it: set up over the network, with no Wi-Fi asked for");
    await context.close();
    wired.stop();

    const loose = await device("cable,sound,bluetooth");
    // Nobody is where it would be.
    context = await phone(loose, { radios: [loose], query: "&at=127.0.0.1:9" });
    await newVault();
    check(await route() === "bluetooth", `no cable is in it: the next way (${await route()})`);
    step("the same with no cable in it: Bluetooth, without being asked");
    await context.close();
    loose.stop();
  }

  // 5. Bluetooth is the only way, and the browser has none.
  {
    const only = await device("bluetooth");
    const context = await phone(only);
    await page.waitForFunction(() => document.querySelector("#panel h1")?.textContent.includes("another browser"));
    await shot("no-way");
    step("no way in common: the page says which browsers have one, before anything is asked for");
    await context.close();

    // And a device whose request was for another one: the code was from
    // the wrong box, but it is the device that answers to the name.
    const other = await device("bluetooth");
    const mixed = await phone(only, { radios: [{ name: only.name, room: other.room }] });
    await newVault();
    await fill();
    await page.click("#send");
    check((await error()).includes("did not accept that"), "a refused request says so");
    check(!(await other.state()).owned && (await other.state()).light === "not-for-this-device", "and the device ignored it");
    step("a request sealed for another device is refused, and the page says to check the code");
    await mixed.close();
    only.stop();
    other.stop();
  }

  // 6. Somebody who has a device: the next is set up through it.
  {
    const AIR = 41200 + Math.floor(Math.random() * 1000) * 10;
    const first = await device("bluetooth,neighbour", "--air", AIR);
    const context = await phone(first, { radios: [first] });
    await newVault();
    check(await route() === "bluetooth", `the first has nobody to go through (${await route()})`);
    await fill();
    await page.click("#send");
    await opened();

    const scan = async (next) => {
      await page.goto("about:blank");
      await page.goto(`${origin}/?room=${encodeURIComponent(next.room)}#${next.pairing}`);
      await page.click("#unlock");
      await page.waitForSelector("#name");
    };
    const second = await device("bluetooth,neighbour", "--air", AIR);
    await scan(second);
    check(await route() === "neighbour", `the second goes through the first (${await route()})`);
    check(!(await page.isVisible("#another")), "with no other way offered");
    // The first has joined the Wi-Fi: there is only a name to give.
    check((await page.textContent("#wifiKnownName")) === "Attic Network" && !(await page.isVisible("#network")), "the Wi-Fi of last time, in a line");
    await pause(500);
    await shot("wifi-known");
    await page.click("#useAnother");
    check(await page.isVisible("#network") && (await page.inputValue("#network")) === "" && (await page.inputValue("#password")) === "" && (await focused()) === "network", "another can be given, from nothing");
    await pause(200);
    await shot("wifi-another");
    await page.click("#useKnown");
    check(!(await page.isVisible("#network")) && await page.isVisible("#wifiKnown"), "and that taken back");
    step("the second device: the Wi-Fi is filled in, and another can be given");
    await fill("wrong-password", "Barn Network");
    await page.fill("#name", "shed");
    await page.click("#send");
    await page.waitForSelector("#air", { state: "visible" });
    await shot("neighbour-sending");
    check((await error()).includes("password was refused"), `the device's own answer (${await page.textContent("#status")})`);
    check(await focused() === "password", "the password is ready to retype");
    check((await page.evaluate(() => window.homeSecure.homeWifi())).network === "Attic Network", "what did not work is not kept");
    step("a second device: through the first, by radio; a wrong password comes back in words");

    await page.fill("#password", "correct horse battery");
    await page.click("#send");
    await opened();
    const state = await second.state();
    check(state.owned && state.hostname === "shed", "the second is set up");
    check(await page.evaluate(() => window.radio.asked.length) === 0, "nobody was asked about Bluetooth");
    check(await page.evaluate(() => window.homeSecure.devices()) === 2, "both are in the list");
    check((await page.evaluate(() => window.homeSecure.homeWifi())).network === "Barn Network", "the Wi-Fi that worked last is the one kept");
    step("and with the right one it is set up, with nothing to choose, hear or join");

    // Out of reach of the others: this phone does it.
    const far = await device("bluetooth,neighbour");
    await scan(far);
    await page.fill("#name", "barn");
    const from = Date.now();
    await page.click("#send");
    await page.waitForFunction(() => document.querySelector("#status").textContent.includes("so this phone will"), null, { timeout: 25000 });
    check(await route() === "bluetooth", "Bluetooth is next");
    check((await page.textContent("#wifiKnownName")) === "Barn Network" && (await page.inputValue("#name")) === "barn", "the form is as it was");
    await shot("neighbour-out-of-reach");
    step(`out of reach of them: after ${Math.round((Date.now() - from) / 1000)} s this phone offers to do it itself, over Bluetooth`);

    // The others are off.
    first.stop();
    second.stop();
    await pause(300);
    await scan(far);
    await fill();
    await page.click("#send");
    await page.waitForFunction(() => document.querySelector("#status").textContent.includes("so this phone will"), null, { timeout: 40000 });
    step("the same when the others are off");
    await context.close();
    far.stop();
  }

  // 7. The owner's Wi-Fi is gone: the device makes its own, and works as before.
  {
    const own = await device("wifi,bluetooth");
    const context = await phone(own, { radios: [own], query: "&setup=127.0.0.1" });
    await newVault();
    await fill();
    await page.click("#send");
    await opened();
    const again = async () => {
      await page.goto("about:blank");
      await page.goto(`${origin}/?setup=127.0.0.1`);
      await page.click("#unlock");
      await page.waitForSelector("#panel .devices");
    };
    const pick = () => page.click(".devices li .open");
    const wifi = () => page.evaluate(() => window.homeSecure.wifi());

    await again();
    check(await wifi() === undefined, "off, unless it is switched on");
    await page.click("#settings");
    await shot("backup-settings");
    await page.click("#down");
    await shot("backup-off");
    await page.click("#switches input");
    await page.waitForFunction(() => document.querySelector("#status").textContent.includes("when yours is down"), null, { timeout: 20000 });
    const { name, password } = await wifi();
    check(name === `${own.name} backup` && /^([0-9a-z]{4}-){3}[0-9a-z]{4}$/.test(password), `its name and password are kept (${name})`);
    await pause(500);
    await shot("backup-on");
    // The Wi-Fi for new devices can be forgotten, and that undone.
    await page.click("#done");
    const kept = () => page.evaluate(() => window.homeSecure.homeWifi()?.password ?? null);
    await pause(500);
    await shot("wifi-settings");
    await page.click("#forget");
    await page.waitForFunction(() => document.querySelector("#forget").textContent === "Undo");
    check(await kept() === null, "forgotten");
    await page.click("#forget");
    await page.waitForFunction(() => document.querySelector("#forget").textContent === "Forget");
    check(await kept() === "correct horse battery", "and back");
    await page.click("#forget");
    await page.waitForFunction(() => document.querySelector("#forget").textContent === "Undo");
    await again();
    check(await kept() === null, "forgotten for good");
    step("Settings: backup Wi-Fi switched on for a device, its name and password kept");

    // Gone, but not for long enough.
    const gone = (seconds) => fetch(`${own.room}/network?gone=${seconds}`, { method: "POST" });
    await gone(20);
    await again();
    await pick();
    await page.waitForSelector("#straight", { timeout: 40000 });
    await pause(500);
    await shot("backup-lost");
    await page.click("#straight");
    check((await page.textContent("#wifiPassword")) === password && (await page.textContent("#wifiName")) === name, "the page says what to join, and with what");
    await pause(500);
    await shot("backup-join");
    await page.click("#onIt");
    check((await error()).includes("is not on"), "a phone that is not on it is told so");
    step("the Wi-Fi goes: the page says how to join the device's own, and that it is not there yet");

    await gone(90);
    await page.click("#onIt");
    await opened();
    await page.frameLocator("#app").locator("#switch").click();
    await page.waitForFunction(async (room) => (await (await fetch(`${room}/state`)).json()).output, own.room, { timeout: 10000 });
    step("once it is, the device's app works over it");

    internet = false;
    await again();
    await pick();
    await opened();
    internet = true;
    check((await page.evaluate(() => window.homeSecure.counters.tried)).length === 2, "after the likeliest address, its own Wi-Fi is tried");
    step("and the next time there is nothing to press: a phone that knows that Wi-Fi is on it by itself, and the page opens from what it keeps");

    // Back again.
    await page.goto("about:blank");
    await fetch(`${own.room}/network`, { method: "POST" });
    await again();
    await pick();
    await opened();
    check((await page.evaluate(() => window.homeSecure.counters.tried)).length === 1, "found where it was");
    step("the Wi-Fi is back: all as before");
    await context.close();
    own.stop();
  }
} catch (problem) {
  failed = true;
  console.error(`\nFAILED after ${steps.length} steps: ${problem.message}`);
  if (page) await page.screenshot({ path: "nearby-failure.png" }).catch(() => {});
} finally {
  await browser.close();
  site.close();
  for (const child of running) child.kill();
}
process.exit(failed ? 1 : 0);
