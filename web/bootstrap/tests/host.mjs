// The page as it runs inside the iPhone app (ios/), in Chrome: the app's own
// bridge (ios/page/host.js) with a stand-in for the app behind it. What the
// app is told, and what it asks. The app itself is tested on a Mac
// (.github/workflows/ios.yml).
//
//   node web/bootstrap/tests/host.mjs <dist dir> <device-sim binary>

import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: node host.mjs <dist dir> <device-sim binary>");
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

async function startDevice() {
  const child = spawn(simulator, ["--no-speaker"], { stdio: ["ignore", "pipe", "inherit"] });
  const sim = await new Promise((resolve, reject) => {
    createInterface({ input: child.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    child.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
  });
  const room = `http://127.0.0.1:${sim.control_port}`;
  return { child, sim, room, state: async () => (await fetch(`${room}/state`)).json() };
}
const devices = [await startDevice()];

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

const browser = await chromium.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome", args: ["--no-sandbox"] });
const [{ sim, room }] = devices;
const query = `room=${encodeURIComponent(room)}&at=127.0.0.1:${sim.udp_port}`;
const bridge = readFileSync(new URL("../../../ios/page/host.js", import.meta.url), "utf8").replace(/^\/\/.*\n/gm, "");

// The app: what it keeps outlives the page.
const app = { kept: {}, locks: {}, shelf: {}, said: [], asked: 0, states: [] };
const answers = {
  keep: ({ name, value }) => { if (value === null) delete app.kept[name]; else app.kept[name] = value; },
  newLock: () => { const credential = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64"); app.locks[credential] = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64"); return { credential, secret: app.locks[credential] }; },
  openLock: ({ credentials }) => { app.asked += 1; const credential = credentials.find((c) => app.locks[c]); if (!credential) throw new Error("no such lock"); return { credential, secret: app.locks[credential] }; },
  take: ({ shelf, name }) => app.shelf[`${shelf}/${name}`] ?? null,
  put: ({ shelf, name, data }) => { app.shelf[`${shelf}/${name}`] = data; },
  home: ({ state }) => { app.states.push(state); app.on = "home"; },
  screen: () => { app.on = "page"; },
  device: ({ name }) => { app.on = `device ${name}`; },
};
const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
const until = async (what, happens, seconds = 60) => {
  for (let i = 0; i < seconds * 10; i += 1) { if (await happens()) return; await new Promise((r) => setTimeout(r, 100)); }
  throw new Error(`never: ${what}; the app shows ${app.on}, last told ${JSON.stringify(app.states.at(-1))}`);
};
async function start(link = "") {
  const page = await context.newPage();
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  await page.exposeFunction("appAnswers", (message) => { app.said.push(message.what); return answers[message.what](message); });
  const given = { name: "Home Secure on iPhone", lock: "Face ID", query, origin: "home-secure-app://app", kept: app.kept };
  await page.addInitScript(`if (window === top) { window.webkit = { messageHandlers: { homeSecure: { postMessage: (m) => window.appAnswers(m) } } }; (${bridge.trim()})(${JSON.stringify(given)}); }`);
  await page.goto(`${origin}/#${link}`);
  return page;
}
const last = () => app.states.at(-1);

let failed = false;
let page;
try {
  page = await start(sim.pairing);
  await page.waitForSelector("#passkey");
  check((await page.textContent("#passkey")) === "Lock with Face ID", "it says what the lock is");
  await page.click("#passkey");
  await page.waitForSelector("#backupCode");
  await page.check("#savedCode");
  await page.click("#saved");
  await page.fill("#name", "attic");
  await page.fill("#network", "Attic Network");
  await page.fill("#password", "correct horse battery");
  await page.click("#send");
  await until("the device's screen", () => app.on === "device attic");
  await page.frameLocator("#app").locator("#switch").waitFor();
  check(await page.evaluate(() => localStorage.length) === 0, "nothing is kept in the page");
  check(!JSON.stringify(app.kept).includes(sim.pairing) && app.kept["home-secure/vault/v1"], "the app keeps the vault, encrypted");
  check(Object.keys(app.shelf).length === 1, "and the device's app");
  step("a device is set up inside the app, with a lock from its keychain");

  await page.evaluate(() => window.homeSecureApp.leave());
  await until("the list", () => app.on === "home");
  check(last().message === "" && last().places.length === 1 && last().places[0].name === "attic" && !last().places[0].group, `the list (${JSON.stringify(last())})`);
  const { id } = last().places[0];
  for (let i = 0; i < 2; i += 1) {
    await page.evaluate((which) => window.homeSecureApp.open(which), id);
    await until("the device again", () => app.on === "device attic");
    // It answers once, however often it was opened before.
    const box = page.frameLocator("#app").locator("#switch");
    await box.waitFor();
    const before = await box.textContent();
    await box.click();
    await until("its switch", async () => (await box.textContent()) !== before);
    await page.evaluate(() => window.homeSecureApp.leave());
    await until("the list again", () => app.on === "home");
  }
  check(await page.evaluate(() => window.homeSecure.counters.appDownloads) === 1, "its app is fetched once");
  step("the list is the app's: opened, left, and opened again");

  // Left in the middle of whatever it asks the device by itself, and opened again at once: what
  // is still under way for the one before is not to get into the next one's session. Safari
  // hands out a stream some time after it was asked for, also when the connection is over by then.
  await page.evaluate(() => {
    const real = WebTransport.prototype.createBidirectionalStream;
    WebTransport.prototype.createBidirectionalStream = async function late() {
      const stream = await real.call(this);
      await new Promise((resolve) => setTimeout(resolve, 40));
      return stream;
    };
  });
  await page.evaluate((which) => window.homeSecureApp.open(which), id);
  for (let i = 0; i < 20; i += 1) {
    await until(`the device, time ${i}`, () => app.on === "device attic", 20);
    await page.evaluate(async ([which, ms]) => {
      window.homeSecure.locally();
      await new Promise((resolve) => setTimeout(resolve, ms));
      window.homeSecureApp.leave();
      await window.homeSecureApp.open(which);
    }, [id, i * 5]);
  }
  await until("the device at last", () => app.on === "device attic", 20);
  await page.evaluate(() => window.homeSecureApp.leave());
  await until("the list once more", () => app.on === "home");
  step("it can be left and opened again at any moment");

  await page.close();
  page = await start();
  await until("the list after a restart", () => app.on === "home" && app.asked === 1);
  check(last().places[0].id === id, "the same place");
  await page.evaluate(() => window.homeSecureApp.settings());
  await until("settings", () => app.on === "page");
  await page.click("#done");
  await until("back", () => app.on === "home");
  await page.evaluate((code) => window.homeSecureApp.scanned(code), sim.pairing);
  check(last().message.includes("already"), last().message);
  await page.evaluate(() => window.homeSecureApp.scanned("nonsense"));
  check(last().isError && last().message.includes("not a Home Secure code"), last().message);
  await page.evaluate((which) => window.homeSecureApp.remove(which), last().places[0].devices[0].id);
  check(last().places.length === 0 && last().undo, "removed");
  await page.evaluate(() => window.homeSecureApp.undo());
  check(last().places.length === 1 && !last().undo, "and back");
  step("it opens by itself with the lock, and takes codes");

  await page.evaluate((which) => window.homeSecureApp.open(which), id);
  await until("the device", () => app.on === "device attic");
  devices[0].child.kill();
  await until("being told that it is lost", () => app.on === "home", 90);
  check(last().lost && last().message.includes("Lost the connection"), last().message);
  await page.evaluate((which) => window.homeSecureApp.open(which), id);
  await until("what to do about it", () => app.on === "page");
  await page.click("#others");
  await until("the list", () => app.on === "home");
  step("it says when a device is lost, and what to do when it cannot be reached");

  // The list is the app's to draw, in the language that was chosen: its own sentences are in the same files.
  const german = new Map(readFileSync(new URL("../../words/de.tsv", import.meta.url), "utf8").split("\n").map((line) => line.split("\t")));
  await page.evaluate(() => window.homeSecureApp.tongue("de"));
  check(app.kept["home-secure/tongue"] === "de" && app.kept["home-secure/tongue-warned"] === "de", "the app keeps the language");
  await page.evaluate(() => window.homeSecureApp.scanned("nonsense"));
  check(last().message === german.get("That is not a Home Secure code.") && last().places[0].name === "attic", `told in German (${JSON.stringify(last())})`);
  await page.evaluate(() => window.homeSecureApp.settings());
  await until("settings", () => app.on === "page");
  await page.getByText(german.get("This translation was made by a machine, and nobody has checked it.")).waitFor();
  await page.click("#done");
  await until("the list", () => app.on === "home");
  await page.evaluate(() => window.homeSecureApp.tongue(""));
  await page.evaluate(() => window.homeSecureApp.scanned("nonsense"));
  check(app.kept["home-secure/tongue"] === "" && last().message === "That is not a Home Secure code.", "and in English again");
  step("the app and the page are in the same language");
} catch (error) {
  failed = true;
  console.log(`\nFAILED after ${steps.length} steps: ${error.message}\nthe page says ${JSON.stringify(await page?.textContent("body").catch(() => "")).slice(0, 400)}`);
} finally {
  await browser.close();
  devices.forEach((d) => d.child.kill());
  site.close();
}
process.exit(failed ? 1 : 0);
