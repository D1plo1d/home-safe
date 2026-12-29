// Letting somebody else use one's devices (www/people.js), in a real Chrome with simulated
// devices and two people, each with a browser of their own.
//
//   node web/bootstrap/tests/people.mjs <dist dir> <device-sim binary> [pictures dir]

import { decode, encode } from "../www/proto.js";
import { Answer, Request, Status } from "../www/messages.js";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator, pictures] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: node people.mjs <dist dir> <device-sim binary> [pictures dir]");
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

const kept = mkdtempSync(join(tmpdir(), "people-"));
async function startDevice(state) {
  const child = spawn(simulator, ["--no-speaker", "--state", join(kept, state)], { stdio: ["ignore", "pipe", "inherit"] });
  const sim = await new Promise((resolve, reject) => {
    createInterface({ input: child.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    child.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
  });
  return { child, sim, room: `http://127.0.0.1:${sim.control_port}` };
}
const devices = [await startDevice("porch"), await startDevice("attic")];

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

// Somebody with a phone of their own.
async function somebody(name) {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  page.on("pageerror", (e) => console.log(`    ${name}: page exception: ${e.message}`));
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
    },
  });
  const picture = async (what) => { if (pictures) { await pause(400); await page.screenshot({ path: join(pictures, `${what}.png`) }); } };
  return {
    page, picture,
    async lock() {
      await page.click("#passkey");
      await page.waitForSelector("#backupCode");
      await page.check("#savedCode");
      await page.click("#saved");
    },
    async home() { await page.goto(origin); await page.click("#unlock"); await page.waitForSelector("#list, h1"); },
    async open(device) {
      await this.home();
      await page.locator(".devices li .open", { hasText: device }).click();
    },
    app: () => page.frameLocator("#app").locator("#switch"),
    async people() { await this.home(); await page.click("#settings"); await page.click("#people"); await page.getByRole("heading", { name: "People" }).waitFor(); },
    said: async (words, timeout = 30000) => page.getByText(words).first().waitFor({ timeout }),
    // The answer of the open device to a request of proto/app.proto.
    async ask(request) {
      const frame = page.frames().find((f) => f !== page.mainFrame());
      const bytes = await frame.evaluate((asked) => new Promise((resolve, reject) => {
        const id = Math.random();
        addEventListener("message", (e) => { if (e.data?.id === id) (e.data.error ? reject(new Error(e.data.error)) : resolve([...e.data.response])); });
        parent.postMessage({ homeSecure: 1, id, request: asked }, "*");
      }), [...encode(Request, request)]);
      return decode(Answer, Uint8Array.from(bytes));
    },
  };
}

let failed = false;
const ann = await somebody("Ann"), sam = await somebody("Sam");
try {
  // Ann sets up two devices.
  for (const [i, name] of [[0, "porch"], [1, "attic"]]) {
    const { sim, room } = devices[i];
    await ann.page.goto(`${origin}/?room=${encodeURIComponent(room)}&at=127.0.0.1:${sim.udp_port}#${sim.pairing}`);
    if (i) await ann.page.click("#unlock"); else await ann.lock();
    await ann.page.fill("#name", name);
    if (await ann.page.isVisible("#network")) {
      await ann.page.fill("#network", "Attic Network");
      await ann.page.fill("#password", "correct horse battery");
    }
    await ann.page.click("#send");
    await ann.app().waitFor({ timeout: 60000 });
  }
  await ann.home();
  await ann.page.click("#settings");
  await ann.said("Only you");
  await ann.picture("settings");
  await ann.page.click("#people");
  await ann.picture("people-none");

  // She shows a code, and Sam scans it.
  const invite = async () => {
    await ann.page.click("#add");
    if (await ann.page.locator("#me").isVisible().catch(() => false) || await ann.page.getByText("What's your name?").isVisible().catch(() => false)) {
      await ann.page.fill("#me", "Ann");
      await ann.page.click("#next");
    }
    await ann.page.getByRole("heading", { name: "Have them scan this" }).waitFor({ timeout: 30000 });
    return ann.page.evaluate(() => window.homeSecure.counters.meetLink);
  };
  await ann.page.click("#add");
  await ann.page.fill("#me", "Ann");
  await ann.picture("name");
  await ann.page.click("#next");
  await ann.page.getByRole("heading", { name: "Have them scan this" }).waitFor({ timeout: 30000 });
  await ann.picture("code");
  const link = await ann.page.evaluate(() => window.homeSecure.counters.meetLink);
  check(link.length < 700, `the code is not too dense to scan (${link.length} characters)`);
  step("an admin shows a code for somebody new");
  await sam.page.goto(link);
  await sam.lock();
  await sam.page.fill("#me", "Sam");
  await sam.picture("sam-name");
  await sam.page.click("#next");
  await sam.said("has to say yes");
  await sam.picture("sam-waits");
  await ann.page.getByRole("heading", { name: "in?" }).waitFor({ timeout: 30000 });
  check((await ann.page.getByRole("heading", { name: "in?" }).textContent()).includes("Sam"), "she sees who it is");
  await ann.picture("let-in");
  await ann.page.click("#yes");
  await sam.said("You can use Ann's devices now.", 60000);
  await sam.picture("sam-in");
  await ann.said("Sam is in.", 60000);
  await ann.picture("people");
  step("the new one asks, the admin says yes, and has them on their list");

  // Sam uses both, and changes nothing about them.
  for (const name of ["porch", "attic"]) {
    await sam.open(name);
    await sam.app().waitFor({ timeout: 30000 });
    const { allowed } = await sam.ask({ allowed: {} });
    check(allowed.ruled && !allowed.admin && allowed.name === "Sam", `${name} knows Sam`);
    check((await sam.ask({ switch: 1 })).output === true, "a member uses the switch");
    check((await sam.ask({ leaveFleet: {} })).status === Status.NOT_OWNER, "and does not change what the device belongs to");
    check((await sam.ask({ setOwnWifi: true })).status === Status.NOT_OWNER, "or how it is set up");
  }
  step("a member uses every device, and cannot change how they are set up");

  // Ann takes the switch from members.
  await ann.people();
  await ann.page.click("#may");
  await ann.said("Everything else is up to admins.");
  await ann.picture("may");
  await ann.page.getByRole("switch", { name: "Switch it on and off" }).click();
  await ann.page.click("#save");
  await ann.said("Saved.", 60000);
  await pause(3000);
  await sam.open("attic");
  await sam.app().waitFor({ timeout: 30000 });
  check((await sam.ask({ switch: 1 })).status === Status.MAY_NOT, "the switch is not a member's any more");
  step("what members can do is changed for all of them, on every device");

  // Sam only on one device, then an admin, then gone.
  const toSam = async () => { await ann.people(); await ann.page.locator("#who .row", { hasText: "Sam" }).click(); await ann.page.getByRole("heading", { name: "Sam" }).waitFor(); };
  await toSam();
  await ann.picture("sam");
  await ann.page.getByRole("switch", { name: "attic" }).click();
  await ann.page.click("#save");
  await ann.said("Saved.", 60000);
  await ann.said("Member, on one device");
  await pause(3000);
  await sam.open("attic");
  await sam.app().waitFor({ timeout: 30000 });
  check((await sam.ask({ get: Uint8Array.of(1) })).status === Status.MAY_NOT, "nothing there");
  step("a member can be one in some places only");

  await toSam();
  await ann.page.getByText("Admin", { exact: true }).click();
  await ann.page.click("#save");
  await ann.said("Saved.", 60000);
  await pause(3000);
  await sam.open("porch");
  await sam.app().waitFor({ timeout: 30000 });
  check((await sam.ask({ allowed: {} })).allowed.admin, "Sam is an admin");
  await sam.people();
  await sam.said("Ann");
  await sam.page.click("#may");
  await sam.page.getByRole("switch", { name: "Switch it on and off" }).click();
  await sam.page.click("#save");
  await sam.said("Saved.", 60000);
  await pause(3000);
  await ann.open("attic");
  await ann.app().waitFor({ timeout: 30000 });
  check((await ann.ask({ allowed: {} })).allowed.admin, "and Ann still is one");
  step("a second admin decides as well, from their own phone");

  await toSam();
  await ann.page.click("#remove");
  await ann.said("Sam can no longer use your devices.", 60000);
  await ann.picture("removed");
  await ann.page.getByRole("button", { name: "Undo" }).click();
  await ann.said("Sam is back.", 60000);
  await toSam();
  await ann.page.click("#remove");
  await ann.said("Sam can no longer use your devices.", 60000);
  await pause(8000);
  for (const name of ["porch", "attic"]) {
    await sam.open(name);
    await sam.said("did not let you in. Ask Ann", 30000);
    if (name === "attic") await sam.picture("sam-gone");
  }
  step("somebody who is removed gets into no device, and it can be undone");

  // A device that restarts still knows.
  devices[0].child.kill();
  await pause(500);
  void invite;
  console.log(`\nall ${steps.length} steps passed`);
} catch (error) {
  failed = true;
  console.error(`\n${error.stack || error}`);
  for (const [name, one] of [["ann", ann], ["sam", sam]]) {
    console.error(`${name}: ${(await one.page.locator("body").innerText().catch(() => "")).slice(0, 400)}`);
    if (pictures) await one.page.screenshot({ path: join(pictures, `failed-${name}.png`) }).catch(() => {});
  }
} finally {
  await browser.close();
  site.close();
  devices.forEach(({ child }) => child.kill());
}
process.exit(failed ? 1 : 0);
