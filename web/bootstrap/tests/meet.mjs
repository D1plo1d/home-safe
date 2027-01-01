// Letting another phone or computer in through one of the person's devices, in a real Chrome: no
// account, no server. The device has room for one connection, as a small chip has, and then for
// more. "Scanning" is opening what the code says, and for a computer a film of the code in front of its
// camera. (www/join.js, docs/protocols/join.md)
//
//   node web/bootstrap/tests/meet.mjs <dist dir> <device-sim binary> [pictures dir]

import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator, pictures] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: node meet.mjs <dist dir> <device-sim binary> [pictures dir]");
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

const kept = mkdtempSync(join(tmpdir(), "meet-"));
async function startDevice(state, env = {}) {
  const child = spawn(simulator, ["--no-speaker", "--state", join(kept, state)], { env: { ...process.env, HS_APP_GROUP: "lamps", ...env }, stdio: ["ignore", "pipe", "ignore"] });
  const sim = await new Promise((resolve, reject) => {
    createInterface({ input: child.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    child.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
  });
  return { child, sim, room: `http://127.0.0.1:${sim.control_port}` };
}
const attic = await startDevice("attic", { HS_CONNECTIONS: "1" });
const cellar = await startDevice("cellar");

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

// What the computer's camera sees: made once there is a code to hold up to it.
const film = join(kept, "code.y4m");
const browser = await chromium.launch({
  executablePath: process.env.CHROME || "/usr/bin/google-chrome",
  args: ["--no-sandbox", "--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream", `--use-file-for-fake-video-capture=${film}`],
});
let failed = false;
const everybody = [];
const pause = (ms) => new Promise((r) => setTimeout(r, ms));
const picture = async (page, name) => { if (!pictures) return; await pause(700); await page.screenshot({ path: join(pictures, `${name}.png`), fullPage: true }); };

const agents = {
  android: "Mozilla/5.0 (Linux; Android 16; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Mobile Safari/537.36",
  ipad: "Mozilla/5.0 (iPad; CPU OS 18_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Mobile/15E148 Safari/604.1",
};
async function one(who, userAgent) {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 }, permissions: ["camera", "clipboard-read", "clipboard-write"], ...(userAgent ? { userAgent } : {}) });
  const page = await context.newPage();
  page.on("pageerror", (e) => console.log(`    ${who}: page exception: ${e.message}`));
  await passkeys(context, page);
  everybody.push([who, page]);
  return page;
}
const home = async (page) => { await page.goto("about:blank"); await page.goto(origin); await page.click("#unlock"); await page.waitForSelector("#panel .devices"); };
const open = async (page, called) => {
  await page.locator(".devices li .open", { hasText: called }).click();
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
};
const names = (page) => page.$$eval(".devices li .open", (items) => items.map((b) => b.textContent.trim()).join(","));
const status = (page) => page.textContent("#status");
const link = (page) => page.evaluate(() => window.homeSecure.counters.joinLink);
const list = (page) => page.waitForSelector("#who .row").then(() => page.$$eval("#who .row", (rows) => rows.map((row) => row.querySelector("b").textContent).join(",")));
// Up to the code on the screen of the one that is in.
async function invites(page) {
  await home(page);
  await page.click("#settings");
  await page.click("#others");
  await page.click("#add");
  await page.waitForSelector(".qr svg", { timeout: 30000 });
  return link(page);
}
// Until both show a number: the same.
async function number(page, other) {
  await page.waitForSelector("#allow", { timeout: 30000 });
  await other.waitForFunction(() => /^\d{4}$/.test(document.querySelector("#digits")?.textContent), null, { timeout: 30000 });
  check(await page.textContent("#digits") === await other.textContent("#digits"), "the same number on both");
}
// The code as it is on the screen, in front of a camera: a hand's length away, a little askew.
async function filmTheCode(page) {
  const box = await page.evaluate(() => {
    const code = document.querySelector(".qr svg");
    const side = code.viewBox.baseVal.width;
    return { side, dark: [...code.querySelector("path").getAttribute("d").matchAll(/M(\d+) (\d+)/g)].map(([, x, y]) => [Number(x) + 3, Number(y) + 3]) };
  });
  const [W, H, square] = [1280, 720, 6.5];
  const dark = new Set(box.dark.map(([x, y]) => y * box.side + x));
  const head = Buffer.from(`YUV4MPEG2 W${W} H${H} F10:1 Ip A1:1 C420jpeg\n`);
  const frames = [0.05, -0.04, 0.12].map((turned) => {
    const frame = Buffer.alloc(W * H * 3 / 2, 128), [sin, cos] = [Math.sin(turned), Math.cos(turned)];
    for (let y = 0; y < H; y += 1) for (let x = 0; x < W; x += 1) {
      const [dx, dy] = [x - W / 2 - 60, y - H / 2];
      const u = Math.floor((dx * cos + dy * sin) / square + box.side / 2), v = Math.floor((dy * cos - dx * sin) / square + box.side / 2);
      const on = u >= 0 && v >= 0 && u < box.side && v < box.side;
      frame[y * W + x] = (on ? (dark.has(v * box.side + u) ? 50 : 200) : 70) + 30 * x / W + 6 * Math.random();
    }
    return Buffer.concat([Buffer.from("FRAME\n"), frame]);
  });
  writeFileSync(film, Buffer.concat([head, ...frames]));
}

try {
  const phone = await one("phone", agents.android);
  await phone.goto(`${origin}/?room=${encodeURIComponent(attic.room)}&at=127.0.0.1:${attic.sim.udp_port}#${attic.sim.pairing}`);
  await phone.waitForSelector("#fromAnother");
  await phone.click("#passkey");
  await phone.waitForSelector("#backupCode");
  await phone.check("#savedCode");
  await phone.click("#saved");
  await phone.fill("#name", "attic");
  await phone.fill("#network", "Attic Network");
  await phone.fill("#password", "correct horse battery");
  await phone.click("#send");
  await phone.frameLocator("#app").locator("#switch").waitFor({ timeout: 60000 });
  step("a phone sets a device up, which has room for one connection");

  // 1. A new phone scans the code.
  const code = await invites(phone);
  check(/#join\.[\w-]{200,300}$/.test(code), `the code says where they meet (${code.length} characters)`);
  await picture(phone, "invite");
  const tablet = await one("tablet", agents.ipad);
  let from = Date.now();
  await tablet.goto(code);
  await number(phone, tablet);
  console.log(`    both show the number after ${((Date.now() - from) / 1000).toFixed(1)} s`);
  check((await phone.textContent("#panel h1")).includes("Safari on iPad"), "and who it is");
  check(!tablet.url().includes("join"), "the code does not stay in the address");
  await picture(phone, "number-in");
  await picture(tablet, "number-new");
  // Somebody else who saw the code comes too late.
  const onlooker = await one("onlooker");
  await onlooker.goto(code);
  await onlooker.waitForFunction(() => document.querySelector("#why")?.textContent.includes("has been used"), null, { timeout: 30000 });
  await picture(onlooker, "used");
  from = Date.now();
  await phone.click("#allow");
  await tablet.waitForSelector("#passkey", { timeout: 30000 });
  console.log(`    let in after ${((Date.now() - from) / 1000).toFixed(1)} s`);
  await phone.getByText("Now finish on the new one").waitFor({ timeout: 30000 });
  await picture(phone, "finish");
  await picture(tablet, "in");
  await tablet.click("#passkey");
  await tablet.waitForSelector("#panel .devices", { timeout: 30000 });
  check(await names(tablet) === "attic", `it has the device (${await names(tablet)})`);
  await phone.waitForSelector("#panel .devices", { timeout: 30000 });
  check((await status(phone)).includes("Safari on iPad is in."), `and the phone hears that it is done (${await status(phone)})`);
  await open(tablet, "attic");
  await home(tablet);
  await phone.click("#settings");
  await phone.click("#others");
  check(await list(phone) === "Chrome on Android,Safari on iPad", `the phone lists both (${await list(phone)})`);
  await picture(phone, "list");
  await tablet.click("#settings");
  await tablet.click("#others");
  check(await list(tablet) === "Safari on iPad,Chrome on Android", `and so does the new one (${await list(tablet)})`);
  step("a new phone scans the code and is let in through the device, with no server");

  // 2. The same code again, by somebody who comes when all is done.
  await onlooker.goto("about:blank");
  await onlooker.goto(code);
  await onlooker.waitForFunction(() => /run out|has been used/.test(document.querySelector("#panel")?.textContent), null, { timeout: 30000 });
  check(await onlooker.evaluate(() => localStorage.getItem("home-secure/vault/v1")) === null, "they have nothing");
  step("a code is good for one");

  // 3. A computer looks at the code with its camera. That device is off, so they meet at another, which
  // has room for both.
  await phone.goto("about:blank");
  await phone.goto(`${origin}/?room=${encodeURIComponent(cellar.room)}&at=127.0.0.1:${cellar.sim.udp_port}#${cellar.sim.pairing}`);
  await phone.click("#unlock");
  await phone.fill("#name", "cellar");
  await phone.click("#send");
  await phone.frameLocator("#app").locator("#switch").waitFor({ timeout: 60000 });
  await home(phone);
  attic.child.kill();
  await phone.click("#settings");
  await phone.click("#others");
  await phone.click("#add");
  await phone.waitForSelector(".qr svg", { timeout: 30000 });
  await filmTheCode(phone);
  const computer = await one("computer");
  await computer.goto(origin);
  await picture(computer, "first");
  await computer.click("#fromAnother");
  await picture(computer, "camera");
  from = Date.now();
  await number(phone, computer);
  console.log(`    both show the number ${((Date.now() - from) / 1000).toFixed(1)} s later`);
  await phone.click("#deny");
  await computer.getByText("Not let in").waitFor({ timeout: 30000 });
  check((await status(phone)).includes("Not let in"), "said on both");
  step("a computer reads the code with its camera, and can be refused");

  // 4. A link, for one that has no camera.
  await phone.click("#settings");
  await phone.click("#others");
  await phone.click("#add");
  await phone.waitForSelector(".qr svg", { timeout: 30000 });
  await phone.evaluate(() => { navigator.share = undefined; });
  await phone.click("#send");
  await phone.getByText("Link copied").waitFor({ timeout: 5000 });
  const sent = await phone.evaluate(() => navigator.clipboard.readText());
  check(sent === await link(phone), "the link is what the code says");
  from = Date.now();
  await computer.goto("about:blank");
  await computer.goto(sent);
  await number(phone, computer);
  await phone.click("#allow");
  await computer.click("#passkey");
  await computer.waitForSelector("#panel .devices", { timeout: 30000 });
  console.log(`    all of it in ${((Date.now() - from) / 1000).toFixed(1)} s`);
  await phone.waitForSelector("#panel .devices", { timeout: 30000 });
  check((await status(phone)).includes("Chrome on Linux is in."), `the phone hears of it (${await status(phone)})`);
  check(await names(computer) === "attic,cellar", `it has both devices (${await names(computer)})`);
  await open(computer, "cellar");
  step("a link does the same");

  // 5. Nothing to meet at.
  cellar.child.kill();
  await phone.click("#settings");
  await phone.click("#others");
  await phone.click("#add");
  await phone.waitForSelector("#again", { timeout: 90000 });
  check((await phone.textContent("#why")).includes("None of your devices could be reached"), "it says why not");
  await picture(phone, "nowhere");
  await phone.click("#back");
  await phone.waitForSelector("#who");
  step("with no device in reach it says so");

  console.log(`\nAll ${steps.length} steps passed.`);
} catch (error) {
  failed = true;
  console.log(`FAILED after "${steps.at(-1) || "nothing"}": ${error.stack || error}`);
  for (const [who, page] of everybody) {
    console.log(`    ${who}: ${(await page.textContent("#panel").catch(() => "")).replace(/\s+/g, " ").slice(0, 300)} | ${await page.textContent("#status").catch(() => "")}`);
    await picture(page, `failed-${who}`).catch(() => {});
  }
} finally {
  await browser.close();
  site.close();
  for (const { child } of [attic, cellar]) child.kill();
}
process.exit(failed ? 1 : 0);
