// Letting another phone or computer in, in a real Chrome: a computer that
// shows a code and a phone that scans it, a phone that scans a code a computer
// shows, being refused, somebody else's code, and locking the others out. The
// account server is run locally by wrangler (needs `npm ci` in
// services/lookup, and aioquic). "Scanning" is opening what the code says.
//
//   node web/bootstrap/tests/join.mjs <dist dir> <device-sim binary>
//
// SHOTS=<dir> keeps pictures of the screens.

import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { createServer } from "node:net";

const [dist, simulator] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: node join.mjs <dist dir> <device-sim binary>");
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
const { startServer } = await import(new URL("../../../services/lookup/test/lookup.mjs", import.meta.url));
const lookupPort = await new Promise((resolve) => {
  const probe = createServer().listen(0, "127.0.0.1", () => { const { port } = probe.address(); probe.close(() => resolve(port)); });
});
const server = await startServer(lookupPort, origin);
const query = `lookup=${encodeURIComponent(server.base)}`;

const shots = process.env.SHOTS;
let failed = false;
const people = {};

async function browserOf(who, options = {}) {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 }, ...options });
  const page = await context.newPage();
  page.on("pageerror", (e) => console.log(`    ${who}: page exception: ${e.message}`));
  await passkeys(context, page);
  return (people[who] = { who, context, page });
}
const shot = async ({ who, page }, name) => { if (shots) { await page.waitForTimeout(400); await page.screenshot({ path: `${shots}/${name}-${who}.png` }); } };
const heading = (page) => page.textContent("#panel h1");
const names = (page) => page.$$eval(".devices li .open", (items) => items.map((b) => b.textContent.trim()).join(","));
const status = (page) => page.textContent("#status");
const link = (page) => page.evaluate(() => window.homeSecure.counters.joinLink);
async function popup({ context, page }, press, as) {
  // The test's sign-in takes the name of whoever it is told.
  await context.route("**/auth/dev?*", (route) => route.continue({ url: `${route.request().url()}&who=${as}` }));
  const [opened] = await Promise.all([context.waitForEvent("page"), page.click(press)]);
  await opened.waitForEvent("close", { timeout: 10000 }).catch(() => {});
}
// Opens a link as scanning it does: in a page that was not open before.
async function scan({ page }, what) {
  await page.goto("about:blank");
  await page.goto(what);
}
const unlockAt = async ({ page }) => { await page.click("#unlock"); };
const home = async (one) => {
  await scan(one, `${origin}/?${query}`);
  await unlockAt(one);
  await one.page.waitForSelector("#panel .devices");
};
const share = (page) => page.evaluate(() => window.homeSecure.sync());
// The new one's side up to the code on its screen.
async function showCode(one, as = "robin") {
  await one.page.goto(`${origin}/?${query}`);
  await one.page.click("#fromAccount");
  await popup(one, "#with-dev", as);
  await one.page.waitForSelector(".qr svg");
  return link(one.page);
}

try {
  // 1. A phone sets a device up and signs in.
  const phone = await browserOf("phone", { userAgent: "Mozilla/5.0 (Linux; Android 16; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Mobile Safari/537.36" });
  const [{ sim, room }] = devices;
  await phone.page.goto(`${origin}/?${query}&room=${encodeURIComponent(room)}&at=127.0.0.1:${sim.udp_port}#${sim.pairing}`);
  await phone.page.click("#passkey");
  await phone.page.waitForSelector("#backupCode");
  await phone.page.check("#savedCode");
  await phone.page.click("#saved");
  await phone.page.fill("#name", "attic");
  await phone.page.fill("#network", "Attic Network");
  await phone.page.fill("#password", "correct horse battery");
  await phone.page.click("#send");
  await phone.page.frameLocator("#app").locator("#switch").waitFor({ timeout: 60000 });
  await home(phone);
  await phone.page.click("#settings");
  await phone.page.waitForSelector('[data-sign-in="dev"]');
  check(!(await phone.page.isVisible("#others")), "nobody to let in before signing in");
  await popup(phone, '[data-sign-in="dev"]', "robin");
  await phone.page.waitForSelector("#others");
  check((await phone.page.textContent("#others")).includes("Only this one"), "only this one so far");
  await phone.page.click("#done");
  check(await share(phone.page) === "shared", "shared");
  step("a phone sets a device up and signs in");

  // 2. A computer shows a code; the phone scans it and lets it in. Then the
  // computer has the device, with a passkey of its own and no backup code.
  const computer = await browserOf("computer", { viewport: { width: 1200, height: 800 } });
  const code = await showCode(computer);
  await shot(computer, "1-code");
  check(/#join\.[\w-]{108}$/.test(code), `the code is a link (${code})`);
  await scan(phone, code);
  await unlockAt(phone);
  await phone.page.waitForSelector("#allow");
  check(!phone.page.url().includes("join"), "the code does not stay in the address");
  check(await heading(phone.page) === "Let Chrome on Linux in?", `who is asking (${await heading(phone.page)})`);
  await shot(phone, "2-allow");
  await phone.page.click("#allow");
  await phone.page.waitForSelector("#panel .devices");
  check((await status(phone.page)).includes("Chrome on Linux is in"), "said on the phone");
  await computer.page.waitForSelector("#passkey");
  await shot(computer, "3-in");
  await computer.page.click("#passkey");
  await computer.page.waitForSelector("#panel .devices");
  check(await names(computer.page) === "attic", "the computer has the device");
  await computer.page.click(".devices .open");
  await computer.page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  await home(computer);
  step("a computer shows a code, the phone lets it in, and the device takes it for the same person");

  // 3. The phone hears of it, and sees it in the list.
  check(await share(computer.page) === "shared" && await share(phone.page) === "shared", "both share");
  await phone.page.waitForFunction(() => document.querySelector("#status").textContent.includes("can now open your devices"));
  await shot(phone, "4-news");
  await phone.page.click("#settings");
  await phone.page.click("#others");
  await phone.page.waitForSelector("#who .row");
  const list = () => phone.page.$$eval("#who .row", (rows) => rows.map((row) => row.textContent));
  check((await list()).length === 2 && (await list())[0] === "Chrome on AndroidThis phone" && (await list())[1].startsWith("Chrome on LinuxSince"), `both are listed (${await list()})`);
  await shot(phone, "5-list");
  step("the phone is told of the new one, and lists both");

  // 4. The other way round: this one shows a code, and a new phone scans it,
  // signing in to nothing. Both show the same number.
  await phone.page.click("#add");
  await phone.page.waitForSelector(".qr svg");
  await shot(phone, "6-invite");
  const invitation = await link(phone.page);
  const tablet = await browserOf("tablet", { userAgent: "Mozilla/5.0 (iPad; CPU OS 18_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Mobile/15E148 Safari/604.1" });
  await scan(tablet, invitation);
  await phone.page.waitForSelector("#allow");
  await tablet.page.waitForFunction(() => /^\d{4}$/.test(document.querySelector("#digits").textContent));
  const digits = await tablet.page.textContent("#digits");
  check(await phone.page.textContent("#digits") === digits, "the same number on both");
  check((await heading(phone.page)).includes("Safari on iPad"), `and who it is (${await heading(phone.page)})`);
  await shot(phone, "7-number");
  await shot(tablet, "7-number");
  // Somebody else who saw the code comes too late to ask.
  const other = await browserOf("onlooker");
  await scan(other, invitation);
  await other.page.waitForFunction(() => document.querySelector("#why")?.textContent.includes("has been used"));
  await phone.page.click("#allow");
  await tablet.page.click("#passkey");
  await tablet.page.waitForSelector("#panel .devices");
  check(await names(tablet.page) === "attic" && await share(tablet.page) === "shared", "the tablet has the list and shares it");
  step("a new phone scans a code, both show the same number, and it is let in without signing in");

  // 5. Refused, and somebody else's code.
  const stranger = await browserOf("stranger");
  await scan(phone, await showCode(stranger, "robin"));
  await unlockAt(phone);
  await phone.page.click("#deny");
  await stranger.page.waitForFunction(() => document.querySelector("#panel h1").textContent === "Not let in");
  await stranger.page.click("#again");
  await stranger.page.waitForSelector(".qr svg");
  check(await stranger.page.evaluate(() => localStorage.getItem("home-secure/vault/v1")) === null, "it keeps nothing");
  // One signed in to another account, which has to have a vault to ask for.
  const lent = await phone.page.evaluate(async (at) => (await fetch(at)).text(), `${server.base}/auth/dev?origin=${encodeURIComponent(origin)}&who=mallory`).catch(() => "");
  const text = lent || await (await fetch(`${server.base}/auth/dev?origin=${encodeURIComponent(origin)}&who=mallory`)).text();
  const { session } = JSON.parse(/postMessage\((\{.*?\}), "/.exec(text)[1]);
  await fetch(`${server.base}/vault`, { method: "PUT", headers: { Authorization: `Bearer ${session}`, "Content-Type": "application/json" }, body: JSON.stringify({ iv: "", data: "", backup: {} }) });
  const mallory = await browserOf("mallory");
  await scan(phone, await showCode(mallory, "mallory"));
  await unlockAt(phone);
  await phone.page.waitForSelector("#panel .devices");
  check((await status(phone.page)).includes("another account"), `a stranger's code does nothing (${await status(phone.page)})`);
  check(!(await phone.page.isVisible("#allow")), "nothing to allow");
  step("one that is refused gets nothing, and a stranger's code cannot even ask");

  // 6. Locking the others out: they keep what they had and hear no more, and
  // can be let back in.
  await phone.page.click("#settings");
  await phone.page.click("#others");
  await phone.page.click("#lockOut");
  await shot(phone, "8-lock-out");
  await phone.page.click("#yes");
  await phone.page.waitForSelector("#backupCode");
  await phone.page.check("#savedCode");
  await phone.page.click("#saved");
  await phone.page.getByText("Your old code is off").waitFor({ timeout: 60000 });
  await phone.page.click("#done");
  await phone.page.waitForSelector("#who");
  check((await list()).length === 1, "only the phone is left");
  check(await share(phone.page) === "shared", "and the account has its list");
  check(await share(computer.page) === "other", "which the computer cannot read any more");
  await home(phone);
  check(await share(phone.page) === "shared" && await names(phone.page) === "attic", "the phone opens with the passkey it had");
  await home(computer);
  check(await share(computer.page) === "other", "still not");
  await computer.page.click("#settings");
  await computer.page.click("#take");
  await computer.page.waitForSelector(".qr svg");
  await scan(phone, await link(computer.page));
  await unlockAt(phone);
  await phone.page.click("#allow");
  await computer.page.click("#passkey");
  await computer.page.waitForSelector("#panel .devices");
  check(await share(computer.page) === "shared", "let back in, it shares again");
  await home(computer);
  check(await names(computer.page) === "attic", "with its new passkey");
  step("the others can be locked out, and let back in");

  // 7. One that was let in removes the one that let it in, with its passkey. The third, which that
  // one had let in as well, stays, and goes along to the vault's new key by itself.
  const laptop = await browserOf("laptop", { userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Safari/605.1.15" });
  await scan(phone, await showCode(laptop));
  await unlockAt(phone);
  await phone.page.click("#allow");
  await laptop.page.click("#passkey");
  await laptop.page.waitForSelector("#panel .devices");
  for (const { page } of [laptop, computer, laptop]) check(await share(page) === "shared", "all three share");
  await laptop.page.click("#settings");
  await laptop.page.click("#others");
  await laptop.page.waitForSelector("#who .row");
  await laptop.page.click('[aria-label="Remove Chrome on Android"]');
  await laptop.page.waitForSelector("#yes");
  const itsOwn = await laptop.page.$$eval("#its label", (labels) => labels.map((label) => label.textContent.trim()));
  check(itsOwn.join() === "Chrome on Linux", `it says whom that one had let in (${itsOwn})`);
  await shot(laptop, "9-remove");
  await laptop.page.click("#yes");
  await laptop.page.waitForFunction(() => document.querySelectorAll("#who .row").length === 2);
  check(await share(laptop.page) === "shared", "the account has the vault under its new key");
  check(await share(phone.page) === "left", "the phone is out");
  await home(phone);
  check((await status(phone.page)).includes("removed this one"), `and says so (${await status(phone.page)})`);
  check(await share(computer.page) === "shared", "the computer goes along by itself");
  await home(computer);
  check(await names(computer.page) === "attic" && await share(computer.page) === "shared", "and opens with the passkey it had");
  step("any of them removes another, also the one that let it in, and the rest go along through the account");
} catch (error) {
  failed = true;
  console.log(`\nFAILED after ${steps.length} steps: ${error.message}`);
  for (const { who, page } of Object.values(people)) {
    console.log(`${who} says: ${JSON.stringify(await status(page).catch(() => ""))}; shows: ${JSON.stringify((await page.textContent("#panel").catch(() => "")).slice(0, 300))}`);
    await shot({ who, page }, "failed").catch(() => {});
  }
  console.log(server.log().slice(-1500));
} finally {
  await browser.close();
  devices.forEach((d) => d.child.kill());
  site.close();
  server.stop();
}
process.exit(failed ? 1 : 0);
