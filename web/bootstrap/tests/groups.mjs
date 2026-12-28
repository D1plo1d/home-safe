// Which of a person's devices work together (www/groups.js), in a real Chrome
// with simulated devices: the owner's browser makes the fleet's key, gives each
// device its card and the group its roster, and the devices find one another.
//
//   node web/bootstrap/tests/groups.mjs <dist dir> <device-sim binary> [pictures dir]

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
  console.error("usage: node groups.mjs <dist dir> <device-sim binary>");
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

// Three devices that can work together and one of another kind, each with its own simulated room.
const kept = mkdtempSync(join(tmpdir(), "groups-"));
async function startDevice(kind, state) {
  const child = spawn(simulator, ["--no-speaker", ...(state ? ["--state", join(kept, state)] : [])], { env: { ...process.env, HS_APP_GROUP: kind }, stdio: ["ignore", "pipe", "inherit"] });
  const sim = await new Promise((resolve, reject) => {
    createInterface({ input: child.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    child.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
  });
  const room = `http://127.0.0.1:${sim.control_port}`;
  return { child, sim, room, state: async () => (await fetch(`${room}/state`)).json() };
}
const devices = [await startDevice("lamps", "ada"), await startDevice("lamps", "bo"), await startDevice("lamps"), await startDevice("blinds")];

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
// The devices this one knows of its group: how many, and how many are up.
async function others() {
  return (await asked({ peers: {} })).peers.peer.map((one) => Number(one.up));
}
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
  await setUp(devices[1], "bo", true);
  await setUp(devices[2], "cy", false);
  await setUp(devices[3], "blinds", false);
  await setUp(devices[0], "ada", false);

  const over = fromApp({ share: true });
  await toggle("bo").waitFor();
  await picture("choose");
  await toggle("bo").click();
  await page.getByText("bo and ada work together now.").waitFor({ timeout: 30000 });
  await picture("joined");
  await toggle("cy").click();
  await page.getByText("cy and ada work together now.").waitFor({ timeout: 30000 });
  step("two more devices are put in a group from the first one's app, which stays connected");
  check(!(await toggle("blinds").isVisible()), "blinds are not offered to a lamp");
  step("a device of another kind is not offered");
  await page.click("#done");
  await over;
  check(await page.locator("#app").isVisible(), "the app is back");
  await until("all three have found each other", async () => (await others()).filter((up) => up === 1).length === 2);
  step("the app is back, and the devices are in touch");

  // From the second one, which heard of the third from the first.
  await page.goto(origin);
  await page.click("#unlock");
  await page.locator(".devices li .open", { hasText: "bo" }).click();
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  await until("the second one knows the third", async () => (await others()).filter((up) => up === 1).length === 2);
  fromApp({ share: true }).catch(() => {});
  await toggle("cy").waitFor();
  check(await toggle("cy").isChecked() && await toggle("ada").isChecked(), "it knows who is in the group");
  devices[2].child.kill();
  await toggle("cy").click();
  await page.getByText("cy is on its own again.").waitFor({ timeout: 60000 });
  step("one that is switched off is taken out of the group");

  // One of the two that are left has a second vote.
  const standing = async () => (await asked({ standing: {} })).standing;
  const agree = (count) => until("both decide", async () => {
    const { state, count: now, member } = await standing();
    return state === StandingState.DECIDES && now === count && member.length === 2
      && member.every((one) => one.votes && (one.linked || one.here)) && member.some((one) => one.goesFirst);
  }, 90);
  await agree(0);
  const first = (await standing()).member.find((one) => one.here).goesFirst ? "bo" : "ada", other = first === "bo" ? "ada" : "bo";
  const at = { ada: 0, bo: 1 };
  let sharing;
  const open = async (name) => {
    await page.goto(origin);
    await page.click("#unlock");
    await page.locator(".devices li .open", { hasText: name }).click();
    await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
    sharing = fromApp({ share: true });
    sharing.catch(() => {}); // The page is opened anew before it is answered.
    await toggle(name === "ada" ? "bo" : "ada").waitFor();
  };
  await open(first);
  await page.getByText(`If they lose touch, ${first} goes on and ${other} waits`).waitFor({ timeout: 30000 });
  await picture("two");
  step("the page says which of two goes on without the other");

  // Advanced: the owner picks the other one, and then the first one again.
  check(!(await page.getByRole("radio", { name: other }).isVisible()), "it is out of the way");
  await page.getByText("Advanced").click();
  check(await page.getByRole("radio", { name: first }).isChecked(), "it shows how it is");
  await picture("advanced");
  for (const [one, two] of [[other, first], [first, other]]) {
    await page.getByRole("radio", { name: one }).click();
    await page.getByText(`If they lose touch, ${one} goes on and ${two} waits`).waitFor({ timeout: 30000 });
    check((await standing()).member.find((each) => each.here === (one === first)).goesFirst, `${one} is first`);
    check(await page.getByRole("radio", { name: one }).isChecked(), "and it says so");
  }
  step("their owner can choose which one, under Advanced");
  devices[at[other]].child.kill();
  await page.getByText(`${first} goes on by itself.`).waitFor({ timeout: 150000 });
  check((await standing()).state === StandingState.DECIDES, "it decides, though nobody told it to");
  await picture("goes-on");
  devices[at[other]] = await startDevice("lamps", other);
  await agree(0);
  step("it does, and the other joins in again");

  // The other way round: without the first, the other one can agree with nobody.
  await open(other);
  devices[at[first]].child.kill();
  await page.getByText(`${first} cannot be reached`).waitFor({ timeout: 150000 });
  check((await standing()).state === StandingState.UNDECIDED, "nothing is decided");
  await picture("gone");
  await page.getByRole("button", { name: `Go on without ${first}` }).click();
  await page.getByText("something could be made twice").waitFor();
  await picture("sure");
  await page.getByRole("button", { name: `Go on without ${first}` }).click();
  await page.getByText(`${other} goes on by itself.`).waitFor({ timeout: 30000 });
  check((await standing()).state === StandingState.DECIDES, "it decides alone");
  await picture("alone");
  step("the one that is left of two goes on when its owner says so");
  devices[at[first]] = await startDevice("lamps", first);
  await page.getByText(`${other} goes on by itself.`).waitFor({ state: "hidden", timeout: 120000 });
  await agree(1);
  await page.getByText(`If they lose touch, ${other} goes on and ${first} waits`).waitFor({ timeout: 30000 });
  await picture("again");
  step("the other joins in again when it is back, by itself");

  // Gone for good: taken out of the group, it is waited for no more.
  devices[at[first]].child.kill();
  await toggle(first).click();
  await page.getByText(`${first} is on its own again.`).waitFor({ timeout: 90000 });
  await until("nobody is waited for", async () => {
    const { state, member } = await standing();
    return state === StandingState.DECIDES && member.length === 1;
  });
  await page.click("#done");
  await sharing;
  step("one of two that is gone for good is taken out, and the other goes on");

  // Nothing but an app that says it works together gets the screen.
  await page.goto(origin);
  await page.click("#unlock");
  await page.locator(".devices li .open", { hasText: "blinds" }).click();
  await page.frameLocator("#app").locator("#switch").waitFor({ timeout: 30000 });
  const alone = fromApp({ share: true });
  await page.getByText("There is no other device like this one").waitFor();
  await picture("nobody");
  await page.click("#done");
  await alone;
  step("with nothing to work with, it says what to do");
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
