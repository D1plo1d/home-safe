// What the tests of people and of what they give have in common: simulated devices, the app
// served beside them, and people, each with a browser of their own.

import { decode, encode } from "../www/proto.js";
import { Answer, Request, Status } from "../www/messages.js";
import { spawn } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator, pictures] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: node <test> <dist dir> <device-sim binary> [pictures dir]");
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

export const steps = [];
export const step = (name) => { steps.push(name); console.log(`ok  ${name}`); };
export const check = (condition, what) => { if (!condition) throw new Error(`failed: ${what}`); };
export const pause = (ms) => new Promise((r) => setTimeout(r, ms));

const kept = mkdtempSync(join(tmpdir(), "people-"));
async function startDevice(state) {
  const child = spawn(simulator, ["--no-speaker", "--state", join(kept, state)], { stdio: ["ignore", "pipe", "inherit"] });
  const sim = await new Promise((resolve, reject) => {
    createInterface({ input: child.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    child.once("exit", (code) => reject(new Error(`simulator exited early (${code})`)));
  });
  return { child, sim, room: `http://127.0.0.1:${sim.control_port}` };
}
export const devices = [await startDevice("porch"), await startDevice("attic")];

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
export const origin = `http://localhost:${site.address().port}`;

export const browser = await chromium.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome", args: ["--no-sandbox"] });

// Somebody with a phone of their own.
export async function somebody(name, locale = "en-US") {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 }, locale });
  // With MISSED=<file>, what is on the page and in no other language is added to that file: web/words/README.md.
  if (process.env.MISSED) {
    const read = (file) => readFileSync(join(import.meta.dirname, "../../words", file), "utf8"), told = new Set();
    const words = Object.fromEntries(read("de.tsv").split("\n").filter(Boolean).map((line) => line.split("\t")));
    await context.exposeBinding("hsMissed", (_, text) => { if (!told.has(text)) appendFileSync(process.env.MISSED, `${text}\n`); told.add(text); });
    await context.addInitScript(`${read("units.js")}\n${read("words.js")}
      { const into = hsWords({ words: ${JSON.stringify(words)}, names: () => new Set() }), told = new Set();
      setInterval(() => { into.page(document.documentElement.cloneNode(true)); for (const it of into.missed) if (!told.has(it)) { told.add(it); hsMissed(it); } }, 200); }`);
  }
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

// Sets up a device of `ann`'s, the first with her lock.
export async function setUp(ann, i, name) {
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

export async function finish(failed, people) {
  if (failed) {
    console.error(`\n${failed.stack || failed}`);
    for (const [name, one] of Object.entries(people)) {
      console.error(`${name}: ${(await one.page.locator("body").innerText().catch(() => "")).slice(0, 400)}`);
      if (pictures) await one.page.screenshot({ path: join(pictures, `failed-${name}.png`) }).catch(() => {});
    }
  } else console.log(`\nall ${steps.length} steps passed`);
  await browser.close();
  site.close();
  devices.forEach(({ child }) => child.kill());
  process.exit(failed ? 1 : 0);
}
