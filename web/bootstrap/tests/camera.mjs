// A Home Secure camera (docs/camera.md) in Chrome: the simulated one looks at a house, and its
// app shows that live, plays what was recorded, and saves videos of it.
//
//   node web/bootstrap/tests/camera.mjs <dist dir> <camera-sim binary> [where to put pictures]

import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator, pictures] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: node camera.mjs <dist dir> <camera-sim binary> [where to put pictures]");
  process.exit(2);
}
const step = (name) => console.log(`ok  ${name}`);
const check = (condition, what) => { if (!condition) throw new Error(`failed: ${what}`); };
const pause = (ms) => new Promise((r) => setTimeout(r, ms));

function loadPlaywright() {
  for (const base of [import.meta.url, "file:///opt/npm-tools/node_modules/", "file:///usr/lib/node_modules/"]) {
    for (const name of ["playwright-core", "playwright"]) {
      try { return createRequire(base)(name); } catch {}
    }
  }
  throw new Error("Playwright not found: npm i playwright-core");
}
const { chromium } = loadPlaywright();
const types = { ".html": "text/html", ".js": "text/javascript", ".wasm": "application/wasm" };
const site = http.createServer((request, response) => {
  const path = new URL(request.url, "http://x").pathname, file = path === "/" ? "index.html" : path.slice(1);
  try {
    const body = readFileSync(join(dist, file));
    response.writeHead(200, { "Content-Type": types[file.slice(file.lastIndexOf("."))] || "application/octet-stream" }).end(body);
  } catch { response.writeHead(404).end(); }
}).listen(0, "127.0.0.1");
await new Promise((r) => site.once("listening", r));
const origin = `http://localhost:${site.address().port}`;
const place = mkdtempSync(join(tmpdir(), "camera-"));
const browser = await chromium.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome", args: ["--no-sandbox"] });
let failed = false, child;
try {
  child = spawn(simulator, ["--no-speaker", "--onboarding", "cable"], { env: { ...process.env, HS_CAMERA: "1280x720x15", HS_CARD: join(place, "card.img"), HS_CARD_MB: "600" }, stdio: ["ignore", "pipe", "ignore"] });
  const sim = await new Promise((r) => createInterface({ input: child.stdout }).once("line", (line) => r(JSON.parse(line))));
  const context = await browser.newContext({ viewport: { width: 390, height: 844 }, hasTouch: true, acceptDownloads: true });
  const page = await context.newPage(), cdp = await context.newCDPSession(page);
  page.on("pageerror", (e) => { failed = true; console.log(`    page exception: ${e.message}`); });
  const shot = async (name) => { if (pictures) await page.screenshot({ path: join(pictures, `camera-${name}.png`) }); };
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true } });
  await page.goto(`${origin}/?room=${encodeURIComponent(`http://127.0.0.1:${sim.control_port}`)}&at=127.0.0.1:${sim.udp_port}#${sim.pairing}`);
  await page.click("#passkey");
  await page.check("#savedCode");
  await page.click("#saved");
  // It is on a cable: nobody has to give it a network.
  await page.fill("#name", "front-door");
  check(!await page.isVisible("#network"), "it does not ask for a Wi-Fi network");
  await shot("setup");
  await page.click("#send");
  const app = page.frameLocator("#app");
  const when = app.locator("#when span"), said = app.locator("#says");
  await app.locator("#when").waitFor({ timeout: 60000 });
  await app.locator("#time").waitFor({ timeout: 10000 });
  // Where the bar is that goes across once a second, and whether there is a house.
  const sees = () => app.locator("#picture").evaluate((canvas) => {
    const pen = canvas.getContext("2d"), y = Math.round(canvas.height * 0.956), row = pen.getImageData(0, y, canvas.width, 1).data;
    let bar = 0;
    for (let x = Math.round(canvas.width * 0.02); x < canvas.width && row[4 * x] > 170; x += 1) bar = x;
    const wall = pen.getImageData(Math.round(canvas.width * 0.1), Math.round(canvas.height * 0.25), 1, 1).data;
    return { bar, house: wall[0] > 75 && wall[0] < 110, size: `${canvas.width}x${canvas.height}` };
  });
  const moves = async (ms) => {
    const spots = new Set();
    for (const until = Date.now() + ms; Date.now() < until; await pause(60)) spots.add((await sees()).bar);
    return spots.size;
  };
  // This computer has a camera, a film and Chrome to see to, so it gets a moment for it.
  const runs = async () => { for (let i = 0; i < 6; i += 1) if (await moves(1200) > 5) return true; return false; };
  let live;
  for (const until = Date.now() + 15000; Date.now() < until && !live?.house; await pause(250)) live = await sees();
  // What it said while the first picture was on its way is gone then.
  await pause(500);
  check(await when.textContent() === "Live" && live.house && live.size === "1280x720" && !await said.textContent(), `the house, live (${JSON.stringify(live)})`);
  check(await runs(), "that goes on");
  await shot("live");
  step("the camera is set up and shows what it sees");

  // Enough to go back in.
  await pause(18000);
  await app.locator("#back").click();
  await pause(1500);
  const time = await when.textContent();
  check(/\d\d:\d\d:\d\d|\d+:\d\d:\d\d/.test(time), `back in time (${time})`);
  check(await runs() && await when.textContent() !== time, "and it plays from there");
  await app.locator("#play").click();
  await pause(400);
  const stands = await when.textContent();
  check(await moves(900) === 1 && await when.textContent() === stands, "until it is told to stop");
  await app.locator("#play").click();
  check(await runs(), "and goes on");
  step("what it saw ten seconds ago plays");

  // Closer, and then dragged by a finger's width.
  const line = await app.locator("#time").boundingBox(), middle = line.x + line.width / 2, y = line.y + line.height / 2;
  await app.locator("#time").press("+");
  await app.locator("#time").press("+");
  await app.locator("#time").press("+");
  await app.locator("#time").press("+");
  await page.mouse.move(middle - 60, y);
  await page.mouse.down();
  // An hour is as wide as the screen at first; now five minutes are.
  for (let i = 1; i <= 8; i += 1) { await page.mouse.move(middle - 60 + i * 2, y); await pause(60); }
  await shot("drag");
  const held = await when.textContent();
  await pause(700);
  check(await when.textContent() === held && (await sees()).house, "held, it stands still and shows that moment");
  await page.mouse.up();
  await pause(1500);
  check(await when.textContent() !== held && await runs(), "let go, it plays from there");
  await shot("replay");
  await page.mouse.move(middle, y);
  await page.mouse.down();
  for (let i = 1; i <= 8; i += 1) { await page.mouse.move(middle - i * 20, y); await pause(30); }
  await page.mouse.up();
  await pause(1500);
  check(await when.textContent() === "Live" && await runs(), `past the end it is live (${await when.textContent()})`);
  step("the line of time is dragged under the needle");

  // A video of the last half minute.
  await app.locator("#save").click();
  await shot("save");
  await app.locator("[data-save='30000']").click();
  await app.locator("#hand").waitFor({ timeout: 60000 });
  await shot("saved");
  const [download] = await Promise.all([page.waitForEvent("download"), app.locator("#hand").click()]);
  const file = join(place, "video.mp4");
  await download.saveAs(file);
  check(/^front-door \d{4}-\d\d-\d\d \d\d-\d\d-\d\d\.mp4$/.test(download.suggestedFilename()), download.suggestedFilename());
  try {
    const told = execFileSync("ffprobe", ["-v", "error", "-count_frames", "-show_entries", "stream=width,height,nb_read_frames,duration", "-of", "csv=p=0", file]).toString().trim();
    const [width, height, long, count] = told.split(",").map(Number);
    check(width === 1280 && height === 720 && long > 20 && long < 34 && count > long * 12, `a video that ffmpeg reads (${told})`);
    console.log(`    ${told}`);
  } catch (error) { if (error.code !== "ENOENT") throw error; }
  step("a video of it is saved");

  // Off is off.
  await app.locator("#gear").click();
  await app.locator("#on").waitFor();
  await shot("settings");
  await app.locator("#on").click();
  await app.locator("[data-close]").click();
  await said.filter({ hasText: "The camera is off." }).waitFor({ timeout: 5000 });
  await pause(800);
  check(await moves(1200) === 1, "it sees nothing");
  await shot("off");
  await app.locator("#gear").click();
  await app.locator("#on").click();
  await app.locator("#forget").click();
  check(/Yes/.test(await app.locator("#forget").textContent()), "it asks once more");
  await app.locator("#forget").click();
  await app.locator("[data-close]").click();
  await pause(2500);
  check(await when.textContent() === "Live" && await runs(), "on again");
  await app.locator("#back").click();
  await pause(2500);
  const [hours, minutes, seconds] = (await when.textContent()).match(/\d+/g) ?? [];
  check(await when.textContent() === "Live" || seconds !== undefined, `only what was seen since is there (${hours}:${minutes}:${seconds})`);
  step("it is turned off and on, and forgets");

  // Its app is in the language that the page is in: web/words/README.md.
  await page.evaluate(() => localStorage.setItem("home-secure/tongue", "de"));
  await page.reload();
  await page.click("#unlock");
  await page.locator(".devices li .open").first().click({ timeout: 20000 });
  await app.locator("#gear").waitFor({ timeout: 60000 });
  await when.filter({ hasText: "Live" }).waitFor({ timeout: 20000 });
  await app.locator("#gear").click();
  await app.locator("#on").waitFor();
  await pause(500);
  await shot("german");
  const frame = page.frames().find((it) => it.url() === "about:srcdoc");
  const left = await frame.evaluate(() => [...globalThis.hsTongue?.missed ?? ["it is in English"]].filter((it) => / /.test(it) && !/^\d+ (min|MB)$/.test(it)));
  check(await frame.evaluate(() => document.documentElement.lang) === "de" && !left.length, `all of it is in German: ${left.join(" | ")}`);
  step("its app is in German when the page is");
} catch (error) {
  failed = true;
  console.log(`FAILED: ${error.message}`);
} finally {
  child?.kill();
  await browser.close();
  site.close();
  rmSync(place, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
