// The by-hand setup, driven by a browser: the simulator serving the app
// itself, a person's path through onboarding, the device's button from the
// terminal, and the device still being there after it is restarted.
//
//   node web/bootstrap/tests/try_it.mjs <dist dir> <device-sim binary>

import { spawn } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: try_it.mjs <dist dir> <device-sim binary>");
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

const check = (condition, what) => { if (!condition) throw new Error(`failed: ${what}`); };
const step = (name) => console.log(`ok  ${name}`);
const stateFile = join(mkdtempSync(join(tmpdir(), "home-secure-")), "device.txt");

// Starts the device as try-it.sh does. Resolves with what it printed.
async function start(port, more = [], state = stateFile) {
  const device = spawn(simulator, ["--site", dist, "--state", state, "--http-port", String(port), ...more],
    { stdio: ["pipe", "pipe", "pipe"] });
  let said = "";
  device.stderr.on("data", (chunk) => { said += chunk; });
  const manifest = await new Promise((resolve, reject) => {
    createInterface({ input: device.stdout }).once("line", (line) => resolve(JSON.parse(line)));
    device.once("exit", (code) => reject(new Error(`simulator exited early (${code}): ${said}`)));
  });
  await new Promise((r) => setTimeout(r, 200));
  return { device, manifest, said: () => said };
}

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
let running;
let onNetworkBrowser;
let failed = false;
try {
  running = await start(0);
  const port = running.manifest.control_port;
  const here = `http://localhost:${port}`;
  const state = async () => (await fetch(`${here}/state`)).json();

  // 1. The address the simulator tells the person to open works as given.
  const address = running.said().match(/^\s+(http:\/\/localhost:\S+)$/m)?.[1];
  // The link says where the device is: a real one is found by its name on
  // port 443, which a simulator on this computer cannot have.
  check(address === `${here}/?room=${here}&at=127.0.0.1:${running.manifest.udp_port}#${running.manifest.pairing}`, `the simulator prints the address to open (${address})`);
  const context = await browser.newContext();
  const page = await context.newPage();
  await passkeys(context, page);
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  await page.goto(address);
  await page.waitForSelector("#passkey");
  step("the simulator serves the app and prints the address to open");

  // 2. Onboarding.
  await page.click("#passkey");
  await page.waitForSelector("#backupCode");
  await page.check("#savedCode");
  await page.click("#saved");
  await page.fill("#network", "Any Network");
  await page.fill("#password", "any password");
  await page.fill("#name", "desk-lamp");
  await page.click("#send");
  const app = page.frameLocator("#app");
  await app.locator("#switch", { hasText: "Off" }).waitFor({ timeout: 30000 });
  await app.locator("#switch").click();
  await app.locator("#switch", { hasText: "On" }).waitFor();
  check((await state()).output === true, "the device's output is on");
  step("onboarding by hand: passkey, backup code, Wi-Fi details, and the app switches the device");

  // 3. The device's button, from the terminal.
  running.device.stdin.write("b\n");
  await app.locator("#switch", { hasText: "Off" }).waitFor();
  step("typing b presses the device's button and the app follows");

  // 4. Stop the device and start it again: it is the same device, set up.
  running.device.kill();
  await new Promise((r) => running.device.once("exit", r));
  running = await start(port);
  check(running.said().includes("It is set up as desk-lamp"), "the restarted device says it is set up");
  check(running.manifest.pairing !== undefined && (await state()).hostname === "desk-lamp", "it kept its name");
  const again = running.said().match(/^\s+(http:\/\/localhost:\S+)$/m)?.[1];
  await page.goto(again);
  await page.click("#unlock");
  // Nothing opens by itself: the person picks the device.
  await page.click("#device0");
  await app.locator("#switch", { hasText: "Off" }).waitFor({ timeout: 30000 });
  await app.locator("#switch").click();
  await app.locator("#switch", { hasText: "On" }).waitFor();
  check((await state()).output === true, "the restarted device answers the same browser");
  step("after a restart the device is still set up and the browser reconnects");

  // 5. For a phone: the device on the network instead of on this computer
  // alone, and a QR code for the app hosted elsewhere. (The phone and the
  // sound between it and this computer are not something a test has.)
  running.device.kill();
  await new Promise((r) => running.device.once("exit", r));
  const hosted = "https://app.example/home-secure";
  running = await start(port, ["--lan", "--app", `${hosted}/`], join(mkdtempSync(join(tmpdir(), "home-secure-")), "device.txt"));
  const link = `${hosted}/?at=${running.manifest.address}:${running.manifest.udp_port}#${running.manifest.pairing}`;
  check(running.said().includes(`  ${link}\n`), "it prints the link the QR code holds");
  const drawn = running.said().split("\n").filter((line) => line.endsWith("\u001b[0m"));
  check(drawn.length > 20, `it draws a QR code (${drawn.length} lines)`);
  check(/[\u2580\u2584]/.test(drawn.join("")) && !drawn.join("").includes("\u2588"),
    "solid areas of the QR code are background colour, not block characters");
  // The same code as a picture, for terminals that draw it badly.
  const pictureAt = `${here}/qr.svg`;
  check(running.said().includes(`  ${pictureAt}\n`), "it says where the picture of the QR code is");
  const picture = await fetch(pictureAt);
  check(picture.status === 200 && picture.headers.get("content-type") === "image/svg+xml"
    && (await picture.text()).startsWith("<svg "), "it serves the QR code as a picture");
  const onNetwork = running.manifest.address;
  check(/^\d+\.\d+\.\d+\.\d+$/.test(onNetwork) && !onNetwork.startsWith("127."), `it gives its address on the network (${onNetwork})`);
  check(running.said().includes(`is at ${onNetwork}, port ${running.manifest.udp_port}`), "it says where on the network it is");
  // Set up from this computer, the app then connects to the address the
  // device gave: the network one, as a phone would.
  // A browser of its own that ignores any proxy configured here, so that
  // the device's address is reached directly, as it is from a phone.
  onNetworkBrowser = await chromium.launch({
    executablePath: process.env.CHROME || "/usr/bin/google-chrome",
    args: ["--no-sandbox", "--no-proxy-server"],
  });
  const lanContext = await onNetworkBrowser.newContext();
  const lan = await lanContext.newPage();
  await passkeys(lanContext, lan);
  lan.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  await lan.goto(`${here}/?room=${here}&at=${running.manifest.address}:${running.manifest.udp_port}#${running.manifest.pairing}`);
  await lan.click("#passkey");
  await lan.waitForSelector("#backupCode");
  await lan.check("#savedCode");
  await lan.click("#saved");
  await lan.fill("#network", "Any Network");
  await lan.fill("#password", "any password");
  await lan.fill("#name", "hall-light");
  await lan.click("#send");
  const lanApp = lan.frameLocator("#app");
  await lanApp.locator("#switch", { hasText: "Off" }).waitFor({ timeout: 30000 });
  await lanApp.locator("#switch").click();
  await lanApp.locator("#switch", { hasText: "On" }).waitFor();
  check((await state()).output === true, "the device on the network answers");
  step(`on the network for a phone: a QR code for the hosted app, and the device reached at ${onNetwork}`);
} catch (error) {
  failed = true;
  console.error(`\nFAILED: ${error.message}`);
  // What the app and the device last said, to see why.
  for (const context of [...browser.contexts(), ...(onNetworkBrowser?.contexts() ?? [])]) {
    for (const open of context.pages()) {
      console.error(`  page says: ${await open.locator("#status").textContent().catch(() => "(nothing)")}`);
    }
  }
  console.error(running?.said().split("\n").filter((line) => line.startsWith("device-sim:")).slice(-8).join("\n"));
} finally {
  await browser.close();
  await onNetworkBrowser?.close();
  running?.device.kill();
}
process.exit(failed ? 1 : 0);
