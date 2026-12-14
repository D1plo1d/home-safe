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
async function start(port) {
  const device = spawn(simulator, ["--site", dist, "--state", stateFile, "--http-port", String(port)],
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

const browser = await chromium.launch({
  executablePath: process.env.CHROME || "/usr/bin/google-chrome",
  args: ["--no-sandbox"],
});
let running;
let failed = false;
try {
  running = await start(0);
  const port = running.manifest.control_port;
  const here = `http://localhost:${port}`;
  const state = async () => (await fetch(`${here}/state`)).json();

  // 1. The address the simulator tells the person to open works as given.
  const address = running.said().match(/^\s+(http:\/\/localhost:\S+)$/m)?.[1];
  check(address === `${here}/?room=${here}#${running.manifest.pairing}`, `the simulator prints the address to open (${address})`);
  const page = await (await browser.newContext()).newPage();
  page.on("pageerror", (e) => console.log(`    page exception: ${e.message}`));
  await page.goto(address);
  await page.waitForSelector("#usePassphrase");
  step("the simulator serves the app and prints the address to open");

  // 2. Onboarding, with a passphrase as on a laptop without a passkey.
  await page.fill("#passphrase", "a long passphrase");
  await page.click("#usePassphrase");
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
  step("onboarding by hand: passphrase, backup code, Wi-Fi details, and the app switches the device");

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
  await page.fill("#passphrase", "a long passphrase");
  await page.click("#unlock");
  await app.locator("#switch", { hasText: "Off" }).waitFor({ timeout: 30000 });
  await app.locator("#switch").click();
  await app.locator("#switch", { hasText: "On" }).waitFor();
  check((await state()).output === true, "the restarted device answers the same browser");
  step("after a restart the device is still set up and the browser reconnects");
} catch (error) {
  failed = true;
  console.error(`\nFAILED: ${error.message}`);
} finally {
  await browser.close();
  running?.device.kill();
}
process.exit(failed ? 1 : 0);
