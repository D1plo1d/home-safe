// The app in a real Safari, on a Mac: set up by sound through the simulated
// room, the device's app on screen, and requests to it, one after the other
// and many at once. Every browser on an iPhone is Safari underneath.
//
//   node web/bootstrap/tests/safari.mjs <dist dir> <device-sim binary>
//
// Needs `sudo safaridriver --enable` once. Safari's driver has no passkeys to
// test with, so the page is given one that is not real; all the rest is.

import { spawn } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: safari.mjs <dist dir> <device-sim binary>");
  process.exit(2);
}
const check = (condition, what) => { if (!condition) throw new Error(`failed: ${what}`); };
const step = (name) => console.log(`ok  ${name}`);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const state = join(mkdtempSync(join(tmpdir(), "home-secure-")), "device.txt");
const device = spawn(simulator, ["--site", dist, "--state", state, "--http-port", "0"], { stdio: ["pipe", "pipe", "pipe"] });
let said = "";
device.stderr.on("data", (chunk) => { said += chunk; });
const manifest = await new Promise((resolve, reject) => {
  createInterface({ input: device.stdout }).once("line", (line) => resolve(JSON.parse(line)));
  device.once("exit", (code) => reject(new Error(`simulator exited early (${code}): ${said}`)));
});
const here = `http://localhost:${manifest.control_port}`;

const DRIVER = 4445;
const driver = spawn("safaridriver", ["-p", String(DRIVER)], { stdio: "inherit" });
const wire = async (method, path, body) => {
  const response = await fetch(`http://localhost:${DRIVER}${path}`, { method, body: body && JSON.stringify(body), headers: { "Content-Type": "application/json" } });
  const { value } = await response.json();
  if (!response.ok) throw new Error(`${path}: ${value.error}: ${value.message}`);
  return value;
};

let session, failed = false;
const js = (script, ...args) => wire("POST", `${session}/execute/sync`, { script, args });
// The script's promise is waited for.
const later = async (script, ...args) => {
  const out = await wire("POST", `${session}/execute/async`, { script: `const done = arguments[arguments.length - 1]; (async (...args) => { ${script} })(...arguments).then((v) => done({ v }), (e) => done({ e: String(e?.message || e) }));`, args });
  if (out.e) throw new Error(out.e);
  return out.v;
};
const until = async (what, script, seconds = 20) => {
  for (let i = 0; i < seconds * 5; i += 1) {
    const value = await js(`return ${script}`).catch(() => null);
    if (value) return value;
    await sleep(200);
  }
  throw new Error(`never: ${what}`);
};
const click = (id) => js("document.getElementById(arguments[0]).click()", id);
const fill = (id, text) => js("const f = document.getElementById(arguments[0]); f.value = arguments[1]; f.dispatchEvent(new Event('input', { bubbles: true }));", id, text);
const top = () => wire("POST", `${session}/frame`, { id: null });
const inApp = async () => {
  await top();
  const element = await wire("POST", `${session}/element`, { using: "css selector", value: "#app" });
  await wire("POST", `${session}/frame`, { id: element });
};

try {
  for (let i = 0; ; i += 1) {
    try {
      const made = await wire("POST", "/session", { capabilities: { alwaysMatch: { browserName: "safari" } } });
      session = `/session/${made.sessionId}`;
      console.log(`    Safari ${made.capabilities.browserVersion}`);
      break;
    } catch (error) {
      if (i === 20) throw error;
      await sleep(500);
    }
  }
  await wire("POST", `${session}/timeouts`, { script: 60000 });
  await wire("POST", `${session}/url`, { url: `${here}/?room=${here}&at=127.0.0.1:${manifest.udp_port}#${manifest.pairing}` });
  await until("the first screen", "document.getElementById('passkey') !== null");
  await js(`
    const key = crypto.getRandomValues(new Uint8Array(32));
    const made = { rawId: new Uint8Array(16).buffer, getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: key.buffer } } }) };
    navigator.credentials.create = async () => made;
    navigator.credentials.get = async () => made;`);
  await click("passkey");
  await until("the backup code", "document.getElementById('savedCode') !== null");
  await click("savedCode");
  await click("saved");
  await until("the network's details", "document.getElementById('network') !== null");
  await fill("network", "Any Network");
  await fill("password", "any password");
  await fill("name", "desk-lamp");
  await click("send");
  await until("the device's app", "document.getElementById('app').hidden === false", 60);
  step("set up, connected, and the device's app is on screen");

  await inApp();
  await until("the app hears from the device", "/On|Off/.test(document.getElementById('switch')?.textContent)");
  step("the app hears from the device");

  // Asks as the app does. Says what came of each.
  const ask = (count, together) => later(`
    const [count, together] = args;
    const one = (id) => new Promise((resolve) => {
      const from = performance.now();
      const hear = (e) => {
        if (e.data?.id !== id) return;
        removeEventListener("message", hear);
        resolve({ error: e.data.error, ms: Math.round(performance.now() - from) });
      };
      addEventListener("message", hear);
      parent.postMessage({ homeSecure: 1, id, request: new Uint8Array([0x82, 1, 0]) }, "*"); // Request.info
      setTimeout(resolve, 20000, { error: "no answer" });
    });
    const base = 1e6 + Math.floor(performance.now()) * 100, out = [];
    if (together) return Promise.all(Array.from({ length: count }, (_, i) => one(base + i)));
    for (let i = 0; i < count; i += 1) out.push(await one(base + i));
    return out;`, count, together);
  const tell = (what, answers) => {
    const bad = answers.map((a, i) => [i, a.error]).filter(([, error]) => error);
    console.log(`    ${what}: ${answers.length - bad.length} of ${answers.length} answered, slowest ${Math.max(...answers.map((a) => a.ms || 0))} ms${bad.length ? `; ${JSON.stringify(bad.slice(0, 6))}` : ""}`);
    return bad.length === 0;
  };
  let good = tell("one after the other", await ask(60, false));
  for (const count of [2, 3, 4, 5, 8, 20]) good = tell(`${count} at once`, await ask(count, true)) && good;
  good = tell("one after the other again", await ask(20, false)) && good;
  check(good, "every request is answered");
  step("every request is answered, however many there are at once");
} catch (error) {
  failed = true;
  console.log(`FAILED: ${error.message}`);
  if (session) {
    await top().catch(() => {});
    console.log(await js("return document.body.innerText.slice(0, 600)").catch((e) => e.message));
  }
  console.log(said.split("\n").slice(-12).join("\n"));
} finally {
  if (session) await wire("DELETE", session).catch(() => {});
  driver.kill();
  device.kill();
}
process.exit(failed ? 1 : 0);
