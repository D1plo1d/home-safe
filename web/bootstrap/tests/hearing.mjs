// What the simulated device shows of what it hears, through the path a real
// microphone takes: sound arriving at 48 kHz at the pace a microphone
// delivers it, converted to the device's rate, with the live line and the
// messages a person watching the terminal would read.
//
//   node web/bootstrap/tests/hearing.mjs <path/to/hs_bootstrap.wasm> <path/to/device-sim>
//
// The microphone and the speakers are pretend ones (--pretend-sound); the
// sound is made by the app's own core, as a phone would make it.

import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [modulePath, simulator] = process.argv.slice(2);
if (!modulePath || !simulator) {
  console.error("usage: hearing.mjs <module.wasm> <device-sim>");
  process.exit(2);
}

const wasm = new WebAssembly.Instance(new WebAssembly.Module(readFileSync(modulePath)), {}).exports;
const call = (op, input) => {
  const at = wasm.hs_input(input.length);
  new Uint8Array(wasm.memory.buffer, at, input.length).set(input);
  const length = wasm.hs_call(op);
  return length < 0 ? null : Buffer.from(new Uint8Array(wasm.memory.buffer, wasm.hs_output(), length));
};
const field = (s) => { const f = Buffer.alloc(2 + s.length); f.writeUInt16BE(s.length); f.set(Buffer.from(s), 2); return f; };

// The sound of a provisioning request made from a pairing code, as 16-bit
// samples at 48 kHz, at a share of full volume.
function request(pairing, volume) {
  const rate = Buffer.alloc(4);
  rate.writeUInt32BE(48000);
  const time = Buffer.alloc(8);
  time.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000)));
  const sound = call(4, Buffer.concat([rate, time, Buffer.alloc(32, 3), Buffer.alloc(64, 1),
    field(pairing), field("Attic Network"), field("correct horse battery"), field("greenhouse-1")]));
  // Four bytes saying how long the hi-hat lasts, then the samples.
  const samples = new Int16Array(sound.buffer.slice(sound.byteOffset + 4, sound.byteOffset + sound.length));
  return Int16Array.from(samples, (s) => Math.round(s * volume));
}

function start(more = []) {
  const state = join(mkdtempSync(join(tmpdir(), "home-secure-")), "device.txt");
  const device = spawn(simulator, ["--state", state, "--pretend-sound", ...more],
    { stdio: ["pipe", "pipe", "pipe"], env: { ...process.env, HS_LIVE_LINE: "1" } });
  let said = "";
  device.stderr.on("data", (d) => { said += d; });
  return new Promise((resolve, reject) => {
    let out = "";
    device.stdout.on("data", (d) => {
      out += d;
      if (out.includes("\n")) resolve({ device, manifest: JSON.parse(out.split("\n")[0]), said: () => said });
    });
    device.once("exit", (code) => reject(new Error(`the simulator stopped (${code}): ${said}`)));
  });
}

let failed = false;
const check = (ok, what) => { if (!ok) throw new Error(what); };
const step = (what) => console.log(`ok  ${what}`);
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(what, condition, ms = 30000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await condition()) return;
    await wait(50);
  }
  throw new Error(`timed out waiting until ${what}`);
}

const running = await start();
const here = `http://127.0.0.1:${running.manifest.control_port}`;
const hear = (samples) => fetch(`${here}/microphone`, { method: "POST", body: Buffer.from(samples.buffer, samples.byteOffset, samples.byteLength) });
const state = async () => (await fetch(`${here}/state`)).json();
// What the live line last showed: it is redrawn in place, so take the text
// after the last carriage return.
const live = () => running.said().split("\r").pop().replace(/\x1b\[[0-9;]*[Km]/g, "");
const lines = () => running.said().replace(/\r[^\r\n]*\x1b\[K/g, "");

try {
  // 1. Nothing arriving at all is worth a warning: a muted microphone
  // looks exactly like this.
  // The line starts with the device's light: a dot, coloured when it is on
  // (the colour is stripped here) and hollow when it is dark.
  await until("the live line is drawn", () => /^[○●] mic /.test(live()));
  check(/^[○●] mic ▕░{20}▏ silent +listening · count-in 0% \(needs \d+%\)$/.test(live()), `the line in silence: ${live()}`);
  check(running.said().includes("device-sim: light: blue, a blip every two seconds (waiting to be set up)"), "the light is said in words");
  await until("pure silence is remarked on", () => lines().includes("the microphone is giving pure silence"), 6000);
  step("in silence the live line says so, and a microphone giving nothing at all is pointed out");

  // 2. A sound that is not ours: the bar moves, the device is unmoved.
  const whistle = Int16Array.from({ length: 48000 * 2 }, (_, n) => Math.round(8000 * Math.sin(2 * Math.PI * 5500 * n / 48000)));
  await hear(whistle);
  let loudest = -Infinity;
  let most = 0;
  for (let i = 0; i < 15; i++) {
    await wait(100);
    const shown = /▏ +(-?\d+) dB +listening · count-in (\d+)%/.exec(live());
    if (shown) { loudest = Math.max(loudest, Number(shown[1])); most = Math.max(most, Number(shown[2])); }
  }
  // A sine at a quarter of full scale is 15 dB below it.
  check(loudest >= -16 && loudest <= -14, `the whistle shows at about -15 dB (shown: ${loudest})`);
  check(most < 20, `a whistle does not resemble the count-in (shown: ${most}%)`);
  check((await state()).owned === false, "a whistle sets nothing up");
  step(`a whistle moves the bar (${loudest} dB) and resembles the count-in ${most}%: not enough`);

  // 3. The start of a request, cut off: the count-in is recognised,
  // and the device says it could not read on.
  const whole = request(running.manifest.pairing, 0.25);
  await hear(whole.subarray(0, 48000 * 0.45));
  await until("the cut-off request is reported",
    () => lines().includes("heard the count-in, but could not read what came next"), 8000);
  check(lines().includes("device-sim: count-in heard, a message is arriving"), "the count-in is announced");
  check(lines().includes("device-sim: light: cyan, one long flash"), "the light says it could not read the rest");
  step("a request cut off after its opening is reported as heard but unreadable");

  // 4. A request made from another device's QR code arrives whole and is
  // turned away.
  const other = await start();
  const foreign = request(other.manifest.pairing, 0.25);
  other.device.kill();
  await hear(foreign);
  let counted = [];
  await until("the foreign request is turned away", () => {
    const shown = /receiving a message · (\d+) of (\d+) bytes/.exec(live());
    if (shown) counted.push([Number(shown[1]), Number(shown[2])]);
    return lines().includes("it was not made from this device's QR code");
  }, 20000);
  check(counted.length > 20, `the live line counts the bytes in (${counted.length} readings)`);
  check(counted.every(([got, of], i) => got <= of && (i === 0 || got >= counted[i - 1][0])), "the count only goes up, and not past the total");
  check((await state()).owned === false, "another device's request sets nothing up");
  step(`a request for another device is counted in (${counted.at(-1).join(" of ")} bytes) and turned away`);

  // 5. The real thing, quietly: received, decrypted, answered.
  await hear(request(running.manifest.pairing, 0.1));
  await until("the request is decrypted", () => lines().includes("a request arrived intact and was decrypted"), 20000);
  await until("the device starts answering", () => lines().includes("device-sim: answering through the speakers"), 5000);
  check(live().includes("answering through the speakers"), `the live line while answering: ${live()}`);
  await until("the device finishes answering", () => lines().includes("device-sim: finished answering"), 10000);
  const answered = lines().indexOf("finished answering") > lines().indexOf("answering through the speakers");
  check(answered, "it finishes after it starts");
  // Its light kept time with the music while it listened, and ends green.
  const lights = [...lines().matchAll(/device-sim: light: (\w+)/g)].map((m) => m[1]);
  check(lights.includes("white") && lights.at(-1) === "green", `the light went white on the beat and then green (${lights.join(", ")})`);
  const now = await state();
  check(now.owned === true && now.hostname === "greenhouse-1", `the device is set up (${JSON.stringify(now)})`);
  await until("the live line shows the device no longer listening", () => live().includes("not listening: the device is set up"), 3000);
  step("a quiet request is received, decrypted and answered, and the terminal says each step");
} catch (error) {
  failed = true;
  console.error(`\nFAILED: ${error.message}`);
  console.error(lines().split("\n").filter((line) => line.startsWith("device-sim:")).slice(-10).join("\n"));
  console.error(`live line: ${live()}`);
} finally {
  running.device.kill();
}
process.exit(failed ? 1 : 0);
