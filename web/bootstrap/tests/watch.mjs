// What a device's camera sees, in the page of its app: www/watch.js. First by itself, with
// pieces lost, twice, late and forged; then in a real Chrome, from a simulated device whose
// packets get lost as well.
//
//   node web/bootstrap/tests/watch.mjs <dist dir> <device-sim binary>

import { Pieces, open, said } from "../www/watch.js";
import { frames, mp4, parts, sequence } from "../../film/film.js";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [dist, simulator] = process.argv.slice(2);
if (!dist || !simulator) {
  console.error("usage: node watch.mjs <dist dir> <device-sim binary>");
  process.exit(2);
}
const step = (name) => console.log(`ok  ${name}`);
const check = (condition, what) => { if (!condition) throw new Error(`failed: ${what}`); };
const pause = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- By itself: a device made of a few lines, and a road that loses things. ----
{
  const PIECE = 1120, piece = (number, sealed, index, kind = 0) => {
    const part = sealed.subarray(index * PIECE, (index + 1) * PIECE), out = new Uint8Array(11 + part.length), view = new DataView(out.buffer);
    out[0] = 0x50; view.setUint32(1, number); view.setUint32(5, kind * 2 ** 24 + sealed.length); view.setUint16(9, index); out.set(part, 11);
    return out;
  };
  let seed = 7;
  const chance = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
  const sent = new Map(), got = [];
  let now = 0, whole = 0, road = [];
  const send = (number, index) => { if (chance() > 0.1) road.push([now + 2 + chance() * 6, piece(number, sent.get(number), index)]); };
  const pieces = new Pieces((is, missing) => {
    // What is said gets lost as well.
    if (chance() < 0.1) return;
    whole = Math.max(whole, is);
    for (const [number, from, to] of missing) for (let i = from; i < to; i += 1) if (sent.has(number)) send(number, i);
  }, (number, sealed) => got.push([number, sealed]));
  const run = (until) => {
    for (; now < until; now += 1) {
      road.sort((a, b) => a[0] - b[0]);
      while (road.length && road[0][0] <= now) pieces.take(road.shift()[1], now);
      if (now % 25 === 0) pieces.miss(now, false);
    }
  };
  for (let number = 1; number <= 60; number += 1) {
    const sealed = Uint8Array.from({ length: 20000 + number * 977 }, (_, i) => (i * 31 + number) & 255);
    sent.set(number, sealed);
    sent.delete(number - 2);
    for (let i = 0; i < Math.ceil(sealed.length / PIECE); i += 1) { send(number, i); if (i % 8 === 7) run(now + 1); }
    run(now + 40);
  }
  run(now + 1000);
  check(got.length > 45, `with a tenth of all lost, most pictures get here (${got.length} of 60)`);
  check(got.at(-1)[0] === 60, "the last one always does");
  check(got.every(([number, sealed]) => sealed.every((b, i) => b === ((i * 31 + number) & 255))), "and each is as it was sent");
  check(got.every(([number], i) => !i || number > got[i - 1][0]), "in their order");
  const before = got.length;
  for (const bad of [new Uint8Array(3), piece(99, new Uint8Array(3000), 0).subarray(0, 500), Uint8Array.from([0x50, 0, 0, 0, 99, 255, 255, 255, 255, 0, 0, 1])]) pieces.take(bad, now);
  check(got.length === before && said(5, [[6, 1, 3]]).join() === "83,0,0,0,5,0,0,0,6,0,1,0,3", "nonsense does nothing");
  // H.264: a key frame now and then, and the others need the one before. The device holds all
  // until they are here.
  {
    const film = [], shown = [];
    let whole = 0, road = [], now = 0;
    const kinds = (number) => (number % 20 === 1 ? 1 : 2);
    const send = (number, index) => { if (chance() > 0.1) road.push([now + 2 + chance() * 20, piece(number, film[number], index, kinds(number))]); };
    const pieces = new Pieces((is, missing) => {
      whole = Math.max(whole, is);
      for (const [number, from, to] of missing) for (let i = from; i < to; i += 1) if (film[number] && number > whole) send(number, i);
    }, (number, sealed, kind) => shown.push([number, sealed, kind]));
    const run = (until) => { for (; now < until; now += 1) { road.sort((a, b) => a[0] - b[0]); while (road.length && road[0][0] <= now) pieces.take(road.shift()[1], now); if (now % 25 === 0) pieces.miss(now, false); } };
    for (let number = 1; number <= 200; number += 1) {
      film[number] = Uint8Array.from({ length: kinds(number) === 1 ? 30000 : 3000 }, (_, i) => (i * 31 + number) & 255);
      for (let i = 0; i < Math.ceil(film[number].length / PIECE); i += 1) send(number, i);
      run(now + 33);
    }
    run(now + 1000);
    check(shown.every(([number, , kind], i) => kind === kinds(number) && (kind === 1 || (i && shown[i - 1][0] === number - 1))), "none is shown before the one it needs");
    check(shown.length > 190 && shown.at(-1)[0] === 200, `and few are passed over (${shown.length} of 200)`);
    check(shown.every(([number, sealed]) => sealed.every((b, i) => b === ((i * 31 + number) & 255))), "each as it was sent");
    // One that needs another that never was.
    const alone = new Pieces(() => {}, () => shown.push(null)), length = shown.length;
    alone.take(piece(7, new Uint8Array(500), 0, 2), 1);
    alone.take(piece(8, new Uint8Array(500), 0, 9), 1);
    check(shown.length === length, "and none without it");
  }
  // A changed bit, a piece of another picture, one that is cut short.
  const raw = crypto.getRandomValues(new Uint8Array(32)), key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt", "encrypt"]);
  const plain = Uint8Array.from({ length: 40000 }, (_, i) => i % 251), sealed = [];
  for (let i = 0; i < 3; i += 1) {
    const iv = new Uint8Array(12); iv[3] = 9; iv[7] = i;
    const additionalData = Uint8Array.from([0, 0, 40000 >> 8, 40000 & 255]);
    sealed.push(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, plain.subarray(i * 16384, (i + 1) * 16384))));
  }
  const all = Uint8Array.from(sealed.flatMap((s) => [...s]));
  check((await open(key, 9, all)).every((b, i) => b === plain[i]), "it is decrypted");
  const fails = async (number, bytes) => open(key, number, bytes).then(() => false, () => true);
  const bent = all.slice(); bent[20000] ^= 1;
  check(await open(key, 9, all, 1).then(() => false, () => true), "nor what is said to be of another kind");
  check(await fails(9, bent) && await fails(8, all) && await fails(9, all.subarray(0, 2 * 16400)), "and nothing that was tampered with is");
  step("pictures are put together from pieces that get lost, and nothing forged is shown");
}

// ---- In Chrome. ----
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
const browser = await chromium.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome", args: ["--no-sandbox"] });
let failed = false, child;
try {
  for (const [camera, loss] of [["1280x720x30", ""], ["1280x720x30", "50"], ["1280x720x30xh264", ""], ["1280x720x30xh264", "50"], [null, ""]]) {
    child = spawn(simulator, ["--no-speaker"], { env: { ...process.env, ...(camera ? { HS_CAMERA: camera } : {}), HS_LOSS: loss }, stdio: ["ignore", "pipe", "ignore"] });
    const sim = await new Promise((r) => createInterface({ input: child.stdout }).once("line", (line) => r(JSON.parse(line))));
    const context = await browser.newContext(), page = await context.newPage(), cdp = await context.newCDPSession(page);
    page.on("pageerror", (e) => { failed = true; console.log(`    page exception: ${e.message}`); });
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true } });
    await page.goto(`${origin}/?room=${encodeURIComponent(`http://127.0.0.1:${sim.control_port}`)}&at=127.0.0.1:${sim.udp_port}#${sim.pairing}`);
    await page.click("#passkey");
    await page.check("#savedCode");
    await page.click("#saved");
    await page.fill("#network", "Attic Network");
    await page.fill("#password", "correct horse battery");
    await page.fill("#name", "watcher");
    await page.click("#send");
    const app = page.frameLocator("#app");
    await app.locator("#switch").waitFor({ timeout: 60000 });
    // What an app does that has a camera to show.
    const watch = (on, ms) => app.locator("body").evaluate(async (_, [on, ms]) => {
      const seen = { count: 0, bytes: 0, sizes: new Set(), numbers: [], error: null };
      const answered = new Promise((resolve) => addEventListener("message", async (e) => {
        if (e.data?.id === 7) { seen.error = e.data.error ?? null; resolve(); }
        if (!e.data?.shown) return;
        const picture = await createImageBitmap(new Blob([e.data.shown], { type: "image/jpeg" }));
        seen.sizes.add(`${picture.width}x${picture.height}`);
        seen.count += 1; seen.bytes += e.data.shown.byteLength; seen.numbers.push(e.data.number);
        parent.postMessage({ homeSecure: 1, saw: e.data.number }, "*");
      }));
      parent.postMessage({ homeSecure: 1, id: 7, watch: on }, "*");
      await answered;
      Object.assign(seen, { count: 0, bytes: 0, numbers: [] });
      await new Promise((r) => setTimeout(r, ms));
      return { ...seen, sizes: [...seen.sizes] };
    }, [on, ms]);
    if (camera?.endsWith("h264")) {
      // As a product's app does it: with web/film/film.js, on a canvas.
      const film = readFileSync(new URL("../../film/film.js", import.meta.url), "utf8").replace(/^export /gm, "");
      const seen = await app.locator("body").evaluate(new Function("body", `${film}
        return (async () => {
          const canvas = body.appendChild(document.createElement("canvas"));
          let failed = null, bytes = 0, count = 0, keep = [], last = 0, gaps = 0;
          addEventListener("message", (e) => {
            if (!e.data?.shown) return;
            bytes += e.data.shown.byteLength; count += 1;
            if (e.data.kind === 2 && e.data.number !== last + 1) gaps += 1;
            last = e.data.number;
            if (keep.length || e.data.kind === 1) keep.push({ kind: e.data.kind, ms: Math.round(keep.length * 100 / 3), bytes: new Uint8Array(e.data.shown).slice() });
          }, true);
          const stop = live(canvas, (why) => { failed = why; });
          const pen = () => canvas.getContext("2d");
          await new Promise((r) => setTimeout(r, 1500));
          const before = [count, bytes], spots = new Set();
          for (let i = 0; i < 60; i += 1) {
            await new Promise((r) => setTimeout(r, 50));
            const row = pen().getImageData(0, Math.floor(canvas.height * 0.42), canvas.width, 1).data;
            for (let x = 0; x < canvas.width; x += 4) if (row[4 * x] > 190 && row[4 * x + 2] < 110) { spots.add(x); break; }
          }
          const rate = (count - before[0]) / 3, kB = (bytes - before[1]) / 3000;
          stop();
          // What was seen, as a video.
          const player = body.appendChild(document.createElement("video"));
          player.muted = true;
          player.src = URL.createObjectURL(new Blob([mp4(keep)], { type: "video/mp4" }));
          const played = await new Promise((r) => { player.onloadeddata = () => r([player.videoWidth, player.videoHeight, player.duration]); player.onerror = () => r(player.error.message); });
          return { size: [canvas.width, canvas.height].join("x"), failed, rate, kB, spots: spots.size, gaps, played, kept: keep.length };
        })();`));
      console.log(`    ${seen.rate.toFixed(1)} pictures a second, ${seen.kB.toFixed(0)} kB a second${loss ? `, one in ${loss} packets lost` : ""}`);
      check(seen.size === "1280x720" && !seen.failed && !seen.gaps, `a film without gaps (${seen.size}, ${seen.failed}, ${seen.gaps})`);
      check(seen.rate > (loss ? 15 : 24) && seen.spots > 15, `that moves (${seen.rate.toFixed(1)} a second, ${seen.spots} places)`);
      check(seen.played[0] === 1280 && seen.played[2] > 2, `and is a video when it was kept (${seen.played})`);
      step(`H.264 gets to the app${loss ? " over a road that loses packets" : ""}, and is a video afterwards`);
    } else if (!camera) {
      check(/no camera/.test((await watch(true, 100)).error), "a device without a camera says so");
      step("a device that has no camera says so");
    } else {
      const seen = await watch(true, 3000);
      const rate = seen.count / 3;
      console.log(`    ${rate.toFixed(1)} pictures a second, ${(seen.bytes / seen.count / 1000).toFixed(0)} kB each${loss ? `, one in ${loss} packets lost` : ""}`);
      check(seen.sizes.join() === "1280x720" && !seen.error, `whole pictures (${seen.sizes}, ${seen.error})`);
      check(rate > (loss ? 8 : 20), `enough of them (${rate.toFixed(1)} a second)`);
      check(seen.numbers.every((n, i) => !i || n > seen.numbers[i - 1]), "each later than the last");
      // The switch works all the while.
      const button = app.locator("#switch"), was = await button.textContent(), began = Date.now();
      await button.click();
      await app.locator("#switch", { hasText: /^On$/ }).waitFor({ timeout: 5000 });
      check(Date.now() - began < 1500, `and a tap takes effect at once (${was}, ${Date.now() - began} ms)`);
      check((await watch(false, 600)).count <= 1, "it stops when the app says so");
      step(`pictures get to the app${loss ? " over a road that loses packets" : ""}, and nothing else waits for them`);
    }
    await context.close();
    child.kill();
  }
} catch (error) {
  failed = true;
  console.log(`FAILED: ${error.message}`);
} finally {
  child?.kill();
  await browser.close();
  site.close();
}
process.exit(failed ? 1 : 0);
