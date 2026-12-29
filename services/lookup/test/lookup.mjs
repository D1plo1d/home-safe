// The lookup server, run locally by wrangler with a real (local) KV store.
//
//   cd services/lookup && npm ci && node test/lookup.mjs
//
// The record it is given was made by the device's own code
// (crates/hs-lookup, `examples/vector.rs`). Sign-in is the test-only "dev"
// provider; the real providers need the owner's registrations and are not
// exercised here.
//
// startServer also puts an HTTP/3 front (test/h3front.py, Python with
// aioquic) on the same port number over UDP, standing in for Cloudflare's
// edge: devices send their updates to it, as they would to the real
// server.

import { spawn } from "node:child_process";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createServer } from "node:net";

const here = dirname(fileURLToPath(import.meta.url));
const vector = JSON.parse(readFileSync(join(here, "vector.json"), "utf8"));
const unhex = (text) => Uint8Array.from(text.match(/../g), (pair) => parseInt(pair, 16));
const ORIGIN = "http://localhost:9999";

const steps = [];
const step = (name) => { steps.push(name); console.log(`ok  ${name}`); };
const check = (condition, what) => { if (!condition) throw new Error(`failed: ${what}`); };

// A free port, and the server on it.
const port = await new Promise((resolve) => {
  const probe = createServer().listen(0, "127.0.0.1", () => { const { port } = probe.address(); probe.close(() => resolve(port)); });
});
export async function startServer(port, origins, { impostor = false } = {}) {
  const state = mkdtempSync(join(tmpdir(), "lookup-"));
  const wrangler = join(here, "..", "node_modules", ".bin", "wrangler");
  const server = spawn(wrangler, [
    "dev", "--local", "--ip", "127.0.0.1", "--port", String(port), "--persist-to", state,
    "--var", "DEV_SIGN_IN:1", "--var", "LOCAL_TEST:1", "--var", "SESSION_SECRET:a test secret", "--var", `ALLOWED_ORIGINS:${origins}`,
    "--show-interactive-dev-session=false",
  ], { cwd: join(here, ".."), stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, WRANGLER_SEND_METRICS: "false", CI: "1" } });
  let log = "";
  server.stdout.on("data", (d) => { log += d; });
  server.stderr.on("data", (d) => { log += d; });
  const base = `http://127.0.0.1:${port}`;
  for (let tries = 0; ; tries++) {
    try { await fetch(`${base}/providers`); break; } catch {}
    if (tries > 200 || server.exitCode !== null) throw new Error(`the server did not start:\n${log}`);
    await new Promise((r) => setTimeout(r, 250));
  }
  let front;
  // The HTTP/3 front; with `impostor`, one presenting a certificate from a
  // root no device has.
  const startFront = async ({ impostor }) => {
    front?.kill();
    const started = spawn(process.env.HS_PYTHON || "python3", [join(here, "h3front.py"), String(port), base, ...(impostor ? ["--impostor"] : [])], { stdio: ["ignore", "pipe", "pipe"] });
    front = started;
    await new Promise((resolve, reject) => {
      started.stdout.on("data", (d) => { log += d; if (String(d).includes("ready")) resolve(); });
      started.stderr.on("data", (d) => { log += d; });
      started.on("exit", (code) => reject(new Error(`the HTTP/3 front stopped (${code}):\n${log}`)));
    });
  };
  await startFront({ impostor });
  const stop = () => { front.kill(); server.kill(); rmSync(state, { recursive: true, force: true }); };
  return { base, stop, log: () => log, startFront };
}

// Signs in as `who` the way the app's pop-up does, and returns the session.
async function signIn(base, who) {
  const page = await (await fetch(`${base}/auth/dev?origin=${encodeURIComponent(ORIGIN)}&who=${who}`)).text();
  const [, message] = /postMessage\((\{.*?\}), "/.exec(page) || [];
  return JSON.parse(message).session;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const server = await startServer(port, `${ORIGIN},home-secure-app://app`);
  const { base } = server;
  let failed = false;
  try {
    const record = `${base}/r/${vector.id}`;
    const update = unhex(vector.update);
    // What the HTTP/3 front sends on for a device: its update, saying
    // that it came over HTTPS.
    const put = (body) => fetch(record, { method: "PUT", body, headers: { "X-Forwarded-Proto": "https" } });
    const claimAs = (session, body = { id: vector.id, mac: vector.mac }) => fetch(`${base}/claims`, {
      method: "POST", headers: { Authorization: `Bearer ${session}`, "Content-Type": "application/json", Origin: ORIGIN }, body: JSON.stringify(body),
    });

    // 1. Nothing is kept for a record nobody has claimed.
    check((await fetch(record)).status === 404, "no record yet");
    check((await put(update)).status === 404, "an update for an unclaimed record is refused");
    check((await claimAs("v1.nobody.9999999999999.AAAA")).status === 401, "a claim needs a real session");
    check((await fetch(`${base}/providers`).then((r) => r.json())).includes("dev"), "the test sign-in is offered");
    step("nothing is kept until someone signed in claims the record");

    // 2. Claimed, the device's update is taken; anyone can read it back,
    // and it is the device's record byte for byte.
    const alice = await signIn(base, "alice");
    const claimed = await claimAs(alice);
    check(claimed.status === 204, `alice claims it (${claimed.status})`);
    check(claimed.headers.get("Access-Control-Allow-Origin") === ORIGIN, "the app's page may read the answer");
    check((await fetch(record, { method: "PUT", body: update })).status === 426, "not over plain HTTP");
    check((await put(update)).status === 204, "the device's update is taken over HTTPS");
    const read = await fetch(record);
    const back = new Uint8Array(await read.arrayBuffer());
    check(read.status === 200 && back.length === 120 && back.every((b, i) => b === update[i]), "and read back as sent, without its MAC");
    check(read.headers.get("Access-Control-Allow-Origin") === "*", "by any page");
    step("a claimed record takes the device's update, and gives it back");

    // 3. Updates that are not the device's are refused.
    const forged = update.slice(); forged[40] ^= 1;
    check((await put(forged)).status === 403, "a changed record fails its MAC");
    check((await put(update)).status === 409, "the same update again is stale");
    check((await put(update.slice(0, 100))).status === 400, "a short one is refused");
    const otherMac = vector.mac.replace(/^./, (c) => (c === "0" ? "1" : "0"));
    check((await claimAs(alice, { id: vector.id, mac: otherMac })).status === 409, "the record cannot be claimed with another key");
    step("forged, replayed and malformed updates are refused");

    // 4. A second person claims the same record; the record lasts until
    // the last of them lets it go.
    const bob = await signIn(base, "bob");
    check((await claimAs(bob)).status === 204, "bob claims it too");
    const drop = (session) => fetch(`${base}/claims/${vector.id}`, { method: "DELETE", headers: { Authorization: `Bearer ${session}`, Origin: ORIGIN } });
    check((await drop(alice)).status === 204, "alice lets it go");
    check((await fetch(record)).status === 200, "the record is still there for bob");
    check((await drop(bob)).status === 204, "bob lets it go");
    check((await fetch(record)).status === 404, "and the record is gone");
    step("several people can claim a record, and it goes when the last lets go");

    // 5. Sign-in hands the session only to the app's pages.
    check((await fetch(`${base}/auth/dev?origin=${encodeURIComponent("https://evil.example")}`)).status === 403, "another site cannot start a sign-in");
    check((await fetch(`${base}/auth/google?origin=${encodeURIComponent(ORIGIN)}`)).status === 404, "a provider without settings is not offered");
    const preflight = await fetch(`${base}/claims`, { method: "OPTIONS", headers: { Origin: "https://evil.example" } });
    check(!preflight.headers.get("Access-Control-Allow-Origin"), "another site may not claim");
    const inApp = await fetch(`${base}/auth/dev?origin=${encodeURIComponent("home-secure-app://app")}`, { redirect: "manual" });
    const ended = new URL(inApp.headers.get("Location"));
    check(inApp.status === 302 && ended.protocol === "home-secure-app:" && ended.searchParams.get("session").startsWith("v1."), "the iPhone app gets it by its own address");
    step("sign-in and claims are for the app's pages only");

    // 6. An account cannot claim without limit.
    const mallory = await signIn(base, "mallory");
    let refused = 0;
    for (let i = 0; i < 66; i++) {
      const id = i.toString(16).padStart(32, "0");
      if ((await claimAs(mallory, { id, mac: vector.mac })).status === 429) refused++;
    }
    check(refused === 2, `the 65th claim on is refused (${refused})`);
    step("one account can claim at most 64 records");

    // 7. Ids can be tried only so fast. (Earlier steps read a few times.)
    let limited = 0;
    for (let i = 0; i < 70; i++) {
      const id = (1000 + i).toString(16).padStart(32, "0");
      if ((await fetch(`${base}/r/${id}`)).status === 429) limited++;
    }
    check(limited > 0 && limited < 70, `reads are limited per client (${limited} of 70 refused)`);
    step("one client can read at most 60 records a minute");

    // 8. An account's vault: kept as given, only for that account.
    {
      const carol = await signIn(base, "carol");
      const dave = await signIn(base, "dave");
      const vaultAt = `${base}/vault`;
      const as = (session, init = {}) => fetch(vaultAt, { ...init, headers: { Authorization: `Bearer ${session}`, Origin: ORIGIN, "Content-Type": "application/json", ...(init.headers || {}) } });
      check((await fetch(vaultAt)).status === 401, "no vault without signing in");
      check((await as(carol)).status === 404, "none yet");
      const record = JSON.stringify({ locks: [], backup: { salt: "s", iv: "i", data: "d" }, iv: "iv", data: "sealed" });
      check((await as(carol, { method: "PUT", body: record })).status === 204, "a vault is kept");
      const got = await as(carol);
      check(got.status === 200 && (await got.text()) === record && got.headers.get("Access-Control-Allow-Origin") === ORIGIN, "and given back as it was, to the app's pages");
      check((await as(dave)).status === 404, "to that account only");
      check((await as(carol, { method: "PUT", body: record })).status === 429, "not written twice in a second");
      await new Promise((r) => setTimeout(r, 1100));
      check((await as(carol, { method: "PUT", body: "{}" })).status === 400, "only what looks like a vault");
      check((await as(carol, { method: "PUT", body: JSON.stringify({ backup: {}, iv: "x", data: "y".repeat(530_000) }) })).status === 413, "of at most 512 kB");
      check((await as(carol, { method: "DELETE" })).status === 204 && (await as(carol)).status === 404, "and deleted when asked");
    }
    step("an account keeps one encrypted vault, which only it can read or change");

    // 9. A meeting place: made by someone signed in, each part written
    // once, and heard by whoever is waiting as soon as it is there.
    {
      const erin = await signIn(base, "erin");
      const frank = await signIn(base, "frank");
      const at = (id) => `${base}/joins/${id.toString(16).padStart(32, "0")}`;
      const as = (session, where, method = "GET", body) => fetch(where, { method, body, headers: { ...(session ? { Authorization: `Bearer ${session}` } : {}), Origin: ORIGIN, "Content-Type": "application/json" } });
      check((await as(null, at(1), "POST", '{"kind":"code"}')).status === 401, "not made without signing in");
      check((await as(erin, at(1), "POST", '{"kind":"party"}')).status === 400, "only of a known kind");
      check((await as(erin, at(1))).status === 404, "none yet");
      check((await as(erin, at(1), "POST", '{"kind":"code"}')).status === 201, "made");
      check((await as(erin, at(1), "POST", '{"kind":"code"}')).status === 409, "and not twice");
      for (const [who, method, where] of [[frank, "GET", at(1)], [null, "GET", at(1)], [frank, "PUT", `${at(1)}/ask`], [null, "PUT", `${at(1)}/answer`], [frank, "DELETE", at(1)]]) {
        check((await as(who, where, method, method === "PUT" ? "x" : undefined)).status === 403, `${method} is for the same account only`);
      }
      const from = Date.now();
      const heard = as(erin, at(1)).then((r) => r.json()).then((said) => ({ said, after: Date.now() - from }));
      await new Promise((r) => setTimeout(r, 300));
      check((await as(erin, `${at(1)}/ask`, "PUT", "let me in")).status === 204, "asked");
      const { said, after } = await heard;
      check(said.ask === "let me in" && said.kind === "code" && after >= 250 && after < 5000, `whoever waits hears at once (${after} ms)`);
      check((await as(erin, `${at(1)}/ask`, "PUT", "let me in instead")).status === 409, "what was said cannot be changed");
      check((await as(erin, `${at(1)}/answer`, "PUT", "y".repeat(540_000))).status === 413, "nor can it be very long");
      // An invitation: whoever holds the id may ask, and no more.
      check((await as(erin, at(2), "POST", '{"kind":"invite"}')).status === 201, "an invitation");
      check((await as(null, `${at(2)}/ask`, "PUT", "hello")).status === 204, "a guest may ask");
      check((await as(null, `${at(2)}/nonce`, "PUT", "n")).status === 403 && (await as(null, `${at(2)}/answer`, "PUT", "yes")).status === 403, "but not answer");
      check((await as(erin, `${at(2)}/answer`, "PUT", "yes")).status === 204, "the host answers");
      check((await as(null, `${at(2)}?have=1`).then((r) => r.json())).answer === "yes", "and the guest hears it");
      check((await as(erin, at(2), "DELETE")).status === 204 && (await as(null, at(2))).status === 404, "and it is gone when done");
    }
    step("two browsers can meet to let one in: each part said once, by whom it is for");
  } catch (error) {
    failed = true;
    console.error(`\nFAILED after ${steps.length} steps: ${error.message}\n${server.log().slice(-2000)}`);
  } finally {
    server.stop();
  }
  process.exit(failed ? 1 : 0);
}
