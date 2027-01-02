// Somebody who has lost all their phones, and comes back with their backup code and the QR code on any
// of their devices (docs/protocols/recovery.md).
//
// Each of a person's phones leaves the same with every device that it opens: who they are and their
// vault's key, sealed to the backup code. No device can read it. It gives that to whoever opens a
// session with the identity that follows from the code, and lets them do nothing else.
//
// What a new phone gets that way is as good as an old backup file with the devices of that group in it:
// the rest is in the vault's log (log.js), if a device has an SD card.
//
// Devices of a group pass it on to each other, so a new backup code counts at all of them once one of them
// has been opened.
//
// Fetched when a device has been opened, and when somebody comes back.

import { capture, stamper } from "./changes.js";
import { base64, openWith, sealTo } from "./phones.js";

const utf8 = new TextEncoder(), text = new TextDecoder();
// Filled up to a multiple of this, so that how long it is says little; and the most that there
// can be, as a device takes no more than 4,000 bytes.
const FILL = 512, MOST = 2560;
const KEY = 1088 + 32 + 16;
// Set when a phone was told to scan the code on a device: the page opens anew with that.
const SCANNING = "home-secure/returning";
const AN_HOUR = 3600_000;
const aad = utf8.encode("home-secure recovery");
const aes = (key, uses) => crypto.subtle.importKey("raw", key, "AES-GCM", false, uses);

// ------------------------------------------------- what is left with devices

const through = async (bytes, stream) => new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(stream)).arrayBuffer());

// Null if it is too long.
export async function seal(says, kem, sign) {
  const plain = await through(utf8.encode(JSON.stringify(says)), new CompressionStream("deflate-raw"));
  const filled = new Uint8Array(Math.ceil((plain.length + 2) / FILL) * FILL);
  if (filled.length > MOST) return null;
  filled.set([plain.length >> 8, plain.length & 255]);
  filled.set(plain, 2);
  const once = crypto.getRandomValues(new Uint8Array(32)), iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, await aes(once, ["encrypt"]), filled));
  const key = base64.decode(sealTo(once, kem, "recovery", sign));
  once.fill(0);
  return new Uint8Array([...key, ...iv, ...sealed]);
}

// Null if it is not for this code.
export async function unseal(bytes, seed, sign) {
  const once = openWith(seed, base64.encode(bytes.slice(0, KEY)), "recovery", sign);
  if (!once) return null;
  try {
    const filled = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.slice(KEY, KEY + 12), additionalData: aad }, await aes(once, ["decrypt"]), bytes.slice(KEY + 12)));
    const plain = filled.slice(2, 2 + (filled[0] << 8 | filled[1]));
    return JSON.parse(text.decode(await through(plain, new DecompressionStream("deflate-raw"))));
  } catch { return null; }
}

// ------------------------------------------------- which device is which

// A device's code is 161 bytes or one more. The 64 from the second on are for setting it up: a device that
// has an owner can show its code without them, as zeros. The 96 after that say which device it is.
export const bytesOf = (pairing) => base64.decode(pairing.replaceAll("-", "+").replaceAll("_", "/"));
export const inner = (pairing) => bytesOf(pairing).slice(65, 161);
export const codeOf = (identity) => base64.encode(new Uint8Array([1, ...new Uint8Array(64), ...base64.decode(identity)])).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
// Those that pass it on to each other: the devices of a group, or one that is in none.
export const groupOf = (vault, device) => (device.cell ? vault.data.devices.filter((d) => d.fleet === device.fleet && d.cell === device.cell) : [device]);

// What a device knows by that something is from this person, and the tag for it (crates/hs-device/src/recovery.rs).
async function keyFor(vault, device) {
  const raw = await crypto.subtle.importKey("raw", vault.identity(), "HKDF", false, ["deriveBits"]);
  const info = new Uint8Array([...utf8.encode("home-secure/recovery/passed-on/key/v1"), ...inner(device.pairing).slice(0, 32)]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info }, raw, 256));
}
async function tagFor(vault, device, me, says, sealed) {
  const key = await crypto.subtle.importKey("raw", await keyFor(vault, device), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const tag = new Uint8Array(await crypto.subtle.sign("HMAC", key, new Uint8Array([...utf8.encode("home-secure/recovery/passed-on/v1"), ...me, ...says, ...sealed])));
  return [...inner(device.pairing).slice(0, 8), ...tag.slice(0, 16)];
}
const number = (value, bytes) => { const out = new DataView(new ArrayBuffer(8)); out.setBigUint64(0, BigInt(value)); return new Uint8Array(out.buffer).slice(8 - bytes); };

// Says so in sixteen bytes that come from the vault's key, so that the device learns nothing from it.
async function markOf(vault, about) {
  const info = utf8.encode(`home-secure/recovery/mark/v1${JSON.stringify(about)}`);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info }, vault.secret, 128));
}
const same = (a, b) => a?.length === b.length && b.every((byte, i) => byte === a[i]);

// Leaves it with a device that is open, unless the same is there. Returns "there" if it is there then,
// "old" if another of the person's phones has made a new backup code, or "no".
export async function leave({ vault, sign, ask, status, me }, device) {
  const { kem, way, round = 0 } = vault.header.backup;
  // A vault from before this, until its backup code is next given.
  if (!kem || !way) return "no";
  // `turned`: which new keys of the vault its key has in it, without which nobody can go along with the
  // next one (log.js).
  const { fleet, turned } = vault.data, fleets = vault.data.fleets?.length ? vault.data.fleets.slice(0, 8) : undefined;
  const group = groupOf(vault, device).slice(0, 16);
  const details = (d) => Object.fromEntries(["name", "kind", "fleet", "cell", "helps"].filter((f) => d[f] !== undefined).map((f) => [f, d[f]]));
  const sorted = group.map((d) => ({ id: base64.encode(inner(d.pairing)), ...details(d) })).sort((a, b) => (a.id < b.id ? -1 : 1));
  const mark = await markOf(vault, [way, fleet?.made, sorted, Object.keys(turned?.settled || {}).length, ...(fleets ? [fleets] : [])]);
  const there = await ask({ recovery: {} });
  // It is from before this, or has no room for it.
  if (there.status !== status.OK || !there.recovery) return "no";
  const { code = 0, at = 0 } = there.recovery;
  if (same(there.recovery.way, base64.decode(way))) {
    if (same(there.recovery.mark, mark)) return "there";
  } else if (Number(code) > round || (Number(code) === round && there.recovery.way?.length && base64.encode(there.recovery.way) > way)) {
    // Two that were made at once: one of them counts, and the same one everywhere.
    return "old";
  }
  const key = await vault.raw();
  const says = { identity: vault.data.identity, key: base64.encode(key), fleet, fleets, turned, round, devices: group.map((d) => ({ id: base64.encode(inner(d.pairing)), ...details(d), addresses: (d.addresses || []).slice(0, 2) })) };
  key.fill(0);
  let sealed = null;
  // As many of the devices as there is room for.
  for (; !sealed && says.devices.length; says.devices.pop()) sealed = await seal(says, kem, sign);
  says.key = "";
  if (!sealed) return "no";
  const time = Math.max(Date.now(), Number(at) + 1), head = new Uint8Array([...base64.decode(way), ...mark, ...number(round, 4), ...number(time, 8)]);
  const tags = new Uint8Array((await Promise.all(group.map((d) => tagFor(vault, d, me, head, sealed)))).flat());
  const answer = await ask({ setRecovery: { way: base64.decode(way), mark, sealed, code: round, at: time, key: await keyFor(vault, device), tags } });
  return answer.status === status.OK ? "there" : "no";
}

// ------------------------------------------------------------- coming back

// What the new phone begins with, as if it came from a backup file.
export async function asFile({ identity, key, fleet, fleets, turned, round, devices }, code, device, vaultAad) {
  const raw = base64.decode(key), iv = crypto.getRandomValues(new Uint8Array(12));
  // As old as can be: whatever the log says of the device counts for more.
  const scanned = base64.encode(inner(device.pairing));
  const list = devices.map(({ id, ...d }) => (id === scanned ? { ...d, ...device, name: d.name } : { pairing: codeOf(id), ...d }));
  if (!devices.some(({ id }) => id === scanned)) list.push(device);
  const changes = capture([], list, stamper("0", [], () => 1));
  const plain = utf8.encode(JSON.stringify({ identity, fleet, fleets, turned, changes }));
  const data = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: vaultAad }, await aes(raw, ["encrypt"]), plain));
  return { locks: [], backup: { ...await code.backup(raw), round }, iv: base64.encode(iv), data: base64.encode(data) };
}

// Whether this is the code that somebody was told to scan.
export function isScanned(storage) {
  const at = Number(storage.getItem(SCANNING)) || 0;
  storage.removeItem(SCANNING);
  return Date.now() < at + AN_HOUR;
}

const FILE = `<button id="file" class="quiet">Use a backup file</button>`;

// The first screen: of whoever has scanned the code on a device, the backup code; of anybody else, that
// they scan one.
export function comeBack(page, pairing, typed = "") {
  const { $, show, say, storage, scan } = page;
  const over = (then) => () => { storage.removeItem(SCANNING); return then(); };
  const file = over(page.file), back = over(page.back);
  say("");
  if (!pairing) {
    storage.setItem(SCANNING, String(Date.now()));
    return show(`<h1>Get your devices back</h1>
      <p>${scan ? "Scan the code on any of your devices, and have your backup code ready." : "Scan the code on any of your devices with this phone's camera, and have your backup code ready. This page then opens again and goes on."}</p>
      ${page.stage("still")}
      <div class="actions">${scan ? `<button id="scan">Scan a code</button>` : ""}${FILE}<button id="back" class="quiet">Back</button></div>`, {
      ...(scan ? { scan } : {}),
      file, back,
    });
  }
  show(`<h1>Enter your backup code</h1>
    <p>The device you scanned keeps your keys for you, sealed. Only this code opens them.</p>
    <label for="code">Backup code</label>
    <input id="code" autocomplete="off" autocapitalize="characters" spellcheck="false">
    <div class="actions"><button id="go">Continue</button>${FILE}<button id="back" class="quiet">Back</button></div>`, {
    go: () => { page.check($("code").value); return look(page, pairing, $("code").value, page.places()); },
    file, back,
  });
  $("code").value = typed;
}

// What a device has for whoever has this backup code: a vault, as if from a file. Throws what
// connecting does, `refused` if it knows another code.
export async function fetchFrom(page, device, typed) {
  const code = page.vault.code(typed), seeds = await code.seeds();
  const found = await page.reachAs(device, seeds.way, async (ask) => (await ask({ recovery: {} })).recovery?.sealed);
  const says = found?.length && await unseal(found, seeds.kem, await page.sign());
  if (!says) throw new Error("What this device gave could not be opened. Try another of your devices.");
  return asFile(says, code, device, page.vaultAad);
}

// Asks the device, at each of these places in turn.
async function look(page, pairing, typed, addresses) {
  const { say } = page;
  say("Asking the device…");
  let found;
  try {
    found = await fetchFrom(page, { pairing, name: "Your device", addresses }, typed);
  } catch (error) {
    if (error.unreachable) return notFound(page, pairing, typed);
    if (error.refused) throw new Error("This device does not know that backup code. Check the code, or try another of your devices.");
    throw error;
  }
  say("");
  await page.found(found, typed);
}

// A phone that cannot look names up, or is somewhere else. The light says where the device is, for some
// minutes after it was switched on.
function notFound(page, pairing, typed) {
  const { show, say } = page;
  say("");
  show(`<h1>This phone cannot find it</h1>
    <p>Check that the device has power and that this phone is on the same Wi-Fi network. If it uses a VPN, Tailscale included, switch that off for a moment.</p>
    <p>Or switch the device off and on, wait until its light flickers green, and let the camera read where it is.</p>
    <div class="actions"><button id="again">Look again</button><button id="camera" class="quiet">Use the camera</button><button id="back" class="quiet">Back</button></div>`, {
    again: () => look(page, pairing, typed, page.places()),
    camera: () => page.readTheLight({
      read: (address) => look(page, pairing, typed, [address]),
      back: () => notFound(page, pairing, typed),
    }),
    back: () => comeBack(page, pairing, typed),
  });
}
