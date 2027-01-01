// Somebody who has lost all their phones, and comes back with their backup code and the QR code on any
// of their devices (docs/protocols/recovery.md).
//
// Each of a person's phones leaves the same with every device that it opens: who they are and their
// vault's key, sealed to the backup code. No device can read it. It gives that to whoever opens a
// session with the identity that follows from the code, and lets them do nothing else.
//
// What a new phone gets that way is as good as an old backup file with that one device in it: the
// rest is in the vault's log (log.js), if a device has an SD card.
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

// Says so in sixteen bytes that come from the vault's key, so that the device learns nothing from it.
async function markOf(vault, about) {
  const info = utf8.encode(`home-secure/recovery/mark/v1${JSON.stringify(about)}`);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info }, vault.secret, 128));
}
const same = (a, b) => a?.length === b.length && b.every((byte, i) => byte === a[i]);

// Leaves it with a device that is open, unless the same is there. Whether it is there then.
export async function leave({ vault, sign, ask, status }, device) {
  const { kem, way } = vault.header.backup;
  // A vault from before this, until its backup code is next given.
  if (!kem || !way) return false;
  // `turned`: which new keys of the vault its key has in it, without which nobody can go along with the
  // next one (log.js).
  const { fleet, turned } = vault.data;
  const here = Object.fromEntries(["name", "kind", "fleet", "cell"].filter((f) => device[f] !== undefined).map((f) => [f, device[f]]));
  const mark = await markOf(vault, [way, fleet?.made, here, Object.keys(turned?.settled || {}).length]);
  const there = await ask({ recovery: {} });
  // It is from before this, or has no room for it.
  if (there.status !== status.OK || !there.recovery) return false;
  if (same(there.recovery.mark, mark) && same(there.recovery.way, base64.decode(way))) return true;
  const key = await vault.raw();
  const sealed = await seal({ identity: vault.data.identity, key: base64.encode(key), fleet, turned, here }, kem, sign);
  key.fill(0);
  if (!sealed) return false;
  return (await ask({ setRecovery: { way: base64.decode(way), mark, sealed } })).status === status.OK;
}

// ------------------------------------------------------------- coming back

// What the new phone begins with, as if it came from a backup file.
export async function asFile({ identity, key, fleet, turned, here }, code, device, vaultAad) {
  const raw = base64.decode(key), iv = crypto.getRandomValues(new Uint8Array(12));
  // As old as can be: whatever the log says of the device counts for more.
  const changes = capture([], [{ ...device, ...here }], stamper("0", [], () => 1));
  const plain = utf8.encode(JSON.stringify({ identity, fleet, turned, changes }));
  const data = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: vaultAad }, await aes(raw, ["encrypt"]), plain));
  return { locks: [], backup: await code.backup(raw), iv: base64.encode(iv), data: base64.encode(data) };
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

// Asks the device, at each of these places in turn.
async function look(page, pairing, typed, addresses) {
  const { say, vault } = page;
  const code = vault.code(typed);
  say("Asking the device…");
  const device = { pairing, name: "Your device", addresses };
  const seeds = await code.seeds();
  let found;
  try {
    found = await page.reachAs(device, seeds.way, async (ask) => (await ask({ recovery: {} })).recovery?.sealed);
  } catch (error) {
    if (error.unreachable) return notFound(page, pairing, typed);
    if (error.refused) throw new Error("This device does not know that backup code. Check the code, or try another of your devices.");
    throw error;
  }
  const says = found?.length && await unseal(found, seeds.kem, await page.sign());
  if (!says) throw new Error("What this device gave could not be opened. Try another of your devices.");
  say("");
  await page.found(await asFile(says, code, device, page.vaultAad), typed);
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
