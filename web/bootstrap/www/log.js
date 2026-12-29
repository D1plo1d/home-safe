// The log of the vault (docs/protocols/vault.md): how a person's phones and computers get
// each other's changes through their devices, with no server and no internet.
//
// The log is a set of entries, each written once by one browser and never altered. An
// entry holds what its writer had that no entry before it said: changes to the list of
// devices, a passkey added, the Wi-Fi for the next device. All of these merge in any
// order (changes.js), so whoever has the same entries has the same vault. A browser that
// reaches a device takes the entries that it lacks and gives those that the device's
// cluster lacks. Devices see how many there are and how long, and nothing else.
//
// When there are many, a browser puts them together: it writes all there is into as few
// entries as it takes, and says up to where those replace the others.
//
// The vault can get a new key, and with it another log: the last entry of the old one says so
// (below, "a new key").
//
// Fetched when a device says that its cluster keeps logs, which takes an SD card.

import { compact, merge } from "./changes.js";

const LOG = "home-secure/log/v1";
const FORMER = "home-secure/log/former/v1";
const SEALED_AT = 1312 + 2420;
// The most bytes of text in an entry, and what it is filled up to a multiple of, so that
// its length says little.
const MOST = 3968;
const FILL = 512;
// Entries besides those that put the log together, before it is put together again.
const LOOSE = 8;
const MOST_PARTS = 40;
const MOST_COVERS = 32;
// The `parts` of an entry that tells of a new key: nothing replaces it.
const LAST = 255;
// For how long after its end a log is still looked at.
const MONTH = 30 * 24 * 3600 * 1000;

const utf8 = new TextEncoder(), text = new TextDecoder();
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (digits) => Uint8Array.from(digits.match(/../g) || [], (pair) => parseInt(pair, 16));
const base64 = { encode: (bytes) => btoa(String.fromCharCode(...bytes)), decode: (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0)) };
const u32 = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
const joined = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  parts.reduce((at, p) => { out.set(p, at); return at + p.length; }, 0);
  return out;
};
const newWriter = () => hex(crypto.getRandomValues(new Uint8Array(8)));

// ---------------------------------------------------------------- entries

// `covers` is up to which of each writer's entries this one, with the other parts that it
// was made with, replaces: { writer: number }.
function head({ writer, number, parts, covers }) {
  const list = Object.entries(covers);
  return joined([1], unhex(writer), u32(number), [parts, list.length], ...list.map(([w, n]) => joined(unhex(w), u32(n))));
}

// What can be seen of an entry's body; null if it is none.
export function readHead(body) {
  if (body.length < 15 || body[0] !== 1 || body.length < 15 + 12 * body[14] + 28) return null;
  const view = new DataView(body.buffer, body.byteOffset, body.length);
  const covers = {};
  for (let i = 0, at = 15; i < body[14]; i += 1, at += 12) covers[hex(body.subarray(at, at + 8))] = view.getUint32(at + 8);
  return { writer: hex(body.subarray(1, 9)), number: view.getUint32(9), parts: body[13], covers, length: 15 + 12 * body[14] };
}

const sameCovers = (a, b) => Object.keys(a).length === Object.keys(b).length && Object.entries(a).every(([w, n]) => b[w] === n);

// Whether all the parts that `entry` is one of are there.
function whole(entry, entries) {
  if (!entry.parts || entry.parts === LAST) return false;
  const before = entry.covers[entry.writer] || 0;
  for (let n = 1; n <= entry.parts; n += 1) {
    if (!entries.some((e) => e.writer === entry.writer && e.number === before + n && e.parts === entry.parts && sameCovers(e.covers, entry.covers))) return false;
  }
  return true;
}

// Without those that others replace, all parts of which are there.
export function prune(entries) {
  const by = entries.filter((entry) => whole(entry, entries));
  return entries.filter((entry) => entry.parts === LAST || !by.some((b) => (b.covers[entry.writer] || 0) >= entry.number));
}

// Up to which number everything of each writer is here, or in what replaces it.
export function known(entries) {
  const upTo = {};
  for (const entry of entries) {
    if (whole(entry, entries)) for (const [w, n] of Object.entries(entry.covers)) upTo[w] = Math.max(upTo[w] || 0, n);
  }
  for (const { writer, number } of [...entries].sort((a, b) => a.number - b.number)) {
    if (number === (upTo[writer] || 0) + 1) upTo[writer] = number;
  }
  return upTo;
}

// ------------------------------------------------------- what is in them
//
// { changes, locks, browsers, fleet, wifi, lookup }, any of which may be missing. It is
// what the vault holds but for the person's identity, which never changes, and devices'
// identity keys: long, and had again from each device when it is next reached.

const NOTHING = { changes: [], locks: [], browsers: {} };
// Of two accounts of the same passkey the one that says more: it can open the vault as it
// is now (`wrapped`), and it can be sent a new key (`kem`).
export const says = (lock) => (lock.wrapped ? 2 : 0) + (lock.kem ? 1 : 0);
const logged = (change) => !(change.k === "set" && change.f === "key");

export const holds = (vault) => ({
  changes: vault.data.changes.filter(logged), locks: vault.locks(), browsers: vault.data.browsers || {},
  fleet: vault.data.fleet, wifi: vault.data.wifi, lookup: vault.data.lookup,
});

export function together(docs) {
  const out = { ...NOTHING, browsers: {} };
  const changes = [];
  const locks = new Map();
  for (const doc of docs) {
    changes.push(...(doc.changes || []));
    for (const lock of doc.locks || []) if (!locks.has(lock.credential) || says(lock) > says(locks.get(lock.credential))) locks.set(lock.credential, lock);
    Object.assign(out.browsers, doc.browsers);
    // The same rules as `absorb` has in boot.js.
    if (doc.fleet && !(out.fleet?.made <= doc.fleet.made)) out.fleet = doc.fleet;
    if (doc.wifi && !((out.wifi?.at || 0) >= doc.wifi.at)) out.wifi = doc.wifi;
    out.lookup ||= doc.lookup;
  }
  out.changes = merge(changes, []);
  out.locks = [...locks.values()];
  return out;
}

const name = ({ p, k, f }) => `${p}/${k}/${f ?? ""}`;
// What a value comes to: a device's addresses change their order with every phone that
// reaches it, and how new an answer of the lookup server was matters to nobody else.
function gist({ f, v }) {
  if (f === "addresses" && Array.isArray(v)) return JSON.stringify(v.map(({ host, port }) => `${host}:${port}`).sort());
  if (f === "lookup" && v) return JSON.stringify({ ...v, seen: undefined });
  return null;
}

// What `ours` says that `theirs` does not, or null.
export function missing(ours, theirs) {
  const there = new Map(theirs.changes.map((change) => [name(change), change]));
  const changes = compact(ours.changes).filter((change) => {
    const old = there.get(name(change));
    return !old || (change.t > old.t && (gist(change) === null || gist(change) !== gist(old)));
  });
  const has = new Map(theirs.locks.map((lock) => [lock.credential, says(lock)]));
  const locks = ours.locks.filter((lock) => says(lock) > (has.get(lock.credential) ?? -1));
  const browsers = Object.fromEntries(Object.entries(ours.browsers).filter(([credential]) => !theirs.browsers[credential]));
  const out = { changes, locks, browsers };
  if (ours.fleet && !(theirs.fleet?.made <= ours.fleet.made)) out.fleet = ours.fleet;
  if (ours.wifi && ours.wifi.at > (theirs.wifi?.at || 0)) out.wifi = ours.wifi;
  if (ours.lookup && !theirs.lookup) out.lookup = ours.lookup;
  const nothing = !changes.length && !locks.length && !Object.keys(browsers).length && !out.fleet && !out.wifi && !out.lookup;
  return nothing ? null : out;
}

// As text, each pairing code once however many changes there are to its device.
function write(doc) {
  const devices = [...new Set((doc.changes || []).map((change) => change.p))];
  return JSON.stringify({ ...doc, changes: undefined, d: devices, c: (doc.changes || []).map(({ t, p, k, f, v }) => [t, devices.indexOf(p), k, f ?? null, v ?? null]) });
}
function parse(json) {
  const { d, c, ...doc } = JSON.parse(json);
  // As changes.js makes them: a detail that was taken away is null, and only that has one.
  return { ...doc, changes: c.map(([t, p, k, f, v]) => ({ t, p: d[p], k, ...(f === null ? {} : { f }), ...(k === "set" || k === "place" ? { v } : {}) })) };
}

// Cut into as many as it takes for each to fit an entry.
export function cut(doc) {
  const bits = [
    ...(doc.changes || []).map((change) => ({ changes: [change] })),
    ...(doc.locks || []).map((lock) => ({ locks: [lock] })),
    ...Object.entries(doc.browsers || {}).map(([credential, about]) => ({ browsers: { [credential]: about } })),
    ...["fleet", "wifi", "lookup"].filter((f) => doc[f]).map((f) => ({ [f]: doc[f] })),
  ];
  // Those of one device next to each other: they share its code.
  bits.sort((a, b) => (a.changes?.[0].p ?? "~").localeCompare(b.changes?.[0].p ?? "~"));
  const out = [];
  let now = null;
  const both = (a, b) => ({
    ...a, ...b, changes: [...(a.changes || []), ...(b.changes || [])], locks: [...(a.locks || []), ...(b.locks || [])], browsers: { ...a.browsers, ...b.browsers },
  });
  for (const bit of bits) {
    const more = now ? both(now, bit) : bit;
    if (utf8.encode(write(more)).length <= MOST) { now = more; continue; }
    if (!now || utf8.encode(write(bit)).length > MOST) throw new Error("Something in the vault is too long for its log");
    out.push(now);
    now = bit;
  }
  if (now) out.push(now);
  return out;
}

// ------------------------------------------------------------------- keys

// Everything about the log comes from the vault's key: what its entries are sealed with, and the seed of
// the key they are signed with, which names the log. `sign` is the module web/fleet.
const seedOf = async (secret) => new Uint8Array(await crypto.subtle.deriveBits(hkdf("home-secure/vault/log/sign/v1"), secret, 256));
const hkdf = (info) => ({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: utf8.encode(info) });
export async function open(secret, sign) {
  const key = await crypto.subtle.deriveKey(hkdf("home-secure/vault/log/v1"), secret, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const seed = await seedOf(secret);
  const id = sign(6, seed);
  const about = (head) => joined(id, head);
  const named = async (body) => {
    const said = joined(utf8.encode("home-safe/vault/entry/v1"), id, body);
    return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", said)).subarray(0, 16));
  };
  // An entry as this browser has it: without its signature, which it can always make anew.
  const entry = async (body) => ({ ...readHead(body), id: await named(body), body });
  return {
    id, hex: hex(id), entry,
    async seal(about_, doc) {
      const plain = utf8.encode(write(doc));
      const filled = new Uint8Array(Math.min(MOST, Math.ceil(plain.length / FILL) * FILL)).fill(32);
      filled.set(plain);
      const start = head(about_);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: about(start) }, key, filled);
      return entry(joined(start, iv, new Uint8Array(sealed)));
    },
    // Throws if no browser of this vault wrote it.
    async open({ body, length }) {
      const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: body.subarray(length, length + 12), additionalData: about(body.subarray(0, length)) }, key, body.subarray(length + 12));
      return parse(text.decode(plain));
    },
    signed: ({ body }) => sign(7, seed, body),
  };
}

// ------------------------------------------------------- this browser's copy

// The entries that this browser has, beside the vault: it brings them to every
// cluster it reaches.
async function load(storage, log) {
  try {
    const { id, writer, bodies } = JSON.parse(storage.getItem(LOG));
    if (id === log.hex) {
      const entries = await Promise.all(bodies.map((body) => log.entry(base64.decode(body))));
      return { writer, entries };
    }
  } catch { /* There is none, or it is of a key the vault no longer has. */ }
  return { writer: newWriter(), entries: [] };
}
const store = (storage, log, { writer, entries }) => storage.setItem(LOG, JSON.stringify({ id: log.hex, writer, bodies: entries.map(({ body }) => base64.encode(body)) }));

// What has to be written for the entries to say all that `ours` does: the new ones.
// `copy.writer` is another one afterwards if what this one wrote is not what is known of it: the
// browser was put back to an earlier state.
export async function append(log, copy, ours) {
  const docs = await Promise.all(copy.entries.map((entry) => log.open(entry)));
  const there = together(docs);
  const more = missing(ours, there);
  if (!more) return [];
  const upTo = known(copy.entries);
  const mine = copy.entries.filter(({ writer }) => writer === copy.writer);
  if (mine.some(({ number }) => number > (upTo[copy.writer] || 0))) copy.writer = newWriter();
  let last = upTo[copy.writer] || 0;
  const all = cut(together([there, more]));
  const pieces = cut(more);
  const parts = Math.max(0, ...copy.entries.map((entry) => entry.parts % LAST));
  // Put together when there are many, or when it takes no more room than adding to it.
  if (copy.entries.length + pieces.length <= LOOSE + parts && all.length > copy.entries.length / 4) {
    return Promise.all(pieces.map((doc) => log.seal({ writer: copy.writer, number: ++last, parts: 0, covers: {} }, doc)));
  }
  if (all.length > MOST_PARTS) throw new Error("There is too much in the vault for its log");
  // Its own has to be among them, even if it is nothing yet.
  const others = Object.entries(upTo).filter(([writer]) => writer !== copy.writer).sort(([, a], [, b]) => b - a).slice(0, MOST_COVERS - 1);
  const covers = Object.fromEntries([[copy.writer, last], ...others]);
  return Promise.all(all.map((doc) => log.seal({ writer: copy.writer, number: ++last, parts: all.length, covers }, doc)));
}

// --------------------------------------------------------------- a new key
//
// Somebody who comes back with their backup code gives the vault a new key. So that their
// other phones come along, the last entries of the old log tell them:
//
//   { newKey: { to, at, kept, backup, signature }, signer? }
//   { sealed: { phone: the new key, sealed so that only this phone can open it }, ... }
//
// `to` is the log that goes with the new key; `kept` are the phones it is sealed for, and
// `backup` is it once more, sealed under the backup code. Whoever has the old key
// can write in the old log, a lost phone too. So a new key counts only with
// a signature that takes the backup code to make.

const short = async (credential) => hex(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(credential))).subarray(0, 4));
const said = (...of) => utf8.encode(JSON.stringify(["home-secure vault new key", ...of]));
const newKeySaid = (from, { to, at, kept, backup: { salt, iv, data } }) => said(from, to, at, kept, salt, iv, data);

// The new key that a log's entries tell of, or null. Of two the one that everybody picks.
function newKeyIn(docs, log, { signer }, sign) {
  const good = ({ newKey }) => {
    // A vault from before there were such keys has nothing to check it with.
    if (!signer) return true;
    try { sign(10, base64.decode(signer), base64.decode(newKey.signature), newKeySaid(log.hex, newKey)); return true; } catch { return false; }
  };
  const [doc] = docs.filter((d) => d.newKey).sort((a, b) => (a.newKey.to < b.newKey.to ? -1 : 1)).filter(good);
  return doc ? { ...doc.newKey, signer: signer || doc.signer, sealed: Object.assign({}, ...docs.map((d) => d.sealed)) } : null;
}

// Writes that the vault has a new key: the entries. `back` is what boot.js keeps of somebody who came back:
// `lost`, the phones that they have no longer, and `known`, those that were in what they came back
// with; `only`: one that was left out before and catches up. If none is lost all the others are to come along, and if one of them
// cannot (it was not opened since there is this), there is no new key: it would protect
// from nobody. If one is lost, only those count that were known before: the lost one can
// have put others into the log since.
async function tellOfNewKey(log, copy, { vault, sign, back, code }) {
  const mine = vault.locks().find((lock) => lock.credential === vault.mine);
  const others = (back.lost.length ? back.known : vault.locks()).filter((lock) => lock.credential !== vault.mine && !back.lost.includes(lock.credential));
  if (!back.lost.length && (!others.length || others.some((lock) => !lock.kem))) return [];
  const key = crypto.getRandomValues(new Uint8Array(32));
  const to = hex(sign(6, await seedOf(await crypto.subtle.importKey("raw", key, "HKDF", false, ["deriveBits"]))));
  const phones = await Promise.all([mine, ...others.filter((lock) => lock.kem)].map(async (lock) => ({ phone: await short(lock.credential), kem: base64.decode(lock.kem) })));
  const sealed = phones.map(({ phone, kem }) => [phone, base64.encode(sign(12, crypto.getRandomValues(new Uint8Array(32)), key, kem, said(log.hex, to)))]);
  const newKey = { to, at: Date.now(), kept: phones.map(({ phone }) => phone), backup: await code.seal(key) };
  key.fill(0);
  newKey.signature = base64.encode(sign(9, await code.seed(), newKeySaid(log.hex, newKey)));
  const docs = [];
  for (let i = 0; i < sealed.length; i += 2) docs.push({ sealed: Object.fromEntries(sealed.slice(i, i + 2)) });
  docs.push({ signer: base64.encode(sign(8, await code.seed())) }, { newKey });
  // The entry that says so is the last: whoever has it has the others too, or soon will.
  const upTo = known(copy.entries);
  let last = Math.max(upTo[copy.writer] || 0, ...copy.entries.filter(({ writer }) => writer === copy.writer).map(({ number }) => number));
  return Promise.all(docs.map((doc) => log.seal({ writer: copy.writer, number: ++last, parts: LAST, covers: {} }, doc)));
}

// Goes over to the new key that `log` tells of, with `before` as the logs that came before it.
// "left": this phone was not sealed one; "wait": it was, and that has not come yet.
async function follow(log, oldKey, newKey, before, { vault, sign, code }) {
  const me = await short(vault.mine);
  const { to, at, kept, backup, signer, sealed } = newKey;
  let key = null;
  if (sealed[me]) try { key = sign(13, await vault.phoneSeed(), base64.decode(sealed[me]), said(log.hex, to)); } catch { /* Made up. */ }
  if (!key && code) key = await code.open(backup).catch(() => null);
  if (!key) return kept.includes(me) && !sealed[me] ? "wait" : "left";
  const secret = await crypto.subtle.importKey("raw", key, "HKDF", false, ["deriveBits"]);
  if (hex(sign(6, await seedOf(secret))) !== to) return "left";
  const names = await Promise.all(vault.locks().map(async (lock) => [lock.credential, await short(lock.credential)]));
  await vault.follow(key, { ...backup, signer }, new Set(names.filter(([, name]) => kept.includes(name)).map(([credential]) => credential)),
    [...before, { from: log.hex, to, at, key: oldKey }].slice(-8));
  return "followed";
}

// The logs that came before, for a month after their end: { log: { last, seen } }, their last
// entries as [id, signed], and which others there were.
function formerLogs(storage) { try { return JSON.parse(storage.getItem(FORMER)) || {}; } catch { return {}; } }
function remember(storage, vault, from, about) {
  const all = { ...formerLogs(storage), [from]: about };
  const still = new Set([from, ...(vault.data.former || []).map((old) => old.from)]);
  storage.setItem(FORMER, JSON.stringify(Object.fromEntries(Object.entries(all).filter(([log]) => still.has(log)))));
}

// Looks at how the logs before this one ended. Every cluster is told, as another phone may
// come by there first. And if two people, or one on two phones, gave the vault a new key without
// having heard of each other, all go by the same one of the two in the end: what this phone
// has is in its vault, and goes into that one's log.
async function lookBack(page, asked, code) {
  const { vault, storage, sign, status } = page;
  for (const [i, old] of (vault.data.former || []).entries()) {
    if (Date.now() > old.at + MONTH) continue;
    const log = await open(await crypto.subtle.importKey("raw", base64.decode(old.key), "HKDF", false, ["deriveKey", "deriveBits"]), sign);
    const list = await asked({ vaultLog: log.id }, 40);
    if (list.status !== status.OK || !list.vaultLog?.keepers) continue;
    const there = idsIn(list.vaultLog);
    const { last = [], seen = [] } = formerLogs(storage)[old.from] || {};
    const here = new Set([...last.map(([id]) => id), ...seen]);
    for (const id of there) {
      if (here.has(id)) continue;
      const entry = await fetchEntry(log, id, asked, status);
      if (entry?.parts === LAST) last.push([id, base64.encode(log.signed(entry))]); else if (entry) seen.push(id);
    }
    remember(storage, vault, old.from, { last, seen: seen.filter((id) => there.has(id)) });
    for (const [id, entry] of last) if (!there.has(id)) await asked({ vaultAdd: base64.decode(entry) }, 30);
    const docs = await Promise.all(last.map(async ([, entry]) => log.open(await log.entry(base64.decode(entry).slice(SEALED_AT)))));
    const newKey = newKeyIn(docs, log, vault.header.backup, sign);
    if (!newKey || newKey.to === old.to) continue;
    const how = await follow(log, old.key, newKey, vault.data.former.slice(0, i), { vault, sign, code });
    if (how !== "wait") return how;
  }
  return "";
}

// ------------------------------------------------------------ with a device

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function idsIn({ entries }) {
  const ids = new Set();
  for (let at = 0; at + 16 <= entries.length; at += 16) ids.add(hex(entries.subarray(at, at + 16)));
  return ids;
}

// Exchanges entries with a device's cluster. `page` is boot.js's: { vault, storage, sign,
// ask, status, take }. Says "none" (no device there has a card), "full", "shared", or "left":
// the vault got a new key and this phone did not, so it takes the backup code to go on.
export async function exchange(page) {
  const { vault, sign, ask, status } = page;
  // Asks again while the device is asking others.
  const asked = async (request, seconds) => {
    for (let left = seconds * 2; ; left -= 1) {
      const answer = await ask(request);
      if (answer.status !== status.NOT_YET || left <= 0) return answer;
      await pause(500);
    }
  };
  // So that it can be sent a new key one day.
  const mine = vault.locks().find((lock) => lock.credential === vault.mine);
  if (mine && !mine.kem) {
    mine.kem = base64.encode(sign(11, await vault.phoneSeed()));
    await vault.save();
  }
  // From one key to the next, until there is no newer.
  for (let turns = 0; turns < 20; turns += 1) {
    const how = await visit(page, asked);
    const then = how === "shared" ? await lookBack(page, asked, vault.back && vault.code(vault.back.code)) : "";
    if (how !== "followed" && !then) {
      // The backup code has done what it was kept for.
      if (how === "shared" && vault.back) await vault.isBack();
      return how;
    }
    if (then === "left") return then;
  }
  throw new Error("the vault's keys lead nowhere");
}

// An entry of a log, or null if the device has none that opens.
async function fetchEntry(log, id, asked, status) {
  const { status: how, vaultEntry } = await asked({ vaultEntry: { log: log.id, entry: unhex(id) } }, 30);
  if (how !== status.OK || !vaultEntry) return null;
  const entry = await log.entry(vaultEntry.slice(SEALED_AT)).catch(() => null);
  // Made up by the device, if it does not open.
  return entry?.id === id && (await log.open(entry).catch(() => null)) ? entry : null;
}

async function visit(page, asked) {
  const { vault, storage, sign, status, take } = page;
  const log = await open(vault.secret, sign);
  const list = await asked({ vaultLog: log.id }, 40);
  if (list.status !== status.OK || !list.vaultLog?.keepers) return "none";
  const there = idsIn(list.vaultLog);

  const copy = await load(storage, log);
  const here = new Set(copy.entries.map((entry) => entry.id));
  for (const id of there) {
    if (here.has(id)) continue;
    const entry = await fetchEntry(log, id, asked, status);
    if (entry) copy.entries.push(entry);
  }
  copy.entries = prune(copy.entries);
  // Kept at once: this browser has heard of them, whatever becomes of the rest.
  store(storage, log, copy);
  const docs = await Promise.all(copy.entries.map((entry) => log.open(entry)));
  if (docs.length) await take(together(docs));

  const { back } = vault;
  const code = back ? vault.code(back.code) : null;
  const newKey = newKeyIn(docs, log, vault.header.backup, sign);
  if (newKey) {
    // Its last entries are brought to every cluster (`lookBack`).
    const last = copy.entries.filter((entry) => entry.parts === LAST).sort((a, b) => a.number - b.number);
    remember(storage, vault, log.hex, { last: last.map((entry) => [entry.id, base64.encode(log.signed(entry))]), seen: copy.entries.filter((entry) => entry.parts !== LAST).map(({ id }) => id) });
    const how = await follow(log, base64.encode(await vault.raw()), newKey, vault.data.former || [], { vault, sign, code });
    return how === "wait" ? "shared" : how;
  }
  // One that was only left out has nothing to tell.
  if (back && !back.only) {
    const last = await tellOfNewKey(log, copy, { vault, sign, back, code });
    if (last.length) {
      // Kept first. From here this phone follows like any other, also if it is cut off.
      copy.entries.push(...last);
      store(storage, log, copy);
    }
    await vault.comeBack({ ...back, only: true });
    if (last.length) return visit(page, asked);
  }

  const added = await append(log, copy, holds(vault));
  if (added.length) {
    copy.entries = prune([...copy.entries, ...added]);
    store(storage, log, copy);
  }
  // In order, so that a cluster never has the later of two and not the earlier for long.
  for (const entry of [...copy.entries].sort((a, b) => a.number - b.number)) {
    if (there.has(entry.id)) continue;
    const { status: how } = await asked({ vaultAdd: log.signed(entry) }, 30);
    if (how === status.TOO_MANY) return "full";
    if (how !== status.OK) throw new Error("the devices did not take it");
  }
  return "shared";
}
