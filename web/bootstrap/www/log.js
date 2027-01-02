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
// The vault can get a new key, and with it another log: the last entries of the old one say so
// (below, "a new key"). Which phones go along is worked out in phones.js.
//
// Fetched when a device says that its cluster keeps logs, which takes an SD card.

import { compact, fleetsOf, merge, union } from "./changes.js";
import { base64, CODE, idOfTurn, isPartOf, look, makeTurn, openWith, sealTo, witnesses, xor } from "./phones.js";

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
// For how long what was said about a phone that is out is kept, so that it can be checked.
const LONG_AGO = 2 * MONTH;

const utf8 = new TextEncoder(), text = new TextDecoder();
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (digits) => Uint8Array.from(digits.match(/../g) || [], (pair) => parseInt(pair, 16));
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
// { changes, locks, facts, browsers, fleet, fleets, wifi, lookup }, any of which may be missing. It is
// what the vault holds but for the person's identity, which never changes, and devices'
// identity keys: long, and had again from each device when it is next reached. The last entries
// of a log have among their facts also the parts of a new key, each sealed for one phone.

const NOTHING = { changes: [], locks: [], facts: [], browsers: {} };
// Of two accounts of the same passkey the one that says more: which phone it is, and that it can
// open the vault as it is now.
export const says = (lock) => (lock.wrapped ? 2 : 0) + (lock.phone ? 1 : 0);
const logged = (change) => !(change.k === "set" && change.f === "key");

export const holds = (vault) => ({
  // A phone's own seeds, sealed, are of use to nobody else.
  changes: vault.data.changes.filter(logged), locks: vault.locks().map(({ keys, ...lock }) => lock), browsers: vault.data.browsers || {},
  facts: vault.data.facts || [], fleet: vault.data.fleet, fleets: vault.data.fleets, wifi: vault.data.wifi, lookup: vault.data.lookup,
});

export function together(docs) {
  const out = { ...NOTHING, browsers: {} };
  const changes = [];
  const locks = new Map();
  for (const doc of docs) {
    changes.push(...(doc.changes || []));
    out.facts = union(out.facts, (doc.facts || []).filter((fact) => !fact.seal));
    for (const lock of doc.locks || []) if (!locks.has(lock.credential) || says(lock) > says(locks.get(lock.credential))) locks.set(lock.credential, lock);
    Object.assign(out.browsers, doc.browsers);
    // The same rules as `absorb` has in boot.js.
    Object.assign(out, fleetsOf(out, doc));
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
  const said = new Set(theirs.facts.map((fact) => JSON.stringify(fact)));
  const facts = ours.facts.filter((fact) => !said.has(JSON.stringify(fact)));
  const out = { changes, locks, facts, browsers };
  const both = fleetsOf(theirs, ours), known = new Set((theirs.fleets || []).map((one) => JSON.stringify(one)));
  if (JSON.stringify(both.fleet) !== JSON.stringify(theirs.fleet)) out.fleet = both.fleet;
  const fleets = (both.fleets || []).filter((one) => !known.has(JSON.stringify(one)));
  if (fleets.length) out.fleets = fleets;
  if (ours.wifi && ours.wifi.at > (theirs.wifi?.at || 0)) out.wifi = ours.wifi;
  if (ours.lookup && !theirs.lookup) out.lookup = ours.lookup;
  const nothing = !changes.length && !locks.length && !facts.length && !Object.keys(browsers).length && !out.fleet && !out.fleets && !out.wifi && !out.lookup;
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
    ...(doc.facts || []).map((fact) => ({ facts: [fact] })),
    ...Object.entries(doc.browsers || {}).map(([credential, about]) => ({ browsers: { [credential]: about } })),
    ...(doc.fleets || []).map((one) => ({ fleets: [one] })),
    ...["fleet", "wifi", "lookup"].filter((f) => doc[f]).map((f) => ({ [f]: doc[f] })),
  ];
  // Those of one device next to each other: they share its code.
  bits.sort((a, b) => (a.changes?.[0].p ?? "~").localeCompare(b.changes?.[0].p ?? "~"));
  const out = [];
  let now = null;
  const both = (a, b) => ({
    ...a, ...b, changes: [...(a.changes || []), ...(b.changes || [])], locks: [...(a.locks || []), ...(b.locks || [])], facts: [...(a.facts || []), ...(b.facts || [])], browsers: { ...a.browsers, ...b.browsers },
    ...(a.fleets || b.fleets ? { fleets: [...(a.fleets || []), ...(b.fleets || [])] } : {}),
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
export async function append(log, copy, ours, fresh = () => true) {
  const docs = await Promise.all(copy.entries.map((entry) => log.open(entry)));
  const there = together(docs);
  // What nobody needs any more goes when the log is put together.
  there.facts = there.facts.filter(fresh);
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
  const count = copy.entries.filter((entry) => entry.parts !== LAST).length;
  if (count + pieces.length <= LOOSE + parts && all.length > count / 4) {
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
// The vault's key is what it began with and a part from each turn that counts (phones.js), all
// put together (xor). So whoever knows of the same turns has the same key, and with it
// the same log. A phone that was put out by one of them was not given that one's part.
//
// Whoever has gone from one key to the next tells the logs they came from, for a month: the
// turns that go beyond that log, who signed them, and the part of each, sealed for every
// phone that is in and for the backup code. Phones look at the logs they came from as well as
// at their own, so they come to know of the same turns, however they heard of them.

const secretFrom = (key) => crypto.subtle.importKey("raw", key, "HKDF", false, ["deriveKey", "deriveBits"]);
const accepted = (vault) => vault.data.turned?.accepted || [];
const settled = (vault) => vault.data.turned?.settled || {};
const formers = (vault) => (vault.data.former || []).filter((old) => Date.now() < old.at + MONTH);

// What is said about phones that are out for long is dropped, and of the turn that put them out only
// what it came to is kept. Says which facts are still wanted.
function settle(vault) {
  const turned = (vault.data.turned ||= { accepted: [], settled: {} });
  const old = turned.accepted.filter(({ at }) => Date.now() > at + LONG_AGO);
  for (const { id, about } of old) turned.settled[id] = about;
  turned.accepted = turned.accepted.filter((one) => !old.includes(one));
  const gone = new Set(Object.values(turned.settled).flatMap(({ out }) => out));
  const commits = new Set(Object.values(turned.settled).map(({ commit }) => commit));
  const fresh = (fact) => !gone.has(fact.phone) && !gone.has(fact.vouch) && !gone.has(fact.by) && !commits.has(fact.commit);
  vault.data.facts = (vault.data.facts || []).filter(fresh);
  return fresh;
}

// What the vault's facts come to. `back` is what boot.js keeps of somebody who came back with
// their backup code: until they have said so to the others, the phones they have lost
// (`lost`) count as out.
// Whoever has the code says that these are in: what they still have, and what they have at hand.
const inBy = (vault) => [...vault.back.known, vault.me().phone].filter(Boolean);
export async function standing(vault, sign) {
  // A backup file from before phones had keys knows them by their passkeys only.
  for (const { credential, phone } of vault.back?.passkeys ? vault.locks().filter((lock) => lock.phone) : []) {
    const list = vault.back.passkeys.lost.includes(credential) ? vault.back.lost : vault.back.passkeys.known.includes(credential) ? vault.back.known : null;
    if (list && !list.includes(phone)) list.push(phone);
  }
  const ids = accepted(vault).map(({ id }) => id);
  const supposing = vault.back?.lost.length && !vault.back.told ? { by: CODE, out: vault.back.lost, stay: inBy(vault), after: ids } : null;
  return look({ facts: vault.data.facts, accepted: ids, settled: settled(vault), signer: vault.header.backup?.signer }, sign, supposing);
}

// A phone was put out by one that another put out, not having heard of that: it is in again, as the word
// of one that is out counts for nothing. Said once, to the person: they may have meant both.
function tellOfThoseBack(vault, now) {
  const noted = (vault.data.turned.noted ||= []);
  for (const id of now.struck) {
    const { by, out } = now.turns.get(id);
    if (noted.includes(id) || now.turns.get(now.out.get(by))?.by === CODE) continue;
    noted.push(id);
    vault.isAgain(out.filter((phone) => now.trusted.has(phone)));
  }
}

const aboutIt = ({ by, out, stay, after, commit }) => ({ by, out, stay, after, commit });

// Goes along with all turns that count. "turned": the vault has another key now. "left": this
// phone cannot, and `page.left` says why. "": there is nothing to go along with.
async function turn(page) {
  const { vault, sign, seals } = page;
  const now = page.now = await standing(vault, sign);
  page.left = null;
  tellOfThoseBack(vault, now);
  const had = accepted(vault), have = new Set(had.map(({ id }) => id)), old = settled(vault);
  // Somebody who has come back by a device (recovery.js) has a key with turns in it that they have yet to
  // hear of. Those stay, or what they brought would be gone.
  const heard = new Set(vault.data.facts.map(({ commit }) => commit));
  const unheardOf = had.filter(({ id, about }) => !now.counts.includes(id) && !heard.has(about.commit)).map(({ id }) => id);
  const counts = [...unheardOf, ...now.counts.filter((id) => !old[id])];
  const me = vault.me()?.phone;
  if (counts.length === had.length && counts.every((id) => have.has(id))) {
    // A vault from before there was anything to check a new key with: the backup code brings it.
    const unheard = !vault.header.backup?.signer && vault.data.facts.some((fact) => fact.commit);
    if (now.open.length || unheard) page.left = { why: now.open.length ? "open" : "unknown" };
    return page.left ? "left" : "";
  }
  if (!now.trusted.has(me)) {
    const by = now.out.has(me) ? now.turns.get(now.out.get(me)).by : null;
    page.left = by ? { why: "out", by } : { why: now.vouched.has(me) ? "cut" : "unknown" };
    return "left";
  }
  const code = vault.back && vault.code(vault.back.code);
  const mine = await vault.kemSeed();
  const added = [];
  for (const id of counts) {
    if (have.has(id)) continue;
    let part = null;
    for (const [who, seed] of [[me, mine], [CODE, code && (await code.seeds()).kem]]) {
      for (const sealed of (seed && !part && seals.get(`${id}/${who}`)) || []) {
        const opened = openWith(seed, sealed, id, sign);
        if (opened && await isPartOf(now.turns.get(id), opened)) { part = opened; break; }
      }
    }
    // Whoever has it gives it to this phone when they next come by.
    if (!part) { page.left = { why: "wait" }; return "left"; }
    added.push({ id, key: base64.encode(part), at: Date.now(), about: aboutIt(now.turns.get(id)) });
  }
  const over = had.filter(({ id }) => !counts.includes(id));
  await goOver(page, now, [...had.filter((one) => !over.includes(one)), ...added], [...over, ...added]);
  return "turned";
}

// To the key that `next` comes to; `changed` are the turns that it differs by.
async function goOver({ vault }, now, next, changed) {
  const old = await vault.raw();
  const key = changed.reduce((all, { key: part }) => xor(all, base64.decode(part)), old);
  const former = [...(vault.data.former || []), { key: base64.encode(old), at: Date.now(), counts: accepted(vault).map(({ id }) => id) }];
  old.fill(0);
  const name = base64.encode(key);
  await vault.turn(key, { ...vault.data.turned, accepted: next }, former.filter((one) => one.key !== name).slice(-8), now.trusted);
}

// A new turn, by this phone or by the backup code: `seed` is what it is signed with. The phones in
// `out` are out from here on, and whoever they had let in, but for those in `keep`.
export async function putOut(page, { by, seed, out, keep }) {
  const { vault, sign } = page;
  settle(vault);
  const now = await standing(vault, sign);
  const { id, turn: made, part } = await makeTurn(now, { by, seed, out, keep }, sign);
  const facts = union(vault.data.facts, [made]);
  const one = { id, key: base64.encode(part), at: Date.now(), about: aboutIt(made) };
  const then = await look({ facts, accepted: [...now.counts, id], settled: settled(vault), signer: vault.header.backup.signer }, sign);
  // One that does not count is not kept, or others would hear of what this person was told did not happen.
  if (!then.counts.includes(id)) throw new Error("This one cannot do that.");
  vault.data.facts = facts;
  page.now = then;
  await goOver(page, then, [...accepted(vault), one], [one]);
}

// Somebody came back with their backup code, and this phone has gone along with all there is: says
// so to the others, and which phones are lost. The vault gets a new key with that. If
// nobody is lost and one of the others could not go along (it was not opened since phones have
// keys), it keeps its key: a new one would protect from nobody.
async function useCode(page) {
  const { vault } = page, { back } = vault;
  if (!back || back.told) return false;
  const others = vault.locks().filter((lock) => lock.credential !== vault.mine);
  const all = others.length > 0 && others.every(({ phone }) => page.now.trusted.has(phone));
  const turns = back.turn === "always" || back.lost.length || (back.turn === "with all" && all);
  if (!turns) { await vault.comeBack({ ...back, told: true }); return false; }
  // Whom a lost phone had put out, before or after it was lost: this person does not say that
  // they have those, unless they were in what they came back with.
  const also = page.now.struck.flatMap((id) => page.now.turns.get(id).out).filter((phone) => !back.known.includes(phone) && phone !== vault.me().phone);
  const { sign: seed } = await vault.code(back.code).seeds();
  await putOut(page, { by: CODE, seed, out: [...new Set([...back.lost, ...also])], keep: inBy(vault) });
  await vault.comeBack({ ...back, told: true });
  return true;
}

// What was heard in an entry: facts for the vault, and parts of new keys for now.
function hear(page, doc) {
  const { vault, seals, fresh } = page;
  for (const { seal, to, data } of doc.facts || []) {
    if (!seal) continue;
    const name = `${seal}/${to}`;
    if (!seals.has(name)) seals.set(name, []);
    if (!seals.get(name).includes(data)) seals.get(name).push(data);
  }
  const all = union(vault.data.facts, (doc.facts || []).filter((fact) => !fact.seal && fresh(fact)));
  if (all !== vault.data.facts) { vault.data.facts = all; page.heard = true; }
}
const readyTo = (page) => Object.assign(page, { seals: new Map(), heard: false, fresh: settle(page.vault) });
const keepHeard = async (page) => { if (page.heard) { page.heard = false; await page.vault.save(); } };

// Of this phone, which whoever put somebody out had not heard of: who it is, and who let it in, so that
// the next one that comes by gives it its part of the new key.
async function askFor({ log, copy, there }, facts, asked) {
  const docs = await Promise.all(copy.entries.filter(({ id }) => there.has(id)).map((entry) => log.open(entry)));
  const more = missing({ ...NOTHING, facts }, together(docs));
  if (!more) return;
  let number = Math.max(0, ...copy.entries.filter(({ writer }) => writer === copy.writer).map((entry) => entry.number));
  for (const doc of cut(more)) {
    const entry = await log.seal({ writer: copy.writer, number: number += 1, parts: LAST, covers: {} }, doc);
    if (!there.has(entry.id)) await asked({ vaultAdd: log.signed(entry) }, 30);
  }
}

// The logs this phone came from, beside the vault: { log: { writer, last, seen } }, with their last entries as
// [id, signed], and which others there were.
function formerLogs(storage) { try { return JSON.parse(storage.getItem(FORMER)) || {}; } catch { return {}; } }

// Reads one of them. `asked`: also what a cluster has of it.
async function readFormer(page, old, asked) {
  const { storage, sign, status } = page;
  const log = await open(await secretFrom(base64.decode(old.key)), sign);
  const about = { writer: newWriter(), last: [], seen: [], ...formerLogs(storage)[log.hex] };
  let there = null;
  const list = asked && await asked({ vaultLog: log.id }, 40);
  if (list && list.status === status.OK && list.vaultLog?.keepers) {
    there = idsIn(list.vaultLog);
    const here = new Set([...about.last.map(([id]) => id), ...about.seen]);
    await forEach([...there].filter((id) => !here.has(id)), async (id) => {
      const entry = await fetchEntry(log, id, asked, status);
      if (entry?.parts === LAST) about.last.push([id, base64.encode(log.signed(entry))]);
      else if (entry) { about.seen.push(id); hear(page, await log.open(entry)); }
    });
    about.seen = about.seen.filter((id) => there.has(id));
  }
  const docs = await Promise.all(about.last.map(async ([, signed]) => log.open(await log.entry(base64.decode(signed).slice(SEALED_AT)))));
  docs.forEach((doc) => hear(page, doc));
  return { old, log, about, there, docs };
}

// The same for the log that this phone has just come from.
async function asFormer(page, old, { log, copy, there }) {
  const about = { writer: newWriter(), last: [], seen: [], ...formerLogs(page.storage)[log.hex] };
  const mine = copy.entries.filter(({ parts }) => parts === LAST);
  about.last = mine.map((entry) => [entry.id, base64.encode(log.signed(entry))]);
  about.seen = copy.entries.filter(({ parts }) => parts !== LAST).map(({ id }) => id);
  return { old, log, about, there, docs: await Promise.all(mine.map((entry) => log.open(entry))) };
}

// Writes into it what whoever is still there needs to go on, and brings that to the cluster.
async function tellFormer(page, { old, log, about, there, docs }, asked, more = []) {
  const { vault, sign, now } = page;
  const sealed = new Set(docs.flatMap(({ facts = [] }) => facts.filter((fact) => fact.seal).map(({ seal, to }) => `${seal}/${to}`)));
  const told = new Set(docs.flatMap(({ facts = [] }) => facts.map((fact) => JSON.stringify(fact))));
  const facts = [], ids = new Map();
  const say = (list) => facts.push(...list.filter((fact) => { const one = JSON.stringify(fact); return !told.has(one) && told.add(one); }));
  say(more);
  for (const fact of vault.data.facts) if (fact.commit) ids.set(await idOfTurn(fact), fact);
  // Whoever has opened the vault with the key that it has now needs nothing.
  const here = new Set(vault.locks().filter((lock) => lock.wrapped).map(({ phone }) => phone));
  for (const { id, key } of accepted(vault)) {
    if (old.counts.includes(id) || !ids.has(id)) continue;
    say([ids.get(id), ...witnesses(vault.data.facts, ids.get(id))]);
    for (const to of [CODE, ...now.trusted]) {
      const kem = to === CODE ? vault.header.backup.kem : now.phones.get(to)?.kem;
      if (!kem || here.has(to) || sealed.has(`${id}/${to}`)) continue;
      const data = sealTo(base64.decode(key), kem, id, sign);
      facts.push({ seal: id, to, data });
    }
  }
  if (facts.length) {
    let number = Math.max(0, ...await Promise.all(about.last.map(async ([, signed]) => { const { writer, number: n } = readHead(base64.decode(signed).slice(SEALED_AT)); return writer === about.writer ? n : 0; })));
    for (const doc of cut({ facts })) {
      const entry = await log.seal({ writer: about.writer, number: number += 1, parts: LAST, covers: {} }, doc);
      about.last.push([entry.id, base64.encode(log.signed(entry))]);
      docs.push(doc);
      hear(page, doc);
    }
  }
  remember(page, log.hex, about);
  if (there) for (const [id, signed] of about.last) if (!there.has(id)) { await asked({ vaultAdd: base64.decode(signed) }, 30); there.add(id); }
}
// No more than there are logs that this phone came from, the latest last.
function remember({ storage, vault }, name, about) {
  const { [name]: _, ...others } = formerLogs(storage);
  storage.setItem(FORMER, JSON.stringify(Object.fromEntries(Object.entries({ ...others, [name]: about }).slice(-Math.max(1, formers(vault).length)))));
}

// ------------------------------------------------------------ with a device

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
// Does that for each, a few at a time: a device fetches several entries at once.
async function forEach(list, work) {
  const left = [...list];
  await Promise.all([1, 2, 3].map(async () => { while (left.length) await work(left.shift()); }));
}

function idsIn({ entries }) {
  const ids = new Set();
  for (let at = 0; at + 16 <= entries.length; at += 16) ids.add(hex(entries.subarray(at, at + 16)));
  return ids;
}

// Exchanges entries with a device's cluster. `page` is boot.js's: { vault, storage, sign,
// ask, status, take }. Says "none" (no device there has a card), "full", "shared", or "left":
// the vault got a new key and this phone did not, `page.left` says why. It is also set if this phone
// goes on and others do not.
export async function exchange(page) {
  const { vault, ask, status } = page;
  // Asks again while the device is asking others: soon at first, as most take a moment only.
  const asked = async (request, seconds) => {
    for (let wait = 60, left = seconds * 1000; ; wait = Math.min(500, wait * 1.5)) {
      const answer = await ask(request);
      if (answer.status !== status.NOT_YET || left <= 0) return answer;
      await pause(wait);
      left -= wait;
    }
  };
  readyTo(page);
  // The logs that were looked at in this visit. It takes a device some seconds to find out what
  // there is of one, so each is asked for once.
  const looked = new Map();
  // From one key to the next, until there is no newer.
  for (let turns = 0; turns < 30; turns += 1) {
    const visit = await takeLog(page, asked);
    if (!visit) { await keepHeard(page); return "none"; }
    const name = base64.encode(await vault.raw());
    looked.set(name, () => asFormer(page, vault.data.former.find(({ key }) => key === name), visit));
    if (await turn(page) === "turned") continue;
    const old = [];
    for (const one of formers(vault)) {
      const known = looked.get(one.key);
      const read = known ? await known() : await readFormer(page, one, asked);
      looked.set(one.key, () => read);
      old.push(read);
    }
    await keepHeard(page);
    const how = await turn(page);
    if (how === "turned") continue;
    if (how) {
      if (page.left.why === "wait") {
        // The others may have come from any of these.
        const me = witnesses(vault.data.facts, { by: vault.me().phone });
        await askFor(visit, me, asked);
        for (const one of old) await tellFormer(page, one, asked, me);
      }
      return how;
    }
    if (await useCode(page)) continue;
    for (const one of old) await tellFormer(page, one, asked);
    // This phone goes on, but others may have taken the other side.
    if (page.now.against.length) page.left = { why: "open" };
    const said = await giveLog(page, visit, asked);
    // The backup code has done what it was kept for.
    if (said === "shared" && vault.back) await vault.isBack();
    return said;
  }
  throw new Error("the vault's keys lead nowhere");
}

// --------------------------------------------------------- with the account
//
// The account server keeps one copy of the vault, under the key that whoever wrote it had. Beside
// that go the last entries of the logs they came from (`last`), so that a phone with an
// earlier key can go along by that way too.

// Goes along with what `record` says, which this phone's key does not open. "other": it is of
// another vault. "left": as above. "ours": this phone knows all that it says, and more.
export async function hearAccount(page, record) {
  const { vault, sign } = page;
  readyTo(page);
  let ours = false;
  for (let turns = 0; turns < 30; turns += 1) {
    for (const key of [await vault.raw(), ...formers(vault).map((old) => base64.decode(old.key))]) {
      const log = await open(await secretFrom(key), sign);
      for (const body of (Object.hasOwn(record.last || {}, log.hex) && record.last[log.hex]) || []) {
        const entry = await log.entry(base64.decode(body));
        const doc = await log.open(entry).catch(() => null);
        if (doc) { ours = true; hear(page, doc); }
      }
      ours ||= Boolean(await vault.read(record, key));
    }
    await keepHeard(page);
    const how = await turn(page);
    if (how === "turned") { ours = true; continue; }
    if (page.now.against.length) page.left = { why: "open" };
    return how || (ours ? "ours" : "other");
  }
  throw new Error("the vault's keys lead nowhere");
}

// What goes beside the vault to the account.
export async function forAccount(page) {
  const { vault, storage } = page;
  readyTo(page);
  let how;
  while ((how = await turn(page)) === "turned");
  if (how) return {};
  if (await useCode(page)) await turn(page);
  const last = {};
  for (const one of formers(vault).slice(-4)) {
    const old = await readFormer(page, one, null);
    await tellFormer(page, old, null);
    last[old.log.hex] = old.about.last.map(([, signed]) => base64.encode(base64.decode(signed).slice(SEALED_AT)));
  }
  return last;
}

// ------------------------------------------------------------ one visit

// An entry of a log, or null if the device has none that opens.
async function fetchEntry(log, id, asked, status) {
  const { status: how, vaultEntry } = await asked({ vaultEntry: { log: log.id, entry: unhex(id) } }, 30);
  if (how !== status.OK || !vaultEntry) return null;
  const entry = await log.entry(vaultEntry.slice(SEALED_AT)).catch(() => null);
  // Made up by the device, if it does not open.
  return entry?.id === id && (await log.open(entry).catch(() => null)) ? entry : null;
}

// What a cluster has of the vault's log goes into the vault. Null: nobody there keeps one.
async function takeLog(page, asked) {
  const { vault, storage, sign, status, take } = page;
  const log = await open(vault.secret, sign);
  const list = await asked({ vaultLog: log.id }, 40);
  if (list.status !== status.OK || !list.vaultLog?.keepers) return null;
  const there = idsIn(list.vaultLog);

  const copy = await load(storage, log);
  const here = new Set(copy.entries.map((entry) => entry.id));
  await forEach([...there].filter((id) => !here.has(id)), async (id) => {
    const entry = await fetchEntry(log, id, asked, status);
    if (entry) copy.entries.push(entry);
  });
  copy.entries = prune(copy.entries);
  // Kept at once: this browser has heard of them, whatever becomes of the rest.
  store(storage, log, copy);
  const docs = await Promise.all(copy.entries.map((entry) => log.open(entry)));
  docs.forEach((doc) => hear(page, doc));
  if (docs.length) {
    const all = together(docs);
    await take({ ...all, facts: all.facts.filter(page.fresh) });
  }
  return { log, copy, there };
}

// What the vault has that the log lacks goes into it, and what the cluster lacks of that to it.
async function giveLog(page, { log, copy, there }, asked) {
  const { vault, storage, status } = page;
  const added = await append(log, copy, holds(vault), page.fresh);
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
