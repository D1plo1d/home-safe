// The vault's log (www/log.js), without a browser's page or a device: many browsers that
// change things, meet clusters that hold entries as devices do, and come to the same.
//
//   node web/bootstrap/tests/log.mjs

import { cut, exchange, known, missing, prune, readHead, together } from "../www/log.js";
import { capture, compact, merge, stamper, view } from "../www/changes.js";
import { createHash, webcrypto } from "node:crypto";

let failures = 0;
const check = (ok, what) => { console.log(`${ok ? "ok " : "FAILED"}  ${what}`); if (!ok) failures += 1; };

let seed = Number(process.env.SEED || 7);
const dice = (n) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return Math.floor((seed / 2 ** 32) * n); };
const some = (list) => list[dice(list.length)];

const Status = { OK: 0, BAD_REQUEST: 1, TOO_MANY: 7, NOT_FOUND: 8, BAD_CARD: 10, NOT_YET: 13 };
const secretOf = (byte) => webcrypto.subtle.importKey("raw", new Uint8Array(32).fill(byte), "HKDF", false, ["deriveKey", "deriveBits"]);
const idOf = (seed) => new Uint8Array(createHash("sha256").update("log").update(seed).digest());
// In place of web/fleet's signatures, which the devices check: as long, and of the same log.
const sign = (op, seed, body) => (op === 6 ? idOf(seed) : Buffer.concat([idOf(seed), Buffer.alloc(1312 + 2420 - 32), body]));

// What devices do with entries (crates/hs-device/src/vaults.rs), all of a cluster in one.
class Cluster {
  entries = [];
  bytes = 0;
  asked = 0;
  hex = (bytes) => Buffer.from(bytes).toString("hex");
  answer(request) {
    this.asked += 1;
    // Devices are asking each other, now and then.
    if (dice(12) === 0) return { status: Status.NOT_YET };
    if (request.vaultLog) return { status: 0, vaultLog: { keepers: 2, entries: Buffer.concat(this.entries.map((e) => Buffer.from(e.id, "hex"))) } };
    if (request.vaultEntry) {
      const found = this.entries.find((e) => e.id === this.hex(request.vaultEntry.entry));
      return found ? { status: 0, vaultEntry: new Uint8Array(found.bytes) } : { status: Status.NOT_FOUND };
    }
    const bytes = request.vaultAdd;
    if (bytes.length > 8192) return { status: Status.BAD_CARD };
    const body = bytes.subarray(1312 + 2420);
    const id = createHash("sha256").update("home-safe/vault/entry/v1").update(bytes.subarray(0, 32)).update(body).digest("hex").slice(0, 32);
    const entry = { ...readHead(new Uint8Array(body)), id, bytes };
    this.most = Math.max(this.most || 0, this.entries.length + 1);
    if (this.entries.length >= (entry.parts ? 128 : 64)) return { status: Status.TOO_MANY };
    if (!this.entries.some((e) => e.id === id)) this.entries = prune([...this.entries, entry]);
    this.bytes += bytes.length;
    return { status: 0 };
  }
}

// A browser: a vault as boot.js has it, as far as the log is concerned.
class Phone {
  constructor(name, secret, from = null) {
    Object.assign(this, { name, secret, items: new Map(), data: { changes: [], browsers: {} }, header: { locks: [] } });
    if (from) { this.data = structuredClone(from.data); this.header = structuredClone(from.header); }
    this.header.locks.push({ credential: name, wrapped: { iv: "x", data: "y".repeat(60) } });
    this.data.browsers[name] = { name, at: 1 };
    this.clock = stamper(name, this.data.changes, () => Phone.now);
    this.storage = { getItem: (k) => this.items.get(k) ?? null, setItem: (k, v) => this.items.set(k, v) };
  }
  static now = 1000;
  locks() { return this.header.locks; }
  edit(f) {
    const list = view(this.data.changes);
    f(list);
    this.data.changes = compact([...this.data.changes, ...capture(this.data.changes, list, this.clock)]);
  }
  take(theirs) {
    this.data.changes = merge(this.data.changes, theirs.changes);
    this.data.changes.forEach((change) => this.clock.seen(change.t));
    const has = new Set(this.header.locks.map((l) => l.credential));
    this.header.locks.push(...theirs.locks.filter((l) => !has.has(l.credential)));
    this.data.browsers = { ...theirs.browsers, ...this.data.browsers };
    if (theirs.fleet && !(this.data.fleet?.made <= theirs.fleet.made)) this.data.fleet = theirs.fleet;
    if ((theirs.wifi?.at || 0) > (this.data.wifi?.at || 0)) this.data.wifi = theirs.wifi;
  }
  // `stops`: it goes out of reach after so many requests.
  meet(cluster, stops = Infinity) {
    let left = stops;
    return exchange({
      vault: this, storage: this.storage, sign, status: Status, take: async (theirs) => this.take(theirs),
      ask: async (request) => { left -= 1; if (left < 0) throw new Error("out of reach"); return cluster.answer(request); },
    });
  }
  says() {
    const { data } = this;
    const list = view(data.changes).map((d) => ({ ...d, addresses: undefined, key: undefined }));
    return JSON.stringify([list, data.wifi?.network ?? null, data.fleet?.made ?? null, this.locks().map((l) => l.credential).sort(), Object.keys(data.browsers).sort()]);
  }
}
// Answers that say "ask again" are not worth waiting for here.
globalThis.setTimeout = ((real) => (f, ms) => real(f, Math.min(ms, 0)))(globalThis.setTimeout);

let made = 0;
const device = () => ({ pairing: `pairing-${(made += 1)}-${"p".repeat(200)}`, name: `device ${made}`, key: "k".repeat(1580), addresses: [{ host: "10.0.0.1", port: 443 }, { host: "x.local", port: 443 }] });

const secret = await secretOf(1);

// 1. Two phones and one cluster.
{
  const cluster = new Cluster();
  const a = new Phone("a", secret);
  a.edit((list) => list.push(device(), device()));
  a.data.wifi = { network: "Attic", password: "secret words", at: 5 };
  check(await a.meet(cluster) === "shared" && cluster.entries.length === 1, "what a phone has goes to the cluster as one entry");
  const seen = Buffer.concat(cluster.entries.map((e) => Buffer.from(e.bytes))).toString("latin1");
  check(!["Attic", "secret words", "pairing-1", "device 1"].some((word) => seen.includes(word)), "and nothing of it can be read there");
  check(cluster.entries.every((e) => (e.bytes.length - 1312 - 2420 - 15 - 28) % 512 === 0), "and its length says little");
  const { bytes } = cluster;
  await a.meet(cluster);
  a.edit((list) => list[0].addresses.reverse());
  await a.meet(cluster);
  check(cluster.bytes === bytes, "with nothing new, or only its addresses in another order, nothing is added");
  const b = new Phone("b", secret, a);
  b.edit((list) => list.push(device()));
  await b.meet(cluster);
  await a.meet(cluster);
  check(a.says() === b.says() && view(a.data.changes).length === 3, "another phone's changes come back with the next visit");
  check(!view(a.data.changes)[2].key && view(a.data.changes)[0].key, "but for the new device's long key, which it gives itself");
  // Another person's phone has another log.
  const other = new Phone("c", await secretOf(2));
  const rogue = new Cluster();
  rogue.entries = cluster.entries;
  await other.meet(rogue);
  check(view(other.data.changes).length === 0, "what is not sealed with the vault's key is passed over");
}

// 2. Any number of phones and clusters, in any order, with visits cut short.
for (let round = 0; round < Number(process.env.RUNS || 60); round += 1) {
  const clusters = Array.from({ length: 1 + dice(3) }, () => new Cluster());
  const phones = [new Phone(`p0`, secret)];
  for (let i = 0; i < 60; i += 1) {
    Phone.now += dice(1000);
    const phone = some(phones);
    const what = dice(20);
    if (what < 8) phone.edit((list) => {
      const how = dice(5);
      if (how < 2 || !list.length) list.splice(dice(list.length + 1), 0, device());
      else if (how === 2) list.splice(dice(list.length), 1);
      else if (how === 3) some(list).name = `name ${dice(1000)}`;
      else list.unshift(list.pop());
    });
    else if (what === 8) phone.data.wifi = { network: `w${dice(100)}`, password: "p", at: Phone.now };
    else if (what === 9 && !phone.data.fleet) phone.data.fleet = { made: Phone.now + phones.indexOf(phone), seed: "s" };
    else if (what === 10 && phones.length < 5) phones.push(new Phone(`p${phones.length}`, secret, phone));
    // Put back to how it was: what it writes then has numbers that were used before.
    else if (what === 11) phone.before = structuredClone([phone.data, phone.header, [...phone.items]]);
    else if (what === 12 && phone.before) { [phone.data, phone.header] = structuredClone(phone.before); phone.items = new Map(phone.before[2]); }
    else await phone.meet(some(clusters), dice(4) === 0 ? dice(12) : Infinity).catch(() => {});
  }
  // Then everybody comes by twice.
  for (let i = 0; i < 2 + clusters.length; i += 1) for (const phone of phones) for (const cluster of clusters) await phone.meet(cluster);
  const said = new Set(phones.map((phone) => phone.says()));
  const most = Math.max(...clusters.map((cluster) => cluster.most));
  if (said.size !== 1 || most > 40) { check(false, `round ${round}: ${said.size} different vaults, ${most} entries at most`); break; }
  // A new phone that knows only the key has everything from any one of them.
  const late = new Phone("p0", secret);
  await late.meet(some(clusters));
  if (late.says() !== phones[0].says()) { check(false, `round ${round}: a cluster does not have it all`); break; }
}
check(failures === 0, "phones that change things in any order, are cut off and put back to before come out the same, and every cluster has it all");

// 3. A large vault is put together in parts, and stays small.
{
  const cluster = new Cluster();
  const a = new Phone("a", secret);
  a.edit((list) => list.push(...Array.from({ length: 64 }, device)));
  await a.meet(cluster);
  const first = cluster.entries.length;
  for (let i = 0; i < 200; i += 1) { Phone.now += 1000; a.edit((list) => { some(list).name = `n${i}`; }); await a.meet(cluster); }
  const late = new Phone("a", secret);
  await late.meet(cluster);
  check(late.says() === a.says() && cluster.most <= 64, `64 devices take ${first} entries, and never more than ${cluster.most} while names change 200 times`);
}

// 4. The rules, by hand.
{
  const e = (writer, number, parts = 0, covers = {}) => ({ writer, number, parts, covers });
  const old = [e("a", 1), e("a", 2), e("b", 1)];
  const parts = [e("a", 3, 2, { a: 2, b: 1 }), e("a", 4, 2, { a: 2, b: 1 })];
  check(prune([...old, parts[0]]).length === 4, "one part of two replaces nothing");
  check(prune([...old, ...parts, e("b", 2)]).length === 3, "both replace what they say");
  check(JSON.stringify(known([...parts, e("b", 2), e("b", 4)])) === JSON.stringify({ a: 4, b: 2 }), "what comes after a gap does not count as known");
  check(missing(together([]), together([])) === null && cut(together([])).length === 0, "nothing is nothing");
}

process.exit(failures ? 1 : 0);
