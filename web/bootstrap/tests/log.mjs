// The vault's log (www/log.js), without a browser's page or a device: many browsers that
// change things, meet clusters that hold entries as devices do, and come to the same.
//
//   node web/bootstrap/tests/log.mjs

import { cut, exchange, known, missing, prune, readHead, says, together } from "../www/log.js";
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
// And in place of its other operations: what is sealed for a phone, only that phone's seed
// opens, and what a backup code signs, only its seed signs.
const hash = (...parts) => { const h = createHash("sha256"); parts.forEach((p) => h.update(p)); return h.digest(); };
const long = (bytes, length) => Buffer.concat([bytes, Buffer.alloc(length - bytes.length)]);
const signers = new Map();
const sign = (op, ...parts) => {
  const all = Buffer.concat(parts.map((p) => Buffer.from(p)));
  const seed = all.subarray(0, 32), rest = all.subarray(32), refuse = () => { throw new Error("refused"); };
  if (op === 6) return idOf(seed);
  if (op === 7) return Buffer.concat([idOf(seed), Buffer.alloc(1312 + 2420 - 32), rest]);
  if (op === 8) { signers.set(hash("code", seed).toString("hex"), Buffer.from(seed)); return long(hash("code", seed), 1312); }
  if (op === 9) return long(hash("signed", seed, rest), 2420);
  if (op === 10) return hash("signed", signers.get(all.subarray(0, 32).toString("hex")), all.subarray(1312 + 2420)).equals(all.subarray(1312, 1344)) ? new Uint8Array() : refuse();
  if (op === 11) return long(hash("phone", all.subarray(0, 64)), 1184);
  if (op === 12) { const [key, to, of] = [all.subarray(32, 64), all.subarray(64, 96), all.subarray(64 + 1184)]; return long(Buffer.concat([to, hash(of), key.map((b, i) => b ^ to[i])]), 1136); }
  if (op === 13) { const to = hash("phone", all.subarray(0, 64)), s = all.subarray(64); return to.equals(s.subarray(0, 32)) && hash(all.subarray(64 + 1136)).equals(s.subarray(32, 64)) ? new Uint8Array(s.subarray(64, 96).map((b, i) => b ^ to[i])) : refuse(); }
  return refuse();
};
const b64 = (bytes) => Buffer.from(bytes).toString("base64");

// What devices do with entries (crates/hs-device/src/vaults.rs), all of a cluster in one.
class Cluster {
  entries = [];
  bytes = 0;
  asked = 0;
  of = (log) => this.entries.filter((e) => e.log === this.hex(log));
  hex = (bytes) => Buffer.from(bytes).toString("hex");
  answer(request) {
    this.asked += 1;
    // Devices are asking each other, now and then.
    if (dice(12) === 0) return { status: Status.NOT_YET };
    if (request.vaultLog) return { status: 0, vaultLog: { keepers: 2, entries: Buffer.concat(this.of(request.vaultLog).map((e) => Buffer.from(e.id, "hex"))) } };
    if (request.vaultEntry) {
      const found = this.entries.find((e) => e.id === this.hex(request.vaultEntry.entry));
      return found ? { status: 0, vaultEntry: new Uint8Array(found.bytes) } : { status: Status.NOT_FOUND };
    }
    const bytes = request.vaultAdd;
    if (bytes.length > 8192) return { status: Status.BAD_CARD };
    const body = bytes.subarray(1312 + 2420);
    const id = createHash("sha256").update("home-safe/vault/entry/v1").update(bytes.subarray(0, 32)).update(body).digest("hex").slice(0, 32);
    const entry = { ...readHead(new Uint8Array(body)), id, bytes, log: this.hex(bytes.subarray(0, 32)) };
    const its = this.entries.filter((e) => e.log === entry.log);
    this.most = Math.max(this.most || 0, its.length + 1);
    if (its.length >= (entry.parts ? 128 : 64)) return { status: Status.TOO_MANY };
    if (!this.entries.some((e) => e.id === id)) this.entries = [...this.entries.filter((e) => e.log !== entry.log), ...prune([...its, entry])];
    this.bytes += bytes.length;
    return { status: 0 };
  }
}

// A browser: a vault as boot.js has it, as far as the log is concerned.
class Phone {
  constructor(name, secret, from = null) {
    Object.assign(this, { name, secret, items: new Map(), data: { changes: [], browsers: {} }, header: { locks: [] } });
    if (from) { this.data = structuredClone(from.data); this.header = structuredClone(from.header); }
    this.header.backup ||= { signer: b64(sign(8, hash("the code"))) };
    this.mine = name;
    this.header.locks.push({ credential: name, kem: b64(sign(11, hash(name), hash(name))), wrapped: { iv: "x", data: "y".repeat(60) } });
    this.data.browsers[name] = { name, at: 1 };
    this.key = from?.key || Buffer.alloc(32, 1);
    this.clock = stamper(name, this.data.changes, () => Phone.now);
    this.storage = { getItem: (k) => this.items.get(k) ?? null, setItem: (k, v) => this.items.set(k, v) };
  }
  static now = 1000;
  locks() { return this.header.locks; }
  async phoneSeed() { return Buffer.concat([hash(this.name), hash(this.name)]); }
  async save() {}
  code(code) {
    const pad = hash("pad", code);
    return {
      seed: async () => hash(code),
      seal: async (key) => ({ salt: "s".repeat(44), iv: "i".repeat(16), data: b64(Buffer.concat([Buffer.from(key).map((b, i) => b ^ pad[i]), hash(pad, key).subarray(0, 16)])) }),
      open: async ({ data }) => {
        const all = Buffer.from(data, "base64"), key = all.subarray(0, 32).map((b, i) => b ^ pad[i]);
        if (!hash(pad, key).subarray(0, 16).equals(all.subarray(32))) throw new Error("not that code");
        return new Uint8Array(key);
      },
    };
  }
  async raw() { return this.key; }
  async follow(key, backup, kept, former) {
    this.key = Buffer.from(key);
    this.data.former = former;
    this.secret = await webcrypto.subtle.importKey("raw", key, "HKDF", false, ["deriveKey", "deriveBits"]);
    const locks = this.locks().filter((l) => l.credential === this.mine || kept.has(l.credential)).map(({ wrapped, ...l }) => (l.credential === this.mine ? { ...l, wrapped } : l));
    this.header = { locks, backup };
    this.data.browsers = Object.fromEntries(locks.filter((l) => this.data.browsers[l.credential]).map((l) => [l.credential, this.data.browsers[l.credential]]));
  }
  // Restored: from another's file, with the code.
  async comeBack(back) { this.back = back; }
  restored(lost = [], file = this) { this.back = { code: "the code", lost, known: file.locks().filter((l) => l.credential !== this.mine).map(({ credential, kem }) => ({ credential, kem })) }; }
  async isBack() { this.back = null; }
  edit(f) {
    const list = view(this.data.changes);
    f(list);
    this.data.changes = compact([...this.data.changes, ...capture(this.data.changes, list, this.clock)]);
  }
  take(theirs) {
    this.data.changes = merge(this.data.changes, theirs.changes);
    this.data.changes.forEach((change) => this.clock.seen(change.t));
    const locks = new Map(this.header.locks.map((l) => [l.credential, l]));
    for (const l of theirs.locks) if (!locks.has(l.credential) || says(l) > says(locks.get(l.credential))) locks.set(l.credential, l);
    this.header.locks = [...locks.values()];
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
  // A device that gives out others' entries as this log's.
  rogue.of = () => rogue.entries;
  rogue.entries = cluster.entries;
  await other.meet(rogue);
  check(view(other.data.changes).length === 0, "what is not sealed with the vault's key is passed over");
}

// 2. Any number of phones and clusters, in any order, with visits cut short.
for (let round = 0; round < Number(process.env.RUNS || 60); round += 1) {
  // Somebody may restore a phone now and then, without having lost one: the vault has a new
  // key each time, and two may do so at once.
  const restores = round % 3 === 0;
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
    else if (what === 10 && phones.length < 5) {
      const made = new Phone(`p${phones.length}`, phone.secret, phone);
      if (restores && dice(2)) made.restored([], phone);
      phones.push(made);
    }
    // Put back to how it was: what it writes then has numbers that were used before.
    else if (what === 11) { phone.before = structuredClone([phone.data, phone.header, [...phone.items]]); phone.then = [phone.secret, phone.key]; }
    else if (what === 12 && phone.before) { [phone.data, phone.header] = structuredClone(phone.before); phone.items = new Map(phone.before[2]); [phone.secret, phone.key] = phone.then; }
    else await phone.meet(some(clusters), dice(4) === 0 ? dice(12) : Infinity).catch(() => {});
  }
  // Then everybody comes by a few times. One that no other had heard of when the key changed
  // was left out, and is asked for the backup code.
  for (let i = 0; i < 4 + clusters.length; i += 1) for (const phone of phones) for (const cluster of clusters) {
    if (await phone.meet(cluster) === "left") { phone.back = { code: "the code", only: true, lost: [], known: [] }; await phone.meet(cluster); }
  }
  const said = new Set(phones.map((phone) => phone.says()));
  const most = Math.max(...clusters.map((cluster) => cluster.most));
  if (said.size !== 1 || most > 40) { check(false, `round ${round}: ${said.size} different vaults, ${most} entries at most`); break; }
  // A new phone that knows only the key has everything from any one of them.
  const late = new Phone("p0", phones[0].secret);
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

// 4. A phone is lost, and somebody comes back with a backup file from before.
{
  const [here, there] = [new Cluster(), new Cluster()];
  const lost = new Phone("lost", secret);
  lost.edit((list) => list.push(device()));
  const kept = new Phone("kept", secret, lost), third = new Phone("third", secret, lost);
  await lost.meet(here); await kept.meet(here); await third.meet(here); await lost.meet(here); await kept.meet(there);
  const file = structuredClone([lost.data, lost.header]);
  // The lost one does what it can with the vault's key: it puts another phone in, says that
  // there is a new key, and replaces all there is.
  const false_ = new Phone("false", secret, lost);
  await false_.meet(here);
  const back = new Phone("back", secret, { data: file[0], header: file[1] });
  back.restored(["lost"], { mine: "", locks: () => file[1].locks });
  kept.edit((list) => { list[0].name = "changed meanwhile"; });
  check(await back.meet(here) === "shared" && back.secret !== secret && !back.back, "whoever comes back gives the vault a new key");
  check(await lost.meet(here) === "left" && await false_.meet(here) === "left", "the lost phone is not given it, nor one that it let in");
  for (let i = 0; i < 80; i += 1) { lost.edit((list) => { list[0].name = `from the lost one ${i}`; }); Phone.now += 1; }
  check(await kept.meet(here) === "shared", "the other phone comes along by itself");
  await back.meet(here);
  back.edit((list) => list.push({ ...device(), name: "new and secret" }));
  await back.meet(here); await kept.meet(here);
  check(kept.says() === back.says() && view(back.data.changes)[0].name === "changed meanwhile" && view(kept.data.changes).length === 2, "with what it had changed, and has what comes after");
  check(!kept.says().includes("lost") && !kept.says().includes("false"), "and the lost ones are gone from the list");
  await lost.meet(here);
  check(!lost.says().includes("new and secret") && !kept.says().includes("from the lost"), "the lost one gets nothing after, and nothing of it is taken");
  // At the other cluster nobody has heard yet, until one of them comes by.
  await kept.meet(there);
  check(await third.meet(there) === "shared" && third.says() === kept.says(), "one that only ever comes by another cluster hears of it there");
  // Found again.
  lost.back = { code: "the code", only: true, lost: [], known: [] };
  check(await lost.meet(here) === "shared" && lost.says().includes("new and secret"), "found again, it catches up with the backup code");
  await kept.meet(here); await back.meet(here);
  check(kept.says() === back.says() && lost.says() === back.says(), "and all are in step");
  const other = new Phone("other", secret, { data: file[0], header: file[1] });
  other.back = { code: "another code", lost: ["lost"], known: [] };
  check(await other.meet(here) === "left", "another code opens nothing");
}

// 5. Without the backup code nobody gives a vault a new key.
{
  const cluster = new Cluster();
  const a = new Phone("a", secret), thief = new Phone("thief", secret, a);
  a.edit((list) => list.push(device()));
  await a.meet(cluster); await thief.meet(cluster); await a.meet(cluster);
  thief.back = { code: "guessed", lost: ["a"], known: [] };
  await thief.meet(cluster).catch(() => {});
  check(cluster.entries.some((e) => e.parts === 255) && await a.meet(cluster) === "shared" && a.secret === secret, "what is not signed with it is passed over");
  // A phone that cannot be sent a key yet keeps all of them on the old one.
  const old = new Phone("old", secret, a);
  delete old.locks().find((l) => l.credential === "old").kem;
  const c = new Phone("c", secret, old);
  c.restored([], old);
  await c.meet(new Cluster());
  check(c.secret === secret && !c.back, "with nobody lost and one that could not follow, the key stays");
}

// 6. The rules, by hand.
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
