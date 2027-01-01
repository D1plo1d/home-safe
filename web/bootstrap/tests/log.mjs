// The vault's log (www/log.js), without a browser's page or a device: many browsers that
// change things, meet clusters that hold entries as devices do, and come to the same.
//
//   node web/bootstrap/tests/log.mjs

import { cut, exchange, hearAccount, forAccount, known, missing, prune, putOut, readHead, says, standing, together } from "../www/log.js";
import { capture, compact, merge, stamper, union, view } from "../www/changes.js";
import { CODE, codeKeys, keysOf, makeTurn, openWith, sealTo, vouch } from "../www/phones.js";
import { createHash, webcrypto } from "node:crypto";

let failures = 0;
const check = (ok, what) => { console.log(`${ok ? "ok " : "FAILED"}  ${what}`); if (!ok) failures += 1; };

let seed = Number(process.env.SEED || 7);
const dice = (n) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return Math.floor((seed / 2 ** 32) * n); };
const some = (list) => list[dice(list.length)];

const Status = { OK: 0, BAD_REQUEST: 1, TOO_MANY: 7, NOT_FOUND: 8, BAD_CARD: 10, NOT_YET: 13 };
const idOf = (seed) => new Uint8Array(createHash("sha256").update("log").update(seed).digest());
// In place of web/fleet's signatures, which the devices check: as long, and of the same log.
// And in place of its other operations: what is sealed for a phone, only that phone's seed
// opens, and what a phone or a backup code signs, only its seed signs.
const hash = (...parts) => { const h = createHash("sha256"); parts.forEach((p) => h.update(p)); return h.digest(); };
const long = (bytes, length) => Buffer.concat([bytes, Buffer.alloc(length - bytes.length)]);
const signers = new Map();
const sign = (op, ...parts) => {
  const all = Buffer.concat(parts.map((p) => Buffer.from(p)));
  const seed = all.subarray(0, 32), rest = all.subarray(32), refuse = () => { throw new Error("refused"); };
  if (op === 6) return idOf(seed);
  if (op === 7) return Buffer.concat([idOf(seed), Buffer.alloc(1312 + 2420 - 32), rest]);
  if (op === 20) { signers.set(hash("signer", seed).toString("hex"), Buffer.from(seed)); return long(hash("signer", seed), 1312); }
  if (op === 21) return long(hash("signed", seed, rest), 2420);
  if (op === 22) return hash("signed", signers.get(all.subarray(0, 32).toString("hex")), all.subarray(1312 + 2420)).equals(all.subarray(1312, 1344)) ? new Uint8Array() : refuse();
  if (op === 23) return long(hash("phone", all.subarray(0, 64)), 1184);
  if (op === 24) { const [key, to, of] = [all.subarray(32, 64), all.subarray(64, 96), all.subarray(64 + 1184)]; return long(Buffer.concat([to, hash(of), key.map((b, i) => b ^ to[i])]), 1136); }
  if (op === 25) { const to = hash("phone", all.subarray(0, 64)), s = all.subarray(64); return to.equals(s.subarray(0, 32)) && hash(all.subarray(64 + 1136)).equals(s.subarray(32, 64)) ? new Uint8Array(s.subarray(64, 96).map((b, i) => b ^ to[i])) : refuse(); }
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

// What a backup code can do, as in boot.js.
const codeOf = (typed) => {
  const seeds = { sign: hash("code", typed), kem: Buffer.concat([hash("code kem", typed), hash("code kem", typed)]) };
  return {
    seeds: async () => seeds,
    open: async ({ sealed }) => { const key = openWith(seeds.kem, sealed, "backup", sign); if (!key) throw new Error("not that code"); return key; },
    vouch: (phones) => phones.map((phone) => vouch(phone, CODE, seeds.sign, sign, Phone.now)),
  };
};
const THE_CODE = "the code";
let ids = 0;

// A browser: a vault as boot.js has it, as far as the log is concerned.
class Phone {
  // The first of a vault, or let in by `by`: another phone, or the backup code with what is in `file`.
  static async make(name, from = null, by = null) {
    const phone = new Phone();
    Object.assign(phone, { name, items: new Map(), data: { changes: [], browsers: {}, facts: [] }, header: { locks: [] }, back: null, news: [] });
    phone.storage = { getItem: (k) => phone.items.get(k) ?? null, setItem: (k, v) => phone.items.set(k, v) };
    if (from) { phone.data = structuredClone(from.data); phone.header = structuredClone(from.header); }
    phone.mine = `${name}/${(ids += 1)}`;
    const code = codeOf(THE_CODE);
    phone.header.backup ||= { ...codeKeys(await code.seeds(), sign), sealed: sealTo(Buffer.alloc(32, 1), codeKeys(await code.seeds(), sign).kem, "backup", sign) };
    phone.key = from?.key ? Buffer.from(from.key) : Buffer.from(await code.open(phone.header.backup));
    phone.secret = await webcrypto.subtle.importKey("raw", phone.key, "HKDF", false, ["deriveKey", "deriveBits"]);
    const fact = await phone.dress();
    phone.header.locks.push({ credential: phone.mine, phone: fact.phone, wrapped: "yes" });
    // Whoever lets somebody in knows who it is before it has said so itself.
    if (by) { by.data.facts = union(by.data.facts, [vouch(fact.phone, by.me().phone, by.seeds.sign, sign, Phone.now)]); phone.data.facts = structuredClone(by.data.facts); }
    else phone.data.facts.push(...code.vouch([fact.phone]));
    phone.data.facts = union(phone.data.facts, [fact]);
    phone.data.browsers[phone.mine] = { name, at: 1 };
    phone.clock = stamper(name, phone.data.changes, () => Phone.now);
    return phone;
  }
  static now = 1000;
  // Keys of its own, or new ones after it was put out.
  async dress() {
    this.seeds = { kem: hash("kem", String(ids += 1)), sign: hash("sign", String(ids)) };
    this.seeds.kem = Buffer.concat([this.seeds.kem, this.seeds.kem]);
    return keysOf(this.seeds, sign);
  }
  locks() { return this.header.locks; }
  me() { return this.locks().find((l) => l.credential === this.mine); }
  async kemSeed() { return this.seeds.kem; }
  async save() {}
  code(typed) { return codeOf(typed); }
  async raw() { return new Uint8Array(this.key); }
  async read(record, raw) { return Buffer.from(raw || this.key).equals(Buffer.from(record.key)) ? record.vault : null; }
  async turn(key, turned, former, trusted) {
    this.key = Buffer.from(key);
    this.secret = await webcrypto.subtle.importKey("raw", key, "HKDF", false, ["deriveKey", "deriveBits"]);
    const locks = this.locks().filter((l) => l.credential === this.mine || trusted.has(l.phone)).map(({ wrapped, ...l }) => (l.credential === this.mine ? { ...l, wrapped } : l));
    const { signer, kem } = this.header.backup;
    this.header = { locks, backup: { signer, kem, sealed: sealTo(key, kem, "backup", sign) } };
    this.data.browsers = Object.fromEntries(locks.filter((l) => this.data.browsers[l.credential]).map((l) => [l.credential, this.data.browsers[l.credential]]));
    Object.assign(this.data, { turned, former });
  }
  isAgain(phones) { this.again = [...(this.again || []), ...phones]; }
  async comeBack(back) { this.back = back; }
  async isBack() { this.back = null; }
  // Restored from another's file, with the code.
  restored(lost = [], turn = "with all") {
    const known = this.locks().filter((l) => l.credential !== this.mine && !lost.includes(l.phone)).map((l) => l.phone);
    this.back = { code: THE_CODE, lost, known, turn };
  }
  // Was left out, and comes back with the code: as another phone if it was put out.
  async bringBack(typed = THE_CODE) {
    const { out } = await standing(this, sign);
    if (out.has(this.me().phone)) { const fact = await this.dress(); this.me().phone = fact.phone; this.data.facts.push(fact); }
    this.data.facts = union(this.data.facts, codeOf(typed).vouch([this.me().phone]));
    this.back = { code: typed, lost: [], known: [], turn: "no" };
  }
  // Puts others out, by its own word.
  putOut(phones, keep = []) { return putOut(this.page(), { by: this.me().phone, seed: this.seeds.sign, out: phones, keep }); }
  page(ask) { return { vault: this, storage: this.storage, sign, status: Status, take: async (theirs) => this.take(theirs), ask }; }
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
    this.data.facts = union(this.data.facts, theirs.facts);
    this.data.browsers = { ...theirs.browsers, ...this.data.browsers };
    if (theirs.fleet && !(this.data.fleet?.made <= theirs.fleet.made)) this.data.fleet = theirs.fleet;
    if ((theirs.wifi?.at || 0) > (this.data.wifi?.at || 0)) this.data.wifi = theirs.wifi;
  }
  // `stops`: it goes out of reach after so many requests.
  meet(cluster, stops = Infinity) {
    let left = stops;
    const page = this.page(async (request) => { left -= 1; if (left < 0) throw new Error("out of reach"); return cluster.answer(request); });
    return exchange(page).then((how) => {
      this.left = page.left;
      // And leaves with the device what brings its person back.
      const { turned, fleet } = structuredClone(this.data);
      if (how === "shared") this.kept = { data: { changes: [], browsers: {}, facts: [], turned, fleet }, header: { locks: [], backup: this.header.backup }, key: this.key };
      return how;
    });
  }
  // Goes by an account server, which keeps one copy (boot.js, `sync`).
  async sync(account) {
    if (account.record) {
      let theirs = await this.read(account.record);
      if (!theirs) {
        const page = this.page(), how = await hearAccount(page, account.record);
        this.left = page.left;
        if (how === "left" || how === "other") return how;
        theirs = await this.read(account.record);
      }
      if (theirs) this.take(structuredClone(theirs));
    }
    const last = await forAccount(this.page());
    account.record = structuredClone({ key: [...this.key], last, vault: { ...this.data, locks: this.locks() } });
    return "shared";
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

// For whoever looks for a fault: what each phone knows, by name.
async function tell(phones, out) {
  const names = new Map(phones.map((p) => [p.me().phone, p.name]));
  const name = (phone) => names.get(phone) || phone.slice(0, 4);
  for (const p of phones) {
    const now = await standing(p, sign);
    console.log(`${p.name}${out.has(p) ? " (out)" : ""} ${JSON.stringify(p.left)} key ${p.key.toString("hex").slice(0, 6)}, in: ${[...now.trusted].map(name)}, came in by: ${[...now.vouched].map(([phone, by]) => `${name(phone)}<${[...by].map(name)}`)}`);
    for (const [id, turn] of now.turns) console.log(`   ${id.slice(0, 4)} ${now.counts.includes(id) ? "counts" : now.open.includes(id) ? "open" : "void"}: ${name(turn.by)} puts out ${turn.out.map(name)}, keeps ${turn.stay.map(name)}, after ${turn.after.map((o) => o.slice(0, 4))}`);
  }
}

// 1. Two phones and one cluster.
{
  const cluster = new Cluster();
  const a = await Phone.make("a");
  a.edit((list) => list.push(device(), device()));
  a.data.wifi = { network: "Attic", password: "secret words", at: 5 };
  check(await a.meet(cluster) === "shared" && cluster.entries.length <= 3, `what a phone has goes to the cluster in ${cluster.entries.length} entries`);
  const seen = Buffer.concat(cluster.entries.map((e) => Buffer.from(e.bytes))).toString("latin1");
  check(!["Attic", "secret words", "pairing-1", "device 1"].some((word) => seen.includes(word)), "and nothing of it can be read there");
  check(cluster.entries.every((e) => [0, 3968 % 512].includes((e.bytes.length - 1312 - 2420 - 15 - 28) % 512)), "and its length says little");
  const { bytes } = cluster;
  await a.meet(cluster);
  a.edit((list) => list[0].addresses.reverse());
  await a.meet(cluster);
  check(cluster.bytes === bytes, "with nothing new, or only its addresses in another order, nothing is added");
  const b = await Phone.make("b", a, a);
  b.edit((list) => list.push(device()));
  await b.meet(cluster);
  await a.meet(cluster);
  check(a.says() === b.says() && view(a.data.changes).length === 3, "another phone's changes come back with the next visit");
  check(!view(a.data.changes)[2].key && view(a.data.changes)[0].key, "but for the new device's long key, which it gives itself");
  // Another person's phone has another log.
  const other = await Phone.make("c", { key: Buffer.alloc(32, 2), data: { changes: [], browsers: {}, facts: [] }, header: { locks: [] } });
  const rogue = new Cluster();
  // A device that gives out others' entries as this log's.
  rogue.of = () => rogue.entries;
  rogue.entries = cluster.entries;
  await other.meet(rogue);
  check(view(other.data.changes).length === 0, "what is not sealed with the vault's key is passed over");
}

// 2. Any number of phones and clusters, in any order, with visits cut short; from every third round
// on phones are put out, and restored from old files, several at once too.
const runs = Number(process.env.RUNS || 30);
let settledByCode = 0;
for (let round = 0; round < runs; round += 1) {
  const turns = round % 3 !== 0, account = round % 4 === 1 ? {} : null;
  const clusters = Array.from({ length: 1 + dice(3) }, () => new Cluster());
  const phones = [await Phone.make("p0")];
  const out = new Set();
  let names = 1, last = "";
  for (let i = 0; i < 60; i += 1) {
    Phone.now += dice(1000);
    const phone = some(phones);
    const what = dice(22);
    last += `${phone.name}:${what} `;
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
      // Let in by scanning, or restored from a file with the backup code.
      // Or come back with the code and what a device had (recovery.js), which is less than a file.
      const file = turns && dice(3);
      const made = await Phone.make(`p${names}`, file === 2 && phone.kept || phone, file ? null : phone);
      names += 1;
      if (file) made.restored();
      phones.push(made);
    }
    // Put back to how it was: what it writes then has numbers that were used before.
    else if (what === 11) { phone.before = structuredClone([phone.data, phone.header, [...phone.items]]); phone.then = [phone.secret, phone.key, phone.seeds]; }
    else if (what === 12 && phone.before && !turns) { [phone.data, phone.header] = structuredClone(phone.before); phone.items = new Map(phone.before[2]); [phone.secret, phone.key, phone.seeds] = phone.then; }
    // One puts another out. In these courses nobody is put out by one that is out already or that
    // they have put out themselves: people do not do that, thieves do (below).
    else if (what === 13 && turns && phones.length > 1 && !out.has(phone)) {
      const other = some(phones.filter((p) => p !== phone));
      const now = await standing(phone, sign);
      if (!now.trusted.has(other.me().phone) || !now.trusted.has(phone.me().phone) || out.has(other) || phones.length - out.size < 3) continue;
      await phone.putOut([other.me().phone], [...now.trusted]);
      out.add(other);
    }
    else if (account && dice(2)) await phone.sync(account);
    else await phone.meet(some(clusters), dice(4) === 0 ? dice(12) : Infinity).catch(() => {});
  }
  // Then everybody comes by a few times. Those that were left out are asked for the backup code,
  // but for those that are to stay out.
  const comeBy = async () => {
    for (let i = 0; i < 4 + clusters.length; i += 1) for (const phone of phones) for (const cluster of clusters) {
      if (await phone.meet(cluster) === "left" && phone.left.why !== "wait" && i > 1 && !out.has(phone)) { await phone.bringBack(); await phone.meet(cluster); }
    }
  };
  await comeBy();
  // Two that have cut each other off, each not knowing how the other came in, are told, and the backup
  // code settles it on any phone.
  const torn = phones.find((phone) => !out.has(phone) && phone.left?.why === "open");
  if (torn) {
    settledByCode += 1;
    const phonesOf = (list) => list.filter((phone) => phone !== torn).map((phone) => phone.me().phone);
    if ((await standing(torn, sign)).out.has(torn.me().phone)) await torn.bringBack();
    torn.back = { code: THE_CODE, lost: phonesOf([...out]), known: phonesOf(phones.filter((phone) => !out.has(phone))), turn: "always" };
    await comeBy();
  }
  // One that was put out by one that is out itself, which the others had not heard of, is in again; they
  // are told.
  for (let more = turns; more;) {
    const first = phones.find((phone) => !out.has(phone)), now = await standing(first, sign);
    const again = phones.filter((phone) => out.has(phone) && now.trusted.has(phone.me().phone));
    if (again.length && !phones.some((phone) => again.every((one) => phone.again?.includes(one.me().phone)))) { check(false, `round ${round}: somebody is in again and nobody was told`); break; }
    again.forEach((phone) => out.delete(phone));
    if (again.length) await comeBy();
    more = again.length > 0;
  }
  const inside = phones.filter((phone) => !out.has(phone));
  const said = new Set(inside.map((phone) => phone.says()));
  const most = Math.max(...clusters.map((cluster) => cluster.most));
  if (said.size !== 1 || most > 64) {
    check(false, `round ${round}: ${said.size} different vaults, ${most} entries at most`);
    if (process.env.SHOW) { console.log(last); await tell(phones, out); }
    break;
  }
  const apart = [...out].find((phone) => phone.key.equals(inside[0].key));
  if (apart) { check(false, `round ${round}: ${apart.name} was put out and has the key`); break; }
  // A new phone that knows only the key has everything from any one of them.
  const late = await Phone.make("late", { key: inside[0].key, data: { changes: [], browsers: {}, facts: [], turned: inside[0].data.turned }, header: { locks: [], backup: inside[0].header.backup } }, inside[0]);
  await late.meet(some(clusters));
  for (const cluster of clusters) await inside[0].meet(cluster);
  if (late.says() !== inside[0].says()) { check(false, `round ${round}: a cluster does not have it all`); break; }
}
check(failures === 0, "phones that change things in any order, are cut off, put each other out and come back come out the same, and every cluster has it all");
if (process.env.SHOW) console.log(`    (${settledByCode} of ${runs} took the backup code)`);

// 3. A large vault is put together in parts, and stays small.
{
  const cluster = new Cluster();
  const a = await Phone.make("a");
  a.edit((list) => list.push(...Array.from({ length: 64 }, device)));
  await a.meet(cluster);
  const first = cluster.entries.length;
  for (let i = 0; i < 200; i += 1) { Phone.now += 1000; a.edit((list) => { some(list).name = `n${i}`; }); await a.meet(cluster); }
  const late = await Phone.make("late", { key: a.key, data: { changes: [], browsers: {}, facts: [] }, header: { locks: [] } }, a);
  await late.meet(cluster); await a.meet(cluster);
  check(late.says() === a.says() && cluster.most <= 64, `64 devices take ${first} entries, and never more than ${cluster.most} while names change 200 times`);
}

const fileOf = (phone) => structuredClone({ data: phone.data, header: phone.header, key: [...phone.key] });
const phoneOf = (phone) => phone.me().phone;

// 4. A phone is lost, and somebody comes back with a backup file from before.
{
  const [here, there] = [new Cluster(), new Cluster()];
  const lost = await Phone.make("lost");
  lost.edit((list) => list.push(device()));
  const kept = await Phone.make("kept", lost, lost), third = await Phone.make("third", lost, lost);
  for (const phone of [lost, kept, third, lost]) await phone.meet(here);
  await kept.meet(there);
  const file = fileOf(lost), before = lost.key;
  // The lost one lets another in, and what it signs is good until it is out.
  const false_ = await Phone.make("false", lost, lost);
  await false_.meet(here);
  const back = await Phone.make("back", file);
  back.restored([phoneOf(lost)], "always");
  kept.edit((list) => { list[0].name = "changed meanwhile"; });
  check(await back.meet(here) === "shared" && !back.key.equals(before) && !back.back, "whoever comes back gives the vault a new key");
  check(await lost.meet(here) === "left" && lost.left.why === "out" && lost.left.by === CODE, "the lost phone is not given it, and hears by whose word");
  check(await false_.meet(here) === "left" && false_.left.why === "cut", "nor is one that it let in after the file was saved");
  for (let i = 0; i < 80; i += 1) { lost.edit((list) => { list[0].name = `from the lost one ${i}`; }); Phone.now += 1; }
  check(await kept.meet(here) === "shared", "the other phone, which was in the file, comes along by itself");
  await back.meet(here);
  back.edit((list) => list.push({ ...device(), name: "new and secret" }));
  await back.meet(here); await kept.meet(here);
  check(kept.says() === back.says() && view(back.data.changes)[0].name === "changed meanwhile" && view(kept.data.changes).length === 2, "with what it had changed, and has what comes after");
  check(!kept.says().includes("lost/") && !kept.says().includes("false/"), "and the lost ones are gone from the list");
  await lost.meet(here);
  check(!lost.says().includes("new and secret") && !kept.says().includes("from the lost"), "the lost one gets nothing after, and nothing of it is taken");
  // At the other cluster nobody has heard yet, until one of them comes by.
  await kept.meet(there);
  check(await third.meet(there) === "shared", "one that only ever comes by another cluster hears of it there");
  await kept.meet(there);
  check(third.says() === kept.says(), "and is in step");
  // Found again.
  await lost.bringBack();
  check(await lost.meet(here) === "shared" && lost.says().includes("new and secret"), "found again, it comes back with the backup code, as another phone");
  await kept.meet(here); await back.meet(here); await third.meet(here); await kept.meet(here); await back.meet(here); await lost.meet(here);
  check(kept.says() === back.says() && lost.says() === back.says(), "and all are in step");
  await false_.bringBack("another code");
  check(await false_.meet(here) === "left", "another code opens nothing");
  // A phone let in after the file was saved, by one that is not lost, needs no code.
  const older = fileOf(kept);
  const fourth = await Phone.make("fourth", kept, kept);
  await fourth.meet(here); await kept.meet(here);
  const again = await Phone.make("again", older);
  again.restored([phoneOf(back)], "always");
  await again.meet(here);
  await kept.meet(here);
  check(await fourth.meet(here) === "shared" && fourth.key.equals(again.key), "one let in since by a phone that is not lost comes along by itself");
  check(await back.meet(here) === "left", "and the lost one does not");
}

// A backup file from before phones had keys knows them by their passkeys only.
{
  const cluster = new Cluster();
  const lost = await Phone.make("lost"), file = fileOf(lost);
  lost.edit((list) => list.push(device()));
  const kept = await Phone.make("kept", lost, lost);
  for (const phone of [lost, kept, lost]) await phone.meet(cluster);
  file.data.facts = [];
  file.header.locks = file.header.locks.map(({ phone, ...lock }) => lock);
  const back = await Phone.make("back", file);
  back.back = { code: THE_CODE, lost: [], known: [], passkeys: { lost: [lost.mine], known: [] }, turn: "always" };
  await back.meet(cluster);
  check(await lost.meet(cluster) === "left" && lost.left.why === "out" && !lost.key.equals(back.key), "a backup file from before phones had keys: the lost one is out all the same");
}

// 5. One phone puts another out.
{
  const [here, there] = [new Cluster(), new Cluster()];
  const a = await Phone.make("a");
  a.edit((list) => list.push(device()));
  const b = await Phone.make("b", a, a), c = await Phone.make("c", b, b), d = await Phone.make("d", c, c);
  const all = [a, b, c, d];
  const round = async (...phones) => { for (let i = 0; i < 3; i += 1) for (const phone of phones) await phone.meet(here); };
  await round(...all);
  // The one that let it in, although it came later.
  await d.putOut([phoneOf(a)], [phoneOf(b), phoneOf(c)]);
  check(await d.meet(here) === "shared" && await b.meet(here) === "shared" && await c.meet(here) === "shared", "any phone puts another out, and the others go along by themselves");
  check(await a.meet(here) === "left" && a.left.by === phoneOf(d), "the one that is out hears who did it");
  await round(b, c, d);
  check(new Set([b, c, d].map((p) => p.says())).size === 1 && !b.says().includes("a/") && !a.key.equals(b.key), "all others are in step, without it");

  // Two at once, of two others.
  const e = await Phone.make("e", d, d);
  await round(b, c, d, e);
  await b.putOut([phoneOf(c)], [phoneOf(d), phoneOf(e)]);
  await d.putOut([phoneOf(e)], []);
  await b.meet(there); await d.meet(here);
  await b.meet(here); await d.meet(here); await b.meet(here); await d.meet(here);
  check(b.says() === d.says() && b.key.equals(d.key), "two put out two others without knowing of each other: both count");
  check(await c.meet(here) === "left" && await e.meet(here) === "left" && ![c, e].some((p) => p.key.equals(b.key)), "and neither of those has the key");

  // Somebody who has the vault open and not the person: they have its key, and can sign nothing.
  const now = await standing(d, sign);
  const { turn } = await makeTurn(now, { by: phoneOf(d), seed: hash("guess"), out: [phoneOf(b)] }, sign);
  d.data.facts.push(turn);
  await d.meet(here);
  check(await b.meet(here) === "shared" && b.key.equals(d.key), "a turn that nobody signed with their passkey counts for nothing");
}

// 6. A thief who can give the phone's passkey, too.
{
  const here = new Cluster();
  const thief = await Phone.make("thief");
  thief.edit((list) => list.push(device()));
  const a = await Phone.make("a", thief, thief), b = await Phone.make("b", a, a), c = await Phone.make("c", a, a);
  const round = async (...phones) => { for (let i = 0; i < 3; i += 1) for (const phone of phones) await phone.meet(here); };
  await round(thief, a, b, c);
  // The person puts the thief out, and one goes along. Then the thief puts them out, in the old log.
  await a.putOut([phoneOf(thief)], [phoneOf(b), phoneOf(c)]);
  await a.meet(here); await b.meet(here);
  await thief.putOut([phoneOf(a), phoneOf(b)], [phoneOf(c)]);
  await thief.meet(here);
  const key = a.key;
  await round(a, b);
  check(a.key.equals(key) && b.key.equals(key), "whoever has gone along stays, whatever the one that is out says after");
  check(await c.meet(here) === "left" && c.left.why === "open", "one that hears of both at once takes neither side");
  // Now the thief is first.
  const cluster = new Cluster();
  const t = await Phone.make("t");
  const x = await Phone.make("x", t, t), y = await Phone.make("y", x, x);
  for (let i = 0; i < 3; i += 1) for (const phone of [t, x, y]) await phone.meet(cluster);
  y.edit((list) => list.push({ ...device(), name: "kept all along" }));
  await y.meet(cluster);
  await t.putOut([phoneOf(x)], [phoneOf(y)]);
  await t.meet(cluster);
  check(await y.meet(cluster) === "shared" && await x.meet(cluster) === "left" && x.left.by === phoneOf(t), "a thief who knows the passcode can put the person's phone out");
  // "It wasn't me": the backup code, on the phone that was put out.
  x.back = { code: THE_CODE, lost: [phoneOf(t)], known: [phoneOf(y)], turn: "always" };
  check(await x.meet(cluster) === "shared", "the backup code takes the vault back");
  check(await y.meet(cluster) === "shared" && y.key.equals(x.key), "the others go with it");
  await x.meet(cluster);
  check(await t.meet(cluster) === "left" && t.left.by === CODE && !t.key.equals(x.key) && x.says() === y.says() && x.says().includes("kept all along"), "and the thief is out, with nothing lost");
}

// The same in random courses: the thief lets others in and puts out whom they like at any time, also
// after they are out. What two have said of each other may leave one of them unable to, and that is said.
// Until the backup code is used the phones may be apart; then they are not.
let courses = 0;
const cannot = (error) => { if (error.message !== "This one cannot do that.") throw error; };
for (let round = 0; round < runs && !failures; round += 1) {
  const clusters = Array.from({ length: 1 + dice(2) }, () => new Cluster());
  const thief = await Phone.make("thief");
  const mine = [await Phone.make("m0", thief, thief)], theirs = [thief];
  mine.push(await Phone.make("m1", mine[0], some([thief, mine[0]])), await Phone.make("m2", mine[0], mine[0]));
  for (let i = 0; i < 40; i += 1) {
    Phone.now += dice(1000);
    const what = dice(10), phone = some(what < 3 ? theirs : mine), all = [...mine, ...theirs];
    const now = await standing(phone, sign);
    const others = all.filter((p) => p !== phone).map((p) => p.me().phone).filter((p) => now.trusted.has(p));
    if (what === 0 && theirs.length < 3) theirs.push(await Phone.make(`f${theirs.length}`, phone, phone));
    else if (what === 1 && others.length && now.trusted.has(phone.me().phone)) await phone.putOut([some(others)], others.filter(() => dice(2))).catch(cannot);
    else if (what === 3 && now.trusted.has(phone.me().phone) && now.trusted.has(thief.me().phone)) await phone.putOut([thief.me().phone], mine.map((p) => p.me().phone)).catch(cannot);
    else if (what === 4) phone.edit((list) => list.push(device()));
    else await phone.meet(some(clusters), dice(5) === 0 ? dice(12) : Infinity).catch(() => {});
  }
  const [one] = mine, lost = theirs.map((p) => p.me().phone);
  const said = await standing(one, sign);
  if (said.out.has(one.me().phone) && !lost.includes(said.turns.get(said.out.get(one.me().phone)).by)) { await one.bringBack(); }
  one.back = { code: THE_CODE, lost, known: mine.slice(1).map((p) => p.me().phone), turn: "always" };
  for (let i = 0; i < 5; i += 1) for (const phone of [...mine, ...theirs]) for (const cluster of clusters) {
    if (await phone.meet(cluster) === "left" && i > 1 && mine.includes(phone) && phone.left.why !== "wait") { await phone.bringBack(); await phone.meet(cluster); }
  }
  const same = new Set(mine.map((phone) => phone.says()));
  if (same.size !== 1 || theirs.some((phone) => phone.key.equals(one.key))) {
    check(false, `with a thief, round ${round}: ${same.size} different vaults`);
    if (process.env.SHOW) await tell([...mine, ...theirs], new Set(theirs));
  }
  courses += 1;
}
check(courses === runs, "whatever a thief does with a phone and its passkey, the backup code puts it right on all others");

// 7. The same with an account server alone.
{
  const account = {};
  const a = await Phone.make("a");
  a.edit((list) => list.push(device()));
  const b = await Phone.make("b", a, a), c = await Phone.make("c", a, a);
  const round = async (...phones) => { for (let i = 0; i < 3; i += 1) for (const phone of phones) await phone.sync(account); };
  await round(a, b, c);
  b.edit((list) => { list[0].name = "not sent yet"; });
  await c.putOut([phoneOf(a)], [phoneOf(b)]);
  await c.sync(account);
  check(await a.sync(account) === "left" && await b.sync(account) === "shared", "a phone is put out through the account server too");
  await round(c, b);
  check(b.says() === c.says() && b.key.equals(c.key) && b.says().includes("not sent yet"), "and the others are in step");
  const other = await Phone.make("o", { key: Buffer.alloc(32, 9), data: { changes: [], browsers: {}, facts: [] }, header: { locks: [] } });
  check(await other.sync(account) === "other", "another vault is another vault");
  const back = await Phone.make("back", fileOf(b));
  back.restored([phoneOf(b)], "always");
  await back.sync(account);
  check(await b.sync(account) === "left" && await c.sync(account) === "shared" && c.key.equals(back.key), "coming back with the backup code works there as well");
}

// 8. What was said about phones that are long out goes.
{
  const cluster = new Cluster();
  const a = await Phone.make("a"), b = await Phone.make("b", a, a), c = await Phone.make("c", b, b);
  const round = async (...phones) => { for (let i = 0; i < 3; i += 1) for (const phone of phones) await phone.meet(cluster); };
  await round(a, b, c);
  await a.putOut([phoneOf(b)], [phoneOf(c)]);
  await round(a, c);
  const facts = a.data.facts.length, { now } = Date;
  Date.now = () => now() + 61 * 24 * 3600 * 1000;
  await round(a, c, a);
  check(a.data.facts.length < facts && a.says() === c.says() && (await standing(a, sign)).trusted.has(phoneOf(c)), `after two months ${facts} facts are ${a.data.facts.length}, and the phone that it had let in stays`);
  await c.putOut([phoneOf(a)], []);
  check(await c.meet(cluster) === "shared" && await a.meet(cluster) === "left", "and all goes on as before");
  Date.now = now;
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
