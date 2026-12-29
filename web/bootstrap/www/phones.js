// Which phones and computers a vault is for, and who says so (docs/protocols/vault.md, "Who it
// is for").
//
// Each has keys of its own. What is said about them are *facts*: signed, never altered, and good
// in any order, so that all who have the same facts come to the same:
//
//   { phone, kem, sign }                     its two public keys; `phone` is their hash
//   { vouch, by, at, signature }             `by` let that phone in
//   { by, out, stay, after, at, commit, signature }    the vault has a new key: a *turn*
//
// `by` is a phone, or "code": whoever has the backup code. A turn makes the vault's key another
// one, and puts the phones in `out` out for good: they are not given what it takes to go along.
// The key is what all turns that count add up to, so two that were made without knowing of each
// other both count, whichever a phone hears of first.
//
// `sign` is the module web/fleet.

const utf8 = new TextEncoder();
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
export const base64 = {
  encode: (bytes) => btoa(String.fromCharCode(...bytes)),
  // Byte by byte: a vault has some hundred kilobytes of this at a visit.
  decode(s) {
    const plain = atob(s), out = new Uint8Array(plain.length);
    for (let i = 0; i < plain.length; i += 1) out[i] = plain.charCodeAt(i);
    return out;
  },
};
const hash = async (...parts) => new Uint8Array(await crypto.subtle.digest("SHA-256", await new Blob(parts).arrayBuffer()));
const random = (n) => crypto.getRandomValues(new Uint8Array(n));

export const CODE = "code";
const PUBLIC = 20, SIGN = 21, IS_SIGNED = 22, KEM = 23, SEAL = 24, OPEN = 25;
const said = (...of) => utf8.encode(JSON.stringify(["home-secure vault", ...of]));

// ------------------------------------------------------------------ keys

// Two seeds: `kem` for being given a new key, which a phone does by itself, and `sign` for
// saying who is in and who is out, which takes its person.
export async function keysOf({ kem, sign: signer }, sign) {
  const [k, s] = [sign(KEM, kem), sign(PUBLIC, signer)];
  return { phone: hex((await hash(utf8.encode("home-secure phone/v1"), k, s)).subarray(0, 16)), kem: base64.encode(k), sign: base64.encode(s) };
}
export const newSeeds = () => ({ kem: random(64), sign: random(32) });

// The same of a backup code: what a vault is checked with, and its new keys are sealed to.
export const codeKeys = ({ kem, sign: signer }, sign) => ({ kem: base64.encode(sign(KEM, kem)), signer: base64.encode(sign(PUBLIC, signer)) });

export function vouch(phone, by, seed, sign, at = Date.now()) {
  return { vouch: phone, by, at, signature: base64.encode(sign(SIGN, seed, said("in", phone, by, at))) };
}

// A part of the vault's key, or the key itself, for one phone or the backup code alone.
export const sealTo = (key, kem, what, sign) => base64.encode(sign(SEAL, random(32), key, base64.decode(kem), said("key", what)));
export function openWith(seed, sealed, what, sign) {
  try { return sign(OPEN, seed, base64.decode(sealed), said("key", what)); } catch { return null; }
}

const aboutTurn = ({ by, out, stay, after, at, commit }) => said("turn", by, out, stay, after, at, commit);
export const idOfTurn = async (turn) => hex((await hash(aboutTurn(turn))).subarray(0, 16));
const commitTo = async (part) => hex(await hash(utf8.encode("home-secure vault key part"), part));
export const isPartOf = async (turn, part) => (await commitTo(part)) === turn.commit;

export const xor = (a, b) => a.map((byte, i) => byte ^ b[i]);

// ------------------------------------------------------------ what counts

const checked = new Map();
// Each signature is checked once: a vault's facts are gone through at every visit.
function isSigned(key, signature, statement, sign) {
  const name = `${key?.slice(0, 40)}${signature}${hex(statement)}`;
  if (!checked.has(name)) {
    let good = false;
    try { sign(IS_SIGNED, base64.decode(key), base64.decode(signature), statement); good = true; } catch { /* It is not. */ }
    if (checked.size > 500) checked.clear();
    checked.set(name, good);
  }
  return checked.get(name);
}

// Whoever has somebody that is in who vouches for them, or was told to stay, and is not out.
function reach(all, vouched, out, stay) {
  const ok = new Set();
  for (let more = true; more;) {
    more = false;
    for (const phone of all) {
      if (ok.has(phone) || out.has(phone)) continue;
      if (stay.has(phone) || [...(vouched.get(phone) || [])].some((by) => by === CODE || ok.has(by))) { ok.add(phone); more = true; }
    }
  }
  return ok;
}

// What the facts come to: `counts`, the turns that count, by id; `turns`, all that somebody
// who was in has signed; `trusted`, the phones that are in; `out`, those that are not any
// more, and by which turn; `open`: turns by phones that have put each other out, which only the
// backup code settles; `against`: such turns that this phone has taken the other side of.
//
// `accepted` are the ids of the turns that this phone has gone along with, in that order, and
// `settled` those of long ago, whose signatures nobody has any more. `signer` is the backup code's
// key. `supposing`: as if there was that turn by the backup code as well.
//
// The rules:
// - A turn that puts somebody out makes void what they signed, but for what it knew of (`after`).
// - The backup code's cannot be made void, and neither can what they knew of.
// - Of phones that have put each other out, a phone goes on with what it had gone along with
//   first. One that hears of both at once picks neither.
export async function look({ facts = [], accepted = [], settled = {}, signer }, sign, supposing = null) {
  const phones = new Map();
  for (const fact of facts) {
    if (!fact.phone || phones.has(fact.phone)) continue;
    const id = hex((await hash(utf8.encode("home-secure phone/v1"), base64.decode(fact.kem), base64.decode(fact.sign))).subarray(0, 16));
    if (id === fact.phone) phones.set(id, fact);
  }
  const good = ({ by, signature }, statement) => {
    const key = by === CODE ? signer : phones.get(by)?.sign;
    return Boolean(key) && isSigned(key, signature, statement, sign);
  };
  const vouched = new Map();
  for (const fact of facts) {
    if (!fact.vouch || !good(fact, said("in", fact.vouch, fact.by, fact.at))) continue;
    if (!vouched.has(fact.vouch)) vouched.set(fact.vouch, new Set());
    vouched.get(fact.vouch).add(fact.by);
  }
  const signed = new Map();
  for (const fact of facts) {
    if (!fact.commit) continue;
    const id = await idOfTurn(fact);
    if (!signed.has(id) && !settled[id] && good(fact, aboutTurn(fact))) signed.set(id, fact);
  }

  // Only what somebody signed who was let in at some time.
  const old = Object.entries(settled);
  const all = new Set([...phones.keys(), ...vouched.keys(), ...[...old, ...signed].flatMap(([, turn]) => turn.stay)]);
  const nobody = new Set();
  const turns = new Map(old);
  for (let more = true; more;) {
    more = false;
    const once = reach(all, vouched, nobody, new Set([...turns.values()].flatMap(({ stay }) => stay)));
    for (const [id, turn] of signed) if (!turns.has(id) && (turn.by === CODE || once.has(turn.by))) { turns.set(id, turn); more = true; }
  }
  if (supposing) turns.set("supposed", supposing);

  // What it knew of is said in full: that somebody whom it knew went by a turn is no word for that one.
  const before = (id) => new Set(turns.get(id).after);
  // Those that a turn puts out, with whoever is in by their word alone.
  const cuts = new Map();
  const everybody = (() => reach(all, vouched, nobody, new Set([...turns.values()].flatMap(({ stay }) => stay))))();
  for (const [id, turn] of turns) {
    if (!turn.out.length) { cuts.set(id, nobody); continue; }
    const out = new Set(turn.out);
    let still = everybody, size = -1;
    while (size !== still.size) {
      size = still.size;
      const words = [...turns].filter(([other, { by }]) => other === id || before(id).has(other) || by === CODE || (still.has(by) && !out.has(by)));
      still = reach(all, vouched, out, new Set(words.flatMap(([, { stay }]) => stay)));
    }
    cuts.set(id, new Set([...out, ...[...everybody].filter((phone) => !still.has(phone))]));
  }
  const strikes = (id, other) => id !== other && turns.get(other).by !== CODE && cuts.get(id).has(turns.get(other).by) && !before(id).has(other);

  const counts = new Set(Object.keys(settled)), struck = new Set(), against = new Set();
  let open = [...signed.keys()].filter((id) => turns.has(id)).sort();
  if (supposing) open.push("supposed");
  const strike = (id) => { counts.add(id); for (const other of open) if (strikes(id, other)) struck.add(other); };
  // What whoever had the backup code went along with counts for all.
  const byCode = new Set([...turns.values()].filter(({ by }) => by === CODE).flatMap(({ after }) => after));
  const onlyFirst = accepted.filter((id) => turns.has(id) && !settled[id]);
  for (;;) {
    open = open.filter((id) => !counts.has(id) && !struck.has(id));
    const next = open.find((id) => turns.get(id).by === CODE) ?? open.find((id) => byCode.has(id)) ?? open.find((id) => !open.some((other) => strikes(other, id)));
    if (next) { strike(next); continue; }
    // What is left has put each other out.
    const first = onlyFirst.find((id) => open.includes(id));
    if (!first) break;
    for (const other of open) if (strikes(other, first)) { struck.add(other); against.add(other); }
    strike(first);
  }
  counts.delete("supposed");
  const count = [...counts, ...(supposing ? ["supposed"] : [])].map((id) => [id, turns.get(id)]);
  const out = new Map(count.flatMap(([id, turn]) => turn.out.map((phone) => [phone, id])));
  const trusted = reach(all, vouched, out, new Set(count.flatMap(([, { stay }]) => stay)));
  return { phones, vouched, turns, settled: new Set(Object.keys(settled)), counts: [...counts], struck: [...struck], against: [...against], open, out, trusted };
}

// ------------------------------------------------------------- a new turn

// Makes one: { id, turn, part }, where `part` is what it adds to the vault's key. `out` are the
// phones to put out. Whoever they had let in goes with them, but for those in `keep`.
export async function makeTurn(now, { by, seed, out, keep = [] }, sign) {
  const all = new Set([...now.phones.keys(), ...now.vouched.keys(), ...now.trusted]);
  const without = new Set([...now.out.keys(), ...out]);
  const stays = now.counts.flatMap((id) => now.turns.get(id).stay);
  const still = reach(all, now.vouched, without, new Set(stays));
  const stay = keep.filter((phone) => now.trusted.has(phone) && !without.has(phone) && !still.has(phone)).sort();
  const part = random(32);
  const turn = { by, out: [...out].sort(), stay, after: now.counts.filter((id) => !now.settled.has(id)).sort(), at: Date.now(), commit: await commitTo(part) };
  turn.signature = base64.encode(sign(SIGN, seed, aboutTurn(turn)));
  return { id: await idOfTurn(turn), turn, part };
}

// The phones that are in by the word of `phone` alone, also through others.
export function broughtBy(now, phone) {
  const all = new Set([...now.phones.keys(), ...now.vouched.keys(), ...now.trusted]);
  const still = reach(all, now.vouched, new Set([...now.out.keys(), phone]), new Set(now.counts.flatMap((id) => now.turns.get(id).stay)));
  return [...now.trusted].filter((other) => other !== phone && !still.has(other));
}

// Those facts that it takes to check a turn: who signed it, and who let them in.
export function witnesses(facts, turn) {
  const out = [], seen = new Set();
  const add = (phone) => {
    if (phone === CODE || seen.has(phone)) return;
    seen.add(phone);
    for (const fact of facts) if (fact.phone === phone || fact.vouch === phone) out.push(fact);
    for (const fact of facts) if (fact.vouch === phone) add(fact.by);
  };
  add(turn.by);
  return out;
}
