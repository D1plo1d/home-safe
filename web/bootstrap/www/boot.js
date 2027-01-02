// The Home Secure bootstrap page.
//
// This script owns what only a browser can do: the passkey, storage, the
// microphone and speaker, the WebTransport connection, and the frame the
// device's app runs in. Everything Home Secure itself defines (pairing
// codes, certificates, the request sent by sound, the session and its
// records) is in the WebAssembly module, written in Rust and shared with
// the device. See web/bootstrap/src/engine.rs for the operations.

import { ROOTS } from "./roots.js";
import { decode, encode } from "./proto.js";
import { Answer, Request, Status, TailscaleState } from "./messages.js";
import { capture, compact, fleetsOf, merge, stamper, union, view } from "./changes.js";
import { rows } from "./rows.js";
import { browserName } from "./names.js";
import { TONGUES, tongues } from "./tongue.js";
import { CONTROL as BUILT_IN_CONTROL } from "./tailscale.js";

const OP = {
  pairingCheck: 1, identity: 2, certificateHashes: 3, provision: 4, provisionHear: 5,
  identityCheck: 6, hello: 7, finish: 8, streamOpen: 9, streamSeal: 10, streamReceive: 11,
  streamEnd: 12, datagramSeal: 13, datagramOpen: 14, reset: 15, lookupKeys: 16, lookupOpen: 17,
};
const IDENTITY_KEY_LEN = 1184;
const DEVICE_REPLY_LEN = 2192;
const MAX_RECORD = 4096;

// The iPhone app this page runs inside of (ios/), if it does. It is trusted as
// the page is: it brings the page along. It keeps what the page would keep in the
// browser, holds the vault's lock in the phone's keychain, and draws the list of
// devices itself. Everything else is the same page.
const HOST = window.homeSecureHost || null;
const storage = HOST?.store || window.localStorage;
// What the address asks for, for tests and trials on this computer.
const ASKED = new URLSearchParams(HOST ? HOST.query : location.search);
const TRIAL = HOST ? Boolean(HOST.query) : ["localhost", "127.0.0.1"].includes(location.hostname);
// Where a phone that scans a code this page shows is to go: here, or for the
// app, to where the page is published.
const ADDRESS = HOST ? "https://d1plo1d.github.io/home-safe/" : location.origin + location.pathname;

const $ = (id) => document.getElementById(id);
const utf8 = new TextEncoder();
const text = new TextDecoder();
const random = (n) => crypto.getRandomValues(new Uint8Array(n));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};
const u32 = (n) => new Uint8Array([n >>> 24, n >>> 16, n >>> 8, n]);
const u64 = (n) => concat(u32(Math.floor(n / 2 ** 32)), u32(n >>> 0));
const field = (bytes) => concat(new Uint8Array([bytes.length >> 8, bytes.length]), bytes);
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (text) => Uint8Array.from(text.match(/../g) || [], (pair) => parseInt(pair, 16));
const base64 = {
  encode: (bytes) => btoa(String.fromCharCode(...bytes)),
  decode: (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0)),
};

// ---------------------------------------------------------------- module

// Fetches a module and returns what runs one operation of it, which throws if
// the module refuses it.
async function loadModule(file = "hs_bootstrap.wasm") {
  const response = await fetch(new URL(file, import.meta.url));
  const { instance: { exports: wasm } } = await WebAssembly.instantiate(await response.arrayBuffer(), {});
  return (op, ...parts) => {
    const input = concat(...parts);
    // Ask for the space first: making it can grow the module's memory, which
    // replaces `memory.buffer`.
    const at = wasm.hs_input(input.length);
    new Uint8Array(wasm.memory.buffer, at, input.length).set(input);
    const length = wasm.hs_call(op);
    if (length < 0) throw new Error("refused");
    return new Uint8Array(wasm.memory.buffer, wasm.hs_output(), length).slice();
  };
}

// The module most of this page uses. Each holds one session with a device: a
// second device at the same time takes a second one (`connect`).
let call;

// ----------------------------------------------------------------- vault
//
// Everything the page keeps (the user's identity and the list of devices)
// is encrypted with a random vault key. The list of devices is kept as
// changes that merge in any order (changes.js), so that edits made on
// different browsers, offline, can later be put together; in memory it is
// the plain list they add up to, edited in place and turned back into
// changes on every save. That key is stored twice, wrapped
// two ways: under the passkey for everyday use, and under
// a backup code that is shown once, when the vault is made. Whoever has the
// stored vault and either of those can open it. Nobody else can, and that
// includes the user who has lost both.

const VAULT = "home-secure/vault/v1";
// Which browser made a change: not secret, and not in the vault, which a
// person's browsers will share. Made when a vault is first opened here.
const replica = () => {
  try {
    let id = storage.getItem("home-secure/replica");
    if (!id) storage.setItem("home-secure/replica", id = Array.from(random(6), (b) => b.toString(36).padStart(2, "0")).join(""));
    return id;
  } catch { return Array.from(random(6), (b) => b.toString(36).padStart(2, "0")).join(""); }
};
// Set while the account's copy is still under a key that this browser has
// since replaced: what is there is to be written over, not merged.
const REPLACES = "home-secure/replaces";
// Kept, sealed under the vault's key, from the moment that somebody has come back with their
// backup code until the vault has its new key (log.js), a week at most: the code, and which
// phones they have lost.
const BACK = "home-secure/back";
const WEEK = 7 * 24 * 3600 * 1000;
// Set while this phone was left out when the vault got a new key: { why, by }, as log.js says.
const LEFT = "home-secure/left";
const vaultAad = utf8.encode(VAULT);
const backupAad = utf8.encode(`${VAULT}/backup`);
const phoneAad = utf8.encode(`${VAULT}/phone`);

// Backup codes: 160 random bits as 32 characters, in groups of four. The
// alphabet leaves out the letters that look like digits.
const CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_BYTES = 20;
const backupCode = {
  format(bytes) {
    let bits = 0n;
    for (const byte of bytes) bits = (bits << 8n) | BigInt(byte);
    let out = "";
    for (let i = CODE_BYTES * 8 / 5 - 1; i >= 0; i--) {
      out += CODE_ALPHABET[Number((bits >> BigInt(5 * i)) & 31n)];
    }
    return out.match(/.{4}/g).join("-");
  },
  parse(typed) {
    const cleaned = typed.toUpperCase().replace(/[IL]/g, "1").replace(/O/g, "0").replace(/[^0-9A-Z]/g, "");
    if (cleaned.length !== CODE_BYTES * 8 / 5 || /[^0-9A-HJKMNP-TV-Z]/.test(cleaned)) {
      throw new Error("A backup code is 32 letters and digits");
    }
    let bits = 0n;
    for (const character of cleaned) bits = (bits << 5n) | BigInt(CODE_ALPHABET.indexOf(character));
    const bytes = new Uint8Array(CODE_BYTES);
    for (let i = CODE_BYTES - 1; i >= 0; i--) { bytes[i] = Number(bits & 255n); bits >>= 8n; }
    return bytes;
  },
};

// Said when a passkey cannot do the one thing the vault needs of it.
const NO_KEYS = "That passkey cannot protect stored data. Use the one built into this phone or computer, or a security key.";

const vault = {
  key: null,
  // The same key, for making others from: those of the vault's log (log.js).
  secret: null,
  // What this browser's passkey gives: the key that it wraps the vault's with.
  lock: null,
  // Somebody came back with their backup code (log.js): { code, at, lost, known, turn, told }.
  // `lost` are the phones they have no longer, `known` those that they still have; `turn` is
  // "always" or "with all", if the vault is to have a new key.
  back: null,
  data: null,
  header: null,
  // The passkey this browser opened it with, and who was let in elsewhere
  // since the list was last shown.
  mine: null,
  news: [],
  // And who was put out, or is in again because whoever put them out is out.
  gone: [],
  again: [],
  // The save in progress, if any.
  saving: null,
  // A backup file that has been chosen but not yet opened.
  imported: null,
  record() { return this.imported || JSON.parse(storage.getItem(VAULT) || "null"); },

  // Only ever from a secret with all its randomness already in it: a
  // passkey's output or a backup code. Nothing a person chose.
  async keyFromSecret(secret, salt, info = vaultAad) {
    const raw = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info }, raw,
      { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  },

  async seal(key, plain, additionalData) {
    const iv = random(12);
    const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, plain);
    return { iv: base64.encode(iv), data: base64.encode(new Uint8Array(sealed)) };
  },

  async open(key, sealed, additionalData) {
    return new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64.decode(sealed.iv), additionalData }, key, base64.decode(sealed.data)));
  },

  // Asks the passkey for its PRF output for this vault's salt.
  async prf(credential, salt) {
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: random(32),
        allowCredentials: [{ type: "public-key", id: credential }],
        userVerification: "required",
        extensions: { prf: { eval: { first: salt } } },
      },
    });
    const output = assertion.getClientExtensionResults().prf?.results?.first;
    if (!output) throw new Error(NO_KEYS);
    return new Uint8Array(output);
  },

  // The everyday lock: a passkey. Returns what to store about it and the
  // key it yields. In the app it is 32 random bytes in the phone's keychain,
  // which gives them out for the person's face or passcode and never to another
  // phone.
  // `seeds`: of this phone's own keys, if they were made before (join.js).
  async newPasskey(seeds) {
    const salt = random(32);
    if (HOST) {
      const { credential, secret } = await HOST.newLock();
      return this.newLock({ kind: "keychain", credential, salt: base64.encode(salt) }, base64.decode(secret), salt, seeds);
    }
    const created = await navigator.credentials.create({
      publicKey: {
        rp: { name: "Home Secure" },
        user: { id: random(16), name: "home-secure", displayName: "Home Secure" },
        challenge: random(32),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
        authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
        extensions: { prf: { eval: { first: salt } } },
      },
    });
    const prf = created.getClientExtensionResults().prf;
    if (!prf?.enabled && !prf?.results) throw new Error(NO_KEYS);
    const credential = new Uint8Array(created.rawId);
    const output = prf.results?.first ? new Uint8Array(prf.results.first) : await this.prf(credential, salt);
    return this.newLock({ kind: "passkey", credential: base64.encode(credential), salt: base64.encode(salt) }, output, salt, seeds);
  },
  async newLock(about, output, salt, seeds) {
    const lock = await this.lockFrom(about.credential, output, salt);
    // If the module for that does not come now, the next time that the passkey is given sees to it.
    const fact = await this.dress(about, lock, output, seeds).catch(() => null);
    return { about, lock, key: lock.key, facts: fact ? [fact] : [] };
  },
  // Gives a lock keys of this phone's own (phones.js), and says what others are to know of them. Two
  // seeds, each sealed under what the passkey gives: the one for being sent a new key can be
  // opened as long as the vault is, the one for saying who is in and who is out only right after
  // the person gave their passkey.
  async dress(about, lock, output, seeds) {
    const [{ keysOf, newSeeds }, sign] = await Promise.all([import("./phones.js"), loadModule("hs_fleet.wasm")]);
    seeds ||= newSeeds();
    const fact = await keysOf(seeds, sign);
    about.keys = { kem: await this.seal(lock.key, seeds.kem, phoneAad), sign: await this.seal(await this.signingKey(output, lock.salt), seeds.sign, phoneAad) };
    about.phone = fact.phone;
    return fact;
  },
  signingKey(output, salt) { return this.keyFromSecret(output, salt, utf8.encode(`${VAULT}/sign`)); },

  // Takes the vault's key to work with, and forgets its bytes.
  async hold(vaultKey, header = this.header) {
    const key = await crypto.subtle.importKey("raw", vaultKey, "AES-GCM", false, ["encrypt", "decrypt"]);
    const secret = await crypto.subtle.importKey("raw", vaultKey, "HKDF", false, ["deriveKey", "deriveBits"]);
    vaultKey.fill(0);
    // At once, so that nothing is ever stored under one key and said to be under another.
    Object.assign(this, { key, secret, header });
  },

  // A passkey's output, as what `lock` holds.
  async lockFrom(credential, output, salt) { return { credential, salt, key: await this.keyFromSecret(output, salt) }; },
  // This phone's own lock, and what it is sent a new key with (log.js).
  me() { return this.locks().find(({ credential }) => credential === this.mine); },
  async kemSeed() {
    const { keys } = this.me();
    return keys ? this.open(this.lock.key, keys.kem, phoneAad) : null;
  },
  // What a backup code can do: open and seal the vault's key, and say who is in and who is out.
  code(typed) {
    const bytes = () => backupCode.parse(typed);
    const seeds = async () => {
      const raw = await crypto.subtle.importKey("raw", bytes(), "HKDF", false, ["deriveBits"]);
      const of = async (what, bits) => new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: utf8.encode(`${VAULT}/backup/${what}`) }, raw, bits));
      return { sign: await of("sign", 256), kem: await of("kem", 512), way: await of("way", 512) };
    };
    // Who somebody is to a device that has only this code to show (recovery.js).
    const way = async () => base64.encode(call(OP.identity, (await seeds()).way));
    return {
      seeds,
      // What is kept of it in a vault from before there was that.
      more: async (backup) => (backup.signer && !backup.way ? { ...backup, way: await way() } : backup),
      open: async (backup) => {
        // Sealed by a phone that did not have the code (`turn`), or with it.
        if (!backup.sealed) return this.open(await this.keyFromSecret(bytes(), base64.decode(backup.salt), backupAad), backup, backupAad);
        const key = (await import("./phones.js")).openWith((await seeds()).kem, backup.sealed, "backup", await loadModule("hs_fleet.wasm"));
        if (!key) throw new Error("That is not the code");
        return key;
      },
      // All that is kept of it in the vault.
      backup: async (vaultKey) => {
        const [{ codeKeys }, sign] = await Promise.all([import("./phones.js"), loadModule("hs_fleet.wasm")]).catch(() => [{}]);
        const salt = random(32);
        return { ...(codeKeys ? { ...codeKeys(await seeds(), sign), way: await way() } : {}), salt: base64.encode(salt), ...(await this.seal(await this.keyFromSecret(bytes(), salt, backupAad), vaultKey, backupAad)) };
      },
      // What it says of phones: that they are in.
      vouch: async (phones) => {
        const [{ CODE, vouch }, sign] = await Promise.all([import("./phones.js"), loadModule("hs_fleet.wasm")]);
        const { sign: seed } = await seeds();
        return phones.filter(Boolean).map((phone) => vouch(phone, CODE, seed, sign));
      },
    };
  },
  learn(facts) { this.data.facts = union(this.data.facts, facts); },
  // The vault's key itself, for log.js.
  async raw() { return this.open(this.lock.key, this.me().wrapped, vaultAad); },
  // Goes over to another key of the vault (log.js): the same vault, for this phone and those
  // that are in, which open it here again once they have said so in the new log. `turned` is what
  // led to that key, and `former` the keys before.
  async turn(vaultKey, turned, former, trusted) {
    const { backup } = this.header;
    const { sealTo } = await import("./phones.js");
    const sealed = sealTo(vaultKey, backup.kem, "backup", await loadModule("hs_fleet.wasm"));
    const wrapped = await this.seal(this.lock.key, vaultKey, vaultAad);
    const stays = (lock) => lock.credential === this.mine || trusted.has(lock.phone);
    for (const { credential } of this.locks().filter((lock) => !stays(lock))) this.gone.push(this.data.browsers?.[credential]?.name || "Another one");
    const locks = this.locks().filter(stays).map(({ wrapped: old, ...lock }) => (lock.credential === this.mine ? { ...lock, wrapped } : lock));
    await this.saving?.catch(() => {});
    await this.hold(vaultKey, { locks, backup: { signer: backup.signer, kem: backup.kem, round: backup.round, ...(backup.way ? { way: backup.way } : {}), sealed } });
    this.data.browsers = Object.fromEntries(locks.map(({ credential }) => [credential, this.data.browsers?.[credential]]).filter(([, name]) => name));
    Object.assign(this.data, { turned, former });
    storage.removeItem(LEFT);
    await this.save();
    if (this.back) await this.comeBack(this.back);
  },
  // Somebody has come back, and their code is kept until the others know (`back`).
  async comeBack(back) {
    this.back = back;
    storage.setItem(BACK, JSON.stringify(await this.seal(this.key, utf8.encode(JSON.stringify(back)), vaultAad)));
  },
  async isBack() {
    this.back = null;
    storage.removeItem(BACK);
  },
  async wasBack() {
    try {
      const back = JSON.parse(text.decode(await this.open(this.key, JSON.parse(storage.getItem(BACK)), vaultAad)));
      if (Date.now() < back.at + WEEK) { this.back = back; return; }
    } catch { /* There is nothing, or it is of another key. */ }
    storage.removeItem(BACK);
  },

  // The passkeys that open this vault: one per browser (or per passkey
  // manager) that shares it. A vault from before kept one, in the header.
  locks() {
    const { locks, kind, credential, salt, wrapped } = this.header || {};
    return locks || (kind === "passkey" ? [{ kind, credential, salt, wrapped }] : []);
  },

  // Locks the vault's contents under a fresh vault key, wraps that key
  // under `lock` and under a new backup code, and stores the result.
  // Returns the backup code. It is not kept anywhere: show it to the user.
  async lockWith(lock) {
    const vaultKey = random(32);
    const bytes = random(CODE_BYTES);
    const shown = backupCode.format(bytes);
    bytes.fill(0);
    const code = this.code(shown);
    const header = {
      locks: [{ ...lock.about, wrapped: await this.seal(lock.key, vaultKey, vaultAad) }],
      // Which of this vault's codes it is: devices that have heard of it take no older one.
      backup: { ...await code.backup(vaultKey), round: (this.header?.backup?.round || 0) + 1 },
    };
    // Where the one before still counts.
    if (this.header) storage.setItem(OLD_CODE, JSON.stringify(this.data.devices.map(({ pairing }) => idOf(pairing))));
    this.lock = lock.lock;
    await this.hold(vaultKey, header);
    for (const over of [BACK, LEFT]) storage.removeItem(over);
    this.back = null;
    this.data.browsers = {};
    // A key that somebody gave it here and not in its log: that one goes on without this browser.
    for (const over of ["former", "turned", "facts"]) delete this.data[over];
    this.learn([...lock.facts, ...(header.backup.signer ? await code.vouch([lock.about.phone]) : [])]);
    this.nameLock(lock.about.credential);
    await this.save();
    return shown;
  },

  // Which phones and computers have a passkey for the vault, in the vault, so
  // that the server learns nothing of them: by the passkey's id, what each
  // called itself and when it came. One from before this has no name until
  // it is next unlocked there.
  nameLock(credential) {
    const browsers = (this.data.browsers ||= {});
    this.mine = credential;
    if (browsers[credential]) return false;
    browsers[credential] = { name: browserName(), at: Date.now() };
    return true;
  },
  browsers() {
    return this.locks().map(({ credential, phone }) => ({ ...this.data.browsers?.[credential], name: this.data.browsers?.[credential]?.name || "Another one", phone, here: credential === this.mine }))
      .sort((a, b) => Number(b.here) - Number(a.here) || (a.at || 0) - (b.at || 0));
  },

  has(phone) { return this.locks().some((lock) => lock.phone === phone); },
  nameOf(phone) { return this.browsers().find((one) => one.phone === phone)?.name || "Another one"; },
  isAgain(phones) { this.again.push(...phones.filter((phone) => this.has(phone)).map((phone) => this.nameOf(phone))); },

  // A new vault, with a new identity for the user.
  create(lock) {
    this.adopt({ identity: base64.encode(random(64)), changes: [] });
    return this.lockWith(lock);
  },

  // Takes what was stored: the list of devices from its changes. A vault
  // from before changes has the list itself, which becomes changes.
  adopt(stored) {
    const { devices, ...data } = stored;
    data.changes ||= [];
    this.clock = stamper(replica(), data.changes);
    if (devices && !data.changes.length) data.changes = capture([], devices, this.clock);
    this.data = { ...data, devices: view(data.changes) };
  },

  async openWith(vaultKey) {
    const record = this.record();
    const { iv, data, ...header } = record;
    await this.hold(vaultKey, header);
    this.adopt(JSON.parse(text.decode(await this.open(this.key, record, vaultAad))));
    await this.wasBack();
  },

  // Asks for whichever of the vault's passkeys this browser has: which lock
  // that is, the key it yields, and the seed of this phone's own signing key.
  // `fresh`: even if the app has just asked.
  async passkey(fresh = true) {
    // Not those that have yet to come along to the vault's new key.
    const locks = this.locks().filter((l) => l.wrapped);
    if (HOST) {
      const { credential, secret } = await HOST.openLock(locks.map((l) => l.credential), fresh);
      const lock = locks.find((l) => l.credential === credential);
      return this.given(lock, base64.decode(secret));
    }
    let lock = locks[0];
    let output;
    if (locks.length === 1) {
      output = await this.prf(base64.decode(lock.credential), base64.decode(lock.salt));
    } else {
      // Whichever of the vault's passkeys this browser has.
      const url = (b64) => b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge: random(32),
          allowCredentials: locks.map((l) => ({ type: "public-key", id: base64.decode(l.credential) })),
          userVerification: "required",
          extensions: { prf: { evalByCredential: Object.fromEntries(locks.map((l) => [url(l.credential), { first: base64.decode(l.salt) }])) } },
        },
      });
      lock = locks.find((l) => l.credential === base64.encode(new Uint8Array(assertion.rawId)));
      const first = assertion.getClientExtensionResults().prf?.results?.first;
      if (!lock || !first) throw new Error(NO_KEYS);
      output = new Uint8Array(first);
    }
    return this.given(lock, output);
  },
  async given(lock, output) {
    const salt = base64.decode(lock.salt);
    this.lock = await this.lockFrom(lock.credential, output, salt);
    // From before phones had keys.
    const fact = lock.keys ? null : await this.dress(lock, this.lock, output).catch(() => null);
    const seed = lock.keys && await this.open(await this.signingKey(output, salt), lock.keys.sign, phoneAad);
    return { lock, key: this.lock.key, seed, fact, output };
  },
  // The person gives their passkey to say who is in and who is out. `anew`: this phone was put out, and
  // comes back as another.
  async mayDecide(anew = false) {
    const { lock, fact, seed, output } = await this.passkey();
    const made = anew ? await this.dress(lock, this.lock, output) : fact;
    if (made) { this.learn([made]); await this.save(); }
    return seed;
  },

  // With `keep`, the vault's key itself stays at hand for a few minutes, for
  // somebody who opened the app to let another browser in: once is enough to
  // ask for their passkey.
  async unlock(keep = false) {
    const { iv, data, ...header } = this.record();
    this.header = header;
    const { lock, key, seed, fact } = await this.passkey(false);
    const open = () => this.open(key, lock.wrapped, vaultAad);
    // `hold` in there takes the header from what is stored, without the keys that the lock was just given.
    await open().then((raw) => this.openWith(raw)).catch(() => { throw new Error("That did not unlock the vault"); });
    if (fact) { Object.assign(this.locks().find(({ credential }) => credential === lock.credential), lock); this.learn([fact]); }
    if (this.nameLock(lock.credential) || fact) await this.save();
    if (!keep) return;
    this.kept = { key: await open(), seed };
    setTimeout(() => { this.kept?.key.fill(0); this.kept = null; }, 3 * 60_000);
  },

  // Lets another browser in, which the vault knows as `phone`: says so in the vault, and returns
  // the vault's key itself to give to it. It is not kept: the passkey is asked for.
  async letIn(phone) {
    const { kept } = this;
    this.kept = null;
    const seed = kept ? kept.seed : await this.mayDecide();
    if (seed && this.me().phone) {
      const [{ vouch }, sign] = await Promise.all([import("./phones.js"), loadModule("hs_fleet.wasm")]);
      this.learn([vouch(phone, this.me().phone, seed, sign)]);
      await this.save();
    }
    kept?.key.fill(0);
    return this.raw();
  },

  // Puts a phone out, by the word of this one or, with `typed`, of the backup code; and those that it
  // had let in, but for `keep`. The others go along by themselves.
  async putOut(phones, keep, typed) {
    const [{ putOut }, { CODE }] = await Promise.all([import("./log.js"), import("./phones.js")]);
    const code = typed && this.code(typed);
    if (code) try { (await code.open(this.header.backup)).fill(0); } catch (error) { throw /^A backup code/.test(error.message) ? error : new Error("That is not your backup code"); }
    let seed = await this.mayDecide();
    const by = code ? CODE : this.me().phone;
    if (code) {
      this.header.backup = this.header.backup.signer ? await code.more(this.header.backup) : await code.backup(await this.raw());
      // What there is of phones is as this person has just seen it.
      this.learn(await code.vouch(this.locks().map(({ phone }) => phone).filter((phone) => !phones.includes(phone) && (phone === this.me().phone || keep.includes(phone)))));
      seed = (await code.seeds()).sign;
    }
    await alone(async () => {
      const page = await logPage();
      await putOut(page, { by, seed, out: phones, keep });
    });
    this.gone = [];
    sync.soon(0);
    locally.soon(0);
  },
  // This phone was left out, and its person has their backup code: at the next visit it goes along.
  // `lost`: phones that they do not have, whatever those have said; `known`: those that they do.
  async bringBack(typed, { lost = [], known = [], turn = "no" } = {}) {
    const code = this.code(typed);
    backupCode.parse(typed);
    let raw;
    try { raw = await code.open(this.header.backup); } catch { throw new Error("That is not your backup code"); }
    this.header.backup = this.header.backup.signer ? await code.more(this.header.backup) : await code.backup(raw);
    raw.fill(0);
    const { out, turns } = await this.standing(), me = this.me().phone;
    // One that is out is out for good: it comes back as another. Not if whoever put it out is out itself.
    const anew = out.has(me) && !lost.includes(turns.get(out.get(me)).by);
    if (anew || !me) await this.mayDecide(anew);
    this.learn(await code.vouch([this.me().phone]));
    await this.save();
    await this.comeBack({ code: typed, lost, known, turn, at: Date.now() });
    storage.removeItem(LEFT);
    sync.soon(0);
    locally.soon(0);
  },
  // What the vault's facts come to (phones.js).
  async standing() { return (await import("./log.js")).standing(this, await loadModule("hs_fleet.wasm")); },

  // A new key for the vault, which only the passkey used now and a new backup
  // code open. Returns the code.
  async lockOthersOut() {
    await this.mayDecide();
    const { wrapped, ...about } = this.me();
    return this.lockWith({ about, lock: this.lock, key: this.lock.key, facts: (this.data.facts || []).filter((fact) => fact.phone === about.phone) });
  },

  // Joins a vault kept elsewhere (the person's account), as it is: the same
  // key, identity and backup code, with this browser's passkey added to
  // the ones that open it.
  async join(record, typed, lock) {
    const code = this.code(typed);
    backupCode.parse(typed);
    let vaultKey;
    try { vaultKey = await code.open(record.backup); } catch { throw new Error("That is not this vault's backup code"); }
    // The code vouches for this phone. In a vault from before phones had keys, for all that are in it:
    // there is nothing else yet that says who is.
    const first = !record.backup.signer;
    const backup = first ? await code.backup(vaultKey) : await code.more(record.backup);
    const others = first ? (record.locks || []).map(({ phone }) => phone) : [];
    if (backup.signer) lock.facts.push(...await code.vouch([lock.about.phone, ...others]));
    return this.joinWith({ ...record, backup }, vaultKey, lock);
  },
  // With the vault's key, from the backup code or from another browser.
  async joinWith(record, vaultKey, lock) {
    this.header = record;
    const locks = [...this.locks(), { ...lock.about, wrapped: await this.seal(lock.key, vaultKey, vaultAad) }];
    this.lock = lock.lock;
    await this.hold(vaultKey, { locks, backup: record.backup });
    this.adopt(JSON.parse(text.decode(await this.open(this.key, record, vaultAad))));
    this.nameLock(lock.about.credential);
    this.learn(lock.facts);
    for (const over of [REPLACES, BACK, LEFT]) storage.removeItem(over);
    await this.save();
  },

  // One that this phone has let in has made its passkey, which goes on the list here.
  async meets(lock, about) {
    this.absorb({ browsers: about ? { [lock.credential]: about } : {} }, { locks: [lock] });
    // Its person was there.
    this.news = [];
    await this.save();
  },

  // What another copy of this vault holds, if it is this vault (sealed
  // with the same key, or with `raw`), or null.
  async read(record, raw) {
    try {
      const key = raw ? await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]) : this.key;
      return JSON.parse(text.decode(await this.open(key, record, vaultAad)));
    } catch {
      return null;
    }
  },

  // Takes in another copy's changes and passkeys. True if anything here
  // changed. The devices in memory are updated in place, so that what is
  // on screen or connected keeps its objects.
  absorb(theirs, theirHeader) {
    const before = JSON.stringify(compact(this.data.changes));
    const other = () => JSON.stringify([this.data.fleet, this.data.fleets, this.data.lookup]);
    const otherBefore = other();
    const changes = merge(this.data.changes, theirs.changes || []);
    changes.forEach((change) => this.clock.seen(change.t));
    const known = new Map(this.locks().map((l) => [l.credential, l]));
    const added = (theirHeader.locks || []).filter((l) => !known.has(l.credential));
    // Of the same passkey, whoever says more of it (log.js has the same rule). Which phone it is
    // is only said once.
    const says = (l) => (l.wrapped ? 2 : 0) + (l.phone ? 1 : 0);
    const better = (theirHeader.locks || []).filter((l) => known.has(l.credential) && l.credential !== this.mine && says(l) > says(known.get(l.credential)));
    better.forEach((l) => known.set(l.credential, { ...l, ...(known.get(l.credential).phone ? { phone: known.get(l.credential).phone } : {}) }));
    const facts = union(this.data.facts, theirs.facts);
    const heard = facts !== this.data.facts && facts.length > 0;
    if (heard) this.data.facts = facts;
    if (added.length || better.length) this.header.locks = [...known.values(), ...added];
    const names = { ...theirs.browsers, ...this.data.browsers };
    const named = Object.keys(names).length > Object.keys(this.data.browsers || {}).length;
    this.data.browsers = names;
    // Said on the list, once: nobody should be let in without the person's
    // other phones hearing of it.
    for (const { credential } of added) this.news.push(names[credential]?.name || "Another browser");
    if (!this.data.lookup && theirs.lookup) this.data.lookup = theirs.lookup;
    Object.assign(this.data, fleetsOf(this.data, theirs));
    // The Wi-Fi for new devices: whichever was set, or forgotten, last.
    const wifi = (theirs.wifi?.at || 0) > (this.data.wifi?.at || 0);
    if (wifi) this.data.wifi = theirs.wifi;
    if (JSON.stringify(changes) === before && !added.length && !better.length && !heard && !named && !wifi && other() === otherBefore) return false;
    this.data.changes = changes;
    const list = this.data.devices;
    const next = view(changes).map((device) => {
      const kept = list.find((d) => d.pairing === device.pairing);
      if (!kept) return device;
      for (const f of Object.keys(kept)) if (!(f in device)) delete kept[f];
      return Object.assign(kept, device);
    }).filter((device, _, all) => {
      // Got to know by a code that cannot set it up, and now there is the whole one.
      const whole = !canSetUp(device.pairing) && all.find((d) => d !== device && canSetUp(d.pairing) && sameDevice(d.pairing, device.pairing));
      if (whole) for (const f of ["addresses", "key"]) whole[f] ??= device[f];
      return !whole;
    });
    list.splice(0, list.length, ...next);
    return true;
  },

  // The way back in without the passkey.
  async unlockWithBackupCode(typed) {
    const record = this.record();
    if (!record) throw new Error("There is nothing here to unlock");
    backupCode.parse(typed);
    await this.code(typed).open(record.backup).then((raw) => this.openWith(raw)).catch(() => { throw new Error("That is not this vault's backup code"); });
  },

  // Takes a backup file. Nothing is stored until it has been opened.
  importFile(contents) {
    let record;
    try { record = JSON.parse(contents); } catch { record = null; }
    if (!record?.backup?.salt || !(record.wrapped || record.locks?.length) || !record.iv || !record.data) {
      throw new Error("That is not a Home Secure backup file");
    }
    this.imported = record;
  },

  // What a backup file holds: the stored vault, as encrypted as it is here.
  exportFile() { return storage.getItem(VAULT); },

  // One at a time, in the order asked for, so that an earlier save can
  // never land on top of a later one.
  save() {
    const store = async () => {
      // What the list has become since the last save, as changes.
      const { devices, ...data } = this.data;
      data.changes = this.data.changes = compact([...data.changes, ...capture(data.changes, devices, this.clock)]);
      storage.setItem(VAULT, JSON.stringify({ ...this.header, ...(await this.seal(this.key, utf8.encode(JSON.stringify(data)), vaultAad)) }));
      this.imported = null;
    };
    this.saving = (this.saving || Promise.resolve()).catch(() => {}).then(store);
    this.saving.then(() => { sync.soon(); locally.soon(); }).catch(() => {});
    return this.saving;
  },

  // The Wi-Fi network that the last device set up has joined, for the next one:
  // { network, password }, or null.
  get wifi() { return this.data.wifi?.network ? this.data.wifi : null; },
  // Remembers one, or forgets it (null). Not saved yet.
  setWifi(wifi) {
    const at = Math.max(Date.now(), (this.data.wifi?.at || 0) + 1);
    this.data.wifi = wifi ? { network: wifi.network, password: wifi.password, at } : { at };
  },

  identity() { return base64.decode(this.data.identity); },
};

// ----------------------------------------------------------------- sound
//
// Plays the request, then looks for the device. The request is a short
// piece of music: its hi-hat is the data and the rest is for the people in
// the room. `makeRequest` gives the samples and how many of them the hi-hat
// lasts. Once that is over the device joins the network, where `seeker`
// looks for it; its light says how it is going. The page does not listen:
// a device with a speaker also answers by sound, for the people in the
// room, and the page needs no microphone. Resolves to { transport }, or {}
// when the device is not found.

const pcmBytes = (samples) => new Uint8Array(samples.buffer, samples.byteOffset, samples.byteLength);

async function overTheAir(makeRequest, progress, seeker) {
  // Heard also from an iPhone whose ring switch is off: it was asked for.
  try { navigator.audioSession.type = "playback"; } catch { /* Safari's alone. */ }
  const context = new AudioContext();
  const rate = context.sampleRate;
  let played = Promise.resolve();
  try {
    const { samples: request, hiHat } = makeRequest(rate);
    const buffer = context.createBuffer(1, request.length, rate);
    buffer.getChannelData(0).set(Float32Array.from(request, (s) => s / 32768));
    const speaker = context.createBufferSource();
    speaker.buffer = buffer;
    speaker.connect(context.destination);
    // Making the music can outlast the tap that started this, and a
    // browser may then hold the sound back. Better to say so than to play
    // nothing and wait.
    if (context.state !== "running") await context.resume().catch(() => {});
    if (context.state !== "running") throw new Error("This browser held the sound back. Tap Send again.");
    played = new Promise((resolve) => { speaker.onended = resolve; });
    progress("sending", hiHat / rate);
    speaker.start();
    await new Promise((resolve) => setTimeout(resolve, hiHat / rate * 1000));
    progress("listening");
    const transport = await seeker.start();
    return transport ? { transport } : {};
  } finally {
    // The device can be found before the piece is over. Let it finish:
    // music that stops dead is worse than music that takes two more
    // seconds.
    played.then(() => context.close());
  }
}

// For development and tests: a simulated room reached over HTTP stands in
// for the air. The request is sealed either way. Whatever the device says
// back is for the people in the room, as over the air.
async function throughSimulatedRoom(room, makeRequest, progress, seeker) {
  const rate = 48000;
  progress("sending");
  await fetch(`${room}/audio?rate=${rate}`, { method: "POST", body: pcmBytes(makeRequest(rate).samples) });
  progress("listening");
  const transport = await seeker.start();
  return transport ? { transport } : {};
}

// What is wrong with the details, if anything.
function checkDetails({ network, password, name }) {
  if (!network || utf8.encode(network).length > 32) throw new Error("Enter the network's name (up to 32 characters)");
  if (password && (password.length < 8 || password.length > 63)) throw new Error("Wi-Fi passwords are 8 to 63 characters");
  if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(name)) throw new Error("Name the device with letters, digits and hyphens");
}

// The sealed request: as sound at this many samples a second, or for zero
// as it is.
const sealedRequest = (rate, pairing, { network, password, name, lookup }) =>
  call(OP.provision, u32(rate), u64(Math.floor(Date.now() / 1000)), random(32),
    vault.identity(), field(utf8.encode(pairing)), field(utf8.encode(network)),
    field(utf8.encode(password)), field(utf8.encode(name)),
    // The device's lookup, if it is to have one: its token and server.
    field(lookup ? concat(unhex(lookup.token), utf8.encode(lookup.device)) : new Uint8Array(0)));

async function provision(pairing, details, progress, control = {}) {
  const { name, lookup } = details;
  const makeRequest = (rate) => {
    const bytes = sealedRequest(rate, pairing, details);
    // How many samples the hi-hat lasts, then the samples.
    const hiHat = new DataView(bytes.buffer, bytes.byteOffset).getUint32(0);
    return { samples: new Int16Array(bytes.slice(4).buffer), hiHat };
  };
  const device = { pairing, name, ...whereabouts(), ...(lookup ? { lookup } : {}) };
  const seeker = seek(device);
  // The person can stop the looking: the device's light says it did not
  // hear the music.
  control.stop = () => seeker.stop();
  const room = ASKED.get("room");
  let outcome;
  try {
    outcome = await (room
      ? throughSimulatedRoom(room, makeRequest, progress, seeker)
      : overTheAir(makeRequest, progress, seeker));
  } finally {
    seeker.stop();
  }
  const { transport } = outcome;
  if (transport) return { device, transport };
  // It is not there. Its light knows why.
  throw Object.assign(new Error("Could not find the device on your network"), { askTheLight: true });
}

// ------------------------------------------------ the ways to set one up
//
// A device's code says how it can be set up: by sound, over Bluetooth, over
// a Wi-Fi network it makes itself, or several of them. The best one this
// browser can use is taken without asking (nearby.js has the order). The
// others are offered only once that one has let the person down.

const setup = {
  routes: [], at: 0,
  // What the device calls itself until it is set up.
  name: "",
  // It has let the person down.
  troubled: false,
  // This phone was on the device's own Wi-Fi a moment ago.
  onItsWifi: false,
  nearby: null,
  async learn(pairing) {
    const told = call(OP.pairingCheck, utf8.encode(pairing));
    this.name = text.decode(told.subarray(1));
    // Sound alone, as it was before there were others: nothing to fetch.
    if (told[0] === 1) { this.routes = ["sound"]; return; }
    this.nearby = await import("./nearby.js");
    const { SOUND, WIFI, BLUETOOTH, NEIGHBOUR, CABLE } = this.nearby;
    this.hasNeighbours = Boolean(told[0] & NEIGHBOUR);
    const called = { [SOUND]: "sound", [WIFI]: "wifi", [BLUETOOTH]: "bluetooth", [CABLE]: "cable" };
    this.routes = (await this.nearby.routes(told[0])).map((route) => called[route]);
    // It has a socket for a cable, and may or may not have one in: that shows, so nobody is asked.
    if (this.routes[0] === "cable" && this.routes.length > 1 && !(await this.isOnACable(pairing))) this.routes.push(this.routes.shift());
  },
  async isOnACable(pairing) {
    const transport = dial({ pairing }, this.placeOnACable());
    let timer;
    const late = new Promise((_, reject) => { timer = setTimeout(reject, 2500); });
    try { await Promise.race([transport.ready, late]); return true; } catch { return false; } finally { clearTimeout(timer); try { transport.close(); } catch {} }
  },
  // At the name it has until it gets one.
  placeOnACable() {
    const { ipv4, port } = whereabouts();
    return { host: ipv4 ?? `${this.name.toLowerCase().replaceAll(" ", "-")}.local`, port };
  },
  // It hears of its owner's network through another device near it. Known only
  // once the vault is open: whoever has none yet has nothing to ask.
  hasNeighbours: false,
  meet() {
    if (this.hasNeighbours && vault.data.devices.length) this.routes = ["neighbour", ...this.routes];
    this.hasNeighbours = false;
  },
  get route() { return this.routes[this.at]; },
  get other() { return this.routes.length > 1 ? this.routes[(this.at + 1) % this.routes.length] : null; },
  change() { this.at = (this.at + 1) % this.routes.length; this.troubled = false; },
};
const ANOTHER_WAY = { neighbour: "Try through another device again", sound: "Use sound instead", wifi: "Use the device's own Wi-Fi instead", bluetooth: "Use Bluetooth instead", cable: "Look for it on the network instead" };
// What stands for a Wi-Fi network in the details of a device that is on a cable.
const ON_A_CABLE = "cable";

// Two codes of one device: its keys are the same, whatever ways to set it up
// the code goes on to list.
// A device that has an owner may show its code without what it takes to set it up, as zeros
// (recovery.js): so only what says which device it is counts.
const idOf = (pairing) => pairing.slice(88, 212);
const sameDevice = (a, b) => idOf(a) === idOf(b);
const canSetUp = (pairing) => !/^A+$/.test(pairing.slice(4, 84));
const HAS_AN_OWNER = "That device has an owner already. Reset it first, then scan the code that it shows.";

// What the device says came of a request, as something to act on: where it
// is, or an error saying which field to put right.
function outcome(answer) {
  let said;
  try { said = call(OP.provisionHear, answer); } catch { throw new Error("The device's answer could not be read. Try again."); }
  // It got through, whatever came of it.
  setup.troubled = false;
  if (said[0] === 0) return { ipv4: said.subarray(1, 5).join("."), port: (said[5] << 8) | said[6] };
  const [message, field] = [
    ["The device could not find that network. Check its name, exactly as it is written.", "network"],
    ["That Wi-Fi password was refused. Check it and try again.", "password"],
    ["The device joined your Wi-Fi, but was given no address. Restart your router, or try again.", ""],
    ["This device already belongs to someone. They can let you in, or reset it.", ""],
  ][said[0] - 1];
  throw Object.assign(new Error(message), { field });
}

// Where a device will be once it is on the network: at its name, on the
// port every device uses. The simulator cannot take that port or answer to
// a name, so its link says where it is (`at=address:port`).
function whereabouts() {
  const at = ASKED.get("at");
  const [, ipv4, port] = /^(\d+\.\d+\.\d+\.\d+):(\d+)$/.exec(at || "") || [];
  return ipv4 ? { ipv4, port: Number(port) } : { port: 443 };
}

// Looks for a device on the network: a few well-timed attempts, not a
// poll. Chrome counts every WebTransport connection that fails against the
// page for minutes afterwards, and makes the next one wait, doubling each
// time (ten failures cost five seconds, fourteen a minute). So an attempt
// is made only when there is reason to think the device is there: when the
// music ends, once more a few seconds later, and after that when the
// person says its light has turned green.
//
// An attempt at a numbered address waits about four seconds for an answer,
// so two of them cover the time a device usually takes to join a network.
// Only the device whose QR code was scanned can answer: its certificate is
// pinned by hash. Resolves to the open session, or to nothing.
//
// On a phone that cannot look names up, and has nothing but a name to go
// on, no attempt is made at all: it would fail, and be paid for. The time
// is still waited out, because the device takes it to join.
const LOOKS = 2;
const LOOK_MS = 4000;

function seek(device, looks = LOOKS) {
  let over = false;
  let current;
  let timer;
  const looking = async () => {
    for (let look = 0; look < looks && !over; look++) {
      const started = Date.now();
      await lookUp(device);
      const [address] = inOrder(device);
      try {
        if (isName(address) && names.works === false) throw new Error("no names here");
        current = dial(device, address);
        await current.ready;
        if (isName(address)) names.learn(true);
        if (!over) return current;
        current.close();
      } catch {
        // Not there yet. A name that is not on the network fails at once:
        // give the device the rest of the four seconds before asking again.
        const left = LOOK_MS - (Date.now() - started);
        if (left > 0 && !over) await new Promise((resolve) => { timer = setTimeout(resolve, left); });
      }
    }
    return undefined;
  };
  return {
    start: looking,
    stop() {
      over = true;
      clearTimeout(timer);
    },
  };
}

// ------------------------------------------------------------ connection

async function readExactly(reader, length) {
  const out = new Uint8Array(length);
  let at = 0;
  while (at < length) {
    const { value, done } = await reader.read();
    if (done) throw new Error("The connection closed early");
    if (at + value.length > length) throw new Error("More than expected");
    out.set(value, at);
    at += value.length;
  }
  return out;
}

// ------------------------------------------------------- the lookup server
//
// A small server where devices say where they are (docs/protocols/lookup.md).
// It is for phones that cannot use a device's name and whose idea of its
// number is out of date. Nothing depends on it: it is asked for at most a
// second and a half, and without it a device is found by its name, its
// address book or its light. Using it needs signing in, once, with Google,
// Apple or GitHub; reading a record needs only the device's token, which
// is in the vault of everyone the device has let in.
//
// `api` is where this page asks. `device` is the name a device is given,
// which it reaches over HTTPS on HTTP/3, on the same port.
const DEFAULT_LOOKUP = null;
const LOOKUP = (() => {
  const given = ASKED.get("lookup");
  // A test or a trial on this computer may name its own server. A page
  // anywhere else cannot be pointed at another by a link.
  if (given && TRIAL) {
    const url = new URL(given);
    return { api: url.origin, device: url.host };
  }
  return DEFAULT_LOOKUP;
})();
const LOOKUP_WAIT_MS = 1500;

// Tailscale's control server (tailscale.js). A test on this computer may
// name its own, with its key: ?tailscale=http://127.0.0.1:port&tailscaleKey=hex.
const CONTROL = (() => {
  const params = ASKED;
  const given = params.get("tailscale");
  if (given && TRIAL) {
    const url = new URL(given);
    return { host: url.hostname, port: Number(url.port) || 80, key: params.get("tailscaleKey") || "" };
  }
  return BUILT_IN_CONTROL;
})();
const tailscaleOffered = () => /^[0-9a-f]{64}$/.test(CONTROL.key);
const signedIn = () => Boolean(LOOKUP && vault.data?.lookup?.session);

// Which sign-ins the server offers.
async function providers() {
  if (!LOOKUP) return [];
  try {
    return await (await fetch(`${LOOKUP.api}/providers`, { signal: AbortSignal.timeout(3000) })).json();
  } catch {
    return [];
  }
}

// Signs in, in a pop-up the server runs: the session, once it is done.
function session(provider) {
  if (HOST) return HOST.signIn(`${LOOKUP.api}/auth/${provider}?origin=${encodeURIComponent(HOST.origin)}`);
  const popup = window.open(`${LOOKUP.api}/auth/${provider}?origin=${encodeURIComponent(location.origin)}`, "home-secure-sign-in", "width=480,height=640");
  if (!popup) throw new Error("Allow this page to open a window, to sign in.");
  return new Promise((resolve, reject) => {
    const done = ({ origin, data }) => {
      if (origin !== LOOKUP.api || data?.homeSecure !== "session") return;
      removeEventListener("message", done);
      if (!data.session) return reject(new Error("Not signed in."));
      resolve({ session: data.session, provider: data.provider });
    };
    addEventListener("message", done);
  });
}

// Signs in and keeps the session in the vault; then shares the vault.
async function signIn(provider) {
  vault.data.lookup = await session(provider);
  await vault.save();
  await sync.run();
  return vault.data.lookup.provider;
}

// Sharing the vault between a person's browsers, through their account on
// the server. This browser's copy is the one the page works from, online
// or not; in the background it fetches the account's copy, merges it in
// (the list of devices is changes that merge in any order, the passkeys
// are added together), and puts the result back when the account's copy
// lacks something. The server stores what it cannot read and merges
// nothing. An account copy sealed with another key is another vault: it
// is left alone, and said so.
const SYNC_EVERY_MS = 5 * 60 * 1000;
const sync = {
  timer: null,
  running: null,
  // What happened last: "shared", "other" (the account keeps another
  // vault), "signed-out", "offline".
  state: "",
  soon(delay = 1500) {
    if (!signedIn() || !vault.key) return;
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.run(), delay);
  },
  run() {
    // One at a time. Asked again meanwhile, it runs once more after, and
    // the promise given out settles only when that is done too.
    if (this.running) {
      this.again = true;
      return this.running;
    }
    this.running = (async () => {
      do {
        this.again = false;
        await this.once().catch(() => { this.state = "offline"; });
        counters.synced = (counters.synced || 0) + 1;
      } while (this.again);
    })().finally(() => {
      this.running = null;
      clearTimeout(this.timer);
      this.timer = setTimeout(() => this.run(), SYNC_EVERY_MS);
    });
    return this.running;
  },
  async once() {
    if (!signedIn() || !vault.key) return;
    const ask = (init = {}) => fetch(`${LOOKUP.api}/vault`, {
      ...init, signal: AbortSignal.timeout(8000),
      headers: { Authorization: `Bearer ${vault.data.lookup.session}`, "Content-Type": "application/json" },
    });
    const got = await ask();
    if (got.status === 401) { this.state = "signed-out"; return; }
    const replaces = Boolean(storage.getItem(REPLACES));
    let put = got.status === 404 || replaces;
    if (got.ok && !replaces) {
      const record = await got.json();
      let theirs = await vault.read(record);
      if (!theirs) {
        // The vault may have got a new key, there or here.
        const page = await logPage();
        const how = await alone(async () => (await import("./log.js")).hearAccount(page, record));
        leftOut(page, how);
        if (how === "left") { this.state = "left"; return; }
        if (how === "ours") { redraw(); theirs = await vault.read(record); }
        // One from before the key that the vault has now is written over.
        put = how === "ours" && !theirs;
      }
      if (!put && theirs?.identity !== vault.data.identity) { this.state = "other"; return; }
      if (theirs) {
        if (vault.absorb(theirs, record)) {
          await vault.save();
          redraw();
        }
        put = this.lacks(theirs, record);
      }
    }
    if (put) {
      // With what phones that have an earlier key need to go along.
      const body = await alone(async () => {
        const last = vault.data.former?.length || vault.back ? await (await import("./log.js")).forAccount(await logPage()) : {};
        await vault.saving;
        return JSON.stringify({ ...JSON.parse(vault.exportFile()), last });
      });
      const sent = await ask({ method: "PUT", body });
      // The account's copy was written a moment ago: try again shortly.
      if (sent.status === 429) {
        await new Promise((resolve) => setTimeout(resolve, 1100));
        this.again = true;
        return;
      }
      if (!sent.ok) throw new Error(`the server said ${sent.status}`);
      storage.removeItem(REPLACES);
    }
    this.state = "shared";
  },
  // Whether the account's copy lacks something of ours.
  lacks(theirs, record) {
    const theirLocks = new Set((record.locks || []).map((l) => l.credential));
    return JSON.stringify(merge(theirs.changes || [], [])) !== JSON.stringify(vault.data.changes)
      || vault.locks().some((l) => !theirLocks.has(l.credential))
      || Object.keys(vault.data.browsers || {}).some((credential) => !theirs.browsers?.[credential])
      || (vault.data.wifi?.at || 0) > (theirs.wifi?.at || 0)
      || JSON.stringify(fleetsOf(theirs, vault.data)) !== JSON.stringify({ ...(theirs.fleet ? { fleet: theirs.fleet } : {}), ...(theirs.fleets ? { fleets: theirs.fleets } : {}) })
      || union(theirs.facts, vault.data.facts).length > (theirs.facts || []).length
      || Boolean(vault.back && !vault.back.told);
  },
};
addEventListener("online", () => sync.soon(0));
addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") sync.soon(0); });

// What is on screen follows what another browser changed: the list, or the list being
// changed. Not while a row is held or the list is being edited.
function redraw() {
  if (atHome || document.querySelector("#panel .devices:not(.editing):not(.sorting)")) devices();
}

// Sharing the vault through the devices themselves (log.js), which needs no account, no
// server and no internet: while one is open, its cluster is given what this browser has
// that it lacks, and the other way round. It is on by itself wherever a device of the
// cluster has an SD card, and asks nobody anything. `at` is when it last came out even, and stays on
// this browser.
const SHARED_AT = "home-secure/shared-at";
// And when a device last had what brings this person back (recovery.js).
const KEPT_AT = "home-secure/kept-at";
// Devices that have yet to hear of a new backup code, and take the one before.
const OLD_CODE = "home-secure/old-code";
const locally = {
  timer: null,
  connection: null,
  running: null,
  state: "",
  get at() { return Number(storage.getItem(SHARED_AT)) || 0; },
  // A device was opened.
  with(connection) {
    this.connection = connection;
    this.state = "";
    connection.closed.catch(() => {}).finally(() => { if (this.connection === connection) { this.connection = null; clearTimeout(this.timer); } });
    this.soon();
  },
  soon(delay = 1500) {
    // Where nobody has a card, not until a device is opened again.
    if (!this.connection || !vault.key || this.state === "none") return;
    if (this.running) { this.again = true; return; }
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.run(), delay);
  },
  run() {
    this.running ||= (async () => {
      const { connection } = this;
      this.again = false;
      this.state = await alone(() => this.once(connection)).catch((error) => { counters.why = String(error?.message || error); return "lost"; });
      if (this.state === "shared") storage.setItem(SHARED_AT, String(Date.now()));
      // Not in the middle of it: what others have not heard of yet would be of no use to somebody new.
      if (["shared", "none", "full"].includes(this.state)) await this.leave(connection).catch(() => {});
      counters.locally = (counters.locally || 0) + 1;
    })().finally(() => {
      this.running = null;
      this.soon(this.again ? 1500 : SYNC_EVERY_MS);
    });
    return this.running;
  },
  // What brings this person back, should they lose all their phones. After the log, as that may have
  // given the vault another key.
  async leave(connection) {
    const device = connection?.device;
    if (!device || !vault.key || wasLeftOut() || !vault.data.devices.includes(device)) return;
    const { leave, groupOf } = await import("./recovery.js");
    const how = await leave({ vault, sign: await loadModule("hs_fleet.wasm"), status: Status, ask: (request) => connection.ask(request), me: call(OP.identity, vault.identity()) }, device);
    counters.recovery = how;
    // Another of this person's phones has made a new backup code, and with it a new vault.
    if (how === "old") storage.setItem(LEFT, JSON.stringify({ why: "code", by: idOf(device.pairing) }));
    if (how !== "there") return;
    storage.setItem(KEPT_AT, String(Date.now()));
    const told = groupOf(vault, device).map(({ pairing }) => idOf(pairing));
    const rest = oldCode().filter((id) => !told.includes(id));
    if (rest.length) storage.setItem(OLD_CODE, JSON.stringify(rest)); else storage.removeItem(OLD_CODE);
  },
  async once(connection) {
    if (!connection || !vault.key) return "lost";
    const { exchange } = await import("./log.js");
    const page = await logPage((request) => connection.ask(request));
    const how = await exchange(page);
    leftOut(page, how);
    return how;
  },
};
// One thing at a time that may give the vault another key, also of other pages of this browser: they
// share its copy of the log.
let last = Promise.resolve();
const alone = (work) => {
  if (navigator.locks) return navigator.locks.request("home-secure-log", work);
  const done = last.then(work);
  last = done.catch(() => {});
  return done;
};
// What log.js works with.
const logPage = async (ask) => ({
  vault, storage, sign: await loadModule("hs_fleet.wasm"), status: Status, ask,
  take: async (theirs) => {
    if (!vault.absorb(theirs, theirs)) return;
    await vault.save();
    redraw();
  },
});
const leftOut = ({ left }, how) => {
  if (left) storage.setItem(LEFT, JSON.stringify(left));
  // What the log of the vault before says does not change that there is another one.
  else if ((how === "shared" || how === "ours") && wasLeftOut()?.why !== "code") storage.removeItem(LEFT);
};
const wasLeftOut = () => { try { return JSON.parse(storage.getItem(LEFT)); } catch { return null; } };

// The account's vault, for a browser that has none: the record, or null.
async function accountVault(session) {
  const got = await fetch(`${LOOKUP.api}/vault`, { headers: { Authorization: `Bearer ${session}` }, signal: AbortSignal.timeout(8000) });
  if (got.status === 404) return null;
  if (!got.ok) throw new Error("Could not reach your account. Try again in a moment.");
  return got.json();
}

// Claims a record with the server, so that it takes the device's updates.
async function claim(lookup) {
  if (!signedIn() || lookup.server !== LOOKUP.api) return false;
  const keys = call(OP.lookupKeys, unhex(lookup.token));
  try {
    const answer = await fetch(`${LOOKUP.api}/claims`, {
      method: "POST",
      headers: { Authorization: `Bearer ${vault.data.lookup.session}`, "Content-Type": "application/json" },
      body: JSON.stringify({ id: hex(keys.subarray(0, 16)), mac: hex(keys.subarray(16)) }),
      signal: AbortSignal.timeout(3000),
    });
    return answer.ok;
  } catch {
    return false;
  }
}

// A new device's lookup: a token of its own, claimed. Nothing if this page
// is not signed in or the server does not answer.
async function newLookup() {
  if (!signedIn()) return null;
  const lookup = { token: hex(random(16)), server: LOOKUP.api, device: LOOKUP.device };
  return (await claim(lookup)) ? { ...lookup, claimed: true } : null;
}

// Asks the server where a device last said it was, and puts what it says
// at the front of the device's address book.
async function lookUp(device) {
  const lookup = device.lookup;
  if (!lookup) return;
  const token = unhex(lookup.token);
  const id = hex(call(OP.lookupKeys, token).subarray(0, 16));
  let record;
  try {
    const answer = await fetch(`${lookup.server}/r/${id}`, { cache: "no-store", signal: AbortSignal.timeout(LOOKUP_WAIT_MS) });
    if (!answer.ok) return;
    record = new Uint8Array(await answer.arrayBuffer());
  } catch {
    return;
  }
  let opened;
  try { opened = call(OP.lookupOpen, token, record); } catch { return; }
  const counter = new DataView(opened.buffer, opened.byteOffset).getBigUint64(0);
  // Older than what is known already: an answer from a cache.
  if (counter <= BigInt(lookup.seen || 0)) return;
  lookup.seen = counter.toString();
  const told = reportedAddresses(addressList(opened.subarray(8)));
  device.addresses = [...told, ...addresses(device).filter((known) => !told.some((t) => sameAddress(t, known)))].slice(0, MAX_ADDRESSES);
  for (const old of ["ipv4", "port", "via"]) delete device[old];
  counters.lookedUp = told.map(({ host, port }) => `${host}:${port}`).join(" ");
}

// Once connected: give the device this app's roots, if it has older ones,
// can use them, and this phone is its owner's. It checks its lookup server's certificate against
// them; a device built without that answers that it cannot.
async function giveRoots(connection) {
  // A test on this computer may give its own (with a server of its own).
  const test = ASKED.get("roots");
  const roots = unhex(test && TRIAL ? test : ROOTS);
  const version = new DataView(roots.buffer, roots.byteOffset).getUint32(0);
  const has = await connection.ask({ roots: {} });
  if (has.status !== Status.OK || has.rootsVersion >= version) return;
  // Only the device's owner may give them; anyone else is told so.
  const given = await connection.ask({ setRoots: roots });
  if (given.status === Status.OK) counters.rootsGiven = version;
}

// Once connected: share the device's lookup. If the device has one this
// vault does not know, it is learned (someone else set the device up). If
// this page is signed in, the record is claimed for this account too; and
// if the device has none and this is its owner, it is given one.
async function linkLookup(device, connection) {
  const { status, lookup } = await connection.ask({ lookup: {} });
  if (status !== Status.OK) return false;
  let changed = false;
  const has = lookup.server ? { token: hex(lookup.token), device: lookup.server } : null;
  if (has && has.token !== device.lookup?.token) {
    const server = LOOKUP?.device === has.device ? LOOKUP.api : null;
    if (!server) return false;
    device.lookup = { token: has.token, server, device: has.device };
    changed = true;
  }
  if (!has) {
    if (!signedIn()) return false;
    device.lookup = await newLookup();
    if (!device.lookup) return false;
    changed = true;
  }
  if (!device.lookup.claimed && (await claim(device.lookup))) {
    device.lookup.claimed = true;
    changed = true;
  }
  // The device is told again after a claim, which makes it send where it
  // is at once. Only its owner may; for anyone else it is refused, and the
  // device sends its next update when its address changes.
  if (changed && device.lookup.claimed) {
    await connection.ask({ setLookup: { token: unhex(device.lookup.token), server: device.lookup.device } }).catch(() => {});
  }
  return changed;
}

// The address book: the ways this page knows to reach a device, the one
// to try first first. That is wherever it was reached last, and after it
// wherever the device itself says it is, which it is asked every time it
// is connected to. A device has a number on its network that the router
// may change and a name that some phones cannot look up; in time it will
// have others. The book lives in the vault with everything else.
//
// An address is only somewhere to try: nothing but the device whose QR
// code was scanned can complete a connection there. But trying is not
// free (see `seek`), so the book holds nothing the device has stopped
// saying, and its entries are tried one at a time.

const MAX_ADDRESSES = 8;
const sameAddress = (a, b) => a.host === b.host && a.port === b.port;
// An address on a Tailscale network: its number (100.64.0.0/10) or its
// MagicDNS name. It works wherever this phone has Tailscale on, at home
// and away.
const isTailnet = ({ host }) => {
  const number = /^100\.(\d+)\.\d+\.\d+$/.exec(host);
  return number ? (Number(number[1]) & 0xc0) === 64 : /\.ts\.net$/.test(host);
};
// A name on the home network, as against a number.
const isName = (address) => /[a-z]/i.test(address.host) && !address.host.startsWith("[") && !isTailnet(address);

// Whether this phone can look devices' names up. Some cannot (an Android
// phone with a VPN on never can), and nothing says so beforehand: it is
// learned. A name that works where a device is known to be is "yes", for
// good. A name that fails where a device is known to be, because a number
// then reaches it, is "no", for a week: long enough not to keep paying for
// attempts that fail, and not so long that switching a VPN off is never
// noticed. It is a fact about this browser, not about the person, so it is
// kept beside the vault and not in it.
const NAMES = "home-secure/names/v1";
const WEEK_MS = 7 * 24 * 3600 * 1000;
const names = {
  // true, false, or undefined for not known.
  get works() {
    try {
      const { works, at } = JSON.parse(storage.getItem(NAMES));
      return works || Date.now() - at < WEEK_MS ? works : undefined;
    } catch {
      return undefined;
    }
  },
  learn(works) {
    if (this.works !== works) storage.setItem(NAMES, JSON.stringify({ works, at: Date.now() }));
  },
  // The device whose name was tried, and failed, at a time it was known
  // to be on the network: its light was green. If a number reaches it
  // next, names do not work here.
  failedFor: null,
};

// Whether this phone reaches devices through Tailscale: learned the same
// way. Yes once a tailnet address has worked, for good; no for a day when
// one failed and a home address worked (Tailscale is off on this phone, or
// it is at home with Tailscale switched off), so that it is not paid for
// on every connection; not known before either.
const TAILNET = "home-secure/tailnet/v1";
const DAY_MS = 24 * 3600 * 1000;
const tailnet = {
  get works() {
    try {
      const { works, at } = JSON.parse(storage.getItem(TAILNET));
      return works || Date.now() - at < DAY_MS ? works : undefined;
    } catch {
      return undefined;
    }
  },
  learn(works) {
    if (this.works !== works) storage.setItem(TAILNET, JSON.stringify({ works, at: Date.now() }));
  },
};

// The order to try a device's addresses in. The owner's rule: the name
// first, wherever names work, because a name is right when a number has
// gone stale. Where they do not work, numbers first and names last, as a
// last resort that costs one attempt. Where it is not known yet, the book's
// own order: whatever worked last.
//
// Tailscale's addresses work at home and away alike, so a phone that
// reaches the tailnet tries them first; any other phone tries them last,
// for when it is away. Its number before its name: it does not go stale.
function inOrder(device) {
  const everything = addresses(device);
  const named = (address) => (/[a-z]/i.test(address.host) ? 1 : 0);
  const away = everything.filter(isTailnet).sort((a, b) => named(a) - named(b));
  const book = everything.filter((address) => !isTailnet(address));
  // A name that has just failed for this very device counts as "no" for
  // it, whatever is believed of names in general.
  const works = names.failedFor === device.pairing ? false : names.works;
  let home = book;
  if (works !== undefined) {
    const named = book.filter(isName);
    const numbered = book.filter((address) => !isName(address));
    home = works ? [...named, ...numbered] : [...numbered, ...named];
  }
  return tailnet.works ? [...away, ...home] : [...home, ...away];
}

// Whether a device is on its owner's tailnet, as far as this phone knows:
// it has said it has an address there.
const onTailnet = (device) => addresses(device).some(isTailnet);

function addresses(device) {
  if (device.addresses) return device.addresses;
  // Before it has a book: a device being set up, or one from before there
  // were books. Its number on the network when that is known, and its name.
  const known = [device.ipv4, `${device.name}.local`].filter(Boolean);
  return [...new Set([device.via, ...known].filter((host) => known.includes(host)))]
    .map((host) => ({ host, port: device.port }));
}

// Puts the address a device was just reached at first in its book.
function reachedAt(device, address) {
  device.addresses = [address, ...addresses(device).filter((known) => !sameAddress(known, address))];
  for (const old of ["ipv4", "port", "via"]) delete device[old];
}

// What a device says its addresses are (docs/protocols/app.md), leaving
// out any kind this page does not know and anything that is not what its
// kind says it is.
function reportedAddresses({ address }) {
  const out = [];
  for (const { port, name, ipv4, ipv6 } of address) {
    if (!port || port > 65535) continue;
    if (name && /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(name)) out.push({ host: name, port });
    if (ipv4?.length === 4) out.push({ host: ipv4.join("."), port });
    if (ipv6?.length === 16) {
      const groups = Array.from({ length: 8 }, (_, i) => ((ipv6[2 * i] << 8) | ipv6[2 * i + 1]).toString(16));
      out.push({ host: `[${groups.join(":")}]`, port });
    }
  }
  return out;
}

// The same from the form that a lookup record has them in
// (docs/protocols/lookup.md), as had the answers of older devices.
function addressList(bytes) {
  const address = [], kinds = { 1: "name", 2: "ipv4", 3: "ipv6" };
  for (let at = 0; at + 4 <= bytes.length;) {
    const [kind, high, low, length] = bytes.subarray(at);
    const host = bytes.slice(at + 4, at + 4 + length);
    at += 4 + length;
    if (host.length === length && kinds[kind]) address.push({ port: (high << 8) | low, [kinds[kind]]: kind === 1 ? text.decode(host) : host });
  }
  return { address };
}

// After a connection the book is the address that worked, then what the
// device said. What it no longer says is forgotten: it knows where it is,
// and every address that fails costs time. A device that says nothing (one
// too old to be asked) keeps the book it has. Returns whether the book
// changed.
function rememberAddresses(device, told) {
  const before = JSON.stringify(device.addresses);
  if (told.length) {
    const [worked] = device.addresses;
    device.addresses = [worked, ...told.filter((address) => !sameAddress(address, worked))].slice(0, MAX_ADDRESSES);
  }
  return JSON.stringify(device.addresses) !== before;
}

// Another device has heard from it there. Its other numbers on the network are out of date.
function foundAt(device, address) {
  const book = addresses(device);
  if (book.some((known) => sameAddress(known, address))) return false;
  const stays = ({ host }) => isTailnet(address) || isTailnet({ host }) || !/^[\d.]+$/.test(host);
  device.addresses = [address, ...book.filter(stays)].slice(0, MAX_ADDRESSES);
  for (const old of ["ipv4", "port", "via"]) delete device[old];
  return true;
}

// What is seen to after connecting, and when it is done.
const settled = new WeakMap();
// The connections of this page to this person's devices, and when it last reached each.
const openTo = new Map(), reachedLast = new Map();

// Asks another device of the fleet where this one is (where.js). Those that are connected
// already first, then those that were reached last, then those of the same group.
async function askOthers(device) {
  if (!device.fleet || !device.cell || !vault.data?.devices.includes(device)) return null;
  const others = vault.data.devices.filter((one) => one !== device && one.fleet === device.fleet);
  if (!others.length) return null;
  const rank = (one) => [openTo.has(one) ? 1 : 0, reachedLast.get(one) || 0, one.cell === device.cell ? 1 : 0];
  const order = (a, b) => { const [x, y] = [rank(a), rank(b)], at = x.findIndex((n, i) => n !== y[i]); return at < 0 ? 0 : y[at] - x[at]; };
  const { find } = await import("./where.js");
  const page = {
    sign: await loadModule("hs_fleet.wasm"),
    others: others.sort(order),
    async reach(other, run) {
      if (openTo.has(other)) return run(openTo.get(other));
      // Only where it is likeliest to be.
      const transport = dial(other, inOrder(other)[0]);
      await transport.ready;
      // To ask this and leave: with its identity named, nothing else is seen to.
      const there = await connect(other, () => {}, transport, await loadModule(), vault.identity());
      try { return await run(there); } finally { there.close(); }
    },
  };
  const address = await find(page, device, addresses(device));
  if (address) counters.askedOthers = (counters.askedOthers || 0) + 1;
  return address;
}

// Starts a WebTransport session to one address, with the device's
// certificate pinned by hash.
function dial(device, { host, port }) {
  counters.dials = (counters.dials || 0) + 1;
  const hashes = call(OP.certificateHashes, u64(Math.floor(Date.now() / 1000)), utf8.encode(device.pairing));
  const serverCertificateHashes = [0, 32, 64].map((at) => ({ algorithm: "sha-256", value: hashes.slice(at, at + 32) }));
  const transport = new WebTransport(`https://${host}:${port}/`, { serverCertificateHashes });
  transport.closed.catch(() => {});
  return transport;
}

// Opens a WebTransport session to the device: one address at a time, the
// likeliest first. (Trying them all at once would be quicker, and every
// one that lost the race would count against the page as a failure.)
async function reach(device) {
  await lookUp(device);
  let nameFailed = false;
  let tailnetFailed = false;
  counters.tried = [];
  const [likeliest, ...others] = inOrder(device);
  const ASK = {};
  for (let address of [likeliest, ...(ownWifi.joined(device) ? [null] : []), ...others, ASK]) {
    // It is at none of them: another device may know where it went.
    if (address === ASK && !(address = await askOthers(device).catch(() => null))) break;
    // A phone that has been on the device's own Wi-Fi joins it again by itself when
    // there is no other.
    if (!address) {
      const transport = await ownWifi.dial(device).catch(() => null);
      if (transport) return transport;
      continue;
    }
    try {
      counters.tried.push(address.host);
      const transport = dial(device, address);
      await transport.ready;
      reachedAt(device, address);
      // The device is there. If it answered to its name, names work on
      // this phone; if its name was tried first and only a number found
      // it, they do not. The same for Tailscale.
      if (isTailnet(address)) tailnet.learn(true);
      else if (tailnetFailed) tailnet.learn(false);
      if (isName(address)) names.learn(true);
      else if (nameFailed && !isTailnet(address)) names.learn(false);
      return transport;
    } catch {
      nameFailed ||= isName(address);
      tailnetFailed ||= isTailnet(address);
    }
  }
  throw Object.assign(new Error(`Could not reach ${device.name}. Is this phone on the same network?`), { unreachable: true });
}

// The Wi-Fi network a device makes while its owner's is gone
// (docs/protocols/nearby.md#a-wi-fi-network-of-its-own). The vault keeps its name and
// password from the last time the device was reached (`device.wifi`): when it is
// needed it is too late to ask. That this phone has joined one is a fact about this
// browser, and kept beside the vault.
const OWN_WIFI = "home-secure/own-wifi/v1";
const ownWifi = {
  seen() {
    try { return JSON.parse(storage.getItem(OWN_WIFI)) || []; } catch { return []; }
  },
  joined(device) { return Boolean(device.wifi) && this.seen().includes(device.wifi.name); },
  // Opens a session over it. It is no address for the book: every device has the
  // same one there.
  async dial(device) {
    const { onItsWifi } = await import("./nearby.js");
    const { host, port } = onItsWifi();
    counters.tried?.push(host);
    const transport = dial(device, { host, port });
    await transport.ready;
    if (!this.joined(device)) storage.setItem(OWN_WIFI, JSON.stringify([...this.seen(), device.wifi.name].slice(-32)));
    return Object.assign(transport, { straight: true });
  },
  // What the device says of it now. Whether that is news.
  learn(device, told) {
    const wifi = told?.on ? { name: told.name, password: told.password } : undefined;
    if (JSON.stringify(wifi) === JSON.stringify(device.wifi)) return false;
    if (wifi) device.wifi = wifi; else delete device.wifi;
    return true;
  },
};

// The most requests under way at once. The device lets a page have four, and
// takes a moment to notice that one is over.
const AT_ONCE = 3;

// Opens a stream. Chrome waits until the device allows one more; Safari fails
// at once, so this waits and asks again. Nothing has been sent by then, so
// asking again does nothing twice.
async function openStream(transport) {
  let over = false;
  transport.closed.catch(() => {}).finally(() => { over = true; });
  const from = performance.now();
  for (let wait = 30; ; wait = Math.min(wait * 2, 500)) {
    try { return await transport.createBidirectionalStream(); } catch (error) {
      counters.refusedStreams = (counters.refusedStreams || 0) + 1;
      if (over) throw new Error("The connection was lost");
      if (performance.now() - from > 10000) throw error;
      await new Promise((resolve) => setTimeout(resolve, wait));
    }
  }
}

// Sends all there is to say on a stream. Whether it arrived is for the answer to
// tell: a device that has heard enough may be done with the stream before this
// side of it is closed, and Safari calls that an error.
function sayAll(stream, bytes) {
  const writer = stream.writable.getWriter();
  writer.write(bytes).catch(() => {});
  writer.close().catch(() => {});
}

// What went wrong, and at what, for somebody who reads it out to us.
const at = (doing, error) => new Error(`${doing} failed (${error?.message || error})`);

// `transport` is a session that is already open, when finding the device
// was how its setup was confirmed. It was found at the first place looked.
// `identity`: as somebody else than this person, once, to be let in (people.js).
async function connect(device, onEvent, transport, module = call, identity = null, isOpened = module === call) {
  const own = !identity;
  identity ||= vault.identity();
  const call = module;
  if (transport && !transport.straight) {
    const [address] = inOrder(device);
    reachedAt(device, address);
    // Found by a number, a moment after its name failed while its light
    // was green: names do not work on this phone.
    if (!isName(address) && names.failedFor === device.pairing) names.learn(false);
    names.failedFor = null;
  }
  transport ||= await reach(device);
  const pairing = utf8.encode(device.pairing);

  // The device's identity key: fetched once, checked against the pairing
  // code's fingerprint, then kept.
  if (!device.key) {
    const stream = await openStream(transport);
    sayAll(stream, new Uint8Array([2]));
    const key = await readExactly(stream.readable.getReader(), IDENTITY_KEY_LEN);
    call(OP.identityCheck, key, pairing);
    device.key = base64.encode(key);
    if (vault.data) await vault.save();
  }

  // The handshake. After it, the device knows who this is and this page
  // knows the device is the one whose QR code was scanned.
  try {
    const stream = await openStream(transport);
    const writer = stream.writable.getWriter();
    const reader = stream.readable.getReader();
    await writer.write(concat(new Uint8Array([0]), call(OP.hello, random(32), identity, base64.decode(device.key))));
    await writer.write(call(OP.finish, await readExactly(reader, DEVICE_REPLY_LEN)));
    writer.close().catch(() => {});
    // The device closes its side once it has checked the finish.
    if (!(await reader.read()).done) throw new Error("Unexpected data after the handshake");
  } catch {
    // The device is there and will not talk to this phone: it has an
    // owner, and this is not one of the people it knows.
    try { transport.close(); } catch {}
    throw Object.assign(new Error(device.shared ? `${device.name} did not let you in. Ask ${device.shared} whether you may still use it.`
      : `${device.name} is on the network, but did not let this phone in. It may already belong to someone else.`), { refused: true });
  }

  // Events from the device arrive as datagrams.
  (async () => {
    const datagrams = transport.datagrams?.readable?.getReader();
    if (!datagrams) return;
    for (;;) {
      const { value, done } = await datagrams.read();
      if (done) return;
      // A piece of a picture (watch.js), which is encrypted on its own.
      if (value[0] === 0x50) { connection.onPiece?.(value); continue; }
      try { onEvent(call(OP.datagramOpen, value)); } catch { /* not ours, or a repeat */ }
    }
  })().catch(() => {});

  // Browsers differ: Chrome has `datagrams.writable`; the current
  // specification, and Safari, have `datagrams.createWritable()` instead.
  // Made when first needed, so that a browser with neither can still use
  // the device; only its datagrams (pings) are lost.
  let datagramWriter;
  const writeDatagram = (bytes) => {
    if (!datagramWriter) {
      const datagrams = transport.datagrams;
      const writable = typeof datagrams?.createWritable === "function" ? datagrams.createWritable() : datagrams?.writable;
      if (!writable) return Promise.resolve();
      datagramWriter = writable.getWriter();
    }
    return datagramWriter.write(bytes);
  };
  let underWay = 0;
  const waiting = [];
  let older = null;
  const connection = {
    closed: transport.closed,
    device,
    // What is to be done with pieces of pictures, and room for as many as come at once.
    onPiece: null,
    makeRoom: () => { try { transport.datagrams.incomingHighWaterMark = 2000; } catch { /* It has what it has. */ } },
    close: () => { call(OP.reset); transport.close(); },
    sendDatagram: (content) => writeDatagram(call(OP.datagramSeal, content)),

    // Asks what a Request of proto/app.proto says, and gives back the Answer.
    async ask(request) {
      const send = (bytes) => this.request(bytes);
      if (!older) {
        const reply = await send(encode(Request, request));
        // That is no message: the device is from before there were any.
        if (reply.length !== 1 || reply[0] !== 1) return decode(Answer, reply);
        older = await import("./older.js");
      }
      return older.ask(send, request, addressList);
    },

    // One request, one response, in turn.
    async request(content) {
      if (underWay >= AT_ONCE) await new Promise((resolve) => waiting.push(resolve));
      else underWay += 1;
      try { return await this.onStream(content); } finally {
        // Whoever waited longest takes this one's place.
        if (waiting.length) waiting.shift()(); else underWay -= 1;
      }
    },

    // On a stream of its own.
    async onStream(content) {
      const stream = await openStream(transport).catch((error) => { throw at("Asking", error); });
      const opened = call(OP.streamOpen);
      const handle = opened.slice(0, 4);
      const parts = [opened.slice(4)];
      for (let at = 0; at === 0 || at < content.length; at += MAX_RECORD) {
        const last = at + MAX_RECORD >= content.length;
        parts.push(call(OP.streamSeal, handle, new Uint8Array([last ? 1 : 0]), content.slice(at, at + MAX_RECORD)));
      }
      sayAll(stream, concat(...parts));

      const reader = stream.readable.getReader();
      const response = [];
      for (;;) {
        const { value, done } = await reader.read().catch((error) => { throw at("Hearing the answer", error); });
        if (done) break;
        const records = call(OP.streamReceive, handle, value);
        for (let at = 0; at < records.length;) {
          const length = new DataView(records.buffer, at + 1, 4).getUint32(0);
          response.push(records.slice(at + 5, at + 5 + length));
          at += 5 + length;
        }
      }
      // Throws if the device's final record never came: the response was
      // cut short by someone in between.
      call(OP.streamEnd, handle);
      return concat(...response);
    },
  };

  if (!own) return connection;
  openTo.set(device, connection);
  reachedLast.set(device, Date.now());
  transport.closed.catch(() => {}).finally(() => { if (openTo.get(device) === connection) openTo.delete(device); });
  // Where the device says it can be found, for next time. Nothing waits
  // for the answer.
  settled.set(connection, connection.ask({ addresses: {} }).then(async ({ addresses: told }) => {
    const moved = rememberAddresses(device, told ? reportedAddresses(told) : []);
    const wifi = await connection.ask({ ownWifi: {} }).then((answer) => ownWifi.learn(device, answer.ownWifi), () => false);
    const linked = await linkLookup(device, connection).catch(() => false);
    await giveRoots(connection).catch(() => {});
    const others = device.cell ? vault.data.devices.filter((one) => one !== device && one.fleet === device.fleet && one.cell === device.cell) : [];
    let found = false;
    if (others.length) {
      const sign = await loadModule("hs_fleet.wasm");
      await import("./where.js").then(({ hear }) => hear({ sign, found: (one, address) => { if (foundAt(one, address)) found = true; } }, connection, others)).catch(() => {});
      if (found) counters.heardOf = (counters.heardOf || 0) + 1;
    }
    if ((moved || wifi || linked || found) && vault.data.devices.includes(device)) await vault.save();
    // What it has to say about who may do what, and the other way round.
    if (vault.data.devices.includes(device)) await people((it, page) => it.keepUp({ ...page, opened: isOpened }, device, connection)).catch(() => {});
    const [{ host, port }] = device.addresses;
    Object.assign(counters, { reachedAt: `${host}:${port}`, addresses: device.addresses.length, linked: Boolean(device.lookup?.claimed) });
  }).catch(() => {}));
  return connection;
}

// Whoever has a link or a code that somebody has given them: they have no devices of their
// own here, or it has nothing to do with those.
async function visitor(pass, message = "") {
  const again = (words) => visitor(pass, words);
  await (await import("./passes.js")).visit({
    $, show, say, stage, random,
    signer: await loadModule("hs_fleet.wasm"),
    open: async (device, guest) => open(device, undefined, undefined, pass.title, guest, again),
    reachAs: async (device, seed, run) => {
      const there = await connect(device, () => {}, undefined, await loadModule(), seed);
      try { return await run(there); } finally { there.close(); }
    },
  }, pass);
  if (message) say(message, true);
}

// Runs something of people.js: who else may use this person's devices.
async function people(use) {
  const it = await import("./people.js");
  const sign = await loadModule("hs_fleet.wasm");
  const page = {
    vault, $, show, say, stage, whole, random, concat, hex, utf8, base64, sign: async () => sign, signer: sign,
    identityOf: (seed) => call(OP.identity, seed),
    reach: async (other, run) => {
      const there = await connect(other, () => {}, undefined, await loadModule());
      try { return await run(there); } finally { there.close(); }
    },
    reachAs: async (other, seed, run) => {
      const there = await connect(other, () => {}, undefined, await loadModule(), seed);
      try { return await run(there); } finally { there.close(); }
    },
    link: (hash) => {
      const url = new URL(ADDRESS);
      url.search = TRIAL ? `?${ASKED}` : "";
      url.hash = hash;
      return (counters.meetLink = url.href);
    },
    draw: async (link) => (await import("./join.js")).qr(await loadModule("hs_join.wasm"), page.link(link)),
    back: () => settings(),
    done: (message) => devices(message),
  };
  return use(it, page);
}

// ------------------------------------------------------- the device's app
//
// The device says which app it serves (by hash). The app is fetched from
// the device once, checked against the hash, kept, and run in a sandboxed
// frame whose only way out is to send requests through this page.

const counters = { appDownloads: 0 };

async function cachedApp(hash) {
  try {
    if (HOST) return await HOST.shelf.get("apps", hash);
    const hit = await (await caches.open("home-secure-apps")).match(`/app/${hash}`);
    return hit ? new Uint8Array(await hit.arrayBuffer()) : null;
  } catch { return null; }
}

async function deviceApp(connection) {
  const { info } = await connection.ask({ info: {} });
  if (!info) throw new Error("The device refused");
  const hash = hex(info.appHash);
  let app = await cachedApp(hash);
  if (!app) {
    ({ app } = await connection.ask({ app: {} }));
    if (!app) throw new Error("The device refused");
    counters.appDownloads += 1;
    if (hex(new Uint8Array(await crypto.subtle.digest("SHA-256", app))) !== hash) {
      throw new Error("The device's app does not match what it announced");
    }
    try {
      if (HOST) await HOST.shelf.put("apps", hash, app);
      else await (await caches.open("home-secure-apps")).put(`/app/${hash}`, new Response(app));
    } catch {}
  }
  return { html: text.decode(app), name: info.name };
}

// What an app's device can work together with: others whose app says the same.
const kindOf = (html) => /<meta name="home-secure-group" content="([\w-]{1,40})">/.exec(html)?.[1] || "";
// Whether they do from the start, and not only once somebody has said so.
const fromTheStart = (html) => /<meta name="home-secure-together" content="from-the-start">/.test(html);
// What groups.js needs to know.
const groupPage = (device, connection, kind) => ({
  device, connection, kind, $, show, say, concat, random, base64, hex, utf8, lost: connection.closed,
  vault, sign: () => loadModule("hs_fleet.wasm"),
  // Another device, for a moment, beside the one that is open.
  reach: async (other, use) => {
    const there = await connect(other, () => {}, undefined, await loadModule());
    try { return await use(there, kindOf((await deviceApp(there)).html)); } finally { there.close(); }
  },
});

// Shows, in place of the app, which devices work together (groups.js), or which camera
// looks at what this one does: `camera` is that screen's question then.
async function share(device, connection, html, frame, camera = null) {
  if (!kindOf(html)) throw new Error("This device's app does not work together with others");
  const groups = await import("./groups.js");
  frame.hidden = true;
  $("shell").hidden = false;
  try {
    const page = groupPage(device, connection, kindOf(html));
    return camera ? await groups.camera(page, camera) : await groups.choose(page);
  } finally {
    say("");
    frame.hidden = false;
    $("shell").hidden = true;
  }
}

// `connected` runs once the device has let this phone in and before its
// app takes the screen.
let opened = null;
// `guest`: somebody who has a link (passes.js): the `seed` of that identity, how to go on
// `elsewhere`, and the camera (`eye`) in the link, both by the start of a device's identity. `after`: what they see then.
async function open(device, transport, connected = async () => {}, title = device.name, guest = null, after = null) {
  say(`Connecting to ${device.name}…`);
  // A frame of its own each time: Chrome draws nothing in one that has been hidden
  // and is given another page.
  const frame = $("app").cloneNode();
  $("app").replaceWith(frame);
  const toApp = (message) => frame.contentWindow?.postMessage({ homeSecure: 1, ...message }, "*");
  const connection = await connect(device, (event) => toApp({ event }), transport, guest ? await loadModule() : call, guest?.seed);
  await connected(connection);
  const { html, name } = await deviceApp(connection);
  // Known from now on, so that only devices like it are offered beside others.
  const kind = kindOf(html) || "none";
  if (device.kind !== kind) {
    device.kind = kind;
    if (vault.data?.devices.includes(device)) vault.save().catch(() => {});
  }

  const over = new AbortController();
  let watching = null;
  // What another device's camera sees, over a connection of its own (docs/protocols/pictures.md).
  let seeing = null;
  const shown = (picture, number, kind) => frame.contentWindow?.postMessage({ homeSecure: 1, shown: picture, number, kind }, "*", [picture]);
  const unsee = () => { seeing?.then((there) => { there?.watcher.drop(); there?.close(); }).catch(() => {}); seeing = null; };
  async function see(id) {
    if (!id) { unsee(); return true; }
    const camera = guest ? guest.eye(id) : vault.data.devices.find((d) => d.helps === id && d.cell === device.cell);
    if (!camera) throw new Error(guest ? "The camera is not in this link" : "This phone does not know that camera. Open it here once: its owner can let you in");
    unsee();
    const mine = seeing = (async () => {
      const there = await connect(camera, () => {}, undefined, await loadModule(), guest?.seed);
      const { watcher } = await import("./watch.js");
      if (seeing !== mine) { there.close(); return null; }
      there.closed.catch(() => {}).finally(() => { if (seeing === mine) { unsee(); toApp({ unseen: true }); } });
      return Object.assign(there, { watcher: watcher(there, shown) });
    })();
    try {
      const there = await mine;
      return there ? await there.watcher.watch(true) : false;
    } catch (error) {
      if (seeing === mine) unsee();
      throw error.unreachable ? new Error(`${camera.name} cannot be reached`) : error;
    }
  }
  addEventListener("message", async (e) => {
    if (e.source !== frame.contentWindow || e.data?.homeSecure !== 1) return;
    if (e.data.saw) (seeing ? seeing.then((there) => there?.watcher.saw()).catch(() => {}) : watching?.saw(e.data.saw));
    if (!e.data.id) return;
    try {
      if (guest && (e.data.share || e.data.camera || e.data.give)) throw new Error("That is up to whoever let you in");
      // What somebody may watch goes on, on another device that they were let see.
      if (e.data.go) {
        const next = guest?.elsewhere(String(e.data.go));
        toApp({ id: e.data.id, response: Boolean(next) });
        if (next) { after = () => next(); connection.close(); }
        return;
      }
      // Somebody is to be let watch one thing that the app shows, or whatever it says.
      if (e.data.give) {
        const { name, thing, may } = e.data.give;
        frame.hidden = true;
        $("shell").hidden = false;
        try {
          await people(async (_, page) => (await import("./passes.js")).giveThing(page, device, { name: String(name), thing: new Uint8Array(thing), may: [...may].map(String) }));
        } finally { say(""); frame.hidden = false; $("shell").hidden = true; }
        return toApp({ id: e.data.id, response: new Uint8Array() });
      }
      // The app asks for the screen on which its owner says which devices work
      // together. The page draws it, and the app learns only that it is over.
      if (e.data.share) {
        await share(device, connection, html, frame);
        return toApp({ id: e.data.id, response: new Uint8Array() });
      }
      // Which camera looks at what the device does. The app learns what its device is
      // to call it, and its name.
      if (e.data.camera) {
        const { of, now } = e.data.camera;
        const id = await share(device, connection, html, frame, { of: String(of || device.name), now: String(now || "") });
        const name = id && vault.data.devices.find((d) => d.helps === id)?.name;
        return toApp({ id: e.data.id, response: id === null ? null : { id, name: name || "" } });
      }
      if ("see" in e.data) return toApp({ id: e.data.id, response: await see(e.data.see) });
      // What a frame without storage or printing cannot do by itself (lend.js).
      if (e.data.kept || e.data.keep || e.data.picture) {
        const lend = await import("./lend.js");
        const { kept, keep, picture } = e.data;
        const response = kept ? await lend.kept(kept) : keep ? await lend.keep(new Uint8Array(keep)) : await lend.picture({ ...e.data, picture: new Uint8Array(picture) });
        return toApp({ id: e.data.id, response: response ?? null });
      }
      // To be shown what the device's camera sees, or no longer (watch.js).
      if ("watch" in e.data) {
        watching ||= (await import("./watch.js")).watcher(connection, shown);
        return toApp({ id: e.data.id, response: await watching.watch(!!e.data.watch) });
      }
      toApp({ id: e.data.id, response: await connection.request(new Uint8Array(e.data.request)) });
    } catch (error) {
      toApp({ id: e.data.id, error: String(error.message || error) });
    }
  }, { signal: over.signal });
  frame.addEventListener("load", () => toApp({ name: name || device.name, tongue: tongue.code ?? undefined }), { once: true });
  frame.hidden = false;
  $("shell").hidden = true;
  frame.srcdoc = await tongue.within(html, name || device.name);
  HOST?.device(tongue.text(title));
  const close = (message) => {
    if (over.signal.aborted) return;
    over.abort();
    unsee();
    opened = null;
    frame.hidden = true;
    // What ran in it stops.
    const empty = frame.cloneNode();
    empty.removeAttribute("srcdoc");
    frame.replaceWith(empty);
    $("shell").hidden = false;
    if (after) after(message); else devices(message, false, Boolean(message));
  };
  // Left by the person, in the app, which has a way back above the device's screen.
  opened = { leave: () => { close(""); connection.close(); } };
  if (!guest) locally.with(connection);
  // Once it is in its fleet (people.js).
  if (!guest && fromTheStart(html)) {
    settled.get(connection)?.then(() => import("./groups.js")).then(({ together }) => together(groupPage(device, connection, kind)))
      .then((joined) => { if (joined) counters.together = (counters.together || 0) + 1; }).catch(() => {});
  }
  connection.closed.catch(() => {}).finally(() => close(`Lost the connection to ${device.name}.`));
}

// -------------------------------------------------------------------- UI
//
// One screen at a time: a heading, a sentence, what is asked for, and the
// action at the bottom. Setting up for the first time is three of them
// (lock, backup code, connect), counted off by the bars at the top.

// What people call their things is the same in every language.
function called() {
  const all = new Set();
  const look = (at) => {
    if (!at || typeof at !== "object" || ArrayBuffer.isView(at)) return;
    for (const [key, is] of Object.entries(at)) { if (typeof is !== "string") look(is); else if (/^(name|network|called|title|who)$/.test(key)) all.add(is); }
  };
  look(vault.data);
  if (vault.data && vault.wifi) all.add(vault.wifi.network);
  return all;
}
const tongue = tongues({ storage, names: called });

// The app's own list is what is on screen.
let atHome = false;

function say(message, isError = false) {
  $("status").textContent = message;
  $("status").classList.toggle("error", isError);
}

// A field for something secret, with a way to see what was typed.
const secret = (id, autocomplete) => `<div class="field">
  <input id="${id}" type="password" autocomplete="${autocomplete}" autocapitalize="none" spellcheck="false">
  <button type="button" data-reveal>Show</button></div>`;

// Sound in the air: rings leaving the middle while the request plays and
// the outer ring fills, rings coming back while the device answers, a tick
// when it has. At rest it is the mark on the screens that open and close the
// flow. The drawing is in the page's style sheet.
const stage = (phase) => `<div class="stage" id="stage" data-phase="${phase}"><svg viewBox="0 0 200 200" aria-hidden="true">
  <circle class="ring" cx="100" cy="100" r="38"/><circle class="ring" cx="100" cy="100" r="38"/><circle class="ring" cx="100" cy="100" r="38"/>
  <circle class="track" cx="100" cy="100" r="60"/><circle class="played" cx="100" cy="100" r="60"/>
  <circle class="middle" cx="100" cy="100" r="38"/><path class="tick" d="M83 101l12 12 23-25"/></svg></div>`;

// Puts a device's name in `element`, kept on one line where it fits:
// "greenhouse-1" does not break at its hyphen (index.html, .whole).
const whole = (element, name) => {
  const span = document.createElement("span");
  span.className = "whole";
  span.translate = false;
  span.textContent = name;
  element.replaceChildren(span);
};

// Shows a screen. `handlers` are its buttons, by id; `step` is which of the
// three steps of setting up it is, if it is one.
function show(html, handlers = {}, step = 0) {
  atHome = false;
  // The app puts a way out above a screen that has none of its own.
  HOST?.screen(["back", "done", "others", "cancel", "later", "stopEye"].some((id) => id in handlers));
  // Only the list of devices shows the gear.
  $("settings").hidden = true;
  const screen = document.createElement("section");
  screen.className = "step";
  screen.innerHTML = html;
  // The message sits just above the actions, where the eye is when they
  // are used. It is one element, moved from screen to screen.
  screen.insertBefore($("status"), screen.querySelector(".actions"));
  $("panel").replaceChildren(screen);
  $("steps").hidden = !step;
  [...$("steps").children].forEach((bar, i) => bar.classList.toggle("done", i < step));

  for (const [id, handler] of Object.entries(handlers)) {
    $(id).addEventListener("click", async (event) => {
      event.preventDefault();
      // One thing at a time: nothing else can be pressed until this is done,
      // except a button that exists to stop it (marked data-meanwhile).
      const buttons = [...screen.querySelectorAll("button:not([data-meanwhile])")];
      buttons.forEach((button) => { button.disabled = true; });
      try { await handler(); } catch (error) { say(String(error.message || error), true); }
      buttons.forEach((button) => { button.disabled = false; });
    });
  }
  for (const reveal of screen.querySelectorAll("[data-reveal]")) {
    reveal.addEventListener("click", () => {
      const input = reveal.previousElementSibling;
      input.type = input.type === "password" ? "text" : "password";
      reveal.textContent = input.type === "password" ? "Show" : "Hide";
    });
  }
  // Enter in a field does what the main button does.
  screen.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && event.target.matches("input:not([type=checkbox])")) {
      screen.querySelector(".actions button:not([hidden])")?.click();
    }
  });
}

// What the lock is called.
const LOCK = HOST?.lock === "your passcode" ? { name: "lock", how: "Your passcode opens them, on this phone only.", make: "Lock with your passcode", open: "Unlock with your passcode",
  last: "One last thing: lock it, so that your passcode opens it on this phone." }
  : HOST ? { name: "lock", how: `${HOST.lock} opens them, on this phone only.`, make: `Lock with ${HOST.lock}`, open: `Unlock with ${HOST.lock}`,
  last: `One last thing: lock it, so that ${HOST.lock} opens it on this phone.` }
  : { name: "passkey", how: "A passkey locks them with your face, fingerprint or screen lock.", make: "Create a passkey", open: "Unlock with passkey",
    last: "One last thing: a passkey, so that this one opens with your face, fingerprint or screen lock." };

// Making the lock, for a new vault or one just recovered. It is a passkey
// and nothing else: a lock a person makes up is the weakest thing that
// could stand between a thief and a home. `more` is further buttons.
function chooseLock(title, text, lockVault, after, step, more = "", moreHandlers = {}) {
  show(`<h1>${title}</h1><p>${text} ${LOCK.how}</p>
    ${stage("still")}
    <div class="actions"><button id="passkey">${LOCK.make}</button>${more}</div>`, {
    passkey: async () => backup(await lockVault(await vault.newPasskey()), after, step && step + 1),
    ...moreHandlers,
  }, step);
}

// `joining` is a scanned code that lets a browser in (join.js).
// `meeting` is one that lets this person use somebody else's devices (people.js).
function lock(pairing, joining = null, message = "", meeting = null) {
  if (message) say(message);
  const adding = pairing && !vault.record();
  const after = () => (meeting ? people((it, page) => it.arrive(page, meeting)).catch((error) => devices(String(error.message || error), true)) : joining ? letIn(joining) : !pairing || vault.data.devices.some((d) => sameDevice(d.pairing, pairing)) ? devices() : canSetUp(pairing) ? add(pairing, adding ? 3 : 0) : devices(HAS_AN_OWNER, true));
  const record = vault.record();
  if (!record) {
    // The code of a device that has an owner: theirs, who has lost their phones, or it is of no use.
    if (pairing && !canSetUp(pairing)) return returning(pairing, after, () => lock(""), true);
    if (pairing && storage.getItem("home-secure/returning")) return returning(pairing, after, () => lock(pairing));
    if (joining && !joining.byTheNew) return joinByScanning(joining);
    if (joining) return lock("", null, "That code is for a phone that already has your devices. Scan it with that one.");
    return chooseLock("Keep your keys on this phone", `Your devices and your identity stay in this ${HOST ? "app" : "browser"}, encrypted.`,
      (lock) => vault.create(lock), after, pairing ? 1 : 0,
 `<button id="fromAnother" class="quiet">I already use another phone</button>
      ${LOOKUP ? `<button id="fromAccount" class="quiet">Use the devices from your account</button>` : ""}
      <button id="restore" class="quiet">Restore from a backup</button>`,
      { fromAnother: () => fromAnother(() => lock(pairing)), restore: () => returning(pairing, after, () => lock(pairing), true), ...(LOOKUP ? { fromAccount: () => fromAccount(after, () => lock(pairing)) } : {}) });
  }
  // A vault from before passphrases were dropped opens with its backup
  // code, and gets a passkey then.
  if (!record.locks?.length && record.kind !== "passkey") return recover(after, false, "This vault was locked with a passphrase, which is no longer supported.");
  const unlock = async () => { await vault.unlock(Boolean(joining?.byTheNew)); sync.soon(0); await after(); };
  show(`<h1>Welcome back</h1><p>Unlock to reach your devices.</p>
    ${stage("still")}
    <div class="actions">
      <button id="unlock">${LOCK.open}</button>
      <button id="useBackup" class="quiet">Use backup code</button>
    </div>`, {
    unlock,
    useBackup: () => recover(after, false),
  });
  // The app asks at once: a phone's own apps do not wait for a tap first.
  if (HOST) $("unlock").click();
}

// A new browser taking the vault another of the person's browsers shares
// through their account: sign in, be let in by one of the others (join.js) or
// give the backup code, then a passkey of its own.
async function fromAccount(after, back) {
  say("");
  const offered = (await providers()).filter((name) => SIGN_INS[name]);
  show(`<h1>Use the devices from your account</h1>
    <p>If another of your phones or computers shares its devices through your account, sign in with the same account here.</p>
    <p class="signins">${offered.map((name) => `<button id="with-${name}" class="quiet">${SIGN_INS[name]}</button>`).join("")}</p>
    <div class="actions"><button id="back" class="quiet">Back</button></div>`, {
    ...Object.fromEntries(offered.map((name) => [`with-${name}`, async () => {
      const signed = await session(name);
      const record = await accountVault(signed.session);
      if (!record) {
        back();
        return say("Your account has no devices yet. Set this phone up, then sign in to share them.", true);
      }
      await askToJoin(record, signed, after, back);
    }])),
    back,
  });
}

// What the screens for letting a browser in work with (join.js). `back` is
// where they lead when nothing came of it, `done` when something did.
async function joinPage(back, done) {
  const join = await import("./join.js");
  let over = new AbortController();
  const page = {
    api: LOOKUP?.api, address: ADDRESS, query: TRIAL ? `?${ASKED}` : "", lock: LOCK, vault, $, show, say, stage, whole, random, concat, hex, utf8, text, backup, back, done,
    module: (file = "hs_join.wasm") => loadModule(file),
    // Where two phones meet: this person's own devices first, then those that others share with them.
    status: Status,
    devices: () => [...vault.data?.devices || []].sort((a, b) => Number(Boolean(a.shared)) - Number(Boolean(b.shared))),
    open: async (device, seed = vault.identity()) => connect(device, () => {}, undefined, await loadModule(), seed),
    identityOf: (seed) => call(OP.identity, seed),
    // Asked, as it may have moved since this phone last heard.
    whereItIs: async (device, there) => {
      const { addresses: told } = await there.ask({ addresses: {} });
      if (rememberAddresses(device, told ? reportedAddresses(told) : [])) await vault.save();
    },
    link: () => counters.joinLink,
    // Whether the system took it: else it is copied.
    send: async (link) => {
      if (!HOST && navigator.share) try { await navigator.share({ url: link }); return true; } catch (error) { if (error.name === "AbortError") return true; }
      await copyText(link);
      return false;
    },
    sync: () => sync.run().then(() => sync.state),
    replace: () => { storage.setItem(REPLACES, "1"); sync.run(); },
    settings: () => settings(),
    tell: (after) => tellNewCode(after),
    shown: (link) => { counters.joinLink = link; },
    get over() { return over.signal; },
    stop: () => over.abort(),
    // For the next code, once one has been given up.
    fresh: () => { over = new AbortController(); return page; },
    // The keys of a phone that is about to be let in, and what the vault will know it by.
    newPhone: async () => {
      const [{ keysOf, newSeeds }, sign] = await Promise.all([import("./phones.js"), loadModule("hs_fleet.wasm")]);
      const seeds = newSeeds();
      return { seeds, id: unhex((await keysOf(seeds, sign)).phone) };
    },
  };
  return { join, page };
}

async function askToJoin(record, signed, after, back) {
  const { join, page } = await joinPage(back, () => { sync.soon(0); after(); });
  page.withBackupCode = () => joinAccount(record, signed, after, () => askToJoin(record, signed, after, back));
  await join.askWithCode(page, signed.session);
}

// This browser is new, and scanned a code that another shows.
async function joinByScanning(joining) {
  const { join, page } = await joinPage((message) => lock("", null, message), () => { sync.soon(0); devices(); });
  await join.askByScanning(page, joining);
}

// This browser is new, and its person has another that shows a code.
async function fromAnother(back) {
  if (HOST) return HOST.scan();
  const { join, page } = await joinPage((message) => { back(); if (message) say(message, true); }, () => {});
  page.scanned = (joining) => joinByScanning(joining);
  await join.lookForCode(page);
}

// This browser has the vault, and scanned a new one's code.
async function letIn(joining) {
  if (!joining.byTheNew) return devices("This one already has your devices. That code is for a new phone.");
  const { join, page } = await joinPage(() => devices(), (message) => devices(message));
  const go = () => join.letInScanned(page, joining, vault.data.lookup.session).catch((error) => devices(String(error.message || error), true));
  if (signedIn()) return go();
  show(`<h1>Sign in first</h1><p>With the same account as on the one you are letting in.</p><div id="finding"></div>
    <div class="actions"><button id="back" class="quiet">Not now</button></div>`, { back: () => devices() });
  await offerSignIn($("finding"), go);
}

function joinAccount(record, signed, after, back) {
  say("");
  show(`<h1>Enter your backup code</h1>
    <p>The code you saved when you first set up. Your account keeps your devices encrypted, and only this code (or a passkey that already opens them) can read them.</p>
    <label for="code">Backup code</label>
    <input id="code" autocomplete="off" autocapitalize="characters" spellcheck="false">
    <div class="actions"><button id="join">Unlock and add a passkey</button><button id="back" class="quiet">Back</button></div>`, {
    join: async () => {
      backupCode.parse($("code").value);
      await vault.join(record, $("code").value, await vault.newPasskey());
      vault.data.lookup = signed;
      await vault.save();
      sync.soon(0);
      after();
    },
    back,
  });
}

const copyText = (words) => (HOST ? HOST.copy(words) : navigator.clipboard.writeText(words));

function saveBackupFile() {
  if (HOST) return HOST.share("home-secure-backup.json", vault.exportFile());
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([vault.exportFile()], { type: "application/json" }));
  link.download = "home-secure-backup.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

// Shows a new backup code. There is no way on without saying it is saved.
function backup(code, after, step = 0) {
  say("");
  show(`<h1>Save your backup code</h1>
    <p>It is the only way back in if you lose ${HOST ? "this phone" : "your passkey"}. It will not be shown again.</p>
    <output id="backupCode" class="code"></output>
    <div class="pair"><button id="copy">Copy code</button><button id="download">Save backup file</button></div>
    <p class="note">The backup file holds your devices and identity, still encrypted. With the file and the code
      you can set up a new phone, so keep them in different places. Keep the code away from your devices too: with both, somebody could use them as you.</p>
    <label class="check"><input type="checkbox" id="savedCode"> I have saved the backup code</label>
    <div class="actions"><button id="saved">Continue</button></div>`, {
    copy: async () => { await copyText(code); say("Copied."); },
    download: saveBackupFile,
    saved: () => {
      if (!$("savedCode").checked) throw new Error("Save the backup code first, then tick the box");
      say("");
      after();
    },
  }, step);
  HOST?.screen(true);
  // Two lines of four groups. The hyphen between them is still there for
  // whoever selects and copies the code; it is only not drawn.
  const groups = code.split("-");
  const half = Math.ceil(groups.length / 2);
  const line = (part) => document.createTextNode(part.join("-"));
  const join = Object.assign(document.createElement("span"), { className: "gone", textContent: "-" });
  $("backupCode").replaceChildren(line(groups.slice(0, half)), join, document.createElement("br"), line(groups.slice(half)));
}

// Somebody who has none of their phones any more: with their backup code and one of their devices
// (recovery.js), or a backup file. Not `chosen`: they were told to scan a device's code, and have.
async function returning(pairing, after, back, chosen = false) {
  const it = await import("./recovery.js");
  if (!chosen && !it.isScanned(storage)) return back();
  it.comeBack({
    ...recoveryPage(),
    $, show, say, stage, storage, back,
    scan: HOST?.scan,
    check: (typed) => backupCode.parse(typed),
    file: () => recover(after, true),
    // At the name that follows from its code: nobody here knows yet what it is called.
    places: () => { const { host, port } = setup.placeOnACable(); return [{ host, port }]; },
    readTheLight: (how) => readTheLight(0, how),
    found: async (record, code) => {
      vault.imported = record;
      await vault.unlockWithBackupCode(code);
      storage.setItem(CAME_BACK, "1");
      comingBack(vault.record(), code, after, [], true);
    },
  }, pairing);
}
// Until this phone has heard from a device which others there are.
const CAME_BACK = "home-secure/came-back";

// Getting back in with the backup code: into the vault stored here, or into one from a backup
// file. This one gets a passkey, and the code stays as it is. The vault gets a new key when this phone
// next reaches a device: the last entry of its log says so, and the person's other phones
// come along by themselves, but for the ones that are lost (log.js, "a new key").
function recover(after, fromFile, why = "") {
  say("");
  show(`<h1>${fromFile ? "Restore from a backup" : "Use your backup code"}</h1>
    <p>${why} ${fromFile ? "Choose the backup file you saved, and enter the backup code that goes with it."
      : "Enter the backup code you saved when you set up."}</p>
    ${fromFile ? `<label for="backupFile">Backup file</label><input id="backupFile" type="file" accept="application/json,.json">` : ""}
    <label for="code">Backup code</label>
    <input id="code" autocomplete="off" autocapitalize="characters" spellcheck="false">
    <div class="actions"><button id="recover">Unlock</button></div>`, {
    recover: async () => {
      if (fromFile) {
        const file = $("backupFile").files[0];
        if (!file) throw new Error("Choose the backup file");
        vault.importFile(await file.text());
      }
      const code = $("code").value;
      await vault.unlockWithBackupCode(code);
      say("");
      // Into the vault stored here, with one passkey: that was this one's own.
      comingBack(vault.record(), code, after, [], !fromFile && vault.locks().length === 1);
    },
  });
}

function comingBack(record, code, after, lost = [], alone = false) {
  const others = vault.locks().map(({ credential, phone }) => ({ credential, phone, name: vault.data.browsers?.[credential]?.name || "Another phone or computer" }));
  // As they are in what the person came back with: whom somebody let in since may be the lost one's doing.
  const phones = others.filter(({ phone }) => phone), isLost = ({ credential }) => lost.includes(credential);
  show(`<h1>Add a passkey</h1>
    <p>${lost.length ? "Once you open a device here, the lost one gets nothing you change any more. Your others carry on by themselves." : `This one then opens your devices, and your others stay in step. ${LOCK.how}`} Your backup code stays the same.</p>
    ${lost.length ? `<p class="note">If somebody could unlock the lost one, reset your devices as well: it still opens them.</p>` : ""}
    ${stage("still")}
    <div class="actions"><button id="passkey">${LOCK.make}</button>${lost.length || alone ? "" : `<button id="lost" class="quiet">I lost ${others.length === 1 ? "my other phone" : "one of the others"}</button>`}</div>`, {
    passkey: async () => {
      await vault.join(record, code, await vault.newPasskey());
      await vault.comeBack({
        code, at: Date.now(), turn: lost.length ? "always" : "with all",
        lost: phones.filter(isLost).map(({ phone }) => phone), known: phones.filter((one) => !isLost(one)).map(({ phone }) => phone),
        passkeys: { lost, known: others.filter((one) => !isLost(one)).map(({ credential }) => credential) },
      });
      after();
    },
    ...(lost.length || alone ? {} : { lost: () => (others.length === 1 ? comingBack(record, code, after, [others[0].credential]) : whichIsLost(record, code, after, others)) }),
  });
}

function whichIsLost(record, code, after, others) {
  show(`<h1>Which do you no longer have?</h1><p>They get nothing you change from now on.</p>
    <div id="which"></div>
    <div class="actions"><button id="next">Continue</button><button id="back" class="quiet">Back</button></div>`, {
    next: () => {
      const lost = others.filter((_, i) => $(`lost${i}`).checked).map(({ credential }) => credential);
      if (!lost.length) throw new Error("Tick the ones you no longer have");
      say("");
      comingBack(record, code, after, lost);
    },
    back: () => { say(""); comingBack(record, code, after); },
  });
  for (const [i, { name }] of others.entries()) {
    const label = Object.assign(document.createElement("label"), { className: "check" });
    label.append(Object.assign(document.createElement("input"), { type: "checkbox", id: `lost${i}` }), ` ${name}`);
    $("which").append(label);
  }
}

// This phone is not in step with the others any more: another one has removed it, or removed the one that
// let it in, or two have removed each other. The backup code outranks them all.
const whyLeftOut = ({ why, by }) => ({
  out: `${by === "code" ? "This one was removed with your backup code" : `${vault.nameOf(by)} removed this one`}.`,
  cut: "The one that let this one in was removed.",
  unknown: "Your others have a new key, and this one needs your backup code once.",
  wait: "Your others have a new key, and this one has not been given it yet.",
  open: "Your phones and computers have removed each other.",
  code: "Another of your phones or computers made a new backup code.",
}[why] || "This one was left out.");
async function catchUp() {
  const left = wasLeftOut();
  say("");
  const byPhone = left.why === "out" && left.by !== "code";
  const { join, page } = await joinPage(() => settings(), (message) => devices(message));
  const next = async (how) => {
    if (left.why === "code") return toNewCode($("code").value, left.by);
    await vault.bringBack($("code").value, how);
    devices("Open one of your devices, and this one is back in step.");
  };
  const code = `<label for="code">Backup code</label>
    <input id="code" autocomplete="off" autocapitalize="characters" spellcheck="false">`;
  if (left.why === "open") {
    const others = vault.browsers().filter(({ here, phone }) => phone && !here);
    show(`<h1>Which are not yours any more?</h1>
      <p>${whyLeftOut(left)} Tick those you no longer have, or none. Your backup code settles it for all.</p>
      <div id="which"></div>${code}
      <div class="actions"><button id="settle">Continue</button><button id="back" class="quiet">Back</button></div>`, {
      settle: () => {
        const lost = [...document.querySelectorAll("#which input:checked")].map(({ value }) => value);
        return next({ lost, known: others.map(({ phone }) => phone).filter((phone) => !lost.includes(phone)), turn: "always" });
      },
      back: () => settings(),
    });
    for (const { phone, name } of others) {
      const label = Object.assign(document.createElement("label"), { className: "check" });
      label.append(Object.assign(document.createElement("input"), { type: "checkbox", value: phone }), ` ${name}`);
      $("which").append(label);
    }
    return;
  }
  show(`<h1>Bring this one back?</h1>
    <p id="why"></p>${left.why === "wait" ? "<p>That happens by itself once you have opened a device on one of them, and then here. Or enter your backup code.</p>" : ""}
    ${left.why === "code" ? code.replace("Backup code", "New backup code") : code}
    <div class="actions"><button id="catchUp">Bring it back</button>${byPhone ? `<button id="notMe" class="quiet">I did not remove it</button>` : ""}<button id="back" class="quiet">Back</button></div>`, {
    catchUp: () => next(),
    ...(byPhone ? { notMe: () => takeBack(join, page, left.by, $("code").value) } : {}),
    back: () => settings(),
  });
  $("why").textContent = `${whyLeftOut(left)} ${left.why === "wait" ? "" : "It still opens your devices, but no longer hears what changes on the others."}`;
}

// What somebody who comes back works with (recovery.js).
const recoveryPage = () => ({
  vault, vaultAad,
  sign: () => loadModule("hs_fleet.wasm"),
  reachAs: async (device, seed, run) => {
    const there = await connect(device, () => {}, undefined, await loadModule(), seed);
    try { return await run((request) => there.ask(request)); } finally { there.close(); }
  },
});

// Goes over to the vault that another of this person's phones has made with a new backup code: a device that
// has heard of it has it. This phone keeps its passkey, and what it knows of devices.
async function toNewCode(typed, by) {
  backupCode.parse(typed);
  const { fetchFrom } = await import("./recovery.js");
  say("Asking the device…");
  // The one that told this phone first.
  const list = [...vault.data.devices].sort((a, b) => Number(idOf(b.pairing) === by) - Number(idOf(a.pairing) === by));
  let found, why = new Error("Could not reach any of your devices. Try again at home.");
  for (const device of list) {
    try { found = await fetchFrom(recoveryPage(), { ...device }, typed); break; } catch (error) {
      if (error.refused && idOf(device.pairing) === by) throw new Error("That is not your new backup code.");
      if (!error.unreachable && !error.refused) why = error;
    }
  }
  if (!found) throw why;
  say("");
  await vault.mayDecide();
  const { wrapped, ...about } = vault.me(), { changes, facts = [], wifi } = vault.data;
  const lock = { about, lock: vault.lock, key: vault.lock.key, facts: facts.filter((fact) => fact.phone === about.phone) };
  await vault.join(found, typed, lock);
  vault.absorb({ changes, wifi }, {});
  await vault.comeBack({ code: typed, at: Date.now(), turn: "with all", lost: [], known: [] });
  await vault.save();
  devices("This one is back in step.");
}

// Which groups of devices, or devices on their own, still take the backup code from before.
function oldCode() { try { return JSON.parse(storage.getItem(OLD_CODE)) || []; } catch { return []; } }
function oldGroups() {
  const groups = new Map();
  for (const device of vault.data.devices.filter(({ pairing }) => oldCode().includes(idOf(pairing)))) {
    const group = device.cell ? `${device.fleet}/${device.cell}` : device.pairing;
    groups.set(group, [...(groups.get(group) || []), device]);
  }
  return [...groups.values()];
}
const inWords = (list) => (list.length < 3 ? list.join(" and ") : `${list.slice(0, -1).join(", ")} and ${list.at(-1)}`);

// Right after a new backup code was made, and from the settings until all have heard of it: tells one
// device of each group, which tells the rest.
function tellNewCode(after) {
  const groups = oldGroups();
  if (!groups.length) return after();
  const names = (group) => inWords(group.map(({ name }) => name));
  say("");
  show(`<h1 id="title">Telling your devices</h1>
    <p id="until">Until they have heard of your new backup code, they take the old one.</p>
    <div id="groups">${groups.map((_, i) => `<div class="row"><span><b id="group${i}"></b><small id="how${i}"></small></span></div>`).join("")}</div>
    <p id="later" class="note"></p>
    <div class="actions"><button id="done" data-meanwhile>Done</button><button id="again" class="quiet" hidden>Try again</button></div>`, {
    done: () => { over = true; return after(); },
    again: () => tell(),
  });
  groups.forEach((group, i) => whole($(`group${i}`), names(group)));
  let over = false;
  const done = new Set();
  const tell = async () => {
    $("again").hidden = true;
    for (const [i, group] of groups.entries()) {
      if (done.has(i)) continue;
      if (over) return;
      $(`how${i}`).textContent = "Telling…";
      // One after the other, as browsers hold it against a page when it cannot connect.
      for (const device of group) {
        const there = await connect(device, () => {}).catch(() => null);
        if (!there) continue;
        await locally.leave(there).catch(() => {});
        there.close();
        break;
      }
      const heard = !group.some(({ pairing }) => oldCode().includes(idOf(pairing)));
      if (heard) done.add(i);
      if (!over) $(`how${i}`).textContent = heard ? "Takes only the new one" : "Could not be reached. Still takes the old one";
    }
    if (over) return;
    const rest = groups.filter((_, i) => !done.has(i));
    $("again").hidden = !rest.length;
    $("title").textContent = rest.length ? "Your old code still works on some" : "Your old code is off";
    $("until").textContent = "";
    $("later").textContent = rest.flat().length === 1 ? "Open it here when you can." : rest.length === 1 ? "Open one of them here when you can. It tells the others."
      : rest.length ? "Open them here when you can. Of those that work together, one is enough."
      : groups.some((group) => group.length > 1) ? "Devices that are switched off hear of it from the others once they are on again." : "";
  };
  tell().catch((error) => { if (!over) say(String(error.message || error), true); });
}

// A new backup code, for somebody whose old one may have been seen. The vault gets a new key with it, which
// the person's other phones do not have: they enter the new code once.
function newBackupCode() {
  const others = vault.locks().length - 1;
  say("");
  show(`<h1>Make a new backup code?</h1>
    <p>Do this if somebody may have seen the old one. Your devices then stop taking it.</p>
    ${others ? `<p>Your other phones and computers no longer hear what changes, until you enter the new code on them.</p>` : ""}
    <div class="actions"><button id="yes">Make a new one</button><button id="back" class="quiet">Back</button></div>`, {
    yes: async () => {
      const shares = signedIn() && sync.state !== "other";
      if (shares && await sync.run().then(() => sync.state) !== "shared") throw new Error("Could not reach your account. Try again in a moment.");
      const code = await vault.lockOthersOut();
      if (shares) { storage.setItem(REPLACES, "1"); sync.run(); }
      backup(code, () => tellNewCode(() => settings()));
    },
    back: () => settings(),
  });
}

// Somebody else can unlock the phone that removed this one. With the backup code it is out, and what it
// did is undone.
async function takeBack(join, page, by, typed) {
  backupCode.parse(typed);
  const [now, { broughtBy }] = await Promise.all([vault.standing(), import("./phones.js")]);
  const me = vault.me().phone, name = vault.nameOf(by);
  const its = broughtBy(now, by).filter((phone) => phone !== me && vault.has(phone));
  let kept;
  say("");
  show(`<h1>Take your devices back?</h1>
    <p id="why"></p>
    <div id="its"></div>
    <p class="note">While somebody can unlock it, it still opens your devices. Reset them too.</p>
    <div class="actions"><button id="yes">Remove it</button><button id="back" class="quiet">Back</button></div>`, {
    yes: async () => {
      const stay = kept(), others = vault.browsers().filter(({ here }) => !here).map(({ phone }) => phone);
      const lost = [by, ...its.filter((phone) => !stay.includes(phone))];
      await vault.bringBack(typed, { lost, known: others.filter((phone) => phone && !lost.includes(phone)), turn: "always" });
      devices("Open one of your devices, and it is done.");
    },
    back: () => catchUp(),
  });
  $("why").textContent = `${name} is removed, and what it changed about your phones and computers is undone.`;
  kept = join.letInBy(page, $("its"), its);
}

// A device's light, drawn: the colour and the rhythm it shows for each
// thing it can say. The same patterns are in `crates/hs-device/src/light.rs`.
const light = (showing) => `<span class="light" data-light="${showing}" aria-hidden="true"></span>`;

// What is on screen while the music plays and afterwards, and the light
// the device should be showing meanwhile.
const OVER_BLUETOOTH = {
  sending: ["Sending your Wi-Fi details", "waiting", "Stay close to the device."],
  joining: ["Joining your Wi-Fi", "joining", "Its light flickers yellow while it joins, then turns green."],
  listening: ["Almost there", "online", "The device is on your Wi-Fi. Connecting to it."],
};
const OVER_ITS_WIFI = {
  ...OVER_BLUETOOTH,
  sending: ["Sending your Wi-Fi details", "waiting", "Stay on this page."],
  joining: ["Joining your Wi-Fi", "joining", "Its light flickers yellow while it joins, then turns green. Stay on this page."],
  listening: ["Almost there", "online", "The device's own Wi-Fi is closing, and this phone goes back to yours by itself."],
};
const OVER_A_CABLE = {
  ...OVER_BLUETOOTH,
  sending: ["Looking for your device", "waiting", "It is on your network by its cable."],
  joining: ["Setting it up", "joining", "Its light turns green when it is ready."],
  listening: ["Almost there", "online", "Connecting to it."],
};
const THROUGH_ANOTHER = {
  ...OVER_BLUETOOTH,
  sending: ["Sending your Wi-Fi details", "waiting", "Your other devices are passing them on. This takes a few seconds."],
};
const IN_THE_AIR = {
  sending: ["Sending your Wi-Fi details", "hearing",
    "Keep the phone close while the music plays. The device's light flashes white in time with it."],
  listening: ["Looking for your device", "joining",
    "Its light flickers yellow while it joins your Wi-Fi, then turns green."],
  done: ["Connected", "online", ""],
};

// How the details get to the device, each way.
const HOW = {
  neighbour: "Your Wi-Fi details go to it through a device you already have nearby, sealed so that only this device can read them.",
  sound: "Turn the volume up and hold this phone close to it. Your Wi-Fi details travel inside a short piece of music, sealed so that only this device can read them.",
  bluetooth: "Your Wi-Fi details go to it over Bluetooth, sealed so that only this device can read them.",
  wifi: "Your Wi-Fi details go to it over a small Wi-Fi network of its own, sealed so that only this device can read them.",
  cable: "Connect it to your router with its network cable. This phone has to be on the same network, over Wi-Fi.",
};

// Connects to a few devices at once that may be near a new one: one of each group,
// because those of a group pass a request on among themselves. Only the likeliest
// address of each is tried: an attempt that fails is held against the page. The open
// connections to those that can reach a new device.
async function neighbours() {
  const groups = new Map();
  for (const device of vault.data.devices) {
    const group = device.cell ? `${device.fleet}/${device.cell}` : device;
    groups.set(group, [...(groups.get(group) || []), device]);
  }
  const some = [...groups.values()].slice(0, 3).map(async (group) => {
    for (const device of group.slice(0, 2)) {
      try {
        const transport = dial(device, inOrder(device)[0]);
        await transport.ready;
        const connection = await connect(device, () => {}, transport, await loadModule());
        const { nearby } = await connection.ask({ nearby: {} });
        if (nearby?.on) return connection;
        connection.close();
      } catch { /* off, or somewhere else */ }
    }
    return null;
  });
  return (await Promise.all(some)).filter(Boolean);
}

// Coming back to the page from the phone's settings presses this button. A few times
// at most: an attempt that fails is held against the page.
function onReturn(button) {
  let returns = 0;
  const returned = () => {
    if (!button.isConnected) return document.removeEventListener("visibilitychange", returned);
    if (document.visibilityState === "visible" && !button.disabled && returns++ < 3) button.click();
  };
  document.addEventListener("visibilitychange", returned);
}

// The device is on the network it was given, and this phone cannot reach it.
function elsewhere(name, network, again, step) {
  say("");
  show(`<h1><b></b> is on your ${network === ON_A_CABLE ? "network" : "Wi-Fi"}</h1>
    <p>This phone cannot reach it yet. Check that the phone is on <span class="name"></span> too, and allow this page to connect to devices on your network if the browser asked. If the phone uses a VPN, switch it off for a moment.</p>${stage("still")}
    <div class="actions"><button id="act">Look again</button></div>`, { act: again }, step);
  whole(document.querySelector("#panel b"), name);
  whole(document.querySelector("#panel .name"), network === ON_A_CABLE ? "the same one" : network);
}

// Setting a device up. `details` fills the form in again after an attempt
// that did not work, and `focus` is the field to put right.
function add(pairing, step = 0, details = {}, focus = "") {
  say("");
  setup.meet();
  const { route } = setup;
  let name = details.name || "";
  const air = (phase, seconds = 0) => {
    say("");
    $("asking").hidden = $("send").hidden = $("another").hidden = true;
    $("air").hidden = false;
    $("stage").dataset.phase = phase === "joining" ? "listening" : phase;
    if (phase === "sending") $("stage").style.setProperty("--seconds", `${Math.max(seconds, 0.4)}s`);
    const words = { neighbour: THROUGH_ANOTHER, bluetooth: OVER_BLUETOOTH, wifi: OVER_ITS_WIFI, cable: OVER_A_CABLE }[route]?.[phase] || IN_THE_AIR[phase];
    const [title, showing, text] = words;
    $("airTitle").textContent = title;
    $("airLight").dataset.light = showing;
    $("airText").textContent = phase === "done" ? `${name} is on your network. Its light is steady green.` : text;
    // While looking, a device whose light is still blue did not hear the
    // music: no point waiting for it.
    $("unheard").hidden = phase !== "listening" || route !== "sound";
  };
  // What is looking for the device now, so that it can be stopped.
  let control = {};
  let unheard = false;
  // The Wi-Fi: the one of last time, in a line, or the fields to give another.
  const known = vault.wifi;
  const isKnown = ({ network, password }) => known?.network === network && known.password === password;
  let another = !known || Boolean(focus && focus !== "name") || Boolean(details.network && !isKnown(details));
  const askWifi = (other) => {
    another = other;
    $("wifiKnown").hidden = other || route === "cable";
    $("wifiFields").hidden = !other || route === "cable";
    $("useKnown").hidden = !other || !known;
  };
  // At a field to put right.
  const putRight = (field) => {
    if (field !== "name") askWifi(true);
    $(field).focus();
    $(field).select();
  };
  const form = () => {
    $("air").hidden = $("unheard").hidden = true;
    $("asking").hidden = $("send").hidden = false;
    $("another").hidden = !(setup.troubled && setup.other);
  };
  // Being found is not being let in. The device is only this phone's once
  // the handshake has gone through, and only then is it kept.
  const finish = async (device, transport) => {
    // Into the group that was chosen for it, if it is not the usual one (people.js sees to it).
    if (details.group) {
      device.into = await people((_, page) => import("./fleets.js").then(({ settle }) => settle(page, details.group)));
      details.group = { id: device.into, name: "" };
    }
    return open(device, transport, async (connection) => kept(device, connection));
  };
  const kept = async (device, connection) => {
    air("done");
    vault.data.devices.push(device);
    // It has joined, so they are right: the next device need not ask.
    if (details.network && details.network !== ON_A_CABLE) vault.setWifi(details);
    await vault.save();
    // Long enough to see that it worked.
    await new Promise((resolve) => setTimeout(resolve, 900));
    // Then how it is to be reached: at home, or from anywhere too.
    await afterSetup(device, connection);
  };
  const again = {
    // The same details, sent again.
    play: () => { add(pairing, step, details); $("send").click(); },
    // Back to the form, at the field to put right.
    change: (field) => add(pairing, step, details, field),
    // The device may be there by now: look without playing anything.
    // The same details, another way: back to the form, which says how.
    otherWay: () => { setup.change(); add(pairing, step, details); },
    look: async (...how) => {
      const { look } = add(pairing, step, details);
      await look(...how);
    },
    // The device's light is green: it is on the network. Its name gets one
    // more try, now that it is known to be there, unless names are known
    // not to work on this phone. After that the light itself says where
    // the device is, and the camera can read it.
    camera: () => {
      const camera = () => readTheLight(step, {
        read: ({ host, port }) => again.look({ ipv4: host, port }),
        back: () => askTheLight(name, again, step),
      });
      if (names.works === false) return camera();
      return again.look(undefined, 1, (device) => {
        if (isName(inOrder(device)[0])) names.failedFor = pairing;
        camera();
      });
    },
  };

  // The device has said it is on the network, and where. Finding it there
  // is this phone's to do: if it cannot, the two are on different networks.
  const joined = async (where, looks = LOOKS) => {
    const { look } = add(pairing, step, details);
    await look({ ...whereabouts(), ...where }, looks, () => elsewhere(name, details.network, () => joined(where), step));
  };
  // Through devices that are set up already and may be near it. If none of them
  // gets through, this phone does it itself, the next way.
  const byNeighbours = async () => {
    air("sending", 12);
    const asked = await neighbours();
    try {
      details.lookup ||= await newLookup();
      const identity = base64.decode(pairing.replaceAll("-", "+").replaceAll("_", "/")).slice(65, 97);
      const answer = await setup.nearby.throughNeighbours(asked, identity, sealedRequest(0, pairing, details), () => air("joining"));
      asked.forEach((one) => one.close());
      await joined(outcome(answer));
    } catch (error) {
      asked.forEach((one) => one.close());
      // It has the details, and may well be on the network.
      if (error.lost) return again.look();
      if (!error.unheard) throw error;
      if (!setup.other) throw new Error("None of your devices could reach it. Bring it closer to one of them, and check that its light gives a short blue blink every two seconds.");
      again.otherWay();
      say("None of your other devices could reach it, so this phone will.");
    }
  };
  // Over Bluetooth. The browser's list comes first: it has to follow the
  // tap. `air` starts once a device has been chosen.
  const byBluetooth = async () => {
    const chosen = await setup.nearby.choose(setup.name);
    air("sending", 2);
    details.lookup ||= await newLookup();
    const answer = await setup.nearby.overBluetooth(chosen, sealedRequest(0, pairing, details), () => air("joining"));
    await joined(outcome(answer));
  };
  // On the network already, by its cable, at the name it has until it gets one.
  const byCable = async () => {
    air("sending", 4);
    details.lookup ||= await newLookup();
    const transport = dial({ pairing }, setup.placeOnACable());
    try {
      await transport.ready;
    } catch {
      throw new Error("This phone could not find the device. Check that its cable is plugged in at both ends, that its light blinks blue, and that this phone is on the same network. Then try again.");
    }
    let answer;
    try {
      answer = await setup.nearby.overItsWifi(transport, sealedRequest(0, pairing, details), () => air("joining"));
    } catch (error) {
      // It has the details: it is there at its new name, or it says what is wrong.
      if (error.lost) return again.look();
      throw error;
    } finally { try { transport.close(); } catch {} }
    await joined(outcome(answer));
  };
  // Over the device's own Wi-Fi: first the person has to join it, which a
  // page cannot do for them. Coming back to the page is taken as having
  // done so.
  const joinItsWifi = () => {
    say("");
    const connect = async () => {
      say("Connecting to the device…");
      const transport = dial({ pairing }, setup.nearby.onItsWifi());
      try {
        await transport.ready;
      } catch {
        setup.troubled = true;
        setup.onItsWifi = false;
        $("another").hidden = !setup.other;
        throw new Error(`This phone is not on ${setup.name} yet. Join it in the Wi-Fi settings, and stay connected if the phone says it has no internet.`);
      }
      const screen = add(pairing, step, details);
      try {
        screen.air("sending", 1);
        const answer = await setup.nearby.overItsWifi(transport, sealedRequest(0, pairing, details), () => screen.air("joining"));
        // Still on its Wi-Fi, if the details have to be put right.
        setup.onItsWifi = true;
        const where = outcome(answer);
        transport.close();
        screen.air("listening");
        await setup.nearby.backOnline();
        await joined(where, LOOKS + 1);
      } catch (error) {
        try { transport.close(); } catch {}
        if (error.lost) {
          // The phone was taken off the device's Wi-Fi before the answer
          // came. The device may well be on the network: look for it, and
          // if it is not there, its light knows.
          screen.air("joining");
          await setup.nearby.backOnline();
          return again.look();
        }
        screen.fail(error);
      }
    };
    show(`<h1>Join the device's Wi-Fi</h1>
      <p>For a moment, this phone connects straight to the device.</p>
      ${plan([
    ["Open this phone's Wi-Fi settings", ""],
    [`Join <span class="whole">${setup.name}</span>`, "It needs no password. If the phone says there is no internet, choose to stay connected."],
    ["Come back to this page", "It carries on by itself."]])}
      <div class="actions"><button id="onIt">I've joined it</button>
        <button id="another" class="quiet" hidden>${ANOTHER_WAY[setup.other] || ""}</button>
        <button id="back" class="quiet">Back</button></div>`, {
      onIt: connect,
      another: () => again.otherWay(),
      back: () => add(pairing, step, details),
    }, step);
    onReturn($("onIt"));
    if (setup.onItsWifi) $("onIt").click();
  };

  show(`<div id="asking">
      <h1>Connect your device</h1>
      <p>${HOW[route]}</p>
      <p class="expect">${light("waiting")}<span>When it is ready${route === "sound" ? " to listen" : ""}, its light gives a short blue blink every two seconds.</span></p>
      <div id="wifiKnown" hidden><p class="label">Wi-Fi network</p>
        <div class="row"><span><b id="wifiKnownName"></b></span><button id="useAnother" class="link" type="button">Use another</button></div></div>
      <div id="wifiFields">
        <label for="network">Wi-Fi network</label><input id="network" autocomplete="off" autocapitalize="none" spellcheck="false">
        <label for="password">Wi-Fi password</label>${secret("password", "off")}
        <button id="useKnown" class="link" type="button" hidden></button></div>
      <label for="name">Name for the device</label>
      <input id="name" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="greenhouse-1">
      <div id="intoGroup"></div>
      <div id="finding"></div>
    </div>
    <div id="air" hidden><h1 id="airTitle"></h1>
      <p class="expect"><span id="airLight" class="light" aria-hidden="true"></span><span id="airText"></span></p>${stage("sending")}</div>
    <div class="actions"><button id="send">${{ neighbour: "Connect", sound: "Send by sound", bluetooth: "Connect", wifi: "Continue", cable: "Connect" }[route]}</button>
      <button id="another" class="quiet" hidden>${ANOTHER_WAY[setup.other] || ""}</button>
      <button id="unheard" data-meanwhile hidden>${light("waiting")}<span>Still blinking blue?<small>Then it did not hear the music. Tap to try again.</small></span></button></div>`, {
    // The music is over and the light has not moved on: the device did not
    // hear it. Stop looking and say what to do.
    unheard: () => {
      unheard = true;
      control.stop?.();
      explainLight("waiting", name, again, step);
    },
    another: () => again.otherWay(),
    useAnother: () => {
      askWifi(true);
      if (isKnown({ network: $("network").value, password: $("password").value })) $("network").value = $("password").value = "";
      $("network").focus();
    },
    useKnown: () => askWifi(false),
    send: async () => {
      say("");
      name = $("name").value.trim().toLowerCase();
      details = { ...(route === "cable" ? { network: ON_A_CABLE, password: "" } : another ? { network: $("network").value, password: $("password").value } : { network: known.network, password: known.password }), name };
      checkDetails(details);
      details.group = await group();
      try {
        if (route === "neighbour") return await byNeighbours();
        if (route === "bluetooth") return await byBluetooth();
        if (route === "cable") return await byCable();
        if (route === "wifi") {
          // Fetched now, while there is internet to fetch it over.
          details.lookup ||= await newLookup();
          return joinItsWifi();
        }
        // Signed in: the device gets a lookup of its own, claimed before
        // the music plays so that the device's first update is kept.
        details.lookup ||= await newLookup();
        control = {};
        const { device, transport } = await provision(pairing, details, air, control);
        await finish(device, transport);
      } catch (error) {
        // The person has said what the light is doing already.
        if (unheard) return;
        // The device said nothing and cannot be found: its light knows why.
        if (error.askTheLight) return askTheLight(name, again, step);
        // Back to the form, as it was, with what went wrong. A field to
        // put right is the person's to fix; anything else, and there may be
        // a better way.
        if (!error.field) setup.troubled = true;
        form();
        if (error.field) putRight(error.field);
        throw error;
      }
    },
  }, step);
  $("another").hidden = !(setup.troubled && setup.other);
  if (details.network === ON_A_CABLE) details = { ...details, network: "" };
  $("network").value = details.network || known?.network || "";
  $("password").value = details.password || (details.network ? "" : known?.password) || "";
  $("name").value = name;
  if (known) {
    whole($("wifiKnownName"), known.network);
    $("useKnown").textContent = `Use ${known.network}`;
  }
  askWifi(another);
  // The first device has no group to choose.
  let group = async () => details.group || null;
  if (vault.data.fleet) {
    const box = $("intoGroup");
    people((_, page) => import("./fleets.js").then(({ offer }) => offer(page, box, details.group))).then((chosen) => { group = chosen; }, () => {});
  }
  offerSignIn($("finding"));
  if (focus) putRight(focus);

  return {
    air,
    // Back to the form, saying what went wrong.
    fail(error) {
      if (!error.field) setup.troubled = true;
      form();
      if (error.field) putRight(error.field);
      say(String(error.message || error), true);
    },
    // `where` is the device's address when its light has just said it.
    // `otherwise` is what to do when the device is not found.
    look: async (where = whereabouts(), looks = LOOKS, otherwise = () => askTheLight(name, again, step)) => {
      const device = { pairing, name, ...where, ...(details.lookup ? { lookup: details.lookup } : {}) };
      const seeker = seek(device, looks);
      control = { stop: () => seeker.stop() };
      air("listening");
      const transport = await seeker.start();
      seeker.stop();
      if (unheard) return;
      if (!transport) return otherwise(device);
      try {
        await finish(device, transport);
      } catch (error) {
        form();
        throw error;
      }
    },
  };
}

// What each thing the light can be doing means, and what to do about it.
// The descriptions give the colour and the rhythm: either is enough.
const LIGHTS = [
  ["waiting", "Blue: a short blink every two seconds", "It did not hear the music",
    "Hold the phone within a hand's width of the device, turn the volume all the way up and keep the room quiet. When the device can hear the music, its light flashes white in time with it.",
    "Play the music again", "play"],
  ["wrong-password", "Red: three quick flashes, then a pause", "The Wi-Fi password was wrong",
    "The device found your network and was turned away. Check the password and send it again.",
    "Change the password", "password"],
  ["network-not-found", "Pink: two long flashes, then a pause", "It could not find that network",
    "Check the network's name, exactly as it is written, capitals included, and that the device is within reach of it.",
    "Change the network name", "network"],
  ["garbled", "Light blue: one long flash, then a pause", "It heard the music, but not all of it",
    "Hold the phone closer and keep it still until the music ends.",
    "Play the music again", "play"],
  ["not-for-this-device", "Light blue: one long flash and two short ones", "It heard the music, and it was not for this device",
    "Either the code you scanned belongs to another device, or this device already belongs to someone. Scan the code on this device. If it already has an owner, they can let you in.",
    "Play the music again", "play"],
  ["joining", "Yellow: flickering fast", "It is still joining your Wi-Fi",
    "That can take a little while on a busy network.",
    "Look again", "look"],
  ["online", "Green: flickering or steady", "It is on your Wi-Fi, but this phone cannot find it by name",
    "Some phones cannot. While its light flickers green, the device is telling its address, and this phone's camera can read it. First check that this phone is on the same Wi-Fi network, and allow this page to connect to devices on your network if the browser asked.",
    "Use the camera", "camera", "Look again", "look"],
  ["off", "Nothing, or something else", "It may not be ready",
    "Check that it has power. To make it listen, hold its button for five seconds, until its light gives a short blue blink every two seconds.",
    "Play the music again", "play"],
];

const WITHOUT_MUSIC = {
  waiting: ["It is still waiting for your details", "They did not reach it. Stay close to the device and send them again.", "Send again", "play"],
  "not-for-this-device": ["That was not for this device",
    "Either the code you scanned belongs to another device, or this device already belongs to someone. Scan the code on this device. If it already has an owner, they can let you in.",
    "Send again", "play"],
  off: ["It may not be ready",
    "Check that it has power. To set it up, hold its button for five seconds, until its light gives a short blue blink every two seconds.",
    "Send again", "play"],
};

function askTheLight(name, again, step) {
  say("");
  show(`<h1>What is its light doing?</h1>
    <p>This phone could not find ${name ? "<b></b>" : "the device"} on your network. The device's light says why.</p>
    <ul class="devices lights">${LIGHTS.map(([showing, looks], i) =>
      `<li><button id="light${i}">${light(showing)}<span>${looks}</span></button></li>`).join("")}</ul>`,
    Object.fromEntries(LIGHTS.map(([showing], i) => [`light${i}`, () => explainLight(showing, name, again, step)])), step);
  const bold = document.querySelector("#panel b");
  if (bold) bold.textContent = name;
}

// What a light means, and what to do about it.
function explainLight(showing, name, again, step) {
  say("");
  const [, looks, ...says] = LIGHTS.find(([which]) => which === showing);
  // No music was played: what it says of music is said of the details.
  const [title, text, action, how, other, otherwise] = (setup.route !== "sound" && WITHOUT_MUSIC[showing]) || says;
  // Sound that did not get through: another way may.
  const instead = action === "Play the music again" && setup.route === "sound" && setup.other;
  const act = (way) => (way === "play" ? again.play() : way === "look" ? again.look() : way === "camera" ? again.camera() : again.change(way));
  show(`<h1>${title}</h1>
    <p class="expect">${light(showing)}<span>${looks}</span></p>
    <p>${text}</p>
    <div class="actions"><button id="act">${action}</button>${other ? `<button id="other" class="quiet">${other}</button>` : ""}
      ${instead ? `<button id="instead" class="quiet">${ANOTHER_WAY[setup.other]}</button>` : ""}
      <button id="back" class="quiet">The light is doing something else</button></div>`, {
    act: () => act(how),
    ...(instead ? { instead: () => again.otherWay() } : {}),
    ...(other ? { other: () => act(otherwise) } : {}),
    back: () => askTheLight(name, again, step),
  }, step);
}

// A line offering to sign in, so that phones can find devices through the
// lookup server. Only where there is a server; once signed in, it says so.
async function offerSignIn(place, then) {
  if (!LOOKUP || !place) return;
  if (signedIn()) {
    const shared = {
      other: "Your account's list has a lock that this phone cannot open: it was locked anew on another one, or belongs to another setup. So this list stays here only.",
      "signed-out": "Your sign-in has run out: sign in again to share this list.",
    }[sync.state] || "Signed in: this list is shared with your other phones and computers, and they can find your devices from anywhere on your network.";
    place.innerHTML = `<p class="note"></p>`;
    place.firstChild.textContent = shared;
    if (sync.state === "other") {
      const take = Object.assign(document.createElement("button"), { type: "button", className: "quiet", id: "take", textContent: "Use the account's list here" });
      take.addEventListener("click", async () => {
        const signed = vault.data.lookup;
        try { await askToJoin(await accountVault(signed.session), signed, () => devices(), () => settings()); } catch (error) { say(String(error.message || error), true); }
      });
      place.append(take);
    }
    return;
  }
  const offered = (await providers()).filter((name) => SIGN_INS[name]);
  if (!offered.length || !place.isConnected) return;
  place.innerHTML = `<p class="note">Sign in to share this list with your other phones and computers, and so that they can find your devices even where names do not work:</p>
    <p class="signins">${offered.map((name) => `<button type="button" class="quiet" data-sign-in="${name}">${SIGN_INS[name]}</button>`).join("")}</p>`;
  for (const button of place.querySelectorAll("[data-sign-in]")) {
    button.addEventListener("click", async () => {
      try {
        await signIn(button.dataset.signIn);
        await (then ? then() : offerSignIn(place));
      } catch (error) {
        say(String(error.message || error), true);
      }
    });
  }
}
const SIGN_INS = { google: "Google", apple: "Apple", github: "GitHub", dev: "Test account" };

// Reading a device's address from its light. For a few minutes after it
// joins a network a device blinks where it is, and the camera can follow
// that when the network gives this phone no way to ask. The reader is
// fetched only now: most people never need it.
function readTheLight(step, { read, back }) {
  say("");
  const stop = new AbortController();
  show(`<h1>Point the camera at its light</h1>
    <p class="expect">${light("address")}<span>For five minutes after it joins your Wi-Fi, the device's light flickers green. The flicker is its address.</span></p>
    <div class="view"><video id="eye" playsinline muted></video></div>
    <p id="eyeText">Hold the phone still, about a hand's length from the light. It takes around ten seconds.</p>
    <div class="actions"><button id="stopEye" class="quiet">Cancel</button></div>`, {
    stopEye: () => { stop.abort(); back(); },
  }, step);
  // Long enough for two turns of the longest pattern. After that the
  // likeliest reason is that the device has stopped telling.
  const late = setTimeout(() => {
    $("eyeText").textContent = "Nothing yet. If its light is steady green, it has stopped telling its address: switch the device off and on again, wait for its light to flicker green, and point the camera at it.";
  }, 30000);
  (async () => {
    try {
      const { watch } = await import("./blink.js");
      const address = await watch($("eye"), stop.signal, (reading) => {
        clearTimeout(late);
        $("eyeText").textContent = reading ? "Reading its address. Keep still." : "Looking for a flickering green light.";
      });
      counters.addressRead = `${address.host}:${address.port}`;
      await read(address);
    } catch (error) {
      if (stop.signal.aborted) return;
      back();
      say(error.name === "NotAllowedError" ? "Allow the camera, so that this phone can read the light." : String(error.message || error), true);
    } finally {
      clearTimeout(late);
    }
  })();
}

// A device this phone knows and cannot reach. It may be off, or the phone
// may be somewhere else, or its address may have changed while this phone
// has no way to ask for the new one: then the light can say.
function lost(device) {
  say("");
  // A device on the tailnet: away from home, Tailscale is the way in.
  if (onTailnet(device)) {
    show(`<h1>Turn on Tailscale to reach <b></b></h1>
      <p>This phone isn't on the same network as <span class="name"></span>, and can't reach it through Tailscale.</p>
      ${plan([["Open the Tailscale app.", ""], ["Switch it on, then come back here.", ""]])}
      <p class="note">Still nothing? Check that <span class="name"></span> has power.</p>
      <div class="actions"><button id="retry">Try again</button>${device.wifi ? `<button id="straight" class="quiet">I'm at home and my Wi-Fi is down</button>` : ""}
        <button id="others" class="quiet">Back to your devices</button></div>`, {
      retry: () => visit(device),
      ...(device.wifi ? { straight: () => joinBackup(device) } : {}),
      others: () => devices(),
    });
    whole(document.querySelector("#panel b"), device.name);
    for (const span of document.querySelectorAll("#panel .name")) whole(span, device.name);
    return;
  }
  show(`<h1>Could not reach <b></b></h1>
    <p>Check that it has power and that this phone is on the same Wi-Fi network. If the phone uses a VPN, switch it off for a moment.</p>
    ${device.wifi ? `<p>Is your Wi-Fi down? Then <span class="name"></span> makes a Wi-Fi network of its own, and this phone can join that.</p>` : ""}
    <p class="expect">${light("address")}<span>If its address has changed, this phone can read the new one from its light. Switch the device off and on again; when its light flickers green, use the camera.</span></p>
    <div class="actions"><button id="retry">Try again</button>${device.wifi ? `<button id="straight" class="quiet">My Wi-Fi is down</button>` : ""}
      <button id="camera" class="quiet">Use the camera</button><button id="others" class="quiet">Back</button></div>`, {
    retry: () => visit(device),
    ...(device.wifi ? { straight: () => joinBackup(device) } : {}),
    camera: () => readTheLight(0, {
      read: async (address) => {
        // Look there first, and forget it again if the device is not there.
        const book = addresses(device);
        device.addresses = [address, ...book.filter((known) => !sameAddress(known, address))];
        try {
          await open(device);
        } catch (error) {
          device.addresses = book;
          lost(device);
          say(error.unreachable ? `Read ${address.host} from the light, and could not connect there.` : String(error.message || error), true);
        }
      },
      back: () => lost(device),
    }),
    others: () => devices(),
  });
  whole(document.querySelector("#panel b"), device.name);
  if (device.wifi) whole(document.querySelector("#panel .name"), device.name);
}

// Reaching a device over its own Wi-Fi while the owner's is gone. The person has to
// join it, which a page cannot do for them; the phone remembers it, and next time
// there is nothing to do.
function joinBackup(device) {
  say("");
  show(`<h1>Join its own Wi-Fi</h1>
    <p>When your Wi-Fi has been down for a minute, <b></b> makes a network of its own.</p>
    <output id="wifiPassword" class="code"></output>
    <button id="copy" class="quiet">Copy the password</button>
    ${plan([
    ["Open this phone's Wi-Fi settings", ""],
    [`Join <span class="whole" id="wifiName"></span>`, "With the password above. If the phone says there is no internet, choose to stay connected."],
    ["Come back to this page", "It carries on by itself."]])}
    <div class="actions"><button id="onIt">I've joined it</button><button id="back" class="quiet">Back</button></div>`, {
    copy: async () => { await copyText(device.wifi.password); say("Copied."); },
    onIt: async () => {
      say(`Connecting to ${device.name}…`);
      let transport;
      try { transport = await ownWifi.dial(device); } catch {
        throw new Error(`This phone is not on ${device.wifi.name} yet. Not in the list? It takes a minute to appear after your Wi-Fi goes.`);
      }
      await open(device, transport);
    },
    back: () => lost(device),
  });
  whole(document.querySelector("#panel b"), device.name);
  $("wifiName").textContent = device.wifi.name;
  $("wifiPassword").textContent = device.wifi.password;
  onReturn($("onIt"));
}

// Which devices make a Wi-Fi network of their own when the owner's is down.
function backupWifi(message = "", isError = false) {
  say("");
  show(`<h1>Backup Wi-Fi</h1>
    <p>When your Wi-Fi has been down for a minute, a device can make a small Wi-Fi network of its own. Once this phone joins it, the device works as usual, without the internet.</p>
    <ul class="switches" id="switches"></ul>
    <p class="note">Nothing to write down: when a device cannot be reached, this phone shows you the name and the password.</p>
    <div class="actions"><button id="done">Done</button></div>`, { done: () => settings() });
  for (const device of vault.data.devices) {
    const li = document.createElement("li");
    li.innerHTML = `<label><span><b></b><small></small></span><input type="checkbox" role="switch" class="switch"></label>`;
    li.querySelector("b").textContent = device.name;
    li.querySelector("small").textContent = device.wifi ? device.wifi.name : "Off";
    const toggle = li.querySelector("input");
    toggle.checked = Boolean(device.wifi);
    toggle.setAttribute("aria-label", `Backup Wi-Fi of ${device.name}`);
    toggle.addEventListener("change", async () => {
      for (const other of document.querySelectorAll("#switches input")) other.disabled = true;
      let connection;
      try {
        say(`Connecting to ${device.name}…`);
        connection = await connect(device, () => {});
        const { status, ownWifi: told } = await connection.ask({ setOwnWifi: toggle.checked });
        if (status === Status.NOT_OWNER) throw new Error(`Only the person who set up ${device.name} can change that.`);
        if (!told) throw new Error(`${device.name} cannot make a network of its own. It may need newer firmware.`);
        ownWifi.learn(device, told);
        await vault.save();
        backupWifi(told.on ? `${device.name} makes its own Wi-Fi when yours is down.` : `${device.name} makes no Wi-Fi of its own.`);
      } catch (error) {
        backupWifi(error.unreachable ? `Could not reach ${device.name}. Try again when it is on.` : String(error.message || error), true);
      } finally {
        try { connection?.close(); } catch {}
      }
    });
    $("switches").append(li);
  }
  say(message, isError);
}

// ------------------------------------------------------------- Tailscale
//
// Access from anywhere: the device joins its owner's Tailscale network
// (docs/protocols/app.md#tailscale). The owner signs in to Tailscale in a
// window the device's sign-in address opens, and approves it; or gives an
// auth key. Then this phone checks, once, whether it reaches the device
// there too. Offered after setup ("Local access only" chosen by default)
// and in Settings, never pushed.

const TS_STATES = { [TailscaleState.OFF]: "off", [TailscaleState.STARTING]: "starting", [TailscaleState.SIGN_IN]: "sign-in", [TailscaleState.JOINED]: "joined" };
const TAILSCALE_APP = "https://tailscale.com/download";

// What the device says of Tailscale, or null from one that has no
// Tailscale (or would not say).
const tailscaleStatus = async (connection) => {
  const { tailscale: told } = await connection.ask({ tailscale: {} }).catch(() => ({}));
  if (!told) return null;
  const state = { state: TS_STATES[told.state] || "trouble" };
  if (state.state === "sign-in") state.url = told.signInUrl;
  if (state.state === "joined") Object.assign(state, { ipv4: told.ipv4.join("."), name: told.name });
  return state;
};

async function tailscaleOn(device, connection, authKey = "") {
  const { status } = await connection.ask({ tailscaleOn: { host: CONTROL.host, port: CONTROL.port, controlKey: unhex(CONTROL.key), authKey } });
  if (status === Status.NOT_OWNER) throw new Error(`Only the person who set up ${device.name} can change how it is reached.`);
  if (status !== Status.OK) throw new Error(`${device.name} cannot use Tailscale.`);
}

async function tailscaleOff(device, connection) {
  const { status } = await connection.ask({ tailscaleOff: {} });
  if (status === Status.NOT_OWNER) throw new Error(`Only the person who set up ${device.name} can change how it is reached.`);
  await refreshAddresses(device, connection);
}

// The device's addresses again, now that its tailnet ones have come or
// gone, kept for next time.
async function refreshAddresses(device, connection) {
  const told = reportedAddresses((await connection.ask({ addresses: {} })).addresses || { address: [] });
  const before = JSON.stringify(device.addresses);
  device.addresses = [addresses(device)[0], ...told].filter((a, i, all) => a && all.findIndex((b) => sameAddress(a, b)) === i).slice(0, MAX_ADDRESSES);
  // An address of the tailnet the device has left is not one any more.
  if (!told.some(isTailnet)) device.addresses = device.addresses.filter((a) => !isTailnet(a));
  if (JSON.stringify(device.addresses) !== before && vault.data.devices.includes(device)) await vault.save();
}

// Asks for the device's Tailscale state until `until` likes it, `stop` is
// set or the time is up. The last state seen.
async function tailscaleWait(connection, until, { seconds = 30, stop = {} } = {}) {
  const deadline = Date.now() + seconds * 1000;
  let state = null;
  while (!stop.stopped && Date.now() < deadline) {
    state = await tailscaleStatus(connection);
    if (!state || until(state)) return state;
    await new Promise((resolve) => setTimeout(resolve, 800));
  }
  return state;
}

// Only Tailscale's own sign-in page, or a test's on this computer.
const signInPage = (url) => {
  try {
    const { protocol, hostname } = new URL(url);
    if (protocol === "https:") return url;
    return protocol === "http:" && ["127.0.0.1", "localhost"].includes(hostname) && ["127.0.0.1", "localhost"].includes(location.hostname) ? url : null;
  } catch { return null; }
};

// Whether this phone reaches the device at its tailnet address: one try.
async function reachesTailnet(device, ipv4) {
  const port = addresses(device)[0]?.port || 443;
  let transport;
  try {
    transport = dial(device, { host: ipv4, port });
    const ok = await Promise.race([transport.ready.then(() => true), new Promise((resolve) => setTimeout(resolve, 8000, false))]);
    if (ok) tailnet.learn(true);
    return ok;
  } catch {
    return false;
  } finally {
    try { transport?.close(); } catch {}
  }
}

// The three steps, as they stand: `at` is the one under way.
const plan = (steps, at = -1) => `<ol class="plan">${steps.map(([title, detail], i) =>
  `<li data-at="${at < 0 ? "" : i < at ? "done" : i === at ? "now" : "later"}"><span class="n">${at >= 0 && i < at ? TICK : i + 1}</span><span><b>${title}</b><small>${detail}</small></span></li>`).join("")}</ol>`;
const TICK = '<svg viewBox="0 0 12 12" aria-hidden="true"><path d="M2.5 6.2l2.3 2.3 4.7-5"/></svg>';

// After setting a device up: how it is to be reached. Resolves when the
// person goes on to the device.
function afterSetup(device, connection) {
  return new Promise((resolve) => (async () => {
    if (!tailscaleOffered()) return resolve();
    const state = await tailscaleStatus(connection);
    // A device without Tailscale, or one already on a tailnet: nothing to ask.
    if (!state || state.state !== "off") return resolve();
    reachChoice(device, connection, resolve);
  })().catch(() => resolve()));
}

function reachChoice(device, connection, done) {
  say("");
  show(`<h1><b></b> is set up</h1><p>How do you want to reach it?</p>
    <div class="choices" role="radiogroup">
      <label class="choice"><input type="radio" name="reach" value="local" checked><span><b>Local access only</b><small>From phones and computers on your home network.</small></span></label>
      <label class="choice"><input type="radio" name="reach" value="anywhere"><span><b>Access from anywhere with Tailscale</b><small>For people who use Tailscale already. Can be added later in Settings.</small></span></label>
    </div>
    <div class="actions"><button id="go"></button></div>`, {
    go: () => {
      if (document.querySelector("[name=reach]:checked").value === "local") return done();
      addToTailnet(device, connection, { done, back: () => reachChoice(device, connection, done) });
    },
  });
  whole(document.querySelector("#panel h1 b"), device.name);
  const label = () => {
    const anywhere = document.querySelector("[name=reach]:checked").value === "anywhere";
    $("go").textContent = anywhere ? "Set up Tailscale" : `Open ${device.name}`;
  };
  for (const radio of document.querySelectorAll("[name=reach]")) radio.addEventListener("change", label);
  label();
}

// Puts the device on its owner's tailnet. `done` is where to go once it
// is, by a button saying `onward`; `back` is where "Not now" and "Cancel" go.
function addToTailnet(device, connection, { done, back, onward = `Open ${device.name}` }) {
  const name = device.name;
  const steps = [
    ["Sign in to Tailscale", "Or make an account. A Tailscale window opens."],
    [`Approve ${name}`, "It asks to join. Nothing to copy or type."],
    ["Use Tailscale on this phone", "Signed in to the same account."],
  ];
  const named = (html) => html.replaceAll("{name}", `<span class="whole">${name.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`)}</span>`);
  let stop = { stopped: true };

  // Joined: the device's new addresses are kept, and this phone checks
  // whether it reaches it there.
  const joined = async (state) => {
    stop.stopped = true;
    await refreshAddresses(device, connection).catch(() => {});
    if (await reachesTailnet(device, state.ipv4)) return reachable(state);
    thisPhone(state);
  };

  const signIn = () => {
    say("");
    show(named(`<h1>Add {name} to your Tailscale network</h1>
      <p>Tailscale connects your devices privately, wherever they are. It is free for personal use.</p>${plan(steps)}
      <div class="actions"><button id="continue">Continue with Tailscale</button>
        <button id="key" class="quiet">Use an auth key instead</button><button id="later" class="quiet">Not now</button></div>`), {
      continue: async () => {
        // Opened now, while the tap still counts, and pointed at the
        // sign-in page once the device has one. Kept linked to this page so
        // that this page can close it once the device is approved, which
        // brings the person back here (Tailscale's sign-in has no way to
        // send them back itself). The link is to Tailscale's own sign-in
        // page only, which already decides who joins the tailnet.
        const page = window.open("about:blank", "tailscale");
        try {
          await tailscaleOn(device, connection);
          say(`${name} is asking Tailscale to join…`);
          const state = await tailscaleWait(connection, (s) => ["sign-in", "joined", "trouble"].includes(s.state), { seconds: 30 });
          if (state?.state === "joined") { page?.close(); return joined(state); }
          const url = state?.state === "sign-in" && signInPage(state.url);
          if (!url) throw new Error(`${name} could not reach Tailscale. Check that it is online, then try again.`);
          if (page) page.location = url;
          approve(url, page);
        } catch (error) {
          page?.close();
          throw error;
        }
      },
      key: () => withKey(),
      later: () => back(),
    });
  };

  // `page` is the Tailscale window, closed once the device is approved;
  // none when the browser would not open one.
  const approve = (url, page = null) => {
    say(page ? "" : "This browser stopped the Tailscale window from opening. Open it with the button below.");
    show(named(`<h1>Approve {name} in Tailscale</h1>
      <p>A Tailscale window has opened. Sign in there and approve the device. This screen moves on by itself.</p>
      <ol class="plan" id="progress"><li data-at="done"><span class="n">${TICK}</span><span><b>{name} asked to join</b></span></li>
        <li data-at="now"><span class="n"></span><span><b>Waiting for your approval</b></span></li>
        <li data-at="later"><span class="n"></span><span><b>Checking this phone</b></span></li></ol>
      <div class="actions"><button id="reopen" class="quiet" data-meanwhile>Open the Tailscale window again</button>
        <button id="cancel" class="quiet" data-meanwhile>Cancel</button></div>`), {
      reopen: () => { page = window.open(url, "tailscale") || page; },
      cancel: async () => {
        stop.stopped = true;
        await tailscaleOff(device, connection).catch(() => {});
        back();
      },
    });
    stop = { stopped: false };
    const mine = stop;
    (async () => {
      const state = await tailscaleWait(connection, (s) => {
        if (s.state === "sign-in" && signInPage(s.url)) url = s.url;
        return s.state === "joined" || s.state === "trouble" || s.state === "off";
      }, { seconds: 15 * 60, stop: mine });
      if (mine.stopped) return;
      if (state?.state === "joined") {
        // Back here. Where Tailscale's page has cut the link itself, this
        // does nothing and the person switches back by hand.
        try { page?.close(); } catch {}
        const rows = document.querySelectorAll("#progress li");
        rows[1].dataset.at = "done"; rows[1].querySelector(".n").innerHTML = TICK;
        rows[1].querySelector("b").textContent = "Approved";
        rows[2].dataset.at = "now";
        return joined(state);
      }
      signIn();
      say(`${name} was not approved. Try again when you're ready.`, true);
    })().catch((error) => say(String(error.message || error), true));
  };

  const withKey = () => {
    say("");
    show(named(`<h1>Add with an auth key</h1>
      <p>For a tailnet that tags its devices or asks an admin to approve them. Make a key in the Tailscale admin console, under Settings, then Keys. A one-off key is best.</p>
      <label for="authKey">Auth key</label>${secret("authKey", "off")}
      <p class="note">It goes to {name} over your encrypted connection and is not kept anywhere else.</p>
      <div class="actions"><button id="add">Add {name}</button><button id="signin" class="quiet">Sign in to Tailscale instead</button></div>`), {
      add: async () => {
        const key = $("authKey").value.trim();
        if (!/^tskey-/.test(key)) throw new Error("That is not a Tailscale auth key. They start with tskey-.");
        await tailscaleOn(device, connection, key);
        say(`${name} is joining your tailnet…`);
        const state = await tailscaleWait(connection, (s) => ["sign-in", "joined", "trouble"].includes(s.state), { seconds: 45 });
        if (state?.state === "joined") return joined(state);
        if (state?.state === "sign-in" && signInPage(state.url)) return approve(state.url);
        await tailscaleOff(device, connection).catch(() => {});
        throw new Error(state?.state === "trouble" ? "Tailscale did not accept that key." : `${name} could not reach Tailscale. Check that it is online, then try again.`);
      },
      signin: () => signIn(),
    });
    $("authKey").focus();
  };

  // On the tailnet, and this phone does not reach it there yet.
  const thisPhone = (state) => {
    say("");
    show(named(`<h1>Now this phone</h1>
      <p>{name} is on your Tailscale network. To reach it away from home, this phone needs Tailscale too, signed in to the same account.</p>
      <div class="app"><span><b>Tailscale app</b><small>Install it, sign in, and switch it on.</small></span><a href="${TAILSCALE_APP}" target="_blank" rel="noopener noreferrer">Get</a></div>
      <p class="note">Already on? Check, and this phone will use the Tailscale address from now on.</p>
      <div class="actions"><button id="check">Check this phone</button><button id="home" class="quiet">Only at home on this phone</button></div>`), {
      check: async () => {
        say("Checking…");
        if (await reachesTailnet(device, state.ipv4)) return reachable(state);
        say("This phone cannot reach it through Tailscale yet. Is Tailscale on, and signed in to the same account?", true);
      },
      home: () => done(),
    });
  };

  const reachable = (state) => {
    say("");
    show(named(`<h1>Reachable from anywhere</h1>
      <p>{name} now answers on your Tailscale network as well as at home. This phone tries Tailscale first.</p>
      <dl class="facts"><div><dt>On Tailscale as</dt><dd id="tsName"></dd></div><div><dt>Address</dt><dd id="tsAddress"></dd></div>
        <div><dt>At home</dt><dd>{name}.local</dd></div></dl>
      <div class="actions"><button id="open"></button></div>`), { open: () => done() });
    $("open").textContent = onward;
    $("tsName").textContent = state.name.split(".")[0] || name;
    $("tsAddress").textContent = state.ipv4;
  };

  signIn();
}

// Settings: which devices are on the tailnet, each with its switch.
function awayFromHome(message = "", isError = false) {
  say("");
  const list = vault.data.devices;
  show(`<h1>Away from home</h1>
    <p>Devices on your Tailscale network can be reached from anywhere this phone has Tailscale on.</p>
    <ul class="switches" id="switches"></ul>
    <p class="note" id="tsNote"></p>
    <div class="actions"><button id="done">Done</button></div>`, { done: () => settings() });
  $("tsNote").textContent = (tailnet.works ? "This phone has reached your tailnet, so it tries Tailscale first. " : "")
    + "Switching a device on runs the same three steps as at setup. Switching it off takes it off your tailnet.";
  for (const device of list) {
    const on = onTailnet(device);
    const li = document.createElement("li");
    li.innerHTML = `<label><span><b></b><small></small></span><input type="checkbox" role="switch" class="switch"></label>`;
    li.querySelector("b").textContent = device.name;
    li.querySelector("small").textContent = on ? "On your tailnet" : "Home only. Switch on to add it.";
    const toggle = li.querySelector("input");
    toggle.checked = on;
    toggle.setAttribute("aria-label", `Reach ${device.name} from anywhere`);
    toggle.addEventListener("change", async () => {
      for (const other of document.querySelectorAll("#switches input")) other.disabled = true;
      let connection;
      try {
        say(`Connecting to ${device.name}…`);
        connection = await connect(device, () => {});
        if (toggle.checked) {
          const back = () => { try { connection.close(); } catch {} awayFromHome(); };
          return addToTailnet(device, connection, { done: back, back, onward: "Done" });
        }
        say(`Taking ${device.name} off your tailnet…`);
        await tailscaleOff(device, connection);
        connection.close();
        awayFromHome(`${device.name} is reachable at home only.`);
      } catch (error) {
        try { connection?.close(); } catch {}
        awayFromHome(error.unreachable ? `Could not reach ${device.name}. Try again at home.` : String(error.message || error), true);
      }
    });
    $("switches").append(li);
  }
  say(message, isError);
}

// Opens a device from the list.
const visit = (device) => open(device).catch((error) => {
  if (!error.unreachable) return say(String(error.message || error), true);
  lost(device);
});

// The list of devices. Nothing is connected to until the person picks a
// device. Its rows move and go the way a phone's do (rows.js): hold and
// drag, swipe away, or "Edit" for the same as buttons. A device taken off
// can be had back at once ("Undo"); it is not reset, and scanning its code
// adds it back later. Every change is saved as it is made.
function devices(message = "", isError = false, lost = false) {
  // Somebody came back without a phone: the others may be the ones that are gone. Said until they
  // have been to the settings.
  const others = vault.browsers().filter(({ here }) => !here);
  if (storage.getItem(CAME_BACK) && others.length) {
    vault.news = [];
    message ||= `${others.map(({ name }) => name).join(" and ")} can still open your devices. If you have lost a phone, remove it in Settings.`;
  }
  if (vault.news.length) message ||= `${vault.news.splice(0).join(" and ")} can now open your devices. If that was not you, see Settings.`;
  if (vault.again.length) message ||= `${vault.again.splice(0).join(" and ")} can open your devices again: whoever removed it was removed too. If it should stay out, see Settings.`;
  if (vault.gone.length) message ||= `${vault.gone.splice(0).join(" and ")} was removed from your phones and computers.`;
  if (wasLeftOut()) message ||= `${whyLeftOut(wasLeftOut())} See Settings.`;
  const stale = oldGroups();
  if (stale.length) message ||= `Your old backup code still works with ${inWords(stale.flat().map(({ name }) => name))}. ${stale.flat().length === 1 ? "Open it here once." : stale.length === 1 ? "Open one of them here once." : "Open them here once."}`;
  if (HOST) {
    atHome = true;
    say("");
    $("panel").replaceChildren($("status"));
    return void landing.show(message, isError, lost);
  }
  say(message, isError);
  const list = vault.data.devices;
  if (!list.length) {
    return show(`<h1>No devices yet</h1><p>Scan the QR code on a device with this phone's camera to add it.</p>${stage("still")}`);
  }
  show(`<div class="title"><h1>Your devices</h1><button id="edit" class="text" data-meanwhile>Edit</button></div>
    <ul class="devices" id="list"></ul>
    <p id="hint" class="note hint"></p>
    <div id="toast" class="toast" role="status" hidden><span></span><button id="undo" type="button" class="text">Undo</button></div>`);
  // Everything that is not a device lives behind the gear.
  $("settings").hidden = false;
  let editing = false;
  let undo = null;
  let hide = 0;
  // Where each can be reached, once any is on a tailnet.
  const anyAway = list.some(onTailnet);
  const control = rows($("list"), list, {
    label: (device) => device.name,
    detail: anyAway ? (device) => (onTailnet(device) ? "Anywhere" : "Home only") : null,
    open: (device) => visit(device),
    moved: async (from, to) => {
      list.splice(to, 0, ...list.splice(from, 1));
      await vault.save();
    },
    removed: async (device, at) => {
      list.splice(list.indexOf(device), 1);
      await vault.save();
      const toast = $("toast");
      toast.querySelector("span").textContent = `${device.name} removed`;
      toast.hidden = false;
      undo = async () => {
        list.splice(Math.min(at, list.length), 0, device);
        await vault.save();
        devices();
      };
      clearTimeout(hide);
      hide = setTimeout(() => { toast.hidden = true; undo = null; if (!list.length) devices(); }, 6000);
    },
  });
  $("undo").addEventListener("click", () => { clearTimeout(hide); undo?.(); });
  $("edit").addEventListener("click", () => {
    editing = !editing;
    control.edit(editing);
    $("edit").textContent = editing ? "Done" : "Edit";
  });
  // Said once, on a phone that has more than one device to order.
  const hint = "home-secure/hint/rows";
  try {
    if (list.length > 1 && !storage.getItem(hint)) {
      $("hint").textContent = "Hold a device to move it, or swipe it away.";
      storage.setItem(hint, "1");
    }
  } catch {}
}

// What is not a device: the account the list is shared through, and the
// backup file. Reached from the gear on the list.
function settings() {
  say("");
  if (vault.locks().length > 1) storage.removeItem(CAME_BACK);
  const list = vault.data.devices;
  const away = list.filter(onTailnet).length;
  const count = (n) => (n === list.length ? (n === 1 ? "your device" : `all ${n} devices`) : `${n} of ${list.length} devices`);
  const tailscale = tailscaleOffered() && list.length ? `<h2>Away from home</h2>
    <button id="away" class="row" type="button"><span><b>Tailscale</b><small>${away ? `On for ${count(away)}` : "Off"}</small></span><span class="chevron" aria-hidden="true"></span></button>` : "";
  const backed = list.filter((device) => device.wifi).length;
  const down = list.length ? `<h2>When your Wi-Fi is down</h2>
    <button id="down" class="row" type="button"><span><b>Backup Wi-Fi</b><small>${backed ? `On for ${count(backed)}` : "Off"}</small></span><span class="chevron" aria-hidden="true"></span></button>` : "";
  const who = list.length ? `<h2>People</h2>
    <button id="people" class="row" type="button"><span><b>Who can use your devices</b><small id="howMany"></small></span><span class="chevron" aria-hidden="true"></span></button>` : "";
  const sorted = list.some((device) => !device.shared) ? `<h2>Groups</h2>
    <button id="groups" class="row" type="button"><span><b>Groups of devices</b><small id="howGrouped"></small></span><span class="chevron" aria-hidden="true"></span></button>` : "";
  // For whoever decides about them, and where there is something to say.
  const decides = list.some((device) => device.happens);
  const together = decides ? `<h2>Together</h2>
    <button id="rules" class="row" type="button"><span><b>When something happens</b><small>One device does something for another</small></span><span class="chevron" aria-hidden="true"></span></button>
    ${list.length > 1 ? `<button id="sharing" class="row" type="button"><span><b>What devices share</b><small>And which ones may change it</small></span><span class="chevron" aria-hidden="true"></span></button>` : ""}` : "";
  const passes = async (use) => people(async (_, page) => use(await import("./passes.js"), page));
  const known = vault.wifi;
  const wifi = known ? `<h2>Wi-Fi for new devices</h2>
    <div class="row"><span><b id="wifiName"></b><small id="wifiNote"></small></span><button id="forget" class="link" type="button">Forget</button></div>` : "";
  const sharing = signedIn() && sync.state !== "other";
  // Said once there is something to say: only where a device has an SD card.
  const at = wasLeftOut() ? 0 : locally.at;
  const copies = at ? `
    <div class="row"><span><b>In step through your devices</b><small id="inStep"></small></span></div>
    <p class="note">What you change here reaches the others when they next open one of your devices, with no internet needed. Your devices keep it encrypted and cannot read it.</p>` : "";
  const forgotten = (gone) => {
    $("wifiNote").textContent = gone ? "Forgotten. The next device will ask." : "Filled in when you set up the next one.";
    $("forget").textContent = gone ? "Undo" : "Forget";
  };
  const left = wasLeftOut() ? `<button id="left" class="row" type="button"><span><b>This one is not in step</b><small id="whyLeft"></small></span><span class="chevron" aria-hidden="true"></span></button>` : "";
  const several = sharing || at || vault.locks().length > 1 || vault.data.devices.length > 0;
  const stale = oldGroups();
  const phones = left || several ? `<h2>Your phones and computers</h2>${left}
    ${several ? `<button id="others" class="row" type="button"><span><b>Phones and computers</b><small>${vault.locks().length === 1 ? "Only this one" : vault.locks().length}</small></span><span class="chevron" aria-hidden="true"></span></button>` : ""}${copies}` : "";
  show(`<h1>Settings</h1>${left ? phones : ""}${who}${sorted}${together}${tailscale}${down}${wifi}${left ? "" : phones}
    ${at && !LOOKUP ? "" : `<h2>Your account</h2>
    <div id="finding"><p class="note">No account server here: this list stays in this ${HOST ? "app" : "browser"}.</p></div>`}
    <h2>Language</h2>
    <button id="language" class="row" type="button"><span><b translate="no">${tongue.name}</b></span><span class="chevron" aria-hidden="true"></span></button>
    <h2>Backup</h2>
    ${stale.length ? `<button id="stale" class="row" type="button"><span><b>Your old backup code</b><small id="whoTakes"></small></span><span class="chevron" aria-hidden="true"></span></button>` : ""}
    ${Number(storage.getItem(KEPT_AT)) ? `<p class="note">If you lose this phone, scan the code on any of your devices with a new one and enter your backup code.</p>` : ""}
    <p class="note">A file that holds your devices and identity, encrypted. With it and your backup code you can set up a new phone. ${at ? "One is enough: your devices tell the new phone what has changed since." : "Save a new one after adding devices."}</p>
    <button id="download" class="quiet">Save backup file</button>
    ${left ? "" : `<button id="newCode" class="quiet">Make a new backup code</button>`}
    <div class="actions"><button id="done">Done</button></div>`, {
    download: saveBackupFile,
    ...(stale.length ? { stale: () => tellNewCode(() => settings()) } : {}),
    ...(left ? {} : { newCode: () => newBackupCode() }),
    language: () => languages(),
    done: () => devices(),
    ...(left ? { left: () => catchUp() } : {}),
    ...(tailscale ? { away: () => awayFromHome() } : {}),
    ...(down ? { down: () => backupWifi() } : {}),
    ...(who ? { people: () => people((it, page) => it.people(page)) } : {}),
    ...(sorted ? { groups: () => people((_, page) => import("./fleets.js").then(({ groups }) => groups(page))) } : {}),
    ...(together ? { rules: () => passes((it, page) => it.rules(page)) } : {}),
    ...(together && list.length > 1 ? { sharing: () => passes((it, page) => it.sharing(page)) } : {}),
    ...(several ? { others: async () => {
      const { join, page } = await joinPage(() => settings(), (message) => devices(message));
      join.others(page, sharing ? vault.data.lookup.session : null);
    } } : {}),
    ...(wifi ? { forget: async () => {
      const gone = Boolean(vault.wifi);
      vault.setWifi(gone ? null : known);
      await vault.save();
      forgotten(gone);
    } } : {}),
  });
  if (who) {
    $("howMany").textContent = "Only you";
    people(async (it, page) => {
      const count = await it.count(page);
      if ($("howMany") && count > 1) $("howMany").textContent = count === 2 ? "You and one other person" : `You and ${count - 1} others`;
    }).catch(() => {});
  }
  if (sorted) people(async (_, page) => { const number = await (await import("./fleets.js")).count(page); if ($("howGrouped")) $("howGrouped").textContent = number < 2 ? "All in one group" : `Sorted into ${number} groups`; }).catch(() => {});
  if (left) $("whyLeft").textContent = whyLeftOut(wasLeftOut());
  if (stale.length) whole($("whoTakes"), `Still works with ${inWords(stale.flat().map(({ name }) => name))}`);
  if (at) $("inStep").textContent = `As of ${new Date(at).toLocaleString(undefined, { weekday: "long", day: "numeric", month: "long", hour: "numeric", minute: "2-digit" })}`;
  if (wifi) { whole($("wifiName"), known.network); forgotten(false); }
  offerSignIn($("finding"), () => settings());
}

// What the app says things in. Whether people have checked that is said above (tongue.js).
function languages() {
  const all = [["", "English"], ...Object.entries(TONGUES)];
  show(`<h1>Language</h1><div>${all.map(([code, name]) => `<button id="tongue-${code || "en"}" class="row" type="button" lang="${code || "en"}" aria-pressed="${name === tongue.name}"><span><b translate="no">${name}</b></span></button>`).join("")}</div>
    <div class="actions"><button id="done">Done</button></div>`, {
    ...Object.fromEntries(all.map(([code]) => [`tongue-${code || "en"}`, async () => { await tongue.choose(code); languages(); }])),
    done: () => settings(),
  });
}

// What this browser lacks, in a sentence, or nothing. There is no lesser
// mode for a browser that cannot do it all.
async function unsupported() {
  if (!("WebTransport" in window)) return "This one cannot open the kind of connection devices need.";
  if (HOST) return "";
  if (!window.PublicKeyCredential) return "This one has no passkeys.";
  const can = await PublicKeyCredential.getClientCapabilities?.().catch(() => null);
  if (can && can["extension:prf"] === false) return "This one's passkeys cannot protect stored data.";
  return "";
}

$("settings").addEventListener("click", () => settings());

// What the app asks of the page, once the vault is open. What goes wrong is said
// on the list.
let landing = null;
async function inTheApp() {
  document.documentElement.classList.add("in-app");
  const { landing: make } = await import("./places.js");
  landing = make({ host: HOST, vault, lost, words: tongue.text, detail: (device) => (vault.data.devices.some(onTailnet) ? (onTailnet(device) ? "Anywhere" : "Home only") : ""),
    open: (device, title) => open(device, undefined, undefined, title) });
  const asked = (what) => async (...given) => {
    if (!vault.key) return;
    try { await what(...given); } catch (error) { devices(String(error.message || error), true); }
  };
  window.homeSecureApp = {
    ...Object.fromEntries(["open", "rename", "remove", "undo", "order"].map((name) => [name, asked(landing[name])])),
    leave: asked(() => (opened ? opened.leave() : devices())),
    settings: asked(() => settings()),
    // Another language, or "" for English: the list says that nobody has checked it, too.
    tongue: async (code) => { await tongue.choose(code, true); if (vault.key) await landing.show(); },
    // A code that was scanned, or a link: what follows its "#".
    scanned: asked(async (code) => {
      if (code.startsWith("join.")) {
        const joining = (await import("./join.js")).read(code);
        if (!joining) throw new Error("That is not a Home Secure code.");
        return letIn(joining);
      }
      try { Object.assign(setup, { at: 0, troubled: false, onItsWifi: false }); await setup.learn(code); } catch { throw new Error("That is not a Home Secure code."); }
      if (!setup.routes.length) throw new Error("That device is set up over Bluetooth, which this app cannot use yet.");
      if (vault.data.devices.some((d) => sameDevice(d.pairing, code))) throw new Error("That device is in your list already.");
      if (!canSetUp(code)) throw new Error(HAS_AN_OWNER);
      add(code);
    }),
  };
}

async function boot() {
  // The app's files, kept for opening with no internet (sw.js).
  if (HOST) await inTheApp();
  else navigator.serviceWorker?.register("sw.js").catch(() => {});
  call = await loadModule();
  // The pairing code arrives in the URL fragment, which is never sent to
  // the server. It is a secret: take it out of the address bar and history.
  let pairing = location.hash.slice(1);
  let joining = null, meeting = null, pass = null;
  if (pairing) {
    history.replaceState(null, "", location.pathname + location.search);
    if (pairing.startsWith("join.")) {
      joining = (await import("./join.js")).read(pairing);
      pairing = "";
      if (!joining) say("That is not a Home Secure code.", true);
    } else if (pairing.startsWith("meet.")) {
      meeting = (await import("./people.js")).read(pairing);
      pairing = "";
      if (!meeting) say("That is not a Home Secure code.", true);
    } else if (pairing.startsWith("pass.")) {
      pass = (await import("./passes.js")).read(pairing);
      // It stays in the address, so that it is there again after a reload.
      if (pass) history.replaceState(null, "", `${location.pathname}${location.search}#${pairing}`);
      else say("That is not a Home Secure code.", true);
      pairing = "";
    } else try { await setup.learn(pairing); } catch { pairing = ""; say("That is not a Home Secure code.", true); }
  }
  const missing = await unsupported();
  if (missing) {
    return show(`<h1>This browser can't be used</h1>
      <p>Home Secure only runs where it can connect to your devices securely and keep your keys safe. ${missing}</p>
      <p>The current Chrome on Android and Safari on an up-to-date iPhone both can.</p>${stage("still")}`);
  }
  if (pass) return visitor(pass);
  if (pairing && !setup.routes.length) {
    return show(`<h1>Set this device up in another browser</h1>
      <p>It is set up over Bluetooth, which this browser cannot use. Scan its code again with Chrome on an Android phone, or open Chrome on a computer that has Bluetooth.</p>${stage("still")}`);
  }
  lock(pairing, joining, "", meeting);
}

// Scanning a code while the app is open changes only what is after the "#".
addEventListener("hashchange", () => { if (location.hash.length > 1) location.reload(); });

// For tests.
window.homeSecure = {
  counters, devices: () => vault.data?.devices.length ?? 0, names: () => names.works,
  tailnet: () => tailnet.works, onTailnet: (i = 0) => onTailnet(vault.data?.devices[i] || {}),
  lookup: (i = 0) => vault.data?.devices[i]?.lookup,
  changes: () => vault.data?.changes,
  route: () => setup.route,
  wifi: (i = 0) => vault.data?.devices[i]?.wifi,
  homeWifi: () => vault.wifi,
  sync: () => sync.run().then(() => sync.state),
  locally: () => locally.run().then(() => locally.state),
  signIn: (provider) => signIn(provider),
};
boot().catch((error) => say(String(error.message || error), true));
