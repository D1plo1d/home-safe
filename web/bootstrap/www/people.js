// Who else may use a person's devices, and what they may do there: the screens, and
// the papers that say it (docs/protocols/access.md). Fetched when somebody opens
// "People", when a device that belongs to a fleet is opened, and for a new person.
//
// An admin's app writes the whole paper anew for each change, signs it with a key that
// only their phones have, and gives it to a device, which tells the others. Every device
// checks it, so nothing here is trusted by anybody.
//
// In the vault: this person's own fleets (fleets.js) and `papers`, by fleet, what this browser has seen
// last. The key that somebody signs with who has not begun the fleet follows from their identity.

import { decode, encode, joined } from "./proto.js";
import { Status } from "./messages.js";
import { Access, Admins, For, Kind, Pass, Signed } from "./access-messages.js";
import { own as ownFleets, picker } from "./fleets.js";
import { grouping } from "./groups.js";

const OP = { publicKey: 1, who: 4, sign: 8, keyHash: 9, check: 10 };
export const MEMBER = 1;
const DAY = 24 * 3600 * 1000;
const utf8 = new TextEncoder(), text = new TextDecoder();
export const same = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]);
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
export const toUrl = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
export const fromUrl = (words) => Uint8Array.from(atob(words.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

// A key from a secret, for one thing.
export async function derive(secret, info, length = 32) {
  const key = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: utf8.encode(info) }, key, 8 * length));
}

// ------------------------------------------------------------------ papers

// What this browser knows of a fleet, and what it can say in it. `id`: in hex; without one,
// the one that the screen is about (`page.fleet`), or the person's usual one.
export async function papers(page, id) {
  const { vault, base64, hex } = page;
  const sign = await page.sign();
  const all = await ownFleets(page), fleet = id || page.fleet || all[0]?.id;
  const begun = all.find((one) => one.id === fleet), ownKey = begun && sign(OP.publicKey, begun.seed);
  const seed = begun ? begun.seed : await derive(vault.identity(), "home-secure/papers/v1");
  const mine = { identity: page.identityOf(vault.identity()), key: sign(OP.keyHash, seed) };
  // `passes`: what this person has given, and for an admin what others have: the paper, and of
  // this person's the secret in its link. `used`: how often, by what it is known by.
  const kept = () => ((vault.data.papers ||= {})[fleet] ||= { admins: [], access: "" });
  // Goes through what this browser has, and then through one more: whether that is good and
  // newer, and four bytes of what it comes to. No device is believed what it hands over.
  function check(...more) {
    const { admins, access: paper, key } = kept();
    const all = [...admins, ...(paper ? [paper] : [])].map(base64.decode).concat(more);
    const length = (n) => new Uint8Array([n >> 16, n >> 8, n]);
    const out = sign(OP.check, begun ? ownKey.slice(0, 1312) : base64.decode(key), ...all.flatMap((one) => [length(one.length), one]));
    return { good: !more.length || out[all.length - 1] === 1, mark: new DataView(out.buffer, all.length).getUint32(0) };
  }
  // Takes one from a device, if it is.
  function take(bytes) {
    if (!bytes || !check(bytes).good) return false;
    const ours = kept(), { kind, says } = read(bytes);
    if (kind === Kind.ACCESS) ours.access = base64.encode(bytes);
    else {
      if (says.version === council().version) ours.admins.pop();
      ours.admins.push(base64.encode(bytes));
    }
    return true;
  }
  const read = (paper) => { const signed = decode(Signed, paper); return { ...signed, says: decode({ [Kind.ADMINS]: Admins, [Kind.ACCESS]: Access, [Kind.PASS]: Pass }[signed.kind], signed.body) }; };
  const council = () => {
    const all = kept().admins.map((paper) => read(base64.decode(paper)));
    return all.at(-1)?.says || { version: 0, need: 1, key: begun ? [{ hash: mine.key }] : [] };
  };
  const access = () => { const { access: paper } = kept(); return paper ? read(base64.decode(paper)).says : null; };
  const fleetBytes = Uint8Array.from(fleet.match(/../g), (byte) => parseInt(byte, 16));
  const signed = (kind, type, says) => sign(OP.sign, seed, new Uint8Array([kind]), encode(type, { fleet: fleetBytes, ...says }));
  // Gives a device the passes that are for it and that it does not have, and hears of others.
  async function passes(connection, { device, cell }) {
    const { status, passes: there } = await connection.ask({ passes: {} });
    if (status !== Status.OK) return false;
    const known = new Map();
    for (let at = 0; at + 20 <= (there?.length || 0); at += 20) known.set(hex(there.slice(at, at + 16)), new DataView(there.buffer, there.byteOffset + at + 16).getUint32(0));
    const ours = kept(), before = JSON.stringify([ours.passes, ours.used]);
    const says = (one) => read(base64.decode(one.paper)).says;
    ours.passes = (ours.passes || []).filter((one) => { const { ended, until, serial } = says(one); return !(ended && serial < Date.now() - 30 * DAY) && !(until && until < Date.now() - DAY); });
    for (const one of ours.passes) {
      const { id, ended, place } = says(one), here = known.has(hex(id));
      const isFor = !place.length || place.some((at) => at.device.length ? same(at.device, device) : at.cell === cell);
      if (!isFor || here === !ended) continue;
      const said = (await connection.ask({ paper: base64.decode(one.paper) })).status;
      if (said === Status.TOO_MANY) throw new Error("This device cannot hold more codes and guests. End one first.");
      // It is over there: somebody else has ended it.
      if (said === Status.NOT_NEWER && !ended) one.over = true;
      if (said === Status.NOT_ALLOWED && !ended) throw new Error("You may not give that to others here.");
    }
    ours.passes = ours.passes.filter((one) => !one.over);
    for (const id of known.keys()) {
      if (known.get(id)) (ours.used ||= {})[id] = known.get(id);
      if (ours.passes.some((one) => hex(says(one).id) === id)) continue;
      const { paper } = await connection.ask({ whichPaper: { pass: Uint8Array.from(id.match(/../g), (byte) => parseInt(byte, 16)) } });
      if (paper) ours.passes.push({ paper: base64.encode(paper) });
    }
    return JSON.stringify([ours.passes, ours.used]) !== before;
  }
  return {
    fleet, mine, access, council, isOwn: Boolean(begun), isUsual: Boolean(begun?.isFirst),
    // What there is, but for what is over. `secret` only with this person's own.
    passes: () => (kept().passes || []).map((one) => ({ ...read(base64.decode(one.paper)).says, secret: one.secret, used: 0 }))
      .filter(({ ended, until }) => !ended && !(until && until < Date.now())).map((one) => ({ ...one, used: kept().used?.[hex(one.id)] || 0 })),
    // Gives one, or says something else of one that there is.
    pass(says, secret) {
      const ours = kept(), id = hex(says.id);
      const paper = base64.encode(signed(Kind.PASS, Pass, { by: mine.identity, may: [], place: [], ...says, serial: Math.max(Date.now(), (says.serial || 0) + 1) }));
      ours.passes = [...(ours.passes || []).filter((one) => hex(read(base64.decode(one.paper)).says.id) !== id), { paper, secret }];
    },
    isAdmin: (person) => council().key.some(({ hash }) => same(hash, person.key)),
    get admin() { return council().key.some(({ hash }) => same(hash, mine.key)); },
    key: () => begun ? base64.encode(ownKey.slice(0, 1312)) : kept().key,
    // What the admins say from now on: all of it.
    write(says) {
      const last = access();
      const serial = Math.max(Date.now(), (last?.serial || 0) + 1);
      kept().access = base64.encode(signed(Kind.ACCESS, Access, { role: [], person: [], device: [], rule: [], ...last, ...says, serial }));
    },
    // Whose word counts from now on.
    async appoint(keys) {
      const { admins } = kept(), last = council();
      const after = admins.length ? await sha256(decode(Signed, base64.decode(admins.at(-1))).body) : new Uint8Array();
      admins.push(base64.encode(signed(Kind.ADMINS, Admins, { version: last.version + 1, after, key: keys.map((hash) => ({ hash })), need: 1 })));
    },
    // Has a device and this browser know the same: whichever has something newer gives it.
    // Whether there was anything new for this browser.
    async exchange(connection) {
      const { allowed, status } = await connection.ask({ allowed: {} });
      if (status !== Status.OK || !allowed) return null;
      const ours = kept();
      let news = false;
      const give = async (paper) => (await connection.ask({ paper: base64.decode(paper) })).status;
      for (const paper of ours.admins) if (read(base64.decode(paper)).says.version > allowed.admins) await give(paper);
      for (let version = council().version + 1; version <= allowed.admins; version += 1) {
        if (!take((await connection.ask({ whichPaper: { admins: version } })).paper)) break;
        news = true;
      }
      const known = access()?.serial || 0;
      if (known > allowed.access) {
        const said = await give(ours.access);
        if (![Status.OK, Status.NOT_NEWER].includes(said)) throw new Error("The device did not take what you changed. It may need newer firmware.");
      } else if (allowed.access > known) {
        if (take((await connection.ask({ whichPaper: { access: {} } })).paper)) news = true;
      }
      // Two admins said something at once: one of them counts, and both sides have to see which.
      const version = council().version;
      if (version === allowed.admins && (access()?.serial || 0) === allowed.access && allowed.access && check().mark !== allowed.mark) {
        const theirs = [{ admins: version }, { access: {} }].slice(version ? 0 : 1);
        for (const which of theirs) if (take((await connection.ask({ whichPaper: which })).paper)) news = true;
        for (const paper of [...ours.admins.slice(-1), ours.access]) await give(paper);
      }
      if (access() && await passes(connection, allowed)) news = true;
      return { allowed, news };
    },
  };
}

// What there is to be allowed on a device, for the list of what members may.
const can = (allowed) => allowed.permission.map(({ what, title, usual }) => [what, title, usual]);
// Remembers that, and what can happen on it and what it can do for others. Whether it is news.
export function learn(page, device, allowed) {
  const offers = (all) => all.map(({ what, title, choice }) => [what, title, choice.map((one) => [one.title, page.base64.encode(one.with)])]);
  const now = { can: can(allowed), happens: offers(allowed.event), does: offers(allowed.action), shares: allowed.admin || allowed.permission.some(({ what, may }) => what === "device.share" && may) };
  // Only an admin is told what can happen.
  if (!allowed.admin) delete now.happens;
  const news = Object.entries(now).some(([name, is]) => JSON.stringify(is) !== JSON.stringify(device[name]));
  Object.assign(device, now);
  return news;
}

// Those that have said that they cannot be in a fleet, as the smallest chips do, or not for this person.
const outside = new WeakSet();

// A device is open: it and this browser tell each other what is new. One of this person's own
// that is in no fleet yet, or on its way to another, goes into it.
export async function keepUp(page, device, connection) {
  const { vault } = page;
  const joins = (!device.fleet || device.into) && !device.helps && !device.shared && !outside.has(device);
  if (joins && (page.opened || (!device.into && vault.data.fleet && (await papers(page)).access()))) {
    await admit(page, device, connection).catch(() => { if (!device.into) outside.add(device); });
  }
  if (!device.fleet) {
    // What there is to choose from, before there is anybody to choose for.
    const { allowed } = await connection.ask({ allowed: {} });
    if (allowed && learn(page, device, allowed)) await vault.save();
    return allowed || null;
  }
  const about = await papers(page, device.fleet);
  const met = await about.exchange(connection);
  if (!met) return null;
  if (learn(page, device, met.allowed)) met.news = true;
  if (met.news) await vault.save();
  return met.allowed;
}

// Puts a device into the fleet that was chosen for it, or the usual one. It shares no work with others there.
export async function admit(page, device, connection) {
  const { admitAlone } = await grouping({ ...page, device, connection, into: device.into });
  await admitAlone();
  await page.vault.save();
}

// --------------------------------------------------------------- letters

const letters = async (secret) => {
  const key = await crypto.subtle.importKey("raw", await derive(secret, "home-secure/meet/letters/v1"), "AES-GCM", false, ["encrypt", "decrypt"]);
  const about = (fromThem) => ({ additionalData: utf8.encode(fromThem ? "from them" : "to them") });
  return {
    seal: async (says, fromThem) => {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      return joined([iv, new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, ...about(fromThem) }, key, utf8.encode(JSON.stringify(says))))]);
    },
    open: async (sealed, fromThem) => JSON.parse(text.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: sealed.slice(0, 12), ...about(fromThem) }, key, sealed.slice(12)))),
  };
};
const PIECE = 2900;
async function leave(connection, identity, fromThem, sealed) {
  const pieces = Math.ceil(sealed.length / PIECE);
  for (let piece = 0; piece < pieces; piece += 1) {
    const { status } = await connection.ask({ letter: { identity, fromThem, piece, pieces, content: sealed.slice(piece * PIECE, (piece + 1) * PIECE) } });
    if (status !== Status.OK) throw new Error("That did not get through. Try again.");
  }
}
// `null`: there is none yet.
async function fetchLetter(connection, identity, fromThem) {
  const parts = [];
  for (let piece = 0, pieces = 1; piece < pieces; piece += 1) {
    const { status, letter } = await connection.ask({ whichLetter: { identity, fromThem, piece } });
    if (status === Status.NOT_YET) return null;
    if (status !== Status.OK) throw new Error("That code has run out. Show a new one.");
    parts.push(letter.content);
    pieces = letter.pieces;
  }
  return joined(parts);
}

// What a link carries: a secret, who shows it, where one device is, and its pairing code.
const linkTo = (secret, name, device) => `meet.${toUrl(secret)}.${toUrl(utf8.encode(JSON.stringify([name, device.name, ...(device.addresses || []).slice(0, 2).map(({ host, port }) => [host, port])])))}.${device.pairing}`;
export function read(link) {
  try {
    const [, secret, about, ...pairing] = link.split(".");
    const [from, name, ...addresses] = JSON.parse(text.decode(fromUrl(about)));
    const out = { secret: fromUrl(secret), from: String(from), device: { name: String(name), pairing: pairing.join("."), addresses: addresses.map(([host, port]) => ({ host: String(host), port: Number(port) })) } };
    return out.secret.length === 32 && out.device.pairing && out.device.addresses.length ? out : null;
  } catch { return null; }
}

// How many people there are, for the settings.
export async function count(page) {
  const all = (await ownFleets(page)).map(({ id }) => id), others = Object.keys(page.vault.data.papers || {});
  const who = new Set();
  for (const id of all.length ? all : others.slice(0, 1)) for (const { identity } of (await papers(page, id)).access()?.person || []) who.add(page.hex(identity));
  return who.size || 1;
}

// ------------------------------------------------------------ the screens

export const list = (names) => names.length < 2 ? names[0] : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;

export async function people(page, message = "") {
  const { vault, $, show, say } = page;
  // Whose devices these are: this person's own, or those of whoever let them in.
  const others = [...new Set(vault.data.devices.map((d) => d.fleet))].filter(Boolean);
  const own = vault.data.fleet && await papers(page);
  const shared = [];
  const mine = new Set((await ownFleets(page)).map(({ id }) => id));
  for (const id of others) if (!mine.has(id)) shared.push(await papers(page, id));
  const about = own || shared.find((one) => one.admin) || null;
  const mayChange = !about || about.admin;
  const says = about?.access(), all = says?.person || [];
  const nameOf = (person) => person.name || "Somebody";
  const isMe = (person) => same(person.identity, about.mine.identity);
  const given = about?.access() ? about.passes() : [];
  // Members are there once there is somebody else, agents once there is one.
  const roles = (says?.role || []).filter(({ id, to }) => to === For.AGENTS || id !== MEMBER || all.length > 1);
  const mayAdd = mayChange || vault.data.devices.some((d) => d.fleet === about.fleet && d.shares);
  say(message);
  const theirs = shared.filter((one) => one !== about && one.access());
  show(`<h1>People</h1>
    <p>${all.length > 1 ? "They use your devices with their own phone, as far as you let them." : "Let somebody else use your devices, with their own phone and as far as you say."}</p>
    ${all.length > 1 ? `<div id="who" class="choices"></div>` : ""}
    ${given.length ? `<h2>Guests, agents and codes</h2><div id="given" class="choices"></div>` : ""}
    ${roles.length && mayChange ? `<h2>What they can do</h2><div id="roles" class="choices"></div>
      <button id="newRole" class="quiet" type="button">New role</button>` : ""}
    ${theirs.length ? `<p class="note" id="theirs"></p>` : ""}
    <p class="note" id="waiting" hidden></p>
    <div class="actions">${mayAdd ? `<button id="add">Add</button>` : ""}<button id="done" class="quiet">Done</button></div>`, {
    ...(mayAdd ? { add: async () => (await import("./passes.js")).choose(page, about, mayChange) } : {}),
    done: page.back,
    ...(roles.length && mayChange ? { newRole: () => role(page, about, null) } : {}),
  });
  await picker(page, document.querySelector("#panel p"), () => people(page));
  if (theirs.length) $("theirs").textContent = `You also use devices of ${list(theirs.map((one) => nameOf(one.access().person.find((p) => one.isAdmin(p)) || {})))}.`;
  if (all.length > 1) {
    for (const person of all) {
      const row = Object.assign(document.createElement(isMe(person) ? "div" : "button"), { className: "row", type: "button" });
      row.innerHTML = `<span><b class="whole"></b><small></small></span>${isMe(person) ? "" : `<span class="chevron" aria-hidden="true"></span>`}`;
      page.whole(row.querySelector("b"), isMe(person) ? `${nameOf(person)} (you)` : nameOf(person));
      row.querySelector("small").textContent = about.isAdmin(person) ? "Admin" : `${says.role.find(({ id }) => id === person.given[0]?.role)?.name || "Member"}${person.given[0]?.place.length ? `, on ${person.given[0].place.length === 1 ? "one device" : `${person.given[0].place.length} devices`}` : ""}`;
      if (!isMe(person)) row.addEventListener("click", () => one(page, about, person));
      $("who").append(row);
    }
  }
  const row = (into, name, note, then) => {
    const button = Object.assign(document.createElement("button"), { className: "row", type: "button" });
    button.innerHTML = `<span><b class="whole"></b><small></small></span><span class="chevron" aria-hidden="true"></span>`;
    page.whole(button.querySelector("b"), name);
    button.querySelector("small").textContent = note;
    button.addEventListener("click", then);
    $(into).append(button);
  };
  if (given.length) {
    const passes = await import("./passes.js");
    for (const pass of given) row("given", pass.name, passes.about(page, about, pass), () => passes.one(page, about, pass));
  }
  if ($("roles")) {
    const things = known(page, about), undecided = things.filter(([what]) => !says.known.some((grant) => grant.what === what)).length;
    for (const one of roles) row("roles", many(one), undecided ? `${undecided} new ${undecided === 1 ? "thing" : "things"} to decide` : one.some?.length ? `${new Set(allowed(one).map(({ what }) => what)).size} of ${things.length} things, on some devices` : `${one.may.length} of ${things.length} things`, () => role(page, about, one));
  }
}
const many = ({ id, name, to }) => (id === MEMBER ? "Members" : to === For.AGENTS && name === "Agent" ? "Agents" : name);

// Everything that there is to be allowed on the devices that this browser knows.
export function known(page, about) {
  const all = new Map();
  for (const device of page.vault.data.devices) {
    if (about && device.fleet && device.fleet !== about.fleet) continue;
    for (const one of device.can || []) if (!all.has(one[0])) all.set(one[0], one);
  }
  return [...all.values()];
}

// Tells the devices, one after the other, as many as answer. Each tells those it is linked
// with, so this is only quicker, but for those that are in no fleet yet.
export async function spread(page, about, first, after = "") {
  const { vault, say } = page;
  const all = vault.data.devices.filter((d) => !d.helps && (d.fleet === about.fleet || (about.isUsual && !d.fleet && !d.shared)));
  const rest = all.filter((d) => d !== first), missed = [];
  for (const [i, device] of rest.entries()) {
    if (i >= 12 && device.fleet) break;
    say(`Telling ${device.name}…`);
    await page.reach(device, async (there) => {
      if (!device.fleet) await admit(page, device, there);
      const met = await about.exchange(there);
      if (met) learn(page, device, met.allowed);
    }).catch(() => missed.push(device));
  }
  await vault.save();
  const outside = missed.filter((d) => !d.fleet).map((d) => d.name);
  say(outside.length ? `${list(outside)} could not be reached. Open ${outside.length === 1 ? "it" : "them"} here once, so that ${outside.length === 1 ? "it lets" : "they let"} others in.` : after);
  return missed;
}

// Has at least one device take a change before it counts. `undo`: what was before.
export async function apply(page, about, change, to) {
  const { vault, say } = page;
  const before = JSON.stringify(vault.data.papers[about.fleet]);
  await change();
  const devices = to || vault.data.devices.filter((d) => d.fleet === about.fleet);
  let told = null;
  say("Telling your devices…");
  for (const device of devices) {
    try {
      await page.reach(device, (there) => about.exchange(there));
      told = device;
      break;
    } catch (error) {
      if (!error.unreachable) { vault.data.papers[about.fleet] = JSON.parse(before); throw error; }
    }
  }
  if (!told) {
    vault.data.papers[about.fleet] = JSON.parse(before);
    throw new Error(`${to ? to.map(({ name }) => name).join(" and ") : "None of your devices"} could${to ? " not" : ""} be reached, so nothing was changed. Are you on the same network?`);
  }
  await vault.save();
  say("");
  return told;
}

// ---- One person ----

function one(page, about, person) {
  const { $, show, say, vault, hex } = page;
  const admin = about.isAdmin(person), [given] = person.given;
  const sign = page.signer;
  const devices = vault.data.devices.filter((d) => d.fleet === about.fleet && !d.helps);
  const idOf = (device) => sign(OP.who, utf8.encode(device.pairing)).slice(0, 8);
  const places = new Set((given?.place || []).map((place) => hex(place.device)));
  say("");
  show(`<h1 class="whole" id="name"></h1>
    <div class="choices" id="roles"></div>
    ${devices.length > 1 ? `<div id="where"><h2>Where</h2><ul class="switches" id="places"></ul></div>` : ""}
    <div class="actions"><button id="save">Save</button><button id="remove" class="quiet">Remove <span data-who></span></button><button id="back" class="quiet">Back</button></div>`, {
    back: () => people(page),
    save: async () => {
      const { value } = document.querySelector("[name=role]:checked"), toBe = value === "admin";
      const chosen = devices.filter((d, i) => $(`place-${i}`)?.checked ?? true);
      if (!toBe && !chosen.length) throw new Error("Choose at least one device, or remove them");
      const place = toBe || chosen.length === devices.length ? [] : chosen.map((d) => ({ device: idOf(d), cell: d.cell }));
      const told = await apply(page, about, async () => {
        const keys = about.council().key.map(({ hash }) => hash);
        if (toBe && !admin) await about.appoint([...keys, person.key]);
        if (!toBe && admin) await about.appoint(keys.filter((key) => !same(key, person.key)));
        about.write({ person: about.access().person.map((other) => same(other.identity, person.identity) ? { ...person, given: [{ role: toBe ? MEMBER : Number(value), place }] } : other) });
      });
      await people(page);
      await spread(page, about, told, "Saved.");
    },
    remove: async () => {
      const keys = about.council().key.map(({ hash }) => hash);
      const told = await apply(page, about, async () => {
        if (admin) await about.appoint(keys.filter((key) => !same(key, person.key)));
        about.write({ person: about.access().person.filter((other) => !same(other.identity, person.identity)) });
      });
      await people(page);
      undoable(page, `${person.name} can no longer use your devices.`, async () => {
        await apply(page, about, async () => {
          if (admin) await about.appoint([...about.council().key.map(({ hash }) => hash), person.key]);
          about.write({ person: [...about.access().person, person] });
        });
        await people(page, `${person.name} is back.`);
      });
      await spread(page, about, told);
    },
  });
  page.whole($("name"), person.name);
  page.whole(document.querySelector("[data-who]"), person.name);
  rolesInto($("roles"), about, admin ? "admin" : given?.role || MEMBER);
  for (const input of document.querySelectorAll("[name=role]")) {
    input.addEventListener("change", () => { if ($("where")) $("where").hidden = input.value === "admin"; });
  }
  if (!$("where")) return;
  $("where").hidden = admin;
  devices.forEach((device, i) => {
    const row = document.createElement("li");
    row.innerHTML = `<label><span><b></b></span><input type="checkbox" role="switch" class="switch" id="place-${i}"></label>`;
    row.querySelector("b").textContent = device.name;
    row.querySelector("input").checked = !places.size || places.has(hex(idOf(device)));
    $("places").append(row);
  });
}

// Said for a few seconds, with a way back.
export function undoable(page, words, undo) {
  const box = document.createElement("div");
  box.className = "toast";
  box.setAttribute("role", "status");
  box.innerHTML = `<span></span><button type="button" class="text">Undo</button>`;
  box.querySelector("span").textContent = words;
  page.$("panel").append(box);
  const hide = setTimeout(() => box.remove(), 8000);
  box.querySelector("button").addEventListener("click", async () => {
    clearTimeout(hide);
    box.remove();
    await undo().catch((error) => page.say(String(error.message || error), true));
  });
}

// ---- Roles, and what they can do ----

// The roles that people can have, to choose one of.
function rolesInto(box, about, now) {
  const all = about.access().role.filter(({ to }) => to === For.PEOPLE)
    .map(({ id, name }) => [id, name, id === MEMBER ? "Uses your devices, as far as you say" : "As far as you say"]);
  for (const [value, name, note] of [...all, ["admin", "Admin", "Can do everything you can, and decides with you who else may"]]) {
    const label = Object.assign(document.createElement("label"), { className: "choice" });
    label.innerHTML = `<input type="radio" name="role"><span><b></b><small></small></span>`;
    Object.assign(label.querySelector("input"), { value, checked: value === now });
    label.querySelector("b").textContent = name;
    label.querySelector("small").textContent = note;
    box.append(label);
  }
}

// Switches for each of `all`, on for what is in `may`. Gives back which are on.
export function switches(box, all, may, decided = null) {
  const rows = all.map(([what, title]) => {
    const row = document.createElement("li");
    row.innerHTML = `<label><span><b></b><small></small></span><input type="checkbox" role="switch" class="switch"></label>`;
    row.querySelector("b").textContent = title;
    if (!decided || decided.has(what)) row.querySelector("small").remove(); else row.querySelector("small").textContent = "New";
    row.querySelector("input").checked = may.has(what);
    box.append(row);
    return row;
  });
  return () => all.filter((_, i) => rows[i].querySelector("input").checked).map(([what]) => what);
}

// All that a role allows, wherever that is.
export const allowed = ({ may, some }) => [...may, ...(some || []).flatMap((one) => one.may)];

// `role`: null for a new one.
export function role(page, about, role, to = For.PEOPLE, back = () => people(page)) {
  const { $, show, say } = page;
  const all = known(page, about), says = about.access(), agents = (role?.to ?? to) === For.AGENTS;
  const had = role ? allowed(role) : [], may = new Set(had.map(({ what }) => what)), decided = new Set(says.known.map(({ what }) => what));
  const used = role && (role.id === MEMBER || says.person.some((person) => person.given.some((one) => one.role === role.id)) || about.passes().some((pass) => pass.role === role.id));
  // On which devices it holds: all of them, also those that come later, or some.
  const idOf = (device) => page.signer(OP.who, utf8.encode(device.pairing)).slice(0, 8);
  const devices = page.vault.data.devices.filter((d) => d.fleet === about.fleet && !d.helps);
  const places = (role?.some || []).flatMap(({ place }) => place), held = new Set(places.map(({ device }) => page.hex(device)));
  let on = () => [];
  say("");
  show(`<h1 class="whole" id="title"></h1>
    <p>${agents ? "An agent never may more than whoever it works for." : "Everything else is up to admins."}</p>
    ${role ? "" : `<label for="name">What is it called?</label><input id="name" maxlength="40" autocomplete="off">
      <div class="choices"><label class="choice"><input type="radio" name="to" value="${For.PEOPLE}" ${agents ? "" : "checked"}><span><b>For people</b></span></label>
      <label class="choice"><input type="radio" name="to" value="${For.AGENTS}" ${agents ? "checked" : ""}><span><b>For agents</b><small>Software that works for you</small></span></label></div>`}
    ${all.length ? `<ul class="switches" id="may"></ul>` : `<p class="note">Open your devices here once, and what there is to choose from appears.</p>`}
    ${devices.length > 1 ? `<h2>Where</h2><ul class="switches" id="places"></ul><p class="note" id="later"></p>` : ""}
    <div class="actions"><button id="save">Save</button>${role && !used ? `<button id="remove" class="quiet">Remove this role</button>` : ""}<button id="back" class="quiet">Back</button></div>`, {
    back,
    save: async () => {
      const name = role?.name || $("name").value.trim();
      if (!name) throw new Error("Type a name");
      // Of devices that this browser has not seen.
      const kept = had.filter(({ what }) => !all.some((one) => one[0] === what));
      const may = [...kept, ...on().map((what) => ({ what }))];
      // Those that this browser does not know stay as they are.
      const chosen = devices.length > 1 ? devices.filter((_, i) => $(`place-${i}`).checked) : null;
      const unknown = places.filter(({ device }) => !devices.some((d) => same(idOf(d), device)));
      if (chosen && !chosen.length && !unknown.length) throw new Error("Choose at least one device");
      const everywhere = chosen ? chosen.length === devices.length : !places.length;
      const some = everywhere ? [] : [{ place: chosen ? [...unknown, ...chosen.map((d) => ({ device: idOf(d), cell: d.cell }))] : places, may }];
      const now = { id: role?.id || Math.max(99, ...says.role.map(({ id }) => id)) + 1, name, to: role?.to ?? Number(document.querySelector("[name=to]:checked").value), may: everywhere ? may : [], some };
      const told = await apply(page, about, async () => about.write({
        role: [...says.role.filter(({ id }) => id !== now.id), now],
        known: [...says.known.filter(({ what }) => !all.some((one) => one[0] === what)), ...all.map(([what]) => ({ what }))],
      }));
      await back();
      await spread(page, about, told, "Saved.");
    },
    ...(role && !used ? { remove: async () => {
      const told = await apply(page, about, async () => about.write({ role: says.role.filter(({ id }) => id !== role.id) }));
      await back();
      await spread(page, about, told, `${role.name} is gone.`);
    } } : {}),
  });
  $("title").textContent = role ? `What ${role.id === MEMBER ? "members" : role.to === For.AGENTS && role.name === "Agent" ? "agents" : `“${role.name}”`} can do` : "New role";
  if ($("may")) on = switches($("may"), all, may, role ? decided : null);
  if (!$("places")) return;
  const stand = () => { $("later").textContent = devices.every((_, i) => $(`place-${i}`).checked) ? "Devices that you add later count too." : "Devices that you add later do not count until you switch them on here."; };
  devices.forEach((device, i) => {
    const row = document.createElement("li");
    row.innerHTML = `<label><span><b></b></span><input type="checkbox" role="switch" class="switch" id="place-${i}"></label>`;
    row.querySelector("b").textContent = device.name;
    row.querySelector("input").checked = !places.length || held.has(page.hex(idOf(device)));
    row.querySelector("input").addEventListener("change", stand);
    $("places").append(row);
  });
  stand();
}

// ---- Somebody new ----

// What the others see of this person. Asked once.
export function askName(page, then, words = "The others see it on their list.") {
  const { $, show, say, vault } = page;
  if (vault.data.me) return then();
  say("");
  show(`<h1>What's your name?</h1><p>${words}</p>
    <label for="me">Your name</label><input id="me" autocomplete="given-name" maxlength="40">
    <div class="actions"><button id="next">Next</button><button id="back" class="quiet">Back</button></div>`, {
    next: async () => {
      const name = $("me").value.trim();
      if (!name) throw new Error("Type a name");
      vault.data.me = name;
      await vault.save();
      await then();
    },
    back: page.back,
  });
  $("me").focus();
  return null;
}

export async function invite(page) {
  if (!page.vault.data.devices.length) throw new Error("Set up a device first.");
  return askName(page, () => meet(page));
}

// Shows a code for the new one to scan, waits for them on one of the devices, and asks.
async function meet(page) {
  const { vault, say } = page;
  say("Looking for one of your devices…");
  const { id } = (await ownFleets(page)).find((one) => one.id === page.fleet || (!page.fleet && one.isFirst)) || {};
  const mine = vault.data.devices.filter((d) => !d.helps && !d.shared && (d.fleet ? d.fleet === id : !page.fleet || page.fleet === id));
  for (const device of mine) {
    try {
      return await page.reach(device, (there) => meetOn(page, device, there));
    } catch (error) { if (!error.unreachable) throw error; }
  }
  throw new Error("None of your devices could be reached. You and one of them have to be on the same network.");
}

// Has a device go by papers, if it has none yet: the person themselves is the first in them.
export async function begin(page, device, there) {
  const { vault } = page;
  if (!device.fleet) await admit(page, device, there);
  const about = await papers(page, device.fleet);
  const met = await about.exchange(there);
  if (!met) throw new Error(`${device.name} needs newer firmware for this.`);
  learn(page, device, met.allowed);
  if (!about.access()) {
    const all = known(page, about);
    about.write({
      person: [{ ...about.mine, name: vault.data.me, given: [] }],
      role: [{ id: MEMBER, name: "Member", to: For.PEOPLE, may: all.filter(([, , usual]) => usual).map(([what]) => ({ what })) }],
      known: all.map(([what]) => ({ what })),
    });
    await about.exchange(there);
  }
  await vault.save();
  return { about, allowed: met.allowed };
}

async function meetOn(page, device, there) {
  const { vault, show, say } = page;
  const { about, allowed } = await begin(page, device, there);
  if (!allowed.admin) throw new Error("Only an admin can let somebody in.");
  const secret = page.random(32), identity = page.identityOf(await derive(secret, "home-secure/meet/identity/v1", 64));
  const seals = await letters(secret);
  const invited = async (seconds) => (await there.ask({ invite: { identity, seconds } })).status;
  if (await invited(1800) !== Status.OK) throw new Error(`${device.name} needs newer firmware for this.`);
  const qr = await page.draw(linkTo(secret, vault.data.me, device));
  let over = false;
  const done = new Promise((finished) => {
    const end = async (after) => { over = true; await invited(0).catch(() => {}); finished(after); };
    say("");
    show(`<h1>Have them scan this</h1>
      <p>With their own phone's camera, on this Wi-Fi. You are asked before they get in.</p>
      ${qr}
      <div class="actions"><button id="back" class="quiet" data-meanwhile>Cancel</button></div>`, { back: () => end(() => people(page)) });
    (async () => {
      while (!over) {
        const sealed = await fetchLetter(there, identity, true);
        if (sealed) return welcome(await seals.open(sealed, true));
        await new Promise((r) => setTimeout(r, 1200));
      }
      return null;
    })().catch((error) => { if (!over) end(() => people(page, String(error.message || error))); });

    function welcome({ name, identity: theirs, key }) {
      const person = { name: String(name).slice(0, 40), identity: fromUrl(theirs), key: fromUrl(key) };
      if (person.identity.length !== 32 || person.key.length !== 32) throw new Error("That was not a Home Secure app");
      show(`<h1>Let <span data-who></span> in?</h1>
        <p>Say yes only if it is somebody who has just scanned the code in front of you.</p>
        <div class="choices" id="as"></div>
        <div class="actions"><button id="yes">Let them in</button><button id="no" class="quiet">No</button></div>`, {
        no: () => end(() => people(page, "Not let in.")),
        yes: async () => {
          const { value } = document.querySelector("[name=role]:checked"), admin = value === "admin";
          const before = JSON.stringify(vault.data.papers[about.fleet]);
          const others = about.access().person.filter((other) => !same(other.identity, person.identity) && !same(other.key, person.key));
          try {
            about.write({ person: [...others, { ...person, given: [{ role: admin ? MEMBER : Number(value), place: [] }] }] });
            if (admin) await about.appoint([...about.council().key.map(({ hash }) => hash), person.key]);
            await about.exchange(there);
          } catch (error) { vault.data.papers[about.fleet] = JSON.parse(before); throw error; }
          await vault.save();
          // Those that are in no fleet yet, before the new one looks for them.
          await spread(page, about, device);
          const devices = vault.data.devices.filter((d) => d.fleet === about.fleet && !d.helps)
            .map(({ name: called, pairing, kind, addresses, cell }) => ({ name: called, pairing, kind, addresses, cell }));
          // As many as there is room for in a letter.
          let sealed;
          do sealed = await seals.seal({ fleet: about.fleet, key: about.key(), from: vault.data.me, devices }, false); while (sealed.length > 8 * PIECE && devices.pop());
          await leave(there, identity, false, sealed);
          say("");
          over = true;
          finished(async () => {
            await people(page, `${person.name} is in.`);
          });
        },
      });
      page.whole(document.querySelector("[data-who]"), person.name);
      rolesInto(document.getElementById("as"), about, MEMBER);
    }
    there.closed.catch(() => {}).finally(() => { if (!over) { over = true; finished(() => people(page, `Lost the connection to ${device.name}. Try again.`)); } });
  });
  const after = await done;
  // The letter stays there for a while: the new one may be slow.
  setTimeout(after, 0);
}

// This phone is the new one, and has scanned that code.
export async function arrive(page, { secret, from, device }) {
  const { vault, show, say, stage } = page;
  const known = vault.data.devices.find((d) => d.pairing === device.pairing);
  if (known) return page.done("This phone already has that device.");
  return askName(page, async () => {
    say("");
    show(`<h1><span data-who></span> has to say yes</h1><p>A question has appeared on the phone that showed you the code.</p>${stage("listening")}
      <div class="actions"><button id="back" class="quiet" data-meanwhile>Cancel</button></div>`, { back: () => { over = true; page.done(""); } });
    let over = false;
    page.whole(document.querySelector("[data-who]"), from);
    const seed = await derive(secret, "home-secure/meet/identity/v1", 64), identity = page.identityOf(seed);
    const seals = await letters(secret), sign = await page.sign();
    const key = sign(OP.keyHash, await derive(vault.identity(), "home-secure/papers/v1"));
    const answer = await page.reachAs(device, seed, async (there) => {
      await leave(there, identity, true, await seals.seal({ name: vault.data.me, identity: toUrl(page.identityOf(vault.identity())), key: toUrl(key) }, true));
      while (!over) {
        const sealed = await fetchLetter(there, identity, false);
        if (sealed) return seals.open(sealed, false);
        await new Promise((r) => setTimeout(r, 1200));
      }
      return null;
    }).catch((error) => {
      if (over) return null;
      throw error.unreachable ? new Error("Could not reach their device. Join the same Wi-Fi, and scan the code again.") : new Error("Not let in. If that was a mistake, scan a new code.");
    });
    if (!answer) return null;
    ((vault.data.papers ||= {})[answer.fleet] ||= { admins: [], access: "" }).key = answer.key;
    const have = new Set(vault.data.devices.map((d) => d.pairing));
    for (const { name, pairing, kind, addresses, cell } of answer.devices) {
      if (!have.has(pairing)) vault.data.devices.push({ name, pairing, kind, addresses, cell, fleet: answer.fleet, shared: answer.from });
    }
    await vault.save();
    return page.done(`You can use ${answer.from}'s devices now.`);
  }, `So that ${from.replace(/[<&]/g, "")} knows who you are.`);
}
