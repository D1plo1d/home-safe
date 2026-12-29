// Who else may use a person's devices, and what they may do there: the screens, and
// the papers that say it (docs/protocols/access.md). Fetched when somebody opens
// "People", when a device that belongs to a fleet is opened, and for a new person.
//
// An admin's app writes the whole paper anew for each change, signs it with a key that
// only their phones have, and gives it to a device, which tells the others. Every device
// checks it, so nothing here is trusted by anybody.
//
// In the vault: `fleet` (this person's own fleet key) and `papers`, by fleet, what this browser has seen
// last. The key that somebody signs with who has not begun the fleet follows from their identity.

import { decode, encode, joined } from "./proto.js";
import { Status } from "./messages.js";
import { Access, Admins, For, Kind, Signed } from "./access-messages.js";
import { grouping } from "./groups.js";

const OP = { publicKey: 1, who: 4, sign: 8, keyHash: 9, check: 10 };
const MEMBER = 1;
const utf8 = new TextEncoder(), text = new TextDecoder();
const same = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]);
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
const toUrl = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromUrl = (words) => Uint8Array.from(atob(words.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

// A key from a secret, for one thing.
async function derive(secret, info, length = 32) {
  const key = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: utf8.encode(info) }, key, 8 * length));
}

// ------------------------------------------------------------------ papers

// What this browser knows of a fleet, and what it can say in it. `id`: in hex; without one,
// the person's own.
async function papers(page, id) {
  const { vault, base64, hex } = page;
  const sign = await page.sign();
  const ownKey = vault.data.fleet && sign(OP.publicKey, base64.decode(vault.data.fleet.seed));
  const own = ownKey && hex(ownKey.slice(1312));
  const fleet = id || own;
  const seed = fleet === own ? base64.decode(vault.data.fleet.seed) : await derive(vault.identity(), "home-secure/papers/v1");
  const mine = { identity: page.identityOf(vault.identity()), key: sign(OP.keyHash, seed) };
  const kept = () => ((vault.data.papers ||= {})[fleet] ||= { admins: [], access: "" });
  // Goes through what this browser has, and then through one more: whether that is good and
  // newer, and four bytes of what it comes to. No device is believed what it hands over.
  function check(...more) {
    const { admins, access: paper, key } = kept();
    const all = [...admins, ...(paper ? [paper] : [])].map(base64.decode).concat(more);
    const length = (n) => new Uint8Array([n >> 16, n >> 8, n]);
    const out = sign(OP.check, fleet === own ? ownKey.slice(0, 1312) : base64.decode(key), ...all.flatMap((one) => [length(one.length), one]));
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
  const read = (paper) => { const signed = decode(Signed, paper); return { ...signed, says: decode({ [Kind.ADMINS]: Admins, [Kind.ACCESS]: Access }[signed.kind], signed.body) }; };
  const council = () => {
    const all = kept().admins.map((paper) => read(base64.decode(paper)));
    return all.at(-1)?.says || { version: 0, need: 1, key: own === fleet ? [{ hash: mine.key }] : [] };
  };
  const access = () => { const { access: paper } = kept(); return paper ? read(base64.decode(paper)).says : null; };
  const fleetBytes = Uint8Array.from(fleet.match(/../g), (byte) => parseInt(byte, 16));
  const signed = (kind, type, says) => sign(OP.sign, seed, new Uint8Array([kind]), encode(type, { fleet: fleetBytes, ...says }));
  return {
    fleet, mine, access, council, isOwn: fleet === own,
    isAdmin: (person) => council().key.some(({ hash }) => same(hash, person.key)),
    get admin() { return council().key.some(({ hash }) => same(hash, mine.key)); },
    key: () => fleet === own ? base64.encode(ownKey.slice(0, 1312)) : kept().key,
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
      return { allowed, news };
    },
  };
}

// What there is to be allowed on a device, for the list of what members may.
const can = (allowed) => allowed.permission.map(({ what, title, usual }) => [what, title, usual]);

// A device is open: it and this browser tell each other what is new. One of an admin's that
// is not in the fleet yet, although there are people, is put in it.
export async function keepUp(page, device, connection) {
  const { vault } = page;
  // What there is to choose from, before there is anybody to choose for.
  if (!device.fleet && !vault.data.papers) {
    const { allowed } = await connection.ask({ allowed: {} });
    if (allowed && JSON.stringify(can(allowed)) !== JSON.stringify(device.can || [])) { device.can = can(allowed); await vault.save(); }
    return allowed || null;
  }
  const own = vault.data.fleet && await papers(page);
  if (!device.fleet && own?.access() && !device.helps) await admit(page, device, connection);
  if (!device.fleet) return null;
  const about = own?.fleet === device.fleet ? own : await papers(page, device.fleet);
  const met = await about.exchange(connection);
  if (!met) return null;
  const now = can(met.allowed);
  if (JSON.stringify(now) !== JSON.stringify(device.can || [])) { device.can = now; met.news = true; }
  if (met.news) await vault.save();
  return met.allowed;
}

// Puts a device in the person's own fleet, in a group of its own.
async function admit(page, device, connection) {
  const { admitAlone } = await grouping({ ...page, device, connection });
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
  const { fleet } = page.vault.data;
  if (!fleet && !page.vault.data.papers) return 1;
  const id = fleet ? undefined : Object.keys(page.vault.data.papers)[0];
  return (await papers(page, id)).access()?.person.length || 1;
}

// ------------------------------------------------------------ the screens

const list = (names) => names.length < 2 ? names[0] : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;

export async function people(page, message = "") {
  const { vault, $, show, say } = page;
  // Whose devices these are: this person's own, or those of whoever let them in.
  const others = [...new Set(vault.data.devices.map((d) => d.fleet))].filter(Boolean);
  const own = vault.data.fleet && await papers(page);
  const shared = [];
  for (const id of others) if (id !== own?.fleet) shared.push(await papers(page, id));
  const about = own || shared.find((one) => one.admin) || null;
  const mayChange = !about || about.admin;
  const says = about?.access(), all = says?.person || [];
  const nameOf = (person) => person.name || "Somebody";
  const isMe = (person) => same(person.identity, about.mine.identity);
  say(message);
  const theirs = shared.filter((one) => one !== about && one.access());
  show(`<h1>People</h1>
    <p>${all.length > 1 ? "They use your devices with their own phone, as far as you let them." : "Let somebody else use your devices, with their own phone and as far as you say."}</p>
    ${all.length > 1 ? `<div id="who" class="choices"></div>
      <h2>What members can do</h2>
      <button id="may" class="row" type="button"><span><b>Members</b><small id="mayNote"></small></span><span class="chevron" aria-hidden="true"></span></button>` : ""}
    ${theirs.length ? `<p class="note" id="theirs"></p>` : ""}
    <p class="note" id="waiting" hidden></p>
    <div class="actions">${mayChange ? `<button id="add">Add somebody</button>` : ""}<button id="done" class="quiet">Done</button></div>`, {
    ...(mayChange ? { add: () => invite(page) } : {}),
    done: page.back,
    ...(all.length > 1 ? { may: () => members(page, about) } : {}),
  });
  if (theirs.length) $("theirs").textContent = `You also use devices of ${list(theirs.map((one) => nameOf(one.access().person.find((p) => one.isAdmin(p)) || {})))}.`;
  if (all.length > 1) {
    for (const person of all) {
      const row = Object.assign(document.createElement(isMe(person) ? "div" : "button"), { className: "row", type: "button" });
      row.innerHTML = `<span><b class="whole"></b><small></small></span>${isMe(person) ? "" : `<span class="chevron" aria-hidden="true"></span>`}`;
      page.whole(row.querySelector("b"), isMe(person) ? `${nameOf(person)} (you)` : nameOf(person));
      row.querySelector("small").textContent = about.isAdmin(person) ? "Admin" : person.given[0]?.place.length ? `Member, on ${person.given[0].place.length === 1 ? "one device" : `${person.given[0].place.length} devices`}` : "Member";
      if (!isMe(person)) row.addEventListener("click", () => one(page, about, person));
      $("who").append(row);
    }
    const role = says.role.find(({ id }) => id === MEMBER);
    const undecided = known(page, about).filter(([what]) => !says.known.some((grant) => grant.what === what)).length;
    $("mayNote").textContent = undecided ? `${undecided} new ${undecided === 1 ? "thing" : "things"} to decide` : `${role?.may.length || 0} of ${known(page, about).length} things`;
  }
}

// Everything that there is to be allowed on the devices that this browser knows.
function known(page, about) {
  const all = new Map();
  for (const device of page.vault.data.devices) {
    if (about && device.fleet && device.fleet !== about.fleet) continue;
    for (const one of device.can || []) if (!all.has(one[0])) all.set(one[0], one);
  }
  return [...all.values()];
}

// Tells the devices, one after the other, as many as answer. Each tells those it is linked
// with, so this is only quicker, but for those that are in no fleet yet.
async function spread(page, about, first, after = "") {
  const { vault, say } = page;
  const all = vault.data.devices.filter((d) => !d.helps && (d.fleet === about.fleet || (about.isOwn && !d.fleet)));
  const rest = all.filter((d) => d !== first), missed = [];
  for (const [i, device] of rest.entries()) {
    if (i >= 12 && device.fleet) break;
    say(`Telling ${device.name}…`);
    await page.reach(device, async (there) => {
      if (!device.fleet) await admit(page, device, there);
      const met = await about.exchange(there);
      if (met) device.can = can(met.allowed);
    }).catch(() => missed.push(device));
  }
  await vault.save();
  const outside = missed.filter((d) => !d.fleet).map((d) => d.name);
  say(outside.length ? `${list(outside)} could not be reached. Open ${outside.length === 1 ? "it" : "them"} here once, so that ${outside.length === 1 ? "it lets" : "they let"} others in.` : after);
  return missed;
}

// Has at least one device take a change before it counts. `undo`: what was before.
async function apply(page, about, change) {
  const { vault, say } = page;
  const before = JSON.stringify(vault.data.papers[about.fleet]);
  await change();
  const devices = vault.data.devices.filter((d) => d.fleet === about.fleet);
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
    throw new Error("None of your devices could be reached, so nothing was changed. Are you on the same network?");
  }
  await vault.save();
  say("");
  return told;
}

// ---- One person ----

function one(page, about, person) {
  const { $, show, say, vault, hex } = page;
  const admin = about.isAdmin(person), given = person.given.find(({ role }) => role === MEMBER);
  const sign = page.signer;
  const devices = vault.data.devices.filter((d) => d.fleet === about.fleet && !d.helps);
  const idOf = (device) => sign(OP.who, utf8.encode(device.pairing)).slice(0, 8);
  const places = new Set((given?.place || []).map((place) => hex(place.device)));
  say("");
  show(`<h1 class="whole" id="name"></h1>
    <div class="choices" id="roles">
      <label class="choice"><input type="radio" name="role" value="member"><span><b>Member</b><small>Uses your devices as you allow under “What members can do”</small></span></label>
      <label class="choice"><input type="radio" name="role" value="admin"><span><b>Admin</b><small>Can do everything you can, and decides with you who else may</small></span></label>
    </div>
    ${devices.length > 1 ? `<div id="where"><h2>Where</h2><ul class="switches" id="places"></ul></div>` : ""}
    <div class="actions"><button id="save">Save</button><button id="remove" class="quiet">Remove <span data-who></span></button><button id="back" class="quiet">Back</button></div>`, {
    back: () => people(page),
    save: async () => {
      const toBe = document.querySelector("[name=role]:checked").value === "admin";
      const chosen = devices.filter((d, i) => $(`place-${i}`)?.checked ?? true);
      if (!toBe && !chosen.length) throw new Error("Choose at least one device, or remove them");
      const place = toBe || chosen.length === devices.length ? [] : chosen.map((d) => ({ device: idOf(d), cell: d.cell }));
      const told = await apply(page, about, async () => {
        const keys = about.council().key.map(({ hash }) => hash);
        if (toBe && !admin) await about.appoint([...keys, person.key]);
        if (!toBe && admin) await about.appoint(keys.filter((key) => !same(key, person.key)));
        about.write({ person: about.access().person.map((other) => same(other.identity, person.identity) ? { ...person, given: [{ role: MEMBER, place }] } : other) });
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
  const roles = [...document.querySelectorAll("[name=role]")];
  for (const input of roles) {
    input.checked = (input.value === "admin") === admin;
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
function undoable(page, words, undo) {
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

// ---- What members can do ----

function members(page, about) {
  const { $, show, say } = page;
  const all = known(page, about), says = about.access();
  const role = says.role.find(({ id }) => id === MEMBER) || { id: MEMBER, name: "Member", to: For.PEOPLE, may: [] };
  const may = new Set(role.may.map(({ what }) => what)), decided = new Set(says.known.map(({ what }) => what));
  say("");
  show(`<h1>What members can do</h1>
    <p>Everything else is up to admins.</p>
    ${all.length ? `<ul class="switches" id="may"></ul>` : `<p class="note">Open your devices here once, and what there is to choose from appears.</p>`}
    <div class="actions"><button id="save">Save</button><button id="back" class="quiet">Back</button></div>`, {
    back: () => people(page),
    save: async () => {
      const chosen = all.filter((_, i) => $(`may-${i}`).checked).map(([what]) => ({ what }));
      // Of devices that this browser has not seen.
      const kept = role.may.filter(({ what }) => !all.some((one) => one[0] === what));
      const told = await apply(page, about, async () => about.write({
        role: [...says.role.filter(({ id }) => id !== MEMBER), { ...role, may: [...kept, ...chosen] }],
        known: [...says.known.filter(({ what }) => !all.some((one) => one[0] === what)), ...all.map(([what]) => ({ what }))],
      }));
      await people(page);
      await spread(page, about, told, "Saved.");
    },
  });
  all.forEach(([what, title], i) => {
    const row = document.createElement("li");
    row.innerHTML = `<label><span><b></b><small></small></span><input type="checkbox" role="switch" class="switch" id="may-${i}"></label>`;
    row.querySelector("b").textContent = title;
    if (decided.has(what)) row.querySelector("small").remove(); else row.querySelector("small").textContent = "New";
    row.querySelector("input").checked = may.has(what);
    $("may").append(row);
  });
}

// ---- Somebody new ----

// What the others see of this person. Asked once.
function askName(page, then, words = "The others see it on their list.") {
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

async function invite(page) {
  if (!page.vault.data.devices.length) throw new Error("Set up a device first.");
  return askName(page, () => meet(page));
}

// Shows a code for the new one to scan, waits for them on one of the devices, and asks.
async function meet(page) {
  const { vault, say } = page;
  say("Looking for one of your devices…");
  const mine = vault.data.devices.filter((d) => !d.helps && !d.shared);
  for (const device of mine) {
    try {
      return await page.reach(device, (there) => meetOn(page, device, there));
    } catch (error) { if (!error.unreachable) throw error; }
  }
  throw new Error("None of your devices could be reached. You and one of them have to be on the same network.");
}

async function meetOn(page, device, there) {
  const { vault, show, say } = page;
  if (!device.fleet) await admit(page, device, there);
  const about = await papers(page, device.fleet);
  const met = await about.exchange(there);
  if (!met) throw new Error(`${device.name} needs newer firmware for this.`);
  if (!met.allowed.admin) throw new Error("Only an admin can let somebody in.");
  device.can = can(met.allowed);
  if (!about.access()) {
    // From now on the devices go by this: the person themselves is the first in it.
    const all = known(page, about);
    about.write({
      person: [{ ...about.mine, name: vault.data.me, given: [] }],
      role: [{ id: MEMBER, name: "Member", to: For.PEOPLE, may: all.filter(([, , usual]) => usual).map(([what]) => ({ what })) }],
      known: all.map(([what]) => ({ what })),
    });
    await about.exchange(there);
  }
  await vault.save();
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
        <div class="choices">
          <label class="choice"><input type="radio" name="role" value="member" checked><span><b>As a member</b><small>Uses your devices, as far as you say</small></span></label>
          <label class="choice"><input type="radio" name="role" value="admin"><span><b>As an admin</b><small>Can do everything you can, and decides with you who else may</small></span></label>
        </div>
        <div class="actions"><button id="yes">Let them in</button><button id="no" class="quiet">No</button></div>`, {
        no: () => end(() => people(page, "Not let in.")),
        yes: async () => {
          const admin = document.querySelector("[name=role]:checked").value === "admin";
          const before = JSON.stringify(vault.data.papers[about.fleet]);
          const others = about.access().person.filter((other) => !same(other.identity, person.identity) && !same(other.key, person.key));
          try {
            about.write({ person: [...others, { ...person, given: [{ role: MEMBER, place: [] }] }] });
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
