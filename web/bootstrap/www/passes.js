// Guests, agents and codes (docs/protocols/access.md): giving somebody a part of what one
// may, ending it, and what whoever has the link or the code sees. And what one device does
// when something happens on another, and what each sees of what they share.
//
// A link carries a secret, from which its holder's identity follows, and where the devices
// are that it is for. Nobody signs in: whoever has it, has it.

import { allowed, apply, askName, begin, derive, fromUrl, invite, known, learn, list, papers, people, same, spread, switches, toUrl, undoable } from "./people.js";
import { picker } from "./fleets.js";
import { For, Sort } from "./access-messages.js";
import { Status } from "./messages.js";

const DAY = 24 * 3600 * 1000;
const utf8 = new TextEncoder(), text = new TextDecoder();

const idOf = (page, device) => page.signer(4, utf8.encode(device.pairing)).slice(0, 8);
const holderOf = async (page, secret) => page.identityOf(await derive(secret, "home-secure/pass/identity/v1", 64));
const mine = (page, about) => page.vault.data.devices.filter((d) => (about ? d.fleet === about.fleet || (about.isUsual && !d.fleet && !d.shared) : true));

// ------------------------------------------------------------------ links

// `devices`: those that it is for, and the cameras that look at them, marked with a 1. Their
// pairing codes come last, as they are: written out once more with the rest they would take a
// third more room, and it has to be scanned.
function linkTo(page, secret, name, title, sort, devices) {
  const where = devices.map((d) => [d.name, "", ...(d.helps ? [1] : []), ...(d.addresses || []).slice(0, devices.length > 1 ? 1 : 2).map(({ host, port }) => [host, port])]);
  return ["pass", toUrl(secret), toUrl(utf8.encode(JSON.stringify([name, title, sort, ...where]))), ...devices.map((d) => d.pairing)].join(".");
}
export function read(link) {
  try {
    const [, secret, about, ...codes] = link.split(".");
    const [from, title, sort, ...devices] = JSON.parse(text.decode(fromUrl(about)));
    const out = {
      secret: fromUrl(secret), from: String(from), title: String(title), sort: Number(sort),
      devices: devices.map(([name, pairing, ...rest]) => ({ name: String(name), pairing: String(pairing || codes.shift() || ""), looks: rest[0] === 1, addresses: rest.filter(Array.isArray).map(([host, port]) => ({ host: String(host), port: Number(port) })) })),
    };
    return out.secret.length === 32 && out.devices.some((d) => !d.looks) && out.devices.every((d) => d.pairing && d.addresses.length) ? out : null;
  } catch { return null; }
}

// ----------------------------------------------------------------- giving

const until = `<label for="until">Until</label>
  <select id="until"><option value="">I end it</option><option value="1">Tomorrow</option><option value="7">In a week</option><option value="30">In a month</option></select>`;
const ending = () => { const days = Number(document.getElementById("until").value); return days ? Date.now() + days * DAY : 0; };
const row = (page, into, name, note, then) => {
  const button = Object.assign(document.createElement("button"), { className: "row", type: "button" });
  button.innerHTML = `<span><b></b><small></small></span><span class="chevron" aria-hidden="true"></span>`;
  button.querySelector("b").textContent = name;
  button.querySelector("small").textContent = note;
  button.addEventListener("click", async () => { try { await then(); } catch (error) { page.say(String(error.message || error), true); } });
  into.append(button);
};

export function choose(page, about, mayInvite) {
  const { $, show, say } = page;
  say("");
  show(`<h1>Who is it for?</h1><div id="kinds" class="choices"></div>
    <div class="actions"><button id="back" class="quiet">Back</button></div>`, { back: () => people(page) });
  const add = (...one) => row(page, $("kinds"), ...one);
  const named = (then) => () => askName(page, then, "Whoever you give something to sees it.");
  if (mayInvite) add("Somebody close", "They use your devices with their own phone, as a member or an admin", () => invite(page));
  add("A guest", "Whoever has the link sees and does what you choose, until you end it", named(() => guest(page, about)));
  add("An agent", "Software that works for you, and never may more than you", named(() => agent(page, about)));
  add("A code for one thing", "Whoever scans it can do that one thing", named(() => code(page, about)));
}

// Goes by papers from now on, if not yet. Whose they are.
async function ready(page, about, devices) {
  if (about?.access() && devices.every((d) => d.fleet)) return about;
  for (const device of devices) {
    page.say(`Looking for ${device.name}…`);
    try { ({ about } = await page.reach(device, (there) => begin(page, device, there))); } catch (error) { if (!error.unreachable) throw error; throw new Error(`${device.name} could not be reached. You and it have to be on the same network.`); }
  }
  return about;
}

// Gives it, and shows its link.
async function give(page, about, says, devices) {
  about = await ready(page, about, devices);
  const secret = page.random(32), holder = await holderOf(page, secret);
  const pass = { id: page.random(16), holder, ...says };
  const told = await apply(page, about, () => about.pass(pass, toUrl(secret)), devices);
  about = await papers(page, about.fleet);
  await spreadTo(page, about, devices.filter((d) => d !== told));
  await one(page, about, about.passes().find(({ id }) => same(id, pass.id)));
}
// The others that it is for hear of it from that one, if they are linked, or when they are
// opened. Those that answer now know it before anybody comes with it.
async function spreadTo(page, about, devices) {
  if (devices.length) page.say(`Telling ${devices.length === 1 ? devices[0].name : `${devices.length} more devices`}…`);
  const enough = new Promise((done) => setTimeout(done, 5000));
  await Promise.race([enough, Promise.all(devices.slice(0, 12).map((device) => page.reach(device, (there) => about.exchange(there)).catch(() => {})))]);
  page.say("");
  await page.vault.save();
}

const place = (page, devices) => devices.map((d) => ({ device: idOf(page, d), cell: d.cell || 0 }));

function guest(page, about) {
  const { $, show, say } = page;
  const devices = mine(page, about);
  let on = () => [];
  say("");
  show(`<h1>A guest</h1>
    <label for="who">Who is it for?</label><input id="who" maxlength="40" autocomplete="off">
    ${devices.length > 1 ? `<label for="device">What do they get to use?</label><select id="device"></select>` : ""}
    <ul class="switches" id="may"></ul>
    ${until}
    <div class="actions"><button id="next">Make a link</button><button id="back" class="quiet">Back</button></div>`, {
    back: () => choose(page, about, !about || about.admin),
    next: async () => {
      const name = $("who").value.trim(), device = devices[$("device")?.value || 0], may = on().map((what) => ({ what }));
      if (!name) throw new Error("Type who it is for");
      if (!may.length) throw new Error("Choose at least one thing that they can do");
      const ends = ending();
      about = await ready(page, about, [device]);
      await give(page, about, { sort: Sort.GUEST, name, may, until: ends, place: place(page, [device]) }, [device]);
    },
  });
  const draw = () => {
    const device = devices[$("device")?.value || 0];
    $("may").replaceChildren();
    // Looking is what a guest is most often for.
    const all = (device.can || []).filter(([what]) => what !== "device.share");
    on = switches($("may"), all, new Set(all.filter(([what]) => /\.(look|camera)$/.test(what)).map(([what]) => what)));
  };
  devices.forEach((d, i) => $("device")?.append(new Option(d.name, i)));
  $("device")?.addEventListener("change", draw);
  draw();
}

function agent(page, about) {
  const { $, show, say } = page;
  const roles = (about?.access()?.role || []).filter(({ to }) => to === For.AGENTS), all = known(page, about);
  let on = () => [];
  if (about?.access() && !roles.length && !about.admin) throw new Error("An admin has to say first what agents can do.");
  say("");
  show(`<h1>An agent</h1>
    <label for="who">What is it called?</label><input id="who" maxlength="40" autocomplete="off">
    ${roles.length ? `<h2>What it can do</h2><div class="choices" id="roles"></div>` : `<h2>What agents can do</h2><ul class="switches" id="may"></ul>`}
    ${until}
    <p class="note">It never may more than you, whatever this says, and less as soon as you do.</p>
    <div class="actions"><button id="next">Make a link</button><button id="back" class="quiet">Back</button></div>`, {
    back: () => choose(page, about, !about || about.admin),
    next: async () => {
      const name = $("who").value.trim(), chosen = Number(document.querySelector("[name=role]:checked")?.value || 0), may = on().map((what) => ({ what })), ends = ending();
      if (!name) throw new Error("Type what it is called");
      if (!roles.length && !may.length) throw new Error("Choose at least one thing that agents can do");
      about = await ready(page, about, mine(page, about).filter((d) => !d.helps).slice(0, about?.access() ? 0 : 1));
      let id = chosen;
      if (!id) {
        id = Math.max(99, ...about.access().role.map((one) => one.id)) + 1;
        const told = await apply(page, about, async () => about.write({ role: [...about.access().role, { id, name: "Agent", to: For.AGENTS, may }] }));
        await spread(page, about, told);
      } else if (mine(page, about).some((d) => !d.fleet && !d.helps)) await spread(page, about, null);
      // Those that are in the fleet by now.
      const devices = mine(page, about).filter((d) => d.fleet && !d.helps);
      await give(page, about, { sort: Sort.AGENT, name, role: id, until: ends, place: [] }, devices);
    },
  });
  roles.forEach((one, i) => {
    const label = Object.assign(document.createElement("label"), { className: "choice" });
    label.innerHTML = `<input type="radio" name="role"><span><b></b><small></small></span>`;
    Object.assign(label.querySelector("input"), { value: one.id, checked: !i });
    label.querySelector("b").textContent = one.name;
    label.querySelector("small").textContent = list(allowed(one).map(({ what }) => (all.find((is) => is[0] === what)?.[1] || what).toLowerCase())) || "Nothing yet";
    $("roles").append(label);
  });
  if (!roles.length) on = switches($("may"), all.filter(([what]) => what !== "device.share"), new Set(all.filter(([what]) => /\.look$/.test(what)).map(([what]) => what)));
}

// Asks the devices what can happen there and what they can do now, as many as answer soon: of
// the others it is what they said last.
async function lookAt(page, devices) {
  page.say("Asking your devices…");
  const ask = (device) => page.reach(device, async (there) => {
    const { allowed } = await there.ask({ allowed: {} });
    if (allowed) learn(page, device, allowed);
  }).catch(() => {});
  await Promise.race([new Promise((done) => setTimeout(done, 4000)), Promise.all(devices.slice(0, 12).map(ask))]);
  page.say("");
}

// What the devices can do for others, as the names of all there is to choose from.
const deeds = (page, devices) => devices.flatMap((device) => (device.does || []).flatMap(([what, title, choices]) => (choices.length ? choices : [["", ""]])
  .map(([called, given]) => ({ device, action: what, given: page.base64.decode(given), title: called ? `${title}: ${called}` : title }))));
const words = ({ device, title }) => `${device.name}: ${title.replace(/^[A-Z](?=[a-z ])/, (c) => c.toLowerCase())}`;
const options = (select, all) => all.forEach((one, i) => select.append(new Option(words(one), i)));

async function code(page, about) {
  const { $, show, say } = page;
  await lookAt(page, mine(page, about));
  const all = deeds(page, mine(page, about));
  if (!all.length) throw new Error("Open your devices here once, and what a code can do appears.");
  say("");
  show(`<h1>A code for one thing</h1>
    <label for="deed">What does it do?</label><select id="deed"></select>
    <h2>How often</h2>
    <div class="choices">
      <label class="choice"><input type="radio" name="often" value="once" checked><span><b>Once</b></span></label>
      <label class="choice"><input type="radio" name="often" value="some"><span><b>A number of times</b><span id="some" hidden><input id="times" type="number" inputmode="numeric" min="2" max="1000" value="10" aria-label="How many times"></span></span></label>
      <label class="choice"><input type="radio" name="often" value="any"><span><b>As often as they like</b></span></label>
    </div>
    ${until}
    <div class="actions"><button id="next">Make the code</button><button id="back" class="quiet">Back</button></div>`, {
    back: () => choose(page, about, !about || about.admin),
    next: async () => {
      const deed = all[$("deed").value], { device, action, given } = deed, ends = ending();
      const often = document.querySelector("[name=often]:checked").value;
      const times = often === "once" ? 1 : often === "any" ? 0 : Math.round(Number($("times").value));
      if (often === "some" && !(times >= 2 && times <= 1000)) throw new Error("From 2 to 1000 times");
      about = await ready(page, about, [device]);
      await give(page, about, { sort: Sort.CODE, name: words(deed), deed: { action, with: given }, times, until: ends, place: place(page, [device]) }, [device]);
    },
  });
  options($("deed"), all);
  for (const input of document.querySelectorAll("[name=often]")) input.addEventListener("change", () => { $("some").hidden = input.value !== "some"; });
}

// An app asks to let somebody watch one thing of its own: a print, say. It does not get to see the
// link.
export async function giveThing(page, device, { name, thing, may }) {
  // Whatever the app asks for: only to look, and only at something.
  may = may.filter((what) => /^[a-z]+\.look$/.test(what) || what === "device.camera");
  if (!thing.length || !may.length) throw new Error("There is nothing to watch");
  await new Promise((done, failed) => {
    const inApp = { ...page, back: done, over: done };
    askName(inApp, async () => {
      try {
        inApp.say("");
        const about = await ready(inApp, device.fleet ? await papers(inApp, device.fleet) : null, [device]);
        // It may be made by any device of its group.
        const group = mine(inApp, about).filter((d) => d !== device && d.fleet && d.cell && d.cell === device.cell);
        const devices = [device, ...group.filter((d) => !d.helps || may.includes("device.camera"))];
        await give(inApp, about, { sort: Sort.GUEST, name, thing, may: may.map((what) => ({ what })), place: device.cell ? [{ device: new Uint8Array(), cell: device.cell }] : place(inApp, [device]) }, devices);
      } catch (error) { failed(error); }
    }, "Whoever watches sees it.");
  });
}

// ------------------------------------------------------------ one of them

const when = (time) => new Date(time).toLocaleDateString(undefined, { weekday: "long", day: "numeric", month: "long" });
export function about(page, about, pass) {
  const kind = pass.sort === Sort.CODE ? (!pass.times ? "Code, as often as they like" : pass.times === 1 ? (pass.used ? "Code, used" : "Code, to be used once") : `Code, used ${pass.used} of ${pass.times} times`) : pass.sort === Sort.AGENT ? "Agent" : "Guest";
  const person = about.access().person.find(({ identity }) => same(identity, pass.by));
  return `${kind}${pass.until ? `, until ${when(pass.until)}` : ""}${person && !same(pass.by, about.mine.identity) ? `, from ${person.name}` : ""}`;
}

export async function one(page, papers_, pass) {
  const { $, show, say, vault } = page;
  const goes = mine(page, papers_).filter((d) => (!pass.place.length || pass.place.some((at) => at.device.length ? same(at.device, idOf(page, d)) : at.cell === d.cell)));
  const secret = pass.secret && fromUrl(pass.secret);
  // What a camera sees comes from the camera itself. An agent's role may let it see that.
  const eyes = goes.filter((d) => d.helps && d.addresses?.length && (pass.sort === Sort.AGENT || pass.may.some(({ what }) => what === "device.camera")));
  const devices = goes.filter((d) => !d.helps);
  const link = secret && linkTo(page, secret, vault.data.me, pass.name, pass.sort, [...devices.slice(0, 6), ...eyes.slice(0, 4)]);
  // One that is for many devices is too long to scan: it is sent.
  const qr = link && link.length < 700 ? await page.draw(link) : "";
  const url = link && page.link(link);
  say("");
  show(`<h1 class="whole" id="name"></h1><p id="about"></p>
    ${qr}
    ${link ? `<p class="note">${pass.sort === Sort.AGENT ? "Give the agent this link: it opens your devices in any browser, as that agent." : "It works on the same network as your device."} Whoever has it can use it, so send it only to them.</p>` : `<p class="note">Only the phone that made it has the link.</p>`}
    <div class="actions">${link ? `<button id="send">${navigator.share ? "Send the link" : "Copy the link"}</button>` : ""}<button id="end" class="quiet">End it</button><button id="back" class="quiet">Done</button></div>`, {
    back: page.over || (() => people(page)),
    ...(link ? { send: async () => {
      if (navigator.share) return navigator.share({ title: pass.name, url }).catch((error) => { if (error.name !== "AbortError") throw error; });
      await navigator.clipboard.writeText(url);
      return say("Copied.");
    } } : {}),
    end: async () => {
      const { secret: kept, used, ...says } = pass;
      const told = await apply(page, papers_, () => papers_.pass({ ...says, ended: true }, kept), devices.length ? [...devices, ...eyes] : undefined);
      if (page.over) return page.over();
      await people(page);
      if (kept) undoable(page, `${pass.name} is over.`, async () => {
        // Over is over: it is another one, with the same link.
        await apply(page, papers_, () => papers_.pass({ ...says, id: page.random(16), serial: 0, ...(says.times ? { times: Math.max(1, says.times - used) } : {}) }, kept), devices);
        await people(page, `${pass.name} is back.`);
      });
      await spreadTo(page, papers_, devices.filter((d) => d !== told));
    },
  });
  page.whole($("name"), pass.name);
  $("about").textContent = `${about(page, papers_, pass)}. ${devices.length === mine(page, papers_).length && devices.length > 1 ? "For all your devices" : `For ${list(devices.map(({ name }) => name)) || "a device that this phone does not know"}`}.`;
}

// --------------------------------------------- one thing after another

// Whose rules these are to make: the fleet that this person is an admin of.
async function ours(page) {
  const own = page.vault.data.fleet && await papers(page);
  if (own) return own;
  for (const id of new Set(page.vault.data.devices.map((d) => d.fleet).filter(Boolean))) {
    const other = await papers(page, id);
    if (other.admin) return other;
  }
  return null;
}
const events = (devices) => devices.flatMap((device) => (device.happens || []).map(([what, title]) => ({ device, event: what, title })));

export async function rules(page, message = "") {
  const { $, show, say } = page;
  const about = await ours(page), devices = mine(page, about), all = about?.access()?.rule || [];
  const find = (at) => devices.find((d) => same(at?.device || [], idOf(page, d)));
  const inWords = (rule) => {
    const on = find(rule.when), then = find(rule.then);
    const event = events(devices).find((one) => one.device === on && one.event === rule.event);
    const deed = deeds(page, devices).find((one) => one.device === then && one.action === rule.action && same(one.given, rule.with));
    return [words({ device: on || { name: "A device" }, title: event?.title || rule.event }), words({ device: then || { name: "a device" }, title: deed?.title || rule.action })];
  };
  say(message);
  show(`<h1>When something happens</h1>
    <p>Something happens on one device, and another does something.</p>
    <ul class="switches" id="rules"></ul>
    <div class="actions"><button id="add">Add</button><button id="done" class="quiet">Done</button></div>`, {
    done: page.back,
    add: () => rule(page, about),
  });
  await picker(page, document.querySelector("#panel p"), () => rules(page));
  for (const one of all) {
    const [first, second] = inWords(one), item = document.createElement("li");
    item.innerHTML = `<label><span><b></b><small></small></span><input type="checkbox" role="switch" class="switch"></label><button type="button" class="link">Remove</button>`;
    item.querySelector("b").textContent = first;
    item.querySelector("small").textContent = `then ${second}`;
    const box = item.querySelector("input");
    box.checked = !one.off;
    const change = async (rule, after) => {
      try {
        const told = await apply(page, about, async () => about.write({ rule }));
        await after?.();
        await spread(page, about, told);
      } catch (error) { box.checked = !one.off; say(String(error.message || error), true); }
    };
    const now = () => about.access().rule;
    box.addEventListener("change", () => change(now().map((other) => other.id === one.id ? { ...one, off: !box.checked } : other), () => { one.off = !box.checked; }));
    item.querySelector("button").addEventListener("click", () => change(now().filter((other) => other.id !== one.id), async () => {
      await rules(page);
      undoable(page, "Removed.", () => change([...now(), one], () => rules(page, "It is back.")));
    }));
    $("rules").append(item);
  }
}

async function rule(page, about) {
  const { $, show, vault } = page;
  const devices = mine(page, about).filter((d) => !d.helps);
  await lookAt(page, devices);
  const first = events(devices), second = deeds(page, devices);
  if (!first.length || !second.length) throw new Error("None of your devices has said yet what can happen there. Open them here once.");
  show(`<h1>When something happens</h1>
    <label for="when">When</label><select id="when"></select>
    <label for="then">Then</label><select id="then"></select>
    <div class="actions"><button id="save">Save</button><button id="back" class="quiet">Back</button></div>`, {
    back: () => rules(page),
    save: () => askName(page, async () => {
      const on = first[whenAt], then = second[thenAt];
      about = await ready(page, about, [...new Set([on.device, then.device])]);
      const at = (d) => ({ device: idOf(page, d), cell: d.cell });
      const all = about.access().rule;
      const one = { id: Math.max(0, ...all.map(({ id }) => id)) + 1, name: "", when: at(on.device), event: on.event, then: at(then.device), action: then.action, with: then.given, anHour: 0 };
      const told = await apply(page, about, async () => about.write({ rule: [...all, one] }));
      await vault.save();
      await rules(page);
      await spread(page, about, told, "Saved.");
    }),
  });
  options($("when"), first);
  options($("then"), second);
  let whenAt = 0, thenAt = 0;
  // Another device first: that is what it is for.
  const other = second.findIndex(({ device }) => device !== first[0].device);
  if (other > 0) $("then").value = thenAt = other;
  $("when").addEventListener("change", (e) => { whenAt = Number(e.target.value); });
  $("then").addEventListener("change", (e) => { thenAt = Number(e.target.value); });
}

// ------------------------------------------------------ what devices share

// The roles of devices that this page makes: only looks, and sees nothing.
const LOOKS = 90, BLIND = 91;

export async function sharing(page) {
  const { $, show, say } = page;
  let about = await ours(page);
  const devices = mine(page, about).filter((d) => !d.helps);
  const now = (device) => {
    const one = about?.access()?.device.find((d) => same(d.device, idOf(page, device)));
    return !one ? "all" : one.given.some((given) => given.role === LOOKS) ? "looks" : one.given.some((given) => given.role === BLIND) ? "none" : "own";
  };
  say("");
  show(`<h1>What devices share</h1>
    <p>Your devices keep some things together, such as settings. One that you trust less can do with less: what it writes there then does not count, or it does not get to see any of it.</p>
    <div id="each"></div>
    <div class="actions"><button id="save">Save</button><button id="back" class="quiet">Back</button></div>`, {
    back: page.back,
    save: () => askName(page, async () => {
      const chosen = devices.map((device, i) => [device, $(`share-${i}`).value]).filter(([device, value]) => value !== now(device));
      if (!chosen.length) return page.back();
      about = await ready(page, about, chosen.map(([device]) => device));
      const says = about.access(), ids = chosen.map(([device]) => idOf(page, device));
      const roles = [{ id: LOOKS, name: "Only reads", to: For.DEVICES, may: [{ what: "data.read" }] }, { id: BLIND, name: "Nothing", to: For.DEVICES, may: [] }];
      const told = await apply(page, about, async () => about.write({
        role: [...says.role.filter(({ id }) => id !== LOOKS && id !== BLIND), ...roles],
        device: [...says.device.filter((d) => !ids.some((id) => same(id, d.device))), ...chosen.filter(([, value]) => value !== "all").map(([device, value]) => ({ device: idOf(page, device), given: [{ role: value === "looks" ? LOOKS : BLIND, place: [] }] }))],
      }));
      page.back();
      return spread(page, about, told, "Saved.");
    }),
  });
  await picker(page, document.querySelector("#panel p"), () => sharing(page));
  devices.forEach((device, i) => {
    const label = Object.assign(document.createElement("label"), { htmlFor: `share-${i}`, textContent: device.name });
    const select = Object.assign(document.createElement("select"), { id: `share-${i}` });
    for (const [value, words] of [["all", "Reads and changes it"], ["looks", "Only reads it"], ["none", "Does not see it"]]) select.append(new Option(words, value));
    if (now(device) === "own") select.append(new Option("As its role says", "own"));
    select.value = now(device);
    $("each").append(label, select);
  });
}

// --------------------------------------------- whoever has the link or code

export async function visit(page, pass) {
  const { $, show, say, stage } = page;
  const eyes = pass.devices.filter((d) => d.looks);
  pass = { ...pass, devices: pass.devices.filter((d) => !d.looks) };
  const seed = await derive(pass.secret, "home-secure/pass/identity/v1", 64);
  const wrong = (error, device) => new Error(error.unreachable ? `${device.name} could not be reached. Be on the same Wi-Fi as it, and try again.` : `This is over, or was changed. Ask ${pass.from} for another one.`);
  if (pass.sort !== Sort.CODE) {
    const hex = (bytes) => [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
    const known = (all, id) => all.find((d) => hex(idOf(page, d)) === id);
    const elsewhere = (id) => { const next = known(pass.devices, id); return next && (() => open(next).catch((error) => say(error.message, true))); };
    const open = (device) => page.open(device, { seed, elsewhere, eye: (id) => known(eyes, id) }).catch((error) => { throw error.unreachable || /did not let/.test(error.message) ? wrong(error, device) : error; });
    // One thing that several devices may be making: any of them knows which.
    if (pass.sort === Sort.GUEST && pass.devices.length > 1) {
      show(`<h1 id="title"></h1><p id="from"></p>${stage("still")}<div class="actions"><button id="open">Watch</button></div>`, { open: async () => {
        for (const [i, device] of pass.devices.entries()) {
          try { return await open(device); } catch (error) { if (i === pass.devices.length - 1) throw error; }
        }
        return null;
      } });
      $("title").textContent = pass.title;
      $("from").textContent = `${pass.from} lets you watch it.`;
      return;
    }
    show(`<h1 id="title"></h1><p id="from"></p>${pass.devices.length > 1 ? `<div id="devices" class="choices"></div>` : stage("still")}
      <div class="actions">${pass.devices.length > 1 ? "" : `<button id="open">Open</button>`}</div>`, pass.devices.length > 1 ? {} : { open: () => open(pass.devices[0]) });
    $("title").textContent = pass.sort === Sort.AGENT || pass.devices.length > 1 ? pass.title : pass.devices[0].name;
    $("from").textContent = pass.sort === Sort.AGENT ? `Works for ${pass.from}.` : `${pass.from} has given you this${pass.devices.length > 1 ? "" : `: ${pass.title}`}.`;
    if (pass.devices.length > 1) for (const device of pass.devices) row(page, $("devices"), device.name, "", () => open(device));
    return;
  }
  const [device] = pass.devices;
  // The same until it is known to have been done, however often it is pressed.
  let once = page.random(16);
  const draw = (words, again) => {
    show(`<h1 id="title"></h1><p id="from"></p>${stage(words ? "done" : "still")}
      <div class="actions">${again ? `<button id="do">${words ? "Once more" : "Do it"}</button>` : ""}</div>`, again ? { do: use } : {});
    $("title").textContent = pass.title;
    $("from").textContent = words || `From ${pass.from}.`;
  };
  const use = async () => {
    say(`Telling ${device.name}…`);
    const done = await page.reachAs(device, seed, async (there) => {
      const { status } = await there.ask({ useCode: once });
      const { allowed } = await there.ask({ allowed: {} });
      return { status, left: allowed?.left };
    }).catch((error) => { throw wrong(error, device); });
    say("");
    if (done.status === Status.TAKEN) return draw("It has been used as often as it can be.", false);
    if (done.status === Status.NOT_FOUND) { once = page.random(16); throw new Error(`${device.name} cannot do that now.`); }
    if (done.status !== Status.OK) throw new Error(`${pass.from} may not do that any more, so this cannot either.`);
    once = page.random(16);
    return draw(done.left === undefined ? "Done." : done.left ? `Done. You can do it ${done.left === 1 ? "once more" : `${done.left} more times`}.` : "Done. That was the last time.", done.left !== 0);
  };
  draw("", true);
}
