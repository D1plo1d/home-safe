// A person's fleets (docs/protocols/cluster.md, "In the browser"). In the app each is a *group*: devices that
// know each other and go by the same papers. A new device goes into the one that was chosen for new
// devices. Which devices share their work is another matter, and is said within one (groups.js).
//
// The first follows from the person's identity, so that two of their phones that each set up a device while
// they are out of touch make the same one. The others are random. `vault.data` keeps them as changes.js says.


const PUBLIC = 1;
const MINE = "My devices", UNNAMED = "Another group";
const utf8 = new TextEncoder();
const ids = new Map();

const entry = (vault, seed) => (vault.data.fleets || []).find((one) => one.seed === seed);
function idOf(page, sign, seed) {
  if (!ids.has(seed)) ids.set(seed, page.hex(sign(PUBLIC, page.base64.decode(seed)).slice(1312)));
  return ids.get(seed);
}

// All of them, the one for new devices first. `id`: what a device's `fleet` says.
export async function own(page) {
  const { vault, base64 } = page, { fleet } = vault.data;
  if (!fleet) return [];
  const sign = await page.sign(), all = [fleet, ...(vault.data.fleets || []).filter(({ seed }) => seed !== fleet.seed)];
  const first = all.reduce((a, b) => ((entry(vault, b.seed)?.first || 0) > (entry(vault, a.seed)?.first || 0) ? b : a));
  return [first, ...all.filter((one) => one !== first)].map(({ seed }) => {
    const id = idOf(page, sign, seed), { name, gone } = entry(vault, seed) || {};
    return { id, seed: base64.decode(seed), kept: seed, name: name || (seed === fleet.seed ? MINE : UNNAMED), named: Boolean(name), isFirst: seed === first.seed, gone: Boolean(gone) };
  // One that was taken away is there as long as a device is in it.
  }).filter((one) => one.isFirst || !one.gone || vault.data.devices.some((d) => d.fleet === one.id));
}

// The one for new devices, which is begun if there is none yet.
export async function first(page) {
  const { vault, base64 } = page;
  if (!vault.data.fleet) {
    const key = await crypto.subtle.importKey("raw", vault.identity(), "HKDF", false, ["deriveBits"]);
    const seed = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: utf8.encode("home-secure/fleet/v1") }, key, 256);
    vault.data.fleet = { seed: base64.encode(new Uint8Array(seed)), made: Date.now() };
    await vault.save();
  }
  return (await own(page))[0];
}

// Says something else of one. Not saved yet.
function say(vault, seed, says) {
  const old = entry(vault, seed) || { seed, made: seed === vault.data.fleet.seed ? vault.data.fleet.made : Date.now(), name: "", at: 0, first: 0, gone: false };
  vault.data.fleets = [...(vault.data.fleets || []).filter((one) => one !== old), { ...old, ...says, at: Math.max(Date.now(), old.at + 1) }].sort((a, b) => (a.seed < b.seed ? -1 : 1));
}

export async function make(page, name) {
  await first(page);
  const seed = page.base64.encode(page.random(32));
  say(page.vault, seed, { name });
  await page.vault.save();
  return (await own(page)).find((one) => one.kept === seed);
}

const named = async (page, typed, but = null) => {
  const name = typed.trim().slice(0, 40);
  if (!name) throw new Error("Type a name for the group");
  if ((await own(page)).some((one) => one.id !== but?.id && one.name.toLowerCase() === name.toLowerCase())) throw new Error("There is a group with that name already");
  return name;
};

// A device of the person's own goes to another of their fleets. Those that it worked together with go on without
// it, and have to hear of it first.
export async function move(page, device, to) {
  const [{ grouping }, { papers }] = await Promise.all([import("./groups.js"), import("./people.js")]);
  await page.reach(device, async (there) => {
    const at = { ...page, device, connection: there };
    if (device.fleet) await (await grouping(at)).takeOut();
    // Kept until it is there, in case it does not get that far now.
    device.into = to;
    // It may share its work there again.
    delete device.apart;
    await (await grouping({ ...at, into: to })).admitAlone();
    // Who may use it from now on.
    await (await papers(page, to)).exchange(there);
  }).finally(() => page.vault.save());
}

// ------------------------------------------------------------ choosing one

const NEW = "new";
// At setup: the group, in a line, and a way to another. `name()` is for a new one. Resolves to a function that
// gives the one that was chosen, or null for the usual one.
export async function offer(page, box, before) {
  const all = (await own(page)).filter(({ gone }) => !gone);
  box.innerHTML = `<div id="groupKnown"><p class="label">Group</p>
      <div class="row"><span><b id="groupName"></b></span><button id="otherGroup" class="link" type="button">Use another</button></div></div>
    <div id="groupFields" hidden><label for="group">Group</label><select id="group"></select>
      <div id="groupNew" hidden><label for="newGroup">Name for the new group</label><input id="newGroup" maxlength="40" autocomplete="off"></div></div>`;
  const $ = (id) => box.querySelector(`#${id}`);
  page.whole($("groupName"), all[0]?.name || MINE);
  for (const one of all) $("group").append(new Option(one.name, one.id));
  $("group").append(new Option("New group", NEW));
  const show = () => { $("groupNew").hidden = $("group").value !== NEW; };
  const open = (value) => { $("groupKnown").hidden = true; $("groupFields").hidden = false; $("group").value = value; show(); };
  $("group").addEventListener("change", () => { show(); if ($("group").value === NEW) $("newGroup").focus(); });
  $("otherGroup").addEventListener("click", () => { open(all[1]?.id || NEW); $(all[1] ? "group" : "newGroup").focus(); });
  if (before) { open(before.id); $("newGroup").value = before.name; }
  return async () => {
    if ($("groupFields").hidden) return null;
    const id = $("group").value;
    return { id, name: id === NEW ? await named(page, $("newGroup").value) : "" };
  };
}
// Makes the one that was chosen, if it is new: its id.
export const settle = async (page, chosen) => (chosen.id === NEW ? (await make(page, chosen.name)).id : chosen.id);

// For a screen that is about one of several: which, at its top. `then` draws it anew.
export async function picker(page, before, then) {
  const all = await own(page);
  if (all.length < 2) return;
  const box = document.createElement("div");
  box.innerHTML = `<label for="group">Group</label><select id="group"></select>`;
  const select = box.querySelector("select");
  for (const one of all) select.append(new Option(one.name, one.id));
  select.value = page.fleet || all[0].id;
  select.addEventListener("change", () => { page.fleet = select.value; then().catch((error) => page.say(String(error.message || error), true)); });
  before.after(box);
}

// ------------------------------------------------------------- the screens

const list = (names) => names.length < 2 ? names[0] : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
const inIt = (page, one) => page.vault.data.devices.filter((d) => d.fleet === one.id || (!d.fleet && !d.shared && one.isFirst));

export async function groups(page, message = "") {
  const { $, show, say: tell } = page;
  const all = (await own(page)).filter((one) => !one.gone || inIt(page, one).length);
  tell(message);
  show(`<h1>Groups</h1>
    <p>Devices in a group know each other. You decide for each group who else may use them.</p>
    <div id="groups" class="choices"></div>
    <div class="actions"><button id="new" class="quiet">New group</button><button id="done">Done</button></div>`, {
    done: page.back,
    new: () => begin(page),
  });
  for (const one of all) {
    const names = inIt(page, one).map(({ name }) => name);
    const button = Object.assign(document.createElement("button"), { className: "row", type: "button" });
    button.innerHTML = `<span><b class="whole"></b><small class="whole"></small></span><span class="chevron" aria-hidden="true"></span>`;
    page.whole(button.querySelector("b"), one.name);
    button.querySelector("small").textContent = names.length > 3 ? `${names.length} devices in it` : names.length ? list(names) : "No devices yet";
    button.addEventListener("click", () => group(page, one.id));
    $("groups").append(button);
  }
}

function begin(page) {
  const { $, show, say: tell } = page;
  tell("");
  show(`<h1>A new group</h1>
    <label for="name">Name</label><input id="name" maxlength="40" autocomplete="off">
    <div class="actions"><button id="make">Make it</button><button id="back" class="quiet">Back</button></div>`, {
    back: () => groups(page),
    make: async () => group(page, (await make(page, await named(page, $("name").value))).id),
  });
  $("name").focus();
}

async function group(page, id, message = "") {
  const { $, show, say: tell, vault } = page;
  const all = await own(page), one = all.find((other) => other.id === id);
  if (!one) return groups(page);
  // One that only helps another goes where that one goes.
  const devices = vault.data.devices.filter((d) => !d.shared && !d.helps), other = new Map(all.map((each) => [each.id, each]));
  const mayGo = !one.isFirst && !inIt(page, one).length;
  const rename = async () => {
    const name = await named(page, $("name").value, one);
    if (name !== one.name) { say(vault, one.kept, { name }); await vault.save(); }
  };
  tell(message);
  show(`<h1>Group</h1>
    <label for="name">Name</label><input id="name" maxlength="40" autocomplete="off">
    <ul class="switches"><li><label><span><b>New devices go here</b></span><input type="checkbox" role="switch" class="switch" id="first"></label></li></ul>
    ${devices.length ? `<h2>Devices</h2><ul class="switches" id="devices"></ul>
      ${all.length > 1 ? `<p class="note">A device that changes its group stops working together with others, and forgets what it kept for them.</p>` : ""}` : ""}
    <div class="actions"><button id="done">Done</button>${mayGo ? `<button id="remove" class="quiet">Remove group</button>` : ""}</div>`, {
    done: async () => { await rename(); return groups(page); },
    ...(mayGo ? { remove: async () => {
      say(vault, one.kept, { gone: true });
      await vault.save();
      await groups(page);
      (await import("./people.js")).undoable(page, `${one.name} is gone.`, async () => { say(vault, one.kept, { gone: false }); await vault.save(); await groups(page); });
    } } : {}),
  });
  $("name").value = one.name;
  $("first").checked = $("first").disabled = one.isFirst;
  $("first").addEventListener("change", async () => {
    $("first").disabled = true;
    say(vault, one.kept, { first: Date.now() });
    await vault.save();
    await group(page, id);
  });
  for (const device of devices) {
    const here = () => device.fleet === id || (!device.fleet && one.isFirst);
    const row = document.createElement("li");
    row.innerHTML = `<label><span><b></b><small></small></span><input type="checkbox" role="switch" class="switch"></label>`;
    row.querySelector("b").textContent = device.name;
    const toggle = row.querySelector("input"), note = row.querySelector("small");
    const stand = () => {
      toggle.checked = here();
      // Out of the usual one it can only go by being put into another.
      toggle.disabled = one.isFirst && here();
      note.textContent = here() ? "" : `In ${other.get(device.fleet)?.name || all[0].name}`;
    };
    toggle.addEventListener("change", async () => {
      const every = [$("done"), ...document.querySelectorAll("#panel input")];
      const were = every.map((each) => each.disabled);
      for (const each of every) each.disabled = true;
      tell(`Telling ${device.name}…`);
      let failed = null;
      try { await move(page, device, here() ? all[0].id : id); } catch (error) { failed = error; }
      every.forEach((each, i) => { each.disabled = were[i]; });
      stand();
      tell(!failed ? "" : failed.unreachable ? `Could not reach ${device.name}. Switch it on, and try again.` : String(failed.message || failed), Boolean(failed));
    });
    stand();
    $("devices").append(row);
  }
}

// How many there are.
export const count = async (page) => (await own(page)).filter(({ gone }) => !gone).length;
