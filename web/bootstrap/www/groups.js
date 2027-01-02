// Which of a person's devices work together: a printer that shares its queue
// with another, say. Fetched when an app asks for it.
//
// Devices trust each other by what their owner signed (docs/protocols/
// cluster.md): each holds the owner's fleet key, a card that says it belongs to
// the fleet and in which cell, and the cell's roster. Which fleets there are is in
// fleets.js. Only `web/fleet` signs with their keys.
//
// If so many of a group are gone that the rest can agree on nothing
// (docs/protocols/records.md), it says so here, and the owner can have this one go
// on without them.
//
// A camera can be of a printer's group too. It only helps: it has no vote there and none of
// the work, so it is not missed when it is off (docs/protocols/cluster.md).
//
// In the vault a device has `fleet` (whose card it was given), `cell`, and if it only helps
// `helps`: what the others of its group call it, the first 8 bytes of its identity in hex. `apart`: somebody has
// said that it does not work together with others, so it is not put there by itself again.

import { first, own } from "./fleets.js";
import { StandingState, Status } from "./messages.js";

const OP = { public: 1, card: 2, roster: 3, who: 4, carryOn: 5 };
// A cell has at most so many members, and takes printers and the like only up to FULL, so
// that there is room for cameras. The next ones begin another cell of the same team: cells
// whose numbers have the same upper six bits share their work (docs/protocols/cluster.md).
const MOST = 16, FULL = 12, TEAM = 10;
const teamOf = (cell) => cell >> TEAM;

const u16 = (n) => new Uint8Array([n >> 8, n & 255]);
const u32 = (n) => new Uint8Array([n >>> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255]);
const u64 = (n) => { const out = new Uint8Array(8); new DataView(out.buffer).setBigUint64(0, BigInt(n)); return out; };

// A device joins one fleet at a time: whoever else wants it in one waits, and sees then where it is.
const turns = new WeakMap();
function inTurn(device, run) {
  const mine = (turns.get(device) || Promise.resolve()).catch(() => {}).then(run);
  turns.set(device, mine);
  return mine;
}

// `page.into`: the fleet that the device is to go to, if it is not the one it is in, or the usual one.
export async function grouping(page) {
  const { device, connection, kind, vault, utf8, hex } = page;
  const sign = await page.sign();
  const wanted = page.into || device?.fleet;
  const ours = wanted ? (await own(page)).find(({ id }) => id === wanted) : await first(page);
  // Of somebody who has let this person in. Cards are signed with the key of whoever began the fleet.
  if (!ours) throw new Error(`Only the person who first set up ${device.name}'s group can change which devices are in it.`);
  const { seed, id: fleet } = ours, fleetKey = sign(OP.public, seed).slice(0, 1312);
  const code = (d) => utf8.encode(d.pairing);

  const ask = async (to, whose, request) => {
    const answer = await to.ask(request);
    if (answer.status === Status.NOT_OWNER) throw new Error(`Only the person who set up ${whose.name} can choose what it works with.`);
    if (answer.status !== Status.OK) throw new Error(`${whose.name} did not take that. It may need newer firmware.`);
    return answer;
  };
  const devices = () => vault.data.devices.filter((d) => d.fleet === fleet && d.cell);
  const inGroup = (d) => d.fleet === fleet && d.cell && d.cell === device.cell;
  const inTeam = (d) => Boolean(d.fleet === fleet && d.cell && device.cell && teamOf(d.cell) === teamOf(device.cell));
  const members = (cell) => devices().filter((d) => d.cell === cell);
  const group = () => vault.data.devices.filter((d) => d === device || inGroup(d));

  // The number of a new cell: of a team of its own, or of this one.
  function newCell(team) {
    const taken = new Set(devices().map((d) => (team === undefined ? teamOf(d.cell) : d.cell)));
    const from = team === undefined ? 0 : team << TEAM, count = 1 << (team === undefined ? 16 - TEAM : TEAM);
    const start = new DataView(page.random(4).buffer).getUint32(0);
    for (let i = 0; i < count; i += 1) {
      const number = from + (start + i) % count;
      if (taken.has(number)) continue;
      if (team !== undefined && number) return number;
      if (team === undefined) return (number << TEAM) + 1 + start % ((1 << TEAM) - 1);
    }
    throw new Error("No more devices can work together.");
  }
  // Where the next one goes: here, or where there is the most room, or into a cell of its own.
  function cellFor() {
    if (members(device.cell).length < FULL) return device.cell;
    const counts = new Map();
    for (const d of devices().filter(inTeam)) counts.set(d.cell, (counts.get(d.cell) || 0) + 1);
    const [[cell, count]] = [...counts].sort((a, b) => a[1] - b[1]);
    return count < FULL ? cell : newCell(teamOf(device.cell));
  }

  // Makes a device part of the group, and tells it of another to start from.
  async function admit(d, to, cell, start) {
    // One that writes nothing of its own has no key to sign with.
    const { signer } = await ask(to, d, { signer: {} }).catch(() => ({}));
    const card = sign(OP.card, seed, signer?.length ? signer : new Uint8Array(32), u16(cell), u64(Date.now()), code(d));
    await ask(to, d, { joinFleet: { fleetKey, card, start } });
    Object.assign(d, { fleet, cell });
    delete d.into;
  }
  const whereIs = async (d, to) => {
    const who = sign(OP.who, code(d)), { addresses } = await ask(to, d, { addresses: {} });
    return { identity: who.slice(0, 32), transportKey: who.slice(32), addresses };
  };
  // The highest bit of a length says that this one only helps.
  const roster = (cell = device.cell) => sign(OP.roster, seed, u16(cell), u64(Date.now()),
    ...members(cell).flatMap((d) => [u16(code(d).length + (d.helps ? 0x8000 : 0)), code(d)]));

  // Gives a device the roster of a cell. Another one that it is in touch with may have passed it on already, and
  // then it takes only a newer one.
  async function enroll(to, d, cell = device.cell) {
    for (let again = 0; ; again += 1) {
      const { status } = await to.ask({ roster: roster(cell) });
      if (status === Status.BAD_CARD && again < 4) { await new Promise((resolve) => setTimeout(resolve, 20)); continue; }
      return ask({ ask: async () => ({ status }) }, d);
    }
  }

  // `helps`: the kind of device that is to help this one, and not to be one like it.
  async function join(other, helps = "") {
    if (helps && !inGroup(other) && group().length >= MOST) throw new Error(`${device.name} already works with as many devices as it can.`);
    await page.reach(other, async (there, itsKind) => {
      other.kind = itsKind || "none";
      if (helps && itsKind !== helps) throw new Error(`${other.name} is no ${helps}.`);
      if (!helps && itsKind !== kind) throw new Error(`${other.name} is another kind of device. It cannot share this one's work.`);
      // Either may be on its way into the fleet, by itself (people.js).
      await inTurn(device, () => inTurn(other, async () => {
        // Those that it has worked with until now have to hear of it.
        if (!inTeam(other) && other.cell && other.fleet === fleet && members(other.cell).length > 1) await without(other, null);
        const here = await whereIs(device, connection);
        if (device.fleet !== fleet || !device.cell) {
          await admit(device, connection, newCell());
          // The other may go to another cell, and then this one is alone in its own.
          await enroll(connection, device);
        }
        const cell = helps ? device.cell : inTeam(other) ? other.cell : cellFor();
        if (cell !== device.cell) {
          // It tells the others of its cell, which it finds by itself.
          await admit(other, there, cell, here);
          delete other.helps; delete other.apart; delete device.apart;
          return void await enroll(there, other, cell);
        }
        await admit(other, there, cell, here);
        if (helps) other.helps = hex(sign(OP.who, code(other)).slice(0, 8)); else delete other.helps;
        if (!helps) { delete other.apart; delete device.apart; }
        // It tells the rest of the group.
        await admit(device, connection, device.cell, await whereIs(other, there));
        await enroll(there, other);
        await enroll(connection, device);
      }));
    });
  }

  // Into the fleet, but in a group of its own: it shares nothing, and goes by the same
  // papers as the others (people.js).
  const admitAlone = () => inTurn(device, async () => {
    if (device.fleet === fleet && device.cell) return void delete device.into;
    // Any other one that can be found by its number, to hear of the rest from.
    const near = vault.data.devices.find((d) => d !== device && d.fleet === fleet && d.addresses?.some(({ host }) => /^[\d.]+$/.test(host)));
    let start;
    if (near) {
      const who = sign(OP.who, code(near)), { host, port } = near.addresses.find((a) => /^[\d.]+$/.test(a.host));
      start = { identity: who.slice(0, 32), transportKey: who.slice(32), addresses: { address: [{ port, ipv4: Uint8Array.from(host.split("."), Number) }] } };
    }
    await alone(device, connection, start);
  });
  async function alone(d, to, start) {
    const cell = newCell();
    await admit(d, to, cell, start);
    await enroll(to, d, cell);
  }

  const carryOn = (d, to, count, after) => ask(to, d, {
    carryOn: sign(OP.carryOn, seed, u16(d.cell), u32(count + 1), after, code(d)),
  });
  // Those that were taken out may have been needed to agree on that.
  async function settle(d, to) {
    for (let i = 0; i < 6; i += 1) {
      const now = (await to.ask({ standing: {} }).catch(() => ({}))).standing;
      if (!now || now.state !== StandingState.UNDECIDED || now.member.some((one) => !one.here && !one.linked)) return;
      if (i > 3) return void await carryOn(d, to, now.count, now.name);
      await new Promise((resolve) => setTimeout(resolve, 1500));
    }
  }

  // Those that a device works together with go on without it. `here`: one of them that is connected.
  async function without(other, here) {
    const { cell, helps } = other;
    delete other.cell; delete other.fleet; delete other.helps;
    if (here && cell === here.cell) {
      await enroll(connection, device);
      await settle(device, connection);
    } else {
      // Any one of its cell can tell the others.
      let told = !members(cell).length;
      for (const one of members(cell)) {
        if (told) break;
        await page.reach(one, async (there) => {
          await enroll(there, one, cell);
          await settle(one, there);
        }).then(() => { told = true; }, () => {});
      }
      if (!told) {
        Object.assign(other, { cell, fleet, ...(helps ? { helps } : {}) });
        throw new Error(`None of those that ${other.name} agrees with could be reached. Switch one of them on, and try again.`);
      }
    }
  }
  async function leave(other) {
    const { helps } = other;
    await without(other, device);
    if (!helps) other.apart = true;
    // The others know now. That it knows too is better, but it may be off: then it hears of it when it is next
    // opened (people.js). It stays in the fleet, by itself.
    await page.reach(other, async (there) => alone(other, there, await whereIs(device, connection))).catch(() => {});
  }
  const takeOut = () => without(device, null);

  return { sign, code, ask, carryOn, group, inGroup, inTeam, join, leave, takeOut, admitAlone, fleet };
}

// Has the owner choose the camera that looks at what the open device does: `of`, in words.
// `now` is what the device calls the one it has. The new one's, "" for none, or `null` if
// they went back without choosing.
export async function camera(page, { of, now }) {
  const { device, vault, $, show, say } = page;
  const { group, inGroup, join, leave, fleet } = await grouping(page);
  const mayBe = (d) => d !== device && !d.shared && (!d.fleet || d.fleet === fleet) && (d.kind === "camera" || !d.kind);
  const looks = (d) => Boolean(d.helps) && d.helps === now && inGroup(d);
  return new Promise((done, failed) => {
    page.lost.catch(() => {}).finally(() => failed(new Error("The connection was lost")));
    const cameras = vault.data.devices.filter(mayBe);
    say("");
    show(`<h1>Which camera looks at <span id="of"></span>?</h1>
      ${cameras.length ? `<div class="choices" id="cameras"></div>` : `<p>A Home Secure camera can film it, from wherever it stands. There is none in your list yet. Set it up first: scan the QR code on it with this phone's camera.</p>`}
      <div class="actions"><button class="quiet" id="back">Back</button></div>`, { back: () => done(null) });
    $("of").textContent = of;
    const rows = [];
    const row = (name, about, chosen, choose) => {
      const label = document.createElement("label");
      label.className = "choice";
      label.innerHTML = `<input type="radio" name="camera"><span><b></b><small></small></span>`;
      label.querySelector("b").textContent = name;
      label.querySelector("small").textContent = about;
      const input = label.querySelector("input");
      input.checked = chosen;
      rows.push(input);
      input.addEventListener("change", async () => {
        for (const one of rows) one.disabled = true;
        $("back").disabled = true;
        try {
          const id = await choose();
          await vault.save().catch(() => {});
          say("");
          return done(id);
        } catch (error) {
          await vault.save().catch(() => {});
          input.checked = false;
          say(error.unreachable ? `Could not reach ${name}. Switch it on, and try again.` : String(error.message || error), true);
        }
        for (const one of rows) one.disabled = false;
        $("back").disabled = false;
        return null;
      });
      $("cameras").append(label);
    };
    for (const one of cameras) {
      const elsewhere = one.helps && !inGroup(one);
      row(one.name, looks(one) ? "This one, now" : elsewhere ? "Helps other devices now. Choosing it takes it from them" : "", looks(one), async () => {
        say(`Telling ${one.name}…`);
        await join(one, "camera");
        return one.helps;
      });
    }
    if (cameras.some(looks)) {
      row("None", "", false, async () => {
        // Others of the group may have a use for it.
        const old = cameras.find(looks);
        if (group().filter((d) => !d.helps).length === 1) await leave(old);
        return "";
      });
    }
  });
}

// Devices of some products share their work from the start (docs/protocols/app.md, "Working together"). This one is open,
// and joins those of its kind in its fleet, unless somebody has taken it out of there. Says whether it did.
const away = new WeakSet();
export async function together(page) {
  const { device, connection, kind, vault } = page;
  const alike = (d) => d !== device && d.kind === kind && d.fleet === device.fleet && d.cell && !d.apart && !d.shared && !d.helps;
  const withIt = (d) => teamOf(d.cell) === teamOf(device.cell);
  const others = device.cell && !device.apart && !device.shared && !device.helps ? vault.data.devices.filter(alike) : [];
  if (!others.length || others.some(withIt)) return false;
  // To where most of them are, by way of one that was not away a moment ago.
  const size = (d) => others.filter((one) => teamOf(one.cell) === teamOf(d.cell)).length;
  const [most] = [...others].sort((a, b) => size(b) - size(a)), team = teamOf(most.cell);
  const one = others.find((d) => teamOf(d.cell) === team && !away.has(d));
  if (!one) return false;
  // A camera that looks at this one is in its cell, and would be left behind. Then the other comes here, if nothing
  // keeps it where it is; otherwise it is up to a person.
  const company = (d) => vault.data.devices.some((other) => other !== d && other.fleet === d.fleet && other.cell === d.cell);
  if (company(device)) {
    if (company(one)) return false;
    await (await grouping(page)).join(one).catch((error) => { away.add(one); throw error; });
  } else {
    const use = (other, run) => (other === device ? run(connection, kind) : page.reach(other, run));
    await page.reach(one, async (there, itsKind) => {
      if (itsKind !== kind) { one.kind = itsKind || "none"; return; }
      await (await grouping({ ...page, device: one, connection: there, reach: use })).join(device);
    }).catch((error) => { away.add(one); throw error; });
  }
  await vault.save();
  return withIt(one);
}

export async function choose(page) {
  const { device, connection, kind, vault, concat, utf8, base64, hex, $, show, say } = page;
  const { sign, code, carryOn, inTeam, join, leave, fleet } = await grouping(page);

  // How the group stands: whether it can agree on anything, and who is missing for
  // that. `null`: there is nothing to agree on, or older firmware.
  async function standing() {
    const { standing: now } = await connection.ask({ standing: {} });
    if (!now || now.state === StandingState.ALONE) return null;
    const names = new Map(vault.data.devices.map((d) => [hex(sign(OP.who, code(d)).slice(0, 8)), d.name]));
    const out = { decides: now.state === StandingState.DECIDES, count: now.count, after: now.name, gone: [], alone: true, first: "", members: [] };
    for (const one of now.member) {
      const id = hex(one.device), name = one.here ? device.name : names.get(id) || "another device";
      out.members.push({ id, name, first: one.goesFirst });
      // The one of two that goes on without the other.
      if (one.goesFirst) { out.first = name; out.goes = one.here; }
      if (one.here) continue;
      if (one.votes) { out.alone = false; out.second = name; }
      if (!one.linked) out.gone.push(name);
    }
    return out;
  }
  const goOn = (how) => carryOn(device, connection, how.count, how.after);
  const list = (names) => names.length < 2 ? names[0] : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;

  return new Promise((done, failed) => {
    page.lost.catch(() => {}).finally(() => failed(new Error("The connection was lost")));
    const others = vault.data.devices.filter((d) => d !== device && !d.shared && (!d.fleet || d.fleet === fleet) && (!d.kind || d.kind === kind));
    say("");
    show(`<h1>Work together</h1>
      <p>Devices that work together share what there is to do.</p>
      <div class="notice" id="standing" role="status" hidden></div>
      <button class="quiet" id="all" hidden></button>
      ${others.length ? `<ul class="switches" id="switches"></ul>` : `<p class="note">There is no other device like this one in your list. Set the next one up first: scan the QR code on it with this phone's camera.</p>`}
      <p class="note" id="two" hidden></p>
      <details class="advanced" id="advanced" hidden><summary>Advanced</summary>
        <fieldset id="first"><legend>Which one goes on if they lose touch?</legend></fieldset>
        <p class="note">You will rarely need this. When two devices cannot reach each other, only one may go on alone, or both could make the same thing. The other starts nothing new until they are back in touch, or until you tell it here to go on.</p>
        <p class="note">Pick the one that is more often on. While both are in touch it makes no difference: neither is faster, or gets more to do.</p>
      </details>
      <div class="actions"><button id="done">Done</button></div>`, { done });
    // Which of two goes on without the other. Both have to be there to change it.
    let choosing = false;
    function offer(how) {
      if (choosing) return;
      $("advanced").hidden = !how;
      if (!how) return;
      const members = how.members.sort((a, b) => a.id < b.id ? -1 : 1), field = $("first");
      const drawn = members.map((one) => one.id + one.name).join();
      if (field.dataset.drawn !== drawn) {
        field.dataset.drawn = drawn;
        for (const label of field.querySelectorAll("label")) label.remove();
        for (const one of members) {
          const label = document.createElement("label"), input = document.createElement("input");
          Object.assign(input, { type: "radio", name: "first", value: one.id });
          input.addEventListener("change", () => prefer(one));
          label.append(input, one.name);
          field.append(label);
        }
      }
      for (const one of members) field.querySelector(`[value="${one.id}"]`).checked = one.first;
    }
    async function prefer(one) {
      choosing = true;
      $("first").disabled = true;
      let right = false;
      try {
        const id = Uint8Array.from(one.id.match(/../g), (byte) => parseInt(byte, 16));
        const { status } = await connection.ask({ goesFirst: id });
        if (status === Status.NOT_OWNER) throw new Error(`Only the person who set up ${device.name} can choose that.`);
        if (status === Status.BAD_REQUEST) throw new Error(`${device.name} needs newer firmware for that.`);
        for (let i = 0; status === Status.OK && !right && i < 20; i += 1) {
          await new Promise((resolve) => setTimeout(resolve, 500));
          right = (await standing())?.members.some((m) => m.id === one.id && m.first);
        }
        say(right ? "" : "That could not be changed just now. Both devices have to be on and in touch. Try again in a moment.", !right);
      } catch (error) { say(String(error.message || error), true); }
      choosing = false;
      if ($("first")) { $("first").disabled = false; look(); }
    }
    // Something is missing only once it has been for a moment: they may be starting.
    let missing = 0, asked = false, looking = 0;
    async function look() {
      const box = $("standing");
      if (!box) return clearInterval(looking);
      const how = await standing().catch(() => null);
      missing = how && !how.decides && how.gone.length ? missing + 1 : 0;
      if (asked) return;
      const two = $("two");
      two.hidden = !(how?.first && how.second && how.decides && !how.gone.length);
      if (!two.hidden) two.textContent = `If they lose touch, ${how.first} goes on and ${how.goes ? how.second : device.name} waits, so that nothing is made twice.`;
      offer(two.hidden ? null : how);
      box.hidden = !(missing > 2 || (how?.decides && (how.alone || how.goes) && how.gone.length));
      if (box.hidden) return;
      const gone = list(how.gone), one = how.gone.length === 1, they = one ? "it is" : "they are";
      if (how.decides) {
        box.innerHTML = `<p></p>`;
        box.querySelector("p").textContent = `${device.name} goes on by itself. ${gone} ${one ? "joins" : "join"} in again when ${they} back.`;
        return;
      }
      if (box.dataset.gone === gone && box.querySelector("button")) return;
      box.dataset.gone = gone;
      box.innerHTML = `<p></p><button class="quiet"></button>`;
      const may = how.first && !how.goes;
      box.querySelector("p").textContent = `${gone} cannot be reached${may ? ", and goes on by itself if it is only cut off" : ""}. Until ${they} back, ${device.name} starts nothing that they share, so that nothing is made twice.`;
      const button = box.querySelector("button");
      button.textContent = `Go on without ${gone}`;
      button.addEventListener("click", () => {
        asked = true;
        box.innerHTML = `<h2></h2><p></p><p></p><div class="actions"><button></button><button class="quiet">Wait</button></div>`;
        const [first, second] = box.querySelectorAll("p"), [yes, no] = box.querySelectorAll("button");
        box.querySelector("h2").textContent = `Go on without ${gone}?`;
        first.textContent = `${may ? `If ${gone} is still on, both go on, and something could be made twice.` : `${device.name} does not know what ${gone} did since they lost touch, so something could be made twice.`} When ${they} back, they put together what each has done; nothing is thrown away.`;
        second.textContent = may ? `Do this only if ${gone} is off or broken.` : `Do this on one device only. Another that is told the same makes everything too.`;
        yes.textContent = `Go on without ${gone}`;
        const over = () => { asked = false; missing = 0; box.hidden = true; delete box.dataset.gone; };
        no.addEventListener("click", over);
        yes.addEventListener("click", async () => {
          yes.disabled = no.disabled = true;
          try { await goOn(await standing()); say(""); } catch (error) { say(String(error.message || error), true); }
          over();
          look();
        });
      });
    }
    look();
    looking = setInterval(look, 2000);
    page.lost.catch(() => {}).finally(() => clearInterval(looking));

    const rows = others.map((other) => {
      const li = document.createElement("li");
      li.innerHTML = `<label><span><b></b><small></small></span><input type="checkbox" role="switch" class="switch"></label>`;
      li.querySelector("b").textContent = other.name;
      const toggle = li.querySelector("input");
      toggle.setAttribute("aria-label", `Work together with ${other.name}`);
      const stand = () => {
        li.hidden = Boolean(other.kind) && other.kind !== kind;
        li.querySelector("small").textContent = inTeam(other) ? "Works together with this one" : "On its own";
        toggle.checked = inTeam(other);
      };
      toggle.addEventListener("change", async () => {
        const all = [$("done"), ...rows.map((row) => row.toggle)];
        for (const one of all) one.disabled = true;
        say(`Telling ${other.name}…`);
        try {
          await (toggle.checked ? join(other) : leave(other));
          say(inTeam(other) ? `${other.name} and ${device.name} work together now.` : `${other.name} is on its own again.`);
        } catch (error) {
          say(error.unreachable ? `Could not reach ${other.name}. Switch it on, and try again.` : String(error.message || error), true);
        }
        await vault.save().catch(() => {});
        for (const row of rows) row.stand();
        for (const one of all) one.disabled = false;
        offerAll();
      });
      stand();
      $("switches").append(li);
      return { toggle, stand };
    });

    // One switch after the other is tedious with many.
    const alone = () => others.filter((other) => other.kind === kind && !inTeam(other));
    function offerAll() {
      const count = alone().length;
      $("all").hidden = count < 3;
      $("all").textContent = `Add all ${count}`;
    }
    $("all").addEventListener("click", async () => {
      const all = [$("done"), $("all"), ...rows.map((row) => row.toggle)], which = alone(), missed = [];
      for (const one of all) one.disabled = true;
      for (const [i, other] of which.entries()) {
        say(`Telling ${other.name}, ${i + 1} of ${which.length}…`);
        await join(other).catch(() => missed.push(other.name));
        // What is done so far is kept, whatever becomes of the rest.
        await vault.save().catch(() => {});
        for (const row of rows) row.stand();
      }
      const some = missed.length > 3 ? `${missed.length} of them` : missed.length ? list(missed) : "";
      say(some ? `Could not reach ${some}. Switch them on, and try again.` : "They all work together now.", Boolean(some));
      for (const one of all) one.disabled = false;
      offerAll();
    });
    offerAll();
  });
}
