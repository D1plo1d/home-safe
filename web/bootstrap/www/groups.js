// Which of a person's devices work together: a printer that shares its queue
// with another, say. Fetched when an app asks for it.
//
// Devices trust each other by what their owner signed (docs/protocols/
// cluster.md): each holds the owner's fleet key, a card that says it belongs to
// the fleet and in which cell, and the cell's roster. The fleet key is made
// here, the first time, and kept in the vault. Only `web/fleet` signs with it.
//
// If so many of a group are gone that the rest can agree on nothing
// (docs/protocols/records.md), it says so here, and the owner can have this one go
// on without them.
//
// In the vault a device has `fleet` (whose card it was given) and `cell`.

const OP = { public: 1, card: 2, roster: 3, who: 4, carryOn: 5 };
const ASK = { addresses: 0x04, fleet: 0x24, roster: 0x27, signer: 0x28, standing: 0x2a, carryOn: 0x2b, first: 0x2c };
const MOST = 16;

const u16 = (n) => new Uint8Array([n >> 8, n & 255]);
const u32 = (n) => new Uint8Array([n >>> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255]);
const u64 = (n) => { const out = new Uint8Array(8); new DataView(out.buffer).setBigUint64(0, BigInt(n)); return out; };

export async function choose(page) {
  const { device, connection, kind, vault, concat, utf8, base64, hex, $, show, say } = page;
  const sign = await page.sign();
  if (!vault.data.fleet) {
    vault.data.fleet = { seed: base64.encode(page.random(32)), made: Date.now() };
    await vault.save();
  }
  const seed = base64.decode(vault.data.fleet.seed);
  const about = sign(OP.public, seed), fleetKey = about.slice(0, 1312), fleet = hex(about.slice(1312));
  const code = (d) => utf8.encode(d.pairing);

  const ask = async (to, whose, op, ...parts) => {
    const reply = await to.request(concat(new Uint8Array([op]), ...parts));
    if (reply[0] === 6) throw new Error(`Only the person who set up ${whose.name} can choose what it works with.`);
    if (reply[0] !== 0) throw new Error(`${whose.name} did not take that. It may need newer firmware.`);
    return reply.slice(1);
  };
  const inGroup = (d) => d.fleet === fleet && d.cell && d.cell === device.cell;
  const group = () => vault.data.devices.filter((d) => d === device || inGroup(d));

  // Makes a device part of the group, and tells it of another to start from.
  async function admit(d, to, cell, start) {
    // One that writes nothing of its own has no key to sign with.
    const signer = await ask(to, d, ASK.signer).catch(() => new Uint8Array(32));
    const card = sign(OP.card, seed, signer, u16(cell), u64(Date.now()), code(d));
    await ask(to, d, ASK.fleet, fleetKey, card, ...(start || []));
    Object.assign(d, { fleet, cell });
  }
  const whereIs = async (d, to) => [sign(OP.who, code(d)), await ask(to, d, ASK.addresses)];
  const roster = () => sign(OP.roster, seed, u16(device.cell), u64(Date.now()),
    ...group().flatMap((d) => [u16(code(d).length), code(d)]));

  async function join(other) {
    if (group().length >= MOST) throw new Error(`At most ${MOST} devices work together.`);
    await page.reach(other, async (there, itsKind) => {
      other.kind = itsKind || "none";
      if (itsKind !== kind) throw new Error(`${other.name} is another kind of device. It cannot share this one's work.`);
      const here = await whereIs(device, connection);
      if (device.fleet !== fleet || !device.cell) {
        await admit(device, connection, 1 + new DataView(page.random(4).buffer).getUint32(0) % 65535);
      }
      await admit(other, there, device.cell, here);
      // It tells the rest of the group.
      await admit(device, connection, device.cell, await whereIs(other, there));
      const members = roster();
      await ask(there, other, ASK.roster, members);
      await ask(connection, device, ASK.roster, members);
    });
  }

  async function leave(other) {
    delete other.cell; delete other.fleet;
    await ask(connection, device, ASK.roster, roster());
    // The others know now. That it knows too is better, but it may be off.
    await page.reach(other, (there) => ask(there, other, ASK.fleet)).catch(() => {});
  }

  // How the group stands: whether it can agree on anything, and who is missing for
  // that. `null`: there is nothing to agree on, or older firmware.
  async function standing() {
    const reply = await connection.request(new Uint8Array([ASK.standing]));
    if (reply[0] !== 0 || !reply[1]) return null;
    const names = new Map(vault.data.devices.map((d) => [hex(sign(OP.who, code(d)).slice(0, 8)), d.name]));
    const out = { decides: reply[1] === 2, count: new DataView(reply.buffer, reply.byteOffset).getUint32(2), after: reply.slice(6, 38), gone: [], alone: true, first: "", members: [] };
    for (let at = 38; at < reply.length; at += 9) {
      const flags = reply[at + 8], me = flags & 4;
      const name = me ? device.name : names.get(hex(reply.slice(at, at + 8))) || "another device";
      out.members.push({ id: hex(reply.slice(at, at + 8)), name, first: Boolean(flags & 8) });
      // The one of two that goes on without the other.
      if (flags & 8) { out.first = name; out.goes = Boolean(me); }
      if (me) continue;
      if (flags & 2) { out.alone = false; out.second = name; }
      if (!(flags & 1)) out.gone.push(name);
    }
    return out;
  }
  const goOn = (how) => ask(connection, device, ASK.carryOn,
    sign(OP.carryOn, seed, u16(device.cell), u32(how.count + 1), how.after, code(device)));
  const list = (names) => names.length < 2 ? names[0] : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;

  // Those that were taken out may have been needed to agree on that.
  async function settle() {
    for (let i = 0; i < 6; i += 1) {
      const how = await standing().catch(() => null);
      if (!how || how.decides || how.gone.length) return;
      if (i > 3) return goOn(how);
      await new Promise((resolve) => setTimeout(resolve, 1500));
    }
  }

  return new Promise((done, failed) => {
    page.lost.catch(() => {}).finally(() => failed(new Error("The connection was lost")));
    const others = vault.data.devices.filter((d) => d !== device && (!d.kind || d.kind === kind));
    say("");
    show(`<h1>Work together</h1>
      <p>Devices that work together share what there is to do. Whoever may use one of them can then use them all.</p>
      <div class="notice" id="standing" role="status" hidden></div>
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
        const [answer] = await connection.request(concat(new Uint8Array([ASK.first]), id));
        if (answer === 6) throw new Error(`Only the person who set up ${device.name} can choose that.`);
        if (answer === 1) throw new Error(`${device.name} needs newer firmware for that.`);
        for (let i = 0; answer === 0 && !right && i < 20; i += 1) {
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
        li.querySelector("small").textContent = inGroup(other) ? "Works together with this one" : "On its own";
        toggle.checked = inGroup(other);
      };
      toggle.addEventListener("change", async () => {
        const all = [$("done"), ...rows.map((row) => row.toggle)];
        for (const one of all) one.disabled = true;
        say(`Telling ${other.name}…`);
        try {
          await (toggle.checked ? join(other) : leave(other).then(settle));
          say(inGroup(other) ? `${other.name} and ${device.name} work together now.` : `${other.name} is on its own again.`);
        } catch (error) {
          say(error.unreachable ? `Could not reach ${other.name}. Switch it on, and try again.` : String(error.message || error), true);
        }
        await vault.save().catch(() => {});
        for (const row of rows) row.stand();
        for (const one of all) one.disabled = false;
      });
      stand();
      $("switches").append(li);
      return { toggle, stand };
    });
  });
}
