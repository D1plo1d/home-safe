// Which of a person's devices work together: a printer that shares its queue
// with another, say. Fetched when an app asks for it.
//
// Devices trust each other by what their owner signed (docs/protocols/
// cluster.md): each holds the owner's fleet key, a card that says it belongs to
// the fleet and in which cell, and the cell's roster. The fleet key is made
// here, the first time, and kept in the vault. Only `web/fleet` signs with it.
//
// In the vault a device has `fleet` (whose card it was given) and `cell`.

const OP = { public: 1, card: 2, roster: 3, who: 4 };
const ASK = { addresses: 0x04, fleet: 0x24, roster: 0x27, signer: 0x28 };
const MOST = 16;

const u16 = (n) => new Uint8Array([n >> 8, n & 255]);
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

  return new Promise((done, failed) => {
    page.lost.catch(() => {}).finally(() => failed(new Error("The connection was lost")));
    const others = vault.data.devices.filter((d) => d !== device && (!d.kind || d.kind === kind));
    show(`<h1>Work together</h1>
      <p>Devices that work together share what there is to do. Whoever may use one of them can then use them all.</p>
      ${others.length ? `<ul class="switches" id="switches"></ul>` : `<p class="note">There is no other device like this one in your list. Set the next one up first: scan the QR code on it with this phone's camera.</p>`}
      <div class="actions"><button id="done">Done</button></div>`, { done });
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
          await (toggle.checked ? join(other) : leave(other));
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
