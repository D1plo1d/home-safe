// The landing page of the iPhone app (ios/): what a person opens is a place,
// which is a group of devices that work together, or a device by itself. The
// app draws the list and this answers it. Fetched only inside the app.

// Which group a device is in, or none (groups.js).
// One that only helps the others has an app of its own, so it is a place of its own.
// Cells of the same team are one group: the upper six bits of their number.
const groupOf = (device) => (device.fleet && device.cell && !device.helps ? `${device.fleet}/${device.cell >> 10}` : null);

const hash = async (text) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))]
  .slice(0, 8).map((byte) => byte.toString(16).padStart(2, "0")).join("");

// What a group is called until somebody names it: by who is in it.
const among = (names) => (names.length === 2 ? `${names[0]} and ${names[1]}` : `${names[0]} and ${names.length - 1} others`);

// The places in the order of the list, a group where its first device is. An
// id says nothing about the place and stays the same as long as it does, so
// that it can be in a link.
export async function places(devices) {
  const found = new Map();
  for (const device of devices) {
    const group = groupOf(device);
    // A group with one of it here is a device like any other.
    const key = group && devices.some((other) => other !== device && groupOf(other) === group) ? group : device.pairing;
    if (!found.has(key)) found.set(key, []);
    found.get(key).push(device);
  }
  return Promise.all([...found].map(async ([key, members]) => ({
    id: await hash(key),
    group: members.length > 1,
    name: members.length === 1 ? members[0].name : members.find((device) => device.place)?.place || among(members.map((device) => device.name)),
    members,
  })));
}

// What the app is told of them: no keys and no codes.
const told = async (found, detail, words) => Promise.all(found.map(async ({ id, group, name, members }) => ({
  // A name that somebody gave stays as it is.
  id, group, name: group && !members.some((device) => device.place) ? words(name) : name, devices: await Promise.all(members.map(async (device) => ({ id: await hash(device.pairing), name: device.name, detail: words(detail(device) || "") }))),
})));

const ENTERED = "home-secure/entered/v1";

// What the app asks of the page. `page` is boot.js's.
export function landing(page) {
  const { host, vault, words = (english) => english } = page;
  const list = () => vault.data.devices;
  let undo = null;
  const entered = () => { try { return JSON.parse(host.store.getItem(ENTERED)) || {}; } catch { return {}; } };
  const find = async (id) => (await places(list())).find((place) => place.id === id);
  const save = async (changed) => { if (changed) await vault.save(); await show(); };
  async function show(message = "", isError = false, lost = false, undoable = false) {
    host.home({ places: await told(await places(list()), page.detail, words), message: words(message), isError, lost, undo: undoable });
  }

  // Any of a group will do to get in. The one that did last time first, and one
  // at a time: each that does not answer costs seconds.
  async function open(id, only = "") {
    const place = await find(id);
    if (!place) return show("That is not in your list any more.", true);
    const ids = await Promise.all(place.members.map((device) => hash(device.pairing)));
    const last = only || entered()[id];
    const order = ids.map((_, i) => i).filter((i) => !only || ids[i] === only).sort((a, b) => Number(ids[b] === last) - Number(ids[a] === last) || a - b);
    for (const i of order) {
      try {
        await page.open(place.members[i], place.name);
        if (place.group) host.store.setItem(ENTERED, JSON.stringify({ ...entered(), [id]: ids[i] }));
        return null;
      } catch (error) {
        if (!error.unreachable) throw error;
      }
    }
    return page.lost(place.members[order[0]]);
  }

  return {
    show,
    open,
    async rename(id, name) {
      const place = await find(id);
      const wanted = name.trim().slice(0, 60);
      if (!place?.group) return show();
      for (const device of place.members) { if (wanted) device.place = wanted; else delete device.place; }
      return save(true);
    },
    // Takes a device off the list. It is not reset, and can be had back.
    async remove(id) {
      const ids = await Promise.all(list().map((device) => hash(device.pairing)));
      const at = ids.indexOf(id);
      if (at < 0) return show();
      const [device] = list().splice(at, 1);
      undo = () => { list().splice(Math.min(at, list().length), 0, device); };
      await vault.save();
      return show("", false, false, true);
    },
    async undo() {
      const back = undo;
      undo = null;
      back?.();
      return save(Boolean(back));
    },
    // The places in another order: their devices move with them.
    async order(ids) {
      const found = await places(list());
      const wanted = [...ids.map((id) => found.find((place) => place.id === id)).filter(Boolean), ...found.filter((place) => !ids.includes(place.id))];
      list().splice(0, list().length, ...wanted.flatMap((place) => place.members));
      return save(true);
    },
  };
}
