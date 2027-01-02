// The list of a person's devices, kept as a set of changes that can be
// merged in any order.
//
// Every edit, on any of the person's browsers, is a small change with a
// stamp: a device added or removed, placed in the list, or one of its
// details set. Two sets of changes merge by taking both; what the list
// says is worked out from them, and the latest stamp wins for each device
// and each detail (a last-writer-wins map). So a browser can change the
// list offline for as long as it likes, and its changes and another's come
// out the same in whatever order they meet.
//
// The changes live in the encrypted vault. Nothing here sends them
// anywhere yet; `merge` is what a sync would use.
//
// A change:
//
//   { t: stamp, p: pairing code, k: "add" | "remove" | "place" | "set",
//     f: detail (for "set"), v: value (for "place" and "set") }
//
// A stamp is a hybrid logical clock that sorts as a string: the time in
// milliseconds and a counter, each in fixed-width base 36, then the
// browser's replica id. Later stamps win; a browser always stamps after
// every change it has seen, so its edits win over what it was looking at.

const width = (n, digits) => n.toString(36).padStart(digits, "0");

export function stamper(replica, changes = [], now = () => Date.now()) {
  let ms = 0;
  let counter = 0;
  const seen = (t) => {
    const [m, c] = t.split("-");
    const tm = parseInt(m, 36);
    const tc = parseInt(c, 36);
    if (tm > ms || (tm === ms && tc >= counter)) { ms = tm; counter = tc + 1; }
  };
  for (const change of changes) seen(change.t);
  return {
    next() {
      const clock = now();
      if (clock > ms) { ms = clock; counter = 0; }
      const t = `${width(ms, 9)}-${width(counter, 4)}-${replica}`;
      counter += 1;
      return t;
    },
    seen,
  };
}

// What the changes say about each device: { pairing: { added, removed,
// place: [t, v], details: { f: [t, v] } } }.
function state(changes) {
  const devices = new Map();
  for (const change of changes) {
    if (!devices.has(change.p)) devices.set(change.p, { added: "", removed: "", place: ["", 0], details: {} });
    const device = devices.get(change.p);
    if (change.k === "add" && change.t > device.added) device.added = change.t;
    else if (change.k === "remove" && change.t > device.removed) device.removed = change.t;
    else if (change.k === "place" && change.t > device.place[0]) device.place = [change.t, change.v];
    else if (change.k === "set" && change.t > (device.details[change.f]?.[0] ?? "")) device.details[change.f] = [change.t, change.v];
  }
  return devices;
}

const present = (device) => device.added > device.removed;

// The list: present devices, in their places (ties by when they were
// added), each as a plain object of its details.
export function view(changes) {
  return [...state(changes)]
    .filter(([, device]) => present(device))
    .sort(([, a], [, b]) => a.place[1] - b.place[1] || (a.added < b.added ? -1 : 1))
    .map(([pairing, device]) => {
      const out = { pairing };
      for (const [f, [, v]] of Object.entries(device.details)) if (v !== null && v !== undefined) out[f] = v;
      return out;
    });
}

const same = (a, b) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);

// The changes that turn what `changes` say into `list` (an array of device
// objects, in order, each with a `pairing`), stamped by `clock`.
export function capture(changes, list, clock) {
  const known = state(changes);
  const out = [];
  const wanted = new Set(list.map((d) => d.pairing));
  // Places: kept where the order already holds, renumbered from the first
  // device that is out of order.
  const current = view(changes).map((d) => d.pairing).filter((p) => wanted.has(p));
  const order = list.map((d) => d.pairing).filter((p) => current.includes(p));
  const inOrder = order.every((p, i) => p === current[i]);
  let last = -Infinity;
  list.forEach((device, index) => {
    const before = known.get(device.pairing);
    if (!before || !present(before)) {
      out.push({ t: clock.next(), p: device.pairing, k: "add" });
    }
    const place = before && present(before) && inOrder ? before.place[1] : null;
    const next = place !== null && place > last ? place : Math.max(index, last + 1);
    if (!before || !present(before) || next !== before.place[1]) {
      out.push({ t: clock.next(), p: device.pairing, k: "place", v: next });
    }
    last = next;
    const details = before && present(before) ? before.details : {};
    for (const [f, v] of Object.entries(device)) {
      if (f === "pairing") continue;
      if (!details[f] || !same(details[f][1], v)) out.push({ t: clock.next(), p: device.pairing, k: "set", f, v });
    }
    // A detail no longer there is set to nothing.
    for (const f of Object.keys(details)) {
      if (!(f in device) && details[f][1] !== null) out.push({ t: clock.next(), p: device.pairing, k: "set", f, v: null });
    }
  });
  for (const [pairing, device] of known) {
    if (present(device) && !wanted.has(pairing)) out.push({ t: clock.next(), p: pairing, k: "remove" });
  }
  return out;
}

// Only the changes that still decide something: the latest add or remove
// of each device, and while it is present, its latest place and details.
// A change left out could never win again, so this merges the same as the
// whole set did.
export function compact(changes) {
  const out = [];
  for (const [p, device] of state(changes)) {
    if (!present(device)) {
      out.push({ t: device.removed, p, k: "remove" });
      continue;
    }
    out.push({ t: device.added, p, k: "add" });
    if (device.place[0]) out.push({ t: device.place[0], p, k: "place", v: device.place[1] });
    for (const [f, [t, v]] of Object.entries(device.details)) out.push({ t, p, k: "set", f, v });
  }
  return out.sort((a, b) => (a.t < b.t ? -1 : a.t > b.t ? 1 : 0));
}

// Two sets of changes as one: all of both, each once.
export function merge(ours, theirs) {
  const byStamp = new Map();
  for (const change of [...ours, ...theirs]) byStamp.set(`${change.t}/${change.p}/${change.k}/${change.f ?? ""}`, change);
  return compact([...byStamp.values()]);
}

// What was signed about phones (phones.js) is a set: each once. The same list, if there is
// nothing new.
export function union(ours = [], theirs = []) {
  const there = new Set(ours.map((fact) => JSON.stringify(fact)));
  const more = theirs.filter((fact) => { const one = JSON.stringify(fact); return !there.has(one) && there.add(one); });
  return more.length ? [...ours, ...more] : ours;
}

// A person's fleets, of two copies of a vault. `fleet`: the one that was begun first, { seed, made }. `fleets`: what
// there is to say of that and of any others, each { seed, made, name, at, first, gone }, where `at` is when something
// was last said of it, and `first` when it was last chosen for new devices. No key is ever lost.
export function fleetsOf(ours, theirs) {
  const begun = [ours.fleet, theirs.fleet].filter(Boolean).sort((a, b) => a.made - b.made || (a.seed < b.seed ? -1 : 1));
  const [fleet] = begun, all = new Map();
  const others = begun.filter(({ seed }) => seed !== fleet.seed).map(({ seed, made }) => ({ seed, made, at: 0 }));
  for (const { seed, made, name = "", at = 0, first = 0, gone = false } of [...others, ...(ours.fleets || []), ...(theirs.fleets || [])]) {
    const old = all.get(seed), now = { seed, made, name, at, first, gone };
    const newer = !old || at > old.at || (at === old.at && JSON.stringify([name, gone]) > JSON.stringify([old.name, old.gone]));
    all.set(seed, { ...(newer ? now : old), made: Math.min(made, old?.made ?? made), first: Math.max(first, old?.first ?? 0) });
  }
  // Of the first there is nothing to say until somebody does.
  const fleets = [...all.values()].filter(({ seed, at, first }) => seed !== fleet?.seed || at || first).sort((a, b) => (a.seed < b.seed ? -1 : 1));
  return { ...(fleet ? { fleet } : {}), ...(fleets.length ? { fleets } : {}) };
}
