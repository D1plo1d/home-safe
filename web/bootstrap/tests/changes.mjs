// The device list's changes (www/changes.js): edits on two browsers, made
// offline, merge to the same list in any order.
//
//   node web/bootstrap/tests/changes.mjs

import { capture, compact, merge, stamper, view, fleetsOf } from "../www/changes.js";

let failures = 0;
const check = (ok, what) => {
  console.log(`${ok ? "ok " : "FAILED"}  ${what}`);
  if (!ok) failures++;
};
const names = (changes) => view(changes).map((d) => d.name).join(",");

// A browser: its changes, and what it does to its list.
function browser(replica, start = [], clockAt = { now: 1000 }) {
  let changes = start;
  const clock = stamper(replica, changes, () => clockAt.now);
  return {
    get changes() { return changes; },
    list: () => view(changes),
    edit(f) {
      const list = view(changes);
      f(list);
      changes = compact([...changes, ...capture(changes, list, clock)]);
    },
    take(theirs) { theirs.forEach((c) => clock.seen(c.t)); changes = merge(changes, theirs); },
  };
}

const time = { now: 1000 };
const a = browser("a", [], time);
a.edit((list) => list.push({ pairing: "P1", name: "attic" }, { pairing: "P2", name: "garage" }, { pairing: "P3", name: "porch" }));
check(names(a.changes) === "attic,garage,porch", "devices added are listed in order");
const b = browser("b", [], time);
b.take(a.changes);
check(names(b.changes) === "attic,garage,porch", "another browser that takes the changes has the same list");

// Offline on both: a moves porch to the top and renames garage; b removes
// attic and changes porch's addresses.
time.now = 2000;
a.edit((list) => { list.unshift(list.pop()); list[2].name = "shed"; });
check(names(a.changes) === "porch,attic,shed", "a's own edits");
time.now = 2001;
b.edit((list) => { list.splice(0, 1); list[1].addresses = [{ host: "10.0.0.7", port: 443 }]; });
check(names(b.changes) === "garage,porch", "b's own edits");
const aFirst = merge(a.changes, b.changes);
const bFirst = merge(b.changes, a.changes);
check(JSON.stringify(view(aFirst)) === JSON.stringify(view(bFirst)), "merged either way round, the same list");
check(names(aFirst) === "porch,shed", `both edits kept: attic gone, porch first, garage renamed (${names(aFirst)})`);
check(view(aFirst)[0].addresses?.[0]?.host === "10.0.0.7", "and porch's new address kept");
check(JSON.stringify(merge(aFirst, aFirst)) === JSON.stringify(aFirst), "merging again changes nothing");

// The same detail changed on both: the later stamp wins, on both.
a.take(b.changes);
b.take(a.changes);
time.now = 3000;
a.edit((list) => { list[0].name = "front porch"; });
time.now = 3001;
b.edit((list) => { list[0].name = "back porch"; });
a.take(b.changes);
b.take(a.changes);
check(names(a.changes) === names(b.changes) && view(a.changes)[0].name === "back porch", "the later of two edits to one detail wins everywhere");

// A device removed, then added back.
time.now = 4000;
a.edit((list) => { list.splice(0, 1); });
check(names(a.changes) === "shed", "removed");
time.now = 4001;
a.edit((list) => { list.push({ pairing: "P3", name: "porch again" }); });
check(names(a.changes) === "shed,porch again", "added back, with what it is given");
b.take(a.changes);
check(names(b.changes) === "shed,porch again", "and so on the other browser");

// Compaction keeps it small: a hundred address changes leave one.
for (let i = 0; i < 100; i++) {
  time.now = 5000 + i;
  a.edit((list) => { list[0].addresses = [{ host: `10.0.0.${i}`, port: 443 }]; });
}
check(a.changes.length < 12, `a hundred edits leave ${a.changes.length} changes`);

// A browser whose clock is behind still stamps after what it has seen.
const late = browser("c", a.changes, { now: 10 });
late.edit((list) => { list[0].name = "renamed late"; });
check(view(merge(a.changes, late.changes))[0].name === "renamed late", "a slow clock does not lose an edit made after seeing the others");

// Fleets: phones that were out of touch, in any order, come to the same, and no key is lost.
const fleet = (seed, made, more = {}) => ({ seed, made, name: "", at: 0, first: 0, gone: false, ...more });
const phones = [
  { fleet: { seed: "a", made: 5 }, fleets: [fleet("c", 7, { name: "Shed", at: 8, first: 9 })] },
  { fleet: { seed: "b", made: 4 }, fleets: [fleet("c", 7, { name: "Workshop", at: 10 }), fleet("b", 4, { name: "Home", at: 6 })] },
  { fleet: { seed: "a", made: 3 } },
  {},
];
const orders = phones.flatMap((_, i) => phones.map((_, j) => [...phones.slice(i), ...phones.slice(0, i)].sort((x, y) => (phones.indexOf(x) * (j + 1)) % 5 - (phones.indexOf(y) * (j + 1)) % 5)));
const ends = new Set(orders.map((order) => JSON.stringify([...order, ...order].reduce(fleetsOf, {}))));
const end = JSON.parse([...ends][0]);
check(ends.size === 1, `fleets merge the same in any order (${ends.size})`);
check(end.fleet.seed === "a" && end.fleets.map(({ seed }) => seed).join() === "b,c" && end.fleets[1].name === "Workshop" && end.fleets[1].first === 9 && end.fleets[0].name === "Home", "the first stays first, and the last word counts");

if (failures) {
  console.log(`${failures} failed`);
  process.exit(1);
}
