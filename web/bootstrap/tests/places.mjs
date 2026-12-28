// The landing page of the iPhone app: what is a place, and what is done to it.
//
//   node web/bootstrap/tests/places.mjs

import { landing, places } from "../www/places.js";

const check = (condition, what) => { if (!condition) throw new Error(`failed: ${what}`); };
const step = (name) => console.log(`ok  ${name}`);

const device = (name, cell) => ({ pairing: `code of ${name}`, name, ...(cell ? { fleet: "f", cell } : {}) });
const list = [device("lamp"), device("printer-1", 1), device("blinds"), device("printer-2", 1), device("tub", 2 << 10)];

{
  const found = await places(list);
  check(found.map((p) => p.name).join() === "lamp,printer-1 and printer-2,blinds,tub", `named (${found.map((p) => p.name)})`);
  check(found.map((p) => p.group).join() === "false,true,false,false", "one alone in its group is a device");
  check(new Set(found.map((p) => p.id)).size === 4 && found.every((p) => /^[0-9a-f]{16}$/.test(p.id)), "ids");
  const three = await places([...list, device("printer-3", 1)]);
  check(three[1].name === "printer-1 and 2 others", three[1].name);
  check(three[1].id === found[1].id, "an id stays when a group grows");
}
{
  // Too many for one cell, so they are in two of the same team.
  const found = await places([device("a", (7 << 10) + 3), device("b", (7 << 10) + 900), device("c", 6 << 10)]);
  check(found.map((p) => p.name).join() === "a and b,c", found.map((p) => p.name).join());
}
step("groups and single devices are places, in the order of the list");

const kept = new Map();
const seen = [];
const tries = [];
let down = new Set();
const vault = { data: { devices: list }, saves: 0, async save() { this.saves += 1; } };
const app = landing({
  vault, detail: () => "", lost: (d) => tries.push(`lost ${d.name}`),
  open: async (d, title) => { tries.push(`${d.name} as ${title}`); if (down.has(d.name)) throw Object.assign(new Error("no"), { unreachable: true }); },
  host: { home: (state) => seen.push(state), store: { getItem: (k) => kept.get(k) ?? null, setItem: (k, v) => kept.set(k, v) } },
});
const last = () => seen.at(-1);
const names = () => last().places.map((p) => p.name).join();
const idOf = (name) => last().places.find((p) => p.name.startsWith(name)).id;

await app.show();
check(!JSON.stringify(last()).includes("code of"), "the app is not told any code");
down = new Set(["printer-1"]);
await app.open(idOf("printer-1"));
check(tries.splice(0).join() === "printer-1 as printer-1 and printer-2,printer-2 as printer-1 and printer-2", "the next one is tried");
await app.open(idOf("printer-1"));
check(tries.splice(0).join() === "printer-2 as printer-1 and printer-2", "and the one that answered comes first next time");
down.add("printer-2");
await app.open(idOf("printer-1"));
check(tries.splice(0).at(-1) === "lost printer-2", "with none left, it says so");
const only = last().places[1].devices[0].id;
await app.open(idOf("printer-1"), only);
check(tries.splice(0).join() === "printer-1 as printer-1 and printer-2,lost printer-1", "one picked by itself is the only one tried");
step("a group is entered through whichever device answers");

await app.rename(idOf("printer-1"), "  Workshop ");
check(names() === "lamp,Workshop,blinds,tub", names());
await app.order([idOf("tub"), idOf("Workshop")]);
check(names() === "tub,Workshop,lamp,blinds", names());
check(list.map((d) => d.name).join() === "tub,printer-1,printer-2,lamp,blinds", "devices move with their place");
await app.remove(last().places[2].devices[0].id);
check(names() === "tub,Workshop,blinds" && last().undo, names());
await app.undo();
check(names() === "tub,Workshop,lamp,blinds" && !last().undo, names());
await app.rename(idOf("Workshop"), "");
check(names().includes("printer-1 and printer-2"), "a name can be taken away");
step("places can be named, moved, and removed and had back");
