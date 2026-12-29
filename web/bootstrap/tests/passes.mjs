// What people give others with a link or a code, what devices do for each other, and what
// they see of what is shared (www/passes.js), in a real Chrome with simulated devices.
//
//   node web/bootstrap/tests/passes.mjs <dist dir> <device-sim binary> [pictures dir]

import { Status } from "../www/messages.js";
import { browser, check, finish, pause, setUp, somebody, step } from "./household.mjs";

let failed = null;
const ann = await somebody("Ann");
const people = { ann };
// Somebody who has only a link.
async function visitor(name, link) {
  const one = await somebody(name);
  people[name] = one;
  await one.page.goto(link);
  return one;
}
const link = () => ann.page.evaluate(() => window.homeSecure.counters.meetLink);
const add = async (what) => { await ann.people(); await ann.page.click("#add"); await ann.page.getByRole("button", { name: what }).click(); };
const back = () => ann.page.click("#back");
const output = async (name) => { await ann.open(name); await ann.app().waitFor({ timeout: 30000 }); return (await ann.ask({ info: {} })).info.output; };
try {
  await setUp(ann, 0, "porch");
  await setUp(ann, 1, "attic");

  // A code that switches the porch on, once.
  await ann.people();
  await ann.page.click("#add");
  await ann.picture("give-what");
  await ann.page.getByRole("button", { name: "A code for one thing" }).click();
  await ann.page.fill("#me", "Ann");
  await ann.page.click("#next");
  await ann.page.selectOption("#deed", { label: "porch: switch it on" });
  await ann.picture("give-code");
  await ann.page.getByRole("button", { name: "Make the code" }).click();
  await ann.said("Code, to be used once", 60000);
  await ann.picture("code-shown");
  const once = await link();
  check(once.length < 700, `it can be scanned (${once.length} characters)`);
  await back();
  await ann.said("Guests, agents and codes");
  await ann.picture("people-given");
  check(await output("porch") === false, "nothing has happened yet");
  const cat = await visitor("cat", once);
  await cat.said("porch: switch it on");
  await cat.picture("code-opened");
  await cat.page.getByRole("button", { name: "Do it" }).click();
  await cat.said("Done. That was the last time.");
  await cat.picture("code-done");
  check(await output("porch") === true, "it did it");
  const dan = await visitor("dan", once);
  await dan.page.getByRole("button", { name: "Do it" }).click();
  await dan.said("It has been used as often as it can be.");
  step("a code does one thing, once, for whoever scans it first");

  // One without an end, until it is ended; and that can be undone.
  await add("A code for one thing");
  await ann.page.selectOption("#deed", { label: "porch: switch it off" });
  await ann.page.getByText("As often as they like").click();
  await ann.page.getByRole("button", { name: "Make the code" }).click();
  await ann.said("Code, as often as they like", 60000);
  const always = await visitor("eve", await link());
  for (let i = 0; i < 3; i += 1) { await always.page.click("#do"); await always.said("Done."); await pause(300); }
  await ann.page.getByRole("button", { name: "End it" }).click();
  await ann.said("porch: switch it off is over.", 60000);
  await always.page.click("#do");
  await always.said("This is over, or was changed. Ask Ann");
  await ann.page.getByRole("button", { name: "Undo" }).click();
  await ann.said("porch: switch it off is back.", 60000);
  await always.page.click("#do");
  await always.said("Done.");
  step("one that lasts is over when its giver says so, and can be had back");

  // A guest sees the porch and switches it, and that is all.
  await add("A guest");
  await ann.page.fill("#who", "Mum");
  await ann.page.selectOption("#device", { label: "porch" });
  await ann.page.getByRole("switch", { name: "Switch it on and off" }).check();
  await ann.picture("give-guest");
  await ann.page.getByRole("button", { name: "Make a link" }).click();
  await ann.said("For porch.", 60000);
  const mum = await visitor("mum", await link());
  await mum.picture("guest-opened");
  await mum.page.click("#open");
  await mum.app().waitFor({ timeout: 30000 });
  check((await mum.ask({ switch: 1 })).output === true, "a guest does what they were given");
  for (const more of [{ peers: {} }, { passes: {} }, { get: Uint8Array.of(1) }, { leaveFleet: {} }]) {
    check([Status.MAY_NOT, Status.NOT_OWNER].includes((await mum.ask(more)).status), `and nothing else: ${Object.keys(more)}`);
  }
  step("a guest uses one device as far as they were let, with nothing to sign in to");

  // An agent has a role, on every device.
  await add("An agent");
  await ann.page.fill("#who", "Helper");
  await ann.page.getByRole("switch", { name: "Switch it on and off" }).check();
  await ann.picture("give-agent");
  await ann.page.getByRole("button", { name: "Make a link" }).click();
  await ann.said("For all your devices.", 60000);
  await ann.picture("agent-shown");
  const helper = await visitor("helper", await link());
  await helper.picture("agent-opened");
  await helper.page.getByRole("button", { name: "attic" }).click();
  await helper.app().waitFor({ timeout: 30000 });
  const { allowed } = await helper.ask({ allowed: {} });
  check(allowed.name === "Helper" && allowed.from === "Ann" && !allowed.admin && !allowed.person, "the device knows whose agent it is");
  check((await helper.ask({ switch: 1 })).output === true, "it does what its role says");
  // Its role changes, and so does what it may, at once.
  await ann.people();
  await ann.page.locator("#roles .row", { hasText: "Agents" }).click();
  await ann.page.getByRole("switch", { name: "Switch it on and off" }).uncheck();
  await ann.page.click("#save");
  await ann.said("Saved.", 60000);
  await pause(2000);
  check((await helper.ask({ switch: 0 })).status === Status.MAY_NOT, "and no longer what it does not say");
  step("an agent does what agents may, wherever its person may");

  // When the porch is switched on, so is the attic.
  await ann.home();
  await ann.page.click("#settings");
  await ann.page.click("#rules");
  await ann.page.click("#add");
  await ann.page.selectOption("#when", { label: "porch: it is switched on" });
  await ann.page.selectOption("#then", { label: "attic: switch it on" });
  await ann.picture("rule");
  await ann.page.click("#save");
  await ann.said("Saved.", 60000);
  await ann.picture("rules");
  const both = async (name, on) => { await ann.open(name); await ann.app().waitFor({ timeout: 30000 }); await ann.ask({ switch: on }); };
  // They have to have found each other, which takes a while just after they were set up.
  await ann.open("attic");
  await ann.app().waitFor({ timeout: 30000 });
  const began = Date.now();
  while (!(await ann.ask({ peers: {} })).peers.peer.some(({ up }) => up)) {
    check(Date.now() < began + 120000, "the two are linked");
    await pause(500);
  }
  if (Date.now() - began > 1000) console.log(`    linked after ${Math.round((Date.now() - began) / 1000)} s`);
  await both("attic", 2);
  await both("porch", 2);
  await both("porch", 1);
  await pause(2500);
  check(await output("attic") === true, "the attic follows");
  await ann.home();
  await ann.page.click("#settings");
  await ann.page.click("#rules");
  await ann.page.getByRole("button", { name: "Remove" }).click();
  await ann.said("Removed.", 60000);
  await pause(2500);
  await both("attic", 2);
  await both("porch", 2);
  await both("porch", 1);
  await pause(2500);
  check(await output("attic") === false, "and not once that is gone");
  step("something happens on one device, and another does something");

  // The attic sees what is shared, and does not change it.
  await ann.home();
  await ann.page.click("#settings");
  await ann.page.click("#sharing");
  await ann.page.selectOption("#share-1", "looks");
  await ann.picture("sharing");
  await ann.page.click("#save");
  await ann.said("Saved.", 60000);
  await pause(2500);
  const key = new TextEncoder().encode("light"), value = Uint8Array.of(7);
  await ann.open("attic");
  await ann.app().waitFor({ timeout: 30000 });
  check((await ann.ask({ set: { key, value } })).status === Status.MAY_NOT, "it says so itself");
  await ann.open("porch");
  await ann.app().waitFor({ timeout: 30000 });
  check((await ann.ask({ set: { key, value } })).status === Status.OK, "others still do");
  step("a device that only reads changes nothing");
} catch (error) { failed = error; }
void browser;
await finish(failed, people);
