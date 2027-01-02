// Letting somebody else use one's devices (www/people.js), in a real Chrome with simulated
// devices and two people, each with a browser of their own.
//
//   node web/bootstrap/tests/people.mjs <dist dir> <device-sim binary> [pictures dir]

import { Status } from "../www/messages.js";
import { check, devices, finish, origin, pause, setUp, somebody, step } from "./household.mjs";

let failed = null;
const ann = await somebody("Ann"), sam = await somebody("Sam");
try {
  // Ann sets up two devices.
  await setUp(ann, 0, "porch");
  await setUp(ann, 1, "attic");
  await ann.home();
  await ann.page.click("#settings");
  await ann.said("Only you");
  await ann.picture("settings");
  await ann.page.click("#people");
  await ann.picture("people-none");

  // She shows a code, and Sam scans it.
  await ann.page.click("#add");
  await ann.page.getByRole("button", { name: "Somebody close" }).click();
  await ann.page.fill("#me", "Ann");
  await ann.picture("name");
  await ann.page.click("#next");
  await ann.page.getByRole("heading", { name: "Have them scan this" }).waitFor({ timeout: 30000 });
  await ann.picture("code");
  const link = await ann.page.evaluate(() => window.homeSecure.counters.meetLink);
  check(link.length < 700, `the code is not too dense to scan (${link.length} characters)`);
  step("an admin shows a code for somebody new");
  await sam.page.goto(link);
  await sam.lock();
  await sam.page.fill("#me", "Sam");
  await sam.picture("sam-name");
  await sam.page.click("#next");
  await sam.said("has to say yes");
  await sam.picture("sam-waits");
  await ann.page.getByRole("heading", { name: "in?" }).waitFor({ timeout: 30000 });
  check((await ann.page.getByRole("heading", { name: "in?" }).textContent()).includes("Sam"), "she sees who it is");
  await ann.picture("let-in");
  await ann.page.click("#yes");
  await sam.said("You can use Ann's devices now.", 60000);
  await sam.picture("sam-in");
  await ann.said("Sam is in.", 60000);
  await ann.picture("people");
  step("the new one asks, the admin says yes, and has them on their list");

  // Sam uses both, and changes nothing about them.
  for (const name of ["porch", "attic"]) {
    await sam.open(name);
    await sam.app().waitFor({ timeout: 30000 });
    const { allowed } = await sam.ask({ allowed: {} });
    check(allowed.ruled && !allowed.admin && allowed.name === "Sam", `${name} knows Sam`);
    check((await sam.ask({ switch: 1 })).output === true, "a member uses the switch");
    check((await sam.ask({ leaveFleet: {} })).status === Status.NOT_OWNER, "and does not change what the device belongs to");
    check((await sam.ask({ setOwnWifi: true })).status === Status.NOT_OWNER, "or how it is set up");
  }
  step("a member uses every device, and cannot change how they are set up");

  // Ann takes the switch from members.
  await ann.people();
  await ann.page.locator("#roles .row", { hasText: "Members" }).click();
  await ann.said("Everything else is up to admins.");
  await ann.picture("may");
  await ann.page.getByRole("switch", { name: "Switch it on and off" }).click();
  await ann.page.click("#save");
  await ann.said("Saved.", 60000);
  await pause(3000);
  await sam.open("attic");
  await sam.app().waitFor({ timeout: 30000 });
  check((await sam.ask({ switch: 1 })).status === Status.MAY_NOT, "the switch is not a member's any more");
  step("what members can do is changed for all of them, on every device");

  // What members can do holds for one device only.
  const members = async (...names) => {
    await ann.people();
    await ann.page.locator("#roles .row", { hasText: "Members" }).click();
    await ann.page.waitForSelector("#places");
    for (const name of names) await ann.page.getByRole("switch", { name }).click();
    await ann.picture("role-places");
    await ann.page.click("#save");
    await ann.said("Saved.", 60000);
    await pause(3000);
  };
  const switches = async (name) => { await sam.open(name); await sam.app().waitFor({ timeout: 30000 }); return (await sam.ask({ switch: 1 })).output === true; };
  await members("Switch it on and off", "attic");
  await ann.said("things, on some devices");
  check(!(await switches("attic")) && await switches("porch"), "the switch of one device, and not of the other");
  await members("attic");
  check(await switches("attic"), "everywhere again");
  await members("Switch it on and off");
  step("a role can hold for some devices only");

  // Sam only on one device, then an admin, then gone.
  const toSam = async () => { await ann.people(); await ann.page.locator("#who .row", { hasText: "Sam" }).click(); await ann.page.getByRole("heading", { name: "Sam" }).waitFor(); };
  await toSam();
  await ann.picture("sam");
  await ann.page.getByRole("switch", { name: "attic" }).click();
  await ann.page.click("#save");
  await ann.said("Saved.", 60000);
  await ann.said("Member, on one device");
  await pause(3000);
  await sam.open("attic");
  await sam.app().waitFor({ timeout: 30000 });
  check((await sam.ask({ get: Uint8Array.of(1) })).status === Status.MAY_NOT, "nothing there");
  step("a member can be one in some places only");

  await toSam();
  await ann.page.getByText("Admin", { exact: true }).click();
  await ann.page.click("#save");
  await ann.said("Saved.", 60000);
  await pause(3000);
  await sam.open("porch");
  await sam.app().waitFor({ timeout: 30000 });
  check((await sam.ask({ allowed: {} })).allowed.admin, "Sam is an admin");
  // Their page has to have heard of it from the device, and kept it, before it is left.
  await pause(3000);
  await sam.people();
  await sam.said("Ann");
  await sam.page.locator("#roles .row", { hasText: "Members" }).click();
  await sam.page.getByRole("switch", { name: "Switch it on and off" }).click();
  await sam.page.click("#save");
  await sam.said("Saved.", 60000);
  await pause(3000);
  await ann.open("attic");
  await ann.app().waitFor({ timeout: 30000 });
  check((await ann.ask({ allowed: {} })).allowed.admin, "and Ann still is one");
  step("a second admin decides as well, from their own phone");

  await toSam();
  await ann.page.click("#remove");
  await ann.said("Sam can no longer use your devices.", 60000);
  await ann.picture("removed");
  await ann.page.getByRole("button", { name: "Undo" }).click();
  await ann.said("Sam is back.", 60000);
  await toSam();
  await ann.page.click("#remove");
  await ann.said("Sam can no longer use your devices.", 60000);
  await pause(8000);
  for (const name of ["porch", "attic"]) {
    await sam.open(name);
    await sam.said("did not let you in. Ask Ann", 30000);
    if (name === "attic") await sam.picture("sam-gone");
  }
  step("somebody who is removed gets into no device, and it can be undone");

  // A device that restarts still knows.
  devices[0].child.kill();
  await pause(500);
} catch (error) { failed = error; }
await finish(failed, { ann, sam });
