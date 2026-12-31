// The page in other languages (www/tongue.js), in a real Chrome with a simulated device: whoever sees a translation that
// nobody has checked is told so, names stay, and English is one tap away.
//
//   node web/bootstrap/tests/tongue.mjs <dist dir> <device-sim binary> [pictures dir]

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { check, devices, finish, origin, setUp, somebody, step } from "./household.mjs";

const words = (code) => new Map(readFileSync(join(import.meta.dirname, `../../words/${code}.tsv`), "utf8").split("\n").map((line) => line.split("\t")));
const de = words("de"), DOUBT = "This translation was made by a machine, and nobody has checked it.";
let failed = null;
const ann = await somebody("Ann", "de-DE"), { page } = ann;
const says = async (at) => (await page.locator(at).innerText()).replace(/\s+/g, " ").trim();
/** What of all that has been on the page is in no other language, without names and codes. */
const missed = async () => (await page.evaluate(() => [...globalThis.hsTongue.missed])).filter((it) => / /.test(it) && it !== "Home Secure" && !/[A-Z0-9]{4}-[A-Z0-9]{4}/.test(it));
try {
  // A German browser is offered German, with the warning, and all stays in English until somebody says so.
  await page.goto(origin);
  await ann.said("Diese App gibt es auch auf Deutsch.");
  check((await says("#tongue")).includes(de.get(DOUBT)), "the offer says that nobody has checked it");
  await ann.said("Keep your keys on this phone");
  await ann.picture("tongue-offer");
  await page.locator('[data-tongue="use"]').click();
  await ann.said(de.get("Keep your keys on this phone"));
  check((await says("#tongue")).includes(de.get(DOUBT)), "and it goes on saying so");
  check(await page.evaluate(() => document.documentElement.lang) === "de", "the page says what it is in");
  step("a browser in German is offered German, with a warning");

  // One tap, and back.
  await page.locator('[data-tongue="english"]').click();
  await ann.said("Keep your keys on this phone");
  check(await says("#tongue") === "", "and nothing more is offered");
  check(!/Geräte|Telefon/.test(await says("body")), "all of it is as it was");
  step("one tap goes back to English");

  // The first device, in German from beginning to end. Its app has no language of its own and gets this one's.
  await page.evaluate(() => localStorage.setItem("home-secure/tongue", "de"));
  await setUp(ann, 0, "phone");
  await page.frameLocator("#app").getByText(de.get("Switch it on and off") ?? "").first().waitFor({ timeout: 2000 }).catch(() => {});
  check(await page.frames().find((f) => f !== page.mainFrame()).evaluate(() => document.documentElement.lang) === "de", "the device's app is in it, too");
  step("a device is set up in German");

  // It has a name that is a word, and that stays.
  await ann.home();
  await ann.said(de.get("Your devices"));
  check(await page.locator(".devices li .open").first().innerText() === "phone", "a name is not put into another language");
  await ann.picture("tongue-list");
  await page.click("#settings");
  await ann.said(de.get("Only you"));
  await ann.picture("tongue-settings");
  await page.click("#people");
  await ann.said(de.get("Let somebody else use your devices, with their own phone and as far as you say."));
  await ann.picture("tongue-people");
  const left = await missed();
  check(left.length === 0, `all of it is in German: ${left.join(" | ")}`);
  step("names stay, and nothing else does");

  // All eight, from the settings.
  await ann.home();
  await page.click("#settings");
  await page.click("#language");
  for (const code of ["cs", "es", "fr", "it", "ja", "pl", "uk", "de"]) {
    await page.click(`#tongue-${code}`);
    const its = words(code);
    await page.getByRole("heading", { name: its.get("Language"), exact: true }).waitFor();
    check((await says("#tongue")).includes(its.get(DOUBT)), `${code} says that nobody has checked it`);
  }
  await ann.picture("tongue-languages");
  await page.click("#tongue-en");
  await page.getByRole("heading", { name: "Language", exact: true }).waitFor();
  await page.click("#done");
  await ann.said("Your account");
  step("all eight are there, and English again");
} catch (error) {
  failed = error;
}
await finish(failed, { ann });
