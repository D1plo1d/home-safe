#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Keeps the languages in `web/words/` in step with what the app says: web/words/README.md. Wants `acorn`.
//
//   node tools/words/words.mjs                      whether they are, and how much of each has been checked by people
//   node tools/words/words.mjs --phone               writes what iOS asks in the app's name, from these: ios/HomeSecure/InfoPlist.xcstrings
//   node tools/words/words.mjs --left               what is said, and is in English in all of them
//   node tools/words/words.mjs --checked de Anna    Anna has read all of the German, and it is right
//   node tools/words/words.mjs --checked de Anna 12-40 57    or only these lines of it
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { gather, script, swift } from "./source.mjs";

const root = join(import.meta.dirname, "../.."), CODES = ["cs", "de", "es", "fr", "it", "ja", "pl", "uk"];
const at = (code) => join(root, "web/words", `${code}.tsv`), said = (code) => readFileSync(at(code), "utf8").split("\n").filter(Boolean).map((line) => line.split("\t"));
/** FNV-1a. */
const seen = (english, is) => new TextEncoder().encode(`${english}\t${is}`).reduce((n, byte) => Math.imul(n ^ byte, 0x01000193) >>> 0, 0x811c9dc5).toString(16).padStart(8, "0");
const isChecked = ([english, is, by]) => by?.split(" ").at(-1) === seen(english, is);

/** What is the same everywhere, or is for programs. */
const NOT = /^tongue-|^(English|Deutsch|Italiano|Polski|Home Secure|Google|Apple|Android|Chromebook|Mac|Windows|Linux|Edge|Firefox|Samsung Internet|Chrome|Safari|Tailscale|tskey|Bearer \{1\})$|^https?:|^meet\.|^home-secure |^\(pointer|^@page|^translate|^500 |^That is not a (SHA-256|PNG picture)$|^(is|are|no names here|the vault's keys lead nowhere|Add \{name\}|It is not here)$/;
/** What is put into the middle of others, or comes from a device. */
const WORDS = ["phone", "computer", "tablet", "phone or computer", "app", "browser", "your device", "{1} is", "{1} are", "{1} and {2}", "the same one", "Switch it on and off", "See what its camera sees", "Watch what it has recorded", "Give agents and guests access", "Read and change what devices share",
  "See the queue and the printers", "Add things to make", "Change what is in the queue, and its order", "Run the printers, and change filament", "Take work back from other printers", "Change how printers are set up", "A print or another job is done", "A job went wrong", "Make one more",
  "Change the programs that run on it", ...["it is switched on", "it is switched off", "switch it on", "switch it off", "a print or another job is done", "a job went wrong", "make one more"].flatMap((it) => [it, `{1}: ${it}`]), "It is switched on", "It is switched off", "Switch it on", "Switch it off", "then {1}", "For all your devices."];
function all() {
  const { found, add } = gather((is) => NOT.test(is));
  WORDS.forEach(add);
  const without = (page) => page.replace(/<(script|style)[\s\S]*?<\/\1>/g, "");
  for (const dir of ["web/bootstrap/www", "web/camera-app", "web/device-app"]) {
    for (const file of readdirSync(join(root, dir)).sort()) {
      const text = readFileSync(join(root, dir, file), "utf8");
      if (/(messages|proto|roots|sw|phones)\.js$/.test(file)) continue;
      if (file.endsWith(".js")) { script(text, add); continue; }
      script(`(${JSON.stringify(without(text))})`, add);
      for (const [, code] of text.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)) if (code.trim()) script(code, add);
    }
  }
  // The iPhone app's own screens, and what iOS asks in its name.
  for (const file of readdirSync(join(root, "ios/HomeSecure")).sort()) if (file.endsWith(".swift")) swift(readFileSync(join(root, "ios/HomeSecure", file), "utf8"), add, file);
  asks().forEach(([, is]) => add(is));
  add(DOUBT);
  return found;
}

const DOUBT = "(Translated by a machine, and not checked.)", QUESTIONS = join(root, "ios/HomeSecure/InfoPlist.xcstrings");
const asks = () => [...new Map([...readFileSync(join(root, "ios/HomeSecure.xcodeproj/project.pbxproj"), "utf8").matchAll(/INFOPLIST_KEY_(NS\w+UsageDescription) = "([^"]*)";/g)].map(([, key, is]) => [key, is]))];
/** iOS shows these by itself, where the app cannot say that nobody has checked them: so they say it. */
function questions() {
  const all = CODES.map((code) => { const rows = said(code), of = new Map(rows); return { code, of, whole: rows.every(isChecked) }; }), unit = (value) => ({ stringUnit: { state: "translated", value } });
  const strings = asks().map(([key, is]) => [key, { extractionState: "manual", localizations: Object.fromEntries([["en", unit(is)], ...all.map(({ code, of, whole }) => [code, unit([of.get(is), ...(whole ? [] : [of.get(DOUBT)])].join(code === "ja" ? "" : " "))])]) }]);
  return `${JSON.stringify({ sourceLanguage: "en", strings: Object.fromEntries(strings), version: "1.0" }, null, 2)}\n`;
}

const [what, code, name, ...lines] = process.argv.slice(2);
if (what === "--checked") {
  if (!CODES.includes(code) || !name) throw new Error("say which language, and who has checked it");
  const some = new Set(lines.flatMap((it) => { const [from, to = from] = it.split("-").map(Number); return Array.from({ length: to - from + 1 }, (_, i) => from + i); }));
  const now = said(code).map(([english, is, by], i) => (!some.size || some.has(i + 1) ? [english, is, `${name} ${seen(english, is)}`] : [english, is, ...(by ? [by] : [])]));
  writeFileSync(at(code), `${now.map((it) => it.join("\t")).join("\n")}\n`);
}
const now = all(), known = new Set(said("de").map(([english]) => english)), left = [...now].filter((it) => !known.has(it)), wrong = [];
if (what === "--left") { console.log(left.join("\n")); process.exit(0); }
for (const it of left) wrong.push(`is in no other language: ${it}`);
for (const it of known) if (!now.has(it)) wrong.push(`is not said any more: ${it}`);
for (const code of CODES) {
  const all = said(code), has = new Set(all.map(([english]) => english));
  for (const it of known) if (!has.has(it)) wrong.push(`is not in ${code}: ${it}`);
  for (const it of has) if (!known.has(it)) wrong.push(`is in ${code} only: ${it}`);
  if (has.size !== all.length) wrong.push(`${code} has something twice`);
  const holes = (text) => text.match(/\{\d+\}|<\/?\d+\/?>/g)?.sort().join() ?? "";
  for (const [english, is] of all) if (!is || holes(english) !== holes(is)) wrong.push(`${code} has something else in the middle: ${english} | ${is}`);
  const checked = all.filter(isChecked).length;
  console.log(`${code}: ${all.length} sentences, ${checked === all.length ? "all" : checked || "none"} checked by people`);
}
if (what === "--phone") writeFileSync(QUESTIONS, questions());
else if (readFileSync(QUESTIONS, "utf8") !== questions()) wrong.push("ios/HomeSecure/InfoPlist.xcstrings is not of these: node tools/words/words.mjs --phone");
if (wrong.length) { console.error(wrong.map((it) => `\n${it}`).join("")); console.error(`\n${wrong.length} to see to: web/words/README.md`); process.exit(1); }
