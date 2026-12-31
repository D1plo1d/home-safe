// The page in other languages (web/words/README.md).
//
// All of it is written in English, and knows nothing of this: what gets onto the page is put into the language that somebody
// has chosen, before it is seen (web/words/words.js), and can be put back. Unless people have checked how a language is
// translated, whoever sees it is told so, in that language, and is one tap away from English. A browser in one of these
// languages is only offered it.

export const TONGUES = { cs: "Čeština", de: "Deutsch", es: "Español", fr: "Français", it: "Italiano", ja: "日本語", pl: "Polski", uk: "Українська" };
const CHOICE = "home-secure/tongue", WARNED = "home-secure/tongue-warned";

/** FNV-1a, as tools/words/words.mjs has it: whoever has checked a line has put it behind that. */
const seen = (english, is) => new TextEncoder().encode(`${english}\t${is}`).reduce((n, byte) => Math.imul(n ^ byte, 0x01000193) >>> 0, 0x811c9dc5).toString(16).padStart(8, "0");

/** `names()`: what people call their things, which is left as it is. `changed()`: another language is there. */
export function tongues({ storage, names, changed }) {
  const read = (key) => { try { return storage.getItem(key); } catch { return null; } };
  const keep = (key, value) => { try { storage.setItem(key, value); } catch { /* It is asked again next time. */ } };
  const known = {}, place = document.getElementById("tongue");
  // A code, "" for English, or null as long as nobody has said.
  let choice = read(CHOICE), warned = read(WARNED), now = null, offered = null, stop = null;

  const load = (code) => (known[code] ||= (async () => {
    const [text] = await Promise.all([fetch(`tongue-${code}.tsv`).then((r) => { if (!r.ok) throw new Error("It is not here"); return r.text(); }), import("./units.js"), import("./words.js")]);
    const all = text.split("\n").filter(Boolean).map((line) => line.split("\t"));
    const words = Object.fromEntries(all), joins = code === "ja" ? "" : " ";
    return { code, whole: all.every(([english, is, by]) => by?.split(" ").at(-1) === seen(english, is)), words, joins, ...globalThis.hsWords({ words, names, joins }) };
  })().catch((error) => { delete known[code]; throw error; }));

  const DOUBT = "This translation was made by a machine, and nobody has checked it.", WARY = "Where it matters, go by the English.";
  const button = (what, says, look = "") => `<button type="button" data-tongue="${what}" class="${look}">${says}</button>`;
  function draw() {
    let html = "";
    place.lang = offered?.code ?? now?.code ?? "en";
    if (now && !now.whole) {
      html = warned === now.code ? `<p class="note">${DOUBT}</p>${button("english", "Show it in English", "quiet")}`
        : `<p>${DOUBT} ${WARY}</p><div>${button("understood", "I understand")}${button("english", "Show it in English", "quiet")}</div>`;
    } else if (offered) html = `<p>This app can be in ${TONGUES[offered.code]}, too.${offered.whole ? "" : ` ${DOUBT} ${WARY}`}</p><div>${button("use", "Use it")}${button("english", "No, thanks", "quiet")}</div>`;
    place.innerHTML = html;
    place.className = html ? (now && warned === now.code ? "told" : "asks") : "";
    // Only this is in it as yet.
    if (offered) offered.page(place);
  }
  /** `isTold`: whoever has chosen it was told before that nobody has checked it. */
  async function choose(code, isTold = false) {
    if (isTold && code) keep(WARNED, warned = code);
    choice = code;
    keep(CHOICE, code);
    offered = null;
    await speak();
  }
  /** Has the page be in what was chosen. */
  async function speak() {
    const want = TONGUES[choice] ? choice : "";
    try {
      if (want !== (now?.code ?? "")) {
        const next = want ? await load(want) : null;
        if ((TONGUES[choice] ? choice : "") !== want) return;
        stop?.();
        now = next;
        document.documentElement.lang = want || "en";
        draw();
        stop = now?.watch(document.body) ?? null;
        // For the tests: what is in no other language is in `missed`.
        globalThis.hsTongue = now;
        changed?.();
        return;
      }
      const theirs = (navigator.languages || [navigator.language]).map((it) => it.slice(0, 2)).find((it) => it === "en" || TONGUES[it]);
      if (choice === null && theirs && theirs !== "en") offered = await load(theirs);
    } catch { /* It stays as it is, and is tried again the next time. */ }
    draw();
  }
  place.addEventListener("click", ({ target }) => {
    const what = target.closest("[data-tongue]")?.dataset.tongue;
    if (what === "english") choose("");
    if (what === "use") choose(offered.code, true);
    if (what === "understood") { keep(WARNED, warned = now.code); draw(); }
  });

  /** The app of a device with this name, with what puts it into this language if it has none of its own and says that it may be: only such ones
   *  are changed, and only after what the device said of them was checked. */
  async function within(html, name) {
    if (!now || !/<meta name="home-secure-tongue" content="page">/.test(html)) return html;
    const [units, words] = await Promise.all(["units.js", "words.js"].map(async (name) => (await fetch(name)).text()));
    const given = JSON.stringify({ words: now.words, joins: now.joins, name }).replaceAll("<", "\\u003c");
    const script = `<script>${`${units}\n${words}`.replaceAll("</script", "<\\/script")}
document.documentElement.lang = "${now.code}"; { const given = ${given}; globalThis.hsTongue = hsWords({ ...given, names: () => new Set([given.name]) }); hsTongue.watch(document); }</script>`;
    return html.replace(/^(\s*<!doctype html>)?/i, (doctype) => doctype + script);
  }
  speak();
  return {
    choose, within,
    /** Something that is said elsewhere than on the page. */
    text: (english) => now?.text(english) ?? english,
    /** What was chosen: a code, "" for English, or null as long as nobody has said. */
    get code() { return choice; },
    get name() { return now ? TONGUES[now.code] : "English"; },
  };
}
