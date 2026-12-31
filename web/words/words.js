// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Puts what the app says into another language, once it is to be shown: the app itself is written in English, and what has
// no translation stays so. `words/README.md`.
//
// hsWords({ words, names, joins }): `words` has a translation for each message, `names()` is what people call their things, which
// is left as it is, and `joins` is what stands between sentences.

globalThis.hsWords = ({ words, names, joins = " " }) => {
  const { split, said, sentences, counted } = globalThis.hsUnits;
  const COLOURS = new Set(["white", "black", "grey", "red", "orange", "yellow", "green", "blue", "purple", "pink", "brown", "clear", "silk", "matte", "sparkle", "glow", "marble", "wood", "carbon"]);
  const exact = new Map(), patterns = [];
  for (const [english, is] of Object.entries(words)) {
    if (!/\{\d/.test(english)) { exact.set(english, is); continue; }
    const parts = english.split(/\{\d+\}/), says = parts.join("").replace(/<[^>]*>|\P{L}/gu, "").length;
    patterns.push({ parts, is, slight: says < 9, much: parts.join("").length, of: new RegExp(`^${parts.map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("(.*?)")}$`) });
  }
  // What says the most itself comes first.
  patterns.sort((a, b) => b.much - a.much);
  /** Whether that can stand there: no sentence of its own, nor the rest of one where only something like ` · 3 m` can follow. */
  const fits = (text, before) => (text.match(/<\d+>/g) ?? []).length === (text.match(/<\/\d+>/g) ?? []).length && sentences(text).length < 2 && !(/\p{L}$/u.test(before) && /^ ?\p{L}/u.test(text));

  let leave = new Set(), known = new Map();
  /** What stands in the middle of something else, with the spaces around it. */
  const within = (text) => { const [, before, is, after] = /^(\s*)([\s\S]*?)(\s*)$/.exec(text); return is ? before + (put(is) ?? is) + after : text; };
  /** Whether nothing in it stays in English: numbers, names, and what there is a translation for. */
  const settled = (text) => { const is = text.trim(); return !/\p{Ll}{2}/u.test(is.replace(/<[^>]*>/g, "")) || leave.has(is) || !/(^|[\s(“])\p{Ll}{2}/u.test(is) || put(is) !== null; };
  function one(text) {
    const { is, was } = counted(text), back = (text) => text.replace(/<(\/?)(\d+)(\/?)>/g, (_, ends, n, only) => `<${ends}${was[n - 1]}${only}>`);
    if (exact.has(is)) return back(exact.get(is));
    for (const { parts, is: to, of, slight } of patterns) {
      if (!is.startsWith(parts[0])) continue;
      const found = of.exec(is);
      if (found && found.slice(1).every((it, k) => fits(it, parts[k]) && (!slight || settled(it)))) return back(to.replace(/\{(\d+)\}/g, (_, k) => within(found[k])));
    }
    // `Agent.`, where what is before the stop came from elsewhere.
    if (/[^.]\.$/.test(is) && exact.has(is.slice(0, -1))) return `${back(exact.get(is.slice(0, -1)))}${joins ? "." : "。"}`;
    // `silk black PLA`: what it is made of comes first in all of them.
    const all = text.split(" "), looks = all.findIndex((word) => !COLOURS.has(word));
    if (looks > 0 && all.length - looks <= 2) return [...all.slice(looks), ...all.slice(0, looks).reverse().map((word) => exact.get(word) ?? word)].join(" ");
    return null;
  }
  const join = (all, each) => each.map((it, k) => (it ?? all[k]) + (k + 1 < all.length ? (it === null ? " " : joins) : "")).join("");
  const missed = new Set(); // For whoever wants to know what has no translation.
  /** A text in the other language, or null. */
  function put(text) {
    if (!/\p{L}{2}/u.test(text) || leave.has(text)) return null;
    if (known.has(text)) return known.get(text);
    const all = sentences(text), each = all.length > 1 ? all.map(one) : [];
    let is = exact.get(text) ?? null;
    if (is === null && each.every((it) => it !== null) && each.length) is = join(all, each);
    is ??= one(text);
    if (is === null && each.some((it) => it !== null)) is = join(all, each);
    // Things that are listed: `Ready · black PLA`.
    if (is === null && text.includes(" · ")) { const some = text.split(" · "), as = some.map(put); if (as.some((it) => it !== null)) is = as.map((it, k) => it ?? some[k]).join(" · "); }
    // All of it is in something else, or it is a list whose things are all known.
    if (is === null) { const [, before, inside, after] = /^((?:<\d+\/?>\s*)+)([^<]+)((?:<\/\d+>)+)$/.exec(text) ?? [], as = inside && put(inside); if (as) is = before + as + after; }
    if (is === null && text.includes(", ")) { const some = text.split(", "), as = some.map(put); if (as.some((it) => it !== null) && some.every((it, k) => as[k] !== null || settled(it))) is = as.map((it, k) => it ?? some[k]).join(joins ? ", " : "、"); }
    if (is === null) missed.add(text);
    if (known.size > 4000) known = new Map();
    known.set(text, is);
    return is;
  }

  // What has been put here already, and what it was then: it is not looked at again.
  const attributes = new WeakMap(), done = new WeakMap(), isDone = (node) => (node.nodeType === Node.TEXT_NODE ? done.get(node) === node.data || !/\S/.test(node.data) : [...node.childNodes].every(isDone));
  // Where a sentence can go on: what is around these is looked at, too.
  const INLINE = "strong,b,em,i,span,a,small,sup,sub,mark,br";
  // What is not to be translated is a thing in the middle of a sentence, or by itself.
  const seen = (node) => {
    if (node.nodeType === Node.TEXT_NODE) return { text: node.data, node };
    const stays = node.translate === false;
    return { tag: stays ? (node.matches(INLINE) ? "img" : "pre") : node.localName ?? "script", nodes: stays ? [] : [...node.childNodes].map(seen), node };
  };
  /** Nodes that say this, with what was in the middle of it before. */
  function made(text, parts) {
    const top = [], stack = [top];
    for (const piece of text.split(/(<\/?\d+\/?>)/)) {
      const [, ends, n, only] = /^<(\/?)(\d+)(\/?)>$/.exec(piece) ?? [];
      if (!n) { if (piece) { const says = document.createTextNode(piece); done.set(says, piece); stack.at(-1).push(says); } continue; }
      if (ends) { const inside = stack.pop(); parts[n - 1].node.replaceChildren(...inside); continue; }
      stack.at(-1).push(parts[n - 1].node);
      if (!only) stack.push([]);
    }
    return top;
  }
  // How it was, for whoever wants it back: what was there of each thing, or what an attribute said.
  let changes = [];
  const kept = (node) => [node, node.nodeType === Node.TEXT_NODE || node.translate === false ? null : [...node.childNodes].map(kept)];
  const again = ([node, inside]) => { if (inside) node.replaceChildren(...inside.map(again)); return node; };
  function back() {
    for (const { at, name, was, keep, now } of changes.reverse()) {
      if (name) { if (at.isConnected) at.setAttribute(name, was); continue; }
      const first = now.find((node) => node.isConnected);
      if (!first) continue;
      const hole = document.createTextNode("");
      first.before(hole);
      for (const node of now) node.remove();
      hole.replaceWith(...keep.map(again));
    }
    changes = [];
  }
  /** Puts all in it into the other language. */
  function page(root) {
    const now = names();
    if (now.size !== leave.size || [...now].some((name) => !leave.has(name))) { leave = now; known = new Map(); }
    for (const at of root.querySelectorAll("[placeholder],[title],[aria-label],[alt]")) {
      for (const name of ["placeholder", "title", "aria-label", "alt"]) {
        const was = at.getAttribute(name), mine = attributes.get(at) ?? {}, is = was && was !== mine[name] ? put(was) : null;
        if (is && is !== was) { changes.push({ at, name, was }); attributes.set(at, { ...mine, [name]: is }); at.setAttribute(name, is); }
      }
    }
    // What is chosen is told by what it says, if nothing else is there for that.
    for (const at of root.querySelectorAll("option:not([value])")) at.setAttribute("value", at.textContent);
    split([...root.childNodes].map(seen), (run) => {
      if (run.every(({ node }) => isDone(node))) return;
      const { text, parts } = said(run);
      // A name in the middle of it is what was not known when it was written.
      const named = text.replace(/<(\d+)>([^<]*)<\/\1>/g, (all, k, inside) => (leave.has(inside.trim()) ? `<${k}/>` : all));
      const is = put(text) ?? (named === text ? null : put(named));
      if (is === null) return;
      const keep = run.map(({ node }) => kept(node));
      const first = run[0].node, last = run.at(-1).node, before = /^\s/.test(first.data ?? "") ? " " : "", after = /\s$/.test(last.data ?? "") ? " " : "";
      const mark = document.createTextNode(before);
      first.before(mark);
      const nodes = made(is, parts);
      for (const { node } of run) node.remove();
      const end = document.createTextNode(after);
      mark.after(...nodes, end);
      if (!before) mark.remove();
      changes.push({ keep, now: [mark, ...nodes, end] });
      if (changes.length > 2000) changes = changes.filter(({ at, now }) => at?.isConnected || now?.some((node) => node.isConnected));
    });
  }
  /** Goes on doing so with whatever gets onto a page that knows nothing of it, before it is seen. */
  function watch(root) {
    const looks = { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ["placeholder", "title", "aria-label", "alt"] };
    const see = new MutationObserver((all) => {
      const places = new Set();
      for (const { target, type } of all) {
        let at = target.nodeType === Node.TEXT_NODE ? target.parentElement : target;
        // An attribute is looked for below where it is.
        if (type === "attributes") at = at.parentElement ?? at;
        while (at?.matches?.(INLINE) && at.parentElement) at = at.parentElement;
        if (at) places.add(at);
      }
      for (const at of places) if (at.isConnected && ![...places].some((it) => it !== at && it.contains(at))) page(at);
      see.takeRecords();
    });
    see.observe(root, looks);
    page(root);
    /** No longer, and all is as it was. */
    return () => { see.disconnect(); back(); };
  }
  return { page, watch, missed, text: (text) => { leave = names(); return put(text) ?? text; } };
};
