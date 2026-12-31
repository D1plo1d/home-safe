// SPDX-License-Identifier: AGPL-3.0-or-later
//
// How a page comes apart into what it says: the same for what is in the source, where tools/words/extract.mjs looks for all
// of it, and for what is on the page, where words.js puts it in another language.
//
// What is said is a text, and what is in the middle of it: `Press <1>Stop</1> at once`. A page here is a list of nodes:
// { text }, or { tag, nodes }.

globalThis.hsUnits = (() => {
  "use strict";
  const INLINE = new Set(["strong", "b", "em", "i", "span", "a", "small", "code", "kbd", "sup", "sub", "mark"]);
  const PIECE = new Set(["br", "svg", "img", "canvas"]);
  const SILENT = new Set(["script", "style", "textarea", "pre", "code"]);
  const has = (nodes) => nodes.some((n) => (n.text !== undefined ? /\S/.test(n.text) : has(n.nodes)));
  const says = (n) => n.text !== undefined && /\S/.test(n.text);

  /** Calls `take(nodes)` for each run of nodes that are said in one go. */
  function split(nodes, take) {
    let run = [];
    const ends = () => {
      const all = run;
      run = [];
      // Things next to each other with nothing between them are each by themselves.
      if (!all.some(says)) { for (const n of all) if (n.nodes && !SILENT.has(n.tag)) split(n.nodes, take); return; }
      while (all.length && !(says(all[0]) || (all[0].nodes && has(all[0].nodes)))) all.shift();
      while (all.length && !(says(all.at(-1)) || (all.at(-1).nodes && has(all.at(-1).nodes)))) all.pop();
      take(all);
    };
    for (const n of nodes) {
      if (n.text !== undefined || PIECE.has(n.tag) || INLINE.has(n.tag)) run.push(n);
      else { ends(); if (!SILENT.has(n.tag)) split(n.nodes, take); }
    }
    ends();
  }

  /** It as one string, and what the numbers in that stand for. */
  function said(run) {
    const parts = [];
    const one = (n) => {
      if (n.text !== undefined) return n.text;
      const k = parts.push(n);
      return PIECE.has(n.tag) || !has(n.nodes) ? `<${k}/>` : `<${k}>${n.nodes.map(one).join("")}</${k}>`;
    };
    return { text: run.map(one).join("").replace(/\s+/g, " ").trim(), parts };
  }

  /** Its sentences. What is in the middle of a sentence, and goes on in the next, keeps them together. */
  function sentences(text) {
    const all = [];
    let open = "";
    for (const piece of text.split(/(?<=(?<!\b[Nn]o)[.?!…](?:<\/\d+>)?) (?=[\p{Lu}{<“\u0001])|(?<=…) (?=\d)/u)) {
      open = open ? `${open} ${piece}` : piece;
      if ((open.match(/<\d+>/g) ?? []).length !== (open.match(/<\/\d+>/g) ?? []).length) continue;
      all.push(open);
      open = "";
    }
    if (open) all.push(open);
    return all;
  }

  /** A sentence whose pieces are counted from 1, and what they were before. */
  function counted(text) {
    const was = [];
    const is = text.replace(/<(\/?)(\d+)(\/?)>/g, (_, ends, n, only) => {
      if (!was.includes(n)) was.push(n);
      return `<${ends}${was.indexOf(n) + 1}${only}>`;
    });
    return { is, was };
  }
  return { split, said, sentences, counted };
})();
