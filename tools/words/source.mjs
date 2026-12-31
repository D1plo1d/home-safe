// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Finds what a program says to people in its source: {1}, {2} and so on stand for what is only known when it is said. Wants
// `acorn`. What a page is taken apart into is what `web/words/words.js` looks for on it.
import { parse } from "acorn";
import "../../web/words/units.js";

const HOLE = "\u0001";
const { split, said, sentences, counted } = globalThis.hsUnits;

/** All that an expression can come to, as far as that is in the source. */
function comesTo(node, most = 16) {
  const or = (all) => (fits(all, most) ? all : [HOLE]);
  switch (node.type) {
    case "Literal": return typeof node.value === "string" ? [node.value] : [HOLE];
    case "ParenthesizedExpression": return comesTo(node.expression, most);
    case "ConditionalExpression": return or([...comesTo(node.consequent, most), ...comesTo(node.alternate, most)]);
    case "LogicalExpression": return or([node.operator === "&&" ? "" : HOLE, ...comesTo(node.right, most)]);
    case "BinaryExpression": {
      if (node.operator !== "+") return [HOLE];
      const [a, b] = [comesTo(node.left, most), comesTo(node.right, most)];
      return a.length * b.length <= most ? a.flatMap((x) => b.map((y) => x + y)) : [HOLE];
    }
    case "TemplateLiteral": {
      let all = [""];
      const pieces = node.expressions.map((e) => comesTo(e, most));
      node.quasis.forEach((quasi, i) => {
        all = all.map((x) => x + quasi.value.cooked);
        if (i === pieces.length) return;
        const piece = all.length * pieces[i].length <= most ? pieces[i] : [HOLE];
        all = all.flatMap((x) => piece.map((y) => x + y));
      });
      return all;
    }
    default: return [HOLE];
  }
}
// What brings paragraphs of its own with it is said by itself.
const fits = (all, most) => all.length <= most && !all.some((x) => /<(?!\/?(strong|b|em|i|a|small|code|br|sup|sub)\b)/.test(x));

const NAMED = { amp: "&", lt: "<", gt: ">", quot: '"', nbsp: "\u00a0", middot: "·", hellip: "…", times: "×", ndash: "–", mdash: "—", rsaquo: "›", lsaquo: "‹", deg: "°", rarr: "→", larr: "←" };
const plain = (text) => text.replace(/&(?:#(\d+)|(\w+));/g, (all, n, name) => (n ? String.fromCodePoint(+n) : NAMED[name] ?? all));
const VOID = new Set(["br", "img", "input", "hr", "meta", "link", "source"]);
/** The page that a string makes, roughly. */
function tree(html, attribute) {
  const top = { nodes: [] }, stack = [top];
  for (const [piece] of html.matchAll(/<!--[\s\S]*?-->|<\/?[a-zA-Z](?:"[^"]*"|'[^']*'|[^>"'])*>|[^<]+|</g)) {
    const tag = /^<(\/?)([a-zA-Z][\w-]*)([\s\S]*?)(\/?)>$/.exec(piece);
    if (!tag) { if (!piece.startsWith("<!--")) stack.at(-1).nodes.push({ text: plain(piece) }); continue; }
    const name = tag[2].toLowerCase();
    if (tag[1]) { const at = stack.findLastIndex((n) => n.tag === name); if (at > 0) stack.length = at; continue; }
    for (const [, , value] of tag[3].matchAll(/\b(placeholder|title|aria-label|alt)="([^"]*)"/g)) attribute(plain(value));
    const node = { tag: name, nodes: [] };
    stack.at(-1).nodes.push(node);
    if (!tag[4] && !VOID.has(name)) stack.push(node);
  }
  return top.nodes;
}

/** For the app: finds what is said in a script, and calls `add` with it. */
export function script(text, add) {
  // Names for the program's own use look otherwise than what is said to people.
  const say = (text) => {
    if (/^\s*[\w-]+="/.test(text)) { const [, is] = /^\s*(?:title|aria-label|placeholder|alt)="([^"]*)"?$/.exec(text) ?? []; if (is) say(is); return; }
    const bare = text.replace(/\u0001|<\/?\d+\/?>/g, " ").trim();
    if (!/ /.test(bare) && !/^[A-Z][a-z]+[.:?…]?$/.test(bare)) return;
    if (/^[a-z-]+(:|;)|[{};]\s|=>|^[.#[]|^--|var\(--|^\p{Ll}[\w-]* [\w-]+$/u.test(bare) && !text.includes(HOLE)) return;
    if (/^[.#[<{]/.test(text.replace(/<\/?\d+\/?>/g, " ").trim()) || /\w=|,\.\w|\w,application\//.test(bare)) return;
    add(text);
  };
  const piece = (html) => split(tree(html, say), (run) => say(said(run).text));
  const skip = new Set(["ACTS", "querySelector", "querySelectorAll", "getElementById", "addEventListener"]);
  const look = (node, within) => {
    if (!node || typeof node.type !== "string") return;
    const is = node.type;
    if (is === "TemplateLiteral" || (is === "Literal" && typeof node.value === "string") || is === "ConditionalExpression" || (is === "BinaryExpression" && node.operator === "+")) comesTo(node).forEach(piece);
    if (is === "CallExpression" && skip.has(node.callee.property?.name ?? node.callee.name)) { for (const a of node.arguments.slice(1)) look(a); return; }
    for (const [key, value] of Object.entries(node)) {
      if (key === "key" && is === "Property" && !node.computed) continue;
      for (const one of Array.isArray(value) ? value : [value]) if (one && typeof one === "object") look(one);
    }
  };
  look(parse(text, { ecmaVersion: "latest", sourceType: /^(import|export) /m.test(text) ? "module" : "script" }));
  return piece;
}

/** The same in Rust. */
export function rust(text, add) {
  const bare = text.replace(/#\[expect\([\s\S]*?\)\]/g, "").replace(/^\s*\/\/.*$/gm, "").replace(/\/\/[^"\n]*$/gm, "");
  // `match why { "busy" => "Not while …" }`: the first is a name.
  for (const [, is, arm] of bare.matchAll(/"((?:[^"\\]|\\[\s\S])*)"(\s*=>)?/g)) if (!arm) add(is.replace(/\\\n\s*/g, "").replaceAll('\\"', '"').replace(/\{[^{}]*\}/g, HOLE));
}

/** The iPhone app's: what it looks for in `Words`, and what goes wrong, which the page says. Anything else that would get onto a screen is an error. */
export function swift(text, add, file) {
  const bare = text.replace(/^\s*\/\/.*$/gm, ""), plain = (is) => is.replace(/\\\([^()]*\)/g, HOLE).replaceAll('\\"', '"').replace(/\{\d+\}/g, HOLE);
  for (const [, is] of bare.matchAll(/(?:\b[wW]ords|\boffer|\bFailure)\("((?:[^"\\]|\\.)*)"/g)) add(plain(is));
  for (const [, , is] of bare.matchAll(/\bFailure\(([^"]*)\n?\s*\? "((?:[^"\\]|\\.)*)"/g)) add(plain(is));
  for (const [, is] of bare.matchAll(/^\s*: "((?:[^"\\]|\\.)*)"\)$/gm)) add(plain(is));
  const [english] = /\b(?:Text|Button|Label|Section|TextField|ContentUnavailableView|ShareLink|navigationTitle|accessibilityLabel|localizedReason:)\s*\(?"(?!Home Secure"|\\\()[^"]*"/.exec(bare) ?? [];
  if (english) throw new Error(`${file} says something without looking for it in other languages: ${english}`);
}

/** What is said, as sentences, without what `not` says is something else. */
export function gather(not = () => false) {
  const found = new Set();
  const add = (text) => {
    for (const one of sentences(text.replace(/\s+/g, " ").trim())) {
      let k = 0;
      // What stands before or after a sentence of its own is one by itself.
      const bare = /[.?!…]/.test(one) ? one.replace(/^\u0001 (?=\p{Lu})/u, "").replace(/(?<=[.?!…])[ \u0001]+$/, "") : one;
      // `${light}<span>It is on.</span>`: what is within is by itself, as there is only a picture before it.
      const [, inside] = /^\u0001 ?<(?:\d+)>(.*)<\/\d+>$/.exec(bare) ?? [];
      if (inside) { add(inside); continue; }
      const is = counted(bare).is.replace(/\u0001/g, () => `{${++k}}`);
      if (!not(is) && /\p{L}{2,}/u.test(is.replace(/\{\d+\}|<\/?\d+\/?>/g, " "))) found.add(is);
    }
  };
  return { found, add };
}
