// Letting another phone or computer in: the new one shows a QR code and a
// phone that is already in scans it, or the other way round. Fetched when
// somebody does that. What is said between them, and why each part is there:
// docs/protocols/join.md. The cryptography is in web/join.
//
// Also the list of phones and computers that can open the vault, removing one of them, and
// locking all the others out.

import { browserName } from "./names.js";

const OP = { bindKey: 1, bindNonce: 2, request: 3, name: 4, answer: 5, open: 6, digits: 7, qr: 8 };
const BY_THE_NEW = 1, BY_THE_OTHER = 2;
const CODE_LEN = 81, PHONE_LEN = 16;

const toUrl = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromUrl = (text) => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

// What a link to join carries, or null. In the part after "#", which is never
// sent to where the page comes from.
export function read(link) {
  try {
    const code = fromUrl(link.replace(/^join\./, ""));
    return code.length === CODE_LEN && [BY_THE_NEW, BY_THE_OTHER].includes(code[0]) ? { code, byTheNew: code[0] === BY_THE_NEW } : null;
  } catch { return null; }
}

const thisOne = () => (/iPhone|iPad|Android/.test(navigator.userAgent) ? "phone" : "computer");

// The meeting place on the server. `session` is who asks, if anybody has to be.
function place(page, code, session) {
  // Of this code: the page may have moved on to another by the time it ends.
  const { over } = page;
  const at = `${page.api}/joins/${page.hex(code.subarray(1, 17))}`;
  const ask = (method, path = "", body, wait = 8000) => fetch(at + path, {
    method, body, cache: "no-store", signal: AbortSignal.any([over, AbortSignal.timeout(wait)]),
    headers: { "Content-Type": "application/json", ...(session ? { Authorization: `Bearer ${session}` } : {}) },
  });
  const ok = (answer) => {
    if (answer.ok) return answer;
    throw Object.assign(new Error({
      401: "Your sign-in has run out. Sign in again.", 403: "That code belongs to another account. Sign in to the same one on both.",
      404: "That code has run out. Show a new one.", 409: "That code has been used. Show a new one.", 429: "Too many tries. Wait a minute.",
    }[answer.status] || "Could not reach your account. Try again in a moment."), { status: answer.status });
  };
  return {
    make: async (kind) => ok(await ask("POST", "", JSON.stringify({ kind }))),
    leave: async (part, body) => ok(await ask("PUT", `/${part}`, body)),
    // Waits until `part` has been left there. A request that is cut short is
    // made again; only an answer that says so ends it.
    async hear(part) {
      let have = 0;
      for (;;) {
        over.throwIfAborted();
        let said;
        try { said = await ok(await ask("GET", `?have=${have}`, undefined, 30_000)).json(); } catch (error) {
          if (error.status && error.status !== 429 && error.status < 500) throw error;
          over.throwIfAborted();
          await new Promise((resolve) => setTimeout(resolve, error.status === 429 ? 10_000 : 1500));
          continue;
        }
        if (said[part]) return said[part];
        have = Object.keys(said).length - 1;
      }
    },
    forget: () => ask("DELETE").catch(() => {}),
  };
}

function draw(call, code, page) {
  // The page itself, with nothing in its address but where it is; on this
  // computer, for a test, also where its server is.
  const url = new URL(page.address);
  url.search = page.query;
  url.hash = `join.${toUrl(code)}`;
  page.shown(url.href);
  return qr(call, url.href);
}

export function qr(call, link) {
  const modules = call(OP.qr, new TextEncoder().encode(link));
  const side = modules[0];
  let path = "";
  for (let y = 0; y < side; y += 1) {
    for (let x = 0; x < side; x += 1) if (modules[1 + y * side + x]) path += `M${x} ${y}h1v1h-1z`;
  }
  return `<div class="qr"><svg viewBox="-3 -3 ${side + 6} ${side + 6}" role="img" aria-label="QR code" shape-rendering="crispEdges"><path d="${path}"/></svg></div>`;
}

// Puts what the other one calls itself on the screen: it chose the words.
const naming = (page, name) => { for (const spot of document.querySelectorAll("#panel [data-who]")) page.whole(spot, name); };
const gone = (error) => error?.name === "AbortError";

// ------------------------------------------------------------- being let in

// Once the answer is there: the vault as it is, with a passkey of its own.
async function letIn(page, call, { code, seed, name, phone }, said, again) {
  if (said === "no") {
    page.say("");
    return page.show(`<h1>Not let in</h1><p>The other one said no. If that was a mistake, start again.</p>${page.stage("still")}
      <div class="actions"><button id="again">Start again</button><button id="back" class="quiet">Back</button></div>`, { again, back: page.back });
  }
  const { sealed, record } = JSON.parse(said);
  const label = page.utf8.encode(name);
  let vaultKey;
  try {
    vaultKey = call(OP.open, code, seed, phone.id, new Uint8Array([label.length]), label, fromUrl(sealed));
  } catch { throw new Error("What came back was not from the one that scanned the code. Start again."); }
  page.say("");
  page.show(`<h1>You're in</h1><p>${page.lock.last}</p>${page.stage("done")}
    <div class="actions"><button id="passkey">${page.lock.make}</button></div>`, {
    passkey: async () => {
      await page.vault.joinWith(record, vaultKey.slice(), await page.vault.newPasskey(phone.seeds));
      vaultKey.fill(0);
      page.done();
    },
  });
}

// This one is new and signed in: it shows the code.
export async function askWithCode(page, session) {
  const call = await page.module();
  const start = async () => {
    // Its own keys come first, so that the other one can say in the vault whom it let in.
    const seed = page.random(64), name = browserName(), phone = await page.newPhone();
    const code = page.concat(new Uint8Array([BY_THE_NEW]), page.random(16), page.random(32), call(OP.bindKey, seed, phone.id));
    const there = place(page, code, session);
    await there.make("code");
    await there.leave("ask", toUrl(call(OP.request, code, seed, phone.id, page.utf8.encode(name))));
    page.say("");
    page.show(`<h1>Scan this with a phone you already use</h1>
      <p>Point its camera here. It asks whether to let this ${thisOne()} in.</p>
      ${draw(call, code, page)}
      <div class="actions"><button id="useCode" class="quiet" data-meanwhile>Use your backup code instead</button><button id="back" class="quiet" data-meanwhile>Back</button></div>`, {
      useCode: () => { page.stop(); there.forget(); page.withBackupCode(); },
      back: () => { page.stop(); there.forget(); page.back(); },
    });
    there.hear("answer").then((said) => { there.forget(); return letIn(page, call, { code, seed, name, phone }, said, start); })
      .catch((error) => failed(page, error, start));
  };
  await start();
}

// The way on when something went wrong while a code was on screen.
function failed(page, error, again) {
  if (gone(error)) return;
  page.say("");
  page.show(`<h1>${error.status === 404 ? "That code has run out" : "That did not work"}</h1><p id="why"></p>${page.stage("still")}
    <div class="actions"><button id="again">Try again</button><button id="back" class="quiet">Back</button></div>`, { again, back: page.back });
  document.getElementById("why").textContent = error.status === 404 ? "A code is good for ten minutes." : String(error.message || error);
}

// This one is new and has scanned a code that one already in shows.
export async function askByScanning(page, { code }) {
  const call = await page.module();
  const seed = page.random(64), name = browserName(), phone = await page.newPhone();
  const there = place(page, code);
  const request = call(OP.request, code, seed, phone.id, page.utf8.encode(name));
  page.say("");
  page.show(`<h1>Is this number on your other screen?</h1><p>If it is, say so there.</p>
    <output id="digits" class="digits" aria-live="polite"></output>
    <div class="actions"><button id="back" class="quiet" data-meanwhile>Cancel</button></div>`, { back: () => { page.stop(); there.forget(); page.back(); } });
  // A code is for one; there is no trying this one again.
  const again = () => page.back("Show a new code on the other one, and scan that.");
  try {
    await there.leave("ask", toUrl(request));
    const nonce = fromUrl(await there.hear("nonce"));
    document.getElementById("digits").textContent = page.text.decode(call(OP.digits, code, nonce, request));
    const said = await there.hear("answer");
    there.forget();
    await letIn(page, call, { code, seed, name, phone }, said, again);
  } catch (error) {
    failed(page, error, again);
  }
}

// --------------------------------------------------------------- letting in

// Sends the vault's key and the vault. The passkey is asked for: having found
// the app open is not enough to let somebody in.
async function allow(page, call, there, code, request) {
  await page.vault.letIn(page.hex(call(OP.name, code, request).subarray(0, PHONE_LEN)));
  // The new one gets everything as it is now, and what it adds goes to the
  // same account.
  if (await page.sync() !== "shared") throw new Error("Could not reach your account. Try again in a moment.");
  // After that: the vault may have got another key from there.
  const vaultKey = await page.vault.raw(), record = JSON.parse(page.vault.exportFile());
  const sealed = toUrl(call(OP.answer, code, page.random(32), vaultKey, request));
  vaultKey.fill(0);
  await there.leave("answer", JSON.stringify({ sealed, record }));
}
const nameIn = (page, call, code, request) => page.text.decode(call(OP.name, code, request).subarray(PHONE_LEN));

// This one is in, and has scanned a new one's code.
export async function letInScanned(page, { code }, session) {
  const call = await page.module();
  const there = place(page, code, session);
  let request, name;
  const said = await there.hear("ask");
  try {
    request = fromUrl(said);
    name = nameIn(page, call, code, request);
  } catch { throw new Error("That is not what the code said it would be. Start again on the other one."); }
  page.say("");
  page.show(`<h1>Let <span data-who></span> in?</h1>
    <p>It will open all your devices, as this ${thisOne()} does. Allow it only if the code you scanned is on your own screen, in front of you.</p>
    ${page.stage("still")}
    <div class="actions"><button id="allow">Allow</button><button id="deny" class="quiet">Don't allow</button></div>`, {
    allow: async () => { await allow(page, call, there, code, request); page.done(`${name} is in. Finish there with a passkey.`); },
    deny: async () => { await there.leave("answer", "no").catch(() => {}); page.done("Not let in."); },
  });
  naming(page, name);
}

// This one is in and shows the code, for a new phone to scan.
async function invite(page, session) {
  const call = await page.module();
  const nonce = page.random(32);
  const code = page.concat(new Uint8Array([BY_THE_OTHER]), page.random(16), page.random(32), call(OP.bindNonce, nonce));
  const there = place(page, code, session);
  await there.make("invite");
  page.say("");
  page.show(`<h1>Point the new phone's camera here</h1>
    <p>Its browser opens, and both screens show a number.</p>
    ${draw(call, code, page)}
    <p class="note">For a computer, open <b class="whole"></b> there, choose “Use the devices from your account”, and scan the code it shows with this ${thisOne()}.</p>
    <div class="actions"><button id="back" class="quiet" data-meanwhile>Cancel</button></div>`, { back: () => { page.stop(); there.forget(); others(page, session); } });
  document.querySelector("#panel .note b").textContent = page.address.replace(/^https?:\/\/|\/$/g, "");
  (async () => {
    const request = fromUrl(await there.hear("ask"));
    const name = nameIn(page, call, code, request);
    // Only now, when the request can no longer be changed.
    await there.leave("nonce", toUrl(nonce));
    const digits = page.text.decode(call(OP.digits, code, nonce, request));
    page.say("");
    page.show(`<h1>Does <span data-who></span> show this number?</h1>
      <output id="digits" class="digits">${digits}</output>
      <p>If it does, it is yours: it will open all your devices, as this ${thisOne()} does.</p>
      <div class="actions"><button id="allow">It does. Allow it</button><button id="deny" class="quiet">It doesn't</button></div>`, {
      allow: async () => { await allow(page, call, there, code, request); page.done(`${name} is in. Finish there with a passkey.`); },
      deny: async () => { await there.leave("answer", "no").catch(() => {}); page.done("Not let in."); },
    });
    naming(page, name);
  })().catch((error) => failed({ ...page, back: () => others(page, session) }, error, () => invite(page, session)));
}

// -------------------------------------------------------- who can open it

// `session` is that of the account server, if there is one: letting another one in takes it.
export function others(page, session, message = "") {
  page.say(message);
  const list = page.vault.browsers();
  page.show(`<h1>Phones and computers</h1>
    <p>Each of these opens your devices, with a ${page.lock.name} of its own.</p>
    <div id="who"></div>
    <div class="actions">${session ? `<button id="add">Add a phone or computer</button>` : ""}
      ${session && list.length > 1 ? `<button id="lockOut" class="quiet">Lock out all the others</button>` : ""}
      <button id="done" ${session ? `class="quiet"` : ""}>Done</button></div>`, {
    ...(session ? { add: () => invite(page.fresh(), session) } : {}),
    ...(session && list.length > 1 ? { lockOut: () => lockOut(page, session, list) } : {}),
    done: page.settings,
  });
  for (const one of list) {
    const row = Object.assign(document.createElement("div"), { className: "row" }), about = document.createElement("span");
    // Of several with the same name, also the time of day tells which is which.
    const namesake = list.some((other) => other !== one && other.name === one.name);
    const when = one.at ? `Since ${new Date(one.at).toLocaleString(undefined, { day: "numeric", month: "long", year: "numeric", ...(namesake ? { hour: "numeric", minute: "2-digit" } : {}) })}` : "";
    about.append(Object.assign(document.createElement("b"), { textContent: one.name }), Object.assign(document.createElement("small"), { textContent: one.here ? `This ${thisOne()}` : when }));
    row.append(about);
    if (!one.here) {
      const button = Object.assign(document.createElement("button"), { className: "link", type: "button", textContent: "Remove" });
      button.setAttribute("aria-label", `Remove ${one.name}`);
      button.addEventListener("click", () => remove(page, session, one).catch((error) => page.say(String(error.message || error), true)));
      row.append(button);
    }
    document.getElementById("who").append(row);
  }
}

// Those that one of them had let in, to say of each whether it stays. Returns what is ticked.
export function letInBy(page, into, phones) {
  if (!phones.length) return () => [];
  const box = document.createElement("div");
  box.append(Object.assign(document.createElement("p"), { textContent: phones.length === 1 ? "It let this one in. Untick it if it is not yours." : "It let these in. Untick any that are not yours." }));
  for (const phone of phones) {
    const label = Object.assign(document.createElement("label"), { className: "check" });
    label.append(Object.assign(document.createElement("input"), { type: "checkbox", checked: true, value: phone }), ` ${page.vault.nameOf(phone)}`);
    box.append(label);
  }
  into.append(box);
  return () => [...box.querySelectorAll("input:checked")].map((input) => input.value);
}

async function remove(page, session, one) {
  page.say("");
  const [now, { broughtBy }] = await Promise.all([page.vault.standing(), import("./phones.js")]);
  const me = page.vault.me().phone, more = page.vault.browsers().length > 2;
  // One from before phones had keys, or that has not been told who is who, has only the backup code to go by.
  const byCode = !now.trusted.has(me) || !page.vault.header.backup.kem;
  const its = one.phone ? broughtBy(now, one.phone).filter((phone) => phone !== me && page.vault.has(phone)) : [];
  let kept;
  page.show(`<h1>Remove <span data-who></span>?</h1>
    <p>It gets nothing you change from now on.${more ? " Your others carry on by themselves." : ""}</p>
    <div id="its"></div>
    ${byCode ? `<label for="code">Backup code</label><input id="code" autocomplete="off" autocapitalize="characters" spellcheck="false">` : ""}
    <p class="note">What it has, it keeps, and while somebody can unlock it, it still opens your devices. If it was stolen, reset them too.</p>
    <div class="actions"><button id="yes">Remove</button><button id="back" class="quiet">Cancel</button></div>`, {
    yes: async () => {
      const everybody = byCode ? page.vault.browsers().map(({ phone }) => phone).filter((phone) => phone && phone !== one.phone && !its.includes(phone)) : [];
      const stay = kept();
      const out = [one.phone, ...its.filter((phone) => !stay.includes(phone))].filter(Boolean);
      await page.vault.putOut(out, [me, ...everybody, ...stay].filter(Boolean), byCode ? document.getElementById("code").value : "");
      others(page, session, `${one.name} is removed.`);
    },
    back: () => others(page, session),
  });
  naming(page, one.name);
  kept = letInBy(page, document.getElementById("its"), its);
}

function lockOut(page, session, list) {
  page.say("");
  page.show(`<h1>Lock out all the others?</h1>
    <p>Your account's list gets a new lock that only this ${thisOne()}'s passkey opens, and you get a new backup code. The others stop getting what changes. Let the ones you still have back in by scanning.</p>
    <p>Your old code still works with a device until you have opened it here.</p>
    <p>This cannot take back what they already hold. If one was stolen <b>unlocked</b>, reset your devices as well and set them up again.</p>
    <div class="actions"><button id="yes">Lock out ${list.length - 1 === 1 ? "the other one" : `the other ${list.length - 1}`}</button><button id="back" class="quiet">Back</button></div>`, {
    yes: async () => {
      if (await page.sync() !== "shared") throw new Error("Could not reach your account. Try again in a moment.");
      const backupCode = await page.vault.lockOthersOut();
      page.replace();
      page.backup(backupCode, () => others(page, session, "Only this one is left."));
    },
    back: () => others(page, session),
  });
}
