// Letting another phone or computer in: one that is already in shows a QR code and the
// new one scans it. They meet at one of the person's devices. Where there is an account server, a
// new one that has signed in there can also show a code, and a phone that is in scans that.
// Fetched when somebody does that. What is said between them, and why each part is there:
// docs/protocols/join.md. The cryptography is in web/join.
//
// Also the list of phones and computers that can open the vault, removing one of them, and
// locking all the others out.

import { browserName } from "./names.js";
import { bytesOf, codeOf, inner } from "./recovery.js";

const OP = { bindKey: 1, bindNonce: 2, request: 3, name: 4, answer: 5, open: 6, digits: 7, qr: 8 };
const BY_THE_NEW = 1, BY_THE_OTHER = 2;
const CODE_LEN = 81, PHONE_LEN = 16;

const toUrl = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromUrl = (text) => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

// What a link to join carries, or null. In the part after "#", which is never
// sent to where the page comes from. A code that one shows that is in also says at which device the
// two meet, and where that is.
export function read(link) {
  try {
    const bytes = fromUrl(link.replace(/^join\./, "")), code = bytes.slice(0, CODE_LEN), rest = bytes.slice(CODE_LEN);
    if (code.length !== CODE_LEN) return null;
    if (code[0] === BY_THE_NEW) return rest.length ? null : { code, byTheNew: true };
    if (code[0] !== BY_THE_OTHER || rest.length < ID_LEN) return null;
    const addresses = placesIn(rest.slice(ID_LEN));
    return addresses && { code, byTheNew: false, device: { pairing: codeOf(btoa(String.fromCharCode(...rest.slice(0, ID_LEN)))), name: "the device", addresses } };
  } catch { return null; }
}

// Which device it is, and up to three places where it is found: a port, and a name's length and the
// name, or 0 and the four numbers of an address.
const ID_LEN = 96, PLACES = 3;
function placed(device) {
  const out = [...inner(device.pairing)];
  // The one it was just reached at comes first.
  const known = device.addresses.filter(({ host }) => !host.startsWith("[") && host.length < 64).slice(0, PLACES);
  for (const { host, port } of known) {
    const numbers = /^\d+\.\d+\.\d+\.\d+$/.test(host) ? host.split(".").map(Number) : null;
    out.push(port >> 8, port & 255, ...(numbers ? [0, ...numbers] : [host.length, ...new TextEncoder().encode(host)]));
  }
  return new Uint8Array(out);
}
function placesIn(bytes) {
  const out = [];
  for (let at = 0; at < bytes.length;) {
    const port = bytes[at] << 8 | bytes[at + 1], length = bytes[at + 2], host = bytes.slice(at + 3, at + 3 + (length || 4));
    at += 3 + (length || 4);
    const name = length ? new TextDecoder().decode(host) : host.join(".");
    if (!port || at > bytes.length || !/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(name)) return null;
    out.push({ host: name, port });
  }
  return out.length && out.length <= PLACES ? out : null;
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

// ------------------------------------------------------- at a device

// At most this much in a letter: a device takes 3,500 bytes.
const PIECE = 3400;
// How long somebody who waits stays away, and how often in a row a device may be out of reach.
const AWAY_MS = 1200, TRIES = 4;
const sleep = (ms, signal) => new Promise((resolve, reject) => {
  const timer = setTimeout(resolve, ms);
  signal.addEventListener("abort", () => { clearTimeout(timer); reject(signal.reason); }, { once: true });
});

// Who the new one is to the device, which lets it do nothing but this; and what seals the letters, as
// the device is only to pass them on. Both follow from the code.
async function fromCode(code, what, bits) {
  const raw = await crypto.subtle.importKey("raw", code, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: new TextEncoder().encode("home-secure/join/v1/" + what) }, raw, bits));
}
const through = async (bytes, stream) => new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(stream)).arrayBuffer());

// The meeting place at a device, which looks like the one on the server. `open` connects to it. A small
// device has one connection, so unless it says that both can stay they come by in turns, for a moment each.
async function atDevice(page, code, open, isNew) {
  const { over } = page;
  const key = await crypto.subtle.importKey("raw", await fromCode(code, "letters", 256), "AES-GCM", false, ["encrypt", "decrypt"]);
  const aad = (fromNew) => new TextEncoder().encode(fromNew ? "from-the-new-one" : "to-the-new-one");
  let there = null, stay = false, left = 0, read = 0, lost = 0, pieces = [];
  const said = {};
  let soon;
  const leaveIt = () => { clearTimeout(soon); there?.close(); there = null; };
  // Room for the other one while this one's person reads and decides; not at once, as more may follow.
  const rest = () => { clearTimeout(soon); if (!stay) soon = setTimeout(leaveIt, 250); };
  over.addEventListener("abort", leaveIt, { once: true });
  const wrong = (status) => Object.assign(new Error({
    404: "That code has run out. Show a new one.", 409: "That code has been used. Show a new one.",
  }[status] || "The device could not pass that on. Try again."), { status });
  // Leaves a letter, or none, and takes what is there. Whether the letter was taken.
  const turn = async (letter) => {
    for (;;) {
      over.throwIfAborted();
      clearTimeout(soon);
      let answer;
      try {
        there ||= await open();
        answer = await there.ask({ letters: { ...(letter ? { letter, number: left + 1 } : {}), read } });
      } catch (error) {
        leaveIt();
        over.throwIfAborted();
        lost += 1;
        if (lost >= (error.refused ? 2 : TRIES)) throw error.refused ? wrong(404) : error;
        await sleep(AWAY_MS, over);
        continue;
      }
      lost = 0;
      const { NOT_YET, OK, NOT_FOUND, MAY_NOT, TAKEN } = page.status;
      if (answer.status === NOT_YET) return false;
      if (answer.status !== OK) throw wrong({ [NOT_FOUND]: 404, [MAY_NOT]: 404, [TAKEN]: 409 }[answer.status]);
      if (letter) left += 1;
      const { letters } = answer;
      stay = letters.stay;
      if (letters.number === read + 1) { read += 1; await take(letters.letter); }
      return true;
    }
  };
  // What was said is in one letter or more: the first byte says whether it is the last.
  const take = async (letter) => {
    pieces.push(letter.slice(1));
    if (!letter[0]) return;
    const whole = page.concat(...pieces);
    pieces = [];
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: whole.slice(0, 12), additionalData: aad(!isNew) }, key, whole.slice(12)).catch(() => { throw new Error("What came back was not from the other one. Start again."); });
    Object.assign(said, JSON.parse(page.text.decode(await through(new Uint8Array(plain), new DecompressionStream("deflate-raw")))));
  };
  const wait = async () => {
    if (!stay) leaveIt();
    await sleep(stay ? 300 : AWAY_MS, over);
  };
  return {
    async leave(part, body) {
      const iv = page.random(12), plain = await through(page.utf8.encode(JSON.stringify({ [part]: body })), new CompressionStream("deflate-raw"));
      const whole = page.concat(iv, new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad(isNew) }, key, plain)));
      for (let at = 0; at < whole.length; at += PIECE) {
        const letter = page.concat(new Uint8Array([at + PIECE >= whole.length ? 1 : 0]), whole.subarray(at, at + PIECE));
        while (!await turn(letter)) { await turn(); await wait(); }
      }
      rest();
    },
    async hear(part) {
      while (said[part] === undefined) {
        const before = read;
        await turn();
        // More may be there already.
        if (said[part] === undefined && read === before) await wait();
      }
      rest();
      return said[part];
    },
    // Says that all has been read.
    settle: () => turn().then(rest, () => {}),
    forget: leaveIt,
  };
}

// One of the person's devices that can be reached now and knows how to do this, and the place there.
async function openPlace(page, code, guest) {
  let why;
  for (const device of page.devices().slice(0, 6)) {
    page.over.throwIfAborted();
    try {
      const there = await page.open(device);
      try {
        const { status } = await there.ask({ meet: guest });
        if (status === page.status.OK) {
          await page.whereItIs(device, there);
          return { device, place: await atDevice(page, code, () => page.open(device), false) };
        }
        why ||= status === page.status.TOO_MANY && new Error("Somebody else is letting a phone in right now. Try again in a few minutes.");
      } finally { there.close(); }
    } catch (error) { if (!error.unreachable && !error.refused) throw error; }
  }
  throw why || new Error("None of your devices could be reached. The new one is let in through one of them, so do this at home, on the same Wi-Fi.");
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
async function letIn(page, call, { code, seed, name, phone }, said, again, there = {}) {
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
      // So that the other one has it in its list. It is in all the same if that does not arrive.
      if (there.settle) {
        const { wrapped, ...lock } = page.vault.me(), { [lock.credential]: about } = page.vault.data.browsers || {};
        page.say("Telling the other one…");
        await Promise.race([there.leave("joined", { lock: { ...lock, wrapped }, about }).catch(() => {}), new Promise((resolve) => setTimeout(resolve, 6000))]);
        there.forget();
      }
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
export async function askByScanning(page, { code, device }) {
  const call = await page.module();
  const seed = page.random(64), name = browserName(), phone = await page.newPhone();
  const guest = await fromCode(code, "guest", 512);
  const there = await atDevice(page, code, () => page.open(device, guest), true);
  const request = call(OP.request, code, seed, phone.id, page.utf8.encode(name));
  page.say("");
  page.show(`<h1 id="title">Asking your other one…</h1><p id="then"></p>
    <output id="digits" class="digits" aria-live="polite"></output>
    <div class="actions"><button id="back" class="quiet" data-meanwhile>Cancel</button></div>`, { back: () => { page.stop(); there.forget(); page.back(); } });
  // A code is for one; there is no trying this one again.
  const again = () => page.back("Show a new code on the other one, and scan that.");
  try {
    await there.leave("ask", toUrl(request));
    const nonce = fromUrl(await there.hear("nonce"));
    document.getElementById("title").textContent = "Is this number on your other screen?";
    document.getElementById("then").textContent = "If it is, say so there.";
    document.getElementById("digits").textContent = page.text.decode(call(OP.digits, code, nonce, request));
    const said = await there.hear("answer");
    await there.settle();
    there.forget();
    await letIn(page, call, { code, seed, name, phone }, said, again, there);
  } catch (error) {
    there.forget();
    // Its person is beside both of them: it is this one that cannot get there.
    const cannot = new Error("This one could not reach the device that the two meet at. Is it on the same Wi-Fi as the other one? If it uses a VPN, Tailscale included, switch that off for a moment.");
    failed(page, error.unreachable ? cannot : error, () => (error.unreachable ? askByScanning(page.fresh(), { code, device }) : again()));
  }
}

// This one is new, and looks for the code with its camera.
export async function lookForCode(page) {
  page.say("");
  page.show(`<h1>Show the code to this camera</h1>
    <p>On the one you already use, open Settings, “Phones and computers”, “Add”. Then hold up the code that it shows.</p>
    <div class="view"><video id="eye" playsinline muted></video></div>
    <p id="eyeText" class="note">No camera here? Choose “Send a link instead” on the other one, and open the link on this one.</p>
    <div class="actions"><button id="back" class="quiet" data-meanwhile>Back</button></div>`, { back: () => { page.stop(); page.back(); } });
  const { look } = await import("./scan.js");
  try {
    const seen = await look(document.getElementById("eye"), page.over, await page.module("hs_scan.wasm"), (text) => {
      const at = text.indexOf("#join.");
      return at >= 0 ? read(text.slice(at + 1)) : null;
    });
    page.stop();
    if (seen.byTheNew) return page.back("That code is for a phone that already has your devices. Scan it with that one.");
    return page.scanned(seen);
  } catch (error) {
    if (gone(error)) return;
    document.querySelector("#panel .view").hidden = true;
    page.say(error.name === "NotAllowedError" ? "Allow the camera, so that it can read the code." : "There is no camera to read the code with.", true);
  }
}

// --------------------------------------------------------------- letting in

// Sends the vault's key and the vault. The passkey is asked for: having found
// the app open is not enough to let somebody in.
async function allow(page, call, there, code, request) {
  await page.vault.letIn(page.hex(call(OP.name, code, request).subarray(0, PHONE_LEN)));
  // The new one gets everything as it is now, and where they meet at the account, what it adds goes to
  // the same one.
  if (!there.settle && await page.sync() !== "shared") throw new Error("Could not reach your account. Try again in a moment.");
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
  const back = () => { page.stop(); others(page, session); };
  page.say("");
  page.show(`<h1>Finding one of your devices…</h1><p>The new one is let in through it.</p>${page.stage("listening")}
    <div class="actions"><button id="back" class="quiet" data-meanwhile>Cancel</button></div>`, { back });
  const again = () => invite(page.fresh(), session);
  const oops = (error) => { page.stop(); failed({ ...page, back: () => others(page, session) }, error, again); };
  try {
    const call = await page.module();
    const nonce = page.random(32);
    const code = page.concat(new Uint8Array([BY_THE_OTHER]), page.random(16), page.random(32), call(OP.bindNonce, nonce));
    const { device, place: there } = await openPlace(page, code, page.identityOf(await fromCode(code, "guest", 512)));
    page.over.throwIfAborted();
    page.show(`<h1>Point the new phone's camera here</h1>
      <p>Its browser opens, and both screens show a number. Both have to be on the same Wi-Fi as <b data-who></b>.</p>
      ${draw(call, page.concat(code, placed(device)), page)}
      <p class="note">For a computer, open <b class="whole"></b> there, choose “I already use another phone”, and hold this code up to its camera.</p>
      <div class="actions"><button id="send" class="quiet" data-meanwhile>Send a link instead</button><button id="back" class="quiet" data-meanwhile>Cancel</button></div>`, {
      // Whoever reads it on the way cannot use it: the numbers would differ.
      send: async () => page.say(await page.send(page.link()) ? "" : "Link copied. Open it on the new one within ten minutes."),
      back,
    });
    naming(page, device.name);
    document.querySelector("#panel .note b").textContent = page.address.replace(/^https?:\/\/|\/$/g, "");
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
      allow: async () => { await allow(page, call, there, code, request); finish(page, there, name); },
      deny: async () => { await there.leave("answer", "no").catch(() => {}); there.forget(); page.done("Not let in."); },
    });
    naming(page, name);
  } catch (error) { oops(error); }
}

// The new one makes its passkey, and says so.
function finish(page, there, name) {
  const done = (message) => { page.stop(); page.done(message); };
  page.say("");
  page.show(`<h1>Now finish on the new one</h1><p>It asks for a passkey there. Then it opens all your devices.</p>${page.stage("listening")}
    <div class="actions"><button id="done" data-meanwhile>Done</button></div>`, { done: () => done(`${name} is in. Finish there with a passkey.`) });
  there.hear("joined").then(async ({ lock, about }) => {
    await page.vault.meets(lock, about);
    done(`${name} is in.`);
  }).catch((error) => { if (!gone(error)) done(`${name} is in. Finish there with a passkey.`); });
}

// -------------------------------------------------------- who can open it

// `session` is that of the account server, if there is one.
export function others(page, session, message = "") {
  page.say(message);
  const list = page.vault.browsers(), canAdd = page.devices().length > 0;
  page.show(`<h1>Phones and computers</h1>
    <p>Each of these opens your devices, with a ${page.lock.name} of its own.</p>
    <div id="who"></div>
    ${canAdd ? "" : `<p class="note">Once you have a device, you can let another phone or computer in through it.</p>`}
    <div class="actions">${canAdd ? `<button id="add">Add a phone or computer</button>` : ""}
      ${session && list.length > 1 ? `<button id="lockOut" class="quiet">Lock out all the others</button>` : ""}
      <button id="done" ${canAdd ? `class="quiet"` : ""}>Done</button></div>`, {
    ...(canAdd ? { add: () => invite(page.fresh(), session) } : {}),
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
    <p>This cannot take back what they already hold. If one was stolen <b>unlocked</b>, reset your devices as well and set them up again.</p>
    <div class="actions"><button id="yes">Lock out ${list.length - 1 === 1 ? "the other one" : `the other ${list.length - 1}`}</button><button id="back" class="quiet">Back</button></div>`, {
    yes: async () => {
      if (await page.sync() !== "shared") throw new Error("Could not reach your account. Try again in a moment.");
      const backupCode = await page.vault.lockOthersOut();
      page.replace();
      page.backup(backupCode, () => page.tell(() => others(page, session, "Only this one is left.")));
    },
    back: () => others(page, session),
  });
}
