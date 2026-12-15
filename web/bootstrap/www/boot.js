// The Home Secure bootstrap page.
//
// This script owns what only a browser can do: the passkey, storage, the
// microphone and speaker, the WebTransport connection, and the frame the
// device's app runs in. Everything Home Secure itself defines (pairing
// codes, certificates, the request sent by sound, the session and its
// records) is in the WebAssembly module, written in Rust and shared with
// the device. See web/bootstrap/src/engine.rs for the operations.

const OP = {
  pairingCheck: 1, identity: 2, certificateHashes: 3, provision: 4, provisionHear: 5,
  identityCheck: 6, hello: 7, finish: 8, streamOpen: 9, streamSeal: 10, streamReceive: 11,
  streamEnd: 12, datagramSeal: 13, datagramOpen: 14, reset: 15,
};
const IDENTITY_KEY_LEN = 1184;
const DEVICE_REPLY_LEN = 2192;
const MAX_RECORD = 4096;

const $ = (id) => document.getElementById(id);
const utf8 = new TextEncoder();
const text = new TextDecoder();
const random = (n) => crypto.getRandomValues(new Uint8Array(n));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};
const u32 = (n) => new Uint8Array([n >>> 24, n >>> 16, n >>> 8, n]);
const u64 = (n) => concat(u32(Math.floor(n / 2 ** 32)), u32(n >>> 0));
const field = (bytes) => concat(new Uint8Array([bytes.length >> 8, bytes.length]), bytes);
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const base64 = {
  encode: (bytes) => btoa(String.fromCharCode(...bytes)),
  decode: (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0)),
};

// ---------------------------------------------------------------- module

let wasm;
async function loadModule() {
  const response = await fetch(new URL("hs_bootstrap.wasm", import.meta.url));
  const { instance } = await WebAssembly.instantiate(await response.arrayBuffer(), {});
  wasm = instance.exports;
}

// Runs one operation of the module. Throws if the module refuses it.
function call(op, ...parts) {
  const input = concat(...parts);
  // Ask for the space first: making it can grow the module's memory, which
  // replaces `memory.buffer`.
  const at = wasm.hs_input(input.length);
  new Uint8Array(wasm.memory.buffer, at, input.length).set(input);
  const length = wasm.hs_call(op);
  if (length < 0) throw new Error("refused");
  return new Uint8Array(wasm.memory.buffer, wasm.hs_output(), length).slice();
}

// ----------------------------------------------------------------- vault
//
// Everything the page keeps (the user's identity and the list of devices)
// is encrypted with a random vault key. That key is stored twice, wrapped
// two ways: under the passkey for everyday use, and under
// a backup code that is shown once, when the vault is made. Whoever has the
// stored vault and either of those can open it. Nobody else can, and that
// includes the user who has lost both.

const VAULT = "home-secure/vault/v1";
const vaultAad = utf8.encode(VAULT);
const backupAad = utf8.encode(`${VAULT}/backup`);

// Backup codes: 160 random bits as 32 characters, in groups of four. The
// alphabet leaves out the letters that look like digits.
const CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_BYTES = 20;
const backupCode = {
  format(bytes) {
    let bits = 0n;
    for (const byte of bytes) bits = (bits << 8n) | BigInt(byte);
    let out = "";
    for (let i = CODE_BYTES * 8 / 5 - 1; i >= 0; i--) {
      out += CODE_ALPHABET[Number((bits >> BigInt(5 * i)) & 31n)];
    }
    return out.match(/.{4}/g).join("-");
  },
  parse(typed) {
    const cleaned = typed.toUpperCase().replace(/[IL]/g, "1").replace(/O/g, "0").replace(/[^0-9A-Z]/g, "");
    if (cleaned.length !== CODE_BYTES * 8 / 5 || /[^0-9A-HJKMNP-TV-Z]/.test(cleaned)) {
      throw new Error("A backup code is 32 letters and digits");
    }
    let bits = 0n;
    for (const character of cleaned) bits = (bits << 5n) | BigInt(CODE_ALPHABET.indexOf(character));
    const bytes = new Uint8Array(CODE_BYTES);
    for (let i = CODE_BYTES - 1; i >= 0; i--) { bytes[i] = Number(bits & 255n); bits >>= 8n; }
    return bytes;
  },
};

// Said when a passkey cannot do the one thing the vault needs of it.
const NO_KEYS = "That passkey cannot protect stored data. Use the one built into this phone or computer.";

const vault = {
  key: null,
  data: null,
  header: null,
  // A backup file that has been chosen but not yet opened.
  imported: null,
  record() { return this.imported || JSON.parse(localStorage.getItem(VAULT) || "null"); },

  // Only ever from a secret with all its randomness already in it: a
  // passkey's output or a backup code. Nothing a person chose.
  async keyFromSecret(secret, salt, info = vaultAad) {
    const raw = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info }, raw,
      { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  },

  async seal(key, plain, additionalData) {
    const iv = random(12);
    const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, plain);
    return { iv: base64.encode(iv), data: base64.encode(new Uint8Array(sealed)) };
  },

  async open(key, sealed, additionalData) {
    return new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64.decode(sealed.iv), additionalData }, key, base64.decode(sealed.data)));
  },

  // Asks the passkey for its PRF output for this vault's salt.
  async prf(credential, salt) {
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: random(32),
        allowCredentials: [{ type: "public-key", id: credential }],
        userVerification: "required",
        extensions: { prf: { eval: { first: salt } } },
      },
    });
    const output = assertion.getClientExtensionResults().prf?.results?.first;
    if (!output) throw new Error(NO_KEYS);
    return new Uint8Array(output);
  },

  // The everyday lock: a passkey. Returns what to store about it and the
  // key it yields.
  async newPasskey() {
    const salt = random(32);
    const created = await navigator.credentials.create({
      publicKey: {
        rp: { name: "Home Secure" },
        user: { id: random(16), name: "home-secure", displayName: "Home Secure" },
        challenge: random(32),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
        authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
        extensions: { prf: { eval: { first: salt } } },
      },
    });
    const prf = created.getClientExtensionResults().prf;
    if (!prf?.enabled && !prf?.results) throw new Error(NO_KEYS);
    const credential = new Uint8Array(created.rawId);
    const output = prf.results?.first ? new Uint8Array(prf.results.first) : await this.prf(credential, salt);
    return {
      about: { kind: "passkey", credential: base64.encode(credential), salt: base64.encode(salt) },
      key: await this.keyFromSecret(output, salt),
    };
  },

  // Locks the vault's contents under a fresh vault key, wraps that key
  // under `lock` and under a new backup code, and stores the result.
  // Returns the backup code. It is not kept anywhere: show it to the user.
  async lockWith(lock) {
    const vaultKey = random(32);
    const code = random(CODE_BYTES);
    const backupSalt = random(32);
    const backupKey = await this.keyFromSecret(code, backupSalt, backupAad);
    this.header = {
      ...lock.about,
      wrapped: await this.seal(lock.key, vaultKey, vaultAad),
      backup: { salt: base64.encode(backupSalt), ...(await this.seal(backupKey, vaultKey, backupAad)) },
    };
    this.key = await crypto.subtle.importKey("raw", vaultKey, "AES-GCM", false, ["encrypt", "decrypt"]);
    vaultKey.fill(0);
    await this.save();
    const shown = backupCode.format(code);
    code.fill(0);
    return shown;
  },

  // A new vault, with a new identity for the user.
  create(lock) {
    this.data = { identity: base64.encode(random(64)), devices: [] };
    return this.lockWith(lock);
  },

  async openWith(wrappingKey, wrapped, additionalData) {
    const record = this.record();
    const vaultKey = await this.open(wrappingKey, wrapped, additionalData);
    this.key = await crypto.subtle.importKey("raw", vaultKey, "AES-GCM", false, ["encrypt", "decrypt"]);
    vaultKey.fill(0);
    this.data = JSON.parse(text.decode(await this.open(this.key, record, vaultAad)));
    const { iv, data, ...header } = record;
    this.header = header;
  },

  async unlock() {
    const record = this.record();
    const salt = base64.decode(record.salt);
    const key = await this.keyFromSecret(await this.prf(base64.decode(record.credential), salt), salt);
    await this.openWith(key, record.wrapped, vaultAad).catch(() => { throw new Error("That did not unlock the vault"); });
  },

  // The way back in without the passkey.
  async unlockWithBackupCode(typed) {
    const record = this.record();
    if (!record) throw new Error("There is nothing here to unlock");
    const key = await this.keyFromSecret(backupCode.parse(typed), base64.decode(record.backup.salt), backupAad);
    await this.openWith(key, record.backup, backupAad).catch(() => { throw new Error("That is not this vault's backup code"); });
  },

  // Takes a backup file. Nothing is stored until it has been opened.
  importFile(contents) {
    let record;
    try { record = JSON.parse(contents); } catch { record = null; }
    if (!record?.backup?.salt || !record.wrapped || !record.iv || !record.data) {
      throw new Error("That is not a Home Secure backup file");
    }
    this.imported = record;
  },

  // What a backup file holds: the stored vault, as encrypted as it is here.
  exportFile() { return localStorage.getItem(VAULT); },

  async save() {
    localStorage.setItem(VAULT, JSON.stringify({ ...this.header, ...(await this.seal(this.key, utf8.encode(JSON.stringify(this.data)), vaultAad)) }));
    this.imported = null;
  },

  identity() { return base64.decode(this.data.identity); },
};

// ----------------------------------------------------------------- sound
//
// Plays the request and listens for the answer. The request is a short
// piece of music: its hi-hat is the data and the rest is for the people in
// the room. `makeRequest` gives the samples and how many of them the hi-hat
// lasts; the device may answer as soon as that is over, while the last
// chord is still ringing. `heard` is given 16-bit samples as they arrive
// and returns the device's status once it has one.

const pcmBytes = (samples) => new Uint8Array(samples.buffer, samples.byteOffset, samples.byteLength);

const LISTENER = `registerProcessor("listener", class extends AudioWorkletProcessor {
  process(inputs) { if (inputs[0][0]) this.port.postMessage(inputs[0][0].slice()); return true; }
});`;

async function overTheAir(makeRequest, heard, progress) {
  const context = new AudioContext();
  const rate = context.sampleRate;
  progress("microphone");
  let played = Promise.resolve();
  const microphone = await navigator.mediaDevices.getUserMedia({
    // The browser's voice processing would destroy the signal.
    audio: { echoCancellation: false, noiseSuppression: false, autoGainControl: false, channelCount: 1 },
  });
  try {
    await context.audioWorklet.addModule(URL.createObjectURL(new Blob([LISTENER], { type: "text/javascript" })));
    const listener = new AudioWorkletNode(context, "listener");
    context.createMediaStreamSource(microphone).connect(listener);

    const { samples: request, hiHat } = makeRequest(rate);
    const buffer = context.createBuffer(1, request.length, rate);
    buffer.getChannelData(0).set(Float32Array.from(request, (s) => s / 32768));
    const speaker = context.createBufferSource();
    speaker.buffer = buffer;
    speaker.connect(context.destination);
    // Asking for the microphone can outlast the tap that started this, and
    // a browser may then hold the sound back. Better to say so than to
    // play nothing and wait.
    if (context.state !== "running") await context.resume().catch(() => {});
    if (context.state !== "running") throw new Error("This browser held the sound back. Tap Send again.");
    played = new Promise((resolve) => { speaker.onended = resolve; });
    progress("sending", hiHat / rate);

    return await new Promise((resolve, reject) => {
      const listening = setTimeout(() => progress("listening"), hiHat / rate * 1000);
      const giveUp = setTimeout(() => reject(new Error("The device did not answer")),
        request.length / rate * 1000 + 30000);
      listener.port.onmessage = ({ data }) => {
        const status = heard(Int16Array.from(data, (s) => Math.max(-1, Math.min(1, s)) * 32767));
        if (status) { clearTimeout(listening); clearTimeout(giveUp); resolve(status); }
      };
      speaker.start();
    });
  } finally {
    microphone.getTracks().forEach((track) => track.stop());
    // An answer can come before the piece is over. Let it finish: music
    // that stops dead is worse than music that takes two more seconds.
    played.then(() => context.close());
  }
}

// For development and tests: a simulated room reached over HTTP stands in
// for the speaker and microphone. The request is sealed either way.
async function throughSimulatedRoom(room, makeRequest, heard, progress) {
  const rate = 48000;
  progress("sending");
  const response = await fetch(`${room}/audio?rate=${rate}`, { method: "POST", body: pcmBytes(makeRequest(rate).samples) });
  const bytes = new Uint8Array(await response.arrayBuffer());
  const status = heard(new Int16Array(bytes.buffer, 0, bytes.length >> 1));
  if (!status) throw new Error("The device did not answer");
  return status;
}

const STATUS = ["joined", "The device could not find that network", "The network refused the password",
  "The device joined the network but got no address", "This device already belongs to someone else"];

async function provision(pairing, network, password, name, progress) {
  if (!network || utf8.encode(network).length > 32) throw new Error("Enter the network's name (up to 32 characters)");
  if (password && (password.length < 8 || password.length > 63)) throw new Error("Wi-Fi passwords are 8 to 63 characters");
  if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(name)) throw new Error("Name the device with letters, digits and hyphens");
  const makeRequest = (rate) => {
    const bytes = call(OP.provision, u32(rate), u64(Math.floor(Date.now() / 1000)), random(32),
      vault.identity(), field(utf8.encode(pairing)), field(utf8.encode(network)),
      field(utf8.encode(password)), field(utf8.encode(name)));
    // How many samples the hi-hat lasts, then the samples.
    const hiHat = new DataView(bytes.buffer, bytes.byteOffset).getUint32(0);
    return { samples: new Int16Array(bytes.slice(4).buffer), hiHat };
  };
  const heard = (samples) => {
    const status = call(OP.provisionHear, pcmBytes(samples));
    return status.length ? status : null;
  };
  const room = new URLSearchParams(location.search).get("room");
  const status = await (room ? throughSimulatedRoom(room, makeRequest, heard, progress) : overTheAir(makeRequest, heard, progress));
  if (status[0] !== 0) throw new Error(STATUS[status[0]] || "The device refused");
  return { pairing, name, ipv4: Array.from(status.slice(1, 5)).join("."), port: (status[5] << 8) | status[6] };
}

// ------------------------------------------------------------ connection

async function readExactly(reader, length) {
  const out = new Uint8Array(length);
  let at = 0;
  while (at < length) {
    const { value, done } = await reader.read();
    if (done) throw new Error("The connection closed early");
    if (at + value.length > length) throw new Error("More than expected");
    out.set(value, at);
    at += value.length;
  }
  return out;
}

// Opens a WebTransport session to whichever of the device's addresses
// answers first, with the device's certificate pinned by hash.
async function reach(device) {
  const hashes = call(OP.certificateHashes, u64(Math.floor(Date.now() / 1000)), utf8.encode(device.pairing));
  const serverCertificateHashes = [0, 32, 64].map((at) => ({ algorithm: "sha-256", value: hashes.slice(at, at + 32) }));
  const urls = [`https://${device.name}.local:${device.port}/`, `https://${device.ipv4}:${device.port}/`];
  const attempts = urls.map((url) => new WebTransport(url, { serverCertificateHashes }));
  const winner = await Promise.any(attempts.map((attempt) => attempt.ready.then(() => attempt)));
  for (const attempt of attempts) {
    if (attempt !== winner) { attempt.ready.catch(() => {}); try { attempt.close(); } catch {} }
  }
  return winner;
}

async function connect(device, onEvent) {
  const transport = await reach(device);
  const pairing = utf8.encode(device.pairing);

  // The device's identity key: fetched once, checked against the pairing
  // code's fingerprint, then kept.
  if (!device.key) {
    const stream = await transport.createBidirectionalStream();
    const writer = stream.writable.getWriter();
    await writer.write(new Uint8Array([2]));
    await writer.close();
    const key = await readExactly(stream.readable.getReader(), IDENTITY_KEY_LEN);
    call(OP.identityCheck, key, pairing);
    device.key = base64.encode(key);
    await vault.save();
  }

  // The handshake. After it, the device knows who this is and this page
  // knows the device is the one whose QR code was scanned.
  const stream = await transport.createBidirectionalStream();
  const writer = stream.writable.getWriter();
  const reader = stream.readable.getReader();
  await writer.write(concat(new Uint8Array([0]), call(OP.hello, random(32), vault.identity(), base64.decode(device.key))));
  await writer.write(call(OP.finish, await readExactly(reader, DEVICE_REPLY_LEN)));
  await writer.close();
  // The device closes its side once it has checked the finish.
  if (!(await reader.read()).done) throw new Error("Unexpected data after the handshake");

  // Events from the device arrive as datagrams.
  (async () => {
    const datagrams = transport.datagrams.readable.getReader();
    for (;;) {
      const { value, done } = await datagrams.read();
      if (done) return;
      try { onEvent(call(OP.datagramOpen, value)); } catch { /* not ours, or a repeat */ }
    }
  })().catch(() => {});

  const datagramWriter = transport.datagrams.writable.getWriter();
  return {
    closed: transport.closed,
    close: () => { call(OP.reset); transport.close(); },
    sendDatagram: (content) => datagramWriter.write(call(OP.datagramSeal, content)),

    // One request, one response, on a stream of its own.
    async request(content) {
      const stream = await transport.createBidirectionalStream();
      const opened = call(OP.streamOpen);
      const handle = opened.slice(0, 4);
      const writer = stream.writable.getWriter();
      const parts = [opened.slice(4)];
      for (let at = 0; at === 0 || at < content.length; at += MAX_RECORD) {
        const last = at + MAX_RECORD >= content.length;
        parts.push(call(OP.streamSeal, handle, new Uint8Array([last ? 1 : 0]), content.slice(at, at + MAX_RECORD)));
      }
      await writer.write(concat(...parts));
      await writer.close();

      const reader = stream.readable.getReader();
      const response = [];
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        const records = call(OP.streamReceive, handle, value);
        for (let at = 0; at < records.length;) {
          const length = new DataView(records.buffer, at + 1, 4).getUint32(0);
          response.push(records.slice(at + 5, at + 5 + length));
          at += 5 + length;
        }
      }
      // Throws if the device's final record never came: the response was
      // cut short by someone in between.
      call(OP.streamEnd, handle);
      return concat(...response);
    },
  };
}

// ------------------------------------------------------- the device's app
//
// The device says which app it serves (by hash). The app is fetched from
// the device once, checked against the hash, kept, and run in a sandboxed
// frame whose only way out is to send requests through this page.

const counters = { appDownloads: 0 };

async function cachedApp(hash) {
  try {
    const hit = await (await caches.open("home-secure-apps")).match(`/app/${hash}`);
    return hit ? new Uint8Array(await hit.arrayBuffer()) : null;
  } catch { return null; }
}

async function deviceApp(connection) {
  const info = await connection.request(new Uint8Array([1]));
  if (info[0] !== 0) throw new Error("The device refused");
  const hash = hex(info.slice(6, 38));
  let app = await cachedApp(hash);
  if (!app) {
    const response = await connection.request(new Uint8Array([2]));
    if (response[0] !== 0) throw new Error("The device refused");
    app = response.slice(1);
    counters.appDownloads += 1;
    if (hex(new Uint8Array(await crypto.subtle.digest("SHA-256", app))) !== hash) {
      throw new Error("The device's app does not match what it announced");
    }
    try { await (await caches.open("home-secure-apps")).put(`/app/${hash}`, new Response(app)); } catch {}
  }
  return { html: text.decode(app), name: text.decode(info.slice(38)) };
}

async function open(device) {
  say(`Connecting to ${device.name}…`);
  const frame = $("app");
  const toApp = (message) => frame.contentWindow?.postMessage({ homeSecure: 1, ...message }, "*");
  const connection = await connect(device, (event) => toApp({ event }));
  const { html, name } = await deviceApp(connection);

  addEventListener("message", async (e) => {
    if (e.source !== frame.contentWindow || e.data?.homeSecure !== 1 || !e.data.id) return;
    try {
      toApp({ id: e.data.id, response: await connection.request(new Uint8Array(e.data.request)) });
    } catch (error) {
      toApp({ id: e.data.id, error: String(error.message || error) });
    }
  });
  frame.addEventListener("load", () => toApp({ name: name || device.name }), { once: true });
  frame.srcdoc = html;
  frame.hidden = false;
  $("shell").hidden = true;
  connection.closed.catch(() => {}).finally(() => {
    frame.hidden = true;
    $("shell").hidden = false;
    devices(`Lost the connection to ${device.name}.`);
  });
}

// -------------------------------------------------------------------- UI
//
// One screen at a time: a heading, a sentence, what is asked for, and the
// action at the bottom. Setting up for the first time is three of them
// (lock, backup code, connect), counted off by the bars at the top.

function say(message, isError = false) {
  $("status").textContent = message;
  $("status").classList.toggle("error", isError);
}

// A field for something secret, with a way to see what was typed.
const secret = (id, autocomplete) => `<div class="field">
  <input id="${id}" type="password" autocomplete="${autocomplete}" autocapitalize="none" spellcheck="false">
  <button type="button" data-reveal>Show</button></div>`;

// Sound in the air: rings leaving the middle while the request plays and
// the outer ring fills, rings coming back while the device answers, a tick
// when it has. At rest it is the mark on the screens that open and close the
// flow. The drawing is in the page's style sheet.
const stage = (phase) => `<div class="stage" id="stage" data-phase="${phase}"><svg viewBox="0 0 200 200" aria-hidden="true">
  <circle class="ring" cx="100" cy="100" r="38"/><circle class="ring" cx="100" cy="100" r="38"/><circle class="ring" cx="100" cy="100" r="38"/>
  <circle class="track" cx="100" cy="100" r="60"/><circle class="played" cx="100" cy="100" r="60"/>
  <circle class="middle" cx="100" cy="100" r="38"/><path class="tick" d="M83 101l12 12 23-25"/></svg></div>`;

// Shows a screen. `handlers` are its buttons, by id; `step` is which of the
// three steps of setting up it is, if it is one.
function show(html, handlers = {}, step = 0) {
  const screen = document.createElement("section");
  screen.className = "step";
  screen.innerHTML = html;
  // The message sits just above the actions, where the eye is when they
  // are used. It is one element, moved from screen to screen.
  screen.insertBefore($("status"), screen.querySelector(".actions"));
  $("panel").replaceChildren(screen);
  $("steps").hidden = !step;
  [...$("steps").children].forEach((bar, i) => bar.classList.toggle("done", i < step));

  for (const [id, handler] of Object.entries(handlers)) {
    $(id).addEventListener("click", async (event) => {
      event.preventDefault();
      // One thing at a time: nothing else can be pressed until this is done.
      const buttons = [...screen.querySelectorAll("button")];
      buttons.forEach((button) => { button.disabled = true; });
      try { await handler(); } catch (error) { say(String(error.message || error), true); }
      buttons.forEach((button) => { button.disabled = false; });
    });
  }
  for (const reveal of screen.querySelectorAll("[data-reveal]")) {
    reveal.addEventListener("click", () => {
      const input = reveal.previousElementSibling;
      input.type = input.type === "password" ? "text" : "password";
      reveal.textContent = input.type === "password" ? "Show" : "Hide";
    });
  }
  // Enter in a field does what the main button does.
  screen.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && event.target.matches("input:not([type=checkbox])")) {
      screen.querySelector(".actions button:not([hidden])")?.click();
    }
  });
}

// Making the lock, for a new vault or one just recovered. It is a passkey
// and nothing else: a lock a person makes up is the weakest thing that
// could stand between a thief and a home. `more` is further buttons.
function chooseLock(title, text, lockVault, after, step, more = "", moreHandlers = {}) {
  show(`<h1>${title}</h1><p>${text} A passkey locks them with your face, fingerprint or screen lock.</p>
    ${stage("still")}
    <div class="actions"><button id="passkey">Create a passkey</button>${more}</div>`, {
    passkey: async () => backup(await lockVault(await vault.newPasskey()), after, step && step + 1),
    ...moreHandlers,
  }, step);
}

function lock(pairing) {
  const adding = pairing && !vault.record();
  const after = () => (pairing && !vault.data.devices.some((d) => d.pairing === pairing) ? add(pairing, adding ? 3 : 0) : devices());
  const record = vault.record();
  if (!record) {
    return chooseLock("Keep your keys on this phone", "Your devices and your identity stay in this browser, encrypted.",
      (lock) => vault.create(lock), after, pairing ? 1 : 0,
      `<button id="restore" class="quiet">Restore from a backup</button>`, { restore: () => recover(after, true) });
  }
  // A vault from before passphrases were dropped opens with its backup
  // code, and gets a passkey then.
  if (record.kind !== "passkey") return recover(after, false, "This vault was locked with a passphrase, which is no longer supported.");
  show(`<h1>Welcome back</h1><p>Unlock to reach your devices.</p>
    ${stage("still")}
    <div class="actions">
      <button id="unlock">Unlock with passkey</button>
      <button id="useBackup" class="quiet">Use backup code</button>
    </div>`, {
    unlock: async () => { await vault.unlock(); after(); },
    useBackup: () => recover(after, false),
  });
}

function saveBackupFile() {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([vault.exportFile()], { type: "application/json" }));
  link.download = "home-secure-backup.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

// Shows a new backup code. There is no way on without saying it is saved.
function backup(code, after, step = 0) {
  say("");
  show(`<h1>Save your backup code</h1>
    <p>It is the only way back in if you lose your passkey. It will not be shown again.</p>
    <output id="backupCode" class="code"></output>
    <div class="pair"><button id="copy">Copy code</button><button id="download">Save backup file</button></div>
    <p class="note">The backup file holds your devices and identity, still encrypted. With the file and the code
      you can set up a new phone, so keep them in different places.</p>
    <label class="check"><input type="checkbox" id="savedCode"> I have saved the backup code</label>
    <div class="actions"><button id="saved">Continue</button></div>`, {
    copy: async () => { await navigator.clipboard.writeText(code); say("Copied."); },
    download: saveBackupFile,
    saved: () => {
      if (!$("savedCode").checked) throw new Error("Save the backup code first, then tick the box");
      say("");
      after();
    },
  }, step);
  // Two lines of four groups. The hyphen between them is still there for
  // whoever selects and copies the code; it is only not drawn.
  const groups = code.split("-");
  const half = Math.ceil(groups.length / 2);
  const line = (part) => document.createTextNode(part.join("-"));
  const join = Object.assign(document.createElement("span"), { className: "gone", textContent: "-" });
  $("backupCode").replaceChildren(line(groups.slice(0, half)), join, document.createElement("br"), line(groups.slice(half)));
}

// Getting back in with the backup code: into the vault stored here, or
// into one from a backup file. Either way the vault then gets a new lock
// and a new backup code, and the old ones stop working here.
function recover(after, fromFile, why = "") {
  say("");
  show(`<h1>${fromFile ? "Restore from a backup" : "Use your backup code"}</h1>
    <p>${why} ${fromFile ? "Choose the backup file you saved, and enter the backup code that goes with it."
      : "Enter the backup code you saved when you set up."}</p>
    ${fromFile ? `<label for="backupFile">Backup file</label><input id="backupFile" type="file" accept="application/json,.json">` : ""}
    <label for="code">Backup code</label>
    <input id="code" autocomplete="off" autocapitalize="characters" spellcheck="false">
    <div class="actions"><button id="recover">Unlock</button></div>`, {
    recover: async () => {
      if (fromFile) {
        const file = $("backupFile").files[0];
        if (!file) throw new Error("Choose the backup file");
        vault.importFile(await file.text());
      }
      await vault.unlockWithBackupCode($("code").value);
      say("");
      chooseLock("Choose a new lock", "You will get a new backup code. The old one stops working on this phone.",
        (lock) => vault.lockWith(lock), after, 0);
    },
  });
}

const IN_THE_AIR = {
  sending: ["Sending your Wi-Fi details", "Keep the phone close while the music plays."],
  listening: ["Listening for your device", "It answers with a few beats of its own."],
  done: ["Connected", ""],
};

function add(pairing, step = 0) {
  say("");
  show(`<div id="asking">
      <h1>Connect your device</h1>
      <p>Turn the volume up and hold this phone close to it. Your Wi-Fi details travel inside a short piece of music, sealed so that only this device can read them.</p>
      <label for="network">Wi-Fi network</label><input id="network" autocomplete="off" autocapitalize="none" spellcheck="false">
      <label for="password">Wi-Fi password</label>${secret("password", "off")}
      <label for="name">Name for the device</label>
      <input id="name" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="greenhouse-1">
    </div>
    <div id="air" hidden><h1 id="airTitle"></h1><p id="airText"></p>${stage("sending")}</div>
    <div class="actions"><button id="send">Send by sound</button></div>`, {
    send: async () => {
      say("");
      const name = $("name").value.trim().toLowerCase();
      const inTheAir = (phase, seconds = 0) => {
        if (phase === "microphone") {
          return say("If asked, allow the microphone. The phone needs it to hear your device answer.");
        }
        say("");
        $("asking").hidden = $("send").hidden = true;
        $("air").hidden = false;
        $("stage").dataset.phase = phase;
        if (phase === "sending") $("stage").style.setProperty("--seconds", `${Math.max(seconds, 0.4)}s`);
        [$("airTitle").textContent, $("airText").textContent] = IN_THE_AIR[phase];
        if (phase === "done") $("airText").textContent = `${name} is on your network.`;
      };
      try {
        const device = await provision(pairing, $("network").value, $("password").value, name, inTheAir);
        inTheAir("done");
        vault.data.devices.push(device);
        await vault.save();
        // Long enough to see that it worked.
        await new Promise((resolve) => setTimeout(resolve, 900));
        await open(device);
      } catch (error) {
        // Back to the form, as it was, with what went wrong.
        $("air").hidden = true;
        $("asking").hidden = $("send").hidden = false;
        throw error;
      }
    },
  }, step);
}

function devices(message = "") {
  say(message);
  const list = vault.data.devices;
  if (!list.length) {
    return show(`<h1>No devices yet</h1><p>Scan the QR code on a device with this phone's camera to add it.</p>${stage("still")}`);
  }
  show(`<h1>Your devices</h1>
    <ul class="devices">${list.map((_, i) => `<li><button id="device${i}"></button></li>`).join("")}</ul>
    <div class="actions"><button id="download" class="quiet">Save backup file</button></div>`, {
    ...Object.fromEntries(list.map((d, i) => [`device${i}`, () => open(d)])),
    download: saveBackupFile,
  });
  list.forEach((d, i) => { $(`device${i}`).textContent = d.name; });
  if (list.length === 1 && !message) open(list[0]).catch((error) => say(String(error.message || error), true));
}

// What this browser lacks, in a sentence, or nothing. There is no lesser
// mode for a browser that cannot do it all.
async function unsupported() {
  if (!("WebTransport" in window)) return "This one cannot open the kind of connection devices need.";
  if (!window.PublicKeyCredential) return "This one has no passkeys.";
  const can = await PublicKeyCredential.getClientCapabilities?.().catch(() => null);
  if (can && can["extension:prf"] === false) return "This one's passkeys cannot protect stored data.";
  return "";
}

async function boot() {
  await loadModule();
  // The pairing code arrives in the URL fragment, which is never sent to
  // the server. It is a secret: take it out of the address bar and history.
  let pairing = location.hash.slice(1);
  if (pairing) {
    history.replaceState(null, "", location.pathname + location.search);
    try { call(OP.pairingCheck, utf8.encode(pairing)); } catch { pairing = ""; say("That is not a Home Secure code.", true); }
  }
  const missing = await unsupported();
  if (missing) {
    return show(`<h1>This browser can't be used</h1>
      <p>Home Secure only runs where it can connect to your devices securely and keep your keys safe. ${missing}</p>
      <p>The current Chrome on Android and Safari on an up-to-date iPhone both can.</p>${stage("still")}`);
  }
  lock(pairing);
}

// For tests.
window.homeSecure = { counters };
boot().catch((error) => say(String(error.message || error), true));
