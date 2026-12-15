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
// two ways: under the passkey (or a passphrase) for everyday use, and under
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

const vault = {
  key: null,
  data: null,
  header: null,
  // A backup file that has been chosen but not yet opened.
  imported: null,
  record() { return this.imported || JSON.parse(localStorage.getItem(VAULT) || "null"); },

  async keyFromSecret(secret, salt, slow, info = vaultAad) {
    const raw = await crypto.subtle.importKey("raw", secret, slow ? "PBKDF2" : "HKDF", false, ["deriveKey"]);
    const how = slow
      ? { name: "PBKDF2", hash: "SHA-256", salt, iterations: 600000 }
      : { name: "HKDF", hash: "SHA-256", salt, info };
    return crypto.subtle.deriveKey(how, raw, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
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
    if (!output) throw new Error("This passkey cannot derive keys");
    return new Uint8Array(output);
  },

  // The two everyday locks. Each returns what to store about the lock and
  // the key it yields.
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
    if (!prf?.enabled && !prf?.results) throw new Error("This passkey cannot derive keys");
    const credential = new Uint8Array(created.rawId);
    const output = prf.results?.first ? new Uint8Array(prf.results.first) : await this.prf(credential, salt);
    return {
      about: { kind: "passkey", credential: base64.encode(credential), salt: base64.encode(salt) },
      key: await this.keyFromSecret(output, salt, false),
    };
  },

  async newPassphrase(passphrase) {
    if (passphrase.length < 8) throw new Error("Use at least 8 characters");
    const salt = random(32);
    return {
      about: { kind: "passphrase", salt: base64.encode(salt) },
      key: await this.keyFromSecret(utf8.encode(passphrase), salt, true),
    };
  },

  // Locks the vault's contents under a fresh vault key, wraps that key
  // under `lock` and under a new backup code, and stores the result.
  // Returns the backup code. It is not kept anywhere: show it to the user.
  async lockWith(lock) {
    const vaultKey = random(32);
    const code = random(CODE_BYTES);
    const backupSalt = random(32);
    const backupKey = await this.keyFromSecret(code, backupSalt, false, backupAad);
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

  async unlock(passphrase) {
    const record = this.record();
    const salt = base64.decode(record.salt);
    const key = record.kind === "passkey"
      ? await this.keyFromSecret(await this.prf(base64.decode(record.credential), salt), salt, false)
      : await this.keyFromSecret(utf8.encode(passphrase), salt, true);
    await this.openWith(key, record.wrapped, vaultAad).catch(() => { throw new Error("That did not unlock the vault"); });
  },

  // The way back in without the passkey or passphrase.
  async unlockWithBackupCode(typed) {
    const record = this.record();
    if (!record) throw new Error("There is nothing here to unlock");
    const key = await this.keyFromSecret(backupCode.parse(typed), base64.decode(record.backup.salt), false, backupAad);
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
// Says the request and listens for the answer. `heard` is given 16-bit
// samples as they arrive and returns the device's status once it has one.

const pcmBytes = (samples) => new Uint8Array(samples.buffer, samples.byteOffset, samples.byteLength);

const LISTENER = `registerProcessor("listener", class extends AudioWorkletProcessor {
  process(inputs) { if (inputs[0][0]) this.port.postMessage(inputs[0][0].slice()); return true; }
});`;

async function overTheAir(makeRequest, heard, progress) {
  const context = new AudioContext();
  const rate = context.sampleRate;
  const microphone = await navigator.mediaDevices.getUserMedia({
    // The browser's voice processing would destroy the signal.
    audio: { echoCancellation: false, noiseSuppression: false, autoGainControl: false, channelCount: 1 },
  });
  try {
    await context.audioWorklet.addModule(URL.createObjectURL(new Blob([LISTENER], { type: "text/javascript" })));
    const listener = new AudioWorkletNode(context, "listener");
    context.createMediaStreamSource(microphone).connect(listener);

    const request = makeRequest(rate);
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
    speaker.onended = () => progress("Sent. Listening for the device's answer.");

    return await new Promise((resolve, reject) => {
      const giveUp = setTimeout(() => reject(new Error("The device did not answer")),
        request.length / rate * 1000 + 30000);
      listener.port.onmessage = ({ data }) => {
        const status = heard(Int16Array.from(data, (s) => Math.max(-1, Math.min(1, s)) * 32767));
        if (status) { clearTimeout(giveUp); resolve(status); }
      };
      speaker.start();
    });
  } finally {
    microphone.getTracks().forEach((track) => track.stop());
    await context.close();
  }
}

// For development and tests: a simulated room reached over HTTP stands in
// for the speaker and microphone. The request is sealed either way.
async function throughSimulatedRoom(room, makeRequest, heard) {
  const rate = 48000;
  const response = await fetch(`${room}/audio?rate=${rate}`, { method: "POST", body: pcmBytes(makeRequest(rate)) });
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
    return new Int16Array(bytes.buffer, 0, bytes.length >> 1);
  };
  const heard = (samples) => {
    const status = call(OP.provisionHear, pcmBytes(samples));
    return status.length ? status : null;
  };
  const room = new URLSearchParams(location.search).get("room");
  const status = await (room ? throughSimulatedRoom(room, makeRequest, heard) : overTheAir(makeRequest, heard, progress));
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

function say(message, isError = false) {
  $("status").textContent = message;
  $("status").classList.toggle("error", isError);
}

function show(html, handlers = {}) {
  $("panel").innerHTML = html;
  for (const [id, handler] of Object.entries(handlers)) {
    $(id).addEventListener("click", async (event) => {
      event.preventDefault();
      try { await handler(); } catch (error) { say(String(error.message || error), true); }
    });
  }
}

const NEW_LOCK = `<button id="passkey">Create a passkey</button>
  <label for="passphrase">Or a passphrase</label><input id="passphrase" type="password" autocomplete="new-password">
  <button id="usePassphrase">Use passphrase</button>`;

// The buttons of NEW_LOCK: make the lock, lock the vault with it (new, or
// the one just recovered), and show the backup code that results.
const newLockHandlers = (lockVault, after) => ({
  passkey: async () => backup(await lockVault(await vault.newPasskey()), after),
  usePassphrase: async () => backup(await lockVault(await vault.newPassphrase($("passphrase").value)), after),
});

function lock(pairing) {
  const after = () => (pairing && !vault.data.devices.some((d) => d.pairing === pairing) ? add(pairing) : devices());
  const record = vault.record();
  if (record?.kind === "passkey") {
    show(`<button id="unlock">Unlock with passkey</button><button id="useBackup">Use backup code</button>`, {
      unlock: async () => { await vault.unlock(); after(); },
      useBackup: () => recover(after, false),
    });
  } else if (record) {
    show(`<label for="passphrase">Passphrase</label><input id="passphrase" type="password" autocomplete="current-password">
          <button id="unlock">Unlock</button><button id="useBackup">Use backup code</button>`, {
      unlock: async () => { await vault.unlock($("passphrase").value); after(); },
      useBackup: () => recover(after, false),
    });
  } else {
    show(`<p>Your devices and your identity are kept on this browser, encrypted. Choose how to lock them.</p>
          ${NEW_LOCK}<p>Set up before?</p><button id="restore">Restore from a backup</button>`, {
      ...newLockHandlers((lock) => vault.create(lock), after),
      restore: () => recover(after, true),
    });
  }
}

function saveBackupFile() {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([vault.exportFile()], { type: "application/json" }));
  link.download = "home-secure-backup.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

// Shows a new backup code. There is no way on without saying it is saved.
function backup(code, after) {
  say("");
  show(`<p><strong>Save your backup code.</strong> It is the only way back in if you lose your passkey or
        forget your passphrase, and it will not be shown again. Write it down or put it in a password manager.</p>
        <p><output id="backupCode" style="font: 1.1rem/1.6 ui-monospace, monospace; user-select: all"></output></p>
        <p>A backup file holds your devices and identity, still encrypted. With the file and the code you can
        set up a new phone. Keep them in different places, and save a new file after adding a device.</p>
        <button id="download">Save backup file</button>
        <label><input type="checkbox" id="savedCode" style="width: auto"> I have saved the backup code</label>
        <button id="saved">Continue</button>`, {
    download: saveBackupFile,
    saved: () => {
      if (!$("savedCode").checked) throw new Error("Save the backup code first, then tick the box");
      after();
    },
  });
  $("backupCode").textContent = code;
}

// Getting back in with the backup code: into the vault stored here, or
// into one from a backup file. Either way the vault then gets a new lock
// and a new backup code, and the old ones stop working here.
function recover(after, fromFile) {
  say("");
  show(`${fromFile ? `<label for="backupFile">Backup file</label><input id="backupFile" type="file" accept="application/json,.json">` : ""}
        <label for="code">Backup code</label>
        <input id="code" autocomplete="off" autocapitalize="characters" spellcheck="false">
        <button id="recover">Unlock</button>`, {
    recover: async () => {
      if (fromFile) {
        const file = $("backupFile").files[0];
        if (!file) throw new Error("Choose the backup file");
        vault.importFile(await file.text());
      }
      await vault.unlockWithBackupCode($("code").value);
      say("");
      show(`<p>Unlocked. Now choose a new lock. You will get a new backup code; the old one stops working here.</p>${NEW_LOCK}`,
        newLockHandlers((lock) => vault.lockWith(lock), after));
    },
  });
}

function add(pairing) {
  say("");
  show(`<p>New device. Hold this phone near it.</p>
        <label for="network">Wi-Fi network</label><input id="network" autocomplete="off">
        <label for="password">Wi-Fi password</label><input id="password" type="password" autocomplete="off">
        <label for="name">Name for the device</label><input id="name" autocomplete="off" placeholder="greenhouse-1">
        <button id="send">Send by sound</button>`, {
    send: async () => {
      say("Sending by sound. It takes about ten seconds, then the device answers.");
      const device = await provision(pairing, $("network").value, $("password").value, $("name").value.trim().toLowerCase(), say);
      vault.data.devices.push(device);
      await vault.save();
      await open(device);
    },
  });
}

function devices(message = "") {
  say(message);
  const list = vault.data.devices;
  if (!list.length) return show(`<p>No devices yet. Scan a device's QR code to add it.</p>`);
  show(`${list.map((_, i) => `<button id="device${i}"></button>`).join("")}
        <p><button id="download">Save backup file</button></p>`, {
    ...Object.fromEntries(list.map((d, i) => [`device${i}`, () => open(d)])),
    download: saveBackupFile,
  });
  list.forEach((d, i) => { $(`device${i}`).textContent = d.name; });
  if (list.length === 1 && !message) open(list[0]).catch((error) => say(String(error.message || error), true));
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
  if (!("WebTransport" in window)) return say("This browser cannot connect to devices (no WebTransport).", true);
  lock(pairing);
}

// For tests.
window.homeSecure = { counters };
boot().catch((error) => say(String(error.message || error), true));
