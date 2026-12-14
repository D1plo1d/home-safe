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
// is encrypted with a key that only exists while the page is unlocked. The
// key comes from the passkey's PRF output where the browser supports that,
// and from a passphrase otherwise.

const VAULT = "home-secure/vault/v1";
const vaultAad = utf8.encode(VAULT);

const vault = {
  key: null,
  data: null,
  record: () => JSON.parse(localStorage.getItem(VAULT) || "null"),

  async keyFromSecret(secret, salt, slow) {
    const raw = await crypto.subtle.importKey("raw", secret, slow ? "PBKDF2" : "HKDF", false, ["deriveKey"]);
    const how = slow
      ? { name: "PBKDF2", hash: "SHA-256", salt, iterations: 600000 }
      : { name: "HKDF", hash: "SHA-256", salt, info: vaultAad };
    return crypto.subtle.deriveKey(how, raw, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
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

  async createWithPasskey() {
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
    this.key = await this.keyFromSecret(output, salt, false);
    await this.start({ kind: "passkey", credential: base64.encode(credential), salt: base64.encode(salt) });
  },

  async createWithPassphrase(passphrase) {
    const salt = random(32);
    this.key = await this.keyFromSecret(utf8.encode(passphrase), salt, true);
    await this.start({ kind: "passphrase", salt: base64.encode(salt) });
  },

  async start(header) {
    this.header = header;
    this.data = { identity: base64.encode(random(64)), devices: [] };
    await this.save();
  },

  async unlock(passphrase) {
    const record = this.record();
    const salt = base64.decode(record.salt);
    this.key = record.kind === "passkey"
      ? await this.keyFromSecret(await this.prf(base64.decode(record.credential), salt), salt, false)
      : await this.keyFromSecret(utf8.encode(passphrase), salt, true);
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64.decode(record.iv), additionalData: vaultAad },
      this.key, base64.decode(record.data));
    this.header = { kind: record.kind, credential: record.credential, salt: record.salt };
    this.data = JSON.parse(text.decode(plain));
  },

  async save() {
    const iv = random(12);
    const sealed = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: vaultAad }, this.key, utf8.encode(JSON.stringify(this.data)));
    localStorage.setItem(VAULT, JSON.stringify({
      ...this.header, iv: base64.encode(iv), data: base64.encode(new Uint8Array(sealed)),
    }));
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

async function overTheAir(makeRequest, heard) {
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

async function provision(pairing, network, password, name) {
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
  const status = await (room ? throughSimulatedRoom(room, makeRequest, heard) : overTheAir(makeRequest, heard));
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

function lock(pairing) {
  const after = () => (pairing && !vault.data.devices.some((d) => d.pairing === pairing) ? add(pairing) : devices());
  const record = vault.record();
  if (record?.kind === "passkey") {
    show(`<button id="unlock">Unlock with passkey</button>`, { unlock: async () => { await vault.unlock(); after(); } });
  } else if (record) {
    show(`<label for="passphrase">Passphrase</label><input id="passphrase" type="password" autocomplete="current-password">
          <button id="unlock">Unlock</button>`,
      { unlock: async () => { await vault.unlock($("passphrase").value); after(); } });
  } else {
    show(`<p>Your devices and your identity are kept on this browser, encrypted. Choose how to lock them.</p>
          <button id="passkey">Create a passkey</button>
          <label for="passphrase">Or a passphrase</label><input id="passphrase" type="password" autocomplete="new-password">
          <button id="usePassphrase">Use passphrase</button>`, {
      passkey: async () => { await vault.createWithPasskey(); after(); },
      usePassphrase: async () => {
        if ($("passphrase").value.length < 8) throw new Error("Use at least 8 characters");
        await vault.createWithPassphrase($("passphrase").value);
        after();
      },
    });
  }
}

function add(pairing) {
  say("");
  show(`<p>New device. Hold this phone near it.</p>
        <label for="network">Wi-Fi network</label><input id="network" autocomplete="off">
        <label for="password">Wi-Fi password</label><input id="password" type="password" autocomplete="off">
        <label for="name">Name for the device</label><input id="name" autocomplete="off" placeholder="greenhouse-1">
        <button id="send">Send by sound</button>`, {
    send: async () => {
      say("Sending…");
      const device = await provision(pairing, $("network").value, $("password").value, $("name").value.trim().toLowerCase());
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
  show(list.map((_, i) => `<button id="device${i}"></button>`).join(""),
    Object.fromEntries(list.map((d, i) => [`device${i}`, () => open(d)])));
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
