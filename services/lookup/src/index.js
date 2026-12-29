// The lookup server: where devices say where they are, and where a
// person's browsers share their encrypted vault.
//
// A device that has been given a token sends its addresses here whenever
// they change, sealed with a key derived from the token that this server
// never sees. A browser that has the token reads them back before it tries
// to connect. This server keeps records and checks that updates come from
// the device: each carries a MAC whose key a browser gave the server when
// it claimed the record. It cannot read a record or make one up that a
// browser would accept. Formats: docs/protocols/lookup.md.
//
// Nothing depends on this server. If it goes, devices are found by name,
// by the address book each browser keeps, or by their lights.
//
// Keys in KV:
//   rec:<id>    the record as given out (120 bytes); metadata: its counter
//               and when it was written
//   key:<id>    {mac, claims: [account...]}: who claimed it, and the MAC key
//   acct:<acct> [id...]: what an account has claimed
//   vault:<acct> the account's vault, as a browser sealed it (at most 64
//               kB); metadata: when it was written
//
// And, for a few minutes each, meeting places (Durable Objects, class
// Join): where a browser that is new and one that has the vault leave each
// other what they have to say while the one lets the other in.
//
// Accounts are people signed in with Google, Apple or GitHub. They are
// needed to claim a record (which is what makes fake records costly), not
// to read one: a record is read by its id, which only holders of the
// token can work out.

const ID = /^[0-9a-f]{32}$/;
const MAC_KEY = /^[0-9a-f]{64}$/;
const STORED_LEN = 120;
const UPDATE_LEN = 152;
const MAC_LABEL = new TextEncoder().encode("home-secure lookup update");
// How much one account may claim, and how many accounts one record may
// have: a home's devices, and the people who live there.
const MAX_CLAIMS_PER_ACCOUNT = 64;
const MAX_CLAIMANTS = 16;
// A device updates when its address changes. More often than this is a
// device that has gone wrong, or someone replaying.
const MIN_UPDATE_MS = 10_000;
const SESSION_DAYS = 90;

const utf8 = new TextEncoder();
const hex = (bytes) => [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (text) => Uint8Array.from(text.match(/../g), (pair) => parseInt(pair, 16));
const base64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromBase64url = (text) => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

async function hmac(key, ...parts) {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const total = parts.reduce((n, part) => n + part.length, 0);
  const message = new Uint8Array(total);
  let at = 0;
  for (const part of parts) { message.set(part, at); at += part.length; }
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, message));
}

function equal(a, b) {
  if (a.length !== b.length) return false;
  let differ = 0;
  for (let i = 0; i < a.length; i++) differ |= a[i] ^ b[i];
  return differ === 0;
}

const json = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
const empty = (status, headers = {}) => new Response(null, { status, headers });

// ------------------------------------------------------------------ CORS

function allowedOrigins(env) {
  return (env.ALLOWED_ORIGINS || "").split(",").map((origin) => origin.trim()).filter(Boolean);
}

// Records may be read from anywhere; claims only from the app's pages.
function cors(request, env, open) {
  const origin = request.headers.get("Origin");
  if (open) return { "Access-Control-Allow-Origin": "*" };
  if (origin && allowedOrigins(env).includes(origin)) {
    return { "Access-Control-Allow-Origin": origin, Vary: "Origin" };
  }
  return {};
}

// --------------------------------------------------------------- sessions

async function sessionFor(env, account) {
  const expires = Date.now() + SESSION_DAYS * 86_400_000;
  const body = `v1.${account}.${expires}`;
  return `${body}.${base64url(await hmac(utf8.encode(env.SESSION_SECRET), utf8.encode(body)))}`;
}

// The account a request is signed in as, or null.
async function account(request, env) {
  const [, token] = /^Bearer (.+)$/.exec(request.headers.get("Authorization") || "") || [];
  const [version, who, expires, signature] = (token || "").split(".");
  if (version !== "v1" || !who || !signature || !(Number(expires) > Date.now())) return null;
  const expected = await hmac(utf8.encode(env.SESSION_SECRET), utf8.encode(`v1.${who}.${expires}`));
  try {
    return equal(fromBase64url(signature), expected) ? who : null;
  } catch {
    return null;
  }
}

// An account is the provider and the person's id there, hashed: this
// server keeps no email addresses or names.
async function accountId(provider, subject) {
  return hex(await crypto.subtle.digest("SHA-256", utf8.encode(`${provider}:${subject}`))).slice(0, 32);
}

// --------------------------------------------------------------- records

async function readRecord(id, request, env) {
  // Ids cannot be guessed, but they can be tried: a client gets only so
  // many reads a minute. Its address is used for counting and kept
  // nowhere.
  if (env.READS) {
    const { success } = await env.READS.limit({ key: request.headers.get("CF-Connecting-IP") || "unknown" });
    if (!success) return empty(429, { "Access-Control-Allow-Origin": "*", "Retry-After": "60" });
  }
  const stored = await env.RECORDS.get(`rec:${id}`, "arrayBuffer");
  if (!stored) return empty(404, { "Access-Control-Allow-Origin": "*", "Cache-Control": "no-store" });
  return new Response(stored, {
    headers: { "Content-Type": "application/octet-stream", "Access-Control-Allow-Origin": "*", "Cache-Control": "no-store" },
  });
}

// An update from a device, over HTTPS (HTTP/3). What it carries is sealed
// and MACed besides, so even a device that cannot check this server's
// certificate gives nothing away to one that is not this server.
async function writeRecord(id, request, env) {
  const update = new Uint8Array(await request.arrayBuffer());
  if (update.length !== UPDATE_LEN) return empty(400);
  const claimed = await env.RECORDS.get(`key:${id}`, "json");
  if (!claimed) return empty(404);
  const stored = update.subarray(0, STORED_LEN);
  const mac = await hmac(unhex(claimed.mac), MAC_LABEL, unhex(id), stored);
  if (!equal(mac, update.subarray(STORED_LEN))) return empty(403);
  const counter = new DataView(stored.buffer, stored.byteOffset).getBigUint64(0);
  const { metadata } = await env.RECORDS.getWithMetadata(`rec:${id}`);
  if (metadata) {
    if (counter <= BigInt(metadata.counter)) return empty(409);
    if (Date.now() - metadata.at < MIN_UPDATE_MS) return empty(429, { "Retry-After": "10" });
  }
  await env.RECORDS.put(`rec:${id}`, stored.slice(), { metadata: { counter: counter.toString(), at: Date.now() } });
  return empty(204);
}

// ----------------------------------------------------------------- vaults
//
// Each account may keep one vault here: the record a browser stores,
// encrypted by the browser with a key this server never sees (the same as
// a backup file). Browsers fetch it, merge it with their own and put the
// result back; nothing here reads or merges it. A browser keeps its own
// copy and works from that, so this is only how a person's browsers share.

const MAX_VAULT_BYTES = 512 * 1024;
const MIN_VAULT_WRITE_MS = 1_000;

async function getVault(who, env, headers) {
  const { value, metadata } = await env.RECORDS.getWithMetadata(`vault:${who}`, "text");
  if (value === null) return empty(404, headers);
  return new Response(value, { status: 200, headers: { ...headers, "Content-Type": "application/json", "Cache-Control": "no-store", ...(metadata?.at ? { "X-Written": String(metadata.at) } : {}) } });
}

async function putVault(who, request, env, headers) {
  const body = await request.text();
  if (body.length > MAX_VAULT_BYTES) return empty(413, headers);
  let record;
  try { record = JSON.parse(body); } catch { return empty(400, headers); }
  // Only what a vault record has: sealed data and the locks around its
  // key. Not checked further: it is opaque here.
  if (typeof record?.iv !== "string" || typeof record?.data !== "string" || !record.backup) return empty(400, headers);
  const { metadata } = await env.RECORDS.getWithMetadata(`vault:${who}`);
  // Workers KV takes about one write a second to a key.
  if (metadata?.at && Date.now() - metadata.at < MIN_VAULT_WRITE_MS) return empty(429, { ...headers, "Retry-After": "1" });
  await env.RECORDS.put(`vault:${who}`, body, { metadata: { at: Date.now() } });
  return empty(204, headers);
}

async function vault(request, env, headers) {
  const who = await account(request, env);
  if (!who) return empty(401, headers);
  if (request.method === "GET") return getVault(who, env, headers);
  if (request.method === "PUT") return putVault(who, request, env, headers);
  if (request.method === "DELETE") {
    await env.RECORDS.delete(`vault:${who}`);
    return empty(204, headers);
  }
  return empty(405, headers);
}

// ---------------------------------------------------------- meeting places
//
// Where a person lets a new browser in from one they already use
// (docs/protocols/join.md). One of the two makes the place, under the id in
// the QR code it shows; what each then leaves there can be written once and
// not changed. The parts are opaque here: this server could read none of it
// and could not swap any of it without being found out. Not KV, which may
// take a minute to show in one place what was written in another.

const JOIN_MS = 10 * 60_000;
// "code": a new browser shows the code, and both are signed in to the same
// account. "invite": a browser that has the vault shows it, and whoever
// holds the id in it may ask.
const JOIN_KINDS = ["code", "invite"];
const JOIN_PARTS = { ask: 8 * 1024, nonce: 256, answer: MAX_VAULT_BYTES + 8 * 1024 };
const JOIN_WAIT_MS = 20_000;

export class Join {
  constructor(state) {
    this.state = state;
    this.waiting = new Set();
  }

  async fetch(request) {
    const { method, who, part, have, body, kind } = await request.json();
    const kept = await this.state.storage.get(["kind", "who", ...Object.keys(JOIN_PARTS)]);
    if (method === "POST") {
      if (kept.size) return empty(409);
      await this.state.storage.put({ kind, who });
      await this.state.storage.setAlarm(Date.now() + JOIN_MS);
      return empty(201);
    }
    if (!kept.size) return empty(404);
    // The account it was made under does everything. Nobody else may do more
    // than ask to be let in, where it is an invitation, and hear the answer.
    const guest = kept.get("kind") === "invite" && (method === "GET" || method === "DELETE" || part === "ask");
    if (who !== kept.get("who") && !guest) return empty(403);
    if (method === "PUT") {
      if (kept.has(part)) return empty(409);
      await this.state.storage.put(part, body);
      this.tell();
      return empty(204);
    }
    if (method === "DELETE") {
      await this.alarm();
      return empty(204);
    }
    // GET: once there is more than the asker has, or after a while.
    const parts = (map) => Object.keys(JOIN_PARTS).filter((name) => map.has(name));
    let now = kept;
    if (parts(now).length <= have) {
      await new Promise((resolve) => {
        const over = () => { clearTimeout(timer); this.waiting.delete(over); resolve(); };
        const timer = setTimeout(over, JOIN_WAIT_MS);
        this.waiting.add(over);
      });
      now = await this.state.storage.get(["kind", ...Object.keys(JOIN_PARTS)]);
      if (!now.size) return empty(404);
    }
    return json({ kind: now.get("kind"), ...Object.fromEntries(parts(now).map((name) => [name, now.get(name)])) });
  }

  tell() { for (const over of [...this.waiting]) over(); }

  // Its time is up, or it has done what it was for.
  async alarm() {
    await this.state.storage.deleteAll();
    this.tell();
  }
}

async function join(id, part, request, url, env, headers) {
  const { method } = request;
  if (!["POST", "PUT", "GET", "DELETE"].includes(method) || (method === "PUT") !== Boolean(part)) return empty(405, headers);
  // Ids cannot be guessed; and as with records, not tried in bulk either.
  if (env.READS) {
    const { success } = await env.READS.limit({ key: `join ${request.headers.get("CF-Connecting-IP") || "unknown"}` });
    if (!success) return empty(429, { ...headers, "Retry-After": "60" });
  }
  const who = await account(request, env);
  const ask = { method, who, part };
  if (method === "POST") {
    if (!who) return empty(401, headers);
    try { ask.kind = (await request.json()).kind; } catch {}
    if (!JOIN_KINDS.includes(ask.kind)) return empty(400, headers);
  }
  if (method === "PUT") {
    ask.body = await request.text();
    if (!ask.body) return empty(400, headers);
    if (ask.body.length > JOIN_PARTS[part]) return empty(413, headers);
  }
  if (method === "GET") ask.have = Number(url.searchParams.get("have")) || 0;
  const place = env.JOINS.get(env.JOINS.idFromName(id));
  const answer = await place.fetch("https://join/", { method: "POST", body: JSON.stringify(ask) });
  return new Response(answer.body, {
    status: answer.status,
    headers: { ...headers, "Cache-Control": "no-store", ...(answer.body ? { "Content-Type": "application/json" } : {}) },
  });
}

async function claim(request, env, headers) {
  const who = await account(request, env);
  if (!who) return empty(401, headers);
  let body;
  try { body = await request.json(); } catch { return empty(400, headers); }
  if (!ID.test(body?.id || "") || !MAC_KEY.test(body?.mac || "")) return empty(400, headers);
  const existing = await env.RECORDS.get(`key:${body.id}`, "json");
  // Somebody else's record with another key: not this token's.
  if (existing && existing.mac !== body.mac) return empty(409, headers);
  const mine = (await env.RECORDS.get(`acct:${who}`, "json")) || [];
  if (!mine.includes(body.id)) {
    if (mine.length >= MAX_CLAIMS_PER_ACCOUNT) return empty(429, headers);
    await env.RECORDS.put(`acct:${who}`, JSON.stringify([...mine, body.id]));
  }
  const claims = existing?.claims || [];
  if (!claims.includes(who)) {
    if (claims.length >= MAX_CLAIMANTS) return empty(429, headers);
    await env.RECORDS.put(`key:${body.id}`, JSON.stringify({ mac: body.mac, claims: [...claims, who] }));
  }
  return empty(204, headers);
}

async function unclaim(id, request, env, headers) {
  const who = await account(request, env);
  if (!who) return empty(401, headers);
  const mine = (await env.RECORDS.get(`acct:${who}`, "json")) || [];
  await env.RECORDS.put(`acct:${who}`, JSON.stringify(mine.filter((known) => known !== id)));
  const existing = await env.RECORDS.get(`key:${id}`, "json");
  if (existing) {
    const claims = existing.claims.filter((claimant) => claimant !== who);
    if (claims.length) {
      await env.RECORDS.put(`key:${id}`, JSON.stringify({ ...existing, claims }));
    } else {
      // Nobody wants it: it goes.
      await env.RECORDS.delete(`key:${id}`);
      await env.RECORDS.delete(`rec:${id}`);
    }
  }
  return empty(204, headers);
}

// ---------------------------------------------------------------- sign-in
//
// In a pop-up opened by the app. When it is over, the pop-up posts the
// session to the page that opened it, which must be one of the app's
// origins, and closes. The state of the flow travels in a signed cookie.

const PROVIDERS = {
  google: {
    ready: (env) => env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET,
    authorize: (env, redirect, state, challenge) =>
      `https://accounts.google.com/o/oauth2/v2/auth?${new URLSearchParams({
        client_id: env.GOOGLE_CLIENT_ID, redirect_uri: redirect, response_type: "code", scope: "openid",
        state, code_challenge: challenge, code_challenge_method: "S256", prompt: "select_account",
      })}`,
    async subject(env, redirect, code, verifier) {
      const token = await form("https://oauth2.googleapis.com/token", {
        client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, redirect_uri: redirect,
        grant_type: "authorization_code", code, code_verifier: verifier,
      });
      // Straight from Google's token endpoint over TLS, so its signature
      // need not be checked again; its audience and issuer still are.
      const claims = jwtClaims(token.id_token);
      if (claims.aud !== env.GOOGLE_CLIENT_ID || !/^(https:\/\/)?accounts\.google\.com$/.test(claims.iss)) throw new Error("not ours");
      return claims.sub;
    },
  },
  github: {
    ready: (env) => env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET,
    authorize: (env, redirect, state, challenge) =>
      `https://github.com/login/oauth/authorize?${new URLSearchParams({
        client_id: env.GITHUB_CLIENT_ID, redirect_uri: redirect, state, scope: "",
        code_challenge: challenge, code_challenge_method: "S256", allow_signup: "true",
      })}`,
    async subject(env, redirect, code, verifier) {
      const token = await form("https://github.com/login/oauth/access_token", {
        client_id: env.GITHUB_CLIENT_ID, client_secret: env.GITHUB_CLIENT_SECRET, redirect_uri: redirect, code, code_verifier: verifier,
      });
      const user = await fetch("https://api.github.com/user", {
        headers: { Authorization: `Bearer ${token.access_token}`, Accept: "application/vnd.github+json", "User-Agent": "home-secure-lookup" },
      });
      if (!user.ok) throw new Error("no user");
      return String((await user.json()).id);
    },
  },
  apple: {
    ready: (env) => env.APPLE_CLIENT_ID && env.APPLE_TEAM_ID && env.APPLE_KEY_ID && env.APPLE_PRIVATE_KEY,
    // No scope: no name or email is wanted, which also lets Apple answer
    // with a redirect rather than a form post.
    authorize: (env, redirect, state) =>
      `https://appleid.apple.com/auth/authorize?${new URLSearchParams({
        client_id: env.APPLE_CLIENT_ID, redirect_uri: redirect, response_type: "code", state, response_mode: "query",
      })}`,
    async subject(env, redirect, code) {
      const token = await form("https://appleid.apple.com/auth/token", {
        client_id: env.APPLE_CLIENT_ID, client_secret: await appleSecret(env), redirect_uri: redirect,
        grant_type: "authorization_code", code,
      });
      const claims = jwtClaims(token.id_token);
      if (claims.aud !== env.APPLE_CLIENT_ID || claims.iss !== "https://appleid.apple.com") throw new Error("not ours");
      return claims.sub;
    },
  },
};

async function form(url, fields) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
    body: new URLSearchParams(fields),
  });
  const body = await response.json();
  if (!response.ok || body.error) throw new Error(body.error || `status ${response.status}`);
  return body;
}

function jwtClaims(jwt) {
  return JSON.parse(new TextDecoder().decode(fromBase64url(String(jwt).split(".")[1])));
}

// Apple's client secret is a JWT this server signs with the owner's key.
async function appleSecret(env) {
  const pem = env.APPLE_PRIVATE_KEY.replace(/-----[^-]+-----|\s/g, "");
  const key = await crypto.subtle.importKey("pkcs8", Uint8Array.from(atob(pem), (c) => c.charCodeAt(0)),
    { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const now = Math.floor(Date.now() / 1000);
  const part = (value) => base64url(utf8.encode(JSON.stringify(value)));
  const body = `${part({ alg: "ES256", kid: env.APPLE_KEY_ID })}.${part({
    iss: env.APPLE_TEAM_ID, iat: now, exp: now + 300, aud: "https://appleid.apple.com", sub: env.APPLE_CLIENT_ID,
  })}`;
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, utf8.encode(body));
  return `${body}.${base64url(signature)}`;
}

// The iPhone app signs in in a window of the system's, which gives the app that
// opened it, and no other, the address it ends on if that has the app's scheme.
const APP_ORIGIN = "home-secure-app://app";

// The page the pop-up ends on: it hands the session to the app and closes.
function handOver(origin, message) {
  if (origin === APP_ORIGIN) {
    return empty(302, {
      Location: `home-secure-app://signed-in?${new URLSearchParams(message)}`, "Cache-Control": "no-store",
      "Set-Cookie": "hs_auth=; Path=/auth; Max-Age=0; Secure; HttpOnly; SameSite=Lax",
    });
  }
  const script = `opener && opener.postMessage(${JSON.stringify({ homeSecure: "session", ...message })}, ${JSON.stringify(origin)}); close();`;
  return new Response(`<!doctype html><meta charset="utf-8"><title>Signed in</title><p>${message.session ? "Signed in. You can close this window." : "Not signed in."}</p><script>${script}</script>`, {
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Set-Cookie": "hs_auth=; Path=/auth; Max-Age=0; Secure; HttpOnly; SameSite=Lax" },
  });
}

async function startSignIn(provider, url, env) {
  const origin = url.searchParams.get("origin");
  if (!allowedOrigins(env).includes(origin)) return empty(403);
  // For tests: a sign-in that asks nobody. Never set in production.
  if (provider === "dev") {
    if (env.DEV_SIGN_IN !== "1") return empty(404);
    const who = url.searchParams.get("who") || "tester";
    return handOver(origin, { session: await sessionFor(env, await accountId("dev", who)), provider });
  }
  const flow = PROVIDERS[provider];
  if (!flow?.ready(env)) return empty(404);
  const state = base64url(crypto.getRandomValues(new Uint8Array(16)));
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = base64url(await crypto.subtle.digest("SHA-256", utf8.encode(verifier)));
  const cookie = base64url(utf8.encode(JSON.stringify({ provider, origin, state, verifier })));
  const signature = base64url(await hmac(utf8.encode(env.SESSION_SECRET), utf8.encode(cookie)));
  const redirect = `${url.origin}/auth/${provider}/callback`;
  return new Response(null, {
    status: 302,
    headers: {
      Location: flow.authorize(env, redirect, state, challenge),
      "Set-Cookie": `hs_auth=${cookie}.${signature}; Path=/auth; Max-Age=600; Secure; HttpOnly; SameSite=Lax`,
    },
  });
}

async function finishSignIn(provider, url, request, env) {
  const [, cookie, signature] = /(?:^|;\s*)hs_auth=([^.;]+)\.([^;]+)/.exec(request.headers.get("Cookie") || "") || [];
  if (!cookie) return empty(400);
  const expected = await hmac(utf8.encode(env.SESSION_SECRET), utf8.encode(cookie));
  if (!equal(fromBase64url(signature), expected)) return empty(400);
  const flow = JSON.parse(new TextDecoder().decode(fromBase64url(cookie)));
  if (flow.provider !== provider || flow.state !== url.searchParams.get("state") || !url.searchParams.get("code")) {
    return handOver(flow.origin, { error: "cancelled" });
  }
  try {
    const subject = await PROVIDERS[provider].subject(env, `${url.origin}/auth/${provider}/callback`, url.searchParams.get("code"), flow.verifier);
    return handOver(flow.origin, { session: await sessionFor(env, await accountId(provider, subject)), provider });
  } catch {
    return handOver(flow.origin, { error: "failed" });
  }
}

// ----------------------------------------------------------------- routes

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    // HTTPS only: nothing that identifies a record travels in the clear.
    // Run locally for tests (LOCAL_TEST=1), browsers may use plain HTTP,
    // and the test HTTP/3 front says that a device's request came over
    // HTTPS; a device's update that did not is refused all the same.
    const local = env.LOCAL_TEST === "1";
    const secure = url.protocol === "https:" || (local && request.headers.get("X-Forwarded-Proto") === "https");
    if (!secure && (!local || (request.method === "PUT" && path.startsWith("/r/")))) return empty(426, { Upgrade: "TLS/1.3, HTTP/1.1", Connection: "Upgrade" });
    let match;
    if ((match = /^\/r\/([0-9a-f]{32})$/.exec(path))) {
      if (request.method === "GET") return readRecord(match[1], request, env);
      if (request.method === "PUT") return writeRecord(match[1], request, env);
      if (request.method === "OPTIONS") return empty(204, { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET" });
      return empty(405);
    }
    if (path === "/providers" && request.method === "GET") {
      const ready = Object.keys(PROVIDERS).filter((name) => PROVIDERS[name].ready(env));
      if (env.DEV_SIGN_IN === "1") ready.push("dev");
      return json(ready, 200, { "Access-Control-Allow-Origin": "*" });
    }
    if (path === "/claims" || path.startsWith("/claims/")) {
      const headers = cors(request, env, false);
      if (request.method === "OPTIONS") {
        return empty(204, { ...headers, "Access-Control-Allow-Methods": "POST, DELETE", "Access-Control-Allow-Headers": "Authorization, Content-Type", "Access-Control-Max-Age": "86400" });
      }
      if (path === "/claims" && request.method === "POST") return claim(request, env, headers);
      if ((match = /^\/claims\/([0-9a-f]{32})$/.exec(path)) && request.method === "DELETE") return unclaim(match[1], request, env, headers);
      return empty(405, headers);
    }
    if (path === "/vault") {
      const headers = cors(request, env, false);
      if (request.method === "OPTIONS") {
        return empty(204, { ...headers, "Access-Control-Allow-Methods": "GET, PUT, DELETE", "Access-Control-Allow-Headers": "Authorization, Content-Type", "Access-Control-Max-Age": "86400" });
      }
      return vault(request, env, headers);
    }
    if ((match = /^\/joins\/([0-9a-f]{32})(?:\/(ask|nonce|answer))?$/.exec(path))) {
      const headers = cors(request, env, false);
      if (request.method === "OPTIONS") {
        return empty(204, { ...headers, "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE", "Access-Control-Allow-Headers": "Authorization, Content-Type", "Access-Control-Max-Age": "86400" });
      }
      return join(match[1], match[2], request, url, env, headers);
    }
    if ((match = /^\/auth\/([a-z]+)$/.exec(path)) && request.method === "GET") return startSignIn(match[1], url, env);
    if ((match = /^\/auth\/([a-z]+)\/callback$/.exec(path)) && PROVIDERS[match[1]]) return finishSignIn(match[1], url, request, env);
    return empty(404);
  },
};
