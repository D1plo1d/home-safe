// Keeps the app's own files in the browser, so that the app opens with no
// internet: offline first. Every request for them still goes to the
// network first, so an online browser always runs the latest app; only
// when that fails is the kept copy used. Nothing else passes through here:
// not the lookup server, not devices.

const CACHE = "home-secure-app";
const FILES = ["./", "index.html", "boot.js", "roots.js", "changes.js", "rows.js", "tailscale.js", "blink.js", "nearby.js", "groups.js", "lend.js", "watch.js", "join.js", "names.js", "tongue.js", "units.js", "words.js", "log.js", "phones.js", "recovery.js", "scan.js", "where.js", "fleets.js", "proto.js", "messages.js", "older.js", "people.js", "passes.js", "access-messages.js", "hs_bootstrap.wasm", "hs_fleet.wasm", "hs_join.wasm", "hs_scan.wasm"];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(FILES)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET" || url.origin !== self.location.origin) return;
  // Kept by path: the page's query (where a test's server is, a pairing
  // code is in the fragment and never sent) does not make another copy.
  const key = url.origin + url.pathname;
  event.respondWith(
    fetch(event.request).then((response) => {
      if (response.ok) {
        const copy = response.clone();
        event.waitUntil(caches.open(CACHE).then((cache) => cache.put(key, copy)));
      }
      return response;
    }).catch(async () => (await caches.match(key)) || Response.error()),
  );
});
