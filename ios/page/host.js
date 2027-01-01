// What the app gives the page (web/bootstrap/www/boot.js, HOST). Put in before the
// page's own scripts, in the page itself and in no frame of it. A device's screen
// runs in such a frame: the app answers nothing that does not come from the page
// (Engine.swift).
(given) => {
  const ask = (what, more = {}) => window.webkit.messageHandlers.homeSecure.postMessage({ what, ...more });
  // The page wants what is kept at once, as from a browser: it is all here, and
  // changes go to the app.
  const kept = new Map(Object.entries(given.kept));
  const keep = (name, value) => ask("keep", { name, value }).catch(() => {});
  window.homeSecureHost = Object.freeze({
    name: given.name,
    lock: given.lock,
    query: given.query,
    origin: given.origin,
    store: {
      getItem: (name) => kept.get(name) ?? null,
      setItem: (name, value) => { kept.set(name, String(value)); keep(name, String(value)); },
      removeItem: (name) => { if (kept.delete(name)) keep(name, null); },
    },
    newLock: () => ask("newLock"),
    openLock: (credentials, fresh) => ask("openLock", { credentials, fresh }),
    signIn: (url) => ask("signIn", { url }),
    shelf: {
      get: async (shelf, name) => { const found = await ask("take", { shelf, name }); return found ? Uint8Array.fromBase64(found) : null; },
      put: (shelf, name, bytes, most = 24) => ask("put", { shelf, name, data: bytes.toBase64(), most }),
    },
    home: (state) => ask("home", { state }),
    // `must`: no way out is to be put above this one. It has its own, or there is something
    // to write down first.
    screen: (must = false) => ask("screen", { must }),
    device: (name) => ask("device", { name }),
    share: (name, text) => ask("share", { name, text }),
    save: (name, bytes) => ask("share", { name, data: bytes.toBase64() }),
    print: (bytes, width, height) => ask("print", { data: bytes.toBase64(), width, height }),
    copy: (text) => ask("copy", { text }),
    // What is scanned starts the page anew, with that, as long as there is no list.
    scan: () => ask("scan"),
  });
}
