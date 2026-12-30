// What the page lends a device's app, which runs in a frame without storage,
// printing or downloads of its own: a place for large files that seldom
// change, so that it need not get them from the device each time, and a way
// to put a picture on paper or into a file. docs/protocols/app.md, "The
// device's app". Fetched when an app first asks for one of them.

const SHELF = "home-secure-kept", MOST = 12, LARGEST = 32 << 20;
const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
const nameOf = async (bytes) => hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));

// Inside the iPhone app (ios/) the app keeps them: a page that does not come from
// the web has no such storage of its own.
const app = window.homeSecureHost, inApp = app?.shelf;

/** The bytes with this SHA-256, or null. They are checked, as whoever gave them is not to be trusted by others. */
export async function kept(name) {
  if (!/^[0-9a-f]{64}$/.test(name)) throw new Error("That is not a SHA-256");
  try {
    if (inApp) {
      const bytes = await inApp.get("kept", name);
      return bytes && await nameOf(bytes) === name ? bytes : null;
    }
    const shelf = await caches.open(SHELF), at = `/kept/${name}`, hit = await shelf.match(at);
    if (!hit) return null;
    const bytes = new Uint8Array(await hit.arrayBuffer());
    if (await nameOf(bytes) === name) return bytes;
    await shelf.delete(at);
  } catch { /* A browser that keeps nothing, as in a private window. */ }
  return null;
}

/** Keeps some bytes by their SHA-256, in place of the oldest if there are too many. */
export async function keep(bytes) {
  if (bytes.length > LARGEST) throw new Error("That is too large to keep");
  try {
    if (inApp) return void await inApp.put("kept", await nameOf(bytes), bytes, MOST);
    const shelf = await caches.open(SHELF), at = `/kept/${await nameOf(bytes)}`;
    await shelf.delete(at);
    await shelf.put(at, new Response(bytes));
    for (const old of (await shelf.keys()).slice(0, -MOST)) await shelf.delete(old);
  } catch { /* No room, or nothing is kept here: it comes from the device next time. */ }
}

const PNG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
let tidy = () => {};

/**
 * A table of numbers, such as what a sensor has measured: a line of plain words, and then nothing but numbers. A
 * program for tables that opens it finds nothing in there to work out or to run.
 */
function isTable(b) {
  const end = b.indexOf(10);
  if (end < 1 || end > 200 || !/^#?[a-z_]+(,[a-z_]+)*$/.test(String.fromCharCode(...b.subarray(0, end)))) return false;
  // 0 to 9 and what else is in "-1.5e+03,2\n".
  for (let i = end + 1; i < b.length; i += 1) { const c = b[i]; if (!(c >= 48 && c <= 57 || c >= 43 && c <= 46 || c === 10 || c === 101)) return false; }
  return true;
}

// What may be saved as a file, by how it begins or what is in it. Settings and a certificate are for a USB stick: how
// another machine finds the device, and to know it by. Neither is anything to open.
const KINDS = [["png", "image/png", (b) => PNG.every((v, i) => b[i] === v)], ["jpg", "image/jpeg", (b) => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff], ["mp4", "video/mp4", (b) => [0x66, 0x74, 0x79, 0x70].every((v, i) => b[4 + i] === v)],
  ["ini", "text/plain", (b) => b.length < 4096 && b[0] === 0x5b && b.every((c) => c === 10 || (c >= 32 && c < 127))],
  ["der", "application/pkix-cert", (b) => b.length < 4096 && b[0] === 0x30 && b[1] === 0x82 && (b[2] << 8 | b[3]) === b.length - 4],
  ["csv", "text/csv", isTable]];

/**
 * A picture for paper of `width` by `height` millimetres, such as a label: in the browser's
 * own print screen, or as a file, which a phone offers to its other apps. A PNG, or to save
 * also a JPEG, an MP4, settings (INI), a certificate (DER) or a table of numbers (CSV), and only just after a person has tapped something.
 */
export async function picture({ picture: bytes, name, width, height, how }) {
  if (navigator.userActivation?.isActive === false) throw new Error("Nobody has asked for that");
  const [ending, type] = KINDS.find(([, , is]) => is(bytes)) || [];
  if (!ending || (ending !== "png" && how !== "save")) throw new Error("That is not a PNG picture");
  const called = `${String(name || "picture").replace(/[^\p{L}\p{N} _-]/gu, "").trim().slice(0, 60) || "picture"}.${ending}`;
  // The app has the phone's own share sheet and printers.
  if (app && how === "save") return void await app.save(called, bytes);
  const file = new File([bytes], called, { type }), address = URL.createObjectURL(file);
  if (how === "save") {
    try {
      if (matchMedia("(pointer: coarse)").matches && navigator.canShare?.({ files: [file] })) return await navigator.share({ files: [file] });
      const link = Object.assign(document.createElement("a"), { href: address, download: called });
      link.click();
    } catch (error) {
      // They thought better of it.
      if (error.name !== "AbortError") throw error;
    } finally { setTimeout(() => URL.revokeObjectURL(address), 60000); }
    return;
  }
  if (![width, height].every((v) => v >= 5 && v <= 500)) throw new Error("Paper is from 5 to 500 mm");
  if (app) {
    URL.revokeObjectURL(address);
    return void await app.print(bytes, +width, +height);
  }
  tidy();
  const paper = document.createElement("div"), image = new Image(), style = document.createElement("style");
  paper.id = "paper";
  paper.append(image);
  style.textContent = `@page { size: ${+width}mm ${+height}mm; margin: 0 }
    @media screen { #paper { display: none } }
    @media print { html, body { margin: 0 !important; padding: 0 !important; background: #fff !important; min-height: 0 !important; height: auto !important }
      body > :not(#paper) { display: none !important } #paper img { display: block; width: ${+width}mm; height: ${+height}mm } }`;
  image.src = address;
  await image.decode();
  document.head.append(style);
  document.body.append(paper);
  // Safari says that it has printed before anybody has chosen a printer.
  tidy = () => { style.remove(); paper.remove(); URL.revokeObjectURL(address); tidy = () => {}; };
  print();
}
