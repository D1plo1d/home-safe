// Where a device is now that is not where this phone last found it: another device of the
// same fleet says so (docs/protocols/app.md, "Where the others are"). Fetched when needed.
//
// What it says is only somewhere to look: the page talks to nothing but the device whose
// code was scanned, wherever it is.

import { Status } from "./messages.js";

const WHO = 4;
// Every one that cannot be reached either costs seconds, and counts against the page in
// Chrome. If two cannot, this phone is not where they are.
const OTHERS = 2;
const WAIT_MS = 12_000, AGAIN_MS = 500;

const utf8 = new TextEncoder();
const whoIs = (sign, device) => sign(WHO, utf8.encode(device.pairing)).slice(0, 32);
const addressOf = (peer) => (peer?.ipv4?.length === 4 && peer.port > 0 && peer.port < 65536 ? { host: peer.ipv4.join("."), port: peer.port } : null);

async function ask(there, request) {
  for (const until = Date.now() + WAIT_MS; Date.now() < until;) {
    const { status, where } = await there.ask({ where: request });
    if (status !== Status.NOT_YET) return addressOf(where);
    await new Promise((resolve) => setTimeout(resolve, AGAIN_MS));
  }
  return null;
}

// `page.others`: the devices that may know, the likeliest to be reached first. `page.reach`
// runs something with one of them. An address that is not in `known`, or null.
export async function find(page, device, known) {
  const request = { identity: whoIs(page.sign, device), cell: device.cell };
  for (const other of page.others.slice(0, OTHERS)) {
    const address = await page.reach(other, (there) => ask(there, request)).catch(() => null);
    if (address && !known.some((one) => one.host === address.host && one.port === address.port)) return address;
    // It was reached, and knows of nowhere else. So would the next one.
    if (address) return null;
  }
  return null;
}

// Where the others of a device's group are that it is in touch with: for `page.found` to
// keep, so that nobody has to look for them later.
export async function hear(page, connection, devices) {
  const { peers } = await connection.ask({ peers: {} });
  for (const peer of peers?.peer || []) {
    const address = peer.up && !peer.byRadio && addressOf(peer);
    const device = address && devices.find((one) => whoIs(page.sign, one).every((byte, i) => byte === peer.identity[i]));
    if (device) page.found(device, address);
  }
}
