// Reaching a device that has no network yet, other than by sound: through one
// near it that is set up already, over Bluetooth, or over a Wi-Fi network it
// makes itself. All carry one sealed
// request there and one sealed answer back (docs/protocols/provisioning.md);
// what is in them is boot.js's business and the WebAssembly module's.
//
// Fetched when the scanned code is of a device that can be set up in one of
// these ways, and before it is needed: a phone on the device's own Wi-Fi has
// no internet to fetch it from.

export const SOUND = 1, WIFI = 2, BLUETOOTH = 4, NEIGHBOUR = 8, CABLE = 16;

const SERVICE = "7d5c0001-6b1e-4f0a-9a53-486f6d655365";
const REQUEST = "7d5c0002-6b1e-4f0a-9a53-486f6d655365";
const REPLY = "7d5c0003-6b1e-4f0a-9a53-486f6d655365";
const CHUNK = 20;
const REPLY_LEN = 41;
// Longer than a device takes to try a network: 20 s to join, 15 s for an
// address.
const ANSWER_MS = 45000;

// The ways to set this device up from this browser, best first. Bluetooth
// whenever both have it: nothing to join, nothing to hear, and the device
// says what went wrong. Its own Wi-Fi last: the person has to leave the page
// to join it, and their phone loses the internet meanwhile. (Through another
// device comes before all of them, for somebody who has one: boot.js sees to it.) One that
// is on the network already, by a cable, only has to be found there.
export async function routes(ways) {
  const bluetooth = ways & BLUETOOTH && (await navigator.bluetooth?.getAvailability?.().catch(() => false));
  return [ways & CABLE && CABLE, bluetooth && BLUETOOTH, ways & SOUND && SOUND, ways & WIFI && WIFI].filter(Boolean);
}

const within = (ms, promise, why) => {
  let timer;
  return Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(why()), ms); })])
    .finally(() => clearTimeout(timer));
};
const problem = (message, more = {}) => Object.assign(new Error(message), more);
const NOT_THIS_DEVICE = "The device did not accept that. Check that you scanned the code on this device, and that its light gives a short blue blink every two seconds.";

// ------------------------------------------ through a device that is near it

// How long a new device may take to notice: it goes round the channels in under
// five seconds, and may miss a turn.
const NOTICE_MS = 12000;

// Has devices that are set up call the sealed request out by radio, and waits for
// the answer. `asked` are open connections to them; each has the others of its
// group call too. Asking again is what keeps them at it. `heard` is called once the
// new device has the request. An error marked `unheard` is that nobody reached it;
// one marked `lost`, that it has the request and its answer did not come back.
export async function throughNeighbours(asked, device, request, heard) {
  let has = false;
  let end = Date.now() + NOTICE_MS;
  while (Date.now() < end) {
    const told = await Promise.all(asked.map((one) => one.ask({ introduce: { device, request } }).catch(() => null)));
    // All of them gone: there is nobody left to hear it from.
    if (told.every((one) => !one)) break;
    const introductions = told.map((one) => one?.introduction).filter(Boolean);
    const answer = introductions.map((one) => one.answer).find((bytes) => bytes.length === REPLY_LEN);
    if (answer) return answer;
    if (!has && introductions.some((one) => one.heard)) {
      has = true;
      end = Date.now() + ANSWER_MS;
      heard();
    }
    await new Promise((resolve) => setTimeout(resolve, 300));
  }
  throw has ? problem("lost", { lost: true }) : problem("unheard", { unheard: true });
}

// ------------------------------------------------------------- Bluetooth

// The browser's own list of devices, holding only this one. Has to follow a
// tap, at once.
export async function choose(name) {
  try {
    return await navigator.bluetooth.requestDevice({ filters: [{ name }], optionalServices: [SERVICE] });
  } catch (error) {
    // Closed without choosing, or Bluetooth is off or not allowed.
    if (error.name === "NotFoundError") {
      throw problem(`Choose ${name} in the list. Not there? Check that Bluetooth is on and that the device's light blinks blue.`);
    }
    throw problem("This browser did not allow Bluetooth. Allow it for this page, then try again.");
  }
}

// Sends the sealed request to the chosen device and waits for its answer.
// `sent` is called once the device has all of the request.
export async function overBluetooth(chosen, frame, sent) {
  let server;
  try {
    server = await within(15000, chosen.gatt.connect(), () => problem("slow"));
    const service = await server.getPrimaryService(SERVICE);
    const reply = await service.getCharacteristic(REPLY);
    const request = await service.getCharacteristic(REQUEST);

    const answer = new Promise((resolve, reject) => {
      let parts = [];
      reply.addEventListener("characteristicvaluechanged", ({ target: { value } }) => {
        const chunk = new Uint8Array(value.buffer, value.byteOffset, value.byteLength).slice();
        if ((chunk[0] & 127) === 0) parts = [];
        if ((chunk[0] & 127) !== parts.length) return;
        parts.push(chunk);
        if (chunk[0] & 128) resolve(new Uint8Array(parts.flatMap((part) => [...part.subarray(1)])));
      });
      chosen.addEventListener("gattserverdisconnected", () => reject(problem("gone")), { once: true });
    });
    answer.catch(() => {});
    await reply.startNotifications();

    const count = Math.ceil(frame.length / (CHUNK - 1));
    for (let i = 0; i < count; i++) {
      const part = frame.subarray(i * (CHUNK - 1), (i + 1) * (CHUNK - 1));
      const chunk = new Uint8Array(part.length + 1);
      chunk[0] = i | (i === count - 1 ? 128 : 0);
      chunk.set(part, 1);
      try {
        await request.writeValueWithResponse(chunk);
      } catch (error) {
        // The device refuses the last write of a request that is not for it.
        if (i === count - 1 && chosen.gatt.connected) throw problem(NOT_THIS_DEVICE, { refused: true });
        throw error;
      }
    }
    sent();
    return await within(ANSWER_MS, answer, () => problem("silent"));
  } catch (error) {
    if (error.refused) throw error;
    throw problem("The Bluetooth connection was lost. Bring this phone closer to the device and try again.");
  } finally {
    try { server?.disconnect(); } catch {}
  }
}

// ----------------------------------------------------- the device's own Wi-Fi

// Where the device is on it. The port says which week it is: a device that
// has never been on a network does not know, and its certificate has to be
// this week's for the browser to accept it.
const WEEK_S = 7 * 24 * 3600;
export function onItsWifi() {
  const given = new URLSearchParams(location.search).get("setup");
  // The simulator makes no Wi-Fi: a test on this computer says where it is.
  const host = ["localhost", "127.0.0.1"].includes(location.hostname) && /^127\.[\d.]+$/.test(given || "") ? given : "10.72.83.1";
  return { host, port: 20000 + Math.floor(Date.now() / 1000 / WEEK_S) };
}

// Sends the sealed request over an open WebTransport session and waits for
// the answer. An error marked `lost` is a connection that went away after
// the device had the request: joining the owner's network can move the
// device's own to another channel and take the phone off it.
export async function overItsWifi(transport, frame, sent) {
  const stream = await transport.createBidirectionalStream();
  const writer = stream.writable.getWriter();
  await writer.write(new Uint8Array([3, ...frame]));
  await writer.close();
  sent();
  // Something now and then, so that neither end takes the wait for silence.
  const datagrams = transport.datagrams;
  const writable = typeof datagrams?.createWritable === "function" ? datagrams.createWritable() : datagrams?.writable;
  const nudge = writable?.getWriter();
  const nudging = setInterval(() => nudge?.write(new Uint8Array(1)).catch(() => {}), 5000);
  try {
    const reader = stream.readable.getReader();
    const answer = (async () => {
      let got = new Uint8Array(0);
      while (got.length < REPLY_LEN) {
        const { value, done } = await reader.read();
        if (done) throw problem("ended");
        got = new Uint8Array([...got, ...value]);
      }
      return got;
    })();
    return await within(ANSWER_MS, answer, () => problem("silent"));
  } catch (error) {
    // The device resets the stream of a request it will not take, and keeps
    // the connection; anything else is the connection itself.
    if (error.source === "stream") throw problem(NOT_THIS_DEVICE);
    throw problem("lost", { lost: true });
  } finally {
    clearInterval(nudging);
  }
}

// Waits for the phone to be back on a network that leads somewhere: the
// device's own is gone a few seconds after it has been set up. A question to
// the page's own server, past the copy kept for opening offline, costs
// nothing if it fails, unlike a connection to a device.
export async function backOnline(ms = 25000) {
  const end = Date.now() + ms;
  await new Promise((resolve) => setTimeout(resolve, 3000));
  while (Date.now() < end) {
    try {
      await fetch("boot.js", { method: "HEAD", cache: "no-store", signal: AbortSignal.timeout(3000) });
      return true;
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  }
  return false;
}
