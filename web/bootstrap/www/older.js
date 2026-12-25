// Talks to devices from before proto/app.proto (December 2026), which were asked in
// bytes of their own: an operation, and what belongs to it. Fetched when a device
// answers a message with the one byte 01.
//
// Takes what this page asks as a Request, asks it the old way, and gives the answer
// back as an Answer. Once there are no such devices left, this file can go.

const text = new TextDecoder(), utf8 = new TextEncoder();
const view = (bytes) => new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
const u16 = (n) => [n >> 8, n & 255];

const putAddresses = ({ address }) => address.flatMap(({ port, name, ipv4, ipv6 }) => {
  const host = name === undefined ? ipv4 || ipv6 : utf8.encode(name);
  return [name === undefined ? (ipv4 ? 2 : 3) : 1, ...u16(port), host.length, ...host];
});

const STATES = [null, null, "url", "joined", null];
const tailscale = (r) => {
  const out = { state: r[0], signInUrl: "", ipv4: new Uint8Array(), name: "", relayRegion: 0 };
  if (STATES[r[0]] === "url") out.signInUrl = text.decode(r.subarray(2, 2 + r[1]));
  if (STATES[r[0]] === "joined") Object.assign(out, { ipv4: r.slice(1, 5), name: text.decode(r.subarray(6, 6 + r[5])) });
  return { tailscale: out };
};
const none = () => ({});

// For each request: the bytes to send, and what the answer says without its status.
const HOW = {
  info: [() => [1], (r) => ({ info: { output: r[0] === 1, appLength: view(r).getUint32(1), appHash: r.slice(5, 37), name: text.decode(r.subarray(37)) } })],
  app: [() => [2], (r) => ({ app: r })],
  addresses: [() => [4], (r, addressList) => ({ addresses: addressList(r) })],
  lookup: [() => [5], (r) => ({ lookup: { token: r.slice(0, 16), server: text.decode(r.subarray(16)) } })],
  setLookup: [({ token, server }) => (token ? [5, ...token, ...utf8.encode(server)] : [5, 0]), none],
  roots: [() => [6], (r) => ({ rootsVersion: view(r).getUint32(0) })],
  setRoots: [(roots) => [6, ...roots], (r) => ({ rootsVersion: view(r).getUint32(0) })],
  joinFleet: [({ fleetKey, card, start }) => [0x24, ...fleetKey, ...card, ...(start ? [...start.identity, ...start.transportKey, ...putAddresses(start.addresses)] : [])], none],
  leaveFleet: [() => [0x24], none],
  roster: [(roster) => [0x27, ...roster], none],
  signer: [() => [0x28], (r) => ({ signer: r })],
  standing: [() => [0x2a], (r) => {
    const member = [];
    for (let at = 37; at < r.length; at += 9) {
      const flags = r[at + 8];
      member.push({ device: r.slice(at, at + 8), linked: Boolean(flags & 1), votes: Boolean(flags & 2), here: Boolean(flags & 4), goesFirst: Boolean(flags & 8) });
    }
    return { standing: { state: r[0], count: view(r).getUint32(1), name: r.slice(5, 37), member } };
  }],
  carryOn: [(statement) => [0x2b, ...statement], none],
  goesFirst: [(device) => [0x2c, ...device], none],
  tailscale: [() => [0x40], tailscale],
  tailscaleOn: [({ host, port, controlKey, authKey }) => [0x41, ...u16(port), ...controlKey, host.length, ...utf8.encode(host), authKey.length, ...utf8.encode(authKey)], tailscale],
  tailscaleOff: [() => [0x42], tailscale],
};

// `send` sends bytes and gives back the answer's; `addressList` is boot.js's.
export async function ask(send, request, addressList) {
  const [[name, value]] = Object.entries(request), how = HOW[name];
  if (!how) return { status: 1 };
  const reply = await send(Uint8Array.from(how[0](value)));
  // Statuses have the same numbers as ever.
  if (reply[0] !== 0) return { status: reply[0] ?? 1 };
  return { status: 0, ...how[1](reply.slice(1), addressList) };
}
