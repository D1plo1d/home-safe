// Turns instruction counts from run.sh into estimated ESP32 timings.
//
//   node report.mjs <rv32imac release> [<rv32imac size>]
//
// Instruction counts are exact. Times are estimates: an emulator counts
// instructions, not cycles, so each count is multiplied by an assumed
// average number of clock cycles per instruction.

import { readFileSync } from "node:fs";

const CYCLES_PER_INSTRUCTION = 1.5;
// Both chips run the measured instruction set (RV32IMAC, no FPU).
const chips = {
  c6: { name: "ESP32-C6", hz: 160e6 },
  c5: { name: "ESP32-C5", hz: 240e6 },
};

function load(path) {
  const out = new Map();
  let done = false;
  for (const line of readFileSync(path, "utf8").split("\n")) {
    const [tag, name, value] = line.trim().split(",");
    if (tag === "BENCH") out.set(name, Number(value));
    if (line.trim() === "DONE") done = true;
    if (line.startsWith("PANIC")) throw new Error(`${path}: ${line}`);
  }
  if (!done) throw new Error(`${path}: benchmark did not finish`);
  return out;
}

const [countsPath, sizePath] = process.argv.slice(2);
if (!countsPath) {
  console.error("usage: report.mjs <rv32imac.csv> [<rv32imac-size.csv>]");
  process.exit(2);
}
const counts = load(countsPath);
const size = sizePath ? load(sizePath) : null;

const ms = (instructions, chip) =>
  (instructions * CYCLES_PER_INSTRUCTION * 1000) / chip.hz;

function fmtMs(x) {
  if (x >= 1000) return `${(x / 1000).toFixed(1)} s`;
  if (x >= 10) return `${x.toFixed(0)} ms`;
  if (x >= 1) return `${x.toFixed(1)} ms`;
  return `${(x * 1000).toFixed(0)} µs`;
}
const fmtCount = (n) =>
  n >= 1e9 ? `${(n / 1e9).toFixed(2)} G` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} M` : n >= 1e3 ? `${(n / 1e3).toFixed(0)} k` : `${n}`;

// Derived quantities, per instruction set.
function derive(m) {
  const d = new Map(m);
  // Inner session, device side: answering the hello, then checking the
  // client's confirmation.
  d.set("session_handshake_device", m.get("session_device_accept") + m.get("session_device_finish"));
  d.set("quic_receive_per_kb", m.get("quic_server_receive_32k") / 32);
  d.set("quic_send_per_kb", m.get("quic_server_send_32k") / 32);
  d.set("hw_send_per_kb", m.get("quic_hw_server_send_32k") / 32);
  d.set("hw_receive_per_kb", m.get("quic_hw_server_receive_32k") / 32);
  d.set("hw_picture_per_kb", m.get("quic_hw_server_datagrams_32k") / 32);
  // One kilobyte arriving from the browser: QUIC, then our inner decryption.
  d.set("inbound_per_kb_both_layers", d.get("quic_receive_per_kb") + m.get("chacha20poly1305_open_1k"));
  d.set("outbound_per_kb_both_layers", d.get("quic_send_per_kb") + m.get("chacha20poly1305_seal_1k"));
  return d;
}
const S = derive(counts);
const Z = size ? derive(size) : null;

const rows = [
  ["**First boot**"],
  ["Derive identity and pairing code", "device_boot_derive_secrets"],
  ["Of which the transport key (skipped once saved)", "transport_key_derive"],
  ["**Once a week**"],
  ["New transport certificate", "cert_build"],
  ["**Provisioning over sound**"],
  ["Listening, per 500 ms of audio", "modem_listen_idle_500ms", 500],
  ["Receiving the request", "modem_receive_request", "info_request_audio_ms"],
  ["Decrypting the request", "provision_open_request"],
  ["Encrypting the reply", "provision_seal_reply"],
  ["Generating the reply audio", "modem_transmit_reply", "info_reply_audio_ms"],
  ["**Connecting**"],
  ["QUIC + TLS 1.3 handshake, device side", "quic_handshake_server"],
  ["Inner ML-KEM handshake, device side", "session_handshake_device"],
  ["**Steady state, per kilobyte**"],
  ["Inbound: QUIC only", "quic_receive_per_kb"],
  ["Inbound: QUIC + inner decryption", "inbound_per_kb_both_layers"],
  ["Outbound: QUIC only", "quic_send_per_kb"],
  ["Outbound: QUIC + inner encryption", "outbound_per_kb_both_layers"],
  ["**The same, with the packets encrypted by the chip's hardware (not on these two)**"],
  ["Inbound: QUIC only", "hw_receive_per_kb"],
  ["Outbound: QUIC only", "hw_send_per_kb"],
  ["Outbound: a camera's pictures, all of it", "hw_picture_per_kb"],
  ["**Primitives**"],
  ["ML-KEM-768 key generation", "mlkem768_keygen"],
  ["ML-KEM-768 encapsulate", "mlkem768_encapsulate"],
  ["ML-KEM-768 decapsulate", "mlkem768_decapsulate"],
  ["X25519 public key", "x25519_public"],
  ["X25519 shared secret", "x25519_shared"],
  ["ChaCha20-Poly1305, 1 kB", "chacha20poly1305_seal_1k"],
  ["SHA-256, 1 kB", "sha256_1k"],
];

const lines = [];
lines.push(`| Operation | Instructions | ${chips.c6.name} est. | ${chips.c5.name} est. |`);
lines.push("|---|---:|---:|---:|");
for (const [label, key, audio] of rows) {
  if (!key) {
    lines.push(`| ${label} | | | |`);
    continue;
  }
  const audioMs = typeof audio === "string" ? counts.get(audio) : audio;
  const cell = (chip) => {
    const t = ms(S.get(key), chip);
    // For audio work, also show processing time as a share of real time.
    return audioMs ? `${fmtMs(t)} (${((t / audioMs) * 100).toFixed(0)}% of real time)` : fmtMs(t);
  };
  lines.push(`| ${label} | ${fmtCount(S.get(key))} | ${cell(chips.c6)} | ${cell(chips.c5)} |`);
}
console.log(lines.join("\n"));
console.log();
console.log(
  `Instructions are counted on RV32IMAC, the instruction set of both chips. Times assume ${CYCLES_PER_INSTRUCTION} clock cycles per instruction ` +
    `at ${chips.c6.hz / 1e6} MHz (${chips.c6.name}) and ${chips.c5.hz / 1e6} MHz (${chips.c5.name}).`,
);

if (Z) {
  const keys = ["quic_handshake_server", "session_handshake_device", "inbound_per_kb_both_layers", "modem_receive_request"];
  const ratios = keys.map((k) => `${(Z.get(k) / S.get(k)).toFixed(2)}x`);
  console.log();
  console.log(
    `Size-optimised build (opt-level "z") relative to the speed-optimised one: ` +
      `QUIC handshake ${ratios[0]}, inner handshake ${ratios[1]}, inbound data ${ratios[2]}, modem receive ${ratios[3]}.`,
  );
}
