// Copyright 2026 Ix Infrastructure Inc.
//
// The driver for container-flood.sh. Against a relay that is already running,
// it runs one attack for `seconds` while two honest canaries, each on its own
// thread, measure delivery latency: load.mjs's (10 pairs, 1 KiB envelopes, one
// a second each, plus a new device every 2 s) and a large one (2 pairs, 60 KB
// envelopes, one every 2 s each), plus a slow uplink: a 63 KiB envelope written
// at 32 KB/s (256 kbit/s) every 4 s. It polls the relay's /debug/stats every
// 250 ms and prints one JSON line.
//   near-limit  load.mjs's flood: 20 addresses × 64 authenticated connections,
//               each writing 95 KiB frames of JSON the relay must refuse
//   fragments   4,000 authenticated connections from 160 IPv6 /64s, each
//               sending a 5 KiB fragment of a message every 200 ms (under the
//               relay's 16 KiB reserve at first), 18 of them (90 KiB, under the
//               frame limit), never finishing it; ws answers pings meanwhile
//   hold        the memory worst case: 1,440 authenticated connections from 36
//               IPv6 /64s, each writing 95 KiB of a 96 KiB frame at once, then
//               one more byte a second (run it with RELAY_ENV=LIMIT_MAX_CONNECTIONS=1500
//               and SECS=60)
//
// Usage: node bench/container-flood.mjs <port> <metricsPort> [seconds] [near-limit|fragments|hold]
// Only 127.0.0.1: container-flood.sh runs it inside the relay container's
// network namespace.

import { Worker } from "node:worker_threads";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { authed, ipFor, makeDevice, mb, sleep } from "./lib.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const [PORT, MPORT, SECS = "20", ATTACK = "near-limit"] = process.argv.slice(2);
const port = Number(PORT);
const stats = async () => (await fetch(`http://127.0.0.1:${Number(MPORT)}/debug/stats`)).json();

function canary(start) {
  const w = new Worker(join(here, "canary-worker.mjs"), { workerData: { port } });
  let nextId = 1;
  const pending = new Map();
  w.on("message", (m) => {
    const p = pending.get(m.id);
    pending.delete(m.id);
    if (m.ok) p?.resolve(m);
    else p?.reject(new Error(m.error));
  });
  const call = (cmd, a = {}) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      pending.set(id, { resolve, reject });
      w.postMessage({ ...a, cmd, id });
    });
  return { ready: call("start", start), call, stop: async () => (await call("stop"), await w.terminate()) };
}
const small = canary({ pairs: 10, everyMs: 1000, space: 250 });
const large = canary({ pairs: 2, everyMs: 2000, space: 251, size: 60_000 });
// A phone on a 256 kbit/s uplink: a 63 KiB envelope (a 65 KB frame) written at 32 KB/s, every 4 s.
const slow = canary({ pairs: 1, everyMs: 4000, space: 253, size: 63 * 1024, slowBps: 32_000 });
await Promise.all([small.ready, large.ready, slow.ready]);

const conns = [];
let stop = false;
let frames = 0;
const replies = {};
const count = (f) => {
  const k = f.t === "error" ? f.code : f.t;
  replies[k] = (replies[k] ?? 0) + 1;
};
/** A masked client frame (all-zero mask: the payload goes as written). */
const rawFrame = (opcode, fin, payload) => {
  const ext = payload.length < 126 ? 0 : 2;
  const h = Buffer.alloc(2 + ext + 4);
  h[0] = (fin ? 0x80 : 0) | opcode;
  h[1] = 0x80 | (ext ? 126 : payload.length);
  if (ext) h.writeUInt16BE(payload.length, 2);
  return Buffer.concat([h, payload]);
};
let loops = [];
if (ATTACK === "fragments" || ATTACK === "hold") {
  // fragments: 160 /64s × 25 connections; hold: 36 /64s × 40 (1,440, under a 1,500-connection limit): inside the per-/64 connection, auth and new-device limits.
  await Promise.all(
    Array.from({ length: ATTACK === "hold" ? 36 : 160 }, async (_, i) => {
      for (let k = 0; k < (ATTACK === "hold" ? 40 : 25); k++) {
        try {
          conns.push(await authed(port, makeDevice("attacker"), { xff: `2001:db8:${(i + 1).toString(16)}::1`, timeoutMs: 30_000 }));
        } catch {
          count({ t: "auth-failed" });
        }
      }
    }),
  );
} else {
  await Promise.all(
    Array.from({ length: 20 }, async (_, i) => {
      for (let k = 0; k < 64; k++) conns.push(await authed(port, makeDevice("attacker"), { xff: ipFor(231, i), timeoutMs: 10_000 }));
    }),
  );
}
const before = await stats();
await Promise.all([small.call("reset"), large.call("reset"), slow.call("reset")]);

if (ATTACK === "hold") {
  // Each connection writes 95 KiB of a frame declared 96 KiB long at once, then 1 byte
  // a second: it never finishes in the run, and always has a little progress to show.
  const len = 96 * 1024 - 64;
  const h = Buffer.alloc(14);
  h[0] = 0x81;
  h[1] = 0x80 | 127;
  h.writeUInt32BE(len, 6);
  const body = Buffer.alloc(95 * 1024, 0x78);
  loops = conns.map(async (c, i) => {
    c.onFrame = count;
    await sleep((i % 100) * 10);
    if (!c.open) return;
    c.ws._autoPong = false; // a pong would land inside the frame; this attacker simply doesn't answer pings
    c.ws._socket.write(Buffer.concat([h, body]));
    frames++;
    for (let k = 0; !stop && c.open && k < len - body.length - 1; k++) {
      await sleep(1000);
      c.ws._socket.write(Buffer.from("x"));
    }
  });
} else if (ATTACK === "fragments") {
  const piece = Buffer.alloc(5 * 1024, 0x78);
  loops = conns.map(async (c, i) => {
    c.onFrame = count;
    await sleep((i % 100) * 10);
    for (let k = 0; k < 18 && c.open && !stop; k++) {
      c.ws._socket.write(rawFrame(k === 0 ? 1 : 0, false, piece));
      frames++;
      await sleep(200);
    }
  });
} else {
  const frame = JSON.stringify({ t: "send", id: "x", pad: "y".repeat(95 * 1024 - 64) });
  loops = conns.map(async (c) => {
    c.onFrame = count;
    while (!stop && c.open) {
      if (c.ws.bufferedAmount < 1 << 20) {
        c.send(frame);
        frames++;
      }
      await sleep(10);
    }
  });
}

const peak = { rss: 0, arrayBuffers: 0, inboundHeld: 0, parked: 0 };
let down = false;
const t0 = Date.now();
while (Date.now() - t0 < Number(SECS) * 1000) {
  await sleep(250);
  try {
    const s = await stats();
    peak.rss = Math.max(peak.rss, s.rssBytes);
    peak.arrayBuffers = Math.max(peak.arrayBuffers, s.arrayBuffersBytes);
    peak.inboundHeld = Math.max(peak.inboundHeld, s.inbound?.heldBytes ?? 0);
    peak.parked = Math.max(peak.parked, s.inbound?.parked ?? 0);
  } catch {
    down = true;
    break;
  }
}
stop = true;
await Promise.all(loops);
const snap = async (cv) => {
  const { id: _id, ok: _ok, ...c } = await cv.call("snapshot");
  return { sent: c.sent, latencyMs: c.latencyMs, refused: c.refused, overdue: c.overdue5s, reconnects: c.reconnects, newcomerConnectMs: c.newcomerConnectMs, newcomerFailed: c.newcomerFailed };
};
const [cs, cl, cw] = [await snap(small), await snap(large), await snap(slow)];
const after = await stats().catch(() => undefined);
const open = conns.filter((x) => x.open).length;
for (const x of conns) x.terminate();
await Promise.all([small.stop(), large.stop(), slow.stop()]);
console.log(
  JSON.stringify({
    attack: ATTACK,
    attackers: conns.length,
    attackersOpenAtEnd: open,
    relayDown: down,
    rssBeforeMB: mb(before.rssBytes),
    inboundBudgetMB: before.inbound ? mb(before.inbound.budgetBytes) : null,
    rssMaxMB: mb(peak.rss),
    arrayBuffersMaxMB: mb(peak.arrayBuffers),
    inboundHeldMaxMB: mb(peak.inboundHeld),
    parkedMax: peak.parked,
    inboundAtEnd: after?.inbound,
    attackerFrames: frames,
    replies,
    canary: cs,
    largeCanary: cl,
    slowUplinkCanary: cw,
  }),
);
