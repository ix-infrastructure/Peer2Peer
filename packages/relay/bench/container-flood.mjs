// Copyright 2026 Ix Infrastructure Inc.
//
// The driver for container-flood.sh: replays load.mjs's near-limit flood (20
// addresses × 64 authenticated connections, each writing 95 KiB frames of
// JSON the relay must refuse, for 20 s) against a relay that is already
// running, while load.mjs's honest canary measures latency on its own thread.
// It polls the relay's /debug/stats every 250 ms and prints one JSON line.
//
// Usage: node bench/container-flood.mjs <port> <metricsPort> [seconds]
// Only 127.0.0.1: container-flood.sh runs it inside the relay container's
// network namespace.

import { Worker } from "node:worker_threads";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { authed, ipFor, makeDevice, mb, sleep } from "./lib.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const [PORT, MPORT, SECS = "20"] = process.argv.slice(2);
const port = Number(PORT);
const stats = async () => (await fetch(`http://127.0.0.1:${Number(MPORT)}/debug/stats`)).json();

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
await call("start", { pairs: 10, everyMs: 1000, space: 250 });

const conns = [];
await Promise.all(
  Array.from({ length: 20 }, async (_, i) => {
    for (let k = 0; k < 64; k++) conns.push(await authed(port, makeDevice("attacker"), { xff: ipFor(231, i), timeoutMs: 10_000 }));
  }),
);
const before = await stats();
await call("reset");

const frame = JSON.stringify({ t: "send", id: "x", pad: "y".repeat(95 * 1024 - 64) });
let stop = false;
let frames = 0;
const replies = {};
const loops = conns.map(async (c) => {
  c.onFrame = (f) => {
    const k = f.t === "error" ? f.code : f.t;
    replies[k] = (replies[k] ?? 0) + 1;
  };
  while (!stop && c.open) {
    if (c.ws.bufferedAmount < 1 << 20) {
      c.send(frame);
      frames++;
    }
    await sleep(10);
  }
});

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
const c = await call("snapshot");
for (const x of conns) x.terminate();
await call("stop");
await w.terminate();
console.log(
  JSON.stringify({
    relayDown: down,
    rssBeforeMB: mb(before.rssBytes),
    inboundBudgetMB: before.inbound ? mb(before.inbound.budgetBytes) : null,
    rssMaxMB: mb(peak.rss),
    arrayBuffersMaxMB: mb(peak.arrayBuffers),
    inboundHeldMaxMB: mb(peak.inboundHeld),
    parkedMax: peak.parked,
    attackerFrames: frames,
    replies,
    canary: { sent: c.sent, latencyMs: c.latencyMs, refused: c.refused, overdue: c.overdue5s, reconnects: c.reconnects, newcomerConnectMs: c.newcomerConnectMs, newcomerFailed: c.newcomerFailed },
  }),
);
