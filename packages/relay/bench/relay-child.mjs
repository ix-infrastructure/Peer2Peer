// Copyright 2026 Ix Infrastructure Inc.
//
// The relay process load.mjs forks: dist/bin.js's relay, plus what the bench
// needs over the IPC channel (the same shape as resilience/child/relay-child.ts):
//   - a clock offset the parent moves forward (7-day expiry without waiting);
//   - `sweep`: runs one sweep now and reports how long it took;
//   - `stats`: memory, CPU time and the relay's internal map sizes (debugStats),
//     after a full GC when asked (`gc`, the child runs with --expose-gc), and
//     how long the store's hot calls took (`timings`, below).
//
// Store timings: transaction (the outermost write, including its COMMIT),
// putEnvelope, envelopesAfter, ackEnvelopes (per acked rid) and expireBatch
// are wrapped with a timer, so the bench can report SQLite write latency as
// the tables grow without changing the relay.
//
// It refuses to start unless it is bound to 127.0.0.1: the bench only ever
// drives a relay on this machine.

import { createHistogram } from "node:perf_hooks";
import { getHeapStatistics } from "node:v8";
import { loadConfig, createRelayCrypto, createLogger, Relay, SqliteStore } from "../dist/index.js";

let offsetMs = 0;
const now = () => Date.now() + offsetMs;
const send = (m) => process.send?.(m);

const crypto = createRelayCrypto();
const config = loadConfig(crypto);
if (config.host !== "127.0.0.1" || config.metricsHost !== "127.0.0.1") throw new Error("the bench relay must bind 127.0.0.1 only");
const log = createLogger({ level: config.logLevel, now });
const store = new SqliteStore(config.dbPath, { ...config.storage, warn: (msg, fields) => log.warn(msg, fields) });
const hists = {};
// `transaction` is the outermost write (it holds the COMMIT); `ackEnvelopes` is recorded per acked rid.
for (const name of ["transaction", "putEnvelope", "envelopesAfter", "ackEnvelopes", "expireBatch"]) {
  const h = (hists[name] = createHistogram());
  const orig = store[name].bind(store);
  let depth = 0;
  store[name] = (...args) => {
    if (depth > 0) return orig(...args);
    depth++;
    const t0 = process.hrtime.bigint();
    try {
      return orig(...args);
    } finally {
      depth--;
      const ns = Number(process.hrtime.bigint() - t0);
      const per = name === "ackEnvelopes" ? Math.max(1, args[2]?.length ?? 1) : 1;
      h.record(Math.max(1, Math.round(ns / per)));
    }
  };
}
const timings = (reset) => {
  const us = (ns) => Math.round(ns / 100) / 10;
  const out = {};
  for (const [name, h] of Object.entries(hists)) {
    if (h.count > 0) out[name] = { n: h.count, p50: us(h.percentile(50)), p99: us(h.percentile(99)), max: us(h.max) };
    if (reset) h.reset();
  }
  return out;
};

const relay = new Relay({ config, store, crypto, logger: log, now });
const port = await relay.listen();

process.on("message", (m) => {
  if (m.t === "advance") {
    offsetMs += m.ms;
    send({ t: "ack", id: m.id, offsetMs });
  } else if (m.t === "sweep") {
    const t0 = performance.now();
    void relay.sweep().then(() => send({ t: "ack", id: m.id, ms: performance.now() - t0 }));
  } else if (m.t === "stats") {
    if (m.gc) globalThis.gc?.();
    const cpu = process.cpuUsage();
    send({ t: "ack", id: m.id, stats: relay.debugStats({ reset: m.reset, store: m.store }), cpuUs: cpu.user + cpu.system, heapLimit: getHeapStatistics().heap_size_limit, timingsUs: m.timings ? timings(m.reset) : undefined });
  }
});

let stopping = false;
const stop = () => {
  if (stopping) return;
  stopping = true;
  relay.close().then(
    () => process.exit(0),
    () => process.exit(1),
  );
};
process.on("SIGTERM", stop);
// The parent died: never outlive it.
process.on("disconnect", stop);

send({ t: "ready", port, metricsPort: relay.metricsPort, pid: process.pid });
