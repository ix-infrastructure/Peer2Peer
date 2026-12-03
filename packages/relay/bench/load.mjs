#!/usr/bin/env node
// Copyright 2026 Ix Infrastructure Inc.
//
// Relay load bench: how much one relay handles, and where it stops. It forks a
// relay (relay-child.mjs: dist/ with a temp SQLite file, bound to 127.0.0.1)
// and drives it with simulated devices, each a user with its own identity
// key, device key and certificate, speaking the real protocol through
// @peer2peer/core: challenge auth, friend caps, sealed and signed envelopes,
// env/ack, first contact with proof of work. Load comes from worker threads
// (load-worker.mjs) so the client side isn't the bottleneck.
//
// Scenarios (--only, comma-separated; all by default):
//   connections  max concurrent authenticated connections, memory per connection, auth handshakes/s
//   throughput   envelopes/s at 1 KiB, 16 KiB, 32 KiB and 63 KiB, open loop in rate steps:
//                p50/p95/p99 end-to-end delivery latency (online to online)
//   storage      mailboxes filling up: SQLite size and write latency as the table grows,
//                drain after reconnect (queued then drained), and a 7-day expiry sweep of a big table
//   abuse        production limits: first-contact flood, bad-signature flood, oversized and
//                near-limit frames, slowloris (idle WebSockets and slow HTTP headers), many
//                connections from one address, each while an honest canary measures its latency
//   limits       the 512 MB / 1 CPU container of deploy/relay/compose.yaml: --max-old-space-size
//                (no cgroups on macOS), connections + throughput + a stuck receiver
//
// Usage (after building core and relay):
//   node bench/load.mjs [--only connections,throughput,...] [--workers 4] [--quick]
//                       [--conns 5000] [--rows 1000000] [--json out.json] [--cpu-prof DIR]
//                       [--sizes 1024,65536] [--rates 1000,2000] [--pairs 200]   (throughput only)
//                       [--attacks first-contact,auth]                         (abuse only: name filter)
//                       [--inbound-budget BYTES]   LIMIT_INBOUND_BUFFER_BYTES for every relay (default: the relay's own)
//
// --quick shrinks every scenario for a smoke run (about two minutes).
// --cpu-prof DIR runs the relay with --cpu-prof, one .cpuprofile per relay process.
//
// Client sockets are capped and paced (lib.mjs, MAX_CLIENT_SOCKETS): the machine running the bench runs
// out of ephemeral ports long before the relay runs out of anything, and that would break every
// other program on it. Connection counts here are the client's limit, not the relay's.
//
// Only 127.0.0.1. Many client networks are simulated with X-Forwarded-For
// (the relay runs with TRUST_PROXY=1), as packages/relay/resilience does.
// Every process and temp directory it makes is removed when it ends.

import { cpus, totalmem, platform, release, arch, loadavg } from "node:os";
import { createConnection } from "node:net";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { Worker } from "node:worker_threads";
import {
  Client,
  MAX_CLIENT_SOCKETS,
  RelayProc,
  authed,
  portGuard,
  friendCap,
  ipFor,
  makeDevice,
  mb,
  now,
  r1,
  ridOf,
  sampler,
  sealSized,
  sleep,
  solvePow,
  summary,
} from "./lib.mjs";

const here = dirname(fileURLToPath(import.meta.url));

const { values: args } = parseArgs({
  options: {
    only: { type: "string" },
    workers: { type: "string", default: "4" },
    quick: { type: "boolean", default: false },
    conns: { type: "string" },
    rows: { type: "string" },
    json: { type: "string" },
    "cpu-prof": { type: "string" },
    sizes: { type: "string" },
    rates: { type: "string" },
    pairs: { type: "string" },
    attacks: { type: "string" },
    "inbound-budget": { type: "string" },
  },
});
const QUICK = args.quick;
const ONLY = args.only ? new Set(args.only.split(",")) : undefined;
const want = (s) => !ONLY || ONLY.has(s);
const WORKERS = Number(args.workers);
const PROF_DIR = args["cpu-prof"] ? resolve(args["cpu-prof"]) : undefined;
if (PROF_DIR) mkdirSync(PROF_DIR, { recursive: true });
const profArgv = (name) => (PROF_DIR ? ["--cpu-prof", `--cpu-prof-dir=${PROF_DIR}`, `--cpu-prof-name=${name}.cpuprofile`] : []);

const results = { machine: machine(), scenarios: {} };
const log = (...a) => console.error(...a);

function machine() {
  return {
    cpu: cpus()[0]?.model,
    cores: cpus().length,
    memGB: Math.round(totalmem() / 2 ** 30),
    os: `${platform()} ${release()} ${arch()}`,
    node: process.version,
  };
}

// ---------------------------------------------------------------------------
// Worker pool

class Pool {
  constructor(n, port) {
    this.workers = Array.from({ length: n }, () => new Worker(join(here, "load-worker.mjs"), { workerData: { port } }));
    this.nextId = 1;
    this.pending = new Map();
    for (const w of this.workers) {
      w.on("message", (m) => {
        const p = this.pending.get(m.id);
        this.pending.delete(m.id);
        if (!p) return;
        if (m.ok) p.resolve(m);
        else p.reject(new Error(`worker ${m.error || "failed"}`));
      });
      w.on("error", (e) => log("worker error:", e));
    }
  }

  one(i, cmd, a = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.workers[i].postMessage({ ...a, cmd, id });
    });
  }

  /** Runs `cmd` on every worker; `a` may be a function of the worker index. */
  all(cmd, a = {}) {
    return Promise.all(this.workers.map((_, i) => this.one(i, cmd, typeof a === "function" ? a(i) : a)));
  }

  async close() {
    await Promise.all(this.workers.map((w) => w.terminate()));
  }
}

const sumErrors = (list) => {
  const out = {};
  for (const e of list) for (const [k, v] of Object.entries(e ?? {})) out[k] = (out[k] ?? 0) + v;
  return out;
};

/** Runs `fn(relay)` against a fresh relay; the relay and its temp dir are always removed. */
async function withRelay(opts, fn) {
  if (args["inbound-budget"]) opts = { ...opts, limits: { ...opts.limits, inboundBufferBytes: Number(args["inbound-budget"]) } };
  const relay = await RelayProc.start(opts);
  try {
    return await fn(relay);
  } finally {
    const crashed = !relay.alive();
    await relay.dispose();
    const errs = relay.errorLogs();
    if (crashed) log(`  !! relay exited: ${JSON.stringify(relay.exitInfo)}`);
    if (errs.length) log(`  relay error logs (${errs.length}):\n    ${errs.slice(0, 5).join("\n    ")}`);
  }
}

/** Limits lifted for capacity runs: the per-user, per-connection and per-address send budgets. */
const CAPACITY_LIMITS = {
  sendsPerMinute: 10_000_000,
  framesPerConnPerMinute: 10_000_000,
  sendBytesPerConnPerMinute: 2 ** 40,
  sendBytesPerIpPerMinute: 2 ** 40,
  sourceAcceptedBytesPerHour: 2 ** 40,
};

// ---------------------------------------------------------------------------
// 1. Connections

// macOS listens with a backlog of kern.ipc.somaxconn (128): more connects in flight than that are reset.
const CONNECT_CONCURRENCY = 24;
/** New connections per second per worker in the connections scenario (4 workers: 1,600/s at most). */
const CONN_RATE = 400;

function connRow(r, ms) {
  const ok = r.reduce((a, x) => a + x.ok, 0);
  return { ok, perSec: Math.round((ok / ms) * 1000), handshakeMs: summary(r.flatMap((x) => x.hs)), errors: sumErrors(r.map((x) => x.errors)) };
}

async function scenarioConnections() {
  // Bounded by the client machine, not the relay: see MAX_CLIENT_SOCKETS in lib.mjs.
  const target = Math.min(Number(args.conns ?? (QUICK ? 2000 : MAX_CLIENT_SOCKETS)), MAX_CLIENT_SOCKETS);
  const steps = QUICK ? [500, 2000] : [500, 1000, 2500, 5000].filter((s) => s <= target);
  if (!steps.includes(target) && target > steps[steps.length - 1]) steps.push(target);
  log(`\n== connections: up to ${target} authenticated connections (one user each, one address each)`);
  const out = { steps: [] };
  const limits = { maxConnections: target + 1000, maxUnauthConnections: 4000 };
  const first = await RelayProc.start({ limits, execArgv: profArgv("connections") });
  let relay = first;
  const pool = new Pool(WORKERS, relay.port);
  try {
    const base = await relay.stats({ gc: true });
    log(`  idle relay: rss ${mb(base.rssBytes)} MB, heap ${mb(base.heapUsedBytes)} MB`);
    out.idle = { rssMB: mb(base.rssBytes), heapMB: mb(base.heapUsedBytes) };
    let space = 0;
    for (const step of steps) {
      const have = out.steps.at(-1)?.connections ?? 0;
      const add = step - have;
      const smp = sampler(relay);
      const r = await pool.all("conns", () => ({ n: Math.ceil(add / WORKERS), concurrency: CONNECT_CONCURRENCY, space: 100 + space++, connectRate: CONN_RATE }));
      // The workers' own clocks: minting the users' keys and certificates happens before theirs start.
      const ms = Math.max(...r.map((x) => x.ms));
      const s = await smp.stop();
      await sleep(1000);
      const st = await relay.stats({ gc: true });
      const c = connRow(r, ms);
      const row = {
        connections: st.connections,
        newDevicesPerSec: c.perSec,
        handshakeMs: c.handshakeMs,
        errors: c.errors,
        rssMB: mb(st.rssBytes),
        heapMB: mb(st.heapUsedBytes),
        rssPerConnKB: Math.round((st.rssBytes - base.rssBytes) / 1024 / Math.max(1, st.connections)),
        heapPerConnKB: r1((st.heapUsedBytes - base.heapUsedBytes) / 1024 / Math.max(1, st.connections)),
        relayCpuPct: s.cpuPct,
      };
      out.steps.push(row);
      log(
        `  ${String(row.connections).padStart(6)} conns: +${add} new devices at ${row.newDevicesPerSec}/s (auth p50 ${c.handshakeMs.p50} p99 ${c.handshakeMs.p99} ms, relay CPU ${s.cpuPct}%), rss ${row.rssMB} MB (${row.rssPerConnKB} KB/conn), heap ${row.heapMB} MB (${row.heapPerConnKB} KB/conn)` +
          (Object.keys(row.errors).length ? ` errors ${JSON.stringify(row.errors)}` : ""),
      );
      if (row.connections < step * 0.9) {
        log("  stopping: fewer than 90% of the step connected");
        break;
      }
    }
    // An idle relay holding them all, across one heartbeat (30 s ping).
    await relay.stats({ reset: true });
    await sleep(QUICK ? 3000 : 35_000);
    const idle = await relay.stats({ reset: true });
    out.heldIdle = { connections: idle.connections, lagMs: idle.lagMs, rssMB: mb(idle.rssBytes) };
    log(`  held ${idle.connections} idle for ${QUICK ? 3 : 35} s (one heartbeat): event-loop delay p99 ${r1(idle.lagMs?.p99 ?? NaN)} ms, max ${r1(idle.lagMs?.max ?? NaN)} ms`);
    // Everyone drops and comes back: to the same relay (certificates cached), then to a restarted one (nothing cached).
    const storm = out.steps.at(-1)?.connections ?? 0;
    for (const [label, restart] of [
      [`reconnect storm, ${storm} devices, same relay (certificates cached)`, false],
      [`reconnect storm, ${storm} devices, after a restart (nothing cached)`, true],
    ]) {
      await pool.all("connsClose");
      await sleep(1500);
      // A new connect whose port matches a just-closed socket's TIME_WAIT is retried by the kernel
      // (seconds): drain them all first, or the storm measures the client's TCP stack.
      await portGuard(log, 300);
      if (restart) {
        await relay.stop();
        relay = await RelayProc.start({ limits, dir: first.dir, execArgv: profArgv("connections-restart") });
      }
      const smp = sampler(relay);
      const t0 = now();
      const r = await pool.all("reconnect", { concurrency: CONNECT_CONCURRENCY, port: relay.port, n: Math.ceil(storm / WORKERS), connectRate: CONN_RATE });
      const ms = now() - t0;
      const s = await smp.stop();
      const c = connRow(r, ms);
      out[restart ? "reconnectCold" : "reconnectWarm"] = { ...c, ms: Math.round(ms), relayCpuPct: s.cpuPct };
      log(`  ${label}: ${c.ok} devices in ${Math.round(ms)} ms = ${c.perSec}/s (auth p50 ${c.handshakeMs.p50} p99 ${c.handshakeMs.p99} ms, relay CPU ${s.cpuPct}%)` + (Object.keys(c.errors).length ? ` errors ${JSON.stringify(c.errors)}` : ""));
    }
    await pool.all("connsClose", { forget: true });
  } finally {
    await pool.close();
    if (relay !== first) await relay.stop();
    await first.dispose();
    for (const p of [first, relay]) if (p.errorLogs().length) log(`  relay error logs:\n    ${p.errorLogs().slice(0, 5).join("\n    ")}`);
  }
  results.scenarios.connections = out;
}

// ---------------------------------------------------------------------------
// 2. Throughput (online to online)

const SIZES = args.sizes ? args.sizes.split(",").map(Number) : [1024, 16 * 1024, 32 * 1024, 63 * 1024];
const RATES = {
  1024: [500, 1000, 2000, 4000, 6000, 8000, 10000, 12000, 16000, 20000],
  [16 * 1024]: [250, 500, 1000, 2000, 3000, 4000, 6000, 8000],
  [32 * 1024]: [100, 200, 400, 800, 1200, 1600, 2400],
  [63 * 1024]: [100, 200, 400, 600, 800, 1200, 1600],
};

async function throughputSweep(relay, pool, size, { rates, ms, stopAtP99 = 2000 }) {
  const rows = [];
  for (const rate of rates) {
    const smp = sampler(relay);
    await relay.stats({ reset: true });
    const r = await pool.all("run", { rate: rate / WORKERS, ms, size });
    const s = await smp.stop();
    const st = await relay.stats({ reset: true });
    const offered = r.reduce((a, x) => a + x.offered, 0);
    const sent = r.reduce((a, x) => a + x.sent, 0);
    const delivered = r.reduce((a, x) => a + x.delivered, 0);
    const skipped = r.reduce((a, x) => a + x.skipped, 0);
    const lat = summary(r.flatMap((x) => x.lat));
    const secs = ms / 1000;
    const row = {
      size,
      offeredPerSec: Math.round(offered / secs),
      acceptedPerSec: Math.round(sent / secs),
      deliveredPerSec: Math.round(delivered / secs),
      MBps: r1((delivered * size) / secs / 1e6),
      latencyMs: lat,
      clientBackedUp: skipped,
      errors: sumErrors(r.map((x) => x.errors)),
      relayCpuPct: s.cpuPct,
      relayRssMaxMB: s.rssMaxMB,
      loopLagP99Ms: r1(st.lagMs?.p99 ?? NaN),
    };
    rows.push(row);
    log(
      `  ${String(size).padStart(6)} B @ ${String(rate).padStart(5)}/s: accepted ${row.acceptedPerSec}/s, delivered ${row.deliveredPerSec}/s (${row.MBps} MB/s), latency p50 ${lat.p50} p95 ${lat.p95} p99 ${lat.p99} ms, relay CPU ${s.cpuPct}%, loop delay p99 ${row.loopLagP99Ms} ms, rss ${s.rssMaxMB} MB` +
        (skipped ? `, client backed up ${skipped}` : "") +
        (Object.keys(row.errors).length ? `, errors ${JSON.stringify(row.errors)}` : ""),
    );
    const keptUp = delivered >= offered * 0.95 && skipped === 0;
    if (!keptUp || !(lat.p99 < stopAtP99)) break;
    await sleep(500);
  }
  // Capacity: the highest step that delivered ≥ 95% of what was offered with p99 under 1 s.
  const ok = rows.filter((x) => x.deliveredPerSec >= x.offeredPerSec * 0.95 && x.clientBackedUp === 0 && x.latencyMs.p99 < 1000);
  return { rows, capacity: ok.length ? ok[ok.length - 1] : undefined };
}

async function scenarioThroughput() {
  const pairs = Number(args.pairs ?? (QUICK ? 40 : 200));
  const ms = QUICK ? 3000 : 8000;
  log(`\n== throughput: ${pairs} sender/receiver pairs online, open loop, ${ms / 1000} s per step (per-user send budgets lifted)`);
  const out = { pairs, stepSec: ms / 1000, sizes: {} };
  await withRelay({ limits: CAPACITY_LIMITS, execArgv: profArgv("throughput") }, async (relay) => {
    const pool = new Pool(WORKERS, relay.port);
    try {
      const su = await pool.all("setup", (i) => ({ pairs: pairs / WORKERS, sizes: SIZES, space: 10 + i }));
      log(`  envelope sizes: ${JSON.stringify(su[0].envBytes)}`);
      await pool.all("connect", { who: "both" });
      for (const size of SIZES) {
        const rates = args.rates ? args.rates.split(",").map(Number) : QUICK ? RATES[size].slice(0, 3) : (RATES[size] ?? RATES[1024]);
        out.sizes[size] = await throughputSweep(relay, pool, size, { rates, ms });
        const c = out.sizes[size].capacity;
        log(c ? `  -> ${size} B capacity: ${c.deliveredPerSec}/s at p95 ${c.latencyMs.p95} ms, p99 ${c.latencyMs.p99} ms` : `  -> ${size} B: no step met the bar`);
      }
      await pool.all("disconnect", { who: "both" });
    } finally {
      await pool.close();
    }
  });
  results.scenarios.throughput = out;
}

// ---------------------------------------------------------------------------
// 3. Storage: growth, drain after reconnect, 7-day expiry

async function scenarioStorage() {
  const pairs = QUICK ? 20 : 100;
  const rows = Number(args.rows ?? (QUICK ? 40_000 : 1_000_000));
  const rounds = QUICK ? 2 : 5;
  const perRound = Math.floor(rows / pairs / rounds);
  const size = 1024;
  log(`\n== storage: ${pairs} offline mailboxes filled to ${rows} envelopes of ${size} B in ${rounds} rounds; then drain; then 7-day expiry`);
  const out = { pairs, rows, size, growth: [] };
  await withRelay({ limits: { ...CAPACITY_LIMITS, mailboxEnvelopes: Math.max(10_000, Math.ceil(rows / pairs)) }, execArgv: profArgv("storage") }, async (relay) => {
    const pool = new Pool(WORKERS, relay.port);
    try {
      await pool.all("setup", (i) => ({ pairs: pairs / WORKERS, sizes: [size], space: 30 + i }));
      // Receivers authenticate once (so their mailboxes exist), then go offline.
      await pool.all("connect", { who: "both" });
      await pool.all("disconnect", { who: "receivers" });
      let total = 0;
      for (let round = 0; round < rounds; round++) {
        await relay.stats({ timings: true, reset: true });
        const t0 = now();
        const smp = sampler(relay);
        const r = await pool.all("fill", { perPair: perRound, size, window: 4 });
        const s = await smp.stop();
        const ms = now() - t0;
        const sent = r.reduce((a, x) => a + x.sent, 0);
        total += sent;
        const st = await relay.stats({ timings: true, reset: true, store: true });
        const row = {
          stored: st.store?.envelopes,
          insertedPerSec: Math.round((sent / ms) * 1000),
          sendRttMs: summary(r.flatMap((x) => x.rtt)),
          putEnvelopeUs: st.timingsUs?.putEnvelope,
          writeTxUs: st.timingsUs?.transaction,
          dbMB: mb(relay.dbBytes()),
          walMB: mb(relay.walBytes()),
          bytesPerEnvelope: Math.round((relay.dbBytes() - relay.walBytes()) / Math.max(1, st.store?.envelopes ?? 1)),
          relayCpuPct: s.cpuPct,
          rssMB: s.rssMaxMB,
          errors: sumErrors(r.map((x) => x.errors)),
        };
        out.growth.push(row);
        log(
          `  ${String(row.stored).padStart(8)} stored: ${row.insertedPerSec}/s, send→sent p50 ${row.sendRttMs.p50} p99 ${row.sendRttMs.p99} ms, store write (transaction incl. commit) p50 ${row.writeTxUs?.p50} p99 ${row.writeTxUs?.p99} max ${row.writeTxUs?.max} µs, db ${row.dbMB} MB incl. wal ${row.walMB} MB, ${row.bytesPerEnvelope} B/envelope in the db file, CPU ${s.cpuPct}%` +
            (Object.keys(row.errors).length ? ` errors ${JSON.stringify(row.errors)}` : ""),
        );
      }
      // Queued then drained: half of the receivers come back.
      const back = Math.floor(WORKERS / 2) || 1;
      await relay.stats({ timings: true, reset: true });
      const smp = sampler(relay);
      const t0 = now();
      const d = await Promise.all(Array.from({ length: back }, (_, i) => pool.one(i, "drain")));
      const ms = now() - t0;
      // The last acks are applied a turn or two later.
      await sleep(2000);
      const s = await smp.stop();
      const st = await relay.stats({ timings: true, reset: true, store: true });
      const delivered = d.reduce((a, x) => a + x.delivered, 0);
      out.drain = {
        receivers: (pairs / WORKERS) * back,
        envelopes: delivered,
        perSec: Math.round((delivered / ms) * 1000),
        firstEnvMs: r1(Math.min(...d.map((x) => x.firstEnvMs))),
        toCaughtUpMs: summary(d.flatMap((x) => x.toCaughtUp)),
        envelopesAfterUs: st.timingsUs?.envelopesAfter,
        ackUs: st.timingsUs?.ackEnvelopes,
        relayCpuPct: s.cpuPct,
        rssMB: s.rssMaxMB,
        storedAfter: st.store?.envelopes,
        dbMB: mb(relay.dbBytes()),
      };
      log(
        `  drain: ${out.drain.receivers} receivers took ${delivered} queued envelopes at ${out.drain.perSec}/s (first after ${out.drain.firstEnvMs} ms; caught-up p50 ${out.drain.toCaughtUpMs.p50} max ${out.drain.toCaughtUpMs.max} ms), ack ${out.drain.ackUs?.p50} µs per envelope (p50), CPU ${s.cpuPct}%, rss ${s.rssMB ?? s.rssMaxMB} MB; ${out.drain.storedAfter} left, db ${out.drain.dbMB} MB`,
      );
      // 7-day expiry of what is left, while an honest pair keeps talking.
      const canaryPool = new Pool(1, relay.port);
      try {
        await canaryPool.one(0, "setup", { pairs: 4, sizes: [1024], space: 60 });
        const left = (await relay.stats({ store: true })).store?.envelopes;
        await relay.advance(7 * 24 * 3600 * 1000 + 3600 * 1000);
        await canaryPool.one(0, "connect", { who: "both" });
        await relay.stats({ reset: true, timings: true });
        const canary = canaryPool.one(0, "run", { rate: 50, ms: 4000, size: 1024 });
        await sleep(300);
        const sweepMs = await relay.sweep();
        const c = await canary;
        const st2 = await relay.stats({ reset: true, timings: true, store: true });
        out.expiry = {
          expired: left - (st2.store?.envelopes ?? 0),
          sweepMs: Math.round(sweepMs),
          perSec: Math.round(((left - (st2.store?.envelopes ?? 0)) / sweepMs) * 1000),
          expireBatchUs: st2.timingsUs?.expireBatch,
          loopLagMs: st2.lagMs,
          canaryLatencyMs: summary(c.lat),
          canaryErrors: c.errors,
          dbMBAfter: mb(relay.dbBytes()),
        };
        log(
          `  7-day expiry: ${out.expiry.expired} envelopes in ${out.expiry.sweepMs} ms (${out.expiry.perSec}/s), batch p50 ${out.expiry.expireBatchUs?.p50} max ${out.expiry.expireBatchUs?.max} µs; event-loop delay p99 ${r1(st2.lagMs?.p99)} max ${r1(st2.lagMs?.max)} ms; canary p50 ${out.expiry.canaryLatencyMs.p50} p99 ${out.expiry.canaryLatencyMs.p99} max ${out.expiry.canaryLatencyMs.max} ms; db ${out.expiry.dbMBAfter} MB after (SQLite keeps freed pages)`,
        );
        await canaryPool.one(0, "disconnect", { who: "both" });
      } finally {
        await canaryPool.close();
      }
      await pool.all("disconnect", { who: "both" });
    } finally {
      await pool.close();
    }
  });
  results.scenarios.storage = out;
}

// ---------------------------------------------------------------------------
// 4. Abuse, at production limits

/** The canary (canary-worker.mjs), on its own thread so attacker work in this one can't delay its clock. */
async function startCanary(relay) {
  const w = new Worker(join(here, "canary-worker.mjs"), { workerData: { port: relay.port } });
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
  return {
    reset: () => call("reset"),
    snapshot: async () => {
      const { id: _id, ok: _ok, ...s } = await call("snapshot");
      return s;
    },
    stop: async () => {
      await call("stop");
      await w.terminate();
    },
  };
}

/**
 * Runs an attack for `ms` while the canary measures; reports both and the relay's peaks.
 * Anything slow on the attacker's side (minting identities, sealing) is done before, outside the window.
 */
/** --attacks a,b: only the attacks whose names contain one of these (the baseline always runs). */
const wantAttack = (name) => !args.attacks || name.startsWith("baseline") || args.attacks.split(",").some((a) => name.includes(a));

async function attack(relay, canary, name, ms, fn) {
  await portGuard(log);
  await canary.reset();
  await relay.stats({ reset: true });
  const smp = sampler(relay);
  const t0 = now();
  let stopped = false;
  const ctl = { get stopped() { return stopped; } };
  const attacker = fn(ctl);
  await sleep(ms);
  stopped = true;
  const a = await attacker;
  const s = await smp.stop();
  const wall = now() - t0;
  const st = await relay.stats({ reset: true });
  const c = await canary.snapshot();
  const healthy = relay.alive();
  const row = {
    attack: name,
    seconds: r1(wall / 1000),
    attacker: a,
    canary: c,
    relay: { alive: healthy, cpuPct: s.cpuPct, rssMaxMB: s.rssMaxMB, heapMaxMB: s.heapMaxMB, loopLagP99Ms: r1(st.lagMs?.p99 ?? NaN), loopLagMaxMs: r1(st.lagMs?.max ?? NaN), connections: st.connections, unauth: st.unauthConnections },
  };
  log(
    `  [${name}] attacker ${JSON.stringify(a)}\n` +
      `      canary: ${c.sent} sent, p50 ${c.latencyMs.p50} p99 ${c.latencyMs.p99} max ${c.latencyMs.max} ms, refused ${JSON.stringify(c.refused)}, overdue ${c.overdue5s}, reconnects ${c.reconnects}; newcomers p50 ${c.newcomerConnectMs.p50} p99 ${c.newcomerConnectMs.p99} ms, ${c.newcomerFailed} failed\n` +
      `      relay: ${healthy ? "up" : "DOWN"}, CPU ${s.cpuPct}%, rss max ${s.rssMaxMB} MB, loop delay p99 ${row.relay.loopLagP99Ms} max ${row.relay.loopLagMaxMs} ms, ${st.connections} conns (${st.unauthConnections} unauth)`,
  );
  return row;
}

const countInto = (o, k) => (o[k] = (o[k] ?? 0) + 1);
const errKey = (e) => (e.status ? `HTTP ${e.status}` : e.code ?? e.message);
const mint = (n, label) => Array.from({ length: n }, () => makeDevice(label));
/** One bit of a JWS's signature flipped: it parses and passes every cheap check, and fails the signature. */
const badSig = (jws) => jws.slice(0, -3) + (jws.at(-3) === "A" ? "B" : "A") + jws.slice(-2);

/** Authenticates pre-minted attackers ({device, ip}), each address's in turn, until stopped. */
async function attackerConns(relay, list, ctl) {
  const conns = [];
  const errs = {};
  const byIp = new Map();
  for (const x of list) byIp.set(x.ip, [...(byIp.get(x.ip) ?? []), x]);
  await Promise.all(
    [...byIp.values()].map(async (mine) => {
      for (const x of mine) {
        if (ctl.stopped) break;
        try {
          conns.push({ ...x, c: await authed(relay.port, x.device, { xff: x.ip, timeoutMs: 5000 }) });
        } catch (e) {
          countInto(errs, errKey(e));
        }
      }
    }),
  );
  return { conns, errs };
}

async function scenarioAbuse() {
  const ms = QUICK ? 8000 : 20_000;
  log(`\n== abuse: production default limits (TRUST_PROXY=1, addresses via X-Forwarded-For), ${ms / 1000} s per attack, canary of 10 honest pairs at 1 msg/s each + a new device every 2 s`);
  const out = { attacks: [] };
  await withRelay({ execArgv: profArgv("abuse") }, async (relay) => {
    const canary = await startCanary(relay);
    try {
      await sleep(2000);
      out.attacks.push(await attack(relay, canary, "baseline (no attack)", QUICK ? 4000 : 10_000, async () => ({})));

      // a) First-contact flood: cap-less `contact` envelopes, half to a real mailbox (the victim's), half to an unknown one.
      {
        const victim = makeDevice("victim");
        const ghost = makeDevice("nobody");
        const vc = await authed(relay.port, victim, { xff: ipFor(240, 1) });
        let gotAtVictim = 0;
        vc.onEnv = (text) => {
          gotAtVictim++;
          vc.send({ t: "ack", rids: [ridOf(text)] });
        };
        for (const [label, nIps, perIp, space] of [
          ["first-contact flood, 1 address", 1, 200, 210],
          ["first-contact flood, 200 addresses", 200, 5, 211],
        ]) {
          if (!wantAttack(label)) continue;
          gotAtVictim = 0;
          const list = [];
          for (let i = 0; i < nIps; i++)
            for (const device of mint(perIp, "attacker")) list.push({ device, ip: ipFor(space, i), envs: [sealSized(device, victim, 1024, "contact"), sealSized(device, ghost, 1024, "contact")] });
          out.attacks.push(
            await attack(relay, canary, label, ms, async (ctl) => {
              const { conns, errs } = await attackerConns(relay, list, ctl);
              const res = {};
              let frames = 0;
              await Promise.all(
                conns.map(async ({ c, envs }) => {
                  const pows = envs.map((e) => (c.hello.pow > 0 ? solvePow(e, c.hello.pow) : undefined));
                  let i = 0;
                  c.onFrame = (f) => countInto(res, f.t === "error" ? f.code : f.t);
                  while (!ctl.stopped && c.open) {
                    const k = i++ % 2;
                    const to = k === 0 ? victim : ghost;
                    c.send({ t: "send", id: "x", to: to.userId, tdid: to.did, env: envs[k], ...(pows[k] ? { pow: pows[k] } : {}) });
                    frames++;
                    await sleep(20);
                  }
                }),
              );
              await sleep(300);
              for (const { c } of conns) c.terminate();
              return { identities: conns.length, authErrors: errs, frames, replies: res, storedAtVictim: gotAtVictim };
            }),
          );
        }
        vc.terminate();
      }

      // b) Bad-signature flood: authenticated senders whose envelopes fail only the signature check (CPU, not storage).
      for (const [label, nIps, perIp, size, space] of [
        ["bad-signature flood, 1 address, 63 KiB", 1, 64, 63 * 1024, 220],
        ["bad-signature flood, 50 addresses, 63 KiB", 50, 8, 63 * 1024, 221],
        ["bad-signature flood, 50 addresses, 1 KiB", 50, 8, 1024, 222],
      ]) {
        if (!wantAttack(label)) continue;
        const sink = makeDevice("sink");
        const list = [];
        for (let i = 0; i < nIps; i++)
          for (const device of mint(perIp, "attacker")) {
            list.push({ device, ip: ipFor(space, i), frame: JSON.stringify({ t: "send", id: "x", to: sink.userId, tdid: sink.did, env: badSig(sealSized(device, sink, size)), cap: friendCap(sink, device.userId) }) });
          }
        // Authenticated before the window: the attack is what they send.
        const { conns, errs } = await attackerConns(relay, list, { stopped: false });
        out.attacks.push(
          await attack(relay, canary, label, ms, async (ctl) => {
            const res = {};
            let frames = 0;
            await Promise.all(
              conns.map(async ({ c, frame }) => {
                c.onFrame = (f) => countInto(res, f.t === "error" ? f.code : f.t);
                while (!ctl.stopped && c.open) {
                  if (c.ws.bufferedAmount < 1 << 20) {
                    c.send(frame);
                    frames++;
                  }
                  await sleep(5);
                }
              }),
            );
            for (const { c } of conns) c.terminate();
            return { connections: conns.length, authErrors: errs, frames, replies: res };
          }),
        );
      }

      // c) Authentication flood: every attempt a certificate the relay hasn't seen (new keys), from many IPv6 /64s.
      for (const [label, valid] of [
        ["auth flood, unseen valid certificates, 400 IPv6 /64s", true],
        ["auth flood, unseen certificates with a bad signature, 400 IPv6 /64s", false],
      ]) {
        if (!wantAttack(label)) continue;
        const certs = mint(QUICK ? 1500 : 4000, "auth-flood").map((d) => (valid ? d : { ...d, cert: badSig(d.cert) }));
        out.attacks.push(
          await attack(relay, canary, label, ms, async (ctl) => {
            const res = {};
            let k = 0;
            await Promise.all(
              Array.from({ length: 400 }, async (_, i) => {
                const ip = `2001:db8:${(0x100 + i).toString(16)}:1::1`;
                while (!ctl.stopped) {
                  const d = certs[k++ % certs.length];
                  try {
                    const c = await Client.connect(relay.port, { xff: ip, timeoutMs: 5000 });
                    const r = await c.auth(d, 5000);
                    countInto(res, r.t === "ok" ? "ok" : r.code);
                    c.terminate();
                  } catch (e) {
                    countInto(res, errKey(e));
                    await sleep(250);
                  }
                }
              }),
            );
            return { attempts: k, outcomes: res };
          }),
        );
      }

      // d) Oversized frames (past the 96 KiB frame cap), and near-limit garbage the relay must parse.
      if (wantAttack("oversized frames")) out.attacks.push(
        await attack(relay, canary, "oversized frames (1 MiB), 20 addresses reconnecting", ms, async (ctl) => {
          const big = "x".repeat(1 << 20);
          const res = {};
          let frames = 0;
          await Promise.all(
            Array.from({ length: 20 }, async (_, i) => {
              while (!ctl.stopped) {
                try {
                  const c = await Client.connect(relay.port, { xff: ipFor(230, i), timeoutMs: 5000 });
                  c.send(big);
                  frames++;
                  countInto(res, `close ${await c.closed}`);
                } catch (e) {
                  countInto(res, errKey(e));
                  await sleep(200);
                }
              }
            }),
          );
          return { frames, outcomes: res };
        }),
      );
      if (wantAttack("near-limit garbage frames")) {
        const list = [];
        for (let i = 0; i < 20; i++) for (const device of mint(64, "attacker")) list.push({ device, ip: ipFor(231, i) });
        // Valid JSON the relay parses in full before refusing it.
        const frame = JSON.stringify({ t: "send", id: "x", pad: "y".repeat(95 * 1024 - 64) });
        const { conns, errs } = await attackerConns(relay, list, { stopped: false });
        out.attacks.push(
          await attack(relay, canary, "near-limit garbage frames (95 KiB), 20 addresses × 64 authenticated", ms, async (ctl) => {
            const res = {};
            let frames = 0;
            await Promise.all(
              conns.map(async ({ c }) => {
                c.onFrame = (f) => countInto(res, f.t === "error" ? f.code : f.t);
                while (!ctl.stopped && c.open) {
                  if (c.ws.bufferedAmount < 1 << 20) {
                    c.send(frame);
                    frames++;
                  }
                  await sleep(10);
                }
              }),
            );
            for (const { c } of conns) c.terminate();
            return { connections: conns.length, authErrors: errs, frames, replies: res };
          }),
        );
      }

      // e) Slowloris: idle unauthenticated WebSockets, and raw TCP sockets dribbling HTTP headers.
      if (wantAttack("idle unauthenticated")) out.attacks.push(
        await attack(relay, canary, "idle unauthenticated WebSockets, 300 addresses × 8", ms, async (ctl) => {
          const held = [];
          const res = {};
          await Promise.all(
            Array.from({ length: 300 }, async (_, i) => {
              for (let k = 0; k < 8 && !ctl.stopped; k++) {
                try {
                  held.push(await Client.connect(relay.port, { xff: ipFor(232, i), timeoutMs: 5000 }));
                  countInto(res, "opened");
                } catch (e) {
                  countInto(res, errKey(e));
                }
              }
            }),
          );
          while (!ctl.stopped) await sleep(200);
          const stillOpen = held.filter((c) => c.open).length;
          const closes = {};
          for (const c of held) if (c.closeCode !== undefined) countInto(closes, c.closeCode);
          await Promise.all(held.map((c) => c.terminate()));
          return { attempts: res, stillOpenAtEnd: stillOpen, closeCodes: closes };
        }),
      );
      if (wantAttack("slow HTTP headers")) out.attacks.push(
        await attack(relay, canary, "slow HTTP headers (raw TCP), one address, 2000 sockets", ms, async (ctl) => {
          const socks = [];
          let opened = 0;
          let closedByRelay = 0;
          for (let i = 0; i < 2000 && !ctl.stopped; i++) {
            const s = createConnection({ host: "127.0.0.1", port: relay.port });
            s.on("error", () => {});
            s.on("close", () => {
              if (!s.byUs) closedByRelay++;
            });
            s.once("connect", () => {
              opened++;
              s.write(`GET /v3 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 10.233.0.1\r\n`);
            });
            socks.push(s);
            if (i % 50 === 49) await sleep(20);
          }
          // One header byte every 2 s keeps each request "in progress".
          while (!ctl.stopped) {
            for (const s of socks) if (!s.destroyed) s.write("X");
            await sleep(2000);
          }
          const alive = socks.filter((s) => !s.destroyed).length;
          for (const s of socks) {
            s.byUs = true;
            s.destroy();
          }
          return { sockets: socks.length, opened, stillOpenAtEnd: alive, closedByRelay };
        }),
      );

      // f) Many connections from one address: IPv4 (512 cap, 120 connects/min) and an IPv6 /64 (64 cap).
      for (const [label, xffFn] of [
        ["many connections from one IPv4 address", () => "10.234.0.1"],
        ["many connections from one IPv6 /64", (i) => `2001:db8:234:1::${(i + 1).toString(16)}`],
      ]) {
        if (!wantAttack(label)) continue;
        const devices = mint(QUICK ? 600 : 2000, "one-address");
        out.attacks.push(
          await attack(relay, canary, label, ms, async (ctl) => {
            const res = {};
            const held = [];
            let i = 0;
            await Promise.all(
              Array.from({ length: 16 }, async () => {
                while (!ctl.stopped && i < devices.length) {
                  const k = i++;
                  try {
                    held.push(await authed(relay.port, devices[k], { xff: xffFn(k), timeoutMs: 5000 }));
                    countInto(res, "authed");
                  } catch (e) {
                    countInto(res, errKey(e));
                  }
                }
              }),
            );
            const open = held.filter((c) => c.open).length;
            await Promise.all(held.map((c) => c.terminate()));
            return { attempts: i, outcomes: res, heldOpen: open };
          }),
        );
        // A fresh per-address connect window for the next attack.
        await relay.advance(61_000);
      }
    } finally {
      out.canaryEnd = await canary.snapshot();
      await canary.stop();
    }
  });
  results.scenarios.abuse = out;
}

// ---------------------------------------------------------------------------
// 5. The 512 MB / 1 CPU container

async function scenarioLimits() {
  const heap = 256;
  log(`\n== limits: the compose.yaml container (512 MB, 1 CPU). No cgroups on macOS: --max-old-space-size=${heap} (about what Node picks in a 512 MB cgroup), RSS checked against 512 MB, CPU is one JS thread`);
  const out = { heapMB: heap };
  const conns = QUICK ? 2000 : MAX_CLIENT_SOCKETS - 500;
  await withRelay({ limits: { ...CAPACITY_LIMITS, maxConnections: conns + 1000, maxUnauthConnections: 4000, mailboxEnvelopes: 200 }, execArgv: [`--max-old-space-size=${heap}`, ...profArgv("limits")] }, async (relay) => {
    const pool = new Pool(WORKERS, relay.port);
    try {
      const st0 = await relay.stats();
      out.heapLimitMB = mb(st0.heapLimit);
      const smp = sampler(relay);
      const c = await pool.all("conns", (i) => ({ n: Math.ceil(conns / WORKERS), concurrency: CONNECT_CONCURRENCY, space: 150 + i, connectRate: CONN_RATE }));
      const ok = c.reduce((a, x) => a + x.ok, 0);
      const st1 = await relay.stats({ gc: true });
      log(`  ${ok} connections held: rss ${mb(st1.rssBytes)} MB, heap ${mb(st1.heapUsedBytes)} of ${out.heapLimitMB} MB`);
      out.connections = { held: ok, rssMB: mb(st1.rssBytes), heapMB: mb(st1.heapUsedBytes) };
      // Throughput on top of the held connections.
      await pool.all("setup", (i) => ({ pairs: 25, sizes: [1024, 63 * 1024], space: 160 + i }));
      await pool.all("connect", { who: "both" });
      out.throughput1k = await throughputSweep(relay, pool, 1024, { rates: QUICK ? [1000, 2000] : [2000, 4000, 6000, 8000, 10000], ms: QUICK ? 3000 : 6000 });
      out.throughput63k = await throughputSweep(relay, pool, 63 * 1024, { rates: QUICK ? [200] : [200, 400, 800], ms: QUICK ? 3000 : 6000 });
      // A receiver that stops reading its socket while 63 KiB envelopes pour in (backpressure under the heap cap).
      const stuck = makeDevice("stuck");
      const sc = await authed(relay.port, stuck, { xff: "10.170.0.1" });
      sc.ws._socket.pause();
      const senders = [];
      for (let i = 0; i < 20; i++) {
        const d = makeDevice("to-stuck");
        senders.push({ d, c: await authed(relay.port, d, { xff: ipFor(171, i) }), frame: JSON.stringify({ t: "send", id: "s", to: stuck.userId, tdid: stuck.did, env: sealSized(d, stuck, 63 * 1024), cap: friendCap(stuck, d.userId) }) });
      }
      let sent = 0;
      const t0 = now();
      while (now() - t0 < (QUICK ? 3000 : 10_000)) {
        for (const s of senders) {
          if (s.c.ws.bufferedAmount < 1 << 20) {
            s.c.send(s.frame);
            sent++;
          }
        }
        await sleep(10);
      }
      await sleep(1000);
      const st2 = await relay.stats({ gc: true });
      out.stuckReceiver = { sentMB: mb(sent * 63 * 1024), rssMB: mb(st2.rssBytes), heapMB: mb(st2.heapUsedBytes), alive: relay.alive() };
      log(`  stuck receiver: ${out.stuckReceiver.sentMB} MB of 63 KiB envelopes sent at it; relay rss ${out.stuckReceiver.rssMB} MB, heap ${out.stuckReceiver.heapMB} MB, ${relay.alive() ? "up" : "DOWN"}`);
      sc.terminate();
      for (const s of senders) s.c.terminate();
      const s = await smp.stop();
      out.peak = { rssMaxMB: s.rssMaxMB, heapMaxMB: s.heapMaxMB, under512: s.rssMaxMB < 512, alive: relay.alive() };
      log(`  peak over the whole run: rss ${s.rssMaxMB} MB (${s.rssMaxMB < 512 ? "under" : "OVER"} 512 MB), heap ${s.heapMaxMB} MB; relay ${relay.alive() ? "up" : "DOWN"}`);
      await pool.all("disconnect", { who: "both" });
      await pool.all("connsClose");
    } finally {
      await pool.close();
    }
  });
  results.scenarios.limits = out;
}

// ---------------------------------------------------------------------------

async function main() {
  log(`relay load bench on ${results.machine.cpu} (${results.machine.cores} cores, ${results.machine.memGB} GB), ${results.machine.os}, Node ${results.machine.node}; ${WORKERS} load workers${QUICK ? ", --quick" : ""}`);
  const t0 = now();
  // The machine's own load average, before and after each scenario: numbers from a busy machine aren't comparable.
  const load = () => loadavg().map((x) => r1(x));
  results.loadavg = {};
  for (const [name, fn] of [
    ["connections", scenarioConnections],
    ["throughput", scenarioThroughput],
    ["storage", scenarioStorage],
    ["abuse", scenarioAbuse],
    ["limits", scenarioLimits],
  ]) {
    if (!want(name)) continue;
    await portGuard(log);
    const before = load();
    try {
      await fn();
    } catch (e) {
      // One scenario failing (often the client machine running out of something) doesn't stop the others.
      log(`  !! ${name} failed: ${e.stack ?? e}`);
      results.scenarios[name] = { ...(results.scenarios[name] ?? {}), failed: String(e.message ?? e) };
      process.exitCode = 1;
    }
    results.loadavg[name] = { before, after: load() };
    log(`  (machine load average before ${before.join(" ")}, after ${load().join(" ")})`);
  }
  log(`\ndone in ${Math.round((now() - t0) / 1000)} s`);
  if (args.json) writeFileSync(args.json, JSON.stringify(results, null, 2) + "\n");
}

try {
  await main();
} catch (e) {
  log(e);
  process.exitCode = 1;
}
process.exit();
