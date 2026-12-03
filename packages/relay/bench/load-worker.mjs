// Copyright 2026 Ix Infrastructure Inc.
//
// A load-generating worker thread for load.mjs. One relay can outrun one
// client thread (signing auth challenges, parsing frames), so load.mjs
// spreads the simulated devices over several of these. Each worker owns whole
// sender/receiver pairs, so a delivery's latency is measured on one clock.
//
// Commands (parentPort messages, each answered with {id, ...result}):
//   setup    {pairs, sizes, space}    mint pairs: two users, their devices, the receiver's friend cap, sealed envelopes
//   connect  {who}                    connect + authenticate senders and/or receivers
//   run      {rate, ms, size}         open-loop sends at `rate`/s for `ms`, receivers acking; delivery latency
//   fill     {perPair, size, window}  receivers offline: closed-loop sends, send→sent latency (the store write path)
//   drain    {}                       receivers reconnect: time to caught-up and drain rate
//   disconnect {who}
//   conns    {n, concurrency, space}  n fresh users, each connecting and authenticating once; held open
//   reconnect {concurrency, port}     the same users connect again (a reconnect storm, e.g. after a restart)
//   connsClose {forget}
//
// Every envelope, certificate, cap and auth signature is made with
// @peer2peer/core. The relay doesn't deduplicate envelopes, so each pair
// cycles a small pool of real sealed envelopes: the relay does the same work
// (parse, signature check, store, deliver) as for fresh ones.

import { parentPort, workerData } from "node:worker_threads";
import { authed, friendCap, makeDevice, ipFor, now, ridOf, sealSized, setConnectRate, sleep } from "./lib.mjs";

const PORT = workerData.port;
const POOL = 4;
const MAX_BUFFERED = 4 * 1024 * 1024;

let pairs = [];
let held = [];
let heldDevices = [];

function frameFor(pair, env) {
  // A fixed id per pool entry: replies are counted, not matched.
  return JSON.stringify({ t: "send", id: "b", to: pair.receiver.userId, tdid: pair.receiver.did, env, cap: pair.cap });
}

async function setup({ pairs: n, sizes, space }) {
  pairs = [];
  for (let i = 0; i < n; i++) {
    const sender = makeDevice("bench-sender");
    const receiver = makeDevice("bench-receiver");
    const pair = { i, sender, receiver, cap: friendCap(receiver, sender.userId), frames: {}, sIp: ipFor(space, 2 * i), rIp: ipFor(space, 2 * i + 1) };
    for (const size of sizes) {
      pair.frames[size] = [];
      for (let k = 0; k < POOL; k++) pair.frames[size].push(frameFor(pair, sealSized(sender, receiver, size)));
    }
    pairs.push(pair);
  }
  const f = pairs[0]?.frames;
  return { pairs: pairs.length, envBytes: f ? Object.fromEntries(Object.entries(f).map(([s, a]) => [s, JSON.parse(a[0]).env.length])) : {} };
}

function resetCounters(pair) {
  pair.sendTimes = [];
  pair.recvIdx = 0;
  pair.tainted = false;
  pair.sent = 0;
  pair.errors = {};
  pair.replies = 0;
}

function wireSender(pair) {
  pair.sc.onFrame = (f) => {
    pair.replies++;
    if (f.t === "sent") pair.sent++;
    else if (f.t === "error") {
      pair.errors[f.code] = (pair.errors[f.code] ?? 0) + 1;
      // A refused send breaks the FIFO match of sends to deliveries: stop timing this pair.
      pair.tainted = true;
    }
  };
}

let lat = [];
let delivered = 0;
let firstEnvAt = 0;
let lastEnvAt = 0;

function wireReceiver(pair) {
  const rc = pair.rc;
  let rids = [];
  let timer;
  const flush = () => {
    timer = undefined;
    if (rids.length === 0 || !rc.open) return;
    rc.send({ t: "ack", rids });
    rids = [];
  };
  rc.onEnv = (text) => {
    const t = now();
    delivered++;
    if (!firstEnvAt) firstEnvAt = t;
    lastEnvAt = t;
    if (!pair.tainted && pair.sendTimes) {
      const s = pair.sendTimes[pair.recvIdx++];
      if (s !== undefined) lat.push(t - s);
    }
    pair.got = (pair.got ?? 0) + 1;
    rids.push(ridOf(text));
    if (rids.length >= 512) flush();
    else timer ??= setTimeout(flush, 5);
  };
  rc.onFrame = (f) => {
    if (f.t === "caught-up") {
      pair.caughtUpAt = now();
      pair.onCaughtUp?.();
    }
  };
}

async function pool(items, concurrency, fn) {
  let next = 0;
  const out = [];
  await Promise.all(
    Array.from({ length: Math.min(concurrency, items.length) }, async () => {
      while (next < items.length) {
        const i = next++;
        out[i] = await fn(items[i], i);
      }
    }),
  );
  return out;
}

async function connect({ who }) {
  const errs = {};
  await pool(pairs, 16, async (pair) => {
    try {
      if (who !== "receivers") {
        pair.sc = await authed(PORT, pair.sender, { xff: pair.sIp });
        wireSender(pair);
      }
      if (who !== "senders") {
        pair.caughtUpAt = undefined;
        pair.rc = await authed(PORT, pair.receiver, { xff: pair.rIp });
        wireReceiver(pair);
      }
    } catch (e) {
      errs[e.code ?? e.message] = (errs[e.code ?? e.message] ?? 0) + 1;
    }
  });
  return { errors: errs };
}

async function disconnect({ who }) {
  await Promise.all(
    pairs.flatMap((p) => [who !== "receivers" ? p.sc?.close() : undefined, who !== "senders" ? p.rc?.close() : undefined]),
  );
  for (const p of pairs) {
    if (who !== "receivers") p.sc = undefined;
    if (who !== "senders") p.rc = undefined;
  }
  return {};
}

/** Open loop: `rate` sends per second spread over the pairs, whatever the relay answers. */
async function run({ rate, ms, size }) {
  lat = [];
  delivered = 0;
  for (const p of pairs) resetCounters(p);
  const live = pairs.filter((p) => p.sc?.open);
  const t0 = now();
  let offered = 0;
  let skipped = 0;
  let rr = 0;
  while (now() - t0 < ms) {
    const due = Math.floor(((now() - t0) / 1000) * rate) - offered;
    for (let k = 0; k < due; k++) {
      const p = live[rr++ % live.length];
      offered++;
      // The client can't push faster than TCP drains: count it, don't buffer without bound.
      if (p.sc.ws.bufferedAmount > MAX_BUFFERED) {
        skipped++;
        p.tainted = true;
        continue;
      }
      const frames = p.frames[size];
      p.sendTimes.push(now());
      p.sc.send(frames[p.sendTimes.length % POOL]);
    }
    await sleep(2);
  }
  const sendEnd = now();
  // Let deliveries and replies arrive (bounded).
  const want = offered - skipped;
  const deadline = now() + 10_000;
  while (now() < deadline) {
    const replies = live.reduce((a, p) => a + p.replies, 0);
    if (replies >= want && delivered >= live.reduce((a, p) => a + p.sent, 0)) break;
    await sleep(20);
  }
  const errors = {};
  for (const p of live) for (const [k, v] of Object.entries(p.errors)) errors[k] = (errors[k] ?? 0) + v;
  return {
    offered,
    skipped,
    sent: live.reduce((a, p) => a + p.sent, 0),
    delivered,
    errors,
    lat,
    sendMs: sendEnd - t0,
    deliverSpanMs: lastEnvAt - t0,
  };
}

/** Closed loop with `window` sends in flight per pair (receivers offline): send→sent round trip per send. */
async function fill({ perPair, size, window = 4 }) {
  const rtt = [];
  const errors = {};
  let sent = 0;
  const live = pairs.filter((p) => p.sc?.open);
  await Promise.all(
    live.map(async (p) => {
      let inflight = 0;
      let done = 0;
      let issued = 0;
      const times = [];
      await new Promise((resolve) => {
        const pump = () => {
          while (inflight < window && issued < perPair) {
            times.push(now());
            p.sc.send(p.frames[size][issued % POOL]);
            issued++;
            inflight++;
          }
          if (done >= perPair) resolve();
        };
        p.sc.onFrame = (f) => {
          rtt.push(now() - times[done]);
          done++;
          inflight--;
          if (f.t === "sent") sent++;
          else errors[f.code] = (errors[f.code] ?? 0) + 1;
          pump();
        };
        p.sc.closed.then(resolve);
        pump();
      });
    }),
  );
  for (const p of live) wireSender(p);
  return { sent, errors, rtt };
}

/** Receivers reconnect to full mailboxes: per-receiver time to caught-up, and the aggregate drain rate. */
async function drain() {
  delivered = 0;
  firstEnvAt = 0;
  lastEnvAt = 0;
  lat = [];
  for (const p of pairs) {
    p.got = 0;
    p.sendTimes = undefined;
  }
  const t0 = now();
  const toCaughtUp = [];
  const res = await connect({ who: "receivers" });
  await Promise.all(
    pairs.map(
      (p) =>
        new Promise((resolve) => {
          if (!p.rc) return resolve();
          const done = () => (toCaughtUp.push(p.caughtUpAt - t0), resolve());
          if (p.caughtUpAt) return done();
          p.onCaughtUp = done;
          setTimeout(resolve, 600_000).unref();
        }),
    ),
  );
  // Acks in flight.
  await sleep(200);
  return { delivered, toCaughtUp, ms: now() - t0, firstEnvMs: firstEnvAt - t0, errors: res.errors };
}

/** Connects and authenticates `list` ({device, ip}), `concurrency` at a time; keeps them in `held`. */
async function connectAll(port, list, concurrency) {
  const hs = [];
  const errors = {};
  const t0 = now();
  await pool(list, concurrency, async ({ device, ip }) => {
    const s = now();
    try {
      held.push(await authed(port, device, { xff: ip }));
      hs.push(now() - s);
    } catch (e) {
      const k = e.code ?? e.message;
      errors[k] = (errors[k] ?? 0) + 1;
    }
  });
  return { ok: hs.length, errors, hs, ms: now() - t0 };
}

/** `n` fresh users (minted before the clock starts) connect and authenticate once each; they stay connected. */
async function conns({ n, concurrency, space, port = PORT }) {
  const list = [];
  for (let i = 0; i < n; i++) list.push({ device: makeDevice("bench-conn"), ip: ipFor(space, i) });
  heldDevices.push(...list);
  return connectAll(port, list, concurrency);
}

/** Every device `conns` made connects again (after connsClose), to the same relay or a restarted one. */
async function reconnect({ concurrency, port = PORT, n = heldDevices.length }) {
  return connectAll(port, heldDevices.slice(0, n), concurrency);
}

async function connsClose({ forget = false } = {}) {
  const all = held;
  held = [];
  await Promise.all(all.map((c) => c.terminate()));
  if (forget) heldDevices = [];
  return {};
}

const handlers = { setup, connect, disconnect, run, fill, drain, conns, reconnect, connsClose };

parentPort.on("message", async (m) => {
  try {
    setConnectRate(m.connectRate);
    const out = await handlers[m.cmd](m);
    parentPort.postMessage({ id: m.id, ok: true, ...out });
  } catch (e) {
    parentPort.postMessage({ id: m.id, ok: false, error: e.stack ?? String(e) });
  }
});

