// Copyright 2026 Ix Infrastructure Inc.
//
// The honest canary for load.mjs's abuse scenario, on its own thread so the
// attackers' client work (minting identities, writing floods) can't delay its
// clock. Honest users on their own addresses: `pairs` pairs, each sending one
// message every `everyMs` (inside the default 120/min) and acking as they
// arrive, plus a brand-new device connecting and authenticating every 2 s from
// a fresh address. A connection the relay drops is reconnected and counted.
//
// Commands (parentPort {cmd, id}): start {pairs, everyMs, space, size}, reset, snapshot, stop.
// `size` is the envelope size (1 KiB by default; container-flood.mjs also runs a large one).

import { parentPort, workerData } from "node:worker_threads";
import { authed, friendCap, ipFor, makeDevice, now, ridOf, sealSized, sleep, summary } from "./lib.mjs";

const PORT = workerData.port;
let list = [];
let stopping = false;
let loops = [];
const st = { lat: [], refused: {}, sent: 0, connectMs: [], connectFail: 0, reconnects: 0 };

async function open(p, who) {
  const dev = who === "s" ? p.s : p.r;
  const ip = who === "s" ? p.sIp : p.rIp;
  for (;;) {
    try {
      const c = await authed(PORT, dev, { xff: ip, timeoutMs: 10_000 });
      if (who === "s") {
        c.onFrame = (f) => {
          if (f.t === "sent") st.sent++;
          else if (f.t === "error") st.refused[f.code] = (st.refused[f.code] ?? 0) + 1;
        };
      } else {
        c.onEnv = (text) => {
          const t0 = p.times.shift();
          if (t0 !== undefined) st.lat.push(now() - t0);
          c.send({ t: "ack", rids: [ridOf(text)] });
        };
      }
      c.closed.then(() => {
        if (stopping) return;
        st.reconnects++;
        // Whatever was in flight to a dropped receiver comes back on reconnect; its timing is lost.
        if (who === "r") p.times = [];
        void open(p, who);
      });
      p[who + "c"] = c;
      return;
    } catch {
      if (stopping) return;
      await sleep(500);
    }
  }
}

async function start({ pairs = 10, everyMs = 1000, space = 250, size = 1024 }) {
  for (let i = 0; i < pairs; i++) {
    const s = makeDevice("canary-sender");
    const r = makeDevice("canary-receiver");
    const env = sealSized(s, r, size);
    const frame = JSON.stringify({ t: "send", id: "c", to: r.userId, tdid: r.did, env, cap: friendCap(r, s.userId) });
    list.push({ s, r, frame, sIp: ipFor(space, 2 * i), rIp: ipFor(space, 2 * i + 1), times: [] });
  }
  for (const p of list) {
    await open(p, "s");
    await open(p, "r");
  }
  loops = list.map(async (p, i) => {
    await sleep((everyMs / list.length) * i);
    while (!stopping) {
      if (p.sc?.open && p.rc?.open) {
        p.times.push(now());
        p.sc.send(p.frame);
      }
      await sleep(everyMs);
    }
  });
  // Fresh devices for the newcomer probe, minted ahead so the probe times only connect + auth.
  const fresh = Array.from({ length: 400 }, () => makeDevice("canary-new"));
  let k = 0;
  loops.push(
    (async () => {
      while (!stopping) {
        const t0 = now();
        try {
          const c = await authed(PORT, fresh[k % fresh.length], { xff: ipFor(space + 1, k), timeoutMs: 10_000 });
          st.connectMs.push(now() - t0);
          c.terminate();
        } catch {
          st.connectFail++;
        }
        k++;
        await sleep(2000);
      }
    })(),
  );
  return {};
}

function reset() {
  st.lat = [];
  st.refused = {};
  st.sent = 0;
  st.connectMs = [];
  st.connectFail = 0;
  st.reconnects = 0;
  return {};
}

function snapshot() {
  const overdue = list.reduce((a, p) => a + p.times.filter((t) => now() - t > 5000).length, 0);
  return {
    sent: st.sent,
    latencyMs: summary(st.lat),
    refused: { ...st.refused },
    overdue5s: overdue,
    reconnects: st.reconnects,
    newcomerConnectMs: summary(st.connectMs),
    newcomerFailed: st.connectFail,
  };
}

async function stop() {
  stopping = true;
  await Promise.all(loops);
  await Promise.all(list.flatMap((p) => [p.sc?.terminate(), p.rc?.terminate()]));
  return {};
}

const handlers = { start, reset, snapshot, stop };
parentPort.on("message", async (m) => {
  try {
    parentPort.postMessage({ id: m.id, ok: true, ...(await handlers[m.cmd](m)) });
  } catch (e) {
    parentPort.postMessage({ id: m.id, ok: false, error: e.stack ?? String(e) });
  }
});
