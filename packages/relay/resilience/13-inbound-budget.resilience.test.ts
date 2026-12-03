// Copyright 2026 Ix Infrastructure Inc.
// #13 The global inbound buffer budget (#138): many connections each holding
// part of a near-limit frame. The relay pauses their reads past the budget,
// honest small sends keep flowing, every connection still gets its turn, and
// the byte count returns exactly to zero. Assertions are on bytes and state,
// never on timings.

import type { Socket } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { makeCap, type TestClient } from "../src/__tests__/helpers.js";
import { authedFrom, Canary, connectFrom, newDevice, report, Sampler, sendFrame, sleep } from "./harness/load.js";
import { RelayProcess, type DebugStats } from "./harness/relay-process.js";

const KiB = 1024;
const BUDGET = 1024 * KiB;
const ATTACK_IPS = ["198.51.100.130", "198.51.100.131", "198.51.100.132", "198.51.100.133"];
const PER_IP = 12;
/** Each attacker's frame: 90 KiB of payload, of which it sends the first 60 KiB, then waits. */
const PAYLOAD = 90 * KiB;
const FIRST = 60 * KiB;
const HEADER = 2 + 8 + 4;
const limits = {
  inboundBufferBytes: BUDGET,
  maxUnauthPerIp: 64,
  unauthTimeoutSec: 300,
  framesPerConnPerMinute: 10_000,
};

let relay: RelayProcess;
let canary: Canary | undefined;
const clients: TestClient[] = [];
afterEach(async () => {
  canary?.close();
  for (const c of clients.splice(0)) c.ws.terminate();
  await relay?.dispose();
});

const rawSocket = (c: TestClient) => (c.ws as unknown as { _socket: Socket })._socket;

/** The header of a masked text frame with a 64-bit length; the all-zero mask leaves the payload as written. */
function header(payload: number): Buffer {
  const h = Buffer.alloc(HEADER);
  h[0] = 0x81;
  h[1] = 0x80 | 127;
  h.writeUInt32BE(0, 2);
  h.writeUInt32BE(payload, 6);
  return h;
}

/** Polls /debug/stats until `ok` holds (state, not time: the deadline only bounds a hung relay). */
async function until(ok: (s: DebugStats) => boolean, what: string, ms = 30_000): Promise<DebugStats> {
  const end = Date.now() + ms;
  for (;;) {
    const s = await relay.stats();
    if (ok(s)) return s;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}: ${JSON.stringify(s.inbound)}`);
    await sleep(50);
  }
}

describe("13. global inbound buffer budget", () => {
  it("pauses partial near-limit frames past the budget; small sends flow; every frame is handled; the count returns to zero", async () => {
    relay = await RelayProcess.start({ limits, env: { TRUST_PROXY: "1" } });
    const sampler = await Sampler.start(relay);
    canary = await Canary.start(relay);
    const idle = await relay.stats();
    expect(idle.inbound?.budgetBytes).toBe(BUDGET);

    // An honest pair that will send one large (about 60 KB) envelope while the relay is over budget.
    const hs = newDevice(relay);
    const hr = newDevice(relay);
    const hrc = await authedFrom(relay, hr, "203.0.113.40");
    const hsc = await authedFrom(relay, hs, "203.0.113.41");
    clients.push(hrc, hsc);

    // 48 connections from 4 addresses, each sending the first 60 KiB of a 90 KiB frame.
    const attackers: TestClient[] = [];
    for (const ip of ATTACK_IPS) for (let i = 0; i < PER_IP; i++) attackers.push(await connectFrom(relay, ip));
    clients.push(...attackers);
    for (const a of attackers) rawSocket(a).write(Buffer.concat([header(PAYLOAD), Buffer.alloc(FIRST, 0x78)]));
    const sent = attackers.length * (HEADER + FIRST);
    expect(sent).toBeGreaterThan(2 * BUDGET);

    // The budget is reached and the rest wait, paused.
    const held = await until((s) => (s.inbound?.heldBytes ?? 0) > BUDGET && (s.inbound?.parked ?? 0) > 0, "the budget to fill");
    expect(held.inbound!.heldBytes).toBeLessThanOrEqual(sent);
    expect(held.inbound!.desyncs).toBe(0);

    // Honest small sends keep going through (a connection under its 16 KiB reserve is never paused).
    const cap = makeCap(hr, relay.nowSec()).jws;
    for (let i = 0; i < 5; i++) {
      const r = await hsc.request(sendFrame(hs, hr, { cap, padTo: 1000 }));
      expect(r.t).toBe("sent");
    }
    // An honest large one waits for its turn like everyone else's.
    const big = hsc.request({ ...sendFrame(hs, hr, { cap, padTo: 45_000 }), id: "big" });

    // Nothing more was buffered for the paused connections meanwhile (at most the honest large frame on top).
    const still = await relay.stats();
    expect(still.inbound!.heldBytes).toBeLessThanOrEqual(sent + 96 * KiB);

    // The attackers finish their frames: each is handled (not JSON: bad-request) and the connection stays open.
    for (const a of attackers) rawSocket(a).write(Buffer.alloc(PAYLOAD - FIRST, 0x78));
    const replies = await Promise.all(attackers.map((a) => a.next((f) => f.t === "error", 60_000)));
    expect(replies.map((f) => f.code)).toEqual(attackers.map(() => "bad-request"));
    expect(await big).toMatchObject({ t: "sent" });
    const envs: unknown[] = [];
    while (envs.length < 6) envs.push(await hrc.next((f) => f.t === "env", 30_000));

    // Exact accounting: once everything was handled, nothing is held, queued or resumed.
    const after = await until((s) => s.inbound?.heldBytes === 0 && s.inbound.parked === 0 && s.inbound.draining === 0, "the count to return to zero");
    expect(after.inbound!.desyncs).toBe(0);
    expect(after.inbound!.pauses).toBeGreaterThan(0);
    expect(attackers.every((a) => a.ws.readyState === a.ws.OPEN)).toBe(true);

    const c = await canary.stop();
    const end = await sampler.stop();
    report({
      test: "13 inbound budget",
      limits,
      alive: relay.alive(),
      rssMiB: Math.round(sampler.maxRss / 1048576),
      heldAtPeak: held.inbound,
      pauses: after.inbound!.pauses,
      canary: c,
    });
    expect(relay.alive()).toBe(true);
    expect(await relay.healthz()).toBe(200);
    expect(end.inbound!.heldBytes).toBe(0);
    expect(c.rejected, "canary sends refused").toEqual({});
    expect(c.lost, "canary messages lost").toBe(0);
    expect(c.accepted).toBeGreaterThan(0);
  });
});
