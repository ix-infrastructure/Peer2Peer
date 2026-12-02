// Copyright 2026 Ix Infrastructure Inc.
// Regression tests for the hot-path fixes the load bench found (bench/load.mjs,
// docs/relay-capacity.md): acks applied in one transaction per event-loop turn,
// one long-lived cipher for wire rids, envelopes decoded once per send, and
// slow request headers cut off after 10 s.

import { createCipheriv } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { HEADERS_TIMEOUT_MS, REQUEST_TIMEOUT_MS } from "../server.js";
import { SqliteStore } from "../sqlite-store.js";
import { authed, crypto, makeCap, makeDevice, makeEnvelope, makeIdentity, sleep, startRelay, T0, type Device, type TestClient, type TestRelay } from "./helpers.js";

let r: TestRelay;
afterEach(async () => {
  await r?.close();
});

const internals = () => r.relay as unknown as Record<string, any>;
const to = (d: Device) => ({ userId: d.identity.userId, did: d.did });
const tick = () => new Promise((res) => setImmediate(res));

/** `n` receivers, each holding `per` envelopes from one sender; returns their connections and wire rids. */
async function parked(n: number, per: number) {
  const sender = makeDevice(makeIdentity(), r.nowSec());
  const sc = await authed(r, sender);
  const out = [];
  for (let i = 0; i < n; i++) {
    const d = makeDevice(makeIdentity(), r.nowSec());
    const c = await authed(r, d);
    const cap = makeCap(d, r.nowSec()).jws;
    for (let k = 0; k < per; k++) {
      const reply = await sc.request({ t: "send", to: d.identity.userId, tdid: d.did, env: makeEnvelope(sender, to(d)), cap });
      expect(reply.t).toBe("sent");
    }
    out.push({ d, c, rids: [] as string[] });
  }
  for (const o of out) {
    while (o.rids.length < per) o.rids.push((await o.c.next((f) => f.t === "env")).rid as string);
  }
  return { sc, sender, receivers: out };
}

describe("acks: applied together, once per event-loop turn", () => {
  it("acks from many connections in one turn are one transaction, and every acked envelope goes", async () => {
    r = await startRelay();
    const { receivers } = await parked(6, 3);
    expect(r.store.counts().envelopes).toBe(18);
    const rel = internals();
    let txs = 0;
    const tx = r.store.transaction.bind(r.store);
    r.store.transaction = ((fn: () => unknown) => (txs++, tx(fn))) as typeof r.store.transaction;
    const before = rel.storedBytes;
    // What onFrame does for each ack frame, all in the same turn.
    for (const o of receivers) {
      const conn = [...rel.conns].find((c: any) => c.auth?.did === o.d.did);
      rel.onAck(conn, conn.auth, { t: "ack", rids: o.rids }, undefined);
    }
    // Nothing applied yet: an ack has no reply, so it waits for the turn's flush.
    expect(r.store.counts().envelopes).toBe(18);
    expect(rel.pendingAckRids).toBe(18);
    await tick();
    await tick();
    expect(txs).toBe(1);
    expect(r.store.counts().envelopes).toBe(0);
    expect(rel.pendingAckRids).toBe(0);
    expect(rel.storedBytes).toBeLessThan(before);
    expect(rel.storedBytes).toBe(0);
  });

  it("a mailbox's ack only deletes that mailbox's envelopes, even batched with others", async () => {
    r = await startRelay();
    const { receivers } = await parked(2, 2);
    const [a, b] = receivers;
    // b acks a's rids (and its own first one): only b's own goes.
    b.c.send({ t: "ack", rids: [...a.rids, b.rids[0]] });
    a.c.send({ t: "ack", rids: [a.rids[1]] });
    await sleep(50);
    expect(r.store.envelopesAfter(a.d.identity.userId, a.d.did, 0, 0, 10).length).toBe(1);
    expect(r.store.envelopesAfter(b.d.identity.userId, b.d.did, 0, 0, 10).length).toBe(1);
  });

  it("a burst past one flush's share is applied across several flushes, yielding between them", async () => {
    r = await startRelay({ limits: { framesPerConnPerMinute: 100_000, sendsPerMinute: 100_000 } });
    const { receivers } = await parked(1, 30);
    const rel = internals();
    const conn = [...rel.conns].find((c: any) => c.auth?.did === receivers[0].d.did);
    // Far more rids than ACK_FLUSH_RIDS (2048), mostly unknown ones (each costs a lookup, deletes nothing).
    const foreign = Array.from({ length: 1024 }, (_, i) => rel.wireRid(1_000_000 + i));
    for (let i = 0; i < 4; i++) rel.onAck(conn, conn.auth, { t: "ack", rids: foreign }, undefined);
    rel.onAck(conn, conn.auth, { t: "ack", rids: receivers[0].rids }, undefined);
    expect(rel.pendingAckRids).toBe(4 * 1024 + 30);
    await tick();
    expect(rel.pendingAckRids).toBe(4 * 1024 + 30 - 2048);
    for (let i = 0; i < 5 && rel.pendingAckRids > 0; i++) await tick();
    expect(rel.pendingAckRids).toBe(0);
    expect(r.store.counts().envelopes).toBe(0);
  });

  it("acks never pile up: past the pending cap they are applied before the next frame is read", async () => {
    r = await startRelay({ limits: { framesPerConnPerMinute: 100_000 } });
    const { receivers } = await parked(1, 1);
    const rel = internals();
    const conn = [...rel.conns].find((c: any) => c.auth?.did === receivers[0].d.did);
    const foreign = Array.from({ length: 1024 }, (_, i) => rel.wireRid(5_000_000 + i));
    let most = 0;
    // An ack flood: 40 full frames in one turn, far past what one flush takes.
    for (let i = 0; i < 40; i++) {
      rel.onAck(conn, conn.auth, { t: "ack", rids: foreign }, undefined);
      most = Math.max(most, rel.pendingAckRids);
    }
    expect(most).toBeLessThan(4 * 2048);
    rel.onAck(conn, conn.auth, { t: "ack", rids: receivers[0].rids }, undefined);
    for (let i = 0; i < 10 && rel.pendingAckRids > 0; i++) await tick();
    expect(rel.pendingAckRids).toBe(0);
    expect(r.store.counts().envelopes).toBe(0);
  });

  it("acks still waiting when the relay shuts down are applied before the store closes", async () => {
    const dir = mkdtempSync(join(tmpdir(), "relay-ack-close-"));
    const path = join(dir, "relay.db");
    try {
      r = await startRelay({ store: new SqliteStore(path) });
      const { receivers } = await parked(2, 2);
      const rel = internals();
      for (const o of receivers) {
        const conn = [...rel.conns].find((c: any) => c.auth?.did === o.d.did);
        rel.onAck(conn, conn.auth, { t: "ack", rids: o.rids }, undefined);
      }
      await r.close();
      const reopened = new SqliteStore(path);
      expect(reopened.counts().envelopes).toBe(0);
      reopened.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("wire rids: one long-lived cipher", () => {
  it("matches a fresh AES-128 block for every rid, whatever was decrypted in between", async () => {
    r = await startRelay();
    const rel = internals();
    const fresh = (rid: number) => {
      const block = Buffer.alloc(16);
      block.writeBigUInt64BE(BigInt(rid), 0);
      const c = createCipheriv("aes-128-ecb", rel.ridKey, null).setAutoPadding(false);
      return Buffer.concat([c.update(block), c.final()]).toString("base64url");
    };
    for (let i = 0; i < 200; i++) {
      const rid = i * 7919 + 1;
      expect(rel.wireRid(rid)).toBe(fresh(rid));
      // Junk through the decipher (wrong lengths, foreign blocks) never knocks it out of step.
      expect(rel.ridFromWire("A".repeat(22))).toBeUndefined();
      expect(rel.ridFromWire("short")).toBeUndefined();
      expect(rel.ridFromWire(rel.wireRid(rid))).toBe(rid);
    }
  });
});

describe("envelopes: decoded once per send", () => {
  const nowSec = Math.floor(T0 / 1000);
  const pair = () => {
    const alice = makeDevice(makeIdentity(), nowSec);
    const bob = makeDevice(makeIdentity(), nowSec);
    const jws = makeEnvelope(alice, to(bob));
    const fcert = crypto.verifyDeviceCert(alice.cert, { now: nowSec });
    return { alice, bob, jws, fcert };
  };

  it("verifies a parsed envelope, large or small, without decoding it again", () => {
    const { alice, bob, fcert } = pair();
    for (const padTo of [undefined, 20_000, 40_000]) {
      const env = crypto.parseOuterEnvelope(makeEnvelope(alice, to(bob), { padTo }));
      expect(() => crypto.verifyEnvelope(env, fcert)).not.toThrow();
    }
  });

  it("rejects a bad signature on the fast path", () => {
    const { jws, fcert } = pair();
    const bad = jws.slice(0, -2) + (jws.at(-2) === "A" ? "B" : "A") + jws.at(-1);
    const env = crypto.parseOuterEnvelope(bad);
    expect(() => crypto.verifyEnvelope(env, fcert)).toThrow();
  });

  it("an object whose jws was swapped after parsing is checked in full, not by the cached bytes", () => {
    const { alice, bob, jws, fcert } = pair();
    const env = crypto.parseOuterEnvelope(jws);
    const other = makeEnvelope(alice, to(bob), { plaintext: "other" });
    const bad = other.slice(0, -2) + (other.at(-2) === "A" ? "B" : "A") + other.at(-1);
    expect(() => crypto.verifyEnvelope({ ...env, jws: bad }, fcert)).toThrow();
    expect(() => crypto.verifyEnvelope({ ...env, jws: other }, fcert)).not.toThrow();
    // Built by hand (no parse): the full path, as before.
    expect(() => crypto.verifyEnvelope({ ...env }, fcert)).not.toThrow();
  });

  it("the cached bytes are bound to the header kid", () => {
    const { jws } = pair();
    const env = crypto.parseOuterEnvelope(jws);
    const mallory = makeDevice(makeIdentity(), nowSec);
    const mcert = crypto.verifyDeviceCert(mallory.cert, { now: nowSec });
    // Rewriting from/fdid/kid on the object to another device's must not verify the original bytes under its key.
    expect(() => crypto.verifyEnvelope({ ...env, from: mallory.identity.userId, fdid: mallory.did, kid: mallory.did }, mcert)).toThrow();
    const same = Object.assign(env, { from: mallory.identity.userId, fdid: mallory.did, kid: mallory.did });
    expect(() => crypto.verifyEnvelope(same, mcert)).toThrow();
  });
});

describe("slow HTTP headers", () => {
  it("a socket that never finishes its request headers is closed after HEADERS_TIMEOUT_MS, not Node's 60 s", async () => {
    r = await startRelay();
    const http = internals().http;
    expect(http.headersTimeout).toBe(HEADERS_TIMEOUT_MS);
    expect(http.requestTimeout).toBe(REQUEST_TIMEOUT_MS);
    expect(HEADERS_TIMEOUT_MS).toBeLessThanOrEqual(10_000);
    const s = createConnection({ host: "127.0.0.1", port: r.port });
    s.on("error", () => {});
    await new Promise((res) => s.once("connect", res));
    s.write("GET /v3 HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    const t0 = Date.now();
    const dribble = setInterval(() => s.write("X"), 500);
    // r.close() would wait on it; the relay must close it on its own.
    await new Promise((res) => s.once("close", res));
    clearInterval(dribble);
    const held = Date.now() - t0;
    expect(held).toBeGreaterThanOrEqual(HEADERS_TIMEOUT_MS - 1000);
    expect(held).toBeLessThan(HEADERS_TIMEOUT_MS + 4000);
  }, 20_000);
});

describe("sends past the per-sender budget", () => {
  it("are refused before the envelope is decoded", async () => {
    r = await startRelay({ limits: { sendsPerMinute: 2 } });
    const alice = makeDevice(makeIdentity(), r.nowSec());
    const bob = makeDevice(makeIdentity(), r.nowSec());
    (await authed(r, bob)).close();
    const ac = await authed(r, alice);
    const cap = makeCap(bob, r.nowSec()).jws;
    let parsed = 0;
    const original = r.relay.crypto.parseOuterEnvelope;
    r.relay.crypto.parseOuterEnvelope = (jws: string) => (parsed++, original.call(r.relay.crypto, jws));
    const codes = [];
    try {
      for (let i = 0; i < 6; i++) {
        const f = await ac.request({ t: "send", to: bob.identity.userId, tdid: bob.did, env: makeEnvelope(alice, to(bob)), cap });
        codes.push(f.t === "sent" ? "sent" : f.code);
      }
    } finally {
      r.relay.crypto.parseOuterEnvelope = original;
    }
    expect(codes).toEqual(["sent", "sent", "rate-limited", "rate-limited", "rate-limited", "rate-limited"]);
    expect(parsed).toBe(2);
  });
});

describe("first contacts past their limits", () => {
  it("are refused before the envelope signature is checked", async () => {
    r = await startRelay({ limits: { contactPerPairPerHour: 2 } });
    const alice = makeDevice(makeIdentity(), r.nowSec());
    const bob = makeDevice(makeIdentity(), r.nowSec());
    (await authed(r, bob)).close();
    const ac = await authed(r, alice);
    let verified = 0;
    const original = r.relay.crypto.verifyEnvelope;
    r.relay.crypto.verifyEnvelope = (env, fcert) => (verified++, original.call(r.relay.crypto, env, fcert));
    const codes = [];
    try {
      for (let i = 0; i < 5; i++) {
        const f = await ac.request({ t: "send", to: bob.identity.userId, tdid: bob.did, env: makeEnvelope(alice, to(bob), { kind: "contact" }) });
        codes.push(f.t === "sent" ? "sent" : f.code);
      }
      // A cap-less send of another kind is refused before any signature work too.
      const f = await ac.request({ t: "send", to: bob.identity.userId, tdid: bob.did, env: makeEnvelope(alice, to(bob)) });
      codes.push(f.t === "sent" ? "sent" : f.code);
    } finally {
      r.relay.crypto.verifyEnvelope = original;
    }
    expect(codes).toEqual(["sent", "sent", "rate-limited", "rate-limited", "rate-limited", "undeliverable"]);
    expect(verified).toBe(2);
  });
});

describe("acks not yet flushed never count against limits", () => {
  // The relay's size of one test envelope (they are all within a byte or two of each other).
  const envBytes = () => {
    const nowSec = Math.floor(T0 / 1000);
    return makeEnvelope(makeDevice(makeIdentity(), nowSec), to(makeDevice(makeIdentity(), nowSec))).length;
  };
  const queueAcks = (receivers: { d: Device; rids: string[] }[]) => {
    const rel = internals();
    for (const o of receivers) {
      const conn = [...rel.conns].find((c: any) => c.auth?.did === o.d.did);
      rel.onAck(conn, conn.auth, { t: "ack", rids: o.rids }, undefined);
    }
  };
  /**
   * Queues the receivers' acks and, in the same turn (before any flush can run), has the sender
   * send to a newcomer: what onFrame does for an ack frame and a send frame arriving together.
   */
  async function acksThenSend(sc: TestClient, sender: Device, receivers: { d: Device; rids: string[] }[]) {
    const carol = makeDevice(makeIdentity(), r.nowSec());
    (await authed(r, carol)).close();
    const frame = { t: "send", id: "s1", to: carol.identity.userId, tdid: carol.did, env: makeEnvelope(sender, to(carol)), cap: makeCap(carol, r.nowSec()).jws };
    const rel = internals();
    const reply = sc.next((f) => f.id === "s1");
    queueAcks(receivers);
    expect(rel.pendingAckRids).toBe(receivers.reduce((a, o) => a + o.rids.length, 0));
    const conn = [...rel.conns].find((c: any) => c.auth?.did === sender.did);
    rel.onSend(conn, conn.auth, frame, "s1");
    // Synchronously, before any flush: the acked envelopes are gone with the send's own commit.
    expect(rel.pendingAckRids).toBe(0);
    expect(r.store.counts().envelopes).toBe(1);
    return reply;
  }

  it("a send applies them in its own transaction first, so nothing is evicted for bytes already acked", async () => {
    const e = envBytes();
    r = await startRelay({ limits: { storeMaxBytes: Math.floor(3.5 * e), storeHardMaxBytes: 100 * e } });
    const { sc, sender, receivers } = await parked(1, 3);
    // A fourth envelope: 4 × e is over the 3.5 × e quota only if the three acked ones still count.
    expect((await acksThenSend(sc, sender, receivers)).t).toBe("sent");
    expect(r.relay.metrics.get("envelopes_evicted")).toBe(0);
    expect(internals().storedBytes).toBe(r.store.envelopeTotals().bytes);
  });

  it("the hard ceiling settles them before refusing a send", async () => {
    const e = envBytes();
    r = await startRelay({ limits: { storeMaxBytes: Math.floor(3.4 * e), storeHardMaxBytes: Math.floor(3.5 * e) } });
    const { sc, sender, receivers } = await parked(1, 3);
    expect((await acksThenSend(sc, sender, receivers)).t).toBe("sent");
  });

  it("a failed flush is retried once", async () => {
    r = await startRelay();
    const { receivers } = await parked(1, 2);
    const tx = r.store.transaction.bind(r.store);
    let failures = 1;
    r.store.transaction = ((fn: () => unknown) => {
      if (failures-- > 0) throw new Error("disk hiccup");
      return tx(fn);
    }) as typeof r.store.transaction;
    queueAcks(receivers);
    await tick();
    await tick();
    expect(r.store.counts().envelopes).toBe(0);
    expect(r.logs.some((l) => l.includes("ack failed"))).toBe(false);
  });

  it("a flush that fails twice drops its acks (redelivered later) and re-reads the byte counter", async () => {
    r = await startRelay();
    const { receivers } = await parked(1, 2);
    const tx = r.store.transaction.bind(r.store);
    r.store.transaction = (() => {
      throw new Error("disk gone");
    }) as typeof r.store.transaction;
    internals().storedBytes = 1;
    queueAcks(receivers);
    await tick();
    await tick();
    r.store.transaction = tx;
    expect(r.logs.some((l) => l.includes("ack failed"))).toBe(true);
    expect(internals().pendingAckRids).toBe(0);
    expect(r.store.counts().envelopes).toBe(2);
    expect(internals().storedBytes).toBe(r.store.envelopeTotals().bytes);
  });
});
