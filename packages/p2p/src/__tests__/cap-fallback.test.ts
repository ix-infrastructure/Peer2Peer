// Copyright 2026 Ix Infrastructure Inc.
//
// #127: a send whose cap the relay refuses tries one other cap held for that relay, once. A dead
// cap (a friend cap revoked by a block; an unblock issues no new one) must not lose a send that a
// live co-member join cap would carry, on the first try or on a queued resend. A refusal that isn't
// about the cap (an unknown mailbox, a full store) must not cost the relay's send budgets four times.

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { App } from "../app.js";
import { flushOutbox } from "../outbox.js";
import { RelayPool, type RelayConnection } from "../relay-client.js";
import { sendMessage, sessionRef } from "../sessions.js";
import { sessKey } from "../state.js";
import { startRelay, User, type TestRelay } from "./harness.js";

describe("a refused cap: one other cap, once (#127)", () => {
  /** A pool whose relay answers every send with `answer(i)` (i: the attempt), counting the sends. */
  const fakePool = (answer: (i: number) => { t: string; code?: string }) => {
    const sends: string[] = [];
    const pool = new RelayPool({ relays: ["wss://fake.test/v3"], transport: () => ({ ws: "ws://127.0.0.1:9/v3", http: "" }), auth: async () => ({}) as never, timeoutMs: 1000 });
    const conn = {
      isOpen: true,
      request: async (frame: { t: string; cap?: string }) => {
        sends.push(frame.cap ?? "");
        return answer(sends.length - 1);
      },
    } as unknown as RelayConnection;
    pool.ensure = async () => conn;
    return { pool, sends };
  };
  const target = { relay: "wss://fake.test/v3", cap: "c1", fallback: ["c2", "c3", "c4"] };

  it("an `undeliverable` that isn't about the cap (an unknown mailbox) costs one retry, not four", async () => {
    const { pool, sends } = fakePool(() => ({ t: "error", code: "undeliverable" }));
    const r = await pool.sendEnvelope("env", "p2p:x", "d_x", "msg", [target]);
    expect(sends).toEqual(["c1", "c2"]);
    expect(r).toEqual({ sent: [], errors: [{ relay: target.relay, code: "undeliverable", written: true }] });
  });

  it("a refused cap followed by a live one: sent, on the second", async () => {
    const { pool, sends } = fakePool((i) => (i === 0 ? { t: "error", code: "undeliverable" } : { t: "sent" }));
    expect(await pool.sendEnvelope("env", "p2p:x", "d_x", "msg", [target])).toEqual({ sent: [target.relay], errors: [] });
    expect(sends).toEqual(["c1", "c2"]);
  });

  it("any other refusal (rate-limited) is never retried with another cap", async () => {
    const { pool, sends } = fakePool(() => ({ t: "error", code: "rate-limited" }));
    await pool.sendEnvelope("env", "p2p:x", "d_x", "msg", [target]);
    expect(sends).toEqual(["c1"]);
  });
});

describe("a queued resend after a block and an unblock (#127)", () => {
  const R = "wss://relay-cap-fallback.test/v3";
  let relay: TestRelay;
  let own: User;
  let joiner: User;
  const ids: Record<string, string> = {};

  beforeAll(async () => {
    relay = await startRelay(R);
    const t = { [R]: `ws://127.0.0.1:${relay.port}/v3` };
    own = new User("own", t);
    joiner = new User("joiner", t);
    for (const u of [own, joiner]) ids[u.name] = (await u.ok(["init", "--name", u.name, "--relay", R, "--yes"])).userId;
    // The circle first, the friendship a second later: the friend cap is the newer one, so it goes first.
    const cid = (await own.ok(["circle", "create", "older"])).cid as string;
    await new Promise((r) => setTimeout(r, 1_100));
    const code = (await own.ok(["invite"])).code as string;
    await joiner.ok(["join", "--confirmed", code]);
    await own.ok(["friends"]);
    await own.ok(["block", ids.joiner]);
    await own.ok(["unblock", ids.joiner]);
    await own.ok(["circle", "invite", cid, ids.joiner]);
    const held = (await joiner.ok(["held"])).held.filter((h: { type: string }) => h.type === "circle-invite");
    await joiner.ok(["held", "approve", held[0].id, "--wait", "3"]);
    // A session of the owner's that the joiner sees, and one of the joiner's that may write to it.
    await own.ok(["session", "roster", "o1", "--add", ids.joiner]);
    await own.ok(["status", "--session", "o1", "--state", "idle", "--label", "o1"]);
    await joiner.ok(["session", "roster", "j1", "--add", ids.own]);
    await joiner.ok(["ls"]);
  }, 120_000);

  afterAll(async () => {
    await relay?.close();
    for (const u of [own, joiner]) u?.cleanup();
  });

  it("goes out on the live join cap when the friend cap it was queued with is revoked", async () => {
    // The owner's session was seen a while ago, so a message for it may wait at the relay.
    const app = await joiner.app();
    await app.state.update("peers", (cur = {}) => {
      const k = sessKey(ids.own, "o1");
      return { next: { ...cur, [k]: { ...cur[k], ts: Date.now() - 2 * 60_000 } }, result: undefined };
    });
    // Written while the joiner's device reaches no relay: queued, with the friend cap first.
    const offline = new App({ env: { ...joiner.env, P2P_RELAY_TRANSPORT: JSON.stringify({ [R]: "ws://127.0.0.1:9/v3" }), P2P_CONNECT_TIMEOUT_MS: "500" }, io: joiner.io({ out: [], err: [] }) });
    await offline.load();
    try {
      const r = await sendMessage(offline, { fromSession: "j1", to: `${ids.own} [${sessionRef(ids.own, "o1")}]`, text: "queued after an unblock" });
      expect(r).toMatchObject({ queued: true, state: "outbox" });
    } finally {
      await offline.close();
    }
    const online = await joiner.app();
    await online.load();
    await online.connect();
    try {
      expect(await flushOutbox(online, { force: true })).toMatchObject({ sent: 1, failed: 0 });
    } finally {
      await online.close();
    }
    expect((await (await joiner.app()).state.get("outbox"))?.items ?? []).toHaveLength(0);
    await own.ok(["ls"]);
    const got = ((await (await own.app()).state.get("events"))?.items ?? []).filter((e) => e.kind === "p2p.message" && e.data.text === "queued after an unblock");
    expect(got).toHaveLength(1);
  }, 90_000);
});
