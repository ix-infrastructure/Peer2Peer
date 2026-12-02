// Copyright 2026 Ix Infrastructure Inc.
//
// Regression tests for the pre-release re-review: T1 (each relay gets its own share
// of the document cap; an incomplete refresh isn't a refresh) and T2
// (foreign-key junk is filtered on the decoded payload, before curve work).

import { describe, expect, it } from "vitest";
import { generateIdentityKey } from "../identity.js";
import { addIdentityVersion, lastRefreshed, refreshIdentity, type IdentityFetcher } from "../state.js";
import { MemoryTrustStoreV3 } from "../store.js";
import { b64uEncode } from "../../encoding.js";
import { randomBytes } from "../../crypto.js";
import { decodeJws, signJws } from "../../jws.js";
import { makeUser, NOW, storeKnowing } from "./fixtures.js";

const RELAYS = [1, 2, 3, 4, 5].map((i) => `wss://r${i}.example/v3`);

/** Structurally valid, claims the user (right iss and ik), high ver, bad signature: costs a real verify. */
function sameKeyJunk(payload: Record<string, unknown>, i: number): string {
  return signJws("p2p-identity+jws", "ik", { ...payload, ver: 500 + i, prev: b64uEncode(randomBytes(32)) }, randomBytes(32));
}

/**
 * #125: a machine on which every read of the refresh's clock costs `ms`. The same work then always counts as
 * the same time, on any runner and under any load, and a larger `ms` stands in for slower hardware (a
 * Raspberry Pi, a loaded CI runner). With the wall clock these tests measured how busy the test machine was.
 *
 * #134: it charges per clock READ, not per unit of work. The assumption: refreshIdentity reads its clock about
 * once per signature check of a relay's answer (the share test in `admit`) and a few times per section and per
 * document placed; decoding, hashing, sorting and building the held chain cost nothing. A clock read added
 * to the refresh (or one removed) changes what these cases measure, so check them when touching the metering.
 * Not charged per check (workmeter.ts, which refreshdos.test.ts uses): that also prices building the held
 * chain, and then no machine is both slower than a relay's walk share per check (the 400 ms case below) and
 * fast enough to build a 20-version chain within the chain-work budget, which the walk case needs.
 */
function machine(ms: number): () => number {
  let t = 0;
  return () => (t += ms);
}

/** A fresh store holding u's first `n` versions: one user (and its junk, signed once) serves every case of a test. */
async function storeAt(u: { docs: readonly { jws: string }[] }, n: number) {
  const s = new MemoryTrustStoreV3();
  for (const d of u.docs.slice(0, n)) await addIdentityVersion(s, d.jws, { now: NOW });
  return s;
}

async function behindByOne() {
  const u = makeUser("alice");
  const store = await storeKnowing(u);
  const head = u.publish({ iat: NOW - 10 });
  return { u, store, head };
}

// No assertion here depends on how fast the runner is: the refreshes are metered with the test's clock
// (#125). The work is fixed (a few thousand signature checks per case), so on a loaded runner a case only
// takes longer; the timeout is raised from vitest's 5 s to catch a hang, not to give a budget more room.
describe("T1: hostile relays can't starve an honest one", { timeout: 60_000 }, () => {
  it("4 relays × 256 junk documents and an honest 5th: complete, current head", async () => {
    const { u, store, head } = await behindByOne();
    const p = decodeJws(head.jws).payload;
    const junk = Array.from({ length: 256 }, (_, i) => sameKeyJunk(p, i));
    const fetcher: IdentityFetcher = async (_u, relays) => (relays[0] === RELAYS[4] ? [head.jws] : junk);
    const view = await refreshIdentity(store, u.userId, fetcher, { now: NOW, relays: RELAYS });
    expect(view.incomplete).toBeUndefined();
    expect(view.head.hash).toBe(head.hash);
    expect(await lastRefreshed(store, u.userId)).toBe(NOW);
  });

  it("on slower hardware too: the junk relays use up only their own share of the checking time", async () => {
    // A slower machine (every clock read costing more) with the default budgets: with one shared budget, the
    // 4 junk relays spent it all before the honest 5th was checked, and the refresh stayed incomplete (the
    // honest head never adopted). Each relay's share is its own now, and every relay gets at least one check,
    // however slow the machine. Deterministic: the clock is the test's, not the runner's.
    const { u, head } = await behindByOne();
    const junk = Array.from({ length: 256 }, (_, i) => sameKeyJunk(decodeJws(head.jws).payload, i));
    for (const ms of [10, 40, 400]) {
      // The honest relay last (the order a hostile majority would want), and first.
      for (const honest of [4, 0]) {
        const store = await storeAt(u, 1);
        const fetcher: IdentityFetcher = async (_u, relays) => (relays[0] === RELAYS[honest] ? [head.jws] : junk);
        const view = await refreshIdentity(store, u.userId, fetcher, { now: NOW, relays: RELAYS, clock: machine(ms) });
        expect([ms, honest, view.incomplete]).toEqual([ms, honest, undefined]);
        expect(view.head.hash).toBe(head.hash);
      }
    }
  });

  it("an honest relay with several versions to check gets its whole share, however much junk the others send", async () => {
    // #125: the case above needs one check from the honest relay, which "at least one check per relay" covers
    // on its own. Here the client is 6 versions behind and the honest relay's tips are all 6 (no chain walk):
    // it needs 6 checks, so the refresh is complete only if the junk relays' checking time never counts
    // against the honest relay's share. The same refresh with relays that send nothing at all gives the same
    // view: the junk changes nothing for the honest relay.
    const u = makeUser("alice");
    for (let i = 0; i < 6; i++) u.publish({ iat: NOW - 100 + i });
    const head = u.docs[u.docs.length - 1];
    const tips = u.docs.slice(-6).map((d) => d.jws);
    const junk = Array.from({ length: 256 }, (_, i) => sameKeyJunk(decodeJws(head.jws).payload, i));
    for (const ms of [10, 30]) {
      for (const honest of [4, 0]) {
        for (const others of ["junk", "nothing"] as const) {
          const store = await storeAt(u, 1);
          const fetcher: IdentityFetcher = async (_u, relays) => (relays[0] === RELAYS[honest] ? tips : others === "junk" ? junk : []);
          const view = await refreshIdentity(store, u.userId, fetcher, { now: NOW, relays: RELAYS, clock: machine(ms) });
          expect([ms, honest, others, view.incomplete]).toEqual([ms, honest, others, undefined]);
          expect(view.head.hash).toBe(head.hash);
        }
      }
    }
  });

  it("only junk answers, cut short by their share of the time: incomplete, not a refresh", async () => {
    const { u, store, head } = await behindByOne();
    const p = decodeJws(head.jws).payload;
    const junk = Array.from({ length: 256 }, (_, i) => sameKeyJunk(p, i));
    const view = await refreshIdentity(store, u.userId, async () => junk, { now: NOW, relays: RELAYS.slice(0, 2), budgetMs: 1, clock: machine(1) }).catch((e: Error) => e);
    // Either nothing usable came back (identity-unknown), or what came back is incomplete: never a fresh refresh.
    if (!(view instanceof Error)) expect(view.incomplete).toBe(true);
    expect(await lastRefreshed(store, u.userId)).toBeUndefined();
    void head;
  });

  /** u's whole history as a relay serves the §5.6 walk: from `to` back, newest first, at most n. */
  const walkFrom = (docs: readonly { hash: string; jws: string }[]) => async (_u: string, _r: readonly string[], to: string, n: number) => {
    const at = docs.findIndex((d) => d.hash === to);
    return at < 0 ? [] : docs.slice(Math.max(0, at - n + 1), at + 1).reverse().map((d) => d.jws);
  };

  /** Refreshes until complete: each one incomplete or complete (never chain-broken or a jump), the head never going back. */
  async function catchUp(refresh: () => Promise<{ incomplete?: boolean; head: { ver: number; hash: string } }>, max: number) {
    let last = 0;
    for (let i = 1; i <= max; i++) {
      const v = await refresh();
      expect(v.head.ver).toBeGreaterThanOrEqual(last);
      last = v.head.ver;
      if (!v.incomplete) return { view: v, refreshes: i };
    }
    throw new Error(`still incomplete after ${max} refreshes (head ver ${last})`);
  }

  it("the chain walk too: the junk relays' pages use up only their own share of the time", async () => {
    // A client 19 versions behind (more than the 8 tips a relay gives) fills the gap with the chain walk.
    // The 4 hostile relays answer every chain request with 256 junk documents; the honest one with the
    // real history. Each relay's share of the walk's checking time is its own, the honest relay first or
    // last: with room for its checks, one refresh is complete; on a machine too slow for even that (every
    // clock read costing 400 ms, more than a relay's whole walk share) each refresh is incomplete, commits
    // what it checked, and the next goes on: never chain-broken, never a jump, never stuck behind the junk.
    // Deterministic (#125): the clock is the test's, so a loaded runner can't turn one refresh into two.
    const u = makeUser("alice");
    for (let i = 0; i < 19; i++) u.publish({ iat: NOW - 100 + i });
    const head = u.docs[u.docs.length - 1];
    const junk = Array.from({ length: 256 }, (_, i) => sameKeyJunk(decodeJws(head.jws).payload, i));
    const real = walkFrom(u.docs);
    for (const ms of [10, 400]) {
      for (const honest of [4, 0]) {
        const store = await storeAt(u, 1);
        const fetcher: IdentityFetcher = {
          tips: async () => [head.jws],
          chain: async (uid, relays, to, n) => (relays[0] === RELAYS[honest] ? real(uid, relays, to, n) : junk),
        };
        const { view, refreshes } = await catchUp(() => refreshIdentity(store, u.userId, fetcher, { now: NOW, relays: RELAYS, clock: machine(ms) }), 40);
        expect(view.head.hash).toBe(head.hash);
        if (ms <= 10) expect([ms, honest, refreshes]).toEqual([ms, honest, 1]);
      }
    }
  });

  it("a walk cut short with a gap left is incomplete, and the head moves forward refresh by refresh (60 versions behind)", async () => {
    // A slow machine's walk can't check 60 versions in one refresh: before, that ended chain-broken
    // (anchored history) or in a jump over the gap; now each refresh is incomplete, commits the oldest
    // versions it checked, and repeated refreshes catch up.
    const u = makeUser("alice");
    const store = await storeKnowing(u);
    for (let i = 0; i < 60; i++) u.publish({ iat: NOW - 100 + i });
    const head = u.docs[u.docs.length - 1];
    const fetcher: IdentityFetcher = { tips: async () => [head.jws], chain: walkFrom(u.docs) };
    const first = await refreshIdentity(store, u.userId, fetcher, { now: NOW, relays: [RELAYS[0]], checkMs: 1, clock: machine(1) });
    expect(first.incomplete).toBe(true);
    expect(first.head.ver).toBeGreaterThan(1);
    expect(first.head.ver).toBeLessThan(head.ver);
    expect(await lastRefreshed(store, u.userId)).toBeUndefined();
    const { view } = await catchUp(() => refreshIdentity(store, u.userId, fetcher, { now: NOW, relays: [RELAYS[0]], checkMs: 1, clock: machine(1) }), 80);
    expect(view.head.hash).toBe(head.hash);
    expect(await lastRefreshed(store, u.userId)).toBe(NOW);
  });

  it("an incomplete refresh doesn't count as a refresh", async () => {
    const { u, store, head } = await behindByOne();
    const p = decodeJws(head.jws).payload;
    const junk = Array.from({ length: 50 }, (_, i) => sameKeyJunk(p, i));
    // Every relay is cut short by its quota: incomplete.
    const view = await refreshIdentity(store, u.userId, async () => [...junk, head.jws], { now: NOW, relays: RELAYS.slice(0, 2), maxDocs: 20 });
    expect(view.incomplete).toBe(true);
    expect(await lastRefreshed(store, u.userId)).toBeUndefined();
    const ok = await refreshIdentity(store, u.userId, async () => [head.jws], { now: NOW + 5, relays: RELAYS.slice(0, 2) });
    expect(ok.incomplete).toBeUndefined();
    expect(await lastRefreshed(store, u.userId)).toBe(NOW + 5);
  });
});

describe("T2: foreign-key junk costs only a decode", () => {
  it("documents naming another userId, or another ik, use no quota", async () => {
    const { u, store, head } = await behindByOne();
    const p = decodeJws(head.jws).payload;
    const other = generateIdentityKey();
    const sk = randomBytes(32);
    // Another identity's documents, and documents claiming this userId under another ik; all with higher vers.
    const foreign = Array.from({ length: 300 }, (_, i) =>
      signJws("p2p-identity+jws", "ik", { ...p, ver: 900 + i, ...(i % 2 ? { iss: other.userId } : { ik: b64uEncode(other.publicKey) }) }, sk),
    );
    // A quota of a single signature check is enough: the junk never reaches one. (That is the proof;
    // no wall-clock bound is asserted, which a slower runner could miss.)
    const view = await refreshIdentity(store, u.userId, async () => [...foreign, head.jws], { now: NOW, relays: [RELAYS[0]], maxDocs: 1 });
    expect(view.incomplete).toBeUndefined();
    expect(view.head.hash).toBe(head.hash);
  });
});
