// Copyright 2026 Ix Infrastructure Inc.
//
// #125, #134: a deterministic meter for refreshIdentity's work bounds. Every Ed25519 signature check is
// counted, wherever it happens (the relays' answers, building the held chain, placing documents), and the
// refresh's clock is driven by that count instead of the wall clock. A test file opts in with
//
//   vi.mock("../../crypto.js", async () => (await import("./workmeter.js")).countingCrypto());

import { vi } from "vitest";

/** Signature checks so far (reset it before the work a test bounds), and the public keys checked against (base64url). */
export const work = { checks: 0, keys: new Set<string>() };

/** crypto.js with ed25519Verify counted: the factory for vi.mock above. */
export async function countingCrypto() {
  const m = await vi.importActual<typeof import("../../crypto.js")>("../../crypto.js");
  return {
    ...m,
    ed25519Verify: (...a: Parameters<typeof m.ed25519Verify>) => {
      work.checks++;
      work.keys.add(Buffer.from(a[2]).toString("base64url"));
      return m.ed25519Verify(...a);
    },
  };
}

/**
 * A machine on which each signature check costs `ms` and nothing else costs anything: the same work always
 * counts as the same time, on any runner and under any load, and a larger `ms` stands in for slower hardware
 * (a Raspberry Pi, a loaded CI runner). With the wall clock these tests measured how busy the test machine was.
 *
 * It charges per check, not per read of the clock (#134): a clock read added to the refresh later doesn't
 * change what a test measures. The assumption it rests on: signature checks dominate a refresh's local work;
 * decoding, hashing and sorting cost nothing here. (A loop that checks no signatures never uses up a budget
 * on this machine, so a test that needs one to end must bound it by something else, such as a request count.)
 */
export function machine(ms: number): () => number {
  return () => work.checks * ms;
}
