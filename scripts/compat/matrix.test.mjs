// Copyright 2026 Ix Infrastructure Inc.
//
// The npm registry propagation retry policy, tested without invoking npm or using the network.
//
//   node --test scripts/compat/matrix.test.mjs

import assert from "node:assert/strict";
import { test } from "node:test";
import { runNpmWithRegistryRetry } from "./matrix.mjs";

function npmError(code) {
  const error = new Error(`npm install failed: ${code}`);
  error.stderr = Buffer.from(`npm error code ${code}`);
  return error;
}

test("retries transient ETARGET/notarget errors for a released version, then succeeds", async () => {
  let calls = 0;
  const delays = [];
  const messages = [];
  const result = await runNpmWithRegistryRetry(["install", "pkg@1.2.3"], "project", "1.2.3", {
    runNpm: () => {
      calls += 1;
      if (calls === 1) throw npmError("ETARGET");
      if (calls === 2) throw npmError("notarget");
      return "installed";
    },
    released: (version) => version === "1.2.3",
    wait: async (delay) => delays.push(delay),
    log: (message) => messages.push(message),
  });

  assert.equal(result, "installed");
  assert.equal(calls, 3);
  assert.deepEqual(delays, [30_000, 60_000]);
  assert.match(messages[0], /npm registry propagation.*Waiting 30s.*retry 2\/5/);
  assert.match(messages[1], /npm registry propagation.*Waiting 60s.*retry 3\/5/);
  assert.match(messages[1], /returned notarget/);
});

test("permanent ETARGET for a released version exhausts five attempts over five minutes", async () => {
  let calls = 0;
  const delays = [];
  const messages = [];
  await assert.rejects(
    runNpmWithRegistryRetry(["install", "pkg@1.2.3"], "project", "1.2.3", {
      runNpm: () => {
        calls += 1;
        throw npmError("ETARGET");
      },
      released: () => true,
      wait: async (delay) => delays.push(delay),
      log: (message) => messages.push(message),
    }),
    /still returned ETARGET after 5 attempts while waiting for npm registry propagation/,
  );

  assert.equal(calls, 5);
  assert.deepEqual(delays, [30_000, 60_000, 90_000, 120_000]);
  assert.equal(delays.reduce((sum, delay) => sum + delay, 0), 300_000);
  assert.equal(messages.length, 4);
});

test("unrelated npm errors fail immediately without checking release tags or retrying", async () => {
  const error = new Error("npm error code E401");
  let calls = 0;
  let waits = 0;
  await assert.rejects(
    runNpmWithRegistryRetry(["install", "pkg@1.2.3"], "project", "1.2.3", {
      runNpm: () => {
        calls += 1;
        throw error;
      },
      released: () => assert.fail("release tag should not be checked"),
      wait: async () => {
        waits += 1;
      },
      log: () => assert.fail("unrelated errors must not be logged as propagation delays"),
    }),
    (caught) => caught === error,
  );
  assert.equal(calls, 1);
  assert.equal(waits, 0);
});

test("ETARGET for a version without a release tag fails immediately", async () => {
  let calls = 0;
  let waits = 0;
  await assert.rejects(
    runNpmWithRegistryRetry(["install", "pkg@9.9.9"], "project", "9.9.9", {
      runNpm: () => {
        calls += 1;
        throw npmError("ETARGET");
      },
      released: () => false,
      wait: async () => {
        waits += 1;
      },
      log: () => assert.fail("unreleased versions must not wait for registry propagation"),
    }),
    /v9\.9\.9 is not a git release tag; not waiting for npm registry propagation/,
  );
  assert.equal(calls, 1);
  assert.equal(waits, 0);
});
