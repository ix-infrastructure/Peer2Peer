// Copyright 2026 Ix Infrastructure Inc.
// #147: a refused TestClient.connect must not leave a timer that rejects later, unobserved,
// in whichever test is running then. Vitest fails the run on such an unhandled rejection.

import { afterEach, expect, it } from "vitest";
import { makeDevice, makeIdentity, sleep, startRelay, TestClient, type TestRelay } from "./helpers.js";

let r: TestRelay | undefined;
const open: TestClient[] = [];
afterEach(async () => {
  for (const c of open.splice(0)) c.ws.terminate();
  await r?.close();
  r = undefined;
});

it("a refused connect leaves no pending hello waiter behind", async () => {
  r = await startRelay({ limits: { maxConnections: 1, maxUnauthConnections: 10, maxUnauthPerIp: 10 } });
  open.push(await TestClient.connect(r.url));
  await expect(TestClient.connect(r.url)).rejects.toThrow(/HTTP 503/);
  // Longer than the waiter's 2 s timeout: a leaked waiter would reject during this sleep.
  await sleep(2300);
});

it("request and auth leave no pending waiter behind when send throws", async () => {
  r = await startRelay();
  const c = await TestClient.connect(r.url);
  open.push(c);
  const device = makeDevice(makeIdentity(), r.nowSec());
  c.ws.send = () => {
    throw new Error("socket not open");
  };

  await expect(c.request({ t: "ping" })).rejects.toThrow(/socket not open/);
  await expect(c.auth(device)).rejects.toThrow(/socket not open/);
  // Longer than the waiter's 2 s timeout: a leaked waiter would reject during this sleep.
  await sleep(2300);
});
