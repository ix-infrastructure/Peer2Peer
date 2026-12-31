// Copyright 2026 Ix Infrastructure Inc.
//
// #104: processStartKey, the wall-clock-proof start identity on Linux (raw /proc start ticks
// plus the boot id), and the helpers that read it back from a lock, marker or claim.

import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { asStartKey, processStartKey, processStartedAs } from "../procstart.js";

const linux = process.platform === "linux";

/** The pid of a process that has exited. */
async function deadPid(): Promise<number> {
  const c = spawn(process.execPath, ["-e", ""], { stdio: "ignore" });
  await new Promise((r) => c.once("exit", r));
  return c.pid!;
}

describe("#104: process start key", () => {
  it.skipIf(!linux)("returns this process's ticks and the boot id, stable across calls", () => {
    const a = processStartKey(process.pid);
    const b = processStartKey(process.pid);
    expect(a).toBeDefined();
    expect(a).toEqual(b);
    expect(Number.isSafeInteger(a!.ticks)).toBe(true);
    expect(a!.ticks).toBeGreaterThanOrEqual(0);
    expect(a!.bootId).toBe(readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim());
    // Independent check against /proc/uptime (monotonic): ticks since boot plus this process's
    // own uptime is the system uptime.
    const uptime = Number(readFileSync("/proc/uptime", "utf8").split(" ")[0]);
    expect(Math.abs(uptime - (a!.ticks / 100 + process.uptime()))).toBeLessThan(2);
  });

  it("returns undefined for pids that can't be a process", () => {
    expect(processStartKey(0)).toBeUndefined();
    expect(processStartKey(-1)).toBeUndefined();
    expect(processStartKey(1.5)).toBeUndefined();
    expect(processStartKey(Number.NaN)).toBeUndefined();
  });

  it.skipIf(!linux)("returns undefined for a process that has exited", async () => {
    expect(processStartKey(await deadPid())).toBeUndefined();
  });

  it("asStartKey only accepts well-formed keys", () => {
    expect(asStartKey({ ticks: 123, boot: "abc" })).toEqual({ ticks: 123, bootId: "abc" });
    expect(asStartKey(undefined)).toBeUndefined();
    expect(asStartKey(null)).toBeUndefined();
    expect(asStartKey({})).toBeUndefined();
    expect(asStartKey({ ticks: 1.5, boot: "abc" })).toBeUndefined();
    expect(asStartKey({ ticks: -1, boot: "abc" })).toBeUndefined();
    expect(asStartKey({ ticks: "123", boot: "abc" })).toBeUndefined();
    expect(asStartKey({ ticks: 123 })).toBeUndefined();
    expect(asStartKey({ ticks: 123, boot: "" })).toBeUndefined();
  });

  it.skipIf(!linux)("processStartedAs matches this process and nothing else", async () => {
    const key = processStartKey(process.pid)!;
    expect(processStartedAs(process.pid, key)).toBe(true);
    expect(processStartedAs(process.pid, { ticks: key.ticks + 1, bootId: key.bootId })).toBe(false);
    expect(processStartedAs(process.pid, { ticks: key.ticks, bootId: "00000000-0000-0000-0000-000000000000" })).toBe(false);
    expect(processStartedAs(process.pid, undefined)).toBeUndefined();
    expect(processStartedAs(await deadPid(), key)).toBeUndefined();
  });
});
