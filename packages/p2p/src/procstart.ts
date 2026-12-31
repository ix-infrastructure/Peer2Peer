// Copyright 2026 Ix Infrastructure Inc.
//
// When another process on this machine started (ms since the epoch), so a replay claim held by a
// pid that has since been reused isn't taken for its holder's (pre-release review L-C). Only asked when a
// claim from another local process is found (rare), so a spawn is fine. Undefined when the
// platform can't say cheaply: the caller then keeps going by the pid alone.

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";

let bootMs: number | undefined;

/**
 * Field 22 of /proc/<pid>/stat: start time in clock ticks after boot (USER_HZ, 100 on Linux).
 * Shared by linuxStartMs and processStartKey, so the field parsing lives in one place.
 */
function linuxStartTicks(pid: number): number | undefined {
  const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
  const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
  const ticks = Number(fields[19]);
  return Number.isFinite(ticks) ? ticks : undefined;
}

function linuxStartMs(pid: number): number | undefined {
  const ticks = linuxStartTicks(pid);
  if (ticks === undefined) return undefined;
  if (bootMs === undefined) {
    const m = /^btime (\d+)$/m.exec(readFileSync("/proc/stat", "utf8"));
    if (!m) return undefined;
    bootMs = Number(m[1]) * 1000;
  }
  return bootMs + (ticks / 100) * 1000;
}

/**
 * A process start that survives wall-clock steps, on Linux: the raw /proc start ticks plus the
 * boot id. processStartMs returns btime + ticks, and btime moves when the wall clock is stepped
 * (NTP, VM time sync), so a step of more than 2.5 s between one run recording its start and
 * another checking it makes a live process look like a reused pid (#104). Ticks never move with
 * the clock, and the boot id changes on every boot, so the pair compares exactly.
 */
export interface ProcessStartKey {
  /** /proc/<pid>/stat field 22: start time in clock ticks after boot. */
  ticks: number;
  /** /proc/sys/kernel/random/boot_id: one value per boot, so ticks from another boot never match. */
  bootId: string;
}

/** The boot id for this boot: read once, it cannot change without a reboot (which ends this process). */
let cachedBootId: string | undefined;
let bootIdRead = false;

function linuxBootId(): string | undefined {
  if (!bootIdRead) {
    bootIdRead = true;
    try {
      const id = readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim();
      cachedBootId = id === "" ? undefined : id;
    } catch {
      cachedBootId = undefined;
    }
  }
  return cachedBootId;
}

/** This process's start key on Linux; undefined off Linux, or when /proc can't say. */
export function processStartKey(pid: number): ProcessStartKey | undefined {
  if (process.platform !== "linux") return undefined;
  if (!Number.isSafeInteger(pid) || pid <= 0) return undefined;
  try {
    const ticks = linuxStartTicks(pid);
    const bootId = linuxBootId();
    if (ticks === undefined || bootId === undefined) return undefined;
    return { ticks, bootId };
  } catch {
    return undefined;
  }
}

/**
 * A start key as read back from a lock, marker or claim: valid only when both parts are present
 * and well formed (a hand-written record with a stray `ticks` or `boot` falls back to the ms
 * comparison instead of deciding anything).
 */
export function asStartKey(o: { ticks?: unknown; boot?: unknown } | undefined | null): ProcessStartKey | undefined {
  if (!o || typeof o.ticks !== "number" || !Number.isSafeInteger(o.ticks) || o.ticks < 0) return undefined;
  if (typeof o.boot !== "string" || o.boot === "") return undefined;
  return { ticks: o.ticks, bootId: o.boot };
}

/**
 * Whether `pid` is the process that recorded `recorded`: true when the live process's start key
 * matches it exactly, false when it differs, undefined when either side can't say (off Linux, or
 * /proc unreadable): the caller then falls back to the wall-clock comparison.
 */
export function processStartedAs(pid: number, recorded: ProcessStartKey | undefined): boolean | undefined {
  if (recorded === undefined) return undefined;
  const live = processStartKey(pid);
  if (live === undefined) return undefined;
  return live.ticks === recorded.ticks && live.bootId === recorded.bootId;
}

/** ps by absolute path (#99 review): never whatever `ps` comes first on PATH. */
const PS = ["/bin/ps", "/usr/bin/ps"].find((p) => existsSync(p));

function psStartMs(pid: number): number | undefined {
  if (!PS) return undefined;
  // TZ=UTC, and read back as UTC (#99 review): lstart prints local time without a zone, so a time zone change
  // between two processes (automatic time zone, travel) would otherwise move every answer by hours.
  const out = execFileSync(PS, ["-o", "lstart=", "-p", String(pid)], { encoding: "utf8", timeout: 2000, stdio: ["ignore", "pipe", "ignore"], env: { LC_ALL: "C", TZ: "UTC" } }).trim();
  if (!out) return undefined;
  const t = Date.parse(`${out} GMT`);
  return Number.isFinite(t) ? t : undefined;
}

/**
 * Answers are remembered for CACHE_MS per pid. On macOS and the BSDs each answer is a `ps` spawn
 * (30-100 ms, synchronous) and it is asked while the trust store's lock is held (claimReplay's
 * liveness check): a watch and a short command racing for the same envelopes asked it for every
 * one of them, and every other p2p process of the home waited on the lock meanwhile. A pid's
 * start time doesn't change while it lives; a pid reused within CACHE_MS would only make its
 * claim look alive a little longer (the envelope isn't acked, and is redelivered).
 */
const CACHE_MS = 5_000;
const CACHE_MAX = 256;
const cache = new Map<number, { at: number; ms: number | undefined }>();

export function processStartMs(pid: number): number | undefined {
  if (!Number.isSafeInteger(pid) || pid <= 0) return undefined;
  const now = Date.now();
  const hit = cache.get(pid);
  if (hit && now - hit.at < CACHE_MS) return hit.ms;
  const ms = lookup(pid);
  cache.delete(pid);
  cache.set(pid, { at: now, ms });
  if (cache.size > CACHE_MAX) cache.delete(cache.keys().next().value!);
  return ms;
}

function lookup(pid: number): number | undefined {
  try {
    if (process.platform === "linux") return linuxStartMs(pid);
    if (process.platform === "darwin" || process.platform.endsWith("bsd")) return psStartMs(pid);
  } catch {
    // gone, or no ps
  }
  return undefined;
}
