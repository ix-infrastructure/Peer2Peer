// Copyright 2026 Ix Infrastructure Inc.
//
// Shared pieces of the relay load bench (load.mjs, load-worker.mjs):
//   - devices with their own keys, certificates, caps and sealed envelopes,
//     all minted with @peer2peer/core (the client crypto core), never faked;
//   - a protocol client: hello check, challenge auth, send, env/ack;
//   - the relay child process (relay-child.mjs) on 127.0.0.1 with a temp DB;
//   - percentiles.
//
// Nothing here can reach another machine: the relay is always forked here and
// dialled on 127.0.0.1 at the port it reports.

import { execFileSync, fork } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { WebSocket } from "ws";
import {
  checkHelloRelay,
  createCap,
  createDeviceCert,
  generateDeviceKeysV3,
  generateIdentityKey,
  sealEnvelopeV3,
  signRelayAuth,
  solvePow,
} from "@peer2peer/core/v3";
import { limitEnvName } from "../dist/index.js";

const here = dirname(fileURLToPath(import.meta.url));

/** The relay's canonical URL. Clients dial ws://127.0.0.1:<port>/v3 and check hello against this. */
export const RELAY_URL = "wss://relay.load.test/v3";

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const now = () => performance.now();

// ---------------------------------------------------------------------------
// Protecting the machine the bench runs on
//
// Every client socket takes one of the machine's ephemeral ports (about 16k on macOS,
// 49152-65535, and only 127.0.0.1 exists on lo0 without root), and a socket the client
// closes first holds its port in TIME_WAIT for 30 s more. Run out and every outgoing
// connection on the machine fails, not only the bench's. So:
//   - at most MAX_CLIENT_SOCKETS are open at once, across the whole run;
//   - each thread opens at most CONNECTS_PER_SEC new sockets a second (a ramp, not a burst);
//   - clients close gracefully (Client.close): the relay closes TCP first, so TIME_WAIT is
//     on its side, where it uses no ephemeral port;
//   - portGuard() waits before each phase while the machine holds many TIME_WAIT sockets.

/** Concurrent client sockets the bench may hold, across all its threads. */
export const MAX_CLIENT_SOCKETS = 5000;
/** New client sockets per second, per thread, unless a phase sets its own (setConnectRate). */
export const CONNECTS_PER_SEC = 150;

let connectRate = CONNECTS_PER_SEC;
/** Sets this thread's connect rate (at most 500/s). */
export function setConnectRate(perSec = CONNECTS_PER_SEC) {
  connectRate = Math.max(1, Math.min(500, perSec));
}
let tokens = CONNECTS_PER_SEC;
let refilled = Date.now();
/** Waits for this thread's next connect slot. */
export async function connectSlot() {
  for (;;) {
    const t = Date.now();
    tokens = Math.min(connectRate, tokens + ((t - refilled) / 1000) * connectRate);
    refilled = t;
    if (tokens >= 1) {
      tokens -= 1;
      return;
    }
    await sleep(Math.ceil(((1 - tokens) / connectRate) * 1000));
  }
}

/** TCP sockets in TIME_WAIT on this machine, or 0 when netstat isn't there. */
export function timeWaitCount() {
  try {
    const out = execFileSync("netstat", process.platform === "darwin" ? ["-an", "-p", "tcp"] : ["-ant"], { encoding: "utf8", maxBuffer: 64 << 20 });
    return out.split("\n").filter((l) => l.includes("TIME_WAIT")).length;
  } catch {
    return 0;
  }
}

/** Waits (up to 2 min) while the machine holds more than `limit` TIME_WAIT sockets. */
export async function portGuard(log = () => {}, limit = 3000) {
  const t0 = Date.now();
  let n = timeWaitCount();
  if (n > limit) log(`  (waiting for ${n} TIME_WAIT sockets to drain below ${limit})`);
  while (n > limit && Date.now() - t0 < 120_000) {
    await sleep(2000);
    n = timeWaitCount();
  }
  return n;
}

// ---------------------------------------------------------------------------
// Devices

/** A user with one device: identity key, device keys and a certificate signed by the identity. */
export function makeDevice(label) {
  const ik = generateIdentityKey();
  const keys = generateDeviceKeysV3(ik.userId);
  const cert = createDeviceCert(ik, { signingPublicKey: keys.signingPublicKey, agreementPublicKey: keys.agreementPublicKey, label });
  return { userId: ik.userId, did: keys.did, keys, cert };
}

/** The receiver's friend cap for `senderUserId` on this relay (§5.3). */
export function friendCap(receiver, senderUserId) {
  return createCap(receiver.keys, receiver.cert, { purpose: "friend", sub: senderUserId, relays: [RELAY_URL] });
}

let seqCounter = 1;

/**
 * A real sealed and signed envelope from `from` to `to`, padded so its JWS is
 * close to `bytes` long (within a few bytes above 512).
 */
export function sealSized(from, to, bytes, kind = "msg") {
  const make = (pad) =>
    sealEnvelopeV3({
      from: from.userId,
      fdid: from.did,
      fcert: from.cert,
      to: to.userId,
      tdid: to.did,
      own: from.userId,
      sid: kind === "contact" ? "~contact" : "s_bench",
      seq: seqCounter++,
      ts: Date.now(),
      kind,
      plaintext: { t: kind, text: "x".repeat(Math.max(0, pad)) },
      sender: from.keys,
      recipientKpk: to.keys.agreementPublicKey,
    });
  // The JWS grows by about 16/9 per plaintext byte (base64 twice).
  let base = make(0).length;
  let pad = Math.floor(((bytes - base) * 9) / 16);
  let env = make(pad);
  for (let i = 0; i < 3 && Math.abs(env.length - bytes) > 4; i++) {
    pad += Math.floor(((bytes - env.length) * 9) / 16);
    env = make(pad);
  }
  return env;
}

export { solvePow };

// ---------------------------------------------------------------------------
// Protocol client

/**
 * One WebSocket to the relay. `xff` presents a client address through
 * X-Forwarded-For (the relay runs with TRUST_PROXY=1), so one machine can
 * stand in for many networks, as the resilience suite does.
 */
export class Client {
  constructor(ws) {
    this.ws = ws;
    this.hello = undefined;
    this.closeCode = undefined;
    this.onEnv = undefined;
    this.onFrame = undefined;
    this.waiters = [];
    this.closed = new Promise((resolve) => {
      ws.on("close", (code) => {
        this.closeCode = code;
        for (const w of this.waiters) w.reject(new Error(`closed ${code}`));
        this.waiters = [];
        resolve(code);
      });
    });
    ws.on("error", () => {});
    ws.on("message", (data) => {
      const text = String(data);
      // env frames are the hot path: no JSON.parse of the envelope on the latency clock.
      if (text.startsWith('{"t":"env"')) {
        if (this.onEnv) return this.onEnv(text);
      }
      const f = JSON.parse(text);
      const i = this.waiters.findIndex((w) => w.pred(f));
      if (i >= 0) {
        const [w] = this.waiters.splice(i, 1);
        return w.resolve(f);
      }
      this.onFrame?.(f);
    });
  }

  /** Opens a socket and waits for `hello`, checking `hello.relay` against the URL we mean to reach (§5.2 H5). */
  static async connect(port, { xff, timeoutMs = 15_000, raw = false } = {}) {
    await connectSlot();
    return new Promise((resolve, reject) => {
      const headers = xff ? { "x-forwarded-for": xff } : undefined;
      const ws = new WebSocket(`ws://127.0.0.1:${port}/v3`, { headers, perMessageDeflate: false, handshakeTimeout: timeoutMs });
      const c = new Client(ws);
      const timer = setTimeout(() => (ws.terminate(), reject(new Error("hello timeout"))), timeoutMs);
      c.next((f) => f.t === "hello", timeoutMs).then(
        (hello) => {
          clearTimeout(timer);
          if (!raw) checkHelloRelay(hello.relay, RELAY_URL);
          c.hello = hello;
          resolve(c);
        },
        (e) => (clearTimeout(timer), reject(e)),
      );
      ws.once("unexpected-response", (_req, res) => {
        clearTimeout(timer);
        ws.terminate();
        reject(Object.assign(new Error(`HTTP ${res.statusCode}`), { status: res.statusCode }));
      });
      ws.once("error", (e) => (clearTimeout(timer), reject(e)));
    });
  }

  next(pred, timeoutMs = 15_000) {
    return new Promise((resolve, reject) => {
      const w = {
        pred,
        resolve: (f) => (clearTimeout(timer), resolve(f)),
        reject: (e) => (clearTimeout(timer), reject(e)),
      };
      const timer = setTimeout(() => {
        this.waiters = this.waiters.filter((x) => x !== w);
        reject(new Error("frame timeout"));
      }, timeoutMs);
      this.waiters.push(w);
    });
  }

  send(frame) {
    this.ws.send(typeof frame === "string" ? frame : JSON.stringify(frame));
  }

  /** §5.2: signs the relay URL and nonce from `hello` with the device key. Resolves with ok/error. */
  auth(device, timeoutMs = 15_000) {
    const reply = this.next((f) => f.t === "ok" || f.t === "error", timeoutMs);
    this.send({ t: "auth", cert: device.cert, sig: signRelayAuth(this.hello.relay, this.hello.nonce, device.keys.signingSecretKey) });
    return reply;
  }

  get open() {
    return this.ws.readyState === WebSocket.OPEN;
  }

  /** Graceful: the relay answers the close frame and closes TCP first (its TIME_WAIT, not our port's). */
  close() {
    if (this.ws.readyState === WebSocket.OPEN) this.ws.close();
    else if (this.ws.readyState === WebSocket.CONNECTING) this.ws.terminate();
    return this.closed;
  }

  /** Graceful too (see close); only a socket that won't close in 5 s is destroyed here. */
  terminate() {
    void this.close();
    const t = setTimeout(() => this.ws.terminate(), 5000);
    t.unref?.();
    return this.closed.finally(() => clearTimeout(t));
  }
}

/** Connects and authenticates; throws on refusal. */
export async function authed(port, device, opts = {}) {
  const c = await Client.connect(port, opts);
  const r = await c.auth(device);
  if (r.t !== "ok") {
    c.terminate();
    throw Object.assign(new Error(`auth refused: ${r.code}`), { code: r.code });
  }
  return c;
}

/** The rid of an env frame without parsing the envelope: `{"t":"env","rid":"<22 chars>",...`. */
export function ridOf(text) {
  const i = text.indexOf('"rid":"');
  return text.slice(i + 7, i + 29);
}

// ---------------------------------------------------------------------------
// The relay process

const FORCED = ["HOST", "PORT", "METRICS_HOST", "METRICS_PORT", "DEBUG_STATS", "DB_PATH", "RELAY_URL", "RELAY_CONFIG"];

export class RelayProc {
  /**
   * Forks relay-child.mjs on 127.0.0.1 with a random port and a fresh temp
   * DB. `limits` are RelayLimits keys (camelCase), passed as LIMIT_* env vars,
   * as an operator would. `execArgv` takes node flags such as
   * --max-old-space-size or --cpu-prof.
   */
  static async start({ limits = {}, env: extra = {}, execArgv = [], dir } = {}) {
    const ownsDir = dir === undefined;
    dir ??= mkdtempSync(join(tmpdir(), "relay-load-"));
    const env = { PATH: process.env.PATH ?? "", LOG_LEVEL: "warn", TRUST_PROXY: "1", SWEEP_INTERVAL_SEC: "3600" };
    for (const [k, v] of Object.entries(limits)) env[limitEnvName(k)] = String(v);
    for (const [k, v] of Object.entries(extra)) {
      if (FORCED.includes(k)) throw new Error(`bench: ${k} is fixed by the harness`);
      env[k] = String(v);
    }
    Object.assign(env, { HOST: "127.0.0.1", PORT: "0", METRICS_HOST: "127.0.0.1", METRICS_PORT: "0", DEBUG_STATS: "1", DB_PATH: join(dir, "relay.db"), RELAY_URL });
    const child = fork(join(here, "relay-child.mjs"), [], { env, execArgv: ["--expose-gc", ...execArgv], stdio: ["ignore", "pipe", "pipe", "ipc"] });
    const logs = [];
    const collect = (buf) => {
      for (const line of String(buf).split("\n")) if (line.trim()) logs.push(line);
      if (logs.length > 5000) logs.splice(0, logs.length - 5000);
    };
    child.stdout.on("data", collect);
    child.stderr.on("data", collect);
    const exited = new Promise((resolve) => child.once("exit", (code, signal) => resolve({ code, signal })));
    const ready = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`relay did not start:\n${logs.join("\n")}`)), 120_000);
      child.on("message", (m) => {
        if (m.t === "ready") {
          clearTimeout(timer);
          resolve(m);
        }
      });
      void exited.then((e) => {
        clearTimeout(timer);
        reject(new Error(`relay exited during start (${e.code ?? e.signal}):\n${logs.join("\n")}`));
      });
    });
    const p = new RelayProc(child, logs, ready.port, ready.metricsPort, dir, ownsDir, exited);
    p.opts = { limits, env: extra, execArgv };
    return p;
  }

  constructor(child, logs, port, metricsPort, dir, ownsDir, exited) {
    Object.assign(this, { child, logs, port, metricsPort, dir, ownsDir, exited });
    this.nextId = 1;
    this.pending = new Map();
    this.exitInfo = undefined;
    void exited.then((e) => (this.exitInfo = e));
    child.on("message", (m) => {
      if (m.t === "ack") {
        this.pending.get(m.id)?.(m);
        this.pending.delete(m.id);
      }
    });
  }

  get pid() {
    return this.child.pid;
  }

  alive() {
    return this.child.exitCode === null && this.child.signalCode === null;
  }

  call(msg, timeoutMs = 600_000) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      if (!this.alive()) return reject(new Error("relay is not running"));
      const timer = setTimeout(() => reject(new Error("relay child did not answer")), timeoutMs);
      this.pending.set(id, (m) => (clearTimeout(timer), resolve(m)));
      this.child.send({ ...msg, id });
    });
  }

  advance(ms) {
    return this.call({ t: "advance", ms });
  }

  async sweep() {
    return (await this.call({ t: "sweep" })).ms;
  }

  /** debugStats (+ store counts with store:true), CPU microseconds so far, and the V8 heap limit. */
  async stats(o = {}) {
    const m = await this.call({ t: "stats", ...o });
    return { ...m.stats, cpuUs: m.cpuUs, heapLimit: m.heapLimit, timingsUs: m.timingsUs };
  }

  dbPath() {
    return join(this.dir, "relay.db");
  }

  /** The SQLite file plus its WAL and SHM. */
  dbBytes() {
    let n = 0;
    for (const f of [this.dbPath(), `${this.dbPath()}-wal`, `${this.dbPath()}-shm`]) if (existsSync(f)) n += statSync(f).size;
    return n;
  }

  walBytes() {
    const f = `${this.dbPath()}-wal`;
    return existsSync(f) ? statSync(f).size : 0;
  }

  errorLogs() {
    return this.logs.filter((l) => l.includes('"level":"error"') || (!l.startsWith("{") && /Error|FATAL|heap/i.test(l)));
  }

  async stop(signal = "SIGTERM") {
    if (this.alive()) {
      this.child.kill(signal);
      const t = setTimeout(() => this.child.kill("SIGKILL"), 10_000);
      await this.exited;
      clearTimeout(t);
    }
  }

  async dispose() {
    await this.stop("SIGTERM");
    if (this.ownsDir) rmSync(this.dir, { recursive: true, force: true });
  }
}

/** Samples relay RSS, heap and CPU every `ms` until stopped; returns peaks and CPU share. */
export function sampler(relay, ms = 250) {
  const s = { rssMax: 0, heapMax: 0, samples: 0, t0: now(), cpu0: undefined, cpu1: undefined, lagMax: 0 };
  let stopped = false;
  const loop = (async () => {
    while (!stopped && relay.alive()) {
      try {
        const st = await relay.stats();
        s.cpu0 ??= st.cpuUs;
        s.cpu1 = st.cpuUs;
        s.rssMax = Math.max(s.rssMax, st.rssBytes);
        s.heapMax = Math.max(s.heapMax, st.heapUsedBytes);
        s.samples++;
      } catch {
        break;
      }
      await sleep(ms);
    }
  })();
  return {
    async stop() {
      stopped = true;
      await loop;
      const wall = now() - s.t0;
      return { rssMaxMB: mb(s.rssMax), heapMaxMB: mb(s.heapMax), cpuPct: s.cpu1 !== undefined ? Math.round(((s.cpu1 - s.cpu0) / 1000 / wall) * 100) : NaN };
    },
  };
}

// ---------------------------------------------------------------------------
// Numbers

export function pct(xs, p) {
  if (xs.length === 0) return NaN;
  const s = Float64Array.from(xs).sort();
  return s[Math.min(s.length - 1, Math.max(0, Math.ceil((p / 100) * s.length) - 1))];
}

export function summary(xs) {
  if (xs.length === 0) return { n: 0 };
  const s = Float64Array.from(xs).sort();
  const at = (p) => s[Math.min(s.length - 1, Math.max(0, Math.ceil((p / 100) * s.length) - 1))];
  return { n: s.length, p50: r1(at(50)), p95: r1(at(95)), p99: r1(at(99)), max: r1(s[s.length - 1]) };
}

export const r1 = (x) => Math.round(x * 10) / 10;
export const mb = (b) => Math.round((b / 1048576) * 10) / 10;

/** A distinct client address per (space, index), 10.space.x.y, presented in X-Forwarded-For only. */
export function ipFor(space, i) {
  return `10.${space & 255}.${(i >> 8) & 255}.${i & 255}`;
}
