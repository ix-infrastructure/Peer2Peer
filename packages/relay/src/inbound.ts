// Copyright 2026 Ix Infrastructure Inc.
//
// A global budget for inbound frame bytes (docs/run-a-relay.md, "Inbound
// buffer budget"; issue #138).
//
// Every byte read from a client socket stays in relay memory until the
// WebSocket layer has assembled the frame it belongs to and the relay has
// handled it. Each connection may have a frame of up to `frameBytes` in
// flight, and nothing used to bound the sum: 1,280 connections sending
// near-limit frames took RSS past a 512 MB container (docs/relay-capacity.md).
//
// The budget counts those bytes exactly, per connection and in total, and
// back-pressures by pausing socket reads, never by refusing a frame, so
// nothing changes on the wire:
// - Under the budget, nothing is paused.
// - Over the budget, a connection that holds more than `reserveBytes` after
//   a read is paused (parked). One holding less (a message, an ack) keeps
//   flowing, so honest small sends get through a flood of large frames.
// - Over the ceiling (twice the budget), that exemption ends: every
//   connection partway through a message is paused, so many connections each
//   holding just under the reserve can't add up without bound either.
// - Parked connections get turns: resumed to finish the frame they are in,
//   `slots` at a time plus as many as the room under the ceiling allows.
//   Turns go round-robin across source address buckets, so a thousand
//   connections from a few addresses get no more turns than one connection
//   from somewhere else.
// - A turn that reads nothing by the next poll of the event loop ends at
//   once; one that averages less than `minRate` (8 KiB/s, a quarter of a
//   phone's 256 kbit/s uplink) ends as a stall; one that keeps up ends after
//   `turnMaxMs` (2 s) and goes to the back of the line. A connection whose
//   turn stalled cools down before its next one (doubling, at most 8 s).
// - An address is moved behind the others only once several of its
//   connections (`penaltyConns`) stalled within `penaltyMs`, so one staller
//   behind a shared address doesn't slow its neighbours. Even then it gets
//   one turn in `backShare`, its stalls age out, and a finished message
//   clears a connection's. A connection that has waited `maxWaitMs` gets the
//   next turn whatever its address.
// - Nothing is closed for being slow. Only past the ceiling, a connection
//   partway through a message that has read nothing at all for `deadMs`
//   (10 s), over at least two turns, is closed.
// - What a paused connection has already read stays held: its reserve or a
//   socket read past it, and over its turns up to a whole frame. That
//   per-connection floor is why the connection limits must fit the memory
//   too (docs/relay-capacity.md §6).
//
// Counting is exact: FrameMeter follows the frame headers in the byte stream
// (RFC 6455 §5.2), so the relay knows how many bytes each message, ping and
// pong took on the wire and releases exactly those when the WebSocket layer
// hands them over. Nothing reads the WebSocket library's private state.

import { totalmem } from "node:os";

const MiB = 1024 * 1024;

/** Frame kinds the relay is told about, in stream order: data messages, pings and pongs. */
export type FrameKind = "message" | "ping" | "pong";
const KIND: Readonly<Record<FrameKind, number>> = { message: 0, ping: 9, pong: 10 };

/**
 * Follows WebSocket frame boundaries in a client's byte stream and queues,
 * in stream order, the wire size of every completed data message (all its
 * fragments) and control frame, until the relay releases it.
 */
export class FrameMeter {
  private readonly hdr = Buffer.alloc(14);
  private hdrLen = 0;
  private hdrNeed = 2;
  /** Payload bytes still to come in the current frame; -1 while reading a header. */
  private payloadLeft = -1;
  private frameBytes = 0;
  private msgBytes = 0;
  /** Completed frames not yet released: wire bytes × 16 + opcode. */
  private done: number[] = [];
  private head = 0;
  /** A close frame has arrived: nothing after it is a frame the relay will handle. */
  sawClose = false;

  /** Completed frames waiting to be released. */
  get pending(): number {
    return this.done.length - this.head;
  }

  feed(chunk: Uint8Array): void {
    const n = chunk.length;
    let i = 0;
    while (i < n) {
      if (this.payloadLeft < 0) {
        while (i < n && this.hdrLen < this.hdrNeed) {
          this.hdr[this.hdrLen++] = chunk[i++]!;
          if (this.hdrLen === 2) {
            const len7 = this.hdr[1]! & 0x7f;
            this.hdrNeed = 2 + (len7 === 126 ? 2 : len7 === 127 ? 8 : 0) + (this.hdr[1]! & 0x80 ? 4 : 0);
          }
        }
        if (this.hdrLen < this.hdrNeed) return;
        const len7 = this.hdr[1]! & 0x7f;
        const len = len7 < 126 ? len7 : len7 === 126 ? this.hdr.readUInt16BE(2) : this.hdr.readUInt32BE(2) * 2 ** 32 + this.hdr.readUInt32BE(6);
        this.frameBytes = this.hdrNeed + len;
        this.payloadLeft = len;
        if (len === 0) this.endFrame();
        continue;
      }
      const take = Math.min(this.payloadLeft, n - i);
      i += take;
      this.payloadLeft -= take;
      if (this.payloadLeft === 0) this.endFrame();
    }
  }

  private endFrame(): void {
    const opcode = this.hdr[0]! & 0x0f;
    if (opcode & 0x08) {
      if (opcode === 0x08) this.sawClose = true;
      this.done.push(this.frameBytes * 16 + opcode);
    } else {
      this.msgBytes += this.frameBytes;
      if (this.hdr[0]! & 0x80) {
        this.done.push(this.msgBytes * 16);
        this.msgBytes = 0;
      }
    }
    this.hdrLen = 0;
    this.hdrNeed = 2;
    this.payloadLeft = -1;
    this.frameBytes = 0;
  }

  /**
   * The wire size of the oldest completed frame, which must be of `kind`;
   * -1 if it isn't (the meter and the WebSocket layer disagree).
   */
  take(kind: FrameKind): number {
    if (this.head >= this.done.length) return -1;
    const v = this.done[this.head]!;
    if (v % 16 !== KIND[kind]) return -1;
    this.head++;
    if (this.head === this.done.length) {
      this.done.length = 0;
      this.head = 0;
    } else if (this.head >= 1024 && this.head * 2 >= this.done.length) {
      this.done = this.done.slice(this.head);
      this.head = 0;
    }
    return Math.floor(v / 16);
  }
}

/** One connection's share of the budget. `pause`/`resume` stop and restart its socket reads; `kill` closes it. */
export class InboundConn {
  readonly meter = new FrameMeter();
  /** Bytes read from the socket and not yet released. */
  held = 0;
  /** Paused by the budget (waiting for a turn, or cooling down before it may have one). */
  parked = false;
  /** Resumed for a turn, to finish a frame. */
  draining = false;
  /** Closed, or the meter lost track of this stream (never expected): its bytes are no longer counted. */
  untracked = false;
  /** Its turns that stalled in a row (read nothing, or too slowly); sets its cooldown. */
  stalls = 0;
  /** Its turns in a row that read nothing at all. */
  emptyTurns = 0;
  /** When it was parked (or last finished cooling down), and when it last read anything (ms). */
  parkedAt = 0;
  lastReadAt = 0;
  turnStart = 0;
  turnBytes = 0;
  cancelTurn?: () => void;
  cancelCool?: () => void;

  constructor(
    /** The source address bucket: turns go round-robin across buckets. */
    readonly group: string,
    readonly pause: () => void,
    readonly resume: () => void,
    readonly kill: () => void = () => {},
  ) {}
}

export interface InboundOptions {
  /** Bytes read from clients and not yet handled, in total, past which reads are paused. */
  budgetBytes: number;
  /** Past this (default: twice the budget), every connection partway through a message is paused. */
  ceilingBytes?: number;
  /** A connection holding no more than this is not paused while the total is under the ceiling. */
  reserveBytes: number;
  /** Turns given at once whatever the total (more while there is room under the ceiling). */
  slots: number;
  /** What one turn may add before its frame completes: a frame plus a socket read. */
  slotBytes: number;
  /** The longest a turn lasts. */
  turnMaxMs?: number;
  /** A turn ends as a stall once it has averaged less than this many bytes a second (checked after its first second). */
  minRate?: number;
  /** A connection's cooldown after its first stalled turn in a row, doubling with each further one, up to coolMaxMs. */
  coolMs?: number;
  coolMaxMs?: number;
  /** An address is moved behind the others once this many distinct connections from it stalled within penaltyMs. */
  penaltyConns?: number;
  penaltyMs?: number;
  /** One turn in this many goes to the addresses moved behind (when any wait). */
  backShare?: number;
  /** A parked connection that has waited this long gets the next turn, whatever its address. */
  maxWaitMs?: number;
  /** Past the ceiling, a connection partway through a message is closed once it has read nothing for this long over at least two turns. */
  deadMs?: number;
  now?: () => number;
  /** Timer hook (tests); returns a cancel function. */
  schedule?: (fn: () => void, ms: number) => () => void;
  /** Runs `fn` once the event loop has polled sockets after a resume (tests: by hand). Returns a cancel function. */
  afterPoll?: (fn: () => void) => () => void;
}

/** A connection holding no more than this isn't paused under the ceiling: small frames (a message, an ack) keep flowing. */
export const INBOUND_RESERVE_BYTES = 16 * 1024;
export const INBOUND_SLOTS = 64;
/**
 * A turn lasts at most 2 s. A phone uploading at 256 kbit/s sends a 95 KiB
 * frame in about 3 s, so it finishes on its second turn; a turn that ends at
 * this cap costs nothing (no stall, no cooldown).
 */
export const INBOUND_TURN_MAX_MS = 2000;
/** 8 KiB/s, a quarter of that phone. */
export const INBOUND_MIN_RATE = 8 * 1024;
export const INBOUND_COOL_MS = 250;
export const INBOUND_COOL_MAX_MS = 8000;
export const INBOUND_PENALTY_CONNS = 3;
export const INBOUND_PENALTY_MS = 30_000;
export const INBOUND_BACK_SHARE = 4;
/** Under the 30 s heartbeat, so a paused connection reads its pong in time. */
export const INBOUND_MAX_WAIT_MS = 20_000;
export const INBOUND_DEAD_MS = 10_000;
/** One socket read: Node reads TCP in chunks of up to 64 KiB. */
export const SOCKET_READ_BYTES = 64 * 1024;
/** How often a turn's rate and length are checked. */
const TURN_CHECK_MS = 250;

/**
 * The memory the relay may use: the container (cgroup) limit when there is
 * one, otherwise the machine's memory.
 */
export function relayMemoryBytes(): number {
  const total = totalmem();
  const constrained = typeof process.constrainedMemory === "function" ? Number(process.constrainedMemory() ?? 0) : 0;
  return constrained > 0 && constrained < total ? constrained : total;
}

/**
 * The default inbound budget: 1/32 of the relay's memory, between 4 and 32
 * MiB. A 512 MB container gets 16 MiB (and a ceiling of 32 MiB).
 * - Honest traffic needs little: bytes in flight are its rate times its
 *   latency, about 0.2 MB at 600 near-maximum envelopes a second.
 * - Each byte in flight costs about three once read, copied and decoded, and a
 *   paused connection still holds what it has read. The rest of the memory
 *   holds connections, the heap and SQLite's cache.
 * - Everything in flight may be handled in one event-loop turn, so a smaller
 *   budget also bounds how long a flood can delay everyone else.
 */
export function defaultInboundBudget(memBytes = relayMemoryBytes()): number {
  return Math.min(32 * MiB, Math.max(4 * MiB, Math.floor(memBytes / 32)));
}

const defaultSchedule = (fn: () => void, ms: number): (() => void) => {
  const t = setTimeout(fn, ms);
  t.unref();
  return () => clearTimeout(t);
};

/**
 * Two check phases later: the poll phase between them has read whatever the
 * kernel held for a socket resumed before the first.
 */
const defaultAfterPoll = (fn: () => void): (() => void) => {
  let cancelled = false;
  setImmediate(() => setImmediate(() => cancelled || fn()));
  return () => (cancelled = true);
};

interface Bucket {
  readonly name: string;
  /** Parked connections ready for a turn, oldest first. */
  readonly queue: Set<InboundConn>;
  /** Its connections whose turns stalled, and when each last did. */
  readonly stalled: Map<InboundConn, number>;
}

export class InboundBudget {
  /** Bytes read from every connection and not yet released. */
  held = 0;
  /** Times a connection was paused, turns that stalled, connections closed for making no progress, and meter desyncs. */
  pauses = 0;
  stallCount = 0;
  kills = 0;
  desyncs = 0;
  readonly ceilingBytes: number;
  private readonly buckets = new Map<string, Bucket>();
  /** Buckets with connections ready for a turn, round-robin: the front group, and the addresses moved behind. */
  private readonly front = new Map<string, Bucket>();
  private readonly back = new Map<string, Bucket>();
  /** Every connection ready for a turn, in the order it got ready (for maxWaitMs). */
  private readonly waiting = new Set<InboundConn>();
  private picks = 0;
  private queued = 0;
  private readonly active = new Set<InboundConn>();
  /** Connections holding bytes, for parking all of them at the ceiling. */
  private readonly holders = new Set<InboundConn>();
  private ceilingHit = false;
  private readonly o: Required<Omit<InboundOptions, "ceilingBytes">>;

  constructor(
    opts: InboundOptions,
    private readonly onDesync?: () => void,
  ) {
    this.ceilingBytes = opts.ceilingBytes ?? 2 * opts.budgetBytes;
    this.o = {
      turnMaxMs: INBOUND_TURN_MAX_MS,
      minRate: INBOUND_MIN_RATE,
      coolMs: INBOUND_COOL_MS,
      coolMaxMs: INBOUND_COOL_MAX_MS,
      penaltyConns: INBOUND_PENALTY_CONNS,
      penaltyMs: INBOUND_PENALTY_MS,
      backShare: INBOUND_BACK_SHARE,
      maxWaitMs: INBOUND_MAX_WAIT_MS,
      deadMs: INBOUND_DEAD_MS,
      now: Date.now,
      schedule: defaultSchedule,
      afterPoll: defaultAfterPoll,
      ...opts,
    } as Required<Omit<InboundOptions, "ceilingBytes">>;
  }

  get budgetBytes(): number {
    return this.o.budgetBytes;
  }

  /** Connections paused (waiting for a turn or cooling down). */
  get parked(): number {
    return this.queued;
  }

  /** Connections on a turn. */
  get draining(): number {
    return this.active.size;
  }

  /** Addresses currently moved behind the others. */
  get penalized(): number {
    let n = 0;
    const now = this.o.now();
    for (const b of this.buckets.values()) if (this.isPenalized(b, now)) n++;
    return n;
  }

  /** Whether the heartbeat should leave `c` alone: the budget holds it paused, and it read something recently enough. */
  heldPaused(c: InboundConn, withinMs: number): boolean {
    return c.parked && this.o.now() - c.lastReadAt < withinMs;
  }

  private get over(): boolean {
    return this.held > this.o.budgetBytes;
  }

  private get overCeiling(): boolean {
    return this.held > this.ceilingBytes;
  }

  /** Whether `c`, not on a turn, must be paused with what it holds now. */
  private mustPark(c: InboundConn): boolean {
    return c.held > 0 && (this.overCeiling || (this.over && c.held > this.o.reserveBytes));
  }

  /** `chunk` was read from `c`'s socket. */
  read(c: InboundConn, chunk: Uint8Array): void {
    if (c.untracked) return;
    c.meter.feed(chunk);
    // Bytes after a close frame are never handled: the connection is closing.
    if (c.meter.sawClose) return this.close(c);
    c.held += chunk.length;
    this.held += chunk.length;
    if (chunk.length > 0) {
      c.lastReadAt = this.o.now();
      c.emptyTurns = 0;
    }
    if (c.held > 0) this.holders.add(c);
    if (c.draining) {
      c.turnBytes += chunk.length;
      return;
    }
    if (!this.ceilingHit && this.overCeiling) {
      // Past the ceiling: everyone partway through a message waits, not only the larger ones.
      this.ceilingHit = true;
      for (const h of this.holders) if (!h.parked && !h.draining) this.park(h);
      this.pump();
      return;
    }
    if (!c.parked && this.mustPark(c)) {
      this.park(c);
      this.pump();
    }
  }

  /** The WebSocket layer handed over (and the relay handled) `c`'s oldest frame, of `kind`. */
  release(c: InboundConn, kind: FrameKind): void {
    if (c.untracked) return;
    const n = c.meter.take(kind);
    if (n < 0) {
      // Never expected: the meter follows RFC 6455 framing exactly. Stop counting
      // this stream rather than guess, and let its connection run unthrottled.
      this.forget(c);
      c.untracked = true;
      c.resume();
      this.desyncs++;
      this.onDesync?.();
      this.pump();
      return;
    }
    // Bytes the upgrade handed over with the request were never read as a chunk.
    const freed = Math.min(n, c.held);
    c.held -= freed;
    this.held -= freed;
    if (c.held === 0) this.holders.delete(c);
    if (this.held <= this.o.budgetBytes) this.ceilingHit = false;
    if (kind === "message") {
      // A finished message: whatever stalled before, this connection is making progress.
      c.stalls = 0;
      this.buckets.get(c.group)?.stalled.delete(c);
    }
    if (c.draining && kind === "message") {
      this.endTurn(c);
      if (this.mustPark(c)) this.park(c);
    } else if (c.parked && (c.held === 0 || (!this.overCeiling && c.held <= this.o.reserveBytes))) {
      this.unpark(c);
      c.resume();
    }
    this.pump();
  }

  /** `c` closed: everything it held is freed, and nothing it reads later counts. */
  close(c: InboundConn): void {
    if (c.untracked) return;
    this.forget(c);
    c.untracked = true;
    const b = this.buckets.get(c.group);
    if (b) {
      b.stalled.delete(c);
      if (b.queue.size === 0 && b.stalled.size === 0) this.buckets.delete(b.name);
    }
    this.pump();
  }

  private forget(c: InboundConn): void {
    this.held -= c.held;
    c.held = 0;
    this.holders.delete(c);
    if (this.held <= this.o.budgetBytes) this.ceilingHit = false;
    if (c.draining) this.endTurn(c);
    if (c.parked) this.unpark(c);
  }

  private bucket(name: string): Bucket {
    let b = this.buckets.get(name);
    if (!b) this.buckets.set(name, (b = { name, queue: new Set(), stalled: new Map() }));
    return b;
  }

  /** At least penaltyConns distinct connections from this address stalled within penaltyMs. */
  private isPenalized(b: Bucket, now: number): boolean {
    let n = 0;
    for (const [c, at] of b.stalled) {
      if (now - at >= this.o.penaltyMs) b.stalled.delete(c);
      else n++;
    }
    return n >= this.o.penaltyConns;
  }

  /** Puts `b` in the group it belongs to, if it has connections ready for a turn. */
  private enlist(b: Bucket): void {
    this.front.delete(b.name);
    this.back.delete(b.name);
    if (b.queue.size > 0) (this.isPenalized(b, this.o.now()) ? this.back : this.front).set(b.name, b);
  }

  private tidy(b: Bucket): void {
    if (b.queue.size > 0) return;
    this.front.delete(b.name);
    this.back.delete(b.name);
    if (b.stalled.size === 0) this.buckets.delete(b.name);
  }

  private park(c: InboundConn): void {
    c.parked = true;
    this.queued++;
    this.pauses++;
    c.pause();
    const wait = c.stalls > 0 ? Math.min(this.o.coolMaxMs, this.o.coolMs * 2 ** Math.min(20, c.stalls - 1)) : 0;
    if (wait > 0) c.cancelCool = this.o.schedule(() => this.ready(c), wait);
    else this.ready(c);
  }

  /** `c` (parked) may have a turn now. */
  private ready(c: InboundConn): void {
    c.cancelCool = undefined;
    if (!c.parked) return;
    c.parkedAt = this.o.now();
    const b = this.bucket(c.group);
    b.queue.add(c);
    this.waiting.add(c);
    if (!this.front.has(b.name) && !this.back.has(b.name)) this.enlist(b);
    this.pump();
  }

  private unpark(c: InboundConn): void {
    c.parked = false;
    this.queued--;
    c.cancelCool?.();
    c.cancelCool = undefined;
    this.waiting.delete(c);
    const b = this.buckets.get(c.group);
    if (b?.queue.delete(c)) this.tidy(b);
  }

  private endTurn(c: InboundConn): void {
    c.draining = false;
    this.active.delete(c);
    c.cancelTurn?.();
    c.cancelTurn = undefined;
  }

  /** The next connection to get a turn, or undefined. */
  private next(): InboundConn | undefined {
    const now = this.o.now();
    // Nobody waits past maxWaitMs, whatever its address.
    const oldest = this.waiting.values().next().value as InboundConn | undefined;
    if (oldest && now - oldest.parkedAt >= this.o.maxWaitMs) return oldest;
    // Weighted, not strict: every backShare-th turn goes to the addresses moved behind.
    this.picks++;
    const useBack = this.back.size > 0 && (this.front.size === 0 || this.picks % this.o.backShare === 0);
    const group = useBack ? this.back : this.front;
    for (;;) {
      const b = group.values().next().value as Bucket | undefined;
      if (!b) return undefined;
      // Penalties lapse: an address whose stalls aged out goes back to the front.
      if (useBack && !this.isPenalized(b, now)) {
        this.enlist(b);
        if (group.size === 0) return this.next();
        continue;
      }
      group.delete(b.name);
      group.set(b.name, b);
      return b.queue.values().next().value as InboundConn;
    }
  }

  /** Gives turns while there are slots. */
  private pump(): void {
    while (this.waiting.size > 0) {
      const room = Math.max(0, Math.floor((this.ceilingBytes - this.held) / this.o.slotBytes));
      if (this.active.size >= this.o.slots + room) return;
      const c = this.next();
      if (!c) return;
      this.unpark(c);
      this.startTurn(c);
    }
  }

  private startTurn(c: InboundConn): void {
    c.draining = true;
    c.turnBytes = 0;
    c.turnStart = this.o.now();
    this.active.add(c);
    // A turn that read nothing by the first poll has nothing to read: it ends at once.
    const cancelEmpty = this.o.afterPoll(() => {
      if (c.draining && c.turnBytes === 0) this.stall(c, true);
    });
    // Then it goes on while it keeps up minRate on average, up to turnMaxMs.
    let cancelCheck = () => {};
    const check = () => {
      if (!c.draining) return;
      const ms = this.o.now() - c.turnStart;
      if (ms >= 1000 && (c.turnBytes * 1000) / ms < this.o.minRate) return this.stall(c, false);
      if (ms >= this.o.turnMaxMs) {
        // Long enough, at a fair rate: back of the line, no penalty.
        this.endTurn(c);
        if (this.mustPark(c)) this.park(c);
        return this.pump();
      }
      cancelCheck = this.o.schedule(check, TURN_CHECK_MS);
    };
    cancelCheck = this.o.schedule(check, TURN_CHECK_MS);
    c.cancelTurn = () => {
      cancelEmpty();
      cancelCheck();
    };
    c.resume();
  }

  /**
   * `c`'s turn read nothing (`empty`) or kept up less than minRate. It cools
   * down before its next turn, and its address is moved behind once several
   * of its connections stall. Only past the ceiling, a connection partway
   * through a message that has read nothing at all for deadMs, over at least
   * two turns, is closed: it holds memory and makes no progress.
   */
  private stall(c: InboundConn, empty: boolean): void {
    if (!c.draining) return;
    this.endTurn(c);
    this.stallCount++;
    c.stalls++;
    if (empty) c.emptyTurns++;
    const b = this.bucket(c.group);
    b.stalled.set(c, this.o.now());
    if (empty && this.overCeiling && c.held > 0 && c.emptyTurns >= 2 && this.o.now() - c.lastReadAt >= this.o.deadMs) {
      this.kills++;
      this.close(c);
      c.kill();
      return;
    }
    if (this.mustPark(c)) this.park(c);
    if (this.front.has(b.name) || this.back.has(b.name)) this.enlist(b);
    this.pump();
  }
}
