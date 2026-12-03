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
//   from somewhere else. Buckets whose turns haven't stalled since their last
//   finished message go first, so an attacker's many addresses each cost
//   honest senders at most one turn, not one per round.
// - A turn that reads nothing new between two polls of the event loop
//   (whatever the kernel held has been read by then), or that doesn't finish
//   its frame within `slotMs`, is a stall. It ends at once, so a staller costs everyone else
//   next to nothing, and its bucket sits out a cooldown that doubles with
//   each stall in a row before it gets another turn. A connection whose
//   turns stall `maxStalls` times in a row is closed, and so is one whose
//   turns grew a partial frame without finishing it while the total is past
//   the ceiling (twice in a row, or once over `slotMs`): what a turn read
//   stays held, so it would otherwise grow a little on every turn. A
//   finished message clears both counts.
// - What a paused connection has already read stays held: up to its reserve
//   or one socket read past it. That per-connection floor is why the
//   connection limits must fit the memory too (docs/relay-capacity.md §6).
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
  /** Paused by the budget, waiting for a turn. */
  parked = false;
  /** Resumed for a turn, to finish a frame. */
  draining = false;
  /** Closed, or the meter lost track of this stream (never expected): its bytes are no longer counted. */
  untracked = false;
  /** Turns in a row that ended in a stall. */
  stalls = 0;
  /** Bytes read during the current turn. */
  turnBytes = 0;
  cancelTurn?: () => void;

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
  /** A turn that doesn't complete a frame within this is a stall. */
  slotMs: number;
  /** A bucket's cooldown after its first stall in a row, doubling with each further one, up to coolMaxMs. */
  coolMs?: number;
  coolMaxMs?: number;
  /** A connection whose turns stall this many times in a row is closed. */
  maxStalls?: number;
  /** Timer hook (tests); returns a cancel function. */
  schedule?: (fn: () => void, ms: number) => () => void;
  /** Runs `fn` once the event loop has polled sockets after a resume (tests: by hand). Returns a cancel function. */
  afterPoll?: (fn: () => void) => () => void;
}

/** A connection holding no more than this isn't paused under the ceiling: small frames (a message, an ack) keep flowing. */
export const INBOUND_RESERVE_BYTES = 16 * 1024;
export const INBOUND_SLOTS = 16;
export const INBOUND_SLOT_MS = 1000;
/** Buckets whose stalls are remembered after their last connection leaves (oldest forgotten first). */
export const INBOUND_STALL_MEMORY = 10_000;
export const INBOUND_COOL_MS = 250;
export const INBOUND_COOL_MAX_MS = 8000;
export const INBOUND_MAX_STALLS = 4;
/** One socket read: Node reads TCP in chunks of up to 64 KiB. */
export const SOCKET_READ_BYTES = 64 * 1024;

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
  /** Parked connections, oldest first. */
  readonly queue: Set<InboundConn>;
  /** Stalls in a row by this bucket's turns. */
  stalls: number;
  cooling: boolean;
}

export class InboundBudget {
  /** Bytes read from every connection and not yet released. */
  held = 0;
  /** Times a connection was paused, turns that stalled, connections closed for stalling, and meter desyncs. */
  pauses = 0;
  stallCount = 0;
  kills = 0;
  desyncs = 0;
  readonly ceilingBytes: number;
  private readonly buckets = new Map<string, Bucket>();
  /**
   * Buckets with parked connections and no cooldown, in round-robin order:
   * those whose turns haven't stalled since their last finished message
   * first, then the rest. An honest sender finishes its messages, so however
   * many addresses a staller has, each costs honest buckets at most one turn.
   */
  private readonly clean = new Map<string, Bucket>();
  private readonly penalized = new Map<string, Bucket>();
  /** Stalls in a row of buckets that have no connection queued, so leaving doesn't clear them. */
  private readonly stallMemory = new Map<string, number>();
  private queued = 0;
  private readonly active = new Set<InboundConn>();
  /** Connections holding bytes, for parking all of them at the ceiling. */
  private readonly holders = new Set<InboundConn>();
  private ceilingHit = false;
  private readonly schedule: (fn: () => void, ms: number) => () => void;
  private readonly afterPoll: (fn: () => void) => () => void;
  private readonly coolMs: number;
  private readonly coolMaxMs: number;
  private readonly maxStalls: number;

  constructor(
    readonly opts: InboundOptions,
    private readonly onDesync?: () => void,
  ) {
    this.ceilingBytes = opts.ceilingBytes ?? 2 * opts.budgetBytes;
    this.schedule = opts.schedule ?? defaultSchedule;
    this.afterPoll = opts.afterPoll ?? defaultAfterPoll;
    this.coolMs = opts.coolMs ?? INBOUND_COOL_MS;
    this.coolMaxMs = opts.coolMaxMs ?? INBOUND_COOL_MAX_MS;
    this.maxStalls = opts.maxStalls ?? INBOUND_MAX_STALLS;
  }

  get budgetBytes(): number {
    return this.opts.budgetBytes;
  }

  /** Connections paused and waiting. */
  get parked(): number {
    return this.queued;
  }

  /** Connections on a turn. */
  get draining(): number {
    return this.active.size;
  }

  /** Buckets sitting out a cooldown. */
  get cooling(): number {
    let n = 0;
    for (const b of this.buckets.values()) if (b.cooling) n++;
    return n;
  }

  private get over(): boolean {
    return this.held > this.opts.budgetBytes;
  }

  private get overCeiling(): boolean {
    return this.held > this.ceilingBytes;
  }

  /** Whether `c`, not on a turn, must be paused with what it holds now. */
  private mustPark(c: InboundConn): boolean {
    return c.held > 0 && (this.overCeiling || (this.over && c.held > this.opts.reserveBytes));
  }

  /** `chunk` was read from `c`'s socket. */
  read(c: InboundConn, chunk: Uint8Array): void {
    if (c.untracked) return;
    c.meter.feed(chunk);
    // Bytes after a close frame are never handled: the connection is closing.
    if (c.meter.sawClose) return this.close(c);
    c.held += chunk.length;
    this.held += chunk.length;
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
    if (this.held <= this.opts.budgetBytes) this.ceilingHit = false;
    if (c.draining && kind !== "message") {
      // A ping or pong doesn't finish the message the turn is for (a staller
      // could otherwise answer pings to reset its stalls).
    } else if (c.draining) {
      // A finished message: the turn did its job.
      this.endTurn(c);
      c.stalls = 0;
      const b = this.buckets.get(c.group);
      if (b && b.stalls > 0) {
        b.stalls = 0;
        this.enlist(b);
      }
      if (this.mustPark(c)) this.park(c);
    } else if (c.parked && (c.held === 0 || (!this.overCeiling && c.held <= this.opts.reserveBytes))) {
      this.unqueue(c);
      c.resume();
    }
    this.pump();
  }

  /** `c` closed: everything it held is freed, and nothing it reads later counts. */
  close(c: InboundConn): void {
    if (c.untracked) return;
    this.forget(c);
    c.untracked = true;
    this.pump();
  }

  private forget(c: InboundConn): void {
    this.held -= c.held;
    c.held = 0;
    this.holders.delete(c);
    if (this.held <= this.opts.budgetBytes) this.ceilingHit = false;
    if (c.draining) this.endTurn(c);
    if (c.parked) this.unqueue(c);
  }

  private bucket(name: string): Bucket {
    let b = this.buckets.get(name);
    if (!b) {
      b = { name, queue: new Set(), stalls: this.stallMemory.get(name) ?? 0, cooling: false };
      this.stallMemory.delete(name);
      this.buckets.set(name, b);
    }
    return b;
  }

  /** Puts `b` in the rotation it belongs to, if it has connections waiting and isn't cooling down. */
  private enlist(b: Bucket): void {
    this.clean.delete(b.name);
    this.penalized.delete(b.name);
    if (b.queue.size === 0 || b.cooling) return;
    (b.stalls === 0 ? this.clean : this.penalized).set(b.name, b);
  }

  /** Drops a bucket with nothing queued once its cooldown is over (so the map holds only live buckets). */
  private tidy(b: Bucket): void {
    if (b.queue.size > 0 || b.cooling) return;
    this.clean.delete(b.name);
    this.penalized.delete(b.name);
    this.buckets.delete(b.name);
    if (b.stalls > 0) {
      this.stallMemory.set(b.name, b.stalls);
      if (this.stallMemory.size > INBOUND_STALL_MEMORY) this.stallMemory.delete(this.stallMemory.keys().next().value as string);
    }
  }

  private park(c: InboundConn): void {
    c.parked = true;
    const b = this.bucket(c.group);
    b.queue.add(c);
    if (!b.cooling && !this.clean.has(b.name) && !this.penalized.has(b.name)) this.enlist(b);
    this.queued++;
    this.pauses++;
    c.pause();
  }

  private unqueue(c: InboundConn): void {
    c.parked = false;
    const b = this.buckets.get(c.group);
    if (b?.queue.delete(c)) this.queued--;
    if (b) this.tidy(b);
  }

  private endTurn(c: InboundConn): void {
    c.draining = false;
    this.active.delete(c);
    c.cancelTurn?.();
    c.cancelTurn = undefined;
  }

  /**
   * Gives turns while there are slots: the oldest parked connection of the
   * next bucket in the rotation (buckets without stalls first), skipping
   * buckets that are cooling down.
   */
  private pump(): void {
    for (;;) {
      const round = this.clean.size > 0 ? this.clean : this.penalized;
      if (round.size === 0) return;
      const room = Math.max(0, Math.floor((this.ceilingBytes - this.held) / this.opts.slotBytes));
      if (this.active.size >= this.opts.slots + room) return;
      const b = round.values().next().value as Bucket;
      const c = b.queue.values().next().value as InboundConn;
      this.unqueue(c);
      // The bucket goes to the back of its round.
      if (b.queue.size > 0) {
        round.delete(b.name);
        round.set(b.name, b);
      }
      this.startTurn(c);
    }
  }

  private startTurn(c: InboundConn): void {
    c.draining = true;
    c.turnBytes = 0;
    this.active.add(c);
    const cancelSlow = this.schedule(() => this.stall(c, "slow"), this.opts.slotMs);
    // After each poll of the event loop: a turn that read nothing since the
    // previous one has nothing more to read now, so it is a stall at once. A
    // trickler (a little now and then) can't hold a turn for slotMs either.
    let seen = 0;
    let cancelIdle = () => {};
    const check = () => {
      if (!c.draining) return;
      if (c.turnBytes === seen) return this.stall(c, "idle");
      seen = c.turnBytes;
      cancelIdle = this.afterPoll(check);
    };
    cancelIdle = this.afterPoll(check);
    c.cancelTurn = () => {
      cancelSlow();
      cancelIdle();
    };
    c.resume();
  }

  /**
   * `c`'s turn read nothing new by the last poll (`idle`), or didn't finish
   * its frame within slotMs (`slow`).
   */
  private stall(c: InboundConn, kind: "idle" | "slow"): void {
    if (!c.draining) return;
    this.endTurn(c);
    this.stallCount++;
    c.stalls++;
    const b = this.bucket(c.group);
    b.stalls++;
    // Past the ceiling, a turn that grew a partial frame without finishing it
    // (twice in a row, or once over slotMs) closes the connection: what it read
    // stays held, so otherwise every connection could grow its partial
    // message a little on each turn.
    const grew = c.turnBytes > 0 && this.overCeiling;
    if (c.stalls >= this.maxStalls || (grew && (kind === "slow" || c.stalls >= 2))) {
      // It keeps holding a partial frame and taking turns without finishing it.
      this.kills++;
      this.close(c);
      c.kill();
    } else if (this.mustPark(c)) this.park(c);
    this.cool(b);
    this.pump();
  }

  private cool(b: Bucket): void {
    if (b.cooling) return;
    b.cooling = true;
    this.enlist(b);
    const ms = Math.min(this.coolMaxMs, this.coolMs * 2 ** Math.min(20, b.stalls - 1));
    this.schedule(() => {
      b.cooling = false;
      this.enlist(b);
      this.tidy(b);
      this.pump();
    }, ms);
  }
}
