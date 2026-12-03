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
//   The line is ordered by progress: a connection on its first turn for a
//   message goes before one that has had several on the same message, and
//   an address whose connections hold turns on unfinished messages moves its
//   other connections back too (up to 4 levels). Within
//   that, turns go round-robin across source address buckets, so a thousand
//   connections from a few addresses get no more turns than one connection
//   from somewhere else. One turn in `backShare` goes to the far end of the
//   line, so nobody waits forever.
// - A turn that reads nothing by the next poll of the event loop ends at
//   once; one that averages less than `minRate` (8 KiB/s, a quarter of a
//   phone's 256 kbit/s uplink) ends as a stall; one that keeps up ends after
//   `turnMaxMs` (2 s), and its next turn comes after those with less
//   progress used. A connection whose turn stalled cools down before its
//   next one (doubling, at most 8 s). An address goes further back only once
//   several of its connections (`penaltyConns`) stalled within `penaltyMs`.
// - Nothing is closed for being slow under the ceiling. Past it, a
//   connection is closed when its current message has had `turnCap` turns
//   (10: a sender keeping up 8 KiB/s needs at most 6 for a maximum frame), or
//   when it has read nothing at all for `deadMs` (10 s) over two turns.
// - While the budget holds a connection paused, the heartbeat doesn't close
//   it for a pong it couldn't read (Relay.heartbeat).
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
  /** Turns that read something on its current message (reset when a message finishes). */
  msgTurns = 0;
  /** Of those, the ones that ended without finishing it: what its address owes for it. */
  owing = 0;
  /** Its level in the line for turns, or -1 when it isn't in it. */
  level = -1;
  /** When it last read anything (ms). */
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
  /** Past the ceiling, a connection whose current message has had this many turns without finishing is closed. */
  turnCap?: number;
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
/**
 * A sender keeping up 8 KiB/s reads at least 16 KiB in each 2 s turn, so it
 * finishes a maximum (96 KiB) frame in 6; 10 leaves room for a turn or two
 * that find nothing yet. A slower sender is closed only past the ceiling.
 */
export const INBOUND_TURN_CAP = 10;
export const INBOUND_DEAD_MS = 10_000;
/** One socket read: Node reads TCP in chunks of up to 64 KiB. */
export const SOCKET_READ_BYTES = 64 * 1024;
/** How far back an address's unfinished turns can move its other connections. */
const OWED_LEVELS = 4;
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
  /** Per-address stall records (for moving an address behind). */
  private readonly buckets = new Map<string, Bucket>();
  /**
   * The line for turns: one level per turn a connection has already had on
   * its current message (0 = a new message), plus 2 for an address moved
   * behind. Each level is round-robin across addresses, FIFO within one.
   */
  private readonly levels: Map<string, Set<InboundConn>>[];
  /**
   * Per address: turns its connections have used on messages they haven't
   * finished yet. An address whose connections keep taking turns without
   * finishing moves its other connections back too (up to 4 levels), so a
   * staller with many connections can't keep a fresh one in front every
   * round; an honest address finishes its messages and owes nothing.
   */
  private readonly owed = new Map<string, number>();
  private ready = 0;
  private picks = 0;
  private backCursor = 0;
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
      turnCap: INBOUND_TURN_CAP,
      deadMs: INBOUND_DEAD_MS,
      now: Date.now,
      schedule: defaultSchedule,
      afterPoll: defaultAfterPoll,
      ...opts,
    } as Required<Omit<InboundOptions, "ceilingBytes">>;
    this.levels = Array.from({ length: this.o.turnCap + 3 + OWED_LEVELS }, () => new Map<string, Set<InboundConn>>());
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

  /**
   * Whether the heartbeat should leave `c` alone: the budget holds it paused,
   * so it can't have read its pong. That lasts for its whole wait; the
   * connection limits bound how many wait, and past the ceiling the turn cap
   * and the no-progress close bound how long.
   */
  heldPaused(c: InboundConn): boolean {
    return c.parked;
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
      // A finished message: a new one starts at the front of the line, with a clean record.
      c.stalls = 0;
      this.settle(c);
      this.unstall(c);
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
    this.settle(c);
    this.unstall(c);
    this.pump();
  }

  /** `c`'s message is over (finished, or the connection closed): its turns no longer count against its address. */
  private settle(c: InboundConn): void {
    if (c.owing > 0) this.owe(c.group, -c.owing);
    c.owing = 0;
    c.msgTurns = 0;
  }

  private owe(group: string, n: number): void {
    const v = (this.owed.get(group) ?? 0) + n;
    if (v > 0) this.owed.set(group, v);
    else this.owed.delete(group);
  }

  private forget(c: InboundConn): void {
    this.held -= c.held;
    c.held = 0;
    this.holders.delete(c);
    if (this.held <= this.o.budgetBytes) this.ceilingHit = false;
    if (c.draining) this.endTurn(c);
    if (c.parked) this.unpark(c);
  }

  private unstall(c: InboundConn): void {
    const b = this.buckets.get(c.group);
    if (b?.stalled.delete(c) && b.stalled.size === 0) this.buckets.delete(b.name);
  }

  /** At least penaltyConns distinct connections from this address stalled within penaltyMs. */
  private isPenalized(b: Bucket | undefined, now: number): boolean {
    if (!b) return false;
    let n = 0;
    for (const [c, at] of b.stalled) {
      if (now - at >= this.o.penaltyMs) b.stalled.delete(c);
      else n++;
    }
    if (b.stalled.size === 0) this.buckets.delete(b.name);
    return n >= this.o.penaltyConns;
  }

  private park(c: InboundConn): void {
    c.parked = true;
    this.queued++;
    this.pauses++;
    c.pause();
    const wait = c.stalls > 0 ? Math.min(this.o.coolMaxMs, this.o.coolMs * 2 ** Math.min(20, c.stalls - 1)) : 0;
    if (wait > 0) c.cancelCool = this.o.schedule(() => this.enqueue(c), wait);
    else this.enqueue(c);
  }

  /** `c` (parked) joins the line for a turn, at the level its progress and address earn. */
  private enqueue(c: InboundConn): void {
    c.cancelCool = undefined;
    if (!c.parked || c.level >= 0) return;
    this.place(c, this.levelOf(c));
    this.pump();
  }

  /** Where `c` belongs in the line now. */
  private levelOf(c: InboundConn): number {
    const behind = this.isPenalized(this.buckets.get(c.group), this.o.now()) ? 2 : 0;
    const others = Math.min(OWED_LEVELS, (this.owed.get(c.group) ?? 0) - c.owing);
    return Math.min(this.levels.length - 1, Math.min(c.msgTurns, this.o.turnCap) + others + behind);
  }

  private place(c: InboundConn, level: number): void {
    c.level = level;
    const lvl = this.levels[c.level]!;
    let q = lvl.get(c.group);
    if (!q) lvl.set(c.group, (q = new Set()));
    q.add(c);
    this.ready++;
  }

  /** Takes `c` out of the line (it keeps its address's place in the round). */
  private dequeue(c: InboundConn): void {
    if (c.level < 0) return;
    const lvl = this.levels[c.level]!;
    const q = lvl.get(c.group);
    if (q?.delete(c)) {
      this.ready--;
      if (q.size === 0) lvl.delete(c.group);
    }
    c.level = -1;
  }

  private unpark(c: InboundConn): void {
    c.parked = false;
    this.queued--;
    c.cancelCool?.();
    c.cancelCool = undefined;
    this.dequeue(c);
  }

  private endTurn(c: InboundConn): void {
    c.draining = false;
    this.active.delete(c);
    c.cancelTurn?.();
    c.cancelTurn = undefined;
  }

  /**
   * The next connection for a turn: from the lowest level waiting (the least
   * progress used on the current message, then addresses not moved behind),
   * except that every backShare-th turn goes to the levels behind it in
   * rotation, so nobody waits forever. Round-robin across addresses within a
   * level.
   */
  private next(): InboundConn | undefined {
    for (;;) {
      const c = this.candidate();
      if (!c) return undefined;
      // Its address may have used turns since it joined the line: if it now
      // belongs further back, it moves there and the pick goes on.
      const now = this.levelOf(c);
      if (now <= c.level) {
        this.dequeue(c);
        return c;
      }
      this.dequeue(c);
      this.place(c, now);
    }
  }

  /** The connection the rules pick from the line as it stands (not taken out of it yet). */
  private candidate(): InboundConn | undefined {
    let lo = -1;
    for (let i = 0; i < this.levels.length && lo < 0; i++) if (this.levels[i]!.size > 0) lo = i;
    if (lo < 0) return undefined;
    this.picks++;
    let pick = lo;
    if (this.picks % this.o.backShare === 0) {
      // The next level behind `lo` after the one served last time, wrapping around.
      const n = this.levels.length;
      for (let k = 1; k <= n; k++) {
        const i = (this.backCursor + k) % n;
        if (i > lo && this.levels[i]!.size > 0) {
          pick = i;
          this.backCursor = i;
          break;
        }
      }
    }
    const lvl = this.levels[pick]!;
    const [group, q] = lvl.entries().next().value as [string, Set<InboundConn>];
    const c = q.values().next().value as InboundConn;
    // The address goes to the back of the round.
    lvl.delete(group);
    lvl.set(group, q);
    return c;
  }

  /** Gives turns while there are slots. */
  private pump(): void {
    while (this.ready > 0) {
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
    c.msgTurns++;
    this.active.add(c);
    // A turn that read nothing by the first poll has nothing to read: it ends at once.
    const cancelEmpty = this.o.afterPoll(() => {
      if (c.draining && c.turnBytes === 0) this.endUnfinished(c, "empty");
    });
    // Then it goes on while it keeps up minRate on average, up to turnMaxMs.
    let cancelCheck = () => {};
    const check = () => {
      if (!c.draining) return;
      const ms = this.o.now() - c.turnStart;
      if (ms >= 1000 && (c.turnBytes * 1000) / ms < this.o.minRate) return this.endUnfinished(c, "slow");
      if (ms >= this.o.turnMaxMs) return this.endUnfinished(c, "cap");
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
   * `c`'s turn ended before its message did: it read nothing (`empty`), kept
   * up less than minRate (`slow`), or used the whole turn at a fair rate
   * (`cap`, no penalty). Empty and slow turns are stalls: a cooldown before
   * the next turn, and the address is moved behind once several of its
   * connections stall. Every turn counts toward the message's turns, so the
   * next one comes after connections with less progress used.
   *
   * Closed, only past the ceiling: a connection whose current message has had
   * turnCap turns that read something without finishing (a sender keeping up
   * minRate finishes a maximum frame in at most 6), or that has read nothing
   * at all for deadMs over at least two turns.
   */
  private endUnfinished(c: InboundConn, why: "empty" | "slow" | "cap"): void {
    if (!c.draining) return;
    this.endTurn(c);
    // A turn that found nothing to read used none of the message's progress
    // (often the sender's next bytes were simply still on their way), so it
    // doesn't move the connection back in the line or toward the turn cap.
    if (why === "empty") c.msgTurns--;
    else {
      c.owing++;
      this.owe(c.group, 1);
    }
    if (why !== "cap") {
      this.stallCount++;
      c.stalls++;
      if (why === "empty") c.emptyTurns++;
      let b = this.buckets.get(c.group);
      if (!b) this.buckets.set(c.group, (b = { name: c.group, stalled: new Map() }));
      b.stalled.set(c, this.o.now());
    }
    const dead = why === "empty" && c.emptyTurns >= 2 && this.o.now() - c.lastReadAt >= this.o.deadMs;
    if (this.overCeiling && c.held > 0 && (c.msgTurns >= this.o.turnCap || dead)) {
      this.kills++;
      this.close(c);
      c.kill();
      return;
    }
    if (this.mustPark(c)) this.park(c);
    this.pump();
  }
}
