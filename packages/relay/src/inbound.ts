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
// - A connection holding at most `reserveBytes` is never paused. Honest
//   small sends (a message, an ack) therefore keep flowing whatever the
//   total is, and no number of flooders can starve them.
// - Over the budget, a connection that holds more than its reserve after a
//   read is paused (parked) and joins a FIFO queue.
// - Parked connections are resumed `slots` at a time (more when the total
//   is under the budget), each to finish the frame it is in.
//   A resumed connection is parked again, at the back of the queue, after
//   its next frame if the relay is still over budget, or after `slotMs` if
//   it sent nothing that completes a frame. Every connection therefore
//   makes progress, a flooder gets no more than its turn, and the bytes in
//   flight stay at about the budget, plus what each paused connection had
//   already read (about two socket reads).
// - The queue is round-robin across source address buckets (FIFO within
//   one), so a thousand connections from a few addresses get no more turns
//   than one connection from somewhere else.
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

/** One connection's share of the budget. `pause`/`resume` stop and restart its socket reads. */
export class InboundConn {
  readonly meter = new FrameMeter();
  /** Bytes read from the socket and not yet released. */
  held = 0;
  /** Paused by the budget, waiting in the queue. */
  parked = false;
  /** Resumed from the queue to finish a frame. */
  draining = false;
  /** Closed, or the meter lost track of this stream (never expected): its bytes are no longer counted. */
  untracked = false;
  cancelSlot?: () => void;

  constructor(
    /** The source address bucket: parked connections are resumed round-robin across buckets. */
    readonly group: string,
    readonly pause: () => void,
    readonly resume: () => void,
  ) {}
}

export interface InboundOptions {
  /** Bytes read from clients and not yet handled, in total, past which reads are paused. */
  budgetBytes: number;
  /** A connection holding no more than this is never paused. */
  reserveBytes: number;
  /** Parked connections resumed at once while over the budget. */
  slots: number;
  /** What one resumed connection may add before its next frame completes: a frame plus a socket read. */
  slotBytes: number;
  /** A resumed connection that completes no frame for this long is parked again. */
  slotMs: number;
  /** Timer hook (tests); returns a cancel function. */
  schedule?: (fn: () => void, ms: number) => () => void;
}

/** A connection holding no more than this is never paused: small frames (a message, an ack) always flow. */
export const INBOUND_RESERVE_BYTES = 16 * 1024;
export const INBOUND_SLOTS = 16;
export const INBOUND_SLOT_MS = 2000;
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
 * MiB. A 512 MB container gets 16 MiB.
 * - Honest traffic needs little: bytes in flight are its rate times its
 *   latency, about 0.2 MB at 600 near-maximum envelopes a second.
 * - Each byte in flight costs about three once read, copied and decoded, and a
 *   paused connection still holds what it has read (about two socket reads,
 *   outside the budget). The rest of the memory holds connections, the heap
 *   and SQLite's cache.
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

export class InboundBudget {
  /** Bytes read from every connection and not yet released. */
  held = 0;
  /** Times a connection was paused, and times the meter lost track of a stream. */
  pauses = 0;
  desyncs = 0;
  /** Parked connections by source bucket; buckets in round-robin order, connections FIFO within each. */
  private readonly queue = new Map<string, Set<InboundConn>>();
  private queued = 0;
  private readonly active = new Set<InboundConn>();
  private readonly schedule: (fn: () => void, ms: number) => () => void;

  constructor(
    readonly opts: InboundOptions,
    private readonly onDesync?: () => void,
  ) {
    this.schedule = opts.schedule ?? defaultSchedule;
  }

  get budgetBytes(): number {
    return this.opts.budgetBytes;
  }

  /** Connections paused and waiting. */
  get parked(): number {
    return this.queued;
  }

  /** Connections resumed from the queue to finish a frame. */
  get draining(): number {
    return this.active.size;
  }

  private get over(): boolean {
    return this.held > this.opts.budgetBytes;
  }

  /** `chunk` was read from `c`'s socket. */
  read(c: InboundConn, chunk: Uint8Array): void {
    if (c.untracked) return;
    c.meter.feed(chunk);
    c.held += chunk.length;
    this.held += chunk.length;
    if (!c.parked && !c.draining && this.over && c.held > this.opts.reserveBytes) {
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
    if (c.draining) {
      this.endSlot(c);
      if (this.over && c.held > this.opts.reserveBytes) this.park(c);
    } else if (c.parked && c.held <= this.opts.reserveBytes) {
      this.unqueue(c);
      c.resume();
    }
    this.pump();
  }

  /** `c` closed: everything it held is freed, and nothing it reads later counts. */
  close(c: InboundConn): void {
    this.forget(c);
    c.untracked = true;
    this.pump();
  }

  private forget(c: InboundConn): void {
    this.held -= c.held;
    c.held = 0;
    if (c.draining) this.endSlot(c);
    if (c.parked) this.unqueue(c);
  }

  private park(c: InboundConn): void {
    c.parked = true;
    let q = this.queue.get(c.group);
    if (!q) this.queue.set(c.group, (q = new Set()));
    q.add(c);
    this.queued++;
    this.pauses++;
    c.pause();
  }

  private unqueue(c: InboundConn): void {
    c.parked = false;
    const q = this.queue.get(c.group);
    if (q?.delete(c)) this.queued--;
    if (q && q.size === 0) this.queue.delete(c.group);
  }

  private endSlot(c: InboundConn): void {
    c.draining = false;
    this.active.delete(c);
    c.cancelSlot?.();
    c.cancelSlot = undefined;
  }

  /**
   * Resumes parked connections while there are slots: the oldest of the next
   * source bucket in turn, so many connections from a few addresses get no
   * more turns than one connection from another.
   */
  private pump(): void {
    while (this.queued > 0) {
      const room = this.over ? 0 : Math.floor((this.opts.budgetBytes - this.held) / this.opts.slotBytes);
      if (this.active.size >= this.opts.slots + room) return;
      const [group, q] = this.queue.entries().next().value as [string, Set<InboundConn>];
      const c = q.values().next().value as InboundConn;
      this.unqueue(c);
      // The bucket goes to the back of the round.
      if (q.size > 0) {
        this.queue.delete(group);
        this.queue.set(group, q);
      }
      c.draining = true;
      this.active.add(c);
      c.cancelSlot = this.schedule(() => this.expire(c), this.opts.slotMs);
      c.resume();
    }
  }

  /** A resumed connection completed no frame in time: back of the queue if it still holds more than its reserve. */
  private expire(c: InboundConn): void {
    if (!c.draining) return;
    c.cancelSlot = undefined;
    this.endSlot(c);
    if (this.over && c.held > this.opts.reserveBytes) this.park(c);
    this.pump();
  }
}
