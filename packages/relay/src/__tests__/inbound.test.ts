// Copyright 2026 Ix Infrastructure Inc.
// #138: the inbound buffer budget. Pure state: bytes and counters, no sockets, no clocks.

import { afterEach, describe, expect, it } from "vitest";
import { defaultInboundBudget, FrameMeter, InboundBudget, InboundConn, type InboundOptions } from "../inbound.js";
import { startRelay, TestClient, type TestRelay } from "./helpers.js";

const KiB = 1024;
const MiB = 1024 * KiB;

/** A client frame (masked, as clients must send them). */
function frame(payload: number, o: { opcode?: number; fin?: boolean } = {}): Buffer {
  const opcode = o.opcode ?? 1;
  const fin = o.fin ?? true;
  const ext = payload < 126 ? 0 : payload < 65536 ? 2 : 8;
  const h = Buffer.alloc(2 + ext + 4);
  h[0] = (fin ? 0x80 : 0) | opcode;
  if (ext === 0) h[1] = 0x80 | payload;
  else if (ext === 2) {
    h[1] = 0x80 | 126;
    h.writeUInt16BE(payload, 2);
  } else {
    h[1] = 0x80 | 127;
    h.writeUInt32BE(Math.floor(payload / 2 ** 32), 2);
    h.writeUInt32BE(payload >>> 0, 6);
  }
  return Buffer.concat([h, Buffer.alloc(payload, 0x78)]);
}

describe("FrameMeter", () => {
  it("reports each message's wire size, for every length encoding", () => {
    const m = new FrameMeter();
    const frames = [frame(0), frame(125), frame(126), frame(65535), frame(65536), frame(95 * KiB)];
    m.feed(Buffer.concat(frames));
    expect(m.pending).toBe(frames.length);
    for (const f of frames) expect(m.take("message")).toBe(f.length);
    expect(m.take("message")).toBe(-1);
  });

  it("follows frames split at every byte", () => {
    const m = new FrameMeter();
    const all = Buffer.concat([frame(300), frame(70_000), frame(5)]);
    for (let i = 0; i < all.length; i++) m.feed(all.subarray(i, i + 1));
    expect([m.take("message"), m.take("message"), m.take("message")]).toEqual([frame(300).length, frame(70_000).length, frame(5).length]);
  });

  it("adds up a fragmented message, and queues a ping sent between its fragments first", () => {
    const m = new FrameMeter();
    const parts = [frame(1000, { fin: false }), frame(9, { opcode: 9 }), frame(2000, { opcode: 0, fin: false }), frame(3000, { opcode: 0 })];
    m.feed(Buffer.concat(parts));
    // The WebSocket layer emits the ping before the message it interrupted.
    expect(m.take("message")).toBe(-1);
    expect(m.take("ping")).toBe(parts[1]!.length);
    expect(m.take("message")).toBe(parts[0]!.length + parts[2]!.length + parts[3]!.length);
  });

  it("refuses a release of the wrong kind without consuming anything", () => {
    const m = new FrameMeter();
    m.feed(frame(10, { opcode: 10 }));
    expect(m.take("message")).toBe(-1);
    expect(m.take("pong")).toBe(frame(10).length);
  });

  it("keeps its queue compact under many tiny frames", () => {
    const m = new FrameMeter();
    const tiny = frame(0);
    for (let i = 0; i < 10_000; i++) m.feed(tiny);
    for (let i = 0; i < 10_000; i++) expect(m.take("message")).toBe(tiny.length);
    expect(m.pending).toBe(0);
  });
});

describe("defaultInboundBudget", () => {
  it("is 1/32 of memory, between 4 and 32 MiB", () => {
    expect(defaultInboundBudget(512 * MiB)).toBe(16 * MiB);
    expect(defaultInboundBudget(64 * MiB)).toBe(4 * MiB);
    expect(defaultInboundBudget(64 * 1024 * MiB)).toBe(32 * MiB);
  });
});

/**
 * A budget with a manual clock (timers fire only when the test says so), a
 * manual "the event loop has polled" step, and connections that record
 * pause, resume and kill. By default the ceiling is out of the way and turns
 * are only the fixed slots, so each test sees one rule at a time.
 */
function setup(over: Partial<InboundOptions> = {}) {
  const timers: { fn: () => void; cancelled: boolean }[] = [];
  const polls: { fn: () => void; cancelled: boolean }[] = [];
  const b = new InboundBudget({
    budgetBytes: 1 * MiB,
    ceilingBytes: 100 * MiB,
    reserveBytes: 16 * KiB,
    slots: 2,
    slotBytes: 100 * MiB,
    slotMs: 1000,
    schedule: (fn) => {
      const t = { fn, cancelled: false };
      timers.push(t);
      return () => (t.cancelled = true);
    },
    afterPoll: (fn) => {
      const t = { fn, cancelled: false };
      polls.push(t);
      return () => (t.cancelled = true);
    },
    ...over,
  });
  const conn = (group: string) => {
    const s = { paused: false, pauses: 0, killed: false };
    const c = new InboundConn(
      group,
      () => {
        s.paused = true;
        s.pauses++;
      },
      () => (s.paused = false),
      () => (s.killed = true),
    );
    return Object.assign(c, { s });
  };
  /** Every timer due so far (slot limits and cooldowns). */
  const fire = () => {
    for (const t of timers.splice(0)) if (!t.cancelled) t.fn();
  };
  /** The event loop polled: turns that read nothing since they started are stalls. */
  const poll = () => {
    for (const t of polls.splice(0)) if (!t.cancelled) t.fn();
  };
  return { b, conn, fire, poll };
}

/** Reads `bytes` of one big message's frame into `c` (one chunk). */
const readPartial = (b: InboundBudget, c: InboundConn, bytes: number, total = 95 * KiB) => {
  const f = frame(total);
  b.read(c, f.subarray(0, bytes));
  return f.subarray(bytes);
};

/** Puts the budget over `bytes` with connections that each stay under their reserve (so none is paused). */
const overflow = (b: InboundBudget, conn: (g: string) => InboundConn, bytes: number) => {
  for (let n = 0; n < bytes; n += 15 * KiB) readPartial(b, conn(`small${n}`), 15 * KiB);
};

describe("InboundBudget", () => {
  it("pauses nothing while the total is under the budget, and counts every byte", () => {
    const { b, conn } = setup();
    const cs = Array.from({ length: 10 }, (_, i) => conn(`ip${i}`));
    for (const c of cs) readPartial(b, c, 64 * KiB);
    expect(b.held).toBe(10 * 64 * KiB);
    expect(b.parked).toBe(0);
    expect(cs.every((c) => !c.s.paused)).toBe(true);
  });

  it("over the budget, pauses a connection that holds more than its reserve, never one under it", () => {
    const { b, conn } = setup({ slots: 0 });
    const flood = Array.from({ length: 20 }, () => conn("flooder"));
    for (const c of flood) readPartial(b, c, 64 * KiB);
    // 16 fit in the 1 MiB budget; the 17th crosses it, and every one after is paused.
    expect(b.held).toBe(20 * 64 * KiB);
    expect(flood.filter((c) => c.s.paused).length).toBe(4);
    expect(b.parked).toBe(4);
    // An honest small sender keeps flowing, message after message.
    const honest = conn("honest");
    for (let i = 0; i < 100; i++) {
      b.read(honest, frame(1500));
      expect(honest.s.paused).toBe(false);
      b.release(honest, "message");
    }
    expect(honest.held).toBe(0);
    expect(b.held).toBe(20 * 64 * KiB);
  });

  it("bounds the total at the budget plus one read per connection, however many flood", () => {
    const { b, conn } = setup({ ceilingBytes: 2 * MiB });
    const flood = Array.from({ length: 1000 }, (_, i) => conn(`ip${i % 20}`));
    // Each connection reads one chunk; a paused one reads nothing more until it is resumed.
    for (const c of flood) readPartial(b, c, 64 * KiB);
    expect(b.held).toBe(flood.length * 64 * KiB);
    expect(b.held).toBeLessThanOrEqual(1 * MiB + flood.length * 64 * KiB);
    // Past the ceiling even the first 16 wait; two have a turn to finish their frames.
    expect(b.draining).toBe(2);
    expect(b.parked).toBe(flood.length - 2);
  });

  it("resumes parked connections round-robin across addresses, a few at a time", () => {
    const { b, conn } = setup({ slots: 2, budgetBytes: 256 * KiB });
    overflow(b, conn, 300 * KiB);
    const a = Array.from({ length: 6 }, () => conn("A"));
    const h = conn("H");
    const rest = new Map<InboundConn, Buffer>();
    for (const c of a) rest.set(c, readPartial(b, c, 32 * KiB));
    rest.set(h, readPartial(b, h, 32 * KiB));
    // The two slots went to the first two parked (both from A); the rest wait.
    expect(b.draining).toBe(2);
    expect(b.parked).toBe(5);
    expect(a.map((c) => c.s.paused)).toEqual([false, false, true, true, true, true]);
    expect(h.s.paused).toBe(true);
    const finish = (c: InboundConn) => {
      b.read(c, rest.get(c)!);
      b.release(c, "message");
    };
    // Slots then alternate between the addresses: A, H, A..., not A's 4 queued connections first.
    finish(a[0]!);
    expect(a[2]!.s.paused).toBe(false);
    expect(h.s.paused).toBe(true);
    finish(a[1]!);
    expect(h.s.paused).toBe(false);
    expect(a[3]!.s.paused).toBe(true);
    finish(h);
    expect(h.held).toBe(0);
    expect(a[3]!.s.paused).toBe(false);
  });

  it("parks a resumed connection again after its frame while still over, at the back of the queue", () => {
    const { b, conn } = setup({ slots: 1, budgetBytes: 64 * KiB });
    overflow(b, conn, 75 * KiB);
    const x = conn("X");
    const y = conn("Y");
    const fx = frame(95 * KiB);
    b.read(x, Buffer.concat([fx, fx.subarray(0, 40 * KiB)])); // a whole frame and the start of the next
    readPartial(b, y, 40 * KiB);
    expect(b.draining).toBe(1);
    expect(x.s.paused).toBe(false);
    expect(y.s.paused).toBe(true);
    b.release(x, "message");
    // x still holds 40 KiB of its next frame: paused again, and y gets the slot.
    expect(x.held).toBe(40 * KiB);
    expect(x.s.paused).toBe(true);
    expect(y.s.paused).toBe(false);
  });

  it("a turn that doesn't finish its frame in time is a stall: back to the queue", () => {
    const { b, conn, fire, poll } = setup({ slots: 1, budgetBytes: 64 * KiB });
    overflow(b, conn, 75 * KiB);
    const slow = conn("S");
    const next = conn("N");
    readPartial(b, slow, 40 * KiB);
    readPartial(b, next, 40 * KiB);
    expect(slow.s.paused).toBe(false);
    expect(next.s.paused).toBe(true);
    b.read(slow, Buffer.alloc(1)); // it reads a little during its turn, so this is the time limit, not an empty turn
    poll();
    expect(slow.s.paused).toBe(false);
    fire();
    expect(slow.s.paused).toBe(true);
    expect(next.s.paused).toBe(false);
    expect(b.stallCount).toBe(1);
  });

  it("past the ceiling, connections just under the reserve are paused too, so they can't add up", () => {
    const { b, conn } = setup({ ceilingBytes: 2 * MiB });
    // 1,000 connections each sending fragments of 4 KiB that never finish a message.
    const many = Array.from({ length: 1000 }, (_, i) => conn(`ip${i % 157}`));
    const head = frame(90 * KiB, { fin: false });
    for (let round = 0; round < 4; round++) {
      for (const c of many) if (!c.s.paused) b.read(c, head.subarray(round * 4 * KiB, (round + 1) * 4 * KiB));
    }
    // Under the reserve, they could have reached 1,000 × 16 KiB. Past the ceiling every
    // one of them waits, holding at most the one read that took it there.
    expect(many.filter((c) => !c.s.paused).length).toBe(b.draining);
    expect(b.held).toBeLessThanOrEqual(2 * MiB + many.length * 4 * KiB + b.draining * 4 * 4 * KiB);
    expect(b.held).toBeLessThan(many.length * 8 * KiB);
  });

  it("a turn that reads nothing ends at once, and its bucket cools down: an honest large frame isn't held behind stallers", () => {
    const { b, conn, poll } = setup({ slots: 1, budgetBytes: 64 * KiB, ceilingBytes: 1024 * MiB, slotBytes: 1024 * MiB });
    overflow(b, conn, 75 * KiB);
    // 3,000 addresses, each with a connection holding part of a frame it will never finish.
    const stallers = Array.from({ length: 3000 }, (_, i) => conn(`s${i}`));
    for (const c of stallers) readPartial(b, c, 40 * KiB);
    const honest = conn("honest");
    const rest = readPartial(b, honest, 40 * KiB, 60 * KiB);
    expect(honest.s.paused).toBe(true);
    // Each staller's turn costs one poll of the event loop, not a timeout.
    let polls = 0;
    while (honest.s.paused) {
      poll();
      polls++;
    }
    expect({ polls, stalls: b.stallCount, parked: b.parked, draining: b.draining }).toEqual({ polls: 3000, stalls: 3000, parked: 3000, draining: 1 });
    expect(b.cooling).toBe(3000);
    b.read(honest, rest);
    b.release(honest, "message");
    expect(honest.held).toBe(0);
    // While cooling down, the stallers' buckets get no turns, so a second honest frame goes next.
    const again = readPartial(b, honest, 40 * KiB, 60 * KiB);
    expect(honest.s.paused).toBe(false); // its own turn was given at once
    b.read(honest, again);
    b.release(honest, "message");
    expect(stallers.every((c) => c.s.paused)).toBe(true);
  });

  it("buckets that stalled wait behind ones that didn't: many addresses don't dilute an honest sender's turns", () => {
    const { b, conn, fire, poll } = setup({ slots: 1, budgetBytes: 64 * KiB, ceilingBytes: 1024 * MiB, slotBytes: 1024 * MiB });
    overflow(b, conn, 75 * KiB);
    const stallers = Array.from({ length: 50 }, (_, i) => conn(`s${i}`));
    for (const c of stallers) readPartial(b, c, 40 * KiB);
    for (let i = 0; i < 50; i++) poll(); // each stalls once
    fire(); // every cooldown ends: 50 buckets back in line, behind any clean one
    const honest = conn("honest");
    const rest = readPartial(b, honest, 40 * KiB, 60 * KiB);
    expect(honest.s.paused).toBe(true);
    poll(); // the staller holding the one slot stalls again
    expect(honest.s.paused).toBe(false);
    b.read(honest, rest);
    b.release(honest, "message");
    expect(honest.held).toBe(0);
  });

  it("closes a connection whose turns keep stalling, and frees what it held", () => {
    const { b, conn, fire, poll } = setup({ slots: 1, budgetBytes: 64 * KiB, maxStalls: 3 });
    overflow(b, conn, 75 * KiB);
    const s = conn("s");
    readPartial(b, s, 40 * KiB);
    for (let i = 0; i < 2; i++) {
      poll(); // empty turn: a stall, then the bucket cools down
      expect(s.s.killed).toBe(false);
      fire(); // the cooldown ends: another turn
    }
    poll();
    expect(s.s.killed).toBe(true);
    expect(s.held).toBe(0);
    expect(b.held).toBe(75 * KiB + 5 * 15 * KiB - 75 * KiB);
  });

  it("a finished frame clears a connection's and its bucket's stalls", () => {
    const { b, conn, fire, poll } = setup({ slots: 1, budgetBytes: 64 * KiB, maxStalls: 2 });
    overflow(b, conn, 75 * KiB);
    const c = conn("c");
    const rest = readPartial(b, c, 40 * KiB);
    poll();
    fire();
    expect(c.stalls).toBe(1);
    b.read(c, rest);
    b.release(c, "message");
    expect(c.stalls).toBe(0);
    readPartial(b, c, 40 * KiB);
    poll();
    expect(c.s.killed).toBe(false);
  });

  it("past the ceiling, a turn that reads part of a frame and doesn't finish it closes the connection", () => {
    const { b, conn, fire, poll } = setup({ slots: 1, budgetBytes: 64 * KiB, ceilingBytes: 128 * KiB });
    const cs = Array.from({ length: 4 }, (_, i) => conn(`c${i}`));
    const f = frame(90 * KiB, { fin: false });
    for (const c of cs) b.read(c, f.subarray(0, 40 * KiB)); // 160 KiB: past the ceiling
    const first = cs.find((c) => c.draining)!;
    b.read(first, f.subarray(40 * KiB, 44 * KiB)); // a little more, never the end
    poll();
    fire();
    expect(first.s.killed).toBe(true);
    expect(b.held).toBe(3 * 40 * KiB);
  });

  it("a pong doesn't end a turn or clear its stalls: only a finished message does", () => {
    const { b, conn, poll, fire } = setup({ slots: 1, budgetBytes: 64 * KiB });
    overflow(b, conn, 75 * KiB);
    const c = conn("c");
    b.read(c, frame(40 * KiB, { fin: false })); // the first fragment of a message it never finishes
    poll(); // one empty turn
    expect(c.stalls).toBe(1);
    fire(); // cooldown over: a new turn
    expect(c.draining).toBe(true);
    b.read(c, frame(4, { opcode: 10 }));
    b.release(c, "pong");
    expect(c.draining).toBe(true);
    expect(c.stalls).toBe(1);
  });

  it("stops counting a connection's bytes once its close frame arrives", () => {
    const { b, conn } = setup();
    const c = conn("c");
    b.read(c, frame(5000));
    b.read(c, frame(2, { opcode: 8 }));
    expect(b.held).toBe(0);
    b.read(c, frame(50 * KiB));
    expect(b.held).toBe(0);
  });

  it("frees everything a closed connection held, and ignores it afterwards", () => {
    const { b, conn } = setup({ slots: 0 });
    const cs = Array.from({ length: 20 }, () => conn("c"));
    for (const c of cs) readPartial(b, c, 64 * KiB);
    for (const c of cs) b.close(c);
    expect(b.held).toBe(0);
    expect(b.parked).toBe(0);
    b.read(cs[0]!, frame(10));
    b.release(cs[0]!, "message");
    expect(b.held).toBe(0);
  });

  it("a parked connection whose buffered frames drain below its reserve resumes without a slot", () => {
    const { b, conn } = setup({ slots: 0, budgetBytes: 64 * KiB });
    overflow(b, conn, 75 * KiB);
    const c = conn("c");
    b.read(c, Buffer.concat([frame(20 * KiB), frame(20 * KiB)]));
    expect(c.s.paused).toBe(true);
    b.release(c, "message");
    expect(c.s.paused).toBe(true); // still 20 KiB, over the reserve
    b.release(c, "message");
    expect(c.s.paused).toBe(false);
    expect(c.held).toBe(0);
  });

  it("stops counting a stream the meter can't follow, instead of guessing", () => {
    let desyncs = 0;
    const b = new InboundBudget({ budgetBytes: MiB, reserveBytes: 16 * KiB, slots: 1, slotBytes: 160 * KiB, slotMs: 1000 }, () => desyncs++);
    const c = new InboundConn(
      "x",
      () => {},
      () => {},
    );
    b.read(c, frame(100));
    b.release(c, "pong");
    expect(desyncs).toBe(1);
    expect(b.held).toBe(0);
    b.read(c, frame(100));
    expect(b.held).toBe(0);
  });
});

describe("the heartbeat and the inbound budget", () => {
  let r: TestRelay | undefined;
  afterEach(async () => {
    await r?.close();
  });

  it("doesn't close a connection for a pong it couldn't read while the budget held it paused", async () => {
    r = await startRelay();
    const c = await TestClient.connect(r.url);
    const internals = r.relay as unknown as { conns: Set<{ alive: boolean; inbound: InboundConn }>; heartbeat(): void };
    const conn = [...internals.conns][0]!;
    // Paused by the budget: its pong can't have been read.
    conn.alive = false;
    conn.inbound.parked = true;
    internals.heartbeat();
    internals.heartbeat();
    expect(c.ws.readyState).toBe(c.ws.OPEN);
    // Not paused, and silent through a heartbeat: closed as before.
    conn.inbound.parked = false;
    conn.alive = false;
    internals.heartbeat();
    expect(await c.closed).toBeGreaterThan(0);
  });
});
