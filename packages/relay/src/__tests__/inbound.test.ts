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
 * A budget with a manual clock (timers fire only when the test advances it),
 * a manual "the event loop has polled" step, and connections that record
 * pause, resume and kill. By default the ceiling is out of the way and turns
 * are only the fixed slots, so each test sees one rule at a time.
 */
function setup(over: Partial<InboundOptions> = {}) {
  let t = 1_000_000;
  const timers: { at: number; fn: () => void; cancelled: boolean }[] = [];
  const polls: { fn: () => void; cancelled: boolean }[] = [];
  const b = new InboundBudget({
    budgetBytes: 1 * MiB,
    ceilingBytes: 100 * MiB,
    reserveBytes: 16 * KiB,
    slots: 2,
    slotBytes: 100 * MiB,
    now: () => t,
    schedule: (fn, ms) => {
      const x = { at: t + ms, fn, cancelled: false };
      timers.push(x);
      return () => (x.cancelled = true);
    },
    afterPoll: (fn) => {
      const x = { fn, cancelled: false };
      polls.push(x);
      return () => (x.cancelled = true);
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
  /** Moves the clock forward, firing every timer that falls due, in order. */
  const advance = (ms: number) => {
    const end = t + ms;
    for (;;) {
      const due = timers.filter((x) => !x.cancelled && x.at <= end).sort((a, z) => a.at - z.at)[0];
      if (!due) break;
      due.cancelled = true;
      t = Math.max(t, due.at);
      due.fn();
    }
    t = end;
  };
  /** The event loop polled: turns that read nothing since they started end. */
  const poll = () => {
    for (const x of polls.splice(0)) if (!x.cancelled) x.fn();
  };
  return { b, conn, advance, poll };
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
    const honest = conn("honest");
    for (let i = 0; i < 100; i++) {
      b.read(honest, frame(1500));
      expect(honest.s.paused).toBe(false);
      b.release(honest, "message");
    }
    expect(honest.held).toBe(0);
  });

  it("past the ceiling, connections just under the reserve are paused too, so they can't add up", () => {
    const { b, conn } = setup({ ceilingBytes: 2 * MiB });
    const many = Array.from({ length: 1000 }, (_, i) => conn(`ip${i % 157}`));
    const head = frame(90 * KiB, { fin: false });
    for (let round = 0; round < 4; round++) {
      for (const c of many) if (!c.s.paused) b.read(c, head.subarray(round * 4 * KiB, (round + 1) * 4 * KiB));
    }
    // Under the reserve they could have reached 1,000 × 16 KiB. Past the ceiling every
    // one of them waits (but the two on a turn), holding at most the one read that took it there.
    expect(many.filter((c) => !c.s.paused).length).toBe(b.draining);
    expect(b.held).toBeLessThanOrEqual(2 * MiB + many.length * 4 * KiB + b.draining * 4 * 4 * KiB);
    expect(b.held).toBeLessThan(many.length * 8 * KiB);
  });

  it("resumes parked connections round-robin across addresses, a few at a time", () => {
    const { b, conn } = setup({ slots: 2, budgetBytes: 256 * KiB });
    overflow(b, conn, 300 * KiB);
    const a = Array.from({ length: 6 }, () => conn("A"));
    const h = conn("H");
    const rest = new Map<InboundConn, Buffer>();
    for (const c of a) rest.set(c, readPartial(b, c, 32 * KiB));
    rest.set(h, readPartial(b, h, 32 * KiB));
    expect(b.draining).toBe(2);
    expect(a.map((c) => c.s.paused)).toEqual([false, false, true, true, true, true]);
    const finish = (c: InboundConn) => {
      b.read(c, rest.get(c)!);
      b.release(c, "message");
    };
    // Slots alternate between the addresses: A, H, A..., not A's 4 queued connections first.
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
    b.read(x, Buffer.concat([fx, fx.subarray(0, 40 * KiB)]));
    readPartial(b, y, 40 * KiB);
    expect(x.s.paused).toBe(false);
    expect(y.s.paused).toBe(true);
    b.release(x, "message");
    expect(x.held).toBe(40 * KiB);
    expect(x.s.paused).toBe(true);
    expect(y.s.paused).toBe(false);
  });

  it("a turn that reads nothing ends at the next poll: thousands of stalling addresses cost an honest frame no time", () => {
    const { b, conn, poll } = setup({ slots: 1, budgetBytes: 64 * KiB, ceilingBytes: 1024 * MiB, slotBytes: 1024 * MiB });
    overflow(b, conn, 75 * KiB);
    const stallers = Array.from({ length: 3000 }, (_, i) => conn(`s${i}`));
    for (const c of stallers) readPartial(b, c, 40 * KiB);
    const honest = conn("honest");
    const rest = readPartial(b, honest, 40 * KiB, 60 * KiB);
    let polls = 0;
    while (honest.s.paused) {
      poll();
      polls++;
    }
    // One poll each, and the clock never moved.
    expect(polls).toBe(3000);
    expect(b.stallCount).toBe(3000);
    b.read(honest, rest);
    b.release(honest, "message");
    expect(honest.held).toBe(0);
    expect(stallers.some((c) => c.s.killed)).toBe(false);
  });

  it("a slow uplink (32 KB/s) finishes a 95 KiB frame on its turn, and is never closed", () => {
    const { b, conn, advance, poll } = setup({ slots: 1, budgetBytes: 64 * KiB });
    overflow(b, conn, 75 * KiB);
    const phone = conn("phone");
    const f = frame(95 * KiB);
    let sent = 20 * KiB;
    b.read(phone, f.subarray(0, sent)); // paused, and its turn starts at once (the slot is free)
    b.read(phone, f.subarray(sent, (sent += 2 * KiB))); // what the kernel held meanwhile
    poll();
    // 8 KiB every 250 ms.
    while (sent < f.length) {
      advance(250);
      expect(phone.s.killed).toBe(false);
      const next = Math.min(f.length, sent + 8 * KiB);
      if (!phone.s.paused) b.read(phone, f.subarray(sent, next));
      else continue;
      sent = next;
    }
    b.release(phone, "message");
    expect(phone.held).toBe(0);
    expect(phone.stalls).toBe(0);
    expect(phone.s.killed).toBe(false);
  });

  it("a turn below the minimum rate ends as a stall and a cooldown, not a close", () => {
    const { b, conn, advance } = setup({ slots: 1, budgetBytes: 64 * KiB });
    overflow(b, conn, 75 * KiB);
    const c = conn("c");
    const f = frame(95 * KiB);
    b.read(c, f.subarray(0, 20 * KiB));
    b.read(c, f.subarray(20 * KiB, 22 * KiB)); // 2 KiB in its first second
    advance(1000);
    expect(c.stalls).toBe(1);
    expect(c.s.paused).toBe(true);
    expect(c.s.killed).toBe(false);
    advance(249);
    expect(b.draining).toBe(0); // cooling down
    advance(1);
    expect(b.draining).toBe(1);
  });

  it("a turn that keeps up ends after turnMaxMs without a stall, and goes to the back of the line", () => {
    const { b, conn, advance, poll } = setup({ slots: 1, budgetBytes: 64 * KiB });
    overflow(b, conn, 75 * KiB);
    const c = conn("c");
    const other = conn("o");
    const f = frame(5000 * KiB, { fin: false }); // a frame that won't finish in one turn
    let at = 20 * KiB;
    b.read(c, f.subarray(0, at));
    readPartial(b, other, 20 * KiB);
    b.read(c, f.subarray(at, (at += 4 * KiB)));
    poll();
    for (let i = 0; i < 16; i++) {
      advance(250);
      if (c.s.paused) break;
      b.read(c, f.subarray(at, at + 16 * KiB));
      at += 16 * KiB;
    }
    expect(c.s.paused).toBe(true);
    expect(c.stalls).toBe(0);
    expect(other.s.paused).toBe(false);
  });

  it("past the ceiling, closes only a connection that read nothing at all mid-message for deadMs over two turns", () => {
    const { b, conn, advance, poll } = setup({ slots: 1, budgetBytes: 16 * KiB, ceilingBytes: 32 * KiB });
    const dead = conn("d");
    readPartial(b, dead, 40 * KiB);
    // Empty turns, cooling down between them, for 10 s.
    for (let i = 0; i < 40 && !dead.s.killed; i++) {
      poll();
      advance(500);
    }
    expect(dead.s.killed).toBe(true);
    expect(dead.held).toBe(0);
    expect(b.kills).toBe(1);
  });

  it("one staller doesn't move its address behind: a neighbour on the same address keeps its normal turn", () => {
    const { b, conn, poll } = setup({ slots: 1, budgetBytes: 64 * KiB });
    overflow(b, conn, 75 * KiB);
    const staller = conn("shared");
    const neighbour = conn("shared");
    const other = conn("other");
    readPartial(b, staller, 40 * KiB);
    const rest = readPartial(b, neighbour, 40 * KiB);
    readPartial(b, other, 40 * KiB);
    poll(); // the staller's turn ends; it cools down
    expect(b.penalized).toBe(0);
    // The neighbour's turn comes in the normal round (its address joined the line before "other").
    expect(neighbour.s.paused).toBe(false);
    expect(staller.s.paused).toBe(true);
    b.read(neighbour, rest);
    b.release(neighbour, "message");
    expect(neighbour.held).toBe(0);
  });

  it("an address moved behind still gets one turn in four during a flood of senders that never stall", () => {
    const { b, conn, poll } = setup({ slots: 1, budgetBytes: 64 * KiB, penaltyConns: 3 });
    overflow(b, conn, 75 * KiB);
    // Three connections from P stall: P is moved behind.
    const ps = Array.from({ length: 3 }, () => conn("P"));
    for (const c of ps) readPartial(b, c, 40 * KiB);
    for (let i = 0; i < 3; i++) poll();
    expect(b.penalized).toBe(1);
    // Five flooders that finish every frame, and an honest connection from P.
    const flooders = Array.from({ length: 5 }, (_, i) => conn(`f${i}`));
    const rest = new Map<InboundConn, Buffer>();
    for (const c of flooders) rest.set(c, readPartial(b, c, 40 * KiB));
    const honest = conn("P");
    const hrest = readPartial(b, honest, 40 * KiB);
    let turns = 0;
    while (honest.s.paused && turns < 50) {
      turns++;
      const f = flooders.find((c) => c.draining);
      if (f) {
        b.read(f, rest.get(f)!);
        b.release(f, "message");
        rest.set(f, readPartial(b, f, 40 * KiB)); // and straight back with another
      } else poll(); // one of P's stallers' (empty) turns
    }
    expect(turns).toBeLessThanOrEqual(8);
    b.read(honest, hrest);
    b.release(honest, "message");
    expect(honest.held).toBe(0);
  });

  it("stalls age out: after penaltyMs the address is back in front", () => {
    const { b, conn, poll, advance } = setup({ slots: 1, budgetBytes: 64 * KiB, penaltyConns: 2, penaltyMs: 30_000, coolMs: 60_000, coolMaxMs: 60_000 });
    overflow(b, conn, 75 * KiB);
    for (const c of [conn("P"), conn("P")]) readPartial(b, c, 40 * KiB);
    poll();
    poll();
    expect(b.penalized).toBe(1);
    advance(29_999);
    expect(b.penalized).toBe(1);
    advance(1);
    expect(b.penalized).toBe(0);
  });

  it("orders turns by progress: an honest sender gets through a trickle attack, and the tricklers are closed at the turn cap", () => {
    // The reviewer's attack, scaled down: 200 connections from 31 addresses, each holding
    // more than its reserve past the ceiling, each sending exactly 8 KiB/s on its turns and
    // never finishing. A turn that keeps up costs nothing, so no stall penalty applies.
    const { b, conn, advance } = setup({ slots: 4, budgetBytes: 512 * KiB, ceilingBytes: 1 * MiB, turnCap: 10 });
    const attackers = Array.from({ length: 200 }, (_, i) => conn(`a${i % 31}`));
    const head = frame(5000 * KiB, { fin: false });
    const at = new Map<InboundConn, number>();
    for (const c of attackers) {
      b.read(c, head.subarray(0, 20 * KiB)); // 4 MB: past the ceiling
      at.set(c, 20 * KiB);
    }
    const trickle = () => {
      for (const c of attackers) {
        if (!c.draining) continue;
        const x = at.get(c)!;
        b.read(c, head.subarray(x, x + 2 * KiB)); // 8 KiB/s
        at.set(c, x + 2 * KiB);
      }
    };
    // Three and a half minutes in: the attackers have had turns on their messages.
    for (let i = 0; i < 840; i++) {
      advance(250);
      trickle();
    }
    const honest = conn("honest");
    const f = frame(60 * 1024);
    let sent = 20 * KiB;
    b.read(honest, f.subarray(0, sent));
    let ms = 0;
    while (honest.held > 0 || sent < f.length) {
      advance(250);
      ms += 250;
      trickle();
      if (honest.draining && sent < f.length) {
        const next = Math.min(f.length, sent + 8 * KiB); // 32 KB/s
        b.read(honest, f.subarray(sent, next));
        sent = next;
        if (sent === f.length) b.release(honest, "message");
      }
      expect(honest.s.killed).toBe(false);
      if (ms > 120_000) break;
    }
    expect(honest.held).toBe(0);
    // Its first turn comes before every connection that has already had turns on its message,
    // and its second before those that have had more.
    // (A FIFO of 200 connections taking 2 s turns, 4 at a time, would be 100 s.)
    expect(ms).toBeLessThanOrEqual(4_000);
    // The tricklers, past the ceiling, are closed once their messages reach the turn cap.
    for (let i = 0; i < 4000 && b.held > b.ceilingBytes; i++) {
      advance(250);
      trickle();
    }
    expect(attackers.filter((c) => c.s.killed).length).toBeGreaterThan(0);
    expect(b.kills).toBe(attackers.filter((c) => c.s.killed).length);
    expect(b.held).toBeLessThanOrEqual(b.ceilingBytes);
  });

  it("a pong doesn't end a turn: only a finished message does", () => {
    const { b, conn } = setup({ slots: 1, budgetBytes: 64 * KiB });
    overflow(b, conn, 75 * KiB);
    const c = conn("c");
    b.read(c, frame(40 * KiB, { fin: false }));
    expect(c.draining).toBe(true);
    b.read(c, frame(4, { opcode: 10 }));
    b.release(c, "pong");
    expect(c.draining).toBe(true);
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
    expect(c.s.paused).toBe(true);
    b.release(c, "message");
    expect(c.s.paused).toBe(false);
    expect(c.held).toBe(0);
  });

  it("stops counting a stream the meter can't follow, instead of guessing", () => {
    let desyncs = 0;
    const b = new InboundBudget({ budgetBytes: MiB, reserveBytes: 16 * KiB, slots: 1, slotBytes: 160 * KiB }, () => desyncs++);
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
    // Paused by the budget, having read something recently: its pong can't have been read yet.
    conn.alive = false;
    conn.inbound.parked = true;
    conn.inbound.lastReadAt = Date.now();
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
