# Relay capacity

How much one Peer2Peer relay handles, where it stops, and what an attacker can do to it, measured with the load bench in [`packages/relay/bench`](../packages/relay/bench/load.mjs). Every number here comes from one laptop and a relay on 127.0.0.1. Read them as orders of magnitude and as a baseline to compare against, not as a promise for your hardware.

**In one paragraph.** One relay process holds 5,000 authenticated connections, as many as the test client could open, in about 160 MB (7 KB of heap, roughly 23 KB of RSS each). It authenticates about 450 new devices a second. It delivers about 2,000 small envelopes a second end to end with p99 under 3 ms, and 600 near-maximum (63 KiB) envelopes a second with p99 under 5 ms. It stores a million queued envelopes without its write latency moving, and drains them at about 88,000 a second. Every limit we pushed held, and nothing crashed it. One attack still hurts honest users badly and is a follow-up: envelopes over 16 KiB with bad signatures from 50 addresses. Many connections each sending near-limit frames used to take the relay past its 512 MB container. A global budget for inbound frame bytes, with small kernel TCP buffers, now keeps that flood at about 250 MB in the 512 MB container, with the honest canaries' p99 under 200 ms (§6, #138). A relay is one JavaScript thread, so the ceiling is CPU, and SQLite commits and signature checks are where the CPU goes.

## The machine and the method

| | |
|---|---|
| Machine | Apple M3 Max, 14 cores, 36 GB, macOS 27.0 (arm64), internal SSD |
| Node | 26.5.0 (the relay supports 22.13 and later) |
| Relay | this branch, `dist/` from `npm run build`, SQLite (`node:sqlite`) in a temp directory |
| Load average | 4 to 14 during the runs. The bench prints it before and after each scenario. A busy machine invalidates the latency numbers, so rerun on a quiet one |

```sh
(cd packages/core && npm ci && npm run build)
cd packages/relay && npm ci && npm run build
node bench/load.mjs                         # everything, about 20 minutes
node bench/load.mjs --quick                 # a smoke run, a few minutes
node bench/load.mjs --only throughput --sizes 1024 --rates 1000,2000,3000 --cpu-prof /tmp/prof
node bench/load.mjs --only abuse --attacks first-contact,auth --json out.json
node bench/load.mjs --only abuse --attacks near-limit --inbound-budget 16777216
sh bench/container-flood.sh                 # §6: the near-limit flood in a 512 MB Linux container (Docker)
ATTACK=fragments sh bench/container-flood.sh   # §6: 4,000 connections growing unfinished messages
```

- **The relay** is a child process (`bench/relay-child.mjs`): `dist/`, bound to 127.0.0.1 on a random port, with a fresh temp database, `TRUST_PROXY=1` and `DEBUG_STATS=1`. It refuses to start on any other address. Over IPC it reports memory, CPU time and internal map sizes. It also times the store's hot calls (the write transaction including its COMMIT, `putEnvelope`, `envelopesAfter`, per-envelope ack, expiry batches), and it can move its clock forward (7-day expiry) and run a sweep on demand. Everything it starts is killed, and its directory is deleted, when the scenario ends.
- **The clients** are real protocol clients built on `@peer2peer/core`. Each simulated device is a user with its own identity key, device key and certificate. It does the §5.2 challenge auth and sends sealed, signed envelopes under the recipient's friend cap. First contacts carry proof of work when the relay asks. Receivers ack what arrives (`env`/`ack`, §5.4). Nothing is a hand-made frame, except the deliberately broken ones in the abuse scenario. Load comes from 4 worker threads (`bench/load-worker.mjs`), and each worker owns whole sender/receiver pairs, so latency is measured on one clock. The relay doesn't deduplicate envelopes, so each pair cycles a pool of 4 real sealed envelopes. The relay does the same work for them as for fresh ones (parse, signature check, store, deliver).
- **Addresses.** Many client networks are simulated with `X-Forwarded-For`, as [`resilience/`](../packages/relay/resilience/README.md) does. Throughput and storage runs lift only the per-user, per-connection and per-address send budgets (`CAPACITY_LIMITS` in `load.mjs`), because they measure the relay and not its rate limits. The abuse scenario runs with production defaults.
- **Latency** is end to end: from the sender's `ws.send` to the receiver's `env` frame. Throughput runs are open loop: a fixed offered rate in steps of 8 s, so queueing shows up as latency instead of being hidden.

### The test client's own limit

**A single client machine runs out of ports long before the relay runs out of anything.** Every client socket takes one of the machine's ephemeral ports: about 16,000 on macOS (49152–65535), and only `127.0.0.1` exists on `lo0` without root. A socket the client closes first holds its port in `TIME_WAIT` for another 30 s. An early run of this bench held 15,000 connections, then reconnected them all at once. It used up the ports and broke every other program's outgoing connections on that machine. So the bench now protects its host (`lib.mjs`):

- at most 5,000 client sockets (`MAX_CLIENT_SOCKETS`) at once;
- at most 150 new sockets a second per thread by default, 400 in the connections scenario (a ramp, not a burst);
- graceful closes, so the relay closes TCP first and the `TIME_WAIT` lands on its listening port, which uses no ephemeral port;
- before every phase, a wait while the machine holds more than 3,000 `TIME_WAIT` sockets.

**Connection counts below are therefore the client's limit, not the relay's.** In that early run the relay held 15,000 authenticated connections in 259 MB RSS (102 MB heap, about 6.2 KB of heap each), with the event loop idle. To measure past that, drive the relay from several machines, or with several loopback addresses on Linux.

## 1. Connections

| Authenticated connections | RSS | Heap | Heap per connection | New devices authenticated per second | Auth p50 / p99 |
|---:|---:|---:|---:|---:|---:|
| 0 (idle relay) | 45 MB | 11 MB | | | |
| 500 | 67 MB | 16 MB | 10 KB | 428 | 220 / 241 ms |
| 1,000 | 72 MB | 20 MB | 8.6 KB | 455 | 210 / 217 ms |
| 2,500 | 105 MB | 30 MB | 7.6 KB | 452 | 212 / 292 ms |
| 5,000 | 158 MB | 45 MB | 7.0 KB | 453 | 211 / 219 ms |

- **Memory per connection** is about 7 KB of JS heap, and 20–25 KB of RSS once kernel and allocator overhead is counted. 10,000 connections (the default `LIMIT_MAX_CONNECTIONS`) fit in about 250 MB.
- **Idle cost.** 5,000 connections held across one heartbeat (a ping every 30 s) leave the event loop idle: delay p99 12 ms, the timer's own resolution.
- **New devices: about 450 a second, CPU-bound.** Each certificate the relay hasn't seen costs about 2.3 ms. Most of that is the pure-JS small-order and torsion check on two Ed25519 keys (§2.3 rule 4), which runs before the native signature check. Auth latency (~210 ms) is that cost times the 96 handshakes in flight.
- **Reconnect storms.** 5,000 known devices reconnecting to the same relay, with their certificates cached, run at 2,348 a second (paced by the client; relay CPU 65%). The same 5,000 after a restart, with nothing cached, run at **458 a second at 100% relay CPU**. A relay with 10,000 users takes about 22 s of full CPU to readmit everyone after a restart. Meanwhile it serves everyone else late.

## 2. Throughput and delivery latency (online to online)

200 sender/receiver pairs, all online. Each receiver acks every envelope as it arrives. "Envelope" is the JWS size on the wire. The smallest real envelope is about 1.6 KB, because it carries the sender's certificate.

| Envelope | Rate offered (= delivered) | p50 | p95 | p99 | Relay CPU |
|---|---:|---:|---:|---:|---:|
| 1.6 KB ("1 KiB") | 1,000/s | 0.5 ms | 1.1 ms | 1.6 ms | 50% |
| | **2,000/s** | 0.6 ms | 1.3 ms | **2.6 ms** | 78% |
| | 4,000/s | 1.1 s | 2.0 s | 2.1 s | 103% (saturated) |
| 16 KiB | **1,000/s** | 0.6 ms | 1.3 ms | **1.9 ms** | 64% |
| | 2,000/s | 2.3 ms | 102 ms | 166 ms | 107% |
| 32 KiB | **800/s** | 0.9 ms | 1.8 ms | **2.5 ms** | 69% |
| | 1,200/s | 0.9 ms | 100 ms | 224 ms | 94% |
| 63 KiB (the maximum is 64 KiB) | **600/s** (39 MB/s) | 1.9 ms | 3.2 ms | **4.6 ms** | 87% |
| | 800/s (52 MB/s) | 5.1 ms | 217 ms | 244 ms | 104% |

Past saturation, nothing is refused and nothing is lost. Envelopes queue in TCP, and latency grows by about a second for every second of overload. The knee for small envelopes is between 2,000 and 3,000 a second.

**Before and after this PR,** the same bench on the same machine:

| Envelope | Offered | `main` before (p50 / p99, relay CPU) | This PR (p50 / p99, relay CPU) |
|---|---:|---|---|
| 1.6 KB | 1,000/s | 0.7 / 18.8 ms, 60% | 0.5 / 23.8 ms, 48% |
| | 2,000/s | 52 / 162 ms, 100% (saturated) | **0.5 / 9.4 ms**, 81% |
| | 2,500/s | 868 ms / 1.6 s | **1.0 / 9.7 ms**, 98% |
| | 3,000/s | 1.9 s / 3.7 s | 67 / 129 ms, 102% (saturated) |
| 63 KiB | 200/s | 252 / 893 ms, 97% (saturated) | **3.3 / 12.4 ms**, 52% |
| | 400/s | 2.1 s / 3.6 s | 1.9 / 22.8 ms, 59% |
| | 800/s | not reached | **2.0 / 10.8 ms**, 111% |
| First-contact flood, 200 addresses: honest canary | | 276 ms / 3.4 s | **3 / 289 ms** |

About 1.3× the small-envelope capacity and 4× the large-envelope capacity. The first comparison run was taken at load average 4–19; the 1,000/s p99s are scheduling noise.

What the CPU went to, from `--cpu-prof` at saturation with small envelopes:
1. **SQLite commits**, about a third of busy time. Each stored envelope is its own transaction: about 13 write-ahead-log pages (53 KB) for a 1.6 KB envelope, from the row, four indexes, five counter rows and their index, and `sqlite_sequence`. Each ack was another transaction of about 12 pages. A delivered envelope cost about 100 KB of log writes, and the checkpoint thread copies them again.
2. **Signature checks**, natively up to 16 KiB and in pure JS (noble) above that, plus the JWS decode. Before this PR the decode was a pure-JS base64url pass with a `Map` lookup per character (about 1 ms for 64 KiB), and it ran twice per envelope.
3. **Wire rids**: a new AES cipher object for every rid, about 7%.

## 3. Mailbox storage: growth, drain, expiry

100 offline mailboxes filled with 1,000,000 envelopes of 1.6 KB, in rounds, 4 sends in flight per sender. Then half the receivers come back, then the clock moves 7 days on.

| Stored | Inserts/s | Write transaction p50 / p99 / max (incl. COMMIT) | DB file | Bytes per envelope in the DB file |
|---:|---:|---:|---:|---:|
| 200,000 | 4,006 | 96 µs / 218 µs / 26 ms | 460 MB + 275 MB WAL | 2,413 |
| 600,000 | 4,005 | 98 µs / 213 µs / 136 ms | 1,377 MB + 360 MB WAL | 2,407 |
| 1,000,000 | 4,014 | 97 µs / 226 µs / 34 ms | 2,294 MB + 366 MB WAL | 2,405 |

- **Write latency doesn't grow with the table.** Inserts stay at about 4,000 a second and about 97 µs from 0 to 1M rows. The worst commits (26–136 ms) come when the write-ahead log is copied back. The WAL reached 366 MB, past the 256 MiB watchdog limit, which then intervenes as [run-a-relay.md](run-a-relay.md#operations) describes.
- **Disk:** about 2.4 KB per 1.6 KB envelope, so roughly 1.5× the envelope bytes once the indexes and counters are counted. Size `LIMIT_STORE_MAX_BYTES` with that in mind. Freed pages stay in the file until a `VACUUM`: the DB was 2.46 GB after expiring 870,000 rows.
- **Queued then drained:** 50 receivers reconnecting to 500,000 queued envelopes (10,000 each) got the first within 11 ms. They drained at **88,000 envelopes a second**, each reaching `caught-up` within 1.8 s (p50) to 5.4 s (max). Acks, applied together, cost 26 µs per envelope.
- **7-day expiry** of 869,000 rows took 32 s, 27,000 rows a second, in adaptive batches that yield between them. The relay stays responsive (event-loop delay p99 114 ms), but an honest pair's delivery latency rose to **p50 340 ms, p99 515 ms** for those 32 s. That is a follow-up below.

## 4. Abuse, at production limits

Each attack runs for 20 s against a relay with default limits. Meanwhile a canary on its own thread measures what honest users see: 10 pairs each sending a message a second and acking, plus a brand-new device connecting every 2 s. With no attack the canary sees p50 7 ms, p99 13 ms.

| Attack | What held | Honest canary (p50 / p99) | Relay |
|---|---|---|---|
| First-contact flood, 1 address, 120 fresh identities | Per-address contact limit: exactly 120 contacts stored in the victim's mailbox; 107,880 refused `rate-limited` | 4 / 8 ms | 24% CPU |
| First-contact flood, 200 addresses × 5 fresh identities | Per-pair limit (3/h): 3 contacts per identity reached the victim (3,000), every other frame refused | **3 / 289 ms** (`main`: 276 ms / 3.4 s) | 82% CPU, RSS 484 MB |
| Bad-signature flood, 1 address, 64 connections, 63 KiB | Per-address byte budget: 693 checked, 69,576 refused unchecked | 33 / 288 ms | 119% CPU, RSS 425 MB |
| **Bad-signature flood, 50 addresses × 8 connections, 63 KiB** | 8,444 bad envelopes refused, nothing stored | **2.98 s / 3.2 s** | saturated, event-loop delay 1.1 s |
| Bad-signature flood, 50 addresses, 1 KiB | 63,700 checked, 1.1M refused unchecked | 7 / 100 ms | 109% CPU |
| Auth flood, 400 IPv6 /64s, unseen valid certificates | 3,549 in 20 s (paced by the client) | 3 / 7 ms | 43% CPU: **2.4 ms per attempt** |
| Auth flood, 400 /64s, unseen certificates with a bad signature | All refused | 3 / 6 ms | 41% CPU: also 2.4 ms per attempt |
| Oversized frames (1 MiB), 20 addresses reconnecting | Every one closed 1009 at the 96 KiB cap | 3 / 6 ms | 38% CPU |
| **Near-limit garbage (95 KiB JSON), 20 addresses × 64 authenticated** | Every frame refused `bad-envelope`. Since #138, reads pause past the inbound budget (§6) | 134 / 225 ms; since #138, 5 / 41 ms | 149% CPU, **RSS 660 MB**; since #138, 86% CPU, 576 MB on macOS, 253 MB in the Linux container (§6) |
| Idle unauthenticated WebSockets, 300 addresses × 8 | The 2,000 global cap: the oldest went (4008), at most 8 per address | 8 / 192 ms | 19% CPU |
| Slow HTTP headers, 2,000 raw sockets from one address | All 2,000 closed by the relay within the window (after this PR: 10 s, was 60 s) | 7 / 14 ms | 3% CPU |
| Many connections from one IPv4 address | 120 connects/min, then HTTP 429; 144 held | 6 / 12 ms | 6% CPU |
| Many connections from one IPv6 /64 | 64 per /64, then refused | 7 / 13 ms | 5% CPU |

The relay never went down, never refused an honest send, and never lost a canary message. Every limit did what [run-a-relay.md](run-a-relay.md#choosing-limits) says. Four attacks still cost honest users a lot, or come close to the 512 MB container:
- **Large bad signatures** (bold above). Envelopes over 16 KiB are checked with pure-JS Ed25519 (about 1 ms each, plus the decode). That keeps RSS flat under floods of large envelopes, which was resilience #7. But 50 addresses with 8 connections each, inside every per-address budget, keep the relay's one thread busy for seconds. Native verification is about 3× cheaper.
- **Inbound buffers** (fixed by #138, §6). Each connection may hold a frame of up to 96 KiB in flight, and nothing bounded the total. 1,280 connections from 20 addresses sending near-limit frames took RSS to 660 MB, past the 512 MB container: an OOM kill, not a refusal. The first-contact and bad-signature floods reached 425–484 MB.
- **Fresh certificates cost 2.4 ms each**, valid or not, and the per-address auth limits apply per IPv6 /64. One /48 holds 65,536 /64s, so one hosting customer can supply the ~420 attempts a second that fill the relay's CPU. A restart costs the same for every honest device (§1).
- **Expiry of a big table** (§3) slows honest delivery for as long as it runs.

## 5. The 512 MB / 1 CPU container

`deploy/relay/compose.yaml` gives the relay `mem_limit: 512m` and `cpus: 1.0`. macOS has no cgroups, so the bench approximates it:
- **Memory:** `--max-old-space-size=256`, about what Node picks inside a 512 MB cgroup (V8 reports a 352 MB heap limit including the young generation), and the bench checks RSS against 512 MB. RSS isn't capped, so an overrun shows up as a number, not as an OOM kill.
- **CPU:** none. The relay's JavaScript is one thread anyway. Above 100% means the WAL checkpoint thread and GC also ran.

| | Result |
|---|---|
| 4,500 connections held | RSS 167 MB, heap 41 MB |
| 1 KiB envelopes on top | 2,000/s at p99 2 ms; 4,000/s saturates (p99 1.4 s) |
| 63 KiB envelopes on top | 400/s at p99 5.5 ms; 800/s at p99 39 ms |
| A receiver that stops reading while 628 MB of 63 KiB envelopes are sent at it | RSS 359 MB, heap 45 MB: backpressure holds, the rest waits on disk |
| Peak over the whole run | **RSS 363 MB, under 512 MB; heap 88 MB; up throughout** |

Honest load, even at saturation, fits the container. The near-limit-frame attack in §4 (660 MB) did not, until #138 (§6).

## 6. Inbound buffer budget

[#138](https://github.com/ix-infrastructure/Peer2Peer/issues/138) bounds the bytes the relay has read from clients and not yet handled ([run-a-relay.md](run-a-relay.md#choosing-limits), "Inbound buffer budget"; `src/inbound.ts`). The relay counts them exactly, per connection: it follows the WebSocket frame headers in each byte stream, and releases a message's bytes once it has been handled. Nothing is refused and nothing changes on the wire.
- Past the budget (`LIMIT_INBOUND_BUFFER_BYTES`, by default 1/32 of the memory limit: 16 MiB in a 512 MB container), it pauses reading from each connection that holds more than 16 KiB. Past the ceiling (twice the budget), from every connection partway through a message.
- Paused connections get turns to finish their frame: 64 at a time, plus what the room under the ceiling allows. The line is ordered by progress (a message's first turn goes before a message's later ones), round-robin across source addresses within that, and one turn in four goes further back. A turn goes on while it averages at least 8 KiB/s, for up to 2 s.
- A turn that reads nothing by the next poll of the event loop, or falls below 8 KiB/s, is a stall: that connection cools down (250 ms, doubling, at most 8 s). An address goes further back only when 3 of its connections stall within 30 s.
- Under the ceiling nothing is closed for being slow. Past it, a connection is closed when its current message has had 10 turns (a sender keeping up 8 KiB/s needs at most 6 for a maximum frame), or has read nothing for 10 s over two turns.
**The replays.** `bench/container-flood.sh` runs the relay in a container with `compose.yaml`'s limits (512 MB, no swap, 1 CPU), on Linux (Docker Desktop's VM, Node 22.23.2), and drives it from a second container in the same network namespace. There the kernel's socket buffers count toward the limit, and an overrun is an OOM kill, not a number. Each attack runs for 20 s while three honest canaries measure delivery latency, each on its own thread: the §4 canary (10 pairs, 1 KiB envelopes at one a second each, and a new device every 2 s), a large one (2 pairs, 60 KB envelopes every 2 s each), and a slow uplink (a 63 KiB envelope, a 65 KB frame, written at 32 KB/s like a phone on a 256 kbit/s uplink, every 4 s; its latency counts from the first byte, so about 2.1 s of it is the upload itself).
- **near-limit:** the §4 attack. 1,280 authenticated connections from 20 addresses, each writing a 95 KiB frame the relay must parse and refuse every 10 ms (up to 1 MiB queued per connection).
- **fragments:** 4,000 authenticated connections from 160 IPv6 /64s, each sending a 5 KiB fragment of one message every 200 ms (18 of them, 90 KiB, under the frame limit), never finishing it. The first three stay under the 16 KiB reserve; ws answers the relay's pings meanwhile.

| | Before (`main`) | After (#138) |
|---|---|---|
| near-limit, kernel default TCP buffers | **OOM-killed** in under a second (cgroup at 475 MB when last read: 336 MB process, 128 MB socket buffers) | **OOM-killed** too (412 MB when last read: 230 MB process, 169 MB socket buffers) |
| near-limit, `net.ipv4.tcp_rmem` capped at 32 KiB, as `compose.yaml` now sets | Up, cgroup 444 MB of 512 (RSS 446 MB). Canary p50 866 ms, **p99 1,291 ms**; large canary p99 1,360 ms; slow uplink p99 3.3 s; new devices p99 2.0 s | Up, cgroup **255 MB** (RSS 247 MB; at most 33 MB of frame bytes held, 1,216 connections paused at once). Canary p50 12 ms, **p99 80 ms**; large canary p99 **219 ms**; slow uplink p99 **2.2 s** (the upload itself is 2.1 s), never closed; new devices p99 95 ms |
| fragments, capped buffers | Up, cgroup **487 MB** of 512 (RSS 508 MB). Canary p99 62 ms, large canary p99 8 ms, slow uplink p99 2.2 s | Up, cgroup **390 MB** (RSS 296 MB; at most 80 MB of frame bytes held, 3,945 connections paused at once; 39 closed past the ceiling). Canary p99 60 ms, large canary p99 **710 ms**, slow uplink p99 2.3 s |
| hold (the memory worst case: 1,440 connections at `LIMIT_MAX_CONNECTIONS=1500`, 60 s) | | Up, **RSS 255–265 MB**, cgroup at most 291 MB in two runs (127–133 MB of frame bytes held: 95 KiB on almost every connection). Canary p99 10–590 ms, large canary p99 1.0–1.2 s, slow uplink p99 3.2–4.5 s, none closed |

- **Both parts are needed.** With the kernel's default buffers (autotuned up to 6 MiB per connection), socket memory alone fills the container, whatever the relay does: it can only stop reading, which moves the bytes from its heap into the kernel's buffers. With small buffers and no budget, the relay survives the near-limit flood, barely, and honest users wait a second; the fragments attack takes it to 10 MB from the limit.
- **The canaries were never refused, lost nothing and never reconnected,** before or after, the slow uplink included. Honest connections paused by the budget aren't closed by the 30 s heartbeat for a pong they couldn't read (unit test).
- **The fragments attack is the costly one for large honest sends:** its 4,000 connections trickle at 25 KB/s, a phone's pace, so their turns run the full 2 s. An honest 60 KB envelope still goes ahead of them (710 ms p99): the line puts a message's first turn before others' later ones, and an address whose connections hold turns on unfinished messages moves its other connections back. Nothing tells a trickling attacker from a phone otherwise.
- **Stallers on many addresses** cost honest senders next to nothing: resilience #13b puts 300 IPv6 /64s, each with a connection holding part of a frame it never finishes, in front of an honest 60 KB send. It went through in about 17 ms (one event-loop poll per empty turn), and the stallers were closed after 10 s without progress, until the total was back under the ceiling.

**Memory per connection.** The budget can't take back what a paused connection has already read. A connection that sends fast and then trickles (a byte at a time, so it always shows some progress) can hold almost a whole frame for minutes: past the ceiling, its message reaches the 10-turn cap only after 10 of its turns, and in a long line those come tens of seconds apart. Per connection, in the worst case:

| | |
|---|---|
| Frame bytes held (counted by the budget) | up to 96 KiB |
| Node's paused-socket buffer (not counted: one read past the 16 KiB high-water mark) | 16–40 KiB |
| The kernel's receive buffer, with `compose.yaml`'s `tcp_rmem` | 32 KiB |
| The connection itself (§1) | about 23 KiB |
| **Total** | **about 190 KiB, call it 200 KiB** |

- On top of that: the relay's baseline (about 100 MB), the ceiling (32 MiB in a 512 MB container), and the transient copies of frames being handled. Leave about 60 MB for those.
- 512 MB container: (512 − 100 − 32 − 60 MB) / 200 KiB ≈ 1,600 connections. `deploy/relay/relay.env.example` now sets `LIMIT_MAX_CONNECTIONS=1500` and `LIMIT_MAX_UNAUTH_CONNECTIONS=500` (it was 5,000 and 1,000).
- In general, `LIMIT_MAX_CONNECTIONS` ≈ (memory − 200 MB) / 200 KiB. The default of 10,000 needs about 2.2 GB.
- `bench/container-flood.sh` measures it: `ATTACK=hold` opens 1,440 connections at that limit, each writing 95 KiB of a 96 KiB frame at once and then a byte a second. Peak RSS was 255–265 MB, with 127–133 MB of frame bytes held (the table above): the sum above is conservative, mostly because the kernel and socket buffers of paused connections were far from full.
**The bench on macOS** (`node bench/load.mjs --only abuse --attacks near-limit`, the §4 table):

| | Canary p50 / p99 | Relay event-loop delay p99 | RSS max |
|---|---|---|---|
| Before (`main`) | 123 / 203 ms | 199 ms | 677 MB |
| After, default budget (32 MiB on this 36 GB machine) | 4.9 / 41 ms | 18 ms | 576 MB |
| After, `--inbound-budget 16777216` (as in the container) | 3.6 / 8.1 ms | 14 ms | 598 MB |

These were measured before the review changes (ceiling, turns); the container rows above are current.
- **macOS RSS barely moves** because of its allocator, not the relay's data. `vmmap` during the flood showed 107 MB allocated in malloc's small-block zone out of 530 MB resident: 80% fragmentation, freed blocks it keeps until the system needs memory. On Linux the same flood stays near 250 MB (above).
- **Honest delivery** isn't affected: the budget only engages past 16–32 MiB in flight, and 600 near-maximum envelopes a second keep about 0.2 MB in flight. 64 KiB envelopes at 600/s (§2) gave p99 1.49 s before and 1.36 s after, back to back; the machine's load average was 27 at the time, so neither matches §2's 5 ms.

## What this PR changed

- **Acks are applied together:** every ack that arrived in one event-loop turn goes in one transaction (at most 2,048 rids, then it yields). A client still acks each envelope in its own frame, and an ack has no reply, so nothing changes on the wire. If more than 8,192 acked rids are waiting, `onAck` applies them before the relay reads the next frame, as before. An ack flood therefore can't queue memory, and a fast drain can't outrun its own acks. A stored envelope applies any waiting acks in its own transaction first, and the hard ceiling settles them before refusing a send, so no limit or eviction counts bytes already acked. A failed flush is retried once, then dropped, with the byte counter re-read from the store. An ack not yet applied when a client reconnects means a redelivery, which the client's replay window drops.
- **One decode per envelope.** `verifyEnvelope` checks the signature over the bytes `parseOuterEnvelope` kept. They are kept beside the object, never on it. A different object, or one whose `jws` or `kid` changed, takes the full path.
- **One long-lived cipher for wire rids.** AES-128-ECB without padding has no state between blocks.
- **Refused before any decode or signature work:** a send past the sender's per-minute budget (`env.from` must be the connection's userId anyway), and a cap-less send that isn't a contact or is past the contact limits. A flood that was refused after a signature check is now refused after a parse, or before it. A send that fails two checks may therefore get `rate-limited` where it got `bad-envelope`. Which code answers was never specified (protocol.md §5.4, review log R-L1, [compatibility.md](compatibility.md#relays)).
- **Slow request headers are cut off after 10 s**, checked every 2 s. Node's default is 60 s, checked every 30 s. A socket still sending its headers isn't a connection yet, so no per-address limit counts it.
- **Core `b64uDecode`** uses a lookup table: about 7× faster on large inputs, with exactly the same strictness. A test checks it against the previous decoder on 20,000 random strings.

## Follow-ups

These need design or review beyond this PR. Each is sized from the numbers above.

1. **Group commit for stored envelopes.** Commits are the largest single cost for small envelopes. Batching puts per transaction measured 108 → 60 µs per envelope (8 or more per transaction). Expect about 1.5× small-envelope throughput. It needs care with the quota and eviction order, and with when `sent` is answered.
2. ~~**Bound total inbound buffer memory.**~~ Done in #138 (§6).
3. **Cheaper fresh-certificate checks, and a budget for them.** Unseen certificates cost 2.4 ms each, valid or not. Options: check the native signature before the key-strength check (refusing forgeries 40× cheaper); a global budget for unseen-key verifications that admits already-known devices first; per-/48 auth limits for IPv6; keeping verified keys across restarts.
4. **Native Ed25519 for envelopes over 16 KiB, with RSS measured.** Native is about 3× cheaper (≈320 µs vs ≈950 µs at 64 KB), and 50 addresses currently stall the relay with large bad signatures. Resilience #7's RSS bound needs re-measuring before switching. A per-address budget for signature failures would help either way.
5. **Gentler expiry of a big table.** Give the expiry loop a duty cycle (for example a few ms of work, then a few ms idle), so honest delivery stays near its idle latency. Today it is p50 340 ms for the 32 s it takes to expire 870,000 rows.
6. **Fewer pages per write.** Each insert touches four secondary indexes, five counter rows and the counters' bytes index (about 13 WAL pages for a 1.6 KB envelope). Reviewing which indexes the eviction queries need, and folding counter updates, would cut the write volume behind follow-up 1.
