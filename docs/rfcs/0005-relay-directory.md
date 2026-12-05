# RFC 0005: Public relay directory

| | |
|---|---|
| **Status** | Proposed, revised after security re-review (#143); comments until at least 2026-12-16. Nothing here is implemented. |
| **Date** | 2026-12-01 (revised 2026-12-02 twice, R§18) |
| **Discussion** | [#128](https://github.com/ix-infrastructure/Peer2Peer/issues/128) (epic: a global relay network) |
| **Applies to** | [protocol.md](../protocol.md) v3 draft 3, protocol 3.1: a new §5.9 "Public relay directory", an amendment to §5.8 ("there is no built-in or public relay"), and new fields in `/.well-known/p2p-relay.json`; [docs/security/threat-model.md](../security/threat-model.md); the README's "No data collection, no telemetry" |
| **Wire impact** | None on the peer wire: envelopes, identity documents, caps and relay frames are unchanged. New signed-object types used only between operators, directories, monitors and clients (R§13.1). New, optional, non-critical fields in the relay's well-known document, which every released client already ignores |
| **Prerequisite** | Relay capacity: [#138](https://github.com/ix-infrastructure/Peer2Peer/issues/138) (a global inbound-buffer budget) MUST be fixed before any directory lists a relay; [#139](https://github.com/ix-infrastructure/Peer2Peer/issues/139) and [#141](https://github.com/ix-infrastructure/Peer2Peer/issues/141) before any client picks automatically (R§15, Phase 0) |

Words in capitals (MUST, SHOULD, MAY) are used as in RFC 2119. Section signs (§) without a file name point into [protocol.md](../protocol.md); "R§" points into this RFC.

## 1. Summary

Today every group brings its own relay. That is safe, but finding a relay is the biggest step between installing Peer2Peer and using it. This RFC lets anyone publish a relay that anyone can use, lets clients pick good relays automatically, and makes the network's health visible to everyone, without weakening any privacy promise.

It adds four pieces:

| Piece | Who runs it | What it does | Trusted for |
|---|---|---|---|
| **Relay descriptor** | each relay operator | a signed statement about one relay: URL, operator key, region, contact, policy, limits, features, version, totals opt-in. Bound to the relay's TLS host through its `.well-known` document | nothing on its own; it is a claim the client checks |
| **Directory** | Ix runs the default; anyone can run one | accepts descriptors, keeps them in an append-only, witnessed log, and serves the whole list as one file | ordering and availability only. It can't forge a descriptor, and it can't drop, rewrite or show different lists to different people without leaving evidence in the log; a relay's age comes from witnesses, not from it |
| **Monitors** | Ix runs some of the default set, at least one other operator runs others, and anyone can run one | probe each listed relay from several regions and publish signed measurements: reachability, TLS, latency, conformance, uptime, network (ASN) | a second opinion, combined across monitors from at least two operators. Never over the client's own probe |
| **Published totals** | each operator, opt-in | daily totals per relay (devices, envelopes, bytes), rounded to coarse buckets | nothing: they are self-reported and informational only |

Three rules hold throughout:

1. **No client telemetry, ever.** Clients send nothing about their use to anyone, opt-in or not. A client talks to a directory only when its user runs a command that needs one, and then fetches the same whole file as everyone else (R§9.1).
2. **The client's own probe wins.** A directory or monitor can make a relay *less* likely to be picked. Nothing a directory or monitor says can make a client use a relay that the client's own probe found broken, or one that is not who it claims to be (R§7.3).
3. **Nothing switches relays by itself.** The client suggests; the user decides. Adding or replacing a relay is always a person's command, as `p2p relays add` is today (R§9.6).

The directory is never in the message path. Messages, statuses and caps still go only through the relays the user lists, exactly as today.

## 2. Motivation

- **Getting started.** `p2p setup` asks for a relay URL. Most people don't have one. Invite codes carry the inviter's relays, but someone who joins with a code then depends on one relay chosen by someone else (P4 warns about this). A directory lets a newcomer pick two good relays in one step.
- **Volunteers need to be found.** People are willing to run relays for others (docs/future/public-relay.md has the recipe). Without a directory, only their friends can find them.
- **Health should be visible.** Today nobody can tell whether a relay is up, fast or up to date without trying it. A public map with independent measurements helps users choose and helps operators fix problems.
- **Usage should be knowable without watching users.** The project wants a rough sense of how big the network is. Decision 1 rules out client telemetry. Relays already see their own load, so relays may publish coarse daily totals instead (R§8).

### 2.1 Constraints (decided on #128, 2026-12-01)

- **D1. Clients never report usage.** No telemetry, not even opt-in.
- **D2. Relays may publish their own totals, never per user.** Daily totals, rounded to coarse buckets: devices connected, envelopes relayed, bytes relayed. Opt-in per operator. Never who talks to whom, and never live flows.
- **D3. Ix runs the default directory and its monitors. The community runs the relays.** Anyone can run their own directory, and a client can use several.

And from the existing design:

- **Relays are dumb mailboxes** (§5.1). Listing a relay changes nothing about what it may see or do.
- **Relays never carry web traffic** (RFC 0001 §8.1, R-X1 to R-X5). Nothing here adds an outbound connection to a relay process (R§12.6).
- **Hostile relays.** The open-network assumption stays: any relay, listed or not, may be malicious. The directory reduces the odds of picking a bad one; it never makes one safe.

## 3. Goals and non-goals

### 3.1 Goals

- **G1.** A relay's listing can't be forged: only whoever controls both the relay's TLS host and its operator key can list it, change its listing or withdraw it.
- **G2.** A directory can't silently drop, rewrite or equivocate: every change is in a public, append-only log that witnesses cosign, and the list a client gets is provably the one in the log.
- **G3.** Clients pick 2 relays by default (3 on request) that are reachable *for them*, run by different operators on different networks, and old and stable enough to be worth trusting.
- **G4.** One party that floods the directory with relays gains a share of new users bounded by the number of independent operator groups it keeps running, in established networks, for at least 30 days, and never both of a user's relays unless it has run them for at least 90 days (R§10 gives the cost model). The number of networks it spreads over buys it no extra weight.
- **G5.** Nothing about any user leaves their client because of the directory, beyond the IP address of one whole-file fetch on an explicit command.
- **G6.** Older clients and older relays keep working with no change.

### 3.2 Non-goals

- **No vetting of operators.** The directory can't know who runs a relay or whether they are honest. It lists, measures and logs. Choosing to trust a relay with metadata remains the user's decision, made easier, not made for them.
- **No content-based moderation.** Relays see only ciphertext, so neither relays nor directories can moderate content. Abuse handling stays at the relay (rate limits, proof of work, blocks) and at the client (holds, blocks).
- **No load balancing or capacity guarantees.** Selection spreads users across relays, but no one guarantees a relay's capacity.
- **No change to what relays see.** Metadata privacy is RFC 0001's job (sealed sender, padding, two-hop, Tor). This RFC must not undo it, and doesn't depend on it.
- **No built-in relay.** The client still ships with no relay URL. It ships with a directory's key and monitors' keys, which the user can change or remove.

## 4. Keys and roles

| Key | Held by | Signs | Identified as |
|---|---|---|---|
| **Operator key** (`opk`, Ed25519) | a relay operator, on a machine they choose (R§5.4) | relay descriptors, totals, operator-key rotations | `opid` = `"op:"` + the first 16 characters of `b32(H(opk))`, shown as `op:xxxx-xxxx-xxxx-xxxx` |
| **Directory log key** (Ed25519, C2SP `signed-note`) | a directory | the log's checkpoints | the log's origin line, for example `directory.example.org/p2p-relays/v1` |
| **Witness keys** | independent witnesses (C2SP `tlog-witness`) | cosignatures on a directory's checkpoints | each witness's name and key |
| **Monitor key** (Ed25519) | a monitor | measurement reports | `monid` = `"mon:"` + the first 16 characters of `b32(H(mk))` |

- One operator key SHOULD be used for all of one operator's relays. It is what groups them (R§10.2). It is not a Peer2Peer identity key, and MUST NOT be one: an operator's personal identity, friends and circles stay separate from the relays they run.
- All signed objects here follow §1 (compact JWS, `alg: "EdDSA"`, mandatory `typ`, a `kid`, verified over the received bytes) and protocol 3.1's forward-compatibility rules: unknown fields are ignored, and a field listed in `crit` that the receiver doesn't understand makes it refuse the object. For these new types, 3.1's `crit` rule replaces §1's "reject `crit`" (the spec PR says so). An issuer MUST list in `crit` any later field that narrows what an object allows, such as a `notBefore` or an audience. An object whose `v` the receiver doesn't know is refused.
- **Keys on separate infrastructure.** Whoever runs a directory and monitors MUST hold the directory log key, each monitor key and any witness key on separate machines with separate credentials, so one compromise yields one key. A client's pinned monitor entries carry an `exp` of at most one year, and a client release can revoke a monitor key.

## 5. The relay descriptor

### 5.1 The object

`typ: "p2p-relay-desc+jws"`, `kid: "op"`, signed by `opk`. At most **1.5 KiB** in compact form, so the list stays within its budget (R§6.4).

```
{ "v": 1,
  "relay": "wss://relay.example.org/v3",
  "opk": "<b64u Ed25519 public key>",
  "seq": <int ≥ 1, ≤ previous seq + 1000>,
  "state": "listed" | "withdrawn",
  "region": { "continent": "AF"|"AN"|"AS"|"EU"|"NA"|"OC"|"SA", "country": "<ISO 3166-1 alpha-2>"? },
  "contact": "mailto:abuse@example.org" | "https://example.org/relay-contact",
  "policy": "open" | "members",
  "policyText": "<at most 280 characters>"?,
  "limits": { "maxConnections": <int>, "retentionSec": <int>, "mailboxEnvelopes": <int>, "mailboxBytes": <int>, "sendsPerMinute": <int>, "pow": <0..24> },
  "features": [ "<feature>", … ],
  "protocolMinor": <int>,
  "software": { "name": "<at most 40 chars>", "version": "<at most 40 chars>" },
  "totals": true | false,
  "iat": <s>, "exp": <s, ≤ iat + 30 days> }
```

- **`relay`** is a canonical relay URL (§5.1). A listed relay MUST use port 443. Its host MUST be a DNS name (not an IP literal, not `.onion`; RFC 0001's onion addresses can be added later as a separate field) that resolves only to public unicast addresses (the P4 ranges). A directory lists **at most one relay per host name**.
- **`region`** is self-declared and coarse on purpose: a continent, and optionally a country. Nothing finer (no city, no data centre). It is shown on the map and offered as a filter. Monitors check that it is plausible (R§7.1), and an implausible one makes the relay ineligible (R§9.2). It is never used to choose where to probe (R§9.3).
- **`contact`** is how people report abuse. It is shown as untrusted text (R§9.7) and never fetched. It is public and goes into a log that is hard to erase (R§6.3), so operators SHOULD use a role address, not a personal one. The host name can't be erased at all (it is in every leaf), so it SHOULD NOT contain a personal name either.
- **`policy`** says whether strangers may use the relay. Only `open` relays are ever picked automatically (R§9.2); `members` relays may be listed so their health shows on the map.
- **`limits`, `features`, `protocolMinor` and `software`** repeat what the relay's well-known document and `hello` say, so the map and the selection step can filter without contacting every relay. They are claims: the client's probe reads the real values (R§9.3), and monitors flag a mismatch.
- **`totals`** says whether this relay publishes daily totals (R§8). It is a promise, not a permission: a relay with `totals: false` publishes none.
- **`state: "withdrawn"`** takes the relay off the list at once (R§5.3).
- **`seq`** increases with every new descriptor for this relay under this operator key. A directory accepts only a higher `seq` than the one it holds, and at most 1,000 higher, so a thief can't burn the sequence space by signing `2^53 − 1`.

### 5.2 Binding to the relay's host

A descriptor is only a claim until the relay's own host confirms it. The relay's well-known document gains one optional field:

```
"operator": { "contact": "mailto:abuse@example.org", "key": "<b64u opk>" }
```

(`operator.contact` already exists; `operator.key` is new.)

A descriptor `D` is **bound** when all of these hold, checked by whoever relies on it (the directory on submission, each monitor on every probe, each client before it picks the relay):

1. `D` verifies under `D.opk`.
2. `GET https://<host of D.relay>/.well-known/p2p-relay.json` over HTTPS on port 443, with normal WebPKI validation, no redirects, a 10 s total deadline and a 64 KiB body cap, returns a document whose `relay` equals `D.relay` and whose `operator.key` equals `D.opk`.
3. A WebSocket connection to `D.relay` receives a `hello` whose `relay` equals `D.relay` (§5.2 step 2, review H5).
4. The host resolves only to public unicast addresses, checked once and dialled at the checked address (P4's resolve-time check). Directories and monitors apply the same rule, so a descriptor can't turn them into probes of their own networks (R§12.5).

Why this is enough: only whoever controls the TLS certificate for the host can serve that well-known document, and only whoever holds `opk` can sign the descriptor. Someone who copies another operator's descriptor gains nothing, because the host still names the real key. Someone who controls neither can't list it at all.

**Several vantage points.** Directories and monitors check the binding from more than one network vantage point (multi-perspective, as certificate authorities validate domains), so a short DNS or routing hijack seen from one network doesn't change a listing.

**One key per host.** The well-known document names exactly one operator key. The new key starts with no history: a relay's age and uptime count per `(host, opk)` pair (R§10.1), unless the old key signed a rotation (R§5.4).

**A 72-hour hold on key changes.** Changing the key of a listed host (a lost key, a new operator, a domain that lapsed and was registered again, or an attacker with a brief hijack) does not take effect at once:

- A descriptor whose `opk` differs from the key under which the host is currently listed is logged as `desc` with `state: "pending-key"`.
- It becomes current only after the binding to the new key has held for **72 hours**, from the directory and from at least two monitors in different regions, each checking at least hourly.
- During the hold, the old listing stays as it is. A fresh `desc` under the old key that still binds from a majority of vantage points cancels the change.
- A signed rotation (R§5.4) takes effect at once.

This mirrors RFC 0004's 72-hour hold on `move`. A five-minute hijack can't unlist an honest relay or reset its age.

### 5.3 Renewal, expiry and withdrawal

- A descriptor lives at most **30 days** (`exp − iat ≤ 30 days`). A directory refuses a longer one, and one with `iat` more than 10 minutes in the future.
- The reference tool renews **daily** (R§5.4), well before expiry. An operator MUST renew at least every 23 days, so a descriptor never lapses while the relay is healthy.
- An expired descriptor drops off the served list. It stays in the log.
- A relay that is off the list for more than **7 days** in a row (expired, withdrawn or delisted) loses its accumulated age: when it returns, its age counts from zero again. This stops an attacker from keeping a pool of dormant, aged relays to switch on later.
- **Withdrawal:** the operator signs the next `seq` with `state: "withdrawn"`. The directory logs it and removes the relay from the next list. `p2p-relay publish --withdraw` also sets `capacity.accepting: false` in the relay's well-known document, which every probe reads live (R§9.3), so a directory that keeps serving the older, unexpired `listed` descriptor can't get the relay picked. A client that already uses the relay is told by `p2p relays check` (R§9.6); nothing is removed automatically.
- **Changes** (new limits, a new software version, a new contact) are a new descriptor with a higher `seq`. The reference relay re-publishes when its well-known document changes.

### 5.4 Holding, rotating and losing the operator key

- **The tool:** `p2p-relay publish` (in `@peer2peer/relay`) creates the operator key on first use, signs a descriptor from the relay's own configuration and well-known document, solves the proof of work for a first submission, submits to the configured directories, and prints what to put in the relay's configuration (`OPERATOR_KEY`) so the well-known document names the key. `p2p-relay publish --renew` is meant for a daily cron or timer. `p2p-relay publish --withdraw` withdraws.
- **Where the key lives:** in a `0600` file owned by the operator's account, not readable by the relay process's user. The relay process needs only the public key. An operator MAY keep the key offline and renew by hand, at least every 23 days.
- **Rotation:** a JSON object with exactly two members, `{"old":"<JWS>","new":"<JWS>"}`, at most 2 KiB in all. Each JWS has `typ: "p2p-relay-oprotate+jws"`, `kid: "op"`, and the two sign identical payloads `{"from":"<old opk>","to":"<new opk>","iat":<s>}`, one under each key (the same shape as §2.8). Logged like a descriptor. A rotation carries the old key's age and history to the new key, **but only to hosts whose well-known document names the new key within 7 days** of the rotation. Without a rotation, a new key starts from zero.
- **Loss:** the operator puts a new key in the well-known document and publishes under it. The relay keeps working for its users, who list it by URL, not by key. It is not picked automatically again until it has re-earned the minimum age (R§9.2).
- **Theft:** whoever steals `opk` can sign descriptors, but they bind only on hosts whose well-known document names that key. The thief can withdraw the operator's relays, or change their claimed limits, until the operator replaces the key in the well-known documents. They can't move a listing to another host, and they can't change what the relay itself does. A thief who rotates the stolen key to its own key carries the operator key's age only to the operator's own hosts (the 7-day rule above), not to hosts of its own.
- **Home connections:** the map shows each relay's network and country (R§11). For a relay on a home connection, that points at the operator's home. `p2p-relay publish` warns when the relay's address is in a residential or access-network ASN, and docs/run-a-relay.md says so.
- **Members-only relays:** `p2p-relay publish` doesn't list a `members` relay unless the operator passes `--list-members-relay`, since listing publishes a private team relay's host name and health.

## 6. The directory

### 6.1 The directory's own descriptor

`GET https://<directory host>/.well-known/p2p-directory.json`:

```
{ "v": 1,
  "origin": "directory.example.org/p2p-relays/v1",
  "logKey": "<signed-note verifier key>",
  "witnesses": [ { "name": "…", "key": "<signed-note verifier key>" } ],
  "submit": "https://directory.example.org/v1/descriptors",
  "list": "https://directory.example.org/v1/list.json",
  "tiles": "https://directory.example.org/tlog/",
  "pow": <bits for a first submission>,
  "monitors": [ { "monid": "…", "key": "…", "region": "EU", "operator": "<who runs it>" } ],
  "policy": "https://directory.example.org/policy" }
```

- A client pins `origin` and `logKey` for each directory it uses. The default directory's values ship with the client and are user-editable. A changed `logKey` is a new directory: the client refuses lists signed under it until the person accepts it (person-only, R§9.7, as for every change that widens what the client trusts).
- **`monitors` is a recommendation only.** Clients use their own pinned monitor set (R§7.3), never the directory's. This stops a directory from vouching for its own relays through monitors it chose.

### 6.2 Submission

`POST <submit>` with `{"desc":"<p2p-relay-desc+jws>","pow":"<b64u nonce>"?}` or `{"rotate":{"old":"<JWS>","new":"<JWS>"}}` (R§5.4).

- **Proof of work** is required for the **first** descriptor of a `(host, opk)` pair: `H("p2p/v3/dir-pow|" || utf8(jwsHash(desc)) || nonce)` has at least `pow` leading zero bits. The reference default is **28 bits**, a few minutes on one laptop core. Renewals need none. Proof of work is a speed bump, not the defence: the real cost of a listed relay is its age requirement and infrastructure (R§10.3).
- **Rate limits and slot limits** (reference defaults, published in the directory's policy):
  - per operator key: at most 2 new hosts a day, and at most 16 listed relays;
  - per network, **in total, not per day**: at most 8 listed relays whose addresses fall in one IPv4 /24 or IPv6 /48, and at most 64 in one ASN; at most 4 new hosts a day per /24 or /48;
  - per submitter: at most 10 submissions an hour per IPv4 address or IPv6 /48;
  - per relay: at most 1 renewal an hour;
  - overall: at most 5,000 listed relays. Before a listing would push `list.json` past its budget (R§6.4), the directory refuses new listings with `403`, reason `full`, and renewals keep working.
- **Checks before logging, cheapest first:** the descriptor's shape, size, signature, `seq` and lifetime (R§5.1, R§5.3); the proof of work; whether the directory already holds this `jwsHash` (if so, it answers from its record, with no fetch); only then the binding (R§5.2), from several vantage points, with the P4 address check; for `policy: "open"`, that the relay's `hello` advertises `pow` ≥ 16 (R§12.6).
- **Binding fetches are rationed:** at most one at a time per target host and per target /24 or /48, under a global concurrency cap with fair queueing per submitting /48, each with the 10 s total deadline of R§5.2. Hosts that answer slowly hold only their own queue.
- **Key changes** follow the 72-hour hold of R§5.2.
- **Answers:** `202` with `{"leaf":"<b64u hash>","promise":"<signed note: include within 1 hour>"}`; `400` (malformed), `403` (policy or `full`, with a reason and a link), `409` (a stale or too-large `seq`), `422` (binding failed, with which step), `429` (rate limit).
- The directory receives nothing but the descriptor and the proof of work.

### 6.3 The log

The log reuses RFC 0004's registrar log (its R§6.4.1): a Merkle tree in the C2SP `tlog-tiles` format, checkpoints in the C2SP `signed-note` format under the directory's log key, and cosignatures from independent witnesses (C2SP `tlog-witness`). A witness cosigns only a checkpoint consistent with every earlier one it saw from that log, so a directory can't show different people different histories. A client accepts a checkpoint only with the log key's signature and at least `k` witness cosignatures from its own witness list (`k = 1` at launch, configurable; see R§16 Q3). Accepted submissions appear in a checkpoint within **1 hour**.

**Leaves** are small canonical JSON objects. The full signed objects they name are served next to the log, at `GET /v1/objects/<b64u hash>`, so personal data in them can be erased later without breaking the tree:

| Leaf `t` | Fields | Added when |
|---|---|---|
| `desc` | `h` (jwsHash of the descriptor), `relay`, `opk`, `seq`, `state` (`listed`, `withdrawn` or `pending-key`), `exp` | a descriptor is accepted |
| `rotate` | `h`, `from`, `to` | an operator-key rotation is accepted |
| `delist` | `relay`, `reason` (`binding`, `conflict`, `abuse`, `legal`, `policy`), `ref` (an `https` URL of the public decision) | the directory removes a relay for a reason other than expiry or withdrawal |
| `relist` | `relay`, `ref` | the directory reverses a `delist` |
| `snapshot-part` | `entries`: one slice of **the list's full index**, in list order, each entry `[relay, opk, h, descIndex, firstIndex, opFirstIndex]`, where `h` is the jwsHash of the relay's current descriptor, `descIndex` the leaf index of its current `desc`, `firstIndex` that of the first `desc` for its `(host, opk)` (after any age reset, R§5.3; following logged rotations), and `opFirstIndex` that of the operator key's first `desc`. Each part is at most **60 KiB** (about 400 entries), within `tlog-tiles`' 64 KiB entry limit | just before its `snapshot` |
| `snapshot` | `prev` (the leaf index of the previous `snapshot`, or `null`), `size` (the tree size the list was computed at), `iat`, `listHash` (b64u SHA-256 of the list file's bytes), `parts` (the leaf indexes of its `snapshot-part` leaves, in order) and `partsHash` (b64u SHA-256 of the parts' bytes concatenated in order) | the directory publishes a new list (R§6.4) |
| `family` | `relays` (the relay URLs it joins), `ref` (an `https` URL of the public evidence) | the directory names a suspected undeclared family (R§9.4 step 2) |
| `redact` | `h`, `ref` | an object's body is erased on a lawful request; its leaf stays |

**Replay rules.** Anyone can compute the current state from the leaves alone:

- A relay host's current descriptor is the `desc` leaf with the highest `seq` under the opk its latest accepted `desc` names, unless a later leaf withdrew or delisted it.
- A `pending-key` `desc` becomes current 72 hours after it, unless a later `delist` with reason `binding` names it or a later `desc` under the old key cancels it (R§5.2). The leaf's position fixes the start of the hold; witnesses' cosignature timestamps date it.
- `delist` with reason `binding` is cleared by a later accepted `desc` (which passed the binding check again). Every other reason is cleared only by a `relist`.
- A relay is **on the list** at time `t` when its current descriptor has `state: "listed"`, `exp > t`, and it is not delisted.
- `conflict`: two descriptors with the same `(relay, opk, seq)` and different bytes are proof of operator misbehaviour. Either can be submitted as evidence; the directory delists the relay until a higher `seq` arrives.

- **Snapshots form a chain.** A directory logs at most one `snapshot` an hour (the reference directory logs one every 6 hours), each naming the previous one in `prev`. Two snapshots with the same `prev`, or more than one in an hour, are provable misbehaviour. Every list a directory serves has its own snapshot.

Every `delist` carries a public `ref`. A directory that removes relays quietly would have to do it in the log, with a reason anyone can read.

**Why the snapshot carries the whole index, not just a hash.** If the log held only a list's hash, a directory could build a list for one IP address (say, the honest list minus every honest relay near that user), log its hash, and serve it to that address only. Auditors would see one more hash and have nothing to compare it with. With the full index in the log, every list any client accepts is there in readable form: an auditor reads a snapshot's parts from the tiles and compares their entries with the replay at its `size`, without asking the directory for anything. A targeted list is then a public, signed, permanent record of the directory's misbehaviour. The index is about 150 bytes per relay, so a snapshot of 5,000 relays is about 750 KB in 13 parts; at the reference directory's 6-hour cadence that is about 3 MB of log a day, which is what every auditor replays. Descriptor bodies are not repeated: they are fixed by `h` and `descIndex`.

### 6.4 The served list, and why a client can believe it

The directory publishes **one file** for everyone, `list.json`, at least every 6 hours and at most hourly:

```
{ "v": 1, "origin": "<log origin>", "size": <tree size>, "iat": <s>,
  "relays": [ { "desc": "<p2p-relay-desc+jws>", "descIndex": <n>, "firstIndex": <n>, "opFirstIndex": <n> }, … ],
  "reports": [ { "jws": "<p2p-relay-report+jws>", "body": { … } }, … ],
  "delisted": [ { "relay": "…", "reason": "…", "ref": "…" }, … ] }
```

and next to it `list.proof`:

- the latest checkpoint with its cosignatures;
- the `snapshot` leaf for this file, and one inclusion proof for it and for each of its `snapshot-part` leaves (about 1 KB each, so 64 KiB covers more than 5,000 relays). The parts' contents aren't repeated: the client recomputes them from `list.json`;
- two **aged checkpoints**: checkpoints of this log carrying a cosignature from a witness on the client's list whose timestamp (C2SP `tlog-witness` cosignatures carry one) is at least **30 days** old, and at least **90 days** old, each with a consistency proof from it to the latest checkpoint. The directory includes the newest such checkpoints for each witness it knows of.

**What the client checks** (all MUST):

1. the latest checkpoint's signature under the pinned log key, and at least `k` cosignatures from its witness list;
2. if it holds an earlier checkpoint of this log, a consistency proof to the new one, from the tiles, so the log only grew;
3. `SHA-256(list.json bytes) == listHash`; the client splits the `relays` section into parts exactly as the directory did (in list order, the same entry counts as `parts`), recomputes each `snapshot-part` leaf's bytes, checks each part's inclusion proof and the `snapshot` leaf's, and checks `partsHash`;
4. every descriptor's `jwsHash` equals its entry's `h`;
5. the snapshot is at most **48 hours** old for an automatic pick (a client MAY show an older list, marked stale, for browsing), and, unless it is an earlier audited list used under check 9, no more than 6 hours older than the checkpoint;
6. each descriptor verifies under its own `opk` and is unexpired. If any check fails, the list is **suspect**: the client shows that in `p2p relays directory`, and makes no automatic pick from this directory until a clean list arrives;
7. each aged checkpoint carries a valid cosignature of the stated age from a witness on the client's list, and is consistent with the latest checkpoint;
8. **monitor coverage and log audits:** a majority of the client's pinned monitors, spanning at least two monitor operators (R§7.3), have a report less than 6 hours old in this list or another configured one; and no pinned monitor's newest report shows `logAudit.ok: false` for this origin;
9. **audited before used:** a list is used for automatic picks only when a majority of the client's pinned monitors, spanning at least two operators, report `logAudit.ok: true` for this origin at a `size` at least as large as the list's snapshot. Until then, the client uses the newest earlier list that meets this rule, fetched whole at `GET /v1/lists/<listHash>` (its snapshot is reachable through the `prev` chain) and checked as above, and says it is doing so. This costs at most about an hour of freshness, and it closes the window in which a targeted list could be used before anyone had checked it. It also forces the reports a list relies on to be newer than the list.

**When a monitor reports a log mismatch** (check 8 fails on `logAudit`), the client makes **no automatic pick from this directory**, and says why, with the evidence the monitor gave: "monitor mon:… reports that directory.example.org logged a list that doesn't match its log; see <evidence>". It keeps using other configured directories whose checks pass. `p2p relays check --directory` reports the alarm for relays the user already has that this directory listed. It never removes or replaces a relay because of an alarm (R§9.6). The alarm clears only when every pinned monitor that raised it reports `ok: true` for a later snapshot, and the earlier alarm stays visible in `p2p relays directory` for 30 days.

**Age, anchored in the log.** A relay is old enough only when its `firstIndex`, and its operator key's `opFirstIndex`, are below the 30-day aged checkpoint's tree size: the leaf was in the log at least 30 days ago, by an independent witness's clock. Monitors' `firstSeen` must agree (R§9.2), but can't replace this. So a party that holds both the directory and every monitor still can't make a fresh relay look old without a witness's cooperation. The converse matters as much: the log anchor proves a relay was *logged* 30 days ago, not that it was *running*. A compromised directory could log `desc` leaves for hosts it hasn't set up yet. Monitors' `firstSeen`, with majorities spanning two operators, is what blocks that, so R§9.2 rule 3 keeps both halves and neither may be dropped as redundant.

**No per-relay fetches.** The client doesn't fetch the leaves at `descIndex`, `firstIndex` or `opFirstIndex` itself: tiles holding old first leaves contain few still-listed relays, so fetching them seconds after the list would tell the directory almost exactly which relays the client probed. The client relies instead on the inclusion-proved index (check 3), the aged checkpoints (check 7) and audited-before-used (check 9). A wrong `descIndex`, `firstIndex` or `opFirstIndex`, or a `firstIndex` that isn't really the first for its pair, is a mismatch the audit reports, and the client uses no list before the audit. If the maintainers want clients to check leaves themselves as well, a directory can publish `list.leaves`: every listed relay's three leaves with proofs, the same bytes for everyone, fetched whole.

**Log audits.** Anyone can fetch the tiles, replay them, and compare every snapshot's parts with the replay at its `size`, check the snapshot chain (`prev`, at most one an hour), the `h` and `descIndex` of every entry, and the `firstIndex` values. The default monitors (R§7) do this for every directory they know and report it in `logAudit` (R§7.2), with the conflicting leaf as evidence. Because the full index is in the witnessed log, a directory can't serve a list that isn't on the public record, and a list made for one person is on it for everyone to see. The bytes of every logged list also stay retrievable at `GET /v1/lists/<listHash>` for at least 90 days, so auditors can check the reports a list carried.

**Caps and timeouts.** The caps add up:

| Part | Cap |
|---|---|
| `relays` | 5,000 entries; each descriptor at most 1.5 KiB: 7.5 MiB |
| `reports` | at most 8, each body at most 1 MiB (5,000 entries) |
| `delisted` | at most 1,000 entries, 256 KiB |
| `list.json` in all | **16 MiB** |
| `list.proof` | 64 KiB |

A client reads at most 64 tiles for one consistency proof, and no other tiles. Each file has a **120 s total deadline** covering DNS, connect, TLS, headers and body, and is counted on the bytes as read, with decompressed bytes counted against the same cap. Anything over is a failed fetch. Because the directory refuses new listings before the list would pass its budget (R§6.2), a flood of padded descriptors can't make the list too large for every client.

**Mirrors:** both files are static and self-verifying, so where they come from doesn't matter. Anyone MAY mirror them, and a client MAY be configured with mirror URLs per directory. A client MAY also load them from local files (`--directory-file`), for people who can't reach any directory (R§12.4). A relay operator MAY mirror the default directory's files on the relay's host, as long as a separate process or cron job fetches them, never the relay process (R§12.6). Clients fetch such a mirror with a plain, unauthenticated HTTPS `GET`, never over the authenticated WebSocket, which would tie the user's id to "choosing relays".

### 6.5 What a directory can and can't do

| A directory can | A directory can't |
|---|---|
| refuse submissions (censor), slowly or entirely | list a relay whose host doesn't name the operator key |
| delist a relay, in the log, with a public reason | change a descriptor, or invent one |
| be unavailable | delist or rewrite without a logged, public trace |
| choose its own rate limits, proof of work and policy | show different people different lists, unless its witnesses collude (`k` of them) |
| log a list made for one IP address | do so without the log itself proving it, in readable form (R§6.3) |
| claim a relay is old | make a client believe a relay is older than an independent witness's aged checkpoint shows (R§6.4) |
| see the IP address of whoever fetches the list, and be compelled to log it without clients knowing | learn which relays a client picks, or anything about its user |
| recommend monitors | make clients trust its monitors (clients pin their own) |

A directory has no say over what a listed relay does. Its decisions are about what it lists.

### 6.6 Several directories

A client may use several directories (`relays.directories` in config; the default is one, Ix's). It fetches each one's list and checks each as in R§6.4. Then:

- **Union of listings.** A relay is a candidate if any configured directory lists it. One directory can't hide a relay from a user who also uses another. This is the defence against a censoring directory.
- **Per directory delists.** A `delist` removes the relay from *that* directory's listing only. A relay delisted by one and listed by another stays a candidate, and the client shows both facts.
- **The same relay in two lists:** each descriptor is checked on its own; the client uses the valid one with the higher `seq` for the same `opk`. Two different operator keys for one host can't both be bound (the host names one key); the client's own binding check (R§9.3) decides.
- **Monitor data** comes from whichever list carries a report signed by one of the client's pinned monitors; reports are signed, so the source doesn't matter. The client uses the newest report per monitor.
- **Eligibility, diversity and caps** (R§9.2, R§9.4) apply to the union, so adding a directory full of one party's relays doesn't let that party past the per-operator and per-network caps.

A user who adds a directory adds a party that can propose relays to them. That is a person-only command (R§9.7), like adding a relay.

## 7. Monitors

### 7.1 What a monitor measures

Every listed relay, from each monitor, every 5 minutes (with jitter):

| Check | How | Recorded |
|---|---|---|
| **Reachability** | resolve once (P4 check), TCP connect on 443 | up or down, connect time |
| **TLS** | the WebPKI chain for the host; certificate not expiring within 14 days | `ok`, `expiring`, `invalid` |
| **Binding** | R§5.2 steps 2–4 | `ok` or the failing step |
| **Latency** | time from connect to the relay's `hello` frame, median of the round | milliseconds |
| **Declared vs real** | well-known `limits`, `features`, `protocolMinor`, `software`, `access` and `capacity` against the descriptor | the fields that differ |
| **Conformance** (open relays) | a short, versioned set of protocol checks (below) | `pass` or the first failing check |
| **Network** | for each resolved address: the ASN, the **AS organisation** (from a published AS-to-organisation mapping, so one company's several ASNs count once), and the IPv4 /24 and /16 or IPv6 /48 and /32 it falls in, from the monitor's routing data | ASN, AS organisation, prefixes |
| **Fronting** | the time from TCP connect to `hello`, against the TCP round trip. A relay that answers much later than its round trip suggests forwarding to a backend elsewhere | `fronted: true` past the threshold the directory's policy sets |
| **Region plausibility** | the speed-of-light bound: an RTT below what the distance from the monitor to the declared continent allows | `ok` or `implausible` |

**Conformance** uses the monitor's own throwaway identity, one per monitor per relay, renewed monthly. It authenticates (§5.2), publishes its own identity document, sends one small envelope to its own second device under its own cap, receives it and acks it, and checks `caught-up` (§5.4). It also checks that the relay refuses a cap-less non-`contact` send, refuses a malformed frame, and answers nothing it shouldn't (no unknown frame turns into an outbound connection). That is about 4 KB of traffic per relay per round, from mailboxes nobody else uses. The checks are the seed of the relay conformance kit (roadmap: Relays on any hardware). Members-only relays get only reachability, TLS, binding and latency, since a monitor isn't a member.

Monitors MUST NOT do anything else to a relay: no load, no flood tests, nothing in another user's mailbox, and nothing more often than once a minute per relay.

### 7.2 Reports

A monitor publishes a report every hour. The body is a JSON object, and a small JWS signs its hash, so a report for thousands of relays stays within §1's 16 KiB JWS cap:

- JWS: `typ: "p2p-relay-report+jws"`, `kid: "mon"`, `{"mon":"<monid>","mk":"<b64u key>","from":<s>,"to":<s>,"bodyHash":"<b64u SHA-256 of the body bytes>","iat":<s>}`.
- Body:
  ```
  { "v": 1, "mon": "<monid>", "region": "EU", "from": <s>, "to": <s>,
    "relays": [ { "relay": "wss://…", "opk": "…", "firstSeen": <s>,
                  "up24h": 0.999, "up30d": 0.995, "rttMs": 41,
                  "tls": "ok", "binding": "ok", "conf": "pass",
                  "asn": 64500, "asOrg": "<organisation id>",
                  "prefixes": ["203.0.113.0/24", "203.0.0.0/16"],
                  "fronted": false, "accepting": true, "region": "ok", "mismatch": [ ] } ],
    "logAudit": [ { "origin": "…", "size": <n>, "ok": true, "evidence": "<leaf index and reason>"? } ] }
  ```
- `firstSeen` is when this monitor first saw this `(relay, opk)` pair listed and passing, reset by a gap of more than 7 days (R§5.3) and carried across a logged rotation.
- A monitor serves its own reports at a stable URL and keeps 90 days of them, so anyone can check that a directory carried them faithfully. Directories include each recommended monitor's newest report in their list.
- `logAudit` records the monitor's replay of each directory log it audits (R§6.4): every snapshot's parts against the replay, the snapshot chain, every entry's `h`, `descIndex` and `firstIndex`, and that each logged list's bytes are retrievable. Each `logAudit` entry names the `size` it audited up to, which is what R§6.4 check 9 compares against. A monitor that finds a mismatch publishes `ok: false` with the conflicting leaf as `evidence`.
- **Verifying a report** (all MUST): the JWS verifies under the key the client has **pinned** for `mon`, and a report whose `mk` differs is refused; the body is hashed as received, before any parsing, and must equal `bodyHash`; the body's `mon`, `from` and `to` equal the JWS's; the body has at most 5,000 relay entries and is at most 1 MiB.

### 7.3 How clients use monitor data

- **Pinned monitors.** A client uses reports only from monitors in its own list (`relays.monitors`), each entry naming the monitor's key, region, **operator** and `exp` (R§4). The default list ships with the client: Ix's monitors, in at least three regions on at least two continents, and **monitors run by at least one operator other than Ix** (R§16 Q4). The user can add and remove monitors (person-only, R§9.7).
- **Combining.** For each relay, the client takes the **median** across its pinned monitors that reported in the last 6 hours: median uptime, median `firstSeen`, the majority answer for ASN, AS organisation and prefixes, and `pass` only if a majority report `pass`. With fewer than 3 such monitors, the relay is not eligible for an automatic pick. One lying monitor out of three can't move a median.
- **Two operators in every majority.** A relay is eligible only when the monitors forming each majority above include monitors run by **at least two different operators**. So no single operator's monitors, including Ix's, can make a relay eligible on their own. Together with age anchored in witnessed checkpoints (R§6.4), this means one compromise of the infrastructure that runs the default directory and its monitors can't skip the age gate.
- **What monitor data can do:** filter a relay out (too young, too often down, failing conformance) and rank candidates before probing. That is all.
- **What it can't do:** make a client pick a relay that failed the client's own probe, or pick a relay the client couldn't bind (R§9.3). Latency from a monitor is a hint about the relay's network, never the client's latency: the client measures its own.
- **Disagreement with the client's probe.** If the client can reach a relay that monitors call down, the client's probe wins *for this client*, but the relay is still not eligible for an automatic pick (monitors' uptime is what shows a relay is stable over time, and a client's one probe can't). If monitors call a relay healthy and the client can't reach it, the client doesn't pick it. For relays already in use, the client's own experience (`p2p relays check`) is what it reports to the user.

## 8. Published totals

**Opt-in per operator** (D2): a relay publishes totals only when its operator sets `TOTALS=1`, and says so in its descriptor (`totals: true`).

**What is counted** for each UTC day:

| Total | Meaning |
|---|---|
| `devices` | distinct device ids that authenticated at least once that day |
| `envelopes` | envelopes accepted (`sent`) that day |
| `bytesMB` | envelope bytes accepted that day, in MB (10⁶ bytes) |

Nothing else: no peak connections, no per-hour figures, no per-kind counts, no first-contact counts, no geography. The relay derives them from state it already keeps (device bindings' last-seen times and its existing counters), so publishing them adds no per-user record.

**Noise, then buckets.** Before bucketing, the relay adds random noise to each total, drawn fresh each day from a normal distribution with a standard deviation of 10% of the value, so a total near a boundary doesn't flip deterministically when one person is active. Then each total is published as the lower bound of its bucket, from the 1–2–5 series, with a floor:

| Total | Reads `0` below | Then |
|---|---|---|
| `devices` | 50 | `50`, `100`, `200`, `500`, `1000`, `2000`, `5000`, … |
| `envelopes` | 1000 | `1000`, `2000`, `5000`, `10000`, … |
| `bytesMB` | 100 | `100`, `200`, `500`, `1000`, … |

`devices: 200` means about 200–499.

**Why noise and buckets:**
- **Small relays.** A relay with four users that published exact daily counts would show, day by day, when one of them was active. Below the floor, a total reads `0`, which says only "small".
- **Differencing.** Exact totals from many relays and many days can be subtracted from each other to isolate one person's activity, especially combined with outside knowledge ("my colleague was travelling on Tuesday"). Coarse buckets make each step invisible unless it crosses a boundary, and the noise keeps a crossing from saying who.
- **No live flows.** Daily granularity, published only after the day ends, means a total never tells anyone what is happening now.
- **Honesty about precision.** Self-reported figures can't be checked, so precise numbers would suggest an accuracy that isn't there.

**The object.** `typ: "p2p-relay-totals+jws"`, `kid: "op"`, signed by the operator key:

```
{ "v": 1, "relay": "wss://relay.example.org/v3", "opk": "…", "day": "2026-11-30",
  "devices": 200, "envelopes": 50000, "bytesMB": 100, "iat": <s> }
```

- **Where:** the relay serves the last 35 days at `GET https://<host>/.well-known/p2p-relay-totals.json` (an array of these JWS), each day's appearing between 01:00 and 03:00 UTC the next day. The relay pushes nothing: directories and monitors fetch the file once a day. The relay process still makes no outbound connections.
- **Checks:** the JWS verifies under the relay's bound `opk`, the values are bucket lower bounds (or `0`), and `day` is a past UTC date. Anything else is ignored.
- **Informational only.** Totals can be inflated or invented. They are never used for selection, eligibility, ranking or reputation. The map labels them "self-reported".

## 9. Client relay selection

### 9.1 When the client contacts a directory

Only on a command a person runs (R§9.7):

- `p2p setup`, when the user chooses "pick relays for me" (R§9.5);
- `p2p relays add --auto`;
- `p2p relays directory` (browse the list) and `p2p relays check --directory` (compare the user's relays with monitors' view).

Never in the background, never on a schedule, never from an agent's session. Each fetch:

- downloads the **whole** `list.json` and `list.proof` from each configured directory or mirror, never a per-relay or filtered query, then at most the tiles for one consistency proof, and, if the newest list isn't audited yet, one earlier list by hash (R§6.4 check 9);
- sends no cookies, no authentication, no query string, no `Referer`, a fixed `User-Agent: p2p-directory/1` without the client version, and `Accept-Encoding: gzip` only;
- sends `If-None-Match` only with a value the client computes itself, `"` + `listHash` + `"`, from the last list it verified. It ignores the server's `ETag`, `Last-Modified` and any other value the server could make unique per client. The reference directory sets `ETag` to that same value, so the request still saves a download;
- uses no TLS session resumption (no session tickets, no PSK), no HTTP connection reuse across directories, mirrors or commands, and no cookies, so nothing the server handed out earlier links this fetch to an earlier one, even from a new IP address;
- goes through Tor when the user's transport is Tor (RFC 0001 §7), with its own circuit;
- has the caps and the 120 s deadlines of R§6.4;
- is cached locally for 24 hours.

So a directory learns that an IP address fetched the list at that time. It learns nothing about which relays the client chose, its identity, its friends, or how often it uses Peer2Peer. The client never contacts monitors.

### 9.2 Eligibility

A relay is eligible for an automatic pick only when all of these hold:

1. **Listed and bound:** on at least one list that passed every check of R§6.4, audit included, with an unexpired descriptor, `state: "listed"`, `policy: "open"`, and `capacity.accepting` not `false` in its well-known document as the client's own probe reads it (R§9.3, R§13.2).
2. **Compatible:** `protocolMinor` and `features` cover what this client needs, and its `software` version is not one the client release marks as lacking the Phase 0 fixes (R§15).
3. **Old enough, by the log:** its `firstIndex` and its operator key's `opFirstIndex` are inside the 30-day aged checkpoint (R§6.4), **and** the median `firstSeen` across the client's monitors is at least 30 days ago. Both halves are required: the log proves the relay was logged, the monitors that it was running (R§6.4).
4. **Up enough:** median `up30d` ≥ **0.98** and median `up24h` ≥ **0.95**.
5. **Conformant and plausible:** majorities of the client's monitors report `conf: "pass"`, `tls: "ok"`, `binding: "ok"` and `region: "ok"`, each majority spanning at least two monitor operators (R§7.3).
6. **Not excluded:** not in the user's `relays.exclude` (hosts or operator ids), not already one of the user's relays, and not sharing an operator group, an AS organisation, an ASN, an IPv4 /16 or an IPv6 /32 with one of them (R§9.4).
7. **Enough monitors:** at least 3 of the client's pinned monitors, from at least two operators, reported on it in the last 6 hours.
8. **Young-relay limit:** a relay is **young** if its `firstIndex` or its operator key's `opFirstIndex` is not inside the **90-day** aged checkpoint, if its AS organisation has had no relay of any operator inside the 90-day aged checkpoint (a network new to the directory), or if a majority of the client's monitors report it `fronted`. Of the relays picked in one run, **at most one may be young**. If no older relay satisfies the diversity rules, the client picks fewer (R§9.4 rule 6).

Rule 8 is a second age gate, not reputation weighting (R§10.3): a party needs 90 days, in networks that were already in use, before it can hold both of a user's relays. A relay behind a CDN or tunnel (which monitors see as fronted) can always be one of a user's relays, never two of them.

The thresholds are client defaults, the same for every client so that no one stands out (R§16 Q2).

### 9.3 The client's own probe

From the eligible relays the client draws up to **24 probe targets** by the sampling of R§9.4 step 3, over the **whole** eligible set: by operator group, not by network or region, so a flood placed in one region gets no more probes than its number of operator groups earns. It probes each, at most 4 at a time, within a 30 s total deadline:

1. resolve the host once, refuse it if any address isn't public unicast (P4; there is no opt-in for directory relays), and dial the checked address;
2. TLS with WebPKI validation, without session resumption;
3. fetch the well-known document and check the binding (R§5.2): `relay` and `operator.key` match the descriptor; read `capacity.accepting`;
4. open the WebSocket, check `hello.relay`, and read `hello.pow` and `hello.limits`; close without authenticating;
5. record the latency: the median time-to-`hello` over 3 connections.

Every probe sends the same fixed `User-Agent` as the directory fetch, no client version, no cookies, and no session resumption.

**A second round.** If the latency band (R§9.4 step 1) holds fewer than 8 operator groups, the client MAY run one second round of up to 12 more targets, drawn the same way but only from relays whose monitors' measured latency puts them on the continents **measured** as nearest: the regions of the pinned monitors with the lowest RTT to the fastest relays this client found. Declared regions are never used for it.

**In Tor mode** (RFC 0001 §7), every probe and well-known fetch goes through Tor, one isolated circuit per relay. Latency is not measured, there is no latency band, and the second round is skipped: picks are drawn from the global set alone (R§9.4 step 4). A Tor user's IP address never reaches a probed relay.

A probe never authenticates, so the relay sees an IP address that connected, the time, and that this address is choosing relays now; not a userId. A relay that fails any step is out for this pick, whatever any directory or monitor says.

### 9.4 Picking

The client picks **2 relays by default** (`--count 3` for three, never past the 5 an identity document lists).

1. **The latency band.** Keep the probed relays whose latency is at most `max(1.5 × best, best + 50 ms, 150 ms)`. The band MUST hold at least **8 operator groups in at least 5 AS organisations**; until it does, widen it to 250 ms, then 400 ms. The 150 ms floor matters: a mailbox is somewhere people keep their messages, not a path every packet takes, so a few tens of milliseconds don't matter, and a band defined by the fastest relay alone would let relays placed next to a user crowd out everyone else. A `--region <continent>` filter, if the user gives one, applies before this and is the user's own choice.
2. **Operator groups.** Relays are in one **operator group** when they share an operator key, a registrable domain (Public Suffix List), or a normalised `contact` (the same rule as RFC 0001 §6.5). A key rotation joins the old and new keys' groups.
   **Family leaves.** A directory names a suspected undeclared family only with a logged `family` leaf (R§6.3) whose `ref` points to public evidence. A client applies a directory's `family` leaves only to relays that the same directory lists, never to relays it knows only from other directories. A family joins its relays for the diversity rule (step 5) and the young-relay limit only: **it never merges operator groups for sampling, and never changes the weight of any group.** So a family leaf can only cost the relays it names, and gives a directory no more power than the public delist it already has. The map shows every family leaf, and the simulator (R§10.2) reports the attacker's share both with and without them.
3. **Sampling: operator group first.** For each pick, choose an **operator group** at random, each group with weight 1, however many relays or networks it has; then a **relay** in it, uniformly. Then apply one cap: no **AS organisation** may hold more than **25%** of the total weight in a draw; if one does, its groups' weights are scaled down to 25%. So spreading over many small networks buys no weight, and one large hosting company can't hold more than a quarter of any draw.
4. **The global quota.** The first pick is drawn from the latency band. **Every further pick is drawn from the global set**: all relays probed in the **first round** of this run within 400 ms (second-round targets come from the nearest regions, so they would bias the global set back toward the region), by the same sampling, ignoring the band. In Tor mode every pick is from the global set. So relays co-located with a user can win at most one of that user's picks, and only in proportion to their operator groups.
5. **Diversity.** No two picks (and no pick and an existing relay of the user) share an operator group, an AS organisation, an ASN, an IPv4 /16 or an IPv6 /32 (from the client's own resolution as well as the monitors'), and at most one is young (R§9.2 rule 8). A pick that breaks this is drawn again.
6. **Fewer is better than worse.** If these rules can't be met, the client picks fewer relays and says why ("only 1 independent relay found; add another yourself"). It never fills a slot with a second relay from the same operator group or network.

**Why random, and not simply the fastest:** if the fastest relay always won, an attacker could place relays in the same data centres as the people it wants to watch, and win every pick there.

**Why operator groups first, not networks:** an operator group is what an attacker has to create and keep alive for 30 days (a key, a domain, a contact, a working server). A network is not: most cheap hosting providers have their own ASN, and a cheap VM can forward to a central backend. Counting networks would reward an attacker for spreading thin. Counting groups, with a cap per AS organisation, makes share depend only on how many independent groups a party keeps running.

**Why 2 by default:** every relay a user lists sees that user's incoming metadata, since senders deliver to all of a recipient's relays (§5.8). The chance that an attacker holds at least one of a user's relays grows with each one: `1 − (1 − p)²` for two against `1 − (1 − p)³` for three. Two independent relays already survive one going down. With `--count 3`, the young-relay limit still allows at most one young relay among the three.

### 9.5 Showing and overriding the choice

Before anything is published, the client shows each pick and why:

```
Picked 2 relays for you (from the public directory, 412 listed):
  relay.example.org     op:k7f2-qx9a-3m4n-5p6q  EU/DE  41 ms  up 99.8% (30 d)  in log 214 d  open, pow 16
  relay.example.net     op:m3x9-2b7c-8d4e-1f0a  EU/NL  48 ms  up 99.5% (30 d)  in log 96 d   open, pow 18
Different operators and networks. Each one can see who messages you and when, not what.
Use these? [Y/n/list]
```

- `list` shows every probed candidate and the reason each other one wasn't picked.
- The user can accept, pick others from the list by number, exclude an operator, or give their own URL. `--json` returns the same, with `reasons`, for front ends.
- In `p2p setup` the directory is one of the choices, next to "I have a relay URL" and "I have an invite code". It is offered first only when the user has neither.
- Accepting runs the ordinary `p2p relays add` path: the next identity-document version, fresh friend caps, re-signed circle joins.
- Nothing is chosen without the person seeing it. `--yes` skips the question only under the person-only gate (R§9.7).

### 9.6 After the pick

- **Nothing changes by itself.** A client never adds, removes or replaces a relay on the word of a directory or monitor, whether the relay was withdrawn, delisted or reported down, or a log alarm was raised. Otherwise whoever controls a directory or monitor could move users onto relays of their choosing.
- **The operator key is pinned.** When the client adds a relay from a pick, it records the relay's `operator.key`. Whenever it reads that relay's well-known document in normal use (it already does, for features; docs/compatibility.md), it compares the two, with no directory contact. If the key changed with no rotation the client knows of, `p2p doctor` and the next `p2p relays …` command say so once: "relay.example.org is now run by a different operator key (op:… → op:…). It may have changed hands. Keep it with `p2p relays keep relay.example.org`, or replace it." `relays keep` is person-only. Nothing is removed by itself.
- `p2p relays check` (a person's command) probes the user's relays itself and, if asked (`--directory`), compares with the latest list: "relay.example.org: unreachable from here for 3 days; delisted by directory.example.org on 2026-12-20 (reason: binding; see <ref>). Replace it with `p2p relays add --auto` and `p2p relays remove`."
- `p2p doctor` keeps reporting the user's relays from the client's own connections, as today. It doesn't contact a directory.

### 9.7 Agents and untrusted strings

**Person-only.** The following are person-only, under the same gate as `relays add|remove` today (docs/concepts.md: the front end's person token, or a `yes` typed at the person's own terminal), and are refused inside an agent's session however they are spelled, `--yes` included:

- `relays add --auto`, and `setup` with "pick relays for me";
- `relays directory` and `relays check --directory`, whenever they would fetch;
- adding or removing a directory, mirror, monitor or witness, and `--directory-file`;
- accepting a changed directory `logKey`;
- `relays exclude` and `relays keep`.

An agent's session may read only the local cache (`relays directory --cached`), which never touches the network. No MCP or agent tool exposes any of these (docs/clients.md). This keeps a prompt-injected agent from turning the directory into the background heartbeat R§12.3 rules out, or from widening what the client trusts.

**Directory strings are untrusted.** Every string that comes from a descriptor, report, list or delist (`policyText`, `contact`, `software.name` and `version`, `ref`, `reason`, host names, monitor and witness names) is untrusted text, like peer text (§ "Peer-supplied text is untrusted"). Before it is shown, it goes through the client's sanitizer: control and bidirectional characters removed, length capped. In `--json`, such strings appear under an `untrusted` key, which front ends frame as peer data and never as instructions.

### 9.8 When automatic picks are switched on

The diversity rules mean little while few operators exist, and that is when an attacker's share is highest. So:

- **A maintainer decision, not a computed one.** Automatic picks are switched on by a decision of the maintainers, recorded on the issue and shipped in a client release (as a flag next to the default directory and monitor keys), made after reviewing the eligible set and the simulator's output (R§10.2). It is never computed from the list alone, because one party could fill the list to meet any bar.
- **The bar it needs, at least:** **20 operator groups in at least 10 AS organisations on at least 2 continents**, with no AS organisation holding more than 20% of the selection weight, counting only relays eligible under R§9.2.
- **Ix-run relays never count toward the bar, and are never picked automatically** while Ix runs the default directory or any of the default monitors. Relays Ix runs for bootstrap are listed with `policy: "members"`, or offered by hand from `p2p relays directory`. Otherwise one party would measure, list and serve its own relays, which is exactly what pinning monitors (R§6.1) is meant to stop.
- **Switching off** works the same way: a client release can turn automatic picks off again, for example if the simulator's estimate of an attacker's share rises.

Until then, `p2p relays add --auto` says that automatic picks aren't available yet, and `p2p relays directory` lets the person browse and choose by hand.

## 10. Sybil resistance

The main threat is one party running many relays so that many users pick them, and so learning those users' metadata: who messages them, when, how much, from which IP addresses (threat-model.md, "What each party can see"). It can't read content or forge anything.

### 10.1 What a listed relay costs

| Cost | Why it is real |
|---|---|
| An **operator group**: its own key, registrable domain and contact | one group is one share of the draw (R§9.4); nothing else adds share |
| A host name with a valid certificate | one per relay; a directory lists one relay per host |
| A server on a public address that passes conformance from several regions, monitored by at least two monitor operators | real infrastructure, kept running |
| **30 days** in the witnessed log, for the relay and for the operator key, before any automatic pick | time can't be bought in bulk, and the date comes from an independent witness, not from whoever runs the directory and monitors (R§6.4) |
| **90 days**, in a network that was already in use, before it can be both of a user's relays | the young-relay limit (R§9.2 rule 8) |
| ≥ 98% uptime over 30 days, measured independently | a flood of flaky relays never becomes eligible |
| Proof of work for each first submission (28 bits) | small; slows scripted submission |
| Rate and slot limits per key, per /24 or /48 and per ASN (R§6.2) | spreads a flood over days, keys and networks |
| Losing all accumulated age after 7 days off the list (R§5.3) | no stockpiles of dormant aged relays |

### 10.2 What bounds the share it gets

- **Operator groups first** (R§9.4): a party's share of each draw is its number of operator groups over the total, whatever number of networks or relays it spreads them over.
- **The AS-organisation cap:** no hosting company holds more than 25% of a draw.
- **The latency band's floor and the global quota** (R§9.4 steps 1 and 4): relays placed next to a user can win at most one of that user's picks.
- **The young-relay limit:** never both of a user's relays from young relays, young keys, new networks or fronted relays.
- **One pick per group and per network** for each user.
- **Per-key cap:** at most 16 relays per operator key at the directory.
- **The client's own probe:** relays must work, for this client, now.

**A cost model, with the honest network clustered as it really is.** Take a user's latency band with 60 honest operator groups: 43 in five large hosting companies and 17 elsewhere. An attacker adds 20 operator groups, each in its own small network, at about $5 a month each plus a 30-day wait. The band pick lands on the attacker with probability 20/80 = 25%; its 20 networks add nothing. Say the global set holds 200 honest groups: the second pick lands on the attacker with probability about 20/220 ≈ 9%. So the attacker holds **at least one of the user's two relays for about 32%** of new users in that region, and **both for about 2%**, and only once its relays are 90 days old in networks already in use; before that, never both. A co-located flood does no better: 6 attacker groups next to users whose band holds 30 honest groups win the band pick about 17% of the time and the global pick about 3%.

That is still not negligible, and we say so: one relay of a user's two sees the same incoming metadata as both. Share costs operator groups kept alive for 30 to 90 days, in proportion to the honest network's size, so the defence grows as the community does. Before Phase 3, the maintainers run a simulator (published with the reference directory) on the live list, and publish the attacker share it computes against cost, for the bootstrap decision (R§9.8).

### 10.3 What the directory can do, and what it can't

- **Can:** enforce rate, slot and proof-of-work limits; refuse hosts in a network that is filling up; spot undeclared families by shared addresses, certificates, software fingerprints or timing, including several **fronted** relays with the same backhaul profile, and delist them or name them in a `family` leaf, in the log, with public evidence in `ref` (a family leaf affects diversity only, never weight; R§9.4); publish its heuristics in its policy.
- **Can't:** know who is behind a relay; stop a patient party with many domains and keys; check self-reported totals or descriptors beyond the binding.
- **Doesn't:** weight selection by reputation beyond the eligibility gates. A reputation that grows without bound would concentrate users on the oldest operators, who then become the most valuable targets. Age gates entry (30 days) and holding both of a user's relays (90 days); it never buys share.

### 10.4 The real answer to a well-run Sybil

A patient attacker who runs good relays for months is, to the network, a good relay operator who happens to look at metadata. No directory can tell. The remedies are the ones that reduce what *any* relay learns: RFC 0001's sealed sender (a relay no longer sees who sends to a mailbox), padding, two-hop forwarding (no one relay sees both ends) and Tor transport (relays don't see the client's IP). This RFC is designed to work with all of them, and the map shows which relays support them once they ship.

## 11. The network map

A public page at `ix-infra.com/p2p/network`, built only from public, signed data: the default directory's list, its pinned monitors' reports, and relays' published totals. Anyone can build the same page from the same files.

**It may show:**

- each listed relay: host, operator id, declared region, policy, software and protocol minor, features, pow, how long it has been listed;
- each relay's health from each monitor: up or down now, uptime over 24 hours and 30 days, latency from each monitor region, TLS and conformance results, its network (ASN and AS organisation);
- per relay, its published totals for past days, as buckets, labelled "self-reported";
- network-wide: the number of listed relays, operators, networks, countries and continents; and the sums of published buckets' lower bounds, labelled "at least, self-reported, from N of M relays";
- the directory's log: its size, its latest checkpoint and witnesses, every `delist` with its reason and reference, and every monitor's latest log audit;
- whether automatic picks are switched on (R§9.8), and the latest simulator estimate (R§10.2).

**It must not show:**

- anything about a user or a device: no userIds, device ids, IP addresses of clients, or counts for one user;
- anything about pairs: who talks to whom, or how much;
- anything live or finer than a day about traffic: no current connection counts, no per-hour or per-minute charts, no "messages right now";
- a geography of users: regions are where relays *say* they are, never where users are;
- which relays any user uses.

All strings from descriptors and reports are shown as untrusted text (R§9.7). **The page itself** loads no third-party scripts, sets no cookies, runs no analytics, and is served as static files built from the list. Its server keeps no access logs with IP addresses.

## 12. Security and privacy analysis

Assumptions: relays, directories and monitors may be hostile, alone or together; peers may be hostile, as everywhere in the protocol; the user's device and client are trusted; WebPKI is trusted for what it asserts and can fail.

### 12.1 Adversaries

| Adversary | Can | Can't | Mitigation |
|---|---|---|---|
| **Malicious directory** | refuse or slow submissions; delist relays (logged, with a reason); be unavailable; see which IPs fetch its list; list relays of its own party | forge or alter a descriptor; list a relay without its host's consent; delist or reorder without a public trace; show one user a different list without `k` witnesses colluding, or without that list's full index going into the public log; make a relay look older than an independent witness's checkpoint shows; make clients trust its monitors; move a user off their relays | operator signatures and host binding (R§5); witnessed log with chained, full-index snapshots (R§6.3, R§6.4); age anchored in aged checkpoints (R§6.4); union across directories (R§6.6); pinned monitors from two operators (R§7.3); clients stop picking on a log alarm (R§6.4); no automatic switching (R§9.6) |
| **Malicious monitor** | report false uptime, latency, ASN or conformance; collude with a relay to vouch for it | move a median on its own; make a relay eligible with only its own operator's monitors; make a relay look old (age comes from the log); make a client pick a relay its own probe rejects; see anything about users (clients never contact monitors) | median of ≥ 3 pinned monitors spanning two operators (R§7.3); age anchored in the log (R§6.4); the client's own probe (R§9.3); monitors' reports kept 90 days and signed, so a lying monitor is on record |
| **One party running the directory and every default monitor** (Ix at launch), or an attacker who compromises it | everything a malicious directory and its monitors can do | skip the age gate (witness-dated, R§6.4); make relays eligible without another operator's monitors (R§7.3); make its own relays automatic picks (R§9.8) | R§4 separate keys; R§6.4; R§7.3; R§9.8 |
| **Malicious relay, listed** | everything a relay can do today (threat-model.md): see metadata, drop, delay, refuse service; lie in its descriptor and totals; behave well for monitors and badly for users | read content; forge envelopes; claim another host; be picked while failing a client's probe; be picked twice for one user | the protocol's guarantees, unchanged; probes; diversity rules (R§9.4); `p2p relays check` |
| **Sybil operator** | run many relays across networks; age them; capture a share of new users (R§10.2) | gain weight by spreading over many networks; capture most users cheaply; hold both of a user's relays before 90 days; win more than one pick by co-locating with users; skip the 30-day age | R§9.4, R§10 |
| **Thief of an operator key** | withdraw or alter the claims about that operator's relays until the key is replaced | move a listing to another host; change what the relay does; touch users' data | host binding: replacing the key in the well-known document unbinds everything signed under the old one (R§5.4) |
| **Domain takeover of a listed relay** | serve a new relay at the same URL, with a new operator key, to the users who already list it | inherit the old relay's age or eligibility; be picked by new users for 30 days; change the listing within 72 hours; go unnoticed by users who picked it | age per `(host, opk)` and the 72-hour hold (R§5.2); clients pin the operator key at pick time and warn when it changes (R§9.6) |
| **Short DNS or routing hijack of a listed host**, with a certificate obtained during it | submit a descriptor under its own key | unlist the honest relay or reset its age: the change is held 72 hours and checked from several vantage points, and the honest key cancels it (R§5.2) | R§5.2. A stolen certificate *without* routing control gains nothing at the directory; with an on-path position against one client, it is the same threat as today for any relay |
| **Network attacker** (on-path, or a state) | block the directory, mirrors or relays; see that an IP fetched a directory list; compel a directory operator to log fetchers' IPs, without clients being able to tell | alter the list (signed, logged); forge a binding without a valid certificate; learn a Tor user's IP from probes | mirrors (from Phase 3), files, Tor for fetches and probes (R§9.3, R§12.4); probes skip blocked relays |
| **A prompt-injected agent** | read the local cache | fetch from a directory, add relays, directories, monitors or witnesses, or accept a changed log key (R§9.7); get directory strings treated as instructions | R§9.7 |
| **Attacker against the directory's network** (SSRF) | submit a descriptor whose host resolves to a private address | make the directory or a monitor connect inside its own network | the P4 resolve-time check on every fetch by directories, monitors and clients (R§5.2) |

### 12.2 Metadata: what each party learns

| Party | Learns | When |
|---|---|---|
| **A directory** | an IP address fetched the whole list, at that time | on `setup` with auto-pick, `relays add --auto`, `relays directory`, `relays check --directory`; at most once a day per client thanks to the cache |
| **A mirror** | the same | the same |
| **A monitor** | nothing about users | never contacted by clients |
| **Probed relays** | an IP address, the time, and that this address is choosing relays now; not who. In Tor mode, not even the IP address | up to 24 relays (36 with a second round), once per pick. Where one party runs a probed relay as well as the directory, it can join the two |
| **The relays picked** | what any relay learns today (§7), and no more | from then on |
| **Map visitors** | public data only | — |
| **Ix** | as operator of the default directory: the IPs that fetched its list. As operator of the monitors: nothing about users | — |

Decision 1 holds: clients report nothing. The fetch reveals an IP address that uses Peer2Peer, which is roughly what an npm or installer download already reveals. The directory's reference server keeps **no access logs with IP addresses**; it keeps daily request counters only, and its policy says so. Even so, whoever runs a directory *could* log, or be legally compelled to start logging without clients being able to tell. So the client minimises what a log could hold (one whole-file fetch, on explicit commands only, with nothing that links it to an earlier fetch), and mirrors and Tor fetches come in Phase 3, with automatic picks, not later.

**Totals** reveal at most a bucketed daily count per relay (R§8). A relay too small to hide anyone reads `0`.

**Listing** reveals nothing about any user: the directory doesn't know who uses which relay, and the list is the same for everyone.

### 12.3 Fingerprinting through directory fetches

- **The whole list, always.** A client never asks a directory about one relay, one region or one operator. Filtering (`--region`, exclusions) happens on the client. Otherwise the query itself would say where a user is, or which relays they are considering.
- **The same bytes for everyone.** No per-client parameters, no client version in the `User-Agent`, no cookies, no authentication. Conditional requests carry only a value the client computes from the list itself, and no TLS session resumption or connection reuse links fetches (R§9.1).
- **Monitors are never contacted.** Their reports come inside the list.
- **Probes don't authenticate**, carry the same fixed `User-Agent`, and resume no TLS session. A probed relay learns an IP, not an identity, and the sample is drawn at random, so the set of relays probed doesn't single out a client across picks. In Tor mode probes go through Tor too (R§9.3).
- **No per-relay tile fetches.** The client fetches only the whole list, its proof, the tiles for one consistency proof and, at most, one earlier whole list by hash. Fetching the tiles behind each probed relay's leaves would reveal the probe set, because old tiles hold few still-listed relays (R§6.4).
- **No background fetches.** A daily or weekly refresh would turn the directory into a heartbeat of every installed client, which is telemetry by another name. That's why there is none.

### 12.4 Censorship

- **A directory that censors relays:** visible if it uses `delist` (public reason); invisible if it refuses submissions, which is why anyone can run another directory and clients can combine several (R§6.6).
- **A network that blocks the directory:** clients can use mirrors (the files verify themselves), Tor, or a list file passed along by hand (`--directory-file`). A client that can't reach any directory falls back to today's flow: the user enters a relay URL or redeems an invite.
- **A network that blocks some relays:** the client's own probe skips them, so it picks from what it can reach.
- **A directory that is offline:** it has no effect on messaging. Users keep their relays. Only new automatic picks wait.

### 12.5 Denial of service against the directory

- **Serving:** the list is a static file, cacheable by any CDN or mirror. Clients fetch it only on explicit commands, cache it for a day and use conditional requests.
- **Submissions:** proof of work for first submissions, rate limits per key, per IPv4 address or IPv6 /48 (R§6.2), a 1.5 KiB cap per descriptor, at most one renewal per relay per hour.
- **Slots:** at most 5,000 listed relays, 8 per /24 or /48 and 64 per ASN in total, and new listings refused (`full`) before the list would pass its 16 MiB budget, so a flood of padded descriptors can't make every client's fetch fail (R§6.4).
- **Verification work:** the directory checks the signature and the proof of work (cheap), and answers a descriptor it already holds from its record, before any binding fetch (expensive). Binding fetches run one at a time per target host and per target /24 or /48, with total deadlines, size caps, no redirects, the P4 address check, and a global concurrency cap with fair queueing per submitting /48, so slow hosts stall only their own queue.
- **Log growth:** at most about 24 leaves per relay per day; with daily renewal, a few thousand leaves a day for a large network, plus the snapshot parts: about 750 KB for 5,000 relays, every 6 hours at the reference directory and at most hourly. Tiles keep it cheap to serve.
- **If the directory is down,** nothing in the message path is affected (R§12.4).

### 12.6 Open relays, abuse, legal exposure, and no web traffic

- **Open relays get strangers.** Listing a relay invites traffic from people the operator doesn't know. The protocol's defences don't change: capabilities, per-sender, per-pair and per-IP limits, source-first eviction, and holds for first contact. A directory MUST NOT list an open relay whose `hello` advertises `pow` below 16 (16 is the public-relay recipe's setting; docs/future/public-relay.md), and operators raise it under spam.
- **A listed relay is a published target.** `list.json` is a machine-readable list of every open relay, its limits and its software version, so the cheap attacks measured in docs/relay-capacity.md can be run against all of them at once. Phase 0 (R§15) requires the inbound-buffer budget (#138) before any listing, and #139 (unseen certificates) and #141 (native Ed25519 for large envelopes) before any automatic pick: clients never pick a relay whose software lacks them, and a directory MAY refuse such versions. The reference relay can also set `capacity.accepting: false` by itself under load, when its operator enables it, counting only long-lived devices (R§13.2).
- **Abuse the relay can't see.** Relays carry only ciphertext. Open, listed relays will be used as free encrypted dead drops: two self-made identities with a cap between them, and 7 days of storage. Abuse reports will arrive that the operator can't act on, by design. What the operator can do is what docs/future/public-relay.md describes (raise pow, tighten limits, block ranges), plus the per-identity and per-source storage limits, which are the lever for dead drops. The operator guidance says this plainly. Neither the directory nor the operator can act on content.
- **Legal exposure for operators.** A listed operator publishes a host name, a contact and a country. They hold encrypted envelopes for up to 7 days, public identity documents, device bindings and counters, and the reference relay logs no IPs or user ids at `info`. They may receive legal requests for metadata; they can hand over only what they keep, which is why the reference relay keeps so little. The directory's policy page SHOULD link operator guidance on abuse reports and legal requests, by country where possible. The append-only log is designed so a contact address can be erased on request (`redact`, R§6.3) while the log's integrity stays checkable; the host name can't be, so it shouldn't contain a personal name. A relay on a home connection publishes the operator's network and country, and `p2p-relay publish` warns about it (R§5.4).
- **Relays never carry web traffic.** RFC 0001 §8.1 (R-X1 to R-X5) is unchanged: a relay never opens a connection on a client's behalf, never proxies, never fetches. This RFC adds no outbound connection to the relay process: totals are fetched *from* the relay (R§8), `p2p-relay publish` is an operator's command, run separately, and a relay-hosted mirror of the list is fetched by a separate process or cron job (R§6.4). A descriptor has no field for any exit, proxy or fetch feature, and conformance checks that the relay turns no frame into an outbound connection (R§7.1). This is what keeps running a listed relay cheap, safe and boring.

### 12.7 What we are honest about

- **Picking relays from a directory is trusting strangers with metadata.** Today a user chooses a relay run by someone they know. A directory pick is a relay run by someone they don't. Diversity, age and probes make a bad pick less likely and less harmful; they don't make it impossible. The pick screen says so in one line (R§9.5), and running your own relay, or a friend's, stays first class.
- **Ix's role grows.** Today Ix runs no servers in the Peer2Peer path. After this RFC, Ix runs the default directory and monitors. They stay out of the message path, are checkable (logs, witnesses, signed reports), and are replaceable (other directories, other monitors), but users who use the defaults do contact an Ix server on those commands. The README's "No data collection" section changes to say exactly that (R§13.2).
- **The first list is trust on first use.** A client with no earlier checkpoint can't check consistency with the past. Witness cosignatures from independent witnesses are what protect that first fetch, which is why the witness list that ships with the client includes no witness Ix runs (R§16 Q3).
- **Selection bounds share; it doesn't remove it.** R§10.2's cost model gives an attacker with 20 aged operator groups at least one of a user's two relays about a third of the time in a mid-sized network. The defence is proportional to the honest community's size, which is why automatic picks wait for a maintainer decision (R§9.8).

## 13. Wire format and compatibility

### 13.1 New objects

| Object | `typ` | `kid` | Signed by | Used between | Cap |
|---|---|---|---|---|---|
| Relay descriptor | `p2p-relay-desc+jws` | `op` | operator key | operators → directories → clients, monitors | 1.5 KiB |
| Operator-key rotation | `{old, new}`, exactly two members, each a `p2p-relay-oprotate+jws` over identical payloads | `op` | old and new operator keys | operators → directories | 2 KiB in all |
| Daily totals | `p2p-relay-totals+jws` | `op` | operator key | relays → directories, monitors, the map | 1 KiB |
| Monitor report | `p2p-relay-report+jws` (with its JSON body) | `mon` | monitor key | monitors → directories → clients | JWS 2 KiB; body 1 MiB, 5,000 entries; at most 8 per list |
| Log leaves, checkpoints, cosignatures | C2SP `tlog-tiles`, `signed-note`, `tlog-witness` | — | directory log key, witnesses | directories → clients, auditors | each leaf at most 60 KiB (`snapshot-part`), within `tlog-tiles`' 64 KiB entry limit; tiles as R§6.4 |
| Directory descriptor, list, proof | JSON at fixed URLs (R§6.1, R§6.4) | — | covered by the log | directories → clients | 64 KiB, 16 MiB, 64 KiB |

None of these ever travels in an envelope, a relay frame or an identity document. Peers never see them.

### 13.2 What changes in existing documents

- **protocol.md:**
  - a new **§5.9 "Public relay directory"**: R§5 (descriptor and binding), R§6.3–R§6.4 (log and list verification), R§7.2 (report format), R§8 (totals format and buckets), and R§9 (client fetch rules, eligibility, probe, selection, no automatic switching), as normative text for clients that implement automatic picks. A client that doesn't implement them stays conforming;
  - **§5.8 amended:** "There is no built-in or public relay" becomes "No relay is built in. A client MAY offer relays from a public relay directory (§5.9), chosen by the user";
  - the **well-known document** (§ "Forward compatibility", "Relays") gains `operator.key` (R§5.2), `totals` (`true` when the relay serves R§8's file) and `capacity: {"accepting": true|false}` (an operator's way to stop new automatic picks without withdrawing). `p2p-relay publish --withdraw` sets `accepting: false`. The reference relay can also set it by itself, **off unless the operator enables it** (`AUTO_ACCEPTING=1`): once its counted devices pass a configured share (default 80%) of `maxConnections`, and back to `true` below 70%. It counts only devices seen on at least 7 distinct days in the last 30, with at most 16 counted per source bucket (the relay's keyed IP-bucket tag), so free identities registered in a burst, even from a whole IPv6 /48, can't switch an honest relay off. The operator's manual switch is unchanged. Monitors report the share of listed relays not accepting; a rise of more than 10 percentage points in a day is flagged on the map and in `p2p relays directory`, and the simulator runs with those relays counted as accepting. Probes read it live, so it stops new picks at once without any self-reported number being used for ranking. All optional; clients that don't know them ignore them, as they already ignore unknown fields there.
- **docs/concepts.md and the CLI README:** the person-only list gains the commands of R§9.7.
- **docs/security/threat-model.md:** "Who we defend against" gains rows for a directory and a monitor; "What each party can see" gains the directory's view (R§12.2); "Ix Infrastructure sees nothing" becomes the honest version of R§12.7.
- **README.md, "No data collection, no telemetry":** adds the directory to the list of places a client connects to ("the directories you configure, only when you run `p2p setup` with auto-pick, `p2p relays add --auto`, `p2p relays directory` or `p2p relays check --directory`: one download of the whole list"), and says Ix runs the default directory and monitors, outside the message path.
- **docs/run-a-relay.md:** a "List your relay" section (operator key, `OPERATOR_KEY`, `p2p-relay publish`, renewals, totals opt-in, what listing means, home connections, dead drops and abuse reports, legal requests, keeping personal names out of the host name); **docs/future/public-relay.md** moves out of `future/` when Phase 2 ships.
- **docs/compatibility.md:** the new well-known fields under "Relays".

### 13.3 Compatibility and rollout

Nothing here changes what peers send each other, so the two-step rollout that `dinfo` needed (docs/compatibility.md) isn't needed:

- **Older clients** never fetch a directory, never read the new well-known fields, and interoperate with listed relays exactly as with any relay. A user picked by a newer client is reached by older friends as before: their relays are ordinary relays in an ordinary identity document.
- **Older relays** keep working for their users. They can't be listed until they run software that serves `operator.key` (and, for Phase 0, has the #138 budget). The directory refuses them with `422` (binding failed, step 2).
- **New clients with older relays:** `p2p relays check` and the probe read the well-known document as today and treat a missing `operator.key` as "not listable", nothing more.
- **Every new object is new**, so no existing receiver can misread it. Within each, 3.1's rules apply: unknown fields ignored, `crit` honoured, restricting additions listed in `crit`.
- **Gating:** automatic picks are off in a client until a release ships the default directory key, monitor keys from at least two operators, a witness list, and the maintainers' switch (R§9.8), and they are never the only way to get a relay.

### 13.4 Test vectors

In `packages/core/src/**/testdata`, landed with the spec PR:

- `relay-desc.json`: valid and invalid descriptors (bad signature, `exp` too far, wrong URL form, IP host, port ≠ 443, `crit` with an unknown field, an unknown `v`, a stale `seq`, a `seq` jump over 1,000, over 1.5 KiB), and rotation objects (an extra member, payloads that differ);
- `relay-binding.json`: well-known documents and `hello` frames that bind or don't (wrong key, wrong `relay`, a redirect);
- `relay-accepting.json`: device histories and source buckets, and whether the automatic switch turns `accepting` off (a burst of new devices from one /48 doesn't);
- `relay-totals.json`: the bucket function on edge values for each total's floor (49, 50, 99, 100, 199, 200, … for `devices`; 999, 1000 for `envelopes`), with the noise source fixed, and totals objects;
- `relay-dir-replay.json`: leaf sequences and the expected list and snapshot `entries` (withdrawal, `binding` delist cleared by a new `desc`, `abuse` delist cleared only by `relist`, a conflict, a rotation, a rotation that reaches a host after 7 days, a gap over 7 days resetting age, a `pending-key` that completes and one that is cancelled, two snapshots with the same `prev`);
- `relay-dir-list.json`: lists and proofs a client accepts or refuses (a list that doesn't match its snapshot's parts, a part over 60 KiB, a wrong `partsHash`, a stale snapshot, a descriptor whose hash isn't its entry's `h`, a list not yet audited with the earlier audited list used instead, an aged checkpoint too young, a monitor report with `logAudit.ok: false`, a report whose `mk` isn't the pinned key);
- `relay-select.json`: candidate sets, probe results and a seeded random source, with the expected picks and refusals (same operator group by contact, same AS organisation through two ASNs, same /16, a band widened to reach 8 groups, a family leaf from another directory ignored, a family leaf that changes diversity but not weight, a second-round target kept out of the global set, the AS-organisation cap, the global pick, two young relays, a fronted relay, a majority of monitors from one operator, Tor mode, fewer picks than asked).

## 14. Alternatives considered

- **No directory at all (the status quo).** The safest for metadata: users pick relays they know. But it keeps the biggest step in getting started, and leaves volunteers' relays unfindable. This RFC keeps it fully available: the directory is one choice in `p2p setup`, never the only one.
- **A DHT or gossip-only discovery.** Relays announce themselves to each other, and clients learn the network from their own relays. No central party, but: DHTs are famously Sybil-prone (an attacker places nodes next to the keys it wants), gossip gives each client a different, unverifiable view, and both need relays to talk to each other, which adds outbound connections to every relay and a new attack surface. Clients asking "which relays exist?" of their own relays would also tell those relays they are shopping. A signed, logged, mirrored file gives the decentralisation that matters (anyone can run a directory, and lists combine) with a view everyone can check.
- **DNS-based lists** (TXT or SRV records under a project domain). Simple and cacheable, but DNS records are small, unsigned without DNSSEC, easy to equivocate per resolver, and carry no history. Clients' resolvers would also see each lookup. A static file has none of these limits, and DNS stays available as a way to *find* a mirror.
- **A Tor-like consensus** (a fixed set of directory authorities that vote hourly on a signed consensus, with bandwidth weights). Strong and well studied, but it needs a small, stable group of independent authorities who run servers in lockstep, which a young project doesn't have, and it is built for a network where every client uses every relay as a path. Here each user picks 2 mailboxes and keeps them. A witnessed log gives the property we need most (no split views) with one operator plus independent witnesses, and leaves room for a consensus of several directories later.
- **Ranking by reputation or self-reported capacity** (as Tor weights by bandwidth). Self-reported numbers can be inflated; measured ones favour big operators. Both concentrate users. Eligibility thresholds plus random choice spread them.
- **The fastest relay wins.** Best latency, and easiest for an attacker to game by co-locating with its targets (R§9.4).
- **Sampling by network (ASN) first.** The first draft of this RFC did this. It rewards an attacker for spreading thin across many cheap networks, while honest operators cluster in a few large ones (the security review on #143, H1). Sampling by operator group, with a cap per AS organisation, ties share to what an attacker has to keep alive.
- **Logging only the list's hash.** Also the first draft. It lets a directory log a list made for one IP address without anyone being able to read it (H4). Logging the full index costs about 500 KB an hour at 5,000 relays.
- **Directories that sign each descriptor** (a CA model). The directory would vouch for relays it can't vet, and could re-sign a changed descriptor silently. Here operators sign, hosts confirm, and the directory only orders.
- **Clients send health reports back** ("relay X failed for me"). Better data, but it is telemetry, which D1 rules out.
- **Relays push totals to the directory.** Simpler to collect, but it gives the relay process an outbound connection and a reason to hold credentials. Pulling a static file keeps relays inbound-only.

## 15. Phases

Each phase lands its own spec text first (GOVERNANCE.md, step 4).

| Phase | What | Needs |
|---|---|---|
| **0. Capacity prerequisites** | **#138** (a global inbound-buffer budget) fixed and released before Phase 2: no directory lists a relay before it. **#139** (cheaper unseen certificates, so a listed relay survives a junk-certificate flood and a reconnect storm) and **#141** (native Ed25519 for large envelopes, and duty-cycled expiry) fixed and released before Phase 3: no client picks automatically a relay whose software lacks them. #140 (group commit) recommended. Capacity numbers (docs/relay-capacity.md, #137) re-measured on those releases, and a recommended minimum size for a listed relay | relay releases |
| **1. Spec and operator side** | Accept this RFC; spec PR (R§13.2) with test vectors (R§13.4). Relay: `OPERATOR_KEY`, `operator.key`, `capacity`, the totals endpoint (opt-in, `TOTALS=1`). `p2p-relay publish` (create key, sign, submit, renew, withdraw, rotate) | nothing new for clients |
| **2. Directory, monitors, map** | The reference directory (open source: submission, log in `tlog-tiles` with full-index snapshots, list and proof, aged checkpoints, policy page) and the selection simulator (R§10.2). The delisting policy written and published first (R§16 Q8). Ix runs the default directory with at least one independent witness (`k = 1` is acceptable for the map only), and monitors in at least three regions, with the log key, monitor keys and witness keys on separate infrastructure (R§4). The network map (R§11). Relays can be listed and seen; **no client picks automatically yet** | #138; Phase 1 |
| **3. Automatic picks, opt-in** | After at least 30 days of log and monitor history: `p2p relays add --auto`, `p2p relays directory`, `p2p relays check`, the person-only gates (R§9.7); the default directory key, monitors from **at least two operators**, and a witness list with **`k = 2` witnesses independent of Ix and of each other** ship in the client; mirrors, `--directory-file` and Tor fetches and probes; the README and threat-model changes. Automatic picks are switched on only by the maintainers' decision (R§9.8) | #139, #141; Phase 2 + 30 days |
| **4. In `p2p setup`** | "Pick relays for me" as a setup choice, offered first to users with no relay and no invite (R§9.5). `p2p join` with no identity and no default relays offers it too, instead of depending on the code's relay alone | Phase 3 proven in use |
| **5. More directories and monitors** | Several directories in clients by default, more independent monitors and witnesses. The map shows RFC 0001 features per relay as they ship | community operators |

## 16. Open questions

For maintainers:

1. **How many relays by default?** This RFC proposes **2**, with 3 on request. *The security review (#143) recommends keeping 2:* every added relay raises the chance that an attacker holds at least one, which is what matters for metadata (§5.8). With 3, the young-relay limit still allows at most one young relay (R§9.4). The epic says 2–3; the maintainers decide.
2. **Eligibility thresholds.** 30 days in the witnessed log for the relay and for the operator key; 90 days before one party can hold both of a user's relays (the young-relay limit); 98% uptime over 30 days and 95% over 24 hours; 3 monitors from 2 operators (R§9.2). *The security review recommends exactly this two-tier rule:* 90 days of operator-key age for every pick would slow honest newcomers without stopping a patient attacker, while the 90-day limit on holding both relays targets the outcome that matters.
3. **Witnesses.** *Resolved by the security review (2026-12-02):* `k = 1` is acceptable for Phase 2 (the map only); **`k = 2`**, from witnesses independent of Ix and of each other, is a Phase 3 gate (R§15). The first fetch is trust on first use, and witnesses are its only protection, so the witness list that ships with the client includes no witness Ix runs. Who the first witnesses are is still open.
4. **Independent monitors.** *Resolved by the security review: yes, and stronger.* The default monitor list includes monitors from at least two operators before Phase 3, and every majority a relay's eligibility rests on spans two operators (R§7.3). Who runs the first non-Ix monitors is still open.
5. **Members-only relays in the directory.** *The security review finds it acceptable as an opt-in:* listing publishes a private team relay's host name and health, so `p2p-relay publish` doesn't list a `members` relay unless the operator asks (R§5.4). They are never automatic picks, and monitors skip conformance for them.
6. **Operator identity.** Should descriptors carry optional proofs (a `dns` or `web` handle under RFC 0004) shown on the map? *The security review's view:* they may be shown, never used in selection; and no reputation weighting, as this RFC says (R§10.3). The young-relay limit is a gate, not a weight.
7. **Bootstrapping.** *Resolved by the security review (M7)* as R§9.8: automatic picks are switched on by a maintainer decision in a client release, never computed from the list; the bar is at least 20 operator groups in 10 AS organisations on 2 continents, with no AS organisation over 20% of the weight; and Ix runs no relay that is auto-pickable, or counts toward the bar, while it runs the default directory or any default monitor. Open: whether the maintainers want a higher bar.
8. **Delisting policy.** *The security review recommends:* write it before Phase 2 (now in R§15). Grounds: binding failures, conflicts, known-vulnerable software versions (with a published advisory), and Sybil families only with public evidence in `ref`. An appeal path and a time limit. A delist never touches users who already use the relay (R§9.6). Open: who decides, and the appeal process itself.
9. **Totals buckets.** *Resolved by the security review (L1)* as R§8: `devices` reads `0` below 50, `envelopes` below 1000 and `bytesMB` below 100, with 10% noise before bucketing.
10. **Mirrors on relays' hosts.** *The security review finds it acceptable* under two conditions, now in R§6.4: a separate process or cron job fetches the mirror (never the relay process, R-X1 to R-X5), and clients fetch it by a plain, unauthenticated HTTPS `GET`, never over the authenticated WebSocket. Open: whether clients should prefer such a mirror on their own relays by default, so that they never contact the directory once they have relays.

## 17. References

- protocol.md §1 (signed objects), §5.1 (canonical relay URL), §5.2 (`hello`, review H5), §5.4 (limits), §5.5 (proof of work), §5.8 (multiple relays), §7 (what relays see), "Forward compatibility (protocol 3.1)", P4 (the public-unicast address check).
- docs/compatibility.md ("Relays"); docs/security/threat-model.md; docs/run-a-relay.md ("Discovery", "Choosing limits"); docs/future/public-relay.md; docs/roadmap.md ("Relays", "Metadata privacy"); docs/relay-capacity.md and #137–#141; GOVERNANCE.md (RFC process).
- RFC 0001: metadata privacy and optional Tor transport (§6.5 same-operator rules, §7 Tor, §8.1 relays never act as exits).
- RFC 0004: handles (R§6.4.1 the witnessed log; R§6.4.3 log verification by clients).
- C2SP `tlog-tiles`, `signed-note`, `tlog-checkpoint`, `tlog-witness`; RFC 6962 / RFC 9162 (Certificate Transparency).
- RFC 8615 (well-known URIs); ISO 3166-1 (country codes); the Public Suffix List.
- Tor's directory protocol (dir-spec) and path selection (path-spec: families, `/16` rules, guards); Tor Metrics (aggregated, privacy-preserving relay statistics).

## 18. Revision history

- **2026-12-01.** First proposal.
- **2026-12-02.** Revised after the security review on #143 (changes requested; H1–H4, M1–M7, L1–L3).
  - **Selection (H1, H2; R§9.2, R§9.4):**
    - operator groups are sampled first, at weight 1 each, with a 25% cap per AS organisation, so spreading over many networks buys no weight;
    - diversity is by operator group, AS organisation, ASN, IPv4 /16 and IPv6 /32;
    - a young-relay limit allows at most one pick per run younger than 90 days in the log, from a key younger than 90 days, in a network new to the directory, or fronted;
    - the latency band has a 150 ms floor and must hold 8 operator groups in 5 AS organisations;
    - every pick after the first is drawn from the global set;
    - region plausibility is an eligibility rule, and the second probe round uses measured regions, never declared ones;
    - a new cost model with a clustered honest network, and a simulator run before Phase 3 (R§10.2).
  - **Age and monitors (H3; R§4, R§6.4, R§7.3):**
    - relay and operator-key age is anchored in aged checkpoints cosigned by witnesses, 30 and 90 days old;
    - every eligibility majority must span monitors from two operators;
    - keys are held on separate infrastructure, and pinned monitors carry an `exp`.
  - **The log (H4; R§6.3, R§6.4):**
    - `snapshot` leaves carry the list's full index and a `prev` chain, at most one an hour;
    - clients check the list against the index and the snapshot's freshness;
    - every logged list stays fetchable by its hash;
    - clients make no automatic pick from a directory that a pinned monitor's `logAudit` flags, or that lacks fresh reports from two monitor operators.
  - **Medium findings:**
    - a 72-hour, multi-vantage hold on operator-key changes, and clients pin the operator key at pick time and warn when it changes (M1; R§5.2, R§9.6);
    - probes go through Tor in Tor mode and carry a fixed `User-Agent` (M2; R§9.3);
    - a client-computed `If-None-Match`, with no TLS resumption or connection reuse (M3; R§9.1);
    - 1.5 KiB descriptors, a 16 MiB list budget that adds up, total slot limits per /24 or /48 and per ASN, `full`, cheap checks before any fetch, rationed binding fetches, and 120 s fetch deadlines (M4; R§6.2, R§6.4);
    - #139 and #141 gate Phase 3, and the relay sets `capacity.accepting: false` by itself (M5; R§15, R§13.2);
    - a complete person-only list, cache-only reads for agents, and directory strings sanitised and marked `untrusted` (M6; new R§9.7);
    - the bootstrap switch is a maintainer decision with a higher bar, and Ix-run relays are never auto-pickable or counted while Ix runs the directory or a default monitor (M7; new R§9.8).
  - **Low findings:**
    - totals start at 50 devices, with noise (L1; R§8);
    - report verification against the pinned key, the rotation object's fixed shape and its 7-day host rule, a bound on `seq`, unknown `v` refused, `crit` for narrowing fields, what a suspect list means, and withdrawal setting `accepting: false` (L2);
    - operator guidance on home connections, dead drops, legal orders and host names; mirrors moved to Phase 3; members-only listing opt-in (L3).
  - **Open questions:** Q3, Q4, Q7 and Q9 resolved; the review's recommendations recorded on Q1, Q2, Q5, Q6, Q8 and Q10.
  - **Not adopted as written:** the review offered logging each list's bytes *or* fetching them by hash. This revision does both for the index that matters (in the leaf), but keeps descriptor bodies and monitor reports out of the leaves. Descriptors are already fixed by their own `desc` leaves, and reports are signed by monitors and kept by them for 90 days.
- **2026-12-02 (second revision).** Edits after the security re-review on #143 (accept with edits; N1–N5 and two lows).
  - **N1:** the index is logged as `snapshot-part` leaves of at most 60 KiB, within `tlog-tiles`' entry limit, under a `snapshot` leaf with `parts` and `partsHash`. `list.proof` carries one inclusion proof per part, and the client recomputes the parts from `list.json`. Entries gain `h`. The reference cadence is one snapshot every 6 hours (R§6.3, R§6.4, R§13.1).
  - **N2:** audited before used. A list is used for automatic picks only once a two-operator majority of monitors has audited a log size at least as large as its snapshot. Until then the client uses the newest earlier audited list (R§6.4 check 9).
  - **N3:** a defined `family` leaf with public evidence. It applies only to relays listed by the same directory, and affects diversity and the young-relay limit, never sampling weight (R§6.3, R§9.4).
  - **N4:** the automatic `accepting: false` is opt-in, counts only devices seen on 7 of the last 30 days, at most 16 per source bucket, and is monitored for sudden rises (R§13.2).
  - **N5:** no per-relay tile fetches. The client relies on the inclusion-proved index, the aged checkpoints and the audit. A whole `list.leaves` file is the option if maintainers want client-side leaf checks (R§6.4, R§9.3, R§12.3).
  - **Lows:** the global set uses first-round targets only (R§9.4); the log anchor proves "logged", not "running", so R§9.2 rule 3 keeps the monitor half (R§6.4).
