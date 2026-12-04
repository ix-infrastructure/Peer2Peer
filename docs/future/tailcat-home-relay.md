# Reaching a home relay through tailcat (design note)

> **Status: design note, not built.** This follows the tailcat audit on [#29](https://github.com/ix-infrastructure/Peer2Peer/issues/29). It covers item 1 of that issue only: reaching a relay that runs at home, with no domain, TLS certificate, open port or paid service. Item 2 (a direct path between two online devices) changes the wire protocol and needs its own RFC. Nothing here changes the protocol, and nothing here is a public relay.

## The problem

Clients only ever dial out, so a device at home needs no open port. A **relay** at home is the hard part. Today it must be reachable at a `wss://` URL, which means one of:
- a domain, a TLS certificate and a forwarded port;
- a Cloudflare Tunnel (needs a Cloudflare account and a domain on it);
- a Tailscale tailnet (every member needs a Tailscale account).

[tailcat](https://github.com/tailscale/tailcat) (BSD-3) connects two machines over WireGuard, with NAT traversal and no account. A server gets a short address (`tc…`); a client that holds the address connects to it. Traffic goes direct when NAT allows, and through a DERP relay when it doesn't.

## Shape

```
 member device                                   home (Pi, NAS, old laptop)
 ┌───────────────────────┐                       ┌─────────────────────────────────┐
 │ p2p ──ws──▶ p2p-tunnel│══ WireGuard (direct ══▶│ p2p-tunnel ──ws──▶ relay :8080  │
 │      127.0.0.1:<rand> │   or via DERP) ═══════│  (server mode)    127.0.0.1 only │
 └───────────────────────┘                       └─────────────────────────────────┘
                         ╲                      ╱
                          ╲── DERP + STUN ─────╱   sees keys, IPs, timing, volume; never content
```

- **`p2p-tunnel`** is a small Go program built on the tailcat library, pinned to a tag and built with tailcat's `build-tags.txt` trims. It has two modes and does nothing else: no SSH, exec, file serving, subnet routing, UDP, or forwarding to other hosts.
- **Server mode** runs next to the relay. It holds a persistent key, accepts tunnel connections on one port, and reverse-proxies WebSocket upgrades to the relay on `127.0.0.1`.
- **Client mode** is spawned by `p2p` when a relay URL is a tailcat one. It listens on a random `127.0.0.1` port, and `p2p` connects there with its normal relay protocol.
- **Peer2Peer's own encryption stays the security boundary.** Envelopes are end-to-end encrypted and signed as today. WireGuard is a second layer, and DERP never sees content.

We **don't fork** tailcat (see the audit). The sidecar sets the library's options instead:

| Option | Value | Why |
| --- | --- | --- |
| `Server.Region` | the chosen DERP region (see [DERP](#derp)), embedded in the address | with options A and C, no DERP-map fetch and no contact with Tailscale or `tailcat.dev` |
| `Server.AllowClient` | always set (see [Admission](#admission)) | the library admits everyone when it's nil |
| `Server.PresharedKey` | persistent, never disabled | keeps a DERP operator who sees node keys out of the tunnel |
| `Server.ServedTCPPorts` | the one relay port | defence in depth below the listener |
| `OnTCPForward`, `OnUDP*`, `AllowProxy`, SSH, exec, files | unset | the sidecar is a relay front end, not a general tunnel |
| `Client.Key` | persistent per device and per relay | stable admission, and a key the relay can rate-limit |
| `Client.DERPMapURL` | unset | with A and C the address embeds the region, so the client fetches no map either |

## Naming a tailcat relay

A tailcat address embeds the WireGuard pre-shared key, so **the address is a secret**: anyone holding it can open a tunnel. A relay URL that carries one is written:

```
wss+tc://tc<address>/v3
```

- It goes wherever relay URLs go today, including invite codes and circle relay lists. Invite codes are already secrets, and circle relay lists go only to members.
- Every place that **prints** a relay URL (`p2p doctor`, `p2p status`, logs, errors, the TUI, the mod's notices, bug-report bundles) shows `wss+tc://tc…<last 6>`. The full address never reaches a model's context, a log line or a crash report. A single redaction helper in core does this, with a test that greps every output path, as for invite codes.
- The relay's own `RELAY_URL` (what clients bind their authentication to) is this URL, so a certificate for one relay can't be replayed against another.
- **Rotating the address** (`p2p-tunnel rotate`) issues a new key and PSK. Members get the new URL through the circle's relay list. The old one stops working at once.

## Admission

There are two gates, and the second is unchanged.

1. **Tunnel admission (the sidecar).** Holding the address is the capability: without the PSK the WireGuard handshake fails. `AllowClient` adds bounds, because a leaked address otherwise admits any number of keys:
   - keys seen before (stored, 0600) are admitted;
   - new keys are admitted at a small rate (default 10 an hour, burst 20), with remembered negative answers, since rejected clients retry every second;
   - a hard cap on connected keys, no higher than the relay's own connection cap;
   - `p2p-tunnel block <key>` calls `DisconnectClient` and denies the key from then on.
2. **Relay admission (as today).** Members-only mode (`RELAY_ALLOW`, `RELAY_ALLOW_FILE`, `RELAY_ALLOW_CIRCLE`) checks the device's identity signature after the tunnel is up. **A home relay behind tailcat should always be members-only**, and the installer makes that the default for this mode.

**Why not put members' identity keys in `AllowClient` directly?** Two reasons:
- The tunnel key would have to be derived from the identity key. DERP sees node keys in the clear, so the operator could then link tunnel traffic to Peer2Peer identities. That undoes part of RFC 0001's metadata work.
- A device must be admitted to the tunnel before it can prove anything to the relay.

A stricter mode, with per-relay tunnel keys bound to identities by a signed statement carried in the invite, is listed under [Open questions](#open-questions).

## Per-client limits through a tunnel

Through the sidecar, every client reaches the relay from `127.0.0.1`. So the relay's per-IP limits (connections, auth attempts, proof-of-work, flood caps) would all pool into one bucket, and one member could starve the rest. The sidecar therefore:
- is a WebSocket-aware reverse proxy, not a byte pipe;
- sets `X-Forwarded-For` to a stable synthetic address per tunnel key: a fixed private (ULA) prefix plus a 64-bit hash of the key, so each key gets its own /64. The relay already treats a /64 as one client;
- runs with the relay's `TRUST_PROXY=1`. The relay listens on `127.0.0.1` only, so nobody else can forge the header.

Keys are cheap to make, so these per-key limits are only as strong as the admission rate above. That's the reason the new-key rate limit is not optional.

## DERP

DERP is how a tunnel starts and the fallback when NAT traversal fails. A DERP server needs a public IP, TCP 443 with TLS, and UDP 3478 for STUN. Its operator sees node keys, IP addresses, timing and volume, never content. The options:

| | Who runs it | Cost to members | Trade-off |
| --- | --- | --- | --- |
| **A. A DERP server run by the project** | us, on a small VM | free | one operator for every home relay sees their metadata; we take on uptime and abuse handling; it must carry only tunnels for Peer2Peer relays (it would need an admission check of its own; derper's client verification expects a Tailscale control plane) |
| **B. Tailscale's public DERP servers** | Tailscale | free, no account | rate-limited; a third party sees the metadata; the address embeds region IDs, so the client fetches the DERP map from `tailcat.dev` once |
| **C. Your own derper** | the relay operator or a friend | a cheap VM | best privacy; needs exactly the public IP and certificate the home user was avoiding, but only one per group of relays |

**Recommendation:** ship **B** as the default for a first release, because it needs no infrastructure and the content stays private. Document **C**. Decide **A** separately, since running it is a cloud cost and an operational commitment. The installer says which DERP a relay uses and what that operator can see, as it does today for relay metadata.

## Packaging

- **Builds:** `p2p-tunnel` is built in the release workflow for linux-amd64, linux-arm64, linux-armv7, darwin-arm64, darwin-amd64 and windows-amd64, with `-trimpath`, a pinned Go toolchain, and `CGO_ENABLED=0`. Each binary is attached to the GitHub release with an entry in `SHA256SUMS` and build provenance. Builds should be reproducible: a CI job rebuilds and compares hashes.
- **Relay hosts:** `install-relay.sh --tunnel` (and `.ps1 -Tunnel`) downloads the pinned binary, checks it against a hash pinned in the installer (as `RELAY_SOURCE_SHA256` works today), and runs it as its own service:
  - with Docker: a second container on the relay's network, read-only, `cap_drop: ALL`, non-root;
  - without Docker: a separate unprivileged account.
- **Clients:** `p2p` fetches the binary only on first use of a `wss+tc://` URL, checks the hash pinned in the CLI release, and stores it next to the CLI's data. No relay is ever asked which binary to run.
- **Dependencies:** tailcat links about 41 modules, and its `tailscale.com` dependency moves about every two weeks. We bump on our own schedule, and every bump gets a security review, as npm dependency bumps do. CodeQL and `govulncheck` run on the Go module in CI.
- **Size:** about 18–20 MB per binary. It's optional, so clients that never use a tailcat relay never download it.

## Failure modes

- **The tunnel is down:** `p2p` reports the relay unreachable, as for any relay, and uses the circle's other relays. Mail waits on the relay as today.
- **The address leaked:** rotate it. Admission bounds and members-only mode limit what a holder can do in the meantime.
- **The DERP server is down:** tunnels that already went direct keep working. New tunnels fail until it's back. An address names one region today, so there is no failover between regions yet.
- **A tailcat release breaks the wire format:** both ends use the same pinned version from one Peer2Peer release. The cross-version matrix gains a tunnel case before this ships.

## Steps

1. **This note.** Review, then decide the DERP default (A, B or C) on #29.
2. **A prototype on a branch.** Build `p2p-tunnel` server and client modes, connect a relay through it, and run the relay's adversarial suite through the tunnel. No release.
3. **Core support.** Parse `wss+tc://` URLs, add the redaction helper, spawn the client, and add the per-key `X-Forwarded-For`. Each lands as its own reviewed PR.
4. **Installer and release workflow:** `--tunnel`, binaries, hashes, provenance.
5. **Docs:** "Run a relay at home with no domain", including what each DERP operator sees.

## Open questions

- **A strict mode:** per-relay tunnel keys, bound to identities by a statement the inviter signs into the invite, so `AllowClient` admits only members. It costs invite size and a binding format, and it would need RFC-level review.
- **Hybrid post-quantum handshake** (`Server.Hybrid`): it's experimental in tailcat today. Revisit when it's stable.
- **More than one DERP region in an address,** for failover. tailcat allows only one today.
- **Mobile clients:** the sidecar model assumes a desktop OS that can spawn a process.
