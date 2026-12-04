# Reaching a home relay through tailcat (design note)

> **Status: design note, not built.** This follows the tailcat audit on [#29](https://github.com/ix-infrastructure/Peer2Peer/issues/29). It covers item 1 of that issue only: reaching a relay that runs at home, with no domain, TLS certificate, open port or paid service. Item 2 (a direct path between two online devices) needs its own RFC. This item also touches the protocol, in one place: a new relay URL scheme (see [Compatibility](#compatibility)). Nothing here is a public relay.

## The problem

Clients only ever dial out, so a device at home needs no open port. A **relay** at home is the hard part. Today it must be reachable at a `wss://` URL, which means one of:
- a domain, a TLS certificate and a forwarded port;
- a Cloudflare Tunnel (needs a Cloudflare account and a domain on it);
- a Tailscale tailnet (every member needs a Tailscale account).

[tailcat](https://github.com/tailscale/tailcat) (BSD-3) connects two machines over WireGuard, with NAT traversal and no account. A server gets a short address (`tc…`); a client that holds the address connects to it. Traffic goes direct when NAT allows, and through a DERP relay when it doesn't.

## Shape

```
 member device                                   home (Pi, NAS, old laptop)
 ┌───────────────────────┐                       ┌──────────────────────────────────────┐
 │ p2p ──▶ p2p-tunnel    │══ WireGuard (direct ══▶│ p2p-tunnel ──ws──▶ relay              │
 │   (per-user socket)   │   or via DERP) ═══════│   one network namespace, 127.0.0.1    │
 └───────────────────────┘                       └──────────────────────────────────────┘
                         ╲                      ╱
                          ╲── DERP + STUN ─────╱   sees node keys, IPs, timing, volume; never content
```

- **`p2p-tunnel`** is a small Go program built on the tailcat library, pinned to a tag and built with tailcat's `build-tags.txt` trims. It has two modes and does nothing else: no SSH, exec, file serving, subnet routing, UDP, or forwarding to other hosts.
- **Server mode** runs next to the relay. It holds a persistent key, accepts tunnel connections on one port, and reverse-proxies WebSocket upgrades to the relay.
- **Client mode** is spawned by `p2p` when a relay is a tailcat one, and `p2p` speaks its normal relay protocol through it.
- **Peer2Peer's own encryption stays the security boundary.** Envelopes are end-to-end encrypted and signed as today. WireGuard is a second layer, and DERP never sees content.

We **don't fork** tailcat (see the audit). The sidecar sets the library's options instead:

| Option | Value | Why |
| --- | --- | --- |
| `Server.Key`, `Server.PresharedKey` | persistent, loaded from a 0600 file; the pre-shared key is never disabled | when zero, tailcat makes a new ephemeral key at each start and the address silently changes; the pre-shared key keeps a DERP operator who sees node keys out of the tunnel |
| `Server.Region` | a pinned DERP region struct (see [DERP](#derp)) | no DERP-map fetch or latency probe at start, so nothing contacts `tailcat.dev`. tailcat embeds the full region in the address either way |
| `Server.AllowClient` | always set (see [Admission](#admission)) | the library admits everyone when it's nil |
| `Server.ServedTCPPorts` | the one relay port | defence in depth below the listener |
| `OnTCPForward`, `OnUDP*`, `AllowProxy`, SSH, exec, files | unset | the sidecar is a relay front end, not a general tunnel |
| `Server.Logf`, `Client.Logf` | set to a logger that redacts addresses | the default is `log.Printf`, and debug paths can print the address |
| environment | `TS_*` variables scrubbed before the library starts | `TS_DEBUG_ADDR` and similar debug knobs print the whole address, pre-shared key included |
| `Client.Key` | persistent per device and per relay | stable admission, and a key the relay side can rate-limit |

## Naming a tailcat relay

A tailcat address embeds the WireGuard pre-shared key, so **the address is a secret**: anyone holding it can open a tunnel. The relay's **name** and its **address** are therefore kept apart.

- **The name** is what `RELAY_URL` is set to: `wss+tc://<relay-id>/v3`, where the relay ID is 26 random base32 characters (lowercase, 130 bits), made once at install. It isn't derived from any tunnel key, so it survives rotation and doesn't tell a DERP operator which node key belongs to this relay. It's not secret. The canonical form is defined explicitly, not left to URL parsing: WHATWG treats `wss+tc:` hosts as opaque, so they aren't lowercased or normalized. Canonicalization lowercases the ID, refuses a port, userinfo, query or fragment, and requires the path `/v3`. The relay publishes its URL in its startup log, `/.well-known/p2p-relay.json`, the pre-auth `hello` frame, and the `relays` list inside every capability. Auth signatures bind to it as they do today, so a certificate for one relay can't be replayed against another.
- **The address** (`tc…`) travels only in invite codes, which are already secrets, and in a member-only, end-to-end-encrypted circle message that maps a name to its address. Each client stores it in its secret store (the keychain where there is one), keyed by the name. It never appears in a relay URL, a capability, a log line, an error, `p2p doctor`/`status` output, the TUI, the mod's notices or a bug-report bundle. A test checks every output path, as for invite codes.
- **Display** shows the name, which already carries no secret. No part of the address is ever shown, because a suffix of it can contain pre-shared-key bytes.

### Rotating the address

`p2p-tunnel rotate` makes a new key and pre-shared key, so the address changes. The relay's **name stays the same**, so auth signatures, identity documents and capabilities that list it keep working, and clients on either address sign against the same `RELAY_URL`. Rotation is for a leaked address, including an invite that leaked unused: invites expire, but the address inside them doesn't. It only helps after the leaker is gone:
- **Remove the member first.** A member who leaked the address gets the new one too, otherwise.
- **Keep an overlap window** (default 72 hours) where the sidecar serves both addresses. The old address then admits only keys already proven (see below) and no new ones. Members who are offline during the window, and circles where this is the only relay, need the new address through another relay or a fresh invite. `rotate` says so when it runs.

## Admission

There are two gates, and the second is unchanged.

**1. Tunnel admission (the sidecar).** Holding the address is what lets a client complete the WireGuard handshake. But tailcat asks `AllowClient` earlier: when an unauthenticated announcement arrives over DERP, before any handshake. Sending one needs only the server's public node key, which the DERP operator sees. So admission can't be trusted as proof of anything, and the sidecar treats admitted keys in two tiers:
- **Proven keys:** a key becomes proven only when the relay tells the sidecar that a connection from that key authenticated as an allowed member. The signal carries a hash of the member's identity. Proven keys are stored (0600) with that hash and admitted at once. They're capped per identity (default 4: a member's devices), so one member can't mint unlimited per-key buckets. They're revoked when that identity leaves the allow-list (the relay already re-reads it), and expire after 30 days without a successful auth.
- **Announced keys:** anyone who knows the server's public node key can announce, without the pre-shared key. These are admitted into a small, cheap slice (default 16) with a short TTL (default 30 s), then dropped with `DisconnectClient` unless a TCP connection arrives. Negative answers are remembered, since rejected clients retry every second. Announcing alone never spends the onboarding budget below.
- **Unproven keys:** a key that has opened a TCP connection through the tunnel has completed the WireGuard handshake, so it holds the pre-shared key. Only then is it charged against the onboarding rate (default 10 an hour, burst 20). It has a TTL to finish relay auth that scales with the relay's `POW_BITS` (default 60 s at 0 bits, up to 10 minutes), and is dropped if it doesn't.
- **Capacity:** the connected-key cap is no higher than the relay's own connection cap, and most of it is reserved for proven keys. So announcements, including from a DERP operator, can't crowd members out or block new members from joining.
- **Blocking:** `p2p-tunnel block <key>` disconnects a key and denies it from then on.

The relay reports "this key authenticated as a member" over the sidecar's local control socket, keyed by the synthetic address below. This needs a small relay change.

**2. Relay admission (as today).** Members-only mode (`RELAY_ALLOW`, `RELAY_ALLOW_FILE`, `RELAY_ALLOW_CIRCLE`) checks the device's identity signature once the tunnel is up. **A home relay behind tailcat must be members-only.** The installer refuses an open relay in this mode, because proven keys come from member auth.

**Why not put members' identity keys in `AllowClient` directly?** Two reasons:
- The tunnel key would have to be derived from the identity key. DERP sees node keys in the clear, so the operator could then link tunnel traffic to Peer2Peer identities. That undoes part of RFC 0001's metadata work.
- A device must be admitted to the tunnel before it can prove anything to the relay.

A stricter mode, with per-relay tunnel keys bound to identities by a statement signed into the invite, is listed under [Open questions](#open-questions).

## Per-client limits through a tunnel

Through the sidecar, every client reaches the relay from the same local address. So the relay's per-IP limits (connections, auth attempts, proof-of-work, flood caps, invite budgets) would all pool into one bucket, and one member could starve the rest. The sidecar therefore:
- is a WebSocket-aware reverse proxy, not a byte pipe. It replaces any incoming `X-Forwarded-For`;
- sets `X-Forwarded-For` to a stable synthetic address per tunnel key: `fd00::/8` with a 56-bit hash of the key in bits 8–63. The relay buckets per-IP limits by /64 and invite budgets by /48, and this gives each key its own /64 **and** its own /48;
- runs with the relay's `TRUST_PROXY=1`.

`TRUST_PROXY=1` is safe only if nothing else can reach the relay, since the relay believes the header. The relay's default `HOST` is `0.0.0.0`, so the tunnel layout changes it:
- The relay and the sidecar share one network namespace (with Docker, the relay container joins the sidecar's network, `network_mode: service:p2p-tunnel`). The relay listens with `HOST=127.0.0.1` and publishes no port. Better still, it listens on a Unix socket only the sidecar can open.
- The installer checks this before starting: no published relay port, and `HOST` bound to loopback. Otherwise it refuses to set `TRUST_PROXY`.

Keys are cheap to make, so per-key limits are only as strong as the unproven-key rate above. That's the reason the rate limit is not optional.

## DERP

DERP is how a tunnel starts and the fallback when NAT traversal fails. A DERP server needs a public IP, TCP 443 with TLS, and UDP 3478 for STUN. Its operator sees node keys, IP addresses, timing and volume, never content. It can also send the unauthenticated announcements described under [Admission](#admission), which the two-tier scheme exists to absorb. The options:

| | Who runs it | Cost to members | Trade-off |
| --- | --- | --- | --- |
| **A. A DERP server run by the project** | us, on a small VM | free | one operator for every home relay sees their metadata; we take on uptime and abuse handling; it must carry only tunnels for Peer2Peer relays, which needs an admission check of its own, because derper's client verification expects a Tailscale control plane |
| **B. Tailscale's public DERP servers** | Tailscale | free, no account | rate-limited; a third party sees the metadata. We pin one of their region structs in `Server.Region`, so neither end fetches a map from `tailcat.dev` |
| **C. Your own derper** | the relay operator or a friend | a cheap VM | best privacy; needs exactly the public IP and certificate the home user was avoiding, but only one per group of relays |

The audit on #29 proposed running our own DERP, A or C. **This note changes that recommendation:** ship **B** as the default for a first release, because it needs no infrastructure and the content stays private. Document **C**. Decide **A** separately, since running it is a cloud cost and an operational commitment. The installer says which DERP a relay uses and what that operator can see, as it does today for relay metadata.

## Compatibility

`wss+tc:` is a protocol change, and a breaking one for older software.
- **Today,** `canonicalRelayUrl` (`packages/core/src/v3/relayurl.ts`) accepts only `wss:`, in both clients and relays. Relay URLs appear in three signed or secret structures:
  - identity documents;
  - invites;
  - capabilities.
  Each one rejects the **whole** structure as malformed if any entry isn't `wss:`. A signed identity document can't be partly accepted. So a member who lists a tailcat relay becomes unverifiable to every older client and relay.
- **Link codes** can't express the scheme at all, because the relay part is the URL with `wss://` removed and put back on parsing. Link codes need a new form, for example `tc.<relay-id>`, which older clients reject cleanly.
- **The relay's HTTP paths** (`relayHttpsBase`, which turns the name into an `https://` URL, and the §5.6 document API) must go through the sidecar for a tailcat relay. Otherwise a client would look up the relay ID in public DNS and dial it on the open internet. A test makes sure no code path resolves a `wss+tc` name.
- **Rollout:**
  - The new scheme is a v3 minor version with a capability flag (`relay.tc.v1`).
  - A client or relay may emit `wss+tc://` in a structure only when everyone who will verify it supports the flag. For a circle, that's a version floor under RFC 0002 step 2, which needs its own decision first. Until then, the feature can only be used in circles whose owner turns it on knowingly, and the CLI warns which members can't verify it.
  - The cross-version matrix covers clients and relays in both directions.
- **The spec text** goes in `docs/protocol.md` with the implementation PR, under GOVERNANCE.md.

## Packaging

- **Builds:** `p2p-tunnel` is built in the release workflow for linux-amd64, linux-arm64, linux-armv7, darwin-arm64, darwin-amd64 and windows-amd64, with `-trimpath`, a pinned Go toolchain, and `CGO_ENABLED=0`. Each binary is attached to the GitHub release with an entry in `SHA256SUMS` and build provenance. Builds should be reproducible: a CI job rebuilds and compares hashes.
- **Relay hosts:** `install-relay.sh --tunnel` (and `.ps1 -Tunnel`) downloads the pinned binary, checks it against a hash pinned in the installer (as `RELAY_SOURCE_SHA256` works today), and runs it as its own service:
  - with Docker: a container that owns the network namespace the relay joins, read-only, `cap_drop: ALL`, non-root;
  - without Docker: a separate unprivileged account.
- **Clients:** `p2p` fetches the binary only on first use of a tailcat relay, and checks it against the hash pinned in the CLI release. It stores the binary in a directory only the user can write, and checks the hash again on **every** spawn, not only on download. No relay is ever asked which binary to run.
- **Client endpoint:** client mode listens on a per-user Unix socket (a named pipe on Windows) where it can. A `127.0.0.1` port is reachable by every local user and process, so on that fallback the client and sidecar share a random per-spawn token.
- **Dependencies:** tailcat links about 41 modules, and its `tailscale.com` dependency moves about every two weeks. We bump on our own schedule, and every bump gets a security review, as npm dependency bumps do. CodeQL and `govulncheck` run on the Go module in CI.
- **Size:** about 18–20 MB per binary. It's optional, so clients that never use a tailcat relay never download it.

## Failure modes

- **The tunnel is down:** `p2p` reports the relay unreachable, as for any relay, and uses the circle's other relays. Mail waits on the relay as today.
- **The address leaked:** remove the member if a member leaked it, then rotate. The two-tier admission and members-only mode limit what a holder can do in the meantime.
- **Someone floods unauthenticated announcements** (including the DERP operator): they fill only the announced-key slice. They can't spend the onboarding rate, which needs the pre-shared key, and proven members keep their reserved capacity.
- **The DERP server is down:** tunnels that already went direct keep working. New tunnels fail until it's back. An address names one region today, so there is no failover between regions yet.
- **A tailcat release breaks the wire format:** both ends use the same pinned version from one Peer2Peer release. The cross-version matrix gains a tunnel case before this ships.

## Steps

1. **This note.** Review, then decide the DERP default (A, B or C) on #29.
2. **Compatibility groundwork:** the `relay.tc.v1` flag, the link-code form, and how circles gate on it, possibly through RFC 0002 step 2. It needs its own review, because it touches three signed structures.
3. **A prototype on a branch.** Build `p2p-tunnel` server and client modes, connect a relay through it in one network namespace, and run the relay's adversarial suite through the tunnel. No release.
4. **Core and relay support.** Parse `wss+tc://` names, the secret store for addresses, the output test, spawning the client, the per-key `X-Forwarded-For`, and the relay's "authenticated as member" signal. Each lands as its own reviewed PR.
5. **Installer and release workflow:** `--tunnel`, the namespace checks, binaries, hashes, provenance.
6. **Docs:** "Run a relay at home with no domain", including what each DERP operator sees.

## Open questions

- **A strict mode:** per-relay tunnel keys, bound to identities by a statement the inviter signs into the invite, so `AllowClient` admits only members. It costs invite size and a binding format, and it would need RFC-level review.
- **Hybrid post-quantum handshake** (`Server.Hybrid`): it's experimental in tailcat today. Revisit when it's stable.
- **More than one DERP region in an address,** for failover. tailcat allows only one today.
- **Mobile clients:** the sidecar model assumes a desktop OS that can spawn a process.
