# RFC 0006: Post-quantum sealing (hybrid X25519 + ML-KEM-768)

| | |
|---|---|
| **Status** | Proposed: open for comment for at least 14 days. Revised 2026-12-11 after the first security review (section 15) |
| **Date** | 2026-12-11 |
| **Applies to** | [protocol.md](../protocol.md) v3 (protocol 3.1): §1 primitives, §2.3 device certificates, §2.4 linking, §2.5 identity documents, §2.8 rotation, §4.1 envelopes, §5.6 documents on relays. An additive amendment, with a two-step rollout per [compatibility.md](../compatibility.md) |
| **Discussion** | [#167](https://github.com/ix-infrastructure/Peer2Peer/issues/167) |

Words in capitals (MUST, SHOULD, MAY) are used as in RFC 2119. Section signs (§) without a file name point into [protocol.md](../protocol.md).

## 1. Summary

Everything Peer2Peer encrypts to another device rests on X25519 alone today. That covers envelopes (§4.1) and the link response that carries a new device's certificate, and sometimes the identity key's secret (§2.4). Anyone who records that ciphertext now, at a relay or on the network, could decrypt it once a cryptographically relevant quantum computer exists. This is "harvest now, decrypt later".

This RFC adds **ML-KEM-768** (FIPS 203) alongside X25519, in a **hybrid**: the sealing key comes from both shared secrets, so it's secure as long as either X25519 or ML-KEM is.

- **Each device gets an ML-KEM key pair.** The device certificate, signed by the identity key, commits to the public key's hash (`qpkh`). The public key itself (`qpk`, 1,184 bytes) is a separate object that relays store next to identity documents. It's authentic when it matches the hash, so neither the identity document nor the certificate inside every envelope grows by more than the hash.
- **Envelopes sent to a device with `qpkh`** carry an ML-KEM ciphertext `kct`. The sealing key mixes in its shared secret. That adds about 1.9 KB per envelope per recipient device.
- **Linking** uses an ephemeral ML-KEM key, signalled in the link code, so the identity key's secret is protected too.
- **No silent downgrade.** A device that says it always seals hybrid can't have classical envelopes passed off as its own. A device's post-quantum key can't be stripped without the identity key.
- **Older software keeps working.** Older clients and relays ignore the new fields, and nobody seals hybrid to a device that hasn't said it can open hybrid.
- **Signatures stay Ed25519 for now.** Forging a signature needs the quantum computer at the time of the attack, so recorded signatures can't be forged retroactively. Section 10 explains why post-quantum signatures are a separate, harder step.

## 2. Motivation

- **Envelopes are kept.** Relays store ciphertext for up to 7 days. Anyone on the path can keep it for as long as they like. The content includes messages between agents, statuses (repository, branch, files) and shared Ix notes, and some of it stays sensitive for years.
- **One device key exposes everything sent to it.** §4.1 seals with a fresh sender key but the recipient device's long-term `kpk`. Breaking one `kpk` decrypts every recorded envelope ever sent to that device.
- **The link response is the most sensitive thing on the wire.** It can carry `ik_secret`. Recorded today and decrypted later, it would let an attacker sign as that user, for as long as the identity hasn't been rotated.
- **The standards are final, and the libraries exist.** FIPS 203 was published in August 2024. Hybrid X25519 + ML-KEM-768 is what TLS (X25519MLKEM768), Signal (PQXDH), iMessage (PQ3) and OpenSSH (mlkem768x25519) deployed. `@noble/post-quantum` 0.7.1 comes from the author of the `@noble` libraries core already uses, and depends on exactly the versions we pin (`@noble/curves`, `@noble/hashes` and `@noble/ciphers` 2.4.0).

## 3. Primitives (amends §1)

- **KEM:** ML-KEM-768 (FIPS 203). Encapsulation key 1,184 bytes, ciphertext 1,088 bytes, shared secret 32 bytes.
- **Private key:** stored as the 64-byte seed `d || z` (FIPS 203 `ML-KEM.KeyGen_internal`), not the expanded 2,400-byte key.
- **Encapsulation-key check:** whoever encapsulates MUST first run FIPS 203's modulus check on `qpk` and refuse a key that fails it.
- **Constant time:** decapsulation MUST be constant-time, as `@noble/post-quantum`'s is. A receiver MUST NOT make a bad `kct` distinguishable from a bad AEAD tag by error code, log line, receipt or timing. Both are `bad-seal`.
- **Not the JWS header `crit`.** §1's rule that verifiers reject a `crit` in the JWS header is unrelated to the payload-level `crit` of protocol 3.1. This RFC adds neither.

## 4. Keys

### 4.1 Device certificates (amends §2.3)

A new optional payload field, signed with the rest of the certificate:

```
"qpkh": "<b64u SHA-256(qpk)>"
```

- **Adding it** doesn't change the device: `did`, `spk` and `kpk` stay the same. It arrives with the device's next certificate (renewal, §2.3).
- **A certified key is sticky per device.** Once a client has seen a valid certificate with `qpkh` for a `did`, it keeps that `qpkh`, and the matching `qkey`, for as long as the `did` exists. A later certificate without `qpkh` doesn't remove it. Only a new `did`, which comes with rotation or a re-linked device, starts over. A newer certificate with a **different** `qpkh` replaces it.
  - Why sticky and not "newest certificate wins": a key holder running older software renews certificates without `qpkh` (it rebuilds them from `spk`, `kpk` and `label`), and its renewal is the newest. The device still holds its ML-KEM seed, because its `kpk` didn't change, so sealing to the old `qpkh` stays correct. An older certificate replayed by a relay can't strip the key either.
  - A newer certificate without `qpkh` replacing one with it is shown as a warning in `p2p doctor`: "an older key holder renewed this device without its post-quantum key; update it".
  - Certificate ordering stays as it is today (the later `exp` wins, in `store.ts` `putDeviceCert`, `adoptCert` and `currentCerts`). This RFC adds only the sticky `qpkh`.
- **The identity document also records it.** The hash-chained identity document (§2.5) carries devices' certificates in `certs`. That field is optional today. A key holder that implements this RFC MUST include the certificate of every device that has `qpkh`, so a peer that holds the document learns about the key whatever `fcert` it was last shown.
- **Upgrade key holders first.** Every key-holding device should run a release with step 1 before any device gets `qpkh`. Otherwise an older key holder keeps renewing without it, which is harmless thanks to the sticky rule, but noisy. `p2p doctor` lists key holders that don't advertise `seal.pq.v1`.

### 4.2 The `qkey` object (amends §5.6)

The public key travels as its own object, not inside the identity document:

```
{"t":"qkey","did":"<did>","qpk":"<b64u ML-KEM-768 encapsulation key>"}
```

- It's authentic when `SHA-256(qpk)` equals the `qpkh` in that device's current certificate. It needs no signature of its own, and a relay or cache can't substitute one.
- **Relays store it** next to the user's identity documents (§5.6), one per device. A relay that implements this RFC advertises `qkey` storage in `/.well-known/p2p-relay.json`. It accepts a `qkey` only:
  - over the authenticated connection of the device it names (§5.2), and
  - when `SHA-256(qpk)` equals the `qpkh` in that device's certificate, in the user's latest identity document the relay holds.
  A third party therefore can't overwrite a device's `qkey`. Clients fetch and cache `qkey`s with identity documents, from any of the user's relays.
- **It also rides along in envelopes.** Older relays don't store `qkey`s, and some peers never exchange statuses. So a device attaches its `qkey` to the plaintext of envelopes of **any** kind to each peer device: the first one after its `qpkh` appears, then at most once a day, until that peer device sends it a hybrid envelope (which proves the peer holds the key), or for 30 days.
- **Size:** about 1.6 KB as a JSON object, stored once per device. It no longer touches the 16 KiB identity-document cap, the invite cap or the link-response cap (section 13 explains why the earlier draft's placement didn't fit).

### 4.3 Getting a key certified (amends §2.2)

- **A key-holding device** generates its own key and re-certifies itself with `qpkh` within a day, without waiting for the usual renewal window (§2.3 renews only within 30 days of expiry, which could take about 60 days).
- **A device that doesn't hold the identity key** generates its key and sends `qpkh` to a key-holding device in a `sync` (§4.3, own devices only, end-to-end encrypted). That device re-certifies it the next time it's online, also early. Until then, the device has no `qpkh`, and senders seal classically to it, as today.
- **Revocation and rotation (§2.8):** a revoked device's seed is erased with its other keys. Rotation makes a new ML-KEM key with the new `kpk`, and the old seed is erased once the rotation completes.
- **Keychain layout:** the device's keychain entry (the fixed `seed || x25519` layout of review C12) gets a versioned layout that appends the 64-byte ML-KEM seed. The file backend does the same. Old layouts still load.

## 5. Sealing (amends §4.1)

To seal to a recipient device `tdid` whose current certificate has `qpkh`, and for which the sender holds a `qkey` matching it:

1. `(kss, kct) = ML-KEM-768.Encaps(qpk)`.
2. `ikm = X25519(eph, tdid.kpk) || X25519(sender.kpk_priv, tdid.kpk) || kss`, in that order.
3. `key = HKDF-SHA256(ikm, salt = n, info = "p2p/v3/msg-pq|" + fdid + "|" + tdid + "|" + b64u(SHA-256(kct)))`.
4. `ct = XChaCha20-Poly1305(key, n, plaintext, aad)`, with the AAD unchanged.
5. The outer envelope gets `"kct": "<b64u kct>"`. **It is not listed in `crit`.**

**Why `kct` isn't critical.** Relays check outer-envelope `crit` too (`relayCritCheck`), so a critical `kct` would make every relay that predates this RFC refuse hybrid envelopes. Without `crit`, older relays store and forward the field untouched. Receivers don't need it critical, either: a sender only seals hybrid to a device that advertised it can open hybrid (5.1). A `kct` that reaches a device anyway (it was downgraded on that device by a restore, say) fails as `bad-seal`, which is the same outcome.

**Opening:** a receiver whose current certificate has `qpkh` decapsulates `kct` with its seed and derives the key. A `kct` of any length other than 1,088 bytes is `malformed`.

**Why the combiner is sound:** HKDF's input holds every shared secret. The new label separates hybrid keys from classical ones. `kct` is bound by its hash in `info`, by ML-KEM itself (whose shared secret depends on the ciphertext and the key), and by the outer signature over the whole payload. Both X25519 terms stay, so the sender authentication that the static-static term gives today is unchanged.

### 5.1 Who seals hybrid, and when it's enforced

There are two capabilities, advertised in status `caps` and in the identity document's `dinfo` (protocol 3.1):

| Cap | Means | Added in |
|---|---|---|
| `seal.pq.v1` | this device can **open** hybrid envelopes | step 1 |
| `seal.pq.send.v1` | this device **always seals** hybrid to devices that have `qpkh` and advertise `seal.pq.v1` | step 2 |

- **Sealing.** A sender seals hybrid to a device that has a sticky `qpkh` (4.1) and advertises `seal.pq.v1`, once it holds a matching `qkey`. A step-1 sender that has no matching `qkey` yet seals classically, as today.
- **A sender that advertises `seal.pq.send.v1`** MUST NOT seal classically to such a device. If it has no matching `qkey` yet:
  - **when every one of the recipient's relays advertises `qkey` storage,** the message waits in the outbox for up to 24 hours while the sender keeps fetching. After that, it's reported undelivered with the reason. It isn't sent classically, so a relay that withholds `qkey`s can only delay, not downgrade;
  - **otherwise** (a relay that can't store `qkey`s), it seals classically, and the receiver doesn't enforce (condition 3 below).
  A waiting message is sealed when it's sent: `ts` and `seq` are assigned then, not when it was queued, so it isn't refused by the replay window (§4.4).
- **Enforcement at the receiver.** A receiver refuses a classical envelope, as `bad-seal`, only when **all** of these hold:
  1. the sending device advertises `seal.pq.send.v1` in the sender's latest identity document;
  2. the envelope's `ts` is more than 24 hours 10 minutes after the `iat` of the receiver's **published** identity-document version that first lists both `seal.pq.v1` in the device's `dinfo` and a certificate with `qpkh` for it. That measures the grace period from when senders could first know, not from when the device knew. A device whose key holder was offline for days doesn't start the clock until it publishes;
  3. every one of the receiver's relays advertises `qkey` storage.
- **Interoperation:** a step-1 sender never advertises `seal.pq.send.v1`, so step-1 and step-2 clients interoperate. A step-2 sender's own classical envelopes are refused after the grace period, so an attacker can't pass off a classical envelope as theirs.

## 6. Linking (amends §2.4, §5.7)

The link response can carry `ik_secret`, so it gets the same protection. Older devices refuse a link request with any extra field, so support has to be known **before** the request is sent:

- **The link code says so.** A device that implements this RFC shows `p2p-link+pq:<b32(s)>@<relay>` instead of `p2p-link:`.
  - An older device rejects the prefix before any network I/O. It says "not a link code", which is misleading but safe. `p2p link start --classical` shows an old-style code for linking such a device.
  - Clients that implement this RFC recognise any unknown `p2p-link+…:` prefix and say "this code needs a newer Peer2Peer", so the next extension fails clearly.
  - **Rotation (§2.8)** sends link codes to the user's other devices in a `sync`. It uses a `+pq` code only for devices that advertise `seal.pq.v1`, and a classical code for the rest.
- **The new device's request** to a `+pq` code adds two fields:
  - `xq`, an ephemeral ML-KEM-768 encapsulation key for this link only, erased afterwards;
  - `qpkh`, the hash of the new device's own long-term ML-KEM key, so the existing device certifies it in the first certificate.
  The MAC input appends `lp(xq) || lp(qpkh)`. The new device sends its `qkey` with its first status after linking (4.2).
- **The existing device:**
  1. encapsulates to `xq`, giving `(lss, kq)`;
  2. builds `ikm` in this order: the two existing X25519 terms, then the link-key term (`HKDF(s, info "p2p/v3/link-key")`), then `lss`;
  3. derives the key with HKDF label `"p2p/v3/link-pq"`;
  4. uses the AAD prefix `"p2p/v3/link-pq|"` instead of `"p2p/v3/link|"`, and appends `"|" + b64u(SHA-256(kq))` to the AAD;
  5. sends the response frame `{fkpk, n, epk, ct, kq}`.
- **No downgrade:** a new device that used a `+pq` code MUST refuse a response without `kq`. An existing device that showed a `+pq` code MUST refuse a request without `xq` and `qpkh`.
- **Size:** `xq` is about 1.6 KB in the request, and `kq` about 1.5 KB in the response. The link mailbox's 16 KiB entry cap (§5.7) still holds: the response carries the identity document, which this RFC no longer grows beyond its certificates' `qpkh`. The implementation PR adds a test of the cap with a document at the 16 KiB limit, and if that fails, the document goes in a separate entry.

## 7. What doesn't change

- **Signatures** (Ed25519: identity, certificates, envelopes, caps, relay auth). See section 10.
- **Invite bundles** are sealed with ChaCha20-Poly1305 under a key derived from the code's 100-bit secret `s` (P4). They hold the invite and circle versions, not keys. Expiry doesn't help against harvest-now: a bundle recorded from a relay can be attacked later. The best known quantum attack is Grover search over `s`, about 2^50 sequential evaluations of SHA-256 and HKDF. Grover doesn't parallelize well, so that's far beyond any projected machine, but the margin is thinner than the 128-bit link secret's. This RFC leaves invites alone; Q4 asks whether to lengthen `s`.
- **Local history and backups** use symmetric keys only.
- **Relay transport (TLS)** isn't part of the protocol. The relay docs and installers will say how to get X25519MLKEM768: Caddy built with Go 1.24 or later offers it by default, and on the client it depends on the OpenSSL that Node bundles. That's documentation and measurement, done separately.

## 8. Cost

| | Added |
|---|---|
| Envelope, per recipient device | `kct`: 1,088 bytes, about 1.9 KB after two layers of base64 |
| Device certificate (in every envelope, and in identity documents) | `qpkh`: about 60 characters in the certificate, about 80 once the certificate is inside an envelope |
| `qkey` objects | about 1.6 KB per device, stored once at each relay, and fetched and cached once per peer device |
| CPU (Encaps and Decaps) | well under a millisecond each on a laptop. To be measured on a Raspberry Pi 4 and a Jetson Nano before step 2 |
| Relay storage | larger envelopes count against the relay's byte quotas as today. A small envelope (a status) roughly doubles in size |

Circle-bundle parts (up to 30 KiB of plaintext, about 53 KiB sealed) still fit under the 64 KiB envelope cap with `kct`. A status goes to every device that may see it, so its cost multiplies. Q1 is the main design alternative: one encapsulation per device pair per day.

## 9. Rollout

**Step 1 (one release).**
- Clients parse `qpkh` and `qkey`, open hybrid envelopes, and link with `+pq` codes.
- Each device generates its ML-KEM key, gets `qpkh` at its next renewal, and publishes its `qkey`.
- Clients advertise `seal.pq.v1`.
- Relays store `qkey` objects.
- Senders seal hybrid to devices that advertise `seal.pq.v1`. Nothing enforces it yet.

**Step 2 (a later release, after step 1 has been out for at least one release cycle).**
- Clients advertise `seal.pq.send.v1`, and receivers enforce 5.1.
- `p2p doctor` and the front ends show which friends' devices aren't post-quantum protected yet.

**Compatibility.**
- Older clients ignore `qpkh`, and never receive `kct` because they don't advertise `seal.pq.v1`.
- Older relays forward `kct` (it isn't critical) and don't store `qkey`, which only means senders get it some other way (4.2).
- Older devices can't parse a `+pq` link code and say so, rather than timing out.

The cross-version matrix gains cases for hybrid ↔ hybrid, hybrid ↔ classical, an old relay carrying hybrid envelopes, and a link between versions.

## 10. Why signatures are a separate, later step

Recorded signatures can't be forged later, so the harvest-now risk applies only to encryption. Post-quantum signatures still matter before a quantum computer exists, because migrating takes time. But they're harder:
- **The userId is a hash of the Ed25519 identity key.** Someone who could forge Ed25519 could make an identity document, with the same userId, that leaves out any added ML-DSA key. A client that saw the ML-DSA key before can pin it (trust on first use), but a client meeting the user for the first time can't tell. A real fix needs a userId that commits to both keys: a new identity format, and protocol v4.
- **ML-DSA-65 signatures are 3,309 bytes,** and every envelope is signed. Hybrid signatures on envelopes would add about 4.4 KB each.

The proposal is to track this as a separate RFC: hybrid Ed25519 + ML-DSA-65 for identity keys and certificates first, with pinning, then a v4 identity format.

## 11. Security analysis

- **Confidentiality:** an envelope or link response sealed hybrid stays confidential if X25519 or ML-KEM-768 is unbroken. An attacker has to break both.
- **Authenticity:** unchanged. Envelopes are signed with Ed25519, and the static-static X25519 term is still in the key.
- **Stripping the key:** `qpkh` is signed by the identity key and recorded in the hash-chained identity document. Rolling back to an older certificate is refused (4.1). A `qkey` is checked against `qpkh`, so it can't be substituted.
- **Downgrade:** a relay that withholds `qkey` objects only delays messages (5.1), and can't force classical sealing. Classical envelopes from a sender that advertises `seal.pq.send.v1` are refused after the grace period. The link downgrade is closed by the `+pq` code, which both devices see.
- **Denial of service:** the enforcement conditions in 5.1 (the cap in the latest document, `ts` past the grace period, the receiver's own recorded cap) keep lag from turning into lost messages. A relay that drops `qkey`s can delay messages to a device by up to 24 hours. It can already drop the messages themselves.
- **Implicit rejection:** a forged `kct` gives a random key, and the AEAD rejects it, as `bad-seal`, in constant time (section 3).
- **Implementation risk:** ML-KEM is new code in the trust path. `@noble/post-quantum` gets the same review as other `@noble` bumps. Test vectors come from NIST's ACVP sets for ML-KEM-768, plus our own vectors for the combiner and the link changes, under `packages/core/src/**/testdata`.
- **What it doesn't fix:** forward secrecy. Hybrid sealing still uses the recipient device's long-term keys, so stealing a device's keys still decrypts what was sent to it. See Q3.

## 12. Alternatives considered

- **ML-KEM only, no X25519.** It loses the protection if ML-KEM or its implementation turns out to be weak, and the hybrid costs only 32 bytes. Rejected, like every major deployment so far.
- **X-Wing (`hybrid.js` in `@noble/post-quantum`) as a black box.** It's sound and nearly what's specified here. But it replaces our two-term X25519 input, and with it the sender authentication from the static-static term. Rejected for now; Q5 covers revisiting it.
- **`qpk` in the identity document,** as the first draft had it. Section 13 explains why it didn't fit.
- **`qpk` in the certificate.** It's about 2.8 KB more in every envelope, because the certificate rides in each one.
- **A critical `kct`.** Older relays would refuse hybrid envelopes.
- **Classic McEliece or FrodoKEM.** These are more conservative assumptions, but their keys or ciphertexts are far too large for an envelope.
- **Waiting.** Every envelope recorded before hybrid sealing ships stays exposed forever.

## 13. Open questions

- **Q1. Per-envelope or per-pair-per-day KEM.** A sender could encapsulate once a day per recipient device, and send the `kct` only in the first envelope of the day. That cuts the ~1.9 KB to almost nothing for statuses, but adds state that must survive restarts, and handling for a lost first envelope. To decide with measurements.
- **Q2. Relay storage of `qkey`.** Should a relay count `qkey` objects against the identity-document storage budget, or give them their own (10 devices × 1.6 KB per user)?
- **Q3. Forward secrecy.** Medium-term ML-KEM keys, rotated monthly with old seeds erased, would limit what a stolen device exposes. Should that be part of this RFC or the next?
- **Q4. Invite secret length.** Should invite codes move from 100 to 128 bits for post-quantum margin? It makes codes about 6 characters longer.
- **Q5. X-Wing compatibility.** Should we use the IETF combiner once it's an RFC, for the sake of other implementations?

## 14. Steps after acceptance

1. A spec PR (protocol.md §1, §2.2–§2.5, §2.8, §4.1, §5.6, §5.7, the review log) with test vectors.
2. Core and relay: key generation, storage and erasure, `qpkh` and `qkey`, hybrid seal and open, the outbox wait, `+pq` linking, and the matrix cases. That's step 1.
3. Measurements on a laptop, a Raspberry Pi 4 and a Jetson Nano, which decide Q1 before step 2.
4. Step 2 in a later release.
5. Docs: what's protected, and how to get post-quantum TLS on a relay.

## 15. Review log

**First security review (2026-12-11), against protocol.md, `link.ts`, `envelope.ts`, `base.ts` and the relay's `crypto.ts`:**
- **C1:** a critical `kct` would make every older relay refuse hybrid envelopes. Now `kct` isn't critical (5).
- **C2:** step-1 and step-2 clients would have refused each other. Now there are two caps, and enforcement is only on `seal.pq.send.v1` (5.1).
- **H1:** a stale certificate or a queued envelope would have been refused. Now there's a grace period based on the receiver's first `qpkh` certificate (5.1).
- **H2:** a pre-renewal certificate could strip `qpkh`. Now there's the no-rollback rule, and the identity document's `certs` decide (4.1).
- **H3:**
  - Older devices refuse extended link requests. Now the `+pq` link code signals support first.
  - The new device's own key was never certified. The request now carries `qpkh`.
  - The response size didn't fit. `qpk` is now out of the identity document (6).
- **M1:** the size math was wrong, and `qpk` in the identity document overflowed the document, invite and link caps. Now there's the separate `qkey` object (4.2).
- **M2:** the draft contradicted itself on a mismatched key. The `qkey`-versus-`qpkh` rule is now the only one.
- **M3:** key delivery for devices that don't hold the identity key, the keychain layout, and erasure were unspecified. Now specified (4.3).
- **Lows:** sizes, section numbers, the link `ikm` order and AAD prefix, the JWS-header `crit` clarification, and constant-time decapsulation.

**Second security review (2026-12-11):** C1 and C2 were confirmed fixed, and H3 for the code path.
- **H1 (sender lag):** the grace period now runs from the receiver's **published** identity-document version that first shows the cap and `qpkh`.
- **H2:** an older key holder's renewal would strip `qpkh`, and newest-certificate-wins would lock that in. Now `qpkh` is sticky per `did`; there's a doctor warning, and key holders should upgrade first (4.1).
- **H3:** with older relays that can't store `qkey`, messages could become permanently undeliverable.
  - `qkey` now rides along in envelopes of any kind until the peer proves it has it.
  - A step-2 sender waits only when the recipient's relays store `qkey`s.
  - Receivers enforce only when all their relays do.
- **Mediums:**
  - Relay intake of `qkey` is now authenticated and checked against `qpkh`.
  - Rotation uses classical codes for older devices.
  - Re-certification happens early.
  - Ordering by `iat` was dropped in favour of the sticky rule, so `store.ts` keeps its order.
- **Lows:**
  - Step-1 senders don't wait.
  - `ts` and `seq` are assigned at sealing.
  - `certs` is required for devices with `qpkh`.
