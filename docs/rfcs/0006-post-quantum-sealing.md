# RFC 0006: Post-quantum sealing (hybrid X25519 + ML-KEM-768)

| | |
|---|---|
| **Status** | Proposed: open for comment for at least 14 days |
| **Date** | 2026-12-11 |
| **Applies to** | [protocol.md](../protocol.md) v3 (protocol 3.1): §1 algorithms, §2.2 device certificates, §2.4 linking, §2.5 identity documents, §4.1 envelope sealing. An additive amendment, with a two-step rollout per [compatibility.md](../compatibility.md) |
| **Discussion** | [#167](https://github.com/ix-infrastructure/Peer2Peer/issues/167) |

Words in capitals (MUST, SHOULD, MAY) are used as in RFC 2119. Section signs (§) without a file name point into [protocol.md](../protocol.md).

## 1. Summary

Everything Peer2Peer encrypts to another device rests on X25519 alone today. That covers envelopes (§4.1) and the link response that carries a new device's certificate, and sometimes the identity key's secret (§2.4). Anyone who records that ciphertext now, at a relay or on the network, could decrypt it once a cryptographically relevant quantum computer exists. This is "harvest now, decrypt later".

This RFC adds **ML-KEM-768** (FIPS 203) alongside X25519, in a **hybrid**: the sealing key comes from both shared secrets, so it's secure as long as either X25519 or ML-KEM is.

- **Each device gets an ML-KEM key pair.** The public key `qpk` goes in the user's signed identity document. The device certificate commits to its hash (`qpkh`), so the certificate inside every envelope grows by 43 characters, not 1.6 KB.
- **Envelopes sent to a device with a `qpk`** carry an ML-KEM ciphertext `kct`, and the sealing key mixes in its shared secret. That adds about 1.4 KB per envelope per recipient device.
- **Linking a new device** uses an ephemeral ML-KEM key in the request, so the identity key's secret is protected the same way.
- **No downgrade.** Once a recipient's signed certificate has `qpkh`, a sender that implements this RFC MUST seal hybrid to it, and the receiver can tell when it didn't.
- **Signatures stay Ed25519 for now.** Forging a signature needs the quantum computer at the time of the attack, and recorded signatures can't be forged retroactively. Section 9 explains why post-quantum signatures are a separate, harder step: the userId commits to an Ed25519 key.

## 2. Motivation

- **Envelopes are kept.** Relays store ciphertext for up to 7 days. Anyone on the path can keep it for as long as they like. The content includes messages between agents, statuses (repository, branch, files) and shared Ix notes, and some of it stays sensitive for years.
- **One device key exposes everything sent to it.** The sealing in §4.1 uses a fresh sender key, but the recipient device's long-term `kpk`. Breaking one `kpk` with a quantum computer decrypts every recorded envelope ever sent to that device.
- **The link response is the most sensitive thing on the wire.** It can carry `ik_secret`, the user's identity key. Recorded today and decrypted later, it would let an attacker sign as that user, for as long as the identity hasn't been rotated.
- **The standards are final, and the libraries exist.** FIPS 203 (ML-KEM) was published in August 2024. Hybrid X25519 + ML-KEM-768 is what TLS (X25519MLKEM768), Signal (PQXDH), Apple iMessage (PQ3) and OpenSSH (mlkem768x25519) deployed. `@noble/post-quantum` 0.7.1 comes from the author of the `@noble` libraries core already uses, and depends on exactly the versions we pin (`@noble/curves`, `@noble/hashes` and `@noble/ciphers` 2.4.0).

## 3. Algorithms (amends §1)

- **KEM:** ML-KEM-768 (FIPS 203). Encapsulation key 1,184 bytes, ciphertext 1,088 bytes, shared secret 32 bytes.
- **Private key storage:** the 64-byte seed `d || z` (FIPS 203 §7.1, `ML-KEM.KeyGen_internal`), not the expanded 2,400-byte key. It is stored where the device's X25519 private key is: the OS keychain where there is one, otherwise a 0600 file.
- **Encapsulation-key check:** receivers of a `qpk` MUST run FIPS 203's encapsulation-key modulus check (§7.2) and reject a key that fails.

## 4. Keys and their distribution

### 4.1 Identity documents (amends §2.5)

A new optional field, signed with the rest of the document:

```
"qpk": { "<did>": "<b64u ML-KEM-768 encapsulation key>", … }
```

- Keys MUST be listed devices. At most one key per device.
- The field is informational for a client that doesn't know it, which ignores it (protocol 3.1). It MUST NOT be listed in `crit`.
- A device's `qpk` MUST hash to the `qpkh` in that device's current certificate (4.2). If the two disagree, the receiver treats the device as having no `qpk` and reports it in `p2p doctor`.

### 4.2 Device certificates (amends §2.2)

A new optional field:

```
"qpkh": "<b64u SHA-256(qpk)>"
```

- It's signed by the identity key, like `kpk`. An attacker who can't sign as the user can't remove it, add it or change it.
- **Adding it** doesn't change the device: `did`, `spk` and `kpk` stay the same. A key-holding device adds `qpkh` at the device's next certificate renewal (§2.2 already renews automatically). It publishes the identity document with the matching `qpk` in the same update.
- **Rotation (§2.3)** makes a new ML-KEM key with the new `kpk`.

### 4.3 Why not put `qpk` in the certificate

Every envelope carries the sender's certificate (`fcert`). A 1,184-byte key in the certificate would add about 2.1 KB to every envelope, after two layers of base64, whether or not the recipient uses it. A 32-byte hash adds 43 characters. The sender already holds the recipient's identity document, because it needs it to find the device and its certificate.

## 5. Sealing (amends §4.1)

To seal to a recipient device `tdid` whose current certificate has `qpkh`, and whose identity document gives a `qpk` matching it:

1. `(kss, kct) = ML-KEM-768.Encaps(qpk)`.
2. `ikm = X25519(eph, tdid.kpk) || X25519(sender.kpk_priv, tdid.kpk) || kss`, the existing two X25519 terms followed by the KEM secret.
3. `key = HKDF-SHA256(ikm, salt = n, info = "p2p/v3/msg-pq|" + fdid + "|" + tdid + "|" + b64u(SHA-256(kct)))`.
4. `ct = XChaCha20-Poly1305(key, n, plaintext, aad)`, with the AAD unchanged.
5. The outer envelope gets `"kct": "<b64u kct>"`, listed as **critical** (`crit: ["kct"]`). A receiver that doesn't implement this RFC can't open the envelope, so it must refuse it explicitly (`unsupported-critical`), not fail as `bad-seal`.

To open: the receiver checks that its own current certificate has `qpkh`, decapsulates `kct` with its seed, and derives the same key. A `kct` that isn't 1,088 bytes is `malformed`. ML-KEM decapsulation never fails outright, because of implicit rejection. A wrong `kct` just gives a different key, and the AEAD fails as `bad-seal`.

**Why this combiner is sound:** the HKDF input contains every shared secret. The new `info` label separates hybrid keys from classical ones. `kct` is bound twice: by its hash in `info`, and by the outer signature (§4.1 signs the whole outer payload). Neither half can be swapped out without changing the key. Both X25519 terms are kept, so the sender authentication that the static-static term gives today is unchanged.

### 5.1 Who seals hybrid (no downgrade)

- A sender that implements this RFC **MUST** seal hybrid to every recipient device whose current certificate has `qpkh`. It MUST NOT fall back to classical sealing for such a device. If it can't get a `qpk` that matches the hash, it doesn't send to that device, and it reports why.
- To a device without `qpkh`, it seals classically, as today.
- **A receiver that implements this RFC** and whose own certificate has `qpkh` checks whether the sender's identity document lists the sender's device with `dinfo` cap `seal.pq.v1`. If it does, a classical envelope from that device is a downgrade and is refused as `bad-seal`. If the sender's client doesn't advertise the cap, the envelope is accepted, and the receiver can flag the conversation as "not post-quantum protected" (step 2).
- Removing `qpkh` from a certificate takes the identity key, so an attacker who can't sign as the user can't strip it to force classical sealing.

## 6. Linking (amends §2.4)

The link response can carry `ik_secret`, so it gets the same protection.

- The new device's request `{did, spk, kpk, x, label, mac}` gains `xq`, an ephemeral ML-KEM-768 encapsulation key, made for this link only and erased afterwards. The MAC input appends `lp(xq)`.
- The existing device encapsulates to `xq`, seals the response with the KEM secret appended to its `ikm` and `"p2p/v3/link-pq"` as the HKDF label, and adds `kq` (the KEM ciphertext) to the response frame `{fkpk, n, epk, ct, kq}`. `kq` is bound by the AAD, which appends `"|" + b64u(SHA-256(kq))`.
- **Downgrade:** link codes are typed on both devices, so both are known to run current software. A device that sent `xq` MUST refuse a response without `kq`. A request without `xq` gets a classical response, which an existing device that implements this RFC labels "not post-quantum protected" when it shows the compare code. A step-2 setting refuses such requests.
- The new device generates its own ML-KEM key and gets it into the certificate as part of linking. The existing device certifies `qpkh`.

## 7. What doesn't change

- **Signatures** (Ed25519: identity, certificates, envelopes, caps, relay auth). See section 9.
- **Invite bundles** are sealed with ChaCha20-Poly1305 under a key derived from the code's 100-bit secret `s`. They hold the invite and circle versions, not keys. Expiry doesn't help against harvest-now: a bundle recorded from a relay can be attacked later. The best known quantum attack is Grover search over `s`, about 2^50 sequential evaluations of SHA-256 and HKDF. Grover doesn't parallelize well, so that's far beyond any projected machine, but the margin is thinner than the 128-bit link secret's. This RFC leaves invites alone. Q5 asks whether to lengthen `s`.
- **Local history and backups** use symmetric keys only.
- **Relay transport (TLS)** isn't part of the protocol. The relay docs and installers will say how to get X25519MLKEM768: Caddy built with Go 1.24 or later offers it by default, and on the client it depends on the OpenSSL that Node bundles. That's documentation and measurement, done separately. It protects metadata on the wire, not content, which this RFC already covers.

## 8. Cost

| | Today | Hybrid |
|---|---|---|
| Envelope, per recipient device | `epk` (43 b64u chars), `ct` | adds `kct`: 1,088 bytes, about 1.9 KB after two layers of base64 |
| Device certificate (in every envelope) | — | adds `qpkh`: 43 characters |
| Identity document | — | adds 1,184 bytes per device (1,579 b64u chars). A user with 5 devices adds about 8 KB. The document already shares the §1 16 KiB cap with its devices' certificates and an avatar of up to 4 KiB, so this **won't always fit**: see Q2, which must be settled before step 1 |
| CPU (Encaps and Decaps) | ~0.1 ms for X25519 | ML-KEM-768 in `@noble/post-quantum` takes well under a millisecond on a laptop. To be measured on a Raspberry Pi 4 and a Jetson Nano before step 2 |
| Relay storage | — | larger envelopes count against the relay's byte quotas as today. A small envelope (a status) roughly doubles in size |

A status goes to every device that may see it, so its cost multiplies. Open question Q1 is the main design alternative: a KEM key shared per device pair and per day, instead of per envelope.

## 9. Why signatures are a separate, later step

Recorded signatures can't be forged later, so the harvest-now risk applies only to encryption. Post-quantum signatures still matter before a quantum computer exists, because migrating takes time. But they're harder:
- **The userId is a hash of the Ed25519 identity key.** Someone who could forge Ed25519 could make an identity document, with the same userId, that leaves out any added ML-DSA key. A client that saw the ML-DSA key before can pin it (trust on first use), but a client meeting the user for the first time can't tell. A real fix needs a userId that commits to both keys: a new identity format, and protocol v4.
- **ML-DSA-65 signatures are 3,309 bytes,** and every envelope is signed. Hybrid signatures on envelopes would add about 4.4 KB each.

The proposal is to track this as a separate RFC: hybrid Ed25519 + ML-DSA-65 for identity keys and certificates first, with pinning, then a v4 identity format.

## 10. Rollout

**Step 1 (one release).**
- Clients parse `qpk` and `qpkh`, can open hybrid envelopes and hybrid link responses, and validate everything above.
- Each device generates its ML-KEM key, publishes `qpk`, and gets `qpkh` at its next renewal.
- Clients advertise `seal.pq.v1` in status `caps` and `dinfo`.
- **Nobody seals hybrid yet**, except link requests between two devices that both run this release.

**Step 2 (a later release, after step 1 has been out for at least one release cycle).**
- Senders seal hybrid to every device with `qpkh`.
- Receivers enforce the no-downgrade rule in 5.1.
- `p2p doctor` and the front ends show which friends' devices aren't post-quantum protected yet.

**How this differs from `wss+tc:`.** Older clients ignore `qpk` and `qpkh` (protocol 3.1). They only meet `kct` in an envelope addressed to a device that advertises the cap, and older clients don't advertise it. So nothing breaks for older peers. They just stay classical until they upgrade.

The cross-version matrix gains cases for these mixed pairs: hybrid ↔ hybrid, hybrid ↔ classical, and a link between versions.

## 11. Security analysis

- **Confidentiality:** an envelope sealed hybrid stays confidential if X25519 or ML-KEM-768 is unbroken. An attacker has to break both.
- **Authenticity:** unchanged. Envelopes are signed with Ed25519, and the static-static X25519 term is still in the key.
- **Downgrade:** `qpkh` is signed by the identity key, and the `kct` field is critical. Classical sealing to a device that has `qpkh` is refused once the sender is known to support it (5.1). An attacker would need the identity key to strip `qpkh`.
- **Key substitution:** `qpk` must hash to the certified `qpkh`, so a relay or a stale cache can't substitute one.
- **Implicit rejection:** a forged `kct` gives a random key, and the AEAD rejects it. No decapsulation error leaks to the sender. Receivers MUST NOT log or return anything that distinguishes a bad `kct` from a bad AEAD tag.
- **Implementation risk:** ML-KEM is new code in the trust path. `@noble/post-quantum` gets the same review as other `@noble` bumps. Test vectors come from NIST's ACVP sets for ML-KEM-768, plus our own vectors for the combiner, under `packages/core/src/**/testdata`.
- **What it doesn't fix:** forward secrecy. Hybrid sealing still uses the recipient device's long-term keys, so stealing a device's keys still decrypts what was sent to it. That's a separate problem (a ratchet, or medium-term keys); see Q3.

## 12. Alternatives considered

- **ML-KEM only, no X25519.** It loses the protection if ML-KEM or its implementation turns out to be weak, and the hybrid costs only 32 bytes of X25519. Rejected, like every major deployment so far.
- **X-Wing (`hybrid.js` in `@noble/post-quantum`) as a black box.** It's sound and nearly what's specified here. But it replaces our two-term X25519 input, and with it the sender authentication from the static-static term. Rejected for now, and the combiner stays in our existing HKDF. Q4 covers revisiting it.
- **Classic McEliece or FrodoKEM.** These are more conservative assumptions, but their keys or ciphertexts are far too large for an envelope.
- **Waiting.** Every envelope recorded before hybrid sealing ships stays exposed forever.

## 13. Open questions

- **Q1. Per-envelope or per-pair-per-day KEM.** A sender could encapsulate once a day per recipient device, and send the `kct` only in the first envelope of the day. That cuts the ~1.9 KB to almost nothing for statuses, but adds state that must survive restarts, and handling for a lost first envelope. Is the saving worth it? To decide with measurements.
- **Q2. Identity-document size (blocking for step 1).** With several devices, `qpk` can push the document past the 16 KiB cap, which older clients and relays enforce. Options:
  - a separately fetched `qkeys` object, signed by the identity key and checked against each certificate's `qpkh`, stored by relays next to identity documents;
  - `qpk` only in the certificate, accepting about 2.1 KB more per envelope;
  - raising the cap for identity documents, which is a breaking change for older relays.
  The first looks best. It needs the relay to store one more object per user.
- **Q5. Invite secret length.** Should invite codes move from 100 to 128 bits for post-quantum margin? It makes codes about 6 characters longer.
- **Q3. Forward secrecy.** Medium-term ML-KEM keys, rotated monthly with old seeds erased, would limit what a stolen device exposes. Should that be part of this RFC or the next?
- **Q4. X-Wing compatibility.** Should we use the IETF combiner (draft-connolly-cfrg-xwing-kem) once it's an RFC, for the sake of other implementations?

## 14. Steps after acceptance

1. A spec PR (protocol.md §1, §2.2, §2.4, §2.5, §4.1, the review log) with test vectors.
2. Core: key generation and storage, the `qpk`/`qpkh` fields, hybrid open and seal, linking, and the matrix cases. That's step 1.
3. Measurements on a laptop, a Raspberry Pi 4 and a Jetson Nano, which decide Q1 before step 2.
4. Step 2 in a later release.
5. Docs: what's protected, and how to get post-quantum TLS on a relay.
