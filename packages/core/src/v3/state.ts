// Copyright 2026 Ix Infrastructure Inc.
//
// Store-level operations over TrustStoreV3: identity chains and views,
// resolvers for signer checks, friendships, blocks, and circle state
// (bootstrap, own joins and leaves, bundles, the owner's proposal inbox).
// Pure apart from the injected store.

import { fail, P2PError } from "../errors.js";
import { decodeTyped, jwsHash, nowSec, TYP3, userIdFromIk, type TimeOptions } from "./base.js";
import { b64uDecode } from "../encoding.js";
import { decodeJws } from "../jws.js";
import {
  applyMembership,
  applyProposals,
  buildCircleBundle,
  CircleChain,
  decideOpenJoin,
  type OpenJoinDecision,
  type OpenJoinLimiter,
  circlePolicy,
  joinCapFitsPolicy,
  OPEN_JOIN_CAP_MAX_TTL_SEC,
  OPEN_JOIN_CAP_RENEW_SEC,
  type VerifiedCircleVersion,
  membershipFact,
  parseCircleVersion,
  standsInCircle,
  verifyMembershipStatement,
  verifyProposal,
  type ApplyProposalsResult,
  type CircleChainOptions,
  type CircleReceiveResult,
  type MembershipBook,
  type VerifiedMembership,
  type VerifiedProposal,
} from "./circles.js";
import { unfriendApplies, verifyFriendshipV3, verifyInviteV3, type VerifiedFriendshipV3, type VerifiedInviteV3 } from "./friends.js";
import { verifyDeviceCertV3 } from "./device.js";
import { assertNotFailClosed, docCertFor, identityFreshness, IdentityChain, MAX_CHAIN_VERSIONS, MAX_WALK_ANCHORS, peekIdentityDoc, pendingUsable, usablePendingHeads, verifyIdentityDocSignature, type ChainAddResult, type IdentityView, type VerifiedIdentityDoc } from "./identitydoc.js";
import type { CertResolverV3, IdentityResolver, SignerContext } from "./signers.js";
import type { StoredCapV3, StoredCircleV3, TrustStoreV3 } from "./store.js";

// ---------------------------------------------------------------------------
// Identities

/**
 * Adds a version to the stored chain of its issuer (chain-consistent, §2.5).
 * The read, the add and the write are one atomic store update, so concurrent
 * adds (two fork tips arriving at once) can't lose a version (pre-release review M2).
 */
export async function addIdentityVersion(store: TrustStoreV3, jws: string, opts: TimeOptions = {}): Promise<ChainAddResult> {
  const iss = peekIdentityDoc(jws).iss;
  return store.updateIdentity(iss, (stored) => {
    const chain = stored ? IdentityChain.fromStored(stored, opts) : new IdentityChain(iss);
    const r = chain.add(jws, opts);
    return r.status === "accepted" ? { next: chain.toStored(), result: r } : { result: r };
  });
}

/** §2.5 gap jump (after fetching failed): replaces the held history with this head and flags a history gap. Atomic, like addIdentityVersion. */
export async function jumpIdentity(store: TrustStoreV3, jws: string, opts: TimeOptions = {}): Promise<VerifiedIdentityDoc> {
  const iss = peekIdentityDoc(jws).iss;
  return store.updateIdentity(iss, (stored) => {
    const chain = stored ? IdentityChain.fromStored(stored, opts) : new IdentityChain(iss);
    const doc = chain.jumpTo(jws, opts);
    return { next: chain.toStored(), result: doc };
  });
}

/**
 * What a fetch returns: either one list, or one list per relay
 * (`Record<relay URL, JWS[]>`, pre-release review S1). refreshIdentity asks each
 * relay separately (`relays` holds just that relay); a single list is taken
 * as that relay's answer, so plain fetchers keep working.
 */
export type FetchResult = readonly string[] | Readonly<Record<string, readonly string[]>>;

/** Fetches identity document versions (tips, and whatever chain they hold) for `userId` from the given relays. */
export type TipsFetcher = (userId: string, relays: readonly string[]) => Promise<FetchResult>;

/**
 * The §5.6 chain walk: `GET .../identity/<userId>/chain?to=<jwsHash>&n=<n>`
 * on the given relays, returning the versions walked back from `to` along
 * `prev` (and `merge`).
 */
export type ChainFetcher = (userId: string, relays: readonly string[], to: string, n: number) => Promise<FetchResult>;

/**
 * Network I/O for refreshIdentity, injected: a tips fetcher, optionally
 * with a chain walker (needed to fill gaps over anchored or forked history).
 */
export type IdentityFetcher = TipsFetcher | { tips: TipsFetcher; chain?: ChainFetcher };

/** How many versions one chain request asks for, and keeps per relay (§5.6: n <= 64). */
export const CHAIN_WALK_PAGE = 64;
/** Upper bound on chain requests per refresh. */
export const CHAIN_WALK_MAX_REQUESTS = 32;
/** Valid tips kept per relay, highest `ver` first (review S1). */
export const MAX_TIPS_PER_RELAY = 8;
/** Entries examined per relay response (signature checks), highest claimed `ver` first. */
export const MAX_EXAMINED_PER_RELAY = 256;
/** Upper bound on documents a refresh examines in all. */
export const MAX_REFRESH_DOCS = 1024;
/**
 * Upper bound on a refresh's local work (fetch time doesn't count, S1), spent twice over at most: once
 * on checking the relays' answers (`checkMs`, by default the same: half for the tips phase, half for
 * the chain walk, each half split evenly between the relays, so one relay's junk can't spend another's
 * share), and once on chain work (building the held chain, placing documents; `budgetMs`).
 */
export const REFRESH_BUDGET_MS = 2000;
/** Documents the chain walk may examine per relay, in all, apart from the tips phase (pre-release review). */
export const WALK_ALLOWANCE_PER_RELAY = 256;
/** Default per-relay fetch timeout; a relay that doesn't answer in time is skipped (S1). */
export const RELAY_FETCH_TIMEOUT_MS = 5000;
/** The walk's final probe covers at most twice this many unsettled gaps, hash-only, in turns by sending relay (#67). */
export const WALK_PROBE_GAPS = 4;

/** refreshIdentity's result: the view, and whether the work bound cut the refresh short. */
export type RefreshedView = IdentityView & {
  /** True when the work budget or document cap was hit: what was placed is committed, but the head may be stale. */
  incomplete?: boolean;
  /** The listed relays that answered the tips request (pre-release review). */
  answeredRelays: string[];
  /**
   * #67, on an incomplete result: the relays that sent a signature-valid version of this identity the refresh
   * left unconnected to the held history. The same list rides on a `chain-broken` failure (`unconnectedRelays`
   * on the thrown error). Evidence only about what each relay itself sent: one relay can't put another here.
   */
  unconnectedRelays?: string[];
  /**
   * #67 review F1, on an incomplete result (and on a `chain-broken` error, unconnectedVersionsOf): every
   * verified version above the held head left unconnected, with the relays that sent it.
   */
  unconnectedVersions?: UnconnectedVersion[];
  /**
   * #79 (own identity only, `opts.own`), on an incomplete result: when the refresh was held back because a current
   * version it would have left out lists less than the head that doesn't connect to it, the relays that sent that
   * head but none of the versions it would have left out. Evidence only about what each relay itself sent; the
   * owner's client may set them aside before a rotation, as it does unconnectedRelays.
   */
  heldBackBy?: string[];
  /**
   * With heldBackBy: the versions (jwsHash) the refresh would have left out, that those relays didn't send. The owner's
   * client sets heldBackBy aside before a rotation only when one of these is a version its own devices published (#92
   * follow-up): its own current tip against a key thief's head.
   */
  heldBackFor?: string[];
  /**
   * With heldBackBy: the head those relays sent, that the refresh was held back for (its jwsHash, devices and key
   * holders). The
   * owner's client trusts a left-out version by its publisher's provenance only when that head leaves its own device
   * out as a key holder (#79: a thief's head against the owner's devices, not the owner revoking another device).
   */
  heldBackHead?: HeldBackHead;
};

/** RefreshedView.heldBackHead. */
export interface HeldBackHead {
  hash: string;
  keyholders: string[];
  /**
   * #99: the devices it lists. The owner's client counts its own published tip against this head only when the head
   * lists every device that tip lists (it revoked none of them). Undefined from an older core: treated as unknown.
   */
  devices?: string[];
}

/** A verified version a refresh left unconnected above the held head, and the relays that sent it (#67). */
export interface UnconnectedVersion {
  ver: number;
  relays: string[];
}

/** The unconnected versions a failed refresh reports (#67); empty when none or not such a failure. */
export function unconnectedVersionsOf(e: unknown): UnconnectedVersion[] {
  const v = (e as { unconnectedVersions?: unknown } | null)?.unconnectedVersions;
  return Array.isArray(v) ? (v as UnconnectedVersion[]) : [];
}

/** #79: the relays a `chain-broken` refresh of our own identity was held back for (RefreshedView.heldBackBy). */
export function heldBackByOf(e: unknown): string[] {
  const r = (e as { heldBackBy?: unknown } | null)?.heldBackBy;
  return Array.isArray(r) ? r.filter((x): x is string => typeof x === "string") : [];
}

/** The versions a `chain-broken` refresh of our own identity was held back for (RefreshedView.heldBackFor). */
export function heldBackForOf(e: unknown): string[] {
  const r = (e as { heldBackFor?: unknown } | null)?.heldBackFor;
  return Array.isArray(r) ? r.filter((x): x is string => typeof x === "string") : [];
}

/** The head a `chain-broken` refresh of our own identity was held back for (RefreshedView.heldBackHead), or undefined. */
export function heldBackHeadOf(e: unknown): HeldBackHead | undefined {
  const h = (e as { heldBackHead?: unknown } | null)?.heldBackHead as { hash?: unknown; keyholders?: unknown; devices?: unknown } | undefined;
  if (!h || typeof h.hash !== "string" || !Array.isArray(h.keyholders)) return undefined;
  const strs = (a: unknown[]) => a.filter((x): x is string => typeof x === "string");
  return { hash: h.hash, keyholders: strs(h.keyholders), ...(Array.isArray(h.devices) ? { devices: strs(h.devices) } : {}) };
}

/** The relays a failed refresh names as having sent versions it couldn't connect (#67); empty when none or not such a failure. */
export function unconnectedRelaysOf(e: unknown): string[] {
  const r = (e as { unconnectedRelays?: unknown } | null)?.unconnectedRelays;
  return Array.isArray(r) ? r.filter((x): x is string => typeof x === "string") : [];
}

/** #79: what a refresh of our own identity was held back for (RefreshedView.heldBackBy, heldBackFor, heldBackHead). */
interface HeldBack {
  by: string[];
  for: string[];
  head: HeldBackHead;
}

function heldBackFields(h: HeldBack | undefined): Pick<RefreshedView, "heldBackBy" | "heldBackFor" | "heldBackHead"> {
  return h ? { heldBackBy: h.by, heldBackFor: h.for, heldBackHead: h.head } : {};
}

function forRelay(result: FetchResult | undefined, relay: string): readonly string[] {
  if (result === undefined) return [];
  if (Array.isArray(result)) return result;
  const r = (result as Readonly<Record<string, readonly string[]>>)[relay];
  return Array.isArray(r) ? r : [];
}

async function withTimeout<T>(p: Promise<T>, ms: number): Promise<T | undefined> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<undefined>((resolve) => {
    timer = setTimeout(() => resolve(undefined), ms);
  });
  try {
    return await Promise.race([p.catch(() => undefined), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Refreshes a user's identity from the relays its stored chain lists, the
 * relays a cached provisional entry lists, or `opts.relays`, and returns the
 * view that results. This (or an approval re-verification, which calls it)
 * is the only way a stranger's identity enters the identity store, and it
 * uses what the relays return, never a bundled document (review N1).
 *  - Each relay is asked separately, with its own timeout (a relay that
 *    doesn't answer is skipped), and its answer is capped on its own: the
 *    highest-`ver` signature-valid tips first, at most 8 per relay, so one
 *    slow or hostile relay can't push out another relay's revoking head
 *    (review S1).
 *  - Hostile input is cheap to reject (review R2): every document's signature,
 *    `iss == H(ik) == userId` and the held `ik` are checked before any chain
 *    work, and the refresh's local work is bounded (1024 documents; 2 s of
 *    signature checks, 1 s for the tips and 1 s for the chain walk, each split
 *    evenly between the relays; 2 s of chain work; never counting fetch time).
 *    Each relay's share of the checks is its own (T1): on slow hardware, where
 *    checking a hostile relay's junk takes longer, that relay is cut short,
 *    never the honest relay after it, and every relay gets at least one check
 *    (in the walk: until its share is spent, then it is asked no more). The
 *    walk checks the oldest versions first, so whatever it checks connects to
 *    the held chain and is committed. Running out of chain work, or a walk cut
 *    short with a gap left, commits what was placed and returns
 *    `incomplete: true`: a later refresh goes on from there. Cut short means
 *    the request cap, or a gap that isn't settled: settled means every relay
 *    was asked for its missing version (relays not asked during the walk are
 *    probed, hash-only, at most 8 gaps in turns by sending relay) and none
 *    sent it; a silent relay counts as not holding it unless it gave the walk
 *    documents (#67 re-review G2). A junk relay cut short on every page never
 *    makes a genuine gap "incomplete" (#35).
 *    Accepted residual (#65 review, recorded in #67): a hostile relay can
 *    replay genuine documents it got elsewhere, spend its share, then stay
 *    silent on the probe, and so keep a GENUINE gap (one no relay can fill)
 *    "incomplete" rather than chain-broken. Liveness only: only connected
 *    versions are committed and an incomplete refresh never counts for
 *    approval; a junk relay that never gave a valid document can't do it.
 *  - #67, a client far behind: where an incomplete refresh's walk stopped is
 *    kept as walk anchors (verified versions not yet connected, at most 16,
 *    never part of the view), and the next refresh walks on from there, so
 *    each refresh makes progress whatever the distance. The walk asks only
 *    for frontier gaps (whose missing version the walk doesn't already
 *    hold); one the relays asked have nothing for is dead for this
 *    refresh, and the next gap is tried. An entry hashing to a version a gap
 *    misses is checked even past its relay's share (junk can't hash to one;
 *    once per version per refresh; at most 64 per relay per refresh). The
 *    walk's requests are shared in turns between the relays that supplied
 *    the gaps, so one relay's unfillable gaps can't use up the request cap.
 *    The result names the relays that sent a version left on a dead gap
 *    (asked of every other relay, held by none: `unconnectedRelays`, also on
 *    a `chain-broken` error, unconnectedRelaysOf), and lists every version
 *    left unconnected above the head with its senders (`unconnectedVersions`).
 *  - An incomplete refresh records the verified tips above the stored head as
 *    pending heads (#35): while any is above the head, the view trusts only
 *    the devices and key holders every one lists, so a committed intermediate
 *    version can't trust what a newer one already revoked. A complete refresh
 *    answered by a majority of the held view's relays clears them (a minority's
 *    only drops those its head reached); one issued in the future or past its
 *    `exp` is ignored; a client's reads of its own identity ignore them
 *    (getIdentityView `ignorePending`, storeSignerContext `own`). Each is
 *    stored with the relays that sent it (#78, local only); with `own`, a
 *    majority's complete refresh keeps those a silent relay sent.
 *  - The held chain is built and verified once; documents are placed in
 *    `ver` order, each once. Gaps are filled by walking back with the §5.6
 *    chain request.
 *  - A version the chain rules REJECT is never adopted (N6).
 *  - When the newest version still can't be fitted: over no history, or
 *    only unanchored history (re-checked at commit, S4), the client jumps to
 *    it (carrying a revocation denylist); over anchored or forked history it
 *    fails closed with `chain-broken` (N7), leaving the jump to an explicit
 *    jumpIdentity. Placement never applies the L5 replacement itself (#79):
 *    a version that would replace unanchored history waits as a gap, the walk
 *    also asks for the parents of the unanchored roots it would drop, and the
 *    replacement (no history gap while what is held is still unanchored)
 *    happens only at the end, carrying what every held branch revoked. A
 *    version a held unanchored root names as its parent is placed below it
 *    (IdentityChain.add), so the walk needn't reach version 1. When the
 *    versions can't be connected, a current version the result would leave
 *    out (a held tip or root, or a served tip left unconnected) doesn't give
 *    way to a head listing a device or key holder it doesn't: the refresh
 *    ends incomplete, nothing is replaced, a newer version is pending. Two
 *    unconnected same-ver tips are kept side by side (a fork).
 *  - #92: a current tip a relay served below the held unanchored head, whose
 *    fetched ancestry shows it revoked a device every held tip lists, is kept
 *    as another root with that ancestry under it (a fork: no tip can descend
 *    from it), so a key holder's head stored first can't keep trusting a
 *    device the owner's later version revoked. When its parent is gone, such
 *    a held-back version narrows the view while current instead, like a
 *    pending head (IdentityChain.noteLeftOut; never for `own`).
 *  - A gap whose missing version is a genesis pruning dropped (a replay of a
 *    long history's pruned versions) is settled, never walked (#81).
 *  - Fails closed if no relay returns anything usable, or if the identity is
 *    in the §2.5 fail-closed state. On success the provisional entry is
 *    dropped.
 *  - Freshness (review T1): an `incomplete` result is NOT a refresh, and
 *    neither is one that only a minority of the listed relays answered
 *    (`answeredRelays` says which did). Only a complete refresh answered by
 *    a majority records `lastRefreshed(store, userId)`, which clients
 *    use to schedule the §2.5 10-minute refresh; an incomplete one leaves it
 *    (and the provisional entry) as it was, so the view isn't mistaken for a
 *    fresh one.
 *  - Real fetchers should implement `chain` (§5.6): without it, a client
 *    more than 8 versions behind can't fill the gap (each relay contributes
 *    at most 8 tips) and fails closed with `chain-broken`.
 */
export async function refreshIdentity(
  store: TrustStoreV3,
  userId: string,
  fetch: IdentityFetcher,
  opts: TimeOptions & {
    relays?: readonly string[];
    /** Per-relay fetch timeout (default RELAY_FETCH_TIMEOUT_MS). */
    fetchTimeoutMs?: number;
    /** Work bounds (defaults MAX_REFRESH_DOCS, REFRESH_BUDGET_MS). */
    maxDocs?: number;
    /** Chain work: building the held chain and placing documents (default REFRESH_BUDGET_MS). */
    budgetMs?: number;
    /**
     * Signature checks of the relays' answers: half for the tips phase, half for the chain walk, each
     * half split evenly between the relays (each relay's share is its own). Default: `budgetMs`, so
     * passing only `budgetMs` bounds both, and a refresh's local work stays within twice it; tests pass
     * a smaller `checkMs` to stand in for slower hardware.
     */
    checkMs?: number;
    /**
     * #125: the monotonic clock (milliseconds) the work bounds are metered with. Default
     * `performance.now`. Tests pass a clock that advances by a fixed amount per read, so a given amount
     * of work always counts as the same time, on any runner and under any load: a slower machine is then
     * modelled exactly, instead of depending on how busy the test machine happens to be.
     */
    clock?: () => number;
    /**
     * #78: `userId` is the refreshing client's own identity. A complete refresh answered by a majority then
     * keeps the pending heads a relay that didn't answer sent (with only those senders): the owner's view
     * never uses pending heads (re-review N1), and its strict refresh won't build below one while the relay
     * that sent it stays silent.
     */
    own?: boolean;
  } = {},
): Promise<RefreshedView> {
  const now = opts.now ?? nowSec();
  const timeoutMs = opts.fetchTimeoutMs ?? RELAY_FETCH_TIMEOUT_MS;
  const tipsOf = typeof fetch === "function" ? fetch : fetch.tips;
  const chainOf = typeof fetch === "function" ? undefined : fetch.chain;

  // Local work is metered section by section; awaits on the network aren't counted.
  let cpuMs = 0;
  let sectionStart = 0;
  let exhausted = false;
  const maxDocs = opts.maxDocs ?? MAX_REFRESH_DOCS;
  const budgetMs = opts.budgetMs ?? REFRESH_BUDGET_MS;
  const checkMs = opts.checkMs ?? budgetMs;
  const clock = opts.clock ?? (() => performance.now());
  let examined = 0;
  const begin = () => {
    sectionStart = clock();
  };
  const end = () => {
    cpuMs += clock() - sectionStart;
  };
  /** CPU and chain work: stops admission and placement. */
  const overBudget = () => {
    if (!exhausted && cpuMs + (clock() - sectionStart) > budgetMs) exhausted = true;
    return exhausted;
  };
  /** The document cap: stops admission only, so admitted documents are still placed. */
  let docsCapped = false;
  const overDocs = () => {
    if (examined >= maxDocs) docsCapped = true;
    return docsCapped;
  };

  const stored = await store.getIdentity(userId);
  begin();
  // The chain is built (and verified) once; all placement happens on it.
  const chain = stored && stored.versions.length > 0 ? IdentityChain.fromStored(stored, { now, skewSec: opts.skewSec }) : new IdentityChain(userId);
  const before = chain.size > 0 ? chain.view() : undefined;
  // Automatic jumps only over nothing or unanchored history (N7).
  const anchoredBefore = chain.size > 0 && chain.anchored;
  end();
  const provisional = await store.getProvisional(userId, now);
  const relays = opts.relays ?? [...new Set([...(before?.relays ?? []), ...(provisional?.relays ?? [])])];
  if (relays.length === 0) fail("identity-unknown", `no relays to refresh ${userId} from`);

  const seen = new Set<string>();
  /**
   * #67: the hashes of the documents each relay sent that name this identity (cheap filter passed), so a
   * version left unconnected at the end can be traced to the relays that sent it, and only to them.
   */
  const sentBy = new Map<string, Set<string>>();
  /** #67 (walk): the versions the current frontier gaps miss; an entry hashing to one is checked even past its relay's share. */
  let wanted = new Set<string>();
  /**
   * Cheap admission of one relay's answer: the entries claiming the highest
   * `ver` are signature-checked first (at most MAX_EXAMINED_PER_RELAY), and
   * the first `keep` valid ones (iss == H(ik) == userId, the held ik) are kept.
   */
  const admit = (
    list: readonly string[],
    keep: number,
    quota: number,
    walk = false,
    shareMs = Infinity,
    relay?: string,
  ): { docs: VerifiedIdentityDoc[]; cut: boolean; used: number; ms: number; unchecked: string[] } => {
    const t0 = clock();
    // An answer to a chain request longer than the request asks for (an honest relay never sends one):
    // dropped before any decoding (#65 review L2).
    if (walk && list.length > keep) return { docs: [], cut: false, used: 0, ms: 0, unchecked: [] };
    const sent = relay === undefined ? undefined : (sentBy.get(relay) ?? sentBy.set(relay, new Set()).get(relay)!);
    // Cheap filters first (pre-release review T2): after the JSON decode, and before
    // any curve work, the payload must name this userId and (when a chain is
    // held) its ik. Foreign-key junk costs a decode and uses no quota.
    const sorted = list
      .filter((j): j is string => typeof j === "string")
      .slice(0, MAX_EXAMINED_PER_RELAY * 4)
      .map((j) => {
        try {
          const p = decodeJws(j).payload;
          if (p.iss !== userId || (before && p.ik !== before.ik)) return undefined;
          const h = jwsHash(j);
          sent?.add(h);
          // Already checked in this refresh (another relay had it, or an earlier walk page), or already in
          // the held chain: no second check.
          if (seen.has(h) || (walk && chain.has(h))) return undefined;
          // Hash first: iss must be the fingerprint of the ik it names, before any curve work.
          if (typeof p.ik !== "string" || userIdFromIk(b64uDecode(p.ik, 32)) !== userId) return undefined;
          return { j, h, ver: typeof p.ver === "number" ? p.ver : -1 };
        } catch {
          return undefined;
        }
      })
      .filter((x): x is { j: string; h: string; ver: number } => x !== undefined)
      // Tips: the highest claimed ver first (a revoking head can't be pushed out). The walk: the oldest
      // first, so each check can connect to the held chain and be committed even when the walk is cut short.
      .sort((a, b) => (walk ? a.ver - b.ver : b.ver - a.ver));
    const claimed = sorted.slice(0, MAX_EXAMINED_PER_RELAY);
    const out: VerifiedIdentityDoc[] = [];
    let used = 0;
    let cut = false;
    const checked = new Set<string>();
    for (const { j, h } of claimed) {
      if (out.length >= keep) break; // the top `keep` valid ones: complete for this relay
      // Each relay gets its own share of the document cap (T1), so hostile relays can't starve an honest one;
      // the walk has its own document allowance instead. Checking time is each relay's own share too, in the
      // tips phase and in the walk (never one budget for all: a slow machine spending it on hostile relays'
      // junk would starve the honest relay checked last). At least one check per relay, however slow.
      if (used >= quota || (!walk && overDocs()) || (used > 0 && clock() - t0 > shareMs)) {
        cut = true;
        // #67: in the walk, an entry that hashes to the very version a gap misses is still checked, past the
        // share: junk can't hash to one, and each is checked once per refresh (`seen`). Bound: this happens
        // only on the page where the relay's share runs out (it is asked no more after), so at most 64 extra
        // signature checks per relay per refresh, charged to that relay's own share; and only versions signed
        // with the identity key can match a missing version (an identity-key holder could make many). Junk
        // sorted ahead of it (claiming older vers) can't keep it unchecked.
        if (walk && wanted.has(h)) {
          used++;
          examined++;
          checked.add(h);
          try {
            const d = verifyIdentityDocSignature(j);
            if (d.iss === userId && (!before || d.ik === before.ik) && !seen.has(d.hash)) {
              seen.add(d.hash);
              out.push(d);
            }
          } catch (e) {
            if (!(e instanceof P2PError)) throw e;
          }
        }
        if (walk && wanted.size > 0) continue;
        break;
      }
      checked.add(h);
      used++;
      examined++;
      try {
        const d = verifyIdentityDocSignature(j);
        if (d.iss !== userId || (before && d.ik !== before.ik) || seen.has(d.hash)) continue;
        seen.add(d.hash);
        out.push(d);
      } catch (e) {
        if (!(e instanceof P2PError)) throw e;
      }
    }
    // #35: in the walk, the hashes this answer held but never had checked (cut short, or past a cap): the
    // evidence that more time would fill a gap left at the end. (Only answers of at most `keep` entries
    // get this far in the walk.)
    const unchecked = walk ? sorted.filter((x) => !checked.has(x.h)).map((x) => x.h) : [];
    return { docs: out, cut, used, ms: clock() - t0, unchecked };
  };
  const accepted: string[] = [];
  const rejected = new Set<string>();
  let gaps: { d: VerifiedIdentityDoc; need: string }[] = [];
  /** New documents in ver order, each once, then one pass over the earlier gaps. */
  /**
   * New documents and the earlier gaps, each tried once per pass: oldest first (a version connects onto its
   * parent), then, while a pass placed something, again the other way round (on unanchored history a version
   * is also placed below the root naming it, #79, so a walk page that stops short of version 1 still extends
   * the root downward). Each further pass places at least one document, within the chain-work budget.
   */
  const place = (docs: VerifiedIdentityDoc[]) => {
    let pending = [...docs, ...gaps.map((g) => g.d)].sort((a, b) => a.ver - b.ver);
    let next: typeof gaps = [];
    for (let progress = true, up = true; progress && pending.length > 0; up = !up) {
      progress = false;
      next = [];
      for (const d of up ? pending : [...pending].reverse()) {
        if (overBudget()) break; // the rest stays unplaced; what was placed is committed
        try {
          // #79: no L5 replacement while placing: a higher version that doesn't chain waits as a gap, so it can't
          // drop a version this refresh also fetched before that version's ancestry is walked (the end decides).
          const r = chain.add(d.jws, { now, skewSec: opts.skewSec, replace: false });
          if (r.status === "gap") next.push({ d, need: r.need });
          else if (r.status === "accepted") {
            accepted.push(d.jws);
            progress = true;
          }
        } catch (e) {
          if (!(e instanceof P2PError)) throw e;
          rejected.add(d.hash); // never adopted, not even by a jump (N6)
        }
      }
      if (exhausted) break;
      pending = next.map((g) => g.d).sort((a, b) => a.ver - b.ver);
    }
    gaps = next.sort((a, b) => a.d.ver - b.d.ver);
  };
  const answeredRelays = new Set<string>();
  /** Per-relay document allowance of the chain walk, separate from the tips phase (pre-release review). */
  const walkLeft = new Map(relays.map((r) => [r, WALK_ALLOWANCE_PER_RELAY]));
  /** Per-relay checking time of the whole walk (all its pages): half of checkMs, each relay its own share. */
  const walkTimeLeft = new Map(relays.map((r) => [r, checkMs / 2 / relays.length]));
  /** Relays whose walk share (time or allowance) is spent: asked no more, save the final probe. */
  const spent = (r: string) => walkTimeLeft.get(r)! <= 0 || walkLeft.get(r)! <= 0;
  /**
   * #35: the hashes of entries the walk was given but never checked (a relay cut short by its share, or a
   * spent relay's probe). A gap left at the end is "cut short, try again" only when its missing version is
   * among them: a junk relay is cut on every page, but its junk never hashes to a real missing version,
   * so it can't turn a genuine gap (pruned history) into "incomplete" forever.
   */
  const walkUnchecked = new Set<string>();
  /** Relays that gave the walk at least one valid document (a junk relay never does; #65 review L3). */
  const walkSupplied = new Set<string>();
  /** Relays the last walk page asked (#67: none means every relay's walk share is spent). */
  let lastAsked = 0;
  /** #67: for each missing version the walk asked for (a page or the probe), the relays that answered that request. */
  const askedFor = new Map<string, Set<string>>();
  const noteAsked = (need: string, r: string) => (askedFor.get(need) ?? askedFor.set(need, new Set()).get(need)!).add(r);
  /** #67 review G2: for each missing version, the relays asked for it at all (answering or not). */
  const attemptedFor = new Map<string, Set<string>>();
  const noteAttempted = (need: string, r: string) => (attemptedFor.get(need) ?? attemptedFor.set(need, new Set()).get(need)!).add(r);
  const fetchEach = async (f: (relay: string) => Promise<FetchResult>, keep: number, walk = false, need?: string): Promise<VerifiedIdentityDoc[]> => {
    // The walk asks only relays with walk time and allowance left: a relay whose share is spent (it had
    // its check) is asked no more, so the time bound holds page by page.
    const asked = walk ? relays.filter((r) => !spent(r)) : relays;
    if (walk) lastAsked = asked.length;
    if (walk && asked.length === 0) return [];
    const answers = await Promise.all(asked.map(async (r) => ({ r, res: await withTimeout(f(r), timeoutMs) })));
    if (!walk) for (const { r, res } of answers) if (res !== undefined) answeredRelays.add(r);
    if (need !== undefined) {
      for (const { r, res } of answers) {
        noteAttempted(need, r);
        if (res !== undefined) noteAsked(need, r);
      }
    }
    // T1: the remaining tips-phase allowance is split evenly between the relays.
    const quota = Math.floor((maxDocs - examined) / relays.length);
    if (!walk && quota <= 0) {
      docsCapped = true;
      return [];
    }
    // Checking time is each relay's own share, in the tips phase and over the whole walk; it never counts
    // against the chain-work budget (placement), so no relay's junk can use up another's.
    const share = checkMs / 2 / relays.length;
    const results = answers.map(({ r, res }) => {
      const q = walk ? walkLeft.get(r)! : quota;
      const a = admit(forRelay(res, r), keep, q, walk, walk ? walkTimeLeft.get(r)! : share, r);
      if (walk) {
        walkLeft.set(r, q - a.used);
        walkTimeLeft.set(r, walkTimeLeft.get(r)! - a.ms);
        for (const h of a.unchecked) walkUnchecked.add(h);
        if (a.docs.length > 0) walkSupplied.add(r);
      }
      return { answered: res !== undefined, ...a };
    });
    // Complete as long as one relay that answered was examined in full; a
    // relay cut short by its quota (junk) doesn't make the refresh incomplete.
    // In the walk, a page that still brought valid documents is progress: the
    // next page goes on from there (a slow machine checks fewer per page), and
    // the walk ends incomplete only if a gap is left whose missing version a
    // relay was cut short before checking (walkUnchecked, #35).
    const answered = results.filter((x) => x.answered);
    const docs = results.flatMap((x) => x.docs);
    if (!walk && answered.length > 0 && answered.every((x) => x.cut)) docsCapped = true;
    return docs;
  };

  const tips = await fetchEach((r) => tipsOf(userId, [r]), MAX_TIPS_PER_RELAY);
  if (tips.length === 0 && !exhausted && !docsCapped) fail("identity-unknown", `no listed relay returned a valid identity document for ${userId}`);
  // #67: where the last incomplete refresh's walk stopped. Placed with the tips (each fully verified and
  // chain-checked by `place`, like any fetched version), so the walk goes on from there instead of from the
  // tips again, and a client further behind than one refresh's walk still catches up, refresh by refresh.
  const anchors = chainOf ? chain.walkAnchors() : [];
  for (const a of anchors) {
    seen.add(a.hash);
    // Who sent it, in an earlier refresh (#67 re-review G2): its walk turns stay with those relays.
    for (const r of chain.walkAnchorRelays(a.hash)) if (relays.includes(r)) (sentBy.get(r) ?? sentBy.set(r, new Set()).get(r)!).add(a.hash);
  }
  begin();
  place([...tips, ...anchors]);
  end();
  // Walk back with the chain request (§5.6), per relay, on the walk's own allowance (pre-release review),
  // from the LOWEST gap first: filling it connects the most versions, and a hostile majority's tips can't use
  // the allowance up. Only frontier gaps are asked for (#67): the version they miss isn't one the walk already
  // holds as a gap (or one the chain rules rejected). A gap no relay asked has anything new for is dead for
  // this refresh, and the walk tries the next one (#67: stalling on the lowest gap no longer abandons another
  // branch's). (A gap below the oldest held version is still walked: the walk can reach a genesis and anchor
  // the history from there, as a restore during a fork does.)
  //
  // The requests are shared fairly between the relays that supplied the gaps (#67 review, T1): the walk takes
  // turns, each turn asking for the lowest open gap among the documents one relay sent (anchors, sent by
  // none this time, take a turn of their own). So a relay sending many versions whose gaps no relay can fill
  // (an identity-key holder's forgeries) can't use up the shared request cap before another relay's gap is
  // asked for.
  //
  // #81: a gap whose missing version is a genesis pruning dropped (anchoredGenesis) is known history that is
  // never stored again, so no relay can fill it: it is never asked for and counts as settled (a replay of a
  // long history's pruned versions can't keep every refresh incomplete).
  //
  // #79: over unanchored history, a version left on a gap above the held head would replace the held history
  // at the end (L5, or a jump), and what an unanchored root (a held version whose parent isn't held) revoked
  // can't be carried without its parent. So once no ordinary gap is left to ask for, the walk asks for those
  // roots' parents too (`rootFrontier`), in the same turns: then the replacement carries what the root's branch
  // revoked (a revoking owner's version can't be dropped by a key thief's higher branch), or the walk connects
  // both branches and the view shows the fork. Unsettled, they keep the refresh incomplete like a gap.
  const dead = new Set<string>();
  const byVer = (a: { d: VerifiedIdentityDoc; need: string }, b: { d: VerifiedIdentityDoc; need: string }) => a.d.ver - b.d.ver || (a.need < b.need ? -1 : 1);
  const frontier = () => {
    const held = new Set(gaps.map((g) => g.d.hash));
    return gaps.filter((g) => !held.has(g.need) && !rejected.has(g.need) && !chain.isPrunedGenesis(g.need)).sort(byVer);
  };
  const servedTip = new Set(tips.map((d) => d.hash));
  const rootFrontier = () => {
    // At the cap a root's parent wouldn't be kept (it would be pruned at once): not asked for, so settled.
    if (gaps.length === 0 || chain.size === 0 || chain.size >= MAX_CHAIN_VERSIONS || chain.anchored) return [];
    const headVer = chain.view().head.ver;
    // Only when something would replace the held history, or a tip a relay served is left unconnected (the end's
    // check below would hold the refresh back for it: walking the roots down connects an honest one).
    if (!gaps.some((g) => g.d.ver > headVer || servedTip.has(g.d.hash))) return [];
    const held = new Set(gaps.map((g) => g.d.hash));
    return chain
      .roots()
      .filter((g) => !held.has(g.need) && !rejected.has(g.need))
      .sort(byVer);
  };
  const sentByAny = (h: string) => relays.some((r) => sentBy.get(r)?.has(h));
  let turn = 0;
  const pick = (open: { d: VerifiedIdentityDoc; need: string }[]) => {
    const live = open.filter((g) => !dead.has(g.need));
    const owners = relays.length + 1; // each relay, then the anchors
    for (let i = 0; i < owners; i++) {
      const o = (turn + i) % owners;
      const mine = live.find((g) => (o < relays.length ? sentBy.get(relays[o])?.has(g.d.hash) : !sentByAny(g.d.hash)));
      if (mine) {
        turn = (o + 1) % owners;
        return mine;
      }
    }
    return undefined;
  };
  /** Whether the history was anchored when the walk first asked for a root's parent (#79 review; see replaceTo). */
  let anchoredBeforeRoots: boolean | undefined;
  /** rootFrontier, its chain work metered like placement (it reads the view and every held version). */
  const roots = () => {
    begin();
    const r = rootFrontier();
    overBudget();
    end();
    return r;
  };
  let requests = 0;
  for (; chainOf && gaps.length > 0 && !exhausted && requests < CHAIN_WALK_MAX_REQUESTS; requests++) {
    let open = frontier();
    let next = pick(open);
    if (!next) {
      open = roots();
      next = pick(open);
      if (next && anchoredBeforeRoots === undefined) anchoredBeforeRoots = chain.anchored;
    }
    if (!next) break;
    wanted = new Set(open.map((g) => g.need));
    const page = await fetchEach((r) => chainOf(userId, [r], next.need, CHAIN_WALK_PAGE), CHAIN_WALK_PAGE, true, next.need);
    if (page.length === 0) {
      // Every relay's walk share spent: stop here (the probe below). Otherwise the relays asked had nothing
      // new for this gap: try the next one.
      if (lastAsked === 0) break;
      dead.add(next.need);
      continue;
    }
    begin();
    place(page);
    end();
  }
  // A gap left at the end is SETTLED (#67 review G2) when no relay sent its missing version (checked or not)
  // and every relay was asked for it; a relay that didn't answer counts as not holding it (otherwise one could
  // force "incomplete" by staying silent), except one that gave the walk valid documents (#65 review L3). Any
  // frontier gap not settled makes the walk "cut short": incomplete, so what was placed is committed and the
  // next refresh goes on (never chain-broken, which would throw before the commit). A junk relay can't keep a
  // genuine gap (pruned history) unsettled: its junk never hashes to the missing version.
  //
  // So the relays not yet asked for a frontier gap (those whose walk share ran out, typically) are probed for
  // it, hashes only (no signature check, so the time bound holds): at most 2 * WALK_PROBE_GAPS gaps, taken in
  // turns by the relay that sent them (#67 review G2: one relay's many gaps can't take every probe).
  const sentByAnyRelay = (h: string) => walkUnchecked.has(h) || relays.some((r) => sentBy.get(r)?.has(h));
  const settled = (need: string) => chain.isPrunedGenesis(need) || (!sentByAnyRelay(need) && relays.every((r) => attemptedFor.get(need)?.has(r)));
  /** Every gap the end still depends on: the ordinary frontier, and the unanchored roots a replacement would drop (#79). */
  const openGaps = () => [...frontier(), ...roots()];
  let probeUnanswered = false;
  if (chainOf && !exhausted && gaps.length > 0) {
    wanted = new Set();
    const unsettled = openGaps().filter((g) => !settled(g.need));
    const toProbe: typeof unsettled = [];
    const owners = relays.length + 1;
    for (let round = 0; toProbe.length < 2 * WALK_PROBE_GAPS && round < unsettled.length; round++) {
      let added = false;
      for (let o = 0; o < owners && toProbe.length < 2 * WALK_PROBE_GAPS; o++) {
        const g = unsettled.find((x) => !toProbe.includes(x) && (o < relays.length ? sentBy.get(relays[o])?.has(x.d.hash) : !sentByAny(x.d.hash)));
        if (g) {
          toProbe.push(g);
          added = true;
        }
      }
      if (!added) break;
    }
    for (const g of toProbe) {
      const ask = relays.filter((r) => !attemptedFor.get(g.need)?.has(r));
      const answers = await Promise.all(ask.map(async (r) => ({ r, res: await withTimeout(chainOf(userId, [r], g.need, CHAIN_WALK_PAGE), timeoutMs) })));
      for (const { r, res } of answers) {
        noteAttempted(g.need, r);
        if (res !== undefined) noteAsked(g.need, r);
        if (res === undefined && walkSupplied.has(r)) probeUnanswered = true;
        for (const h of admit(forRelay(res, r), CHAIN_WALK_PAGE, 0, true, 0, r).unchecked) walkUnchecked.add(h);
      }
    }
  }
  // (Without a chain fetcher there is no walk: a gap left is a real one, as before.)
  const walkCut = chainOf !== undefined && (requests >= CHAIN_WALK_MAX_REQUESTS || probeUnanswered || openGaps().some((g) => !settled(g.need)));
  if (gaps.length > 0 && walkCut) docsCapped = true;
  /**
   * #67: the relays that sent a version left on a DEAD gap: its missing version was asked of every relay
   * (each answered, the sender too: a relay that timed out is never named) and no relay had it. Never for what the request cap, the budget or a spent share
   * left unasked or unchecked (#67 review F1: an honest relay whose genuine gap simply wasn't reached is never
   * named). Each relay is named only for what it sent itself. The owner's client sets such a relay aside
   * when it can't confirm its own head (a listed relay serving versions signed with the identity key that
   * don't connect to its history), and only then speaks of a possible key compromise.
   */
  const unconnectedRelays = () =>
    relays.filter((r) =>
      gaps.some((g) => sentBy.get(r)?.has(g.d.hash) && !sentByAnyRelay(g.need) && relays.every((x) => askedFor.get(g.need)?.has(x))),
    );
  /**
   * #67 review F1: every verified version above the held head left unconnected, with the relays that sent it
   * (none: a walk anchor no relay sent this time). The owner's client won't build on a head below any of
   * them unless every relay that sent it was set aside.
   */
  const unconnectedVersions = () => {
    const headVer = chain.size > 0 ? chain.view().head.ver : -Infinity;
    return gaps.filter((g) => g.d.ver > headVer).map((g) => ({ ver: g.d.ver, relays: relays.filter((r) => sentBy.get(r)?.has(g.d.hash)) }));
  };
  const broken = (msg: string, held?: HeldBack): never => {
    const e = new P2PError("chain-broken", msg);
    Object.assign(e, { unconnectedRelays: unconnectedRelays(), unconnectedVersions: unconnectedVersions(), ...heldBackFields(held) });
    throw e;
  };
  // Counted over the relays the held view lists (re-review R2): a caller may add relays from an unverified
  // hint (a circle link's bundled document), and those must not make up a majority while the identity's
  // own relays are silent. Over the relays asked only when nothing is held, or when the caller asked none
  // the view lists (an explicit override; the CLI and refreshFor always include them).
  const listed = before && relays.some((r) => before.relays.includes(r)) ? before.relays : relays;
  /** How many of the listed relays sent `hash` in this refresh (as a tip or on a walk page). */
  const servedBy = (hash: string) => listed.filter((r) => sentBy.get(r)?.has(hash)).length;
  /**
   * #79: of `candidates`, the current versions a result with head `head` would leave out that `head` lists more
   * than (a device or key holder they don't), where nothing connects them: held back only when such a version has
   * at least as much relay support as the head, or the head lacks a majority of the listed relays (T1, #79
   * third review: one relay replaying a genuine current old version can't hold back a head most listed relays
   * serve, as relays keep at most 128 versions; a thief's relay against the owner's, or a head only a minority
   * serves, still is).
   */
  const leftOutBy = (head: VerifiedIdentityDoc, candidates: Iterable<VerifiedIdentityDoc>) => {
    const headSupport = servedBy(head.hash);
    const headMajority = headSupport * 2 > listed.length;
    return [...candidates].filter(
      (e) =>
        e.hash !== head.hash &&
        !rejected.has(e.hash) &&
        pendingUsable(e, { now, skewSec: opts.skewSec }) &&
        (!headMajority || servedBy(e.hash) >= headSupport) &&
        (head.devices.some((x) => !e.devices.includes(x)) || head.keyholders.some((x) => !e.keyholders.includes(x))),
    );
  };
  /**
   * #79, own identity only: the relays that sent `head` and none of `left` (RefreshedView.heldBackBy), and the
   * versions in `left` (heldBackFor).
   */
  const heldBackOf = (head: VerifiedIdentityDoc, left: readonly VerifiedIdentityDoc[]): HeldBack | undefined => {
    const by = opts.own && left.length > 0 ? relays.filter((r) => sentBy.get(r)?.has(head.hash) && !left.some((e) => sentBy.get(r)?.has(e.hash))) : [];
    return by.length > 0 ? { by, for: left.map((e) => e.hash), head: { hash: head.hash, keyholders: [...head.keyholders], devices: [...head.devices] } } : undefined;
  };

  // The newest version the relays returned that the chain rules didn't reject.
  const newest = tips.filter((d) => !rejected.has(d.hash)).sort((a, b) => b.ver - a.ver)[0];
  const behind = () => newest !== undefined && (chain.size === 0 || chain.view().head.ver < newest.ver);
  let jumpTo: string | undefined;
  /**
   * #79: the newest version replaces unanchored history (L5, no history gap) rather than being jumped to. Placing
   * left it for here, after the walk: the replacement carries what every held branch revoked, the roots' too.
   */
  let replaceTo = false;
  let incomplete = exhausted || docsCapped;
  const replacing = !incomplete && behind();
  if (replacing) {
    if (!gaps.some((g) => g.d.hash === newest!.hash)) broken(`could not fit ${userId}'s newest version (ver ${newest!.ver})`);
    if (anchoredBefore) {
      // On our own identity, the relays that sent it are reported as held back for (and set aside before a
      // rotation) when it lists more than a current tip we hold, as on unanchored history below.
      broken(
        `${userId}'s newest version (ver ${newest!.ver}) doesn't connect to the held history; jumping is the user's call (jumpIdentity)`,
        heldBackOf(newest!, leftOutBy(newest!, chain.tips())),
      );
    }
  }
  // #79 (and its reviews): a current version that the result would leave out, with nothing connecting it to the
  // head the result would have, doesn't give way to a head listing a device or key holder it doesn't: that is
  // what a key thief's branch keeping a device the owner just revoked (or adding one) looks like, and what the
  // left-out version revoked can't be carried without its ancestry. The refresh ends incomplete instead (no
  // freshness, approvals refused); nothing is replaced, and a newer version is a pending head, so only what
  // both list is trusted. Until the chain connects them or that version expires: at most 30 days, and an
  // honest relay keeps a current version's ancestry, which the walk (rootFrontier) uses to connect it, so an
  // old version replayed can't hold refreshes back longer. A head listing nothing more still wins (L5).
  // What counts:
  //  - replacing (or jumping over) held history: every current held tip and unanchored root (connected or not,
  //    stored earlier or placed now, served again or not), and every current tip a relay served left on a gap;
  //  - otherwise, on unanchored history: every current tip a relay served left on a gap (on anchored history
  //    such a version is old history or a fork, as before).
  // #79 re-review: on unanchored history, a tip a relay served at the head's own `ver` that doesn't connect is a
  // same-ver branch signed with the identity key (which one was placed first is only the order the relays'
  // answers arrived in): kept as another root, so the view shows the fork and trusts only what both list.
  const besideHead: string[] = [];
  /** #92: the versions held back for (leftOut) that aren't held, at or below the head: see IdentityChain.noteLeftOut. */
  let leftOutDocs: VerifiedIdentityDoc[] = [];
  /** #79: see RefreshedView.heldBackBy and heldBackFor. */
  let heldBack: HeldBack | undefined;
  // #92: on unanchored history, a current tip a relay served BELOW the head, left on a gap, whose ancestry this
  // refresh fetched (the walk asked for its parent like any gap's) is placed as another unanchored root with
  // that ancestry under it, when the ancestry proves it is a fork: a device every held tip lists was revoked on
  // its line (IdentityChain.addForkRoot). That is a key holder's head stored first (v8' keeping a device) and the
  // owner's revoking v4 arriving later, the relays keeping only v2 or v3 up: the view intersects the two, as it
  // would had they connected. An honest stale tip is an old version of the head's own line and never revokes
  // what the head lists, so it is never placed this way. Not after the chain-work budget is spent.
  /** #92: each fork root placed (by its JWS), with the versions placed under it, to place again at commit. */
  const forkRoots = new Map<string, VerifiedIdentityDoc[]>();
  if (!exhausted && chain.size > 0 && !chain.anchored) {
    begin();
    const headVer = chain.view().head.ver;
    const unplaced = new Map(gaps.map((g) => [g.d.hash, g.d]));
    for (const g of gaps) {
      if (!servedTip.has(g.d.hash) || g.d.ver >= headVer || rejected.has(g.d.hash) || chain.has(g.d.hash) || overBudget()) continue;
      // Its line down through this refresh's unplaced versions, at most a walk page deep (bounded chain work).
      const below: VerifiedIdentityDoc[] = [];
      for (let d = unplaced.get(g.d.prev ?? ""); d && below.length < CHAIN_WALK_PAGE && !below.includes(d); d = d.prev ? unplaced.get(d.prev) : undefined) below.push(d);
      if (below.length === 0) continue;
      try {
        if (chain.addForkRoot(g.d.jws, below, { now, skewSec: opts.skewSec })) {
          forkRoots.set(g.d.jws, below);
          for (const d of [g.d, ...below]) if (chain.has(d.hash) && !accepted.includes(d.jws)) accepted.push(d.jws);
        }
      } catch (e) {
        if (!(e instanceof P2PError)) throw e;
      }
    }
    if (forkRoots.size > 0) gaps = gaps.filter((g) => !chain.has(g.d.hash));
    end();
  }
  if (!incomplete && !replacing && chain.size > 0 && !chain.anchored) {
    begin();
    const headVer = chain.view().head.ver;
    for (const g of gaps) {
      if (!servedTip.has(g.d.hash) || g.d.ver !== headVer || rejected.has(g.d.hash)) continue;
      try {
        if (chain.add(g.d.jws, { now, skewSec: opts.skewSec, replace: false, asRoot: true }).status === "accepted") {
          accepted.push(g.d.jws);
          besideHead.push(g.d.jws);
        }
      } catch (e) {
        if (!(e instanceof P2PError)) throw e;
      }
    }
    if (besideHead.length > 0) gaps = gaps.filter((g) => !chain.has(g.d.hash));
    end();
  }
  if (!incomplete && chain.size > 0 && (replacing || !chain.anchored)) {
    const head = replacing ? newest! : chain.view().head;
    const evidence = new Map<string, VerifiedIdentityDoc>();
    for (const g of gaps) if (servedTip.has(g.d.hash)) evidence.set(g.d.hash, g.d);
    // Strays (#74) aside: a replay of old history below an unanchored head is history, not a branch.
    if (replacing) for (const t of [...chain.tips(), ...chain.roots().map((r) => r.d)]) evidence.set(t.hash, t);
    const leftOut = leftOutBy(head, evidence.values());
    if (leftOut.length > 0) {
      docsCapped = true;
      incomplete = true;
      heldBack = heldBackOf(head, leftOut);
      // #92: those not held narrow the view while current, as pending heads do above the head (noteLeftOut). Not
      // for our own identity, whose view never narrows this way (heldBackBy reports it instead).
      if (!opts.own) leftOutDocs = leftOut.filter((e) => !chain.has(e.hash) && e.ver <= chain.view().head.ver);
    }
  }
  if (replacing && !incomplete) {
    jumpTo = newest!.jws;
    // History anchored only by this refresh's walk below a root (a relay replaying old versions) doesn't turn
    // an L5 replacement into a jump: decided by what was held before that walk.
    replaceTo = !(anchoredBeforeRoots ?? chain.anchored);
  }
  // #35: an incomplete refresh may commit an intermediate version (or none) below the verified tips. Those
  // above the head are recorded as pending heads, so until the stored head reaches them, the view trusts
  // only the devices and key holders each lists too: what they revoke applies now, not after a later
  // refresh. A complete refresh answered by a majority of the listed relays clears them (review M1: one no
  // relay serves any more can't narrow for good); one answered by a minority only drops those its head
  // reached (re-review N2: like freshness, a stale minority answer mustn't lift a revocation).
  const pending = incomplete ? tips.filter((d) => !rejected.has(d.hash)) : [];
  const majority = listed.filter((r) => answeredRelays.has(r)).length * 2 > listed.length;
  // #78: with the relays that sent each one (local only), and for our own identity a majority doesn't clear
  // those a relay that didn't answer sent.
  const sentFrom = (h: string) => relays.filter((r) => sentBy.get(r)?.has(h));
  const pendingChange = (c: IdentityChain) =>
    incomplete
      ? // Both (no short-circuit): pending heads above the head, and left-out versions at or below it (#92).
        [c.notePending(pending, { now, skewSec: opts.skewSec }, sentFrom), c.noteLeftOut(leftOutDocs, { now, skewSec: opts.skewSec })].some(Boolean)
      : majority
        ? c.clearPending(opts.own ? { keepSentBy: relays.filter((r) => !answeredRelays.has(r)) } : {})
        : false;
  // #67: on an incomplete refresh, where the walk stopped, for the next one: the frontier gaps left (where
  // each walked stretch stops), plus the earlier anchors still unplaced (the tops of the stretches walked
  // before, needed again on the way back up), the tips aside (they are fetched again anyway). Not a settled
  // gap (no relay holds its missing version). At most MAX_WALK_ANCHORS, taken in turns by the relay that sent
  // them, lowest first (#67 re-review G2: one relay's many gaps can't push out another's). Cleared by a
  // complete refresh.
  const tipHashes = new Set(tips.map((d) => d.hash));
  const gapHashes = new Set(gaps.map((g) => g.d.hash));
  const wasAnchor = new Set(anchors.map((d) => d.hash));
  const anchorCands =
    incomplete && chainOf
      ? gaps.filter((g) => !tipHashes.has(g.d.hash) && (!gapHashes.has(g.need) || wasAnchor.has(g.d.hash)) && !settled(g.need)).sort((a, b) => a.d.ver - b.d.ver)
      : [];
  const keptAnchors: VerifiedIdentityDoc[] = [];
  for (let progress = true; progress && keptAnchors.length < MAX_WALK_ANCHORS; ) {
    progress = false;
    for (let o = 0; o <= relays.length && keptAnchors.length < MAX_WALK_ANCHORS; o++) {
      const g = anchorCands.find((x) => !keptAnchors.includes(x.d) && (o < relays.length ? sentBy.get(relays[o])?.has(x.d.hash) : !sentByAny(x.d.hash)));
      if (g) {
        keptAnchors.push(g.d);
        progress = true;
      }
    }
  }
  const anchorChange = (c: IdentityChain) => c.setWalkAnchors(keptAnchors, (h) => relays.filter((r) => sentBy.get(r)?.has(h)));
  const stateChange = (c: IdentityChain) => {
    const a = pendingChange(c);
    const b = anchorChange(c);
    return a || b;
  };
  // Commit once, re-applied onto whatever is stored by now. Nothing new and no jump (the usual
  // refresh): nothing to write, and no need to queue for the store's lock to find that out.
  const unchanged = accepted.length === 0 && jumpTo === undefined && chain.size > 0 && !stateChange(chain);
  const jumped = unchanged ? false : await store.updateIdentity(userId, (cur) => {
    const c = cur && cur.versions.length > 0 ? IdentityChain.fromStored(cur, { now, skewSec: opts.skewSec }) : new IdentityChain(userId);
    // S4: whether the stored history is anchored is re-checked here, before our versions are added.
    const anchoredAtCommit = c.size > 0 && c.anchored;
    for (const j of accepted) {
      try {
        // #92: a fork root is placed again with the versions under it (each re-checked against what is stored now).
        const below = forkRoots.get(j);
        if (below !== undefined) c.addForkRoot(j, below, { now, skewSec: opts.skewSec });
        else c.add(j, { now, skewSec: opts.skewSec, replace: false, asRoot: besideHead.includes(j) });
      } catch (e) {
        if (!(e instanceof P2PError)) throw e;
      }
    }
    let didJump = false;
    let replaced = false;
    if (jumpTo !== undefined && !anchoredAtCommit && (c.size === 0 || c.view().head.ver < newest!.ver)) {
      if (replaceTo) {
        // L5 (#79): no history gap; carries the same denylist as a jump. Only over what was stored unanchored.
        c.replaceWith(jumpTo, { now, skewSec: opts.skewSec });
        replaced = true;
      } else {
        c.jumpTo(jumpTo, { now, skewSec: opts.skewSec });
        didJump = true;
      }
    }
    const narrowed = c.size > 0 && stateChange(c);
    // Nothing new: the stored chain stays as it is, with no write (every write is an fsync under
    // the store's cross-process lock, which every p2p process of the home queues for).
    if (accepted.length === 0 && !didJump && !replaced && !narrowed && cur) return { result: false };
    return { next: c.toStored(), result: didJump };
  });
  const view = await getIdentityView(store, userId, { now });
  if (!view) return fail("identity-unknown", `no usable identity document for ${userId}`);
  // What was committed must reach the newest version: a concurrent writer may
  // have anchored the history meanwhile (S4), so versions placed on the
  // in-memory copy might not fit what is stored now.
  if (!incomplete && newest !== undefined && view.head.ver < newest.ver) {
    broken(`${userId}'s newest version (ver ${newest.ver}) doesn't connect to the stored history${jumpTo !== undefined && !jumped ? " (anchored meanwhile)" : ""}`);
  }
  assertNotFailClosed(view.exp, now);
  const answered = [...answeredRelays];
  if (incomplete) {
    return {
      ...view,
      incomplete: true,
      answeredRelays: answered,
      unconnectedRelays: unconnectedRelays(),
      unconnectedVersions: unconnectedVersions(),
      ...heldBackFields(heldBack),
    };
  }
  await store.deleteProvisional(userId);
  // Freshness needs a majority of the listed relays (pre-release review): with an
  // honest relay unreachable, a stale answer from a minority isn't "fresh". Counted over the
  // held view's relays, like clearing pending heads (re-review R2).
  if (majority) await store.markRefreshed(userId, now);
  return { ...view, answeredRelays: answered };
}

/**
 * Results produced by the approval re-verifications, branded with when
 * (review N8): `reverifiedAt` is informational; only this module-private brand
 * proves re-verification, so a caller can't set it. A copy loses it.
 */
const reverified = new WeakMap<object, number>();
/** How recent a re-verification must be for recordFriendshipV3 to accept a provisional friendship. */
export const REVERIFY_MAX_AGE_SEC = 10 * 60;

/** A store-only signer context: rule 6 never falls back to a bundled document. */
function storeOnly(store: TrustStoreV3, opts: TimeOptions & { resolveCert?: CertResolverV3 }): SignerContext {
  return storeSignerContext(store, { now: opts.now, skewSec: opts.skewSec, resolveCert: opts.resolveCert });
}

/** Relays named by a bundled document, so a refresh can find a stranger the cache has since dropped. */
function bundledRelays(bundledDoc: unknown, userId: string): string[] {
  if (typeof bundledDoc !== "string") return [];
  try {
    const d = peekIdentityDoc(bundledDoc);
    return d.iss === userId ? d.relays : [];
  } catch {
    return [];
  }
}

async function refreshFor(store: TrustStoreV3, userId: string, bundledDoc: unknown, fetch: IdentityFetcher, opts: TimeOptions) {
  const known = (await getIdentityView(store, userId))?.relays ?? [];
  const cached = (await store.getProvisional(userId, opts.now ?? nowSec()))?.relays ?? [];
  const relays = [...new Set([...known, ...cached, ...bundledRelays(bundledDoc, userId)])];
  const view = await refreshIdentity(store, userId, fetch, { ...opts, relays });
  // Approval needs the current head: a refresh cut short by its work bound doesn't qualify.
  if (view.incomplete) fail("chain-broken", `refreshing ${userId} was cut short; try again before approving`);
  return view;
}

/**
 * Before acting on the user's approval of an invite from someone first met
 * through it (review M1): refreshes the inviter's head from its relays, then
 * re-verifies the invite against the stored chain only. A revoked device's
 * invite carrying an old document fails here. The result carries
 * `reverifiedAt`.
 */
export async function reverifyInviteForApproval(
  store: TrustStoreV3,
  inviteJws: string,
  fetch: IdentityFetcher,
  opts: TimeOptions & { resolveCert?: CertResolverV3 } = {},
): Promise<VerifiedInviteV3 & { reverifiedAt: number }> {
  const p = decodeTyped(inviteJws, TYP3.invite).payload;
  if (typeof p.iss !== "string") fail("malformed", "invite iss");
  await refreshFor(store, p.iss, p.doc, fetch, opts);
  const inv = await verifyInviteV3(inviteJws, storeOnly(store, opts), { bundled: false });
  const out = { ...inv, reverifiedAt: opts.now ?? nowSec() };
  reverified.set(out, out.reverifiedAt);
  return out;
}

/**
 * Before adopting a friendship (recordFriendshipV3) with someone first met
 * through it: refreshes the head of every party other than `self` and
 * re-verifies the pair against stored chains only. Only a friendship that
 * went through this (it carries `reverifiedAt`) or was never provisional can
 * be recorded (review N1).
 *
 * API contract (pre-release review): pass the returned object, unchanged, to
 * recordFriendshipV3 in the same process within 10 minutes; the brand that
 * proves re-verification lives in memory only and doesn't survive
 * serialization or copying.
 */
export async function reverifyFriendshipForApproval(
  store: TrustStoreV3,
  proof: { invite: string; accept: string },
  fetch: IdentityFetcher,
  opts: TimeOptions & { resolveCert?: CertResolverV3; self: string },
): Promise<VerifiedFriendshipV3> {
  const inv = decodeTyped(proof.invite, TYP3.invite).payload;
  const acc = decodeTyped(proof.accept, TYP3.accept).payload;
  if (typeof inv.iss !== "string" || typeof acc.iss !== "string") fail("malformed", "friendship iss");
  if (inv.iss !== opts.self) await refreshFor(store, inv.iss, inv.doc, fetch, opts);
  if (acc.iss !== opts.self) await refreshFor(store, acc.iss, acc.doc, fetch, opts);
  const f = await verifyFriendshipV3(proof, storeOnly(store, opts), { bundled: false });
  const out = { ...f, reverifiedAt: opts.now ?? nowSec() };
  reverified.set(out, out.reverifiedAt);
  return out;
}

/**
 * The stored view of `userId`. Pending heads (#35) narrow it unless `ignorePending`: a client passes that
 * for its own identity, in every read (review M1, re-review N1), since narrowing is for trusting others'
 * devices, and a version only the identity key signed must not stop the owner's devices from editing,
 * publishing or rotating the identity, or from accepting each other's syncs (the §2.8 rotation sync among
 * them). `now`
 * (default: the wall clock) decides which pending heads are still usable.
 */
export async function getIdentityView(store: TrustStoreV3, userId: string, opts: { now?: number; ignorePending?: boolean } = {}): Promise<IdentityView | undefined> {
  const raw = await store.getIdentity(userId);
  if (!raw || raw.versions.length === 0) return undefined;
  const pendingHeads = opts.ignorePending ? [] : usablePendingHeads(raw, { now: opts.now });
  // #92: left-out versions narrow like pending heads, and are ignored with them (a client's own identity).
  const leftOut = opts.ignorePending ? [] : usablePendingHeads({ ...raw, pendingHeads: raw.leftOut }, { now: opts.now });
  const stored = { ...raw, pendingHeads, leftOut };
  // Verified views are cached per store, keyed by the exact stored versions
  // (review N2): signatures are checked once per distinct chain, not per call.
  const key = `${stored.historyGap ? "g" : "a"}${stored.anchoredAtV1 ? "1" : ""}${stored.anchoredGenesis?.length ? jwsHash(stored.anchoredGenesis.join(".")) : ""}:${jwsHash(stored.versions.join("."))}:${pendingHeads.length > 0 ? jwsHash(pendingHeads.join(".")) : ""}:${leftOut.length > 0 ? jwsHash(leftOut.join(".")) : ""}`;
  let cache = viewCache.get(store);
  if (!cache) viewCache.set(store, (cache = new Map()));
  const hit = cache.get(userId);
  if (hit && hit.key === key) return frozenCopy(hit.view);
  const view = IdentityChain.fromStored(stored, { now: opts.now }).view();
  cache.set(userId, { key, view });
  if (cache.size > VIEW_CACHE_MAX) cache.delete(cache.keys().next().value!);
  return frozenCopy(view);
}

/**
 * A deep, frozen copy of a cached value (review N9), so a caller can't corrupt
 * the cache. Typed arrays are copied (they can't be frozen).
 */
function frozenCopy<T>(v: T): T {
  if (v instanceof Uint8Array) return v.slice() as T;
  if (Array.isArray(v)) return Object.freeze(v.map(frozenCopy)) as T;
  if (v !== null && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) out[k] = frozenCopy(x);
    return Object.freeze(out) as T;
  }
  return v;
}

const VIEW_CACHE_MAX = 4096;
const viewCache = new WeakMap<TrustStoreV3, Map<string, { key: string; view: IdentityView }>>();

/** Resolves identities from the store, then `fallback` (e.g. a document bundled with an invite). */
/**
 * Resolves identities from the store, then `fallback` (e.g. a document bundled with an invite). `own`, this
 * device's own userId, is resolved without pending heads (#65 re-review N1): the owner's devices keep
 * verifying each other's envelopes (sync, the §2.8 rotation sync) while a version only the identity key
 * signed sits pending.
 */
export function storeIdentityResolver(store: TrustStoreV3, fallback?: IdentityResolver, opts: { own?: string; now?: number } = {}): IdentityResolver {
  return async (userId) => (await getIdentityView(store, userId, { now: opts.now, ignorePending: opts.own !== undefined && userId === opts.own })) ?? (await fallback?.(userId));
}

/** Resolves certificates from the store's cache, then the identity document's `certs`, then `fallback`. */
export function storeCertResolver(store: TrustStoreV3, fallback?: CertResolverV3, now?: number): CertResolverV3 {
  return async (userId, did) => {
    // Every candidate (cache, the documents' `certs`, the fallback); the longest-lived wins.
    const candidates: string[] = [];
    const c = await store.getDeviceCert(did);
    if (c && c.userId === userId) candidates.push(c.jws);
    const view = await getIdentityView(store, userId);
    for (const t of view?.tips ?? []) {
      const found = docCertFor(t, did);
      if (found) candidates.push(found);
    }
    const fb = await fallback?.(userId, did);
    if (fb) candidates.push(fb);
    return longestLived(candidates, { now });
  };
}

/**
 * Of several certificate JWS for one device, the one to use: certificates are
 * verified first (§2.3 rules 1–5 at `now`) and only verified ones are ranked
 * by `exp` (pre-release review L9), so an unverified certificate with a far `exp`
 * can't crowd out a valid one. When none verifies, the latest-`exp` one is
 * returned so the caller's own verification reports the precise reason.
 */
export function longestLived(certs: readonly string[], opts: TimeOptions = {}): string | undefined {
  const rank = (list: readonly string[], check: boolean) => {
    let best: string | undefined;
    let bestExp = -Infinity;
    for (const j of list) {
      try {
        const exp = check ? verifyDeviceCertV3(j, opts).exp : decodeTyped(j, TYP3.device).payload.exp;
        if (typeof exp === "number" && exp > bestExp) {
          best = j;
          bestExp = exp;
        }
      } catch (e) {
        if (!(e instanceof P2PError)) throw e;
      }
    }
    return best;
  };
  return rank(certs, true) ?? rank(certs, false);
}

export function storeSignerContext(
  store: TrustStoreV3,
  opts: TimeOptions & { resolveCert?: CertResolverV3; resolveIdentity?: IdentityResolver; /** This device's own userId: resolved without pending heads (N1). */ own?: string } = {},
): SignerContext {
  return {
    now: opts.now,
    skewSec: opts.skewSec,
    resolveCert: storeCertResolver(store, opts.resolveCert, opts.now),
    resolveIdentity: storeIdentityResolver(store, opts.resolveIdentity, { own: opts.own, now: opts.now }),
  };
}

/**
 * The §2.5 freshness of held identities, for circle rule 2 (sync, after
 * preloading). Pass `only` to load just the userIds that can matter (the
 * possible signers), and views come from the verified-view cache (review N2).
 * Never reads the provisional cache.
 */
export async function freshnessLookup(store: TrustStoreV3, now: number = nowSec(), only?: Iterable<string>) {
  const map = new Map<string, ReturnType<typeof identityFreshness>>();
  for (const u of only ? new Set(only) : await store.listIdentities()) {
    const v = await getIdentityView(store, u);
    if (v) map.set(u, identityFreshness(v.exp, now));
  }
  return (u: string) => map.get(u);
}

// ---------------------------------------------------------------------------
// Friendships and blocks

/**
 * Stores a verified friendship. As in v2 (C4), the only way friendships
 * enter the store: the app calls it right after this user accepts an invite,
 * or when an accept arrives for an invite this user issued, or when the
 * user's own devices sync one. One already ended by a stored unfriend is
 * refused (`unfriended`), and so is a provisional one that wasn't
 * re-verified (`provisional`).
 *
 * API contract (pre-release review): for a provisional friendship, call this in the
 * SAME PROCESS as reverifyFriendshipForApproval, with the very object it
 * returned, within 10 minutes (REVERIFY_MAX_AGE_SEC). The re-verification
 * brand is in-memory only: it doesn't survive serialization, structured
 * cloning or a copy, so a result sent across processes must be re-verified
 * again.
 */
export async function recordFriendshipV3(store: TrustStoreV3, f: VerifiedFriendshipV3, opts: { now?: number } = {}): Promise<void> {
  // A friendship whose rule-6 check leaned on a bundled document must first
  // go through reverifyFriendshipForApproval (review N1), recently (N8).
  if (f.provisional) {
    const at = reverified.get(f);
    const now = opts.now ?? nowSec();
    if (at === undefined) fail("provisional", "re-verify the friendship against refreshed identities before recording it");
    if (now - at > REVERIFY_MAX_AGE_SEC) fail("provisional", "the re-verification is stale; re-verify again");
  }
  const unfriends = await store.listUnfriends();
  if (unfriends.some((u) => unfriendApplies(f, u))) fail("unfriended", `friendship ${f.inv} was ended by an unfriend`);
  await store.addFriendship({
    inviter: f.inviter,
    invitee: f.invitee,
    inv: f.inv,
    aud: f.aud,
    iat: f.iat,
    inviteIat: f.inviteIat,
    inviteDid: f.invite.did,
    acceptDid: f.accept.did,
    proof: f.proof,
  });
}

/** Re-verifies stored friendships now (both signers still valid, rules 1–6) and returns the live facts. */
export async function liveFriendshipsV3(store: TrustStoreV3, ctx: SignerContext, involving?: (f: { inviter: string; invitee: string }) => boolean) {
  const out: VerifiedFriendshipV3[] = [];
  for (const f of await store.listFriendships()) {
    if (involving && !involving(f)) continue;
    try {
      // Stored chains only: a bundled document in an old invite never counts (review M1).
      out.push(await verifyFriendshipV3(f.proof, ctx, { bundled: false }));
    } catch (e) {
      if (!(e instanceof P2PError)) throw e;
      // A signer since revoked or lapsed: not a live friendship now.
    }
  }
  return out;
}

/**
 * §3.2: blocks a userId (local, unsigned) and takes back every cap issued to
 * it. The caller sends `{"t":"revoke","capid"}` for each returned cap to
 * every relay it names.
 */
export async function blockUser(store: TrustStoreV3, userId: string, now: number = nowSec()): Promise<StoredCapV3[]> {
  await store.addBlock({ userId, at: now });
  return store.takeCapsIssued((c) => c.sub === userId);
}

/** On unfriend: the caps issued to that friend, to revoke (§5.3). */
export async function capsToRevokeOnUnfriend(store: TrustStoreV3, peer: string): Promise<StoredCapV3[]> {
  return store.takeCapsIssued((c) => c.sub === peer);
}

// ---------------------------------------------------------------------------
// Circles

export interface LoadedCircle {
  record: StoredCircleV3;
  chain: CircleChain;
  book: MembershipBook;
}

export async function loadCircle(store: TrustStoreV3, cid: string): Promise<LoadedCircle | undefined> {
  const record = await store.getCircle(cid);
  if (!record) return undefined;
  return { record, chain: CircleChain.fromStored(record.chain), book: { ...record.statements } };
}

/**
 * A synchronous `stands(user, cid)` over every stored circle (for
 * authorisation). Nobody stands in a circle the viewer hasn't joined (C1),
 * and blocked users stand nowhere.
 */
export async function standsLookup(store: TrustStoreV3, viewer: string): Promise<(user: string, cid: string) => boolean> {
  const blocks = new Set((await store.listBlocks()).map((b) => b.userId));
  const circles = new Map<string, LoadedCircle>();
  for (const r of await store.listCircles()) {
    try {
      circles.set(r.cid, { record: r, chain: CircleChain.fromStored(r.chain), book: r.statements });
    } catch (e) {
      if (!(e instanceof P2PError)) throw e;
    }
  }
  return (user, cid) => {
    const c = circles.get(cid);
    if (!c) return false;
    return standsInCircle(user, c.chain, c.book, { viewer, joinedByMe: c.record.joinedByMe, isBlocked: (u) => blocks.has(u) });
  };
}

/**
 * Stores a circle offered in an invite, bootstrapped from its full chain
 * (§3.3), not yet joined. Joining is a separate, explicit user action
 * (recordOwnJoin). An already-held circle is left alone (its versions go
 * through receive instead).
 */
export async function storeOfferedCircle(store: TrustStoreV3, versions: readonly string[], opts: CircleChainOptions & { head?: string } = {}): Promise<CircleChain> {
  // Rule 2's owner freshness comes from the store unless the caller supplies it (review L3).
  const identityFreshness = opts.identityFreshness ?? (await freshnessLookup(store, opts.now, circleOwners(versions)));
  const chain = CircleChain.bootstrap(versions, { ...opts, identityFreshness });
  await store.updateCircle(chain.cid, (cur) =>
    cur ? { result: undefined } : { next: { cid: chain.cid, chain: chain.toStored(), statements: {}, joinedByMe: false }, result: undefined },
  );
  return chain;
}

/**
 * The viewer's own join (the explicit, local action of §3.3): records the
 * signed statement and marks the circle joined on this device. The statement
 * must be the viewer's own (pre-release review L6) and name a version on the held
 * chain.
 */
export async function recordOwnJoin(store: TrustStoreV3, self: string, join: VerifiedMembership): Promise<void> {
  if (join.iss !== self) fail("cert-mismatch", `the join is ${join.iss}'s, not this user's`);
  if (join.op !== "join" || join.at === undefined) fail("malformed", "not a join statement");
  await store.updateCircle(join.cid, (cur) => {
    if (!cur) return fail("circle-gap", `circle ${join.cid} is not held`);
    const chain = CircleChain.fromStored(cur.chain);
    if (!chain.hasAncestor(join.at!)) fail("circle-invalid", "join names a version not on the held chain");
    const statements = { ...cur.statements };
    applyMembership(statements, membershipFact(join));
    return { next: { ...cur, statements, joinedByMe: true, myN: Math.max(cur.myN ?? -1, join.n) }, result: undefined };
  });
}

/** The viewer's own leave: honoured at once, and the circle no longer counts on this device. */
export async function recordOwnLeave(store: TrustStoreV3, self: string, leave: VerifiedMembership): Promise<void> {
  if (leave.iss !== self) fail("cert-mismatch", `the leave is ${leave.iss}'s, not this user's`);
  if (leave.op !== "leave") fail("malformed", "not a leave statement");
  await store.updateCircle(leave.cid, (cur) => {
    if (!cur) return { result: undefined };
    const statements = { ...cur.statements };
    applyMembership(statements, membershipFact(leave));
    return { next: { ...cur, statements, joinedByMe: false, myN: Math.max(cur.myN ?? -1, leave.n) }, result: undefined };
  });
}

export interface CircleBundleResult {
  versions: Record<string, CircleReceiveResult[]>;
  joins: { jws: string; status: "applied" | "ignored" | "rejected"; reason?: string; statement?: VerifiedMembership }[];
  ops: { jws: string; status: "queued" | "ignored" | "rejected"; reason?: string; proposal?: VerifiedProposal }[];
}

/**
 * Applies an authorised `circle` bundle (§4.3) to held circles:
 *  - versions go through each held chain's receive() (unknown circles are
 *    ignored here: an offered circle is stored by storeOfferedCircle);
 *  - membership statements need a signer valid now (N4) and become current
 *    by the §3.3 ordering;
 *  - proposals are queued for the owner's client when `self` owns the circle.
 */
export async function applyCircleBundle(
  store: TrustStoreV3,
  bundle: { circles: readonly string[]; joins: readonly string[]; ops: readonly string[] },
  ctx: SignerContext & CircleChainOptions & { self: string },
): Promise<CircleBundleResult> {
  const now = ctx.now ?? nowSec();
  // Rule 2's owner freshness comes from the store unless the caller supplies it (review L3).
  const out: CircleBundleResult = { versions: {}, joins: [], ops: [] };
  const byCid = new Map<string, string[]>();
  const owners = new Set<string>();
  for (const j of bundle.circles) {
    try {
      const v = parseCircleVersion(j);
      byCid.set(v.cid, [...(byCid.get(v.cid) ?? []), j]);
      owners.add(v.owner);
    } catch (e) {
      if (!(e instanceof P2PError)) throw e;
    }
  }
  // Only the possible signers matter: the held heads' owners and owners the versions name (review N2).
  for (const cid of byCid.keys()) {
    const held = (await store.getCircle(cid))?.chain.versions;
    if (held?.length) owners.add(String(decodeJws(held[held.length - 1]).payload.owner));
  }
  const identityFreshness = ctx.identityFreshness ?? (await freshnessLookup(store, now, owners));
  for (const [cid, list] of byCid) {
    out.versions[cid] = await store.updateCircle<CircleReceiveResult[]>(cid, (cur) => {
      if (!cur) return { result: list.map(() => ({ status: "ignored" as const, reason: "circle not held" })) };
      const chain = CircleChain.fromStored(cur.chain);
      const before = chain.head;
      const results = chain.receive(list, { ...ctx, identityFreshness });
      return { next: { ...trackRemovals(cur, before, chain.head, now), chain: chain.toStored() }, result: results };
    });
  }
  for (const j of bundle.joins) {
    let s: VerifiedMembership;
    try {
      s = await verifyMembershipStatement(j, ctx);
    } catch (e) {
      if (!(e instanceof P2PError)) throw e;
      out.joins.push({ jws: j, status: "rejected", reason: e.reason });
      continue;
    }
    const applied = await store.updateCircle<boolean | "cap-too-long">(s.cid, (cur) => {
      if (!cur) return { result: false };
      // Open circles: join caps live at most 14 days (review M4).
      if (s.op === "join" && !joinCapFitsPolicy(s.joinCap, circlePolicy(CircleChain.fromStored(cur.chain).head))) return { result: "cap-too-long" };
      const statements = { ...cur.statements };
      if (!applyMembership(statements, membershipFact(s))) return { result: false };
      const myN = s.iss === ctx.self ? Math.max(cur.myN ?? -1, s.n) : cur.myN;
      return { next: { ...cur, statements, ...(myN !== undefined ? { myN } : {}) }, result: true };
    });
    if (applied === "cap-too-long") out.joins.push({ jws: j, status: "rejected", reason: "cap-invalid", statement: s });
    else out.joins.push({ jws: j, status: applied ? "applied" : "ignored", statement: s });
  }
  for (const j of bundle.ops) {
    let p: VerifiedProposal;
    try {
      p = await verifyProposal(j, ctx);
    } catch (e) {
      if (!(e instanceof P2PError)) throw e;
      out.ops.push({ jws: j, status: "rejected", reason: e.reason });
      continue;
    }
    const queued = await store.updateCircle(p.cid, (cur) => {
      if (!cur) return { result: false };
      const head = CircleChain.fromStored(cur.chain).head;
      if (head.owner !== ctx.self) return { result: false };
      if ((cur.proposals ?? []).includes(j)) return { result: false };
      return { next: { ...cur, proposals: [...(cur.proposals ?? []), j] }, result: true };
    });
    out.ops.push({ jws: j, status: queued ? "queued" : "ignored", proposal: p });
  }
  return out;
}

/**
 * The owner's client: applies queued proposals (§3.3) against the held head.
 * Proposals are re-verified now (signer valid when applied, too); applied,
 * skipped, stale and refused ones leave the inbox, held ones stay. The
 * application itself (head, applied nonces, inbox) is one atomic store
 * update, so two concurrent runs can't both apply a nonce (pre-release review L4);
 * proposals queued meanwhile wait for the next run. The caller signs `draft`
 * with createNextCircleVersion, then feeds that version back through
 * applyCircleBundle (and sends it to every member and its own devices), and
 * tells admins about `stale` results.
 */
export async function applyOwnerProposals(
  store: TrustStoreV3,
  cid: string,
  ctx: SignerContext & { hold?: boolean },
): Promise<ApplyProposalsResult | undefined> {
  const snapshot = await store.getCircle(cid);
  if (!snapshot) return undefined;
  // Signature checks are async, so they run first; the store update is synchronous.
  const verified = new Map<string, VerifiedProposal>();
  const invalid = new Set<string>();
  for (const j of snapshot.proposals ?? []) {
    try {
      verified.set(j, await verifyProposal(j, ctx));
    } catch (e) {
      if (!(e instanceof P2PError)) throw e;
      invalid.add(j);
    }
  }
  return store.updateCircle<ApplyProposalsResult | undefined>(cid, (cur) => {
    if (!cur) return { result: undefined };
    const inbox = cur.proposals ?? [];
    const now = inbox.filter((j) => verified.has(j)).map((j) => verified.get(j)!);
    const r = applyProposals(CircleChain.fromStored(cur.chain), now, cur.applied ?? {}, { now: ctx.now, skewSec: ctx.skewSec, hold: ctx.hold });
    const held = new Set(r.results.filter((x) => x.status === "held").map((x) => x.nonce));
    // Keep held proposals, and anything queued after the snapshot (not yet verified).
    const proposals = inbox.filter((j) => (verified.has(j) && held.has(verified.get(j)!.nonce)) || (!verified.has(j) && !invalid.has(j)));
    return { next: { ...cur, applied: r.applied, proposals }, result: r };
  });
}

/**
 * Records removals (pre-release review M3): members the new head drops while their
 * current statement is a join (they didn't leave) go into `removed`, which
 * an open circle consults whatever they sign later; a member the head lists
 * again leaves it. A removal also stamps `removalSeenAt` (M4).
 */
function trackRemovals(cur: StoredCircleV3, before: VerifiedCircleVersion, after: VerifiedCircleVersion, now: number): StoredCircleV3 {
  if (before.hash === after.hash) return cur;
  const removed = new Set(cur.removed ?? []);
  let removal = false;
  for (const m of before.members) {
    if (after.members.includes(m)) continue;
    if (cur.statements[m]?.op === "leave") continue;
    removed.add(m);
    removal = true;
  }
  for (const m of after.members) removed.delete(m);
  const next: StoredCircleV3 = { ...cur, removed: [...removed] };
  if (next.removed!.length === 0) delete next.removed;
  if (removal) next.removalSeenAt = now;
  return next;
}

/** What the member's client must do about its join cap in an open circle (pre-release review M4). */
export interface JoinCapAction {
  cid: string;
  /** removal: someone was removed since the cap was issued; too-long: the cap outlives 14 days; renew: it lapses soon. */
  reason: "removal" | "too-long" | "renew";
  /** Sign a new join with this n, naming `at` (the held head), with a fresh cap of `capTtlSec`. */
  nextN: number;
  at: string;
  capTtlSec: number;
  /** Then send `{"t":"revoke","capid"}` to each of these relays. */
  revoke?: { capid: string; relays: string[] };
}

/**
 * Draft 3 additions P2 (pre-release review M4): in each joined `policy: "open"`
 * circle, the actions this user's client must take on its join cap: re-sign
 * (n+1, fresh cap of at most 14 days) when the owner removed anyone since the
 * cap was issued, when the cap outlives 14 days (e.g. the circle just became
 * open), or when it lapses within 3 days; and revoke the old capid at the
 * relays it names. Pure: the caller signs, sends and revokes.
 */
export async function openCircleCapActions(store: TrustStoreV3, self: string, now: number = nowSec()): Promise<JoinCapAction[]> {
  const out: JoinCapAction[] = [];
  for (const rec of await store.listCircles()) {
    if (!rec.joinedByMe) continue;
    let head: VerifiedCircleVersion;
    try {
      head = CircleChain.fromStored(rec.chain).head;
    } catch (e) {
      if (!(e instanceof P2PError)) throw e;
      continue;
    }
    if (circlePolicy(head) !== "open") continue;
    const mine = rec.statements[self];
    if (!mine || mine.op !== "join") continue;
    const cap = mine.capInfo;
    let reason: JoinCapAction["reason"] | undefined;
    if (!cap || !joinCapFitsPolicy(cap, "open")) reason = "too-long";
    else if (rec.removalSeenAt !== undefined && cap.iat < rec.removalSeenAt) reason = "removal";
    else if (cap.exp - now <= OPEN_JOIN_CAP_RENEW_SEC) reason = "renew";
    if (!reason) continue;
    out.push({
      cid: rec.cid,
      reason,
      nextN: Math.max(rec.myN ?? -1, mine.n) + 1,
      at: head.hash,
      capTtlSec: OPEN_JOIN_CAP_MAX_TTL_SEC,
      ...(cap ? { revoke: { capid: cap.capid, relays: cap.relays } } : {}),
    });
  }
  return out;
}

/** Owners named by circle versions (the possible signers for rule 2). */
export function circleOwners(versions: readonly string[]): string[] {
  const out = new Set<string>();
  for (const j of versions) {
    try {
      const o = decodeJws(j).payload.owner;
      if (typeof o === "string") out.add(o);
    } catch (e) {
      if (!(e instanceof P2PError)) throw e;
    }
  }
  return [...out];
}

/**
 * The owner's client, for a verified join statement sent to it (review N4):
 * decideOpenJoin with the circle's own `removed` record and hourly limiter,
 * updated atomically. On "accept" the caller adds the joiner in the next
 * version (createNextCircleVersion) and feeds it back through
 * applyCircleBundle.
 */
export async function decideOpenJoinFor(
  store: TrustStoreV3,
  join: VerifiedMembership,
  opts: { now?: number; maxPerHour?: number } = {},
): Promise<OpenJoinDecision> {
  const blocked = await store.isBlocked(join.iss);
  return store.updateCircle<OpenJoinDecision>(join.cid, (cur) => {
    if (!cur) return { result: { decision: "ignore", reason: "other-circle" } };
    const limiter: OpenJoinLimiter = { acceptedAt: [...(cur.openJoins?.acceptedAt ?? [])] };
    const decision = decideOpenJoin(CircleChain.fromStored(cur.chain), join, cur.statements, limiter, {
      now: opts.now,
      maxPerHour: opts.maxPerHour,
      isBlocked: () => blocked,
      removed: cur.removed ?? [],
    });
    return { next: { ...cur, openJoins: limiter }, result: decision };
  });
}

/**
 * The bundle to send for a held circle (review N5): its versions from `fromVer`
 * and the membership statements held, through buildCircleBundle, which
 * withholds joins whose caps don't fit the circle's policy. Every
 * bundle-send path (the owner's 24 h re-send, answers to `want`, invites)
 * uses this.
 */
export async function outgoingCircleBundle(store: TrustStoreV3, cid: string, opts: { fromVer?: number } = {}) {
  const loaded = await loadCircle(store, cid);
  if (!loaded) return undefined;
  return buildCircleBundle(loaded.chain, loaded.book, opts);
}

/** When `userId`'s identity was last completely refreshed (seconds), if ever. Incomplete refreshes don't count. */
export async function lastRefreshed(store: TrustStoreV3, userId: string): Promise<number | undefined> {
  return store.getRefreshed(userId);
}
