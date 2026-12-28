import { RelayPool } from "./pool.js";
import { compareHints, HintsResponse } from "./hints.js";
import { DEFAULT_SEEDS, DEFAULT_SEMI_TRUSTED } from "./seeds.js";
import type {
  VeritasProvider,
  VeritasHandle,
  FabricZone,
  AnchorsHandle,
  QueryContextHandle,
  VerifiedMessageHandle,
} from "./provider.js";

export type VerificationBadge = "orange" | "unverified" | "none";

export interface FabricOptions {
  provider: VeritasProvider;
  seeds?: string[];
  devMode?: boolean;
  preferLatest?: boolean;
  /**
   * Semi-trusted relay pool + quorum, used by {@link Fabric.refreshSemiTrusted}.
   * Defaults to an empty pool with `"majority"` quorum — populate it with
   * pinned `(url, pubkey)` relays to enable end-to-end anchor verification.
   */
  semiTrusted?: SemiTrustConfig;
  /**
   * Automatically refresh anchors and retry once when a resolve fails because
   * the pinned anchor is stale (the chain advanced past it). Default true.
   * Refresh respects the trust model: a semi-trusted pool re-pins via quorum,
   * observed-only re-fetches the latest; a hard trusted pin is never
   * auto-refreshed (set this false, or call {@link Fabric.refreshAnchors}).
   */
  autoRefreshAnchors?: boolean;
}

/** Per-call resolve options. */
export interface ResolveOptions {
  /**
   * Bypass the zone cache (no read, no seed, no write) and fetch with
   * `cache: "no-store"` so the browser/RN HTTP cache and any proxy don't serve
   * a cached copy. Use right after writing records to read your own write.
   */
  noCache?: boolean;
}

/** A resolved handle plus its exportable cert chain and parent-space context. */
export interface ResolvedWithCerts {
  /** The resolved leaf zone. */
  zone: FabricZone;
  /**
   * Parent-space zones ordered `[parent, grandparent, …, top-level space]`.
   * Each carries its own commitment/sovereignty (read via `toJson()`).
   */
  parents: FabricZone[];
  /** The full certificate chain in `.spacecert` format. */
  certs: Uint8Array;
}

/** One ownership-discovery hit from {@link Fabric.discover}. Unverified. */
export interface DiscoverResult {
  /** The controlling script-pubkey (hex) that matched the query. */
  controlling_spk: string;
  /** Full keyname, e.g. "alice@bitcoin". */
  keyname: string;
  /** Parent space, e.g. "@bitcoin". */
  space: string;
  epoch_height: number;
  offchain_seq: number;
  delegate_offchain_seq: number;
  /** sha256 of the stored zone blob (hex). */
  zone_hash: string;
}

/** Per-relay version summary surfaced in live resolve progress. */
export interface RelayVersion {
  /** Space commitment tip height the relay reports. */
  epochTip: number;
  /** Records sequence for the queried handle (or space). */
  seq: number;
  /** Relay's chain-snapshot (anchor) tip height. */
  anchorTip: number;
}

export type RelayStage =
  | "pending" // request not yet sent / no response
  | "hint" // responded to /hints with a version
  | "querying" // a /query is in flight to this relay
  | "verified" // produced the current verified zone
  | "empty" // responded but doesn't have the handle
  | "failed" // error / non-2xx
  | "timeout"; // exceeded its deadline

/** Live status of one relay in a {@link LiveResolve}. */
export interface RelayProgress {
  url: string;
  stage: RelayStage;
  /** Version claimed via /hints (null until it responds). */
  version: RelayVersion | null;
  hintMs?: number;
  /** Total query time (fetch + verify). */
  queryMs?: number;
  /** Network + server + download portion of the query. */
  fetchMs?: number;
  /** Client-side WASM verification portion of the query. */
  verifyMs?: number;
  bytes?: number;
  error?: string;
}

/** Immutable snapshot of a {@link LiveResolve}'s progress. */
export interface LiveState {
  /** The keyname being resolved. */
  keyname: string;
  /** resolving → optimistic (first verified, maybe stale) → confirmed; or not_found / error. */
  phase: "resolving" | "optimistic" | "confirmed" | "not_found" | "error";
  /** Every relay being consulted, with its live stage/version/timing. */
  relays: RelayProgress[];
  /** Relays whose hint is still in flight. */
  checking: number;
  /** Relays that have responded (hint or query). */
  responded: number;
  /** Current best zone (optimistic until `phase === "confirmed"`). */
  zone: FabricZone | null;
  /** URL the current `zone` came from. */
  source: string | null;
  /** True while `zone` is optimistic and not yet freshness-confirmed. */
  stale: boolean;
  /** Set at confirmation: did the confirmed zone differ from the optimistic one. */
  changed: boolean | null;
  error: Error | null;
}

export interface ResolveLiveOptions extends ResolveOptions {
  /** How many relays to consult (default 4). */
  relays?: number;
  /** Per-hint timeout in ms (default 2000). */
  hintTimeoutMs?: number;
  /** Per-query timeout in ms before falling back to the next relay (default 2500). */
  queryTimeoutMs?: number;
  /** Overall deadline in ms before aborting everything (default 10000). */
  deadlineMs?: number;
}

/**
 * A live, observable resolve. `fast` settles at the first verified (possibly
 * stale) zone; `fresh` settles once freshness is confirmed (=== fast's value
 * when nothing newer existed). `subscribe`/async-iteration stream the full
 * per-relay progress. Every emitted zone is cryptographically verified —
 * "stale" only ever means "possibly not the newest", never "untrusted".
 */
export interface LiveResolve {
  /** Current snapshot (always readable, even before awaiting). */
  readonly state: LiveState;
  /** Subscribe to every state change; returns an unsubscribe fn. */
  subscribe(cb: (s: LiveState) => void): () => void;
  /** First verified zone (maybe stale). Rejects only if no relay could answer. */
  readonly fast: Promise<FabricZone | null>;
  /** Freshness-confirmed zone (may equal `fast`). */
  readonly fresh: Promise<FabricZone | null>;
  /** Abort all in-flight requests. */
  cancel(): void;
  [Symbol.asyncIterator](): AsyncIterator<LiveState>;
}

/**
 * A relay in the semi-trusted pool, pinned by URL and x-only public key. The
 * key is mandatory: a semi-trusted relay is exactly a `(url, pinned key)` pair.
 * Pin the key out-of-band; never adopt the key a relay advertises in its header.
 */
export interface SemiTrustedRelay {
  url: string;
  /** Pinned x-only public key as 64-char hex. */
  pubkey: string;
}

/**
 * How much of the semi-trusted pool must agree on a root before it is pinned:
 * `"all"`, `"majority"`, or `{ atLeast: N }`.
 */
export type Quorum = "all" | "majority" | { atLeast: number };

/** The semi-trusted pool plus its quorum policy. */
export interface SemiTrustConfig {
  relays: SemiTrustedRelay[];
  quorum: Quorum;
}

/**
 * Outcome of {@link Fabric.refreshSemiTrusted} — enough to render "3/4 relays
 * agreed" and to know whether the pinned anchor changed.
 */
export interface SemiTrustResult {
  /** Trust id in effect after the refresh: the newly pinned root when quorum
   * was met, otherwise the previously pinned one (kept as-is), or null. */
  trustId: string | null;
  /** Tip height of the agreed anchor set (only set when quorum was met). */
  height: number | null;
  /** Relays in the pool (the denominator for "agreed / total"). */
  total: number;
  /** Relays whose signature verified this round. */
  verified: number;
  /** Verified relays that agreed on the winning root. */
  agreed: number;
  /** Agreeing relays required for quorum. */
  required: number;
  /** Whether quorum was met — i.e. the semi-trusted anchor was (re)pinned. */
  quorumMet: boolean;
}

/** Agreeing relays required for quorum, given the pool size. */
function quorumRequired(quorum: Quorum, total: number): number {
  if (quorum === "all") return total;
  if (quorum === "majority") return Math.floor(total / 2) + 1;
  return quorum.atLeast;
}

const ANCHOR_SIG_TAG = new TextEncoder().encode("certrelay-anchor-sig-v1");

/** The domain-tagged payload a relay signs for an `(anchor root, height)`,
 * verified with `verifySpacesMessage`. Must match the relay's
 * `identity::anchor_sig_payload`. */
function anchorSigPayload(rootHex: string, height: number): Uint8Array {
  const root = hexToBytes(rootHex);
  const payload = new Uint8Array(ANCHOR_SIG_TAG.length + root.length + 4);
  payload.set(ANCHOR_SIG_TAG, 0);
  payload.set(root, ANCHOR_SIG_TAG.length);
  new DataView(payload.buffer).setUint32(
    ANCHOR_SIG_TAG.length + root.length,
    height,
    false, // big-endian, matching height.to_be_bytes()
  );
  return payload;
}

export interface PeerInfo {
  source_ip: string;
  url: string;
  capabilities: number;
}

interface EpochHint {
  root: string;
  height: number;
}

interface Query {
  space: string;
  handles: string[];
  epoch_hint?: EpochHint;
}

interface QueryRequest {
  queries: Query[];
}

export class FabricError extends Error {
  constructor(
    message: string,
    public code:
      | "http"
      | "decode"
      | "verify"
      | "relay"
      | "no_peers" = "http",
    public status?: number,
    options?: { cause?: unknown },
  ) {
    super(message);
    this.name = "FabricError";
    // Preserve the original error so consumers can read the structured detail
    // (e.g. a libveritas VeritasError's `.inner.msg`). Assigned manually rather
    // than via `super(message, { cause })` so it works regardless of TS lib
    // target.
    if (options && "cause" in options) {
      (this as { cause?: unknown }).cause = options.cause;
    }
  }
}

/**
 * Human-readable detail from a thrown error. libveritas throws a `VeritasError`
 * whose enum name is all that survives string interpolation (`${e}` →
 * "VeritasError.VerificationFailed"); the real reason lives on `.inner.msg`
 * (e.g. "anchor <x> is stale, oldest is <y>"). Fall back to `String(e)` for
 * plain errors.
 */
function errorDetail(e: unknown): string {
  if (e && typeof e === "object") {
    const inner = (e as { inner?: { msg?: unknown } }).inner;
    if (inner && typeof inner.msg === "string") return inner.msg;
  }
  return String(e);
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Whether a verify failure is due to a stale pinned anchor (the chain advanced
 * past it) — distinct from a genuine verification failure. libveritas's inner
 * message reads "anchor <x> is stale, oldest is <y>".
 */
function isStaleAnchorError(e: unknown): boolean {
  const msg = errorDetail(e).toLowerCase();
  return msg.includes("anchor") && msg.includes("stale");
}

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function parseSecretKey(key: string | Uint8Array): Uint8Array {
  if (key instanceof Uint8Array) return key;
  if (typeof key === "string" && /^[0-9a-fA-F]{64}$/.test(key)) {
    return hexToBytes(key);
  }
  throw new FabricError("secretKey must be 32-byte Uint8Array or 64-char hex string", "decode");
}

/**
 * Certrelay client for JavaScript/TypeScript.
 *
 * Discovers relays, fetches and verifies certificates via the Spaces protocol.
 * Works with both WASM and React Native libveritas backends via the provider pattern.
 *
 * ```ts
 * // Browser / Node (WASM)
 * import * as libveritas from '@spacesprotocol/libveritas';
 * import { Fabric, wasmProvider } from '@spacesprotocol/fabric';
 * const fabric = new Fabric({ provider: wasmProvider(libveritas) });
 *
 * // React Native
 * import { Veritas, VeritasAnchors, VeritasQueryContext } from '@spacesprotocol/react-native-libveritas';
 * import { Fabric, reactNativeProvider } from '@spacesprotocol/fabric';
 * const fabric = new Fabric({ provider: reactNativeProvider({ Veritas, VeritasAnchors, VeritasQueryContext }) });
 * ```
 */
export type SignSchnorrFn = (digest: Uint8Array, secretKey: Uint8Array) => Uint8Array;

export class Fabric {
  private static _signSchnorr: SignSchnorrFn | null = null;

  /**
   * Register a Schnorr signing function. Called automatically when
   * `@spacesprotocol/fabric-web/signing` is imported.
   */
  static registerSigner(fn: SignSchnorrFn): void {
    Fabric._signSchnorr = fn;
  }

  private provider: VeritasProvider;
  private pool = new RelayPool();
  private veritas: VeritasHandle | null = null;
  private zoneCache = new Map<string, { bytes: Uint8Array; zone: FabricZone }>();
  private seeds: string[];
  private devMode: boolean;
  private _trusted: { id: Uint8Array; roots: Uint8Array[] } | null = null;
  private _semiTrusted: { id: Uint8Array; roots: Uint8Array[] } | null = null;
  private _observed: { id: Uint8Array; roots: Uint8Array[] } | null = null;
  private anchorEntries: {
    trusted: any[] | null;
    semiTrusted: any[] | null;
    observed: any[] | null;
  } = { trusted: null, semiTrusted: null, observed: null };
  preferLatest: boolean;
  autoRefreshAnchors: boolean;
  private semiTrustConfig: SemiTrustConfig;
  /** In-flight anchor refresh, shared so concurrent stale hits coalesce. */
  private _anchorRefresh: Promise<boolean> | null = null;
  private _lastAnchorRefreshAt = 0;
  private static readonly ANCHOR_REFRESH_COOLDOWN_MS = 3000;

  constructor(options: FabricOptions) {
    this.provider = options.provider;
    this.seeds = options.seeds ?? [...DEFAULT_SEEDS];
    this.devMode = options.devMode ?? false;
    this.preferLatest = options.preferLatest ?? true;
    this.autoRefreshAnchors = options.autoRefreshAnchors ?? true;
    this.semiTrustConfig = options.semiTrusted ?? {
      relays: DEFAULT_SEMI_TRUSTED.map((r) => ({ ...r })),
      quorum: "majority",
    };
  }

  /**
   * Refresh anchors when the pinned set has gone stale (chain advanced past it),
   * respecting the trust model: a semi-trusted pool re-pins via quorum
   * ({@link refreshSemiTrusted}); otherwise, an observed-only client re-fetches
   * the latest; a hard trusted pin with no pool is left untouched. Concurrent
   * callers share one in-flight refresh, and a short cooldown prevents storms.
   * Returns whether anchors were (or recently were) refreshed.
   */
  async refreshAnchors(): Promise<boolean> {
    if (this._anchorRefresh) return this._anchorRefresh;
    if (Date.now() - this._lastAnchorRefreshAt < Fabric.ANCHOR_REFRESH_COOLDOWN_MS) {
      return false;
    }
    this._anchorRefresh = (async () => {
      try {
        if (this.semiTrustConfig.relays.length > 0) {
          const r = await this.refreshSemiTrusted();
          return r.quorumMet;
        }
        // Hard trusted pin with no pool: an explicit freeze — never auto-refresh.
        if (this.anchorEntries.trusted && !this.anchorEntries.observed) return false;
        await this.updateAnchors(); // observed: re-fetch the latest
        return true;
      } catch {
        return false;
      } finally {
        this._lastAnchorRefreshAt = Date.now();
        this._anchorRefresh = null;
      }
    })();
    return this._anchorRefresh;
  }

  private rebuildVeritas(): void {
    const allEntries: any[] = [];
    for (const entries of [this.anchorEntries.trusted, this.anchorEntries.semiTrusted, this.anchorEntries.observed]) {
      if (entries) allEntries.push(...entries);
    }
    if (allEntries.length === 0) return;
    // Deduplicate by block height (keep first seen = highest priority from trusted > semi > observed)
    const seen = new Set<number>();
    const deduped = allEntries.filter(e => {
      const h = e.block?.height ?? e.height;
      if (seen.has(h)) return false;
      seen.add(h);
      return true;
    });
    deduped.sort((a, b) => (b.block?.height ?? b.height) - (a.block?.height ?? a.height));
    const anchors = this.provider.createAnchors(deduped);
    this.veritas = this.provider.createVeritas(anchors);
  }

  get relays(): string[] {
    return this.pool.urls;
  }

  /** The internal Veritas instance for offline verification. Null until bootstrap() is called. */
  getVeritas(): VeritasHandle | null {
    return this.veritas;
  }

  // ── State persistence ──

  /** Export the current state as a JSON string for persistence. */
  saveState(): string {
    const zoneCacheObj: Record<string, any> = {};
    for (const [key, entry] of this.zoneCache) {
      zoneCacheObj[key] = entry.zone.toJson();
    }
    return JSON.stringify({
      version: 1,
      relays: this.pool.urls,
      anchors: {
        trusted: this.anchorEntries.trusted ?? [],
        semi_trusted: this.anchorEntries.semiTrusted ?? [],
        observed: this.anchorEntries.observed ?? [],
      },
      zone_cache: zoneCacheObj,
    });
  }

  /** Restore state from a previously saved JSON string. */
  loadState(json: string): void {
    const state = JSON.parse(json);
    if (state.relays?.length) {
      this.pool.refresh(state.relays);
    }
    if (state.anchors) {
      const a = state.anchors;
      if (a.trusted?.length) this.anchorEntries.trusted = a.trusted;
      if (a.semi_trusted?.length) this.anchorEntries.semiTrusted = a.semi_trusted;
      if (a.observed?.length) this.anchorEntries.observed = a.observed;
      this.rebuildVeritas();

      // Recompute trust sets from anchors
      if (this.anchorEntries.trusted && this.veritas) {
        const anchors = this.provider.createAnchors(this.anchorEntries.trusted);
        this._trusted = anchors.computeTrustSet();
      }
      if (this.anchorEntries.semiTrusted && this.veritas) {
        const anchors = this.provider.createAnchors(this.anchorEntries.semiTrusted);
        this._semiTrusted = anchors.computeTrustSet();
      }
      if (this.anchorEntries.observed && this.veritas) {
        const anchors = this.provider.createAnchors(this.anchorEntries.observed);
        this._observed = anchors.computeTrustSet();
      }
    }
    // Zone cache restoration would require re-parsing zones from JSON
    // which needs the provider. For now, zone cache is rebuilt on first resolve.
  }

  // ── Trust ──

  /** Trust a specific trust ID. Fetches anchors matching the given ID. */
  async trust(trustId: string): Promise<void> {
    if (this.needsPeers()) {
      await this.bootstrapPeers();
    }
    await this.updateAnchors(trustId, "trusted");
  }

  /** Parse a veritas://scan?id=... QR payload and pin as trusted. */
  async trustFromQr(payload: string): Promise<void> {
    const params = parseScanUri(payload);
    await this.trust(params.id);
  }

  /** Parse a veritas://scan?id=... QR payload and pin as semi-trusted. */
  async semiTrustFromQr(payload: string): Promise<void> {
    const params = parseScanUri(payload);
    await this.semiTrust(params.id);
  }

  /** Returns the hex-encoded trust ID if anchors have been explicitly trusted, or null. */
  trusted(): string | null {
    return this._trusted ? toHex(this._trusted.id) : null;
  }

  /** Returns the hex-encoded observed trust ID from the latest anchor fetch, or null. */
  observed(): string | null {
    return this._observed ? toHex(this._observed.id) : null;
  }

  /** Set a semi-trusted anchor from an external source (e.g. public explorer). */
  async semiTrust(trustId: string): Promise<void> {
    if (this.needsPeers()) {
      await this.bootstrapPeers();
    }
    await this.updateAnchors(trustId, "semi_trusted");
  }

  /** Returns the hex-encoded semi-trusted trust ID, or null. */
  semiTrusted(): string | null {
    return this._semiTrusted ? toHex(this._semiTrusted.id) : null;
  }

  /**
   * The configured semi-trusted pool + quorum. A settings UI can read this to
   * display the set, then push edits back with {@link setSemiTrustedPool}.
   */
  semiTrustedPool(): SemiTrustConfig {
    // Return a copy so callers can't mutate internal state in place.
    return {
      relays: this.semiTrustConfig.relays.map((r) => ({ ...r })),
      quorum:
        typeof this.semiTrustConfig.quorum === "object"
          ? { ...this.semiTrustConfig.quorum }
          : this.semiTrustConfig.quorum,
    };
  }

  /**
   * Replace the semi-trusted pool + quorum at runtime. Does not itself fetch;
   * call {@link refreshSemiTrusted} to apply the new pool.
   */
  setSemiTrustedPool(relays: SemiTrustedRelay[], quorum: Quorum): void {
    this.semiTrustConfig = { relays, quorum };
  }

  /**
   * Fetch each relay's signed anchor head, verify the `X-Anchor-Sig` against
   * its pinned key, and pin the root that meets quorum as the semi-trusted
   * anchor.
   *
   * If quorum is not met (relays down, disagreeing, or pool empty), the
   * existing semi-trusted anchor is kept untouched — a transient never clears a
   * good anchor. The returned {@link SemiTrustResult} reports the vote
   * breakdown.
   */
  async refreshSemiTrusted(): Promise<SemiTrustResult> {
    const config = this.semiTrustConfig;
    const total = config.relays.length;

    // Collect a signed vote per relay; a relay that is down or serves a
    // bad/absent signature simply does not vote.
    const votes = new Map<string, { height: number; urls: string[] }>();
    let verified = 0;
    for (const relay of config.relays) {
      const head = await this.fetchSignedAnchorHead(relay);
      if (!head) continue;
      verified++;
      const existing = votes.get(head.root);
      if (existing) existing.urls.push(relay.url);
      else votes.set(head.root, { height: head.height, urls: [relay.url] });
    }

    // Winner: the root the most relays agree on, breaking ties by height.
    let winner: { root: string; height: number; urls: string[] } | null = null;
    for (const [root, { height, urls }] of votes) {
      if (
        !winner ||
        urls.length > winner.urls.length ||
        (urls.length === winner.urls.length && height > winner.height)
      ) {
        winner = { root, height, urls };
      }
    }

    const required = quorumRequired(config.quorum, total);
    const agreed = winner ? winner.urls.length : 0;
    const quorumMet = agreed > 0 && agreed >= required;

    if (quorumMet && winner) {
      // Fetch the full set from a relay that voted for this root (it
      // demonstrably serves it) and pin it as the semi-trusted anchor.
      const result = await this.fetchAnchors(winner.root, winner.urls);
      const trustSet = result.handle.computeTrustSet();
      if (toHex(trustSet.id) !== winner.root) {
        throw new FabricError("anchor root mismatch", "decode");
      }
      this.anchorEntries.semiTrusted = result.entries;
      this.rebuildVeritas();
      this._semiTrusted = trustSet;
      return {
        trustId: winner.root,
        height: winner.height,
        total,
        verified,
        agreed,
        required,
        quorumMet: true,
      };
    }

    // Keep whatever anchor we already had.
    return {
      trustId: this.semiTrusted(),
      height: null,
      total,
      verified,
      agreed,
      required,
      quorumMet: false,
    };
  }

  /**
   * HEAD a relay's `/anchors`, read the signed `(root, height)`, and verify the
   * `X-Anchor-Sig` against the pinned key. Returns null if the relay is down,
   * omits the signature, or the signature does not verify.
   */
  private async fetchSignedAnchorHead(
    relay: SemiTrustedRelay,
  ): Promise<{ root: string; height: number } | null> {
    try {
      const resp = await fetch(`${relay.url}/anchors`, { method: "HEAD" });
      if (!resp.ok) return null;
      const root = resp.headers.get("x-anchor-root");
      const sigHex = resp.headers.get("x-anchor-sig");
      if (!root || !sigHex) return null;
      const height = parseInt(resp.headers.get("x-anchor-height") ?? "0", 10);

      const sig = hexToBytes(sigHex);
      const pubkey = hexToBytes(relay.pubkey);
      if (sig.length !== 64 || pubkey.length !== 32) return null;

      const payload = anchorSigPayload(root, height);
      if (!this.provider.verifySpacesMessage(payload, sig, pubkey)) return null;
      return { root, height };
    } catch {
      return null;
    }
  }

  /** Clear the trusted anchor set. */
  clearTrusted(): void {
    this._trusted = null;
  }

  /** Compute a verification badge for a zone. */
  badge(zone: FabricZone): VerificationBadge {
    const json = zone.toJson();
    const sovereignty: string = json?.sovereignty ?? "delegated";
    const anchorHash: string | undefined = json?.anchor_hash;
    if (!anchorHash) return "unverified";
    return this.badgeFor(sovereignty, anchorHash);
  }

  /** Compute a verification badge given sovereignty type and an anchor hash. */
  badgeFor(sovereignty: string, anchorHash: string): VerificationBadge {
    if (!this._trusted && !this._observed && !this._semiTrusted) {
      return "unverified";
    }

    const isTrusted = this.isRootTrusted(anchorHash);
    const isObserved = isTrusted || this.isRootObserved(anchorHash);
    const isSemiTrusted = isTrusted || this.isRootSemiTrusted(anchorHash);

    if (isTrusted && sovereignty === "sovereign") {
      return "orange";
    }
    if (isObserved && !isTrusted && !isSemiTrusted) {
      return "unverified";
    }
    return "none";
  }

  private isRootTrusted(anchorHash: string): boolean {
    if (!this._trusted) return false;
    return this._trusted.roots.some(r => toHex(r) === anchorHash);
  }

  private isRootObserved(anchorHash: string): boolean {
    if (!this._observed) return false;
    return this._observed.roots.some(r => toHex(r) === anchorHash);
  }

  private isRootSemiTrusted(anchorHash: string): boolean {
    if (!this._semiTrusted) return false;
    return this._semiTrusted.roots.some(r => toHex(r) === anchorHash);
  }

  // ── Publish ──

  /**
   * Build and sign a message ready for broadcasting.
   *
   * Requires the signing module to be loaded first:
   * ```ts
   * import "@spacesprotocol/fabric-web/signing";
   * ```
   *
   * @param opts.cert - Certificate bytes (.spacecert)
   * @param opts.records - RecordSet or raw bytes
   * @param opts.secretKey - 32-byte secret key as Uint8Array or 64-char hex string
   * @param opts.primary - Set SIG_PRIMARY_ZONE flag for num id reverse mapping (default: true)
   * @returns Signed message bytes ready for broadcast()
   */
  async sign(opts: {
    cert: Uint8Array;
    records: Uint8Array | { toBytes(): Uint8Array };
    secretKey: string | Uint8Array;
    primary?: boolean;
  }): Promise<Uint8Array> {
    if (!Fabric._signSchnorr) {
      throw new FabricError(
        "signing module not loaded. Import '@spacesprotocol/fabric-web/signing' first.",
        "decode",
      );
    }
    await this.bootstrap();

    const { cert, primary = true } = opts;
    const records = opts.records instanceof Uint8Array ? opts.records : opts.records.toBytes();
    const key = parseSecretKey(opts.secretKey);
    const signFn = Fabric._signSchnorr;

    const builder = this.provider.createMessageBuilder();
    builder.addKeyname(cert, records);

    const chainProofReq = builder.chainProofRequest();
    const chainProof = await this.prove(
      typeof chainProofReq === "string" ? chainProofReq : JSON.stringify(chainProofReq)
    );
    const { message, unsigned } = builder.build(chainProof);

    for (const u of unsigned) {
      if (primary) {
        u.setFlags(u.flags() | 0x01); // SIG_PRIMARY_ZONE
      }
      const sig = signFn(u.signingId(), key);
      const signed = u.packSig(sig);
      message.setRecords(u.canonical(), signed);
    }

    return message.toBytes();
  }

  /**
   * Build, sign, and broadcast a message.
   *
   * Requires the signing module to be loaded first:
   * ```ts
   * import "@spacesprotocol/fabric-web/signing";
   * ```
   *
   * @param opts.cert - Certificate bytes (.spacecert)
   * @param opts.records - RecordSet or raw bytes
   * @param opts.secretKey - 32-byte secret key as Uint8Array or 64-char hex string
   * @param opts.primary - Set SIG_PRIMARY_ZONE flag for num id reverse mapping (default: true)
   */
  async publish(opts: {
    cert: Uint8Array;
    records: Uint8Array | { toBytes(): Uint8Array };
    secretKey: string | Uint8Array;
    primary?: boolean;
  }): Promise<void> {
    const msg = await this.sign(opts);
    await this.broadcast(msg);
  }

  // ── Bootstrap ──

  private needsPeers(): boolean {
    return this.pool.isEmpty;
  }

  private needsAnchors(): boolean {
    return !this.veritas || this.veritas.newestAnchor() === 0;
  }

  async bootstrap(): Promise<void> {
    if (this.needsPeers()) {
      await this.bootstrapPeers();
    }
    if (this.needsAnchors()) {
      await this.updateAnchors();
    }
  }

  private async bootstrapPeers(): Promise<void> {
    const urls = new Set<string>(this.seeds);

    for (const seed of this.seeds) {
      try {
        const peers = await this.fetchPeers(seed);
        for (const peer of peers) {
          urls.add(peer.url);
        }
      } catch {
        // Seed unreachable, continue
      }
    }

    if (urls.size === 0) {
      throw new FabricError("no peers available", "no_peers");
    }

    this.pool.refresh(urls);
  }

  async updateAnchors(trustId?: string, kind: "trusted" | "semi_trusted" | "observed" = trustId ? "trusted" : "observed"): Promise<void> {
    let hash: string;
    let peers: string[];

    if (kind === "trusted" || kind === "semi_trusted") {
      hash = trustId!;
      peers = this.pool.shuffledUrls(4);
    } else {
      const result = await this.fetchLatestTrustId();
      hash = result.hash;
      peers = result.peers;
    }

    const result = await this.fetchAnchors(hash, peers);
    const anchors = result.handle;
    const trustSet = anchors.computeTrustSet();

    if (toHex(trustSet.id) !== hash) {
      throw new FabricError("anchor root mismatch", "decode");
    }

    // Store entries per source and rebuild merged veritas
    switch (kind) {
      case "trusted":
        this.anchorEntries.trusted = result.entries;
        break;
      case "semi_trusted":
        this.anchorEntries.semiTrusted = result.entries;
        break;
      case "observed":
        this.anchorEntries.observed = result.entries;
        break;
    }
    this.rebuildVeritas();

    // Set trust field for this kind only
    switch (kind) {
      case "trusted":
        this._trusted = trustSet;
        break;
      case "semi_trusted":
        this._semiTrusted = trustSet;
        break;
      case "observed":
        this._observed = trustSet;
        break;
    }
  }

  // ── Resolution ──

  /** Resolve a single handle. Returns null if not found. Supports nested names like `hello.alice@bitcoin`. */
  async resolve(handle: string, opts?: ResolveOptions): Promise<FabricZone | null> {
    const zones = await this.resolveAll([handle], opts);
    return zones.find((z) => z.keyname === handle) ?? null;
  }

  /** Resolve a numeric ID to a verified handle. */
  async resolveById(numId: string): Promise<FabricZone | null> {
    await this.bootstrap();
    const relays = this.pool.shuffledUrls(4);
    let lastErr: Error = new FabricError("reverse resolution failed", "no_peers");

    for (const url of relays) {
      try {
        const resp = await fetch(`${url}/reverse?ids=${encodeURIComponent(numId)}`);
        if (!resp.ok) continue;
        const records: { id: string; name: string }[] = await resp.json();
        const entry = records.find(r => r.id === numId);
        if (!entry) continue;

        let zone: FabricZone | null;
        try {
          zone = await this.resolve(entry.name);
        } catch (e) {
          lastErr = e instanceof Error ? e : new FabricError(String(e), "decode");
          continue;
        }
        if (!zone) continue;

        const json = zone.toJson();
        if (json?.num_id !== numId) {
          lastErr = new FabricError(`reverse mismatch: expected ${numId}`, "verify");
          continue;
        }

        return zone;
      } catch (e) {
        lastErr = e instanceof FabricError ? e : new FabricError(`reverse failed: ${errorDetail(e)}`, "http", undefined, { cause: e });
      }
    }

    throw lastErr;
  }

  /**
   * Discover handles currently controlled by the given script-pubkeys (hex),
   * for seed-based wallet restore. Unlike genesis-anchored num lookup, this
   * finds handles received via transfer (where the controlling key differs
   * from the genesis key).
   *
   * Best-effort: unions results across a few relays (a handle is included if
   * any relay reports it), reflecting the controller as of each relay's last
   * stored zone. Results are unverified hints — call {@link Fabric.resolve} on
   * the returned handles to verify before treating them as owned.
   */
  async discover(spks: string[]): Promise<DiscoverResult[]> {
    if (spks.length === 0) return [];
    await this.bootstrap();
    const relays = this.pool.shuffledUrls(4);
    const normalized = spks.map((s) => s.toLowerCase());
    const seen = new Map<string, DiscoverResult>();

    // Respect the relay's per-request cap (50) by chunking.
    for (let i = 0; i < normalized.length; i += 50) {
      const chunk = normalized.slice(i, i + 50);
      const ids = chunk.join(",");
      for (const url of relays) {
        try {
          const resp = await fetch(`${url}/discover?spks=${encodeURIComponent(ids)}`);
          if (!resp.ok) continue;
          // Accept either `keyname` (new) or `handle` (legacy relays) on the wire.
          const rows: Array<DiscoverResult & { handle?: string }> = await resp.json();
          for (const raw of rows) {
            const keyname = raw.keyname ?? raw.handle ?? "";
            const r: DiscoverResult = { ...raw, keyname };
            seen.set(`${r.controlling_spk}\u0000${keyname}`, r);
          }
        } catch {
          // best-effort: skip unreachable/erroring relays
        }
      }
    }
    return [...seen.values()];
  }

  /** Search for handles by address record. Verifies results via forward resolution. */
  async searchAddr(name: string, addr: string): Promise<FabricZone[]> {
    await this.bootstrap();
    const relays = this.pool.shuffledUrls(4);
    let lastErr: Error = new FabricError("address search failed", "no_peers");

    for (const url of relays) {
      try {
        const resp = await fetch(
          `${url}/addrs?name=${encodeURIComponent(name)}&addr=${encodeURIComponent(addr)}`
        );
        if (!resp.ok) continue;
        const result: { address: string; handles: { handle: string; rev: string }[] } = await resp.json();
        if (!result.handles || result.handles.length === 0) continue;

        const revNames = result.handles.map(h => h.rev);
        let zones: FabricZone[];
        try {
          zones = await this.resolveAll(revNames);
        } catch (e) {
          lastErr = e instanceof Error ? e : new FabricError(String(e), "decode");
          continue;
        }

        // Filter to zones that actually have the matching addr record
        const matching = zones.filter(zone => {
          const json = zone.toJson();
          const records = json?.records;
          if (!Array.isArray(records)) return false;
          return records.some((r: any) =>
            r.type === "addr" && r.key === name &&
            Array.isArray(r.value) && r.value[0] === addr
          );
        });

        if (matching.length === 0) {
          lastErr = new FabricError("no verified matches", "verify");
          continue;
        }

        return matching;
      } catch (e) {
        lastErr = e instanceof FabricError ? e : new FabricError(`addr search failed: ${errorDetail(e)}`, "http", undefined, { cause: e });
      }
    }

    throw lastErr;
  }

  /** Resolve multiple handles, including nested names like `hello.alice@bitcoin`. */
  async resolveAll(handles: string[], opts?: ResolveOptions): Promise<FabricZone[]> {
    const lookup = this.provider.createLookup(handles);
    const allZones: FabricZone[] = [];

    let prevBatch: string[] = [];
    let batch = lookup.start();
    while (batch.length > 0) {
      if (arraysEqual(batch, prevBatch)) break;
      const verified = await this.resolveFlat(batch, true, opts);
      const zones = verified.zones();
      prevBatch = batch;
      batch = lookup.advance(zones);
      allZones.push(...zones);
    }

    return lookup.expandZones(allZones);
  }

  /**
   * Live, stale-while-revalidate resolve for a single handle (JS/RN).
   *
   * Returns immediately with a {@link LiveResolve}: `fast` settles at the first
   * verified (possibly stale) zone so a UI can paint, `fresh` settles once
   * freshness is confirmed, and `subscribe`/async-iteration stream the full
   * per-relay progress (who's being checked, who responded, with what version).
   *
   * Strategy: fire cheap `/hints` to all relays in parallel + an optimistic
   * `/query` to the first relay (falling back / timing out to the next). When
   * the hints settle, if the optimistic source is already the freshest →
   * confirm with no extra proof; otherwise fetch the fresher one (one extra
   * query) and swap it in. Expensive proofs stay at ~one in the common case.
   */
  resolveLive(handle: string, opts?: ResolveLiveOptions): LiveResolve {
    const count = opts?.relays ?? 4;
    const hintTimeoutMs = opts?.hintTimeoutMs ?? 2000;
    const queryTimeoutMs = opts?.queryTimeoutMs ?? 2500;
    const deadlineMs = opts?.deadlineMs ?? 10000;
    const { hintsQuery, space } = this.liveBuildRequest(handle, opts);

    const state: LiveState = {
      keyname: handle,
      phase: "resolving",
      relays: [],
      checking: 0,
      responded: 0,
      zone: null,
      source: null,
      stale: false,
      changed: null,
      error: null,
    };

    const subs = new Set<(s: LiveState) => void>();
    const iterQueue: LiveState[] = [];
    let iterResolve: ((r: IteratorResult<LiveState>) => void) | null = null;
    let iterDone = false;
    const snapshot = (): LiveState => ({ ...state, relays: state.relays.map((r) => ({ ...r })) });
    const emit = () => {
      const snap = snapshot();
      for (const cb of subs) {
        try { cb(snap); } catch { /* isolate subscriber errors */ }
      }
      if (iterResolve) { iterResolve({ value: snap, done: false }); iterResolve = null; }
      else iterQueue.push(snap);
    };

    let resolveFast!: (z: FabricZone | null) => void;
    let rejectFast!: (e: unknown) => void;
    let resolveFresh!: (z: FabricZone | null) => void;
    let rejectFresh!: (e: unknown) => void;
    const fast = new Promise<FabricZone | null>((res, rej) => { resolveFast = res; rejectFast = rej; });
    const fresh = new Promise<FabricZone | null>((res, rej) => { resolveFresh = res; rejectFresh = rej; });
    fast.catch(() => {}); // avoid unhandledrejection for subscribe-only callers
    fresh.catch(() => {});
    let fastSettled = false, freshSettled = false;
    const doFast = (z: FabricZone | null) => { if (!fastSettled) { fastSettled = true; resolveFast(z); } };
    const doFresh = (z: FabricZone | null) => { if (!freshSettled) { freshSettled = true; resolveFresh(z); } };

    const ac = new AbortController();
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      clearTimeout(deadline);
      iterDone = true;
      if (iterResolve) { iterResolve({ value: undefined as unknown as LiveState, done: true }); iterResolve = null; }
    };
    const deadline = setTimeout(() => { if (!freshSettled) ac.abort(); }, deadlineMs);
    const failAll = (e: Error) => {
      state.phase = "error"; state.error = e;
      if (!fastSettled) { fastSettled = true; rejectFast(e); }
      if (!freshSettled) { freshSettled = true; rejectFresh(e); }
      emit(); finish();
    };

    const hintsRaw = new Map<string, HintsResponse>();
    const progOf = (url: string) => state.relays.find((r) => r.url === url)!;

    let staleRefreshed = false;
    const rawAttempt = async (url: string) => {
      const attempt = new AbortController();
      const onAbort = () => attempt.abort();
      ac.signal.addEventListener("abort", onAbort);
      const to = setTimeout(() => attempt.abort(), queryTimeoutMs);
      const t0 = Date.now();
      try {
        const { zone, bytes, fetchMs, verifyMs } = await this.resolveChainVia(handle, url, opts, attempt.signal);
        return { ok: true as const, zone, bytes, fetchMs, verifyMs, ms: Date.now() - t0 };
      } catch (e) {
        const timedOut = attempt.signal.aborted && !ac.signal.aborted;
        return { ok: false as const, timedOut, error: errorDetail(e), ms: Date.now() - t0 };
      } finally {
        clearTimeout(to);
        ac.signal.removeEventListener("abort", onAbort);
      }
    };

    // Wraps rawAttempt: on a stale-anchor failure, refresh anchors once and
    // retry the same relay, so a stale pin self-corrects transparently.
    const attemptQuery = async (url: string): ReturnType<typeof rawAttempt> => {
      let r = await rawAttempt(url);
      if (!r.ok && !staleRefreshed && this.autoRefreshAnchors && isStaleAnchorError(r.error)) {
        staleRefreshed = true;
        await this.refreshAnchors();
        r = await rawAttempt(url);
      }
      return r;
    };

    const run = async () => {
      try {
        await this.bootstrap();
        const urls = this.pool.shuffledUrls(count);
        if (urls.length === 0) { failAll(new FabricError("no relays available", "no_peers")); return; }
        state.relays = urls.map((url) => ({ url, stage: "pending" as RelayStage, version: null }));
        state.checking = urls.length;
        emit();

        // Cheap hints to every relay, raced.
        const hintDone = urls.map((url) =>
          this.liveHint(url, hintsQuery, opts, ac.signal, hintTimeoutMs)
            .then((hints) => {
              const p = progOf(url);
              state.checking = Math.max(0, state.checking - 1);
              if (hints) {
                hintsRaw.set(url, hints);
                p.version = liveVersion(hints, space, handle);
                if (p.stage === "pending") p.stage = "hint";
                state.responded = hintsRaw.size;
              } else if (p.stage === "pending") {
                p.stage = "failed"; p.error = "hint failed";
              }
              emit();
            })
            .catch(() => {
              const p = progOf(url);
              state.checking = Math.max(0, state.checking - 1);
              if (p.stage === "pending") p.stage = ac.signal.aborted ? "timeout" : "failed";
              emit();
            }),
        );

        // Optimistic query: first relay, falling back on empty/fail/timeout.
        let optimisticZone: FabricZone | null = null;
        let optimisticUrl: string | null = null;
        for (const url of urls) {
          if (ac.signal.aborted) break;
          const p = progOf(url);
          if (p.stage === "failed" || p.stage === "timeout" || p.stage === "empty") continue;
          p.stage = "querying"; emit();
          const r = await attemptQuery(url);
          p.queryMs = r.ms;
          if (r.ok && r.zone) {
            p.stage = "verified"; p.bytes = r.bytes; p.fetchMs = r.fetchMs; p.verifyMs = r.verifyMs;
            optimisticZone = r.zone; optimisticUrl = url;
            state.zone = r.zone; state.source = url; state.stale = true; state.phase = "optimistic";
            emit(); doFast(r.zone);
            break;
          } else if (r.ok) {
            p.bytes = r.bytes; p.stage = "empty"; emit();
          } else {
            p.stage = r.timedOut ? "timeout" : "failed"; p.error = r.error; emit();
            if (ac.signal.aborted) break;
          }
        }

        // Wait for the (bounded) hints to settle, then confirm freshness.
        await Promise.allSettled(hintDone);

        let freshestUrl: string | null = null;
        let freshestHints: HintsResponse | null = null;
        for (const [url, h] of hintsRaw) {
          if (!freshestHints || compareHints(h, freshestHints) > 0) { freshestHints = h; freshestUrl = url; }
        }

        if (!optimisticZone) {
          const anyHas = [...hintsRaw.values()].some((h) => hasHandle(h, space, handle));
          if (hintsRaw.size > 0 && !anyHas) {
            state.phase = "not_found"; emit(); doFast(null); doFresh(null); finish(); return;
          }
          failAll(new FabricError("resolve failed: no relay returned the handle", "no_peers"));
          return;
        }

        const optHints = optimisticUrl ? hintsRaw.get(optimisticUrl) : undefined;
        const needsFresher = !!(
          freshestUrl && freshestUrl !== optimisticUrl && freshestHints &&
          (!optHints || compareHints(freshestHints, optHints) > 0)
        );

        if (!needsFresher) {
          state.phase = "confirmed"; state.stale = false; state.changed = false;
          emit(); doFresh(optimisticZone); finish(); return;
        }

        // One extra proof: fetch the fresher relay and swap it in.
        const fp = progOf(freshestUrl!);
        fp.stage = "querying"; emit();
        const r = await attemptQuery(freshestUrl!);
        fp.queryMs = r.ms;
        if (r.ok && r.zone) {
          fp.stage = "verified"; fp.bytes = r.bytes; fp.fetchMs = r.fetchMs; fp.verifyMs = r.verifyMs;
          state.zone = r.zone; state.source = freshestUrl; state.stale = false;
          state.phase = "confirmed"; state.changed = true;
          emit(); doFresh(r.zone); finish(); return;
        }
        fp.stage = r.ok ? "empty" : r.timedOut ? "timeout" : "failed";
        if (!r.ok) fp.error = r.error;
        // Fresher fetch failed → keep the verified optimistic zone.
        state.phase = "confirmed"; state.stale = false; state.changed = false;
        emit(); doFresh(optimisticZone); finish();
      } catch (e) {
        failAll(e instanceof Error ? e : new FabricError(String(e), "decode"));
      }
    };
    run();

    return {
      get state() { return snapshot(); },
      subscribe(cb: (s: LiveState) => void) { subs.add(cb); cb(snapshot()); return () => { subs.delete(cb); }; },
      fast,
      fresh,
      cancel() { ac.abort(); finish(); },
      [Symbol.asyncIterator]() {
        return {
          next(): Promise<IteratorResult<LiveState>> {
            if (iterQueue.length) return Promise.resolve({ value: iterQueue.shift()!, done: false });
            if (iterDone) return Promise.resolve({ value: undefined as unknown as LiveState, done: true });
            return new Promise((res) => { iterResolve = res; });
          },
          return(): Promise<IteratorResult<LiveState>> {
            ac.abort(); finish();
            return Promise.resolve({ value: undefined as unknown as LiveState, done: true });
          },
        };
      },
    };
  }

  // ── resolveLive helpers ──

  // Build the /hints query + space for the freshness/version step. The actual
  // per-round query requests are built by the chain walk (buildBatchRequest).
  private liveBuildRequest(
    handle: string,
    opts?: ResolveLiveOptions,
  ): { hintsQuery: string; space: string } {
    const { space } = parseHandle(handle);
    const request = this.buildBatchRequest([handle], opts);
    return { hintsQuery: hintsQueryString(request), space };
  }

  private async liveHint(
    url: string,
    hintsQuery: string,
    opts: ResolveLiveOptions | undefined,
    parent: AbortSignal,
    timeoutMs: number,
  ): Promise<HintsResponse | null> {
    const attempt = new AbortController();
    const onAbort = () => attempt.abort();
    parent.addEventListener("abort", onAbort);
    const to = setTimeout(() => attempt.abort(), timeoutMs);
    try {
      const init: RequestInit = { signal: attempt.signal };
      if (opts?.noCache) init.cache = "no-store";
      const resp = await fetch(`${url}/hints?q=${encodeURIComponent(hintsQuery)}`, init);
      if (!resp.ok) return null;
      return (await resp.json()) as HintsResponse;
    } finally {
      clearTimeout(to);
      parent.removeEventListener("abort", onAbort);
    }
  }

  // Query a single relay for one round and return ALL verified zones (the
  // chain walk picks what it needs). Fresh ctx seeded from the zone cache,
  // mirroring the regular query path.
  private async liveQueryRelay(
    request: QueryRequest,
    url: string,
    opts: ResolveLiveOptions | undefined,
    signal: AbortSignal,
  ): Promise<{ zones: FabricZone[]; bytes: number; fetchMs: number; verifyMs: number }> {
    const ctx = this.provider.createQueryContext();
    if (!opts?.noCache) {
      for (const q of request.queries) {
        const cached = this.zoneCache.get(q.space);
        if (cached) ctx.addZone(cached.bytes);
      }
    }
    const qParts: string[] = [];
    const hintParts: string[] = [];
    for (const q of request.queries) {
      ctx.addRequest(q.space);
      qParts.push(q.space);
      for (const h of q.handles) {
        if (h) { ctx.addRequest(`${h}${q.space}`); qParts.push(`${h}${q.space}`); }
      }
      if (q.epoch_hint) hintParts.push(`${q.space}:${q.epoch_hint.root}:${q.epoch_hint.height}`);
    }
    let queryUrl = `${url}/query?q=${encodeURIComponent(qParts.join(","))}`;
    if (hintParts.length) queryUrl += `&hints=${encodeURIComponent(hintParts.join(","))}`;

    const init: RequestInit = { signal };
    if (opts?.noCache) init.cache = "no-store";
    const tf = Date.now();
    const resp = await fetch(queryUrl, init);
    if (!resp.ok) { this.pool.markFailed(url); throw new FabricError(`relay error (${resp.status})`, "relay", resp.status); }
    const bytes = new Uint8Array(await resp.arrayBuffer());
    const fetchMs = Date.now() - tf;
    const tv = Date.now();
    const options = this.devMode ? 1 : 0;
    const verified = this.veritas!.verifyWithOptions(ctx, bytes, options);
    const verifyMs = Date.now() - tv;
    this.pool.markAlive(url);
    const zones = verified.zones();
    // Cache root zones (spaces) so later resolves pass an epoch_hint and the
    // relay can skip re-sending the ZK receipt — the bulk of the payload.
    if (!opts?.noCache) {
      for (const z of zones) {
        if (z.keyname.startsWith("@") || z.keyname.startsWith("#")) {
          this.zoneCache.set(z.keyname, { bytes: z.toBytes(), zone: z });
        }
      }
    }
    return { zones, bytes: bytes.length, fetchMs, verifyMs };
  }

  /** Group a batch of handles by space into a QueryRequest, attaching cached
   *  epoch hints (so the relay can skip the ZK receipt). */
  private buildBatchRequest(handles: string[], opts?: ResolveLiveOptions): QueryRequest {
    const bySpace = new Map<string, string[]>();
    for (const h of handles) {
      const { space, label } = parseHandle(h);
      const arr = bySpace.get(space) ?? [];
      if (label) arr.push(label);
      bySpace.set(space, arr);
    }
    const queries: Query[] = [];
    for (const [space, labels] of bySpace) {
      const q: Query = { space, handles: labels };
      if (!opts?.noCache) {
        const onchain = this.zoneCache.get(space)?.zone.toJson()?.commitment?.value?.onchain;
        if (onchain) q.epoch_hint = { root: onchain.state_root, height: onchain.block_height };
      }
      queries.push(q);
    }
    return { queries };
  }

  /** Resolve a handle's full (possibly nested) chain against ONE relay, walking
   *  the lookup round by round. Returns the final leaf zone — so the live engine
   *  treats a nested resolve exactly like a single one (fast/fresh/fallback all
   *  key off the leaf). Single-level handles resolve in one round. */
  private async resolveChainVia(
    handle: string,
    url: string,
    opts: ResolveLiveOptions | undefined,
    signal: AbortSignal,
  ): Promise<{ zone: FabricZone | null; bytes: number; fetchMs: number; verifyMs: number }> {
    const lookup = this.provider.createLookup([handle]);
    const all: FabricZone[] = [];
    let bytes = 0;
    let fetchMs = 0;
    let verifyMs = 0;
    let prev: string[] = [];
    let batch = lookup.start();
    while (batch.length > 0) {
      if (arraysEqual(batch, prev)) break; // no progress — avoid a loop
      const request = this.buildBatchRequest(batch, opts);
      const r = await this.liveQueryRelay(request, url, opts, signal);
      all.push(...r.zones);
      bytes += r.bytes;
      fetchMs += r.fetchMs;
      verifyMs += r.verifyMs;
      prev = batch;
      batch = lookup.advance(r.zones);
    }
    const expanded = lookup.expandZones(all);
    const zone = expanded.find((z) => z.keyname === handle) ?? null;
    return { zone, bytes, fetchMs, verifyMs };
  }

  /** Export a certificate chain for a handle. */
  async export(handle: string): Promise<Uint8Array> {
    const lookup = this.provider.createLookup([handle]);
    const allCertBytes: Uint8Array[] = [];

    let prevBatch: string[] = [];
    let batch = lookup.start();
    while (batch.length > 0) {
      if (arraysEqual(batch, prevBatch)) break;
      const verified = await this.resolveFlat(batch, false);
      allCertBytes.push(...verified.certificates());
      const zones = verified.zones();
      prevBatch = batch;
      batch = lookup.advance(zones);
    }

    return this.provider.createCertificateChain(handle, allCertBytes);
  }

  /**
   * Resolve a handle and export its cert chain in one pass, also surfacing each
   * parent space's zone (commitment/finality). Returns null if not found.
   */
  async resolveWithCerts(
    handle: string,
    opts?: ResolveOptions,
  ): Promise<ResolvedWithCerts | null> {
    const lookup = this.provider.createLookup([handle]);
    const allZones: FabricZone[] = [];
    const allCertBytes: Uint8Array[] = [];

    let prevBatch: string[] = [];
    let batch = lookup.start();
    while (batch.length > 0) {
      if (arraysEqual(batch, prevBatch)) break;
      // hints=false so the exported certs carry their receipts.
      const verified = await this.resolveFlat(batch, false, opts);
      allCertBytes.push(...verified.certificates());
      const zones = verified.zones();
      prevBatch = batch;
      batch = lookup.advance(zones);
      allZones.push(...zones);
    }

    const expanded = lookup.expandZones(allZones);
    const leaf = expanded.find((z) => z.keyname === handle);
    if (!leaf) return null;

    // Space roots (canonical starts with @ or #) other than the leaf, resolved
    // root→leaf; reverse for parent-first ordering.
    const leafCanonical = leaf.toJson().canonical;
    const parents = expanded
      .filter((z) => {
        const c = z.toJson().canonical;
        return (c.startsWith("@") || c.startsWith("#")) && c !== leafCanonical;
      })
      .reverse();

    const certs = this.provider.createCertificateChain(handle, allCertBytes);
    return { zone: leaf, parents, certs };
  }

  /** Resolve a flat list of non-dotted handles in a single relay query. */
  private async resolveFlat(
    handles: string[],
    hints = true,
    opts?: ResolveOptions,
  ): Promise<VerifiedMessageHandle> {
    const bySpace = new Map<string, string[]>();
    for (const h of handles) {
      const { space, label } = parseHandle(h);
      const existing = bySpace.get(space) ?? [];
      if (label) existing.push(label);
      bySpace.set(space, existing);
    }

    const queries: Query[] = [];
    for (const [space, labels] of bySpace) {
      const q: Query = { space, handles: labels };
      // Cached epoch hint is a cache read — skip it under noCache.
      if (hints && !opts?.noCache) {
        const cached = this.zoneCache.get(space);
        if (cached) {
          const json = cached.zone.toJson();
          // commitment is a ProvableOption: { status, value: { onchain } }.
          const onchain = json?.commitment?.value?.onchain;
          if (onchain) {
            q.epoch_hint = {
              root: onchain.state_root,
              height: onchain.block_height,
            };
          }
        }
      }
      queries.push(q);
    }

    const request: QueryRequest = { queries };
    return this.query(request, opts);
  }

  private async query(
    request: QueryRequest,
    opts?: ResolveOptions,
    retried = false,
  ): Promise<VerifiedMessageHandle> {
    try {
      return await this.queryInner(request, opts);
    } catch (e) {
      // The pinned anchor went stale (chain advanced past it): refresh through
      // the trust-appropriate path and retry exactly once.
      if (!retried && this.autoRefreshAnchors && isStaleAnchorError(e)) {
        await this.refreshAnchors();
        return this.query(request, opts, true);
      }
      throw e;
    }
  }

  private async queryInner(
    request: QueryRequest,
    opts?: ResolveOptions,
  ): Promise<VerifiedMessageHandle> {
    await this.bootstrap();

    const ctx = this.provider.createQueryContext();
    // Seed verification from cached zones unless bypassing the cache.
    if (!opts?.noCache) {
      for (const q of request.queries) {
        const cached = this.zoneCache.get(q.space);
        if (cached) {
          ctx.addZone(cached.bytes);
        }
      }
    }

    const relays = this.preferLatest
      ? await this.pickRelays(request, 4, opts)
      : this.pool.shuffledUrls(4);

    const verified = await this.sendQuery(ctx, request, relays, opts);
    const zones = verified.zones();

    // Cache root zones (spaces like "@bitcoin" or "#12-12") unless bypassing.
    if (!opts?.noCache) {
      for (const zone of zones) {
        const handle = zone.keyname;
        if (handle.startsWith("@") || handle.startsWith("#")) {
          this.zoneCache.set(handle, { bytes: zone.toBytes(), zone });
        }
      }
    }

    return verified;
  }

  private async sendQuery(
    ctx: QueryContextHandle,
    request: QueryRequest,
    relays: string[],
    opts?: ResolveOptions,
  ): Promise<VerifiedMessageHandle> {
    // Build QueryContext with all requested handles
    for (const q of request.queries) {
      ctx.addRequest(q.space);
      for (const handle of q.handles) {
        if (handle) {
          ctx.addRequest(`${handle}${q.space}`);
        }
      }
    }

    let lastErr: Error = new FabricError("no peers available", "no_peers");
    let staleErr: Error | null = null;

    for (const url of relays) {
      try {
        // Build GET query params
        const qParts: string[] = [];
        const hintParts: string[] = [];
        for (const q of request.queries) {
          qParts.push(q.space);
          for (const h of q.handles) {
            if (h) qParts.push(`${h}${q.space}`);
          }
          if (q.epoch_hint) {
            hintParts.push(`${q.space}:${q.epoch_hint.root}:${q.epoch_hint.height}`);
          }
        }
        let queryUrl = `${url}/query?q=${encodeURIComponent(qParts.join(","))}`;
        if (hintParts.length > 0) {
          queryUrl += `&hints=${encodeURIComponent(hintParts.join(","))}`;
        }

        // no-store defeats the browser/RN HTTP cache and any proxy.
        const resp = await fetch(queryUrl, opts?.noCache ? { cache: "no-store" } : undefined);

        if (!resp.ok) {
          const body = await resp.text();
          this.pool.markFailed(url);
          lastErr = new FabricError(
            `relay error (${resp.status}): ${body}`,
            "relay",
            resp.status,
          );
          continue;
        }

        const bytes = new Uint8Array(await resp.arrayBuffer());

        try {
          const options = this.devMode ? 1 : 0; // bit 0 = dev mode
          const verified = this.veritas!.verifyWithOptions(ctx, bytes, options);
          this.pool.markAlive(url);
          return verified;
        } catch (e) {
          this.pool.markFailed(url);
          lastErr = new FabricError(
            `verification error: ${errorDetail(e)}`,
            "verify",
            undefined,
            { cause: e },
          );
          // A stale pinned anchor fails every relay the same way; remember it so
          // it's surfaced (and self-healed) even if a later relay fails for an
          // unrelated reason and would otherwise mask it.
          if (isStaleAnchorError(e)) staleErr = lastErr;
        }
      } catch (e) {
        this.pool.markFailed(url);
        lastErr =
          e instanceof FabricError
            ? e
            : new FabricError(`http error: ${e}`, "http");
      }
    }

    // Prefer surfacing a stale-anchor failure (actionable, self-healable) over
    // an unrelated last error from a different relay.
    throw staleErr ?? lastErr;
  }

  // ── Relay selection ──

  private async pickRelays(
    request: QueryRequest,
    count: number,
    opts?: ResolveOptions,
  ): Promise<string[]> {
    const hintsQuery = hintsQueryString(request);
    const shuffled = this.pool.shuffledUrls();
    const ranked: { url: string; hints: HintsResponse }[] = [];

    for (let i = 0; i < shuffled.length; i += count) {
      if (ranked.length >= count) break;

      const batch = shuffled.slice(i, i + count);
      const results = await Promise.allSettled(
        batch.map(async (url) => {
          const resp = await fetch(
            `${url}/hints?q=${encodeURIComponent(hintsQuery)}`,
            opts?.noCache ? { cache: "no-store" } : undefined,
          );
          if (!resp.ok) return null;
          const hints: HintsResponse = await resp.json();
          return { url, hints };
        }),
      );

      for (const result of results) {
        if (result.status === "fulfilled" && result.value) {
          ranked.push(result.value);
        }
      }
    }

    // Sort freshest first (b vs a for descending)
    ranked.sort((a, b) => compareHints(b.hints, a.hints));
    return ranked.map((r) => r.url);
  }

  // ── Chain proofs ──

  async prove(request: string): Promise<Uint8Array> {
    await this.bootstrap();
    const urls = this.pool.shuffledUrls(4);
    let lastErr: Error = new FabricError("no peers available", "no_peers");

    for (const url of urls) {
      try {
        const resp = await fetch(`${url}/chain-proof`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: request,
        });

        if (!resp.ok) {
          const body = await resp.text();
          this.pool.markFailed(url);
          lastErr = new FabricError(
            `relay error (${resp.status}): ${body}`,
            "relay",
            resp.status,
          );
          continue;
        }

        this.pool.markAlive(url);
        return new Uint8Array(await resp.arrayBuffer());
      } catch (e) {
        this.pool.markFailed(url);
        lastErr =
          e instanceof FabricError
            ? e
            : new FabricError(`http error: ${e}`, "http");
      }
    }

    throw lastErr;
  }

  // ── Broadcast ──

  async broadcast(msgBytes: Uint8Array): Promise<void> {
    await this.bootstrap();
    const urls = this.pool.shuffledUrls(4);
    if (urls.length === 0) {
      throw new FabricError("no peers available", "no_peers");
    }

    let anyOk = false;
    let lastErr: Error | null = null;

    for (const url of urls) {
      try {
        const resp = await fetch(`${url}/message`, {
          method: "POST",
          headers: {
            "content-type": "application/octet-stream",
          },
          body: msgBytes as unknown as BodyInit,
        });

        if (resp.ok) {
          anyOk = true;
        } else {
          const body = await resp.text();
          lastErr = new FabricError(
            `relay error (${resp.status}): ${body}`,
            "relay",
            resp.status,
          );
        }
      } catch (e) {
        lastErr = new FabricError(`http error: ${e}`, "http");
      }
    }

    if (!anyOk) {
      throw lastErr!;
    }
  }

  // ── Peers ──

  async peers(): Promise<PeerInfo[]> {
    const urls = this.pool.shuffledUrls(1);
    if (urls.length === 0) {
      throw new FabricError("no peers available", "no_peers");
    }
    return this.fetchPeers(urls[0]);
  }

  async refreshPeers(): Promise<void> {
    const current = this.pool.urls;
    const newUrls = new Set<string>();

    for (const url of current) {
      try {
        const peers = await this.fetchPeers(url);
        for (const peer of peers) {
          newUrls.add(peer.url);
        }
      } catch {
        // Continue on failure
      }
    }

    this.pool.refresh(newUrls);
    if (this.pool.isEmpty) {
      throw new FabricError("no peers available", "no_peers");
    }
  }

  // ── Internal fetch helpers ──

  private async fetchPeers(relayUrl: string): Promise<PeerInfo[]> {
    const resp = await fetch(`${relayUrl}/peers`);
    if (!resp.ok) {
      const body = await resp.text();
      throw new FabricError(
        `relay error (${resp.status}): ${body}`,
        "relay",
        resp.status,
      );
    }
    return resp.json();
  }

  private async fetchLatestTrustId(): Promise<{
    hash: string;
    peers: string[];
  }> {
    const votes = new Map<string, { height: number; peers: string[] }>();

    for (const url of this.seeds) {
      try {
        const resp = await fetch(`${url}/anchors`, { method: "HEAD" });
        const root = resp.headers.get("x-anchor-root");
        const height = parseInt(
          resp.headers.get("x-anchor-height") ?? "0",
          10,
        );
        if (root) {
          const key = `${root}:${height}`;
          const existing = votes.get(key);
          if (existing) {
            existing.peers.push(url);
          } else {
            votes.set(key, { height, peers: [url] });
          }
        }
      } catch {
        // Seed unreachable
      }
    }

    let best: { hash: string; peers: string[] } | null = null;
    let bestScore = -1;

    for (const [key, { height, peers }] of votes) {
      const root = key.split(":")[0];
      const score = peers.length * 1_000_000 + height;
      if (score > bestScore) {
        bestScore = score;
        best = { hash: root, peers };
      }
    }

    if (!best) {
      throw new FabricError("no peers available", "no_peers");
    }
    return best;
  }

  private async fetchAnchors(
    hash: string,
    peers: string[],
  ): Promise<{ handle: AnchorsHandle; entries: any[] }> {
    let lastErr: Error = new FabricError("no peers available", "no_peers");

    for (const url of peers) {
      try {
        const resp = await fetch(`${url}/anchors?root=${hash}`);
        if (!resp.ok) {
          const body = await resp.text();
          lastErr = new FabricError(
            `relay error (${resp.status}): ${body}`,
            "relay",
            resp.status,
          );
          continue;
        }

        const json = await resp.json();
        return { handle: this.provider.createAnchors(json.entries), entries: json.entries };
      } catch (e) {
        lastErr =
          e instanceof FabricError
            ? e
            : new FabricError(`http error: ${e}`, "http");
      }
    }

    throw lastErr;
  }
}

// ── Scan URI ──

export interface ScanParams {
  id: string;  // hex-encoded trust ID
}

export function parseScanUri(uri: string): ScanParams {
  uri = uri.trim();
  const prefix = "veritas://scan?";
  if (!uri.startsWith(prefix)) {
    throw new FabricError("expected veritas://scan?... URI", "decode");
  }
  const query = uri.slice(prefix.length);
  const params = new URLSearchParams(query);
  const id = params.get("id");
  if (!id) {
    throw new FabricError("missing id parameter", "decode");
  }
  return { id };
}

// ── Utilities ──

function hintsQueryString(request: QueryRequest): string {
  const parts = new Set<string>();
  for (const q of request.queries) {
    parts.add(q.space);
    for (const handle of q.handles) {
      if (handle) parts.add(`${handle}${q.space}`);
    }
  }
  return [...parts].join(",");
}

/** Extract a per-relay version summary from a hints response (for live display). */
function liveVersion(h: HintsResponse, space: string, handle: string): RelayVersion {
  const s = h.hints.find((x) => x.name === space);
  let seq = s?.seq ?? 0;
  if (s && handle !== space) {
    for (const e of s.epochs ?? []) {
      for (const r of e.res ?? []) if (r.name === handle) seq = Math.max(seq, r.seq);
    }
  }
  return { epochTip: s?.epoch_tip ?? 0, seq, anchorTip: h.anchor_tip };
}

/** Whether a hints response indicates the relay holds the handle. */
function hasHandle(h: HintsResponse, space: string, handle: string): boolean {
  const s = h.hints.find((x) => x.name === space);
  if (!s) return false;
  if (handle === space) return true;
  return (s.epochs ?? []).some((e) => (e.res ?? []).some((r) => r.name === handle));
}

function arraysEqual(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function parseHandle(handle: string): { space: string; label: string } {
  let sepIdx = handle.indexOf("@");
  if (sepIdx < 0) {
    sepIdx = handle.indexOf("#");
  }
  if (sepIdx < 0) {
    throw new FabricError(`invalid handle: ${handle}`, "decode");
  }
  if (sepIdx === 0) {
    return { space: handle, label: "" };
  }
  return {
    space: handle.substring(sepIdx),
    label: handle.substring(0, sepIdx),
  };
}

