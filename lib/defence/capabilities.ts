/**
 * Runtime Defence — short-lived, sender-bound capability handles (roadmap 13.2).
 *
 * Agents should hold *handles*, never credentials. A handle is a random
 * opaque string; the store keeps only its SHA-256, so a dump of the store
 * yields nothing usable. Each handle is bound to one holder agent, one tool,
 * an optional list of resources, a lifetime of at most 15 minutes, and a
 * number of uses. Stolen by another agent (prompt injection, log leak, a
 * compromised peer), it is useless: redemption checks the authenticated
 * caller, not the bearer.
 *
 * {@link createEgressFetch} gives a credential-less adapter a `fetch` that
 * goes through the `EgressProxy` with the run's lease, so the real API key
 * stays inside the proxy.
 *
 * @module Capabilities
 */

import { createHash, randomBytes } from 'crypto';
import { GOVERNED_AGENT_ID } from './blast-radius';

/** Longest handle lifetime. */
export const MAX_CAPABILITY_TTL_MS = 15 * 60 * 1000;
const TOOL = /^[A-Za-z0-9_.:/-]{1,128}$/;
const HANDLE = /^cap_[0-9a-f]{64}$/;

/** What a handle allows. */
export interface CapabilityGrant {
  /** Agent the handle is bound to; only it can redeem the handle */
  holder: string;
  /** Tool or action the handle is for */
  tool: string;
  /** Resources it covers (exact match, or prefix when the entry ends with `/`); omitted = any resource of the tool */
  resources?: readonly string[];
  /** Lifetime (default 5 min, max 15 min) */
  ttlMs?: number;
  /** Uses before the handle is spent (default 1) */
  maxUses?: number;
}

/** A stored capability (never contains the handle). */
export interface CapabilityRecord {
  id: string;
  holder: string;
  tool: string;
  resources?: readonly string[];
  issuedAt: number;
  expiresAt: number;
  usesLeft: number;
}

/** Result of a redemption. */
export type RedeemResult = { ok: true; capability: CapabilityRecord } | { ok: false; reason: string };

/** Options for {@link CapabilityStore}. */
export interface CapabilityStoreOptions {
  /** Most live handles (default 100,000); issuing beyond it throws */
  maxHandles?: number;
  /** Most live handles per holder (default 1,000) */
  maxPerHolder?: number;
  onEvent?: (event: { action: 'issue' | 'redeem' | 'refuse' | 'revoke'; id?: string; holder?: string; tool?: string; reason?: string; at: number }) => void;
  now?: () => number;
}

function digest(handle: string): string {
  return createHash('sha256').update(handle, 'utf8').digest('hex');
}

function covers(resources: readonly string[] | undefined, resource: string | undefined): boolean {
  if (resources === undefined) return true;
  if (resource === undefined) return false;
  return resources.some((r) => r === resource || (r.endsWith('/') && resource.startsWith(r) && !resource.slice(r.length).split(/[\\/]/).includes('..')));
}

/** Server-side store of opaque, sender-bound, expiring capability handles. */
export class CapabilityStore {
  private readonly byDigest = new Map<string, CapabilityRecord>();
  private readonly perHolder = new Map<string, number>();
  private readonly now: () => number;
  private readonly maxHandles: number;
  private readonly maxPerHolder: number;

  constructor(private readonly options: CapabilityStoreOptions = {}) {
    this.now = options.now ?? Date.now;
    this.maxHandles = options.maxHandles ?? 100_000;
    this.maxPerHolder = options.maxPerHolder ?? 1_000;
    if (!Number.isInteger(this.maxHandles) || this.maxHandles < 1 || !Number.isInteger(this.maxPerHolder) || this.maxPerHolder < 1) {
      throw new TypeError('CapabilityStore: maxHandles and maxPerHolder must be positive integers');
    }
  }

  /** Issue a handle. Return it to the holder only; it is not stored. */
  issue(grant: CapabilityGrant): { handle: string; capability: CapabilityRecord } {
    if (!grant || typeof grant.holder !== 'string' || !GOVERNED_AGENT_ID.test(grant.holder)) throw new TypeError('CapabilityStore.issue: invalid holder');
    if (typeof grant.tool !== 'string' || !TOOL.test(grant.tool)) throw new TypeError('CapabilityStore.issue: invalid tool');
    if (grant.resources !== undefined && (!Array.isArray(grant.resources) || grant.resources.length === 0 || grant.resources.length > 256
      || grant.resources.some((r) => typeof r !== 'string' || r.length === 0 || r.length > 1024 || r.includes('\0') || r.split(/[\\/]/).includes('..')))) {
      throw new TypeError('CapabilityStore.issue: resources must be 1–256 non-empty strings without ".." segments');
    }
    const ttl = grant.ttlMs ?? 5 * 60 * 1000;
    if (!Number.isInteger(ttl) || ttl < 1_000 || ttl > MAX_CAPABILITY_TTL_MS) throw new TypeError(`CapabilityStore.issue: ttlMs must be between 1 s and ${MAX_CAPABILITY_TTL_MS} ms`);
    const uses = grant.maxUses ?? 1;
    if (!Number.isInteger(uses) || uses < 1 || uses > 10_000) throw new TypeError('CapabilityStore.issue: maxUses must be between 1 and 10,000');
    const at = this.now();
    this.prune(at);
    if (this.byDigest.size >= this.maxHandles) throw new Error('CapabilityStore.issue: too many live handles');
    if ((this.perHolder.get(grant.holder) ?? 0) >= this.maxPerHolder) throw new Error('CapabilityStore.issue: too many live handles for this holder');
    const handle = `cap_${randomBytes(32).toString('hex')}`;
    const capability: CapabilityRecord = {
      id: digest(handle).slice(0, 16),
      holder: grant.holder,
      tool: grant.tool,
      ...(grant.resources ? { resources: [...grant.resources] } : {}),
      issuedAt: at,
      expiresAt: at + ttl,
      usesLeft: uses,
    };
    this.byDigest.set(digest(handle), capability);
    this.perHolder.set(grant.holder, (this.perHolder.get(grant.holder) ?? 0) + 1);
    this.emit({ action: 'issue', id: capability.id, holder: capability.holder, tool: capability.tool, at });
    return { handle, capability: { ...capability } };
  }

  /**
   * Redeem one use of `handle` for `caller` (the *authenticated* agent id,
   * never one taken from the request) on `tool` and `resource`.
   */
  redeem(handle: unknown, use: { caller: string; tool: string; resource?: string }): RedeemResult {
    const at = this.now();
    const refuse = (reason: string, rec?: CapabilityRecord): RedeemResult => {
      this.emit({ action: 'refuse', ...(rec ? { id: rec.id, holder: rec.holder, tool: rec.tool } : {}), reason, at });
      return { ok: false, reason };
    };
    if (typeof handle !== 'string' || !HANDLE.test(handle)) return refuse('malformed handle');
    const key = digest(handle);
    const rec = this.byDigest.get(key);
    if (!rec) return refuse('unknown or spent handle');
    if (at >= rec.expiresAt) {
      this.drop(key, rec);
      return refuse('handle expired', rec);
    }
    // The holder check comes before anything that would tell a thief more about the handle.
    if (use?.caller !== rec.holder) return refuse('handle is bound to another agent', rec);
    if (use.tool !== rec.tool) return refuse('handle is for another tool', rec);
    if (!covers(rec.resources, use.resource)) return refuse('resource outside the handle', rec);
    rec.usesLeft--;
    if (rec.usesLeft <= 0) this.drop(key, rec);
    this.emit({ action: 'redeem', id: rec.id, holder: rec.holder, tool: rec.tool, at });
    return { ok: true, capability: { ...rec } };
  }

  /** Revoke one handle. */
  revoke(handle: string): boolean {
    if (typeof handle !== 'string' || !HANDLE.test(handle)) return false;
    const key = digest(handle);
    const rec = this.byDigest.get(key);
    if (!rec) return false;
    this.drop(key, rec);
    this.emit({ action: 'revoke', id: rec.id, holder: rec.holder, tool: rec.tool, at: this.now() });
    return true;
  }

  /** Revoke every handle of `holder` (quarantine); returns how many. */
  revokeAgent(holder: string): number {
    let n = 0;
    for (const [key, rec] of this.byDigest) {
      if (rec.holder === holder) {
        this.drop(key, rec);
        n++;
      }
    }
    if (n > 0) this.emit({ action: 'revoke', holder, reason: `${n} handle(s)`, at: this.now() });
    return n;
  }

  /** Live handles (metadata only), optionally of one holder. */
  list(holder?: string): CapabilityRecord[] {
    this.prune(this.now());
    return [...this.byDigest.values()].filter((r) => holder === undefined || r.holder === holder).map((r) => ({ ...r }));
  }

  private drop(key: string, rec: CapabilityRecord): void {
    if (!this.byDigest.delete(key)) return;
    const n = (this.perHolder.get(rec.holder) ?? 1) - 1;
    if (n <= 0) this.perHolder.delete(rec.holder);
    else this.perHolder.set(rec.holder, n);
  }

  private prune(at: number): void {
    for (const [key, rec] of this.byDigest) if (at >= rec.expiresAt) this.drop(key, rec);
  }

  private emit(event: Parameters<NonNullable<CapabilityStoreOptions['onEvent']>>[0]): void {
    try {
      this.options.onEvent?.(event);
    } catch {
      // Audit delivery must never change a decision.
    }
  }
}

/** Options for {@link createEgressFetch}. */
export interface EgressFetchOptions {
  /** Base URL of the egress proxy, e.g. `http://127.0.0.1:8899` */
  proxyBase: string;
  /** Route name configured in the proxy */
  route: string;
  /** Current serialized lease of the run (base64url JSON, as the proxy expects) */
  lease: () => string;
  /** Fetch implementation (default global `fetch`) */
  fetchImpl?: typeof fetch;
}

/**
 * A `fetch` for credential-less adapters: requests go to
 * `<proxyBase>/<route>/<path>` with the run's lease; the proxy injects the
 * credential. Absolute URLs are refused so an agent-chosen URL can never
 * bypass the proxy.
 */
export function createEgressFetch(options: EgressFetchOptions): (path: string, init?: RequestInit) => Promise<Response> {
  const base = new URL(options.proxyBase);
  if (base.protocol !== 'http:' && base.protocol !== 'https:') throw new TypeError('createEgressFetch: proxyBase must be http(s)');
  if (!/^[A-Za-z0-9_.:-]{1,128}$/.test(options.route)) throw new TypeError('createEgressFetch: invalid route');
  if (typeof options.lease !== 'function') throw new TypeError('createEgressFetch: lease must be a function');
  const doFetch = options.fetchImpl ?? fetch;
  return async (path: string, init: RequestInit = {}) => {
    if (typeof path !== 'string' || /^[A-Za-z][A-Za-z0-9+.-]*:/.test(path) || path.startsWith('//') || path.includes('\\')) {
      throw new TypeError('egress fetch: path must be relative to the route');
    }
    const url = new URL(base.origin);
    url.pathname = `${base.pathname.replace(/\/$/, '')}/${options.route}/${path.replace(/^\//, '')}`;
    const q = path.indexOf('?');
    if (q >= 0) {
      url.pathname = `${base.pathname.replace(/\/$/, '')}/${options.route}/${path.slice(0, q).replace(/^\//, '')}`;
      url.search = path.slice(q);
    }
    if (url.origin !== base.origin) throw new TypeError('egress fetch: path escapes the proxy');
    const headers = new Headers(init.headers);
    headers.delete('authorization');
    headers.delete('cookie');
    headers.set('x-network-ai-lease', options.lease());
    return doFetch(url, { ...init, headers, redirect: 'manual' });
  };
}
