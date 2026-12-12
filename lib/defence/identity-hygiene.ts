/**
 * Identity hygiene (Phase 13.4).
 *
 * Stolen or forgotten agent identities are a common way in: an agent that
 * stopped running months ago still holds a valid card, or an agent was granted
 * far more scopes than it ever uses. {@link IdentityHygiene} tracks what each
 * identity was granted and what it actually used, and reports:
 *
 *  - **dormant** identities (no use for `dormantAfterMs`),
 *  - **over-granted** identities (granted scopes never used),
 *  - **long-lived** identities (lifetime longer than `maxLifetimeMs`),
 *  - **out-of-grant** use (a scope used that was never granted).
 *
 * It can sit in front of the choke points as an {@link ActionGovernor} via
 * {@link IdentityHygiene.governor} to record usage (and, optionally, refuse
 * out-of-grant actions).
 *
 * @module DefenceIdentityHygiene
 */

import type { ActionGovernor, GovernedAction, GovernorVerdict } from './blast-radius';
import { GOVERNED_AGENT_ID } from './blast-radius';

/** Options for {@link IdentityHygiene}. */
export interface IdentityHygieneOptions {
  /** An identity unused for this long is dormant (default 30 days). */
  dormantAfterMs?: number;
  /** An identity whose lifetime exceeds this is long-lived (default 90 days). */
  maxLifetimeMs?: number;
  /** Maximum tracked identities (default 100,000). */
  maxIdentities?: number;
  /** Maximum distinct scopes tracked per identity (default 1,000). */
  maxScopesPerIdentity?: number;
  now?: () => number;
}

/** Registration details for an identity. */
export interface IdentityGrant {
  /** Scopes granted, e.g. `shell:*`, `file-write:/data/`, `egress:openai`. */
  scopes: readonly string[];
  /** When the identity (card, key, token) was issued (default: now). */
  issuedAt?: number;
  /** When it expires, if ever. */
  expiresAt?: number;
}

/** A finding in {@link IdentityHygieneReport}. */
export interface IdentityFinding {
  agentId: string;
  kind: 'dormant' | 'over-granted' | 'long-lived' | 'out-of-grant' | 'unregistered';
  detail: string;
  scopes?: string[];
}

/** Output of {@link IdentityHygiene.report}. */
export interface IdentityHygieneReport {
  generatedAt: number;
  identities: number;
  findings: IdentityFinding[];
}

interface IdentityState {
  granted: Set<string>;
  used: Set<string>;
  outOfGrant: Set<string>;
  issuedAt: number;
  expiresAt?: number;
  lastUsedAt?: number;
}

const DAY = 86_400_000;
const SCOPE_RE = /^[\x21-\x7e]{1,512}$/;

/** The usage scope of a governed action: `<kind>:<resource|destination|*>`. */
export function actionScope(action: GovernedAction): string {
  return `${action.kind}:${action.resource ?? action.destination ?? '*'}`;
}

/**
 * Whether `scope` is covered by `grant`. A grant ending in `*` covers every
 * scope that starts with the text before the `*`; otherwise the match is exact.
 */
export function scopeCovers(grant: string, scope: string): boolean {
  return grant.endsWith('*') ? scope.startsWith(grant.slice(0, -1)) : grant === scope;
}

/** Tracks granted versus used scopes per agent identity. */
export class IdentityHygiene {
  private readonly ids = new Map<string, IdentityState>();
  private readonly unregistered = new Set<string>();
  private readonly dormantAfterMs: number;
  private readonly maxLifetimeMs: number;
  private readonly maxIdentities: number;
  private readonly maxScopes: number;
  private readonly now: () => number;

  constructor(options: IdentityHygieneOptions = {}) {
    this.dormantAfterMs = positive(options.dormantAfterMs ?? 30 * DAY, 'dormantAfterMs');
    this.maxLifetimeMs = positive(options.maxLifetimeMs ?? 90 * DAY, 'maxLifetimeMs');
    this.maxIdentities = positive(options.maxIdentities ?? 100_000, 'maxIdentities');
    this.maxScopes = positive(options.maxScopesPerIdentity ?? 1_000, 'maxScopesPerIdentity');
    this.now = options.now ?? Date.now;
  }

  /** Register (or re-register) an identity and its granted scopes. */
  register(agentId: string, grant: IdentityGrant): void {
    checkId(agentId);
    if (!grant || !Array.isArray(grant.scopes)) throw new TypeError('IdentityHygiene: grant.scopes must be an array');
    if (grant.scopes.length > this.maxScopes) throw new RangeError('IdentityHygiene: too many scopes');
    for (const s of grant.scopes) if (typeof s !== 'string' || !SCOPE_RE.test(s)) throw new TypeError('IdentityHygiene: invalid scope');
    if (!this.ids.has(agentId) && this.ids.size >= this.maxIdentities) throw new RangeError('IdentityHygiene: maxIdentities reached');
    const prev = this.ids.get(agentId);
    this.ids.set(agentId, {
      granted: new Set(grant.scopes),
      used: prev?.used ?? new Set(),
      outOfGrant: prev?.outOfGrant ?? new Set(),
      issuedAt: grant.issuedAt ?? this.now(),
      expiresAt: grant.expiresAt,
      lastUsedAt: prev?.lastUsedAt,
    });
    this.unregistered.delete(agentId);
  }

  /** Stop tracking an identity (e.g. after revocation). */
  forget(agentId: string): boolean {
    this.unregistered.delete(agentId);
    return this.ids.delete(agentId);
  }

  /**
   * Record that `agentId` used `scope`. Returns whether the use was inside its
   * grant (false for unregistered identities and out-of-grant scopes).
   */
  recordUse(agentId: string, scope: string): boolean {
    if (typeof agentId !== 'string' || !GOVERNED_AGENT_ID.test(agentId)) return false;
    if (typeof scope !== 'string' || !SCOPE_RE.test(scope)) return false;
    const state = this.ids.get(agentId);
    if (!state) {
      if (this.unregistered.size < this.maxIdentities) this.unregistered.add(agentId);
      return false;
    }
    state.lastUsedAt = this.now();
    const grant = [...state.granted].find((g) => scopeCovers(g, scope));
    if (grant === undefined) {
      if (state.outOfGrant.size < this.maxScopes) state.outOfGrant.add(scope);
      return false;
    }
    if (state.used.size < this.maxScopes) state.used.add(grant);
    return true;
  }

  /**
   * A governor that records every action's usage. With `enforce: true` it
   * also refuses actions by unregistered identities or outside the grant.
   */
  governor(options: { enforce?: boolean } = {}): ActionGovernor {
    const enforce = options.enforce === true;
    return {
      check: (action: GovernedAction): GovernorVerdict => {
        const inside = this.recordUse(action.agentId, actionScope(action));
        if (enforce && !inside) return { allowed: false, reason: `identity hygiene: ${action.agentId} has no grant for ${actionScope(action)}` };
        return { allowed: true };
      },
    };
  }

  /** Build the hygiene report. */
  report(): IdentityHygieneReport {
    const now = this.now();
    const findings: IdentityFinding[] = [];
    for (const [agentId, s] of this.ids) {
      const last = s.lastUsedAt ?? s.issuedAt;
      if (now - last >= this.dormantAfterMs) {
        findings.push({ agentId, kind: 'dormant', detail: `unused for ${Math.floor((now - last) / DAY)} day(s)` });
      }
      const unused = [...s.granted].filter((g) => !s.used.has(g)).sort();
      if (unused.length > 0) {
        findings.push({ agentId, kind: 'over-granted', detail: `${unused.length} of ${s.granted.size} granted scope(s) never used`, scopes: unused });
      }
      const lifetime = (s.expiresAt ?? Number.POSITIVE_INFINITY) - s.issuedAt;
      if (lifetime > this.maxLifetimeMs) {
        findings.push({
          agentId, kind: 'long-lived',
          detail: Number.isFinite(lifetime) ? `lifetime ${Math.floor(lifetime / DAY)} day(s)` : 'never expires',
        });
      }
      if (s.outOfGrant.size > 0) {
        findings.push({ agentId, kind: 'out-of-grant', detail: `${s.outOfGrant.size} scope(s) used without a grant`, scopes: [...s.outOfGrant].sort() });
      }
    }
    for (const agentId of this.unregistered) {
      findings.push({ agentId, kind: 'unregistered', detail: 'acted without a registered identity' });
    }
    return { generatedAt: now, identities: this.ids.size, findings };
  }
}

function positive(v: number, name: string): number {
  if (!Number.isFinite(v) || v <= 0) throw new RangeError(`IdentityHygiene: ${name} must be positive`);
  return v;
}

function checkId(agentId: string): void {
  if (typeof agentId !== 'string' || !GOVERNED_AGENT_ID.test(agentId)) throw new TypeError('IdentityHygiene: invalid agentId');
}
