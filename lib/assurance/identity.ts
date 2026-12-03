/**
 * Adversarial assurance — authenticated identities and signed authorizations.
 *
 * Every control that names an agent (reviewer exclusion, trust ledger,
 * plans) is only as good as the name. {@link AgentIdentityIssuer} gives each
 * agent process a short-lived, HMAC-authenticated credential; the blackboard
 * derives the proposer from it (`proposeAs`), so an agent cannot propose
 * under another agent's name or a fresh name to escape a quarantine.
 *
 * Privileged decisions (releasing a quarantine, approving or widening a
 * plan) need a {@link SignedAuthorization}: a single-use statement over the
 * exact action, signed with a hybrid post-quantum key held by the operator
 * or orchestrator — a caller-supplied role string is never enough.
 *
 * @module AssuranceIdentity
 */

import { createHmac, randomBytes, timingSafeEqual } from 'crypto';
import { canonicalHash } from '../asi/canonical';
import { algOf, isPostQuantumAlg, type PublicKeyLike, type SignatureAlg } from '../pq-crypto';
import { keyIdOf, signWith, verifyCanonical, type SigningKey } from '../perpetual/signing';

const AGENT = /^[A-Za-z0-9_.:@-]{1,128}$/;

/** Options for {@link AgentIdentityIssuer}. */
export interface AgentIdentityIssuerOptions {
  /** Credential lifetime (default 1 h, max 24 h) */
  ttlMs?: number;
  now?: () => number;
}

/**
 * Issues and verifies agent credentials (`nai-id1.<payload>.<mac>`). Keep the
 * issuer — and its secret — in the orchestrator, never in agent processes;
 * hand each agent only its own credential.
 */
export class AgentIdentityIssuer {
  private readonly secret: Buffer;
  private readonly ttl: number;
  private readonly now: () => number;
  /** agentId → credentials issued at or before this time are invalid */
  private readonly revokedBefore = new Map<string, number>();

  constructor(secret: string | Buffer, opts: AgentIdentityIssuerOptions = {}) {
    const s = typeof secret === 'string' ? Buffer.from(secret, 'utf8') : secret;
    if (!Buffer.isBuffer(s) || s.length < 32) throw new TypeError('AgentIdentityIssuer: secret must be at least 32 bytes');
    this.secret = Buffer.from(s);
    this.ttl = opts.ttlMs ?? 60 * 60 * 1000;
    if (!Number.isInteger(this.ttl) || this.ttl < 1_000 || this.ttl > 24 * 60 * 60 * 1000) throw new TypeError('AgentIdentityIssuer: ttlMs must be between 1 s and 24 h');
    this.now = opts.now ?? Date.now;
  }

  /** Issue a credential for `agentId`. */
  issue(agentId: string): string {
    if (typeof agentId !== 'string' || !AGENT.test(agentId)) throw new TypeError('AgentIdentityIssuer: invalid agentId');
    const iat = this.now();
    const payload = Buffer.from(JSON.stringify({ sub: agentId, iat, exp: iat + this.ttl, jti: randomBytes(12).toString('hex') }), 'utf8').toString('base64url');
    return `nai-id1.${payload}.${this.mac(payload)}`;
  }

  /** Verified agent id of `credential`, or `null`. Never throws. */
  authenticate(credential: unknown): string | null {
    if (typeof credential !== 'string' || credential.length > 1024) return null;
    const parts = credential.split('.');
    if (parts.length !== 3 || parts[0] !== 'nai-id1') return null;
    const expected = Buffer.from(this.mac(parts[1]), 'utf8');
    const given = Buffer.from(parts[2], 'utf8');
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
    let claims: { sub?: unknown; iat?: unknown; exp?: unknown };
    try {
      claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as typeof claims;
    } catch {
      return null;
    }
    if (typeof claims.sub !== 'string' || !AGENT.test(claims.sub) || typeof claims.iat !== 'number' || typeof claims.exp !== 'number') return null;
    const now = this.now();
    if (now >= claims.exp || claims.iat > now + 30_000) return null;
    const cutoff = this.revokedBefore.get(claims.sub);
    if (cutoff !== undefined && claims.iat <= cutoff) return null;
    return claims.sub;
  }

  /** Invalidate every credential issued to `agentId` so far. */
  revoke(agentId: string): void {
    this.revokedBefore.set(agentId, this.now());
  }

  /**
   * Plain-data revocations to persist across restarts (credentials outlive
   * the process for up to `ttlMs`). Expired revocations are left out.
   */
  exportState(): AgentIdentityState {
    const horizon = this.now() - this.ttl - 30_000;
    return { v: 'nai-identity-v1', revokedBefore: [...this.revokedBefore].filter(([, t]) => t >= horizon) };
  }

  /** Restore {@link exportState} revocations. Only ever adds or extends revocations. */
  restoreState(state: AgentIdentityState): void {
    const s = JSON.parse(JSON.stringify(state)) as AgentIdentityState;
    if (!s || s.v !== 'nai-identity-v1' || !Array.isArray(s.revokedBefore) || s.revokedBefore.length > 100_000) throw new TypeError('AgentIdentityIssuer.restoreState: malformed state');
    for (const e of s.revokedBefore) {
      if (!Array.isArray(e) || typeof e[0] !== 'string' || !AGENT.test(e[0]) || !Number.isFinite(e[1])) throw new TypeError('AgentIdentityIssuer.restoreState: malformed entry');
    }
    for (const [agentId, t] of s.revokedBefore) this.revokedBefore.set(agentId, Math.max(t, this.revokedBefore.get(agentId) ?? -Infinity));
  }

  private mac(payload: string): string {
    return createHmac('sha256', this.secret).update(`nai-id1.${payload}`, 'utf8').digest('base64url');
  }
}

/** Authenticator over AuthGuardian grant tokens (the grant's agent id). */
export function guardianIdentity(guardian: { validateTokenWithGrant(token: string): { agentId: string } | null }): { authenticate(credential: unknown): string | null } {
  return { authenticate: (c) => (typeof c === 'string' ? guardian.validateTokenWithGrant(c)?.agentId ?? null : null) };
}

// ── Signed authorizations ────────────────────────────────────────────────────

/** Roles that may sign privileged decisions. */
export type AuthorizerRole = 'operator' | 'orchestrator';

/** A single-use, signed statement authorizing one exact action. */
export interface SignedAuthorization {
  v: 'nai-authz-v1';
  role: AuthorizerRole;
  /** What is authorized, e.g. `trust-release`, `plan-approve` */
  action: string;
  /** Hash of the exact subject (agent id, plan, …) */
  subjectHash: string;
  issuedAt: number;
  nonce: string;
  alg: SignatureAlg;
  keyId: string;
  signature: string;
}

/** Sign an authorization for `action` on `subject` (operator / orchestrator side). */
export function signAuthorization(role: AuthorizerRole, action: string, subject: unknown, key: SigningKey, now: number = Date.now()): SignedAuthorization {
  if (role !== 'operator' && role !== 'orchestrator') throw new TypeError('role must be operator or orchestrator');
  if (typeof action !== 'string' || !/^[a-z][a-z0-9-]{1,63}$/.test(action)) throw new TypeError('invalid action name');
  const claims = { v: 'nai-authz-v1' as const, role, action, subjectHash: canonicalHash(subject), issuedAt: now, nonce: randomBytes(16).toString('hex') };
  const { alg, keyId, signature } = signWith(claims, key, `${role} key`);
  return { ...claims, alg, keyId, signature };
}

/** Verifies {@link SignedAuthorization}s against configured keys; refuses replays and stale statements. */
export class AuthorizationVerifier {
  private readonly keys = new Map<string, { role: AuthorizerRole; key: PublicKeyLike }>();
  private readonly used = new Map<string, number>();
  private readonly maxAge: number;
  private readonly now: () => number;

  constructor(keys: { operator?: readonly PublicKeyLike[]; orchestrator?: readonly PublicKeyLike[] }, opts: { maxAgeMs?: number; now?: () => number } = {}) {
    for (const role of ['operator', 'orchestrator'] as const) {
      for (const k of keys[role] ?? []) {
        if (!isPostQuantumAlg(algOf(k))) throw new TypeError(`AuthorizationVerifier: ${role} keys must be hybrid post-quantum keys`);
        const id = keyIdOf(k);
        if (this.keys.has(id)) throw new TypeError('AuthorizationVerifier: a key may hold only one role');
        this.keys.set(id, { role, key: k });
      }
    }
    if (this.keys.size === 0) throw new TypeError('AuthorizationVerifier: at least one key is required');
    this.maxAge = opts.maxAgeMs ?? 10 * 60 * 1000;
    this.now = opts.now ?? Date.now;
  }

  /**
   * Verify and consume `authz` for `action` on `subject`. Returns the
   * authorizing role, or throws. Each statement works once.
   */
  consume(authz: unknown, action: string, subject: unknown, allowed: readonly AuthorizerRole[]): AuthorizerRole {
    let a: SignedAuthorization;
    try {
      a = JSON.parse(JSON.stringify(authz)) as SignedAuthorization;
    } catch {
      throw new Error('authorization is not plain data');
    }
    if (!a || a.v !== 'nai-authz-v1') throw new Error('signed authorization required');
    const entry = this.keys.get(a.keyId);
    if (!entry) throw new Error('authorization signed by an unknown key');
    const { alg, keyId: _k, signature, ...claims } = a;
    if (!verifyCanonical(claims, signature, entry.key, alg)) throw new Error('authorization signature invalid');
    if (claims.role !== entry.role) throw new Error('authorization role does not match its key');
    if (!allowed.includes(entry.role)) throw new Error(`${action} needs ${allowed.join(' or ')} authorization`);
    if (claims.action !== action || claims.subjectHash !== canonicalHash(subject)) throw new Error('authorization is for a different action or subject');
    const now = this.now();
    if (!(claims.issuedAt <= now + 30_000 && now - claims.issuedAt <= this.maxAge)) throw new Error('authorization expired');
    if (typeof claims.nonce !== 'string' || this.used.has(claims.nonce)) throw new Error('authorization already used');
    if (this.used.size > 100_000) {
      for (const [n, at] of this.used) if (now - at > this.maxAge + 30_000) this.used.delete(n);
      if (this.used.size > 100_000) throw new Error('too many authorizations in flight');
    }
    this.used.set(claims.nonce, claims.issuedAt);
    return entry.role;
  }

  /** Plain-data used nonces to persist across restarts, so a statement cannot be replayed after one. */
  exportState(): AuthorizationVerifierState {
    const horizon = this.now() - this.maxAge - 30_000;
    return { v: 'nai-authz-used-v1', used: [...this.used].filter(([, at]) => at >= horizon) };
  }

  /** Restore {@link exportState} nonces. Only ever adds used nonces. */
  restoreState(state: AuthorizationVerifierState): void {
    const s = JSON.parse(JSON.stringify(state)) as AuthorizationVerifierState;
    if (!s || s.v !== 'nai-authz-used-v1' || !Array.isArray(s.used) || s.used.length > 100_000) throw new TypeError('AuthorizationVerifier.restoreState: malformed state');
    for (const e of s.used) {
      if (!Array.isArray(e) || typeof e[0] !== 'string' || e[0].length > 128 || !Number.isFinite(e[1])) throw new TypeError('AuthorizationVerifier.restoreState: malformed entry');
    }
    for (const [nonce, at] of s.used) this.used.set(nonce, at);
  }
}

/** Persisted {@link AgentIdentityIssuer} revocations. */
export interface AgentIdentityState {
  v: 'nai-identity-v1';
  revokedBefore: [string, number][];
}

/** Persisted {@link AuthorizationVerifier} used nonces. */
export interface AuthorizationVerifierState {
  v: 'nai-authz-used-v1';
  used: [string, number][];
}
