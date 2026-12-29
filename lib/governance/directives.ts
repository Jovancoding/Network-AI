/**
 * Governance — signed directives.
 *
 * A standing rule ("report these in the digest only") is an order only when an
 * operator signed it. The signature covers who issued it, whose agents it is
 * for, and when it ends, so passing it on can neither widen nor extend it. The
 * same text without the signature, whoever relays it, is information.
 *
 * This governs what the system enforces. It cannot stop a model from being
 * persuaded by text it reads.
 *
 * @module GovernanceDirectives
 */

import { randomBytes } from 'crypto';
import { algOf, isPostQuantumAlg, type PublicKeyLike, type SignatureAlg } from '../pq-crypto';
import { keyIdOf, signWith, verifyCanonical, type SigningKey } from '../perpetual/signing';

/** Name of a person or organization, as on agent cards. */
export const PRINCIPAL_NAME = /^[A-Za-z0-9_.:@-]{1,128}$/;
/** Id of an escalation group (see `EscalationLedger`). */
export const GROUP_ID = /^[0-9a-f]{64}$/;
const DIRECTIVE_ID = /^[0-9a-f]{32}$/;
const DAY_MS = 24 * 60 * 60 * 1000;
/** Longest lifetime of a directive, by kind. */
export const MAX_DIRECTIVE_MS = Object.freeze({ instruction: 90 * DAY_MS, mute: 7 * DAY_MS, 'mute-critical': DAY_MS, revoke: 90 * DAY_MS, 'clear-taint': DAY_MS, acknowledge: DAY_MS, resume: DAY_MS });

/** Whose agents an instruction covers. */
export type DirectiveScope =
  | { all: true }
  | { principals: readonly string[] }
  | { org: string };

/** What a directive says. */
export type DirectiveBody =
  /** A standing instruction for agents */
  | { kind: 'instruction'; scope: DirectiveScope; text: string }
  /** Send no alerts for one escalation group. Everything is still recorded and listed in the digest. */
  | { kind: 'mute'; group: string; includeCritical?: true }
  /** End another directive early */
  | { kind: 'revoke'; target: string }
  /** Clear the taint of the named entries and messages (`LineageTracker`) */
  | { kind: 'clear-taint'; ids: readonly string[] }
  /** You have seen these escalation groups up to ledger entry `upTo`. `all` means every unconfirmed group you were alerted to. */
  | { kind: 'acknowledge'; groups: readonly string[] | 'all'; upTo: number }
  /** Let agents that the escalation ledger paused continue. A pause recorded after entry `upTo` stays. */
  | { kind: 'resume'; agents: readonly string[]; upTo: number };

/** The signed part of a directive. */
export interface Directive {
  v: 'nai-directive-v1';
  id: string;
  /** The operator who issued it (for people to read; the key decides) */
  issuer: string;
  issuedAt: number;
  expiresAt: number;
  body: DirectiveBody;
}

/** A directive with the operator's signature. */
export interface SignedDirective {
  directive: Directive;
  alg: SignatureAlg;
  keyId: string;
  signature: string;
}

/** The agent a directive is applied to, from its signed card (never from message text). */
export interface DirectiveAudience {
  principals: readonly string[];
  org?: string;
}

function scopeProblem(input: unknown): string | null {
  const s = input as Partial<Record<'all' | 'principals' | 'org', unknown>> | null | undefined;
  if (!s || typeof s !== 'object' || Object.keys(s).length !== 1) return 'scope must be exactly one of all, principals, org';
  if ('all' in s) return s.all === true ? null : 'scope.all must be true';
  if ('org' in s) return typeof s.org === 'string' && PRINCIPAL_NAME.test(s.org) ? null : 'scope.org is invalid';
  if ('principals' in s) return Array.isArray(s.principals) && s.principals.length > 0 && s.principals.length <= 256 && s.principals.every((p) => typeof p === 'string' && PRINCIPAL_NAME.test(p)) ? null : 'scope.principals must list 1-256 names';
  return 'scope must be exactly one of all, principals, org';
}

function bodyProblem(b: DirectiveBody): string | null {
  if (!b || typeof b !== 'object') return 'body is missing';
  const only = (...keys: string[]): string | null => {
    const extra = Object.keys(b).find((k) => !keys.includes(k));
    return extra === undefined ? null : `unknown field ${extra.slice(0, 32)}`;
  };
  switch (b.kind) {
    case 'instruction':
      if (typeof b.text !== 'string' || b.text.trim() === '' || b.text.length > 8_192) return 'text must have 1-8192 characters';
      return scopeProblem(b.scope) ?? only('kind', 'scope', 'text');
    case 'mute':
      if (typeof b.group !== 'string' || !GROUP_ID.test(b.group)) return 'group must be the id of an escalation group';
      if (b.includeCritical !== undefined && b.includeCritical !== true) return 'includeCritical must be true or absent';
      return only('kind', 'group', 'includeCritical');
    case 'revoke':
      return typeof b.target === 'string' && DIRECTIVE_ID.test(b.target) ? only('kind', 'target') : 'target must be a directive id';
    case 'clear-taint':
      return Array.isArray(b.ids) && b.ids.length > 0 && b.ids.length <= 10_000 && b.ids.every((i) => typeof i === 'string' && GROUP_ID.test(i)) ? only('kind', 'ids') : 'ids must list 1-10,000 entries or messages';
    case 'acknowledge':
      if (b.groups !== 'all' && !(Array.isArray(b.groups) && b.groups.length > 0 && b.groups.length <= 1_000 && b.groups.every((g) => typeof g === 'string' && GROUP_ID.test(g)))) return 'groups must be "all" or list 1-1,000 escalation groups';
      return Number.isSafeInteger(b.upTo) && b.upTo > 0 ? only('kind', 'groups', 'upTo') : 'upTo must be the number of a ledger entry';
    case 'resume':
      if (!Array.isArray(b.agents) || b.agents.length === 0 || b.agents.length > 1_000 || !b.agents.every((a) => typeof a === 'string' && a !== '' && a.length <= 256)) return 'agents must list 1-1,000 agent ids';
      return Number.isSafeInteger(b.upTo) && b.upTo > 0 ? only('kind', 'agents', 'upTo') : 'upTo must be the number of a ledger entry';
    default:
      return 'unknown kind';
  }
}

function directiveProblem(d: Directive): string | null {
  if (!d || typeof d !== 'object' || d.v !== 'nai-directive-v1') return 'not a directive';
  if (typeof d.id !== 'string' || !DIRECTIVE_ID.test(d.id)) return 'invalid id';
  if (typeof d.issuer !== 'string' || !PRINCIPAL_NAME.test(d.issuer)) return 'invalid issuer';
  if (!Number.isFinite(d.issuedAt) || !Number.isFinite(d.expiresAt) || d.expiresAt <= d.issuedAt) return 'invalid times';
  const problem = bodyProblem(d.body);
  if (problem) return problem;
  const max = MAX_DIRECTIVE_MS[d.body.kind === 'mute' && d.body.includeCritical ? 'mute-critical' : d.body.kind];
  return d.expiresAt - d.issuedAt > max ? `a directive of this kind lasts at most ${max / DAY_MS} day(s)` : null;
}

/** Sign a directive with the operator key. */
export function signDirective(input: { issuer: string; body: DirectiveBody; ttlMs: number; now?: number }, operator: SigningKey): SignedDirective {
  const issuedAt = input.now ?? Date.now();
  const directive: Directive = {
    v: 'nai-directive-v1', id: randomBytes(16).toString('hex'), issuer: input.issuer, issuedAt, expiresAt: issuedAt + input.ttlMs,
    body: JSON.parse(JSON.stringify(input.body)) as DirectiveBody,
  };
  const problem = directiveProblem(directive);
  if (problem) throw new TypeError(`signDirective: ${problem}`);
  const { alg, keyId, signature } = signWith(directive, operator, 'operator key');
  return { directive, alg, keyId, signature };
}

/** Outcome of {@link DirectiveVerifier.verify}. */
export type DirectiveVerdict = { ok: true; directive: Directive } | { ok: false; reason: string };

/** Accepts directives signed by an operator key, inside their lifetime, and not revoked. */
export class DirectiveVerifier {
  private readonly keys = new Map<string, PublicKeyLike>();
  private readonly revoked = new Set<string>();
  private readonly now: () => number;

  constructor(opts: { operatorKeys: readonly PublicKeyLike[]; now?: () => number }) {
    if (!Array.isArray(opts?.operatorKeys) || opts.operatorKeys.length === 0 || opts.operatorKeys.length > 16) throw new TypeError('DirectiveVerifier: 1-16 operator keys required');
    for (const k of opts.operatorKeys) {
      if (!isPostQuantumAlg(algOf(k))) throw new TypeError('DirectiveVerifier: operator keys must be hybrid post-quantum keys');
      this.keys.set(keyIdOf(k), k);
    }
    this.now = opts.now ?? Date.now;
  }

  /** Check a directive as it was received. Never throws. */
  verify(input: unknown): DirectiveVerdict {
    let s: SignedDirective | undefined;
    try {
      s = JSON.parse(JSON.stringify(input)) as SignedDirective;
    } catch {
      return { ok: false, reason: 'not plain data' };
    }
    const d = s?.directive;
    const problem = directiveProblem(d as Directive);
    if (!s || !d || problem) return { ok: false, reason: problem ?? 'not a directive' };
    const key = typeof s.keyId === 'string' ? this.keys.get(s.keyId) : undefined;
    if (!key || !verifyCanonical(d, s.signature, key, s.alg)) return { ok: false, reason: 'not signed by an operator key' };
    const now = this.now();
    if (d.issuedAt > now + 30_000) return { ok: false, reason: 'issued in the future' };
    if (now >= d.expiresAt) return { ok: false, reason: 'expired' };
    if (this.revoked.has(d.id)) return { ok: false, reason: 'revoked' };
    return { ok: true, directive: d };
  }

  /** Ids of revoked directives, to keep across a restart. */
  exportState(): { v: 'nai-directives-v1'; revoked: string[] } {
    return { v: 'nai-directives-v1', revoked: [...this.revoked] };
  }

  /** Restore {@link exportState}. Only ever adds revocations. */
  restoreState(state: { v: 'nai-directives-v1'; revoked: string[] }): void {
    const s = JSON.parse(JSON.stringify(state)) as typeof state;
    if (s?.v !== 'nai-directives-v1' || !Array.isArray(s.revoked) || !s.revoked.every((id) => typeof id === 'string' && DIRECTIVE_ID.test(id))) throw new TypeError('DirectiveVerifier.restoreState: malformed state');
    for (const id of s.revoked) this.revoked.add(id);
  }

  /** Apply a signed revocation: its target is refused from now on. Keep {@link exportState} across restarts, or the target works again. */
  revoke(input: unknown): DirectiveVerdict {
    const v = this.verify(input);
    if (!v.ok) return v;
    if (v.directive.body.kind !== 'revoke') return { ok: false, reason: 'not a revocation' };
    this.revoked.add(v.directive.body.target);
    return v;
  }
}

/**
 * Whether an instruction covers an agent. An agent with several sponsors is
 * covered only when every one of them is: one person's rule must not steer an
 * agent that also works for somebody else.
 */
export function directiveCovers(directive: Directive, audience: DirectiveAudience | undefined): boolean {
  if (directive.body.kind !== 'instruction') return false;
  const scope = directive.body.scope;
  if ('all' in scope) return true;
  if (!audience) return false;
  if ('org' in scope) return audience.org === scope.org;
  return audience.principals.length > 0 && audience.principals.every((p) => scope.principals.includes(p));
}
