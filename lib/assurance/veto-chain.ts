/**
 * Adversarial assurance — mandatory veto at commit (Phase 7.1).
 *
 * An agent that lies or acts maliciously cannot be read for intent, but its
 * writes can be stopped before they reach shared state. With an
 * `AssuranceGate` attached, `LockedBlackboard.commit()` succeeds only with a
 * receipt that the gate signed after every veto check passed:
 *
 *   propose → AssuranceGate.review (all checks) → validate → commit(receipt)
 *
 * - **No bypass.** The blackboard refuses commits without a valid receipt and
 *   refuses direct `write()` / `delete()` while assurance is on.
 * - **Separation of duties.** The proposer can never be the reviewer; when a
 *   reviewer pool is configured, the reviewer is drawn at random (CSPRNG)
 *   from the pool minus the proposer, so agents cannot predict or pick who
 *   checks them.
 * - **Bound receipts.** A receipt covers the exact change id, key, value,
 *   proposer, and reviewer; it is short-lived and signed
 *   with a hybrid post-quantum key (Ed25519 + ML-DSA-65).
 * - **Fail closed.** A check that throws or times out is a veto.
 *
 * Checks are bring-your-own; adapters wrap the existing hallucination /
 * quality validator, sentry detectors, and the BFT consensus engine.
 *
 * @module AssuranceVetoChain
 */

import { frozenPlainCopy, packedFields, packFrozen, packValue, type ValueTypes } from '../plain-data';
import { randomInt } from 'crypto';
import { canonicalHash } from '../asi/canonical';
import { algOf, isPostQuantumAlg, parsePublicKeyPem, type PublicKeyLike, type SignatureAlg } from '../pq-crypto';
import { keyIdOf, signWith, toSigner, verifyCanonical, type Signer, type SigningKey } from '../perpetual/signing';

/** The fields of a pending blackboard change a gate reviews (structurally a `PendingChange`). */
export interface AssuranceChange {
  change_id: string;
  key: string;
  /** Checks always get plain JSON: a `Map` as a list of pairs, a `Set` as a list, a `Date` as ISO text */
  value: unknown;
  /** Which parts of `value` were a `Map`, `Set`, or `Date`; covered by the receipt */
  value_types?: ValueTypes;
  source_agent: string;
  previous_hash: string | null;
  proposed_at?: string;
}

/** A check's decision. */
export interface VetoVerdict {
  allow: boolean;
  reason?: string;
}

/** One veto check. Must not trust anything the proposer controls beyond the change itself. */
export interface VetoCheck {
  readonly name: string;
  check(change: AssuranceChange, ctx: { reviewerId: string }): VetoVerdict | Promise<VetoVerdict>;
}

/** Signed statement that a change passed every veto check. */
export interface AssuranceReceipt {
  v: 'nai-assurance-v1';
  changeId: string;
  key: string;
  /** Hash binding change id, key, value, and proposer */
  changeHash: string;
  proposer: string;
  reviewer: string;
  checks: readonly string[];
  issuedAt: number;
  expiresAt: number;
  alg: SignatureAlg;
  keyId: string;
  signature: string;
}

/** Outcome of {@link AssuranceGate.review}. */
export interface AssuranceDecision {
  allowed: boolean;
  reviewer: string;
  /** Per-check results in order; stops at the first veto */
  results: { name: string; allow: boolean; reason?: string }[];
  receipt?: AssuranceReceipt;
}

/** Audit event emitted for every review. */
export interface AssuranceEvent {
  at: number;
  action: 'allow' | 'veto';
  changeId: string;
  key: string;
  proposer: string;
  reviewer: string;
  check?: string;
  reason?: string;
}

/** Options for {@link AssuranceGate}. */
export interface AssuranceGateOptions {
  /** Veto checks, run in order; all must allow */
  checks: readonly VetoCheck[];
  /** Hybrid post-quantum key (or HSM `Signer`) the gate signs receipts with; keep it out of agent processes */
  signingKey: SigningKey;
  /** Reviewer identities; one is drawn at random per change, never the proposer */
  reviewers?: readonly string[];
  /** Receipt lifetime (default 60 s, max 10 min) */
  receiptTtlMs?: number;
  /** Per-check timeout (default 30 s) */
  checkTimeoutMs?: number;
  onEvent?: (event: AssuranceEvent) => void;
  now?: () => number;
}

const NAME = /^[A-Za-z0-9_.:-]{1,128}$/;
const MAX_RECEIPT_TTL_MS = 10 * 60 * 1000;

/**
 * Hash a receipt binds: change id, key, value, and proposer. (Prior state is
 * not bound — `priority-wins` validation may rebase it — the commit's
 * conflict check under the lock covers it.)
 */
export function assuranceChangeHash(change: AssuranceChange): string {
  const { value, types } = change.value_types ? { value: change.value, types: change.value_types } : packValue(change.value ?? null);
  // The types have a field of their own, where no value can put them.
  return canonicalHash({ changeId: change.change_id, key: change.key, value, ...(types ? { valueTypes: types } : {}), proposer: change.source_agent });
}

/** One frozen copy of `change` with its value as plain JSON. Throws when it holds something checks could not see. */
function packChange(change: AssuranceChange): AssuranceChange {
  if (!change || typeof change !== 'object') return change;
  const { value, value_types: given, ...rest } = change;
  const packed = packFrozen(value, 'the change');
  if (given !== undefined && packed.types) throw new TypeError('the change lists value types and holds a Map, Set, or Date');
  return frozenPlainCopy({ ...rest, ...packedFields(given === undefined ? packed : { value: packed.value, types: given }) } as AssuranceChange, 'the change');
}

function withTimeout<T>(p: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    p.finally(() => clearTimeout(timer)),
    new Promise<T>((_, reject) => { timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms} ms`)), ms); }),
  ]);
}

/** Runs the veto chain and signs receipts for changes that pass. */
export class AssuranceGate {
  private readonly signer: Signer;
  private readonly checks: readonly VetoCheck[];
  private readonly reviewers: readonly string[];
  private readonly ttl: number;
  private readonly timeout: number;
  private readonly now: () => number;

  constructor(private readonly options: AssuranceGateOptions) {
    if (!Array.isArray(options?.checks) || options.checks.length === 0) throw new TypeError('AssuranceGate: at least one veto check is required');
    for (const c of options.checks) {
      if (!c || typeof c.check !== 'function' || typeof c.name !== 'string' || !NAME.test(c.name)) throw new TypeError('AssuranceGate: every check needs a name and a check() function');
    }
    if (new Set(options.checks.map((c) => c.name)).size !== options.checks.length) throw new TypeError('AssuranceGate: check names must be unique');
    this.signer = toSigner(options.signingKey, 'assurance key');
    if (!isPostQuantumAlg(algOf(this.signer.publicKey))) throw new TypeError('AssuranceGate: signingKey must be a hybrid post-quantum key');
    const reviewers = options.reviewers ?? [];
    if (!Array.isArray(reviewers) || reviewers.length > 1024 || reviewers.some((r) => typeof r !== 'string' || !NAME.test(r)) || new Set(reviewers).size !== reviewers.length) {
      throw new TypeError('AssuranceGate: reviewers must be distinct agent ids');
    }
    this.reviewers = [...reviewers];
    this.ttl = options.receiptTtlMs ?? 60_000;
    if (!Number.isInteger(this.ttl) || this.ttl < 1_000 || this.ttl > MAX_RECEIPT_TTL_MS) throw new TypeError('AssuranceGate: receiptTtlMs must be between 1 s and 10 min');
    this.timeout = options.checkTimeoutMs ?? 30_000;
    if (!Number.isInteger(this.timeout) || this.timeout < 10 || this.timeout > 10 * 60 * 1000) throw new TypeError('AssuranceGate: checkTimeoutMs must be between 10 ms and 10 min');
    this.checks = [...options.checks];
    this.now = options.now ?? Date.now;
  }

  /** Public key verifiers (e.g. the blackboard's `AssuranceVerifier`) trust. */
  get publicKey(): PublicKeyLike {
    return this.signer.publicKey;
  }

  /** Default reviewer id when no pool is configured. */
  get gateId(): string {
    return `assurance-gate:${this.signer.keyId}`;
  }

  /** Pick a reviewer: CSPRNG draw from the pool minus the proposer, or the gate itself. */
  pickReviewer(proposer: string): string | null {
    if (this.reviewers.length === 0) return this.gateId;
    const eligible = this.reviewers.filter((r) => r !== proposer);
    if (eligible.length === 0) return null;
    return eligible[randomInt(eligible.length)];
  }

  /** Run every veto check on `change`; sign a receipt only if all allow. */
  async review(changeInput: AssuranceChange): Promise<AssuranceDecision> {
    // One frozen copy is checked, hashed, and signed, so the caller's object cannot change in between.
    let change: AssuranceChange;
    let changeHash = '';
    let problem: string | null = null;
    try {
      change = packChange(changeInput);
      if (change && typeof change === 'object') changeHash = assuranceChangeHash(change);
    } catch (err) {
      problem = err instanceof Error ? err.message : 'the change is not plain data';
      change = Object.freeze({ change_id: changeInput?.change_id, key: changeInput?.key, source_agent: changeInput?.source_agent, value: null }) as AssuranceChange;
    }
    if (!change || typeof change.change_id !== 'string' || typeof change.key !== 'string' || typeof change.source_agent !== 'string') {
      throw new TypeError('AssuranceGate.review: malformed change');
    }
    const reviewer = this.pickReviewer(change.source_agent);
    const results: AssuranceDecision['results'] = [];
    const veto = (check: string, reason: string): AssuranceDecision => {
      results.push({ name: check, allow: false, reason });
      this.emit({ action: 'veto', change, reviewer: reviewer ?? 'none', check, reason });
      return { allowed: false, reviewer: reviewer ?? 'none', results };
    };
    if (problem !== null) return veto('snapshot', problem);
    if (reviewer === null) return veto('separation-of-duties', 'no eligible reviewer other than the proposer');
    for (const c of this.checks) {
      let verdict: VetoVerdict;
      try {
        verdict = await withTimeout(Promise.resolve().then(() => c.check(change, { reviewerId: reviewer })), this.timeout, `check ${c.name}`);
      } catch (err) {
        return veto(c.name, `check failed: ${err instanceof Error ? err.message : String(err)}`);
      }
      if (!verdict || verdict.allow !== true) return veto(c.name, verdict?.reason ?? 'vetoed');
      results.push({ name: c.name, allow: true });
    }
    const issuedAt = this.now();
    const claims = {
      v: 'nai-assurance-v1' as const,
      changeId: change.change_id,
      key: change.key,
      changeHash,
      proposer: change.source_agent,
      reviewer,
      checks: this.checks.map((c) => c.name),
      issuedAt,
      expiresAt: issuedAt + this.ttl,
    };
    const { alg, keyId, signature } = signWith(claims, this.signer, 'assurance key');
    this.emit({ action: 'allow', change, reviewer });
    return { allowed: true, reviewer, results, receipt: { ...claims, alg, keyId, signature } };
  }

  private emit(e: { action: 'allow' | 'veto'; change: AssuranceChange; reviewer: string; check?: string; reason?: string }): void {
    try {
      this.options.onEvent?.({ at: this.now(), action: e.action, changeId: e.change.change_id, key: e.change.key, proposer: e.change.source_agent, reviewer: e.reviewer, check: e.check, reason: e.reason });
    } catch {
      // Audit sinks never break the decision.
    }
  }
}

/** Verifies gate receipts at commit (plug into `LockedBlackboard({ assurance })`). */
export class AssuranceVerifier {
  private readonly keys = new Map<string, PublicKeyLike>();
  private readonly now: () => number;
  private readonly required?: readonly string[];

  /**
   * @param gateKeys  Public keys (or PEMs) of trusted gates
   * @param opts.requiredChecks  Check names every receipt must list (defence against a misconfigured gate)
   */
  constructor(gateKeys: readonly (PublicKeyLike | string)[], opts: { requiredChecks?: readonly string[]; now?: () => number } = {}) {
    if (!Array.isArray(gateKeys) || gateKeys.length === 0 || gateKeys.length > 16) throw new TypeError('AssuranceVerifier: give 1–16 gate public keys');
    for (const k of gateKeys) {
      const key = typeof k === 'string' ? parsePublicKeyPem(k, 'assurance gate key') : k;
      if (!isPostQuantumAlg(algOf(key))) throw new TypeError('AssuranceVerifier: gate keys must be hybrid post-quantum keys');
      this.keys.set(keyIdOf(key), key);
    }
    this.required = opts.requiredChecks;
    this.now = opts.now ?? Date.now;
  }

  /** Reason `receipt` does not authorize committing `change` (validated by `validatedBy`), or `null`. */
  check(receiptInput: unknown, changeInput: AssuranceChange, validatedBy?: string): string | null {
    let change: AssuranceChange;
    try {
      // The same copy rules as review(), so a receipt never matches content the checks could not see.
      change = packChange(changeInput);
    } catch (err) {
      return err instanceof Error ? err.message : 'the change is not plain data';
    }
    // Verify one plain-data snapshot: a caller-supplied object must not be able to answer differently on later reads.
    let r: AssuranceReceipt | undefined;
    try {
      r = receiptInput === undefined ? undefined : (JSON.parse(JSON.stringify(receiptInput)) as AssuranceReceipt);
    } catch {
      return 'assurance receipt is not plain data';
    }
    if (!r || typeof r !== 'object' || r.v !== 'nai-assurance-v1') return 'assurance receipt required';
    const key = this.keys.get(r.keyId);
    if (!key) return 'assurance receipt from an untrusted gate';
    const { alg, keyId: _keyId, signature, ...claims } = r;
    if (!verifyCanonical(claims, signature, key, alg)) return 'assurance receipt signature invalid';
    if (r.changeId !== change.change_id || r.key !== change.key || r.proposer !== change.source_agent) return 'assurance receipt is for another change';
    if (r.changeHash !== assuranceChangeHash(change)) return 'change differs from what was reviewed';
    if (r.reviewer === change.source_agent) return 'an agent cannot review its own change';
    if (validatedBy !== undefined && validatedBy !== r.reviewer) return 'change was validated by someone other than the assigned reviewer';
    const now = this.now();
    if (!Number.isFinite(r.issuedAt) || !Number.isFinite(r.expiresAt) || r.expiresAt <= r.issuedAt || r.expiresAt - r.issuedAt > MAX_RECEIPT_TTL_MS) return 'assurance receipt times invalid';
    if (r.issuedAt > now + 30_000) return 'assurance receipt issued in the future';
    if (now >= r.expiresAt) return 'assurance receipt expired';
    for (const name of this.required ?? []) if (!Array.isArray(r.checks) || !r.checks.includes(name)) return `assurance receipt lacks required check "${name}"`;
    return null;
  }
}

// ── Adapters ─────────────────────────────────────────────────────────────────

/** Any validator with the `BlackboardValidator.validate` shape (hallucination / quality checks). */
export interface QualityValidatorLike {
  validate(key: string, value: unknown, metadata?: Record<string, unknown>): { passed: boolean; score: number; issues: readonly { severity: string; message: string }[] };
}

/** Veto on a failed quality/hallucination validation or a score below `minScore`. */
export function validatorCheck(validator: QualityValidatorLike, opts: { name?: string; minScore?: number } = {}): VetoCheck {
  const min = opts.minScore ?? 0;
  return {
    name: opts.name ?? 'quality-validator',
    check(change) {
      const r = validator.validate(change.key, change.value, { agentId: change.source_agent });
      if (!r.passed) return { allow: false, reason: r.issues.find((i) => i.severity === 'error')?.message ?? 'validation failed' };
      if (r.score < min) return { allow: false, reason: `quality score ${r.score.toFixed(2)} below ${min}` };
      return { allow: true };
    },
  };
}

/** Any detector with the sentry `inspect` shape. */
export interface DetectorLike {
  readonly name: string;
  inspect(obs: { at: number; kind: 'blackboard'; agentId?: string; action?: string; target?: string; text?: string }): { level: 'info' | 'warning' | 'critical'; reason: string } | null;
}

const LEVELS = { info: 0, warning: 1, critical: 2 } as const;

/** Veto when any sentry detector (prompt injection, canary leak, guarded key, …) flags the write at `blockAt` or above. */
export function sentryCheck(detectors: readonly DetectorLike[], opts: { name?: string; blockAt?: 'info' | 'warning' | 'critical'; now?: () => number; maxTextBytes?: number } = {}): VetoCheck {
  const block = LEVELS[opts.blockAt ?? 'warning'];
  const maxText = opts.maxTextBytes ?? 256 * 1024;
  return {
    name: opts.name ?? 'sentry',
    check(change) {
      let text: string;
      try {
        text = typeof change.value === 'string' ? change.value : JSON.stringify(change.value) ?? '';
      } catch {
        return { allow: false, reason: 'value is not serializable' };
      }
      if (text.length > maxText) return { allow: false, reason: `value larger than ${maxText} characters cannot be inspected` };
      const obs = { at: (opts.now ?? Date.now)(), kind: 'blackboard' as const, agentId: change.source_agent, action: 'blackboard_write', target: change.key, text };
      for (const d of detectors) {
        const f = d.inspect(obs);
        if (f && LEVELS[f.level] >= block) return { allow: false, reason: `${d.name}: ${f.reason}` };
      }
      return { allow: true };
    },
  };
}

/** Any engine with the ASI `ConsensusEngine.decide` shape. */
export interface ConsensusLike<E> {
  decide(subject: { agentId?: string; proposal: string; context?: string; metadata?: Record<string, unknown> }, evaluators: readonly E[]): Promise<{ accepted: boolean; reason?: string }>;
}

/** Veto unless independent evaluators reach consensus on the write (BFT; diversity via the engine's `minModelFamilies`). */
export function consensusCheck<E>(engine: ConsensusLike<E>, evaluators: readonly E[], opts: { name?: string; context?: (change: AssuranceChange) => string | undefined } = {}): VetoCheck {
  return {
    name: opts.name ?? 'consensus',
    async check(change) {
      let proposal: string;
      try {
        proposal = typeof change.value === 'string' ? change.value : JSON.stringify(change.value) ?? '';
      } catch {
        return { allow: false, reason: 'value is not serializable' };
      }
      const r = await engine.decide({ agentId: change.source_agent, proposal, context: opts.context?.(change), metadata: { key: change.key, changeId: change.change_id } }, evaluators);
      return r.accepted ? { allow: true } : { allow: false, reason: r.reason ?? 'no consensus' };
    },
  };
}

/** Veto unless the randomly assigned reviewer approves (bring-your-own review, e.g. another agent or a human). */
export function reviewerCheck(review: (reviewerId: string, change: AssuranceChange) => VetoVerdict | Promise<VetoVerdict>, opts: { name?: string } = {}): VetoCheck {
  return { name: opts.name ?? 'reviewer', check: (change, ctx) => review(ctx.reviewerId, change) };
}

/** Veto when `fn` returns false or a reason string. */
export function predicateCheck(name: string, fn: (change: AssuranceChange) => boolean | string | Promise<boolean | string>): VetoCheck {
  return {
    name,
    async check(change) {
      const r = await fn(change);
      return r === true ? { allow: true } : { allow: false, reason: typeof r === 'string' ? r : 'predicate failed' };
    },
  };
}
