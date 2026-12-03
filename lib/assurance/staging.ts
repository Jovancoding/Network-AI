/**
 * Adversarial assurance — staged commits with delayed finality (Phase 7.5)
 * and monitor-before-enforce (Phase 9.4).
 *
 * High-risk writes do not take effect when they pass review. `DelayedFinality`
 * is a veto check: the first review stages the change and holds it for a
 * window; during the window a sentry or the operator can veto it (latched).
 * After the window the same change can pass — irreversible changes
 * (deletes, payments, deploys, as classified by the operator) additionally
 * need k-of-n hybrid-signed approvals from designated approvers.
 *
 * In `observe` mode nothing is held; the check reports what it would have
 * done, so operators can measure impact before enforcing.
 *
 * @module AssuranceStaging
 */

import { algOf, isPostQuantumAlg, type PublicKeyLike, type SignatureAlg } from '../pq-crypto';
import { keyIdOf, signWith, verifyCanonical, type SigningKey } from '../perpetual/signing';
import { assuranceChangeHash, type AssuranceChange, type VetoCheck } from './veto-chain';

/** A signed approval of one exact staged change. */
export interface StageApproval {
  v: 'nai-stage-approval-v1';
  changeHash: string;
  approver: string;
  issuedAt: number;
  alg: SignatureAlg;
  keyId: string;
  signature: string;
}

/** Audit event from {@link DelayedFinality}. */
export interface StagingEvent {
  at: number;
  action: 'staged' | 'held' | 'vetoed' | 'approved' | 'released' | 'would-hold';
  changeHash: string;
  key: string;
  proposer: string;
  by?: string;
  reason?: string;
}

/** Persisted {@link DelayedFinality} vetoes. */
export interface DelayedFinalityState {
  v: 'nai-staging-v1';
  vetoed: { changeHash: string; key: string; proposer: string; by: string; reason: string }[];
}

/** An approver key bound to a fixed approver id. */
export interface ApproverKey {
  id: string;
  key: PublicKeyLike;
}

function isApproverKey(k: unknown): k is ApproverKey {
  return !!k && typeof k === 'object' && typeof (k as ApproverKey).id === 'string' && 'key' in (k as object) && !('kind' in (k as object)) && !('asymmetricKeyType' in (k as object));
}

/** Options for {@link DelayedFinality}. */
export interface DelayedFinalityOptions {
  /** Hold window before a staged change may pass (default 5 min) */
  holdMs?: number;
  /** Which changes are staged at all (default: every change) */
  stage?: (change: AssuranceChange) => boolean;
  /** Which staged changes are irreversible and need approvals (default: none) */
  irreversible?: (change: AssuranceChange) => boolean;
  /**
   * Approver keys and threshold for irreversible changes. Bind each key to a
   * fixed approver id (`{ id, key }`) so an approval only counts under that
   * id; with bound ids, a key whose id is the proposer can never approve.
   */
  approvers?: { keys: readonly (PublicKeyLike | ApproverKey)[]; threshold: number };
  /** `enforce` (default) holds and vetoes; `observe` only reports */
  mode?: 'enforce' | 'observe';
  onEvent?: (event: StagingEvent) => void;
  now?: () => number;
}

interface Staged {
  key: string;
  proposer: string;
  stagedAt: number;
  vetoed?: { by: string; reason: string };
  approvals: Map<string, StageApproval>;
}

const MAX_STAGED = 100_000;

/** Sign an approval for one exact change (approver side; keep the key out of agent processes). */
export function signStageApproval(change: AssuranceChange, approver: string, key: SigningKey, now: number = Date.now()): StageApproval {
  if (typeof approver !== 'string' || approver.length === 0 || approver.length > 128) throw new TypeError('approver must be a non-empty id');
  const claims = { v: 'nai-stage-approval-v1' as const, changeHash: assuranceChangeHash(change), approver, issuedAt: now };
  const { alg, keyId, signature } = signWith(claims, key, 'approver key');
  return { ...claims, alg, keyId, signature };
}

/** Holds staged changes for a window; latched vetoes; k-of-n approvals for irreversible changes. */
export class DelayedFinality implements VetoCheck {
  readonly name = 'delayed-finality';
  private readonly staged = new Map<string, Staged>();
  private readonly hold: number;
  private readonly mode: 'enforce' | 'observe';
  private readonly approverKeys = new Map<string, PublicKeyLike>();
  private readonly approverIds = new Map<string, string>();
  private readonly threshold: number;
  private readonly now: () => number;

  constructor(private readonly options: DelayedFinalityOptions = {}) {
    this.hold = options.holdMs ?? 5 * 60 * 1000;
    if (!Number.isInteger(this.hold) || this.hold < 0 || this.hold > 7 * 24 * 60 * 60 * 1000) throw new TypeError('DelayedFinality: holdMs must be between 0 and 7 days');
    this.mode = options.mode ?? 'enforce';
    if (this.mode !== 'enforce' && this.mode !== 'observe') throw new TypeError('DelayedFinality: mode must be enforce or observe');
    const a = options.approvers;
    this.threshold = a?.threshold ?? 0;
    if (a) {
      if (!Array.isArray(a.keys) || a.keys.length === 0 || a.keys.length > 16) throw new TypeError('DelayedFinality: approvers.keys must list 1–16 keys');
      for (const entry of a.keys) {
        const k = isApproverKey(entry) ? entry.key : entry;
        if (!isPostQuantumAlg(algOf(k))) throw new TypeError('DelayedFinality: approver keys must be hybrid post-quantum keys');
        const id = keyIdOf(k);
        if (isApproverKey(entry)) {
          if (entry.id.length === 0 || entry.id.length > 128) throw new TypeError('DelayedFinality: approver ids must be 1–128 characters');
          if ([...this.approverIds.values()].includes(entry.id)) throw new TypeError('DelayedFinality: approver ids must be unique');
          this.approverIds.set(id, entry.id);
        }
        this.approverKeys.set(id, k);
      }
      if (!Number.isInteger(a.threshold) || a.threshold < 1 || a.threshold > this.approverKeys.size) throw new TypeError('DelayedFinality: approvers.threshold must be between 1 and the number of distinct keys');
    } else if (options.irreversible) {
      throw new TypeError('DelayedFinality: irreversible changes need approvers');
    }
    this.now = options.now ?? Date.now;
  }

  /** VetoCheck: stage on first sight, then hold, veto, or require approvals. */
  check(change: AssuranceChange): { allow: boolean; reason?: string } {
    if (this.options.stage && !this.options.stage(change)) return { allow: true };
    const hash = assuranceChangeHash(change);
    const at = this.now();
    let s = this.staged.get(hash);
    if (!s) {
      if (this.staged.size >= MAX_STAGED) this.evict(at);
      if (this.staged.size >= MAX_STAGED) return { allow: false, reason: 'staging area full' };
      s = { key: change.key, proposer: change.source_agent, stagedAt: at, approvals: new Map() };
      this.staged.set(hash, s);
      this.emit('staged', hash, s);
    }
    const reason = this.blockReason(change, s, at);
    if (!reason) {
      this.emit('released', hash, s);
      return { allow: true };
    }
    if (this.mode === 'observe') {
      this.emit('would-hold', hash, s, undefined, reason);
      return { allow: true };
    }
    this.emit('held', hash, s, undefined, reason);
    return { allow: false, reason };
  }

  /** When a staged change may pass, or `null` if it was never staged. */
  finalAt(change: AssuranceChange): number | null {
    const s = this.staged.get(assuranceChangeHash(change));
    return s ? s.stagedAt + this.hold : null;
  }

  /** Veto a staged change (sentry or operator). Latched: the exact change can never pass afterwards. */
  veto(change: AssuranceChange, by: { role: 'operator' | 'sentry' | string; id: string }, reason: string): void {
    if (by?.role !== 'operator' && by?.role !== 'sentry') throw new Error('DelayedFinality: only an operator or a sentry may veto');
    const hash = assuranceChangeHash(change);
    let s = this.staged.get(hash);
    if (!s) {
      s = { key: change.key, proposer: change.source_agent, stagedAt: this.now(), approvals: new Map() };
      this.staged.set(hash, s);
    }
    s.vetoed = { by: `${by.role}:${by.id}`, reason: String(reason).slice(0, 256) };
    this.emit('vetoed', hash, s, s.vetoed.by, s.vetoed.reason);
  }

  /** Add a signed approval. Returns the number of distinct valid approvals now held. */
  approve(change: AssuranceChange, approvalInput: StageApproval): number {
    return this.approveVerified(change, approvalInput).count;
  }

  /** Like {@link approve}, also returning the approver id that was verified (use it for audit, never the caller's object). */
  approveVerified(change: AssuranceChange, approvalInput: StageApproval): { count: number; approver: string } {
    let approval: StageApproval;
    try {
      approval = JSON.parse(JSON.stringify(approvalInput)) as StageApproval;
    } catch {
      throw new Error('DelayedFinality: approval is not plain data');
    }
    const hash = assuranceChangeHash(change);
    const s = this.staged.get(hash);
    if (!s) throw new Error('DelayedFinality: change is not staged');
    const key = approval && this.approverKeys.get(approval.keyId);
    if (!key) throw new Error('DelayedFinality: approval from an unknown key');
    const { alg, keyId: _k, signature, ...claims } = approval;
    if (claims.v !== 'nai-stage-approval-v1' || claims.changeHash !== hash) throw new Error('DelayedFinality: approval is for another change');
    if (!verifyCanonical(claims, signature, key, alg)) throw new Error('DelayedFinality: approval signature invalid');
    const keyId = keyIdOf(key);
    const boundId = this.approverIds.get(keyId);
    if (boundId !== undefined && approval.approver !== boundId) throw new Error('DelayedFinality: approval names a different approver than its key is bound to');
    if (s.proposer === approval.approver) throw new Error('DelayedFinality: a proposer cannot approve its own change');
    // Count under the key that actually verified, so one signature can never fill two slots.
    s.approvals.set(keyId, approval);
    this.emit('approved', hash, s, approval.approver);
    return { count: s.approvals.size, approver: approval.approver };
  }

  /** Plain-data latched vetoes to persist across restarts (holds and approvals restart, which is safe). */
  exportState(): DelayedFinalityState {
    const vetoed: DelayedFinalityState['vetoed'] = [];
    for (const [hash, s] of this.staged) if (s.vetoed) vetoed.push({ changeHash: hash, key: s.key, proposer: s.proposer, by: s.vetoed.by, reason: s.vetoed.reason });
    return { v: 'nai-staging-v1', vetoed };
  }

  /** Restore {@link exportState} vetoes. Only ever adds vetoes. */
  restoreState(state: DelayedFinalityState): void {
    const s = JSON.parse(JSON.stringify(state)) as DelayedFinalityState;
    if (!s || s.v !== 'nai-staging-v1' || !Array.isArray(s.vetoed) || s.vetoed.length > MAX_STAGED) throw new TypeError('DelayedFinality.restoreState: malformed state');
    for (const x of s.vetoed) {
      if (!x || typeof x.changeHash !== 'string' || !/^[0-9a-f]{64}$/.test(x.changeHash) || typeof x.key !== 'string' || typeof x.proposer !== 'string' || typeof x.by !== 'string' || typeof x.reason !== 'string') {
        throw new TypeError('DelayedFinality.restoreState: malformed entry');
      }
    }
    const at = this.now();
    for (const x of s.vetoed) {
      const existing = this.staged.get(x.changeHash);
      if (existing) existing.vetoed = existing.vetoed ?? { by: x.by, reason: x.reason };
      else this.staged.set(x.changeHash, { key: x.key, proposer: x.proposer, stagedAt: at, vetoed: { by: x.by, reason: x.reason }, approvals: new Map() });
    }
  }

  private blockReason(change: AssuranceChange, s: Staged, at: number): string | null {
    if (s.vetoed) return `vetoed by ${s.vetoed.by}: ${s.vetoed.reason}`;
    const finalAt = s.stagedAt + this.hold;
    if (at < finalAt) return `staged; final after ${new Date(finalAt).toISOString()}`;
    if (this.options.irreversible?.(change) && s.approvals.size < this.threshold) return `irreversible change needs ${this.threshold} approvals, has ${s.approvals.size}`;
    return null;
  }

  private evict(at: number): void {
    for (const [h, s] of this.staged) if (!s.vetoed && at - s.stagedAt > this.hold + 24 * 60 * 60 * 1000) this.staged.delete(h);
  }

  private emit(action: StagingEvent['action'], changeHash: string, s: Staged, by?: string, reason?: string): void {
    try {
      this.options.onEvent?.({ at: this.now(), action, changeHash, key: s.key, proposer: s.proposer, by, reason });
    } catch {
      // Audit sinks never break the decision.
    }
  }
}
