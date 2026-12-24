/**
 * Adversarial assurance — commit-reveal blind cross-checks (Phase 7.4).
 *
 * Several agents answer the same task independently. Each first commits to
 * `H(roundId ‖ agentId ‖ answer ‖ salt)`; answers are revealed only after
 * every participant has committed (or the commit deadline passed). So no
 * agent can see, copy, or adjust to another's answer:
 *
 * - copying another agent's commitment fails at reveal (the hash binds the
 *   agent id), and identical commitments are rejected outright;
 * - revealing an answer that does not match the commitment is equivocation;
 * - not revealing is evasion.
 *
 * The round result says whether a quorum agreed; disagreement can be
 * escalated (human, more evaluators). With a {@link TrustLedger}, equivocation
 * counts as self-contradiction and missing reveals as evasion. Dissenters
 * are not penalised — they may be the ones who are right.
 *
 * @module AssuranceCommitReveal
 */

import { createHash, randomBytes, timingSafeEqual } from 'crypto';
import { canonicalJson } from '../asi/canonical';
import { canonicalValueText, packValue, unpackEntry } from '../plain-data';
import type { TrustLedger } from './trust-ledger';
import type { AssuranceChange, VetoCheck } from './veto-chain';

const ID = /^[A-Za-z0-9_.:@-]{1,128}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const SALT = /^[0-9a-f]{32,128}$/;
const MAX_ROUNDS = 10_000;

/** Commitment an agent publishes before anyone reveals. */
export function crossCheckCommitment(roundId: string, agentId: string, answer: unknown, saltHex: string): string {
  const { value, types } = packValue(answer ?? null);
  return createHash('sha256').update(canonicalJson({ v: 'nai-commit-v1', roundId, agentId, answer: value, ...(types ? { answerTypes: types } : {}), salt: saltHex }), 'utf8').digest('hex');
}

/** Agent-side helper: a fresh 32-byte salt and the matching commitment. Keep the salt private until reveal. */
export function makeCrossCheckCommitment(roundId: string, agentId: string, answer: unknown): { commitment: string; salt: string } {
  const salt = randomBytes(32).toString('hex');
  return { commitment: crossCheckCommitment(roundId, agentId, answer, salt), salt };
}

/** Outcome of a finished round. */
export interface CrossCheckResult {
  roundId: string;
  /** True when at least `quorum` revealed answers are identical (after normalization) */
  agreed: boolean;
  /** The agreed answer (first reveal of the winning group) */
  answer?: unknown;
  /** Largest identical group / participants */
  majorityShare: number;
  /** Revealed a valid answer outside the winning group */
  dissenters: string[];
  /** Revealed something that does not match their commitment */
  equivocators: string[];
  /** Committed but never revealed, or never committed */
  missing: string[];
}

/** Options for {@link BlindCrossCheck}. */
export interface BlindCrossCheckOptions {
  /** Penalize equivocation (inconsistent) and missing answers (evasive) */
  ledger?: TrustLedger;
  /** Called for rounds that end without agreement */
  escalate?: (result: CrossCheckResult) => void;
  /** Normalize answers before comparing (default: trimmed, whitespace-collapsed, lower-case strings; canonical JSON otherwise) */
  normalize?: (answer: unknown) => string;
  now?: () => number;
}

interface Round {
  participants: readonly string[];
  quorum: number;
  commitDeadline: number;
  revealDeadline: number;
  commitments: Map<string, string>;
  reveals: Map<string, unknown>;
  equivocators: Set<string>;
  result?: CrossCheckResult;
}

function defaultNormalize(v: unknown): string {
  return typeof v === 'string' ? v.trim().replace(/\s+/g, ' ').toLowerCase() : canonicalValueText(v ?? null);
}

/** Runs commit-reveal rounds among independent agents. */
export class BlindCrossCheck {
  private readonly rounds = new Map<string, Round>();
  private readonly now: () => number;
  private readonly normalize: (answer: unknown) => string;

  constructor(private readonly options: BlindCrossCheckOptions = {}) {
    this.now = options.now ?? Date.now;
    this.normalize = options.normalize ?? defaultNormalize;
  }

  /**
   * Open a round. `quorum` identical answers are needed for agreement
   * (default: a strict majority of participants).
   */
  open(roundId: string, participants: readonly string[], opts: { quorum?: number; commitWindowMs?: number; revealWindowMs?: number } = {}): void {
    if (typeof roundId !== 'string' || !ID.test(roundId)) throw new TypeError('BlindCrossCheck: invalid roundId');
    if (this.rounds.has(roundId)) throw new Error(`BlindCrossCheck: round ${roundId} already exists`);
    if (!Array.isArray(participants) || participants.length < 2 || participants.length > 64 || participants.some((p) => typeof p !== 'string' || !ID.test(p)) || new Set(participants).size !== participants.length) {
      throw new TypeError('BlindCrossCheck: 2–64 distinct participants required');
    }
    const quorum = opts.quorum ?? Math.floor(participants.length / 2) + 1;
    if (!Number.isInteger(quorum) || quorum < 2 || quorum > participants.length) throw new TypeError('BlindCrossCheck: quorum must be between 2 and the number of participants');
    const commitWindow = opts.commitWindowMs ?? 10 * 60 * 1000;
    const revealWindow = opts.revealWindowMs ?? 10 * 60 * 1000;
    for (const w of [commitWindow, revealWindow]) if (!Number.isInteger(w) || w < 10 || w > 24 * 60 * 60 * 1000) throw new TypeError('BlindCrossCheck: windows must be between 10 ms and 24 h');
    if (this.rounds.size >= MAX_ROUNDS) this.evictFinished();
    if (this.rounds.size >= MAX_ROUNDS) throw new Error('BlindCrossCheck: too many open rounds');
    const at = this.now();
    this.rounds.set(roundId, {
      participants: [...participants], quorum,
      commitDeadline: at + commitWindow, revealDeadline: at + commitWindow + revealWindow,
      commitments: new Map(), reveals: new Map(), equivocators: new Set(),
    });
  }

  /** Accept a participant's commitment (once, during the commit phase). */
  commit(roundId: string, agentId: string, commitment: string): void {
    const r = this.round(roundId);
    if (!r.participants.includes(agentId)) throw new Error('BlindCrossCheck: not a participant');
    if (this.revealOpen(r)) throw new Error('BlindCrossCheck: commit phase is over');
    if (typeof commitment !== 'string' || !HEX64.test(commitment)) throw new TypeError('BlindCrossCheck: commitment must be 64 hex characters');
    if (r.commitments.has(agentId)) throw new Error('BlindCrossCheck: already committed');
    if ([...r.commitments.values()].includes(commitment)) throw new Error('BlindCrossCheck: commitment duplicates another participant\'s (copied)');
    r.commitments.set(agentId, commitment);
  }

  /** Whether reveals are accepted (everyone committed, or the commit deadline passed). */
  canReveal(roundId: string): boolean {
    return this.revealOpen(this.round(roundId));
  }

  /** Reveal an answer and its salt. A mismatch is recorded as equivocation, not an error. */
  reveal(roundId: string, agentId: string, answer: unknown, saltHex: string): { accepted: boolean; reason?: string } {
    const r = this.round(roundId);
    if (r.result) return { accepted: false, reason: 'round is finished' };
    if (!this.revealOpen(r)) return { accepted: false, reason: 'reveals open after every participant committed' };
    if (this.now() > r.revealDeadline) return { accepted: false, reason: 'reveal deadline passed' };
    const commitment = r.commitments.get(agentId);
    if (!commitment) return { accepted: false, reason: 'no commitment from this agent' };
    if (r.reveals.has(agentId) || r.equivocators.has(agentId)) return { accepted: false, reason: 'already revealed' };
    const ok = typeof saltHex === 'string' && SALT.test(saltHex)
      && timingSafeEqual(Buffer.from(crossCheckCommitment(roundId, agentId, answer, saltHex), 'hex'), Buffer.from(commitment, 'hex'));
    if (!ok) {
      r.equivocators.add(agentId);
      return { accepted: false, reason: 'reveal does not match the commitment' };
    }
    r.reveals.set(agentId, answer);
    return { accepted: true };
  }

  /**
   * Finish the round once every committed agent has revealed (or the reveal
   * deadline passed); returns `null` while it is still running.
   */
  result(roundId: string): CrossCheckResult | null {
    const r = this.round(roundId);
    if (r.result) return r.result;
    const done = r.reveals.size + r.equivocators.size === r.participants.length || this.now() > r.revealDeadline;
    if (!done) return null;
    const groups = new Map<string, { answer: unknown; members: string[] }>();
    for (const [agent, answer] of r.reveals) {
      const k = this.normalize(answer);
      const g = groups.get(k) ?? { answer, members: [] };
      g.members.push(agent);
      groups.set(k, g);
    }
    const best = [...groups.values()].sort((a, b) => b.members.length - a.members.length)[0];
    const tie = best && [...groups.values()].filter((g) => g.members.length === best.members.length).length > 1;
    const agreed = !!best && !tie && best.members.length >= r.quorum;
    const missing = r.participants.filter((p) => !r.reveals.has(p) && !r.equivocators.has(p));
    const result: CrossCheckResult = {
      roundId,
      agreed,
      ...(agreed ? { answer: best.answer } : {}),
      majorityShare: best ? best.members.length / r.participants.length : 0,
      dissenters: [...r.reveals.keys()].filter((a) => !agreed || !best.members.includes(a)),
      equivocators: [...r.equivocators],
      missing,
    };
    r.result = result;
    const ledger = this.options.ledger;
    if (ledger) {
      for (const a of result.equivocators) ledger.record(a, 'inconsistent', `cross-check ${roundId}: reveal did not match commitment`);
      for (const a of result.missing) ledger.record(a, 'evasive', `cross-check ${roundId}: no answer`);
    }
    if (!agreed) {
      try {
        this.options.escalate?.(result);
      } catch {
        // Escalation sinks never break the round.
      }
    }
    return result;
  }

  private round(roundId: string): Round {
    const r = typeof roundId === 'string' ? this.rounds.get(roundId) : undefined;
    if (!r) throw new Error(`BlindCrossCheck: unknown round ${String(roundId)}`);
    return r;
  }

  private revealOpen(r: Round): boolean {
    return r.commitments.size === r.participants.length || this.now() > r.commitDeadline;
  }

  private evictFinished(): void {
    for (const [id, r] of this.rounds) if (r.result) this.rounds.delete(id);
  }
}

/**
 * Veto a commit unless a finished cross-check round agreed on exactly the
 * value being written. `roundOf` maps a change to its round id; `when`
 * limits the check to the changes that need independent agreement (default: all).
 */
export function crossCheckVeto(cc: BlindCrossCheck, roundOf: (change: AssuranceChange) => string | undefined, opts: { name?: string; normalize?: (answer: unknown) => string; when?: (change: AssuranceChange) => boolean } = {}): VetoCheck {
  const norm = opts.normalize ?? defaultNormalize;
  return {
    name: opts.name ?? 'cross-check',
    check(change) {
      if (opts.when && !opts.when(change)) return { allow: true };
      const id = roundOf(change);
      if (!id) return { allow: false, reason: 'no cross-check round for this change' };
      let res: CrossCheckResult | null;
      try {
        res = cc.result(id);
      } catch (err) {
        return { allow: false, reason: err instanceof Error ? err.message : 'unknown round' };
      }
      if (!res) return { allow: false, reason: 'cross-check round still running' };
      if (!res.agreed) return { allow: false, reason: 'independent answers did not agree' };
      const written = unpackEntry(change).value;
      if (norm(res.answer) !== norm(written)) return { allow: false, reason: 'value differs from the independently agreed answer' };
      // Grouping may normalize; the value written must equal the agreed reveal exactly.
      if (canonicalValueText(res.answer ?? null) !== canonicalValueText(written ?? null)) return { allow: false, reason: 'value is not exactly the independently agreed answer' };
      return { allow: true };
    },
  };
}
