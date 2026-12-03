/**
 * Adversarial assurance (opt-in) — keep lying or malicious agents detectable,
 * contained, costly, and reversible. See `references/security-roadmap.md`
 * Phase 7.
 *
 * @module Assurance
 */

export {
  AssuranceGate,
  AssuranceVerifier,
  assuranceChangeHash,
  validatorCheck,
  sentryCheck,
  consensusCheck,
  reviewerCheck,
  predicateCheck,
} from './veto-chain';
export type {
  AssuranceChange,
  AssuranceDecision,
  AssuranceEvent,
  AssuranceGateOptions,
  AssuranceReceipt,
  VetoCheck,
  VetoVerdict,
  QualityValidatorLike,
  DetectorLike,
  ConsensusLike,
} from './veto-chain';
