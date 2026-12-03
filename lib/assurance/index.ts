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
export { TrustLedger, SpotChecker, trustCheck } from './trust-ledger';
export { BlindCrossCheck, crossCheckCommitment, makeCrossCheckCommitment, crossCheckVeto } from './commit-reveal';
export type { CrossCheckResult, BlindCrossCheckOptions } from './commit-reveal';
export { AgentIdentityIssuer, guardianIdentity, signAuthorization, AuthorizationVerifier } from './identity';
export type { AgentIdentityIssuerOptions, AuthorizerRole, SignedAuthorization, AgentIdentityState, AuthorizationVerifierState } from './identity';
export { DelayedFinality, signStageApproval } from './staging';
export type { StageApproval, StagingEvent, DelayedFinalityOptions, ApproverKey, DelayedFinalityState } from './staging';
export { PlanRegistry, PlanViolationError, planCheck, planDetector } from './plan';
export type { ActionPlan, PlanActionKind, PlanEvent, PlanObservation, PlanFinding } from './plan';
export { FactChecker, lexicalJudge, sentenceExtractor, factCheck, verifyCitations, citationCheck } from './fact-check';
export type {
  Evidence,
  ClaimExtractor,
  EvidenceRetriever,
  ClaimVerdict,
  Judgement,
  ClaimJudge,
  ClaimResult,
  FactCheckReport,
  FactCheckPolicy,
  FactCheckerOptions,
  Citation,
  SourceFetcher,
} from './fact-check';
export type {
  ProbeOutcome,
  TrustRecord,
  TrustSink,
  TrustEvent,
  TrustLedgerOptions,
  KnownAnswerItem,
  IssuedTask,
  SubmitResult,
  SpotCheckerOptions,
  TrustLedgerState,
} from './trust-ledger';
