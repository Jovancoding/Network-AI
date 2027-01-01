/**
 * Perpetual Runtime — opt-in long-running execution under human control.
 *
 * Runs continue only while an operator-signed policy keeps renewing their
 * lease; without a valid lease every guarded action halts.
 *
 * @module Perpetual
 */

export * from './types';
export {
  LeaseError,
  generateSigningKeyPair,
  generateEd25519KeyPair,
  keyIdOf,
  validatePolicy,
  isHighRiskPolicy,
  signPolicy,
  verifySignedPolicy,
  policyHash,
  signLease,
  verifyLease,
  verifyLeaseQuorum,
  cosignLease,
  scopeWithin,
  KeyObjectSigner,
  CommandSigner,
  isSigner,
  toSigner,
} from './signing';
export type { SigningKeyPair, Ed25519KeyPair, Signer, SigningKey, CommandSignerOptions } from './signing';
export { SplitHybridSigner, runSignerProgram } from './hybrid-signer';
export type { SplitHybridSignerOptions, SignerProgram } from './hybrid-signer';
export { checkPostQuantumTls, postQuantumTlsSupported, parseTlsTarget, formatPqTls, PQ_TLS_GROUP } from './pq-tls';
export type { PqTlsResult, PqTlsOptions } from './pq-tls';
export { signKeyRotation, verifyKeyRotation, resolveRotatedKey, rotationSigningBytes, MAX_ROTATION_CHAIN } from './key-rotation';
export type { KeyRotation, SignedKeyRotation, RotationRole } from './key-rotation';
export {
  HYBRID_ALG,
  HYBRID_SLH_ALG,
  isPostQuantumAlg,
  ED25519_ALG,
  HYBRID_SIGNATURE_BYTES,
  HybridPublicKey,
  HybridPrivateKey,
  LegacyKeyError,
  generateHybridKeyPair,
  isHybridPublicKey,
  isHybridPrivateKey,
  algOf,
  publicKeyOf,
  signBytes,
  verifyBytes,
  exportPublicKeyPem,
  exportPrivateKeyPem,
  parsePublicKeyPem,
  parsePrivateKeyPem,
  parsePostQuantumSeedPem,
  hybridSchemeParams,
  signPostQuantumHalf,
  derivePostQuantumPublicKey,
  postQuantumSeedPem,
  exportPostQuantumSeedPem,
  setPostQuantumPolicy,
  legacyEd25519Allowed,
  postQuantumStatus,
} from '../pq-crypto';
export type { SignatureAlg, PqScheme, PublicKeyLike, PrivateKeyLike, HybridKeyPair } from '../pq-crypto';
export { LeaseAuthority, TRIPWIRE_SOURCE } from './lease-authority';
export type { CosignDecision } from './lease-authority';
export { TripwireSet, tripwireDetector } from './tripwire';
export type { DecoyCredentialFormat, DecoyFileKind, TripwireHit, TripwireManifest } from './tripwire';
export { testSandbox } from './sandbox-selftest';
export type { SandboxTestCheck, SandboxTestCheckId, SandboxTestOptions, SandboxTestReport } from './sandbox-selftest';
export { runPostureChecks, postureVerdict, formatPosture, POSTURE_CHECK_IDS } from './posture';
export { checkLegacyShieldProfile } from './profile';
export type { ProfileCheck, ProfileCheckId, ProfileInput } from './profile';
export type { PostureCheckId, PostureCheck, PostureInput, PostureReport } from './posture';
export { signCheckpoint, verifyCheckpoint, MAX_CHECKPOINT_VALIDITY_MS } from './checkpoint';
export type { Checkpoint, CheckpointScope, SignedCheckpoint } from './checkpoint';
export type { AlertLevel, TightenDelta, AuthorityEvent, LeaseAuthorityOptions, AuthoritySecrets } from './lease-authority';
export { LeaseGuard, HttpLeaseTransport, QuorumLeaseTransport, verifyLeaseWith } from './lease-guard';
export type { LeaseTransport, CosignTransport, HaltTrigger, LeaseGuardOptions } from './lease-guard';
export { FileConversationLog, listConversationLogs, readConversationLog } from './conversation-log';
export type { ConversationEntry, ConversationEnd, ConversationFile, ConversationRecorder, FileConversationLogOptions } from './conversation-log';
export { EgressProxy, encodeLeaseHeader, LEASE_HEADER_MAX_BYTES } from './egress-proxy';
export type { EgressRoute, EgressEvent, EgressProxyOptions } from './egress-proxy';
export { writeKeyPair, writeSplitKeyPair, readPublicKey, readKeyPair, readBounded, readJsonFile, loadRoutes, readRoleSecrets, ROLE_SECRET_ENV, SENTRY_SECRET_ENV_PREFIX } from './files';
export type { WrittenKeyPair, WrittenSplitKeyPair } from './files';

// Phase 2 — containment, guarded paths, sentry swarm
export {
  GuardedPaths, GuardedMatcher, GuardedPathError, signGuardedApproval, guardedContentHash, DEFAULT_GUARDED_PATHS, DEFAULT_GUARDED_KEYS,
} from './guarded-paths';
export type { GuardedTarget, GuardedApproval, SignedGuardedApproval, GuardedPathsOptions } from './guarded-paths';
export { ContainerSandboxRunner, normalizeSandboxRequest, makeSandboxReceipt, DEFAULT_SANDBOX_LIMITS, hardenedNodeArgs, checkHardenedNode, RELAY_SOCKET_IN_SANDBOX } from './sandbox';
export type {
  ISandboxRunner, SandboxRequest, SandboxResult, SandboxReceipt, SandboxLimits, SandboxNetwork, NormalizedSandboxRequest, ContainerSandboxOptions, HardenedNodeOptions,
} from './sandbox';
export { KataSandboxRunner, FirecrackerSandboxRunner, firecrackerRelayListenPath, DEFAULT_RELAY_VSOCK_PORT } from './microvm';
export type { FirecrackerSandboxOptions } from './microvm';
export { VsockRelay, FramedLeaseTransport, FrameDecoder, FrameError, encodeFrame, parseRelayRequest } from './vsock-relay';
export type { RelayRequest, RelayResponse, RelayEgressResult, VsockRelayOptions } from './vsock-relay';
export { SpoolLeaseTransport, SpoolPuller } from './spool';
export type { SpoolPullerOptions } from './spool';
export { SignedQuoteVerifier, signQuote, checkAttestation, verifyAttestation } from './attestation';
export type { AttestationVerifier, AttestationResult } from './attestation';
export { signCapabilityEval, verifyCapabilityEval } from './capability-eval';
export type { CapabilityEval, SignedCapabilityEval } from './capability-eval';
export { MerkleAuditLog, FileWitness, leafHashOf, verifyInclusion, verifyConsistency, verifyTreeHead, classifyClaim } from './merkle-audit';
export type { TreeHead, SignedTreeHead, ClaimProof, ClaimStatus } from './merkle-audit';
export { AnchoredAuditLog, SoftwareAnchor, Tpm2ToolsAnchor, anchorPcrProblem, isResettablePcr, pcrExtend, anchorDigest, verifyAnchorJournal } from './tpm-anchor';
export { AUTHORITY_STATE_MAX_BYTES } from './authority-state';
export type { AuthorityStateOptions } from './authority-state';
export type { MeasurementAnchor, AnchorJournalEntry, RootedLog, CommandRunner } from './tpm-anchor';
export { ShirudoAttestationVerifier, ShieldGovernance, ShieldedSandboxRunner, shirudoHostStatus, shirudoNonce, shirudoRunner } from './shirudo';
export type { ShirudoRunner, ShirudoStatus, ShirudoAttestationOptions, ShieldProposal, BuiltShield, ShieldEvent, ShieldGovernanceOptions } from './shirudo';
export { nextRunState, recordSpend, scopeWithinCore, tightenError, applyTighten, quorumGrant, quorumActive } from './core';
export type { RunEvent, TightenablePolicy, TightenRequest, AuthorityStatus } from './core';
export { LeanCertificateVerifier } from './lean-verifier';
export type { LeanObligation, LeanCertificate, LeanCertificateVerifierOptions } from './lean-verifier';
export {
  Sentry, HttpSentryControl, localSentryControl, AuditTail, observationFromAudit, lexicalSimilarity,
  velocityDetector, deniedAccessDetector, promptInjectionDetector, blackboardPoisoningDetector,
  guardedTouchDetector, canaryLeakDetector, goalDriftDetector,
} from './sentry';
export type { SentryObservation, SentryFinding, SentryDetector, SentryControl, SentryOptions } from './sentry';

// Phase 3 — self-improvement pipeline, self-healing state
export { ImprovementPipeline } from './improvement-pipeline';
export type {
  PatchFile, ImprovementProposal, ImprovementTier, StaticFinding, StaticRule, ImprovementEvidence, ImprovementDecision,
  ImprovementReceipt, SignedImprovementReceipt, PipelineGuard, ImprovementPipelineOptions, TestProof,
} from './improvement-pipeline';
export { StateSnapshotter, SelfHealer } from './self-healing';
export type { SnapshotBoard, SnapshotManifestEntry, CanaryTask, CanaryReport, SelfHealerOptions } from './self-healing';

// Phase 4 — budget auto-balancer
export { BudgetBalancer, signBudgetPolicy, validateBudgetPolicy } from './budget-balancer';
export type { FundingSource, BudgetPolicy, SignedBudgetPolicy, EffortLevel, SpendDecision, BudgetBalancerOptions } from './budget-balancer';

// Phase 15 — hardware-enforced termination
export {
  IO_URING_SYSCALLS, SANDBOX_DENIED_SYSCALLS, SECCOMP_PROFILE_MAX_BYTES, validateSeccompProfile, hardenSeccompProfile, denylistSeccompProfile,
  seccompBlocksIoUring, loadSeccompProfile, SOL_SOCKET, REUSEPORT_BPF_OPTIONS, seccompRefuses, seccompBlocksReuseportBpf,
} from './seccomp';
export type { SeccompRule, SeccompProfile, SeccompArgCmp } from './seccomp';
export type { SandboxIsolation } from './sandbox';
export { runnerIsolation, requiredIsolation, assertRunnerIsolation, teardownMicroVm, PCI_BDF } from './isolation';
export type { TeardownStep, MicroVmTeardownOptions, MicroVmTeardownResult } from './isolation';
export { SoftwareCounter, Tpm2NvCounter } from './tpm-counter';
export type { MonotonicCounter, BinaryCommandRunner } from './tpm-counter';
export {
  CgroupLeaf, nodeCgroupFs, CGROUP_ROOT, CGROUP_NAME, checkCgroupParent, listCgroupLeaves, procState, haltCgroup, cgroupQuarantineHooks,
} from './cgroup';
export type { CgroupFs, CgroupLeafOptions, HaltCgroupOptions, HaltCgroupResult } from './cgroup';
export { LeaseSupervisor, loadSupervisedRuns, validateSupervisedRun, leaseFileWriter, checkSupervisorHeartbeat, LEASE_FILE_MAX_BYTES } from './supervisor';
export type { SupervisedRun, LeaseStatusSource, SupervisorEvent, LeaseSupervisorOptions, SupervisorHeartbeat } from './supervisor';
export {
  BPF_PROGRAM_KINDS, BPF_OBJECT_MAX_BYTES, validateBpfManifest, signBpfManifest, verifyBpfManifest, bpfObjectDigest, loadVerifiedBpfObjects,
  checkNetworkAllowRules, checkBtf, KERNEL_BTF_FILE, BpfNetworkCutoff,
} from './ebpf';
export type {
  BpfProgramKind, BpfManifestEntry, BpfManifest, SignedBpfManifest, VerifiedBpfObject, NetworkAllowRule, BpfLoader, BpfNetworkCutoffOptions, BpfCutoffResult,
} from './ebpf';
export { parseProcDevices, BASE_DEVICE_RULES, buildDeviceAllowList, checkDeviceRules, DeviceCutoff } from './devices';
export type { DeviceRule, ProcDevices, DeviceAssignment, DeviceFilterLoader } from './devices';
export { keyReleaseDigest, checkCompositeAttestation, deviceNonce, KeyReleaseGate } from './key-release';
export type { CompositeEvidence, KeyReleaseContext, KeyBroker, KeyReleaseGateOptions, KeyReleaseDecision } from './key-release';
