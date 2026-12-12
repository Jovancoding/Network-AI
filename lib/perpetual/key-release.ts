/**
 * Perpetual Runtime — attestation-gated key release (Phase 15.8).
 *
 * Model weights and sensitive data stay encrypted; a key broker releases
 * their keys only to a run that (1) holds a valid lease issued under the
 * operator-signed policy, and (2) proves, with fresh composite attestation,
 * that it runs the expected CPU TEE image *and* that every listed device
 * (e.g. each GPU over SPDM) is in its expected state. Stopping the lease
 * stops key release, and a modified image or swapped GPU cannot obtain keys.
 *
 * The broker (KMS, HSM, or a Caliptra/FlexHEG-backed service) is
 * bring-your-own; this gate does the policy and evidence checks in front of it.
 *
 * @module PerpetualKeyRelease
 */

import { createHash, randomBytes } from 'crypto';
import { canonicalHash } from '../asi/canonical';
import { checkAttestation, verifyAttestation, type AttestationVerifier } from './attestation';
import { ensureKey, policyHash, verifyLeaseQuorum, verifySignedPolicy, type PublicKeyLike } from './signing';
import type { AttestationEvidence, KeyReleaseRequirement, SignedLease, SignedPolicy } from './types';

/** Digest of a key-release requirement, bound into leases as `claims.keyRelease`. */
export function keyReleaseDigest(requirement: KeyReleaseRequirement): string {
  return canonicalHash(requirement);
}

/** Evidence for one key-release request: CPU plus each required device, all bound to one challenge. */
export interface CompositeEvidence {
  v: 'nai-composite-evidence-v1';
  runId: string;
  leaseId: string;
  /** Bound to the challenge nonce */
  cpu: AttestationEvidence;
  /** Same order and length as `KeyReleaseRequirement.gpus`; slot `i` is bound to {@link deviceNonce}(nonce, i) */
  gpus?: AttestationEvidence[];
}

/**
 * Nonce device slot `slot` must attest to: derived from the challenge so one
 * device response cannot fill two slots.
 */
export function deviceNonce(nonce: string, slot: number): string {
  return createHash('sha256').update(`nai-device-nonce-v1\0${nonce}\0${slot}`).digest('hex');
}

/**
 * Check composite evidence against the requirement. The CPU evidence must be
 * bound to `nonce`, each device slot to its {@link deviceNonce}, and every
 * component must attest to a listed measurement. Device verifiers must report
 * a `deviceId`; identities must be distinct across slots and, where the
 * requirement pins `deviceIds`, listed. Returns the reason it fails, or `null`.
 */
export function checkCompositeAttestation(
  requirement: KeyReleaseRequirement,
  verifiers: readonly AttestationVerifier[],
  evidence: CompositeEvidence,
  nonce: string,
): string | null {
  if (!evidence || typeof evidence !== 'object' || evidence.v !== 'nai-composite-evidence-v1') return 'composite evidence malformed';
  const cpu = checkAttestation(requirement.cpu, verifiers, evidence.cpu, nonce);
  if (cpu) return `cpu: ${cpu}`;
  const need = requirement.gpus ?? [];
  const got = evidence.gpus ?? [];
  if (!Array.isArray(got) || got.length !== need.length) return `expected evidence for ${need.length} device(s), got ${Array.isArray(got) ? got.length : 0}`;
  const seen = new Set<string>();
  for (let i = 0; i < need.length; i++) {
    const r = verifyAttestation(need[i], verifiers, got[i], typeof nonce === 'string' ? deviceNonce(nonce, i) : undefined);
    if ('reason' in r) return `device ${i}: ${r.reason}`;
    const id = r.result.deviceId;
    if (typeof id !== 'string' || id.length === 0 || id.length > 256) return `device ${i}: the verifier reported no device identity`;
    if (seen.has(id)) return `device ${i}: the same device attested for two slots`;
    seen.add(id);
    if (need[i].deviceIds !== undefined && !need[i].deviceIds!.includes(id)) return `device ${i}: device identity is not on the policy list`;
  }
  return null;
}

/** What the broker learns about a verified request. */
export interface KeyReleaseContext {
  runId: string;
  leaseId: string;
  /** `claims.keyRelease` (the requirement digest) */
  requirementDigest: string;
  expiresAt: number;
}

/** Bring-your-own key broker (KMS, HSM, …). Only called after every check passed. */
export interface KeyBroker<K = unknown> {
  release(keyIds: readonly string[], context: KeyReleaseContext): K | Promise<K>;
}

/** Constructor options for {@link KeyReleaseGate}. */
export interface KeyReleaseGateOptions<K> {
  /** Operator key that signed `policy` */
  operatorPublicKey: PublicKeyLike;
  /** The operator-signed policy whose `keyRelease` this gate enforces */
  policy: SignedPolicy;
  /** Authority keys that sign leases */
  authorityPublicKeys: readonly PublicKeyLike[];
  /** Authority signatures required on the lease (default 1) */
  threshold?: number;
  verifiers: readonly AttestationVerifier[];
  broker: KeyBroker<K>;
  /** Optional live revocation check (e.g. the authority's status endpoint); fails closed on error */
  isActive?: (runId: string, leaseId: string) => boolean | Promise<boolean>;
  /** Challenge lifetime (default 60 s, 5 s – 5 min) */
  challengeTtlMs?: number;
  now?: () => number;
}

/** Outcome of {@link KeyReleaseGate.release}. */
export interface KeyReleaseDecision<K> {
  granted: boolean;
  keys?: K;
  reason?: string;
}

const MAX_CHALLENGES = 1024;
const LEASE_ID = /^[A-Za-z0-9_.:-]{1,128}$/;

/** Releases broker keys only against a valid lease and fresh composite attestation. */
export class KeyReleaseGate<K = unknown> {
  private readonly requirement: KeyReleaseRequirement;
  private readonly digest: string;
  private readonly policyDigest: string;
  private readonly keys: readonly PublicKeyLike[];
  private readonly threshold: number;
  private readonly ttl: number;
  private readonly now: () => number;
  private readonly challenges = new Map<string, { nonce: string; runId: string; at: number }>();

  constructor(private readonly options: KeyReleaseGateOptions<K>) {
    const reason = verifySignedPolicy(options?.policy, options?.operatorPublicKey);
    if (reason) throw new TypeError(`KeyReleaseGate: ${reason}`);
    const req = options.policy.policy.keyRelease;
    if (!req) throw new TypeError('KeyReleaseGate: the policy has no keyRelease requirement');
    if (!options.broker || typeof options.broker.release !== 'function') throw new TypeError('KeyReleaseGate: broker must implement release');
    if (!Array.isArray(options.verifiers)) throw new TypeError('KeyReleaseGate: verifiers must be an array');
    for (const kind of [req.cpu.kind, ...(req.gpus ?? []).map((g) => g.kind)]) {
      if (!options.verifiers.some((v) => v.kind === kind)) throw new TypeError(`KeyReleaseGate: no verifier for ${kind}`);
    }
    if (!Array.isArray(options.authorityPublicKeys) || options.authorityPublicKeys.length === 0) throw new TypeError('KeyReleaseGate: authorityPublicKeys are required');
    for (const k of options.authorityPublicKeys) ensureKey(k, 'public', 'authorityPublicKeys[]');
    const threshold = options.threshold ?? 1;
    if (!Number.isInteger(threshold) || threshold < 1 || threshold > options.authorityPublicKeys.length) throw new TypeError('KeyReleaseGate: threshold must be between 1 and the number of authority keys');
    const ttl = options.challengeTtlMs ?? 60_000;
    if (!Number.isInteger(ttl) || ttl < 5_000 || ttl > 300_000) throw new TypeError('KeyReleaseGate: challengeTtlMs must be 5 s – 5 min');
    this.requirement = req;
    this.digest = keyReleaseDigest(req);
    this.policyDigest = policyHash(options.policy);
    this.keys = [...options.authorityPublicKeys];
    this.threshold = threshold;
    this.ttl = ttl;
    this.now = options.now ?? Date.now;
  }

  private prune(now: number): void {
    for (const [id, c] of this.challenges) if (now - c.at > this.ttl) this.challenges.delete(id);
  }

  /** Issue a single-use nonce for a lease. A newer challenge replaces the older one. */
  challenge(runId: string, leaseId: string): string {
    if (typeof runId !== 'string' || !LEASE_ID.test(runId) || typeof leaseId !== 'string' || !LEASE_ID.test(leaseId)) throw new TypeError('KeyReleaseGate: invalid runId or leaseId');
    const now = this.now();
    this.prune(now);
    if (!this.challenges.has(leaseId) && this.challenges.size >= MAX_CHALLENGES) throw new Error('KeyReleaseGate: too many outstanding challenges');
    const nonce = randomBytes(16).toString('hex');
    this.challenges.set(leaseId, { nonce, runId, at: now });
    return nonce;
  }

  /**
   * Check the lease, the challenge, and the composite evidence, then ask the
   * broker for `keyIds` (default: every key the requirement unlocks). Never
   * throws; refusals carry a reason.
   */
  async release(lease: SignedLease, evidence: CompositeEvidence, keyIds?: readonly string[]): Promise<KeyReleaseDecision<K>> {
    const now = this.now();
    const refuse = (reason: string): KeyReleaseDecision<K> => ({ granted: false, reason });
    let leaseReason: string | null;
    try {
      leaseReason = verifyLeaseQuorum(lease, this.keys, this.threshold, now);
    } catch (err) {
      leaseReason = (err as Error).message;
    }
    if (leaseReason) return refuse(`lease: ${leaseReason}`);
    const c = lease.claims;
    if (c.policyHash !== this.policyDigest) return refuse('lease was not issued under this policy');
    if (c.keyRelease !== this.digest) return refuse('lease is not bound to this key-release requirement');
    if (!evidence || evidence.runId !== c.runId || evidence.leaseId !== c.leaseId) return refuse('evidence is for another run or lease');
    // Single use: consumed before any further check, so a failed attempt needs a new challenge.
    const ch = this.challenges.get(c.leaseId);
    this.challenges.delete(c.leaseId);
    if (!ch || ch.runId !== c.runId) return refuse('no outstanding challenge for this lease');
    if (now - ch.at > this.ttl) return refuse('challenge expired');
    const ids = keyIds === undefined ? [...this.requirement.keyIds] : [...keyIds];
    if (ids.length === 0 || ids.some((k) => typeof k !== 'string' || !this.requirement.keyIds.includes(k))) return refuse('requested keys are not covered by the requirement');
    let bad: string | null;
    try {
      bad = checkCompositeAttestation(this.requirement, this.options.verifiers, evidence, ch.nonce);
    } catch {
      bad = 'attestation check failed';
    }
    if (bad) return refuse(bad);
    if (this.options.isActive) {
      let active = false;
      try {
        active = (await this.options.isActive(c.runId, c.leaseId)) === true;
      } catch {
        active = false;
      }
      if (!active) return refuse('run is not active at the authority');
    }
    try {
      const keys = await this.options.broker.release([...new Set(ids)], { runId: c.runId, leaseId: c.leaseId, requirementDigest: this.digest, expiresAt: c.expiresAt });
      return { granted: true, keys };
    } catch (err) {
      return refuse(`broker refused: ${(err as Error).message}`);
    }
  }
}
