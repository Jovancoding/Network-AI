/**
 * Hardened deployment profile for the Legacy Software Shield.
 *
 * `perpetual doctor --profile legacy-shield` checks that a deployment uses the
 * settings of `profiles/legacy-shield.env.example`. A setting that was not
 * given to the check counts as failed: "not checked" never looks like "ok".
 *
 * @module PerpetualProfile
 */

import { parseStrictMode } from '../asi/config';
import type { ConsensusPolicy } from '../asi/types';
import type { PublicKeyLike } from '../pq-crypto';
import { verifySignedPolicy } from './signing';
import type { SignedPolicy } from './types';

/** Identifier of a profile check. */
export type ProfileCheckId =
  | 'profile-strict-mode'
  | 'profile-legacy-keys'
  | 'profile-durability'
  | 'profile-policy'
  | 'profile-checkpoint'
  | 'profile-tripwire'
  | 'profile-quorum'
  | 'profile-consensus';

/** One profile check. Every failed one fails the profile. */
export interface ProfileCheck {
  id: ProfileCheckId;
  ok: boolean;
  severity: 'fail';
  detail: string;
}

/** What {@link checkLegacyShieldProfile} looks at. */
export interface ProfileInput {
  /** Which process runs on this host */
  role: 'authority' | 'proxy' | 'sentry' | 'agent' | 'supervisor';
  /** Signatures this process requires on a lease (`--authority-threshold`). Only an authority takes it from the policy, so it must be given for a proxy, supervisor, or agent. */
  authorityThreshold?: number;
  /** Environment of the process (default: `process.env`) */
  env?: Readonly<Record<string, string | undefined>>;
  /** The operator-signed renewal policy the authorities use */
  policy?: SignedPolicy;
  operatorPublicKey?: PublicKeyLike;
  /** The consensus policy your code passes to `tightenAsiConfig` or `ConsensusEngine` */
  consensus?: ConsensusPolicy;
}

/** Check a deployment against the `legacy-shield` profile. Never throws. */
export function checkLegacyShieldProfile(input: ProfileInput): ProfileCheck[] {
  const checks: ProfileCheck[] = [];
  const add = (id: ProfileCheckId, ok: boolean, detail: string) => checks.push({ id, ok, severity: 'fail', detail });
  const env = input.env ?? process.env;

  const mode = parseStrictMode(env['ASI_STRICT_MODE']);
  add('profile-strict-mode', mode === 'enforce', mode === 'enforce' ? 'ASI_STRICT_MODE=enforce (includes forward secrecy between agents)' : `ASI_STRICT_MODE is ${mode}; set it to enforce`);

  const legacy = (env['NETWORK_AI_PQ_LEGACY'] ?? '').trim();
  add('profile-legacy-keys', legacy === '', legacy === '' ? 'NETWORK_AI_PQ_LEGACY is unset' : 'NETWORK_AI_PQ_LEGACY is set; unset it and use hybrid keys');

  const weak = [env['NETWORK_AI_FSYNC'] === '0' ? 'NETWORK_AI_FSYNC=0' : '', env['NETWORK_AI_MINIMAL'] === '1' ? 'NETWORK_AI_MINIMAL=1' : ''].filter(Boolean);
  add('profile-durability', weak.length === 0, weak.length === 0 ? 'commits are flushed to disk' : `${weak.join(', ')} turns off durable commits; unset it`);

  const problem = policyProblem(input);
  add('profile-policy', problem === null, problem ?? `policy ${input.policy!.policy.policyId} is signed by the operator key`);
  // The content of a policy that nobody signed says nothing about the deployment.
  const policy = problem === null ? input.policy!.policy : undefined;
  const every = policy?.humanCheckpointEveryMs;
  add('profile-checkpoint', every !== undefined, every !== undefined ? `a person confirms at least every ${Math.round(every / 60_000)} min` : 'no verified humanCheckpointEveryMs in the policy');
  add('profile-tripwire', policy?.stopWhen.tripwire === true, policy?.stopWhen.tripwire === true ? 'a decoy credential stops every run' : 'no verified stopWhen.tripwire: true in the policy');
  const q = quorumProblem(policy?.authorityQuorum?.threshold ?? 0, input);
  add('profile-quorum', q === null, q ?? `leases need ${policy!.authorityQuorum!.threshold} authorities`);

  const c = consensusProblem(input.consensus);
  add('profile-consensus', c === null, c ?? `approvals from ${input.consensus!.minApprovingFamilies} model families, each with the same weight`);
  return checks;
}

function policyProblem(input: ProfileInput): string | null {
  if (!input.policy) return 'no signed policy given (--policy)';
  if (!input.operatorPublicKey) return 'no operator public key to check the policy with (--operator-pub)';
  try {
    return verifySignedPolicy(input.policy, input.operatorPublicKey);
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
}

function quorumProblem(k: number, input: ProfileInput): string | null {
  if (k < 2) return 'no verified authorityQuorum with threshold 2 or more in the policy';
  const own = input.authorityThreshold;
  // A sentry does not accept leases, and an authority reads the policy itself.
  if (own === undefined) return input.role === 'authority' || input.role === 'sentry' ? null : `the ${input.role} does not read the threshold from the policy; ${input.role === 'agent' ? 'set authorityThreshold of its LeaseGuard' : 'start it with --authority-threshold'}, and give this check the same value (at least ${k})`;
  return Number.isInteger(own) && own >= k ? null : `this process accepts leases with ${own} signature(s), and the policy requires ${k}`;
}

const CONSENSUS_KEYS: ReadonlySet<string> = new Set<keyof ConsensusPolicy>(['protocol', 'maxFaulty', 'minEvaluators', 'minModelFamilies', 'minApprovingFamilies', 'familyBalanced', 'agreementThreshold', 'outlierFactor', 'minOutlierDistance']);

function consensusProblem(p: ConsensusPolicy | undefined): string | null {
  if (!p || typeof p !== 'object') return 'no consensus policy given (--consensus)';
  const problems: string[] = [];
  if (p.protocol !== 'geometric-median' && p.protocol !== 'cp-wbft') problems.push('protocol must be geometric-median or cp-wbft');
  if (!Number.isInteger(p.maxFaulty) || p.maxFaulty < 0) problems.push('maxFaulty must be a non-negative integer');
  if (!Number.isInteger(p.minApprovingFamilies) || p.minApprovingFamilies! < 2) problems.push('minApprovingFamilies must be 2 or more');
  if (p.familyBalanced !== true) problems.push('familyBalanced must be true');
  // The engine compares with these as they are, so a wrong one can switch its rule off.
  const optional = (name: 'agreementThreshold' | 'minEvaluators' | 'minModelFamilies' | 'outlierFactor' | 'minOutlierDistance', ok: (n: number) => boolean, want: string): void => {
    const n: unknown = p[name];
    if (n !== undefined && !(typeof n === 'number' && Number.isFinite(n) && ok(n))) problems.push(`${name} must be ${want}`);
  };
  optional('agreementThreshold', (n) => n >= 2 / 3 && n <= 1, 'between 2/3 and 1');
  optional('minEvaluators', (n) => Number.isInteger(n) && n >= 0, 'a non-negative integer');
  optional('minModelFamilies', (n) => Number.isInteger(n) && n >= 1, 'a positive integer');
  optional('outlierFactor', (n) => n > 0, 'a positive number');
  optional('minOutlierDistance', (n) => n >= 0, 'a non-negative number');
  const unknown = Object.keys(p).filter((k) => !CONSENSUS_KEYS.has(k));
  if (unknown.length > 0) problems.push(`unknown setting: ${unknown.slice(0, 5).join(', ')}`);
  return problems.length === 0 ? null : problems.join('; ');
}
