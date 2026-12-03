/**
 * Perpetual Runtime — signed key rotation (Phase 6.9).
 *
 * A rotation statement moves trust from one key to the next:
 *
 * - the **old** key signs it (authorization — only the current key holder
 *   can hand trust on), and
 * - the **new** key signs it too (proof of possession — nobody can rotate
 *   trust onto a key they do not hold, or onto someone else's key).
 *
 * Verifiers keep their configured key as the trust anchor and follow a chain
 * of statements to the current key ({@link resolveRotatedKey}). Statements
 * are bound to a role, must be strictly newer than the previous link, and a
 * chain may not revisit a key, so an old statement can never roll trust back.
 *
 * Migrating a 6.x Ed25519-only key to a hybrid key is one rotation signed by
 * the old key; verifying it needs legacy keys allowed for that one step
 * (`NETWORK_AI_PQ_LEGACY=allow`), and the new key must be hybrid.
 *
 * @module PerpetualKeyRotation
 */

import { canonicalJson } from '../asi/canonical';
import { algOf, exportPublicKeyPem, isPostQuantumAlg, isSignatureAlg, parsePublicKeyPem, type PublicKeyLike, type SignatureAlg } from '../pq-crypto';
import { keyIdOf, signWith, toSigner, verifyCanonical, type SigningKey } from './signing';

/** What a rotated key is used for; a statement for one role never applies to another. */
export type RotationRole = 'operator' | 'authority' | 'evaluator' | 'log' | 'attestation' | 'pipeline';

const ROLES: readonly RotationRole[] = ['operator', 'authority', 'evaluator', 'log', 'attestation', 'pipeline'];
const KEY_ID = /^[0-9a-f]{16}$/;
/** Longest chain a verifier follows. */
export const MAX_ROTATION_CHAIN = 16;

/** The claims of a rotation. */
export interface KeyRotation {
  v: 'nai-rotation-v1';
  role: RotationRole;
  fromKeyId: string;
  toKeyId: string;
  /** PEM of the new public key (hybrid) */
  toPublicKeyPem: string;
  issuedAt: number;
  reason?: string;
}

/** A rotation signed by the old key and the new key. */
export interface SignedKeyRotation {
  rotation: KeyRotation;
  /** Old key's signature (authorizes the move) */
  alg: SignatureAlg;
  keyId: string;
  signature: string;
  /** New key's signature over the same claims (proof of possession) */
  newKey: { alg: SignatureAlg; keyId: string; signature: string };
}

/**
 * Sign a rotation from `oldKey` to `newKey`. Both must be available to the
 * signer (signers may be HSM-backed `Signer`s). The new key must be hybrid.
 */
export function signKeyRotation(
  input: { role: RotationRole; reason?: string; now?: number },
  oldKey: SigningKey,
  newKey: SigningKey,
): SignedKeyRotation {
  if (!ROLES.includes(input?.role)) throw new TypeError(`role must be one of ${ROLES.join(', ')}`);
  if (input.reason !== undefined && (typeof input.reason !== 'string' || input.reason.length > 256)) throw new TypeError('reason must be at most 256 characters');
  const from = toSigner(oldKey, 'old key');
  const to = toSigner(newKey, 'new key');
  if (!isPostQuantumAlg(algOf(to.publicKey))) throw new TypeError('the new key must be a hybrid post-quantum key');
  if (from.keyId === to.keyId) throw new TypeError('old and new key are the same');
  const rotation: KeyRotation = {
    v: 'nai-rotation-v1',
    role: input.role,
    fromKeyId: from.keyId,
    toKeyId: to.keyId,
    toPublicKeyPem: exportPublicKeyPem(to.publicKey),
    issuedAt: input.now ?? Date.now(),
    ...(input.reason ? { reason: input.reason } : {}),
  };
  const oldSig = signWith(rotation, from, 'old key');
  const newSig = signWith(rotation, to, 'new key');
  return { rotation, alg: oldSig.alg, keyId: oldSig.keyId, signature: oldSig.signature, newKey: newSig };
}

/**
 * Verify one rotation away from `currentKey`. Returns the new key, or the
 * reason the statement is invalid.
 */
export function verifyKeyRotation(
  signedInput: SignedKeyRotation,
  currentKey: PublicKeyLike,
  expected: { role: RotationRole; notBefore?: number; now?: number; maxSkewMs?: number },
): { key: PublicKeyLike; issuedAt: number } | { error: string } {
  let signed: SignedKeyRotation;
  try {
    signed = JSON.parse(JSON.stringify(signedInput)) as SignedKeyRotation;
  } catch {
    return { error: 'malformed rotation' };
  }
  const r = signed?.rotation;
  if (!signed || typeof signed !== 'object' || !r || typeof r !== 'object' || r.v !== 'nai-rotation-v1') return { error: 'malformed rotation' };
  if (r.role !== expected.role) return { error: `rotation is for the ${String(r.role)} role, not ${expected.role}` };
  if (!KEY_ID.test(String(r.fromKeyId)) || !KEY_ID.test(String(r.toKeyId)) || !Number.isFinite(r.issuedAt)) return { error: 'malformed rotation' };
  if (r.reason !== undefined && (typeof r.reason !== 'string' || r.reason.length > 256)) return { error: 'malformed rotation' };
  if (r.fromKeyId !== keyIdOf(currentKey) || signed.keyId !== r.fromKeyId) return { error: 'rotation does not start at the current key' };
  if (!isSignatureAlg(signed.alg) || !verifyCanonical(r, signed.signature, currentKey, signed.alg)) return { error: 'old-key signature invalid' };
  let next: PublicKeyLike;
  try {
    next = parsePublicKeyPem(r.toPublicKeyPem, 'rotation target key');
  } catch (err) {
    return { error: err instanceof Error ? err.message : 'invalid target key' };
  }
  if (!isPostQuantumAlg(algOf(next))) return { error: 'rotation target is not a hybrid post-quantum key' };
  if (keyIdOf(next) !== r.toKeyId || signed.newKey?.keyId !== r.toKeyId) return { error: 'rotation target key id mismatch' };
  if (!verifyCanonical(r, signed.newKey.signature, next, signed.newKey.alg)) return { error: 'new-key proof of possession invalid' };
  if (expected.notBefore !== undefined && r.issuedAt <= expected.notBefore) return { error: 'rotation is not newer than the previous one' };
  if (r.issuedAt > (expected.now ?? Date.now()) + (expected.maxSkewMs ?? 30_000)) return { error: 'rotation issued in the future' };
  return { key: next, issuedAt: r.issuedAt };
}

/**
 * Follow a rotation chain from the trust `anchor`. Throws on any invalid
 * link, a revisited key, or a chain longer than {@link MAX_ROTATION_CHAIN};
 * returns the anchor itself for an empty chain.
 */
export function resolveRotatedKey(anchor: PublicKeyLike, chain: readonly SignedKeyRotation[], role: RotationRole, now: number = Date.now()): { key: PublicKeyLike; issuedAt: number | null } {
  if (!Array.isArray(chain) || chain.length > MAX_ROTATION_CHAIN) throw new TypeError(`rotation chain must be an array of at most ${MAX_ROTATION_CHAIN}`);
  let key = anchor;
  let issuedAt: number | null = null;
  const seen = new Set([keyIdOf(anchor)]);
  for (const [i, link] of chain.entries()) {
    const v = verifyKeyRotation(link, key, { role, notBefore: issuedAt ?? undefined, now });
    if ('error' in v) throw new Error(`rotation ${i + 1}: ${v.error}`);
    const id = keyIdOf(v.key);
    if (seen.has(id)) throw new Error(`rotation ${i + 1}: returns to an earlier key`);
    seen.add(id);
    key = v.key;
    issuedAt = v.issuedAt;
  }
  return { key, issuedAt };
}

/** Canonical bytes a rotation's signatures cover (for external signers). */
export function rotationSigningBytes(rotation: KeyRotation): Buffer {
  return Buffer.from(canonicalJson(rotation), 'utf8');
}
