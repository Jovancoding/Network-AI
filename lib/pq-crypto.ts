/**
 * Post-quantum signatures — hybrid Ed25519 + ML-DSA-65 (NIST FIPS 204).
 *
 * Every Network-AI signature that used Ed25519 alone (leases, policies,
 * checkpoints, receipts, tree heads, approvals, tokens) now signs with a
 * hybrid key: a classical Ed25519 key plus an ML-DSA-65 key. A hybrid
 * signature verifies only if BOTH components verify, so forging one needs
 * Ed25519 (Shor-vulnerable) and ML-DSA-65 (lattice-based) broken at once.
 *
 * Downgrade protection:
 * - Each component signs a domain-separated message, so the Ed25519 half of a
 *   hybrid signature is never a valid legacy Ed25519 signature.
 * - Ed25519-only keys are refused for signing and verifying unless the
 *   operator opts in with `NETWORK_AI_PQ_LEGACY=allow` (or
 *   {@link setPostQuantumPolicy}) during a migration window.
 *
 * ML-DSA comes from `@noble/post-quantum` (pure JS, pinned exactly), loaded on
 * first use so code paths that never sign stay free of it.
 *
 * @module PostQuantumCrypto
 */

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify, type KeyObject } from 'crypto';

/** Classical algorithm id (legacy; refused by default). */
export const ED25519_ALG = 'ed25519' as const;
/** Hybrid algorithm id: both components must verify. */
export const HYBRID_ALG = 'ed25519+ml-dsa-65' as const;
/** Signature algorithms Network-AI understands. */
export type SignatureAlg = typeof ED25519_ALG | typeof HYBRID_ALG;

const DOMAIN = 'nai-hybrid-v1';
const ED_PREFIX = Buffer.from(`${DOMAIN}\0`, 'utf8');
const ML_CONTEXT = new Uint8Array(Buffer.from(DOMAIN, 'utf8'));
const ML_PK_BYTES = 1952;
const ML_SIG_BYTES = 3309;
const ML_SEED_BYTES = 32;
const ED_SIG_BYTES = 64;
/** Byte length of a hybrid signature (Ed25519 ‖ ML-DSA-65). */
export const HYBRID_SIGNATURE_BYTES = ED_SIG_BYTES + ML_SIG_BYTES;

const PEM_ML_PUBLIC = 'NAI ML-DSA-65 PUBLIC KEY';
const PEM_ML_SEED = 'NAI ML-DSA-65 SEED';

interface MlDsa {
  keygen(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(msg: Uint8Array, secretKey: Uint8Array, opts?: { context?: Uint8Array }): Uint8Array;
  verify(sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array, opts?: { context?: Uint8Array }): boolean;
}

let mlDsaImpl: MlDsa | null = null;
function mlDsa65(): MlDsa {
  if (!mlDsaImpl) {
    // Lazy: @noble/post-quantum is ESM; require(esm) needs Node >= 20.19.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const mod = require('@noble/post-quantum/ml-dsa.js') as { ml_dsa65: MlDsa };
    mlDsaImpl = mod.ml_dsa65;
  }
  return mlDsaImpl;
}

// ── Policy ────────────────────────────────────────────────────────────────────

let legacyOverride: boolean | null = null;

/**
 * Allow or refuse Ed25519-only keys. Default: refused, unless the environment
 * sets `NETWORK_AI_PQ_LEGACY=allow`. Pass `null` to fall back to the environment.
 */
export function setPostQuantumPolicy(policy: { allowLegacyEd25519: boolean | null }): void {
  const v = policy?.allowLegacyEd25519;
  if (v !== null && typeof v !== 'boolean') throw new TypeError('allowLegacyEd25519 must be boolean or null');
  legacyOverride = v;
}

/** Whether Ed25519-only keys are currently accepted. */
export function legacyEd25519Allowed(): boolean {
  if (legacyOverride !== null) return legacyOverride;
  return process.env.NETWORK_AI_PQ_LEGACY === 'allow';
}

/** Thrown when an Ed25519-only key is used while legacy keys are refused. */
export class LegacyKeyError extends TypeError {
  constructor(label: string) {
    super(`${label} is an Ed25519-only key, which is not quantum-safe. Generate a hybrid Ed25519+ML-DSA-65 key (e.g. \`network-ai perpetual keygen\`), or set NETWORK_AI_PQ_LEGACY=allow during migration.`);
    this.name = 'LegacyKeyError';
  }
}

// ── Keys ──────────────────────────────────────────────────────────────────────

/** Public half of a hybrid key. Safe to share. */
export class HybridPublicKey {
  readonly kind = 'nai-hybrid-public' as const;
  readonly type = 'public' as const;
  readonly ed25519: KeyObject;
  readonly mlDsa65: Uint8Array;

  constructor(ed25519: KeyObject, mlDsa65: Uint8Array) {
    if (!ed25519 || ed25519.asymmetricKeyType !== 'ed25519' || ed25519.type !== 'public') throw new TypeError('hybrid key: ed25519 must be an Ed25519 public KeyObject');
    if (!(mlDsa65 instanceof Uint8Array) || mlDsa65.length !== ML_PK_BYTES) throw new TypeError('hybrid key: ML-DSA-65 public key must be 1952 bytes');
    this.ed25519 = ed25519;
    this.mlDsa65 = Uint8Array.from(mlDsa65);
    Object.freeze(this);
  }

  /** Whether `other` is the same hybrid public key. */
  equals(other: unknown): boolean {
    return isHybridPublicKey(other) && keyIdOf(other) === keyIdOf(this);
  }

  toJSON(): { kind: string; keyId: string } {
    return { kind: this.kind, keyId: keyIdOf(this) };
  }
}

const SEEDS = new WeakMap<HybridPrivateKey, { seed: Buffer; secretKey: Uint8Array }>();

/**
 * Private half of a hybrid key. The ML-DSA seed is held outside the object
 * (it never appears in JSON or enumerable fields); export it only with
 * {@link exportPrivateKeyPem}.
 */
export class HybridPrivateKey {
  readonly kind = 'nai-hybrid-private' as const;
  readonly type = 'private' as const;
  readonly ed25519: KeyObject;
  readonly publicKey: HybridPublicKey;

  constructor(ed25519: KeyObject, mlDsa65Seed: Uint8Array) {
    if (!ed25519 || ed25519.asymmetricKeyType !== 'ed25519' || ed25519.type !== 'private') throw new TypeError('hybrid key: ed25519 must be an Ed25519 private KeyObject');
    if (!(mlDsa65Seed instanceof Uint8Array) || mlDsa65Seed.length !== ML_SEED_BYTES) throw new TypeError('hybrid key: ML-DSA-65 seed must be 32 bytes');
    const seed = Buffer.from(mlDsa65Seed);
    const { publicKey, secretKey } = mlDsa65().keygen(new Uint8Array(seed));
    this.ed25519 = ed25519;
    this.publicKey = new HybridPublicKey(createPublicKey(ed25519), publicKey);
    SEEDS.set(this, { seed, secretKey });
    Object.freeze(this);
  }

  toJSON(): { kind: string; keyId: string } {
    return { kind: this.kind, keyId: keyIdOf(this.publicKey) };
  }
}

/** Any public key Network-AI verifies with. */
export type PublicKeyLike = KeyObject | HybridPublicKey;
/** Any private key Network-AI signs with. */
export type PrivateKeyLike = KeyObject | HybridPrivateKey;

/** A hybrid key pair with its key id. Keep `privateKey` outside every agent environment. */
export interface HybridKeyPair {
  publicKey: HybridPublicKey;
  privateKey: HybridPrivateKey;
  keyId: string;
}

/** Generate a fresh hybrid Ed25519 + ML-DSA-65 key pair. */
export function generateHybridKeyPair(): HybridKeyPair {
  const { privateKey: ed } = generateKeyPairSync('ed25519');
  const privateKey = new HybridPrivateKey(ed, randomBytes(ML_SEED_BYTES));
  return { publicKey: privateKey.publicKey, privateKey, keyId: keyIdOf(privateKey.publicKey) };
}

/** Whether `key` is a hybrid public key. */
export function isHybridPublicKey(key: unknown): key is HybridPublicKey {
  return key instanceof HybridPublicKey;
}

/** Whether `key` is a hybrid private key. */
export function isHybridPrivateKey(key: unknown): key is HybridPrivateKey {
  return key instanceof HybridPrivateKey && SEEDS.has(key);
}

function isEd25519(key: unknown, type: 'public' | 'private'): key is KeyObject {
  return !!key && typeof key === 'object' && (key as KeyObject).asymmetricKeyType === 'ed25519' && (key as KeyObject).type === type;
}

/** Algorithm a key signs with. */
export function algOf(key: PublicKeyLike | PrivateKeyLike): SignatureAlg {
  return isHybridPublicKey(key) || isHybridPrivateKey(key) ? HYBRID_ALG : ED25519_ALG;
}

/** Public key of a private key (or the key itself if already public). */
export function publicKeyOf(key: PublicKeyLike | PrivateKeyLike): PublicKeyLike {
  if (isHybridPrivateKey(key)) return key.publicKey;
  if (isHybridPublicKey(key)) return key;
  return (key as KeyObject).type === 'private' ? createPublicKey(key as KeyObject) : (key as KeyObject);
}

/**
 * Stable key id (16 hex chars). Ed25519: SHA-256 of the SPKI DER (unchanged
 * from earlier releases). Hybrid: SHA-256 over a domain tag, the Ed25519 SPKI
 * DER, and the ML-DSA-65 public key.
 */
export function keyIdOf(key: PublicKeyLike | PrivateKeyLike): string {
  const pub = publicKeyOf(key);
  if (isHybridPublicKey(pub)) {
    return createHash('sha256')
      .update(ED_PREFIX)
      .update(pub.ed25519.export({ type: 'spki', format: 'der' }))
      .update(pub.mlDsa65)
      .digest('hex')
      .slice(0, 16);
  }
  return createHash('sha256').update(pub.export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16);
}

/**
 * Throw unless `key` is a usable key of `type`: hybrid always; Ed25519 only
 * while legacy keys are allowed.
 */
export function ensureSigningKey(key: unknown, type: 'public' | 'private', label: string): asserts key is PublicKeyLike | PrivateKeyLike {
  if (type === 'public' ? isHybridPublicKey(key) : isHybridPrivateKey(key)) return;
  if (isEd25519(key, type)) {
    if (!legacyEd25519Allowed()) throw new LegacyKeyError(label);
    return;
  }
  throw new TypeError(`${label} must be a hybrid Ed25519+ML-DSA-65 ${type} key`);
}

// ── Sign / verify ─────────────────────────────────────────────────────────────

/** Signature byte length for `alg`. */
export function signatureBytes(alg: SignatureAlg): number {
  return alg === HYBRID_ALG ? HYBRID_SIGNATURE_BYTES : ED_SIG_BYTES;
}

/** Whether `alg` is a known signature algorithm. */
export function isSignatureAlg(alg: unknown): alg is SignatureAlg {
  return alg === HYBRID_ALG || alg === ED25519_ALG;
}

/** Sign raw bytes. Hybrid output is `Ed25519 sig ‖ ML-DSA-65 sig`. */
export function signBytes(data: Buffer, key: PrivateKeyLike, label = 'privateKey'): Buffer {
  ensureSigningKey(key, 'private', label);
  if (isHybridPrivateKey(key)) {
    const ed = sign(null, Buffer.concat([ED_PREFIX, data]), key.ed25519);
    const secret = SEEDS.get(key)!.secretKey;
    const ml = mlDsa65().sign(new Uint8Array(data), secret, { context: ML_CONTEXT });
    return Buffer.concat([ed, Buffer.from(ml)]);
  }
  return sign(null, data, key as KeyObject);
}

/**
 * Verify raw bytes. A hybrid key accepts only a hybrid signature with both
 * components valid; an Ed25519 key is accepted only while legacy is allowed.
 * Never throws on bad input — returns `false`.
 */
export function verifyBytes(data: Buffer, signature: Buffer, key: PublicKeyLike): boolean {
  try {
    if (!Buffer.isBuffer(signature)) return false;
    if (isHybridPublicKey(key)) {
      if (signature.length !== HYBRID_SIGNATURE_BYTES) return false;
      const edOk = verify(null, Buffer.concat([ED_PREFIX, data]), key.ed25519, signature.subarray(0, ED_SIG_BYTES));
      const mlOk = mlDsa65().verify(new Uint8Array(signature.subarray(ED_SIG_BYTES)), new Uint8Array(data), key.mlDsa65, { context: ML_CONTEXT });
      return edOk && mlOk;
    }
    if (!isEd25519(key, 'public') || !legacyEd25519Allowed()) return false;
    if (signature.length !== ED_SIG_BYTES) return false;
    return verify(null, data, key, signature);
  } catch {
    return false;
  }
}

/** Verify a hex signature that claims algorithm `alg` (must match the key). */
export function verifyHex(data: Buffer, signatureHex: unknown, key: PublicKeyLike, alg: unknown = algOf(key)): boolean {
  if (!isSignatureAlg(alg) || alg !== algOf(key) || typeof signatureHex !== 'string') return false;
  if (signatureHex.length !== signatureBytes(alg) * 2 || !/^[0-9a-f]+$/i.test(signatureHex)) return false;
  return verifyBytes(data, Buffer.from(signatureHex, 'hex'), key);
}

// ── PEM ───────────────────────────────────────────────────────────────────────

function pemBlock(label: string, der: Buffer): string {
  const b64 = der.toString('base64').match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${b64.join('\n')}\n-----END ${label}-----\n`;
}

const PEM_LABEL = /^[A-Z0-9 -]{1,40}$/;
const B64_LINE = /^[A-Za-z0-9+/=]{1,76}$/;
/** Strict line-based PEM parser: only labelled blocks of base64 lines; anything else is rejected. */
function pemBlocks(pem: string): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  let label: string | null = null;
  let body: string[] = [];
  for (const raw of pem.split('\n')) {
    const line = raw.trim();
    if (line === '') continue;
    if (label === null) {
      if (!line.startsWith('-----BEGIN ') || !line.endsWith('-----')) throw new TypeError('malformed PEM');
      label = line.slice(11, -5);
      if (!PEM_LABEL.test(label) || out.has(label)) throw new TypeError('malformed PEM');
      body = [];
    } else if (line === `-----END ${label}-----`) {
      out.set(label, Buffer.from(body.join(''), 'base64'));
      label = null;
    } else {
      if (!B64_LINE.test(line) || body.length > 256) throw new TypeError('malformed PEM');
      body.push(line);
    }
  }
  if (label !== null || out.size === 0) throw new TypeError('malformed PEM');
  return out;
}

/** PEM for a public key. Hybrid keys emit an Ed25519 SPKI block plus an ML-DSA-65 block. */
export function exportPublicKeyPem(key: PublicKeyLike | PrivateKeyLike): string {
  const pub = publicKeyOf(key);
  if (isHybridPublicKey(pub)) {
    return pemBlock('PUBLIC KEY', pub.ed25519.export({ type: 'spki', format: 'der' })) + pemBlock(PEM_ML_PUBLIC, Buffer.from(pub.mlDsa65));
  }
  return pub.export({ type: 'spki', format: 'pem' }).toString();
}

/** PEM for a private key. Hybrid keys emit an Ed25519 PKCS#8 block plus the ML-DSA-65 seed. */
export function exportPrivateKeyPem(key: PrivateKeyLike): string {
  if (isHybridPrivateKey(key)) {
    return pemBlock('PRIVATE KEY', key.ed25519.export({ type: 'pkcs8', format: 'der' })) + pemBlock(PEM_ML_SEED, SEEDS.get(key)!.seed);
  }
  return (key as KeyObject).export({ type: 'pkcs8', format: 'pem' }).toString();
}

/**
 * Parse a public key PEM. Returns a hybrid key when the ML-DSA-65 block is
 * present; a bare Ed25519 key is returned only while legacy is allowed.
 */
export function parsePublicKeyPem(pem: string, label = 'public key'): PublicKeyLike {
  if (typeof pem !== 'string' || pem.length > 16_384) throw new TypeError(`${label} is not a PEM string`);
  const blocks = pemBlocks(pem);
  const spki = blocks.get('PUBLIC KEY');
  if (!spki || [...blocks.keys()].some((k) => k !== 'PUBLIC KEY' && k !== PEM_ML_PUBLIC)) throw new TypeError(`${label} is not a recognised public key PEM`);
  const ed = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  if (ed.asymmetricKeyType !== 'ed25519') throw new TypeError(`${label} is not an Ed25519 / hybrid public key`);
  const ml = blocks.get(PEM_ML_PUBLIC);
  const key: PublicKeyLike = ml ? new HybridPublicKey(ed, new Uint8Array(ml)) : ed;
  ensureSigningKey(key, 'public', label);
  return key;
}

/** Parse a private key PEM (hybrid, or Ed25519 while legacy is allowed). */
export function parsePrivateKeyPem(pem: string, label = 'private key'): PrivateKeyLike {
  if (typeof pem !== 'string' || pem.length > 16_384) throw new TypeError(`${label} is not a PEM string`);
  const blocks = pemBlocks(pem);
  const pkcs8 = blocks.get('PRIVATE KEY');
  if (!pkcs8 || [...blocks.keys()].some((k) => k !== 'PRIVATE KEY' && k !== PEM_ML_SEED)) throw new TypeError(`${label} is not a recognised private key PEM`);
  const ed = createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
  if (ed.asymmetricKeyType !== 'ed25519') throw new TypeError(`${label} is not an Ed25519 / hybrid private key`);
  const seed = blocks.get(PEM_ML_SEED);
  const key: PrivateKeyLike = seed ? new HybridPrivateKey(ed, new Uint8Array(seed)) : ed;
  ensureSigningKey(key, 'private', label);
  return key;
}

/** Summary used by posture checks and `perpetual doctor`. */
export function postQuantumStatus(): { alg: SignatureAlg; legacyEd25519Allowed: boolean; mlDsaAvailable: boolean } {
  let mlDsaAvailable = true;
  try {
    mlDsa65();
  } catch {
    mlDsaAvailable = false;
  }
  return { alg: HYBRID_ALG, legacyEd25519Allowed: legacyEd25519Allowed(), mlDsaAvailable };
}
