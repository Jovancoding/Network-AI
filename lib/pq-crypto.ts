/**
 * Post-quantum signatures — hybrid Ed25519 + ML-DSA-65 (NIST FIPS 204), or
 * Ed25519 + SLH-DSA-SHA2-128s (FIPS 205) for long-lived keys.
 *
 * Every Network-AI signature that used Ed25519 alone (leases, policies,
 * checkpoints, receipts, tree heads, approvals, tokens) now signs with a
 * hybrid key: a classical Ed25519 key plus a post-quantum key. A hybrid
 * signature verifies only if BOTH components verify, so forging one needs
 * Ed25519 (Shor-vulnerable) and the post-quantum scheme broken at once.
 *
 * Downgrade protection:
 * - Each component signs a domain-separated message bound to its scheme, so
 *   the Ed25519 half of a hybrid signature is never a valid legacy Ed25519
 *   signature and halves cannot move between schemes.
 * - Ed25519-only keys are refused for signing and verifying unless the
 *   operator opts in with `NETWORK_AI_PQ_LEGACY=allow` (or
 *   {@link setPostQuantumPolicy}) during a migration window. Each process
 *   warns once when a legacy key is used, and `ASI_STRICT_MODE=enforce`
 *   refuses legacy keys whatever the setting.
 *
 * The post-quantum halves come from `@noble/post-quantum` (pure JS, pinned
 * exactly), loaded on first use so code paths that never sign stay free of it.
 *
 * @module PostQuantumCrypto
 */

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify, type KeyObject } from 'crypto';
import { asiViolation, getAsiConfig, isAsiActive, isAsiEnforcing } from './asi/config';

/** Classical algorithm id (legacy; refused by default). */
export const ED25519_ALG = 'ed25519' as const;
/** Hybrid algorithm id: Ed25519 + ML-DSA-65 (default; both components must verify). */
export const HYBRID_ALG = 'ed25519+ml-dsa-65' as const;
/**
 * Hybrid algorithm id: Ed25519 + SLH-DSA-SHA2-128s (FIPS 205, hash-based).
 * Most conservative assumptions; ~1.5 s to sign, so meant for rarely-used,
 * long-lived keys such as the operator key.
 */
export const HYBRID_SLH_ALG = 'ed25519+slh-dsa-sha2-128s' as const;
/** Signature algorithms Network-AI understands. */
export type SignatureAlg = typeof ED25519_ALG | typeof HYBRID_ALG | typeof HYBRID_SLH_ALG;
/** Post-quantum half of a hybrid key. */
export type PqScheme = 'ml-dsa-65' | 'slh-dsa-sha2-128s';

const ED_SIG_BYTES = 64;

interface PqImpl {
  keygen(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(msg: Uint8Array, secretKey: Uint8Array, opts?: { context?: Uint8Array }): Uint8Array;
  verify(sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array, opts?: { context?: Uint8Array }): boolean;
}

interface SchemeSpec {
  scheme: PqScheme;
  alg: typeof HYBRID_ALG | typeof HYBRID_SLH_ALG;
  label: string;
  /** Ed25519 half signs `edPrefix ‖ msg`; the PQ half uses `context` — both bind the scheme */
  edPrefix: Buffer;
  context: Uint8Array;
  pkBytes: number;
  sigBytes: number;
  seedBytes: number;
  pemPublic: string;
  pemSeed: string;
  load: () => PqImpl;
}

const impls = new Map<PqScheme, PqImpl>();
function lazy(scheme: PqScheme, mod: string, exportName: string): () => PqImpl {
  return () => {
    let impl = impls.get(scheme);
    if (!impl) {
      // Lazy: @noble/post-quantum is ESM; require(esm) needs Node >= 20.19.
      // eslint-disable-next-line @typescript-eslint/no-require-imports
      impl = (require(mod) as Record<string, PqImpl>)[exportName];
      impls.set(scheme, impl);
    }
    return impl;
  };
}

function spec(scheme: PqScheme, alg: SchemeSpec['alg'], label: string, domain: string, sizes: { pk: number; sig: number; seed: number }, load: () => PqImpl): SchemeSpec {
  return {
    scheme, alg, label, load,
    edPrefix: Buffer.from(`${domain}\0`, 'utf8'),
    context: new Uint8Array(Buffer.from(domain, 'utf8')),
    pkBytes: sizes.pk, sigBytes: sizes.sig, seedBytes: sizes.seed,
    pemPublic: `NAI ${label} PUBLIC KEY`,
    pemSeed: `NAI ${label} SEED`,
  };
}

const SCHEMES: Readonly<Record<PqScheme, SchemeSpec>> = {
  // Domain "nai-hybrid-v1" is the 7.0.0 wire format; do not change.
  'ml-dsa-65': spec('ml-dsa-65', HYBRID_ALG, 'ML-DSA-65', 'nai-hybrid-v1', { pk: 1952, sig: 3309, seed: 32 }, lazy('ml-dsa-65', '@noble/post-quantum/ml-dsa.js', 'ml_dsa65')),
  'slh-dsa-sha2-128s': spec('slh-dsa-sha2-128s', HYBRID_SLH_ALG, 'SLH-DSA-SHA2-128S', 'nai-hybrid-slh-sha2-128s-v1', { pk: 32, sig: 7856, seed: 48 }, lazy('slh-dsa-sha2-128s', '@noble/post-quantum/slh-dsa.js', 'slh_dsa_sha2_128s')),
};
const SCHEME_BY_ALG = new Map<string, SchemeSpec>(Object.values(SCHEMES).map((s) => [s.alg, s]));

/** Byte length of a default hybrid signature (Ed25519 ‖ ML-DSA-65). */
export const HYBRID_SIGNATURE_BYTES = ED_SIG_BYTES + SCHEMES['ml-dsa-65'].sigBytes;

function schemeSpec(scheme: unknown): SchemeSpec {
  const s = typeof scheme === 'string' ? (SCHEMES as Record<string, SchemeSpec | undefined>)[scheme] : undefined;
  if (!s) throw new TypeError(`unknown post-quantum scheme "${String(scheme)}" (expected ${Object.keys(SCHEMES).join(' or ')})`);
  return s;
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

/**
 * Whether Ed25519-only keys are currently accepted. Always `false` under
 * `ASI_STRICT_MODE=enforce`, whatever the legacy setting says.
 */
export function legacyEd25519Allowed(): boolean {
  const allowed = legacyOverride !== null ? legacyOverride : process.env.NETWORK_AI_PQ_LEGACY === 'allow';
  return allowed && !isAsiEnforcing();
}

/** Whether an environment sets the legacy switch at all (for checks of a deployment). */
export function legacySwitchSet(env: Readonly<Record<string, string | undefined>>): boolean {
  return (env['NETWORK_AI_PQ_LEGACY'] ?? '').trim() !== '';
}

let legacyWarned = false;

/**
 * Gate one use of an Ed25519-only key. When it is accepted, warn once per
 * process and report the use to ASI strict mode (a `would-deny` event in audit mode).
 */
function admitLegacyKey(label: string): boolean {
  if (!legacyEd25519Allowed()) return false;
  const asi = getAsiConfig();
  if (isAsiActive(asi)) asiViolation(asi, { kind: 'crypto', reason: 'Ed25519-only key used (not quantum-safe)', details: { label } });
  if (!legacyWarned) {
    legacyWarned = true;
    process.emitWarning(
      `${label} is an Ed25519-only key, accepted only because legacy keys are allowed (NETWORK_AI_PQ_LEGACY=allow). It is not quantum-safe: regenerate hybrid keys and turn legacy mode off.`,
      { code: 'NAI_PQ_LEGACY' },
    );
  }
  return true;
}

/** Thrown when an Ed25519-only key is used while legacy keys are refused. */
export class LegacyKeyError extends TypeError {
  constructor(label: string) {
    super(`${label} is an Ed25519-only key, which is not quantum-safe. Generate a hybrid Ed25519+ML-DSA-65 key (e.g. \`network-ai perpetual keygen\`), or set NETWORK_AI_PQ_LEGACY=allow during migration (never honoured under ASI_STRICT_MODE=enforce).`);
    this.name = 'LegacyKeyError';
  }
}

// ── Keys ──────────────────────────────────────────────────────────────────────

/** Public half of a hybrid key. Safe to share. */
export class HybridPublicKey {
  readonly kind = 'nai-hybrid-public' as const;
  readonly type = 'public' as const;
  readonly ed25519: KeyObject;
  /** Post-quantum scheme of the second half */
  readonly scheme: PqScheme;
  /** Post-quantum public key bytes */
  readonly pq: Uint8Array;

  constructor(ed25519: KeyObject, pqPublicKey: Uint8Array, scheme: PqScheme = 'ml-dsa-65') {
    const s = schemeSpec(scheme);
    if (!ed25519 || ed25519.asymmetricKeyType !== 'ed25519' || ed25519.type !== 'public') throw new TypeError('hybrid key: ed25519 must be an Ed25519 public KeyObject');
    if (!(pqPublicKey instanceof Uint8Array) || pqPublicKey.length !== s.pkBytes) throw new TypeError(`hybrid key: ${s.label} public key must be ${s.pkBytes} bytes`);
    this.ed25519 = ed25519;
    this.scheme = s.scheme;
    this.pq = Uint8Array.from(pqPublicKey);
    Object.freeze(this);
  }

  /** ML-DSA-65 public key bytes (ML-DSA keys only). */
  get mlDsa65(): Uint8Array {
    if (this.scheme !== 'ml-dsa-65') throw new TypeError('not an ML-DSA-65 hybrid key');
    return this.pq;
  }

  /** Whether `other` is the same hybrid public key. */
  equals(other: unknown): boolean {
    return isHybridPublicKey(other) && keyIdOf(other) === keyIdOf(this);
  }

  toJSON(): { kind: string; alg: SignatureAlg; keyId: string } {
    return { kind: this.kind, alg: algOf(this), keyId: keyIdOf(this) };
  }
}

const SEEDS = new WeakMap<HybridPrivateKey, { seed: Buffer; secretKey: Uint8Array }>();

/**
 * Private half of a hybrid key. The post-quantum seed is held outside the
 * object (it never appears in JSON or enumerable fields); export it only with
 * {@link exportPrivateKeyPem}.
 */
export class HybridPrivateKey {
  readonly kind = 'nai-hybrid-private' as const;
  readonly type = 'private' as const;
  readonly ed25519: KeyObject;
  readonly publicKey: HybridPublicKey;

  constructor(ed25519: KeyObject, pqSeed: Uint8Array, scheme: PqScheme = 'ml-dsa-65') {
    const s = schemeSpec(scheme);
    if (!ed25519 || ed25519.asymmetricKeyType !== 'ed25519' || ed25519.type !== 'private') throw new TypeError('hybrid key: ed25519 must be an Ed25519 private KeyObject');
    if (!(pqSeed instanceof Uint8Array) || pqSeed.length !== s.seedBytes) throw new TypeError(`hybrid key: ${s.label} seed must be ${s.seedBytes} bytes`);
    const seed = Buffer.from(pqSeed);
    const { publicKey, secretKey } = s.load().keygen(new Uint8Array(seed));
    this.ed25519 = ed25519;
    this.publicKey = new HybridPublicKey(createPublicKey(ed25519), publicKey, s.scheme);
    SEEDS.set(this, { seed, secretKey });
    Object.freeze(this);
  }

  /** Post-quantum scheme of the second half */
  get scheme(): PqScheme {
    return this.publicKey.scheme;
  }

  toJSON(): { kind: string; alg: SignatureAlg; keyId: string } {
    return { kind: this.kind, alg: algOf(this.publicKey), keyId: keyIdOf(this.publicKey) };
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

/**
 * Generate a fresh hybrid key pair: Ed25519 + ML-DSA-65 by default, or
 * Ed25519 + SLH-DSA-SHA2-128s for long-lived keys that sign rarely.
 */
export function generateHybridKeyPair(scheme: PqScheme = 'ml-dsa-65'): HybridKeyPair {
  const s = schemeSpec(scheme);
  const { privateKey: ed } = generateKeyPairSync('ed25519');
  const privateKey = new HybridPrivateKey(ed, randomBytes(s.seedBytes), s.scheme);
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
  if (isHybridPublicKey(key)) return SCHEMES[key.scheme].alg;
  if (isHybridPrivateKey(key)) return SCHEMES[key.publicKey.scheme].alg;
  return ED25519_ALG;
}

/** Whether `alg` is a hybrid (quantum-safe) algorithm. */
export function isPostQuantumAlg(alg: unknown): alg is typeof HYBRID_ALG | typeof HYBRID_SLH_ALG {
  return typeof alg === 'string' && SCHEME_BY_ALG.has(alg);
}

/** Public key of a private key (or the key itself if already public). */
export function publicKeyOf(key: PublicKeyLike | PrivateKeyLike): PublicKeyLike {
  if (isHybridPrivateKey(key)) return key.publicKey;
  if (isHybridPublicKey(key)) return key;
  return (key as KeyObject).type === 'private' ? createPublicKey(key as KeyObject) : (key as KeyObject);
}

/**
 * Stable key id (16 hex chars). Ed25519: SHA-256 of the SPKI DER (unchanged
 * from earlier releases). Hybrid: SHA-256 over the scheme's domain tag, the
 * Ed25519 SPKI DER, and the post-quantum public key.
 */
export function keyIdOf(key: PublicKeyLike | PrivateKeyLike): string {
  const pub = publicKeyOf(key);
  if (isHybridPublicKey(pub)) {
    return createHash('sha256')
      .update(SCHEMES[pub.scheme].edPrefix)
      .update(pub.ed25519.export({ type: 'spki', format: 'der' }))
      .update(pub.pq)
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
    if (!admitLegacyKey(label)) throw new LegacyKeyError(label);
    return;
  }
  throw new TypeError(`${label} must be a hybrid post-quantum (Ed25519 + ML-DSA-65 or SLH-DSA) ${type} key`);
}

// ── Sign / verify ─────────────────────────────────────────────────────────────

/** Signature byte length for `alg`. */
export function signatureBytes(alg: SignatureAlg): number {
  const s = SCHEME_BY_ALG.get(alg);
  return s ? ED_SIG_BYTES + s.sigBytes : ED_SIG_BYTES;
}

/** Whether `alg` is a known signature algorithm. */
export function isSignatureAlg(alg: unknown): alg is SignatureAlg {
  return alg === ED25519_ALG || isPostQuantumAlg(alg);
}

/** Sign raw bytes. Hybrid output is `Ed25519 sig ‖ post-quantum sig`. */
export function signBytes(data: Buffer, key: PrivateKeyLike, label = 'privateKey'): Buffer {
  ensureSigningKey(key, 'private', label);
  if (isHybridPrivateKey(key)) {
    const s = SCHEMES[key.publicKey.scheme];
    const ed = sign(null, Buffer.concat([s.edPrefix, data]), key.ed25519);
    const pq = s.load().sign(new Uint8Array(data), SEEDS.get(key)!.secretKey, { context: s.context });
    return Buffer.concat([ed, Buffer.from(pq)]);
  }
  return sign(null, data, key as KeyObject);
}

/**
 * Verify raw bytes. A hybrid key accepts only a hybrid signature of its own
 * scheme with both components valid; an Ed25519 key is accepted only while
 * legacy is allowed. Never throws on bad input — returns `false`.
 */
export function verifyBytes(data: Buffer, signature: Buffer, key: PublicKeyLike): boolean {
  try {
    if (!Buffer.isBuffer(signature)) return false;
    if (isHybridPublicKey(key)) {
      const s = SCHEMES[key.scheme];
      if (signature.length !== ED_SIG_BYTES + s.sigBytes) return false;
      const edOk = verify(null, Buffer.concat([s.edPrefix, data]), key.ed25519, signature.subarray(0, ED_SIG_BYTES));
      const pqOk = s.load().verify(new Uint8Array(signature.subarray(ED_SIG_BYTES)), new Uint8Array(data), key.pq, { context: s.context });
      return edOk && pqOk;
    }
    if (!isEd25519(key, 'public') || !admitLegacyKey('verification key')) return false;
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

/** PEM for a public key. Hybrid keys emit an Ed25519 SPKI block plus a post-quantum public key block. */
export function exportPublicKeyPem(key: PublicKeyLike | PrivateKeyLike): string {
  const pub = publicKeyOf(key);
  if (isHybridPublicKey(pub)) {
    return pemBlock('PUBLIC KEY', pub.ed25519.export({ type: 'spki', format: 'der' })) + pemBlock(SCHEMES[pub.scheme].pemPublic, Buffer.from(pub.pq));
  }
  return pub.export({ type: 'spki', format: 'pem' }).toString();
}

/** PEM for a private key. Hybrid keys emit an Ed25519 PKCS#8 block plus the post-quantum seed. */
export function exportPrivateKeyPem(key: PrivateKeyLike): string {
  if (isHybridPrivateKey(key)) {
    return pemBlock('PRIVATE KEY', key.ed25519.export({ type: 'pkcs8', format: 'der' })) + pemBlock(SCHEMES[key.publicKey.scheme].pemSeed, SEEDS.get(key)!.seed);
  }
  return (key as KeyObject).export({ type: 'pkcs8', format: 'pem' }).toString();
}

/** The single post-quantum block in `blocks` (by `field`), or null; anything other than `baseLabel` + one PQ block is rejected. */
function pqBlock(blocks: Map<string, Buffer>, baseLabel: string, field: 'pemPublic' | 'pemSeed', label: string): { spec: SchemeSpec; bytes: Buffer } | null {
  let found: { spec: SchemeSpec; bytes: Buffer } | null = null;
  for (const [name, bytes] of blocks) {
    if (name === baseLabel) continue;
    const s = Object.values(SCHEMES).find((x) => x[field] === name);
    if (!s || found) throw new TypeError(`${label} is not a recognised key PEM`);
    found = { spec: s, bytes };
  }
  return found;
}

/**
 * Parse a public key PEM. Returns a hybrid key when a post-quantum block is
 * present; a bare Ed25519 key is returned only while legacy is allowed.
 */
export function parsePublicKeyPem(pem: string, label = 'public key'): PublicKeyLike {
  if (typeof pem !== 'string' || pem.length > 16_384) throw new TypeError(`${label} is not a PEM string`);
  const blocks = pemBlocks(pem);
  const spki = blocks.get('PUBLIC KEY');
  if (!spki) throw new TypeError(`${label} is not a recognised public key PEM`);
  const pq = pqBlock(blocks, 'PUBLIC KEY', 'pemPublic', label);
  const ed = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  if (ed.asymmetricKeyType !== 'ed25519') throw new TypeError(`${label} is not an Ed25519 / hybrid public key`);
  const key: PublicKeyLike = pq ? new HybridPublicKey(ed, new Uint8Array(pq.bytes), pq.spec.scheme) : ed;
  ensureSigningKey(key, 'public', label);
  return key;
}

/** Parse a private key PEM (hybrid, or Ed25519 while legacy is allowed). */
export function parsePrivateKeyPem(pem: string, label = 'private key'): PrivateKeyLike {
  if (typeof pem !== 'string' || pem.length > 16_384) throw new TypeError(`${label} is not a PEM string`);
  const blocks = pemBlocks(pem);
  const pkcs8 = blocks.get('PRIVATE KEY');
  if (!pkcs8) throw new TypeError(`${label} is not a recognised private key PEM`);
  const pq = pqBlock(blocks, 'PRIVATE KEY', 'pemSeed', label);
  const ed = createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
  if (ed.asymmetricKeyType !== 'ed25519') throw new TypeError(`${label} is not an Ed25519 / hybrid private key`);
  const key: PrivateKeyLike = pq ? new HybridPrivateKey(ed, new Uint8Array(pq.bytes), pq.spec.scheme) : ed;
  ensureSigningKey(key, 'private', label);
  return key;
}

/** Whether a private key PEM text contains a post-quantum seed block (cheap check, no parsing). */
export function pemHasPostQuantumSeed(pem: string): boolean {
  return Object.values(SCHEMES).some((s) => pem.includes(`-----BEGIN ${s.pemSeed}-----`));
}

// ── Split signing (HSM / KMS) ─────────────────────────────────────────────────

/**
 * Wire-format parameters of a hybrid scheme, for external signers: the
 * Ed25519 half signs `ed25519Prefix ‖ msg`; the post-quantum half signs `msg`
 * with context `pqContext` (FIPS 204/205 "pure" signing). Output is
 * `Ed25519 sig (64 bytes) ‖ post-quantum sig (pqSignatureBytes)`.
 */
export function hybridSchemeParams(scheme: PqScheme): {
  alg: typeof HYBRID_ALG | typeof HYBRID_SLH_ALG;
  ed25519Prefix: Buffer;
  pqContext: Buffer;
  pqSignatureBytes: number;
  pqSeedBytes: number;
  pemSeedLabel: string;
} {
  const s = schemeSpec(scheme);
  return { alg: s.alg, ed25519Prefix: Buffer.from(s.edPrefix), pqContext: Buffer.from(s.context), pqSignatureBytes: s.sigBytes, pqSeedBytes: s.seedBytes, pemSeedLabel: s.pemSeed };
}

/** Sign only the post-quantum half of a hybrid signature from a raw seed. */
export function signPostQuantumHalf(scheme: PqScheme, seed: Uint8Array, data: Buffer): Buffer {
  const s = schemeSpec(scheme);
  if (!(seed instanceof Uint8Array) || seed.length !== s.seedBytes) throw new TypeError(`${s.label} seed must be ${s.seedBytes} bytes`);
  const { secretKey } = s.load().keygen(new Uint8Array(seed));
  return Buffer.from(s.load().sign(new Uint8Array(data), secretKey, { context: s.context }));
}

/** Public key bytes derived from a post-quantum seed. */
export function derivePostQuantumPublicKey(scheme: PqScheme, seed: Uint8Array): Uint8Array {
  const s = schemeSpec(scheme);
  if (!(seed instanceof Uint8Array) || seed.length !== s.seedBytes) throw new TypeError(`${s.label} seed must be ${s.seedBytes} bytes`);
  return s.load().keygen(new Uint8Array(seed)).publicKey;
}

/** PEM holding only a post-quantum seed block (for split key storage). */
export function postQuantumSeedPem(scheme: PqScheme, seed: Uint8Array): string {
  const s = schemeSpec(scheme);
  if (!(seed instanceof Uint8Array) || seed.length !== s.seedBytes) throw new TypeError(`${s.label} seed must be ${s.seedBytes} bytes`);
  return pemBlock(s.pemSeed, Buffer.from(seed));
}

/** The post-quantum seed of a hybrid private key as a seed-only PEM. */
export function exportPostQuantumSeedPem(key: HybridPrivateKey): string {
  if (!isHybridPrivateKey(key)) throw new TypeError('not a hybrid private key');
  return postQuantumSeedPem(key.publicKey.scheme, SEEDS.get(key)!.seed);
}

/** Parse a PEM holding exactly one post-quantum seed block (no Ed25519 key). */
export function parsePostQuantumSeedPem(pem: string, label = 'post-quantum seed'): { scheme: PqScheme; seed: Uint8Array } {
  if (typeof pem !== 'string' || pem.length > 16_384) throw new TypeError(`${label} is not a PEM string`);
  const blocks = pemBlocks(pem);
  const found = pqBlock(blocks, '', 'pemSeed', label);
  if (!found || found.bytes.length !== found.spec.seedBytes) throw new TypeError(`${label} has no valid post-quantum seed block`);
  return { scheme: found.spec.scheme, seed: new Uint8Array(found.bytes) };
}

/** Summary used by posture checks and `perpetual doctor`. */
export function postQuantumStatus(): { alg: SignatureAlg; schemes: Record<PqScheme, boolean>; legacyEd25519Allowed: boolean; mlDsaAvailable: boolean } {
  const schemes = {} as Record<PqScheme, boolean>;
  for (const s of Object.values(SCHEMES)) {
    try {
      s.load();
      schemes[s.scheme] = true;
    } catch {
      schemes[s.scheme] = false;
    }
  }
  return { alg: HYBRID_ALG, schemes, legacyEd25519Allowed: legacyEd25519Allowed(), mlDsaAvailable: schemes['ml-dsa-65'] };
}
