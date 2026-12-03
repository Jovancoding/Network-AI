/**
 * test-pq-crypto.ts — hybrid post-quantum signatures (Ed25519 + ML-DSA-65).
 *
 * Covers: both halves must verify, downgrade/stripping attacks, the legacy
 * Ed25519 gate, PEM parsing, key-derivation known answers, and the perpetual
 * runtime's signed artifacts refusing legacy and mismatched algorithms.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createPrivateKey, generateKeyPairSync, sign } from 'crypto';
import {
  HYBRID_ALG,
  HYBRID_SIGNATURE_BYTES,
  HybridPrivateKey,
  LegacyKeyError,
  exportPrivateKeyPem,
  exportPublicKeyPem,
  generateHybridKeyPair,
  keyIdOf,
  parsePrivateKeyPem,
  parsePublicKeyPem,
  setPostQuantumPolicy,
  signBytes,
  verifyBytes,
  verifyHex,
} from './lib/pq-crypto';
import {
  cosignLease,
  generateEd25519KeyPair,
  generateSigningKeyPair,
  readKeyPair,
  runPostureChecks,
  signLease,
  signPolicy,
  verifyLease,
  verifyLeaseQuorum,
  verifySignedPolicy,
  writeKeyPair,
  type LeaseClaims,
  type RenewalPolicy,
} from './lib/perpetual';

let passed = 0;
let failed = 0;
function pass(label: string) { passed++; process.stdout.write(`  ✓ ${label}\n`); }
function fail(label: string, reason: string) { failed++; process.stdout.write(`  ✗ ${label} — ${reason}\n`); }
function assert(cond: boolean, label: string, detail = '') { if (cond) pass(label); else fail(label, detail || 'assertion failed'); }
function throws(fn: () => unknown, label: string, name?: string) {
  try { fn(); fail(label, 'did not throw'); } catch (e) { assert(!name || (e as Error).name === name, label, `threw ${(e as Error).name}: ${(e as Error).message}`); }
}
function section(name: string) { process.stdout.write(`\n${name}\n`); }
function withLegacy<T>(fn: () => T): T {
  setPostQuantumPolicy({ allowLegacyEd25519: true });
  try { return fn(); } finally { setPostQuantumPolicy({ allowLegacyEd25519: null }); }
}

const T0 = 1_800_000_000_000;
const msg = Buffer.from('{"v":"nai-test","n":1}');

function testHybrid(): void {
  section('Hybrid signatures: both halves must verify');
  const kp = generateHybridKeyPair();
  const sig = signBytes(msg, kp.privateKey);
  assert(sig.length === HYBRID_SIGNATURE_BYTES, 'hybrid signature is Ed25519 (64) ‖ ML-DSA-65 (3309) bytes');
  assert(verifyBytes(msg, sig, kp.publicKey), 'hybrid signature verifies');
  const edBad = Buffer.from(sig); edBad[5] ^= 1;
  assert(!verifyBytes(msg, edBad, kp.publicKey), 'tampered Ed25519 half rejected');
  const mlBad = Buffer.from(sig); mlBad[1000] ^= 1;
  assert(!verifyBytes(msg, mlBad, kp.publicKey), 'tampered ML-DSA half rejected');
  assert(!verifyBytes(Buffer.from('other'), sig, kp.publicKey), 'signature over another message rejected');
  assert(!verifyBytes(msg, sig, generateHybridKeyPair().publicKey), 'signature under another key rejected');
  assert(!verifyBytes(msg, sig.subarray(0, 64), kp.publicKey), 'Ed25519 half alone rejected by a hybrid key');
  assert(!verifyBytes(msg, Buffer.concat([sig, Buffer.alloc(1)]), kp.publicKey), 'over-long signature rejected');
  assert(!verifyHex(msg, sig.toString('hex'), kp.publicKey, 'ed25519'), 'declared algorithm must match the key');
  assert(!verifyHex(msg, 'zz' + sig.toString('hex').slice(2), kp.publicKey), 'non-hex signature rejected');
  const swapped = Buffer.concat([signBytes(msg, generateHybridKeyPair().privateKey).subarray(0, 64), sig.subarray(64)]);
  assert(!verifyBytes(msg, swapped, kp.publicKey), 'mixing halves from two keys rejected');
}

function testDowngrade(): void {
  section('Downgrade: the Ed25519 half is never a valid legacy signature');
  const kp = generateHybridKeyPair();
  const sig = signBytes(msg, kp.privateKey);
  withLegacy(() => {
    assert(!verifyBytes(msg, sig.subarray(0, 64), kp.publicKey.ed25519), 'stripped Ed25519 half fails even with legacy allowed (domain separation)');
  });
}

function testLegacyGate(): void {
  section('Legacy Ed25519 keys are refused unless explicitly allowed');
  const ed = generateKeyPairSync('ed25519');
  const legacySig = sign(null, msg, ed.privateKey);
  const prevEnv = process.env.NETWORK_AI_PQ_LEGACY;
  delete process.env.NETWORK_AI_PQ_LEGACY;
  try {
    throws(() => signBytes(msg, ed.privateKey), 'legacy key refused for signing', 'LegacyKeyError');
    assert(!verifyBytes(msg, legacySig, ed.publicKey), 'legacy signature refused for verifying');
    throws(() => parsePublicKeyPem(ed.publicKey.export({ type: 'spki', format: 'pem' }).toString()), 'legacy public key PEM refused', 'LegacyKeyError');
    throws(() => signPolicy(policy(), generateEd25519KeyPair()), 'legacy key refused by signPolicy', 'LegacyKeyError');
    process.env.NETWORK_AI_PQ_LEGACY = 'allow';
    assert(verifyBytes(msg, legacySig, ed.publicKey), 'NETWORK_AI_PQ_LEGACY=allow re-enables legacy verification');
    setPostQuantumPolicy({ allowLegacyEd25519: false });
    assert(!verifyBytes(msg, legacySig, ed.publicKey), 'programmatic refusal overrides the environment');
    setPostQuantumPolicy({ allowLegacyEd25519: null });
    process.env.NETWORK_AI_PQ_LEGACY = 'yes';
    assert(!verifyBytes(msg, legacySig, ed.publicKey), 'only the exact value "allow" opts in');
    throws(() => setPostQuantumPolicy({ allowLegacyEd25519: 'true' as unknown as boolean }), 'policy setter validates its input', 'TypeError');
    assert(new LegacyKeyError('k').message.includes('perpetual keygen'), 'legacy error explains how to migrate');
  } finally {
    if (prevEnv === undefined) delete process.env.NETWORK_AI_PQ_LEGACY; else process.env.NETWORK_AI_PQ_LEGACY = prevEnv;
  }
}

function testPem(): void {
  section('PEM encoding and strict parsing');
  const kp = generateHybridKeyPair();
  const pubPem = exportPublicKeyPem(kp.publicKey);
  const privPem = exportPrivateKeyPem(kp.privateKey);
  assert(keyIdOf(parsePublicKeyPem(pubPem)) === kp.keyId, 'public key PEM round-trips');
  assert(verifyBytes(msg, signBytes(msg, parsePrivateKeyPem(privPem)), kp.publicKey), 'private key PEM round-trips');
  assert(pubPem.includes('BEGIN PUBLIC KEY') && pubPem.includes('BEGIN NAI ML-DSA-65 PUBLIC KEY'), 'public PEM carries both blocks');
  assert(keyIdOf(parsePublicKeyPem(pubPem.replace(/\n/g, '\r\n'))) === kp.keyId, 'CRLF line endings accepted');
  throws(() => parsePublicKeyPem(pubPem + 'junk\n'), 'trailing garbage rejected');
  throws(() => parsePublicKeyPem(pubPem + pubPem), 'duplicate blocks rejected');
  throws(() => parsePublicKeyPem(pubPem + '-----BEGIN OTHER-----\nAAAA\n-----END OTHER-----\n'), 'unknown blocks rejected');
  throws(() => parsePublicKeyPem(pubPem.replace(/-----END NAI ML-DSA-65 PUBLIC KEY-----\n?$/, '')), 'unterminated block rejected');
  const truncated = pubPem.replace(/(BEGIN NAI ML-DSA-65 PUBLIC KEY-----\n)[^\n]+\n/, '$1');
  throws(() => parsePublicKeyPem(truncated), 'truncated ML-DSA key rejected');
  throws(() => parsePublicKeyPem('x'.repeat(20_000)), 'oversized input rejected');
  throws(() => parsePrivateKeyPem(pubPem), 'public PEM is not a private key');
  const json = JSON.stringify({ k: kp.privateKey });
  assert(!json.includes(privPem.split('\n')[1]) && json.includes(kp.keyId), 'private key serializes to its key id only (seed never leaks into JSON)');
  assert(Object.keys(kp.privateKey).every((k) => !/seed|secret/i.test(k)), 'no enumerable seed or secret fields');
}

function testKnownAnswer(): void {
  section('Known answer: key derivation is stable across dependency upgrades');
  const ed = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, 1)]), format: 'der', type: 'pkcs8' });
  const k = new HybridPrivateKey(ed, new Uint8Array(32).fill(2));
  assert(keyIdOf(k) === '955bee63fe6b9c3c', 'hybrid key id from fixed seeds', keyIdOf(k));
  const pkHash = require('crypto').createHash('sha256').update(k.publicKey.mlDsa65).digest('hex') as string;
  assert(pkHash === 'fda6ad37a2ab2ae563455cc73b3d263e13fc889914d975127dfbb3a07f274a1d', 'ML-DSA-65 public key from a fixed seed (cross-checked against dilithium-py)', pkHash);
}

function policy(): RenewalPolicy {
  return {
    v: 'nai-policy-v1', policyId: 'pq', issuedAt: T0, leaseTtlMs: 60_000, autoRenew: true, heartbeatMaxAgeMs: 30_000,
    scope: { tier: 'observe', tools: ['model_call'] }, budget: { runCeilingUsd: 1, runCeilingTokens: 1000 }, stopWhen: {},
  };
}

function claims(): LeaseClaims {
  return {
    v: 'nai-lease-v1', leaseId: 'lease_000000000000000000000000', runId: 'run-pq', sequence: 1, issuedAt: T0, expiresAt: T0 + 60_000,
    scope: { tier: 'observe', tools: ['model_call'] }, budget: { runCeilingUsd: 1, runCeilingTokens: 1000 }, policyHash: 'h', nonce: 'n',
  };
}

function testPerpetualArtifacts(): void {
  section('Perpetual artifacts are hybrid-signed and refuse downgrades');
  const operator = generateSigningKeyPair();
  const signed = signPolicy(policy(), operator);
  assert(signed.alg === HYBRID_ALG, 'policies are signed with the hybrid algorithm');
  assert(verifySignedPolicy(signed, operator.publicKey) === null, 'hybrid policy verifies');
  assert(verifySignedPolicy({ ...signed, alg: 'ed25519' }, operator.publicKey) !== null, 'relabelled algorithm rejected');
  assert(verifySignedPolicy({ ...signed, alg: 'ed25519', signature: signed.signature.slice(0, 128) }, operator.publicKey) !== null, 'policy stripped to its Ed25519 half rejected');

  const authority = generateSigningKeyPair();
  const lease = signLease(claims(), authority);
  assert(verifyLease(lease, authority.publicKey, T0) === null, 'hybrid lease verifies');
  const legacyLease = withLegacy(() => signLease(claims(), { privateKey: (authority.privateKey as HybridPrivateKey).ed25519 }));
  assert(verifyLease(legacyLease, authority.publicKey, T0) !== null, 'Ed25519-only lease from the same Ed25519 key rejected by the hybrid authority key');
  withLegacy(() => {
    throws(() => cosignLease(lease, generateEd25519KeyPair()), 'legacy co-signature on a hybrid lease refused', 'TypeError');
  });
  const legacyOperator = withLegacy(() => generateEd25519KeyPair());
  const legacySigned = withLegacy(() => signPolicy(policy(), legacyOperator));
  throws(() => verifySignedPolicy(legacySigned, legacyOperator.publicKey), 'legacy operator key refused once legacy is off', 'LegacyKeyError');

  // k-of-n: classical and hybrid authorities never combine, even with legacy allowed and `alg` stripped.
  withLegacy(() => {
    const classical = generateEd25519KeyPair();
    const mixed = { ...lease, cosignatures: [{ keyId: classical.keyId, signature: signLease(claims(), classical).signature }] };
    const { alg: _alg, ...noAlg } = mixed;
    assert(verifyLeaseQuorum(noAlg as typeof mixed, [authority.publicKey, classical.publicKey], 2, T0) !== null, 'quorum lease with alg removed rejected');
    assert(verifyLeaseQuorum(mixed, [authority.publicKey, classical.publicKey], 2, T0) !== null, 'hybrid + Ed25519-only signatures never reach a 2-of-2 quorum');
    assert(verifyLeaseQuorum({ ...mixed, alg: 'ed25519' }, [authority.publicKey, classical.publicKey], 2, T0) !== null, 'relabelling the quorum lease as ed25519 does not help either');
  });
}

function testKeyFilesAndPosture(): void {
  section('Key files and the post-quantum posture check');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-pq-'));
  try {
    const written = writeKeyPair(dir, 'op');
    const pair = readKeyPair(written.privateKeyPath);
    assert(pair.keyId === written.keyId && verifyBytes(msg, signBytes(msg, pair.privateKey), pair.publicKey), 'keygen writes hybrid key files that round-trip');
    assert(fs.readFileSync(written.privateKeyPath, 'utf8').includes('BEGIN NAI ML-DSA-65 SEED'), 'private key file holds the ML-DSA-65 seed');
    const legacyFile = path.join(dir, 'legacy.key');
    fs.writeFileSync(legacyFile, generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    throws(() => readKeyPair(legacyFile), 'legacy key file refused', 'LegacyKeyError');
    const good = runPostureChecks({ role: 'authority', privateKeyFiles: [written.privateKeyPath], operatorPublicKey: generateSigningKeyPair().publicKey });
    assert(good.checks.find((c) => c.id === 'post-quantum-keys')?.ok === true, 'posture passes with hybrid keys');
    const bad = runPostureChecks({ role: 'authority', privateKeyFiles: [legacyFile] });
    const pq = bad.checks.find((c) => c.id === 'post-quantum-keys');
    assert(pq?.ok === false && pq.severity === 'fail' && pq.detail.includes('legacy.key'), 'posture fails on an Ed25519-only key file');
    const envBad = withLegacy(() => runPostureChecks({ role: 'proxy' }));
    assert(envBad.checks.find((c) => c.id === 'post-quantum-keys')?.ok === false, 'posture fails while legacy keys are allowed');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function main(): void {
  process.stdout.write('Post-quantum signature tests (Ed25519 + ML-DSA-65)\n');
  testHybrid();
  testDowngrade();
  testLegacyGate();
  testPem();
  testKnownAnswer();
  testPerpetualArtifacts();
  testKeyFilesAndPosture();
  process.stdout.write(`\n${passed + failed} checks — ${passed} passed, ${failed} failed\n`);
  if (failed > 0) process.exit(1);
  process.stdout.write('ALL POST-QUANTUM TESTS PASSED ✓\n');
}

main();
