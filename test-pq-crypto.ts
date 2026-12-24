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
import { createPrivateKey, generateKeyPairSync, randomBytes, sign } from 'crypto';
import { spawn, spawnSync } from 'child_process';
import {
  HYBRID_ALG,
  HYBRID_SLH_ALG,
  HYBRID_SIGNATURE_BYTES,
  HybridPrivateKey,
  LegacyKeyError,
  hybridSchemeParams,
  parsePostQuantumSeedPem,
  type HybridPublicKey,
  algOf,
  exportPrivateKeyPem,
  exportPublicKeyPem,
  generateHybridKeyPair,
  isHybridPrivateKey,
  keyIdOf,
  legacyEd25519Allowed,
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
  readPublicKey,
  runPostureChecks,
  SplitHybridSigner,
  writeSplitKeyPair,
  checkPostQuantumTls,
  EgressProxy,
  encodeLeaseHeader,
  LEASE_HEADER_MAX_BYTES,
  type EgressEvent,
  parseTlsTarget,
  postQuantumTlsSupported,
  PQ_TLS_GROUP,
  LeaseAuthority,
  signKeyRotation,
  verifyKeyRotation,
  resolveRotatedKey,
  signLease,
  signPolicy,
  verifyLease,
  verifyLeaseQuorum,
  verifySignedPolicy,
  writeKeyPair,
  type LeaseClaims,
  type RenewalPolicy,
} from './lib/perpetual';
import { signWith } from './lib/perpetual/signing';
import { tightenAsiConfig } from './lib/asi/config';
import { PQ_FIXTURE_MESSAGE, PQ_FIXTURES_0_7_1 } from './test-pq-fixtures';
import type { AsiEvent } from './lib/asi/types';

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

function testSlhDsa(): void {
  section('SLH-DSA (FIPS 205) hybrid for long-lived keys');
  const kp = generateHybridKeyPair('slh-dsa-sha2-128s');
  assert(algOf(kp.publicKey) === HYBRID_SLH_ALG && kp.publicKey.scheme === 'slh-dsa-sha2-128s', 'SLH hybrid key reports its algorithm');
  const sig = signBytes(msg, kp.privateKey);
  assert(sig.length === 64 + 7856 && verifyBytes(msg, sig, kp.publicKey), 'Ed25519 ‖ SLH-DSA-SHA2-128s signature (7920 bytes) verifies');
  const bad = Buffer.from(sig); bad[4000] ^= 1;
  assert(!verifyBytes(msg, bad, kp.publicKey), 'tampered SLH-DSA half rejected');
  assert(!verifyHex(msg, sig.toString('hex'), kp.publicKey, HYBRID_ALG), 'SLH signature labelled as ML-DSA rejected');
  const ml = generateHybridKeyPair();
  const mlSig = signBytes(msg, ml.privateKey);
  assert(!verifyBytes(msg, Buffer.concat([mlSig.subarray(0, 64), sig.subarray(64)]), kp.publicKey), 'Ed25519 half from another scheme cannot be transplanted');
  // Same Ed25519 key in both schemes: the Ed25519 half is still bound to the scheme's domain.
  const shared = new HybridPrivateKey(kp.privateKey.ed25519, new Uint8Array(32).fill(9));
  const sharedSig = signBytes(msg, shared);
  assert(!verifyBytes(msg, Buffer.concat([sharedSig.subarray(0, 64), sig.subarray(64)]), kp.publicKey), 'ML-scheme Ed25519 half from the same Ed25519 key rejected by the SLH key');
  assert(keyIdOf(parsePublicKeyPem(exportPublicKeyPem(kp.publicKey))) === kp.keyId, 'SLH public key PEM round-trips');
  const priv = parsePrivateKeyPem(exportPrivateKeyPem(kp.privateKey));
  assert(isHybridPrivateKey(priv) && priv.scheme === 'slh-dsa-sha2-128s' && keyIdOf(priv) === kp.keyId, 'SLH private key PEM round-trips');
  throws(() => parsePublicKeyPem(exportPublicKeyPem(kp.publicKey) + exportPublicKeyPem(ml.publicKey).split('-----END PUBLIC KEY-----\n')[1]), 'PEM with two post-quantum blocks rejected');
  throws(() => generateHybridKeyPair('rsa' as unknown as 'ml-dsa-65'), 'unknown scheme rejected', 'TypeError');
  const ed = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, 1)]), format: 'der', type: 'pkcs8' });
  const kat = new HybridPrivateKey(ed, new Uint8Array(48).fill(4), 'slh-dsa-sha2-128s');
  assert(keyIdOf(kat) === '82d4de3af925094a', 'SLH hybrid key id from fixed seeds', keyIdOf(kat));
  assert(Buffer.from(kat.publicKey.pq).toString('hex') === '040404040404040404040404040404040c47c2b9d22437b91718456670d0865a', 'SLH-DSA public key from a fixed seed (derivation cross-checked against an independent FIPS 205 implementation)');
  throws(() => kat.publicKey.mlDsa65, 'mlDsa65 accessor refuses SLH keys', 'TypeError');
  const signed = signPolicy(policy(), kp);
  assert(signed.alg === HYBRID_SLH_ALG && verifySignedPolicy(signed, kp.publicKey) === null, 'operator policy signed with an SLH hybrid key verifies');
  assert(verifySignedPolicy({ ...signed, alg: HYBRID_ALG }, kp.publicKey) !== null, 'SLH policy relabelled as ML-DSA rejected');
}

function testSplitSigner(): void {
  section('Split hybrid signer: halves held apart (HSM / KMS)');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-split-'));
  try {
    const w = writeSplitKeyPair(dir, 'op');
    assert(!!w.ed25519KeyPath && fs.existsSync(w.pqSeedPath) && !fs.existsSync(path.join(dir, 'op.key')), 'split keygen writes the halves to separate files');
    const pub = readPublicKey(w.publicKeyPath) as HybridPublicKey;
    const edKey = createPrivateKey(fs.readFileSync(w.ed25519KeyPath!, 'utf8'));
    const seed = parsePostQuantumSeedPem(fs.readFileSync(w.pqSeedPath, 'utf8'));
    throws(() => parsePrivateKeyPem(fs.readFileSync(w.pqSeedPath, 'utf8')), 'a seed-only file is not a usable private key on its own');
    const inProc = new SplitHybridSigner({ publicKey: pub, ed25519: { privateKey: edKey }, pq: { seed: seed.seed } });
    const signed = signPolicy(policy(), inProc);
    assert(signed.keyId === w.keyId && verifySignedPolicy(signed, pub) === null, 'in-process halves assemble a verifying policy signature');

    const edScript = path.join(dir, 'ed.js');
    fs.writeFileSync(edScript, "const {createPrivateKey,sign}=require('crypto');const k=createPrivateKey(require('fs').readFileSync(process.argv[2]));const c=[];process.stdin.on('data',d=>c.push(d));process.stdin.on('end',()=>process.stdout.write(sign(null,Buffer.concat(c),k)));");
    const pqScript = path.join(dir, 'pq.js');
    fs.writeFileSync(pqScript, [
      "const {ml_dsa65}=require(process.env.NAI_MLDSA_MODULE);",
      "const pem=require('fs').readFileSync(process.argv[2],'utf8');",
      "const seed=Buffer.from(pem.split('\\n').filter(l=>l&&!l.startsWith('-----')).join(''),'base64');",
      "const {secretKey}=ml_dsa65.keygen(new Uint8Array(seed));",
      "const c=[];process.stdin.on('data',d=>c.push(d));",
      "process.stdin.on('end',()=>process.stdout.write(Buffer.from(ml_dsa65.sign(new Uint8Array(Buffer.concat(c)),secretKey,{context:Buffer.from(process.argv[3],'hex')})).toString('hex')));",
    ].join('\n'));
    process.env.NAI_MLDSA_MODULE = require.resolve('@noble/post-quantum/ml-dsa.js');
    const ctx = hybridSchemeParams('ml-dsa-65').pqContext.toString('hex');
    const viaPrograms = new SplitHybridSigner({
      publicKey: pub,
      ed25519: { command: process.execPath, args: [edScript, w.ed25519KeyPath!] },
      pq: { command: process.execPath, args: [pqScript, w.pqSeedPath, ctx] },
    });
    assert(verifySignedPolicy(signPolicy(policy(), viaPrograms), pub) === null, 'external Ed25519 and ML-DSA programs assemble a verifying signature');
    const wrongCtx = new SplitHybridSigner({ publicKey: pub, ed25519: { privateKey: edKey }, pq: { command: process.execPath, args: [pqScript, w.pqSeedPath, '00'] } });
    throws(() => signPolicy(policy(), wrongCtx), 'post-quantum half signed without the scheme context is refused');
    const other = writeSplitKeyPair(dir, 'other');
    const wrongSeed = new SplitHybridSigner({ publicKey: pub, ed25519: { privateKey: edKey }, pq: { seed: parsePostQuantumSeedPem(fs.readFileSync(other.pqSeedPath, 'utf8')).seed } });
    throws(() => signPolicy(policy(), wrongSeed), 'a half from another key is refused (fail closed)');

    // Ed25519 half lives in an HSM: only its public key is given to keygen.
    const hsm = generateKeyPairSync('ed25519');
    const hsmKeyFile = path.join(dir, 'hsm-ed25519.key');
    fs.writeFileSync(hsmKeyFile, hsm.privateKey.export({ type: 'pkcs8', format: 'pem' }));
    const bound = writeSplitKeyPair(dir, 'hsm', 'ml-dsa-65', hsm.publicKey.export({ type: 'spki', format: 'pem' }).toString());
    assert(bound.ed25519KeyPath === undefined, 'HSM mode writes no Ed25519 private key');
    const hsmSigner = new SplitHybridSigner({
      publicKey: readPublicKey(bound.publicKeyPath) as HybridPublicKey,
      ed25519: { command: process.execPath, args: [edScript, hsmKeyFile] },
      pq: { seed: parsePostQuantumSeedPem(fs.readFileSync(bound.pqSeedPath, 'utf8')).seed },
    });
    assert(verifySignedPolicy(signPolicy(policy(), hsmSigner), hsmSigner.publicKey) === null, 'HSM-held Ed25519 half + local ML-DSA seed sign a verifying policy');

    // CLI: perpetual hybrid-sign as a --signer-cmd program.
    const cli = path.join(__dirname, 'bin', 'cli.ts');
    const env = { ...process.env, TS_NODE_TRANSPILE_ONLY: 'true', NETWORK_AI_MINIMAL: '1' };
    const r = spawnSync(process.execPath, ['-r', 'ts-node/register', cli, 'perpetual', 'hybrid-sign', '--pub', w.publicKeyPath, '--ed25519-key', w.ed25519KeyPath!, '--pq-seed', w.pqSeedPath], { input: msg, env, encoding: 'utf8', timeout: 120_000 });
    assert(r.status === 0 && verifyBytes(msg, Buffer.from(r.stdout.trim(), 'hex'), pub), 'CLI hybrid-sign writes a verifying hex signature', r.stderr);
    const slh = writeSplitKeyPair(dir, 'slh', 'slh-dsa-sha2-128s');
    const mismatch = spawnSync(process.execPath, ['-r', 'ts-node/register', cli, 'perpetual', 'hybrid-sign', '--pub', w.publicKeyPath, '--ed25519-key', w.ed25519KeyPath!, '--pq-seed', slh.pqSeedPath], { input: msg, env, encoding: 'utf8', timeout: 120_000 });
    assert(mismatch.status !== 0 && /slh-dsa/.test(mismatch.stderr), 'CLI hybrid-sign refuses a seed of the wrong scheme', mismatch.stderr);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function findOpenssl(): string | null {
  for (const cand of ['openssl', 'C:\\Program Files\\Git\\usr\\bin\\openssl.exe']) {
    const r = spawnSync(cand, ['version'], { encoding: 'utf8' });
    if (r.status === 0) return cand;
  }
  return null;
}

async function testPqTls(): Promise<void> {
  section('Post-quantum TLS key-exchange check (X25519MLKEM768)');
  assert(parseTlsTarget('https://auth.example:8443').port === 8443 && parseTlsTarget('auth.example').port === 443, 'targets parse (URL, host, default port)');
  throws(() => parseTlsTarget('http://auth.example'), 'plain http target rejected', 'TypeError');
  if (!postQuantumTlsSupported()) {
    const r = await checkPostQuantumTls('127.0.0.1:1');
    assert(r.clientSupportsPq === false && !r.ok && /OpenSSL/.test(r.error ?? ''), `old OpenSSL (${process.versions.openssl}) reported instead of guessed`);
    let proxyRefused = '';
    try { new EgressProxy({ authorityPublicKey: generateSigningKeyPair().publicKey, isLeaseActive: async () => true, requirePqTls: true, routes: [] }); } catch (e) { proxyRefused = String(e); }
    assert(/requirePqTls needs/.test(proxyRefused), 'EgressProxy with requirePqTls refuses to start on a build without ML-KEM', proxyRefused);
    process.stdout.write('  (skipping server tests: this Node.js cannot offer ML-KEM)\n');
    return;
  }
  const openssl = findOpenssl();
  if (!openssl) {
    process.stdout.write('  (skipping server tests: no openssl CLI to make a test certificate; CI runs them)\n');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-tls-'));
  const servers: import('tls').Server[] = [];
  try {
    const keyFile = path.join(dir, 'k.pem');
    const certFile = path.join(dir, 'c.pem');
    const gen = spawnSync(openssl, ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-keyout', keyFile, '-out', certFile, '-days', '1', '-nodes', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'], { encoding: 'utf8' });
    assert(gen.status === 0, 'test certificate generated', gen.stderr);
    const tlsMod = require('tls') as typeof import('tls');
    const start = (groups: string) => new Promise<number>((resolve) => {
      const s = tlsMod.createServer({ key: fs.readFileSync(keyFile), cert: fs.readFileSync(certFile), ecdhCurve: groups, minVersion: 'TLSv1.3' }, (sock) => sock.end());
      s.on('tlsClientError', () => { /* refused handshakes are expected */ });
      servers.push(s);
      s.listen(0, '127.0.0.1', () => resolve((s.address() as import('net').AddressInfo).port));
    });
    const ca = fs.readFileSync(certFile);
    const pqPort = await start(`${PQ_TLS_GROUP}:X25519`);
    const classicalPort = await start('X25519');
    // Connect by name so the certificate's DNS:localhost matches; pin IPv4 via the target host.
    const pq = await checkPostQuantumTls(`https://localhost:${pqPort}`, { ca });
    assert(pq.ok && pq.pqHybrid === true && pq.classicalAccepted === true, 'hybrid-capable endpoint passes (classical fallback reported)', JSON.stringify(pq));
    const classical = await checkPostQuantumTls(`https://localhost:${classicalPort}`, { ca });
    assert(!classical.ok && classical.pqHybrid === false && classical.classicalAccepted === true, 'classical-only endpoint fails with a harvest-now-decrypt-later warning', JSON.stringify(classical));
    const untrusted = await checkPostQuantumTls(`https://localhost:${pqPort}`);
    assert(!untrusted.ok && /certificate not trusted/.test(untrusted.error ?? ''), 'untrusted certificate is an error, not a pass', JSON.stringify(untrusted));
    const insecure = await checkPostQuantumTls(`https://localhost:${pqPort}`, { rejectUnauthorized: false });
    assert(insecure.ok, 'key exchange can be probed without trust when asked explicitly');
    const refused = await checkPostQuantumTls('https://127.0.0.1:1', { timeoutMs: 3000 });
    assert(!refused.ok && refused.pqHybrid === null, 'unreachable endpoint reported as an error');
    // The command, against the same local servers; not spawnSync, because the servers run in this process.
    const tlsCheck = (...args: string[]) => new Promise<{ status: number | null; stdout: string }>((resolve) => {
      const c = spawn(process.execPath, ['-r', 'ts-node/register', path.join(__dirname, 'bin', 'cli.ts'), '--json', 'perpetual', 'tls-check', ...args], { stdio: ['ignore', 'pipe', 'ignore'], timeout: 120_000 });
      let stdout = '';
      c.stdout.on('data', (d: Buffer) => { stdout += d.toString(); });
      c.on('close', (status) => resolve({ status, stdout }));
    });
    const good = await tlsCheck(`https://localhost:${pqPort}`, '--ca', certFile);
    assert(good.status === 0 && good.stdout.includes('"pqHybrid": true'), 'perpetual tls-check exits 0 for a post-quantum endpoint', good.stdout);
    const mixed = await tlsCheck(`https://localhost:${pqPort}`, `https://localhost:${classicalPort}`, '--ca', certFile);
    assert(mixed.status === 1 && mixed.stdout.includes('"pqHybrid": false'), 'perpetual tls-check exits 1 when one endpoint is classical only', mixed.stdout);
    await testProxyRequirePqTls(fs.readFileSync(keyFile), fs.readFileSync(certFile), servers);
  } finally {
    servers.forEach((s) => s.close());
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function testProxyRequirePqTls(key: Buffer, cert: Buffer, servers: import('tls').Server[]): Promise<void> {
  section('EgressProxy requirePqTls: provider traffic only over hybrid post-quantum TLS');
  const httpsMod = require('https') as typeof import('https');
  const httpMod = require('http') as typeof import('http');
  const zlib = require('zlib') as typeof import('zlib');
  const secret = ['sk', 'test', randomBytes(8).toString('hex')].join('-');
  const seen: { auth?: string; encoding?: string }[] = [];
  const startUpstream = (groups: string) => new Promise<number>((resolve) => {
    const s = httpsMod.createServer({ key, cert, ecdhCurve: groups, minVersion: 'TLSv1.3' }, (req, res) => {
      seen.push({ auth: req.headers.authorization, encoding: req.headers['accept-encoding'] as string | undefined });
      if (req.url === '/big') return void res.writeHead(200, { 'content-type': 'text/plain' }).end('x'.repeat(4096));
      if (req.url === '/redirect') return void res.writeHead(302, { location: 'https://elsewhere.example/' }).end();
      const json = JSON.stringify({ echoed: req.headers.authorization });
      if (req.url === '/gzip') return void res.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'gzip' }).end(zlib.gzipSync(json));
      res.writeHead(200, { 'content-type': 'application/json', 'set-cookie': 'sid=1' }).end(json);
    });
    s.on('tlsClientError', () => { /* refused handshakes are expected */ });
    servers.push(s as unknown as import('tls').Server);
    s.listen(0, '127.0.0.1', () => resolve((s.address() as import('net').AddressInfo).port));
  });
  const pqPort = await startUpstream(`${PQ_TLS_GROUP}:X25519`);
  const classicalPort = await startUpstream('X25519');
  const authority = generateSigningKeyPair();
  const base = { authorityPublicKey: authority.publicKey, isLeaseActive: async () => true };
  throws(() => new EgressProxy({ ...base, requirePqTls: true, routes: [{ name: 'llm', upstream: `http://localhost:${pqPort}` }] }), 'requirePqTls refuses a plain http:// route at construction', 'TypeError');
  const events: EgressEvent[] = [];
  const proxy = new EgressProxy({
    ...base, requirePqTls: true, pqTlsCa: cert, maxResponseBytes: 1024, onEvent: (e) => events.push(e),
    routes: [
      { name: 'llm', upstream: `https://localhost:${pqPort}`, credential: { header: 'authorization', prefix: 'Bearer ', value: () => secret }, methods: ['GET'] },
      { name: 'old', upstream: `https://localhost:${classicalPort}`, methods: ['GET'] },
    ],
  });
  const proxyServer = httpMod.createServer({ maxHeaderSize: LEASE_HEADER_MAX_BYTES }, proxy.httpHandler());
  await new Promise<void>((done) => proxyServer.listen(0, '127.0.0.1', () => done()));
  try {
    const now = Date.now();
    const lease = signLease({ ...claims(), issuedAt: now, expiresAt: now + 60_000, scope: { tier: 'observe', tools: ['model_call'], destinations: ['llm', 'old'] } }, authority);
    const proxyUrl = `http://127.0.0.1:${(proxyServer.address() as import('net').AddressInfo).port}`;
    const get = async (p: string) => {
      const r = await fetch(`${proxyUrl}${p}`, { headers: { 'X-Network-AI-Lease': encodeLeaseHeader(lease) }, redirect: 'manual' });
      return { status: r.status, text: await r.text(), cookie: r.headers.get('set-cookie') };
    };
    const ok = await get('/llm/v1/chat');
    assert(ok.status === 200 && seen[0]?.auth === `Bearer ${secret}` && !ok.text.includes(secret) && ok.text.includes('[REDACTED]') && ok.cookie === null,
      'forwards over X25519MLKEM768 with the credential injected, then scrubbed from the response (cookies dropped)', JSON.stringify(ok));
    const gz = await get('/llm/gzip');
    assert(gz.status === 200 && gz.text.includes('[REDACTED]') && !gz.text.includes(secret), 'compressed upstream responses are decoded before scrubbing', gz.text);
    const redirect = await get('/llm/redirect');
    assert(redirect.status === 302, 'redirects are returned, never followed');
    const big = await get('/llm/big');
    assert(big.status === 502 && /too large/.test(big.text), 'the response size limit is enforced', JSON.stringify(big));
    const hits = seen.length;
    const old = await get('/old/v1/chat');
    assert(old.status === 502 && seen.length === hits && events.some((e) => e.route === 'old' && /post-quantum TLS handshake failed/.test(e.reason ?? '')),
      'a classical-only upstream is refused (no downgrade), and the refusal is audited', JSON.stringify(events.slice(-2)));
  } finally {
    await new Promise<void>((done) => proxyServer.close(() => done()));
  }
}

function testLegacyStrictMode(legacyWarnings: readonly string[]): void {
  section('Legacy keys: warned once per process, reported in audit mode, refused under enforce');
  // Runs last: strict mode can only be tightened for the rest of the process.
  const ed = generateKeyPairSync('ed25519');
  const events: AsiEvent[] = [];
  tightenAsiConfig({ mode: 'audit', sink: { record: (e) => { events.push(e); } } });
  withLegacy(() => {
    assert(verifyBytes(msg, signBytes(msg, ed.privateKey), ed.publicKey), 'audit mode still accepts legacy keys while they are allowed');
  });
  assert(events.some((e) => e.kind === 'crypto' && e.outcome === 'would-deny'), 'each legacy key use is reported to strict mode (would-deny)');
  tightenAsiConfig({ mode: 'enforce' });
  const prevEnv = process.env.NETWORK_AI_PQ_LEGACY;
  process.env.NETWORK_AI_PQ_LEGACY = 'allow';
  try {
    withLegacy(() => {
      assert(!legacyEd25519Allowed(), 'ASI_STRICT_MODE=enforce overrides the legacy allowance (policy and environment)');
      throws(() => signBytes(msg, ed.privateKey), 'legacy key refused for signing under enforce', 'LegacyKeyError');
      assert(!verifyBytes(msg, sign(null, msg, ed.privateKey), ed.publicKey), 'legacy signature refused for verifying under enforce');
    });
  } finally {
    if (prevEnv === undefined) delete process.env.NETWORK_AI_PQ_LEGACY; else process.env.NETWORK_AI_PQ_LEGACY = prevEnv;
  }
  assert(legacyWarnings.length === 1 && /NETWORK_AI_PQ_LEGACY=allow/.test(legacyWarnings[0] ?? ''), 'accepting legacy keys warns exactly once per process', String(legacyWarnings.length));
}

function testKeyRotation(): void {
  section('Key rotation: old key authorizes, new key proves possession');
  const k0 = generateSigningKeyPair();
  const k1 = generateSigningKeyPair();
  const k2 = generateSigningKeyPair();
  const r01 = signKeyRotation({ role: 'operator', reason: 'scheduled', now: T0 }, k0, k1);
  const v = verifyKeyRotation(r01, k0.publicKey, { role: 'operator', now: T0 });
  assert('key' in v && keyIdOf(v.key) === k1.keyId, 'rotation verifies and yields the new key');
  assert('error' in verifyKeyRotation(r01, k0.publicKey, { role: 'authority', now: T0 }), 'rotation for another role rejected');
  assert('error' in verifyKeyRotation(r01, k1.publicKey, { role: 'operator', now: T0 }), 'rotation that does not start at the current key rejected');
  assert('error' in verifyKeyRotation({ ...r01, newKey: { ...r01.newKey, signature: r01.signature } }, k0.publicKey, { role: 'operator', now: T0 }), 'missing proof of possession rejected');
  // Hijack attempt: the old key validly points trust at a victim key; the possession proof comes from another key.
  const victim = generateSigningKeyPair();
  const claims0 = { v: 'nai-rotation-v1' as const, role: 'operator' as const, fromKeyId: k0.keyId, toKeyId: victim.keyId, toPublicKeyPem: exportPublicKeyPem(victim.publicKey), issuedAt: T0 };
  const oldSig = signWith(claims0, k0);
  const fakePossession = signWith(claims0, k1);
  const hijacked = { rotation: claims0, alg: oldSig.alg, keyId: oldSig.keyId, signature: oldSig.signature, newKey: { alg: fakePossession.alg, keyId: victim.keyId, signature: fakePossession.signature } };
  const hv = verifyKeyRotation(hijacked, k0.publicKey, { role: 'operator', now: T0 });
  assert('error' in hv && /possession/.test(hv.error), 'rotation onto a key the signer does not hold rejected (proof of possession)', JSON.stringify(hv));
  assert('error' in verifyKeyRotation(r01, k0.publicKey, { role: 'operator', notBefore: T0, now: T0 }), 'rotation not newer than the previous one rejected');
  assert('error' in verifyKeyRotation(signKeyRotation({ role: 'operator', now: T0 + 3_600_000 }, k0, k1), k0.publicKey, { role: 'operator', now: T0 }), 'rotation dated in the future rejected');

  const r12 = signKeyRotation({ role: 'operator', now: T0 + 1000 }, k1, k2);
  assert(resolveRotatedKey(k0.publicKey, [r01, r12], 'operator', T0 + 2000).key && keyIdOf(resolveRotatedKey(k0.publicKey, [r01, r12], 'operator', T0 + 2000).key) === k2.keyId, 'chain k0 → k1 → k2 resolves to k2');
  throws(() => resolveRotatedKey(k0.publicKey, [r12, r01], 'operator', T0 + 2000), 'out-of-order chain rejected');
  const back = signKeyRotation({ role: 'operator', now: T0 + 2000 }, k2, k0);
  throws(() => resolveRotatedKey(k0.publicKey, [r01, r12, back], 'operator', T0 + 3000), 'chain returning to an earlier key rejected');
  throws(() => resolveRotatedKey(k0.publicKey, new Array(17).fill(r01), 'operator', T0), 'over-long chain rejected', 'TypeError');
  assert(keyIdOf(resolveRotatedKey(k0.publicKey, [], 'operator').key) === k0.keyId, 'empty chain keeps the anchor');

  // 6.x Ed25519 → hybrid migration is one rotation, verifiable only with legacy allowed.
  const legacy = withLegacy(() => generateEd25519KeyPair());
  const migrate = withLegacy(() => signKeyRotation({ role: 'operator', now: T0 }, legacy, k1));
  assert(withLegacy(() => 'key' in verifyKeyRotation(migrate, legacy.publicKey, { role: 'operator', now: T0 })), 'Ed25519 → hybrid migration verifies with legacy allowed');
  throws(() => withLegacy(() => signKeyRotation({ role: 'operator', now: T0 }, k1, generateEd25519KeyPair())), 'rotating onto an Ed25519-only key refused', 'TypeError');

  // Running authority moves to the new operator key.
  const authorityKey = generateSigningKeyPair();
  const authority = new LeaseAuthority({ operatorPublicKey: k0.publicKey, authorityKey, policy: signPolicy(policy(), k0), now: () => T0 + 10_000 });
  throws(() => authority.rotateOperatorKey(r01, 'runner'), 'only the operator role may rotate the operator key');
  assert(authority.rotateOperatorKey(r01, 'operator').keyId === k1.keyId && authority.operatorKeyId === k1.keyId, 'authority accepts the rotation');
  throws(() => authority.rotateOperatorKey(r01, 'operator'), 'replayed rotation rejected');
  throws(() => authority.installPolicy(signPolicy({ ...policy(), issuedAt: T0 + 1 }, k0), 'operator'), 'policy signed by the retired key rejected');
  authority.installPolicy(signPolicy({ ...policy(), issuedAt: T0 + 2 }, k1), 'operator');
  pass('policy signed by the new key accepted');
  throws(() => authority.rotateOperatorKey(signKeyRotation({ role: 'operator', now: T0 + 2000 }, k1, authorityKey), 'operator'), 'operator key may not become the authority key');
  const restarted = new LeaseAuthority({ operatorPublicKey: k0.publicKey, operatorKeyRotations: [r01, r12], authorityKey, policy: signPolicy(policy(), k2), now: () => T0 + 10_000 });
  assert(restarted.operatorKeyId === k2.keyId, 'authority starts from the anchor plus its rotation chain');
  throws(() => new LeaseAuthority({ operatorPublicKey: k0.publicKey, operatorKeyRotations: [r01, r12], authorityKey, policy: signPolicy(policy(), k0), now: () => T0 + 10_000 }), 'startup policy must be signed by the current key, not a retired one');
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
    const slhFile = writeKeyPair(dir, 'op-slh', 'slh-dsa-sha2-128s');
    assert(fs.readFileSync(slhFile.privateKeyPath, 'utf8').includes('BEGIN NAI SLH-DSA-SHA2-128S SEED'), 'keygen writes SLH-DSA key files on request');
    const slhPosture = runPostureChecks({ role: 'authority', privateKeyFiles: [slhFile.privateKeyPath], operatorPublicKey: readKeyPair(slhFile.privateKeyPath).publicKey });
    assert(slhPosture.checks.find((c) => c.id === 'post-quantum-keys')?.ok === true, 'posture accepts SLH-DSA hybrid keys');
    const bad = runPostureChecks({ role: 'authority', privateKeyFiles: [legacyFile] });
    const pq = bad.checks.find((c) => c.id === 'post-quantum-keys');
    assert(pq?.ok === false && pq.severity === 'fail' && pq.detail.includes('legacy.key'), 'posture fails on an Ed25519-only key file');
    const envBad = withLegacy(() => runPostureChecks({ role: 'proxy' }));
    assert(envBad.checks.find((c) => c.id === 'post-quantum-keys')?.ok === false, 'posture fails while legacy keys are allowed');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** Signatures made before a library update must stay valid after it. */
function testEarlierSignatures(): void {
  section('Signatures made with @noble/post-quantum 0.7.1');
  const message = Buffer.from(PQ_FIXTURE_MESSAGE);
  for (const f of PQ_FIXTURES_0_7_1) {
    const key = parsePublicKeyPem(f.publicKeyPem);
    const sig = Buffer.from(f.signature, 'base64');
    assert(keyIdOf(key) === f.keyId, `${f.scheme}: the public key parses to the same key id`);
    assert(verifyBytes(message, sig, key), `${f.scheme}: the signature verifies`);
    const changed = Buffer.from(sig);
    changed[changed.length - 1] ^= 1;
    assert(!verifyBytes(message, changed, key) && !verifyBytes(message, sig.subarray(0, -1), key) && !verifyBytes(Buffer.from('other'), sig, key), `${f.scheme}: a changed, shortened, or misapplied signature does not`);
  }
}

async function main(): Promise<void> {
  process.stdout.write('Post-quantum tests (hybrid signatures, split signing, TLS key exchange)\n');
  const legacyWarnings: string[] = [];
  process.on('warning', (w) => { if ((w as NodeJS.ErrnoException).code === 'NAI_PQ_LEGACY') legacyWarnings.push(w.message); });
  testHybrid();
  testDowngrade();
  testLegacyGate();
  testPem();
  testKnownAnswer();
  testEarlierSignatures();
  testSlhDsa();
  testSplitSigner();
  await testPqTls();
  testKeyRotation();
  testPerpetualArtifacts();
  testKeyFilesAndPosture();
  await new Promise((r) => setImmediate(r));
  testLegacyStrictMode(legacyWarnings);
  process.stdout.write(`\n${passed + failed} checks — ${passed} passed, ${failed} failed\n`);
  if (failed > 0) process.exit(1);
  process.stdout.write('ALL POST-QUANTUM TESTS PASSED ✓\n');
}

main().catch((err) => { process.stdout.write(`\nFATAL ${err instanceof Error ? err.stack : String(err)}\n`); process.exit(1); });
