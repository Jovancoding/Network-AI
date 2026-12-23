/**
 * test-phase22.ts — strict crypto and capability binding: every signature
 * verification path refuses Ed25519-only keys under ASI_STRICT_MODE=enforce,
 * forward secrecy is required there, a proof works once even when presented
 * concurrently and only for the exact call it names, and an assurance receipt
 * covers exactly what the checks saw.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as vm from 'vm';
import { spawnSync } from 'child_process';
import { randomBytes } from 'crypto';
import { AuthGuardian } from './index';
import { AgentChannel, AgentDirectory, AgentMessageError, generateAgentKeys, signAgentKeyCard, type AgentKeys } from './lib/agent-channel';
import { LockedBlackboard } from './lib/locked-blackboard';
import { SwarmTransportClient, SwarmTransportServer } from './lib/swarm-transport';
import { createAsiConfig, tightenAsiConfig } from './lib/asi/config';
import { CapabilityIssuer, ProofGate, SignedAttestationVerifier } from './lib/asi/proof-gate';
import type { FormalProof } from './lib/asi/types';
import { AgentIdentityIssuer, AssuranceGate, AssuranceVerifier, AuthorizationVerifier, DelayedFinality, SpotChecker, TrustLedger, assuranceChangeHash } from './lib/assurance';
import { signEvidence, snapshotEvidence, verifyEvidence } from './lib/defence/evidence';
import { MemoryAppendOnlyStore, OffHostReplicator, restoreDrill } from './lib/defence/recovery';
import { QuarantineManager, signQuarantineRelease } from './lib/defence/quarantine';
import { exportPublicKeyPem, HYBRID_ALG, parsePublicKeyPem, setPostQuantumPolicy, signBytes, verifyBytes, verifyHex, type HybridPrivateKey } from './lib/pq-crypto';
import { loadAuthorityState, saveAuthorityState } from './lib/perpetual/authority-state';
import { SignedQuoteVerifier, signQuote } from './lib/perpetual/attestation';
import { BudgetBalancer, signBudgetPolicy } from './lib/perpetual/budget-balancer';
import { signCapabilityEval, verifyCapabilityEval } from './lib/perpetual/capability-eval';
import { signCheckpoint, verifyCheckpoint } from './lib/perpetual/checkpoint';
import { BPF_PROGRAM_KINDS, signBpfManifest, verifyBpfManifest } from './lib/perpetual/ebpf';
import { GuardedPaths, signGuardedApproval } from './lib/perpetual/guarded-paths';
import { signKeyRotation, verifyKeyRotation } from './lib/perpetual/key-rotation';
import { MerkleAuditLog, verifyTreeHead } from './lib/perpetual/merkle-audit';
import {
  generateEd25519KeyPair, generateSigningKeyPair, KeyObjectSigner, signLease, signPolicy, verifyLease, verifyLeaseQuorum, verifySignedPolicy,
  type LeaseClaims, type RenewalPolicy, type SigningKeyPair,
} from './lib/perpetual';
import { signWith, verifyCanonical } from './lib/perpetual/signing';

let passed = 0;
let failed = 0;
const failures: string[] = [];
function pass(label: string) { passed++; process.stdout.write(`  ✓ ${label}\n`); }
function fail(label: string, reason: string) { failed++; failures.push(`${label}: ${reason}`); process.stdout.write(`  ✗ ${label} — ${reason}\n`); }
function assert(cond: boolean, label: string, detail = '') { if (cond) pass(label); else fail(label, detail || 'assertion failed'); }
function section(name: string) { process.stdout.write(`\n${name}\n`); }
async function errorOf(fn: () => unknown): Promise<string> { try { await fn(); return ''; } catch (e) { return (e as Error).message || 'error'; } }

const OFF = createAsiConfig({ mode: 'off' });
const ENFORCE = createAsiConfig({ mode: 'enforce' });
const dirs: string[] = [];
function tmp(): string { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-p22-')); dirs.push(d); return d; }

// ── Proofs ───────────────────────────────────────────────────────────────────

async function testProofBinding(): Promise<void> {
  section('A proof is good for one exact call, once');
  const pair = generateSigningKeyPair();
  const issuer = new CapabilityIssuer('ops', { alg: HYBRID_ALG, privateKey: pair.privateKey as HybridPrivateKey });
  const verifier = new SignedAttestationVerifier([{ name: 'ops', alg: HYBRID_ALG, key: pair.publicKey }]);
  const gate = new ProofGate({ gatedTools: ['pay', 'read'], verifiers: [verifier] }, ENFORCE);
  const args = { to: 'acme', amount: 10 };
  const check = (proof: FormalProof, over: { tool?: string; args?: unknown; agentId?: string } = {}) => gate.check({ tool: 'pay', args, agentId: 'a1', proof, ...over });
  assert((await check(issuer.issue('pay', args, 'a1'))).allowed, 'the proof as issued is accepted');

  // Change one field at a time; the request itself stays the same, or is changed to match.
  const now = Date.now();
  const mutations: [string, (p: FormalProof) => void, { tool?: string; args?: unknown; agentId?: string }?][] = [
    ['tool', (p) => { p.binding.tool = 'read'; }, { tool: 'read' }],
    ['argsHash', (p) => { p.binding.argsHash = issuer.issue('pay', { to: 'acme', amount: 11 }, 'a1').binding.argsHash; }, { args: { to: 'acme', amount: 11 } }],
    ['agentId', (p) => { p.binding.agentId = 'a2'; }, { agentId: 'a2' }],
    ['nonce', (p) => { p.binding.nonce = randomBytes(16).toString('hex'); }],
    ['issuedAt', (p) => { p.binding.issuedAt = now - 1; }],
    ['expiresAt', (p) => { p.binding.expiresAt += 60_000; }],
    ['short nonce', (p) => { p.binding.nonce = 'short'; }],
    ['signer', (p) => { (p as { signer: string }).signer = 'other'; }],
    ['alg', (p) => { (p as { alg: string }).alg = 'hmac-sha256'; }],
    ['signature', (p) => { const s = (p as { signature: string }).signature; (p as { signature: string }).signature = (s[0] === '0' ? '1' : '0') + s.slice(1); }],
  ];
  for (const [field, change, request] of mutations) {
    const p = JSON.parse(JSON.stringify(issuer.issue('pay', args, 'a1'))) as FormalProof;
    change(p);
    assert(!(await check(p, request)).allowed, `refused when only its ${field} changes`);
  }

  const shared = issuer.issue('pay', args, 'a1');
  const slow = { name: 'slow', kinds: ['signed-attestation'] as const, verify: async (p: FormalProof, e: FormalProof['binding']) => { await new Promise((r) => setTimeout(r, 20)); return verifier.verify(p, e); } };
  const racing = new ProofGate({ gatedTools: ['pay'], verifiers: [slow] }, ENFORCE);
  const results = await Promise.all([1, 2, 3, 4].map(() => racing.check({ tool: 'pay', args, agentId: 'a1', proof: shared })));
  assert(results.filter((r) => r.allowed).length === 1, 'presented four times at once, it is accepted exactly once', String(results.filter((r) => r.allowed).length));

  // The proof expires while a slow verifier is still working, and its nonce is forgotten meanwhile.
  const delays = [40, 200];
  const uneven = { name: 'uneven', kinds: ['signed-attestation'] as const, verify: async (p: FormalProof, e: FormalProof['binding']) => { await new Promise((r) => setTimeout(r, delays.shift() ?? 0)); return verifier.verify(p, e); } };
  const slowGate = new ProofGate({ gatedTools: ['pay'], verifiers: [uneven] }, ENFORCE);
  const brief = issuer.issue('pay', args, 'a1', 100);
  const both = [1, 2].map(() => slowGate.check({ tool: 'pay', args, agentId: 'a1', proof: brief }));
  const firstOfTwo = await both[0]!;
  await new Promise((r) => setTimeout(r, 100));
  await slowGate.check({ tool: 'pay', args, agentId: 'a1', proof: issuer.issue('pay', args, 'a1') });
  assert(firstOfTwo.allowed && !(await both[1]!).allowed, 'a proof that expires while it is being verified is refused, and cannot be spent twice');

  // A proof object that answers differently on later reads.
  const good = issuer.issue('pay', args, 'a1');
  let reads = 0;
  const shifty = { ...good, binding: { ...good.binding, get nonce() { reads++; return reads <= 4 ? good.binding.nonce : randomBytes(16).toString('hex'); } } } as unknown as FormalProof;
  const first = await check(shifty);
  const again = await check(good);
  assert(!(first.allowed && again.allowed), 'a proof object with changing fields cannot be spent twice');
}

// ── Assurance ────────────────────────────────────────────────────────────────

async function testAssuranceSnapshot(): Promise<void> {
  section('An assurance receipt covers exactly what the checks saw');
  const key = generateSigningKeyPair();
  let seen: unknown;
  const gate = new AssuranceGate({ checks: [{ name: 'look', check: (c) => { seen = c.value; return { allow: true }; } }], signingKey: key });
  const base = { change_id: 'c1', key: 'k', source_agent: 'a', previous_hash: null };
  let reads = 0;
  const shifty = { ...base, get value() { return ++reads === 1 ? 'harmless' : 'evil'; } };
  const d = await gate.review(shifty as never);
  assert(d.allowed && seen === 'harmless' && d.receipt!.changeHash === assuranceChangeHash({ ...base, value: 'harmless' } as never), 'a getter that changes its answer: the receipt is for the value that was checked');
  const nested = { a: { b: 1 } };
  const late = new AssuranceGate({ checks: [{ name: 'wait', check: async () => { nested.a.b = 2; return { allow: true }; } }], signingKey: key });
  const r = await late.review({ ...base, value: nested } as never);
  assert(r.receipt!.changeHash === assuranceChangeHash({ ...base, value: { a: { b: 1 } } } as never), 'a value changed during the review does not end up in the receipt');
  const meddling = new AssuranceGate({ checks: [{ name: 'edit', check: (c) => { (c.value as { x: number }).x = 2; return { allow: true }; } }], signingKey: key });
  assert(!(await meddling.review({ ...base, value: { x: 1 } } as never)).allowed, 'a check cannot alter the change either');
  for (const [label, value] of [['a function', () => 1], ['a Map', new Map([['x', 'harmless']])], ['a Set', new Set([1])], ['a nested Map', { a: [new Map()] }], ['an invalid date', new Date(NaN)], ['a buffer', { b: Buffer.from('IGNORE') }], ['a data view', new DataView(new ArrayBuffer(2))], ['an array with a hidden property', Object.assign([1], { note: 'IGNORE' })], ['an array with a number that is no index', Object.assign([1], { 4294967295: 'IGNORE' })]] as const) {
    const r2 = await gate.review({ ...base, value } as never);
    assert(!r2.allowed && r2.results[0]?.name === 'snapshot' && r2.receipt === undefined, `a value holding ${label} is vetoed, because the checks could not see it`);
  }
  const loop: Record<string, unknown> = {};
  loop['self'] = loop;
  assert(!(await gate.review({ ...base, value: loop } as never)).allowed, 'a cyclic value is vetoed, not thrown');
  const dated = await gate.review({ ...base, value: { t: new Date(0) } } as never);
  assert(dated.allowed && dated.receipt!.changeHash === assuranceChangeHash({ ...base, value: { t: '1970-01-01T00:00:00.000Z' } } as never), 'a date is reviewed and signed as its text');

  const receiptCheck = new AssuranceVerifier([key.publicKey]);
  const withDate = { ...base, value: { t: new Date(0) } } as never;
  assert(receiptCheck.check((await gate.review(withDate)).receipt, withDate) === null, 'a receipt verifies against the same change it was issued for, dates included');
  assert(receiptCheck.check((await gate.review({ ...base, value: { m: {} } } as never)).receipt, { ...base, value: { m: new Map([['x', 'EVIL']]) } } as never) !== null, 'and not against one with content the checks could not see');
  const foreign = vm.runInNewContext('({ a: { b: [1, new Date(0)] } })') as unknown;
  assert((await gate.review({ ...base, value: foreign } as never)).allowed, 'plain objects from another realm are plain');

  const ids = new AgentIdentityIssuer(randomBytes(32));
  const board = new LockedBlackboard(tmp(), { assurance: new AssuranceVerifier([key.publicKey]), identity: ids });
  let refusal = '';
  try { board.proposeAs(ids.issue('a'), 'k', { m: new Map([['x', 1]]) }); } catch (e) { refusal = (e as Error).message; }
  assert(/Map/.test(refusal), 'the blackboard refuses such a value when it is proposed', refusal);
  assert(await errorOf(() => board.proposeAs(ids.issue('a'), 'k', { b: new Uint8Array([1, 2]) })) !== '', 'and a buffer, whose bytes a reader could change after the commit');
  const changeId = board.proposeAs(ids.issue('a'), 'k', { t: new Date(0), n: { x: 1 } });
  const v = await board.validateWithAssurance(changeId, gate);
  assert(v.validated && board.commit(changeId, undefined, v.receipt).success && JSON.stringify(board.read('k')?.value) === '{"t":"1970-01-01T00:00:00.000Z","n":{"x":1}}', 'and stores ordinary data, with dates as text');

  const ledger = new TrustLedger({ authorizations: new AuthorizationVerifier({ operator: [key.publicKey] }) });
  const rolls = [0.049, 0, 0.051];
  const spot = new SpotChecker({ bank: [{ id: 'q', task: 'probe', expected: 'x' }], ledger, random: () => rolls.shift() ?? 1 });
  assert(spot.issue('a', 'real').probed && !spot.issue('a', 'real').probed, 'by default one task in twenty is a known-answer probe');
}

// ── Forward secrecy ──────────────────────────────────────────────────────────

async function testForwardSecrecy(): Promise<void> {
  section('Forward secrecy is required in strict mode');
  const authority = generateSigningKeyPair();
  const alice = generateAgentKeys('alice');
  const bob = generateAgentKeys('bob');
  const directory = (now?: () => number) => { const d = new AgentDirectory({ authorityKeys: [authority.publicKey], now }); d.add(signAgentKeyCard(alice, authority)); d.add(signAgentKeyCard(bob, authority)); return d; };
  const code = (fn: () => unknown): string => { try { fn(); return ''; } catch (e) { return e instanceof AgentMessageError ? e.code : (e as Error).message; } };
  const channel = (keys: AgentKeys, d: AgentDirectory, asi = ENFORCE, over: Record<string, unknown> = {}) => new AgentChannel({ keys, directory: d, asi, ...over });

  const d1 = directory();
  const a = channel(alice, d1);
  const b = channel(bob, d1);
  assert(a.forwardSecrecyRequired && d1.lookup('alice')?.kemKeyId !== undefined, 'a strict channel publishes a prekey as soon as it is created');
  assert(b.open(a.seal('bob', { n: 1 })).kemKeyId !== undefined, 'strict channels talk with prekeys');
  const d2 = directory();
  const oldStyle = new AgentChannel({ keys: alice, directory: d2, asi: OFF });
  const toCard = oldStyle.seal('bob', { n: 2 });
  assert(code(() => b.open(toCard)) === 'forward-secrecy-required', 'a message encrypted to the long-term key is refused');
  const lone = channel(alice, directory());
  assert(/no current prekey for bob/.test(code(() => lone.seal('bob', 1))), 'and none is sent');
  assert(channel(alice, directory(), ENFORCE, { requireForwardSecrecy: false }).forwardSecrecyRequired, 'requireForwardSecrecy: false does not switch it off');
  assert(!oldStyle.forwardSecrecyRequired && d2.lookup('alice')?.kemKeyId === undefined && new AgentChannel({ keys: bob, directory: d2, asi: OFF }).open(toCard).encrypted, 'outside strict mode nothing changes');

  // The schedule: with a short lifetime and real time, a new prekey appears without any traffic.
  let clock = Date.now();
  const d3 = directory(() => clock);
  const scheduled = new AgentChannel({ keys: alice, directory: d3, asi: ENFORCE, prekeyTtlMs: 5 * 60_000, now: () => clock });
  const firstId = d3.lookup('alice')?.kemKeyId;
  clock += 3 * 60_000;
  scheduled.rotatePrekeyIfDue();
  const secondId = d3.lookup('alice')?.kemKeyId;
  assert(firstId !== undefined && secondId !== undefined && firstId !== secondId, 'the prekey is replaced once half its lifetime has passed, without traffic');
  assert((scheduled as unknown as { rotateTimer: unknown }).rotateTimer !== null && (oldStyle as unknown as { rotateTimer: unknown }).rotateTimer === null, 'strict channels run a schedule, others do not');
  const realSetInterval = globalThis.setInterval;
  let tick: (() => void) | undefined;
  (globalThis as { setInterval: unknown }).setInterval = (fn: () => void) => { tick = fn; return { unref() { /* stand-in */ } }; };
  const d4 = directory(() => clock);
  let ticking: AgentChannel;
  try { ticking = new AgentChannel({ keys: alice, directory: d4, asi: ENFORCE, prekeyTtlMs: 5 * 60_000, now: () => clock }); } finally { globalThis.setInterval = realSetInterval; }
  const beforeTick = d4.lookup('alice')?.kemKeyId;
  clock += 3 * 60_000;
  tick!();
  assert(beforeTick !== undefined && d4.lookup('alice')?.kemKeyId !== undefined && d4.lookup('alice')?.kemKeyId !== beforeTick, 'the timer itself replaces the prekey');

  // Several channels for one agent: the newest wins, an older one stands down, and a lost prekey comes back.
  const d5 = directory(() => clock);
  const make = (keys: AgentKeys) => new AgentChannel({ keys, directory: d5, asi: ENFORCE, prekeyTtlMs: 60 * 60_000, now: () => clock });
  const forgotten = make(bob);
  clock += 20 * 60_000;
  const current = make(bob);
  const sender = make(alice);
  clock += 15 * 60_000;
  forgotten.rotatePrekeyIfDue();
  assert(JSON.stringify(current.open(sender.seal('bob', { n: 1 })).payload) === '{"n":1}', 'an older channel that was never closed does not take the prekey over');
  make(bob).close();
  assert(d5.lookup('bob')?.kemKeyId === undefined, 'a short-lived second channel leaves no dead prekey behind');
  current.rotatePrekeyIfDue();
  assert(current.open(sender.seal('bob', { n: 2 })).kemKeyId !== undefined, 'and the remaining channel publishes its own again at the next tick');
  assert(/maxTtlMs is too long/.test(await errorOf(() => new AgentChannel({ keys: alice, directory: d5, asi: ENFORCE, prekeyTtlMs: 5 * 60_000, maxTtlMs: 24 * 60 * 60_000 }))), 'settings that would exhaust the live prekeys are refused at the start');
  for (const c of [a, b, lone, oldStyle, scheduled, ticking, forgotten, current, sender]) c.close();
  assert(d1.lookup('alice') !== null && d1.lookup('alice')?.kemKeyId === undefined, 'a closed channel withdraws its prekey, so nobody encrypts to a key that is gone');

  const script = `require('ts-node/register');
    const { AgentChannel, AgentDirectory, generateAgentKeys, signAgentKeyCard } = require('./lib/agent-channel');
    const { generateSigningKeyPair } = require('./lib/perpetual'); const { createAsiConfig } = require('./lib/asi/config');
    const auth = generateSigningKeyPair(); const keys = generateAgentKeys('a'); const directory = new AgentDirectory({ authorityKeys: [auth.publicKey] }); directory.add(signAgentKeyCard(keys, auth));
    let gone = 0; const reg = new FinalizationRegistry(() => { gone++; });
    for (const mode of ['enforce', 'off']) (() => { const c = new AgentChannel({ keys, directory, asi: createAsiConfig({ mode }) }); if (mode === 'off') c.rotatePrekey(); reg.register(c, 0); })();
    (async () => { for (let i = 0; i < 50 && gone < 2; i++) { await new Promise((r) => setTimeout(r, 20)); gc(); } console.log('gone=' + gone); })();`;
  const dropped = spawnSync(process.execPath, ['--expose-gc', '-e', script], { cwd: __dirname, encoding: 'utf8', timeout: 120_000, env: { ...process.env, ASI_STRICT_MODE: '' } });
  assert(dropped.stdout.includes('gone=2') && dropped.status === 0, 'a channel dropped without close() is freed, and no timer keeps the process alive', dropped.stdout + dropped.stderr.slice(-300));

  // Over the network: the prekey exchange makes the strict default work without configuration.
  const serverChannel = channel(bob, directory());
  const server = new SwarmTransportServer({ port: 0, channel: serverChannel });
  server.register('echo', async (p) => p);
  await server.start();
  try {
    const port = ((server as unknown as { server: { address(): { port: number } } }).server.address()).port;
    const clientChannel = channel(alice, directory());
    const client = new SwarmTransportClient({ url: `http://127.0.0.1:${port}`, channel: clientChannel, serverId: 'bob' });
    assert(JSON.stringify(await client.call('echo', { x: 1 })) === '{"x":1}', 'the first call between strict nodes works, because prekeys are exchanged first');
    assert(JSON.stringify(await client.call('echo', { x: 2 })) === '{"x":2}', 'and so do later calls');
    let runs = 0;
    server.register('count', async () => ++runs);
    serverChannel.directory.dropPrekey('alice');
    const lost = await errorOf(() => client.call('count'));
    assert(lost !== '' && runs === 0 && (await client.call('count')) === 1, 'a caller whose prekey the server lost is refused before the handler runs, and the next call works');
    const fresh = channel(alice, directory());
    const together = new SwarmTransportClient({ url: `http://127.0.0.1:${port}`, channel: fresh, serverId: 'bob' });
    const three = await Promise.allSettled([1, 2, 3].map((x) => together.call('echo', { x })));
    assert(three.every((t) => t.status === 'fulfilled'), 'several first calls at once all work', JSON.stringify(three.map((t) => (t.status === 'rejected' ? String(t.reason) : 'ok'))));
    fresh.close();
    clientChannel.close();
  } finally {
    await server.stop();
    serverChannel.close();
    const c2 = channel(alice, directory());
    const offline = new SwarmTransportClient({ url: 'http://127.0.0.1:9', channel: c2, serverId: 'bob' });
    const why = await errorOf(() => offline.call('echo'));
    assert(/no prekey from bob.*: ./.test(why) && /no prekey from bob.*: ./.test(await errorOf(() => offline.call('echo'))), 'an unreachable server is reported as such, and asked again at the next call', why);
    c2.close();
  }
}

// ── Legacy keys ──────────────────────────────────────────────────────────────

const T0 = Date.now();
function policy(): RenewalPolicy {
  return { v: 'nai-policy-v1', policyId: 'p', issuedAt: T0, leaseTtlMs: 60_000, autoRenew: true, heartbeatMaxAgeMs: 30_000, scope: { tier: 'observe', tools: ['model_call'] }, budget: { runCeilingUsd: 1, runCeilingTokens: 1000 }, stopWhen: {} };
}
function claims(): LeaseClaims {
  return { v: 'nai-lease-v1', leaseId: 'lease_000000000000000000000000', runId: 'run', sequence: 1, issuedAt: T0, expiresAt: T0 + 600_000, scope: { tier: 'observe', tools: ['model_call'] }, budget: { runCeilingUsd: 1, runCeilingTokens: 1000 }, policyHash: 'h', nonce: 'n' };
}

/** One entry per place a signature is verified: returns true when a correctly signed artifact is accepted. */
async function verificationPaths(k: SigningKeyPair): Promise<[string, () => boolean | Promise<boolean>][]> {
  const pub = k.publicKey;
  const data = Buffer.from('x');
  const raw = signBytes(data, k.privateKey);
  const signedValue = signWith({ a: 1 }, k);
  const pem = exportPublicKeyPem(pub);
  const proof = new CapabilityIssuer('ops', { alg: 'ed25519', privateKey: k.privateKey as never }).issue('t', {}, 'a');
  const guardian = new AuthGuardian({ algorithm: 'ed25519', trustConfigPath: path.join(tmp(), 'trust.json'), auditLogPath: path.join(tmp(), 'audit.jsonl') });
  const guardianSigner = guardian as unknown as { signingKey: SigningKeyPair['privateKey'] };
  const token = `payload.${signBytes(Buffer.from('payload'), guardianSigner.signingKey).toString('base64url')}`;
  const bundle = path.join(tmp(), 'bundle');
  const source = path.join(tmp(), 's.txt');
  fs.writeFileSync(source, 's');
  snapshotEvidence({ sources: [source], outDir: bundle });
  signEvidence(bundle, k);
  const stored = new Map<string, string>();
  const target = { put: async (n: string, b: string) => { stored.set(n, b); }, get: async (n: string) => stored.get(n) ?? null };
  const store = new MemoryAppendOnlyStore();
  await store.append('one');
  await new OffHostReplicator({ store, target: target as never, storeId: 's1', signer: k }).replicate();
  const quote = signQuote('m', 'n1', k);
  const quoteVerifier = new SignedQuoteVerifier(pub);
  const stateOpts = { file: path.join(tmp(), 'state.json') };
  saveAuthorityState(stateOpts, k, { x: 1 }, 1, T0);
  const budget = signBudgetPolicy({ v: 'nai-budget-v1', policyId: 'b', issuedAt: T0, ceilingUsd: 1, ceilingTokens: 1, sources: [] }, k);
  const ev = signCapabilityEval({ v: 'nai-capeval-v1', evalId: 'e', suite: 's', scores: { s: 1 }, evaluatedAt: T0 }, k);
  const hash = 'a'.repeat(64);
  const checkpoint = signCheckpoint({ policyHash: hash, scope: { all: true }, now: T0 }, k);
  const bpf = signBpfManifest({ v: 'nai-bpf-manifest-v1', issuedAt: T0, objects: [{ file: 'a.o', sha256: hash, programs: [BPF_PROGRAM_KINDS[0]] }] }, k);
  const log = new MerkleAuditLog();
  log.append({ a: 1 });
  const head = log.signTreeHead(k);
  const rotation = signKeyRotation({ role: 'operator', now: T0 }, k, generateSigningKeyPair());
  const signedPolicy = signPolicy(policy(), k);
  const lease = signLease(claims(), k);
  const guardedPaths = new GuardedPaths({ operatorPublicKey: pub, projectRoot: tmp() });
  const approval = signGuardedApproval({ kind: 'path', name: 'package.json' }, 'c', k);
  const quarantine = new QuarantineManager({ operatorPublicKey: pub });
  const record = await quarantine.quarantine({ agentId: 'bad', reason: 'r', source: 's' });
  const release = signQuarantineRelease({ quarantineId: record.id, agentId: 'bad', note: 'ok' }, k);
  return [
    ['verifyBytes', () => verifyBytes(data, raw, pub)],
    ['verifyHex', () => verifyHex(data, raw.toString('hex'), pub)],
    ['verifyCanonical', () => verifyCanonical({ a: 1 }, signedValue.signature, pub, signedValue.alg)],
    ['parsePublicKeyPem', () => Boolean(parsePublicKeyPem(pem))],
    ['renewal policy', () => verifySignedPolicy(signedPolicy, pub) === null],
    ['lease', () => verifyLease(lease, pub, T0) === null],
    ['lease quorum', () => verifyLeaseQuorum(lease, [pub], 1, T0) === null],
    ['capability proof', () => new SignedAttestationVerifier([{ name: 'ops', alg: 'ed25519', key: pub }]).verify(proof, proof.binding).valid],
    ['AuthGuardian grant token', () => guardian.verifyTokenSignature(token)],
    ['incident evidence', () => verifyEvidence(bundle, pub).ok],
    ['off-host replica', async () => (await restoreDrill({ target: target as never, storeId: 's1', publicKey: pub })).ok],
    ['attestation quote', () => quoteVerifier.verify(quote, 'n1').ok],
    ['authority state', () => { const s = loadAuthorityState(stateOpts, pub).status; return s !== 'fault' && s !== 'missing'; }],
    ['budget policy', () => Boolean(new BudgetBalancer({ operatorPublicKey: pub, policy: budget }))],
    ['capability evaluation', () => verifyCapabilityEval(ev, { evaluatorPublicKeysPem: [pem], thresholds: { s: { min: 0 } }, maxAgeMs: 600_000 } as never, T0) === null],
    ['checkpoint', () => verifyCheckpoint(checkpoint, pub, hash, T0) === null],
    ['BPF manifest', () => verifyBpfManifest(bpf, pub) === null],
    ['audit tree head', () => verifyTreeHead(head, pub) === null],
    ['key rotation', () => 'key' in verifyKeyRotation(rotation, pub, { role: 'operator', now: T0 })],
    ['quarantine release', async () => { await quarantine.release(release); return true; }],
    ['guarded approval', () => { guardedPaths.approve(approval); return true; }],
  ];
}

async function testLegacyPaths(): Promise<void> {
  section('No verification path accepts an Ed25519-only key in strict mode');
  const hybridOnly = generateEd25519KeyPair();
  assert(await errorOf(() => new AgentDirectory({ authorityKeys: [hybridOnly.publicKey] })) !== '' && await errorOf(() => new AuthorizationVerifier({ operator: [hybridOnly.publicKey] })) !== ''
    && await errorOf(() => new AssuranceVerifier([hybridOnly.publicKey])) !== '' && await errorOf(() => new DelayedFinality({ approvers: { keys: [hybridOnly.publicKey], threshold: 1 } })) !== '',
  'directories, authorizations, assurance receipts, and stage approvals never accept one, in any mode');

  setPostQuantumPolicy({ allowLegacyEd25519: true });
  const legacy = generateEd25519KeyPair();
  const accept = await verificationPaths(legacy);
  const consumed = new Set(['quarantine release', 'guarded approval']); // single use: checked below on a second set
  for (const [name, run] of accept) assert(await run(), `${name}: accepted while the operator allows legacy keys (so the refusal below is about the key)`);
  const refuse = await verificationPaths(legacy);

  process.env.NETWORK_AI_PQ_LEGACY = 'allow';
  const authority = generateSigningKeyPair();
  const [x, y] = [generateAgentKeys('x'), generateAgentKeys('y')];
  const dir = new AgentDirectory({ authorityKeys: [authority.publicKey] });
  dir.add(signAgentKeyCard(x, authority));
  dir.add(signAgentKeyCard(y, authority));
  const early = [new AgentChannel({ keys: x, directory: dir }), new AgentChannel({ keys: y, directory: dir })];
  tightenAsiConfig({ mode: 'enforce' });
  assert(early[1]!.open(early[0]!.seal('y', 1)).kemKeyId !== undefined, 'channels created before strict mode is turned on switch to prekeys with it');
  for (const c of early) c.close();
  for (const [name, run] of refuse) {
    let accepted = false;
    try { accepted = await run(); } catch { accepted = false; }
    assert(!accepted, `${name}: refused in strict mode${consumed.has(name) ? ' (unused artifact)' : ''}`);
  }
  assert(await errorOf(() => new KeyObjectSigner(legacy.privateKey)) !== '' || await errorOf(() => signWith({ a: 1 }, legacy)) !== '', 'signing with one is refused too');
  delete process.env.NETWORK_AI_PQ_LEGACY;
  setPostQuantumPolicy({ allowLegacyEd25519: null });
}

function testVerificationInventory(): void {
  section('Every verification goes through the shared check');
  const files: string[] = [];
  const walk = (dir: string): void => { for (const e of fs.readdirSync(dir, { withFileTypes: true })) { const p = path.join(dir, e.name); if (e.isDirectory()) walk(p); else if (e.name.endsWith('.ts')) files.push(p); } };
  for (const d of ['lib', 'adapters', 'bin']) walk(path.join(__dirname, d));
  files.push(path.join(__dirname, 'index.ts'), path.join(__dirname, 'security.ts'));
  const direct = files.filter((f) => path.basename(f) !== 'pq-crypto.ts').filter((f) => {
    const text = fs.readFileSync(f, 'utf8');
    return /\bcreateVerify\b|\bcrypto\.verify\s*\(|import\s*\{[^}]*\bverify\b[^}]*\}\s*from\s*'(?:node:)?crypto'/.test(text);
  }).map((f) => path.relative(__dirname, f));
  assert(direct.length === 0, 'only lib/pq-crypto.ts calls the raw signature check', direct.join(', '));
}

async function main(): Promise<void> {
  process.stdout.write('Strict crypto and capability binding\n');
  await testProofBinding();
  await testAssuranceSnapshot();
  await testForwardSecrecy();
  testVerificationInventory();
  await testLegacyPaths(); // last: strict mode cannot be lowered again in this process
  for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
  process.stdout.write(`\n${passed} passed, ${failed} failed\n`);
  if (failed > 0) {
    for (const f of failures) process.stdout.write(`  - ${f}\n`);
    process.exit(1);
  }
}

main().catch((e) => { process.stdout.write(`  ✗ ${String((e as Error).stack ?? e)}\n`); process.exit(1); });
