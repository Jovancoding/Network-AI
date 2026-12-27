/**
 * test-perpetual.ts — Perpetual Runtime Phase 1: lease authority, lease guard,
 * egress proxy, and their integration hooks.
 *
 * Invariants under test:
 * - I1: an external stop always works without agent cooperation (revoke, pause,
 *   dead-man switch on expiry / unreachable authority, egress cut-off).
 * - Agents cannot mint, extend, or widen their own lease.
 * - Sentries can only tighten or stop; only the operator can resume or loosen.
 *
 * No secrets are hard-coded: keys and role secrets are generated at runtime.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as http from 'http';
import { randomBytes } from 'crypto';
import { spawn, spawnSync, type ChildProcess } from 'child_process';
import type { AddressInfo } from 'net';
import {
  BudgetBalancer,
  EgressProxy,
  FileConversationLog,
  listConversationLogs,
  readConversationLog,
  GuardedPaths,
  HttpLeaseTransport, HttpSentryControl,
  LeaseAuthority,
  LeaseError,
  LeaseGuard,
  exportPublicKeyPem,
  ROLE_SECRET_ENV,
  encodeLeaseHeader,
  generateSigningKeyPair,
  parsePublicKeyPem,
  keyIdOf,
  loadRoutes,
  readKeyPair,
  readPublicKey,
  readRoleSecrets,
  signLease,
  signPolicy,
  validatePolicy,
  verifyLease,
  verifySignedPolicy,
  writeKeyPair,
  SoftwareAnchor,
  TRIPWIRE_SOURCE,
  pcrExtend,
  signKeyRotation,
} from './lib/perpetual';
import { withCaution } from './lib/caution';
import type { ConversationEntry, ConversationRecorder, EgressEvent, EgressRoute, Heartbeat, LeaseAuthorityOptions, LeaseDecision, LeaseTransport, RenewalPolicy, SignedBudgetPolicy, SignedGuardedApproval, SignedLease, SignedPolicy } from './lib/perpetual';
import { AgentRuntime } from './lib/agent-runtime';
import { GovernedModelGateway } from './lib/model-gateway';
import { LockedBlackboard } from './lib/locked-blackboard';

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

let passed = 0;
let failed = 0;
const failures: string[] = [];
function pass(label: string) { passed++; process.stdout.write(`  ✓ ${label}\n`); }
function fail(label: string, reason: string) { failed++; failures.push(`${label}: ${reason}`); process.stdout.write(`  ✗ ${label} — ${reason}\n`); }
function assert(cond: boolean, label: string, detail = '') { if (cond) pass(label); else fail(label, detail || 'assertion failed'); }
function section(name: string) { process.stdout.write(`\n${name}\n`); }
function throwsSync(fn: () => unknown, label: string, check?: (e: unknown) => boolean): void {
  try { fn(); fail(label, 'expected throw'); } catch (e) { assert(!check || check(e), label, e instanceof Error ? e.message : String(e)); }
}
async function rejects(fn: () => Promise<unknown>, label: string, check?: (e: unknown) => boolean): Promise<void> {
  try { await fn(); fail(label, 'expected rejection'); } catch (e) { assert(!check || check(e), label, e instanceof Error ? e.message : String(e)); }
}
const secret = () => randomBytes(32).toString('hex');

/** Controllable clocks shared by authority and guard. */
class Clock {
  wall = 1_800_000_000_000;
  mono = 1_000;
  advance(ms: number) { this.wall += ms; this.mono += ms; }
}

function basePolicy(overrides: Partial<RenewalPolicy> = {}, issuedAt = 1_800_000_000_000): RenewalPolicy {
  return {
    v: 'nai-policy-v1',
    policyId: `policy-${issuedAt}`,
    issuedAt,
    leaseTtlMs: 60_000,
    autoRenew: true,
    heartbeatMaxAgeMs: 30_000,
    scope: { tier: 'standard', tools: ['shell_exec', 'file_write', 'model_call', 'blackboard_write'], paths: ['data/work'], destinations: ['llm'] },
    budget: { runCeilingUsd: 10, runCeilingTokens: 1_000_000 },
    stopWhen: { sentryAlertAtOrAbove: 'critical', onCanaryFailure: true, onHealthFailing: true },
    ...overrides,
  };
}

function setup(overrides: Partial<RenewalPolicy> = {}, realTime = false) {
  const clock = new Clock();
  if (realTime) clock.wall = Date.now();
  const operator = generateSigningKeyPair();
  const authorityKey = generateSigningKeyPair();
  const events: string[] = [];
  const authority = new LeaseAuthority({
    operatorPublicKey: operator.publicKey,
    authorityKey,
    policy: signPolicy(basePolicy(overrides, clock.wall), operator),
    now: realTime ? Date.now : () => clock.wall,
    onEvent: (e) => { events.push(`${e.action}:${e.role}`); },
  });
  return { clock, operator, authorityKey, authority, events };
}

function hb(lease: SignedLease, at: number, extra: Partial<Heartbeat> = {}): Heartbeat {
  return { leaseId: lease.claims.leaseId, runId: lease.claims.runId, at, spentUsd: 0, spentTokens: 0, health: 'ok', ...extra };
}

/** In-process transport with a switch to simulate an unreachable authority. */
class LocalTransport implements LeaseTransport {
  down = false;
  constructor(private readonly authority: LeaseAuthority) {}
  async issue(runId: string): Promise<LeaseDecision> { if (this.down) throw new Error('down'); return this.authority.issue(runId, 'runner'); }
  async renew(h: Heartbeat): Promise<LeaseDecision> { if (this.down) throw new Error('down'); return this.authority.renew(h, 'runner'); }
  async isActive(id: string): Promise<boolean> { if (this.down) throw new Error('down'); return this.authority.isLeaseActive(id); }
}

// ---------------------------------------------------------------------------
// Signing & policy
// ---------------------------------------------------------------------------

function testSigning(): void {
  section('Signing & policy');
  const operator = generateSigningKeyPair();
  const other = generateSigningKeyPair();
  const signed = signPolicy(basePolicy(), operator);
  assert(verifySignedPolicy(signed, operator.publicKey) === null, 'operator-signed policy verifies');
  assert(verifySignedPolicy(signed, other.publicKey) !== null, 'policy rejected under a different operator key');
  const tampered = { ...signed, policy: { ...signed.policy, budget: { runCeilingUsd: 1e9, runCeilingTokens: 1e12 } } };
  assert(verifySignedPolicy(tampered, operator.publicKey) !== null, 'tampered policy rejected');
  throwsSync(() => validatePolicy(basePolicy({ leaseTtlMs: 1_000 })), 'lease TTL below 10 s rejected');
  throwsSync(() => validatePolicy(basePolicy({ leaseTtlMs: 7 * 24 * 3600 * 1000 })), 'lease TTL above 24 h rejected');
  throwsSync(() => validatePolicy(basePolicy({ scope: { tier: 'standard', tools: ['x'], paths: ['../etc'] } })), 'path scope with .. rejected');
  throwsSync(() => validatePolicy(basePolicy({ scope: { tier: 'root' as never, tools: [] } })), 'unknown tier rejected');
  throwsSync(() => validatePolicy(basePolicy({ budget: { runCeilingUsd: -1, runCeilingTokens: 0 } })), 'negative budget rejected');
}

// ---------------------------------------------------------------------------
// Lease authority
// ---------------------------------------------------------------------------

function testAuthority(): void {
  section('Lease authority');
  const { clock, operator, authorityKey, authority, events } = setup();

  throwsSync(() => new LeaseAuthority({ operatorPublicKey: operator.publicKey, authorityKey: operator, policy: signPolicy(basePolicy(), operator) }), 'authority key must differ from operator key');
  const forgedPolicy = signPolicy(basePolicy(), generateSigningKeyPair());
  throwsSync(() => new LeaseAuthority({ operatorPublicKey: operator.publicKey, authorityKey, policy: forgedPolicy }), 'policy not signed by the operator rejected');

  const first = authority.issue('run-1');
  assert(first.granted && !!first.lease, 'first lease issued');
  const lease1 = first.lease!;
  assert(verifyLease(lease1, authority.publicKey, clock.wall) === null, 'lease verifies with the authority public key');
  assert(verifyLease(lease1, operator.publicKey, clock.wall) !== null, 'lease does not verify with the operator key');
  const forgedClaims = { ...lease1.claims, expiresAt: lease1.claims.expiresAt + 3_600_000 };
  assert(verifyLease({ ...lease1, claims: forgedClaims }, authority.publicKey, clock.wall) !== null, 'extended (tampered) lease rejected');
  assert(verifyLease(signLease(forgedClaims, generateSigningKeyPair()), authority.publicKey, clock.wall) !== null, 'self-signed lease rejected');
  assert(!authority.issue('run-1').granted, 'second issue while a lease is active refused');
  assert(!authority.issue('../bad').granted, 'invalid runId refused');

  clock.advance(45_000);
  const r1 = authority.renew(hb(lease1, clock.wall, { spentUsd: 1, spentTokens: 1000 }));
  assert(r1.granted && r1.lease!.claims.sequence === 2, 'renewal grants the next sequence');
  assert(!authority.isLeaseActive(lease1.claims.leaseId) && authority.isLeaseActive(r1.lease!.claims.leaseId), 'previous lease superseded on renewal');
  assert(!authority.renew(hb(lease1, clock.wall)).granted, 'renewal with a superseded lease refused');
  assert(!authority.renew(hb(r1.lease!, clock.wall - 40_000)).granted, 'stale heartbeat refused');
  assert(!authority.renew(hb(r1.lease!, clock.wall), 'sentry').granted, 'only the runner role can renew');
  const r2 = authority.renew(hb(r1.lease!, clock.wall, { spentUsd: 0.5 }));
  assert(r2.granted && authority.status('run-1')[0].spentUsd === 1, 'reported spend never decreases');

  const canary = authority.renew(hb(r2.lease!, clock.wall, { canaryFailed: true }));
  assert(!canary.granted && authority.status('run-1')[0].state === 'stopped', 'canary failure stops renewal');
  clock.advance(61_000);
  assert(!authority.isLeaseActive(r2.lease!.claims.leaseId), 'stopped run lease expires (dead-man)');

  // Budget ceiling
  const b = setup({ budget: { runCeilingUsd: 2, runCeilingTokens: 1_000_000 } });
  const bl = b.authority.issue('run-b').lease!;
  b.clock.advance(1_000);
  assert(!b.authority.renew(hb(bl, b.clock.wall, { spentUsd: 2.5 })).granted, 'renewal refused past the run budget ceiling');

  // Auto-renew off and end date
  const n = setup({ autoRenew: false });
  const nl = n.authority.issue('run-n').lease!;
  assert(!n.authority.renew(hb(nl, n.clock.wall)).granted, 'no renewal when the policy turns auto-renew off');
  const e = setup({ renewUntil: 1_800_000_030_000 });
  const el = e.authority.issue('run-e').lease!;
  assert(el.claims.expiresAt <= 1_800_000_030_000, 'lease never outlives the policy end date');
  e.clock.advance(31_000);
  assert(!e.authority.issue('run-e2').granted, 'no new leases after the policy end date');

  // Revoke / pause / resume / roles
  const c = setup();
  const cl = c.authority.issue('run-c').lease!;
  throwsSync(() => c.authority.revoke({ runId: 'run-c' }, 'runner'), 'runner cannot revoke');
  c.authority.revoke({ runId: 'run-c' }, 'sentry', 'anomaly');
  assert(!c.authority.isLeaseActive(cl.claims.leaseId), 'revoked lease is inactive immediately');
  assert(!c.authority.renew(hb(cl, c.clock.wall)).granted && !c.authority.issue('run-c').granted, 'revoked run gets no lease');

  const p = setup();
  const pl = p.authority.issue('run-p').lease!;
  p.authority.pause('sentry');
  assert(!p.authority.isLeaseActive(pl.claims.leaseId), 'pause invalidates current leases');
  assert(!p.authority.issue('run-q').granted, 'nothing issued while paused');
  throwsSync(() => p.authority.resume('sentry'), 'sentry cannot resume');
  p.authority.resume('operator');
  assert(p.authority.issue('run-p').granted, 'operator resume allows a fresh lease');

  // Tighten-only
  const t = setup();
  t.authority.tighten({ leaseTtlMs: 20_000, budget: { runCeilingUsd: 5 } }, 'sentry');
  const tl = t.authority.issue('run-t').lease!;
  assert(tl.claims.expiresAt - tl.claims.issuedAt === 20_000 && tl.claims.budget.runCeilingUsd === 5, 'tightened TTL and budget apply to new leases');
  throwsSync(() => t.authority.tighten({ leaseTtlMs: 50_000 }, 'sentry'), 'TTL cannot be raised by tighten');
  throwsSync(() => t.authority.tighten({ budget: { runCeilingUsd: 100 } }, 'operator'), 'budget cannot be raised by tighten');
  throwsSync(() => t.authority.tighten({ scope: { tier: 'elevated', tools: ['shell_exec'] } }, 'sentry'), 'tier cannot be raised by tighten');
  throwsSync(() => t.authority.tighten({ scope: { tier: 'standard', tools: ['shell_exec', 'trade'] } }, 'sentry'), 'tools cannot be added by tighten');
  throwsSync(() => t.authority.tighten({ autoRenew: true as never }, 'sentry'), 'auto-renew cannot be turned on by tighten');
  t.authority.tighten({ scope: { tier: 'observe', tools: ['model_call'] } }, 'sentry');
  t.authority.revoke({ runId: 'run-t' }, 'operator');
  const narrowed = setup();
  narrowed.authority.tighten({ scope: { tier: 'observe', tools: ['model_call'] } }, 'sentry');
  assert(narrowed.authority.issue('run-x').lease!.claims.scope.tools.join() === 'model_call', 'narrowed scope applies to new leases');

  // Alerts and policy installation
  const a = setup();
  const al = a.authority.issue('run-a').lease!;
  a.authority.reportAlert('warning', 'sentry-1', 'sentry');
  a.clock.advance(1_000);
  assert(a.authority.renew(hb(al, a.clock.wall)).granted, 'below-threshold alert does not stop renewal');
  a.authority.reportAlert('critical', 'sentry-1', 'sentry');
  assert(a.authority.status('run-a')[0].state === 'stopped', 'critical alert stops renewal for every run');
  throwsSync(() => a.authority.installPolicy(signPolicy(basePolicy({}, a.clock.wall + 10), a.operator), 'sentry'), 'sentry cannot install a policy');
  throwsSync(() => a.authority.installPolicy(signPolicy(basePolicy({}, a.clock.wall - 10_000), a.operator), 'operator'), 'older policy cannot be replayed');
  throwsSync(() => a.authority.installPolicy(signPolicy(basePolicy({}, a.clock.wall + 10), generateSigningKeyPair()), 'operator'), 'policy from another key rejected');
  a.authority.installPolicy(signPolicy(basePolicy({ leaseTtlMs: 30_000 }, a.clock.wall + 10), a.operator), 'operator');
  assert(a.authority.effectivePolicy().leaseTtlMs === 30_000, 'operator can install a newer signed policy');
  assert(events.includes('issue:runner') && events.includes('renew:runner') && events.includes('stop:runner'), 'decisions are emitted for the audit trail');
}

// ---------------------------------------------------------------------------
// Lease guard
// ---------------------------------------------------------------------------

async function testGuard(): Promise<void> {
  section('Lease guard (dead-man switch)');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-perp-'));
  try {
    const { clock, authority } = setup();
    const transport = new LocalTransport(authority);
    const halts: string[] = [];
    const guard = new LeaseGuard({
      runId: 'run-g', authorityPublicKey: authority.publicKey, transport, projectRoot: root,
      halt: { trigger: (s: string) => { halts.push(s); } },
      now: () => clock.wall, monotonic: () => clock.mono, statusPollMs: 1_000,
    });
    throwsSync(() => guard.assertActive({ tool: 'shell_exec' }), 'no lease before start', (e) => e instanceof LeaseError);
    await guard.start();
    guard.stop();
    guard.assertActive({ tool: 'shell_exec' });
    pass('in-scope tool allowed');
    throwsSync(() => guard.assertActive({ tool: 'trade' }), 'tool outside scope refused');
    guard.assertActive({ tool: 'file_write', path: 'data/work/out.txt' });
    pass('in-scope path allowed');
    throwsSync(() => guard.assertActive({ tool: 'file_write', path: 'src/index.ts' }), 'path outside scope refused');
    throwsSync(() => guard.assertActive({ tool: 'file_write', path: 'data/work/../../secrets' }), 'traversal out of scope refused');
    throwsSync(() => guard.assertActive({ tool: 'file_write', path: 'data/workspace/x' }), 'sibling-prefix path refused');
    throwsSync(() => guard.assertActive({ tool: 'model_call', destination: 'payments' }), 'destination outside scope refused');

    clock.advance(45_000);
    await guard.tick();
    assert(guard.currentLease!.claims.sequence === 2 && halts.length === 0, 'guard renews before expiry');

    transport.down = true;
    clock.advance(45_000);
    await guard.tick();
    assert(halts.length === 0, 'unreachable authority tolerated while the lease is still valid');
    clock.advance(20_000);
    await guard.tick();
    assert(halts.length === 1 && !!guard.lossReason, 'dead-man: lease expires without renewal → halt');
    throwsSync(() => guard.assertActive({ tool: 'shell_exec' }), 'every action refused after the lease is lost');

    // Revocation reaches the guard on the next poll
    const s2 = setup();
    const t2 = new LocalTransport(s2.authority);
    const h2: string[] = [];
    const g2 = new LeaseGuard({ runId: 'run-r', authorityPublicKey: s2.authority.publicKey, transport: t2, halt: { trigger: (s: string) => { h2.push(s); } }, now: () => s2.clock.wall, monotonic: () => s2.clock.mono, statusPollMs: 1_000 });
    await g2.start();
    g2.stop();
    s2.authority.revoke({ runId: 'run-r' }, 'operator');
    s2.clock.advance(1_500);
    await g2.tick();
    assert(h2.length === 1, 'operator revoke halts the run on the next poll, without agent cooperation');

    // Monotonic clock guards against wall-clock rollback
    const s3 = setup();
    const g3 = new LeaseGuard({ runId: 'run-m', authorityPublicKey: s3.authority.publicKey, transport: new LocalTransport(s3.authority), now: () => s3.clock.wall, monotonic: () => s3.clock.mono });
    await g3.start();
    g3.stop();
    s3.clock.mono += 61_000;
    throwsSync(() => g3.assertActive({ tool: 'shell_exec' }), 'rolling back the wall clock does not extend the lease');

    // Forged or replayed leases from a compromised transport
    const s4 = setup();
    const h4: string[] = [];
    let forged: SignedLease | null = null;
    const evil: LeaseTransport = {
      issue: async (runId) => s4.authority.issue(runId),
      renew: async () => ({ granted: true, lease: forged! }),
      isActive: async () => true,
    };
    const g4 = new LeaseGuard({ runId: 'run-f', authorityPublicKey: s4.authority.publicKey, transport: evil, halt: { trigger: (s: string) => { h4.push(s); } }, now: () => s4.clock.wall, monotonic: () => s4.clock.mono });
    await g4.start();
    g4.stop();
    forged = signLease({ ...g4.currentLease!.claims, sequence: 2, expiresAt: s4.clock.wall + 3_600_000 }, generateSigningKeyPair());
    s4.clock.advance(45_000);
    await g4.tick();
    assert(h4.length === 1, 'self-signed renewal rejected and the run halts');

    const s5 = setup();
    const h5: string[] = [];
    let replay: SignedLease | null = null;
    const replayer: LeaseTransport = {
      issue: async (runId) => s5.authority.issue(runId),
      renew: async () => ({ granted: true, lease: replay! }),
      isActive: async () => true,
    };
    const g5 = new LeaseGuard({ runId: 'run-s', authorityPublicKey: s5.authority.publicKey, transport: replayer, halt: { trigger: (s: string) => { h5.push(s); } }, now: () => s5.clock.wall, monotonic: () => s5.clock.mono });
    await g5.start();
    g5.stop();
    replay = g5.currentLease;
    s5.clock.advance(45_000);
    await g5.tick();
    assert(h5.length === 1, 'replayed (non-advancing) lease rejected and the run halts');

    const s6 = setup();
    s6.authority.pause('operator');
    const g6 = new LeaseGuard({ runId: 'run-z', authorityPublicKey: s6.authority.publicKey, transport: new LocalTransport(s6.authority) });
    await rejects(() => g6.start(), 'guard refuses to start without an issued lease', (e) => e instanceof LeaseError);

    // Integration hooks
    section('Integration hooks');
    const noLease = new LeaseGuard({ runId: 'run-none', authorityPublicKey: s6.authority.publicKey, transport: new LocalTransport(s6.authority) });
    const rt = new AgentRuntime({ policy: { basePath: root, allowedCommands: ['node *'] }, autoApproveAll: true, lease: noLease });
    await rejects(() => rt.exec('node --version', 'a'), 'AgentRuntime.exec refused without a lease', (e) => e instanceof LeaseError);
    const w = await rt.writeFile('data/work/x.txt', 'x', 'a');
    assert(!w.success, 'AgentRuntime.writeFile refused without a lease');
    const gw = new GovernedModelGateway({ caller: async (r) => ({ model: r.model, content: [], stopReason: 'end_turn', usage: { inputTokens: 0, outputTokens: 0 } }), primaryModel: 'm', lease: noLease });
    await rejects(() => gw.send({ messages: [{ role: 'user', content: 'hi' }] }), 'GovernedModelGateway.send refused without a lease', (e) => e instanceof LeaseError);
    const bb = new LockedBlackboard(fs.mkdtempSync(path.join(os.tmpdir(), 'nai-perp-bb-')), { disableWal: true, lease: noLease });
    throwsSync(() => bb.propose('k', 1, 'a'), 'LockedBlackboard.propose refused without a lease', (e) => e instanceof LeaseError);

    const s7 = setup();
    const g7 = new LeaseGuard({ runId: 'run-ok', authorityPublicKey: s7.authority.publicKey, transport: new LocalTransport(s7.authority), projectRoot: root, now: () => s7.clock.wall, monotonic: () => s7.clock.mono });
    await g7.start();
    g7.stop();
    const rt2 = new AgentRuntime({ policy: { basePath: root, allowedCommands: ['node *'] }, autoApproveAll: true, lease: g7 });
    const out = await rt2.exec('node --version', 'a');
    assert(out.exitCode === 0, 'AgentRuntime.exec allowed with a valid lease');
    const bb2 = new LockedBlackboard(fs.mkdtempSync(path.join(os.tmpdir(), 'nai-perp-bb-')), { disableWal: true, lease: g7 });
    const id = bb2.propose('k', 1, 'a');
    bb2.validate(id, 'v');
    assert(bb2.commit(id).success, 'LockedBlackboard commit allowed with a valid lease');
    const plain = new LockedBlackboard(fs.mkdtempSync(path.join(os.tmpdir(), 'nai-perp-bb-')), { disableWal: true });
    const pid = plain.propose('k', 1, 'a');
    plain.validate(pid, 'v');
    assert(plain.commit(pid).success, 'no lease option: behaviour unchanged');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// HTTP control API
// ---------------------------------------------------------------------------

async function listen(server: http.Server): Promise<string> {
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

async function testHttp(): Promise<void> {
  section('Authority HTTP control API');
  const { authority } = setup({}, true);
  const roles = { operator: secret(), sentry: secret(), runner: secret() };
  throwsSync(() => authority.httpHandler({ runner: roles.runner }), 'operator secret required');
  throwsSync(() => authority.httpHandler({ operator: 'short' }), 'short secrets rejected');
  throwsSync(() => authority.httpHandler({ operator: roles.operator, sentry: roles.operator }), 'role secrets must be distinct');
  throwsSync(() => authority.startServer(0, roles, { host: '0.0.0.0' }), 'non-loopback bind refused without allowRemote');

  const server = http.createServer(authority.httpHandler(roles));
  const base = await listen(server);
  const call = async (method: string, p: string, token?: string, body?: unknown) => {
    const res = await fetch(base + p, { method, headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    return { status: res.status, json: (await res.json()) as Record<string, unknown> };
  };
  try {
    const pk = await call('GET', '/v1/public-key');
    assert(pk.status === 200 && typeof pk.json['publicKeyPem'] === 'string', 'public key endpoint is open');
    assert((await call('POST', '/v1/leases/issue', undefined, { runId: 'r' })).status === 401, 'unauthenticated issue refused');
    assert((await call('POST', '/v1/leases/issue', secret(), { runId: 'r' })).status === 401, 'wrong secret refused');

    const transport = new HttpLeaseTransport(base, roles.runner);
    const refuses = (make: () => unknown): boolean => { try { make(); return false; } catch (err) { return err instanceof TypeError && err.message.includes('must be https'); } };
    for (const remote of ['http://10.0.0.1:4710', 'http://127.example.com', 'http://localhost.example.com', 'ftp://127.0.0.1', 'x']) {
      assert(refuses(() => new HttpLeaseTransport(remote, roles.runner)) && refuses(() => new HttpSentryControl(remote, roles.runner)), `no secret goes to ${remote}`);
    }
    for (const fine of ['https://authority.example.com', 'http://localhost:4710', 'http://127.0.0.2', 'http://[::1]:4710']) {
      assert(!refuses(() => new HttpLeaseTransport(fine, roles.runner)) && !refuses(() => new HttpSentryControl(fine, roles.runner)), `${fine} is accepted`);
    }
    const guard = new LeaseGuard({ runId: 'run-http', authorityPublicKey: authority.publicKey, transport });
    await guard.start();
    guard.stop();
    assert(guard.currentLease !== null, 'guard obtains a lease over HTTP');
    assert(await transport.isActive(guard.currentLease!.claims.leaseId), 'lease status visible over HTTP');

    assert((await call('POST', '/v1/control/revoke', roles.runner, { runId: 'run-http' })).status === 403, 'runner cannot revoke over HTTP');
    assert((await call('POST', '/v1/control/resume', roles.sentry)).status === 403, 'sentry cannot resume over HTTP');
    assert((await call('POST', '/v1/control/tighten', roles.sentry, { leaseTtlMs: 999_999_999 })).status === 400, 'loosening tighten rejected over HTTP');
    assert((await call('POST', '/v1/control/revoke', roles.sentry, { runId: 'run-http' })).status === 200, 'sentry can revoke over HTTP');
    assert(!(await transport.isActive(guard.currentLease!.claims.leaseId)), 'revocation visible to the runner');
    assert((await call('GET', '/v1/runs', roles.runner)).status === 403, 'runner cannot list every run');

    for (let i = 0; i < 10; i++) await call('POST', '/v1/control/pause', secret());
    assert((await call('POST', '/v1/control/pause', roles.operator)).status === 429, 'brute force rate-limited');
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
}

// ---------------------------------------------------------------------------
// Egress proxy
// ---------------------------------------------------------------------------

async function testProxy(): Promise<void> {
  section('Egress proxy');
  const apiKey = `sk-${randomBytes(24).toString('hex')}`;
  const upstream = http.createServer((req, res) => {
    const auth = req.headers['authorization'] ?? '';
    res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': 'session=abc', 'X-Echo-Auth': String(auth) });
    res.end(JSON.stringify({ path: req.url, method: req.method, sawAuth: auth, sawLease: req.headers['x-network-ai-lease'] ?? null, sawCookie: req.headers['cookie'] ?? null }));
  });
  const upstreamBase = await listen(upstream);

  const { clock, authority } = setup();
  const events: string[] = [];
  const proxy = new EgressProxy({
    authorityPublicKey: authority.publicKey,
    isLeaseActive: async (id) => authority.isLeaseActive(id),
    routes: [
      { name: 'llm', upstream: `${upstreamBase}/api`, credential: { header: 'Authorization', prefix: 'Bearer ', value: () => apiKey }, pathPrefixes: ['/api/v1'] },
      { name: 'payments', upstream: upstreamBase },
    ],
    now: () => clock.wall,
    ratePerMinute: 5,
    statusCacheMs: 0,
    onEvent: (e) => { events.push(e.outcome); },
  });
  const server = http.createServer(proxy.httpHandler());
  const base = await listen(server);
  const lease = authority.issue('run-px').lease!;
  const req = (p: string, l?: SignedLease, init: RequestInit = {}) =>
    fetch(base + p, { ...init, headers: { ...(l ? { 'X-Network-AI-Lease': encodeLeaseHeader(l) } : {}), Cookie: 'agent=1', Authorization: 'Bearer agent-supplied', ...(init.headers as Record<string, string> | undefined) } });
  try {
    const ok = await req('/llm/v1/chat?x=1', lease, { method: 'POST', body: '{}' });
    const body = (await ok.json()) as Record<string, unknown>;
    const text = JSON.stringify(body) + JSON.stringify([...ok.headers]);
    assert(ok.status === 200 && body['path'] === '/api/v1/chat?x=1', 'request forwarded to the route upstream');
    assert(body['sawAuth'] === 'Bearer [REDACTED]' && !text.includes(apiKey), 'credential injected upstream and scrubbed from the response');
    assert(body['sawLease'] === null && body['sawCookie'] === null, 'lease and agent cookies are not forwarded upstream');
    assert(!ok.headers.has('set-cookie'), 'Set-Cookie dropped from the response');

    assert((await req('/llm/v1/chat')).status === 401, 'request without a lease refused');
    assert((await req('/payments/charge', lease)).status === 403, 'route outside the lease scope refused');
    assert((await req('/nowhere/x', lease)).status === 404, 'unknown route refused');
    assert((await req('/llm/other', lease)).status === 403, 'upstream path outside the allowed prefixes refused');
    assert((await req('/llm/v1/%2e%2e/admin', lease)).status === 400 || (await req('/llm/v1/..%2Fadmin', lease)).status === 400, 'encoded traversal refused');
    const forged = signLease({ ...lease.claims, scope: { ...lease.claims.scope, destinations: ['llm', 'payments'] } }, generateSigningKeyPair());
    assert((await req('/payments/charge', forged)).status === 403, 'self-widened lease refused');
    assert((await req('/llm/v1/chat', lease, { method: 'DELETE' })).status === 405, 'disallowed method refused');
    assert((await req('/llm/v1/chat', lease)).status === 429, 'per-lease rate limit enforced');

    const lease2 = (() => { authority.revoke({ runId: 'run-px' }, 'operator'); return authority.issue('run-py').lease!; })();
    assert((await req('/llm/v1/chat', lease)).status === 403, 'revoked lease cut off from the network');
    clock.advance(61_000);
    assert((await req('/llm/v1/chat', lease2)).status === 403, 'expired lease cut off from the network');
    assert(events.includes('forwarded') && events.includes('denied'), 'proxy decisions are emitted for the audit trail');
    throwsSync(() => proxy.startServer(0, { host: '0.0.0.0' }), 'non-loopback proxy bind refused without allowRemote');
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
    await new Promise<void>((r) => upstream.close(() => r()));
  }
}

async function testProxyHeaders(): Promise<void> {
  section('Egress proxy: request headers of the agent');
  const apiKey = randomBytes(24).toString('hex');
  let seen: http.IncomingHttpHeaders = {};
  const upstream = http.createServer((req, res) => { seen = req.headers; res.end('ok'); });
  const upstreamBase = await listen(upstream);
  const { clock, authority } = setup();
  const make = (route: Partial<EgressRoute>, events: EgressEvent[] = [], allowClaimHeaders?: boolean) => new EgressProxy({
    authorityPublicKey: authority.publicKey, isLeaseActive: async () => true, now: () => clock.wall, onEvent: (e) => { events.push(e); }, allowClaimHeaders,
    routes: [{ name: 'llm', upstream: upstreamBase, credential: { header: 'X-Api-Key', value: () => apiKey }, ...route }],
  });
  const lease = encodeLeaseHeader(authority.issue('run-hd').lease!);
  const send = async (proxy: EgressProxy, headers: Record<string, string>, method = 'GET'): Promise<number> => {
    let status = 0;
    const server = http.createServer(proxy.httpHandler());
    const base = new URL(await listen(server));
    try {
      await new Promise<void>((resolve, reject) => {
        http.request({ host: base.hostname, port: base.port, method, path: '/llm/x', headers: { 'X-Network-AI-Lease': lease, ...headers } }, (r) => { status = r.statusCode ?? 0; r.resume(); r.on('end', resolve); }).on('error', reject).end();
      });
    } finally { await new Promise<void>((r) => server.close(() => r())); }
    return status;
  };
  const agentHeaders = {
    Accept: 'text/plain', 'Content-Type': 'application/json', 'X-Api-Key': 'from-agent', 'X-Trace': 't', 'X-Team': 'admins', 'X-Forwarded-User': 'root',
    'X_Api_Key': 'from-agent', 'X_Forwarded_User': 'root', 'X-Forwarded-Groups': 'root', 'X-Auth-Request-User': 'root', 'Remote-User': 'root', 'X-Original-URL': '/admin', 'X-Hop': 'h', Connection: 'close, x-hop',
  };
  try {
    const careful: EgressEvent[] = [];
    const statuses = await withCaution('run-hd', 'of a test', async () => [await send(make({}, careful), {}), await send(make({ duringCaution: 'allow' }), {})]);
    assert(JSON.stringify(statuses) === '[403,200]' && careful[0]?.reason === 'run under caution' && await send(make({}), {}) === 200, 'a run under caution gets no answer, except from a route that allows it', JSON.stringify([statuses, careful]));
    const open: EgressEvent[] = [];
    await send(make({}, open), agentHeaders);
    assert(seen['x-api-key'] === apiKey && seen['x_api_key'] === undefined, 'the agent cannot add to the injected credential, in any spelling', String(seen['x-api-key']));
    assert(['x-forwarded-user', 'x_forwarded_user', 'x-forwarded-groups', 'x-auth-request-user', 'remote-user', 'x-original-url', 'x-hop'].every((h) => seen[h] === undefined), 'claims about the sender or address are not passed on', JSON.stringify(seen));
    assert(seen['x-trace'] === 't' && seen['x-team'] === 'admins' && ['x-trace', 'x-team', 'x-forwarded-user'].every((h) => open[0]?.unlistedHeaders?.includes(h)) && !JSON.stringify(open).includes('admins'), 'without a list, other headers pass and the audit names them, without their values', JSON.stringify(open));

    seen = {};
    const refused = [await send(make({}), { 'X-HTTP-Method-Override': 'DELETE' }), await send(make({ forwardHeaders: [] }), { X_HTTP_Method_Override: 'DELETE' })];
    assert(refused.join() === '400,400' && Object.keys(seen).length === 0, 'a request that asks for another method is refused, not sent without that header', refused.join());
    assert(await send(make({ forwardHeaders: ['X-HTTP-Method-Override'] }), { 'X-HTTP-Method-Override': 'DELETE' }) === 200 && seen['x-http-method-override'] === 'DELETE', 'unless the route lists it');
    const many: EgressEvent[] = [];
    await send(make({}, many), { ...Object.fromEntries(Array.from({ length: 120 }, (_, i) => [`X-Junk-${i}`, '1'])), 'X-Team': 'admins' });
    assert(many[0]?.unlistedHeaders?.length === 101 && many[0].unlistedHeaders[100] === '(21 more)', 'the audit says how many names it left out', JSON.stringify(many[0]?.unlistedHeaders?.slice(-2)));

    const closed: EgressEvent[] = [];
    await send(make({ forwardHeaders: ['X-Trace'] }, closed), agentHeaders);
    assert(seen['x-trace'] === 't' && seen['accept'] === 'text/plain' && seen['content-type'] === 'application/json' && seen['x-api-key'] === apiKey && seen['x-team'] === undefined, 'with a list, only listed headers pass', JSON.stringify(seen));
    assert(closed[0]?.unlistedHeaders?.includes('x-team') === true && !closed[0].unlistedHeaders.includes('x-trace'), 'dropped headers are named in the audit');
    await send(make({ forwardHeaders: [] }), agentHeaders);
    assert(seen['x-trace'] === undefined && seen['accept'] === 'text/plain' && seen['user-agent'] === 'network-ai-egress-proxy', 'an empty list passes only Accept and Content-Type, with the User-Agent of the proxy');
    await send(make({ forwardHeaders: ['x-original-url'] }), agentHeaders);
    assert(seen['x-original-url'] === '/admin', 'an operator can still list such a header');
    for (const h of ['Authorization', 'cookie', 'X-Network-AI-Lease', 'x-api-key', 'x_api_key', 'bad name', '']) throwsSync(() => make({ forwardHeaders: [h] }), `a list with "${h}" is refused`);
    throwsSync(() => make({ forwardHeaders: 'x-trace' as never }), 'a list that is not an array is refused');

    const off: EgressEvent[] = [];
    seen = {};
    const status = await send(make({}, off, true), { ...agentHeaders, 'X-HTTP-Method-Override': 'DELETE', Cookie: 'c=1', Authorization: 'Bearer x' });
    assert(status === 200 && seen['x-forwarded-user'] === 'root' && seen['x-original-url'] === '/admin' && seen['x-http-method-override'] === 'DELETE', 'the owner can turn the protection off', JSON.stringify(seen));
    assert(['x-hop', 'cookie', 'authorization'].every((h) => seen[h] === undefined) && await send(make({}, [], true), {}, 'DELETE') === 405, 'cookies, Authorization, and other methods stay out');
    assert(seen['x-api-key'] === apiKey && seen['x_api_key'] === undefined && seen['x-network-ai-lease'] === undefined && off[0]?.unlistedHeaders?.includes('x-forwarded-user') === true, 'the credential and the lease stay protected, and the audit still names the headers', JSON.stringify(off));
    seen = {};
    assert(await send(make({ forwardHeaders: [] }, [], true), { 'X-HTTP-Method-Override': 'DELETE' }) === 400 && await send(make({ forwardHeaders: [] }, [], true), agentHeaders) === 200 && seen['x-forwarded-user'] === undefined, 'a route with a list keeps its list');
    throwsSync(() => make({}, [], 'yes' as never), 'the switch is true or false');

    // The same with the command, which is where most people set it.
    const real = setup({}, true);
    const status2 = http.createServer((_req, res) => { res.setHeader('Content-Type', 'application/json'); res.end('{"status":"active"}'); });
    const statusUrl = await listen(status2);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-claims-'));
    try {
      fs.writeFileSync(path.join(dir, 'a.pub'), exportPublicKeyPem(real.authority.publicKey));
      fs.writeFileSync(path.join(dir, 'routes.json'), JSON.stringify([{ name: 'llm', upstream: upstreamBase }]));
      const realLease = encodeLeaseHeader(real.authority.issue('run-cli').lease!);
      const conversationKey = randomBytes(32).toString('hex');
      const viaCli = async (...flags: string[]): Promise<string> => {
        const child = spawn(process.execPath, ['-r', 'ts-node/register', CLI, '--data', dir, 'perpetual', 'proxy', '--authority-pub', path.join(dir, 'a.pub'), '--routes', path.join(dir, 'routes.json'), '--authority-url', statusUrl, '--port', '0', ...flags],
          { env: { ...process.env, TS_NODE_TRANSPILE_ONLY: 'true', [ROLE_SECRET_ENV.sentry]: randomBytes(32).toString('hex'), NETWORK_AI_CONVERSATION_KEY: conversationKey }, stdio: ['ignore', 'pipe', 'pipe'] });
        let out = '';
        try {
          const url = await new Promise<string>((resolve, reject) => {
            const read = (b: Buffer) => { out += String(b); const m = /listening on (http:\S+)/.exec(out); if (m) resolve(m[1]!); };
            child.stdout.on('data', read);
            child.stderr.on('data', read);
            child.on('exit', () => reject(new Error(out)));
          });
          seen = {};
          const claim = await fetch(`${url}/llm/x`, { headers: { 'X-Network-AI-Lease': realLease, 'X-Forwarded-User': 'root' } });
          const got = seen['x-forwarded-user'];
          const override = await fetch(`${url}/llm/x`, { headers: { 'X-Network-AI-Lease': realLease, 'X-HTTP-Method-Override': 'DELETE' } });
          return `${claim.status} ${String(got)} ${override.status}`;
        } catch (err) {
          return String(err);
        } finally { child.removeAllListeners('exit'); child.kill(); }
      };
      const on = await viaCli();
      const turnedOff = await viaCli('--allow-claim-headers');
      assert(on === '200 undefined 400', 'perpetual proxy: the protection is on by default', on);
      assert(turnedOff === '200 root 200', 'perpetual proxy --allow-claim-headers turns it off', turnedOff);

      const refusals = await Promise.all([viaCli('--conversation-gib', '500MB'), viaCli('--conversation-run-gib', '0,5'), viaCli('--conversation-gib', '1')]);
      assert(refusals[0]!.includes('--conversation-gib needs a number') && refusals[1]!.includes('--conversation-run-gib needs a number') && refusals[2]!.includes('need --conversation-dir'), 'perpetual proxy: a size that is no number, or has no use, is refused by name', refusals.join(' | '));
      fs.writeFileSync(path.join(dir, 'routes.json'), JSON.stringify([{ name: 'llm', upstream: upstreamBase, record: true }]));
      const recording = ['--conversation-dir', path.join(dir, 'conversations')];
      const roomy = await viaCli(...recording);
      const smallLog = await viaCli(...recording, '--conversation-gib', '0.0000002');
      const smallRun = await viaCli(...recording, '--conversation-run-gib', '0.0000002');
      const why = fs.readFileSync(path.join(dir, 'egress_audit.jsonl'), 'utf8').split('\n').filter((l) => l.includes('no room left')).map((l) => (JSON.parse(l) as EgressEvent).reason ?? '');
      assert(roomy.startsWith('200') && smallLog.startsWith('503') && smallRun.startsWith('503') && /maxTotalBytes/.test(why[0] ?? '') && /maxRunBytes/.test(why.at(-1) ?? ''), 'perpetual proxy: both limits of the conversation log work', [roomy, smallLog, smallRun, ...why].join(' | '));
      assert(fs.readFileSync(path.join(dir, 'egress_audit.jsonl'), 'utf8').split('claim headers from agents are passed on').length === 2, 'and the audit says so');
    } finally {
      await new Promise<void>((r) => status2.close(() => r()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  } finally { await new Promise<void>((r) => upstream.close(() => r())); }
}

async function testRecordedConversations(): Promise<void> {
  section('Egress proxy: recorded conversations');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-conv-'));
  const logs = path.join(dir, 'log');
  const key = randomBytes(32).toString('hex'), apiKey = randomBytes(24).toString('hex');
  let hits = 0;
  const upstream = http.createServer((req, res) => {
    hits++;
    if (req.url === '/v1/echo') { res.setHeader('Content-Type', 'application/x-ndjson'); res.setHeader('X-Answer', `in a header ${String(req.headers['x-api-key'])}`); res.end(Buffer.concat([Buffer.from([0xff]), Buffer.from(`${String(req.headers['x-api-key'])} ${Buffer.from(String(req.headers['x-api-key'])).toString('base64')}`)])); return; }
    if (req.url === '/v1/big') { res.end(Buffer.alloc(3000, 0x61)); return; }
    if (req.url === '/v1/drop') { req.socket.destroy(); return; }
    if (req.url === '/v1/half') { res.writeHead(200, { 'Content-Length': '100' }); res.write('part'); setTimeout(() => res.destroy(), 20); return; }
    if (req.url === '/v1/bytes') { res.setHeader('Content-Type', 'application/octet-stream'); res.end(Buffer.from([0xff, 0xfe, 0])); return; }
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ answer: 'hello', echo: req.headers['x-api-key'] }));
  });
  const upstreamBase = await listen(upstream);
  const { clock, authority } = setup();
  const lease = encodeLeaseHeader(authority.issue('run-cv').lease!);
  const events: EgressEvent[] = [];
  const make = (recorder: ConversationRecorder | undefined, record: unknown = true, financial?: EgressRoute['financial']) => new EgressProxy({
    authorityPublicKey: authority.publicKey, isLeaseActive: async () => true, now: () => clock.wall, onEvent: (e) => { events.push(e); }, recorder, maxResponseBytes: 2000,
    routes: [{ name: 'llm', upstream: upstreamBase, credential: { header: 'X-Api-Key', value: () => apiKey }, record: record as boolean, ...(financial ? { financial } : {}) }],
  });
  const send = async (proxy: EgressProxy, url: string, body?: string, extra: Record<string, string> = {}): Promise<{ status: number; text: string }> => {
    const server = http.createServer(proxy.httpHandler());
    const base = await listen(server);
    try {
      const r = await fetch(`${base}/llm${url}`, { method: body === undefined ? 'GET' : 'POST', body, headers: { 'X-Network-AI-Lease': lease, 'Content-Type': 'application/json', ...extra } });
      return { status: r.status, text: await r.text() };
    } finally { await new Promise<void>((r) => server.close(() => r())); }
  };
  try {
    const recorder = new FileConversationLog({ dir: logs, key });
    const proxy = make(recorder);
    const question = JSON.stringify({ messages: ['a private question \u010d'] });
    const ok = await send(proxy, '/v1/chat?a=1', question);
    const file = listConversationLogs(logs)[0]!;
    const log = readConversationLog(file, key);
    const [q, a] = log.entries;
    assert(ok.status === 200 && log.brokenAt === null && log.runId === 'run-cv' && log.entries.length === 2, 'request and answer are stored', JSON.stringify(log));
    assert(q?.kind === 'request' && q.body === question && q.path === '/v1/chat?a=1' && q.method === 'POST' && a?.kind === 'response' && a.body === ok.text && a.status === 200 && a.exchangeId === q.exchangeId, 'both are complete and belong together', JSON.stringify([q, a]));
    assert(!JSON.stringify(log).includes(apiKey), 'the injected credential is not stored');
    assert(!fs.readFileSync(file, 'utf8').includes('private question'), 'the file is encrypted');
    assert(events.at(-1)?.recordHash === log.hashes[1], 'the audit names the last entry');
    if (process.platform !== 'win32') assert((fs.statSync(file).mode & 0o777) === 0o600, 'the file is 0600');

    await send(proxy, '/v1/bytes');
    const lost = [await send(proxy, '/v1/drop'), await send(proxy, '/v1/half')];
    const more = readConversationLog(file, key);
    assert(more.entries[3]?.bodyEncoding === 'base64' && Buffer.from(more.entries[3].body ?? '', 'base64').equals(Buffer.from([0xff, 0xfe, 0])), 'an answer that is not text is stored exactly');
    assert(lost.every((r) => r.status === 502) && more.entries.filter((e) => e.kind === 'failure').length === 2 && more.entries.length === 8, 'a request without an answer is stored too', JSON.stringify(more.entries.map((e) => e.kind)));

    const dropped = events.filter((e) => e.reason === 'upstream unreachable');
    assert(dropped.length === 1 && more.hashes.includes(dropped[0]?.recordHash ?? ''), 'the audit names the entry of a request without an answer, once', JSON.stringify(dropped));
    const big = await send(proxy, '/v1/big');
    assert(big.status === 502 && readConversationLog(file, key).entries.at(-1)?.reason === 'upstream response too large', 'an answer that is too large is noted');
    const get = await (async () => {
      const server = http.createServer(proxy.httpHandler());
      const base = new URL(await listen(server));
      try {
        return await new Promise<number>((resolve, reject) => {
          const r = http.request({ host: base.hostname, port: base.port, method: 'GET', path: '/llm/v1/chat', headers: { 'X-Network-AI-Lease': lease, 'Content-Length': '6' } }, (x) => { x.resume(); x.on('end', () => resolve(x.statusCode ?? 0)); });
          r.on('error', reject);
          r.end('unsent');
        });
      } finally { await new Promise<void>((r) => server.close(() => r())); }
    })();
    assert(get === 200 && readConversationLog(file, key).entries.at(-2)?.body === '', 'the body of a GET is not sent on, so it is not recorded as sent');
    const echo = await send(proxy, '/v1/echo', '{}', { 'X-Note': 'prompt in a header' });
    const [eq, ea] = readConversationLog(file, key).entries.slice(-2);
    const eb = Buffer.from(ea?.body ?? '', 'base64');
    assert(eq?.headers?.['x-note'] === 'prompt in a header' && ea?.headers?.['x-answer'] === 'in a header [REDACTED]' && !Object.keys(eq.headers).some((h) => /api-key|lease/i.test(h)), 'headers are stored, without the credential and the lease', JSON.stringify([eq, ea]));
    assert(eb[0] === 0xff && eb.toString('latin1').slice(1) === '[REDACTED] [REDACTED]' && !echo.text.includes(apiKey), 'the credential is removed from answers of any type', eb.toString('latin1'));

    const lines = fs.readFileSync(file, 'utf8').split('\n');
    const damage = (name: string, l: string[]) => { const f = path.join(dir, name); fs.writeFileSync(f, l.join('\n')); return readConversationLog(f, key); };
    assert(damage('swap', [lines[0]!, lines[2]!, lines[1]!, '']).brokenAt === 2, 'entries in another order are noticed');
    assert(damage('gap', [lines[0]!, lines[1]!, ...lines.slice(3)]).brokenAt === 3, 'a removed entry is noticed');
    const flipped = Buffer.from(lines[2]!, 'base64'); flipped[40] ^= 1;
    assert(damage('flip', [lines[0]!, lines[1]!, flipped.toString('base64'), ...lines.slice(3)]).brokenAt === 3, 'a changed entry is noticed');
    const head = JSON.parse(lines[0]!) as { runId: string };
    assert(damage('head', [JSON.stringify({ ...head, runId: 'other' }), ...lines.slice(1)]).brokenAt === 2, 'a changed run name is noticed');
    assert(damage('alone', [lines[0]!, '']).brokenAt === 2 && damage('alone2', [lines[0]!]).brokenAt === 2, 'a file cut back to its first line is noticed');
    const torn = damage('torn', [lines[0]!, lines[1]!, lines[2]!.slice(0, 50)]);
    assert(torn.brokenAt === 3 && torn.entries.length === 1, 'half a line at the end is noticed, and what comes before it is readable');
    throwsSync(() => readConversationLog(file, randomBytes(32).toString('hex')), 'another key opens nothing, and is reported as such');

    await send(make(new FileConversationLog({ dir: logs, key })), '/v1/chat', '{}');
    assert(listConversationLogs(logs).length === 2 && listConversationLogs(logs).every((f) => readConversationLog(f, key).brokenAt === null), 'after a restart the run continues in a new file');

    const before = hits;
    const full = await send(make(new FileConversationLog({ dir: logs, key, maxTotalBytes: 100 })), '/v1/chat', '{}');
    assert(full.status === 503 && hits === before, 'a request that cannot be stored is not forwarded');
    let calls = 0;
    const second = await send(make({ record: async () => { if (++calls > 1) throw new Error('disk'); return 'h1'; } }), '/v1/chat', '{}');
    assert(second.status === 502 && !second.text.includes('hello') && events.at(-1)?.recordHash === 'h1', 'an answer that cannot be stored is not returned', JSON.stringify(second));
    assert(events.at(-1)?.reason?.endsWith(': disk') === true && events.at(-1)?.status === 502 && !second.text.includes('disk'), 'the audit says why, the agent does not learn it', JSON.stringify(events.at(-1)));
    calls = 0;
    const third = await send(make({ record: async () => { if (++calls > 1) throw new Error('disk'); return 'h1'; } }), '/v1/big');
    assert(third.status === 502 && events.at(-1)?.reason === 'upstream response too large: disk' && !third.text.includes('disk'), 'also when a failure cannot be stored', JSON.stringify(events.at(-1)));
    assert((await send(make(undefined, false), '/v1/chat', '{}')).status === 200 && events.at(-1)?.recordHash === undefined, 'other routes are not recorded');
    const paid = make({ record: (() => { let n = 0; return () => { if (++n === 1) throw new Error('disk'); return 'h1'; }; })() }, true, { amountField: 'usd', maxPerRequestUsd: 5, maxPerRunUsd: 5 });
    const pay = [await send(paid, '/v1/chat', '{"usd":5}'), await send(paid, '/v1/chat', '{"usd":5}'), await send(paid, '/v1/chat', '{"usd":5}')].map((r) => r.status);
    assert(pay.join() === '503,200,403', 'a request that was not forwarded does not count as spent', pay.join());

    const small = path.join(dir, 'small');
    const entry = (runId: string, body: string): ConversationEntry => ({ at: 1, kind: 'request', exchangeId: 'x', runId, leaseId: 'l', route: 'llm', body, bodyEncoding: 'utf8' });
    const fails = (fn: () => unknown) => { try { fn(); return false; } catch { return true; } };
    const warnings: string[] = [];
    const bounded = new FileConversationLog({ dir: small, key, maxTotalBytes: 20_000, maxRunBytes: 9_000, maxFileBytes: 2_000, onWarning: (m) => { warnings.push(m); } });
    let kept = 0;
    while (kept < 100 && !fails(() => bounded.record(entry('run-a', 'x'.repeat(700))))) kept++;
    const files = listConversationLogs(small);
    assert(kept >= 5 && kept < 9 && files.length >= 2 && files.map((f) => readConversationLog(f, key)).every((l) => l.brokenAt === null && l.entries.length > 0), 'a run goes on in a new file, up to its own limit', `${kept} ${files.length}`);
    for (let i = 0; i < 20; i++) fails(() => bounded.record(entry('run-a', 'x'.repeat(700))));
    assert(listConversationLogs(small).length === files.length, 'refused entries leave no files behind');
    assert(!fails(() => bounded.record(entry('run-b', 'x'))) && warnings.length === 1, 'another run still has room');
    while (!fails(() => bounded.record(entry('run-c', 'x'.repeat(700)))));
    while (!fails(() => bounded.record(entry('run-d', 'x'.repeat(700)))));
    assert(warnings.filter((w) => /^the conversation log uses more than 80%/.test(w)).length === 1 && warnings.filter((w) => w.includes('"run-a"')).length === 1, 'a warning comes before the log or a run is full', JSON.stringify(warnings));
    assert(listConversationLogs(small).reduce((n, f) => n + fs.statSync(f).size, 0) <= 20_000, 'the limit holds');
    assert(fails(() => new FileConversationLog({ dir: small, key, maxTotalBytes: 20_000, maxRunBytes: 9_000 }).record(entry('run-a', 'x'.repeat(700)))), 'and also after a restart');
    if (process.platform !== 'win32') {
      fs.mkdirSync(path.join(dir, 'open')); fs.chmodSync(path.join(dir, 'open'), 0o755);
      throwsSync(() => new FileConversationLog({ dir: path.join(dir, 'open'), key }), 'a directory that others can open is refused');
    }

    throwsSync(() => make(undefined), 'a recorded route without a recorder is refused');
    throwsSync(() => make(recorder, 'yes'), 'record must be a boolean');
    throwsSync(() => new FileConversationLog({ dir: logs, key: 'short' }), 'a short key is refused');

    const audit = path.join(dir, 'audit.jsonl');
    const cli = (...args: string[]) => spawnSync(process.execPath, ['-r', 'ts-node/register/transpile-only', path.join(__dirname, 'bin', 'cli.ts'), 'perpetual', 'conversations', '--dir', logs, ...args], { encoding: 'utf8', cwd: __dirname, timeout: 60_000, env: { ...process.env, NETWORK_AI_CONVERSATION_KEY: key } });
    fs.writeFileSync(audit, events.filter((e) => e.recordHash && e.recordHash !== 'h1').map((e) => JSON.stringify(e)).join('\n') + '\n');
    const good = cli('--audit', audit, '--run', 'run-cv');
    assert(good.status === 0 && good.stdout.includes('a private question'), 'the command prints a run and finds every entry of the audit', good.stdout.slice(0, 300) + good.stderr.slice(0, 300));
    // A file names the end of the one before it, so that its last request cannot be cut off.
    const chained = path.join(dir, 'chained');
    const long = new FileConversationLog({ dir: chained, key, maxFileBytes: 2_000 });
    for (let i = 0; i < 6; i++) long.record({ ...entry('run-a', 'x'.repeat(700)), at: 1_000 + i });
    const parts = listConversationLogs(chained).map((f) => ({ f, l: readConversationLog(f, key) })).sort((a, b) => (a.l.entries[0]?.at ?? 0) - (b.l.entries[0]?.at ?? 0));
    const chain = (...args: string[]) => spawnSync(process.execPath, ['-r', 'ts-node/register', CLI, 'perpetual', 'conversations', '--dir', chained, ...args], { encoding: 'utf8', env: { ...process.env, TS_NODE_TRANSPILE_ONLY: 'true', NETWORK_AI_CONVERSATION_KEY: key } });
    assert(parts.length === 3 && parts.every((p) => p.l.entries.length === 2) && parts.every((p, i) => p.l.after?.hash === parts[i - 1]?.l.hashes.at(-1)) && chain().status === 0, 'files of one run are linked');
    const whole = fs.readFileSync(parts[0]!.f, 'utf8');
    const middle = fs.readFileSync(parts[1]!.f, 'utf8');
    fs.unlinkSync(parts[1]!.f);
    const gone = chain('--run', 'run-a');
    long.record({ ...entry('run-b', 'x'), at: 1_010 });
    const other = chain('--run', 'run-b');
    assert(gone.status === 1 && gone.stdout.includes(parts[1]!.l.hashes.at(-1)!) && other.status === 0, 'a missing file in the middle is found, and reported for its own run only', gone.stdout.slice(0, 300) + other.stdout.slice(0, 300));
    fs.writeFileSync(parts[1]!.f, middle);
    const copy = path.join(chained, `copy${path.basename(parts[0]!.f)}`);
    fs.writeFileSync(copy, whole);
    const copied = chain('--run', 'run-a');
    assert(copied.status === 1 && copied.stdout.includes('copied or renamed'), 'a copied or renamed file is reported', copied.stdout.slice(0, 300));
    fs.writeFileSync(copy, whole.split('\n')[0]! + '\n');
    const elsewhere = chain('--run', 'run-b');
    assert(elsewhere.status === 1 && elsewhere.stdout.includes(path.basename(copy)), 'with --run, damage in another file is shown', elsewhere.stdout.slice(0, 300));
    fs.unlinkSync(copy);
    fs.writeFileSync(parts[0]!.f, whole.split('\n').slice(0, -2).join('\n') + '\n');
    const cutEnd = chain();
    assert(cutEnd.status === 1 && cutEnd.stdout.includes('"missing"') && chain('--since', '2020-01-01').status === 0, 'a cut end of an earlier file is found, also without the audit', cutEnd.stdout.slice(0, 300) + cutEnd.stderr.slice(0, 300));

    // A write that fails halfway, as on a full disk.
    const shaky = path.join(dir, 'shaky');
    const diskLog = new FileConversationLog({ dir: shaky, key });
    const nodeFs = require('node:fs') as { writeSync: (...a: unknown[]) => number };
    const realWrite = nodeFs.writeSync;
    const failing = (fn: () => void) => {
      let calls = 0;
      nodeFs.writeSync = (fd, data) => { if (calls++ > 0) throw new Error('ENOSPC'); return realWrite(fd, data, 0, 30); };
      try { fn(); } finally { nodeFs.writeSync = realWrite; }
    };
    failing(() => { assert(fails(() => diskLog.record(entry('run-a', 'x'))), 'a failed write is reported'); });
    assert(listConversationLogs(shaky).length === 0, 'and leaves no new file behind');
    diskLog.record(entry('run-a', 'one'));
    failing(() => { fails(() => diskLog.record(entry('run-a', 'two'))); });
    diskLog.record(entry('run-a', 'three'));
    const healed = listConversationLogs(shaky).map((f) => readConversationLog(f, key));
    assert(healed.every((l) => l.brokenAt === null) && healed.flatMap((l) => l.entries.map((e) => e.body)).sort().join() === 'one,three', 'and no half line in an old one', JSON.stringify(healed.map((l) => l.brokenAt)));

    // When the half line cannot be taken back either, recording goes on in another file.
    const fsAll = nodeFs as unknown as { ftruncateSync: unknown };
    const realTruncate = fsAll.ftruncateSync;
    fsAll.ftruncateSync = () => { throw new Error('EIO'); };
    try { failing(() => { fails(() => diskLog.record(entry('run-a', 'four'))); }); } finally { fsAll.ftruncateSync = realTruncate; }
    diskLog.record(entry('run-a', 'five'));
    const hurt = listConversationLogs(shaky).map((f) => readConversationLog(f, key));
    assert(hurt.filter((l) => l.brokenAt !== null).length === 1 && hurt.flatMap((l) => l.entries.map((e) => e.body)).sort().join() === 'five,one,three', 'a half line that stays is reported, and later entries are readable', JSON.stringify(hurt.map((l) => l.brokenAt)));

    const again: string[] = [];
    const freed = path.join(dir, 'freed');
    const warner = new FileConversationLog({ dir: freed, key, maxTotalBytes: 6_000, onWarning: (m) => { again.push(m); } });
    const realNow = Date.now;
    try {
      while (!fails(() => warner.record(entry('run-a', 'x'.repeat(300)))));
      for (const f of listConversationLogs(freed)) fs.unlinkSync(f);
      Date.now = () => realNow() + 120_000;
      while (!fails(() => warner.record(entry('run-b', 'x'.repeat(300)))));
    } finally { Date.now = realNow; }
    assert(again.length === 2, 'the warning comes again after space was made', JSON.stringify(again));

    const missing = cli('--run', 'run-zz');
    assert(missing.status === 1 && missing.stdout.includes('no file for this run'), 'an unknown run is reported');
    // Without the last lines up to and including the request that got no answer.
    fs.writeFileSync(file, lines.slice(0, 5).join('\n') + '\n');
    const cut = cli('--audit', audit);
    assert(cut.status === 1 && cut.stdout.includes(dropped[0]?.recordHash ?? '-'), 'a cut end is found with the audit, also a request without an answer', cut.stdout.slice(0, 300) + cut.stderr.slice(0, 300));
    const later = cli('--audit', audit, '--since', '2999-01-01');
    assert(later.status === 0, 'events before --since are skipped', later.stdout.slice(0, 300) + later.stderr.slice(0, 300));
    new FileConversationLog({ dir: logs, key }).record({ ...entry('run-esc', 'a\u009bb\u061cc\u202ed'), at: 1 });
    const esc = cli('--run', 'run-esc');
    assert(/a\\u009bb\\u061cc\\u202ed/.test(esc.stdout), 'control characters are escaped', esc.stdout.slice(0, 300));
    fs.writeFileSync(file, lines.slice(0, 5).join('\n') + '\nhalf');
    const half = cli();
    assert(half.status === 1 && half.stdout.includes('"brokenAt":6'), 'a damaged file is reported', half.stdout.slice(0, 300));
    fs.writeFileSync(file, 'x');
    assert(cli().status === 1, 'an unreadable file is reported');
  } finally {
    await new Promise<void>((r) => upstream.close(() => r()));
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// Key / policy / route files and the CLI
// ---------------------------------------------------------------------------

function testFiles(): void {
  section('Key, policy, and route files');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-perp-files-'));
  try {
    const op = writeKeyPair(dir, 'operator');
    assert(fs.existsSync(op.privateKeyPath) && fs.existsSync(op.publicKeyPath), 'key pair written');
    if (process.platform !== 'win32') assert((fs.statSync(op.privateKeyPath).mode & 0o777) === 0o600, 'private key is 0600');
    throwsSync(() => writeKeyPair(dir, 'operator'), 'existing key files are never overwritten');
    fs.writeFileSync(path.join(dir, 'half.pub'), 'keep-me');
    throwsSync(() => writeKeyPair(dir, 'half'), 'existing public key blocks keygen');
    assert(!fs.existsSync(path.join(dir, 'half.key')) && fs.readFileSync(path.join(dir, 'half.pub'), 'utf8') === 'keep-me', 'failed keygen leaves no private key and keeps the existing file');
    throwsSync(() => writeKeyPair(dir, '../escape'), 'key name with path separators rejected');
    const pair = readKeyPair(op.privateKeyPath);
    assert(pair.keyId === op.keyId && keyIdOf(readPublicKey(op.publicKeyPath)) === op.keyId, 'keys read back with the same key id');
    const signed = signPolicy(basePolicy(), pair);
    assert(verifySignedPolicy(signed, readPublicKey(op.publicKeyPath)) === null, 'policy signed with a key from disk verifies');
    throwsSync(() => readPublicKey(op.privateKeyPath.replace(/\.key$/, '.missing')), 'missing key file rejected');

    const routesFile = path.join(dir, 'routes.json');
    const env = { NAI_TEST_UPSTREAM_KEY: 'k-123' } as NodeJS.ProcessEnv;
    fs.writeFileSync(routesFile, JSON.stringify([{ name: 'llm', upstream: 'https://api.example.com', credential: { header: 'Authorization', prefix: 'Bearer ', env: 'NAI_TEST_UPSTREAM_KEY' } }]));
    const routes = loadRoutes(routesFile, env);
    assert(routes.length === 1 && routes[0].credential!.value() === 'k-123', 'route credential resolved from the environment');
    fs.writeFileSync(routesFile, JSON.stringify([{ name: 'llm', upstream: 'https://api.example.com', forwardHeaders: ['x-trace'] }]));
    assert(loadRoutes(routesFile, env)[0].forwardHeaders?.join() === 'x-trace', 'the header list of a route is read');
    fs.writeFileSync(routesFile, JSON.stringify([{ name: 'llm', upstream: 'https://api.example.com', forwardHeaders: 'x-trace' }]));
    throwsSync(() => loadRoutes(routesFile, env), 'a header list that is not an array is refused');
    fs.writeFileSync(routesFile, JSON.stringify([{ name: 'llm', upstream: 'https://api.example.com', record: true }]));
    assert(loadRoutes(routesFile, env)[0].record === true, 'the record setting of a route is read');
    for (const wrong of [{ record: 'true' }, { recorded: true }, { Record: true }]) {
      fs.writeFileSync(routesFile, JSON.stringify([{ name: 'llm', upstream: 'https://api.example.com', ...wrong }]));
      throwsSync(() => loadRoutes(routesFile, env), `a wrong record setting is refused: ${JSON.stringify(wrong)}`);
    }
    for (const field of ['forwardHeader', 'forwardHeadres', 'headers']) {
      fs.writeFileSync(routesFile, JSON.stringify([{ name: 'llm', upstream: 'https://api.example.com', [field]: ['x-trace'] }]));
      throwsSync(() => loadRoutes(routesFile, env), `a misspelled header list is refused: ${field}`);
    }
    fs.writeFileSync(routesFile, JSON.stringify([{ name: 'llm', upstream: 'https://api.example.com', credential: { header: 'Authorization', value: 'sk-inline' } }]));
    throwsSync(() => loadRoutes(routesFile, env), 'inline credential values in route files rejected');
    fs.writeFileSync(routesFile, JSON.stringify([{ name: 'llm', upstream: 'https://api.example.com', credential: { header: 'Authorization', env: 'NAI_TEST_UNSET_KEY' } }]));
    throwsSync(() => loadRoutes(routesFile, env), 'unset credential variable rejected at startup');
    fs.writeFileSync(routesFile, '{}');
    throwsSync(() => loadRoutes(routesFile, env), 'routes file must be an array');

    const secrets = readRoleSecrets({ [ROLE_SECRET_ENV.operator]: 'o'.repeat(40), [ROLE_SECRET_ENV.runner]: 'r'.repeat(40) } as NodeJS.ProcessEnv);
    assert(secrets.operator === 'o'.repeat(40) && secrets.runner === 'r'.repeat(40) && secrets.sentry === undefined, 'role secrets read from the environment; unset roles absent');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const CLI = path.join(__dirname, 'bin', 'cli.ts');

function cliEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  return { ...process.env, TS_NODE_TRANSPILE_ONLY: 'true', NETWORK_AI_MINIMAL: '1', ...extra };
}

function runCli(args: string[], env: NodeJS.ProcessEnv): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, ['-r', 'ts-node/register', CLI, ...args], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => p.kill(), 60_000);
    p.stdout!.on('data', (d: Buffer) => { stdout += d.toString(); });
    p.stderr!.on('data', (d: Buffer) => { stderr += d.toString(); });
    p.on('close', (status) => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
  });
}

async function testCli(): Promise<void> {
  section('CLI: out-of-process authority and operator controls');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-perp-cli-'));
  const roles = { operator: secret(), sentry: secret(), runner: secret() };
  const env = cliEnv({
    [ROLE_SECRET_ENV.operator]: roles.operator,
    [ROLE_SECRET_ENV.sentry]: roles.sentry,
    [ROLE_SECRET_ENV.runner]: roles.runner,
  });
  let child: ChildProcess | null = null;
  let childErr = '';
  try {
    const keys = path.join(dir, 'keys');
    assert((await runCli(['--data', dir, 'perpetual', 'keygen', 'operator', '--out', keys], env)).status === 0, 'keygen operator');
    assert((await runCli(['--data', dir, 'perpetual', 'keygen', 'authority', '--out', keys], env)).status === 0, 'keygen authority');
    assert((await runCli(['perpetual', 'keygen', 'operator', '--out', keys], env)).status !== 0, 'keygen refuses to overwrite');

    const policyFile = path.join(dir, 'policy.json');
    const { issuedAt: _omit, ...unsigned } = basePolicy();
    fs.writeFileSync(policyFile, JSON.stringify(unsigned));
    const signedFile = path.join(dir, 'policy.signed.json');
    const sp = await runCli(['perpetual', 'sign-policy', policyFile, '--key', path.join(keys, 'operator.key'), '--out', signedFile], env);
    assert(sp.status === 0 && fs.existsSync(signedFile), 'sign-policy writes a signed policy', sp.stderr);
    const signed = JSON.parse(fs.readFileSync(signedFile, 'utf8')) as SignedPolicy;
    assert(verifySignedPolicy(signed, readPublicKey(path.join(keys, 'operator.pub'))) === null && signed.policy.issuedAt > 0, 'signed policy verifies and gets issuedAt');
    const wrongKey = await runCli(['perpetual', 'sign-policy', policyFile, '--key', path.join(keys, 'operator.pub')], env);
    assert(wrongKey.status !== 0, 'sign-policy rejects a public key as the signing key');

    child = spawn(process.execPath, ['-r', 'ts-node/register', CLI, '--data', dir, 'perpetual', 'authority',
      '--operator-pub', path.join(keys, 'operator.pub'), '--authority-key', path.join(keys, 'authority.key'),
      '--policy', signedFile, '--port', '0', '--accept-risk', 'operator-key-present'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    const url = await new Promise<string>((resolve, reject) => {
      let out = '';
      const timer = setTimeout(() => reject(new Error(`authority did not start: ${childErr}`)), 60_000);
      child!.stdout!.on('data', (d: Buffer) => {
        out += d.toString();
        const m = /listening on (http:\/\/[^\s]+)/.exec(out);
        if (m) { clearTimeout(timer); resolve(m[1]); }
      });
      child!.stderr!.on('data', (d: Buffer) => { childErr += d.toString(); });
      child!.on('exit', (code) => { clearTimeout(timer); childErr += `\n[exit ${code}]`; reject(new Error(`authority exited ${code}: ${childErr}`)); });
    });
    pass('authority runs as a separate process on loopback');

    const authorityPub = (await (await fetch(`${url}/v1/public-key`)).json()) as { publicKeyPem: string };
    const guard = new LeaseGuard({ runId: 'run-cli', authorityPublicKey: parsePublicKeyPem(authorityPub.publicKeyPem), transport: new HttpLeaseTransport(url, roles.runner) });
    await guard.start();
    guard.stop();
    assert(guard.currentLease !== null, 'runner obtains a lease from the CLI authority');

    const st = await runCli(['perpetual', 'status', '--authority-url', url], env);
    assert(st.status === 0 && st.stdout.includes('run-cli'), 'operator status lists the run', st.stderr);
    for (const remote of ['http://10.255.255.1:4710', 'http://127.example.invalid:4710']) {
      const plain = await runCli(['perpetual', 'status', '--authority-url', remote], env);
      assert(plain.status !== 0 && plain.stderr.includes('must be https unless it is loopback'), `the operator secret is not sent over plain http to ${remote}`, plain.stderr);
    }
    const noSecret = await runCli(['perpetual', 'pause', '--authority-url', url], cliEnv({ [ROLE_SECRET_ENV.operator]: '' }));
    assert(noSecret.status !== 0, 'operator commands require the operator secret');
    const asRunner = await runCli(['perpetual', 'resume', '--authority-url', url], cliEnv({ [ROLE_SECRET_ENV.operator]: roles.runner }));
    assert(asRunner.status !== 0, 'runner secret cannot drive operator commands');

    assert((await runCli(['perpetual', 'pause', '--authority-url', url], env)).status === 0, 'operator pause via CLI');
    const transport = new HttpLeaseTransport(url, roles.runner);
    assert(!(await transport.isActive(guard.currentLease!.claims.leaseId)), 'pause from the CLI invalidates the running lease');
    assert((await runCli(['perpetual', 'resume', '--authority-url', url], env)).status === 0, 'operator resume via CLI');
    const revoke = await runCli(['perpetual', 'revoke', 'run-cli', '--authority-url', url], env);
    assert(revoke.status === 0, 'operator revoke via CLI', revoke.stderr);
    assert(!(await transport.issue('run-cli')).granted, 'revoked run cannot obtain a new lease');

    const audit = fs.readFileSync(path.join(dir, 'perpetual_audit.jsonl'), 'utf8');
    assert(audit.includes('"action":"pause"') && audit.includes('"action":"revoke"') && !audit.includes(roles.operator), 'authority decisions audited without secrets');
    assert(audit.includes('"action":"accept-risk"') && audit.includes('"check":"operator-key-present"'), 'accepted posture risk (operator key on the authority host) is audited');

    const contentFile = path.join(dir, 'new-config.ts');
    fs.writeFileSync(contentFile, 'export const mode = "enforce";\n');
    const approvalFile = path.join(dir, 'approval.json');
    const sg = await runCli(['perpetual', 'sign-guarded', '--key', path.join(keys, 'operator.key'), '--kind', 'path', '--name', 'lib/asi/config.ts', '--content-file', contentFile, '--out', approvalFile], env);
    const guardedPaths = new GuardedPaths({ operatorPublicKey: readPublicKey(path.join(keys, 'operator.pub')) });
    guardedPaths.approve(JSON.parse(fs.readFileSync(approvalFile, 'utf8')) as SignedGuardedApproval);
    assert(sg.status === 0 && guardedPaths.check({ kind: 'path', name: 'lib/asi/config.ts' }, fs.readFileSync(contentFile, 'utf8')) === null, 'sign-guarded produces an approval the guard accepts', sg.stderr);
    const sgBad = await runCli(['perpetual', 'sign-guarded', '--key', path.join(keys, 'operator.key'), '--kind', 'path', '--name', 'x', '--delete', '--content-file', contentFile], env);
    assert(sgBad.status !== 0, 'sign-guarded needs exactly one content source');

    const budgetFile = path.join(dir, 'budget.json');
    fs.writeFileSync(budgetFile, JSON.stringify({ v: 'nai-budget-v1', policyId: 'b1', ceilingUsd: 50, ceilingTokens: 1000, sources: [{ id: 'llm', kind: 'model-provider' }] }));
    const sb = await runCli(['perpetual', 'sign-budget', budgetFile, '--key', path.join(keys, 'operator.key'), '--out', path.join(dir, 'budget.signed.json')], env);
    const signedBudget = JSON.parse(fs.readFileSync(path.join(dir, 'budget.signed.json'), 'utf8')) as SignedBudgetPolicy;
    const bal = new BudgetBalancer({ operatorPublicKey: readPublicKey(path.join(keys, 'operator.pub')), policy: signedBudget });
    assert(sb.status === 0 && bal.ceilingUsd === 50, 'sign-budget produces a policy the balancer accepts', sb.stderr);

    const snapEnv = cliEnv({ NETWORK_AI_SNAPSHOT_SECRET: secret() });
    const board = new LockedBlackboard(dir, { disableWal: true });
    board.write('task:x', 'good', 'agent');
    const snapOut = await runCli(['--data', dir, '--json', 'perpetual', 'snapshot', '--label', 'cli'], snapEnv);
    assert(snapOut.status === 0 && /snap_[0-9a-f]{24}/.test(snapOut.stdout), 'snapshot via CLI', snapOut.stderr);
    new LockedBlackboard(dir, { disableWal: true }).write('task:x', 'bad', 'agent');
    const rb = await runCli(['--data', dir, 'perpetual', 'rollback'], snapEnv);
    assert(rb.status === 0 && new LockedBlackboard(dir, { disableWal: true }).read('task:x')?.value === 'good', 'rollback via CLI restores the verified snapshot', rb.stderr);
    const rbWrong = await runCli(['--data', dir, 'perpetual', 'rollback'], cliEnv({ NETWORK_AI_SNAPSHOT_SECRET: secret() }));
    assert(rbWrong.status !== 0, 'rollback refuses snapshots signed with a different secret');
  } finally {
    if (childErr) process.stdout.write(`  (authority stderr: ${childErr.trim().slice(0, 2000)})\n`);
    if (child && child.exitCode === null) child.kill();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// Durable authority state
// ---------------------------------------------------------------------------

function testDurableState(): void {
  section('Durable authority state: a restart cannot undo a stop');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-authstate-'));
  try {
    const clock = new Clock();
    const operator = generateSigningKeyPair();
    const authorityKey = generateSigningKeyPair();
    const file = path.join(dir, 'authority.state.json');
    const stopWhen = { sentryAlertAtOrAbove: 'critical' as const, onCanaryFailure: true, onHealthFailing: true, tripwire: true };
    const signed = signPolicy(basePolicy({ stopWhen }, clock.wall), operator);
    const make = (state: LeaseAuthorityOptions['state'] = { file }, extra: Partial<LeaseAuthorityOptions> = {}) =>
      new LeaseAuthority({ operatorPublicKey: operator.publicKey, authorityKey, policy: signed, now: () => clock.wall, state, ...extra });
    const granted = (d: LeaseDecision) => (d.granted ? d.lease : null);

    const a1 = make({ file, init: true });
    const leaseA = granted(a1.issue('run-a'));
    const renewed = leaseA && granted(a1.renew(hb(leaseA, clock.wall, { spentUsd: 3, spentTokens: 500 })));
    const leaseB = granted(a1.issue('run-b'));
    a1.revoke({ runId: 'run-b' }, 'operator', 'operator stop');
    assert(!!renewed && !!leaseB && fs.existsSync(file), 'first start with init creates the state file');

    const a2 = make();
    const runA = a2.status('run-a')[0];
    assert(runA?.spentUsd === 3 && runA.spentTokens === 500 && runA.sequence === 2, 'spend and lease sequence survive a restart', JSON.stringify(runA));
    assert(a2.status('run-b')[0]?.state === 'revoked' && !a2.issue('run-b').granted && a2.leaseStatus(leaseB!.claims.leaseId) === 'inactive', 'a revoked run stays revoked after a restart');
    const renewedAfter = granted(a2.renew(hb(renewed!, clock.wall)));
    assert(renewedAfter?.claims.sequence === 3, 'a live run keeps renewing across a restart');

    a2.reportAlert('critical', TRIPWIRE_SOURCE, 'sentry', 'tripwire');
    const a3 = make();
    const afterTrip = a3.issue('run-c');
    assert(!afterTrip.granted && /halted/.test(afterTrip.reason ?? ''), 'the tripwire latch survives a restart', afterTrip.reason);
    a3.resume('operator');
    a3.pause('operator', 'maintenance');
    const a4 = make();
    assert(!a4.issue('run-c').granted && a4.status('run-a')[0]?.state === 'revoked', 'pause survives a restart');
    a4.resume('operator');
    assert(make().issue('run-c').granted, 'an operator resume is durable too');

    const fresh = path.join(dir, 'never-created.json');
    const missing = new LeaseAuthority({ operatorPublicKey: operator.publicKey, authorityKey, policy: signed, now: () => clock.wall, state: { file: fresh } });
    const m = missing.issue('run-x');
    assert(!m.granted && /state not restored: state file is missing/.test(m.reason ?? ''), 'a missing state file (no init) starts the authority paused', m.reason);
    missing.resume('operator');
    assert(missing.issue('run-x').granted, 'the operator can resume after reviewing');

    const tampered = JSON.parse(fs.readFileSync(file, 'utf8')) as { state: { data: { runs: [string, { spentUsd: number }][] } } };
    for (const [, r] of tampered.state.data.runs) r.spentUsd = 0;
    fs.writeFileSync(file, JSON.stringify(tampered));
    const t = make().issue('run-d');
    assert(!t.granted && /signature is invalid/.test(t.reason ?? ''), 'a tampered state file starts the authority paused', t.reason);
    assert(fs.readdirSync(dir).some((f) => f.startsWith('authority.state.json.rejected-')), 'the rejected file is kept for inspection');

    const foreign = new LeaseAuthority({ operatorPublicKey: operator.publicKey, authorityKey: generateSigningKeyPair(), policy: signed, now: () => clock.wall, state: { file } });
    const f = foreign.issue('run-e');
    assert(!f.granted && /another authority/.test(f.reason ?? ''), 'a state file from another authority is rejected', f.reason);

    // Rollback: an older copy put back in place no longer matches the anchor register.
    const anchored = path.join(dir, 'anchored.json');
    const anchor = new SoftwareAnchor();
    const b1 = make({ file: anchored, init: true, anchor });
    b1.issue('run-r');
    const older = fs.readFileSync(anchored);
    b1.revoke({ runId: 'run-r' }, 'operator');
    assert(make({ file: anchored, anchor }).status('run-r')[0]?.state === 'revoked', 'an anchored state restores normally');
    fs.writeFileSync(anchored, older);
    const rolled = make({ file: anchored, anchor }).issue('run-s');
    assert(!rolled.granted && /anchor register/.test(rolled.reason ?? ''), 'restoring an older state file is detected (anchor)', rolled.reason);
    const rebootAnchor = new SoftwareAnchor();
    const rebootedAuth = make({ file: anchored, anchor: rebootAnchor });
    const rebooted = rebootedAuth.issue('run-s');
    assert(!rebooted.granted && /anchor register/.test(rebooted.reason ?? ''), 'after a reboot (reset register) the authority starts paused');
    // Review finding: resuming after a reboot must not wipe what the authentic file recorded.
    const bAnchor = new SoftwareAnchor();
    const bFile = path.join(dir, 'reboot.json');
    const p1 = make({ file: bFile, init: true, anchor: bAnchor });
    const live = granted(p1.issue('run-live'));
    p1.renew(hb(live!, clock.wall, { spentUsd: 9.5, spentTokens: 7 }));
    p1.issue('run-gone');
    p1.revoke({ runId: 'run-gone' }, 'operator');
    const afterReboot = make({ file: bFile, anchor: new SoftwareAnchor() });
    afterReboot.resume('operator');
    const liveRun = afterReboot.status('run-live')[0];
    assert(!afterReboot.issue('run-gone').granted && afterReboot.status('run-gone')[0]?.state === 'revoked', 'after a reboot and operator resume, a revoked run stays revoked');
    assert(liveRun?.spentUsd === 9.5 && liveRun.sequence === 2, 'after a reboot and operator resume, spend and sequence are kept', JSON.stringify(liveRun));
    assert(!fs.readdirSync(dir).some((f) => f.startsWith('reboot.json.rejected-')), 'an authentic file is restored, not discarded');
    const unreadable = { id: 'down', read: (): string => { throw new Error('TPM busy'); }, extend: () => undefined };
    throwsSync(() => make({ file: bFile, anchor: unreadable }), 'an unreadable register refuses to start (nothing is discarded)');
    assert(fs.existsSync(bFile), 'the state file is untouched when the register cannot be read');

    // A failed save fails the call and halts.
    const failing = path.join(dir, 'failing.json');
    let broken = false;
    let reg = '0'.repeat(64);
    const flaky = { id: 'flaky', read: () => reg, extend: (d: string) => { if (broken) throw new Error('register unavailable'); reg = pcrExtend(reg, d); } };
    const c1 = make({ file: failing, init: true, anchor: flaky });
    broken = true;
    throwsSync(() => c1.issue('run-f'), 'a save failure fails the request instead of handing out an unrecorded lease', (e) => /state could not be saved/.test(String(e)));
    assert(c1.leaseStatus('anything') === 'inactive', 'and halts the authority');

    // Operator-key rotations and policies accepted at runtime survive a restart.
    const rotFile = path.join(dir, 'rotation.json');
    const r1 = make({ file: rotFile, init: true });
    const newOperator = generateSigningKeyPair();
    r1.rotateOperatorKey(signKeyRotation({ role: 'operator', now: clock.wall }, operator, newOperator), 'operator');
    clock.advance(1_000);
    const p2 = signPolicy(basePolicy({ stopWhen, policyId: 'policy-two' }, clock.wall), newOperator);
    r1.installPolicy(p2, 'operator');
    const r2 = make({ file: rotFile });
    assert(r2.operatorKeyId === keyIdOf(newOperator.publicKey) && r2.effectivePolicy().policyId === 'policy-two', 'a runtime key rotation and installed policy survive a restart');
    clock.advance(1_000);
    const p3 = signPolicy(basePolicy({ stopWhen, policyId: 'policy-three' }, clock.wall), newOperator);
    r2.tighten({ leaseTtlMs: 30_000 }, 'operator');
    const r3 = make({ file: rotFile }, { policy: p3 });
    assert(r3.effectivePolicy().policyId === 'policy-three' && r3.effectivePolicy().leaseTtlMs === 60_000, 'a newer policy passed at startup is installed (clears tightening)');

    // Review finding: a retired key cannot override a runtime rotation by signing a newer competing one.
    const cFile = path.join(dir, 'conflict.json');
    const k1 = generateSigningKeyPair();
    const c0 = make({ file: cFile, init: true });
    c0.rotateOperatorKey(signKeyRotation({ role: 'operator', now: clock.wall }, operator, k1), 'operator');
    c0.tighten({ leaseTtlMs: 30_000 }, 'operator');
    clock.advance(1_000);
    const kx = generateSigningKeyPair();
    const rogue = signKeyRotation({ role: 'operator', now: clock.wall }, operator, kx);
    const evil = signPolicy(basePolicy({ stopWhen, policyId: 'evil' }, clock.wall), kx);
    const cAfter = make({ file: cFile }, { operatorKeyRotations: [rogue], policy: evil });
    const cr = cAfter.issue('run-k');
    assert(!cr.granted && /does not follow/.test(cr.reason ?? '') && cAfter.effectivePolicy().policyId !== 'evil' && cAfter.effectivePolicy().leaseTtlMs === 30_000, 'a competing rotation signed by the retired key latches and installs nothing', cr.reason);
    const legit = signKeyRotation({ role: 'operator', now: clock.wall }, k1, generateSigningKeyPair());
    const c2 = make({ file: cFile }, { operatorKeyRotations: [signKeyRotation({ role: 'operator', now: clock.wall - 1_000 }, operator, k1), legit] });
    assert(c2.operatorKeyId === legit.rotation.toKeyId, 'a configured chain that passes through the persisted key is accepted');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  process.stdout.write('PERPETUAL RUNTIME (PHASE 1) TESTS\n');
  testSigning();
  testAuthority();
  testDurableState();
  await testGuard();
  await testHttp();
  await testProxy();
  await testProxyHeaders();
  await testRecordedConversations();
  testFiles();
  await testCli();

  process.stdout.write(`\n${passed + failed} checks — ${passed} passed, ${failed} failed\n`);
  if (failed > 0) {
    process.stdout.write(failures.map((f) => `  FAIL: ${f}`).join('\n') + '\n');
    process.exit(1);
  }
  process.stdout.write('ALL PERPETUAL RUNTIME TESTS PASSED ✓\n');
}

main().catch((err) => {
  process.stderr.write(`FATAL: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
  process.exit(1);
});
