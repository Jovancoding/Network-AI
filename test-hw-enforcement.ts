/**
 * test-hw-enforcement.ts — Phase 15: hardware-enforced termination.
 *
 * Covers seccomp (io_uring), isolation levels and microVM teardown, cgroup
 * freeze/kill, the out-of-band lease supervisor, the new posture checks, the
 * monotonic-counter authority state, the signed eBPF network cut-off, device
 * allow lists, and attestation-gated key release.
 *
 * Kernel, TPM, BPF, and broker access are replaced by in-memory fakes so the
 * suite runs on every OS. No secrets are hard-coded: keys are generated at runtime.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { spawnSync } from 'child_process';
import { randomBytes } from 'crypto';
import { DelayedFinality } from './lib/assurance';
import { ComplianceMonitor } from './lib/compliance-monitor';
import { complianceToEvent, recordSecurityEvent, SiemSink, stagingToEvent, tripwireToEvent, verifySiemChain } from './lib/defence';
import { CapturingTelemetryProvider } from './lib/telemetry-provider';
import {
  BASE_DEVICE_RULES,
  writeKeyPair,
  BpfNetworkCutoff,
  CgroupLeaf,
  checkBtf,
  EgressProxy,
  postQuantumTlsSupported,
  TripwireSet,
  ContainerSandboxRunner,
  DeviceCutoff,
  ImprovementPipeline,
  IO_URING_SYSCALLS,
  KeyReleaseGate,
  LeaseAuthority,
  LeaseGuard,
  LeaseSupervisor,
  SignedQuoteVerifier,
  SoftwareAnchor,
  SoftwareCounter,
  Tpm2NvCounter,
  assertRunnerIsolation,
  bpfObjectDigest,
  buildDeviceAllowList,
  cgroupQuarantineHooks,
  checkDeviceRules,
  checkNetworkAllowRules,
  checkSupervisorHeartbeat,
  denylistSeccompProfile,
  deviceNonce,
  generateSigningKeyPair,
  haltCgroup,
  hardenSeccompProfile,
  keyReleaseDigest,
  leaseFileWriter,
  listCgroupLeaves,
  loadSeccompProfile,
  loadSupervisedRuns,
  loadVerifiedBpfObjects,
  normalizeSandboxRequest,
  parseProcDevices,
  procState,
  requiredIsolation,
  runPostureChecks,
  runnerIsolation,
  seccompBlocksIoUring,
  seccompBlocksReuseportBpf,
  seccompRefuses,
  signBpfManifest,
  signPolicy,
  signQuote,
  teardownMicroVm,
  validateBpfManifest,
  validatePolicy,
  verifyBpfManifest,
} from './lib/perpetual';
import type {
  AttestationEvidence,
  AttestationVerifier,
  BpfLoader,
  BpfManifest,
  CgroupFs,
  CompositeEvidence,
  DeviceRule,
  Heartbeat,
  KeyReleaseRequirement,
  LeaseDecision,
  LeaseTransport,
  NetworkAllowRule,
  PostureReport,
  RenewalPolicy,
  SignedLease,
  SupervisedRun,
  SupervisorEvent,
  VerifiedBpfObject,
} from './lib/perpetual';
import type { ISandboxRunner } from './lib/perpetual/sandbox';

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
const msgIncludes = (s: string) => (e: unknown) => e instanceof Error && e.message.includes(s);
const tmp = (prefix: string) => fs.mkdtempSync(path.join(os.tmpdir(), prefix));
const noSleep = async (): Promise<void> => undefined;
const check = (report: PostureReport, id: string) => report.checks.find((c) => c.id === id);

const T0 = 1_800_000_000_000;

class Clock {
  wall = T0;
  mono = 1_000;
  advance(ms: number) { this.wall += ms; this.mono += ms; }
}

function basePolicy(overrides: Partial<RenewalPolicy> = {}, issuedAt = T0): RenewalPolicy {
  return {
    v: 'nai-policy-v1',
    policyId: `policy-${issuedAt}`,
    issuedAt,
    leaseTtlMs: 60_000,
    autoRenew: true,
    heartbeatMaxAgeMs: 30_000,
    scope: { tier: 'standard', tools: ['shell_exec', 'file_write', 'model_call'], paths: ['data/work'], destinations: ['llm'] },
    budget: { runCeilingUsd: 10, runCeilingTokens: 1_000_000 },
    stopWhen: { sentryAlertAtOrAbove: 'critical', onCanaryFailure: true, onHealthFailing: true },
    ...overrides,
  };
}

function hb(lease: SignedLease, at: number): Heartbeat {
  return { leaseId: lease.claims.leaseId, runId: lease.claims.runId, at, spentUsd: 0, spentTokens: 0, health: 'ok' };
}

const leaseOf = (d: LeaseDecision): SignedLease => {
  if (!d.granted || !d.lease) throw new Error(`lease refused: ${d.reason ?? '?'}`);
  return d.lease;
};

class LocalTransport implements LeaseTransport {
  constructor(readonly authority: LeaseAuthority) {}
  async issue(runId: string): Promise<LeaseDecision> { return this.authority.issue(runId, 'runner'); }
  async renew(h: Heartbeat): Promise<LeaseDecision> { return this.authority.renew(h, 'runner'); }
  async isActive(id: string, runId?: string): Promise<boolean> { return this.authority.leaseStatus(id, runId) === 'active'; }
  async leaseStatus(id: string, runId?: string) { return this.authority.leaseStatus(id, runId); }
}

/** In-memory cgroupfs: leaves react to freeze/kill writes the way the kernel does. */
class FakeCgroupFs implements CgroupFs {
  readonly leaves = new Map<string, { frozen: boolean; populated: boolean; pids: number[]; ignoreFreeze?: boolean; survivesKill?: boolean; noKill?: boolean; type?: string }>();
  readonly writes: string[] = [];
  constructor(readonly root: string) {}
  add(name: string, extra: Partial<{ ignoreFreeze: boolean; survivesKill: boolean; noKill: boolean; type: string }> = {}): void {
    this.leaves.set(`${this.root}/${name}`, { frozen: false, populated: true, pids: [100, 101], ...extra });
  }
  private split(p: string): { dir: string; file: string } {
    const i = p.lastIndexOf('/');
    return { dir: p.slice(0, i), file: p.slice(i + 1) };
  }
  readFile(p: string): string {
    const { dir, file } = this.split(p);
    const leaf = this.leaves.get(dir);
    if (!leaf) throw new Error(`ENOENT ${p}`);
    if (file === 'cgroup.events') return `populated ${leaf.populated ? 1 : 0}\nfrozen ${leaf.frozen ? 1 : 0}\n`;
    if (file === 'cgroup.procs') return leaf.populated ? leaf.pids.join('\n') : '';
    if (file === 'cgroup.type') return `${leaf.type ?? 'domain'}\n`;
    throw new Error(`ENOENT ${p}`);
  }
  writeFile(p: string, data: string): void {
    this.writes.push(`${p}=${data}`);
    const { dir, file } = this.split(p);
    const leaf = this.leaves.get(dir);
    if (!leaf) throw new Error(`ENOENT ${p}`);
    if (file === 'cgroup.freeze') leaf.frozen = data === '1' && !leaf.ignoreFreeze;
    if (file === 'cgroup.kill' && !leaf.survivesKill) leaf.populated = false;
  }
  mkdir(p: string): void { this.leaves.set(p, { frozen: false, populated: false, pids: [] }); }
  rmdir(p: string): void { this.leaves.delete(p); }
  exists(p: string): boolean {
    if (this.leaves.has(p)) return true;
    const { dir, file } = this.split(p);
    const leaf = this.leaves.get(dir);
    if (!leaf) return false;
    if (file === 'cgroup.kill') return !leaf.noKill;
    return file === 'cgroup.type' && leaf.type !== undefined;
  }
  list(p: string): string[] {
    return [...this.leaves.keys()].filter((k) => k.startsWith(`${p}/`) && !k.slice(p.length + 1).includes('/')).map((k) => k.slice(p.length + 1));
  }
}

const CG = '/sys/fs/cgroup/nai';

// ---------------------------------------------------------------------------
// 15.1 seccomp / io_uring
// ---------------------------------------------------------------------------

function testSeccomp(): void {
  section('15.1 seccomp: io_uring and escape syscalls are refused');
  const base = { defaultAction: 'SCMP_ACT_ERRNO', syscalls: [{ names: ['read', 'write', 'io_uring_setup', 'io_uring_enter', 'io_uring_register', 'bpf'], action: 'SCMP_ACT_ALLOW' }] };
  assert(!seccompBlocksIoUring(base).ok, 'a profile that allows io_uring fails the check');
  const hardened = hardenSeccompProfile(base);
  assert(seccompBlocksIoUring(hardened).ok, 'hardenSeccompProfile blocks io_uring');
  const allowRule = hardened.syscalls!.find((r) => r.action === 'SCMP_ACT_ALLOW')!;
  assert(allowRule.names!.join(',') === 'read,write', 'denied calls are stripped from allow rules', JSON.stringify(allowRule));
  assert(base.syscalls[0].names.includes('io_uring_setup'), 'the base profile is not modified');
  assert(seccompBlocksIoUring(denylistSeccompProfile()).ok, 'the deny-list profile blocks io_uring');
  throwsSync(() => denylistSeccompProfile({ deny: ['bpf'] }), 'a custom deny list must include every io_uring call', msgIncludes('io_uring_setup'));
  throwsSync(() => hardenSeccompProfile(base, { deny: ['io_uring_setup', 'io_uring_enter', 'io_uring_register', 'BAD NAME'] }), 'invalid syscall names are refused');
  const conditional = { defaultAction: 'SCMP_ACT_ALLOW', syscalls: [{ names: [...IO_URING_SYSCALLS], action: 'SCMP_ACT_ERRNO', args: [{ index: 0, value: 1, op: 'SCMP_CMP_EQ' }] }] };
  assert(!seccompBlocksIoUring(conditional).ok, 'an argument-conditioned deny under a default allow does not count');
  const logOnly = { defaultAction: 'SCMP_ACT_ALLOW', syscalls: [{ names: [...IO_URING_SYSCALLS], action: 'SCMP_ACT_LOG' }] };
  assert(!seccompBlocksIoUring(logOnly).ok, 'SCMP_ACT_LOG does not block');
  assert(seccompBlocksIoUring({ defaultAction: 'SCMP_ACT_KILL_PROCESS' }).ok, 'a denying default with no rule blocks io_uring');
  assert(!seccompBlocksIoUring({ defaultAction: 'nonsense' } as never).ok, 'an invalid profile is reported, not thrown');

  section('15.1 seccomp: reuseport BPF attach (CVE-2026-52910)');
  const engine = { defaultAction: 'SCMP_ACT_ERRNO', syscalls: [{ names: ['read', 'socket', 'setsockopt', 'socketcall'], action: 'SCMP_ACT_ALLOW' }] };
  assert(!seccompBlocksReuseportBpf(engine).ok, 'an engine profile that allows setsockopt and socketcall fails the check');
  const narrowed = hardenSeccompProfile(engine);
  const rb = seccompBlocksReuseportBpf(narrowed);
  assert(rb.ok, 'hardenSeccompProfile refuses SO_ATTACH_REUSEPORT_CBPF/EBPF and socketcall', rb.detail);
  assert(!seccompRefuses(narrowed, 'setsockopt', { 1: 1, 2: 2 }) && !seccompRefuses(narrowed, 'setsockopt', { 1: 1, 2: 15 }) && !seccompRefuses(narrowed, 'setsockopt', { 1: 1, 2: 53 }) && !seccompRefuses(narrowed, 'setsockopt', { 1: 6, 2: 51 }),
    'other socket options (SO_REUSEADDR, SO_REUSEPORT, option 51 at another level) stay allowed');
  assert(narrowed.syscalls!.every((r) => !(r.names ?? []).includes('setsockopt') || (Array.isArray(r.args) && r.args.length === 1)), 'every setsockopt allow compares exactly one argument');
  assert(seccompBlocksReuseportBpf(denylistSeccompProfile()).ok, 'the deny-list profile refuses reuseport BPF attach');
  const naive = { defaultAction: 'SCMP_ACT_ALLOW', syscalls: [{ names: ['socketcall'], action: 'SCMP_ACT_ERRNO' }, { names: ['setsockopt'], action: 'SCMP_ACT_ERRNO', args: [{ index: 1, value: 1, op: 'SCMP_CMP_EQ' }, { index: 2, value: 51, op: 'SCMP_CMP_EQ' }] }] };
  assert(!seccompRefuses(naive, 'setsockopt', { 1: 1, 2: 51 }), 'a 64-bit EQ deny is bypassable through the upper 32 bits');
  const conditionalAllow = { defaultAction: 'SCMP_ACT_ERRNO', syscalls: [{ names: ['setsockopt'], action: 'SCMP_ACT_ALLOW', args: [{ index: 2, value: 51, op: 'SCMP_CMP_NE' }] }] };
  assert(!seccompRefuses(conditionalAllow, 'setsockopt', { 1: 1, 2: 51 }), 'a 64-bit NE allow is bypassable through the upper 32 bits');
  assert(seccompRefuses(hardenSeccompProfile({ defaultAction: 'SCMP_ACT_ALLOW' }), 'setsockopt', { 1: 1, 2: 52 }), 'under a default allow, explicit low-word deny rules are added');
  throwsSync(() => seccompRefuses(engine, 'setsockopt', { 7: 1 }), 'an out-of-range argument index is refused');

  const dir = tmp('nai-seccomp-');
  try {
    const good = path.join(dir, 'good.json');
    fs.writeFileSync(good, JSON.stringify(hardened));
    const bad = path.join(dir, 'bad.json');
    fs.writeFileSync(bad, JSON.stringify(base));
    assert(seccompBlocksIoUring(loadSeccompProfile(good)).ok, 'a profile file round-trips');
    const garbage = path.join(dir, 'garbage.json');
    fs.writeFileSync(garbage, '{not json');
    throwsSync(() => loadSeccompProfile(garbage), 'a malformed profile file is refused', msgIncludes('cannot be read'));
    const ws = path.join(dir, 'ws');
    fs.mkdirSync(ws);
    const runner = new ContainerSandboxRunner({ image: 'img', seccompProfile: good });
    const args = runner.buildArgs(normalizeSandboxRequest({ argv: ['agent'], workspace: ws }), 'c1');
    const i = args.indexOf(`seccomp=${good}`);
    assert(i > 0 && args[i - 1] === '--security-opt', 'the runner passes --security-opt seccomp=<profile>');
    throwsSync(() => new ContainerSandboxRunner({ image: 'img', seccompProfile: bad }), 'a profile that allows io_uring is refused at construction', msgIncludes('io_uring'));
    const ioUringOnly = path.join(dir, 'io-uring-only.json');
    fs.writeFileSync(ioUringOnly, JSON.stringify({ defaultAction: 'SCMP_ACT_ERRNO', syscalls: [{ names: [...IO_URING_SYSCALLS], action: 'SCMP_ACT_ERRNO' }, { names: ['setsockopt'], action: 'SCMP_ACT_ALLOW' }] }));
    throwsSync(() => new ContainerSandboxRunner({ image: 'img', seccompProfile: ioUringOnly }), 'a profile that allows reuseport BPF attach is refused at construction', msgIncludes('CVE-2026-52910'));
    throwsSync(() => new ContainerSandboxRunner({ image: 'img', seccompProfile: 'rel/profile.json' }), 'a relative profile path is refused', msgIncludes('absolute'));
    assert(runner.isolation === 'gvisor', 'the default runsc runner reports gvisor isolation');
    assert(new ContainerSandboxRunner({ image: 'img', runtime: 'runc', allowWeakIsolation: true }).isolation === 'shared-kernel', 'runc reports shared-kernel isolation');
    assert(new ContainerSandboxRunner({ image: 'img', runtime: 'kata-qemu' }).isolation === 'microvm', 'kata reports microvm isolation');

    section('15.1 posture: io-uring-blocked');
    const runc = runPostureChecks({ role: 'supervisor', sandboxRuntime: 'runc', ioUringDisabled: 0, platform: 'linux' });
    assert(check(runc, 'io-uring-blocked')?.ok === false, 'runc without a profile fails io-uring-blocked', check(runc, 'io-uring-blocked')?.detail);
    const withProfile = runPostureChecks({ role: 'supervisor', sandboxRuntime: 'runc', seccompProfile: good, ioUringDisabled: 0, platform: 'linux' });
    assert(check(withProfile, 'io-uring-blocked')?.ok === true, 'a blocking profile passes');
    const weakProfile = runPostureChecks({ role: 'supervisor', sandboxRuntime: 'runc', seccompProfile: bad, ioUringDisabled: 0, platform: 'linux' });
    assert(check(weakProfile, 'io-uring-blocked')?.ok === false, 'a profile that allows io_uring fails');
    assert(check(runPostureChecks({ role: 'supervisor', sandboxRuntime: 'runc', ioUringDisabled: 2, platform: 'linux' }), 'io-uring-blocked')?.ok === true, 'kernel.io_uring_disabled=2 passes');
    assert(check(runPostureChecks({ role: 'supervisor', sandboxRuntime: 'runsc', platform: 'linux' }), 'io-uring-blocked')?.ok === true, 'gVisor passes');
    assert(check(runPostureChecks({ role: 'supervisor', sandboxRuntime: 'kata-fc', platform: 'linux' }), 'io-uring-blocked')?.ok === true, 'a microVM runtime passes');

    section('15.1 posture: reuseport-bpf-blocked');
    assert(check(runc, 'reuseport-bpf-blocked')?.ok === false, 'runc without a profile fails reuseport-bpf-blocked', check(runc, 'reuseport-bpf-blocked')?.detail);
    assert(check(withProfile, 'reuseport-bpf-blocked')?.ok === true, 'a hardened profile passes');
    const ioOnly = runPostureChecks({ role: 'supervisor', sandboxRuntime: 'runc', seccompProfile: ioUringOnly, ioUringDisabled: 2, platform: 'linux' });
    assert(check(ioOnly, 'reuseport-bpf-blocked')?.ok === false && check(ioOnly, 'reuseport-bpf-blocked')?.severity === 'fail', 'a profile that only blocks io_uring fails', check(ioOnly, 'reuseport-bpf-blocked')?.detail);
    assert(check(runPostureChecks({ role: 'supervisor', sandboxRuntime: 'runsc', platform: 'linux' }), 'reuseport-bpf-blocked')?.ok === true, 'gVisor passes reuseport-bpf-blocked');
    assert(check(runPostureChecks({ role: 'supervisor', sandboxRuntime: 'kata-fc', platform: 'linux' }), 'reuseport-bpf-blocked')?.ok === true, 'a microVM runtime passes reuseport-bpf-blocked');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// 15.2 isolation levels and microVM teardown
// ---------------------------------------------------------------------------

async function testIsolation(): Promise<void> {
  section('15.2 Isolation: high-risk work needs a microVM');
  const elevated = basePolicy({ scope: { tier: 'elevated', tools: ['shell_exec'], paths: ['data/work'], destinations: ['llm'] } });
  assert(requiredIsolation(elevated) === 'microvm' && requiredIsolation(basePolicy()) === 'shared-kernel', 'requiredIsolation follows policy risk');
  assert(runnerIsolation({ isolation: undefined }) === 'shared-kernel', 'an unset isolation counts as shared-kernel');
  throwsSync(() => assertRunnerIsolation(elevated, { name: 'docker', isolation: 'gvisor' }), 'gVisor is refused for elevated work', msgIncludes('microvm'));
  assertRunnerIsolation(elevated, { name: 'fc', isolation: 'microvm' });
  pass('a microVM runner is accepted for elevated work');
  assertRunnerIsolation('gvisor', { name: 'docker', isolation: 'gvisor' });
  pass('gVisor meets a gvisor requirement');
  throwsSync(() => assertRunnerIsolation('bogus' as never, { name: 'x', isolation: 'microvm' }), 'unknown isolation levels are refused');

  const dir = tmp('nai-iso-');
  try {
    const guarded = { isGuardedPath: () => false, hasApproval: () => false, check: () => null };
    const lease = { assertActive: () => undefined } as never;
    const runner = (isolation: 'gvisor' | 'microvm') => ({ name: isolation, isolation, run: async () => ({}) }) as unknown as ISandboxRunner;
    const make = (isolation: 'gvisor' | 'microvm', acceptWeakerIsolation?: boolean) => new ImprovementPipeline({ projectRoot: dir, guarded, autoPaths: ['agents/'], pipelineKey: generateSigningKeyPair(), lease, sandbox: { runner: runner(isolation), testArgv: ['npm', 'test'], acceptWeakerIsolation } });
    throwsSync(() => make('gvisor'), 'self-improvement with a lease refuses a gVisor sandbox', msgIncludes('microvm'));
    void make('gvisor', true);
    pass('acceptWeakerIsolation allows gVisor explicitly');
    void make('microvm');
    pass('a microVM sandbox is accepted');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  section('15.2 microVM teardown order');
  const order: string[] = [];
  const res = await teardownMicroVm({
    relay: { close: () => { order.push('relay'); } },
    vmmCgroup: async () => { order.push('cgroup'); return true; },
    pciDevices: ['0000:3b:00.0', '0000:3c:00.0'],
    resetPci: (bdf) => { order.push(bdf); if (bdf === '0000:3c:00.0') throw new Error('reset busy'); },
  });
  assert(order.join(',') === 'relay,cgroup,0000:3b:00.0,0000:3c:00.0', 'relay → VMM cgroup → PCIe reset, every step runs', order.join(','));
  assert(!res.ok && res.steps.find((s) => s.step === 'pci-reset:0000:3c:00.0')?.detail === 'reset busy', 'a failed step is reported and the result is not ok');
  const relayFail = await teardownMicroVm({ relay: { close: () => { throw new Error('gone'); } }, vmmCgroup: async () => false });
  assert(!relayFail.ok && relayFail.steps.length === 2 && relayFail.steps[1].detail === 'reported failure', 'a cgroup halt that returns false fails the teardown');
  await rejects(() => teardownMicroVm({ pciDevices: ['../../etc/passwd'] }), 'a non-BDF PCI address is refused', msgIncludes('invalid PCI address'));
}

// ---------------------------------------------------------------------------
// 15.5 cgroup freeze → sever → forensics → kill
// ---------------------------------------------------------------------------

async function testCgroup(): Promise<void> {
  section('15.5 cgroup: freeze, sever, forensics, kill');
  throwsSync(() => new CgroupLeaf('/tmp/cg', 'x'), 'a parent outside /sys/fs/cgroup is refused', msgIncludes('/sys/fs/cgroup'));
  throwsSync(() => new CgroupLeaf('/sys/fs/cgroup/a/../b', 'x'), 'an unnormalised parent is refused');
  throwsSync(() => new CgroupLeaf(CG, '../escape'), 'a leaf name with .. is refused');
  throwsSync(() => new CgroupLeaf('relative', 'x'), 'a relative parent is refused');
  assert(new CgroupLeaf('/elsewhere', 'x', { allowAnyRoot: true }).path === '/elsewhere/x', 'allowAnyRoot is opt-in for tests');

  const cfs = new FakeCgroupFs(CG);
  cfs.add('nai-a');
  const order: string[] = [];
  const leaf = new CgroupLeaf(CG, 'nai-a', { fs: cfs, sleep: noSleep });
  const r = await haltCgroup(leaf, {
    sever: () => { order.push(`sever:frozen=${cfs.leaves.get(leaf.path)!.frozen}`); },
    forensics: () => { order.push('forensics'); },
    sleep: noSleep,
  });
  assert(r.ok && r.frozen && r.severed && r.forensics && r.killed && !r.latched, 'a normal halt freezes, severs, captures, and kills', JSON.stringify(r));
  assert(order.join(',') === 'sever:frozen=true,forensics', 'the network is severed while the cgroup is frozen, before forensics');
  const killAt = cfs.writes.indexOf(`${leaf.path}/cgroup.kill=1`);
  assert(killAt > cfs.writes.indexOf(`${leaf.path}/cgroup.freeze=1`), 'cgroup.kill is written after the freeze');

  cfs.add('nai-b', { ignoreFreeze: true });
  let forensicsRan = false;
  const r2 = await haltCgroup(new CgroupLeaf(CG, 'nai-b', { fs: cfs, sleep: noSleep }), { freezeTimeoutMs: 0, forensics: () => { forensicsRan = true; }, sleep: noSleep });
  assert(r2.ok && !r2.frozen && !forensicsRan && r2.errors.includes('freeze not confirmed'), 'an unconfirmed freeze skips forensics but still kills', JSON.stringify(r2));

  cfs.add('nai-c', { survivesKill: true });
  const alerts: string[] = [];
  const r3 = await haltCgroup(new CgroupLeaf(CG, 'nai-c', { fs: cfs, sleep: noSleep }), { killTimeoutMs: 0, sleep: noSleep, procStat: (pid) => (pid === 100 ? '100 (worker) D 1 2' : '101 (x) R 1'), onAlert: (m) => alerts.push(m) });
  assert(!r3.ok && r3.latched && r3.stuck.join(',') === '100' && /uninterruptible/.test(alerts[0] ?? ''), 'tasks in D state after the kill latch and alert', JSON.stringify(r3));

  cfs.add('nai-d', { noKill: true });
  const r4 = await haltCgroup(new CgroupLeaf(CG, 'nai-d', { fs: cfs, sleep: noSleep }), { killTimeoutMs: 0, sleep: noSleep, procStat: () => undefined, onAlert: () => { throw new Error('alert sink down'); } });
  assert(!r4.ok && !r4.killed && r4.errors.some((e) => e.startsWith('kill:')), 'a kernel without cgroup.kill fails the halt (alert sink errors ignored)');

  cfs.add('nai-threaded', { type: 'threaded' });
  throwsSync(() => new CgroupLeaf(CG, 'nai-threaded', { fs: cfs }).create(), 'a threaded cgroup is refused', msgIncludes('not a domain'));
  assert(procState('42 (a) b) S 1') === 'S' && procState(undefined) === undefined, 'procState reads past a ")" in the command name');
  cfs.add('other');
  assert(listCgroupLeaves(CG, 'nai-', { fs: cfs }).map((l) => l.name).sort().join(',') === 'nai-a,nai-b,nai-c,nai-d,nai-threaded', 'listCgroupLeaves filters by prefix');

  cfs.add('nai-q');
  const qLeaf = new CgroupLeaf(CG, 'nai-q', { fs: cfs, sleep: noSleep });
  const hooks = cgroupQuarantineHooks(() => qLeaf);
  await hooks.freeze({ agentId: 'a1' } as never);
  assert(cfs.leaves.get(qLeaf.path)!.frozen, 'quarantine freeze mode freezes the cgroup');
  hooks.thaw({} as never);
  assert(cfs.writes[cfs.writes.length - 1] === `${qLeaf.path}/cgroup.freeze=0`, 'release thaws it');
  cfs.add('nai-q2', { survivesKill: true });
  const haltHooks = cgroupQuarantineHooks(() => new CgroupLeaf(CG, 'nai-q2', { fs: cfs, sleep: noSleep }), { mode: 'halt', halt: { killTimeoutMs: 0, sleep: noSleep, procStat: () => undefined } });
  await rejects(() => haltHooks.freeze({ agentId: 'a2' } as never), 'halt-mode quarantine fails when tasks remain', msgIncludes('halt incomplete'));
}

// ---------------------------------------------------------------------------
// 15.4 Out-of-band lease supervisor
// ---------------------------------------------------------------------------

async function testSupervisor(): Promise<void> {
  section('15.4 Lease supervisor: halts runs from outside the agent');
  const dir = tmp('nai-super-');
  try {
    const clock = new Clock();
    const operator = generateSigningKeyPair();
    const authority = new LeaseAuthority({ operatorPublicKey: operator.publicKey, authorityKey: generateSigningKeyPair(), policy: signPolicy(basePolicy({}, clock.wall), operator), now: () => clock.wall });
    const file = (n: string) => path.join(dir, `${n}.lease.json`);
    const leases: Record<string, SignedLease> = {};
    for (const id of ['run-1', 'run-2', 'run-3', 'run-4', 'run-5']) {
      leases[id] = leaseOf(authority.issue(id));
      leaseFileWriter(file(id))(leases[id]);
    }
    const tampered = JSON.parse(fs.readFileSync(file('run-2'), 'utf8')) as SignedLease;
    tampered.claims.expiresAt += 3_600_000;
    fs.writeFileSync(file('run-2'), JSON.stringify(tampered));
    fs.writeFileSync(file('run-3'), JSON.stringify(leases['run-1']));
    const runs: SupervisedRun[] = [
      { runId: 'run-1', leaseFile: file('run-1') },
      { runId: 'run-2', leaseFile: file('run-2') },
      { runId: 'run-3', leaseFile: file('run-3') },
      { runId: 'run-4', leaseFile: file('run-4') },
      { runId: 'run-missing', leaseFile: file('nope') },
    ];
    const halted: string[] = [];
    let failHalt = true;
    const events: SupervisorEvent[] = [];
    const heartbeat = path.join(dir, 'supervisor.heartbeat');
    let runsSource: () => readonly SupervisedRun[] = () => runs;
    const sup = new LeaseSupervisor({
      authorityPublicKey: authority.publicKey,
      authorities: [authority],
      runs: () => runsSource(),
      halt: (run) => {
        if (run.runId === 'run-4' && failHalt) return false;
        halted.push(run.runId);
        return true;
      },
      heartbeatFile: heartbeat,
      onEvent: (e) => events.push(e),
      now: () => clock.wall,
    });
    await sup.tick();
    const reasonOf = (id: string) => sup.haltedRuns().find((h) => h.runId === id)?.reason ?? '';
    assert(!halted.includes('run-1') && !halted.includes('run-4'), 'runs with valid, active leases keep running');
    assert(/lease invalid/.test(reasonOf('run-2')), 'a tampered lease file halts the run', reasonOf('run-2'));
    assert(/another run/.test(reasonOf('run-3')), "another run's lease does not keep a run alive", reasonOf('run-3'));
    assert(/cannot be opened/.test(reasonOf('run-missing')), 'a missing lease file halts the run', reasonOf('run-missing'));

    authority.revoke({ runId: 'run-1' }, 'operator', 'stop');
    authority.revoke({ runId: 'run-4' }, 'operator', 'stop');
    await sup.tick();
    assert(halted.includes('run-1') && /inactive/.test(reasonOf('run-1')), 'a revoked lease is halted on the next tick (no agent cooperation)');
    assert(events.some((e) => e.action === 'halt-failed' && e.runId === 'run-4'), 'a failed halt is reported');
    failHalt = false;
    await sup.tick();
    assert(halted.includes('run-4') && sup.haltedRuns().every((h) => h.done), 'a failed halt is retried until it succeeds');
    const count = halted.length;
    await sup.tick();
    assert(halted.length === count, 'completed halts are latched (not repeated)');
    leaseFileWriter(file('run-1'))(leaseOf(authority.issue('run-1b')));
    await sup.tick();
    assert(!sup.haltedRuns().some((h) => h.runId === 'run-1' && !h.done), 'a halted run stays halted even if a new lease file appears');

    runsSource = () => { throw new Error('runs file unreadable'); };
    await sup.tick();
    assert(events.some((e) => e.action === 'runs-error'), 'a broken runs file is reported and the last runs stay enforced');

    const hbCheck = checkSupervisorHeartbeat(heartbeat, { now: clock.wall });
    assert(hbCheck.ok && /halted/.test(hbCheck.detail), 'the supervisor writes a heartbeat', hbCheck.detail);
    assert(!checkSupervisorHeartbeat(heartbeat, { now: clock.wall + 60_000 }).ok, 'a stale heartbeat fails');
    assert(!checkSupervisorHeartbeat(path.join(dir, 'none')).ok, 'a missing heartbeat fails');
    fs.writeFileSync(path.join(dir, 'forged'), JSON.stringify({ v: 'other', at: clock.wall }));
    assert(!checkSupervisorHeartbeat(path.join(dir, 'forged')).ok, 'a file that is not a heartbeat fails');
    const posture = runPostureChecks({ role: 'supervisor', supervisorHeartbeat: { file: heartbeat, now: clock.wall } });
    assert(check(posture, 'supervisor-heartbeat')?.ok === true, 'posture supervisor-heartbeat passes when fresh');

    section('15.4 Supervisor: lease paths that are not regular files');
    const secretFile = path.join(dir, 'root-only.txt');
    const secret = `SECRET-${randomBytes(8).toString('hex')}`;
    fs.writeFileSync(secretFile, secret);
    fs.mkdirSync(path.join(dir, 'dir.lease.json'));
    const oddRuns: SupervisedRun[] = [{ runId: 'run-dir', leaseFile: path.join(dir, 'dir.lease.json') }];
    let linked = false;
    try {
      fs.symlinkSync(secretFile, path.join(dir, 'link.lease.json'));
      oddRuns.push({ runId: 'run-link', leaseFile: path.join(dir, 'link.lease.json') });
      linked = true;
    } catch { /* symlinks need extra privileges on some Windows hosts */ }
    const oddSup = new LeaseSupervisor({ authorityPublicKey: authority.publicKey, authorities: [authority], runs: () => oddRuns, halt: () => true, now: () => clock.wall });
    await oddSup.tick();
    const oddReason = (id: string) => oddSup.haltedRuns().find((h) => h.runId === id)?.reason ?? '';
    assert(/^lease file (is not a regular file|cannot be opened)/.test(oddReason('run-dir')), 'a directory in place of the lease file halts the run', oddReason('run-dir'));
    if (linked) {
      const r = oddReason('run-link');
      assert(/^lease file /.test(r) && !r.includes(secret), 'a symlinked lease file halts the run without leaking the target', r);
    }
    const big = path.join(dir, 'big.lease.json');
    fs.writeFileSync(big, 'x'.repeat(2 * 1024 * 1024));
    const bigSup = new LeaseSupervisor({ authorityPublicKey: authority.publicKey, authorities: [authority], runs: () => [{ runId: 'run-big', leaseFile: big }], halt: () => true, now: () => clock.wall });
    await bigSup.tick();
    const bigReason = bigSup.haltedRuns().find((h) => h.runId === 'run-big')?.reason ?? '';
    assert(/larger than/.test(bigReason), 'an oversized lease file halts the run without being read whole', bigReason);

    section('15.4 Supervisor: unknown status is tolerated only until expiry');
    const lonely = leaseOf(authority.issue('run-u'));
    leaseFileWriter(file('run-u'))(lonely);
    const down = { leaseStatus: (): never => { throw new Error('unreachable'); } };
    const haltedU: string[] = [];
    const supU = new LeaseSupervisor({ authorityPublicKey: authority.publicKey, authorities: [down], runs: () => [{ runId: 'run-u', leaseFile: file('run-u') }], halt: (r) => { haltedU.push(r.runId); }, now: () => clock.wall });
    await supU.tick();
    assert(haltedU.length === 0, 'an unreachable authority does not halt a valid lease');
    clock.advance(61_000);
    await supU.tick();
    assert(haltedU.includes('run-u'), 'the lease expiry still halts the run when no authority answers');

    section('15.4 Supervisor: unregistered cgroups');
    const cfs = new FakeCgroupFs(CG);
    cfs.add('nai-run-x');
    cfs.add('nai-rogue');
    cfs.add('system');
    const xLease = leaseOf(authority.issue('run-x'));
    leaseFileWriter(file('run-x'))(xLease);
    const supK = new LeaseSupervisor({
      authorityPublicKey: authority.publicKey,
      authorities: [authority],
      runs: () => [{ runId: 'run-x', leaseFile: file('run-x'), cgroup: 'nai-run-x' }],
      cgroupRoot: CG,
      cgroupOptions: { fs: cfs, sleep: noSleep },
      haltOptions: { sleep: noSleep },
      killUnregistered: true,
      now: () => clock.wall,
    });
    await supK.tick();
    assert(!cfs.leaves.get(`${CG}/nai-rogue`)!.populated, 'an unregistered nai-* cgroup is killed');
    assert(cfs.leaves.get(`${CG}/nai-run-x`)!.populated && cfs.leaves.get(`${CG}/system`)!.populated, 'registered and non-prefixed cgroups are left alone');
    authority.revoke({ runId: 'run-x' }, 'operator');
    await supK.tick();
    assert(!cfs.leaves.get(`${CG}/nai-run-x`)!.populated, 'the default halt kills the run cgroup');

    section('15.4 Supervisor: configuration is validated');
    const runsFile = path.join(dir, 'runs.json');
    fs.writeFileSync(runsFile, JSON.stringify({ runs: [{ runId: 'a', leaseFile: file('a') }, { runId: 'a', leaseFile: file('b') }] }));
    throwsSync(() => loadSupervisedRuns(runsFile), 'duplicate runIds are refused', msgIncludes('duplicate'));
    fs.writeFileSync(runsFile, JSON.stringify({ runs: [{ runId: 'a', leaseFile: 'relative.json' }] }));
    throwsSync(() => loadSupervisedRuns(runsFile), 'relative lease paths are refused', msgIncludes('absolute'));
    fs.writeFileSync(runsFile, JSON.stringify({ runs: [{ runId: 'a', leaseFile: file('a'), cgroup: 'g' }, { runId: 'b', leaseFile: file('b'), cgroup: 'g' }] }));
    throwsSync(() => loadSupervisedRuns(runsFile), 'a cgroup registered twice is refused', msgIncludes('twice'));
    fs.writeFileSync(runsFile, JSON.stringify({ runs: [{ runId: 'a', leaseFile: file('a'), cgroup: 'nai-a' }] }));
    assert(loadSupervisedRuns(runsFile)[0].cgroup === 'nai-a', 'a valid runs file loads');
    const opts = { authorityPublicKey: authority.publicKey, authorities: [authority], runs: () => [] };
    throwsSync(() => new LeaseSupervisor({ ...opts, halt: () => true, pollMs: 100 }), 'pollMs below 250 ms is refused');
    throwsSync(() => new LeaseSupervisor({ ...opts }), 'a supervisor needs halt() or a cgroupRoot');
    throwsSync(() => new LeaseSupervisor({ ...opts, halt: () => true, authorities: [] }), 'a supervisor needs an authority');
    throwsSync(() => new LeaseSupervisor({ ...opts, halt: () => true, killUnregistered: true }), 'killUnregistered needs a cgroupRoot');
    throwsSync(() => new LeaseSupervisor({ ...opts, cgroupRoot: '/tmp/x' }), 'the cgroup root must be under /sys/fs/cgroup');
    throwsSync(() => leaseFileWriter('relative.json'), 'leaseFileWriter needs an absolute path');

    section('15.4 LeaseGuard publishes each lease for the supervisor');
    const gClock = new Clock();
    const gAuth = new LeaseAuthority({ operatorPublicKey: operator.publicKey, authorityKey: generateSigningKeyPair(), policy: signPolicy(basePolicy({}, gClock.wall), operator), now: () => gClock.wall });
    const published = file('guard');
    const guard = new LeaseGuard({ runId: 'run-g', authorityPublicKey: gAuth.publicKey, transport: new LocalTransport(gAuth), now: () => gClock.wall, monotonic: () => gClock.mono, onLease: leaseFileWriter(published) });
    await guard.start();
    const first = JSON.parse(fs.readFileSync(published, 'utf8')) as SignedLease;
    assert(first.claims.leaseId === guard.currentLease!.claims.leaseId, 'onLease writes the accepted lease');
    gClock.advance(45_000);
    await guard.tick();
    const second = JSON.parse(fs.readFileSync(published, 'utf8')) as SignedLease;
    assert(second.claims.sequence === 2, 'each renewal is published');
    guard.stop();
    const throwing = new LeaseGuard({ runId: 'run-h', authorityPublicKey: gAuth.publicKey, transport: new LocalTransport(gAuth), now: () => gClock.wall, monotonic: () => gClock.mono, onLease: () => { throw new Error('disk full'); } });
    await throwing.start();
    assert(throwing.currentLease !== null, 'a failing onLease does not stop the guard (the supervisor sees a stale file)');
    throwing.stop();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// 15.3 TPM monotonic counter for authority state
// ---------------------------------------------------------------------------

function testCounter(): void {
  section('15.3 Monotonic counter: a restored older state is refused, even after a reboot');
  throwsSync(() => new SoftwareCounter(-1), 'a negative counter is refused');
  throwsSync(() => new Tpm2NvCounter({ nvIndex: 0x1500016 + 0x01000000 * 2 }), 'an NV index outside the owner range is refused', msgIncludes('0x01000000'));
  throwsSync(() => new Tpm2NvCounter({ nvIndex: 0x01500016, hierarchy: 'x' as never }), 'an unknown hierarchy is refused');
  const calls: string[] = [];
  let value = 7n;
  const runner = (cmd: string, args: readonly string[]): Buffer => {
    calls.push(`${cmd} ${args.join(' ')}`);
    if (cmd.endsWith('tpm2_nvincrement')) { value += 1n; return Buffer.alloc(0); }
    const b = Buffer.alloc(8);
    b.writeBigUInt64BE(value);
    return b;
  };
  const tpm = new Tpm2NvCounter({ nvIndex: 0x01500016, runner, toolsDir: '/usr/bin/' });
  assert(tpm.read() === 7 && tpm.id === 'tpm2:nv:0x01500016', 'Tpm2NvCounter reads a big-endian uint64');
  tpm.increment();
  assert(tpm.read() === 8, 'increment advances the counter');
  assert(calls[0] === '/usr/bin/tpm2_nvread -C o -s 8 0x01500016' && calls[1] === '/usr/bin/tpm2_nvincrement -C o 0x01500016', 'tpm2-tools are called without a shell, with fixed arguments', calls.join(' | '));
  const own = new Tpm2NvCounter({ nvIndex: 0x01500016, hierarchy: 'index', runner });
  own.read();
  assert(calls[calls.length - 1].includes('-C 0x01500016'), 'hierarchy "index" authorises with the index itself');
  throwsSync(() => new Tpm2NvCounter({ nvIndex: 0x01500016, runner: () => Buffer.alloc(4) }).read(), 'a short read is refused', msgIncludes('8 bytes'));
  value = 2n ** 60n;
  throwsSync(() => tpm.read(), 'a value beyond the safe integer range is refused');

  const dir = tmp('nai-counter-');
  try {
    const clock = new Clock();
    const operator = generateSigningKeyPair();
    const authorityKey = generateSigningKeyPair();
    const signed = signPolicy(basePolicy({}, clock.wall), operator);
    const make = (state: NonNullable<ConstructorParameters<typeof LeaseAuthority>[0]['state']>, onEvent?: (e: { action: string; reason?: string }) => void) =>
      new LeaseAuthority({ operatorPublicKey: operator.publicKey, authorityKey, policy: signed, now: () => clock.wall, state, ...(onEvent ? { onEvent } : {}) });
    const file = path.join(dir, 'auth.json');
    const counter = new SoftwareCounter();
    const a1 = make({ file, init: true, counter });
    const live = leaseOf(a1.issue('run-a'));
    a1.issue('run-b');
    const afterIssue = counter.read();
    a1.renew(hb(live, clock.wall));
    assert(counter.read() === afterIssue, 'renewals and issues do not bump the counter');
    const older = fs.readFileSync(file);
    a1.revoke({ runId: 'run-b' }, 'operator', 'stop');
    assert(counter.read() === afterIssue + 1 && a1.stateCounterEpoch === counter.read(), 'a stop bumps the counter and records the epoch');
    const restarted = make({ file, counter });
    assert(restarted.status('run-b')[0]?.state === 'revoked' && restarted.issue('run-c').granted, 'a matching epoch restores normally');
    fs.writeFileSync(file, older);
    const rolled = make({ file, counter }).issue('run-d');
    assert(!rolled.granted && /behind the counter/.test(rolled.reason ?? ''), 'restoring the state from before the stop is refused', rolled.reason);
    const resetCounter = make({ file: path.join(dir, 'auth.json'), counter: new SoftwareCounter(0) });
    assert(!resetCounter.issue('run-e').granted, 'a counter that went backwards (reset or replaced) is refused');

    const plain = path.join(dir, 'plain.json');
    make({ file: plain, init: true }).issue('run-p');
    const upgraded = make({ file: plain, counter: new SoftwareCounter() }).issue('run-q');
    assert(!upgraded.granted && /no counter epoch/.test(upgraded.reason ?? ''), 'adding a counter to an old state file needs an operator resume', upgraded.reason);

    const broken = { id: 'broken', read: (): number => { throw new Error('TPM busy'); }, increment: () => undefined };
    const beforeBroken = fs.readFileSync(file);
    throwsSync(() => make({ file, counter: broken }).issue('run-f'), 'an unreadable counter refuses to run (fails closed)', msgIncludes('TPM busy'));
    assert(fs.readFileSync(file).equals(beforeBroken), 'the state file is untouched when the counter cannot be read');

    section('15.3 Counter + PCR anchor: a reboot is accepted, a rollback is not');
    const anchored = path.join(dir, 'anchored.json');
    const c2 = new SoftwareCounter(40);
    const b1 = make({ file: anchored, init: true, anchor: new SoftwareAnchor(), counter: c2 });
    b1.issue('run-x');
    const beforeStop = fs.readFileSync(anchored);
    b1.revoke({ runId: 'run-x' }, 'operator');
    const events: { action: string; reason?: string }[] = [];
    const rebooted = make({ file: anchored, anchor: new SoftwareAnchor(), counter: c2 }, (e) => events.push(e));
    assert(rebooted.issue('run-y').granted && rebooted.status('run-x')[0]?.state === 'revoked', 'after a reboot (register reset) the counter proves the state is current');
    assert(events.some((e) => e.action === 'state' && /reboot/.test(e.reason ?? '')), 'the accepted reboot is audited');
    fs.writeFileSync(anchored, beforeStop);
    const rolledAfterReboot = make({ file: anchored, anchor: new SoftwareAnchor(), counter: c2 }).issue('run-z');
    assert(!rolledAfterReboot.granted, 'an older copy is still refused after a reboot');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// 15.6 Signed eBPF network cut-off
// ---------------------------------------------------------------------------

async function testEbpf(): Promise<void> {
  section('15.6 eBPF cut-off: only operator-signed objects load');
  const dir = tmp('nai-bpf-');
  try {
    const operator = generateSigningKeyPair();
    const bytes = randomBytes(512);
    fs.writeFileSync(path.join(dir, 'cut.o'), bytes);
    const manifest: BpfManifest = { v: 'nai-bpf-manifest-v1', issuedAt: T0, objects: [{ file: 'cut.o', sha256: bpfObjectDigest(bytes), programs: ['cgroup/connect4', 'cgroup/connect6', 'iter/tcp'] }] };
    const signed = signBpfManifest(manifest, operator);
    assert(verifyBpfManifest(signed, operator.publicKey) === null, 'a signed manifest verifies');
    assert(/unknown key|-signed/.test(verifyBpfManifest(signed, generateSigningKeyPair().publicKey) ?? ''), 'another key is refused');
    const forged = { ...signed, manifest: { ...signed.manifest, objects: [{ ...signed.manifest.objects[0], sha256: 'f'.repeat(64) }] } };
    assert(verifyBpfManifest(forged, operator.publicKey) === 'BPF manifest signature invalid', 'an edited manifest is refused');
    throwsSync(() => validateBpfManifest({ ...manifest, objects: [{ ...manifest.objects[0], file: '../cut.o' }] }), 'object paths must be plain base names');
    throwsSync(() => validateBpfManifest({ ...manifest, objects: [{ ...manifest.objects[0], programs: ['kprobe/x' as never] }] }), 'unknown program kinds are refused');
    throwsSync(() => validateBpfManifest({ ...manifest, objects: [manifest.objects[0], manifest.objects[0]] }), 'duplicate objects are refused');
    const objects = loadVerifiedBpfObjects(signed, operator.publicKey, dir);
    assert(objects.length === 1 && objects[0].bytes.equals(bytes), 'verified objects carry the hashed bytes');
    throwsSync(() => loadVerifiedBpfObjects(signed, operator.publicKey, 'relative'), 'the object directory must be absolute');
    fs.writeFileSync(path.join(dir, 'cut.o'), randomBytes(512));
    throwsSync(() => loadVerifiedBpfObjects(signed, operator.publicKey, dir), 'a swapped object file is refused', msgIncludes('does not match'));

    throwsSync(() => checkNetworkAllowRules([{ address: 'authority.example' }]), 'host names are refused in allow rules (no DNS at cut-off time)');
    throwsSync(() => checkNetworkAllowRules([{ address: '10.0.0.1', port: 0 }]), 'port 0 is refused');
    assert(checkNetworkAllowRules([{ address: '::1', port: 8443 }, { address: '10.0.0.1' }]).length === 2, 'literal IPv4/IPv6 rules are accepted');

    const calls: string[] = [];
    let allowSeen: readonly NetworkAllowRule[] = [];
    let attachFails = false;
    const loader: BpfLoader = {
      attachNetworkCutoff: (cg, objs, allow) => { calls.push(`attach ${cg} ${objs.length}`); allowSeen = allow; if (attachFails) throw new Error('verifier rejected'); },
      destroySockets: (cg) => { calls.push(`destroy ${cg}`); return 3; },
      detach: (cg) => { calls.push(`detach ${cg}`); },
    };
    throwsSync(() => new BpfNetworkCutoff({ loader, objects: [{ ...objects[0], programs: ['cgroup/connect4'] }] }), 'objects must cover connect4 and connect6', msgIncludes('connect6'));
    throwsSync(() => new BpfNetworkCutoff({ loader, objects: [{ ...objects[0], bytes: randomBytes(16) }] }), 'objects whose bytes do not match their hash are refused');
    throwsSync(() => new BpfNetworkCutoff({ loader: {} as BpfLoader, objects }), 'the loader must implement the interface');
    const cutoff = new BpfNetworkCutoff({ loader, objects, allow: [{ address: '10.0.0.5', port: 8443 }] });
    assert(cutoff.destroysSockets, 'iter/tcp means existing sockets are destroyed');
    const r = await cutoff.cut(`${CG}/run-1`);
    assert(r.ok && r.attached && r.destroyed === 3 && calls.join('|') === `attach ${CG}/run-1 1|destroy ${CG}/run-1`, 'cut attaches, then destroys existing sockets', JSON.stringify(r));
    assert(allowSeen.length === 1 && allowSeen[0].address === '10.0.0.5', 'the allow list reaches the loader');
    attachFails = true;
    const r2 = await cutoff.cut(`${CG}/run-2`);
    assert(!r2.ok && !r2.attached && r2.destroyed === 3 && /verifier rejected/.test(r2.errors[0]), 'sockets are destroyed even if the attach fails');
    const r3 = await cutoff.cut('/etc');
    assert(!r3.ok && r3.errors.length === 1 && !calls.includes('attach /etc 1'), 'a path outside cgroupfs is refused without calling the loader');
    await cutoff.restore(`${CG}/run-1`);
    assert(calls[calls.length - 1] === `detach ${CG}/run-1`, 'restore detaches');
    const mutated = objects[0].bytes;
    mutated.fill(0);
    attachFails = false;
    let seen: readonly VerifiedBpfObject[] = [];
    const copyCheck = new BpfNetworkCutoff({ loader: { ...loader, attachNetworkCutoff: (_c, objs) => { seen = objs; } }, objects: loadVerifiedBpfObjects(signBpfManifest({ ...manifest, objects: [{ ...manifest.objects[0], sha256: bpfObjectDigest(fs.readFileSync(path.join(dir, 'cut.o'))) }] }, operator), operator.publicKey, dir) });
    await copyCheck.cut(`${CG}/run-3`);
    assert(seen.length === 1 && bpfObjectDigest(seen[0].bytes) === seen[0].sha256, 'the loader receives bytes matching the signed hash');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// 15.7 Device allow lists
// ---------------------------------------------------------------------------

async function testDevices(): Promise<void> {
  section('15.7 Devices: a run sees only its own accelerators');
  const proc = parseProcDevices('Character devices:\n  1 mem\n  5 /dev/tty\n195 nvidia\n507 nvidia-uvm\n510 nvidia-caps\n240 vfio\n\nBlock devices:\n  8 sd\n');
  assert(proc.char.get('nvidia-uvm') === 507 && proc.block.get('sd') === 8, 'parseProcDevices reads both sections');
  const none = buildDeviceAllowList(proc);
  assert(none.length === BASE_DEVICE_RULES.length, 'no assignment means only the pseudo devices');
  const two = buildDeviceAllowList(proc, { nvidiaGpus: [1, 0, 1] });
  const has = (rules: DeviceRule[], major: number, minor: number | '*') => rules.some((r) => r.major === major && r.minor === minor);
  assert(has(two, 195, 0) && has(two, 195, 1) && has(two, 195, 255) && has(two, 507, 0) && !has(two, 195, 2), 'assigned GPUs, nvidiactl, and UVM only', JSON.stringify(two));
  const caps = buildDeviceAllowList(proc, { nvidiaGpus: [0], nvidiaCaps: [3] });
  assert(caps.some((r) => r.major === 510 && r.minor === 3 && r.access === 'r'), 'MIG capabilities are read-only');
  throwsSync(() => buildDeviceAllowList(proc, { nvidiaCaps: [3] }), 'MIG capabilities need a GPU');
  const vfio = buildDeviceAllowList(proc, { vfioGroups: [12] });
  assert(has(vfio, 10, 196) && has(vfio, 240, 12), 'VFIO container plus the assigned group');
  throwsSync(() => buildDeviceAllowList(parseProcDevices('Character devices:\n1 mem\n'), { vfioGroups: [1] }), 'a driver missing from /proc/devices fails closed', msgIncludes('vfio'));
  throwsSync(() => buildDeviceAllowList(proc, { nvidiaGpus: [255] }), 'GPU minor 255 (nvidiactl) cannot be assigned as a GPU');
  throwsSync(() => checkDeviceRules([{ type: 'c', major: '*', minor: '*', access: 'rwm' }]), 'a wildcard major is refused');
  throwsSync(() => checkDeviceRules([{ type: 'c', major: 1, minor: 3, access: 'rr' }]), 'repeated access letters are refused');
  throwsSync(() => checkDeviceRules([{ type: 'c', major: 1, minor: 3, access: 'rwx' }]), 'unknown access letters are refused');
  const applied: { cg: string; rules: readonly DeviceRule[] }[] = [];
  const cut = new DeviceCutoff({ loader: { apply: (cg, rules) => { applied.push({ cg, rules }); } } });
  await cut.apply(`${CG}/run-1`, two);
  await cut.revoke(`${CG}/run-1`);
  await cut.revoke(`${CG}/run-1`, { keepBase: false });
  assert(applied[1].rules.length === BASE_DEVICE_RULES.length && applied[2].rules.length === 0, 'revoke drops accelerators (and optionally everything)');
  await rejects(() => cut.apply('/dev', two), 'a path outside cgroupfs is refused');
}

// ---------------------------------------------------------------------------
// 15.8 Attestation-gated key release
// ---------------------------------------------------------------------------

async function testKeyRelease(): Promise<void> {
  section('15.8 Key release: keys only for a leased run with fresh CPU + GPU evidence');
  const CPU = 'c'.repeat(64);
  const GPU = 'd'.repeat(64);
  const requirement: KeyReleaseRequirement = { cpu: { kind: 'custom', expectedMeasurements: [CPU] }, gpus: [{ kind: 'spdm', expectedMeasurements: [GPU] }], rootOfTrust: 'caliptra', keyIds: ['weights/v1', 'data/v1'] };
  throwsSync(() => validatePolicy(basePolicy({ keyRelease: { ...requirement, cpu: { kind: 'spdm', expectedMeasurements: [CPU] } } })), 'the CPU component cannot be SPDM', msgIncludes('spdm'));
  throwsSync(() => validatePolicy(basePolicy({ keyRelease: { ...requirement, keyIds: ['a', 'a'] } })), 'duplicate key ids are refused');
  throwsSync(() => validatePolicy(basePolicy({ keyRelease: { ...requirement, keyIds: [] } })), 'at least one key id is required');
  throwsSync(() => validatePolicy(basePolicy({ keyRelease: { ...requirement, rootOfTrust: 'bios' as never } })), 'unknown roots of trust are refused');
  throwsSync(() => validatePolicy(basePolicy({ keyRelease: { ...requirement, gpus: Array.from({ length: 17 }, () => requirement.gpus![0]) } })), 'at most 16 devices');

  const clock = new Clock();
  const operator = generateSigningKeyPair();
  const authorityKey = generateSigningKeyPair();
  const cpuKey = generateSigningKeyPair();
  const gpuKey = generateSigningKeyPair();
  const policy = signPolicy(basePolicy({ keyRelease: requirement }, clock.wall), operator);
  const authority = new LeaseAuthority({ operatorPublicKey: operator.publicKey, authorityKey, policy, now: () => clock.wall });
  const lease = leaseOf(authority.issue('run-k'));
  assert(lease.claims.keyRelease === keyReleaseDigest(requirement), 'leases are bound to the key-release requirement');
  const plainLease = leaseOf(new LeaseAuthority({ operatorPublicKey: operator.publicKey, authorityKey, policy: signPolicy(basePolicy({}, clock.wall), operator), now: () => clock.wall }).issue('run-k'));
  assert(plainLease.claims.keyRelease === undefined, 'policies without keyRelease add no claim');

  const cpuVerifier = new SignedQuoteVerifier(cpuKey.publicKey);
  const gpuInner = new SignedQuoteVerifier(gpuKey.publicKey);
  const spdm: AttestationVerifier = {
    kind: 'spdm',
    verify: (e, n) => {
      const bar = e.indexOf('|');
      const r = gpuInner.verify(e.slice(bar + 1), n);
      return bar > 0 && r.ok ? { ...r, deviceId: e.slice(0, bar) } : r;
    },
  };
  const released: { keyIds: readonly string[]; runId: string }[] = [];
  let brokerFails = false;
  let active = true;
  const gate = new KeyReleaseGate<string>({
    operatorPublicKey: operator.publicKey,
    policy,
    authorityPublicKeys: [authority.publicKey],
    verifiers: [cpuVerifier, spdm],
    broker: { release: (ids, ctx) => { if (brokerFails) throw new Error('HSM offline'); released.push({ keyIds: ids, runId: ctx.runId }); return `keys:${ids.join(',')}`; } },
    isActive: (_r, leaseId) => active && authority.leaseStatus(leaseId) === 'active',
    challengeTtlMs: 5_000,
    now: () => clock.wall,
  });
  const evidence = (nonce: string, cpuM = CPU, gpuM: string | null = GPU, signer = cpuKey): CompositeEvidence => ({
    v: 'nai-composite-evidence-v1',
    runId: 'run-k',
    leaseId: lease.claims.leaseId,
    cpu: { kind: 'custom', evidence: signQuote(cpuM, nonce, signer), nonce },
    ...(gpuM === null ? {} : { gpus: [{ kind: 'spdm' as const, evidence: `gpu-0|${signQuote(gpuM, deviceNonce(nonce, 0), gpuKey)}`, nonce: deviceNonce(nonce, 0) }] }),
  });

  let nonce = gate.challenge('run-k', lease.claims.leaseId);
  const ok = await gate.release(lease, evidence(nonce));
  assert(ok.granted && ok.keys === 'keys:weights/v1,data/v1' && released[0].runId === 'run-k', 'a leased run with matching CPU and GPU evidence gets its keys', ok.reason);
  const replay = await gate.release(lease, evidence(nonce));
  assert(!replay.granted && /no outstanding challenge/.test(replay.reason ?? ''), 'a challenge is single use');

  nonce = gate.challenge('run-k', lease.claims.leaseId);
  const badGpu = await gate.release(lease, evidence(nonce, CPU, 'e'.repeat(64)));
  assert(!badGpu.granted && /device 0/.test(badGpu.reason ?? ''), 'a swapped or modified GPU is refused', badGpu.reason);
  const retry = await gate.release(lease, evidence(nonce));
  assert(!retry.granted && /no outstanding challenge/.test(retry.reason ?? ''), 'a failed attempt consumes the challenge');

  nonce = gate.challenge('run-k', lease.claims.leaseId);
  const badCpu = await gate.release(lease, evidence(nonce, 'f'.repeat(64)));
  assert(!badCpu.granted && /^cpu:/.test(badCpu.reason ?? ''), 'a modified CPU image is refused');
  nonce = gate.challenge('run-k', lease.claims.leaseId);
  const forgedCpu = await gate.release(lease, evidence(nonce, CPU, GPU, generateSigningKeyPair()));
  assert(!forgedCpu.granted, 'a quote from an unknown attestation key is refused');
  nonce = gate.challenge('run-k', lease.claims.leaseId);
  const noGpu = await gate.release(lease, evidence(nonce, CPU, null));
  assert(!noGpu.granted && /1 device/.test(noGpu.reason ?? ''), 'missing device evidence is refused');
  nonce = gate.challenge('run-k', lease.claims.leaseId);
  const notCovered = await gate.release(lease, evidence(nonce), ['other/key']);
  assert(!notCovered.granted && /not covered/.test(notCovered.reason ?? ''), 'keys outside the requirement are refused');
  nonce = gate.challenge('run-k', lease.claims.leaseId);
  const subset = await gate.release(lease, evidence(nonce), ['data/v1']);
  assert(subset.granted && subset.keys === 'keys:data/v1', 'a subset of the keys can be requested');
  nonce = gate.challenge('run-k', lease.claims.leaseId);
  const wrongRun = await gate.release(lease, { ...evidence(nonce), runId: 'run-other' });
  assert(!wrongRun.granted && /another run/.test(wrongRun.reason ?? ''), 'evidence for another run is refused');

  nonce = gate.challenge('run-k', lease.claims.leaseId);
  clock.advance(6_000);
  const late = await gate.release(lease, evidence(nonce));
  assert(!late.granted && /expired/.test(late.reason ?? ''), 'a challenge older than its TTL is refused', late.reason);
  const renewed = leaseOf(authority.renew(hb(lease, clock.wall)));
  const ev2 = (n: string): CompositeEvidence => ({ ...evidence(n), leaseId: renewed.claims.leaseId });

  nonce = gate.challenge('run-k', renewed.claims.leaseId);
  brokerFails = true;
  const brokerDown = await gate.release(renewed, ev2(nonce));
  assert(!brokerDown.granted && /broker refused: HSM offline/.test(brokerDown.reason ?? ''), 'broker errors are refusals, not throws');
  brokerFails = false;
  active = false;
  nonce = gate.challenge('run-k', renewed.claims.leaseId);
  const inactive = await gate.release(renewed, ev2(nonce));
  assert(!inactive.granted && /not active/.test(inactive.reason ?? ''), 'the live revocation check is honoured');
  active = true;
  authority.revoke({ runId: 'run-k' }, 'operator', 'stop');
  nonce = gate.challenge('run-k', renewed.claims.leaseId);
  const revoked = await gate.release(renewed, ev2(nonce));
  assert(!revoked.granted, 'stopping the lease stops key release');

  const otherAuthority = new LeaseAuthority({ operatorPublicKey: operator.publicKey, authorityKey: generateSigningKeyPair(), policy, now: () => clock.wall });
  const foreign = leaseOf(otherAuthority.issue('run-k'));
  gate.challenge('run-k', foreign.claims.leaseId);
  const foreignRes = await gate.release(foreign, { ...evidence('x'), leaseId: foreign.claims.leaseId });
  assert(!foreignRes.granted && /^lease:/.test(foreignRes.reason ?? ''), 'a lease from an unknown authority is refused');
  const otherPolicyLease = plainLease;
  const policyRes = await gate.release(otherPolicyLease, { ...evidence('x'), leaseId: otherPolicyLease.claims.leaseId });
  assert(!policyRes.granted && /this policy/.test(policyRes.reason ?? ''), 'a lease issued under another policy is refused', policyRes.reason);
  const throwingActive = new KeyReleaseGate<string>({ operatorPublicKey: operator.publicKey, policy, authorityPublicKeys: [authority.publicKey], verifiers: [cpuVerifier, spdm], broker: { release: () => 'k' }, isActive: () => { throw new Error('down'); }, now: () => clock.wall });
  const live = leaseOf(authority.issue('run-k2'));
  const n2 = throwingActive.challenge('run-k2', live.claims.leaseId);
  const failClosed = await throwingActive.release(live, { ...evidence(n2), runId: 'run-k2', leaseId: live.claims.leaseId });
  assert(!failClosed.granted && /not active/.test(failClosed.reason ?? ''), 'an erroring revocation check fails closed', failClosed.reason);

  throwsSync(() => new KeyReleaseGate({ operatorPublicKey: operator.publicKey, policy: signPolicy(basePolicy({}, clock.wall), operator), authorityPublicKeys: [authority.publicKey], verifiers: [cpuVerifier], broker: { release: () => 'k' } }), 'a policy without keyRelease is refused', msgIncludes('no keyRelease'));
  throwsSync(() => new KeyReleaseGate({ operatorPublicKey: operator.publicKey, policy, authorityPublicKeys: [authority.publicKey], verifiers: [cpuVerifier], broker: { release: () => 'k' } }), 'a missing SPDM verifier is refused', msgIncludes('spdm'));
  throwsSync(() => new KeyReleaseGate({ operatorPublicKey: generateSigningKeyPair().publicKey, policy, authorityPublicKeys: [authority.publicKey], verifiers: [cpuVerifier, spdm], broker: { release: () => 'k' } }), 'a policy signed by another operator is refused');
  throwsSync(() => new KeyReleaseGate({ operatorPublicKey: operator.publicKey, policy, authorityPublicKeys: [authority.publicKey], threshold: 2, verifiers: [cpuVerifier, spdm], broker: { release: () => 'k' } }), 'a threshold above the key count is refused');
  throwsSync(() => gate.challenge('run k', 'x'), 'invalid run ids are refused');

  section('15.8 Key release: each device slot needs its own device');
  throwsSync(() => validatePolicy(basePolicy({ keyRelease: { ...requirement, cpu: { ...requirement.cpu, deviceIds: ['gpu-0-identity-01'] } } })), 'deviceIds are only allowed on device slots', msgIncludes('device slots'));
  const req2: KeyReleaseRequirement = { ...requirement, gpus: [{ kind: 'spdm', expectedMeasurements: [GPU] }, { kind: 'spdm', expectedMeasurements: [GPU], deviceIds: ['gpu-1-identity-01'] }] };
  const policy2 = signPolicy(basePolicy({ keyRelease: req2 }, clock.wall), operator);
  const authority2 = new LeaseAuthority({ operatorPublicKey: operator.publicKey, authorityKey: generateSigningKeyPair(), policy: policy2, now: () => clock.wall });
  const lease2 = leaseOf(authority2.issue('run-g'));
  const gate2 = new KeyReleaseGate<string>({ operatorPublicKey: operator.publicKey, policy: policy2, authorityPublicKeys: [authority2.publicKey], verifiers: [cpuVerifier, spdm], broker: { release: () => 'k' }, now: () => clock.wall });
  const gpuEv = (id: string, n: string, slot: number, signedFor = slot): AttestationEvidence => ({ kind: 'spdm', evidence: `${id}|${signQuote(GPU, deviceNonce(n, signedFor), gpuKey)}`, nonce: deviceNonce(n, slot) });
  const ev3 = (n: string, gpus: AttestationEvidence[]): CompositeEvidence => ({ v: 'nai-composite-evidence-v1', runId: 'run-g', leaseId: lease2.claims.leaseId, cpu: { kind: 'custom', evidence: signQuote(CPU, n, cpuKey), nonce: n }, gpus });
  const tryGpus = (make: (n: string) => AttestationEvidence[]) => {
    const n = gate2.challenge('run-g', lease2.claims.leaseId);
    return gate2.release(lease2, ev3(n, make(n)));
  };
  const two = await tryGpus((n) => [gpuEv('gpu-0-identity-01', n, 0), gpuEv('gpu-1-identity-01', n, 1)]);
  assert(two.granted, 'two distinct devices, each bound to its slot nonce, get the keys', two.reason);
  assert(deviceNonce('abc', 0) !== deviceNonce('abc', 1) && deviceNonce('abc', 0) !== 'abc', 'each slot has its own nonce, derived from the challenge');
  const copied = await tryGpus((n) => [gpuEv('gpu-0-identity-01', n, 0), gpuEv('gpu-0-identity-01', n, 0)]);
  assert(!copied.granted && /device 1/.test(copied.reason ?? ''), "one GPU's evidence copied into a second slot is refused", copied.reason);
  const relabelled = await tryGpus((n) => [gpuEv('gpu-0-identity-01', n, 0), gpuEv('gpu-0-identity-01', n, 1, 0)]);
  assert(!relabelled.granted && /device 1/.test(relabelled.reason ?? ''), 'evidence signed for slot 0 cannot be relabelled for slot 1', relabelled.reason);
  const sameDevice = await tryGpus((n) => [gpuEv('gpu-0-identity-01', n, 0), gpuEv('gpu-0-identity-01', n, 1)]);
  assert(!sameDevice.granted && /two slots/.test(sameDevice.reason ?? ''), 'one device answering both slots is refused', sameDevice.reason);
  const unpinned = await tryGpus((n) => [gpuEv('gpu-0-identity-01', n, 0), gpuEv('gpu-9-identity-01', n, 1)]);
  assert(!unpinned.granted && /not on the policy list/.test(unpinned.reason ?? ''), 'a device outside the pinned identities is refused', unpinned.reason);
  const anonymous = await tryGpus((n) => [{ kind: 'spdm', evidence: signQuote(GPU, deviceNonce(n, 0), gpuKey), nonce: deviceNonce(n, 0) }, gpuEv('gpu-1-identity-01', n, 1)]);
  assert(!anonymous.granted && /no device identity/.test(anonymous.reason ?? ''), 'a device verifier that reports no identity is refused', anonymous.reason);

  section('15.7 posture: agent-user-in-tss and gpu-sharing');
  const dir = tmp('nai-tss-');
  try {
    const group = path.join(dir, 'group');
    const passwd = path.join(dir, 'passwd');
    fs.writeFileSync(passwd, 'agent:x:1001:1001::/home/agent:/bin/sh\nops:x:1002:59::/home/ops:/bin/sh\n');
    fs.writeFileSync(group, 'tss:x:59:agent\nagent:x:1001:\n');
    const member = runPostureChecks({ role: 'agent', agentUser: 'agent', nodeExecArgv: [], platform: 'linux', tpm: { groupFile: group, passwdFile: passwd, devices: [] } });
    assert(check(member, 'agent-user-in-tss')?.ok === false, 'an agent user in group tss fails', check(member, 'agent-user-in-tss')?.detail);
    const primary = runPostureChecks({ role: 'agent', agentUser: '1002', nodeExecArgv: [], platform: 'linux', tpm: { groupFile: group, passwdFile: passwd, devices: [] } });
    assert(check(primary, 'agent-user-in-tss')?.ok === false, 'tss as the primary group fails (lookup by uid)');
    fs.writeFileSync(group, 'tss:x:59:\nagent:x:1001:\n');
    const clean = runPostureChecks({ role: 'agent', agentUser: 'agent', nodeExecArgv: [], platform: 'linux', tpm: { groupFile: group, passwdFile: passwd, devices: [] } });
    assert(check(clean, 'agent-user-in-tss')?.ok === true, 'an agent user outside tss passes');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const gpuOk = runPostureChecks({ role: 'supervisor', gpu: { assignments: { a1: ['GPU-0'], a2: ['GPU-1'] }, mpsActive: false } });
  assert(check(gpuOk, 'gpu-sharing')?.ok === true, 'separate GPUs pass');
  const shared = check(runPostureChecks({ role: 'supervisor', gpu: { assignments: { a1: ['GPU-0'], a2: ['GPU-0'] }, mpsActive: false } }), 'gpu-sharing');
  assert(shared?.ok === false && shared.severity === 'warn', 'time-shared GPUs warn');
  const mps = check(runPostureChecks({ role: 'supervisor', gpu: { assignments: { a1: ['GPU-0'], a2: ['GPU-0'] }, mpsActive: true } }), 'gpu-sharing');
  assert(mps?.ok === false && mps.severity === 'fail', 'shared GPUs under MPS fail');
}

// ---------------------------------------------------------------------------

function testStrictPosture(): void {
  section('Posture: quorum, signer, TPM register, TLS runtime, kernel type information');
  const one = (input: Parameters<typeof runPostureChecks>[0], id: string) => runPostureChecks(input).checks.find((c) => c.id === id);
  const base = { role: 'authority' as const, strict: false };
  assert(one({ ...base, authorityThreshold: 1 }, 'single-authority')?.severity === 'warn' && one({ ...base, strict: true, authorityThreshold: 1 }, 'single-authority')?.severity === 'fail' && one({ ...base, strict: true, authorityThreshold: 2 }, 'single-authority')?.ok === true, 'a single authority warns, and fails in strict mode');
  assert(one({ role: 'supervisor', strict: true, authorityThreshold: 1 }, 'single-authority')?.severity === 'warn', 'the supervisor still starts: refusing it would leave agents without a stop');
  assert(!runPostureChecks({ ...base, strict: true, authorityThreshold: 1, currentUser: { username: 'x', uid: 1 } }).ok, 'the strict failure blocks the report');
  for (const pcr of [16, 17, 18, 22, 23, NaN, 24]) assert(one({ ...base, anchorPcr: { pcr } }, 'resettable-pcr')?.severity === 'fail' && one({ ...base, anchorPcr: { pcr } }, 'resettable-pcr')?.ok === false, `PCR ${pcr} fails as an anchor`);
  assert(one({ ...base, anchorPcr: { pcr: 14 } }, 'resettable-pcr')?.ok === true && one({ ...base, anchorPcr: { pcr: 14, allowResettablePcr: true } }, 'resettable-pcr')?.ok === false, 'a normal PCR passes; allowResettablePcr fails even with one');
  assert(one({ ...base, development: true, anchorPcr: { pcr: 23 } }, 'resettable-pcr')?.severity === 'warn', 'on a development machine it only warns');
  const old = { node: '20.19.0', openssl: '3.0.15', offersPq: false };
  assert(one({ ...base, tlsRuntime: old }, 'pq-tls-runtime')?.severity === 'warn' && one({ ...base, strict: true, tlsRuntime: old }, 'pq-tls-runtime')?.severity === 'fail' && /20\.19\.0.*22\.20\+/.test(one({ ...base, tlsRuntime: old }, 'pq-tls-runtime')!.detail), 'an old TLS runtime warns, fails in strict mode, and says what to install');
  assert(one({ ...base, tlsRuntime: true }, 'pq-tls-runtime')?.ok === postQuantumTlsSupported(), 'the running process is probed, not guessed from its version');
  assert(one({ ...base, operatorSigner: 'file' }, 'operator-key-file')?.ok === false && one({ ...base, operatorSigner: 'external' }, 'operator-key-file')?.ok === true && one({ ...base, strict: true, operatorSigner: 'file' }, 'operator-key-file')?.severity === 'warn', 'an operator key in a file warns');
  const missing = path.join(os.tmpdir(), 'no-such-btf');
  const btf = checkBtf({ platform: 'linux', file: missing });
  assert(!btf.ok && /CONFIG_DEBUG_INFO_BTF/.test(btf.detail) && checkBtf({ platform: 'linux', file: __filename }).ok && !checkBtf({ platform: 'darwin' }).ok, 'missing kernel type information is named');
  assert(one({ ...base, platform: 'linux', bpfCutoff: { btfFile: missing } }, 'bpf-btf')?.severity === 'fail', 'and fails the posture when the cut-off is used');
  const keys = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-warn-'));
  try {
    const [a, b] = ['a', 'b'].map((n) => writeKeyPair(keys, n).privateKeyPath);
    const rotate = (role: string) => spawnSync(process.execPath, ['-r', 'ts-node/register', path.join(__dirname, 'bin', 'cli.ts'), 'perpetual', 'rotate', '--role', role, '--old-key', a!, '--new-key', b!], { env: { ...process.env, ASI_STRICT_MODE: 'enforce' }, encoding: 'utf8', timeout: 120_000 });
    const [op, other] = [rotate('operator'), rotate('authority')];
    assert(op.status === 0 && op.stderr.includes('operator-key-file') && other.status === 0 && !other.stderr.includes('operator-key-file'), 'commands warn about an operator key in a file, and not about other keys', op.stderr + other.stderr);
  } finally {
    fs.rmSync(keys, { recursive: true, force: true });
  }
  assert(!runPostureChecks(base).checks.some((c) => ['resettable-pcr', 'pq-tls-runtime', 'operator-key-file', 'bpf-btf'].includes(c.id)), 'none of these checks runs unless asked for');

  const configRoot = { root: 'a'.repeat(64), pcr: 23 };
  const opts = { run: (() => ({ status: 0, stdout: '', stderr: '' })) as never, akName: 'ab'.repeat(8), expectChains: ['b'.repeat(64)] };
  const program = "require('ts-node/register');const {ShirudoAttestationVerifier}=require('./lib/perpetual/shirudo');new ShirudoAttestationVerifier({run:()=>({}),...JSON.parse(process.argv[1])});console.log('accepted')";
  const script = (mode: string, extra: Record<string, unknown> = {}) => spawnSync(process.execPath, ['-e', program, JSON.stringify({ akName: opts.akName, expectChains: opts.expectChains, configRoot, ...extra })], { cwd: __dirname, encoding: 'utf8', env: { ...process.env, ASI_STRICT_MODE: mode } });
  const relaxed = script('');
  assert(relaxed.stdout.includes('accepted') && relaxed.stderr.includes('NAI_RESETTABLE_PCR'), 'an attestation bound to a resettable PCR warns');
  assert(!script('enforce').stdout.includes('accepted') && script('enforce', { allowResettablePcr: true }).stdout.includes('accepted'), 'and is refused in strict mode, unless allowed for development');
}

async function testBtfReport(): Promise<void> {
  const operator = generateSigningKeyPair();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-btf-'));
  const bytes = randomBytes(64);
  fs.writeFileSync(path.join(dir, 'c.o'), bytes);
  const objects = loadVerifiedBpfObjects(signBpfManifest({ v: 'nai-bpf-manifest-v1', issuedAt: Date.now(), objects: [{ file: 'c.o', sha256: bpfObjectDigest(bytes), programs: ['cgroup/connect4', 'cgroup/connect6'] }] }, operator), operator.publicKey, dir);
  const failing = { attachNetworkCutoff: () => { throw new Error('Invalid argument'); }, destroySockets: () => 0, detach: () => undefined };
  const r = await new BpfNetworkCutoff({ loader: failing, objects, btf: () => ({ ok: false, detail: 'no BTF' }) }).cut('/sys/fs/cgroup/x');
  const other = await new BpfNetworkCutoff({ loader: failing, objects, btf: () => ({ ok: true, detail: '' }) }).cut('/sys/fs/cgroup/x');
  const sockets = await new BpfNetworkCutoff({ loader: { ...failing, attachNetworkCutoff: () => undefined, destroySockets: () => { throw new Error('EINVAL'); } }, objects, btf: () => ({ ok: false, detail: 'no BTF' }) }).cut('/sys/fs/cgroup/x');
  const broken = await new BpfNetworkCutoff({ loader: failing, objects, btf: () => { throw new Error('x'); } }).cut('/sys/fs/cgroup/x');
  assert(sockets.attached && sockets.errors.includes('btf: no BTF') && broken.errors.length === 1, 'also when only destroying sockets failed, and a failing check changes nothing');
  assert(!r.ok && r.errors.includes('btf: no BTF') && !other.errors.some((e) => e.startsWith('btf')), 'a failed cut-off says when missing type information is the reason');
  fs.rmSync(dir, { recursive: true, force: true });
}

async function testSecurityTelemetry(): Promise<void> {
  section('Compliance, staging, and decoy events reach the SIEM and telemetry');
  const sent: string[] = [];
  const sink = new SiemSink({ format: 'ocsf', transport: { send: async (r) => { sent.push(...r); } } });
  const spans = new CapturingTelemetryProvider();
  const chained: ReturnType<SiemSink['record']>[] = [];
  const forward = (e: Parameters<SiemSink['record']>[0]) => { chained.push(sink.record(e)); recordSecurityEvent(spans, e); };

  const monitor = new ComplianceMonitor({ agentConfigs: [{ agentId: 'a1', maxToolCallsPerWindow: 1 }], onViolation: (v) => forward(complianceToEvent(v)) });
  for (let i = 0; i < 3; i++) monitor.recordAction({ agentId: 'a1', action: 'query', tool: 'db' });
  const change = { change_id: 'c1', key: 'result', value: 1, source_agent: 'a1', previous_hash: null } as never;
  const finality = new DelayedFinality({ holdMs: 60_000, onEvent: (e) => forward(stagingToEvent(e)) });
  await finality.check(change);
  const held = (reason?: string) => stagingToEvent({ at: 1, action: 'held', changeHash: 'h', key: 'k', proposer: 'a1', reason } as never);
  assert(held('in hold window').outcome === 'blocked' && held('in hold window').severity === 'low' && held('vetoed by operator:o: bad').severity === 'high', 'a change that was refused is never reported as a success');
  const down = { startSpan: () => { throw new Error('exporter down'); }, endSpan: () => undefined, recordEvent: () => undefined };
  recordSecurityEvent(down, held());
  pass('a failing telemetry provider does not disturb the monitor');
  const set = new TripwireSet();
  const decoy = set.createCredential('.env:KEY', 'openai');
  const proxy = new EgressProxy({ authorityPublicKey: generateSigningKeyPair().publicKey, isLeaseActive: async () => true, routes: [{ name: 'llm', upstream: 'http://127.0.0.1:9' }], tripwires: set, onTripwire: (hit) => forward(tripwireToEvent(hit)) });
  const server = proxy.startServer(0);
  await new Promise((r) => server.once('listening', r));
  const answer = await fetch(`http://127.0.0.1:${(server.address() as { port: number }).port}/llm/v1`, { headers: { Authorization: `Bearer ${decoy}` } });
  assert(answer.status === 403, 'the proxy refuses the decoy');
  await new Promise((r) => server.close(r));
  await sink.flush();
  for (const source of ['compliance-monitor', 'delayed-finality', 'tripwire']) {
    assert(sent.some((s) => s.includes(source)) && spans.spans.some((s) => s.attributes['security.source'] === source && s.endedAt !== undefined), `${source} events are delivered to both`, JSON.stringify(chained.map((c) => c.source)));
  }
  assert(verifySiemChain(chained) === -1 && !sent.join().includes(decoy) && !JSON.stringify(spans.spans).includes(decoy), 'the chain verifies, and the decoy value is never sent');
}

/** Real kernel features. Runs as root, or on CI through passwordless sudo; anywhere else it says why it does not. */
async function testRealKernel(): Promise<void> {
  section('Real kernel (Linux)');
  // On GitHub both checks can run, so a skip there would hide that nothing was tested.
  const skip = (why: string): void => { if (process.env.GITHUB_ACTIONS === 'true' && process.platform === 'linux') fail('the kernel checks run on GitHub', why); else pass(`skipped: ${why}`); };
  if (process.platform !== 'linux') { pass(`skipped on ${process.platform}: cgroup.kill and seccomp need Linux (they run on CI)`); return; }
  const root = process.getuid?.() === 0;
  const sudo = !root && process.env.CI === 'true' && spawnSync('sudo', ['-n', 'true']).status === 0;
  if (!root && !sudo) skip('cgroup.kill needs root (it runs on CI)');
  else if (!fs.existsSync('/sys/fs/cgroup/cgroup.controllers')) skip('cgroup v2 is not mounted');
  else {
    const name = `nai-test-${process.pid}`;
    const code = `require('ts-node/register/transpile-only');const {CgroupLeaf,haltCgroup}=require('./lib/perpetual');const {spawn}=require('child_process');
      (async()=>{const leaf=new CgroupLeaf('/sys/fs/cgroup','${name}');const say=(k,v)=>console.log(k+' '+JSON.stringify(v));
      try{leaf.create()}catch(e){say('SKIP','no cgroup can be created here ('+e.code+')');process.exit(0)}
      if(!require('fs').existsSync(leaf.path+'/cgroup.kill')){leaf.remove();say('SKIP','cgroup.kill needs Linux 5.14');process.exit(0)}
      const kids=[0,1].map(()=>spawn('sh',['-c','trap "" TERM INT HUP; while :; do sleep 1; done'],{detached:true,stdio:'ignore'}));
      const gone=Promise.all(kids.map(k=>new Promise(r=>k.on('exit',(c,s)=>r(s)))));
      try{for(const k of kids)leaf.addProcess(k.pid);const before=leaf.populated();let severed=false;
        const r=await haltCgroup(leaf,{sever:()=>{severed=true}});
        const signals=await Promise.race([gone,new Promise(r=>setTimeout(()=>r(['still running']),10000))]);
        say('RESULT',{before,after:r,severed,signals})}
      finally{try{leaf.thaw()}catch{}for(const k of kids){try{process.kill(-k.pid,'SIGKILL')}catch{}}
        await Promise.race([gone,new Promise(r=>setTimeout(r,3000))]);try{leaf.remove()}catch{}}
      process.exit(0)})().catch(e=>{console.log('ERROR '+e.stack);process.exit(1)})`;
    const args = [process.execPath, '-e', code];
    const r = root ? spawnSync(args[0]!, args.slice(1), { cwd: __dirname, encoding: 'utf8', timeout: 60_000 }) : spawnSync('sudo', ['-n', 'timeout', '-k', '5', '45', ...args], { cwd: __dirname, encoding: 'utf8', timeout: 60_000 });
    const skipped = /SKIP (.*)/.exec(r.stdout)?.[1];
    const out = /RESULT (.*)/.exec(r.stdout)?.[1];
    const res = out ? JSON.parse(out) as { before: boolean; after: { ok: boolean; frozen: boolean; killed: boolean }; severed: boolean; signals: string[] } : null;
    if (skipped) skip(JSON.parse(skipped) as string);
    else assert(res !== null && res.before && res.after.ok && res.after.frozen && res.after.killed && res.severed && res.signals.every((s) => s === 'SIGKILL'), 'cgroup.kill ends processes that ignore every catchable signal', `${r.stdout}${r.stderr}`.slice(-400));
  }

  const has = (cmd: string, a: string[]) => spawnSync(cmd, a, { stdio: 'ignore', timeout: 30_000 }).status === 0;
  if (!has('docker', ['info']) || !has('gcc', ['--version'])) { skip('the seccomp check needs Docker and gcc'); return; }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-uring-'));
  const image = `nai-uring-test:${process.pid}`;
  try {
    // One static program in an empty image, so nothing is downloaded.
    fs.writeFileSync(path.join(dir, 'p.c'), '#include <errno.h>\n#include <stdio.h>\n#include <string.h>\n#include <unistd.h>\nint main(void){char p[256];memset(p,0,sizeof p);long r=syscall(425,1,p);printf("%d\\n",r<0?errno:0);return 0;}\n');
    const built = has('gcc', ['-static', '-o', path.join(dir, 'p'), path.join(dir, 'p.c')]) && has('tar', ['-C', dir, '-cf', path.join(dir, 'i.tar'), 'p']) && has('docker', ['import', path.join(dir, 'i.tar'), image]);
    if (!built) { skip('the test program could not be built (static libc missing?)'); return; }
    const profile = path.join(dir, 'seccomp.json');
    fs.writeFileSync(profile, JSON.stringify(denylistSeccompProfile()));
    const run = (seccomp: string) => spawnSync('docker', ['run', '--rm', '--network', 'none', '--security-opt', `seccomp=${seccomp}`, image, '/p'], { encoding: 'utf8', timeout: 60_000 });
    const open = run('unconfined');
    // Nothing is left to refuse on such a kernel, so nothing was tested either.
    if (open.stdout.trim() === '1' || open.stdout.trim() === '38') { skip(`this kernel offers io_uring to nobody (errno ${open.stdout.trim()})`); return; }
    const closed = run(profile);
    assert(open.stdout.trim() === '0' && closed.stdout.trim() === '1', 'io_uring_setup returns EPERM under the generated profile, and does not without it', `with: ${closed.stdout}${closed.stderr} without: ${open.stdout}${open.stderr}`.slice(0, 400));
  } finally {
    spawnSync('docker', ['rmi', '-f', image], { stdio: 'ignore' });
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function main(): Promise<void> {
  process.stdout.write('Phase 15 — hardware-enforced termination\n');
  testSeccomp();
  await testIsolation();
  await testCgroup();
  await testSupervisor();
  testCounter();
  await testEbpf();
  await testDevices();
  await testKeyRelease();
  testStrictPosture();
  await testBtfReport();
  await testSecurityTelemetry();
  await testRealKernel();
  process.stdout.write(`\n${passed} passed, ${failed} failed\n`);
  if (failed > 0) {
    for (const f of failures) process.stdout.write(`  - ${f}\n`);
    process.exit(1);
  }
}

main().catch((err) => {
  process.stdout.write(`fatal: ${err instanceof Error ? err.stack : String(err)}\n`);
  process.exit(1);
});
