/**
 * Perpetual Runtime — deployment posture gate (Phase 5a.1).
 *
 * Checks that the control plane is deployed so code on the agent host cannot
 * reach it: separate OS users, no operator private key on the authority host,
 * owner-only key files, strong distinct role secrets, TLS for remote binds,
 * a strong sandbox runtime, and hardened Node flags for agent processes.
 *
 * `perpetual authority|proxy` refuse to start on a failed check unless the
 * operator passes `--accept-risk <check-id>`, which is audited.
 *
 * @module PerpetualPosture
 */

import * as fs from 'fs';
import * as os from 'os';
import { isLoopbackHost } from '../http-guards';
import { keyIdOf } from './signing';
import { readBounded, readKeyPair } from './files';
import { checkHardenedNode } from './sandbox';
import { loadSeccompProfile, seccompBlocksIoUring, seccompBlocksReuseportBpf } from './seccomp';
import { checkSupervisorHeartbeat } from './supervisor';
import { checkBtf } from './ebpf';
import { PQ_TLS_GROUP, postQuantumTlsSupported } from './pq-tls';
import { anchorPcrProblem } from './tpm-anchor';
import { isAsiEnforcing } from '../asi/config';
import { algOf, ED25519_ALG, legacyEd25519Allowed, pemHasPostQuantumSeed, type PublicKeyLike } from '../pq-crypto';

/** Identifier of a posture check (stable; used with `--accept-risk`). */
export type PostureCheckId =
  | 'operator-key-present'
  | 'key-file-mode'
  | 'post-quantum-keys'
  | 'runs-as-agent-user'
  | 'runs-as-root'
  | 'weak-secret'
  | 'duplicate-secret'
  | 'remote-bind-no-tls'
  | 'weak-sandbox-runtime'
  | 'hardened-node'
  | 'single-authority'
  | 'agent-user-unset'
  | 'io-uring-blocked'
  | 'reuseport-bpf-blocked'
  | 'agent-user-in-tss'
  | 'supervisor-heartbeat'
  | 'gpu-sharing'
  | 'resettable-pcr'
  | 'pq-tls-runtime'
  | 'operator-key-file'
  | 'bpf-btf';

/** Every check id, for validating `--accept-risk`. */
export const POSTURE_CHECK_IDS: readonly PostureCheckId[] = [
  'operator-key-present', 'key-file-mode', 'post-quantum-keys', 'runs-as-agent-user', 'runs-as-root', 'weak-secret', 'duplicate-secret',
  'remote-bind-no-tls', 'weak-sandbox-runtime', 'hardened-node', 'single-authority', 'agent-user-unset',
  'io-uring-blocked', 'reuseport-bpf-blocked', 'agent-user-in-tss', 'supervisor-heartbeat', 'gpu-sharing',
  'resettable-pcr', 'pq-tls-runtime', 'operator-key-file', 'bpf-btf',
];

/** One check result. `severity: 'fail'` blocks startup unless accepted; `'warn'` never blocks. */
export interface PostureCheck {
  id: PostureCheckId;
  ok: boolean;
  severity: 'fail' | 'warn';
  detail: string;
}

/** What to check. Omit a field to skip the checks that need it. */
export interface PostureInput {
  /** Which process is starting (`supervisor`: the out-of-band lease supervisor, which may need root for cgroups) */
  role: 'authority' | 'proxy' | 'sentry' | 'agent' | 'supervisor';
  /** Private key files this process will load */
  privateKeyFiles?: readonly string[];
  /** Operator public key; any local private key that matches it fails `operator-key-present` */
  operatorPublicKey?: PublicKeyLike;
  /** Extra paths where an operator key must not exist on this host */
  operatorKeyPaths?: readonly string[];
  /** OS user (name or numeric uid) the agents run as */
  agentUser?: string;
  /** Override the current user (tests) */
  currentUser?: { username: string; uid: number };
  /** Role secrets this process uses or accepts, keyed by name */
  secrets?: Readonly<Record<string, string | undefined>>;
  /** Listener this process binds */
  bind?: { host: string; allowRemote?: boolean; tlsTerminated?: boolean };
  /** OCI runtime used for agent sandboxes */
  sandboxRuntime?: string;
  /** Node flags of the agent process (default for `agent`: `process.execArgv`) */
  nodeExecArgv?: readonly string[];
  /** Configured lease-authority quorum threshold (k) */
  authorityThreshold?: number;
  /** seccomp profile file the sandbox uses (checked by `io-uring-blocked` and `reuseport-bpf-blocked`) */
  seccompProfile?: string;
  /** Value of `kernel.io_uring_disabled` (default: read from procfs on Linux; 2 disables io_uring host-wide) */
  ioUringDisabled?: number;
  /** TPM access files for `agent-user-in-tss` (defaults: /etc/group, /etc/passwd, /dev/tpm0, /dev/tpmrm0; checked on Linux when `agentUser` is set) */
  tpm?: { groupFile?: string; passwdFile?: string; devices?: readonly string[] };
  /** Supervisor heartbeat file to check for freshness (`supervisor-heartbeat`) */
  supervisorHeartbeat?: { file: string; maxAgeMs?: number; now?: number };
  /** GPU devices per agent, e.g. `{ a1: ['GPU-0'], a2: ['GPU-0'] }`, for `gpu-sharing` */
  gpu?: { assignments: Readonly<Record<string, readonly string[]>>; mpsActive?: boolean; mpsPipeDir?: string };
  /** TPM PCR that anchors the authority state or audit log (`resettable-pcr`): only 0–15 are safe from a reset without a reboot */
  anchorPcr?: { pcr: number; allowResettablePcr?: boolean };
  /** This is a development machine: a resettable PCR is only a warning */
  development?: boolean;
  /** Check that this process can offer post-quantum TLS (`pq-tls-runtime`). Pass values to check another runtime. */
  tlsRuntime?: true | { node: string; openssl: string; offersPq: boolean };
  /** How the operator key signs (`operator-key-file`): a key file, or an external signer (`--signer-cmd`) */
  operatorSigner?: 'file' | 'external';
  /** Check that the kernel exposes BTF, which the BPF network cut-off needs (`bpf-btf`) */
  bpfCutoff?: true | { btfFile: string };
  /** Apply `ASI_STRICT_MODE=enforce` severities (default: whether that mode is on) */
  strict?: boolean;
  /** Override the platform (tests) */
  platform?: NodeJS.Platform;
}

/** Report from {@link runPostureChecks}. */
export interface PostureReport {
  ok: boolean;
  checks: PostureCheck[];
}

const STRONG_RUNTIMES = /^(runsc|kata[A-Za-z0-9_.-]*|io\.containerd\.kata[A-Za-z0-9_.-]*|firecracker[A-Za-z0-9_.-]*)$/;

/** Shannon entropy of `s` in bits per character. */
function entropyPerChar(s: string): number {
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** Run every applicable posture check. Never throws on missing files; reports them. */
export function runPostureChecks(input: PostureInput): PostureReport {
  const checks: PostureCheck[] = [];
  const add = (id: PostureCheckId, ok: boolean, severity: 'fail' | 'warn', detail: string) => checks.push({ id, ok, severity, detail });
  const platform = input.platform ?? process.platform;
  const controlPlane = input.role === 'authority' || input.role === 'proxy' || input.role === 'sentry' || input.role === 'supervisor';
  const user = input.currentUser ?? safeUser();
  const strict = input.strict ?? isAsiEnforcing();

  // Operator key must never be on a control-plane host that runs unattended.
  if (controlPlane) {
    const found: string[] = [];
    for (const p of input.operatorKeyPaths ?? []) if (exists(p)) found.push(p);
    if (input.operatorPublicKey) {
      const opId = keyIdOf(input.operatorPublicKey);
      for (const f of input.privateKeyFiles ?? []) {
        try {
          if (readKeyPair(f).keyId === opId) found.push(f);
        } catch {
          // Unreadable key files are reported by key-file-mode.
        }
      }
    }
    add('operator-key-present', found.length === 0, 'fail', found.length === 0 ? 'no operator private key on this host' : `operator private key found: ${found.join(', ')}`);
  }

  // Key files: owner-only and owned by this user (POSIX).
  if (input.privateKeyFiles && input.privateKeyFiles.length > 0) {
    const problems: string[] = [];
    for (const f of input.privateKeyFiles) {
      let st: fs.Stats;
      try {
        st = fs.statSync(f);
      } catch {
        problems.push(`${f}: missing`);
        continue;
      }
      if (platform === 'win32') continue;
      if ((st.mode & 0o077) !== 0) problems.push(`${f}: mode ${(st.mode & 0o777).toString(8)} (want 600)`);
      if (user && user.uid >= 0 && st.uid !== user.uid) problems.push(`${f}: owned by uid ${st.uid}, not ${user.uid}`);
    }
    const detail = problems.length > 0 ? problems.join('; ') : platform === 'win32' ? 'mode not checkable on Windows; restrict the file ACL to this account' : 'owner-only';
    add('key-file-mode', problems.length === 0, 'fail', detail);
  }

  // Post-quantum: every key must be hybrid Ed25519 + ML-DSA-65 and the legacy escape hatch must be off.
  if ((input.privateKeyFiles?.length ?? 0) > 0 || input.operatorPublicKey || legacyEd25519Allowed()) {
    const legacy: string[] = [];
    if (legacyEd25519Allowed()) legacy.push('legacy Ed25519 keys are allowed (NETWORK_AI_PQ_LEGACY=allow)');
    if (input.operatorPublicKey && algOf(input.operatorPublicKey) === ED25519_ALG) legacy.push('operator public key is Ed25519-only');
    for (const f of input.privateKeyFiles ?? []) {
      try {
        if (!pemHasPostQuantumSeed(readBounded(f))) legacy.push(`${f} is Ed25519-only`);
      } catch {
        // Missing, unreadable, or oversized key files are reported by key-file-mode.
      }
    }
    add('post-quantum-keys', legacy.length === 0, 'fail', legacy.length === 0 ? 'keys are hybrid post-quantum (Ed25519 + ML-DSA / SLH-DSA)' : `${legacy.join('; ')} — regenerate with \`network-ai perpetual keygen\``);
  }

  // Separate OS users.
  if (controlPlane) {
    if (input.agentUser === undefined) {
      add('agent-user-unset', false, 'warn', 'agent OS user not configured; cannot verify user separation (--agent-user)');
    } else {
      const same = user !== null && (input.agentUser === user.username || input.agentUser === String(user.uid));
      add('runs-as-agent-user', !same, 'fail', same ? `this process runs as the agent user "${input.agentUser}"` : `runs as "${user?.username ?? '?'}", agents as "${input.agentUser}"`);
    }
    if (user && user.uid === 0) {
      if (input.role === 'supervisor') add('runs-as-root', false, 'warn', 'supervisor runs as root (needed for cgroup control); keep it a minimal, dedicated service');
      else add('runs-as-root', false, 'fail', 'control-plane process runs as root; use a dedicated unprivileged user');
    }
  }

  // Secrets.
  if (input.secrets) {
    const entries = Object.entries(input.secrets).filter((e): e is [string, string] => typeof e[1] === 'string');
    const weak = entries.filter(([, s]) => s.length < 32 || entropyPerChar(s) < 3.0).map(([k]) => k);
    add('weak-secret', weak.length === 0, 'fail', weak.length === 0 ? `${entries.length} secret(s) strong` : `weak or short: ${weak.join(', ')}`);
    const seen = new Map<string, string>();
    const dup: string[] = [];
    for (const [k, s] of entries) {
      const prior = seen.get(s);
      if (prior) dup.push(`${prior}=${k}`);
      else seen.set(s, k);
    }
    add('duplicate-secret', dup.length === 0, 'fail', dup.length === 0 ? 'all secrets distinct' : `shared: ${dup.join(', ')}`);
  }

  // Remote binds need TLS termination.
  if (input.bind) {
    const local = isLoopbackHost(input.bind.host);
    const ok = local || (input.bind.allowRemote === true && input.bind.tlsTerminated === true);
    add('remote-bind-no-tls', ok, 'fail', local ? `loopback (${input.bind.host})` : ok ? `remote ${input.bind.host} behind TLS` : `remote ${input.bind.host} without acknowledged TLS termination (--tls-terminated)`);
  }

  if (input.sandboxRuntime !== undefined) {
    const strong = STRONG_RUNTIMES.test(input.sandboxRuntime);
    add('weak-sandbox-runtime', strong, 'fail', strong ? `runtime ${input.sandboxRuntime}` : `runtime ${input.sandboxRuntime} shares the host kernel (use runsc, kata, or firecracker)`);
  }

  if (input.role === 'agent' || input.nodeExecArgv !== undefined) {
    const r = checkHardenedNode(input.nodeExecArgv ?? process.execArgv);
    add('hardened-node', r.ok, 'fail', r.ok ? 'hardened Node flags present' : r.problems.join('; '));
  }

  if (input.role === 'authority' || input.authorityThreshold !== undefined) {
    const k = input.authorityThreshold ?? 1;
    // The supervisor is the stop itself: refusing to start it would leave agents without one.
    add('single-authority', k >= 2, strict && input.role !== 'supervisor' ? 'fail' : 'warn', k >= 2 ? `${k}-of-n authorities` : 'single lease authority; high-risk policies need k >= 2 or an audited acceptRisk');
  }

  if (input.sandboxRuntime !== undefined || input.seccompProfile !== undefined) {
    const r = ioUringPosture(input, platform);
    add('io-uring-blocked', r.ok, 'fail', r.detail);
    const b = reuseportBpfPosture(input);
    add('reuseport-bpf-blocked', b.ok, 'fail', b.detail);
  }

  if (input.tpm !== undefined || (input.agentUser !== undefined && platform === 'linux')) {
    const r = tssPosture(input.agentUser, input.tpm ?? {}, platform);
    add('agent-user-in-tss', r.ok, 'fail', r.detail);
  }

  if (input.supervisorHeartbeat) {
    const r = checkSupervisorHeartbeat(input.supervisorHeartbeat.file, { maxAgeMs: input.supervisorHeartbeat.maxAgeMs, now: input.supervisorHeartbeat.now });
    add('supervisor-heartbeat', r.ok, 'fail', r.detail);
  }

  if (input.anchorPcr) {
    const { pcr, allowResettablePcr } = input.anchorPcr;
    const problem = anchorPcrProblem(pcr) ?? (allowResettablePcr === true ? 'allowResettablePcr is set' : null);
    add('resettable-pcr', problem === null, input.development === true ? 'warn' : 'fail', problem !== null
      ? `${problem}: a forged log or state could be anchored again; use a dedicated PCR in 0–15`
      : `PCR ${pcr} is reset only by a reboot`);
  }

  if (input.tlsRuntime) {
    const rt = input.tlsRuntime === true ? { node: process.versions.node, openssl: process.versions.openssl, offersPq: postQuantumTlsSupported() } : input.tlsRuntime;
    add('pq-tls-runtime', rt.offersPq, strict ? 'fail' : 'warn', rt.offersPq
      ? `Node.js ${rt.node} (OpenSSL ${rt.openssl}) offers ${PQ_TLS_GROUP}`
      : `Node.js ${rt.node} (OpenSSL ${rt.openssl}) cannot offer ${PQ_TLS_GROUP}; use Node.js 22.20+ or 24.5+ with OpenSSL 3.5+`);
  }

  if (input.operatorSigner !== undefined) {
    const external = input.operatorSigner === 'external';
    add('operator-key-file', external, 'warn', external ? 'the operator key signs through an external signer' : 'the operator key is a file; keep it in an HSM, KMS, or hardware key and sign with --signer-cmd');
  }

  if (input.bpfCutoff) {
    const r = checkBtf({ platform, ...(input.bpfCutoff === true ? {} : { file: input.bpfCutoff.btfFile }) });
    add('bpf-btf', r.ok, 'fail', r.detail);
  }

  if (input.gpu) {
    const r = gpuPosture(input.gpu);
    add('gpu-sharing', r.severity === 'ok', r.severity === 'fail' ? 'fail' : 'warn', r.detail);
  }

  return { ok: checks.every((c) => c.ok || c.severity === 'warn'), checks };
}

function ioUringPosture(input: PostureInput, platform: NodeJS.Platform): { ok: boolean; detail: string } {
  const rt = input.sandboxRuntime ?? '';
  if (/^(kata|io\.containerd\.kata|firecracker)/.test(rt)) return { ok: true, detail: `runtime ${rt} runs its own guest kernel` };
  if (rt === 'runsc') return { ok: true, detail: 'gVisor does not expose host io_uring (unless started with --iouring)' };
  let sysctl = input.ioUringDisabled;
  if (sysctl === undefined && platform === 'linux') {
    try {
      sysctl = Number(fs.readFileSync('/proc/sys/kernel/io_uring_disabled', 'utf8').trim());
    } catch {
      sysctl = undefined;
    }
  }
  if (sysctl === 2) return { ok: true, detail: 'kernel.io_uring_disabled = 2 (io_uring off host-wide)' };
  if (input.seccompProfile === undefined) return { ok: false, detail: `${rt ? `runtime ${rt} shares the host kernel` : 'shared kernel'} and no seccomp profile refuses io_uring (\`perpetual seccomp-profile\`, or sysctl kernel.io_uring_disabled=2)` };
  try {
    const v = seccompBlocksIoUring(loadSeccompProfile(input.seccompProfile));
    return { ok: v.ok, detail: `${input.seccompProfile}: ${v.detail}` };
  } catch (err) {
    return { ok: false, detail: err instanceof Error ? err.message : String(err) };
  }
}

function reuseportBpfPosture(input: PostureInput): { ok: boolean; detail: string } {
  const rt = input.sandboxRuntime ?? '';
  if (/^(kata|io\.containerd\.kata|firecracker)/.test(rt)) return { ok: true, detail: `runtime ${rt} runs its own guest kernel` };
  if (rt === 'runsc') return { ok: true, detail: 'gVisor handles socket options in its own kernel' };
  if (input.seccompProfile === undefined) return { ok: false, detail: `${rt ? `runtime ${rt} shares the host kernel` : 'shared kernel'} and no seccomp profile refuses SO_ATTACH_REUSEPORT_CBPF/EBPF (CVE-2026-52910; \`perpetual seccomp-profile\`)` };
  try {
    const v = seccompBlocksReuseportBpf(loadSeccompProfile(input.seccompProfile));
    return { ok: v.ok, detail: `${input.seccompProfile}: ${v.detail}` };
  } catch (err) {
    return { ok: false, detail: err instanceof Error ? err.message : String(err) };
  }
}

function tssPosture(agentUser: string | undefined, tpm: NonNullable<PostureInput['tpm']>, platform: NodeJS.Platform): { ok: boolean; detail: string } {
  const problems: string[] = [];
  const read = (f: string): string | undefined => {
    try {
      return readBounded(f, 4 * 1024 * 1024);
    } catch {
      return undefined;
    }
  };
  if (agentUser !== undefined) {
    const groups = read(tpm.groupFile ?? '/etc/group');
    const passwd = read(tpm.passwdFile ?? '/etc/passwd');
    const tss = groups?.split('\n').map((l) => l.split(':')).find((f) => f[0] === 'tss');
    const entry = passwd?.split('\n').map((l) => l.split(':')).find((f) => f.length >= 4 && (f[0] === agentUser || f[2] === agentUser));
    if (tss) {
      const members = (tss[3] ?? '').trim().split(',').filter(Boolean);
      const name = entry?.[0] ?? agentUser;
      if (members.includes(name)) problems.push(`agent user "${name}" is a member of group tss`);
      if (entry && entry[3] === tss[2]) problems.push(`agent user "${name}" has tss as its primary group`);
    }
  }
  if (platform !== 'win32') {
    for (const dev of tpm.devices ?? ['/dev/tpm0', '/dev/tpmrm0']) {
      try {
        const st = fs.statSync(dev);
        if ((st.mode & 0o006) !== 0) problems.push(`${dev} is accessible to every user (mode ${(st.mode & 0o777).toString(8)})`);
      } catch {
        // No such device.
      }
    }
  }
  return problems.length === 0
    ? { ok: true, detail: 'agent user cannot reach the TPM (not in tss; TPM devices not world-accessible)' }
    : { ok: false, detail: `${problems.join('; ')} — the agent could extend PCRs or increment NV counters` };
}

function gpuPosture(gpu: NonNullable<PostureInput['gpu']>): { severity: 'ok' | 'warn' | 'fail'; detail: string } {
  const byDevice = new Map<string, Set<string>>();
  for (const [agent, devices] of Object.entries(gpu.assignments ?? {})) {
    for (const d of devices ?? []) {
      if (!byDevice.has(d)) byDevice.set(d, new Set());
      byDevice.get(d)!.add(agent);
    }
  }
  const shared = [...byDevice].filter(([, a]) => a.size >= 2).map(([d]) => d);
  if (shared.length === 0) return { severity: 'ok', detail: `${byDevice.size} GPU device(s), none shared between agents` };
  const dir = gpu.mpsPipeDir ?? '/tmp/nvidia-mps';
  const mps = gpu.mpsActive ?? exists(`${dir}/control`);
  if (mps) return { severity: 'fail', detail: `NVIDIA MPS is active while agents share ${shared.join(', ')}: MPS clients share one GPU context and address space; give each agent its own device or MIG instance` };
  return { severity: 'warn', detail: `agents time-share ${shared.join(', ')}; use MIG or separate devices to remove cross-agent side channels` };
}

/**
 * Decide whether a process may start. Failed `fail` checks block unless their
 * id is in `acceptRisk`. Throws on unknown ids so typos never silently accept.
 */
export function postureVerdict(report: PostureReport, acceptRisk: readonly string[] = []): { ok: boolean; blocking: PostureCheck[]; accepted: PostureCheck[] } {
  for (const id of acceptRisk) {
    if (!POSTURE_CHECK_IDS.includes(id as PostureCheckId)) throw new TypeError(`unknown posture check id "${id}"`);
  }
  const failed = report.checks.filter((c) => !c.ok && c.severity === 'fail');
  const accepted = failed.filter((c) => acceptRisk.includes(c.id));
  const blocking = failed.filter((c) => !acceptRisk.includes(c.id));
  return { ok: blocking.length === 0, blocking, accepted };
}

/** Human-readable report lines. */
export function formatPosture(report: { checks: readonly { id: string; ok: boolean; severity: 'fail' | 'warn'; detail: string }[] }): string[] {
  return report.checks.map((c) => `${c.ok ? 'PASS' : c.severity === 'warn' ? 'WARN' : 'FAIL'}  ${c.id.padEnd(22)} ${c.detail}`);
}

function exists(p: string): boolean {
  try {
    fs.statSync(p);
    return true;
  } catch {
    return false;
  }
}

function safeUser(): { username: string; uid: number } | null {
  try {
    const u = os.userInfo();
    return { username: u.username, uid: u.uid };
  } catch {
    return null;
  }
}
