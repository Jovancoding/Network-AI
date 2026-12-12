/**
 * Perpetual Runtime — seccomp profiles for container sandboxes (Phase 15.1).
 *
 * `io_uring` lets a process submit I/O without making the system calls that
 * seccomp and most monitoring see, and it has been a steady source of kernel
 * privilege escalations. A sandbox on a shared-kernel runtime (runc, crun)
 * should never reach it. Docker 25+ and recent containerd default profiles
 * already refuse it, but an engine's default cannot be verified from here,
 * so the runner can pin a profile it has checked.
 *
 * - {@link hardenSeccompProfile} takes an engine profile (e.g. Docker's
 *   `profiles/seccomp/default.json`, an allowlist) and removes `io_uring_*`
 *   plus other kernel-attack-surface calls from every allow rule, then adds
 *   an explicit `EPERM` rule. Prefer this: the result stays an allowlist.
 * - {@link denylistSeccompProfile} is a default-allow profile that only
 *   refuses the listed calls. It is weaker than an allowlist; use it as
 *   defence in depth on runtimes with their own kernel (gVisor, Kata).
 * - {@link seccompBlocksIoUring} verifies a profile, and is what
 *   `ContainerSandboxRunner({ seccompProfile })` and the `io-uring-blocked`
 *   posture check use.
 *
 * @module PerpetualSeccomp
 */

import { readBounded } from './files';

/** The three `io_uring` system calls. */
export const IO_URING_SYSCALLS: readonly string[] = ['io_uring_setup', 'io_uring_enter', 'io_uring_register'];

/**
 * Calls an agent workload has no use for that widen the kernel attack
 * surface or the way out of a container (kernel modules, BPF, mounts and
 * namespaces, keyrings, cross-process memory, userfaultfd).
 */
export const SANDBOX_DENIED_SYSCALLS: readonly string[] = [
  ...IO_URING_SYSCALLS,
  'bpf', 'perf_event_open', 'userfaultfd',
  'keyctl', 'add_key', 'request_key',
  'kexec_load', 'kexec_file_load', 'init_module', 'finit_module', 'delete_module',
  'open_by_handle_at', 'name_to_handle_at',
  'mount', 'umount2', 'pivot_root', 'unshare', 'setns',
  'fsopen', 'fsconfig', 'fsmount', 'fspick', 'move_mount', 'open_tree', 'mount_setattr',
  'ptrace', 'process_vm_readv', 'process_vm_writev',
  'reboot', 'swapon', 'swapoff', 'syslog', 'acct', 'quotactl',
];

/** One rule of a Docker/OCI-style seccomp profile. */
export interface SeccompRule {
  names?: string[];
  /** Legacy single-name form */
  name?: string;
  action: string;
  errnoRet?: number;
  args?: unknown[];
  [key: string]: unknown;
}

/** A Docker/OCI-style seccomp profile (the JSON accepted by `--security-opt seccomp=`). */
export interface SeccompProfile {
  defaultAction: string;
  defaultErrnoRet?: number;
  syscalls?: SeccompRule[];
  [key: string]: unknown;
}

/** Actions that stop a call. `SCMP_ACT_LOG`, `SCMP_ACT_TRACE`, `SCMP_ACT_NOTIFY` and `SCMP_ACT_ALLOW` do not. */
const DENY_ACTIONS = new Set(['SCMP_ACT_ERRNO', 'SCMP_ACT_KILL', 'SCMP_ACT_KILL_PROCESS', 'SCMP_ACT_KILL_THREAD', 'SCMP_ACT_TRAP']);
const SYSCALL = /^[a-z0-9_]{1,64}$/;
const EPERM = 1;
/** Largest profile file read (Docker's default is about 20 KiB). */
export const SECCOMP_PROFILE_MAX_BYTES = 1024 * 1024;

function namesOf(rule: SeccompRule): string[] {
  const out: string[] = [];
  if (Array.isArray(rule.names)) for (const n of rule.names) if (typeof n === 'string') out.push(n);
  if (typeof rule.name === 'string') out.push(rule.name);
  return out;
}

/** Validate the shape of a profile; throws `TypeError` on anything unusable. */
export function validateSeccompProfile(profile: unknown): SeccompProfile {
  const p = profile as SeccompProfile;
  if (!p || typeof p !== 'object' || Array.isArray(p)) throw new TypeError('seccomp profile must be a JSON object');
  if (typeof p.defaultAction !== 'string' || !/^SCMP_ACT_[A-Z_]{2,32}$/.test(p.defaultAction)) throw new TypeError('seccomp profile: defaultAction is missing or invalid');
  if (p.syscalls !== undefined) {
    if (!Array.isArray(p.syscalls) || p.syscalls.length > 4096) throw new TypeError('seccomp profile: syscalls must be an array of at most 4096 rules');
    for (const r of p.syscalls) {
      if (!r || typeof r !== 'object' || typeof r.action !== 'string' || !/^SCMP_ACT_[A-Z_]{2,32}$/.test(r.action)) throw new TypeError('seccomp profile: every rule needs a valid action');
      if (r.names !== undefined && (!Array.isArray(r.names) || r.names.some((n) => typeof n !== 'string' || !SYSCALL.test(n)))) throw new TypeError('seccomp profile: rule names must be system call names');
    }
  }
  return p;
}

function checkDenyList(deny: readonly string[]): string[] {
  if (!Array.isArray(deny) || deny.length === 0 || deny.length > 512) throw new TypeError('seccomp: deny must list 1–512 system calls');
  for (const n of deny) if (typeof n !== 'string' || !SYSCALL.test(n)) throw new TypeError(`seccomp: invalid system call name "${String(n)}"`);
  const list = [...new Set(deny)];
  for (const n of IO_URING_SYSCALLS) if (!list.includes(n)) throw new TypeError(`seccomp: the deny list must include ${n}`);
  return list;
}

/**
 * Remove `deny` (default {@link SANDBOX_DENIED_SYSCALLS}) from every
 * non-denying rule of `base` and add an explicit `EPERM` rule for them.
 * Rules left without names are dropped. `base` is not modified.
 */
export function hardenSeccompProfile(base: SeccompProfile, opts: { deny?: readonly string[] } = {}): SeccompProfile {
  const src = validateSeccompProfile(JSON.parse(JSON.stringify(base)) as unknown);
  const deny = checkDenyList(opts.deny ?? SANDBOX_DENIED_SYSCALLS);
  const denied = new Set(deny);
  const rules: SeccompRule[] = [];
  for (const rule of src.syscalls ?? []) {
    if (DENY_ACTIONS.has(rule.action)) {
      rules.push(rule);
      continue;
    }
    const kept = namesOf(rule).filter((n) => !denied.has(n));
    if (kept.length === 0) continue;
    const next: SeccompRule = { ...rule, names: kept };
    delete next.name;
    rules.push(next);
  }
  return { ...src, syscalls: [{ names: deny, action: 'SCMP_ACT_ERRNO', errnoRet: EPERM }, ...rules] };
}

/**
 * Default-allow profile that refuses only `deny` (default
 * {@link SANDBOX_DENIED_SYSCALLS}) with `EPERM`. Weaker than an allowlist:
 * prefer {@link hardenSeccompProfile} on the engine's default profile for
 * shared-kernel runtimes.
 */
export function denylistSeccompProfile(opts: { deny?: readonly string[] } = {}): SeccompProfile {
  const deny = checkDenyList(opts.deny ?? SANDBOX_DENIED_SYSCALLS);
  return { defaultAction: 'SCMP_ACT_ALLOW', syscalls: [{ names: deny, action: 'SCMP_ACT_ERRNO', errnoRet: EPERM }] };
}

/**
 * Whether every `io_uring` call is refused: no non-denying rule may name it
 * (an argument-conditioned allow would let some calls through), and it must
 * be either named by an unconditional deny rule or fall to a denying default.
 */
export function seccompBlocksIoUring(profile: SeccompProfile): { ok: boolean; detail: string } {
  let p: SeccompProfile;
  try {
    p = validateSeccompProfile(profile);
  } catch (err) {
    return { ok: false, detail: err instanceof Error ? err.message : 'invalid profile' };
  }
  const defaultDenies = DENY_ACTIONS.has(p.defaultAction);
  const open: string[] = [];
  for (const call of IO_URING_SYSCALLS) {
    const rules = (p.syscalls ?? []).filter((r) => namesOf(r).includes(call));
    if (rules.some((r) => !DENY_ACTIONS.has(r.action))) { open.push(`${call} (allowed by a rule)`); continue; }
    const unconditional = rules.some((r) => !Array.isArray(r.args) || r.args.length === 0);
    if (!unconditional && !defaultDenies) open.push(call);
  }
  return open.length === 0
    ? { ok: true, detail: 'io_uring_setup, io_uring_enter, and io_uring_register are refused' }
    : { ok: false, detail: `not refused: ${open.join(', ')}` };
}

/** Read and validate a profile file (bounded). */
export function loadSeccompProfile(file: string): SeccompProfile {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readBounded(file, SECCOMP_PROFILE_MAX_BYTES));
  } catch (err) {
    throw new TypeError(`seccomp profile ${file} cannot be read (${err instanceof Error ? err.message : String(err)})`);
  }
  return validateSeccompProfile(parsed);
}
