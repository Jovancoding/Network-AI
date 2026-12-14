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
 * - Both builders also refuse attaching a BPF program to a `SO_REUSEPORT`
 *   group (`setsockopt` `SO_ATTACH_REUSEPORT_CBPF`/`_EBPF`), the unprivileged
 *   path to CVE-2026-52910, which does not go through `bpf()`.
 *   {@link seccompBlocksReuseportBpf} verifies it (`reuseport-bpf-blocked`).
 *
 * @module PerpetualSeccomp
 */

import { readBounded } from './files';

/** The three `io_uring` system calls. */
export const IO_URING_SYSCALLS: readonly string[] = ['io_uring_setup', 'io_uring_enter', 'io_uring_register'];

/**
 * Calls an agent workload has no use for that widen the kernel attack
 * surface or the way out of a container (kernel modules, BPF, mounts and
 * namespaces, keyrings, cross-process memory, userfaultfd). `socketcall`
 * multiplexes the socket calls for 32-bit x86 (allowed by Docker's default
 * profile) behind a pointer seccomp cannot read, so it would bypass the
 * `setsockopt` argument filter; 32-bit workloads must use the direct calls.
 */
export const SANDBOX_DENIED_SYSCALLS: readonly string[] = [
  ...IO_URING_SYSCALLS,
  'socketcall',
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

/** `SOL_SOCKET` (asm-generic value: x86, arm64, riscv, s390, powerpc). */
export const SOL_SOCKET = 1;
/** `SO_ATTACH_REUSEPORT_CBPF` (51) and `SO_ATTACH_REUSEPORT_EBPF` (52), asm-generic values. */
export const REUSEPORT_BPF_OPTIONS: readonly number[] = [51, 52];
const REUSEPORT_BPF_NAMES: Readonly<Record<number, string>> = { 51: 'SO_ATTACH_REUSEPORT_CBPF', 52: 'SO_ATTACH_REUSEPORT_EBPF' };
const LOW32 = 0xffffffff;
const MASKED_EQ = 'SCMP_CMP_MASKED_EQ';

/** One argument comparison of a Docker/OCI seccomp rule (`MASKED_EQ`: `value` is the mask, `valueTwo` the datum). */
export interface SeccompArgCmp {
  index: number;
  value: number;
  valueTwo?: number;
  op: string;
}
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
 * Single-comparison `MASKED_EQ` conditions on the low 32 bits of argument
 * `index` whose union is every value except `excluded` (a binary prefix
 * cover). The kernel ignores the upper 32 bits of `int` arguments, so a
 * 64-bit `NE`/`LT`/`GT` rule could be bypassed by setting them; and
 * libseccomp allows only one comparison per argument in a rule, so the
 * exclusion has to be a union of rules.
 */
function lowWordComplement(index: number, excluded: readonly number[]): SeccompArgCmp[] {
  const out: SeccompArgCmp[] = [];
  const walk = (bit: number, mask: number, datum: number, left: readonly number[]): void => {
    if (left.length === 0) {
      out.push({ index, value: mask, valueTwo: datum, op: MASKED_EQ });
      return;
    }
    if (bit < 0) return;
    const b = 2 ** bit;
    walk(bit - 1, mask + b, datum, left.filter((v) => Math.floor(v / b) % 2 === 0));
    walk(bit - 1, mask + b, datum + b, left.filter((v) => Math.floor(v / b) % 2 === 1));
  };
  walk(31, 0, 0, [...new Set(excluded)]);
  return out;
}

/** `setsockopt` rules with `action` matching every call except `SOL_SOCKET` + a reuseport BPF option. */
function setsockoptAllowRules(action: string): SeccompRule[] {
  return [...lowWordComplement(1, [SOL_SOCKET]), ...lowWordComplement(2, REUSEPORT_BPF_OPTIONS)]
    .map((cmp) => ({ names: ['setsockopt'], action, args: [cmp] }));
}

/** `EPERM` rules for `setsockopt(SOL_SOCKET, SO_ATTACH_REUSEPORT_*BPF)`, matched on the low 32 bits. */
function reuseportDenyRules(): SeccompRule[] {
  return REUSEPORT_BPF_OPTIONS.map((opt) => ({
    names: ['setsockopt'],
    action: 'SCMP_ACT_ERRNO',
    errnoRet: EPERM,
    args: [
      { index: 1, value: LOW32, valueTwo: SOL_SOCKET, op: MASKED_EQ },
      { index: 2, value: LOW32, valueTwo: opt, op: MASKED_EQ },
    ],
  }));
}

/**
 * Remove `deny` (default {@link SANDBOX_DENIED_SYSCALLS}) from every
 * non-denying rule of `base` and add an explicit `EPERM` rule for them.
 * Rules left without names are dropped. `base` is not modified.
 *
 * `setsockopt` is narrowed so that `SOL_SOCKET` + `SO_ATTACH_REUSEPORT_CBPF`
 * or `_EBPF` is refused: an unconditional allow becomes a set of
 * argument-conditioned allows that leave those options out (libseccomp lets
 * an unconditional rule override any conditional one for the same call), and
 * argument-conditioned allows in `base` are dropped. Under a non-denying
 * default action, explicit deny rules are added instead.
 */
export function hardenSeccompProfile(base: SeccompProfile, opts: { deny?: readonly string[] } = {}): SeccompProfile {
  const src = validateSeccompProfile(JSON.parse(JSON.stringify(base)) as unknown);
  const deny = checkDenyList(opts.deny ?? SANDBOX_DENIED_SYSCALLS);
  const denied = new Set(deny);
  const rules: SeccompRule[] = [];
  let setsockoptAction: string | undefined;
  for (const rule of src.syscalls ?? []) {
    if (DENY_ACTIONS.has(rule.action)) {
      rules.push(rule);
      continue;
    }
    const names = namesOf(rule);
    if (names.includes('setsockopt') && (!Array.isArray(rule.args) || rule.args.length === 0)) setsockoptAction ??= rule.action;
    const kept = names.filter((n) => !denied.has(n) && n !== 'setsockopt');
    if (kept.length === 0) continue;
    const next: SeccompRule = { ...rule, names: kept };
    delete next.name;
    rules.push(next);
  }
  let reuseport: SeccompRule[] = [];
  if (!denied.has('setsockopt')) {
    if (!DENY_ACTIONS.has(src.defaultAction)) reuseport = reuseportDenyRules();
    else if (setsockoptAction !== undefined) reuseport = setsockoptAllowRules(setsockoptAction);
  }
  return { ...src, syscalls: [{ names: deny, action: 'SCMP_ACT_ERRNO', errnoRet: EPERM }, ...reuseport, ...rules] };
}

/**
 * Default-allow profile that refuses only `deny` (default
 * {@link SANDBOX_DENIED_SYSCALLS}) with `EPERM`, plus
 * `setsockopt(SOL_SOCKET, SO_ATTACH_REUSEPORT_*BPF)`. Weaker than an
 * allowlist: prefer {@link hardenSeccompProfile} on the engine's default
 * profile for shared-kernel runtimes.
 */
export function denylistSeccompProfile(opts: { deny?: readonly string[] } = {}): SeccompProfile {
  const deny = checkDenyList(opts.deny ?? SANDBOX_DENIED_SYSCALLS);
  return {
    defaultAction: 'SCMP_ACT_ALLOW',
    syscalls: [{ names: deny, action: 'SCMP_ACT_ERRNO', errnoRet: EPERM }, ...(deny.includes('setsockopt') ? [] : reuseportDenyRules())],
  };
}

const TWO32 = BigInt(2) ** BigInt(32);
const MAX_HIGH = (TWO32 - BigInt(1)) * TWO32;
const OPS = new Set(['SCMP_CMP_EQ', 'SCMP_CMP_NE', 'SCMP_CMP_LT', 'SCMP_CMP_LE', 'SCMP_CMP_GT', 'SCMP_CMP_GE', MASKED_EQ]);

/** Parse one argument comparison; `undefined` when it cannot be reasoned about. */
function parseCmp(raw: unknown): { index: number; op: string; value: bigint; valueTwo: bigint } | undefined {
  const c = raw as SeccompArgCmp;
  if (!c || typeof c !== 'object' || !Number.isInteger(c.index) || c.index < 0 || c.index > 5 || !OPS.has(c.op)) return undefined;
  if (!Number.isSafeInteger(c.value) || c.value < 0) return undefined;
  const two = c.valueTwo ?? 0;
  if (!Number.isSafeInteger(two) || two < 0) return undefined;
  return { index: c.index, op: c.op, value: BigInt(c.value), valueTwo: BigInt(two) };
}

/**
 * Whether a comparison can be true (`mode: 'can'`) or is true for every
 * choice (`mode: 'must'`) of the upper 32 bits of an argument whose low 32
 * bits are `lo`, or of the whole argument when `lo` is undefined.
 */
function cmpHolds(c: NonNullable<ReturnType<typeof parseCmp>>, lo: bigint | undefined, mode: 'can' | 'must'): boolean {
  if (lo === undefined) return mode === 'can';
  const min = lo;
  const max = MAX_HIGH + lo;
  switch (c.op) {
    case 'SCMP_CMP_EQ': return mode === 'can' ? c.value % TWO32 === lo : false;
    case 'SCMP_CMP_NE': return mode === 'can' ? true : c.value % TWO32 !== lo;
    case 'SCMP_CMP_LT': return mode === 'can' ? min < c.value : max < c.value;
    case 'SCMP_CMP_LE': return mode === 'can' ? min <= c.value : max <= c.value;
    case 'SCMP_CMP_GT': return mode === 'can' ? max > c.value : min > c.value;
    case 'SCMP_CMP_GE': return mode === 'can' ? max >= c.value : min >= c.value;
    default: {
      const mLo = c.value % TWO32;
      const mHi = c.value / TWO32;
      const dLo = c.valueTwo % TWO32;
      const dHi = c.valueTwo / TWO32;
      if ((lo & mLo) !== dLo) return false;
      return mode === 'can' ? (dHi & ~mHi) === BigInt(0) : mHi === BigInt(0) && dHi === BigInt(0);
    }
  }
}

function ruleHolds(rule: SeccompRule, known: ReadonlyMap<number, bigint>, mode: 'can' | 'must'): boolean {
  if (!Array.isArray(rule.args) || rule.args.length === 0) return true;
  return rule.args.every((raw) => {
    const c = parseCmp(raw);
    return c === undefined ? mode === 'can' : cmpHolds(c, known.get(c.index), mode);
  });
}

/**
 * Whether `profile` refuses `call` whatever the caller puts in the other
 * arguments and in the upper 32 bits of the given ones. `lowArgs` maps an
 * argument index (0–5) to the low 32 bits of its value. Conservative: a
 * comparison it cannot reason about counts as matching an allow rule and as
 * not matching a deny rule.
 */
export function seccompRefuses(profile: SeccompProfile, call: string, lowArgs: Readonly<Record<number, number>> = {}): boolean {
  const p = validateSeccompProfile(profile);
  if (typeof call !== 'string' || !SYSCALL.test(call)) throw new TypeError(`seccomp: invalid system call name "${String(call)}"`);
  const known = new Map<number, bigint>();
  for (const [k, v] of Object.entries(lowArgs)) {
    const i = Number(k);
    if (!Number.isInteger(i) || i < 0 || i > 5 || !Number.isInteger(v) || v < 0 || v > LOW32) throw new TypeError('seccomp: lowArgs must map argument 0–5 to a 32-bit unsigned value');
    known.set(i, BigInt(v));
  }
  let refused = DENY_ACTIONS.has(p.defaultAction);
  for (const rule of p.syscalls ?? []) {
    if (!namesOf(rule).includes(call)) continue;
    if (!DENY_ACTIONS.has(rule.action)) {
      if (ruleHolds(rule, known, 'can')) return false;
    } else if (ruleHolds(rule, known, 'must')) {
      refused = true;
    }
  }
  return refused;
}

/**
 * Whether the profile refuses attaching a BPF program to a `SO_REUSEPORT`
 * group — `setsockopt(SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF | _EBPF)`, also
 * with the upper 32 bits of the `int` arguments set — and `socketcall`, which
 * would carry the same call past the argument filter (CVE-2026-52910).
 */
export function seccompBlocksReuseportBpf(profile: SeccompProfile): { ok: boolean; detail: string } {
  let p: SeccompProfile;
  try {
    p = validateSeccompProfile(profile);
  } catch (err) {
    return { ok: false, detail: err instanceof Error ? err.message : 'invalid profile' };
  }
  const open: string[] = [];
  for (const opt of REUSEPORT_BPF_OPTIONS) {
    if (!seccompRefuses(p, 'setsockopt', { 1: SOL_SOCKET, 2: opt })) open.push(`setsockopt(SOL_SOCKET, ${REUSEPORT_BPF_NAMES[opt] ?? opt})`);
  }
  if (!seccompRefuses(p, 'socketcall')) open.push('socketcall');
  return open.length === 0
    ? { ok: true, detail: 'SO_ATTACH_REUSEPORT_CBPF/EBPF and socketcall are refused' }
    : { ok: false, detail: `not refused: ${open.join(', ')}` };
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
