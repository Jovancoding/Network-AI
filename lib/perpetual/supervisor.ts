/**
 * Perpetual Runtime — out-of-band lease supervisor (Phase 15.4).
 *
 * `LeaseGuard` runs inside the agent process; a compromised agent can
 * disable it. The supervisor is a separate process (another user, ideally
 * root or a systemd unit) that enforces the same lease from outside:
 *
 * - every tick it reads each registered run's current lease file and halts
 *   the run when the lease is missing, belongs to another run, fails
 *   signature/expiry checks, or any authority reports it `inactive`;
 * - `unknown` (no authority reachable or none knows the lease) is tolerated
 *   only until the lease's own expiry, which the signature check enforces;
 * - halts are latched for the life of the process, and a failed halt is
 *   retried every tick;
 * - optionally it kills any `nai-*` cgroup under its root that is not
 *   registered (a workload that escaped registration);
 * - it writes a heartbeat file so the posture check (`supervisor-heartbeat`)
 *   and monitoring can tell it is alive.
 *
 * The lease file is written by the agent side and is untrusted: it is
 * opened without following a final symlink and without blocking, must be a
 * bounded regular file, is parsed defensively, and is only trusted after
 * signature checks. Its content never appears in events. Put each run's
 * lease file in a directory the agent can write but whose parent it cannot.
 *
 * @module PerpetualSupervisor
 */

import * as fs from 'fs';
import { isAbsolute, dirname, join, basename } from 'path';
import { verifyLeaseWith } from './lease-guard';
import { quorumActive, type AuthorityStatus } from './core';
import { CgroupLeaf, CGROUP_NAME, haltCgroup, listCgroupLeaves, type CgroupLeafOptions, type HaltCgroupOptions } from './cgroup';
import type { SignedLease } from './types';
import type { PublicKeyLike } from '../pq-crypto';

/** One run the supervisor enforces. */
export interface SupervisedRun {
  runId: string;
  /** Absolute path of the file holding the run's current signed lease (JSON) */
  leaseFile: string;
  /** cgroup leaf name under the supervisor's `cgroupRoot` */
  cgroup?: string;
}

/** Anything that reports a lease's status (e.g. `HttpLeaseTransport`, `LeaseAuthority`). */
export interface LeaseStatusSource {
  leaseStatus(leaseId: string, runId?: string): Promise<AuthorityStatus> | AuthorityStatus;
}

/** Supervisor audit event. */
export interface SupervisorEvent {
  at: number;
  action: 'halt' | 'halt-failed' | 'kill-unregistered' | 'kill-unregistered-failed' | 'runs-error' | 'heartbeat-error';
  runId?: string;
  cgroup?: string;
  reason: string;
}

/** Options for {@link LeaseSupervisor}. */
export interface LeaseSupervisorOptions {
  authorityPublicKey?: PublicKeyLike;
  authorityPublicKeys?: readonly PublicKeyLike[];
  authorityThreshold?: number;
  /** Every authority is asked; any `inactive` halts */
  authorities: readonly LeaseStatusSource[];
  /** Registered runs; re-read every tick (see {@link loadSupervisedRuns}) */
  runs: () => readonly SupervisedRun[] | Promise<readonly SupervisedRun[]>;
  /** Stop a run; return `false` or throw if it did not stop. Default: {@link haltCgroup} on the run's cgroup */
  halt?: (run: SupervisedRun, reason: string) => Promise<boolean | void> | boolean | void;
  /** Parent directory of run cgroups (needed for the default halt and `killUnregistered`) */
  cgroupRoot?: string;
  cgroupOptions?: CgroupLeafOptions;
  haltOptions?: HaltCgroupOptions;
  /** Kill cgroups under `cgroupRoot` that start with `unregisteredPrefix` but belong to no registered run */
  killUnregistered?: boolean;
  /** Default `nai-` */
  unregisteredPrefix?: string;
  /** Status file rewritten after every tick */
  heartbeatFile?: string;
  /** Default 2000 ms; 250–60000 */
  pollMs?: number;
  /** Per-authority status timeout (default 5000 ms) */
  statusTimeoutMs?: number;
  onEvent?: (event: SupervisorEvent) => void;
  now?: () => number;
}

/** Heartbeat file contents. */
export interface SupervisorHeartbeat {
  v: 'nai-supervisor-heartbeat-v1';
  at: number;
  pid: number;
  runs: number;
  halted: number;
}

const RUN_ID = /^[A-Za-z0-9_.:-]{1,128}$/;
/** Largest lease file read. */
export const LEASE_FILE_MAX_BYTES = 256 * 1024;
const MAX_RUNS = 1024;
const OPEN_FLAGS = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);

/**
 * Read a regular file of at most `max` bytes without following a final
 * symlink and without blocking (a FIFO or device is refused, never read).
 * Errors carry only an errno code or a fixed message, never file content.
 */
function readRegularFile(file: string, max: number, check?: (st: fs.Stats) => string | null): string {
  let fd: number;
  try {
    fd = fs.openSync(file, OPEN_FLAGS);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    throw new Error(code === 'ELOOP' ? 'is a symlink' : `cannot be opened (${code ?? 'error'})`);
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new Error('is not a regular file');
    if (st.size > max) throw new Error(`is larger than ${max} bytes`);
    const problem = check?.(st);
    if (problem) throw new Error(problem);
    const buf = Buffer.alloc(max + 1);
    let n = 0;
    for (;;) {
      const r = fs.readSync(fd, buf, n, buf.length - n, null);
      if (r === 0) break;
      n += r;
      if (n > max) throw new Error(`is larger than ${max} bytes`);
    }
    return buf.subarray(0, n).toString('utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function parseJsonFile(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('is not valid JSON');
  }
}

function readLeaseFile(file: string): SignedLease {
  const parsed = parseJsonFile(readRegularFile(file, LEASE_FILE_MAX_BYTES)) as SignedLease;
  if (!parsed || typeof parsed !== 'object' || !parsed.claims || typeof parsed.claims !== 'object') throw new Error('does not hold a signed lease');
  return parsed;
}

/** Validate one run entry. */
export function validateSupervisedRun(run: unknown): SupervisedRun {
  const r = run as SupervisedRun;
  if (!r || typeof r !== 'object') throw new TypeError('run entry must be an object');
  if (typeof r.runId !== 'string' || !RUN_ID.test(r.runId)) throw new TypeError('run entry: invalid runId');
  if (typeof r.leaseFile !== 'string' || !isAbsolute(r.leaseFile) || /[\0\r\n]/.test(r.leaseFile)) throw new TypeError(`run ${r.runId}: leaseFile must be an absolute path`);
  if (r.cgroup !== undefined && (typeof r.cgroup !== 'string' || !CGROUP_NAME.test(r.cgroup))) throw new TypeError(`run ${r.runId}: invalid cgroup name`);
  return { runId: r.runId, leaseFile: r.leaseFile, ...(r.cgroup !== undefined ? { cgroup: r.cgroup } : {}) };
}

/**
 * Read a runs file `{ "runs": [{ runId, leaseFile, cgroup? }] }`. On POSIX it
 * must not be group- or world-writable (the agent must not register or
 * unregister runs).
 */
export function loadSupervisedRuns(file: string): SupervisedRun[] {
  let text: string;
  try {
    text = readRegularFile(file, 1024 * 1024, (st) => (process.platform !== 'win32' && (st.mode & 0o022) !== 0 ? 'is group- or world-writable' : null));
  } catch (err) {
    throw new Error(`${file} ${(err as Error).message}`);
  }
  let doc: { runs?: unknown };
  try {
    doc = parseJsonFile(text) as { runs?: unknown };
  } catch (err) {
    throw new Error(`${file} ${(err as Error).message}`);
  }
  if (!doc || !Array.isArray(doc.runs) || doc.runs.length > MAX_RUNS) throw new Error(`${file}: expected { "runs": [...] } with at most ${MAX_RUNS} entries`);
  const runs = doc.runs.map(validateSupervisedRun);
  const ids = new Set<string>();
  const groups = new Set<string>();
  for (const r of runs) {
    if (ids.has(r.runId)) throw new Error(`${file}: duplicate runId ${r.runId}`);
    ids.add(r.runId);
    if (r.cgroup !== undefined) {
      if (groups.has(r.cgroup)) throw new Error(`${file}: cgroup ${r.cgroup} registered twice`);
      groups.add(r.cgroup);
    }
  }
  return runs;
}

function withTimeout<T>(p: Promise<T> | T, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('timed out')), ms);
    Promise.resolve(p).then((v) => { clearTimeout(t); resolve(v); }, (e: unknown) => { clearTimeout(t); reject(e); });
  });
}

/** Out-of-band enforcer of perpetual leases. Call {@link LeaseSupervisor.start} or drive {@link LeaseSupervisor.tick}. */
export class LeaseSupervisor {
  private readonly now: () => number;
  private readonly pollMs: number;
  private readonly halted = new Map<string, { reason: string; done: boolean }>();
  private readonly killedLeaves = new Map<string, boolean>();
  private lastRuns: readonly SupervisedRun[] = [];
  private timer: NodeJS.Timeout | undefined;
  private running = false;
  private ticking: Promise<void> | undefined;

  constructor(private readonly options: LeaseSupervisorOptions) {
    if (!options || !Array.isArray(options.authorities) || options.authorities.length === 0) throw new TypeError('LeaseSupervisor: at least one authority is required');
    if (!options.authorityPublicKey && !(options.authorityPublicKeys && options.authorityPublicKeys.length > 0)) throw new TypeError('LeaseSupervisor: authority public key(s) required');
    if (typeof options.runs !== 'function') throw new TypeError('LeaseSupervisor: runs() is required');
    if (!options.halt && !options.cgroupRoot) throw new TypeError('LeaseSupervisor: give halt() or cgroupRoot');
    if (options.killUnregistered && !options.cgroupRoot) throw new TypeError('LeaseSupervisor: killUnregistered needs cgroupRoot');
    if (options.cgroupRoot) new CgroupLeaf(options.cgroupRoot, 'probe', options.cgroupOptions);
    const prefix = options.unregisteredPrefix ?? 'nai-';
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/.test(prefix)) throw new TypeError('LeaseSupervisor: invalid unregisteredPrefix');
    this.pollMs = options.pollMs ?? 2000;
    if (!Number.isInteger(this.pollMs) || this.pollMs < 250 || this.pollMs > 60_000) throw new TypeError('LeaseSupervisor: pollMs must be 250–60000');
    if (options.heartbeatFile !== undefined && (typeof options.heartbeatFile !== 'string' || !isAbsolute(options.heartbeatFile))) throw new TypeError('LeaseSupervisor: heartbeatFile must be an absolute path');
    this.now = options.now ?? Date.now;
  }

  /** Runs halted so far and why (latched). */
  haltedRuns(): { runId: string; reason: string; done: boolean }[] {
    return [...this.halted].map(([runId, v]) => ({ runId, ...v }));
  }

  private emit(event: Omit<SupervisorEvent, 'at'>): void {
    try { this.options.onEvent?.({ at: this.now(), ...event }); } catch { /* audit sink failures never stop enforcement */ }
  }

  /** Why the run must stop, or null when its lease is good. */
  private async verdict(run: SupervisedRun): Promise<string | null> {
    let lease: SignedLease;
    try {
      lease = readLeaseFile(run.leaseFile);
    } catch (err) {
      return `lease file ${err instanceof Error ? err.message : 'cannot be read'}`;
    }
    if (lease.claims.runId !== run.runId) return 'lease belongs to another run';
    const bad = verifyLeaseWith(lease, this.options, this.now());
    if (bad) return `lease invalid: ${bad}`;
    const leaseId = lease.claims.leaseId;
    const ms = this.options.statusTimeoutMs ?? 5000;
    const results = await Promise.allSettled(this.options.authorities.map((a) => withTimeout(Promise.resolve().then(() => a.leaseStatus(leaseId, run.runId)), ms)));
    const statuses = results.map((r) => (r.status === 'fulfilled' && (r.value === 'active' || r.value === 'inactive' || r.value === 'unknown') ? r.value : 'unknown'));
    if (quorumActive(statuses) === 'inactive') return 'an authority reports the lease inactive';
    return null;
  }

  private async haltRun(run: SupervisedRun, reason: string): Promise<boolean> {
    try {
      if (this.options.halt) return (await this.options.halt(run, reason)) !== false;
      if (!run.cgroup || !this.options.cgroupRoot) return false;
      const res = await haltCgroup(new CgroupLeaf(this.options.cgroupRoot, run.cgroup, this.options.cgroupOptions), this.options.haltOptions);
      return res.ok;
    } catch {
      return false;
    }
  }

  /** One enforcement pass. */
  async tick(): Promise<void> {
    let runs: readonly SupervisedRun[];
    try {
      runs = (await this.options.runs()).map(validateSupervisedRun);
      this.lastRuns = runs;
    } catch (err) {
      runs = this.lastRuns;
      this.emit({ action: 'runs-error', reason: err instanceof Error ? err.message : String(err) });
    }
    await Promise.all(runs.map(async (run) => {
      const latched = this.halted.get(run.runId);
      if (latched?.done) return;
      const reason = latched?.reason ?? (await this.verdict(run).catch((err: unknown) => `lease check failed: ${err instanceof Error ? err.message : String(err)}`));
      if (reason === null) return;
      const done = await this.haltRun(run, reason);
      this.halted.set(run.runId, { reason, done });
      this.emit({ action: done ? 'halt' : 'halt-failed', runId: run.runId, cgroup: run.cgroup, reason });
    }));
    if (this.options.killUnregistered && this.options.cgroupRoot) {
      const registered = new Set(runs.map((r) => r.cgroup).filter((c): c is string => typeof c === 'string'));
      let leaves: CgroupLeaf[] = [];
      try {
        leaves = listCgroupLeaves(this.options.cgroupRoot, this.options.unregisteredPrefix ?? 'nai-', this.options.cgroupOptions);
      } catch (err) {
        this.emit({ action: 'kill-unregistered-failed', reason: `cannot list cgroups: ${err instanceof Error ? err.message : String(err)}` });
      }
      for (const leaf of leaves) {
        if (registered.has(leaf.name) || this.killedLeaves.get(leaf.name) === true) continue;
        const res = await haltCgroup(leaf, this.options.haltOptions);
        this.killedLeaves.set(leaf.name, res.ok);
        this.emit({ action: res.ok ? 'kill-unregistered' : 'kill-unregistered-failed', cgroup: leaf.name, reason: res.ok ? 'cgroup not registered to any run' : res.errors.join('; ') || 'tasks remain' });
      }
    }
    this.writeHeartbeat(runs.length);
  }

  private writeHeartbeat(runs: number): void {
    const file = this.options.heartbeatFile;
    if (!file) return;
    const hb: SupervisorHeartbeat = { v: 'nai-supervisor-heartbeat-v1', at: this.now(), pid: process.pid, runs, halted: this.halted.size };
    const tmp = join(dirname(file), `.${basename(file)}.${process.pid}.tmp`);
    try {
      fs.writeFileSync(tmp, JSON.stringify(hb), { mode: 0o644 });
      fs.renameSync(tmp, file);
    } catch (err) {
      try { fs.rmSync(tmp, { force: true }); } catch { /* best effort */ }
      this.emit({ action: 'heartbeat-error', reason: err instanceof Error ? err.message : String(err) });
    }
  }

  /** Start ticking every `pollMs` (ticks never overlap). */
  start(): void {
    if (this.running) return;
    this.running = true;
    const loop = (): void => {
      if (!this.running) return;
      this.ticking = this.tick().catch(() => undefined).finally(() => {
        if (this.running) this.timer = setTimeout(loop, this.pollMs);
      });
    };
    loop();
  }

  /** Stop ticking; resolves after an in-flight tick. */
  async stop(): Promise<void> {
    this.running = false;
    if (this.timer) clearTimeout(this.timer);
    await this.ticking;
  }
}

/** `LeaseGuardOptions.onLease` callback that atomically writes each accepted lease to `file`. */
export function leaseFileWriter(file: string): (lease: SignedLease) => void {
  if (typeof file !== 'string' || !isAbsolute(file) || /[\0\r\n]/.test(file)) throw new TypeError('leaseFileWriter: file must be an absolute path');
  return (lease) => {
    const tmp = join(dirname(file), `.${basename(file)}.${process.pid}.tmp`);
    fs.writeFileSync(tmp, JSON.stringify(lease), { mode: 0o644 });
    fs.renameSync(tmp, file);
  };
}

/** Read and check a supervisor heartbeat file; `maxAgeMs` default 30 s. */
export function checkSupervisorHeartbeat(file: string, opts: { maxAgeMs?: number; now?: number } = {}): { ok: boolean; detail: string } {
  try {
    let text: string;
    try {
      text = readRegularFile(file, 4096, (st) => (process.platform !== 'win32' && (st.mode & 0o022) !== 0 ? 'is group- or world-writable (an agent could forge it)' : null));
    } catch (err) {
      return { ok: false, detail: `${file} ${(err as Error).message}` };
    }
    const hb = parseJsonFile(text) as SupervisorHeartbeat;
    if (hb?.v !== 'nai-supervisor-heartbeat-v1' || !Number.isFinite(hb.at)) return { ok: false, detail: `${file} is not a supervisor heartbeat` };
    const age = (opts.now ?? Date.now()) - hb.at;
    const max = opts.maxAgeMs ?? 30_000;
    if (age > max) return { ok: false, detail: `supervisor heartbeat is ${Math.round(age / 1000)} s old (max ${Math.round(max / 1000)} s)` };
    return { ok: true, detail: `supervisor alive (pid ${hb.pid}, ${hb.runs} run(s), ${hb.halted} halted)` };
  } catch (err) {
    return { ok: false, detail: `no supervisor heartbeat: ${err instanceof Error ? err.message : String(err)}` };
  }
}
