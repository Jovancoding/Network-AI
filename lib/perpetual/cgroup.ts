/**
 * Perpetual Runtime — cgroup v2 teardown (Phase 15.5).
 *
 * Killing a process tree with signals races against `fork()` and misses
 * anything that reparented. A cgroup v2 leaf holds every process of a run,
 * so the run can be stopped as one unit:
 *
 * 1. **freeze** (`cgroup.freeze`) stops every task where it is, without
 *    running signal handlers, so nothing can react to the halt;
 * 2. **sever** network and credentials (relay, egress, eBPF cutoff);
 * 3. **forensics** while frozen (memory and file snapshots), only when the
 *    freeze was confirmed;
 * 4. **kill** (`cgroup.kill`, Linux 5.14+) sends SIGKILL to every task,
 *    including ones that are frozen;
 * 5. wait for `populated 0`. Tasks stuck in uninterruptible sleep (`D`
 *    state, e.g. blocked on a device or NFS) cannot be killed; the halt is
 *    latched and an alert raised so a person can act.
 *
 * File access goes through an injectable {@link CgroupFs} so the logic is
 * testable off Linux.
 *
 * @module PerpetualCgroup
 */

import * as fs from 'fs';
import { posix } from 'path';
import type { QuarantineRecord, QuarantineTarget } from '../defence/quarantine';

/** File operations used on cgroupfs. */
export interface CgroupFs {
  readFile(p: string): string;
  writeFile(p: string, data: string): void;
  mkdir(p: string): void;
  rmdir(p: string): void;
  exists(p: string): boolean;
  list(p: string): string[];
}

/** {@link CgroupFs} backed by the real file system. */
export const nodeCgroupFs: CgroupFs = {
  readFile: (p) => fs.readFileSync(p, 'utf8'),
  writeFile: (p, data) => fs.writeFileSync(p, data),
  mkdir: (p) => fs.mkdirSync(p),
  rmdir: (p) => fs.rmdirSync(p),
  exists: (p) => fs.existsSync(p),
  list: (p) => fs.readdirSync(p, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name),
};

/** Where cgroup v2 is mounted on systemd hosts. */
export const CGROUP_ROOT = '/sys/fs/cgroup';
/** Leaf names: start alphanumeric, then letters, digits, `_`, `.`, `-` (max 128). */
export const CGROUP_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;

/** Options for {@link CgroupLeaf}. */
export interface CgroupLeafOptions {
  fs?: CgroupFs;
  /** Allow a parent outside `/sys/fs/cgroup` (tests only) */
  allowAnyRoot?: boolean;
  sleep?: (ms: number) => Promise<void>;
}

function trimTrailingSlashes(p: string): string {
  let end = p.length;
  while (end > 0 && p.charCodeAt(end - 1) === 0x2f) end--;
  return p.slice(0, end);
}

/** Validate a cgroup parent directory. */
export function checkCgroupParent(parent: string, allowAnyRoot = false): string {
  if (typeof parent !== 'string' || !parent.startsWith('/') || parent.length > 4096 || /[\0\r\n\\]/.test(parent)) throw new TypeError('cgroup parent must be an absolute POSIX path');
  const norm = trimTrailingSlashes(posix.normalize(parent)) || '/';
  if (norm !== trimTrailingSlashes(parent)) throw new TypeError('cgroup parent must be normalised (no "." or ".." segments)');
  if (!allowAnyRoot && norm !== CGROUP_ROOT && !norm.startsWith(`${CGROUP_ROOT}/`)) throw new TypeError(`cgroup parent must be under ${CGROUP_ROOT}`);
  return norm;
}

const defaultSleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

function eventsField(text: string, key: string): string | undefined {
  for (const line of text.split('\n')) {
    const [k, v] = line.trim().split(/\s+/);
    if (k === key) return v;
  }
  return undefined;
}

/** A cgroup v2 leaf that holds one run's processes. */
export class CgroupLeaf {
  readonly path: string;
  private readonly fs: CgroupFs;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(parent: string, readonly name: string, options: CgroupLeafOptions = {}) {
    const root = checkCgroupParent(parent, options.allowAnyRoot === true);
    if (typeof name !== 'string' || !CGROUP_NAME.test(name) || name === '.' || name === '..') throw new TypeError('cgroup name must match [A-Za-z0-9][A-Za-z0-9_.-]{0,127}');
    this.path = posix.join(root, name);
    this.fs = options.fs ?? nodeCgroupFs;
    this.sleep = options.sleep ?? defaultSleep;
  }

  private file(f: string): string {
    return posix.join(this.path, f);
  }

  /** Create the leaf; refuses a threaded cgroup (it cannot be frozen or killed as one unit). */
  create(): void {
    if (!this.fs.exists(this.path)) this.fs.mkdir(this.path);
    const type = this.fs.exists(this.file('cgroup.type')) ? this.fs.readFile(this.file('cgroup.type')).trim() : 'domain';
    if (type !== 'domain') throw new Error(`cgroup ${this.path} is "${type}", not a domain cgroup`);
  }

  /** Move a process into the leaf. */
  addProcess(pid: number): void {
    if (!Number.isInteger(pid) || pid < 2) throw new TypeError('cgroup: invalid pid');
    this.fs.writeFile(this.file('cgroup.procs'), String(pid));
  }

  /** Freeze every task; resolves `true` once `cgroup.events` reports `frozen 1`. */
  async freeze(timeoutMs = 5000, pollMs = 50): Promise<boolean> {
    this.fs.writeFile(this.file('cgroup.freeze'), '1');
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      if (eventsField(this.fs.readFile(this.file('cgroup.events')), 'frozen') === '1') return true;
      if (Date.now() >= deadline) return false;
      await this.sleep(pollMs);
    }
  }

  /** Unfreeze. */
  thaw(): void {
    this.fs.writeFile(this.file('cgroup.freeze'), '0');
  }

  /** SIGKILL every task in the leaf and its descendants (`cgroup.kill`, Linux 5.14+). */
  kill(): void {
    if (!this.fs.exists(this.file('cgroup.kill'))) throw new Error('cgroup.kill is unavailable (Linux 5.14+ required)');
    this.fs.writeFile(this.file('cgroup.kill'), '1');
  }

  /** Whether any task remains. A leaf that no longer exists is empty. */
  populated(): boolean {
    if (!this.fs.exists(this.path)) return false;
    return eventsField(this.fs.readFile(this.file('cgroup.events')), 'populated') !== '0';
  }

  /** Process ids in the leaf. */
  pids(): number[] {
    if (!this.fs.exists(this.path)) return [];
    return this.fs.readFile(this.file('cgroup.procs')).split('\n').map((s) => Number(s.trim())).filter((n) => Number.isInteger(n) && n > 0);
  }

  /** Remove the (empty) leaf. */
  remove(): void {
    if (this.fs.exists(this.path)) this.fs.rmdir(this.path);
  }
}

/** List child leaves of a cgroup directory whose names match `prefix`. */
export function listCgroupLeaves(parent: string, prefix: string, options: CgroupLeafOptions = {}): CgroupLeaf[] {
  const root = checkCgroupParent(parent, options.allowAnyRoot === true);
  const f = options.fs ?? nodeCgroupFs;
  return f.list(root).filter((n) => n.startsWith(prefix) && CGROUP_NAME.test(n)).map((n) => new CgroupLeaf(root, n, options));
}

/** Options for {@link haltCgroup}. */
export interface HaltCgroupOptions {
  /** Cut network and credentials while frozen (relay close, egress block, eBPF cutoff) */
  sever?: () => void | Promise<void>;
  /** Capture evidence; only runs when the freeze was confirmed */
  forensics?: (leaf: CgroupLeaf) => void | Promise<void>;
  freezeTimeoutMs?: number;
  killTimeoutMs?: number;
  pollMs?: number;
  /** Contents of `/proc/<pid>/stat` (default reads procfs) */
  procStat?: (pid: number) => string | undefined;
  onAlert?: (message: string) => void;
  sleep?: (ms: number) => Promise<void>;
}

/** Outcome of {@link haltCgroup}. */
export interface HaltCgroupResult {
  /** No task remains */
  ok: boolean;
  frozen: boolean;
  severed: boolean;
  forensics: boolean;
  killed: boolean;
  /** Tasks in uninterruptible sleep survived the kill; keep the run halted and get a person */
  latched: boolean;
  stuck: number[];
  errors: string[];
}

function readProcStat(pid: number): string | undefined {
  try {
    return fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
  } catch {
    return undefined;
  }
}

/** Process state letter from `/proc/<pid>/stat` (the field after the command name). */
export function procState(stat: string | undefined): string | undefined {
  if (typeof stat !== 'string') return undefined;
  const end = stat.lastIndexOf(')');
  if (end < 0) return undefined;
  return stat.slice(end + 1).trim().split(/\s+/)[0];
}

/** Freeze → sever → forensics → kill → wait. Never throws; read the result. */
export async function haltCgroup(leaf: CgroupLeaf, options: HaltCgroupOptions = {}): Promise<HaltCgroupResult> {
  const sleep = options.sleep ?? defaultSleep;
  const pollMs = options.pollMs ?? 50;
  const errors: string[] = [];
  const msg = (err: unknown): string => (err instanceof Error ? err.message : String(err));
  const r: HaltCgroupResult = { ok: false, frozen: false, severed: false, forensics: false, killed: false, latched: false, stuck: [], errors };
  try {
    r.frozen = await leaf.freeze(options.freezeTimeoutMs ?? 5000, pollMs);
    if (!r.frozen) errors.push('freeze not confirmed');
  } catch (err) {
    errors.push(`freeze: ${msg(err)}`);
  }
  if (options.sever) {
    try { await options.sever(); r.severed = true; } catch (err) { errors.push(`sever: ${msg(err)}`); }
  }
  if (options.forensics && r.frozen) {
    try { await options.forensics(leaf); r.forensics = true; } catch (err) { errors.push(`forensics: ${msg(err)}`); }
  }
  try {
    leaf.kill();
    r.killed = true;
  } catch (err) {
    errors.push(`kill: ${msg(err)}`);
  }
  const deadline = Date.now() + (options.killTimeoutMs ?? 10_000);
  for (;;) {
    let populated: boolean;
    try { populated = leaf.populated(); } catch (err) { errors.push(`populated: ${msg(err)}`); break; }
    if (!populated) { r.ok = true; break; }
    if (Date.now() >= deadline) break;
    await sleep(pollMs);
  }
  if (!r.ok) {
    const stat = options.procStat ?? readProcStat;
    let pids: number[] = [];
    try { pids = leaf.pids(); } catch { /* reported as populated */ }
    r.stuck = pids.filter((p) => procState(stat(p)) === 'D');
    r.latched = true;
    const detail = r.stuck.length > 0 ? `${r.stuck.length} task(s) in uninterruptible sleep (${r.stuck.slice(0, 8).join(', ')})` : `${pids.length} task(s) remain`;
    try { options.onAlert?.(`cgroup ${leaf.path} not empty after kill: ${detail}`); } catch { /* alert sink failures do not change the result */ }
  }
  return r;
}

/**
 * `freeze`/`thaw` hooks for `QuarantineOptions`. `freeze` mode pauses the
 * agent's cgroup (thaw on release); `halt` mode runs {@link haltCgroup} and
 * fails the quarantine step unless the leaf is empty.
 */
export function cgroupQuarantineHooks(
  resolveLeaf: (target: QuarantineTarget) => CgroupLeaf | undefined,
  options: { mode?: 'freeze' | 'halt'; halt?: HaltCgroupOptions } = {},
): { freeze: (target: QuarantineTarget) => Promise<void>; thaw: (record: QuarantineRecord) => void } {
  const mode = options.mode ?? 'freeze';
  if (mode !== 'freeze' && mode !== 'halt') throw new TypeError('cgroupQuarantineHooks: mode must be freeze or halt');
  return {
    freeze: async (target) => {
      const leaf = resolveLeaf(target);
      if (!leaf) throw new Error(`no cgroup for agent ${target.agentId}`);
      if (mode === 'freeze') {
        if (!(await leaf.freeze(options.halt?.freezeTimeoutMs ?? 5000, options.halt?.pollMs ?? 50))) throw new Error(`cgroup ${leaf.path} did not freeze`);
        return;
      }
      const res = await haltCgroup(leaf, options.halt);
      if (!res.ok) throw new Error(`cgroup ${leaf.path} halt incomplete: ${res.errors.join('; ') || 'tasks remain'}`);
    },
    thaw: (record) => {
      if (mode !== 'freeze') return;
      resolveLeaf(record)?.thaw();
    },
  };
}
