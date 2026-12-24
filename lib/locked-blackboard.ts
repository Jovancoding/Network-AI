/**
 * LockedBlackboard - Atomic Commitment Layer for Multi-Agent Coordination
 * 
 * This module provides file-system mutex locks to ensure atomic writes to the
 * swarm-blackboard.md, preventing split-brain scenarios when multiple agents
 * attempt concurrent updates.
 * 
 * FEATURES:
 * - File-system mutexes (cross-platform)
 * - Atomic propose → validate → commit workflow
 * - Deadlock prevention with lock timeouts
 * - Split-brain detection and recovery
 * 
 * @module LockedBlackboard
 * @version 1.0.0
 * @license MIT
 */

import {
  readFileSync,
  writeFileSync,
  appendFileSync,
  existsSync,
  mkdirSync,
  unlinkSync,
  renameSync,
  openSync,
  closeSync,
  writeSync,
  readdirSync,
  fsyncSync,
  statfsSync
} from 'fs';
import { join, dirname, resolve } from 'path';
import { randomUUID, createHash } from 'crypto';
import { Logger } from './logger';
import { LockAcquisitionError } from './errors';
import { frozenPlainCopy, packedFields, packFrozen, packValue, unpackEntry, validTypes, type PackedValue, type ValueTypes } from './plain-data';
import type { SecureAuditLogger } from '../security';
import { asiViolation, getAsiConfig, isAsiActive, isAsiEnforcing, trustRank } from './asi/config';
import type { BlackboardValidator, ReceiptSigner } from './asi/receipts';
import type { AsiStrictConfig, TrustResolver, ValidationReceipt } from './asi/types';
import type { GuardedCheck, LeaseCheck } from './perpetual/types';
import { GuardedPathError } from './perpetual/guarded-paths';
import { assertActionAllowed, type ActionGovernor } from './defence/blast-radius';

const log = Logger.create('LockedBlackboard');

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

/** Conflict resolution strategy for concurrent writes to the same key. */
export type ConflictResolutionStrategy = 'first-commit-wins' | 'priority-wins';

/** Agent priority level (0=low, 1=normal, 2=high, 3=critical). */
export type AgentPriority = 0 | 1 | 2 | 3;

/** Configuration options for LockedBlackboard. */
export interface LockedBlackboardOptions {
  /** How to resolve conflicts when multiple agents write to the same key.
   *  - `'first-commit-wins'` (default): The first validated+committed change wins; later ones are aborted.
   *  - `'priority-wins'`: Higher-priority changes preempt lower-priority pending/committed writes on the same key.
   *    Equal-priority conflicts resolve in favor of the most recent proposal by arrival order (last-writer-wins).
   */
  conflictResolution?: ConflictResolutionStrategy;
  /** Minimum milliseconds between consecutive write/commit operations (0 = no throttle) */
  throttleMs?: number;
  /**
   * Environment name (e.g. `'dev'`, `'prod'`).  When set, all data is scoped
   * to `<basePath>/<env>/` keeping environments completely isolated.
   * Falls back to the `NETWORK_AI_ENV` environment variable when not provided.
   * The value is captured once at construction time — runtime changes to
   * `NETWORK_AI_ENV` after the instance is created have no effect.
   *
   * **Read isolation:** The mutex protects the `commit` step only.
   * Between `propose()` and `validate()`, other agents can read stale data.
   * For read-then-write safety, use `propose()` optimistically and handle
   * `CONFLICT` rejections from `validateChange()` by re-reading and re-proposing.
   */
  env?: string;
  /**
   * When `true` (or when `NETWORK_AI_MINIMAL=1` env var is set), skip WAL
   * replay on startup and disable TTL sweep.  Useful for CI and test
   * environments where fast startup is more important than crash recovery.
   */
  disableWal?: boolean;
  /**
   * `'fsync'` (default): the WAL record and the new blackboard file are
   * flushed to stable storage (file, then its directory) before a commit
   * returns, so an acknowledged commit survives power loss. `'none'` leaves
   * flushing to the OS: faster, but the last commits can be lost on a crash.
   * `NETWORK_AI_MINIMAL=1` or `NETWORK_AI_FSYNC=0` select `'none'`.
   * Refused under `ASI_STRICT_MODE=enforce`, however it was selected.
   */
  durability?: 'fsync' | 'none';
  /**
   * What to do when the data directory is on a network filesystem (NFS,
   * SMB/CIFS, AFS, Coda), where the exclusive-create lock file is not
   * reliable across hosts: `'warn'` logs once, `'refuse'` throws. Default:
   * `'warn'`, or `'refuse'` under `ASI_STRICT_MODE=enforce`.
   */
  networkFilesystem?: 'warn' | 'refuse';
  /**
   * ASI strict mode: changes proposed by agents at or below
   * `config.requireReceiptAtOrBelow` commit only with a signed receipt from a
   * designated auditor. Inert unless strict mode is on.
   */
  asi?: LockedBlackboardAsiOptions;
  /** Perpetual runtime: propose/commit need a valid lease with the `blackboard_write` tool. */
  lease?: LeaseCheck;
  /** Perpetual runtime: writes to governance keys need an operator-signed approval (`GuardedPaths`). */
  guarded?: GuardedCheck;
  /**
   * Adversarial assurance (Phase 7.1): every commit needs a receipt from a
   * trusted `AssuranceGate` (e.g. `new AssuranceVerifier([gate.publicKey])`);
   * direct `write()` / `delete()` are refused.
   */
  assurance?: AssuranceCommitCheck;
  /**
   * Authenticates agents (required with `assurance`): proposals must come
   * through {@link LockedBlackboard.proposeAs} with a credential, so the
   * proposer identity the veto chain, reviewer exclusion, trust ledger, and
   * plans rely on cannot be a free-text claim.
   */
  identity?: AgentAuthenticator;
  /**
   * Blast-radius governor (`BlastRadiusGovernor`, roadmap 13.1): asked on every
   * propose and direct write with the key as resource; a refusal throws `ActionRefusedError`.
   */
  governor?: ActionGovernor;
  /**
   * Records who read what (`LineageTracker`): use {@link LockedBlackboard.readAs}
   * for agents. A commit or write based on tainted material is refused; what
   * counts for a proposal is what its author had read when it was made. With
   * `identity`, proposals must come through {@link LockedBlackboard.proposeAs}.
   * `write()` takes any name, so keep it away from agents.
   */
  lineage?: BlackboardLineage;
}

/** Records reads and writes, and knows what may not be built upon (structurally `LineageTracker`). */
export interface BlackboardLineage {
  readEntry(agentId: string, entry: BlackboardEntry): unknown;
  /** What a proposal made now is based on */
  basisOf(agentId: string): string;
  wroteEntry(agentId: string, entry: BlackboardEntry, basis?: string): unknown;
  /** Why the agent may not commit something with this basis (default: what it knows now), or `null` */
  commitProblem(agentId: string, basis?: string): string | null;
}

/** Thrown by a direct write of an agent that has read tainted material. */
export class TaintedWriteError extends Error {
  constructor(readonly reason: string) {
    super(`Write refused: ${reason}`);
    this.name = 'TaintedWriteError';
  }
}

/** Linux `statfs` magic numbers of filesystems where `O_EXCL` lock files are not reliable across hosts. */
const NETWORK_FS_MAGIC: ReadonlyMap<number, string> = new Map([
  [0x6969, 'nfs'],
  [0x517b, 'smb'],
  [0xfe534d42, 'smb2'],
  [0xff534d42, 'cifs'],
  [0x5346414f, 'afs'],
  [0x73757245, 'coda'],
]);

/**
 * Name of the network filesystem holding `path` (`'nfs'`, `'smb'`, ...), or
 * `null` when it is local or cannot be told. Detects UNC paths on Windows and
 * `statfs` filesystem types on Linux; mapped Windows drives and macOS mounts
 * are not detected.
 */
export function detectNetworkFilesystem(path: string): string | null {
  const abs = resolve(path);
  if (process.platform === 'win32') {
    return /^\\\\\?\\UNC\\/i.test(abs) || /^\\\\(?![?.]\\)/.test(abs) ? 'smb' : null;
  }
  if (process.platform !== 'linux') return null;
  try {
    return NETWORK_FS_MAGIC.get(Number(statfsSync(abs).type) >>> 0) ?? null;
  } catch {
    return null;
  }
}

/** Flush a directory entry change (create/rename) to disk. Windows has no directory fsync; NTFS journals metadata. */
function fsyncDirectory(dir: string): void {
  if (process.platform === 'win32') return;
  let fd: number | undefined;
  try {
    // Read-only: never creates. The mode only satisfies static analysis.
    fd = openSync(dir, 'r', 0o600);
    fsyncSync(fd);
  } catch {
    // Some filesystems refuse fsync on a directory; the file itself was flushed.
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** Verifies an agent credential and returns the authenticated agent id, or `null`. */
export interface AgentAuthenticator {
  authenticate(credential: unknown): string | null;
}

/** Verifies assurance receipts at commit (structurally `AssuranceVerifier`). */
export interface AssuranceCommitCheck {
  check(receipt: unknown, change: PendingChange, validatedBy?: string): string | null;
}

/** Reviews a pending change (structurally `AssuranceGate`). */
export interface AssuranceReviewer {
  review(change: PendingChange): Promise<{ allowed: boolean; reviewer: string; receipt?: unknown; results: readonly { name: string; allow: boolean; reason?: string }[] }>;
}

/** Thrown by `write()` / `delete()` while assurance is on: they would bypass the veto chain. */
export class AssuranceRequiredError extends Error {
  constructor(op: string) {
    super(`${op} bypasses the assurance veto chain; use propose() -> validateWithAssurance() -> commit(changeId, undefined, receipt)`);
    this.name = 'AssuranceRequiredError';
  }
}

/** ASI strict-mode options for {@link LockedBlackboard}. */
export interface LockedBlackboardAsiOptions {
  /** Maps the proposing agent to its trust tier */
  trustOf: TrustResolver;
  /** Verifies auditor receipts */
  receipts: ReceiptSigner;
  /** Explicit config (default: the process-wide `ASI_STRICT_MODE` config) */
  config?: AsiStrictConfig;
}

export interface BlackboardEntry {
  key: string;
  value: unknown;
  /** Internal: how `Map`, `Set`, and `Date` parts of `value` are stored. Not present on what `read()` returns. */
  value_types?: ValueTypes;
  source_agent: string;
  timestamp: string;
  ttl: number | null;
  version: number;
}

export interface PendingChange {
  change_id: string;
  key: string;
  value: unknown;
  /** Set when `value` held a `Map`, `Set`, or `Date`: `value` is then plain JSON, and this lists which parts were what */
  value_types?: ValueTypes;
  source_agent: string;
  proposed_at: string;
  ttl: number | null;
  status: 'pending' | 'validated' | 'committed' | 'aborted';
  previous_hash: string | null;
  /** Agent priority (0=low, 1=normal, 2=high, 3=critical). Defaults to 0. */
  priority: AgentPriority;
  validation?: {
    validated_at: string;
    validated_by: string;
  };
  /** What the author had read when it proposed this (`lineage` option) */
  lineage_basis?: string;
  /** Set when this change was preempted by a higher-priority change. */
  preempted_by?: string;
}

export interface LockInfo {
  locked: boolean;
  holder?: string;
  acquired_at?: string;
  timeout_at?: string;
}

export interface CommitResult {
  success: boolean;
  change_id: string;
  message: string;
  entry?: BlackboardEntry;
}

/**
 * Metadata about a blackboard entry — returned by {@link LockedBlackboard.readMetadata}.
 * Deliberately excludes the raw `value` so callers can inspect entry shape
 * without paying the cost of deserializing (or accidentally leaking) large values.
 */
export interface BlackboardEntryMetadata {
  /** Blackboard key. */
  key: string;
  /** JavaScript `typeof` of the stored value. */
  type: string;
  /** Approximate serialised byte size of the value. */
  sizeBytes: number;
  /** Monotonically increasing write counter for this key. */
  version: number;
  /** ISO-8601 timestamp of the last write. */
  timestamp: string;
  /** TTL in milliseconds, or `null` for no expiry. */
  ttl: number | null;
}

/** @internal Write-Ahead Log record for crash recovery. */
interface WALRecord {
  op: 'write' | 'delete' | 'checkpoint';
  opId: string;
  key?: string;
  entry?: BlackboardEntry;
  ts: string;
}

// ============================================================================
// CONFIGURATION
// ============================================================================

const CONFIG = {
  lockTimeoutMs: 10000,        // 10 second lock timeout
  lockRetryBaseMs: 50,         // Initial backoff interval
  lockRetryMaxMs: 1000,        // Max backoff interval
  staleLockThresholdMs: 30000, // Consider lock stale after 30s
  maxPendingChanges: 100,      // Prevent memory bloat
};

// ============================================================================
// FILE LOCK IMPLEMENTATION
// ============================================================================

/**
 * Cross-platform file lock using lock files.
 * Works on Windows, Linux, and macOS.
 */
export class FileLock {
  private lockPath: string;
  private lockHolder: string | null = null;
  private lockFd: number | null = null;

  constructor(lockPath: string) {
    this.lockPath = lockPath;
    this.ensureDir();
  }

  private ensureDir(): void {
    const dir = dirname(this.lockPath);
    // recursive: true is idempotent — no existsSync check needed
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }

  /**
   * Attempt to acquire the lock with timeout.
   * @param holderId Unique identifier for the lock holder
   * @param timeoutMs Maximum time to wait for lock (default: CONFIG.lockTimeoutMs)
   * @returns true if lock acquired, false if timeout
   */
  acquire(holderId: string, timeoutMs: number = CONFIG.lockTimeoutMs): boolean {
    const startTime = Date.now();
    let retryMs = CONFIG.lockRetryBaseMs;

    while (Date.now() - startTime < timeoutMs) {
      // Check for stale lock — read directly to avoid existsSync+readFileSync TOCTOU
      try {
        const lockData = JSON.parse(readFileSync(this.lockPath, 'utf-8'));
        const lockAge = Date.now() - new Date(lockData.acquired_at).getTime();
        
        // If lock is stale, use compare-and-delete to avoid racing another waiter
        // that may have already cleaned up this stale lock and created a fresh one.
        if (lockAge > CONFIG.staleLockThresholdMs) {
          log.warn('Stale lock detected, force releasing', { lockAgeMs: lockAge });
          this.forceReleaseStale(lockData.acquired_at, lockData.pid);
        } else {
          // Lock is held by someone else, wait and retry with backoff
          this.sleep(retryMs);
          retryMs = Math.min(retryMs * 2, CONFIG.lockRetryMaxMs);
          continue;
        }
      } catch (e: any) {
        if (e.code !== 'ENOENT') {
          // Corrupted lock file (cannot parse) — unconditional remove is safe here
          // because no valid holder can read their own identity back from corrupted JSON.
          this.forceRelease();
        }
        // ENOENT: no lock file yet, fall through to create
      }

      // Try to create lock file atomically
      try {
        // Use exclusive flag to prevent race conditions
        this.lockFd = openSync(this.lockPath, 'wx', 0o600);
        
        const lockData = {
          holder: holderId,
          acquired_at: new Date().toISOString(),
          timeout_at: new Date(Date.now() + CONFIG.lockTimeoutMs).toISOString(),
          pid: process.pid
        };
        
        // Write via fd to avoid TOCTOU — no second path-based open
        writeSync(this.lockFd, JSON.stringify(lockData, null, 2));
        this.lockHolder = holderId;
        
        return true;
      } catch (error: any) {
        if (error.code === 'EEXIST') {
          // Lock file already exists, retry with backoff
          this.sleep(retryMs);
          retryMs = Math.min(retryMs * 2, CONFIG.lockRetryMaxMs);
          continue;
        }
        throw error;
      }
    }

    return false; // Timeout
  }

  /**
   * Release the lock if we hold it.
   * Verifies ownership before unlinking to prevent deleting a lock acquired by
   * another process after ours was force-released as stale.
   */
  release(): boolean {
    if (!this.lockHolder) {
      return false;
    }

    try {
      if (this.lockFd !== null) {
        closeSync(this.lockFd);
        this.lockFd = null;
      }

      // Verify we still own the lock before deleting it.
      // If another process force-released our stale lock and created its own,
      // we must not delete theirs.
      try {
        const current = JSON.parse(readFileSync(this.lockPath, 'utf-8'));
        if (current.holder === this.lockHolder && current.pid === process.pid) {
          unlinkSync(this.lockPath);
        } else {
          log.warn('Release skipped: lock is owned by another holder', {
            expected: this.lockHolder, found: current.holder, foundPid: current.pid
          });
        }
      } catch (e: any) {
        if (e.code !== 'ENOENT') {
          // File exists but unreadable — attempt removal as a best-effort
          try { unlinkSync(this.lockPath); } catch { /* ignore */ }
        }
        // ENOENT: already removed (race with another force-release) — that's fine
      }

      this.lockHolder = null;
      return true;
    } catch (error) {
      log.error('Failed to release lock', { error: error instanceof Error ? error.message : String(error) });
      return false;
    }
  }

  /**
   * Force release a stale lock (use with caution).
   * Unconditional — only safe for corrupted lock files.
   */
  forceRelease(): void {
    try {
      if (existsSync(this.lockPath)) {
        unlinkSync(this.lockPath);
      }
    } catch {
      // Ignore errors during force release
    }
    this.lockHolder = null;
    this.lockFd = null;
  }

  /**
   * Compare-and-delete a stale lock: only unlinks if the file still has the
   * exact same identity (acquired_at + pid) we observed when we decided it
   * was stale.  Prevents deleting a valid lock that was freshly created by
   * another waiter that beat us to the cleanup.
   */
  private forceReleaseStale(expectedAcquiredAt: string, expectedPid: number): void {
    try {
      const current = JSON.parse(readFileSync(this.lockPath, 'utf-8'));
      if (current.acquired_at === expectedAcquiredAt && current.pid === expectedPid) {
        unlinkSync(this.lockPath);
      }
      // Identity changed — another process already cleaned up and acquired; leave it alone.
    } catch {
      // ENOENT or parse error — file is gone or corrupt; nothing to do.
    }
    this.lockHolder = null;
    this.lockFd = null;
  }

  /**
   * Check current lock status.
   */
  getStatus(): LockInfo {
    if (!existsSync(this.lockPath)) {
      return { locked: false };
    }

    try {
      const lockData = JSON.parse(readFileSync(this.lockPath, 'utf-8'));
      return {
        locked: true,
        holder: lockData.holder,
        acquired_at: lockData.acquired_at,
        timeout_at: lockData.timeout_at
      };
    } catch {
      return { locked: false };
    }
  }

  /**
   * Check if we hold the lock.
   */
  isHeldByMe(): boolean {
    return this.lockHolder !== null;
  }

  private sleep(ms: number): void {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      // Busy wait (Node.js doesn't have sync sleep)
    }
  }
}

// ============================================================================
// LOCKED BLACKBOARD IMPLEMENTATION
// ============================================================================

/**
 * LockedBlackboard - Thread-safe blackboard with atomic commits and audit trail.
 * 
 * Every mutating operation (write, delete, commit) records an audit entry
 * capturing the lock holder, operation duration, and change details when
 * an optional {@link SecureAuditLogger} is provided.
 * 
 * Usage:
 * ```typescript
 * const blackboard = new LockedBlackboard('./');
 * 
 * // Atomic write workflow
 * const changeId = blackboard.propose('task:123', { status: 'done' }, 'agent-1');
 * const isValid = blackboard.validate(changeId, 'orchestrator');
 * if (isValid) {
 *   blackboard.commit(changeId);
 * } else {
 *   blackboard.abort(changeId);
 * }
 * ```
 */
export class LockedBlackboard {
  private basePath: string;
  private blackboardPath: string;
  private lockPath: string;
  private pendingDir: string;
  private lock: FileLock;
  private cache: Map<string, BlackboardEntry> = new Map();
  private pendingChanges: Map<string, PendingChange> = new Map();
  private auditLogger?: SecureAuditLogger;
  private conflictResolution: ConflictResolutionStrategy;
  private paused = false;
  private throttleMs = 0;
  private lastWriteTime = 0;
  private walPath: string = '';
  private walOpCounter = 0;
  private sweepTimer: ReturnType<typeof setInterval> | null = null;
  private disableWal = false;
  private durable = true;
  private networkFilesystem: 'warn' | 'refuse';
  private walDirSynced = false;
  private asi: (LockedBlackboardAsiOptions & { config: AsiStrictConfig }) | undefined;
  private lease: LeaseCheck | undefined;
  private guarded: GuardedCheck | undefined;
  private assurance: AssuranceCommitCheck | undefined;
  private identity: AgentAuthenticator | undefined;
  private governor: ActionGovernor | undefined;
  private lineage: BlackboardLineage | undefined;

  constructor(basePath: string = '.', auditLoggerOrOptions?: SecureAuditLogger | LockedBlackboardOptions, options?: LockedBlackboardOptions) {
    // Resolve to an absolute path to prevent insecure relative/temp-dir path propagation
    const resolvedBase = resolve(basePath);
    this.basePath = resolvedBase;

    // Support both signatures:
    //   new LockedBlackboard(path, auditLogger, options)
    //   new LockedBlackboard(path, options)
    let env: string | undefined;
    let asi: LockedBlackboardAsiOptions | undefined;
    let networkFilesystem: 'warn' | 'refuse' | undefined;
    if (auditLoggerOrOptions && typeof auditLoggerOrOptions === 'object' && ('conflictResolution' in auditLoggerOrOptions || 'throttleMs' in auditLoggerOrOptions || 'env' in auditLoggerOrOptions || 'disableWal' in auditLoggerOrOptions || 'asi' in auditLoggerOrOptions || 'lease' in auditLoggerOrOptions || 'guarded' in auditLoggerOrOptions || 'assurance' in auditLoggerOrOptions || 'identity' in auditLoggerOrOptions || 'durability' in auditLoggerOrOptions || 'networkFilesystem' in auditLoggerOrOptions || 'governor' in auditLoggerOrOptions || 'lineage' in auditLoggerOrOptions)) {
      const opts = auditLoggerOrOptions as LockedBlackboardOptions;
      this.conflictResolution = opts.conflictResolution ?? 'first-commit-wins';
      this.throttleMs = opts.throttleMs ?? 0;
      env = opts.env;
      this.disableWal = opts.disableWal ?? false;
      this.durable = (opts.durability ?? 'fsync') === 'fsync';
      networkFilesystem = opts.networkFilesystem;
      asi = opts.asi;
      this.lease = opts.lease;
      this.guarded = opts.guarded;
      this.assurance = opts.assurance;
      this.identity = opts.identity;
      this.governor = opts.governor;
      this.lineage = opts.lineage;
    } else {
      this.auditLogger = auditLoggerOrOptions as SecureAuditLogger | undefined;
      this.conflictResolution = options?.conflictResolution ?? 'first-commit-wins';
      this.throttleMs = options?.throttleMs ?? 0;
      env = options?.env;
      this.disableWal = options?.disableWal ?? false;
      this.durable = (options?.durability ?? 'fsync') === 'fsync';
      networkFilesystem = options?.networkFilesystem;
      asi = options?.asi;
      this.lease = options?.lease;
      this.guarded = options?.guarded;
      this.assurance = options?.assurance;
      this.identity = options?.identity;
      this.governor = options?.governor;
      this.lineage = options?.lineage;
    }
    if (this.assurance !== undefined && typeof this.assurance?.check !== 'function') {
      throw new TypeError('LockedBlackboard: assurance must have a check(receipt, change) method');
    }
    if (this.assurance !== undefined && typeof this.identity?.authenticate !== 'function') {
      throw new TypeError('LockedBlackboard: assurance requires an identity authenticator (e.g. AgentIdentityIssuer)');
    }
    if (asi) {
      if (typeof asi.trustOf !== 'function' || !asi.receipts) {
        throw new TypeError('LockedBlackboard: asi.trustOf and asi.receipts are required');
      }
      this.asi = { ...asi, config: asi.config ?? getAsiConfig() };
    }

    // Respect NETWORK_AI_MINIMAL env var for CI/test fast startup
    if (process.env['NETWORK_AI_MINIMAL'] === '1') {
      this.disableWal = true;
      this.durable = false;
    }
    if (process.env['NETWORK_AI_FSYNC'] === '0') this.durable = false;
    const enforcing = isAsiEnforcing(this.asi?.config ?? getAsiConfig());
    if (enforcing && !this.durable) {
      throw new Error("LockedBlackboard: durability 'none' (also set by NETWORK_AI_MINIMAL=1 or NETWORK_AI_FSYNC=0) is refused under ASI_STRICT_MODE=enforce");
    }
    this.networkFilesystem = networkFilesystem ?? (enforcing ? 'refuse' : 'warn');
    if (this.networkFilesystem !== 'warn' && this.networkFilesystem !== 'refuse') {
      throw new TypeError("LockedBlackboard: networkFilesystem must be 'warn' or 'refuse'");
    }

    // Fall back to NETWORK_AI_ENV environment variable when env not supplied
    const activeEnv = env ?? process.env['NETWORK_AI_ENV'] ?? '';

    // Validate env name to prevent path traversal (CWE-22)
    if (activeEnv && !/^[a-zA-Z0-9_-]+$/.test(activeEnv)) {
      throw new Error(`Invalid environment name '${activeEnv}': only alphanumeric, dash, and underscore are allowed`);
    }

    if (activeEnv) {
      // Scope all data to <basePath>/<env>/ for full environment isolation
      const envBase = join(resolvedBase, activeEnv);
      this.blackboardPath = join(envBase, 'swarm-blackboard.md');
      this.lockPath = join(envBase, '.blackboard.lock');
      this.pendingDir = join(envBase, 'pending_changes');
      this.walPath = join(envBase, '.wal.jsonl');
    } else {
      // Legacy paths — backward compatible with existing deployments
      this.blackboardPath = join(resolvedBase, 'swarm-blackboard.md');
      this.lockPath = join(resolvedBase, 'data', '.blackboard.lock');
      this.pendingDir = join(resolvedBase, 'data', 'pending_changes');
      this.walPath = join(resolvedBase, 'data', '.wal.jsonl');
    }

    this.lock = new FileLock(this.lockPath);
    this.initialize();
  }

  private initialize(): void {
    // Ensure directories exist
    if (!existsSync(dirname(this.blackboardPath))) {
      mkdirSync(dirname(this.blackboardPath), { recursive: true, mode: 0o700 });
    }
    if (!existsSync(this.pendingDir)) {
      mkdirSync(this.pendingDir, { recursive: true, mode: 0o700 });
    }
    const networkFs = detectNetworkFilesystem(dirname(this.lockPath));
    if (networkFs) {
      const msg = `LockedBlackboard: ${dirname(this.lockPath)} is on a network filesystem (${networkFs}); the lock file does not give mutual exclusion across hosts`;
      if (this.networkFilesystem === 'refuse') throw new Error(`${msg}. Use a local directory or a shared backend (e.g. Redis).`);
      log.warn(`${msg}. Run a single writer host or use a shared backend.`);
    }

    // Initialize blackboard file if needed
    if (!existsSync(this.blackboardPath)) {
      this.writeInitialBlackboard();
    }

    // Load existing data
    this.loadFromDisk();
    if (!this.disableWal) {
      this.replayWAL();
    } else if (process.env['NETWORK_AI_MINIMAL'] !== '1') {
      // WAL was explicitly disabled via constructor option outside of the
      // recognised CI/test fast-startup path.  Warn so operators who
      // accidentally carry NETWORK_AI_MINIMAL=1 into production notice.
      log.warn('WAL is disabled: crash recovery is not active. Set disableWal:false or unset NETWORK_AI_MINIMAL to re-enable.');
    }
    this.loadPendingChanges();
  }

  private writeInitialBlackboard(): void {
    const content = `# Swarm Blackboard
Last Updated: ${new Date().toISOString()}
Content Hash: ${this.computeHash('')}

## Active Tasks
| TaskID | Agent | Status | Started | Description |
|--------|-------|--------|---------|-------------|

## Knowledge Cache
<!-- Cached results from agent operations -->

## Coordination Signals
<!-- Agent availability status -->

## Execution History
<!-- Chronological log of completed tasks -->
`;
    this.replaceBlackboardFile(content);
  }

  /**
   * Replace the blackboard file atomically: temp file, flushed when durable,
   * renamed over the old file, then the directory flushed so the rename itself
   * survives a crash. A crash at any point leaves the old or the new file whole.
   */
  private replaceBlackboardFile(content: string): void {
    const tmpPath = `${this.blackboardPath}.tmp`;
    const fd = openSync(tmpPath, 'w', 0o600);
    try {
      writeFileSync(fd, content, 'utf-8');
      if (this.durable) fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tmpPath, this.blackboardPath);
    if (this.durable) fsyncDirectory(dirname(this.blackboardPath));
  }

  private computeHash(content: string): string {
    return createHash('sha256').update(content).digest('hex').substring(0, 16);
  }

  private loadFromDisk(): void {
    try {
      const content = readFileSync(this.blackboardPath, 'utf-8').replace(/\r\n/g, '\n');
      const cacheSection = content.match(/## Knowledge Cache\n([\s\S]*?)(?=\n## |$)/);
      
      if (cacheSection) {
        // The Python scripts up to 8.1 wrote entries without the fence.
        const entries = Array.from(cacheSection[1].matchAll(/^### (.+)\n(?:```json\n([\s\S]*?)\n```|(\{(?:(?!\n### )[\s\S])*?\n\})(?=\n|$))/gm));
        for (const entry of entries) {
          const key = entry[1];
          try {
            const data = JSON.parse(entry[2] ?? entry[3]) as BlackboardEntry;
            // An entry under another name than its own is not one this class wrote.
            if (data === null || typeof data !== 'object' || (data.key !== undefined && data.key !== key)) continue;
            this.cache.set(key, this.loaded(data));
          } catch {
            // Skip malformed entries
          }
        }
      }
    } catch (error) {
      log.error('Failed to load from disk', { error: error instanceof Error ? error.message : String(error) });
    }
  }

  /** After the entry is stored nothing may fail the commit any more. */
  private recordLineage(agentId: string, entry: BlackboardEntry, basis?: string): void {
    if (!this.lineage) return;
    try {
      this.lineage.wroteEntry(agentId, entry, basis);
    } catch (err) {
      const error = err instanceof Error ? err.message : String(err);
      log.error('Lineage was not recorded', { key: entry.key, error });
      this.audit('BLACKBOARD_LINEAGE', agentId, 'record', 'failure', { key: entry.key, error });
    }
  }

  /** With assurance on, entries from disk are as unchangeable as committed ones. */
  private loaded(entry: BlackboardEntry): BlackboardEntry {
    return this.assurance ? frozenPlainCopy(entry, 'the entry') : entry;
  }

  /** A line break in a key would start a new line, and so another entry, in the file. */
  private assertKey(key: string): void {
    if (typeof key === 'string' && /[\r\n\u2028\u2029]/.test(key)) throw new TypeError('LockedBlackboard: a key must not contain a line break');
  }

  private loadPendingChanges(): void {
    try {
      if (!existsSync(this.pendingDir)) return;
      
      const files = readdirSync(this.pendingDir);
      for (const file of files) {
        if (!file.endsWith('.json') || file.includes('.committed') || file.includes('.aborted')) {
          continue;
        }
        
        try {
          const content = readFileSync(join(this.pendingDir, file), 'utf-8');
          const change: PendingChange = JSON.parse(content);
          if (change.status === 'pending' || change.status === 'validated') {
            // The status has to stay changeable; the content that is reviewed does not.
            if (this.assurance) {
              change.value = frozenPlainCopy(change.value, 'the change');
              if (change.value_types) change.value_types = frozenPlainCopy(change.value_types, 'the change');
            }
            // Reconcile against WAL-replayed cache: if the key was already
            // committed (by WAL replay or a prior run), the current cache hash
            // will differ from previous_hash.  Such a change will always fail
            // the conflict check in commit() — archive it now rather than
            // leaving a zombie validated entry in pendingChanges.
            if (change.status === 'validated' && this.cache.has(change.key)) {
              const currentEntry = this.cache.get(change.key)!;
              const currentHash = this.computeHash(JSON.stringify(currentEntry));
              if (currentHash !== change.previous_hash) {
                change.status = 'committed';
                this.archivePendingChange(change);
                continue;
              }
            }
            this.pendingChanges.set(change.change_id, change);
          }
        } catch {
          // Skip corrupted files
        }
      }

      // Enforce max pending changes limit
      if (this.pendingChanges.size > CONFIG.maxPendingChanges) {
        log.warn('Too many pending changes, cleaning up old ones', { count: this.pendingChanges.size });
        this.cleanupOldPendingChanges();
      }
    } catch (error) {
      log.error('Failed to load pending changes', { error: error instanceof Error ? error.message : String(error) });
    }
  }

  private cleanupOldPendingChanges(): void {
    // Sort lowest-priority first, then oldest-first within the same priority,
    // so high-priority proposals (e.g., those awaiting approval gates) are
    // never evicted before low-priority ones.
    const sorted = Array.from(this.pendingChanges.entries())
      .sort((a, b) => {
        if (a[1].priority !== b[1].priority) return a[1].priority - b[1].priority;
        return new Date(a[1].proposed_at).getTime() - new Date(b[1].proposed_at).getTime();
      });
    
    // Keep only the newest/highest-priority half
    const toRemove = sorted.slice(0, Math.floor(sorted.length / 2));
    for (const [changeId] of toRemove) {
      this.abort(changeId);
    }
  }

  private persistToDisk(): void {
    const holderId = `writer-${randomUUID().substring(0, 8)}`;
    
    if (!this.lock.acquire(holderId)) {
      throw new LockAcquisitionError('writing to blackboard');
    }

    try {
      const cacheContent = Array.from(this.cache.entries())
        .filter(([, entry]) => !this.isExpired(entry))
        .map(([key, entry]) => `### ${key}\n\`\`\`json\n${JSON.stringify(entry, null, 2)}\n\`\`\``)
        .join('\n\n');

      const content = `# Swarm Blackboard
Last Updated: ${new Date().toISOString()}
Content Hash: ${this.computeHash(cacheContent)}

## Active Tasks
| TaskID | Agent | Status | Started | Description |
|--------|-------|--------|---------|-------------|

## Knowledge Cache
${cacheContent}

## Coordination Signals
<!-- Agent availability status -->

## Execution History
<!-- Chronological log of completed tasks -->
`;
      this.replaceBlackboardFile(content);
    } finally {
      this.lock.release();
    }
  }

  private isExpired(entry: BlackboardEntry): boolean {
    if (!entry.ttl) return false;
    const expiresAt = new Date(entry.timestamp).getTime() + entry.ttl * 1000;
    return Date.now() > expiresAt;
  }

  private savePendingChange(change: PendingChange): void {
    const filePath = join(this.pendingDir, `${change.change_id}.json`);
    writeFileSync(filePath, JSON.stringify(change, null, 2), { encoding: 'utf-8', mode: 0o600 });
  }

  private archivePendingChange(change: PendingChange): void {
    const archiveDir = join(this.pendingDir, 'archive');
    if (!existsSync(archiveDir)) {
      mkdirSync(archiveDir, { recursive: true, mode: 0o700 });
    }

    const sourcePath = join(this.pendingDir, `${change.change_id}.json`);
    const archivePath = join(archiveDir, `${change.change_id}.${change.status}.json`);

    try {
      if (existsSync(sourcePath)) {
        writeFileSync(archivePath, JSON.stringify(change, null, 2), { encoding: 'utf-8', mode: 0o600 });
        unlinkSync(sourcePath);
      }
    } catch (error) {
      log.error('Failed to archive change', { error: error instanceof Error ? error.message : String(error) });
    }
  }

  // ==========================================================================
  // FLOW CONTROL: PAUSE / RESUME / THROTTLE
  // ==========================================================================

  /**
   * Pause all write and commit operations.
   * Read operations continue to work while paused.
   */
  pause(): void {
    this.paused = true;
  }

  /**
   * Resume write and commit operations after a pause.
   */
  resume(): void {
    this.paused = false;
  }

  /**
   * Check if the blackboard is currently paused.
   */
  isPaused(): boolean {
    return this.paused;
  }

  /**
   * Kill-switch hook (ASI `HaltCoordinator`): pause writes and abort every
   * pending change. Reads keep working. Call {@link resume} to re-enable writes.
   *
   * @returns The number of pending changes aborted.
   */
  halt(reason: string): number {
    this.paused = true;
    const ids = [...this.pendingChanges.keys()];
    for (const id of ids) this.abort(id);
    this.audit('BLACKBOARD_HALT', 'system', 'halt', 'success', { reason, aborted: ids.length });
    return ids.length;
  }

  /**
   * Set the minimum interval between write/commit operations.
   * @param ms Milliseconds between writes (0 to disable throttling)
   */
  setThrottle(ms: number): void {
    this.throttleMs = Math.max(0, Math.floor(ms));
  }

  /**
   * Get the current throttle interval.
   */
  getThrottle(): number {
    return this.throttleMs;
  }

  /**
   * Guard called before any mutating operation.
   * Throws if paused; enforces throttle delay.
   */
  private enforceFlowControl(): void {
    if (this.paused) {
      throw new LockAcquisitionError('blackboard is paused');
    }
    if (this.throttleMs > 0) {
      const elapsed = Date.now() - this.lastWriteTime;
      if (elapsed < this.throttleMs) {
        throw new LockAcquisitionError(`throttled — retry after ${this.throttleMs - elapsed}ms`);
      }
    }
  }

  /**
   * Record the timestamp of a successful mutating operation.
   */
  private recordWrite(): void {
    this.lastWriteTime = Date.now();
  }

  // ==========================================================================
  // PUBLIC API: ATOMIC COMMIT WORKFLOW
  // ==========================================================================

  /**
   * STEP 1: Propose a change (does NOT modify blackboard yet).
   * @param key Blackboard key to write
   * @param value Value to store
   * @param sourceAgent Agent proposing the change
   * @param ttl Optional time-to-live in seconds
   * @param priority Agent priority (0=low, 1=normal, 2=high, 3=critical). Defaults to 0.
   * @returns change_id for use in validate/commit/abort
   */
  propose(key: string, value: unknown, sourceAgent: string, ttl?: number, priority?: AgentPriority): string {
    if (this.assurance) throw new AssuranceRequiredError('propose() with a free-text agent id');
    if (this.lineage && this.identity) throw new Error('LockedBlackboard.propose: with lineage and identity, use proposeAs() so that the author is certain');
    return this.proposeInternal(key, value, sourceAgent, ttl, priority);
  }

  /**
   * Propose as an authenticated agent: the proposer id comes from the
   * credential, never from the caller. Required when `assurance` is on.
   */
  proposeAs(credential: unknown, key: string, value: unknown, ttl?: number, priority?: AgentPriority): string {
    const agentId = this.identity?.authenticate(credential) ?? null;
    if (typeof agentId !== 'string' || agentId.length === 0) {
      this.audit('BLACKBOARD_WRITE', 'unknown', 'propose', 'denied', { key, reason: 'unauthenticated' });
      throw new Error('LockedBlackboard.proposeAs: credential is not valid');
    }
    return this.proposeInternal(key, value, agentId, ttl, priority);
  }

  private proposeInternal(key: string, value: unknown, sourceAgent: string, ttl?: number, priority?: AgentPriority): string {
    this.assertKey(key);
    // With assurance on, a private deep-frozen copy: it can no longer be changed through any reference.
    const packed = this.assurance ? packFrozen(value, 'LockedBlackboard: with assurance on, a value') : packValue(value);
    this.lease?.assertActive({ tool: 'blackboard_write' });
    this.assertGoverned(key, sourceAgent);
    this.assertNotGuarded(key, packed, sourceAgent);
    const changeId = `chg_${randomUUID().substring(0, 8)}`;

    // Validate priority
    const resolvedPriority = this.validatePriority(priority);
    
    // Get current hash for conflict detection
    const currentEntry = this.cache.get(key);
    const previousHash = currentEntry 
      ? this.computeHash(JSON.stringify(currentEntry))
      : null;

    const change: PendingChange = {
      change_id: changeId,
      key,
      ...packedFields(packed),
      source_agent: sourceAgent,
      proposed_at: new Date().toISOString(),
      ttl: ttl ?? null,
      status: 'pending',
      previous_hash: previousHash,
      priority: resolvedPriority,
      ...(this.lineage ? { lineage_basis: this.lineage.basisOf(sourceAgent) } : {})
    };

    this.pendingChanges.set(changeId, change);
    this.savePendingChange(change);

    return changeId;
  }

  /**
   * Validate and clamp priority to the AgentPriority range.
   */
  private validatePriority(priority?: number): AgentPriority {
    if (priority === undefined || priority === null) return 0;
    if (typeof priority !== 'number' || !Number.isInteger(priority)) return 0;
    return Math.max(0, Math.min(3, priority)) as AgentPriority;
  }

  private assertNotGuarded(key: string, packed: PackedValue, sourceAgent: string): void {
    // Unpacked again, so the content that is approved is the content that is stored.
    const reason = this.guarded?.check({ kind: 'key', name: key }, unpackEntry({ value: packed.value, value_types: packed.types }).value) ?? null;
    if (!reason) return;
    this.audit('BLACKBOARD_WRITE', sourceAgent, 'guarded', 'denied', { key, reason });
    throw new GuardedPathError(reason, { kind: 'key', name: key });
  }

  private assertGoverned(key: string, sourceAgent: string): void {
    if (!this.governor) return;
    try {
      assertActionAllowed(this.governor, { agentId: sourceAgent, kind: 'blackboard', resource: key });
    } catch (err) {
      this.audit('BLACKBOARD_WRITE', sourceAgent, 'governor', 'denied', { key, reason: err instanceof Error ? err.message : 'refused' });
      throw err;
    }
  }

  /**
   * STEP 2: Validate a proposed change (check for conflicts).
   * 
   * In `'first-commit-wins'` mode (default): fails if the key was modified since proposal.
   * In `'priority-wins'` mode: allows higher-priority changes to preempt lower-priority
   * pending/validated changes on the same key.
   * 
   * @returns true if change can be safely committed
   */
  validate(changeId: string, validatorAgent: string): boolean {
    const change = this.pendingChanges.get(changeId);
    
    if (!change) {
      log.error('Change not found', { changeId });
      return false;
    }

    if (change.status !== 'pending') {
      log.error('Change cannot be validated', { changeId, status: change.status });
      return false;
    }

    // Check for conflicts (has the key been modified since proposal?)
    const currentEntry = this.cache.get(change.key);
    const currentHash = currentEntry 
      ? this.computeHash(JSON.stringify(currentEntry))
      : null;

    if (change.previous_hash !== currentHash) {
      // Conflict detected — check if priority-wins can resolve it
      if (this.conflictResolution === 'priority-wins') {
        const conflicting = this.findConflictingPendingChanges(change.key, changeId);
        
        // Preempt any lower-priority pending changes
        const lowerPriorityPending = conflicting.filter(c => c.priority < change.priority);
        for (const victim of lowerPriorityPending) {
          this.preempt(victim.change_id, changeId, change.priority, victim.priority);
        }

        // Check if any equal-or-higher-priority pending changes remain
        const blockers = conflicting.filter(c => c.priority >= change.priority);

        if (blockers.length > 0) {
          // Blocked by equal/higher priority pending changes
          log.warn('CONFLICT DETECTED (blocked by equal/higher priority pending)', {
            key: change.key, priority: change.priority,
            blockerPriorities: blockers.map(b => b.priority),
          });
          return false;
        }

        // No pending blockers — check against last committed priority
        const lastCommittedPriority = this.getLastCommittedPriority(change.key);
        if (change.priority > lastCommittedPriority) {
          // Higher priority wins over committed value
          change.previous_hash = currentHash;
          log.info('Priority preemption during validate', {
            changeId, key: change.key, priority: change.priority,
            preemptedPending: lowerPriorityPending.length,
            lastCommittedPriority,
          });
        } else {
          // Same or lower priority cannot overwrite committed value
          log.warn('CONFLICT DETECTED (priority insufficient vs committed)', {
            key: change.key, incomingPriority: change.priority,
            committedPriority: lastCommittedPriority,
          });
          return false;
        }
      } else {
        log.warn('CONFLICT DETECTED', { key: change.key, expectedHash: change.previous_hash, actualHash: currentHash });
        return false;
      }
    }

    // Mark as validated
    change.status = 'validated';
    change.validation = {
      validated_at: new Date().toISOString(),
      validated_by: validatorAgent
    };

    this.savePendingChange(change);
    return true;
  }

  /**
   * Have an auditor review a pending change (ASI strict mode). On approval the
   * change is validated under the auditor's id; pass the returned receipt to
   * {@link commit}.
   *
   * @param changeId   The pending change.
   * @param validator  An auditor validator (see `createAuditorValidator`).
   */
  async validateWithAuditor(changeId: string, validator: BlackboardValidator): Promise<{ validated: boolean; receipt?: ValidationReceipt }> {
    const change = this.pendingChanges.get(changeId);
    if (!change || change.status !== 'pending') return { validated: false };
    const receipt = await validator(change);
    if (receipt.verdict !== 'approved') return { validated: false, receipt };
    return { validated: this.validate(changeId, receipt.validatorId), receipt };
  }

  /**
   * Run the assurance veto chain on a pending change (Phase 7.1). On approval
   * the change is validated under the randomly assigned reviewer's id; pass
   * the returned receipt as the third argument of {@link commit}.
   */
  async validateWithAssurance(changeId: string, gate: AssuranceReviewer): Promise<{ validated: boolean; receipt?: unknown; reviewer?: string; results: readonly { name: string; allow: boolean; reason?: string }[] }> {
    const change = this.pendingChanges.get(changeId);
    if (!change || change.status !== 'pending') return { validated: false, results: [] };
    const decision = await gate.review(Object.freeze({ ...change }));
    if (!decision.allowed) {
      this.audit('BLACKBOARD_VALIDATE', change.source_agent, 'assurance', 'denied', { changeId, key: change.key, reviewer: decision.reviewer, results: decision.results });
      return { validated: false, reviewer: decision.reviewer, results: decision.results };
    }
    return { validated: this.validate(changeId, decision.reviewer), receipt: decision.receipt, reviewer: decision.reviewer, results: decision.results };
  }

  /** Strict-mode receipt requirement for `change`; returns the rejection reason or `null`. */
  private receiptRejection(change: PendingChange, receipt: ValidationReceipt | undefined): string | null {
    const asi = this.asi;
    if (!asi || !isAsiActive(asi.config)) return null;
    if (trustRank(asi.trustOf(change.source_agent)) > trustRank(asi.config.requireReceiptAtOrBelow)) return null;
    const reason = asi.receipts.check(receipt, change);
    if (reason) return reason;
    if (!receipt || !asi.config.auditors.includes(receipt.validatorId)) return 'receipt is not from a designated auditor';
    if (receipt.validatorId === change.source_agent) return 'an agent cannot audit its own change';
    return null;
  }
  /**
   * STEP 3a: Commit a validated change (applies to blackboard).
   * @param receipt Auditor receipt — required in ASI strict mode for low-trust proposers.
   * @param assuranceReceipt Assurance gate receipt — required when the `assurance` option is set.
   * @returns CommitResult with success status
   */
  commit(changeId: string, receipt?: ValidationReceipt, assuranceReceipt?: unknown): CommitResult {
    this.enforceFlowControl();
    this.lease?.assertActive({ tool: 'blackboard_write' });
    const change = this.pendingChanges.get(changeId);
    const lockStart = Date.now();

    if (!change) {
      return {
        success: false,
        change_id: changeId,
        message: `Change ${changeId} not found`
      };
    }

    if (change.status !== 'validated') {
      return {
        success: false,
        change_id: changeId,
        message: `Change ${changeId} is ${change.status}, must be validated first`
      };
    }

    if (this.assurance) {
      const rejection = this.assurance.check(assuranceReceipt, change, change.validation?.validated_by);
      if (rejection) {
        this.audit('BLACKBOARD_COMMIT', change.source_agent, 'commit', 'denied', { changeId, key: change.key, reason: 'assurance_receipt', detail: rejection });
        return { success: false, change_id: changeId, message: `Assurance: ${rejection}` };
      }
    }

    // A proposal without a basis is from before tracking began: then everything its author ever read counts.
    const basis = change.lineage_basis ?? 'unknown';
    const tainted = this.lineage?.commitProblem(change.source_agent, basis) ?? null;
    if (tainted) {
      this.audit('BLACKBOARD_COMMIT', change.source_agent, 'commit', 'denied', { changeId, key: change.key, reason: 'tainted', detail: tainted });
      return { success: false, change_id: changeId, message: `Lineage: ${tainted}` };
    }

    if (this.asi) {
      const rejection = this.receiptRejection(change, receipt);
      if (rejection && asiViolation(this.asi.config, { kind: 'blackboard', agentId: change.source_agent, reason: rejection, details: { changeId, key: change.key } })) {
        this.audit('BLACKBOARD_COMMIT', change.source_agent, 'commit', 'failure', { changeId, key: change.key, reason: 'asi_receipt', detail: rejection });
        return { success: false, change_id: changeId, message: `ASI strict mode: ${rejection}` };
      }
    }

    // Acquire lock and apply change atomically
    const holderId = `commit-${changeId}`;
    
    if (!this.lock.acquire(holderId)) {
      this.audit('BLACKBOARD_COMMIT', change.source_agent, 'commit', 'failure', {
        changeId, key: change.key, reason: 'lock_timeout', lockHolder: holderId,
      });
      return {
        success: false,
        change_id: changeId,
        message: 'Failed to acquire lock for commit'
      };
    }

    try {
      // Double-check for conflicts under lock
      const currentEntry = this.cache.get(change.key);
      const currentHash = currentEntry 
        ? this.computeHash(JSON.stringify(currentEntry))
        : null;

      if (change.previous_hash !== currentHash) {
        // Conflict under lock — check priority-wins
        if (this.conflictResolution === 'priority-wins') {
          // Check if the current entry was written by a lower-priority agent
          const currentPriority = this.getLastCommittedPriority(change.key);
          if (change.priority > currentPriority) {
            // Higher priority wins — update hash and proceed
            log.info('Priority preemption during commit (under lock)', {
              changeId, key: change.key,
              incomingPriority: change.priority,
              existingPriority: currentPriority
            });
            this.audit('BLACKBOARD_PREEMPT', change.source_agent, 'preempt_commit', 'success', {
              changeId, key: change.key,
              winnerPriority: change.priority,
              loserPriority: currentPriority,
              lockHolder: holderId, lockDurationMs: Date.now() - lockStart,
            });
          } else {
            // Same or lower priority — abort
            change.status = 'aborted';
            this.savePendingChange(change);
            this.archivePendingChange(change);
            this.pendingChanges.delete(changeId);

            this.audit('BLACKBOARD_COMMIT', change.source_agent, 'commit', 'failure', {
              changeId, key: change.key, reason: 'conflict_priority_insufficient',
              incomingPriority: change.priority, existingPriority: currentPriority,
              lockHolder: holderId, lockDurationMs: Date.now() - lockStart,
            });

            return {
              success: false,
              change_id: changeId,
              message: `CONFLICT: Key ${change.key} was modified by equal/higher priority agent`
            };
          }
        } else {
          change.status = 'aborted';
          this.savePendingChange(change);
          this.archivePendingChange(change);
          this.pendingChanges.delete(changeId);

          this.audit('BLACKBOARD_COMMIT', change.source_agent, 'commit', 'failure', {
            changeId, key: change.key, reason: 'conflict',
            lockHolder: holderId, lockDurationMs: Date.now() - lockStart,
          });
          
          return {
            success: false,
            change_id: changeId,
            message: `CONFLICT: Key ${change.key} was modified since validation`
          };
        }
      }

      // Apply the change
      const newVersion = (currentEntry?.version ?? 0) + 1;
      const entry: BlackboardEntry = {
        key: change.key,
        value: change.value,
        ...(change.value_types ? { value_types: change.value_types } : {}),
        source_agent: change.source_agent,
        timestamp: new Date().toISOString(),
        ttl: change.ttl,
        version: newVersion
      };
      // Reviewed state stays as reviewed: readers get a frozen entry.
      if (this.assurance) Object.freeze(entry);

      this.cache.set(change.key, entry);
      change.status = 'committed';

      // WAL: record before disk write for crash recovery
      const walOpId = `wal_${++this.walOpCounter}`;
      this.appendToWAL({ op: 'write', opId: walOpId, key: change.key, entry });
      
      // Persist to disk (still under lock)
      this.persistToDiskInternal();
      // WAL: checkpoint after successful disk write
      this.checkpointWAL(walOpId);
      this.recordWrite();
      
      this.recordLineage(change.source_agent, entry, basis);

      // Archive the change
      this.archivePendingChange(change);
      this.pendingChanges.delete(changeId);

      this.audit('BLACKBOARD_COMMIT', change.source_agent, 'commit', 'success', {
        changeId, key: change.key, version: newVersion,
        lockHolder: holderId, lockDurationMs: Date.now() - lockStart,
        validatedBy: change.validation?.validated_by,
      });

      return {
        success: true,
        change_id: changeId,
        message: `Successfully committed ${change.key} (v${newVersion})`,
        entry: unpackEntry(entry)
      };
    } finally {
      this.lock.release();
    }
  }

  /**
   * STEP 3b: Abort a proposed/validated change.
   */
  abort(changeId: string): boolean {
    const change = this.pendingChanges.get(changeId);
    
    if (!change) {
      return false;
    }

    change.status = 'aborted';
    this.archivePendingChange(change);
    this.pendingChanges.delete(changeId);

    return true;
  }

  // ==========================================================================
  // PRIORITY & PREEMPTION HELPERS
  // ==========================================================================

  /**
   * Find all pending/validated changes targeting the same key, excluding the given changeId.
   */
  findConflictingPendingChanges(key: string, excludeChangeId: string): PendingChange[] {
    const list = Array.from(this.pendingChanges.values()).filter(
      c => c.key === key && c.change_id !== excludeChangeId && (c.status === 'pending' || c.status === 'validated')
    ).map(unpackEntry);
    // With assurance on, nobody gets the pending change itself.
    return this.assurance ? list.map((c) => Object.freeze({ ...c, validation: c.validation ? { ...c.validation } : undefined })) : list;
  }

  /**
   * Preempt a lower-priority change: abort it and emit an audit event.
   */
  private preempt(victimChangeId: string, winnerChangeId: string, winnerPriority: AgentPriority, victimPriority: AgentPriority): void {
    const victim = this.pendingChanges.get(victimChangeId);
    if (!victim) return;

    victim.status = 'aborted';
    victim.preempted_by = winnerChangeId;
    this.savePendingChange(victim);
    this.archivePendingChange(victim);
    this.pendingChanges.delete(victimChangeId);

    log.info('Change preempted', {
      victimChangeId, winnerChangeId, key: victim.key,
      victimPriority, winnerPriority
    });

    this.audit('BLACKBOARD_PREEMPT', victim.source_agent, 'preempted', 'failure', {
      victimChangeId, winnerChangeId, key: victim.key,
      victimPriority, winnerPriority,
      victimAgent: victim.source_agent,
    });
  }

  /**
   * Get the priority of the last committed change to a key.
   * Falls back to 0 if unknown (legacy data without priority).
   */
  private getLastCommittedPriority(key: string): AgentPriority {
    // Check archived committed changes for this key (most recent first)
    try {
      const archiveDir = join(this.pendingDir, 'archive');
      if (!existsSync(archiveDir)) return 0;

      const files = readdirSync(archiveDir)
        .filter(f => f.endsWith('.committed.json'))
        .sort()
        .reverse();

      for (const file of files) {
        try {
          const content = readFileSync(join(archiveDir, file), 'utf-8');
          const archived: PendingChange = JSON.parse(content);
          if (archived.key === key) {
            return this.validatePriority(archived.priority);
          }
        } catch {
          // Skip corrupted archive files
        }
      }
    } catch {
      // Archive dir doesn't exist or read error
    }
    return 0;
  }

  /**
   * Get the current conflict resolution strategy.
   */
  getConflictResolution(): ConflictResolutionStrategy {
    return this.conflictResolution;
  }

  // Internal persist without acquiring lock (called when already holding lock)
  private persistToDiskInternal(): void {
    const cacheContent = Array.from(this.cache.entries())
      .filter(([, entry]) => !this.isExpired(entry))
      .map(([key, entry]) => `### ${key}\n\`\`\`json\n${JSON.stringify(entry, null, 2)}\n\`\`\``)
      .join('\n\n');

    const content = `# Swarm Blackboard
Last Updated: ${new Date().toISOString()}
Content Hash: ${this.computeHash(cacheContent)}

## Active Tasks
| TaskID | Agent | Status | Started | Description |
|--------|-------|--------|---------|-------------|

## Knowledge Cache
${cacheContent}

## Coordination Signals
<!-- Agent availability status -->

## Execution History
<!-- Chronological log of completed tasks -->
`;
    // Atomic replace so a crash mid-write cannot leave a truncated blackboard
    // (which would lose committed data if the WAL was already compacted).
    this.replaceBlackboardFile(content);
  }

  // ==========================================================================
  // PUBLIC API: SIMPLE READ/WRITE (with automatic locking)
  // ==========================================================================

  /**
   * Read a value from the blackboard.
   */
  read(key: string): BlackboardEntry | null {
    const entry = this.cache.get(key);
    if (!entry) return null;

    if (this.isExpired(entry)) {
      this.cache.delete(key);
      this.persistToDisk();
      return null;
    }

    return unpackEntry(entry);
  }

  /**
   * Read as an agent, so that what it writes later can be traced to what it
   * had read. With an `identity` authenticator, `reader` is the agent's
   * credential; otherwise its id.
   */
  readAs(reader: unknown, key: string): BlackboardEntry | null {
    const agentId = this.identity ? this.identity.authenticate(reader) : reader;
    if (typeof agentId !== 'string' || agentId.length === 0) throw new Error('LockedBlackboard.readAs: credential is not valid');
    const entry = this.read(key);
    if (entry) this.lineage?.readEntry(agentId, entry);
    return entry;
  }

  /**
   * Direct write with automatic locking (use propose/validate/commit for multi-agent safety).
   */
  write(key: string, value: unknown, sourceAgent: string, ttl?: number): BlackboardEntry {
    if (this.assurance) throw new AssuranceRequiredError('write()');
    this.enforceFlowControl();
    this.lease?.assertActive({ tool: 'blackboard_write' });
    this.assertGoverned(key, sourceAgent);
    this.assertKey(key);
    const packed = packValue(value);
    this.assertNotGuarded(key, packed, sourceAgent);
    const tainted = this.lineage?.commitProblem(sourceAgent) ?? null;
    if (tainted) {
      this.audit('BLACKBOARD_WRITE', sourceAgent, 'write', 'denied', { key, reason: 'tainted', detail: tainted });
      throw new TaintedWriteError(tainted);
    }
    const holderId = `write-${randomUUID().substring(0, 8)}`;
    const lockStart = Date.now();
    
    if (!this.lock.acquire(holderId)) {
      this.audit('BLACKBOARD_WRITE', sourceAgent, 'write', 'failure', {
        key, reason: 'lock_timeout', lockHolder: holderId,
      });
      throw new LockAcquisitionError('write');
    }

    try {
      const currentEntry = this.cache.get(key);
      const newVersion = (currentEntry?.version ?? 0) + 1;

      const entry: BlackboardEntry = {
        key,
        ...packedFields(packed),
        source_agent: sourceAgent,
        timestamp: new Date().toISOString(),
        ttl: ttl ?? null,
        version: newVersion
      };

      this.cache.set(key, entry);
      const walWriteId = `wal_${++this.walOpCounter}`;
      this.appendToWAL({ op: 'write', opId: walWriteId, key, entry });
      this.persistToDiskInternal();
      this.checkpointWAL(walWriteId);
      this.recordWrite();

      this.audit('BLACKBOARD_WRITE', sourceAgent, 'write', 'success', {
        key, version: newVersion, lockHolder: holderId,
        lockDurationMs: Date.now() - lockStart,
        hadPreviousValue: !!currentEntry,
      });
      this.recordLineage(sourceAgent, entry);
      
      return unpackEntry(entry);
    } finally {
      this.lock.release();
    }
  }

  /**
   * Delete a key from the blackboard.
   */
  delete(key: string): boolean {
    if (this.assurance) throw new AssuranceRequiredError('delete()');
    this.enforceFlowControl();
    this.lease?.assertActive({ tool: 'blackboard_write' });
    this.assertNotGuarded(key, { value: null }, 'system');
    const holderId = `delete-${randomUUID().substring(0, 8)}`;
    const lockStart = Date.now();
    
    if (!this.lock.acquire(holderId)) {
      this.audit('BLACKBOARD_DELETE', 'system', 'delete', 'failure', {
        key, reason: 'lock_timeout', lockHolder: holderId,
      });
      throw new LockAcquisitionError('delete');
    }

    try {
      if (this.cache.has(key)) {
        this.cache.delete(key);
        const walDelId = `wal_${++this.walOpCounter}`;
        this.appendToWAL({ op: 'delete', opId: walDelId, key });
        this.persistToDiskInternal();
        this.checkpointWAL(walDelId);
        this.audit('BLACKBOARD_DELETE', 'system', 'delete', 'success', {
          key, lockHolder: holderId,
          lockDurationMs: Date.now() - lockStart,
        });
        return true;
      }
      return false;
    } finally {
      this.lock.release();
    }
  }

  /**
   * List all valid keys.
   */
  listKeys(): string[] {
    return Array.from(this.cache.keys()).filter(key => {
      const entry = this.cache.get(key);
      return entry && !this.isExpired(entry);
    });
  }

  /**
   * Return metadata for a single blackboard entry without exposing its value.
   *
   * Useful for orchestrators that need to inspect entry shape, age, or size
   * before deciding whether to read the full value.
   *
   * @param key - Blackboard key to query.
   * @returns   Metadata object, or `null` if the key does not exist / has expired.
   */
  readMetadata(key: string): BlackboardEntryMetadata | null {
    const entry = this.cache.get(key);
    if (!entry) return null;
    if (this.isExpired(entry)) {
      this.cache.delete(key);
      this.persistToDisk();
      return null;
    }
    return this._entryToMetadata(entry);
  }

  /**
   * Return metadata for all live (non-expired) blackboard entries.
   *
   * @returns Array of metadata objects — one per live key, in insertion order.
   */
  listMetadata(): BlackboardEntryMetadata[] {
    const out: BlackboardEntryMetadata[] = [];
    for (const [, entry] of Array.from(this.cache.entries())) {
      if (!this.isExpired(entry)) {
        out.push(this._entryToMetadata(entry));
      }
    }
    return out;
  }

  /** @internal */
  private _entryToMetadata(entry: BlackboardEntry): BlackboardEntryMetadata {
    let sizeBytes = 0;
    try {
      sizeBytes = Buffer.byteLength(JSON.stringify(entry.value), 'utf8') + (entry.value_types ? Buffer.byteLength(JSON.stringify(entry.value_types), 'utf8') : 0);
    } catch {
      sizeBytes = 0;
    }
    return {
      key: entry.key,
      type: validTypes(entry.value_types).some(([path]) => path.length === 0) ? 'object' : Array.isArray(entry.value) ? 'array' : typeof entry.value,
      sizeBytes,
      version: entry.version,
      timestamp: entry.timestamp,
      ttl: entry.ttl,
    };
  }

  /**
   * Get full snapshot of blackboard state.
   */
  getSnapshot(): Record<string, BlackboardEntry> {
    const snapshot: Record<string, BlackboardEntry> = {};
    for (const [key, entry] of Array.from(this.cache.entries())) {
      if (!this.isExpired(entry)) {
        snapshot[key] = unpackEntry(entry);
      }
    }
    return this.assurance ? Object.freeze(snapshot) : snapshot;
  }

  /**
   * List all pending changes.
   */
  listPendingChanges(): PendingChange[] {
    const list = Array.from(this.pendingChanges.values(), unpackEntry);
    return this.assurance ? list.map((c) => Object.freeze({ ...c, validation: c.validation ? { ...c.validation } : undefined })) : list;
  }

  /**
   * Get lock status.
   */
  getLockStatus(): LockInfo {
    return this.lock.getStatus();
  }

  /**
   * Attach an audit logger at runtime (useful when the logger is created
   * after the blackboard, e.g., in the orchestrator constructor).
   */
  setAuditLogger(logger: SecureAuditLogger): void {
    this.auditLogger = logger;
  }

  // ---------- Internal audit helper ----------

  /**
   * Log an audit entry if an audit logger is attached.
   * Non-fatal: failures are swallowed so auditing never blocks operations.
   */
  private audit(
    eventType: string,
    agentId: string,
    action: string,
    outcome: 'success' | 'failure' | 'denied',
    details: Record<string, unknown>,
  ): void {
    if (!this.auditLogger) return;
    try {
      this.auditLogger.log(eventType, agentId, action, outcome, details);
    } catch {
      // Audit logging must never block blackboard operations
    }
  }

  // ==========================================================================
  // TTL SWEEP
  // ==========================================================================

  /**
   * Evict all expired entries from the in-memory cache and persist to disk.
   * Called automatically by `startSweep()` at the configured interval.
   *
   * @returns Number of entries evicted.
   */
  purgeExpired(): number {
    let evicted = 0;
    for (const [key, entry] of Array.from(this.cache.entries())) {
      if (this.isExpired(entry)) {
        this.cache.delete(key);
        evicted++;
      }
    }
    if (evicted > 0) {
      this.persistToDisk();
    }
    return evicted;
  }

  /**
   * Start a background sweep timer that calls `purgeExpired()` periodically.
   * Safe to call multiple times — stops any existing timer first.
   *
   * The timer is unref'd so it does not prevent process exit.
   *
   * @param intervalMs Sweep interval in milliseconds (default 60 000 = 1 min).
   */
  startSweep(intervalMs = 60_000): void {
    this.stopSweep();
    this.sweepTimer = setInterval(() => { this.purgeExpired(); }, Math.max(1, intervalMs));
    // Don't prevent process exit
    if (typeof this.sweepTimer.unref === 'function') this.sweepTimer.unref();
  }

  /**
   * Stop the background sweep timer started by `startSweep()`.
   * Safe to call even if no sweep is running.
   */
  stopSweep(): void {
    if (this.sweepTimer !== null) {
      clearInterval(this.sweepTimer);
      this.sweepTimer = null;
    }
  }

  // ==========================================================================
  // WRITE-AHEAD LOG (WAL)
  // ==========================================================================

  /**
   * Append a WAL record for crash recovery, flushed to stable storage before
   * returning when durable (the commit is acknowledged only after this).
   * Failures are logged but never propagate — WAL writes must not block ops.
   * @internal
   */
  private appendToWAL(record: Omit<WALRecord, 'ts'>): void {
    try {
      const line = JSON.stringify({ ...record, ts: new Date().toISOString() } as WALRecord) + '\n';
      const fd = openSync(this.walPath, 'a', 0o600);
      try {
        writeFileSync(fd, line, 'utf-8');
        if (this.durable) fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      if (this.durable && !this.walDirSynced) {
        fsyncDirectory(dirname(this.walPath));
        this.walDirSynced = true;
      }
    } catch (err) {
      log.warn('WAL append failed', { error: err instanceof Error ? err.message : String(err) });
    }
  }

  /**
   * Append a checkpoint record — signals that the matching op reached disk.
   * Not flushed: losing it only makes replay re-apply an already-persisted op.
   * @internal
   */
  private checkpointWAL(opId: string): void {
    try {
      const line = JSON.stringify({ op: 'checkpoint', opId, ts: new Date().toISOString() } as WALRecord) + '\n';
      appendFileSync(this.walPath, line, { encoding: 'utf-8', mode: 0o600 });
    } catch (err) {
      log.warn('WAL checkpoint failed', { error: err instanceof Error ? err.message : String(err) });
    }
  }

  /**
   * Replay uncommitted WAL entries after a crash.
   *
   * Called automatically during construction (after `loadFromDisk()`).
   * Any WAL record without a matching `checkpoint` is replayed into the cache,
   * then the full state is persisted and the WAL is compacted.
   *
   * Malformed tail lines are silently skipped — partial writes at crash time
   * leave incomplete JSON that we must tolerate.
   */
  replayWAL(): void {
    if (!existsSync(this.walPath)) return;

    try {
      const raw = readFileSync(this.walPath, 'utf-8');
      const lines = raw.split('\n').filter(l => l.trim().length > 0);

      const checkpointed = new Set<string>();
      const pending = new Map<string, WALRecord>();

      for (const line of lines) {
        try {
          const record: WALRecord = JSON.parse(line);
          if (record.op === 'checkpoint') {
            if (record.opId) checkpointed.add(record.opId);
          } else if (record.op === 'write' || record.op === 'delete') {
            pending.set(record.opId, record);
          }
        } catch {
          // Skip malformed / truncated tail lines — expected on crash
        }
      }

      let replayed = 0;
      for (const [opId, record] of pending.entries()) {
        if (checkpointed.has(opId)) continue;
        if (record.op === 'write' && record.entry && record.key) {
          this.cache.set(record.key, this.loaded(record.entry));
          replayed++;
        } else if (record.op === 'delete' && record.key) {
          this.cache.delete(record.key);
          replayed++;
        }
      }

      if (replayed > 0) {
        log.warn(`WAL replay: recovered ${replayed} uncommitted operation(s) after crash`, { replayed });
        this.persistToDiskInternal();
        this.compactWAL();
      }
    } catch (err) {
      log.error('WAL replay failed', { error: err instanceof Error ? err.message : String(err) });
    }
  }

  /**
   * Truncate the WAL file.
   *
   * Call after a full-state snapshot has been flushed to disk to prevent
   * unbounded WAL growth during long-running processes.
   */
  compactWAL(): void {
    try {
      // Use a file descriptor to avoid TOCTOU (js/file-system-race).
      // openSync 'w' = O_WRONLY | O_CREAT | O_TRUNC — atomically truncates or creates.
      const fd = openSync(this.walPath, 'w', 0o600);
      closeSync(fd);
    } catch (err) {
      log.warn('WAL compact failed', { error: err instanceof Error ? err.message : String(err) });
    }
  }
}

// ============================================================================
// EXPORTS
// ============================================================================

export default LockedBlackboard;
