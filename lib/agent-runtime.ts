/**
 * Agent Runtime — Sandboxed execution environment for AI agents
 *
 * Provides controlled access to shell commands, file system, and system
 * resources with policy enforcement, approval gates, and audit logging.
 *
 * Components:
 *   - SandboxPolicy — defines what agents are allowed to do
 *   - ShellExecutor — spawns child processes within policy constraints
 *   - FileAccessor — scoped file read/write with traversal protection
 *   - ApprovalGate — human-in-the-loop approval for sensitive operations
 *   - AgentRuntime — unified facade combining all components
 *
 * @module AgentRuntime
 * @version 1.0.0
 */

import { spawn } from 'child_process';
import { approvedScripts, changedScript, recordScripts, type ApprovedScript, type CommandContext, type ScriptRecord } from './approved-scripts';
import { approvalContent, isSecretVariable, withoutPreview, type ApprovalContent } from './approval-content';
import { cautionFor } from './caution';
import { killTree } from './process-tree';
import { resolveProgram } from './program-path';
import type { ChildProcess } from 'child_process';
import { createHash } from 'crypto';
import { close, readFile } from 'fs';
import { readdir, stat, mkdir } from 'fs/promises';
import { join, normalize, isAbsolute, relative, resolve, dirname } from 'path';
import { StringDecoder } from 'string_decoder';
import { promisify } from 'util';
import { EventEmitter } from 'events';
import type { ExecutionReceipt } from '../security';
import { InputSanitizer, SecureTokenManager } from '../security';
import { asiViolation, getAsiConfig, isAsiActive, isAsiEnforcing, AsiPolicyError } from './asi/config';
import { allowRuleMatches, canonicalArgv, denyMatcher, gitOptionInjection, isOpenRuleFor, openEndedRule } from './command-policy';
import { openForRead, realPathOf, writeFileNoLinks } from './safe-fs';
import type { ProofGate } from './asi/proof-gate';
import type { HaltCoordinator } from './asi/shutdown';
import type { AsiStrictConfig, FormalProof } from './asi/types';
import type { GuardedCheck, LeaseCheck } from './perpetual/types';
import type { ISandboxRunner, SandboxLimits, SandboxNetwork } from './perpetual/sandbox';
import { ActionRefusedError, governorVerdict, type ActionGovernor, type GovernedAction } from './defence/blast-radius';

// ============================================================================
// ERRORS
// ============================================================================

/**
 * Thrown when an agent attempts to access source code files or directories
 * while `sourceProtection` is enabled on the sandbox policy.
 */
export class SourceProtectionError extends Error {
  /** The path that was blocked */
  readonly blockedPath: string;
  /** The agent that attempted access */
  readonly agentId: string;

  constructor(blockedPath: string, agentId: string) {
    super(`Source protection: access to '${blockedPath}' is blocked for agent '${agentId}'`);
    this.name = 'SourceProtectionError';
    this.blockedPath = blockedPath;
    this.agentId = agentId;
  }
}

// ============================================================================
// TYPES
// ============================================================================

/** Result of a shell command execution */
export interface ShellResult {
  /** Exit code (0 = success) */
  exitCode: number;
  /** Standard output */
  stdout: string;
  /** Standard error output */
  stderr: string;
  /** Execution time in milliseconds */
  durationMs: number;
  /** Whether the command was terminated due to timeout */
  timedOut: boolean;
  /** Whether the command was killed due to output limit */
  truncated: boolean;
  /** Runtime-issued outcome-bound receipt (present when AgentRuntime executes via exec()) */
  receipt?: ExecutionReceipt;
}

/** Options for shell execution */
export interface ShellOptions {
  /** Working directory (defaults to policy basePath) */
  cwd?: string;
  /** Environment variables to merge with process.env */
  env?: Record<string, string>;
  /** Command timeout in milliseconds (default: 30000) */
  timeoutMs?: number;
  /** Maximum output bytes (default: 1048576 = 1MB) */
  maxOutputBytes?: number;
  /** Whether this command requires human approval (auto-detected from policy if not set) */
  requiresApproval?: boolean;
  /** Agent ID requesting execution */
  agentId?: string;
  /** ASI strict mode: proof for a gated `shell_exec` call (see `AgentRuntime.shellProofArgs`) */
  proof?: FormalProof;
  /** Ends the program and the programs it started at once when aborted, also in a sandbox */
  signal?: AbortSignal;
}

/** Options for {@link ShellExecutor.executeArgv}. */
type ArgvOptions = ShellOptions & { stdin?: string; discardStderr?: boolean; ownGroup?: boolean };

/** For the runtime itself: told when the program is gone, which can be before its output is closed. */
type LaunchOptions = ArgvOptions & { onExit?: () => void };

/** File operation result */
export interface FileResult {
  success: boolean;
  path: string;
  content?: string;
  entries?: string[];
  error?: string;
  durationMs: number;
  /** Runtime-issued outcome-bound receipt (present on successful write operations) */
  receipt?: ExecutionReceipt;
}

/** Sandbox policy configuration */
export interface SandboxPolicyConfig {
  /** Base directory agents are scoped to */
  basePath: string;
  /**
   * Allowed command patterns (globs). Empty = deny all. A pattern must cover
   * the whole command, one glob per argument; a final `*` stands for one or
   * more remaining arguments. Patterns that leave an interpreter, shell,
   * package runner, or git fully open (`node *`, `npm *`, `git *`) allow
   * any program to run: they warn once, and are refused under
   * `ASI_STRICT_MODE=enforce`, as is any pattern with a wildcard in the
   * program name (`*`). Name the subcommand instead (`npm test`).
   */
  allowedCommands: string[];
  /** Blocked command patterns (override allowed). Always enforced; a pattern also applies to longer commands that start with it. */
  blockedCommands: string[];
  /** Allowed directory paths for file access (relative to basePath) */
  allowedPaths: string[];
  /** Blocked directory paths (override allowed) */
  blockedPaths: string[];
  /** Maximum concurrent processes (default: 5) */
  maxConcurrentProcesses: number;
  /** Default command timeout in ms (default: 30000) */
  defaultTimeoutMs: number;
  /** Default max output bytes (default: 1MB) */
  defaultMaxOutputBytes: number;
  /** Commands that always require approval (patterns, matched like `blockedCommands`) */
  approvalRequired: string[];
  /** Whether read-only file operations auto-approve (default: true) */
  autoApproveReads: boolean;
  /**
   * When true, agents cannot access source code files or directories
   * (lib/, adapters/, bin/, scripts/, *.ts, *.py, root *.json config files).
   * All access attempts outside `data/<env>/` are blocked and audited.
   * Default: false.
   */
  sourceProtection?: boolean;
  /**
   * Active environment name. When set, file access is further restricted
   * to `data/<env>/` when sourceProtection is enabled.
   * Set this at construction time. Runtime changes to `NETWORK_AI_ENV` after
   * `SandboxPolicy` is created have no effect.
   */
  env?: string;
}

/** Approval request passed to the approval callback */
export interface ApprovalRequest {
  /** Type of operation */
  type: 'shell' | 'file_write' | 'file_read' | 'file_list';
  /** The command or path being requested */
  target: string;
  /** Agent ID making the request */
  agentId: string;
  /** Why the agent needs this */
  justification?: string;
  /** Why this needs approval although it normally may not: the agent is under caution (`lib/caution.ts`) */
  caution?: string;
  /** What a `file_write` would write: size, hash, and for the approval callback a preview */
  content?: ApprovalContent;
  /**
   * The files a `shell` command runs, with the SHA-256 of their content: the
   * program when it lies in the base directory, scripts named in the command,
   * and `package.json` or a `Makefile` for the runner that reads it. If one of
   * them changes before the command starts, the command is refused.
   */
  scripts?: ApprovedScript[];
  /** Risk assessment */
  risk: 'low' | 'medium' | 'high';
  /** Timestamp of request */
  timestamp: number;
}

/** Approval decision from the human/callback */
export interface ApprovalDecision {
  approved: boolean;
  approvedBy?: string;
  reason?: string;
}

/** Callback function for approval decisions. `signal` is aborted when the action was stopped and no decision is needed any more. */
export type ApprovalCallback = (request: ApprovalRequest, signal?: AbortSignal) => Promise<ApprovalDecision>;

/** Audit entry for runtime operations */
export interface RuntimeAuditEntry {
  timestamp: string;
  action: 'shell_execute' | 'file_read' | 'file_write' | 'file_list' | 'approval_requested' | 'approval_granted' | 'approval_denied' | 'policy_violation';
  agentId: string;
  target: string;
  result: 'success' | 'denied' | 'error' | 'timeout' | 'blocked';
  details?: Record<string, unknown>;
  durationMs?: number;
}

/** Events emitted by AgentRuntime */
export interface RuntimeEvents {
  'approval:requested': (request: ApprovalRequest) => void;
  'approval:decided': (request: ApprovalRequest, decision: ApprovalDecision) => void;
  'command:start': (agentId: string, command: string) => void;
  'command:complete': (agentId: string, command: string, result: ShellResult) => void;
  'file:access': (agentId: string, path: string, mode: 'read' | 'write' | 'list') => void;
  'policy:violation': (agentId: string, target: string, reason: string) => void;
  'audit': (entry: RuntimeAuditEntry) => void;
}

/** Options for creating an AgentRuntime */
export interface AgentRuntimeOptions {
  policy: Partial<SandboxPolicyConfig> & { basePath: string };
  onApproval?: ApprovalCallback;
  autoApproveAll?: boolean;
  /**
   * ASI strict mode. Gated tools are `shell_exec` and `file_write`. In
   * `enforce` mode `sourceProtection` is forced on, and `scrubEnv: false` has
   * no effect.
   */
  asi?: {
    proofGate?: ProofGate;
    halt?: HaltCoordinator;
    config?: AsiStrictConfig;
  };
  /**
   * Programs that agents start do not get environment variables that look like
   * secrets (`GITHUB_TOKEN`, `DATABASE_URL`, `AWS_SECRET_ACCESS_KEY`, ...), by
   * name or value. `false` passes everything on. Default: `true`. Commands in
   * a `sandbox` never get this process's environment.
   */
  scrubEnv?: boolean;
  /** Names of such variables that programs get anyway, e.g. `['NPM_TOKEN']`. An empty list also silences the warning about it. */
  passEnv?: readonly string[];
  /** Perpetual runtime: every exec/writeFile needs a valid, in-scope lease (`LeaseGuard`). */
  lease?: LeaseCheck;
  /** Perpetual runtime: writes to governance files need an operator-signed approval (`GuardedPaths`). */
  guarded?: GuardedCheck;
  /** Perpetual runtime: run every `exec` inside a disposable sandbox instead of on the host. */
  sandbox?: {
    runner: ISandboxRunner;
    network?: SandboxNetwork;
    limits?: Partial<SandboxLimits>;
  };
  /**
   * Blast-radius governor (`BlastRadiusGovernor`, roadmap 13.1), asked before
   * every exec, read, list, and write. A refused exec throws
   * `ActionRefusedError`; refused file operations return `success: false`.
   */
  governor?: ActionGovernor;
}

// ============================================================================
// COMMAND PARSING
// ============================================================================

/**
 * Shell metacharacters that enable command chaining, substitution, or
 * redirection. Any of these appearing OUTSIDE of quotes turns a scoped
 * allowlist entry (e.g. `git *`) into arbitrary execution and must be
 * rejected (GHSA-qw6v-5fcf-5666).
 */
const SHELL_METACHARACTERS: ReadonlySet<string> = new Set([
  ';', '&', '|', '$', '`', '(', ')', '<', '>', '{', '}', '\n', '\r',
]);

/**
 * Tokenize a command string into an argv array, honoring single and double
 * quotes, and report whether any shell metacharacter appears OUTSIDE of quotes.
 *
 * Commands are executed with `shell: false`, so no shell ever interprets the
 * result — quoted metacharacters are therefore safe, literal data. Unquoted
 * metacharacters indicate an attempt to chain, substitute, or redirect commands
 * and cause the command to be rejected before it can run.
 *
 * @param command - Raw command string to parse.
 * @returns Parsed argv plus flags for unquoted metacharacters and malformed quoting.
 */
function parseCommandLine(command: string): {
  argv: string[];
  hasUnquotedMetacharacter: boolean;
  unterminatedQuote: boolean;
} {
  const argv: string[] = [];
  let current = '';
  let tokenOpen = false;
  let quote: '"' | "'" | null = null;
  let hasUnquotedMetacharacter = false;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;

    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      tokenOpen = true;
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      tokenOpen = true;
      continue;
    }

    if (ch === ' ' || ch === '\t') {
      if (tokenOpen) {
        argv.push(current);
        current = '';
        tokenOpen = false;
      }
      continue;
    }

    if (SHELL_METACHARACTERS.has(ch)) {
      // Unquoted metacharacter — reject the whole command. Do not include it
      // in argv so the result can never be silently executed.
      hasUnquotedMetacharacter = true;
      continue;
    }

    current += ch;
    tokenOpen = true;
  }

  if (tokenOpen) argv.push(current);

  return { argv, hasUnquotedMetacharacter, unterminatedQuote: quote !== null };
}

// ============================================================================
// SANDBOX POLICY
// ============================================================================

const DEFAULT_POLICY: Omit<SandboxPolicyConfig, 'basePath'> = {
  allowedCommands: [],
  blockedCommands: [
    'rm -rf /',
    'rm -rf /*',
    'rmdir /s /q C:\\',
    'format *',
    'mkfs*',
    'dd if=*',
    ':(){:|:&};:',        // fork bomb
    'shutdown*',
    'reboot*',
    'halt*',
    'init 0',
    'init 6',
    'del /f /s /q C:\\*',
    'reg delete*',
    'net user*',
    'net localgroup*',
  ],
  allowedPaths: ['.'],
  blockedPaths: [],
  maxConcurrentProcesses: 5,
  defaultTimeoutMs: 30_000,
  defaultMaxOutputBytes: 1_048_576,
  approvalRequired: [
    'rm *',
    'del *',
    'rmdir *',
    'git push*',
    'git reset --hard*',
    'npm publish*',
    'docker *',
    'kubectl *',
  ],
  autoApproveReads: true,
};

/**
 * Sandbox policy engine — determines what agents are allowed to do.
 *
 * @example
 * ```typescript
 * const policy = new SandboxPolicy({
 *   basePath: '/project',
 *   allowedCommands: ['npm test', 'npm run *', 'git status'],
 * });
 * policy.isCommandAllowed('npm test'); // true
 * policy.isCommandAllowed('rm -rf /'); // false
 * ```
 */
export class SandboxPolicy {
  private readonly config: SandboxPolicyConfig;
  private readonly asi: AsiStrictConfig | undefined;

  /**
   * @param asi  ASI strict-mode config (default: the process-wide
   *   `ASI_STRICT_MODE` config, read on each use).
   */
  constructor(config: Partial<SandboxPolicyConfig> & { basePath: string }, asi?: AsiStrictConfig) {
    this.config = { ...DEFAULT_POLICY, ...config };
    this.config.basePath = resolve(this.config.basePath);
    this.asi = asi;
    this.config.allowedCommands.forEach(warnOpenEndedRule);
  }

  private asiConfig(): AsiStrictConfig {
    return this.asi ?? getAsiConfig();
  }

  /** Check if a command matches the policy's allowed list and isn't blocked */
  isCommandAllowed(command: string): boolean {
    const trimmed = command.trim();
    if (!trimmed) return false;

    // Reject shell metacharacters and malformed quoting BEFORE pattern matching.
    // Commands run with `shell: false`, but a scoped allowlist entry such as
    // `git *` must never be escapable into arbitrary execution via `;`, `|`,
    // `&&`, `$(...)`, backticks, redirection, or newlines (GHSA-qw6v-5fcf-5666).
    const argv = this.tokenizeCommand(trimmed);
    return argv !== null && this.isArgvAllowed(argv);
  }

  /** Like {@link isCommandAllowed}, for a command that is already an argument list. */
  isArgvAllowed(argv: readonly string[]): boolean {
    if (!Array.isArray(argv) || argv.length === 0 || argv[0] === '' || !argv.every((a) => typeof a === 'string' && !a.includes('\0'))) return false;

    // Blocklist/allowlist matching operates on the argv the executor runs.
    // Matching the raw string let quoting or extra whitespace evade both lists
    // while the tokenized executor ran the identical unquoted command
    // (GHSA-9v4f-j8cv-fhxw).
    if (this.config.blockedCommands.some(denyMatcher(argv))) return false;

    const asi = this.asiConfig();
    const matching = this.config.allowedCommands.filter((rule) => allowRuleMatches(rule, argv, isAsiEnforcing(asi)));
    if (matching.length === 0) return false;
    if (!isAsiActive(asi)) return true;

    // Strict mode: an open-ended rule (`node *`) must not decide on its own, and git options must not run programs.
    let reason: string | null = null;
    if (matching.every((rule) => isOpenRuleFor(rule, argv))) reason = 'only an open-ended command pattern allows this program';
    else {
      const injected = gitOptionInjection(argv);
      if (injected) reason = `git option can run a program or leave the repository: ${injected}`;
    }
    return reason === null || !asiViolation(asi, { kind: 'runtime', reason, details: { program: argv[0] } });
  }

  /**
   * Tokenize a command into an argv array suitable for `shell: false`
   * execution. Returns `null` for any command that contains unquoted shell
   * metacharacters or malformed quoting — i.e. exactly the inputs that
   * {@link isCommandAllowed} rejects. Quoted metacharacters are preserved as
   * literal data within their token.
   *
   * @param command - Raw command string to tokenize.
   * @returns The argv array, or `null` if the command is unsafe to execute.
   */
  tokenizeCommand(command: string): string[] | null {
    const parsed = parseCommandLine(command.trim());
    if (parsed.hasUnquotedMetacharacter || parsed.unterminatedQuote || parsed.argv.length === 0) {
      return null;
    }
    return parsed.argv;
  }

  /**
   * The canonical form of `command` (what the executor runs), or `null` if
   * it is unsafe. Proofs and approvals must bind to this, not the raw string.
   * Arguments with spaces or quotes are quoted, so two commands share a
   * canonical form only when they run the same argv.
   */
  canonicalCommand(command: string): string | null {
    const argv = this.tokenizeCommand(command);
    return argv === null ? null : canonicalArgv(argv);
  }

  /** Check if a command requires human approval */
  requiresApproval(command: string): boolean {
    const argv = this.tokenizeCommand(command);
    // Fail closed: a command that cannot be safely tokenized will be
    // rejected by isCommandAllowed regardless, but this method must never
    // silently answer "no approval needed" for input it could not parse.
    if (argv === null) return true;
    return this.config.approvalRequired.some(denyMatcher(argv));
  }

  /** Assess risk level of a command */
  assessRisk(command: string): 'low' | 'medium' | 'high' {
    const argv = this.tokenizeCommand(command);
    if (argv === null) return 'high'; // fail closed on unparseable input
    const trimmed = argv.join(' ').toLowerCase();
    const highRisk = ['rm ', 'del ', 'format', 'drop ', 'delete ', 'truncate ', 'git push', 'git reset', 'docker', 'kubectl'];
    const medRisk = ['git ', 'npm ', 'pip ', 'mv ', 'move ', 'cp ', 'copy ', 'chmod ', 'chown '];

    if (highRisk.some(p => trimmed.startsWith(p) || trimmed.includes(' ' + p))) return 'high';
    if (medRisk.some(p => trimmed.startsWith(p) || trimmed.includes(' ' + p))) return 'medium';
    return 'low';
  }

  /** Validate that a file path is within allowed scope */
  isPathAllowed(filePath: string): boolean {
    const normalized = this.resolvePath(filePath);
    if (!normalized) return false;

    // Whole path segments (GHSA-jvcm-f35g-w78p), and case-insensitive on Windows like the file system.
    const inside = (dir: string): boolean => InputSanitizer.isPathInside(resolve(this.config.basePath, dir), normalized);
    return !this.config.blockedPaths.some(inside) && this.config.allowedPaths.some(inside);
  }

  /**
   * Real working directory for a command, or `null` when `cwd` leads outside
   * the base directory and every allowed path.
   */
  resolveWorkingDirectory(cwd: string): string | null {
    const lexical = this.resolvePath(cwd);
    const real = lexical === null ? null : realPathOf(lexical);
    if (real === null) return null;
    const roots = [this.config.basePath, ...this.config.allowedPaths.map((p) => resolve(this.config.basePath, p))];
    return roots.some((r) => { const root = realPathOf(r); return root !== null && InputSanitizer.isPathInside(root, real); }) ? lexical : null;
  }

  /**
   * Where an allowed path really leads once links are resolved, or `null`
   * when that is outside every allowed path or inside a blocked one. An
   * allowed path that is itself a link the operator set up keeps working.
   */
  resolveRealPath(filePath: string): string | null {
    const lexical = this.resolvePath(filePath);
    if (lexical === null || !this.isPathAllowed(filePath)) return null;
    const real = realPathOf(lexical);
    if (real === null) return null;
    const inside = (dir: string): boolean => {
      const root = realPathOf(resolve(this.config.basePath, dir));
      return root !== null && InputSanitizer.isPathInside(root, real);
    };
    // A blocked entry that cannot be resolved still blocks by name (checked above).
    return !this.config.blockedPaths.some(inside) && this.config.allowedPaths.some(inside) ? real : null;
  }

  /** Resolve and validate a path against basePath (returns null if traversal detected) */
  resolvePath(filePath: string): string | null {
    if (process.platform === 'win32' && hasWindowsAlias(filePath)) return null;
    const normalized = normalize(filePath);
    const absolute = isAbsolute(normalized)
      ? normalized
      : join(this.config.basePath, normalized);
    const resolved = resolve(absolute);

    // Whole path segments, so '/foo/bar2' cannot match basePath '/foo/bar' (GHSA-jvcm-f35g-w78p).
    return InputSanitizer.isPathInside(this.config.basePath, resolved) ? resolved : null;
  }

  /** Get a copy of the current policy config */
  getConfig(): Readonly<SandboxPolicyConfig> {
    return { ...this.config };
  }

  /** Update allowed commands */
  allowCommand(pattern: string): void {
    if (!this.config.allowedCommands.includes(pattern)) {
      this.config.allowedCommands.push(pattern);
      warnOpenEndedRule(pattern);
    }
  }

  /** Remove an allowed command pattern */
  disallowCommand(pattern: string): void {
    this.config.allowedCommands = this.config.allowedCommands.filter(c => c !== pattern);
  }

  /** Update allowed paths */
  allowPath(path: string): void {
    if (!this.config.allowedPaths.includes(path)) {
      this.config.allowedPaths.push(path);
    }
  }

  /** Block a path */
  blockPath(path: string): void {
    if (!this.config.blockedPaths.includes(path)) {
      this.config.blockedPaths.push(path);
    }
  }

  get basePath(): string { return this.config.basePath; }
  get maxConcurrentProcesses(): number { return this.config.maxConcurrentProcesses; }
  get defaultTimeoutMs(): number { return this.config.defaultTimeoutMs; }
  get defaultMaxOutputBytes(): number { return this.config.defaultMaxOutputBytes; }
  get autoApproveReads(): boolean { return this.config.autoApproveReads; }
  /** Whether `ASI_STRICT_MODE=enforce` rules apply to this policy. */
  get strict(): boolean { return isAsiEnforcing(this.asiConfig()); }
}

/**
 * Whether a Windows path uses a spelling that names another file than it
 * seems to: an alternate data stream (`file::$DATA`) or a segment ending in
 * a dot or space, which Windows drops.
 */
function hasWindowsAlias(filePath: string): boolean {
  const rest = filePath.replace(/^(?:[\\/]{2}\?[\\/])?[A-Za-z]:/, '');
  return rest.includes(':') || rest.split(/[\\/]/).some((s) => s !== '.' && s !== '..' && /[. ]$/.test(s));
}

const warnedRules = new Set<string>();

/** Warn once per pattern that opens an interpreter, shell, package runner, or git completely. */
function warnOpenEndedRule(pattern: string): void {
  const program = openEndedRule(pattern);
  if (program === null || warnedRules.has(pattern) || warnedRules.size >= 100) return;
  warnedRules.add(pattern);
  process.emitWarning(
    `SandboxPolicy: the allowed command "${pattern}" lets ${program === '*' ? 'any program' : program} run with any arguments, which is the same as allowing every command. Name the subcommand or script instead (for example "npm test"). ASI_STRICT_MODE=enforce refuses it.`,
    { code: 'NAI_OPEN_COMMAND_RULE' },
  );
}

// ============================================================================
// SHELL EXECUTOR
// ============================================================================

/**
 * Sandboxed shell command executor with timeout, output limits, and
 * concurrent process tracking.
 *
 * @example
 * ```typescript
 * const executor = new ShellExecutor(policy);
 * const result = await executor.execute('npm test', { agentId: 'tester' });
 * console.log(result.exitCode, result.stdout);
 * ```
 */
export class ShellExecutor {
  private readonly policy: SandboxPolicy;
  private activeProcesses = 0;
  /** Running programs → how to signal them */
  private readonly children = new Map<ChildProcess, (signal: NodeJS.Signals) => boolean>();
  private readonly scrubEnv: boolean;
  private readonly baseEnv: NodeJS.ProcessEnv | undefined;
  private readonly passEnv: ReadonlySet<string> | undefined;

  /**
   * @param policy  Sandbox policy.
   * @param opts.scrubEnv  Withhold environment variables that look like secrets from child processes. Default: true, unless `baseEnv` is given.
   * @param opts.passEnv  Names of such variables that child processes get anyway.
   * @param opts.baseEnv  Environment child processes start from (default: this process's environment).
   */
  constructor(policy: SandboxPolicy, opts: { scrubEnv?: boolean; passEnv?: readonly string[]; baseEnv?: NodeJS.ProcessEnv } = {}) {
    this.policy = policy;
    this.baseEnv = opts.baseEnv;
    this.scrubEnv = opts.scrubEnv ?? opts.baseEnv === undefined;
    this.passEnv = opts.passEnv && new Set(opts.passEnv.map((n) => n.toUpperCase()));
  }

  /** Terminate every running child process and the programs it started. Returns how many child processes were signalled. */
  killAll(): number {
    let n = 0;
    for (const kill of this.children.values()) {
      if (kill('SIGKILL')) n++;
    }
    return n;
  }

  /** Execute a shell command within policy constraints */
  async execute(command: string, opts: ShellOptions = {}): Promise<ShellResult> {
    // Policy check
    if (!this.policy.isCommandAllowed(command)) {
      throw new RuntimePolicyError(`Command blocked by policy: ${command}`);
    }
    // The single source of truth for what runs: no string is ever handed to a
    // shell, so metacharacters cannot be interpreted (GHSA-qw6v-5fcf-5666).
    const argv = this.policy.tokenizeCommand(command);
    if (!argv) throw new RuntimePolicyError(`Command rejected — shell metacharacters are not permitted: ${command}`);
    return this.launch(argv, opts);
  }

  /**
   * Execute an argument list as it is, under the same policy. Nothing is
   * parsed, so an argument may contain any character except NUL.
   *
   * @param opts.stdin  Text written to the program's standard input.
   * @param opts.discardStderr  Do not read standard error (it then does not count towards the output limit).
   * @param opts.ownGroup  Start the program in its own process group, so that ending it also ends the programs it started (not on Windows).
   */
  async executeArgv(argv: readonly string[], opts: ArgvOptions = {}): Promise<ShellResult> {
    const copy = Array.isArray(argv) ? [...argv] : [];
    // The arguments are not repeated in the error: they may hold data that does not belong in a log.
    if (!this.policy.isArgvAllowed(copy)) throw new RuntimePolicyError('Command blocked by policy');
    return this.launch(copy, opts);
  }

  private async launch(argv: string[], opts: LaunchOptions): Promise<ShellResult> {
    if (opts.signal?.aborted) throw new RuntimeExecutionError('Aborted before the program was started');
    // Concurrency check
    if (this.activeProcesses >= this.policy.maxConcurrentProcesses) {
      throw new RuntimePolicyError(
        `Concurrency limit reached (${this.policy.maxConcurrentProcesses} max)`,
      );
    }

    const cwd = opts.cwd
      ? (this.policy.resolvePath(opts.cwd) ?? this.policy.basePath)
      : this.policy.basePath;
    if (opts.cwd && this.policy.resolveWorkingDirectory(cwd) === null) {
      throw new RuntimePolicyError(`Working directory not allowed: ${opts.cwd}`);
    }

    const timeoutMs = opts.timeoutMs ?? this.policy.defaultTimeoutMs;
    const maxBytes = opts.maxOutputBytes ?? this.policy.defaultMaxOutputBytes;

    this.activeProcesses++;

    try {
      return await this.spawnCommand(argv, cwd, timeoutMs, maxBytes, opts.env, opts);
    } finally {
      this.activeProcesses--;
    }
  }

  /** Where a command with these options would run, for the check of its scripts (`lib/approved-scripts.ts`). */
  commandContext(opts: Pick<ShellOptions, 'cwd' | 'env'> = {}): CommandContext {
    const cwd = opts.cwd ? (this.policy.resolvePath(opts.cwd) ?? this.policy.basePath) : this.policy.basePath;
    return { cwd, basePath: this.policy.basePath, env: this.childEnv(opts.env) };
  }

  private childEnv(env: Record<string, string> | undefined): NodeJS.ProcessEnv {
    const inherited = this.baseEnv ?? process.env;
    const base = this.scrubEnv ? scrubSecretEnv(inherited, this.passEnv) : inherited;
    return env ? { ...base, ...env } : base;
  }

  /** Get the number of currently running processes */
  get running(): number { return this.activeProcesses; }

  private spawnCommand(
    argv: string[],
    cwd: string,
    timeoutMs: number,
    maxBytes: number,
    env?: Record<string, string>,
    io: LaunchOptions = {},
  ): Promise<ShellResult> {
    const { stdin, signal } = io;
    const group = io.ownGroup === true && process.platform !== 'win32';
    return new Promise((resolvePromise, reject) => {
      const file = argv[0]!;
      const args = argv.slice(1);

      const childEnv = this.childEnv(env);
      // Never from the working directory, where agents may write.
      const program = resolveProgram(file, { env: childEnv });
      if (program === null) return reject(new RuntimeExecutionError(`Failed to spawn: spawn ${file} ENOENT`));
      const child = spawn(program, args, {
        argv0: file,
        cwd,
        env: childEnv,
        stdio: [stdin === undefined ? 'ignore' : 'pipe', 'pipe', io.discardStderr ? 'ignore' : 'pipe'],
        windowsHide: true,
        shell: false,
        detached: group,
      });
      let treeKilled = false;
      const kill = (sig: NodeJS.Signals): boolean => {
        if (group && child.pid !== undefined) {
          try {
            return process.kill(-child.pid, sig);
          } catch {
            return false; // nothing is left of the group
          }
        }
        if (sig !== 'SIGKILL' || child.pid === undefined) return child.kill(sig);
        // Ending only the program itself would leave those it started running.
        if (treeKilled || child.exitCode !== null || child.signalCode !== null) return false;
        treeKilled = true;
        return killTree(child.pid);
      };
      this.children.set(child, kill);
      if (stdin !== undefined && child.stdin) {
        child.stdin.on('error', () => undefined); // the program may exit without reading it
        child.stdin.end(stdin);
      }

      let stdout = '';
      let stderr = '';
      let totalBytes = 0;
      let timedOut = false;
      let truncated = false;

      let settled = false;
      let exited = false;
      let ending = false;
      const timers: ReturnType<typeof setTimeout>[] = [];
      // A character can be split between two chunks.
      const outText = new StringDecoder('utf8');
      const errText = new StringDecoder('utf8');

      /** End the program: SIGTERM, SIGKILL after `graceMs`, and then stop waiting for whoever still holds its output open. */
      const end = (graceMs: number): void => {
        ending = true;
        const force = (): void => {
          if (group || !exited) kill('SIGKILL');
          timers.push(setTimeout(() => {
            child.stdout?.destroy();
            child.stderr?.destroy();
            finish(child.exitCode);
          }, 1000));
        };
        // Without a grace period the signal is sent before this returns, so that the caller may exit.
        if (graceMs <= 0) return force();
        kill('SIGTERM');
        timers.push(setTimeout(force, graceMs));
      };

      const timer = setTimeout(() => {
        timedOut = true;
        end(2000);
      }, timeoutMs);
      const onAbort = (): void => end(0);
      signal?.addEventListener('abort', onAbort, { once: true });

      child.stdout?.on('data', (chunk: Buffer) => {
        totalBytes += chunk.length;
        if (totalBytes <= maxBytes) {
          stdout += outText.write(chunk);
        } else if (!truncated) {
          truncated = true;
          stdout += OUTPUT_TRUNCATED;
          end(2000);
        }
      });

      child.stderr?.on('data', (chunk: Buffer) => {
        totalBytes += chunk.length;
        if (totalBytes <= maxBytes) {
          stderr += errText.write(chunk);
        }
      });

      child.on('exit', () => { exited = true; io.onExit?.(); });
      child.on('close', (code) => finish(code));

      const finish = (code: number | null): void => {
        if (settled) return;
        settled = true;
        // The program is gone, but one that it started may have ignored SIGTERM.
        if (group && ending) kill('SIGKILL');
        clearTimeout(timer);
        timers.forEach(clearTimeout);
        signal?.removeEventListener('abort', onAbort);
        this.children.delete(child);
        resolvePromise({
          exitCode: code ?? (timedOut ? 124 : 1),
          stdout,
          stderr,
          durationMs: Date.now() - startTime,
          timedOut,
          truncated,
        });
      };

      child.on('error', (err) => {
        settled = true;
        clearTimeout(timer);
        timers.forEach(clearTimeout);
        signal?.removeEventListener('abort', onAbort);
        this.children.delete(child);
        reject(new RuntimeExecutionError(`Failed to spawn: ${err.message}`));
      });

      const startTime = Date.now();
    });
  }
}

/** Appended to output that was cut at the limit. */
export const OUTPUT_TRUNCATED = '\n[OUTPUT TRUNCATED — exceeded limit]';

let toldAboutSecrets = false;

/** Copy of `env` without variables that look like secrets, except those that the user named. */
function scrubSecretEnv(env: NodeJS.ProcessEnv, pass: ReadonlySet<string> | undefined): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  const withheld: string[] = [];
  for (const [k, v] of Object.entries(env)) {
    if (!isSecretVariable(k, v) || pass?.has(k.toUpperCase())) out[k] = v;
    else withheld.push(k);
  }
  if (withheld.length > 0 && pass === undefined && !toldAboutSecrets) {
    toldAboutSecrets = true;
    process.emitWarning(
      `AgentRuntime: programs that agents start do not get these environment variables, because they look like secrets: ${withheld.sort().join(', ')}. Name the ones your programs need in passEnv, for example passEnv: ['${withheld[0]}'].`,
      { code: 'NAI_SECRETS_WITHHELD' },
    );
  }
  return out;
}

// ============================================================================
// FILE ACCESSOR
// ============================================================================

const LINK_OUT_OF_SCOPE = 'Path leads outside the allowed scope through a link';
const readFileFd = promisify(readFile);
const closeFd = promisify(close);

/**
 * Policy-scoped file system accessor. All paths are validated against
 * the sandbox policy before any I/O.
 *
 * **Error contract:** All public methods (`read`, `write`, `list`) return a
 * `{success: boolean, ...}` result object — they never throw. All access-denied
 * paths (path traversal, out-of-scope under `sourceProtection`, policy-blocked
 * reads/writes, links that lead out of scope, and `SourceProtectionError`) are caught at the method boundary
 * and converted to `{success: false, error: <message>}`. The `error` field
 * contains a short description without leaking internal path details.
 *
 * @example
 * ```typescript
 * const files = new FileAccessor(policy);
 * const result = await files.read('src/index.ts', 'reader-agent');
 * ```
 */
export class FileAccessor {
  private readonly policy: SandboxPolicy;

  constructor(policy: SandboxPolicy) {
    this.policy = policy;
  }

  /**
   * Checks whether the resolved absolute path is blocked by source protection.
   * Throws SourceProtectionError if access is denied.
   */
  private checkSourceProtection(resolvedPath: string, agentId: string): void {
    const cfg = this.policy.getConfig();
    if (!cfg.sourceProtection) return;

    const base = cfg.basePath;
    const env = cfg.env ?? '';
    const real = realPathOf(resolvedPath);

    // The only permitted subtree under source protection is data/<env>/ (when env
    // is set) or data/ (legacy). All source code paths are blocked.
    const dataEnvDir = env
      ? resolve(base, 'data', env)
      : resolve(base, 'data');

    // By name and by where links lead: a link inside data/ must not reach source code.
    const realDataDir = realPathOf(dataEnvDir);
    if (InputSanitizer.isPathInside(dataEnvDir, resolvedPath) && real !== null && realDataDir !== null && InputSanitizer.isPathInside(realDataDir, real)) {
      return; // allowed
    }

    throw new SourceProtectionError(resolvedPath, agentId);
  }

  /** Read a file within the sandbox scope */
  async read(filePath: string, agentId: string): Promise<FileResult> {
    const start = Date.now();
    const resolved = this.policy.resolvePath(filePath);

    if (!resolved) {
      return { success: false, path: filePath, error: 'Path traversal blocked', durationMs: Date.now() - start };
    }
    if (!this.policy.isPathAllowed(filePath)) {
      return { success: false, path: filePath, error: 'Path not in allowed scope', durationMs: Date.now() - start };
    }

    try {
      this.checkSourceProtection(resolved, agentId);
    } catch (err) {
      if (err instanceof SourceProtectionError) {
        return { success: false, path: resolved, error: err.message, durationMs: Date.now() - start };
      }
      throw err;
    }

    const real = this.policy.resolveRealPath(filePath);
    if (!real) return { success: false, path: filePath, error: LINK_OUT_OF_SCOPE, durationMs: Date.now() - start };

    try {
      // Links are resolved and checked above; the open refuses one planted since.
      const fd = openForRead(real, { refuseHardLinks: this.policy.strict });
      let content: string;
      try {
        content = await readFileFd(fd, 'utf-8');
      } finally {
        await closeFd(fd);
      }
      return { success: true, path: resolved, content, durationMs: Date.now() - start };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { success: false, path: resolved, error: msg, durationMs: Date.now() - start };
    }
  }

  /**
   * Write a file within the sandbox scope.
   * @param opts.expectedTarget  Real path the caller already checked; the write is refused if the name now leads elsewhere.
   */
  async write(filePath: string, content: string, agentId: string, opts: { expectedTarget?: string | null } = {}): Promise<FileResult> {
    const start = Date.now();
    const resolved = this.policy.resolvePath(filePath);

    if (!resolved) {
      return { success: false, path: filePath, error: 'Path traversal blocked', durationMs: Date.now() - start };
    }
    if (!this.policy.isPathAllowed(filePath)) {
      return { success: false, path: filePath, error: 'Path not in allowed scope', durationMs: Date.now() - start };
    }

    try {
      this.checkSourceProtection(resolved, agentId);
    } catch (err) {
      if (err instanceof SourceProtectionError) {
        return { success: false, path: resolved, error: err.message, durationMs: Date.now() - start };
      }
      throw err;
    }

    const real = this.policy.resolveRealPath(filePath);
    if (!real) return { success: false, path: filePath, error: LINK_OUT_OF_SCOPE, durationMs: Date.now() - start };
    if (opts.expectedTarget !== undefined && real !== opts.expectedTarget) return { success: false, path: filePath, error: 'Path changed while the write was being approved', durationMs: Date.now() - start };

    try {
      await mkdir(dirname(real), { recursive: true });
      // Re-checked after the await: the directories must still lead to the same place.
      if (this.policy.resolveRealPath(filePath) !== real) return { success: false, path: filePath, error: LINK_OUT_OF_SCOPE, durationMs: Date.now() - start };
      writeFileNoLinks(real, content);
      return { success: true, path: resolved, durationMs: Date.now() - start };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { success: false, path: resolved, error: msg, durationMs: Date.now() - start };
    }
  }

  /** List directory contents within the sandbox scope */
  async list(dirPath: string, agentId: string): Promise<FileResult> {
    const start = Date.now();
    const resolved = this.policy.resolvePath(dirPath);

    if (!resolved) {
      return { success: false, path: dirPath, error: 'Path traversal blocked', durationMs: Date.now() - start };
    }
    if (!this.policy.isPathAllowed(dirPath)) {
      return { success: false, path: dirPath, error: 'Path not in allowed scope', durationMs: Date.now() - start };
    }

    try {
      this.checkSourceProtection(resolved, agentId);
    } catch (err) {
      if (err instanceof SourceProtectionError) {
        return { success: false, path: resolved, error: err.message, durationMs: Date.now() - start };
      }
      throw err;
    }

    const real = this.policy.resolveRealPath(dirPath);
    if (!real) return { success: false, path: dirPath, error: LINK_OUT_OF_SCOPE, durationMs: Date.now() - start };

    try {
      const items = await readdir(real);
      const entries: string[] = [];
      for (const item of items) {
        const itemPath = join(real, item);
        const info = await stat(itemPath);
        entries.push(info.isDirectory() ? `${item}/` : item);
      }
      return { success: true, path: resolved, entries, durationMs: Date.now() - start };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { success: false, path: resolved, error: msg, durationMs: Date.now() - start };
    }
  }
}

// ============================================================================
// APPROVAL GATE
// ============================================================================

/**
 * Human-in-the-loop approval gate. Queues requests and waits for
 * a decision from the configured callback.
 *
 * @example
 * ```typescript
 * const gate = new ApprovalGate(async (req) => {
 *   return { approved: true, approvedBy: 'operator' };
 * });
 * const decision = await gate.request({ type: 'shell', target: 'npm publish', ... });
 * ```
 *
 * The callback gets the whole request. The events and the history get it
 * without the preview of the content.
 */
export class ApprovalGate extends EventEmitter {
  private readonly callback: ApprovalCallback | null;
  private readonly autoApproveAll: boolean;
  private readonly history: Array<{ request: ApprovalRequest; decision: ApprovalDecision }> = [];

  constructor(callback?: ApprovalCallback, autoApproveAll = false) {
    super();
    this.callback = callback ?? null;
    this.autoApproveAll = autoApproveAll;
  }

  /** Request approval for an operation. It is denied at once when `signal` is aborted. */
  async request(request: ApprovalRequest, signal?: AbortSignal): Promise<ApprovalDecision> {
    const req = withoutPreview(request);
    this.emit('requested', req);

    // Under caution a person decides, not a setting.
    if (this.autoApproveAll && req.caution === undefined) {
      const decision: ApprovalDecision = { approved: true, approvedBy: 'auto-approve-all' };
      this.history.push({ request: req, decision });
      this.emit('decided', req, decision);
      return decision;
    }

    if (!this.callback) {
      const decision: ApprovalDecision = { approved: false, reason: req.caution === undefined ? 'No approval callback configured' : `A person must approve this, because ${req.caution}, but no approval callback is configured` };
      this.history.push({ request: req, decision });
      this.emit('decided', req, decision);
      return decision;
    }

    const decision = await (signal ? unlessAborted(signal, () => this.callback!(request, signal)) : this.callback(request));
    this.history.push({ request: req, decision });
    this.emit('decided', req, decision);
    return decision;
  }

  /** Get approval history */
  getHistory(): ReadonlyArray<{ request: ApprovalRequest; decision: ApprovalDecision }> {
    return this.history;
  }

  /** Get count of approvals/denials */
  getStats(): { total: number; approved: number; denied: number } {
    const approved = this.history.filter(h => h.decision.approved).length;
    return { total: this.history.length, approved, denied: this.history.length - approved };
  }
}

// ============================================================================
// AGENT RUNTIME (Facade)
// ============================================================================

/** The decision of `ask`, or a denial as soon as `signal` is aborted. */
async function unlessAborted(signal: AbortSignal, ask: () => Promise<ApprovalDecision>): Promise<ApprovalDecision> {
  const denial = (): ApprovalDecision => ({ approved: false, reason: signal.reason instanceof Error ? signal.reason.message : 'stopped' });
  if (signal.aborted) return denial();
  let onAbort: () => void = () => undefined;
  const aborted = new Promise<ApprovalDecision>((settle) => {
    onAbort = () => settle(denial());
    signal.addEventListener('abort', onAbort, { once: true });
  });
  try {
    return await Promise.race([aborted, ask()]);
  } finally {
    signal.removeEventListener('abort', onAbort);
  }
}

/** What {@link AgentRuntime.stopAgent} did. */
export interface StopResult {
  /** Running commands that were told to end */
  ended: number;
  /** Commands whose own program was gone already while one that it started goes on. Such a program cannot be ended from here. */
  leftRunning: number;
}

/** A command or file operation in progress. */
interface StoppableAction {
  readonly agentId: string;
  readonly controller: AbortController;
  /** Whether a command runs: not yet, yes, or its own program is gone but its output is still held open */
  state: 'waiting' | 'running' | 'orphaned';
  /** Why it was stopped */
  stopped: string | null;
}

/**
 * Unified agent execution runtime. Combines policy, shell, file access,
 * and approval into a single interface for agent consumption.
 *
 * @example
 * ```typescript
 * const runtime = new AgentRuntime({
 *   policy: {
 *     basePath: '/project',
 *     allowedCommands: ['npm test', 'npm run *', 'git status', 'git diff'],
 *   },
 *   onApproval: async (req) => {
 *     console.log(`Approve? ${req.type}: ${req.target}`);
 *     return { approved: true, approvedBy: 'operator' };
 *   },
 * });
 *
 * const result = await runtime.exec('npm test', 'tester-agent');
 * ```
 */
export class AgentRuntime extends EventEmitter {
  readonly policy: SandboxPolicy;
  readonly shell: ShellExecutor;
  readonly files: FileAccessor;
  readonly gate: ApprovalGate;
  private auditLog: RuntimeAuditEntry[] = [];
  private readonly receiptManager = new SecureTokenManager();
  private readonly asi: AgentRuntimeOptions['asi'] & { config: AsiStrictConfig } | undefined;
  private readonly lease: LeaseCheck | undefined;
  private readonly guarded: GuardedCheck | undefined;
  private readonly sandbox: AgentRuntimeOptions['sandbox'];
  private readonly governor: ActionGovernor | undefined;
  /** Commands and file operations that run or wait for approval */
  private readonly actions = new Set<StoppableAction>();

  constructor(opts: AgentRuntimeOptions) {
    super();
    this.lease = opts.lease;
    this.guarded = opts.guarded;
    this.sandbox = opts.sandbox;
    this.governor = opts.governor;
    const asiConfig = opts.asi ? (opts.asi.config ?? getAsiConfig()) : undefined;
    const enforcing = asiConfig !== undefined && isAsiEnforcing(asiConfig);
    this.asi = opts.asi && asiConfig ? { ...opts.asi, config: asiConfig } : undefined;
    this.policy = new SandboxPolicy(enforcing ? { ...opts.policy, sourceProtection: true } : opts.policy, asiConfig);
    this.shell = new ShellExecutor(this.policy, { scrubEnv: enforcing || opts.scrubEnv !== false, passEnv: opts.passEnv });
    this.files = new FileAccessor(this.policy);
    this.gate = new ApprovalGate(opts.onApproval, opts.autoApproveAll);

    // Wire approval events
    this.gate.on('requested', (req: ApprovalRequest) => {
      this.emit('approval:requested', req);
      this.audit({ action: 'approval_requested', agentId: req.agentId, target: req.target, result: 'success' });
    });
    this.gate.on('decided', (req: ApprovalRequest, dec: ApprovalDecision) => {
      this.emit('approval:decided', req, dec);
      this.audit({
        action: dec.approved ? 'approval_granted' : 'approval_denied',
        agentId: req.agentId,
        target: req.target,
        result: dec.approved ? 'success' : 'denied',
        details: { approvedBy: dec.approvedBy, reason: dec.reason },
      });
    });
  }

  /**
   * Execute a shell command with policy + approval checks.
   * Returns ShellResult on success, throws on policy violation.
   */
  exec(command: string, agentId: string, opts: ShellOptions = {}): Promise<ShellResult> {
    return this.stoppable(agentId, (action) => this.execAction(command, agentId, opts, action), opts.signal);
  }

  private async execAction(command: string, agentId: string, opts: ShellOptions, action: StoppableAction): Promise<ShellResult> {
    const cautionAtCall = cautionFor(agentId); // the task may end during an await below
    this.asi?.halt?.assertNotHalted();
    this.lease?.assertActive({ tool: 'shell_exec' });
    const refusedExec = this.governed({ agentId, kind: 'shell', resource: command.slice(0, 512) }, 'shell_execute', command);
    if (refusedExec) throw new ActionRefusedError({ agentId, kind: 'shell' }, refusedExec);
    // Policy check
    if (!this.policy.isCommandAllowed(command)) {
      this.emit('policy:violation', agentId, command, 'Command not allowed by policy');
      this.audit({ action: 'shell_execute', agentId, target: command, result: 'blocked' });
      throw new RuntimePolicyError(`Command blocked by policy: ${command}`);
    }

    await this.checkProof('shell_exec', this.shellProofArgs(command), agentId, command, opts.proof);

    // Approval check
    const caution = cautionAtCall ?? cautionFor(agentId);
    const needsApproval = caution !== null || (opts.requiresApproval ?? this.policy.requiresApproval(command));
    let changed: (() => string | null) | null = null;
    if (needsApproval) {
      // The caller must not change what runs while the question is open.
      opts = { ...opts, ...(opts.env ? { env: { ...opts.env } } : {}) };
      const argv = this.policy.tokenizeCommand(command) ?? [];
      const where = this.commandContext(opts);
      let record: ScriptRecord;
      try {
        record = recordScripts(argv, where);
      } catch (err) {
        const reason = err instanceof Error ? err.message : 'its scripts cannot be checked';
        this.audit({ action: 'shell_execute', agentId, target: command, result: 'blocked', details: { reason } });
        throw new RuntimeApprovalError(`Command refused: ${reason}`);
      }
      const scripts = approvedScripts(record);
      changed = () => changedScript(record, argv, where);
      const decision = await this.gate.request({
        type: 'shell',
        target: command,
        agentId,
        risk: this.policy.assessRisk(command),
        timestamp: Date.now(),
        ...(scripts.length === 0 ? {} : { scripts }),
        ...(caution === null ? {} : { caution }),
      }, action.controller.signal);
      if (!decision.approved) {
        this.audit({ action: 'shell_execute', agentId, target: command, result: 'denied', details: { reason: decision.reason } });
        throw new RuntimeApprovalError(`Command denied: ${decision.reason ?? 'no reason given'}`);
      }
      // An approval can take minutes; a stop issued meanwhile wins.
      this.asi?.halt?.assertNotHalted();
      this.lease?.assertActive({ tool: 'shell_exec' });
    }
    const stopped = this.stopReason(action);
    if (stopped !== null) {
      this.audit({ action: 'shell_execute', agentId, target: command, result: 'blocked', details: { stopped } });
      throw new ActionRefusedError({ agentId, kind: 'shell' }, stopped);
    }
    // Last, so that as little time as possible passes before the start.
    const swapped = changed?.() ?? null;
    if (swapped !== null) {
      this.audit({ action: 'shell_execute', agentId, target: command, result: 'blocked', details: { changedAfterApproval: swapped } });
      throw new RuntimeApprovalError(`Command refused: ${swapped} changed after the approval was requested. Run the command again to ask for a new approval.`);
    }

    // Execute
    this.emit('command:start', agentId, command);
    action.state = 'running';
    const running = { ...opts, agentId, signal: action.controller.signal, onExit: () => { action.state = 'orphaned'; } };
    const result = this.sandbox ? await this.execSandboxed(command, running) : await this.shell.execute(command, running);
    this.emit('command:complete', agentId, command, result);
    // Issue outcome-bound receipt — runtime authority, not agent's word
    const outputHash = createHash('sha256')
      .update(result.stdout + result.stderr + String(result.exitCode))
      .digest('hex');
    result.receipt = this.receiptManager.generateReceipt(agentId, 'shell_execute', command, result.exitCode, outputHash);
    this.audit({
      action: 'shell_execute',
      agentId,
      target: command,
      result: result.exitCode === 0 && action.stopped === null ? 'success' : (result.timedOut ? 'timeout' : 'error'),
      durationMs: result.durationMs,
      details: { exitCode: result.exitCode, timedOut: result.timedOut, ...(action.stopped === null ? {} : { stopped: action.stopped }) },
    });
    return result;
  }

  /** Where a command would run, for the check of its scripts. */
  private commandContext(opts: ShellOptions): CommandContext {
    if (!this.sandbox) return this.shell.commandContext(opts);
    const workspace = (opts.cwd ? this.policy.resolveWorkingDirectory(opts.cwd) : null) ?? this.policy.basePath;
    return { cwd: workspace, basePath: this.policy.basePath, env: { ...process.env, ...opts.env }, mountedAs: '/workspace' };
  }

  /** Read a file with policy + optional approval */
  readFile(filePath: string, agentId: string): Promise<FileResult> {
    return this.stoppable(agentId, (action) => this.readAction(filePath, agentId, action));
  }

  private async readAction(filePath: string, agentId: string, action: StoppableAction): Promise<FileResult> {
    const refused = this.governed({ agentId, kind: 'file-read', resource: resolve(this.policy.basePath, filePath) }, 'file_read', filePath);
    if (refused) return { success: false, path: filePath, error: `Action refused: ${refused}`, durationMs: 0 };
    if (!this.policy.isPathAllowed(filePath)) {
      this.emit('policy:violation', agentId, filePath, 'Path not allowed');
      this.audit({ action: 'file_read', agentId, target: filePath, result: 'blocked' });
      return { success: false, path: filePath, error: 'Path not allowed by policy', durationMs: 0 };
    }

    // Reads can auto-approve
    if (!this.policy.autoApproveReads) {
      const decision = await this.gate.request({
        type: 'file_read', target: filePath, agentId, risk: 'low', timestamp: Date.now(),
      }, action.controller.signal);
      if (!decision.approved) {
        this.audit({ action: 'file_read', agentId, target: filePath, result: 'denied' });
        return { success: false, path: filePath, error: decision.reason ? `Read denied: ${decision.reason}` : 'Read denied', durationMs: 0 };
      }
      const stopped = this.stopReason(action);
      if (stopped !== null) {
        this.audit({ action: 'file_read', agentId, target: filePath, result: 'blocked', details: { stopped } });
        return { success: false, path: filePath, error: `Action refused: ${stopped}`, durationMs: 0 };
      }
    }

    this.emit('file:access', agentId, filePath, 'read');
    const result = await this.files.read(filePath, agentId);
    this.audit({
      action: 'file_read', agentId, target: filePath,
      result: result.success ? 'success' : 'error', durationMs: result.durationMs,
    });
    return result;
  }

  /**
   * Write a file with policy + approval. The approval callback gets a preview
   * of what is written (`ApprovalRequest.content`).
   * @param opts.proof  ASI strict mode: proof for a gated `file_write` (see {@link writeProofArgs}).
   */
  writeFile(filePath: string, content: string, agentId: string, opts: { proof?: FormalProof } = {}): Promise<FileResult> {
    return this.stoppable(agentId, (action) => this.writeAction(filePath, content, agentId, opts, action));
  }

  private async writeAction(filePath: string, content: string, agentId: string, opts: { proof?: FormalProof }, action: StoppableAction): Promise<FileResult> {
    if (typeof content !== 'string') return { success: false, path: filePath, error: 'The content must be a string', durationMs: 0 };
    const cautionAtCall = cautionFor(agentId); // the task may end during an await below
    this.asi?.halt?.assertNotHalted();
    // Resolved once: the checks below, the approval, and the write all concern this one file.
    const target = realPathOf(resolve(this.policy.basePath, filePath));
    const linked = this.linkedTarget(filePath, target);
    const leaseRefusal = this.leaseRefusal(filePath, linked);
    if (leaseRefusal !== null) {
      this.audit({ action: 'file_write', agentId, target: filePath, result: 'blocked', details: { lease: leaseRefusal } });
      return { success: false, path: filePath, error: leaseRefusal, durationMs: 0 };
    }
    const refused = this.governed({ agentId, kind: 'file-write', resource: resolve(this.policy.basePath, filePath) }, 'file_write', filePath);
    if (refused) return { success: false, path: filePath, error: `Action refused: ${refused}`, durationMs: 0 };
    let guardedReason = this.guarded?.check({ kind: 'path', name: resolve(this.policy.basePath, filePath) }, content) ?? null;
    // A link must not give a governance file a second, unguarded name.
    if (this.guarded && !guardedReason && linked) guardedReason = this.guarded.check({ kind: 'path', name: linked }, content);
    if (guardedReason) {
      this.audit({ action: 'file_write', agentId, target: filePath, result: 'blocked', details: { guarded: guardedReason } });
      return { success: false, path: filePath, error: guardedReason, durationMs: 0 };
    }
    if (!this.policy.isPathAllowed(filePath)) {
      this.emit('policy:violation', agentId, filePath, 'Path not allowed');
      this.audit({ action: 'file_write', agentId, target: filePath, result: 'blocked' });
      return { success: false, path: filePath, error: 'Path not allowed by policy', durationMs: 0 };
    }

    try {
      await this.checkProof('file_write', this.writeProofArgs(filePath, content), agentId, filePath, opts.proof);
    } catch (err) {
      if (err instanceof AsiPolicyError) return { success: false, path: filePath, error: err.message, durationMs: 0 };
      throw err;
    }

    const caution = cautionAtCall ?? cautionFor(agentId);
    const decision = await this.gate.request({
      type: 'file_write', target: filePath, agentId, content: approvalContent(content), risk: 'medium', timestamp: Date.now(), ...(caution === null ? {} : { caution }),
    }, action.controller.signal);
    if (!decision.approved) {
      this.audit({ action: 'file_write', agentId, target: filePath, result: 'denied' });
      return { success: false, path: filePath, error: `Write denied: ${decision.reason ?? 'no reason'}`, durationMs: 0 };
    }
    // An approval can take minutes; a stop issued meanwhile wins, and the name must still lead to the file that was checked.
    this.asi?.halt?.assertNotHalted();
    const lateRefusal = this.leaseRefusal(filePath, linked);
    if (lateRefusal !== null) {
      this.audit({ action: 'file_write', agentId, target: filePath, result: 'blocked', details: { lease: lateRefusal } });
      return { success: false, path: filePath, error: lateRefusal, durationMs: 0 };
    }
    const stopped = this.stopReason(action);
    if (stopped !== null) {
      this.audit({ action: 'file_write', agentId, target: filePath, result: 'blocked', details: { stopped } });
      return { success: false, path: filePath, error: `Action refused: ${stopped}`, durationMs: 0 };
    }

    this.emit('file:access', agentId, filePath, 'write');
    const result = await this.files.write(filePath, content, agentId, { expectedTarget: target });
    // Issue outcome-bound receipt on successful write
    if (result.success) {
      const contentHash = createHash('sha256').update(content).digest('hex');
      result.receipt = this.receiptManager.generateReceipt(agentId, 'file_write', result.path, 0, contentHash);
    }
    this.audit({
      action: 'file_write', agentId, target: filePath,
      result: result.success ? 'success' : 'error', durationMs: result.durationMs,
    });
    return result;
  }

  /** List a directory with policy check */
  async listDir(dirPath: string, agentId: string): Promise<FileResult> {
    const refused = this.governed({ agentId, kind: 'file-read', resource: resolve(this.policy.basePath, dirPath) }, 'file_list', dirPath);
    if (refused) return { success: false, path: dirPath, error: `Action refused: ${refused}`, durationMs: 0 };
    if (!this.policy.isPathAllowed(dirPath)) {
      this.emit('policy:violation', agentId, dirPath, 'Path not allowed');
      this.audit({ action: 'file_list', agentId, target: dirPath, result: 'blocked' });
      return { success: false, path: dirPath, error: 'Path not allowed by policy', durationMs: 0 };
    }

    this.emit('file:access', agentId, dirPath, 'list');
    const result = await this.files.list(dirPath, agentId);
    this.audit({
      action: 'file_list', agentId, target: dirPath,
      result: result.success ? 'success' : 'error', durationMs: result.durationMs,
    });
    return result;
  }

  /** Why the lease does not cover writing `filePath` (and the file a link leads to), or `null`. */
  private leaseRefusal(filePath: string, linked: string | null): string | null {
    if (!this.lease) return null;
    try {
      this.lease.assertActive({ tool: 'file_write', path: filePath });
      if (linked) this.lease.assertActive({ tool: 'file_write', path: linked });
      return null;
    } catch (err) {
      return err instanceof Error ? err.message : 'No valid lease';
    }
  }

  /**
   * The file a write really reaches (`real`), named under the configured base,
   * when links or another spelling make it differ from the name given;
   * `null` when they are the same.
   */
  private linkedTarget(filePath: string, real: string | null): string | null {
    const lexical = resolve(this.policy.basePath, filePath);
    const realBase = realPathOf(this.policy.basePath);
    if (real === null || realBase === null) return null; // refused later by the file accessor
    // Express it under the configured base, which may itself be reached through a link.
    const named = InputSanitizer.isPathInside(realBase, real) ? resolve(this.policy.basePath, relative(realBase, real)) : real;
    return InputSanitizer.isPathInside(named, lexical) && InputSanitizer.isPathInside(lexical, named) ? null : named;
  }

  /** Get the internal audit log */
  getAuditLog(): ReadonlyArray<RuntimeAuditEntry> {
    return this.auditLog;
  }

  /** Ask the governor; returns the refusal reason (audited) or `null`. */
  private governed(action: GovernedAction, auditAction: RuntimeAuditEntry['action'], target: string): string | null {
    if (!this.governor) return null;
    const verdict = governorVerdict(this.governor, action);
    if (verdict.allowed) return null;
    const reason = verdict.reason ?? 'refused';
    this.audit({ action: auditAction, agentId: action.agentId, target, result: 'blocked', details: { governor: reason } });
    return reason;
  }

  /** Arguments a `shell_exec` proof must bind to: the canonical command. */
  shellProofArgs(command: string): { command: string } {
    return { command: this.policy.canonicalCommand(command) ?? command };
  }

  /** Arguments a `file_write` proof must bind to: resolved path and content hash. */
  writeProofArgs(filePath: string, content: string): { path: string; sha256: string } {
    return {
      path: this.policy.resolvePath(filePath) ?? filePath,
      sha256: createHash('sha256').update(content).digest('hex'),
    };
  }

  /**
   * End what one agent does here right now: its running commands with the
   * programs they started, also in a sandbox, and whatever of it still waits
   * for approval, which is refused.
   *
   * Later actions are not refused. That is the job of the governor, so halt the
   * agent there first, or let `QuarantineManager` do both (its `runtime` option).
   *
   * @param agentId  The agent, exactly as passed to `exec()`.
   * @param reason  Why, for the audit log and the refused actions.
   * @returns How many running commands were told to end, and how many left a program behind.
   */
  stopAgent(agentId: string, reason: string): StopResult {
    if (typeof agentId !== 'string' || agentId === '') throw new TypeError('AgentRuntime.stopAgent: agentId must be a non-empty string');
    const why = String(reason || 'stopped').slice(0, 512);
    const result = this.stopActions(why, (a) => a.agentId === agentId);
    this.audit({ action: 'shell_execute', agentId, target: 'stop-agent', result: 'blocked', details: { reason: why, killed: result.ended, leftRunning: result.leftRunning } });
    return result;
  }

  /** Mark the matching actions as stopped and end those that run. */
  private stopActions(reason: string, matches: (action: StoppableAction) => boolean): StopResult {
    const result: StopResult = { ended: 0, leftRunning: 0 };
    for (const action of [...this.actions]) {
      if (action.stopped !== null || !matches(action)) continue;
      action.stopped = reason;
      if (action.state === 'running') result.ended++;
      if (action.state === 'orphaned') result.leftRunning++;
      action.controller.abort(new Error(`agent stopped: ${reason}`));
    }
    return result;
  }

  /** Keep track of `work` while it runs, so that it can be stopped. `outer` stops it too. */
  private async stoppable<T>(agentId: string, work: (action: StoppableAction) => Promise<T>, outer?: AbortSignal): Promise<T> {
    const action: StoppableAction = { agentId, controller: new AbortController(), state: 'waiting', stopped: null };
    const onAbort = (): void => action.controller.abort(outer?.reason);
    if (outer?.aborted) onAbort();
    outer?.addEventListener('abort', onAbort, { once: true });
    this.actions.add(action);
    try {
      return await work(action);
    } finally {
      this.actions.delete(action);
      outer?.removeEventListener('abort', onAbort);
    }
  }

  /** Why `action` may no longer go ahead although it was allowed when it began, or `null`. */
  private stopReason(action: StoppableAction): string | null {
    if (action.stopped !== null) return `agent stopped: ${action.stopped}`;
    try {
      const halted = this.governor?.haltedReason?.(action.agentId) ?? null;
      return halted === null ? null : `agent halted: ${halted}`;
    } catch (err) {
      return `governor failed: ${err instanceof Error ? err.message : String(err)}`;
    }
  }

  /** Kill-switch hook (ASI `HaltCoordinator`): terminate the running commands of every agent, also in a sandbox. */
  halt(reason: string): number {
    // Then whatever was started through `shell` directly.
    const { ended, leftRunning } = this.stopActions(String(reason || 'halted').slice(0, 512), () => true);
    const killed = ended + this.shell.killAll();
    this.audit({ action: 'shell_execute', agentId: 'system', target: 'halt', result: 'blocked', details: { reason, killed, ...(leftRunning > 0 ? { leftRunning } : {}) } });
    return killed;
  }

  private async execSandboxed(command: string, opts: ShellOptions): Promise<ShellResult> {
    const sandbox = this.sandbox!;
    const argv = this.policy.tokenizeCommand(command);
    if (!argv || argv.length === 0) throw new RuntimePolicyError(`Command rejected — shell metacharacters are not permitted: ${command}`);
    const workspace = opts.cwd ? this.policy.resolveWorkingDirectory(opts.cwd) : this.policy.basePath;
    if (!workspace) throw new RuntimePolicyError(`Working directory not allowed: ${opts.cwd}`);
    const r = await sandbox.runner.run({
      argv,
      workspace,
      env: opts.env,
      network: sandbox.network ?? 'none',
      limits: { ...sandbox.limits, ...(opts.timeoutMs ? { timeoutMs: opts.timeoutMs } : {}) },
      maxOutputBytes: opts.maxOutputBytes ?? this.policy.defaultMaxOutputBytes,
      ...(opts.signal ? { signal: opts.signal } : {}),
    });
    return { exitCode: r.exitCode, stdout: r.stdout, stderr: r.stderr, durationMs: r.durationMs, timedOut: r.timedOut, truncated: r.truncated };
  }

  private async checkProof(tool: string, args: unknown, agentId: string, target: string, proof: FormalProof | undefined): Promise<void> {
    const gate = this.asi?.proofGate;
    if (!gate || !isAsiActive(this.asi!.config) || !gate.requiresProof(tool)) return;
    const decision = await gate.check({ tool, args, agentId, proof });
    if (!decision.allowed) {
      this.emit('policy:violation', agentId, target, decision.violation ?? 'proof required');
      this.audit({ action: tool === 'shell_exec' ? 'shell_execute' : 'file_write', agentId, target, result: 'blocked', details: { asi: decision.violation } });
      throw new AsiPolicyError(`ASI strict mode: ${decision.violation ?? 'proof required'}`, 'ASI_PROOF_REQUIRED');
    }
  }

  /** Clear the internal audit log */
  clearAuditLog(): void {
    this.auditLog = [];
  }

  private audit(entry: Omit<RuntimeAuditEntry, 'timestamp'>): void {
    const full: RuntimeAuditEntry = { ...entry, timestamp: new Date().toISOString() };
    this.auditLog.push(full);
    this.emit('audit', full);
  }
}

// ============================================================================
// ERROR TYPES
// ============================================================================

/** Thrown when an operation violates the sandbox policy */
export class RuntimePolicyError extends Error {
  readonly code = 'POLICY_VIOLATION';
  constructor(message: string) {
    super(message);
    this.name = 'RuntimePolicyError';
  }
}

/** Thrown when an operation is denied by the approval gate */
export class RuntimeApprovalError extends Error {
  readonly code = 'APPROVAL_DENIED';
  constructor(message: string) {
    super(message);
    this.name = 'RuntimeApprovalError';
  }
}

/** Thrown when a command fails to spawn */
export class RuntimeExecutionError extends Error {
  readonly code = 'EXECUTION_ERROR';
  constructor(message: string) {
    super(message);
    this.name = 'RuntimeExecutionError';
  }
}
