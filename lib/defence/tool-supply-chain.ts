/**
 * Tool supply-chain defence (Phase 13.3).
 *
 * Three controls against poisoned or swapped MCP tools:
 *
 *  - **Manifest pinning** — every tool's `{name, description, inputSchema}` is
 *    hashed (SHA-256 of canonical JSON). A tool whose manifest changes after it
 *    was approved (a "rug pull") is refused until an operator re-approves the
 *    new hash. New tools are refused unless trust-on-first-use is enabled.
 *  - **Injection scanning** — tool descriptions and tool results are scanned
 *    with {@link PromptInjectionShield}; a poisoned description is refused, a
 *    poisoned result can be flagged or withheld.
 *  - **Server allowlist** — an MCP server launched over stdio must be an exact,
 *    version-pinned package on the allowlist (no floating `latest` tag, no ranges), or an
 *    explicitly allowed local command.
 *
 * @module DefenceToolSupplyChain
 */

import * as fs from 'fs';
import * as path from 'path';
import { canonicalHash } from '../asi/canonical';
import { PromptInjectionShield } from '../../security';

// ============================================================================
// MANIFEST PINNING
// ============================================================================

/** The parts of an MCP tool definition that are pinned. */
export interface ToolManifest {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

/** SHA-256 (hex) of the canonical JSON of a tool's name, description and input schema. */
export function toolManifestHash(tool: ToolManifest): string {
  return canonicalHash({
    name: tool.name,
    description: tool.description ?? '',
    inputSchema: tool.inputSchema ?? {},
  });
}

/** Outcome of checking one tool against the pin store. */
export type ToolPinStatus = 'pinned' | 'new' | 'changed' | 'suspicious';

/** Result of {@link ToolPinStore.check}. */
export interface ToolPinCheck {
  tool: string;
  status: ToolPinStatus;
  /** Whether the tool may be used. */
  accepted: boolean;
  hash: string;
  pinnedHash?: string;
  /** Injection rules matched in the description (status `suspicious`). */
  matchedRules?: string[];
}

/** Event emitted by {@link ToolPinStore}. */
export interface ToolPinEvent {
  type: 'pinned' | 'approved' | 'unpinned' | 'refused';
  tool: string;
  hash: string;
  status?: ToolPinStatus;
}

/** Options for {@link ToolPinStore}. */
export interface ToolPinStoreOptions {
  /** Pre-approved pins: tool name → manifest hash. */
  pins?: Record<string, string>;
  /** Pin unseen tools on first sight instead of refusing them (default false). */
  trustOnFirstUse?: boolean;
  /** Scan tool descriptions for prompt injection (default true). */
  scanDescriptions?: boolean;
  /** Shield used for scanning (default: a new PromptInjectionShield). */
  shield?: PromptInjectionShield;
  /** Maximum pinned tools (default 10,000). */
  maxTools?: number;
  /** Called on every pin / approval / refusal. */
  onEvent?: (event: ToolPinEvent) => void;
}

const HASH_RE = /^[0-9a-f]{64}$/;
const TOOL_NAME_RE = /^[\w.:/-]{1,256}$/;

/**
 * Pins MCP tool manifests and refuses tools whose definition changed since
 * approval.
 *
 * @example
 * ```ts
 * const pins = new ToolPinStore({ pins: savedPins });
 * const consumer = new MCPToolConsumer({ transport, pins });
 * ```
 */
export class ToolPinStore {
  private readonly pins = new Map<string, string>();
  private readonly tofu: boolean;
  private readonly scan: boolean;
  private readonly shield: PromptInjectionShield;
  private readonly maxTools: number;
  private readonly onEvent?: (event: ToolPinEvent) => void;

  constructor(options: ToolPinStoreOptions = {}) {
    this.tofu = options.trustOnFirstUse === true;
    this.scan = options.scanDescriptions !== false;
    this.shield = options.shield ?? new PromptInjectionShield();
    this.maxTools = options.maxTools ?? 10_000;
    this.onEvent = options.onEvent;
    for (const [name, hash] of Object.entries(options.pins ?? {})) this.setPin(name, hash);
  }

  /** Check a tool without changing any pin (except trust-on-first-use). */
  check(tool: ToolManifest): ToolPinCheck {
    if (!tool || typeof tool.name !== 'string' || !TOOL_NAME_RE.test(tool.name)) {
      return { tool: String(tool?.name ?? ''), status: 'suspicious', accepted: false, hash: '', matchedRules: ['invalid_tool_name'] };
    }
    const hash = toolManifestHash(tool);
    const pinned = this.pins.get(tool.name);
    if (pinned === hash) return { tool: tool.name, status: 'pinned', accepted: true, hash, pinnedHash: pinned };

    if (this.scan && typeof tool.description === 'string') {
      const verdict = this.shield.analyze(tool.description);
      if (!verdict.safe) {
        return this.refuse({ tool: tool.name, status: 'suspicious', accepted: false, hash, pinnedHash: pinned, matchedRules: verdict.matchedRules });
      }
    }
    if (pinned !== undefined) {
      return this.refuse({ tool: tool.name, status: 'changed', accepted: false, hash, pinnedHash: pinned });
    }
    if (this.tofu && this.pins.size < this.maxTools) {
      this.pins.set(tool.name, hash);
      this.onEvent?.({ type: 'pinned', tool: tool.name, hash });
      return { tool: tool.name, status: 'new', accepted: true, hash, pinnedHash: hash };
    }
    return this.refuse({ tool: tool.name, status: 'new', accepted: false, hash });
  }

  /** Split a tool list into accepted tools and refusals. */
  filter<T extends ToolManifest>(tools: readonly T[]): { accepted: T[]; refused: ToolPinCheck[] } {
    const accepted: T[] = [];
    const refused: ToolPinCheck[] = [];
    for (const tool of tools) {
      const result = this.check(tool);
      if (result.accepted) accepted.push(tool);
      else refused.push(result);
    }
    return { accepted, refused };
  }

  /**
   * Operator approval of a specific manifest hash (first approval or
   * re-approval after a change). Approve the hash you reviewed, never "whatever
   * the server sends now".
   */
  approve(name: string, hash: string): void {
    this.setPin(name, hash);
    this.onEvent?.({ type: 'approved', tool: name, hash });
  }

  /** Remove a pin. Returns whether one existed. */
  unpin(name: string): boolean {
    const hash = this.pins.get(name);
    if (hash === undefined) return false;
    this.pins.delete(name);
    this.onEvent?.({ type: 'unpinned', tool: name, hash });
    return true;
  }

  /** Whether `name` is currently pinned. */
  isPinned(name: string): boolean {
    return this.pins.has(name);
  }

  /** Snapshot of all pins, suitable for persisting and passing back as `pins`. */
  export(): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [name, hash] of [...this.pins.entries()].sort(([a], [b]) => a.localeCompare(b))) out[name] = hash;
    return out;
  }

  private setPin(name: string, hash: string): void {
    if (typeof name !== 'string' || !TOOL_NAME_RE.test(name)) throw new TypeError('ToolPinStore: invalid tool name');
    if (typeof hash !== 'string' || !HASH_RE.test(hash)) throw new TypeError('ToolPinStore: hash must be 64 lowercase hex characters');
    if (!this.pins.has(name) && this.pins.size >= this.maxTools) throw new RangeError('ToolPinStore: maxTools reached');
    this.pins.set(name, hash);
  }

  private refuse(result: ToolPinCheck): ToolPinCheck {
    this.onEvent?.({ type: 'refused', tool: result.tool, hash: result.hash, status: result.status });
    return result;
  }
}

// ============================================================================
// RESULT SCANNING
// ============================================================================

/** Result of {@link scanToolResult}. */
export interface ToolResultScan {
  safe: boolean;
  score: number;
  matchedRules: string[];
}

/** Maximum characters of a tool result that are scanned. Longer results are unsafe. */
export const MAX_SCANNED_RESULT_CHARS = 1_048_576;

/** Maximum nesting depth of a tool result that is scanned. Deeper results are unsafe. */
export const MAX_SCANNED_RESULT_DEPTH = 32;

/**
 * Scan an MCP tool result for prompt-injection indicators. Every string in
 * the result is scanned (text parts, embedded resources, structured content,
 * object keys) except the base64 `data` of image and audio parts. Results
 * too large or too deeply nested to scan are reported unsafe (fail closed).
 */
export function scanToolResult(
  result: unknown,
  shield: PromptInjectionShield = new PromptInjectionShield(),
): ToolResultScan {
  const texts: string[] = [];
  let total = 0;
  const collect = (value: unknown, depth: number): boolean => {
    if (typeof value === 'string') {
      total += value.length;
      if (total > MAX_SCANNED_RESULT_CHARS) return false;
      texts.push(value);
      return true;
    }
    if (value === null || typeof value !== 'object') return true;
    if (depth > MAX_SCANNED_RESULT_DEPTH) return false;
    const binary = !Array.isArray(value) && ['image', 'audio'].includes(String((value as { type?: unknown }).type));
    for (const [key, child] of Object.entries(value)) {
      if (binary && key === 'data') continue;
      if (!Array.isArray(value) && !collect(key, depth + 1)) return false;
      if (!collect(child, depth + 1)) return false;
    }
    return true;
  };
  if (!collect(result, 0)) return { safe: false, score: 1, matchedRules: ['result_too_large_to_scan'] };
  const verdict = shield.analyze(texts.join('\n'));
  return { safe: verdict.safe, score: verdict.score, matchedRules: verdict.matchedRules };
}

// ============================================================================
// SERVER ALLOWLIST
// ============================================================================

/** One allowed MCP server package. */
export interface McpServerAllowEntry {
  /** npm (or PyPI for `uvx`) package name, e.g. `@scope/server`. */
  package: string;
  /** Exact version, e.g. `1.4.2`. */
  version: string;
  /** Optional SRI integrity (`sha512-...`) checked by {@link McpServerAllowList.verifyIntegrity}. */
  integrity?: string;
  /**
   * Executables this package may be launched as in the `npx -p <pkg> <bin>`
   * and `uvx --from <pkg> <bin>` forms. Defaults to the unscoped package
   * name; any other executable is refused, so the allowed package cannot be
   * used to launch an arbitrary command from `PATH`.
   */
  bins?: string[];
}

/** Result of {@link McpServerAllowList.check}. */
export interface McpServerCheck {
  allowed: boolean;
  reason: string;
  package?: string;
  version?: string;
}

/** Options for {@link McpServerAllowList}. */
export interface McpServerAllowListOptions {
  /** Absolute paths of local server commands that may be launched as-is. */
  localCommands?: string[];
}

const EXACT_VERSION_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const PACKAGE_RE = /^(?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/i;
const NPX_LAUNCHERS = new Set(['npx', 'pnpx', 'bunx']);
const NPX_VALUELESS_FLAGS = new Set(['-y', '--yes', '-q', '--quiet', '--no-install', '--prefer-offline']);
const UVX_VALUELESS_FLAGS = new Set(['-q', '--quiet', '--offline']);
const BIN_RE = /^[A-Za-z0-9][\w.-]*$/;

/** A parsed launch: the package spec and, for `-p`/`--from` forms, the executable named. */
interface LaunchSpec {
  spec: string;
  bin?: string;
}

/** Split `name@version` (npm) or `name==version` (PyPI) into its parts. */
function parseSpec(spec: string): { pkg: string; version: string } {
  const eq = spec.indexOf('==');
  if (eq > 0) return { pkg: spec.slice(0, eq), version: spec.slice(eq + 2) };
  const at = spec.lastIndexOf('@');
  if (at > 0) return { pkg: spec.slice(0, at), version: spec.slice(at + 1) };
  return { pkg: spec, version: '' };
}

/**
 * Allowlist for MCP servers launched over stdio. Only exact, version-pinned
 * packages (or explicitly listed local commands) may be started.
 */
export class McpServerAllowList {
  private readonly entries = new Map<string, McpServerAllowEntry>();
  private readonly localCommands: Set<string>;

  constructor(entries: readonly McpServerAllowEntry[], options: McpServerAllowListOptions = {}) {
    for (const entry of entries) {
      if (!entry || typeof entry.package !== 'string' || !PACKAGE_RE.test(entry.package)) {
        throw new TypeError(`McpServerAllowList: invalid package name ${JSON.stringify(entry?.package)}`);
      }
      if (typeof entry.version !== 'string' || !EXACT_VERSION_RE.test(entry.version)) {
        throw new TypeError(`McpServerAllowList: ${entry.package} must pin an exact version`);
      }
      if (entry.integrity !== undefined && !/^sha(256|384|512)-[A-Za-z0-9+/]+=*$/.test(entry.integrity)) {
        throw new TypeError(`McpServerAllowList: ${entry.package} has a malformed integrity value`);
      }
      if (entry.bins !== undefined && (!Array.isArray(entry.bins) || !entry.bins.every((b) => typeof b === 'string' && BIN_RE.test(b)))) {
        throw new TypeError(`McpServerAllowList: ${entry.package} has an invalid bins list`);
      }
      this.entries.set(`${entry.package.toLowerCase()}@${entry.version}`, { ...entry, bins: entry.bins ? [...entry.bins] : undefined });
    }
    this.localCommands = new Set((options.localCommands ?? []).map((c) => {
      if (!path.isAbsolute(c)) throw new TypeError('McpServerAllowList: localCommands must be absolute paths');
      return path.resolve(c);
    }));
  }

  /** Decide whether `command args...` may be launched. */
  check(command: string, args: readonly string[] = []): McpServerCheck {
    if (typeof command !== 'string' || command.length === 0) return { allowed: false, reason: 'empty command' };
    if (path.isAbsolute(command) && this.localCommands.has(path.resolve(command))) {
      return { allowed: true, reason: 'allowed local command' };
    }
    // A launcher is accepted by name only: a path could point at any binary
    // that happens to be called `npx`.
    if (/[\\/]/.test(command)) {
      return { allowed: false, reason: 'a launcher must be named, not given as a path (only allowed local commands may be paths)' };
    }
    const base = command.toLowerCase().replace(/\.(cmd|exe|bat)$/, '');
    let launch: LaunchSpec | undefined;
    if (NPX_LAUNCHERS.has(base)) launch = this.parseLaunch(args, ['-p', '--package'], NPX_VALUELESS_FLAGS);
    else if (base === 'pnpm' && args[0] === 'dlx') launch = this.parseLaunch(args.slice(1), ['-p', '--package'], NPX_VALUELESS_FLAGS);
    else if (base === 'uvx') launch = this.parseLaunch(args, ['--from'], UVX_VALUELESS_FLAGS);
    else return { allowed: false, reason: `launcher '${base}' is not allowed` };

    if (!launch) return { allowed: false, reason: 'no package, or an unsupported launcher option, in launch command' };
    const { pkg, version } = parseSpec(launch.spec);
    if (!PACKAGE_RE.test(pkg)) return { allowed: false, reason: 'invalid package name' };
    if (!EXACT_VERSION_RE.test(version)) {
      return { allowed: false, reason: `${pkg} is not pinned to an exact version`, package: pkg, version };
    }
    const entry = this.entries.get(`${pkg.toLowerCase()}@${version}`);
    if (!entry) {
      return { allowed: false, reason: `${pkg}@${version} is not on the allowlist`, package: pkg, version };
    }
    if (launch.bin !== undefined) {
      const bins = entry.bins ?? [entry.package.replace(/^@[^/]+\//, '')];
      if (!bins.includes(launch.bin)) {
        return { allowed: false, reason: `${pkg}@${version} may not be launched as '${launch.bin}'`, package: pkg, version };
      }
    }
    return { allowed: true, reason: 'allowlisted', package: pkg, version };
  }

  /** Throw unless {@link check} allows the launch. */
  assertAllowed(command: string, args: readonly string[] = []): void {
    const verdict = this.check(command, args);
    if (!verdict.allowed) throw new Error(`MCP server refused: ${verdict.reason}`);
  }

  /**
   * Resolve an allowed command to the absolute path that should be spawned.
   * Allowed local commands resolve to themselves; a named launcher is looked
   * up in the absolute directories of `PATH` only, so the current directory
   * (searched first by the Windows process loader) is never used.
   * Throws if the command is a path that is not allowed or is not found.
   */
  resolveCommand(command: string, env: NodeJS.ProcessEnv = process.env): string {
    if (typeof command !== 'string' || command.length === 0) throw new Error('MCP server refused: empty command');
    if (path.isAbsolute(command) && this.localCommands.has(path.resolve(command))) return path.resolve(command);
    if (/[\\/]/.test(command)) throw new Error('MCP server refused: a launcher must be named, not given as a path');
    const win = process.platform === 'win32';
    const pathKey = Object.keys(env).find((k) => (win ? k.toUpperCase() === 'PATH' : k === 'PATH'));
    const dirs = (pathKey ? env[pathKey] ?? '' : '').split(path.delimiter);
    const names = win && !/\.(exe|com)$/i.test(command) ? [`${command}.exe`, `${command}.com`] : [command];
    for (const dir of dirs) {
      if (!dir || !path.isAbsolute(dir)) continue;
      for (const name of names) {
        const candidate = path.join(dir, name);
        try {
          if (fs.statSync(candidate).isFile()) {
            fs.accessSync(candidate, fs.constants.X_OK);
            return candidate;
          }
        } catch {
          // not here, or not executable
        }
      }
    }
    throw new Error(`MCP server refused: launcher '${command}' was not found in an absolute PATH directory`);
  }

  /**
   * Compare an observed integrity (e.g. from the installed lockfile) with the
   * allowlisted one. Entries without an integrity value never verify.
   */
  verifyIntegrity(pkg: string, version: string, observed: string): boolean {
    const entry = this.entries.get(`${String(pkg).toLowerCase()}@${version}`);
    return entry?.integrity !== undefined && entry.integrity === observed;
  }

  /**
   * Parse launcher arguments up to the first positional. Only the listed
   * valueless flags and a single package option are accepted; with the
   * package option the positional is the executable, otherwise it is the
   * package spec. Arguments after the positional go to the server itself.
   */
  private parseLaunch(args: readonly string[], packageFlags: readonly string[], valueless: ReadonlySet<string>): LaunchSpec | undefined {
    let pkgOption: string | undefined;
    for (let i = 0; i < args.length; i++) {
      let arg = args[i];
      let value: string | undefined;
      const eq = arg.indexOf('=');
      if (arg.startsWith('--') && eq > 0 && packageFlags.includes(arg.slice(0, eq))) {
        value = arg.slice(eq + 1);
      } else if (packageFlags.includes(arg)) {
        value = args[++i];
        if (value === undefined) return undefined;
      }
      if (value !== undefined) {
        if (pkgOption !== undefined || value.length === 0) return undefined;
        pkgOption = value;
        continue;
      }
      if (valueless.has(arg)) continue;
      if (arg === '--') {
        arg = args[++i];
        if (arg === undefined) return undefined;
      } else if (arg.startsWith('-')) {
        return undefined;
      }
      if (pkgOption === undefined) return { spec: arg };
      return BIN_RE.test(arg) ? { spec: pkgOption, bin: arg } : undefined;
    }
    return pkgOption === undefined ? undefined : { spec: pkgOption };
  }
}
