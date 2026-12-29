/**
 * NemoClaw Adapter
 *
 * Runs agents of the SwarmOrchestrator inside NVIDIA OpenShell sandboxes
 * (the sandboxes NemoClaw uses), with deny-by-default network rules and
 * Landlock filesystem isolation.
 *
 * This adapter manages:
 *  - Sandbox lifecycle (create, start, status, destroy)
 *  - Network rules, given when the sandbox is created
 *  - Command execution inside sandboxes
 *
 * BYOC (Bring Your Own Client): no npm dependency on OpenShell. Provide an
 * executor via config, or let the adapter run `openshell` from PATH.
 *
 * Usage — default (CLI on PATH):
 *   const adapter = new NemoClawAdapter();
 *   await adapter.initialize({ options: { sandboxImage: 'node:22-bookworm-slim' } });
 *   adapter.registerSandboxAgent('worker-1', {
 *     sandboxName: 'my-sandbox',
 *     command: 'node /sandbox/agent.js',
 *     policies: [NemoClawAdapter.mcpServerPolicy(['/usr/local/bin/node'])],
 *   });
 *
 * Usage — custom executor (bring-your-own):
 *   adapter.registerSandboxAgent('worker-1', {
 *     sandboxName: 'my-sandbox',
 *     executor: async (cmd, args, options) => myOpenShellWrapper(cmd, args, options),
 *   });
 *
 * @module NemoClawAdapter
 * @version 2.0.0
 */

import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { BaseAdapter } from './base-adapter';
import { requireProgram } from '../lib/program-path';
import type {
  AdapterConfig,
  AdapterCapabilities,
  AgentPayload,
  AgentContext,
  AgentResult,
} from '../types/agent-adapter';

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/** Sandbox state, from the phase that OpenShell reports */
export type SandboxState = 'running' | 'stopped' | 'creating' | 'deleting' | 'error' | 'unknown';

/**
 * User-supplied executor for openshell CLI commands.
 * Receives the subcommand and arguments, returns stdout.
 * Throw on non-zero exit, with stderr in the message.
 *
 * `options.env` is for the `openshell` process: `sandbox create` reads the
 * values named by `--env-from` there. An argument after `--policy` is the path
 * of a file on this machine, which exists until the executor returns.
 */
export type OpenShellExecutor = (
  subcommand: string,
  args: string[],
  options?: { timeout?: number; env?: Record<string, string> }
) => Promise<string>;

/** One HTTP request that an endpoint allows */
export interface PolicyRule {
  allow: { method: string; path: string };
}

/** Network policy endpoint definition */
export interface PolicyEndpoint {
  /** Hostname to allow (e.g. "api.nvidia.com") */
  host: string;
  /** Port number (default: 443) */
  port?: number;
  /** Request protocol OpenShell inspects. Without it, only host and port are checked. */
  protocol?: 'rest' | 'websocket' | 'graphql' | 'mcp' | 'json-rpc' | 'tcp';
  /**
   * What happens to a request that no rule allows: refused, or only logged.
   * Default with a protocol: "enforce" (OpenShell's own default is "audit").
   */
  enforcement?: 'enforce' | 'audit';
  /** "skip" passes TLS through unopened, so it can't be used with a request protocol */
  tls?: 'skip';
  /** Ready-made set of allowed requests, instead of `rules` */
  access?: 'read-only' | 'read-write' | 'full';
  /** HTTP method/path rules, instead of `access` */
  rules?: PolicyRule[];
}

/** Named network policy group */
export interface NetworkPolicy {
  /** Policy group name (e.g. "nvidia", "mcp_server") */
  name: string;
  /** Allowed endpoints */
  endpoints: PolicyEndpoint[];
  /**
   * Absolute paths of the programs in the sandbox that may use these endpoints
   * (globs allowed). Required: OpenShell lets nothing through without them.
   */
  binaries: string[];
}

/** Folders in the sandbox, in addition to the ones OpenShell allows by default */
export interface SandboxFilesystem {
  /** Absolute paths the agent may read (e.g. "/app") */
  readOnly?: string[];
  /** Absolute paths the agent may read and write */
  readWrite?: string[];
}

/** Sandbox status information */
export interface SandboxStatus {
  name: string;
  state: SandboxState;
  /** The phase exactly as OpenShell reports it (e.g. "Ready") */
  phase?: string;
  /** Why the sandbox is not ready, when OpenShell says so */
  message?: string;
}

/** What a new sandbox gets when it is created */
export interface CreateSandboxOptions {
  /** Network rules, in force from the first moment. `[]` allows nothing. */
  policies?: NetworkPolicy[];
  /** Extra folders the sandbox may use */
  filesystem?: SandboxFilesystem;
  /** Environment variables of the sandbox */
  env?: Record<string, string>;
  /** How long to wait until the sandbox is ready (default: 5 minutes) */
  readyTimeoutMs?: number;
}

/** Configuration for a registered NemoClaw agent */
export interface NemoClawAgentConfig {
  /** Sandbox name this agent runs in (lowercase letters, digits, hyphens) */
  sandboxName: string;
  /** Container image for sandbox creation (used if sandbox doesn't exist) */
  sandboxImage?: string;
  /**
   * Network policies of this agent's sandbox. `[]` allows no network. Left out
   * (with `filesystem`), a new sandbox gets the policy that OpenShell or its
   * image chooses, and an existing one keeps what it has. Agents that share a
   * sandbox need the same ones.
   */
  policies?: NetworkPolicy[];
  /** Extra folders the sandbox may use, e.g. where the image keeps the agent */
  filesystem?: SandboxFilesystem;
  /** Custom executor — overrides the adapter-level executor */
  executor?: OpenShellExecutor;
  /** Command to run inside the sandbox for agent execution */
  command?: string;
  /** Ports to forward from the sandbox */
  forwardPorts?: number[];
  /** Environment variables to set inside the sandbox */
  env?: Record<string, string>;
  /**
   * How long to wait for one run of the agent (default: 60 seconds). OpenShell
   * does not end the program in the sandbox then; `destroySandbox` does.
   */
  timeoutMs?: number;
}

/** A sandbox and the version of its policy. OpenShell counts up with every change. */
interface ConfirmedSandbox {
  id: string;
  policyVersion: number;
}

/** What OpenShell says about a sandbox */
interface FoundSandbox extends ConfirmedSandbox {
  status: SandboxStatus;
  /** A policy for the whole gateway replaces the one of the sandbox */
  globalPolicy: boolean;
}

/** Internal registry entry for a sandbox agent */
interface SandboxAgentEntry {
  config: NemoClawAgentConfig;
  /** The sandbox in which this agent's rules were last seen in force */
  confirmed?: ConfirmedSandbox;
  /** Id of the sandbox that was created with `config.env`, so a run need not repeat it */
  envInSandbox?: string;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** OpenShell versions the adapter is tested with, oldest and newest */
const TESTED_OPENSHELL = { oldest: '0.1.12', newest: '0.1.14' } as const;

const DEFAULT_RUN_TIMEOUT_MS = 60_000;
const DEFAULT_READY_TIMEOUT_MS = 300_000;
const START_GRACE_MS = 10_000;
/** OpenShell sandboxes look for new rules about every 10 seconds */
const POLICY_TIMEOUT_MS = 60_000;
const POLL_MS = 500;

/**
 * Folders of OpenShell's default policy. A policy file without a
 * `filesystem_policy` allows no folder at all, and the sandbox does not start.
 */
const DEFAULT_READ_ONLY = [
  '/bin', '/usr', '/lib', '/proc', '/dev/urandom', '/etc', '/var/log', '/sys/fs/cgroup',
];
const DEFAULT_READ_WRITE = ['/tmp', '/dev/null'];

/** Sanitize policy name to alphanumeric + underscore only */
function sanitizePolicyName(name: string): string {
  return name.replace(/[^a-zA-Z0-9_]/g, '_').slice(0, 64);
}

/** Refuse a list that is not made of absolute paths */
function requireAbsolutePaths(paths: unknown, what: string): string[] {
  if (!Array.isArray(paths) || !paths.every(p => typeof p === 'string' && p.startsWith('/'))) {
    throw new Error(`NemoClawAdapter: ${what} must be a list of absolute paths in the sandbox.`);
  }
  return paths as string[];
}

/** One endpoint in the form OpenShell reads */
function toOpenShellEndpoint(ep: PolicyEndpoint, where: string): Record<string, unknown> {
  if (typeof ep.host !== 'string' || !ep.host.trim()) {
    throw new Error(`NemoClawAdapter: ${where} has an endpoint without a host.`);
  }
  const port = ep.port ?? 443;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`NemoClawAdapter: ${where} has an invalid port for ${ep.host}.`);
  }
  const hasRules = ep.rules !== undefined && ep.rules.length > 0;
  if (!ep.protocol && (hasRules || ep.access || ep.enforcement)) {
    throw new Error(
      `NemoClawAdapter: ${where} limits requests to ${ep.host} without a protocol, so OpenShell would not check them. Add protocol: 'rest'.`
    );
  }
  if (hasRules && ep.access) {
    throw new Error(`NemoClawAdapter: ${where} has both rules and access for ${ep.host}. Use one.`);
  }
  if (ep.tls && ep.protocol && ep.protocol !== 'tcp') {
    throw new Error(
      `NemoClawAdapter: ${where} skips TLS for ${ep.host}, so OpenShell could not see the requests and would allow all of them. Leave out tls, or the protocol and its rules.`
    );
  }
  if (['rest', 'websocket', 'graphql'].includes(ep.protocol ?? '') && !hasRules && !ep.access) {
    throw new Error(
      `NemoClawAdapter: ${where} does not say which requests to ${ep.host} are allowed. Add rules, or access: 'read-only', 'read-write' or 'full'.`
    );
  }
  return {
    host: ep.host,
    port,
    ...(ep.protocol ? { protocol: ep.protocol } : {}),
    // OpenShell only logs refused requests unless told to enforce.
    ...(ep.protocol && ep.protocol !== 'tcp' ? { enforcement: ep.enforcement ?? 'enforce' } : {}),
    ...(ep.tls ? { tls: ep.tls } : {}),
    ...(ep.access ? { access: ep.access } : {}),
    ...(hasRules ? { rules: ep.rules } : {}),
  };
}

/**
 * The policy file for `openshell sandbox create --policy` and `policy set`.
 * Written as JSON, which is valid YAML, so no value can change its structure.
 *
 * @throws when a rule could not work, or would allow more than it says
 */
function generatePolicy(policies: NetworkPolicy[], filesystem: SandboxFilesystem = {}): string {
  const network = Object.create(null) as Record<string, unknown>;
  for (const policy of policies) {
    const name = sanitizePolicyName(policy.name);
    const where = `network policy "${policy.name}"`;
    if (!name || name in network) {
      throw new Error(`NemoClawAdapter: ${where} needs a name of its own (letters, digits, underscore).`);
    }
    if (!Array.isArray(policy.binaries) || policy.binaries.length === 0) {
      throw new Error(
        `NemoClawAdapter: ${where} names no programs, so OpenShell would let nothing through. List them in binaries, e.g. ['/usr/bin/python3'].`
      );
    }
    if (!Array.isArray(policy.endpoints) || policy.endpoints.length === 0) {
      throw new Error(`NemoClawAdapter: ${where} has no endpoints.`);
    }
    network[name] = {
      name,
      endpoints: policy.endpoints.map(ep => toOpenShellEndpoint(ep, where)),
      binaries: requireAbsolutePaths(policy.binaries, `binaries of ${where}`).map(path => ({ path })),
    };
  }
  const readOnly = requireAbsolutePaths(filesystem.readOnly ?? [], 'filesystem.readOnly');
  const readWrite = requireAbsolutePaths(filesystem.readWrite ?? [], 'filesystem.readWrite');
  return JSON.stringify({
    version: 1,
    filesystem_policy: {
      include_workdir: true,
      read_only: [...new Set([...DEFAULT_READ_ONLY, ...readOnly])],
      read_write: [...new Set([...DEFAULT_READ_WRITE, ...readWrite])],
    },
    landlock: { compatibility: 'best_effort' },
    network_policies: network,
  }, null, 2) + '\n';
}

/** Write the policy to a private temporary file while `use` runs */
async function withPolicyFile<T>(policy: string, use: (path: string) => Promise<T>): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), 'network-ai-policy-'));
  try {
    const file = join(dir, 'policy.yaml');
    await writeFile(file, policy, { mode: 0o600 });
    return await use(file);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/** Refuse a sandbox name that OpenShell refuses, or could read as an option */
function requireSandboxName(name: unknown): string {
  if (typeof name !== 'string' || !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(name)) {
    throw new Error(
      `NemoClawAdapter: sandboxName ${JSON.stringify(name)} must be lowercase letters, digits, and hyphens, and not start or end with a hyphen.`
    );
  }
  return name;
}

/** Refuse environment variables that could not be passed on correctly. Never names a value. */
function requireEnv(env: Record<string, string>): Array<[string, string]> {
  const entries = Object.entries(env);
  for (const [key, value] of entries) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      throw new Error(`NemoClawAdapter: ${JSON.stringify(key)} is not a valid environment variable name.`);
    }
    if (key.toUpperCase().startsWith('OPENSHELL_')) {
      throw new Error(`NemoClawAdapter: ${key} is reserved, because OpenShell keeps names that start with OPENSHELL_ for itself.`);
    }
    if (typeof value !== 'string' || value.includes('\0')) {
      throw new Error(`NemoClawAdapter: the environment variable ${key} is not a text, or contains a NUL character.`);
    }
  }
  return entries;
}

/**
 * Build the command and its arguments from an AgentPayload.
 */
function buildSandboxCommand(payload: AgentPayload, config: NemoClawAgentConfig): string[] {
  if (config.command) return tokenizeCommand(config.command);
  const args = tokenizeCommand(payload.action ?? '');
  if (payload.params && Object.keys(payload.params).length > 0) {
    args.push('--params', JSON.stringify(payload.params));
  }
  return args;
}

/**
 * Tokenize a command string into an argument array, respecting single
 * and double quotes. Prevents command-injection when forwarding to exec.
 */
function tokenizeCommand(command: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let quote: string | null = null;
  for (const ch of command) {
    if (quote) {
      if (ch === quote) { quote = null; continue; }
      current += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === ' ' || ch === '\t') {
      if (current) { tokens.push(current); current = ''; }
    } else {
      current += ch;
    }
  }
  if (current) tokens.push(current);
  return tokens;
}

/** OpenShell's phases, as the adapter's states */
const PHASE_STATES: Record<string, SandboxState> = {
  Provisioning: 'creating',
  Starting: 'creating',
  Ready: 'running',
  Stopping: 'stopped',
  Stopped: 'stopped',
  Completed: 'stopped',
  Deleting: 'deleting',
  Error: 'error',
};

/**
 * Parse the output of `sandbox get -o json`, handling malformed input safely.
 */
function parseSandbox(output: string, name: string): FoundSandbox {
  const nothing: FoundSandbox = { id: '', policyVersion: 0, status: { name, state: 'unknown' }, globalPolicy: false };
  try {
    const parsed = JSON.parse(output) as
      { phase?: unknown; conditions?: unknown; id?: unknown; current_policy_version?: unknown; policy_source?: unknown } | null;
    const phase = parsed?.phase;
    if (typeof phase !== 'string') return nothing;
    const state = Object.prototype.hasOwnProperty.call(PHASE_STATES, phase) ? PHASE_STATES[phase] : 'unknown';
    const failed = state !== 'running' && Array.isArray(parsed?.conditions)
      ? (parsed.conditions as Array<{ status?: unknown; message?: unknown } | null>)
        .find(c => c?.status === 'False' && typeof c.message === 'string' && c.message)
      : undefined;
    return {
      id: typeof parsed?.id === 'string' ? parsed.id : '',
      policyVersion: typeof parsed?.current_policy_version === 'number' ? parsed.current_policy_version : 0,
      status: { name, state, phase, ...(failed ? { message: failed.message as string } : {}) },
      globalPolicy: parsed?.policy_source === 'global',
    };
  } catch {
    return nothing;
  }
}

/** The newest policy of a sandbox, from `policy list -o json` */
function parseNewestPolicy(output: string): { version: number; status: string } | undefined {
  try {
    const newest = (JSON.parse(output) as { revisions?: Array<{ version?: unknown; status?: unknown }> } | null)?.revisions?.[0];
    return typeof newest?.version === 'number' && typeof newest.status === 'string'
      ? { version: newest.version, status: newest.status }
      : undefined;
  } catch {
    return undefined;
  }
}

/** -1, 0 or 1 for two `major.minor.patch` versions */
function compareVersions(a: string, b: string): number {
  const [x, y] = [a, b].map(v => v.split('.').map(Number));
  for (let i = 0; i < 3; i++) {
    if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  }
  return 0;
}

// ---------------------------------------------------------------------------
// NemoClawAdapter
// ---------------------------------------------------------------------------

/**
 * Adapter that runs agents of the SwarmOrchestrator in NVIDIA OpenShell
 * sandboxes. Manages the sandboxes and their network rules, deny by default.
 */
export class NemoClawAdapter extends BaseAdapter {
  readonly name = 'nemoclaw';
  readonly version = '2.0.0';

  private agents: Map<string, SandboxAgentEntry> = new Map();
  private executor: OpenShellExecutor | null = null;
  private defaultImage =
    'ghcr.io/nvidia/openshell-community/sandboxes/openclaw:latest';
  /** Preparation of a sandbox in progress, by sandbox name */
  private preparing: Map<string, Promise<unknown>> = new Map();
  /** Version note per executor, asked for once */
  private versionNotes: Map<OpenShellExecutor, Promise<string | undefined>> = new Map();

  get capabilities(): AdapterCapabilities {
    return {
      streaming: false,
      parallel: true,
      bidirectional: false,
      discovery: true,
      authentication: true,
      statefulSessions: true,
    };
  }

  // -------------------------------------------------------------------------
  // Lifecycle
  // -------------------------------------------------------------------------

  async initialize(config: AdapterConfig): Promise<void> {
    await super.initialize(config);

    // Accept a custom executor from config
    if (config.options?.executor && typeof config.options.executor === 'function') {
      this.executor = config.options.executor as OpenShellExecutor;
    }

    // Accept default sandbox image from config
    if (config.options?.sandboxImage && typeof config.options.sandboxImage === 'string') {
      this.defaultImage = config.options.sandboxImage;
    }

    this.ready = true;
  }

  async shutdown(): Promise<void> {
    // Sandboxes stay: they may be shared across sessions
    this.agents.clear();
    this.versionNotes.clear();
    await super.shutdown();
  }

  // -------------------------------------------------------------------------
  // Agent Registration
  // -------------------------------------------------------------------------

  /**
   * Register an agent that runs inside an OpenShell sandbox.
   *
   * @param agentId  Unique identifier used in `delegateTask` calls.
   * @param config   Sandbox agent configuration.
   * @throws when the configuration could not work, e.g. a network policy that
   *         names no programs, or rules that differ from those of another agent
   *         in the same sandbox
   */
  registerSandboxAgent(agentId: string, config: NemoClawAgentConfig): void {
    if (!config.sandboxName || typeof config.sandboxName !== 'string') {
      throw new Error(
        `NemoClawAdapter: agent "${agentId}" requires a sandboxName.`
      );
    }
    requireSandboxName(config.sandboxName);
    requireEnv(config.env ?? {});
    const policy = policyOf(config);
    for (const [otherId, other] of this.agents) {
      if (otherId !== agentId && other.config.sandboxName === config.sandboxName && policyOf(other.config) !== policy) {
        throw new Error(
          `NemoClawAdapter: agents "${otherId}" and "${agentId}" share sandbox "${config.sandboxName}" but have different policies. A sandbox has one set of rules: give both agents the same policies and filesystem, or separate sandboxes.`
        );
      }
    }

    if (!this.ready) {
      this.ready = true; // Allow pre-initialize registration
    }

    this.agents.set(agentId, { config });
    this.registeredAgents.set(agentId, {
      id: agentId,
      name: agentId,
      description: `NemoClaw sandbox agent (sandbox: ${config.sandboxName})`,
      capabilities: ['sandbox-execution', 'network-isolation'],
      adapter: this.name,
      status: 'available',
    });
  }

  // -------------------------------------------------------------------------
  // Sandbox Management (public API for advanced usage)
  // -------------------------------------------------------------------------

  /**
   * Create a sandbox if it doesn't already exist, and wait until it is ready.
   * A new sandbox has its network rules from the first moment. In one that
   * exists they are in force when this returns, or this throws.
   */
  async createSandbox(
    sandboxName: string,
    image?: string,
    forwardPorts?: number[],
    options?: CreateSandboxOptions
  ): Promise<SandboxStatus> {
    const found = await this.prepareSandbox(this.getExecutor(), sandboxName, image, forwardPorts, options);
    return found.status;
  }

  /**
   * Get the current status of a sandbox.
   */
  async getSandboxStatus(sandboxName: string): Promise<SandboxStatus> {
    requireSandboxName(sandboxName);
    return (await this.findSandbox(this.getExecutor(), sandboxName))?.status ?? { name: sandboxName, state: 'unknown' };
  }

  /**
   * Destroy a sandbox. Use with caution — this is irreversible.
   */
  async destroySandbox(sandboxName: string): Promise<void> {
    await this.getExecutor()('sandbox', ['delete', requireSandboxName(sandboxName)]);
  }

  /**
   * Execute a command inside a sandbox and return the output.
   *
   * `env` is passed as arguments of the `openshell` process, which other users
   * of this machine may see. Give secrets to `createSandbox` instead.
   */
  async execInSandbox(
    sandboxName: string,
    command: string,
    env?: Record<string, string>,
    timeoutMs?: number
  ): Promise<string> {
    return this.runInSandbox(this.getExecutor(), sandboxName, tokenizeCommand(command), env, timeoutMs);
  }

  // -------------------------------------------------------------------------
  // Network Policy Management
  // -------------------------------------------------------------------------

  /**
   * Replace the network rules of an existing sandbox, and wait until they are
   * in force. For a new sandbox, give them to `createSandbox` instead.
   */
  async applyPolicies(
    sandboxName: string,
    policies: NetworkPolicy[],
    filesystem?: SandboxFilesystem
  ): Promise<void> {
    requireSandboxName(sandboxName);
    const policy = generatePolicy(policies, filesystem);
    await this.inTurn(sandboxName, () => this.setPolicy(this.getExecutor(), sandboxName, policy));
  }

  /**
   * Generate a Network-AI MCP server policy preset.
   * This allows the sandbox to connect back to the host's MCP server.
   *
   * @param binaries  Programs in the sandbox that may connect (absolute paths)
   * @param host      Host address for the MCP server (default: OpenShell's name for the host)
   * @param port      Port number for the MCP server (default: 3001)
   */
  static mcpServerPolicy(binaries: string[], host = 'host.openshell.internal', port = 3001): NetworkPolicy {
    return {
      name: 'network_ai_mcp',
      endpoints: [
        {
          host,
          port,
          protocol: 'rest',
          enforcement: 'enforce',
          rules: [
            { allow: { method: 'GET', path: '/sse' } },
            { allow: { method: 'GET', path: '/mcp' } },
            { allow: { method: 'POST', path: '/mcp' } },
          ],
        },
      ],
      binaries,
    };
  }

  /**
   * Generate an NVIDIA NIM API policy preset.
   *
   * @param binaries  Programs in the sandbox that may connect (absolute paths)
   */
  static nvidiaPolicy(binaries: string[]): NetworkPolicy {
    return {
      name: 'nvidia',
      endpoints: [
        { host: 'integrate.api.nvidia.com', port: 443 },
        { host: 'inference-api.nvidia.com', port: 443 },
      ],
      binaries,
    };
  }

  // -------------------------------------------------------------------------
  // Agent Execution (BaseAdapter contract)
  // -------------------------------------------------------------------------

  async executeAgent(
    agentId: string,
    payload: AgentPayload,
    context: AgentContext
  ): Promise<AgentResult> {
    this.ensureReady();

    const entry = this.agents.get(agentId);
    if (!entry) {
      return this.errorResult(
        'AGENT_NOT_FOUND',
        `NemoClaw agent "${agentId}" is not registered. Call registerSandboxAgent() first.`,
        false
      );
    }

    const startTime = Date.now();
    const { config } = entry;
    const exec = this.getExecutor(config.executor);

    try {
      // Step 1: Ensure sandbox exists, is running and has its network rules.
      // Asked before every run: someone else may have changed or replaced it.
      const found = await this.prepareSandbox(
        exec, config.sandboxName, config.sandboxImage, config.forwardPorts, config, entry
      );
      const { status } = found;
      if (status.state !== 'running') {
        return this.errorResult(
          'SANDBOX_NOT_READY',
          await this.explain(
            exec,
            `Sandbox "${config.sandboxName}" is in state "${status.state}"${status.message ? `: ${status.message}` : ''}`
          ),
          true
        );
      }

      // Step 2: Build and execute command inside sandbox
      const command = buildSandboxCommand(payload, config);

      // Merge blackboard snapshot into env if present
      const env: Record<string, string> = found.id !== '' && entry.envInSandbox === found.id ? {} : { ...config.env };
      if (payload.blackboardSnapshot && Object.keys(payload.blackboardSnapshot).length > 0) {
        env['NETWORK_AI_CONTEXT'] = JSON.stringify(payload.blackboardSnapshot);
      }

      // Include handoff info if present
      if (payload.handoff) {
        env['NETWORK_AI_HANDOFF'] = JSON.stringify({
          handoffId: payload.handoff.handoffId,
          sourceAgent: payload.handoff.sourceAgent,
          taskType: payload.handoff.taskType,
          instruction: payload.handoff.instruction,
        });
      }

      const output = await this.runInSandbox(exec, config.sandboxName, command, env, config.timeoutMs);

      // Step 3: Parse output
      let data: unknown = output;
      try {
        data = JSON.parse(output);
      } catch {
        // Output is plain text — that's fine
      }

      return this.successResult(data, Date.now() - startTime);
    } catch (error) {
      const message = error instanceof Error ? error.message : 'NemoClaw agent execution failed';
      return this.errorResult('NEMOCLAW_ERROR', await this.explain(exec, message), true, error);
    }
  }

  // -------------------------------------------------------------------------
  // Private helpers
  // -------------------------------------------------------------------------

  /**
   * Get the executor function — agent-level override > adapter-level > default CLI.
   */
  private getExecutor(agentExecutor?: OpenShellExecutor): OpenShellExecutor {
    if (agentExecutor) return agentExecutor;
    if (this.executor) return this.executor;
    return defaultCliExecutor;
  }

  /** Status of a sandbox, or undefined when OpenShell doesn't know it */
  private async findSandbox(exec: OpenShellExecutor, name: string): Promise<FoundSandbox | undefined> {
    let output: string;
    try {
      output = await exec('sandbox', ['get', name, '-o', 'json']);
    } catch {
      return undefined;
    }
    return parseSandbox(output, name);
  }

  /** One change at a time for each sandbox, so that two agents don't create it twice */
  private async inTurn<T>(name: string, work: () => Promise<T>): Promise<T> {
    const previous = this.preparing.get(name) ?? Promise.resolve();
    const current = previous.catch(() => undefined).then(work);
    this.preparing.set(name, current);
    try {
      return await current;
    } finally {
      if (this.preparing.get(name) === current) this.preparing.delete(name);
    }
  }

  private async prepareSandbox(
    exec: OpenShellExecutor,
    name: string,
    image?: string,
    forwardPorts?: number[],
    options: CreateSandboxOptions = {},
    memory: Pick<SandboxAgentEntry, 'confirmed' | 'envInSandbox'> = {}
  ): Promise<FoundSandbox> {
    requireSandboxName(name);
    return this.inTurn(name, async () => {
      const found = await this.createOrReuse(exec, name, image ?? this.defaultImage, forwardPorts ?? [], options, memory);
      if (found.status.state === 'running') await this.forwardPorts(exec, name, forwardPorts ?? []);
      return found;
    });
  }

  private async createOrReuse(
    exec: OpenShellExecutor,
    name: string,
    image: string,
    forwardPorts: number[],
    options: CreateSandboxOptions,
    memory: Pick<SandboxAgentEntry, 'confirmed' | 'envInSandbox'>
  ): Promise<FoundSandbox> {
    if (!image || image.startsWith('-')) {
      throw new Error(`NemoClawAdapter: "${image}" is not a sandbox image.`);
    }
    if (!forwardPorts.every(p => Number.isInteger(p) && p > 0 && p <= 65535)) {
      throw new Error('NemoClawAdapter: forwardPorts must be port numbers.');
    }
    const env = requireEnv(options.env ?? {});
    const policy = policyOf(options);
    const deadline = Date.now() + (options.readyTimeoutMs ?? DEFAULT_READY_TIMEOUT_MS);

    let found = await this.findSandbox(exec, name);
    while (found?.status.state === 'deleting' && Date.now() < deadline) {
      await sleep(POLL_MS);
      found = await this.findSandbox(exec, name);
    }

    if (found) {
      if (found.status.state !== 'running') {
        const start = found.status.state === 'stopped';
        if (start) await exec('sandbox', ['start', name]);
        found = await this.waitUntilReady(exec, name, deadline, start ? Date.now() + START_GRACE_MS : 0);
      }
      if (policy !== undefined) this.refuseGlobalPolicy(found);
      const known = memory.confirmed;
      if (found.status.state === 'running' && policy !== undefined
        && !(known && found.id !== '' && found.policyVersion > 0 && known.id === found.id && known.policyVersion === found.policyVersion)) {
        memory.confirmed = undefined;
        found = { ...found, policyVersion: await this.setPolicy(exec, name, policy) };
        memory.confirmed = { id: found.id, policyVersion: found.policyVersion };
      }
      return found;
    }

    const args = ['create', '--name', name, '--from', image, '--detach', '--no-tty', '--no-auto-providers'];
    // The values stay out of the process list, and a name such as PATH can't change the CLI itself.
    const cliEnv: Record<string, string> = {};
    env.forEach(([key, value], i) => {
      cliEnv[`NETWORK_AI_ENV_${i}`] = value;
      args.push('--env-from', `${key}=NETWORK_AI_ENV_${i}`);
    });
    const create = (extra: string[]): Promise<string> =>
      exec('sandbox', [...args, ...extra], { timeout: Math.max(1, deadline - Date.now()), env: cliEnv });
    if (policy === undefined) await create([]);
    else await withPolicyFile(policy, file => create(['--policy', file]));

    found = await this.waitUntilReady(exec, name, deadline);
    // First of all, so that a failure below does not make later runs show the values.
    memory.envInSandbox = found.id;
    if (policy !== undefined) this.refuseGlobalPolicy(found);
    // The policy given at creation is version 1. Anything later came from someone else.
    memory.confirmed = found.policyVersion === 1 ? { id: found.id, policyVersion: 1 } : undefined;
    if (found.status.state === 'running' && policy !== undefined && found.policyVersion !== 1) {
      memory.confirmed = { id: found.id, policyVersion: await this.setPolicy(exec, name, policy) };
    }
    return found;
  }

  /** OpenShell ignores the rules of a sandbox while the gateway has a policy for all of them */
  private refuseGlobalPolicy({ globalPolicy, status }: FoundSandbox): void {
    if (!globalPolicy) return;
    throw new Error(
      `NemoClawAdapter: the gateway has a global policy, which replaces the rules of sandbox "${status.name}". ` +
      'Remove it (openshell policy delete --global), or leave out policies and filesystem to run under it.'
    );
  }

  /** Start the port forwards. Asked before every run, because a forward ends when its sandbox stops. */
  private async forwardPorts(exec: OpenShellExecutor, name: string, ports: number[]): Promise<void> {
    for (const port of ports) {
      try {
        await exec('forward', ['start', '--background', String(port), name]);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        if (!message.replace(/[\s│|]+/g, ' ').includes(`already forwarded to sandbox '${name}'`)) throw error;
      }
    }
  }

  /** `stoppedUntil`: right after `start`, OpenShell may still report the sandbox as stopped */
  private async waitUntilReady(
    exec: OpenShellExecutor,
    name: string,
    deadline: number,
    stoppedUntil = 0
  ): Promise<FoundSandbox> {
    for (;;) {
      const found = (await this.findSandbox(exec, name)) ?? parseSandbox('', name);
      const { state } = found.status;
      const starting = state === 'creating' || (state === 'stopped' && Date.now() < stoppedUntil);
      if (!starting || Date.now() >= deadline) return found;
      await sleep(POLL_MS);
    }
  }

  /**
   * Set the policy and return its version once it is in force.
   *
   * `policy set --wait` alone is not enough. It succeeds at once when the
   * newest policy has the same content but is not in force yet, and also when
   * someone else's policy came after it. So this looks at the newest policy,
   * and sets it again: no new version means that the newest one is this one.
   *
   * @throws when it is not in force in time
   */
  private async setPolicy(exec: OpenShellExecutor, name: string, policy: string): Promise<number> {
    const deadline = Date.now() + POLICY_TIMEOUT_MS;
    const newest = async (): Promise<{ version: number; status: string } | undefined> =>
      parseNewestPolicy(await exec('policy', ['list', name, '-o', 'json', '--page-size', '1']));
    return withPolicyFile(policy, async file => {
      const set = (): Promise<string> => exec('policy', ['set', name, '--policy', file, '--wait', '--timeout', '50']);
      await set();
      for (;;) {
        const before = await newest();
        if (!before || before.status === 'failed') break;
        if (before.status === 'loaded') {
          await set();
          const after = await newest();
          if (after?.version === before.version && after.status === 'loaded') return after.version;
        }
        if (Date.now() >= deadline) break;
        await sleep(POLL_MS);
      }
      throw new Error(`NemoClawAdapter: the network rules of sandbox "${name}" could not be confirmed, so nothing runs in it.`);
    });
  }

  private async runInSandbox(
    exec: OpenShellExecutor,
    name: string,
    command: string[],
    env: Record<string, string> = {},
    timeoutMs = DEFAULT_RUN_TIMEOUT_MS
  ): Promise<string> {
    requireSandboxName(name);
    if (command.length === 0) throw new Error('NemoClawAdapter: no command to run in the sandbox.');
    const args = [
      'exec', '--name', name, '--no-tty', '--no-login-shell',
      // OpenShell stops waiting then, before the executor's own limit ends the CLI.
      '--timeout', String(Math.max(1, Math.ceil(timeoutMs / 1000))),
    ];
    for (const [key, value] of requireEnv(env)) args.push('--env', `${key}=${value}`);
    return exec('sandbox', [...args, '--', ...command], { timeout: timeoutMs + 10_000 });
  }

  /** Add to an error that this version of OpenShell is untested, when it is */
  private async explain(exec: OpenShellExecutor, message: string): Promise<string> {
    let note = this.versionNotes.get(exec);
    if (!note) {
      note = exec('--version', [], { timeout: 10_000 }).then(versionNote, () => undefined);
      this.versionNotes.set(exec, note);
    }
    const text = await note;
    return text ? `${message} (${text})` : message;
  }
}

/** The policy file of an agent or a new sandbox, or undefined to leave the policy alone */
function policyOf(config: Pick<CreateSandboxOptions, 'policies' | 'filesystem'>): string | undefined {
  if (config.policies === undefined && config.filesystem === undefined) return undefined;
  return generatePolicy(config.policies ?? [], config.filesystem);
}

/** What to say about the version `openshell --version` prints, if anything */
function versionNote(output: string): string | undefined {
  const version = /\b(\d{1,6}\.\d{1,6}\.\d{1,6})\b/.exec(output)?.[1];
  if (!version) return undefined;
  const { oldest, newest } = TESTED_OPENSHELL;
  if (compareVersions(version, oldest) >= 0 && compareVersions(version, newest) <= 0) return undefined;
  return `OpenShell ${version} is not tested with this adapter, which knows ${oldest} to ${newest}; its commands may have changed`;
}

function sleep(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

// ---------------------------------------------------------------------------
// Default CLI executor — shells out to `openshell` binary
// ---------------------------------------------------------------------------

/**
 * Default executor that spawns `openshell` as a child process.
 * Used when no custom executor is provided.
 */
const defaultCliExecutor: OpenShellExecutor = async (
  subcommand: string,
  args: string[],
  options?: { timeout?: number; env?: Record<string, string> }
): Promise<string> => {
  const { execFile } = await import('node:child_process');
  const env = { ...process.env, ...options?.env } as NodeJS.ProcessEnv;
  const program = requireProgram('openshell', { env });
  const what = ['openshell', subcommand, ...(args[0] && !args[0].startsWith('-') ? [args[0]] : [])].join(' ');

  return new Promise((resolve, reject) => {
    execFile(program, [subcommand, ...args], {
      env,
      timeout: options?.timeout ?? DEFAULT_RUN_TIMEOUT_MS,
      maxBuffer: 10 * 1024 * 1024,
    }, (error, stdout, stderr) => {
      if (!error) return resolve(stdout);
      // Node's own message repeats every argument, and with them the agent's environment
      const code = (error as NodeJS.ErrnoException).code as string | number | undefined;
      const why = error.killed ? 'was stopped because it took too long' : `failed (${code ?? error.signal ?? 'unknown'})`;
      const detail = stderr.trim().slice(-2_000);
      reject(new Error(`${what} ${why}${detail ? `: ${detail}` : ''}`));
    });
  });
};
