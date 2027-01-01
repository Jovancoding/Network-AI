#!/usr/bin/env node
/**
 * Network-AI MCP Server — Phase 6 Part 3
 *
 * Starts an HTTP/SSE server that exposes the full Network-AI tool suite to
 * any MCP-compatible AI agent (Claude Desktop, Cursor, Cline, etc.).
 *
 * Usage:
 *   npx ts-node bin/mcp-server.ts [options]
 *   npx -y -p network-ai@12.0.0 network-ai-server [options]              (after clawhub publish)
 *
 * Options:
 *   --port <n>           TCP port to listen on (default: 3001)
 *   --host <h>           Hostname to bind to   (default: 127.0.0.1)
 *   --agent <name>       Stdio mode: fixed agent name of this connection
 *   --agent-tools <a,b>  Stdio mode: tools that --agent may use (default: all)
 *   --agents-file <path> SSE mode: one secret and fixed name per agent, in place of --secret
 *   --board <name>       Named blackboard to expose (default: main)
 *   --ceiling <n>        Initial FederatedBudget token ceiling (default: 1_000_000)
 *   --tell-ledger <url>  Give agents the tool tell_person; messages go to your escalation ledger
 *   --no-budget          Disable budget tools
 *   --no-token           Disable token tools
 *   --no-extended        Disable all extended tools (budget + token + audit)
 *   --no-control         Disable control-plane tools
 *   --audit-log <path>   Path to audit log file (default: ./data/audit_log.jsonl)
 *   --heartbeat <ms>     SSE heartbeat interval in ms (default: 15000)
 *   --help               Print this help text
 *
 * Connect any MCP client to:
 *   http://localhost:3001           (SSE stream — GET /sse)
 *   http://localhost:3001/mcp       (JSON-RPC POST)
 *   http://localhost:3001/health    (health check)
 *   http://localhost:3001/tools     (list all tools)
 *
 * @module bin/mcp-server
 */

import {
  createSwarmOrchestrator,
  FederatedBudget,
  McpBlackboardBridge,
  getConfig,
  setConfig,
} from '../index';
import { SecureTokenManager } from '../security';
import {
  McpSseServer,
  McpCombinedBridge,
  McpBlackboardBridgeAdapter,
} from '../lib/mcp-transport-sse';
import type { McpJsonRpcRequest, IdentityRegisteringBlackboard } from '../lib/mcp-bridge';
import { createServerIdentityBlackboard } from '../lib/mcp-bridge';
import { ExtendedMcpTools } from '../lib/mcp-tools-extended';
import { ControlMcpTools } from '../lib/mcp-tools-control';
import { ContextMcpTools } from '../lib/mcp-tools-context';
import { PersonMcpTools } from '../lib/mcp-tools-person';
import { EscalationClient } from '../lib/governance/escalation-server';
import { ProcessLock } from '../lib/governance/process-lock';
import { PACKAGE_VERSION } from '../lib/package-version';
import { handleWithIdentity, isMcpNotification, loadMcpAgents, mcpAgentIdentity } from '../lib/mcp-identity';
import type { McpAgentCredential, McpAgentIdentity } from '../lib/mcp-identity';
import { InfluenceFileInUseError, McpInfluence, startInfluenceServer, type InfluenceEvent, type McpInfluenceOptions } from '../lib/mcp-influence';
import type { LineageEntry } from '../lib/governance/lineage';
import type { PublicKeyLike } from '../lib/pq-crypto';
import { BlackboardMCPTools } from '../lib/mcp-blackboard-tools';
import { readPublicKey } from '../lib/perpetual';
import { createHash } from 'crypto';
import { mkdirSync, statSync } from 'fs';
import { dirname, join, resolve } from 'path';

// ============================================================================
// ARGUMENT PARSING
// ============================================================================

interface ServerArgs {
  port: number;
  host: string;
  board: string;
  ceiling: number;
  noBudget: boolean;
  noToken: boolean;
  noExtended: boolean;
  noControl: boolean;
  noAudit: boolean;
  auditLog: string;
  heartbeat: number;
  stdio: boolean;
  secret: string;
  agent?: string;
  agentTools?: string;
  agentsFile?: string;
  influence?: string;
  influenceNew: boolean;
  influencePort: number;
  operatorPub?: string;
  tellLedger?: string;
  help: boolean;
}

/** Flags that take a value, also written as `--flag=value` */
const VALUE_FLAGS: ReadonlySet<string> = new Set([
  '--port', '--host', '--board', '--ceiling', '--audit-log', '--heartbeat', '--secret', '--agent', '--agent-tools', '--agents-file',
  '--influence', '--influence-port', '--operator-pub', '--tell-ledger',
]);
/** Flags that decide who may do what: a missing value must stop the server, not be guessed */
const IDENTITY_FLAGS: ReadonlySet<string> = new Set(['--secret', '--agent', '--agent-tools', '--agents-file', '--influence', '--influence-port', '--operator-pub', '--tell-ledger']);

/**
 * Split `--flag=value`. Refuse a flag that would swallow the next one as its
 * value, and identity flags that are misspelled, repeated, or have no value.
 */
function normalizeArgs(argv: readonly string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    const eq = arg.indexOf('=');
    const flag = arg.startsWith('--') && eq > 0 ? arg.slice(0, eq) : arg;
    if (/^-+(agent|influence|operator|tell)/i.test(flag) && !IDENTITY_FLAGS.has(flag) && arg !== '--influence-new') throw new Error(`unknown option ${flag}`);
    if (!VALUE_FLAGS.has(flag)) { out.push(arg); continue; }
    const value = flag === arg ? argv[++i] : arg.slice(eq + 1);
    if ((value === undefined && IDENTITY_FLAGS.has(flag)) || (flag === arg && value?.startsWith('--'))) throw new Error(`${flag} needs a value`);
    if (IDENTITY_FLAGS.has(flag) && seen.has(flag)) throw new Error(`${flag} is given twice`);
    seen.add(flag);
    out.push(flag);
    if (value !== undefined) out.push(value);
  }
  return out;
}

function parseArgs(argv: string[]): ServerArgs {
  const args: ServerArgs = {
    port: 3001,
    host: '127.0.0.1',
    board: 'main',
    ceiling: 1_000_000,
    noBudget: false,
    noToken: false,
    noExtended: false,
    noControl: false,
    noAudit: false,
    auditLog: './data/audit_log.jsonl',
    heartbeat: 15000,
    stdio: false,
    influenceNew: false,
    influencePort: 4716,
    // Load from env var first; CLI flag overrides
    secret: process.env['NETWORK_AI_MCP_SECRET'] ?? '',
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = argv[i + 1];
    switch (arg) {
      case '--port':       args.port = parseInt(next ?? '3001', 10); i++; break;
      case '--host':       args.host = next ?? '127.0.0.1'; i++; break;
      case '--board':      args.board = next ?? 'main'; i++; break;
      case '--ceiling':    args.ceiling = parseFloat(next ?? '1000000'); i++; break;
      case '--audit-log':  args.auditLog = next ?? './data/audit_log.jsonl'; i++; break;
      case '--heartbeat':  args.heartbeat = parseInt(next ?? '15000', 10); i++; break;
      case '--secret':     args.secret = next ?? ''; i++; break;
      case '--agent':       args.agent = next ?? ''; i++; break;
      case '--agent-tools': args.agentTools = next ?? ''; i++; break;
      case '--agents-file': args.agentsFile = next ?? ''; i++; break;
      case '--influence':      args.influence = next ?? ''; i++; break;
      case '--influence-new':  args.influenceNew = true; break;
      case '--influence-port': args.influencePort = Number(next); i++; break;
      case '--operator-pub':   args.operatorPub = next ?? ''; i++; break;
      case '--tell-ledger':    args.tellLedger = next ?? ''; i++; break;
      case '--no-budget':    args.noBudget = true; break;
      case '--no-token':     args.noToken = true; break;
      case '--no-extended':  args.noExtended = true; break;
      case '--no-control':   args.noControl = true; break;
      case '--no-audit':     args.noAudit = true; break;
      case '--stdio':          args.stdio = true; break;
      case '--help': case '-h': args.help = true; break;
      default: process.stderr.write(`[network-ai-server] ${arg?.startsWith('-') ? `Unknown option ignored: ${JSON.stringify(arg.split('=')[0]!.slice(0, 100))}` : 'A value without an option was ignored'}\n`); // The value could be a secret
    }
  }
  return args;
}

function printHelp(): void {
  console.log(`
network-ai-server — Network-AI MCP Server v${PACKAGE_VERSION}

Usage: npx ts-node bin/mcp-server.ts [options]

Options:
  --stdio              Run in stdio mode (JSON-RPC over stdin/stdout)
  --port <n>           TCP port (default: 3001)
  --host <h>           Bind host (default: 127.0.0.1)
  --secret <token>     Bearer token required on all HTTP requests (env: NETWORK_AI_MCP_SECRET)
  --agent <name>       Stdio mode: fixed agent name; calls under another name are refused
  --agent-tools <a,b>  Stdio mode: tools that --agent may use (default: all)
  --agents-file <path> SSE mode: one secret and fixed name per agent, in place of --secret
                       JSON: [{ "agentId": "...", "secretSha256": "...", "tools": ["..."] }]
  --influence <file>   With --agents-file: record which agent read what, so that you can quarantine an agent
                       and hold back what it influenced. Needs --operator-pub and the environment variable
                       NETWORK_AI_INFLUENCE_SECRET (at least 32 characters). Commands: network-ai influence
  --influence-new      First start: create that file
  --influence-port <n> Port for your commands, on this computer only (default: 4716)
  --operator-pub <path> Your public key; it checks releases and orders to clear entries
  --tell-ledger <url>  Give agents the tool tell_person: they can say that something is wrong, that a task cannot
                       be finished, or that they need a decision. Messages go to your escalation ledger. Needs
                       the environment variable NETWORK_AI_LEDGER_AGENT_SECRET, an agent secret of that ledger
  --board <name>       Named blackboard to expose (default: main)
  --ceiling <n>        Budget token ceiling (default: 1000000)
  --audit-log <path>   Audit log path (default: ./data/audit_log.jsonl)
  --no-audit           Disable audit logging entirely
  --heartbeat <ms>     SSE heartbeat interval (default: 15000)
  --no-budget          Disable budget tools
  --no-token           Disable token tools
  --no-extended        Disable extended tools (budget + token + audit)
  --no-control         Disable control-plane tools
  --help               Show this help

Stdio mode (for MCP clients like Claude Desktop, Cursor, Glama):
  npx -y -p network-ai@12.0.0 network-ai-server --stdio

SSE/HTTP mode (for network clients):
  GET  http://localhost:3001/sse     SSE stream
  POST http://localhost:3001/mcp     JSON-RPC 2.0 tool calls
  GET  http://localhost:3001/health  Health check
  GET  http://localhost:3001/tools   All available tools
`);
}

// ============================================================================
// STDIO TRANSPORT
// ============================================================================

/**
 * Run the MCP server in stdio mode: read newline-delimited JSON-RPC from
 * stdin, dispatch through `McpCombinedBridge.handleRPC()`, write responses
 * to stdout.  This is the transport that Glama, Claude Desktop, Cursor, and
 * other MCP-compatible inspectors/clients use by default.
 */
async function runStdio(combined: McpCombinedBridge, identity: McpAgentIdentity | null): Promise<void> {
  const { createInterface } = await import('readline');
  const { StdioElicitationChannel } = await import('../lib/mcp-elicitation');

  // Server→client request channel (MCP elicitation). Client responses to
  // server-initiated requests are routed here instead of being dispatched
  // (incorrectly) as client requests.
  const elicitation = new StdioElicitationChannel((line: string) => {
    process.stdout.write(line + '\n');
  });

  const rl = createInterface({ input: process.stdin, terminal: false });

  rl.on('line', async (line: string) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    let request: McpJsonRpcRequest;
    try {
      request = JSON.parse(trimmed);
    } catch (parseErr) {
      const detail = parseErr instanceof Error ? parseErr.message : String(parseErr);
      const err = {
        jsonrpc: '2.0' as const,
        id: null,
        error: { code: -32700, message: `Parse error: ${detail}` },
      };
      process.stdout.write(JSON.stringify(err) + '\n');
      return;
    }

    // Response to a server-initiated request (elicitation)? Consume it.
    if (elicitation.handleMessage(request)) return;

    if (isMcpNotification(request)) return;

    const response = await handleWithIdentity(request, identity, (r, caller) => combined.handleRPC(r, caller));
    process.stdout.write(JSON.stringify(response) + '\n');
  });

  rl.on('close', () => {
    elicitation.rejectAll('stdin closed');
    process.exit(0);
  });
}

/** The client for `tell_person`. Several servers can run in one folder, and each needs its own file for messages that wait. */
function openTellClient(url: string, dir: string): EscalationClient {
  mkdirSync(dir, { recursive: true });
  const locks: ProcessLock[] = [];
  const open = (n: number): EscalationClient | null => {
    const spoolFile = join(dir, `tell_person${n === 1 ? '' : `-${n}`}.spool`);
    try {
      locks.push(new ProcessLock(spoolFile, () => undefined, (lock) => new SpoolInUseError(lock)));
    } catch (err) {
      if (err instanceof SpoolInUseError) return null;
      throw err;
    }
    return new EscalationClient({
      url, spoolFile, secret: process.env['NETWORK_AI_LEDGER_AGENT_SECRET'] ?? '',
      siem: { record: (e) => { process.stderr.write(`[network-ai-server] tell_person: ${e.message}\n`); } },
    });
  };
  process.once('exit', () => { for (const lock of locks) lock.release(); });
  // Messages that a server left behind when it ended without warning. Its lock takes up to a minute to expire.
  const adopt = setInterval(() => {
    for (let n = 1; n <= MAX_SPOOLS; n++) {
      try {
        if (statSync(join(dir, `tell_person${n === 1 ? '' : `-${n}`}.spool`)).size > 0) void open(n)?.flush();
      } catch {
        // There is no such file.
      }
    }
  }, 30_000);
  adopt.unref();
  for (let n = 1; n <= MAX_SPOOLS; n++) {
    const client = open(n);
    if (client) return client;
  }
  throw new Error(`too many servers use ${dir}`);
}

const MAX_SPOOLS = 50;

class SpoolInUseError extends Error {}

/** Open the record. After a crash the lock of the last run needs up to a minute to expire. */
async function openInfluence(options: McpInfluenceOptions): Promise<McpInfluence> {
  for (let tries = 0; ; tries++) {
    try {
      return new McpInfluence(options);
    } catch (err) {
      if (!(err instanceof InfluenceFileInUseError) || tries >= 14) throw err;
      if (tries === 0) console.log(`[network-ai-server] ${err.message}; waiting`);
      await new Promise((r) => setTimeout(r, 5_000));
    }
  }
}

/** One line for each event. An agent that keeps trying to write appears once a minute. */
function influenceLog(): (e: InfluenceEvent) => void {
  const refused = new Map<string, number>();
  return (e) => {
    if (e.type === 'lineage' && e.action === 'refused') {
      if (e.at - (refused.get(e.agentId ?? '') ?? -Infinity) < 60_000) return;
      refused.set(e.agentId ?? '', e.at);
    }
    const what = e.type === 'lineage' ? `${e.action} ${e.count} entries` : e.type;
    const reason = 'reason' in e && e.reason !== undefined ? ` ${JSON.stringify(e.reason)}` : '';
    process.stderr.write(`[network-ai-server] influence: ${what}${'agentId' in e && e.agentId ? ` (${e.agentId})` : ''}${reason}\n`);
  };
}

// ============================================================================
// MAIN
// ============================================================================

async function main(): Promise<void> {
  let args: ServerArgs;
  try {
    args = parseArgs(normalizeArgs(process.argv.slice(2)));
  } catch (err) {
    process.stderr.write(`[network-ai-server] ERROR: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  }

  if (args.help) {
    printHelp();
    process.exit(0);
  }

  let identity: McpAgentIdentity | null = null;
  let agents: McpAgentCredential[] | undefined;
  let influenceSecret = '';
  let operatorKey: PublicKeyLike | undefined;
  try {
    if (args.stdio && args.agentsFile !== undefined) throw new Error('--agents-file is for SSE mode; with --stdio use --agent <name>');
    if (!args.stdio && args.agent !== undefined) throw new Error('--agent is for --stdio; in SSE mode use --agents-file <path>');
    if (args.agentTools !== undefined && args.agent === undefined) throw new Error('--agent-tools needs --agent <name>');
    if (args.agent !== undefined) {
      identity = mcpAgentIdentity(args.agent, args.agentTools?.split(',').map((t) => t.trim()));
    }
    if (args.agentsFile !== undefined) {
      if (args.secret) throw new Error('use either --agents-file or a shared secret (--secret, NETWORK_AI_MCP_SECRET), not both');
      agents = loadMcpAgents(args.agentsFile);
    }
    if (args.tellLedger !== undefined) {
      if (args.tellLedger === '') throw new Error('--tell-ledger needs the address of your escalation ledger');
      if ((process.env['NETWORK_AI_LEDGER_AGENT_SECRET'] ?? '').length < 32) throw new Error('--tell-ledger needs NETWORK_AI_LEDGER_AGENT_SECRET (at least 32 characters): an agent secret of the ledger');
    }
    if (args.influence === undefined) {
      const extra = args.influenceNew ? '--influence-new' : args.operatorPub !== undefined ? '--operator-pub' : process.argv.some((a) => a.startsWith('--influence-port')) ? '--influence-port' : null;
      if (extra) throw new Error(`${extra} needs --influence <file>`);
    } else {
      if (args.influence === '') throw new Error('--influence needs a file');
      if (!agents) throw new Error('--influence needs --agents-file: without a fixed name for every agent, the record would prove nothing');
      if (!args.operatorPub) throw new Error('--influence needs --operator-pub <path>');
      if (!Number.isInteger(args.influencePort) || args.influencePort < 1 || args.influencePort > 65_535 || args.influencePort === args.port) throw new Error('--influence-port must be a free port from 1 to 65535, not the one for agents');
      influenceSecret = process.env['NETWORK_AI_INFLUENCE_SECRET'] ?? '';
      if (!/^[\x21-\x7e]{32,}$/.test(influenceSecret)) throw new Error('set NETWORK_AI_INFLUENCE_SECRET (at least 32 characters, without spaces)');
      const digest = createHash('sha256').update(influenceSecret).digest('hex');
      if (agents.some((a) => a.secretSha256?.toLowerCase() === digest)) throw new Error('an agent has the same secret as NETWORK_AI_INFLUENCE_SECRET');
      operatorKey = readPublicKey(args.operatorPub);
    }
  } catch (err) {
    process.stderr.write(`[network-ai-server] ERROR: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  }

  // In stdio mode, redirect console.log to stderr immediately so stdout
  // is reserved exclusively for JSON-RPC protocol messages.
  if (args.stdio) {
    console.log = (...a: unknown[]) => process.stderr.write(a.join(' ') + '\n');
  }

  console.log(`\n[network-ai-server] Starting MCP Server v${PACKAGE_VERSION}`);
  console.log(`[network-ai-server] Board: ${args.board} | Mode: ${args.stdio ? 'stdio' : `SSE (port ${args.port})`}`);

  // --------------------------------------------------------------------------
  // 1. Create orchestrator + blackboard
  // --------------------------------------------------------------------------
  const orchestrator = createSwarmOrchestrator();
  const blackboard = createServerIdentityBlackboard(
    orchestrator.getBlackboard(args.board) as unknown as IdentityRegisteringBlackboard,
  );

  // Optional: record influence between agents
  const influence = args.influence !== undefined && agents && operatorKey
    ? await openInfluence({
      file: args.influence, create: args.influenceNew, agents: agents.map((a) => a.agentId), operatorPublicKey: operatorKey,
      readEntry: (key) => blackboard.read(key) as LineageEntry | null, onEvent: influenceLog(),
    })
    : null;
  const lineage = influence ? { lineage: influence.lineage } : {};

  // --------------------------------------------------------------------------
  // 2. Create MCP bridge for blackboard tools (5 tools)
  // --------------------------------------------------------------------------
  const blackboardBridge = new McpBlackboardBridge(new BlackboardMCPTools(blackboard, lineage), { name: args.board });
  const blackboardAdapter = new McpBlackboardBridgeAdapter(blackboardBridge);

  // --------------------------------------------------------------------------
  // 3. Create extended tools (budget + token + audit) — optional
  // --------------------------------------------------------------------------
  let extendedTools: ExtendedMcpTools | null = null;
  if (!args.noExtended) {
    const budget = !args.noBudget
      ? new FederatedBudget({ ceiling: args.ceiling })
      : undefined;

    const tokenManager = !args.noToken
      ? new SecureTokenManager()
      : undefined;

    extendedTools = new ExtendedMcpTools({
      budget,
      tokenManager,
      auditLogPath: args.noAudit ? undefined : args.auditLog,
    });

    const toolsEnabled: string[] = [];
    if (budget) toolsEnabled.push('budget (5 tools)');
    if (tokenManager) toolsEnabled.push('token (3 tools)');
    toolsEnabled.push('audit (2 tools)');
    console.log(`[network-ai-server] Extended tools: ${toolsEnabled.join(', ')}`);
  }

  // --------------------------------------------------------------------------
  // 4. Create control-plane tools — optional
  // --------------------------------------------------------------------------
  let controlTools: ControlMcpTools | null = null;
  if (!args.noControl) {
    // Get the live CONFIG reference via the exported accessor
    const liveConfig = getConfig() as Record<string, unknown>;

    // Create a proxy config object that both reads from and writes to CONFIG
    const configProxy = new Proxy(liveConfig, {
      get(_t, key: string) {
        return getConfig(key);
      },
      set(_t, key: string, value: unknown) {
        setConfig(key, value);
        return true;
      },
      ownKeys() {
        return Object.keys(getConfig() as object);
      },
      getOwnPropertyDescriptor(_t, key: string) {
        return { value: getConfig(key), writable: true, enumerable: true, configurable: true };
      },
    }) as unknown as import('../lib/mcp-tools-control').IConfig;

    controlTools = new ControlMcpTools({
      config: configProxy,
      blackboard: blackboard as unknown as import('../lib/mcp-tools-control').IControlBlackboard,
      ...lineage,
    });

    console.log(`[network-ai-server] Control tools: config (2), agent (3), fsm (1), info (1)`);
  }

  // --------------------------------------------------------------------------
  // 5. Assemble combined bridge
  // --------------------------------------------------------------------------
  const combined = new McpCombinedBridge('network-ai');
  combined.register(blackboardAdapter);
  if (extendedTools) combined.register(extendedTools);
  if (controlTools) combined.register(controlTools);

  // Context tools: token-budgeted context packs + ranked blackboard search
  // (lexical ranking out of the box; embed a SemanticMemory for semantic mode)
  const contextTools = new ContextMcpTools({
    blackboard: blackboard as unknown as import('../lib/mcp-blackboard-tools').IBlackboard,
    ...lineage,
  });
  combined.register(contextTools);
  console.log(`[network-ai-server] Context tools: context_pack, blackboard_search (lexical mode)`);

  if (args.tellLedger !== undefined) {
    combined.register(new PersonMcpTools({ ledger: openTellClient(args.tellLedger, dirname(resolve(args.auditLog))) }));
    console.log('[network-ai-server] Person tools: tell_person');
    const without = [...(identity ? [identity] : []), ...(agents ?? [])].filter((a) => a.tools && !a.tools.includes('tell_person')).map((a) => a.agentId);
    if (without.length > 0) process.stderr.write(`[network-ai-server] These agents cannot use tell_person, because it is not in their list of tools: ${without.slice(0, 20).join(', ')}\n`);
  }

  const totalTools = combined.allDefinitions().length;
  console.log(`[network-ai-server] Total tools exposed: ${totalTools}`);

  // --------------------------------------------------------------------------
  // 6. Start server (stdio or SSE)
  // --------------------------------------------------------------------------
  if (args.stdio) {
    console.log(`[network-ai-server] Stdio mode active — ${totalTools} tools ready`);
    // So that what is held by this process, such as a lock, is let go.
    process.once('SIGINT', () => process.exit(0));
    process.once('SIGTERM', () => process.exit(0));
    if (identity) console.log(`[network-ai-server] This connection is agent "${identity.agentId}"`);
    await runStdio(combined, identity);
    return;
  }

  // SSE/HTTP mode
  if (!args.secret && !agents) {
    process.stderr.write(
      '[network-ai-server] ERROR: --secret <token> or NETWORK_AI_MCP_SECRET must be set for SSE mode.\n' +
      '  Without a secret every request is accepted, including cross-origin browser requests\n' +
      '  that can invoke all MCP tools (config_set, agent_spawn, blackboard_write, …) without credentials.\n' +
      '  Set a secret: --secret <token>  or  export NETWORK_AI_MCP_SECRET=<token>\n' +
      '  For local stdio use (Claude Desktop / Cursor / Glama) run with --stdio instead.\n'
    );
    process.exit(1);
  }

  // The operator's door opens first, so that agents are never served without it.
  const door = influence ? startInfluenceServer(influence, { port: args.influencePort, secret: influenceSecret }) : null;
  if (door) {
    await new Promise<void>((ready, failed) => { door.once('listening', ready); door.once('error', failed); });
    console.log(`[network-ai-server] Influence is recorded in ${args.influence}; your commands go to 127.0.0.1:${args.influencePort}`);
  }

  const server = new McpSseServer(influence ? influence.protect(combined) : combined, {
    port: args.port,
    host: args.host,
    heartbeatMs: args.heartbeat,
    ...(agents ? { agents } : { secret: args.secret }),
  });

  await server.listen();

  const localUrl = `http://localhost:${args.port}`;
  console.log(`\n[network-ai-server] ✓ Listening on ${localUrl}`);
  console.log(`[network-ai-server]   SSE stream : ${localUrl}/sse`);
  console.log(`[network-ai-server]   Tool calls : ${localUrl}/mcp  (POST)`);
  console.log(`[network-ai-server]   Health     : ${localUrl}/health`);
  console.log(`[network-ai-server]   All tools  : ${localUrl}/tools\n`);
  console.log(`[network-ai-server] Connect any MCP client to: ${localUrl}`);
  console.log(agents
    ? `[network-ai-server] ${agents.length} agent(s), each with a fixed name`
    : '[network-ai-server] NOTE: every client with the shared secret can use any agent name. Use --agents-file to give each agent its own.');
  console.log(`[network-ai-server] Press Ctrl+C to stop.\n`);

  // --------------------------------------------------------------------------
  // 7. Graceful shutdown
  // --------------------------------------------------------------------------
  const shutdown = async (signal: string): Promise<void> => {
    console.log(`\n[network-ai-server] Received ${signal} — shutting down...`);
    door?.close();
    await server.close();
    influence?.close();
    console.log('[network-ai-server] Server stopped. Goodbye.\n');
    process.exit(0);
  };

  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
}

main().catch(err => {
  console.error('\n[network-ai-server] Fatal error:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
