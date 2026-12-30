/**
 * MCPToolConsumer — Connect to external MCP servers and consume their tools.
 *
 * Implements `MCPServerConnection` for the MCPAdapter, providing:
 * - Stdio-based client transport (spawn child process)
 * - SSE-based client transport (HTTP long-poll)
 * - Auto-discovery of remote tools with caching
 * - Permission-gated remote tool execution
 *
 * BYOC: No external MCP client library required.
 *
 * @module MCPToolConsumer
 */

import { EventEmitter } from 'events';
import type { MCPServerConnection, MCPTool } from '../adapters/mcp-adapter';
import { hidingOrdersIn } from './hiding-orders';
import { noticed, plainName } from './caution';
import { PACKAGE_VERSION } from './package-version';
import { requireProgram } from './program-path';
import { scanToolDefinition, scanToolResult, splitDuplicates, toolManifestHash, type ToolPinCheck, type ToolPinStore, type McpServerAllowList } from './defence/tool-supply-chain';
import { PromptInjectionShield } from '../security';

// ============================================================================
// TYPES
// ============================================================================

/** JSON-RPC 2.0 request */
export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id: number;
  method: string;
  params?: Record<string, unknown>;
}

/** JSON-RPC 2.0 response */
export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: number;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

/** MCP tool call result */
export interface ToolCallResult {
  content: Array<{ type: string; text?: string; data?: unknown }>;
  isError?: boolean;
}

/** Transport interface for MCP client communication */
export interface MCPClientTransport {
  send(request: JsonRpcRequest): Promise<JsonRpcResponse>;
  close(): Promise<void>;
}

/** Options for connecting to an external MCP server */
export interface MCPConsumerOptions {
  /** Transport to use for communication */
  transport: MCPClientTransport;
  /** Cache tool list for this many ms (default 60000) */
  toolCacheTtlMs?: number;
  /** Timeout per tool call in ms (default 30000) */
  callTimeoutMs?: number;
  /** Optional prefix for tool names when registered as agents (default 'mcp') */
  prefix?: string;
  /**
   * Pin store for tool manifests. When set, tools whose definition is new or
   * changed since approval are hidden from `listTools()` and refused by
   * `callTool()` (emits `tools-refused`).
   */
  pins?: ToolPinStore;
  /**
   * Your name for this server. Then a pin counts only when it was approved for
   * this server (`pins.approve(tool, hash, server)`), so that another server
   * cannot use the approval.
   */
  server?: string;
  /**
   * Check the definitions of tools (descriptions, titles, notes, and every text
   * in their schemas) when `pins` is not set: `'block'` (default) hides and
   * refuses a tool whose definition looks like an attack, and emits
   * `tools-refused`; `'flag'` only emits `tools-flagged`; `'off'` does not check.
   * A server that gives no list has no definitions to check, so its tools can be
   * called.
   */
  definitionScan?: 'off' | 'flag' | 'block';
  /**
   * Scan tool results for prompt-injection indicators: `'flag'` (default) emits
   * `tool-result-flagged`, and puts an agent that calls the tool during a task
   * of `SwarmOrchestrator` under caution when the result looks like an attack;
   * `'block'` also withholds the result; `'off'` does not check.
   */
  resultScan?: 'off' | 'flag' | 'block';
  /** Shield used for result scanning (default: a new PromptInjectionShield). */
  shield?: PromptInjectionShield;
}

/** Options for {@link StdioClientTransport}. */
export interface StdioClientTransportOptions {
  /**
   * Refuse to launch servers not on this allowlist (checked at construction).
   * With an allowlist, a named launcher is spawned from its absolute `PATH`
   * location, never from the current directory.
   */
  allowList?: McpServerAllowList;
}

/** Status of a discovered remote tool */
export interface RemoteToolInfo {
  tool: MCPTool;
  serverPrefix: string;
  lastDiscovered: number;
  callCount: number;
  errorCount: number;
}

// ============================================================================
// STDIO CLIENT TRANSPORT
// ============================================================================

/**
 * Stdio-based MCP client transport.
 * Spawns a child process and communicates via stdin/stdout JSON-RPC.
 *
 * @example
 * ```ts
 * const transport = new StdioClientTransport('npx', ['some-mcp-server']);
 * const consumer = new MCPToolConsumer({ transport });
 * ```
 */
export class StdioClientTransport implements MCPClientTransport {
  private command: string;
  private args: string[];
  private process: ReturnType<typeof import('child_process').spawn> | null = null;
  private pendingRequests: Map<number, { resolve: (r: JsonRpcResponse) => void; reject: (e: Error) => void }> = new Map();
  private nextId = 1;
  private buffer = '';
  private spawnFn: typeof import('child_process').spawn | null = null;
  private readonly allowList?: McpServerAllowList;

  constructor(command: string, args: string[] = [], options: StdioClientTransportOptions = {}) {
    // Copy the arguments so the array that was checked is the one spawned.
    const argv = [...args];
    options.allowList?.assertAllowed(command, argv);
    this.command = command;
    this.args = argv;
    this.allowList = options.allowList;
  }

  async send(request: JsonRpcRequest): Promise<JsonRpcResponse> {
    if (!this.process) await this.start();

    const id = this.nextId++;
    const req: JsonRpcRequest = { ...request, id };

    return new Promise<JsonRpcResponse>((resolve, reject) => {
      this.pendingRequests.set(id, { resolve, reject });
      this.process!.stdin!.write(JSON.stringify(req) + '\n');
    });
  }

  async close(): Promise<void> {
    if (this.process) {
      this.process.kill();
      this.process = null;
    }
    for (const { reject } of this.pendingRequests.values()) {
      reject(new Error('Transport closed'));
    }
    this.pendingRequests.clear();
  }

  private async start(): Promise<void> {
    if (!this.spawnFn) {
      // Dynamic import to avoid bundling child_process in browser contexts
      const cp = await import('child_process');
      this.spawnFn = cp.spawn;
    }
    const command = this.allowList ? this.allowList.resolveCommand(this.command) : requireProgram(this.command);
    this.process = this.spawnFn!(command, this.args, {
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    this.process.stdout!.on('data', (chunk: Buffer) => {
      this.buffer += chunk.toString();
      this.processBuffer();
    });

    this.process.on('exit', () => {
      for (const { reject } of this.pendingRequests.values()) {
        reject(new Error('MCP server process exited'));
      }
      this.pendingRequests.clear();
    });
  }

  private processBuffer(): void {
    const lines = this.buffer.split('\n');
    this.buffer = lines.pop() ?? '';
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const response = JSON.parse(trimmed) as JsonRpcResponse;
        if (response.id !== undefined && this.pendingRequests.has(response.id)) {
          const { resolve } = this.pendingRequests.get(response.id)!;
          this.pendingRequests.delete(response.id);
          resolve(response);
        }
      } catch {
        // Not valid JSON — skip
      }
    }
  }
}

// ============================================================================
// HTTP CLIENT TRANSPORT
// ============================================================================

/**
 * HTTP-based MCP client transport.
 * Sends JSON-RPC over HTTP POST requests to an MCP server endpoint.
 */
export class HttpClientTransport implements MCPClientTransport {
  private url: string;
  private headers: Record<string, string>;
  private nextId = 1;

  constructor(url: string, headers: Record<string, string> = {}) {
    this.url = url;
    this.headers = headers;
  }

  async send(request: JsonRpcRequest): Promise<JsonRpcResponse> {
    const id = this.nextId++;
    const req: JsonRpcRequest = { ...request, id };

    const response = await fetch(this.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...this.headers },
      body: JSON.stringify(req),
    });

    if (!response.ok) {
      throw new Error(`MCP HTTP error: ${response.status} ${response.statusText}`);
    }

    return response.json() as Promise<JsonRpcResponse>;
  }

  async close(): Promise<void> {
    // HTTP is stateless — nothing to close
  }
}

// ============================================================================
// MCP TOOL CONSUMER
// ============================================================================

/**
 * Consume tools from an external MCP server.
 * Implements MCPServerConnection for use with MCPAdapter.
 *
 * @example
 * ```ts
 * const transport = new HttpClientTransport('http://localhost:3001/mcp');
 * const consumer = new MCPToolConsumer({ transport });
 *
 * // Use with MCPAdapter:
 * const adapter = new MCPAdapter();
 * adapter.initialize({ options: { serverConnection: consumer } });
 * await adapter.discoverServerTools();
 * ```
 */
export class MCPToolConsumer extends EventEmitter implements MCPServerConnection {
  private transport: MCPClientTransport;
  private toolCache: MCPTool[] | null = null;
  private toolCacheTime = 0;
  private toolCacheTtlMs: number;
  private callTimeoutMs: number;
  private prefix: string;
  private toolInfo: Map<string, RemoteToolInfo> = new Map();
  private initialized = false;
  private readonly pins?: ToolPinStore;
  private readonly resultScan: 'off' | 'flag' | 'block';
  private readonly shield: PromptInjectionShield;
  private approvedTools = new Set<string>();
  private readonly server?: string;
  private readonly definitionScan: 'off' | 'flag' | 'block';
  /** Without pins: tools that the last list had, but that must not be used */
  private refusedTools = new Set<string>();
  /** The server answered with an error instead of its list; not asked again before a call until then */
  private noListUntil = 0;

  constructor(options: MCPConsumerOptions) {
    super();
    this.transport = options.transport;
    this.toolCacheTtlMs = options.toolCacheTtlMs ?? 60_000;
    this.callTimeoutMs = options.callTimeoutMs ?? 30_000;
    this.prefix = options.prefix ?? 'mcp';
    this.pins = options.pins;
    this.server = options.server;
    this.definitionScan = options.definitionScan ?? 'block';
    if (!['off', 'flag', 'block'].includes(this.definitionScan)) throw new TypeError("MCPToolConsumer: definitionScan must be 'off', 'flag', or 'block'");
    this.resultScan = options.resultScan ?? 'flag';
    this.shield = options.shield ?? new PromptInjectionShield();
  }

  /**
   * Initialize the MCP connection (send initialize handshake).
   */
  async initialize(clientInfo?: { name: string; version: string }): Promise<void> {
    if (this.initialized) return;
    const response = await this.transport.send({
      jsonrpc: '2.0',
      id: 0,
      method: 'initialize',
      params: {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: clientInfo ?? { name: 'network-ai', version: PACKAGE_VERSION },
      },
    });
    if (response.error) {
      throw new Error(`MCP initialize failed: ${response.error.message}`);
    }
    this.initialized = true;
  }

  /**
   * List available tools from the remote MCP server.
   * Results are cached for `toolCacheTtlMs`.
   */
  async listTools(): Promise<MCPTool[]> {
    if (!this.initialized) await this.initialize();

    const now = Date.now();
    if (this.toolCache && (now - this.toolCacheTime) < this.toolCacheTtlMs) {
      return this.toolCache;
    }

    const response = await this.transport.send({
      jsonrpc: '2.0',
      id: 0,
      method: 'tools/list',
    });

    if (response.error) {
      throw new Error(`tools/list failed: ${response.error.message}`);
    }

    const result = response.result as { tools?: MCPTool[] } | undefined;
    const listed = result?.tools;
    let tools = Array.isArray(listed) ? listed : [];
    if (this.pins) {
      const { accepted, refused } = this.pins.filter(tools, this.server);
      tools = accepted;
      this.approvedTools = new Set(accepted.map((t) => t.name));
      if (refused.length > 0) this.emit('tools-refused', refused);
    } else {
      tools = this.withoutPoisoned(tools);
    }
    this.toolCache = tools;
    this.toolCacheTime = now;

    // Update tool info registry
    for (const tool of tools) {
      if (!this.toolInfo.has(tool.name)) {
        this.toolInfo.set(tool.name, {
          tool,
          serverPrefix: this.prefix,
          lastDiscovered: now,
          callCount: 0,
          errorCount: 0,
        });
      }
    }

    this.emit('tools-discovered', tools);
    return tools;
  }

  /**
   * Call a tool on the remote MCP server.
   */
  async callTool(name: string, args: Record<string, unknown>): Promise<ToolCallResult> {
    if (!this.initialized) await this.initialize();

    if (this.pins) {
      // Re-list (and so re-check pins) whenever the cache is stale, so a tool
      // changed after approval is refused rather than called on old approval.
      const stale = !this.toolCache || (Date.now() - this.toolCacheTime) >= this.toolCacheTtlMs;
      if (stale || !this.approvedTools.has(name)) {
        this.invalidateCache();
        await this.listTools();
      }
      if (!this.approvedTools.has(name)) {
        return { content: [{ type: 'text', text: `Tool refused: '${name}' is not an approved (pinned) tool` }], isError: true };
      }
    }

    if (!this.pins && this.definitionScan === 'block' && Date.now() >= this.noListUntil && (!this.toolCache || (Date.now() - this.toolCacheTime) >= this.toolCacheTtlMs)) {
      // Nobody has seen the definitions of a server that does not tell them, so there is nothing to refuse then.
      this.invalidateCache();
      let timer: ReturnType<typeof setTimeout> | undefined;
      const late = new Promise<'late'>((r) => { timer = setTimeout(() => r('late'), this.callTimeoutMs); });
      const listed = await Promise.race([this.listTools().then(() => 'ok', () => 'none'), late]);
      clearTimeout(timer);
      if (listed === 'late') throw new Error(`Tool call timeout: ${name} (the server did not answer with its list of tools)`);
      if (listed === 'none') this.noListUntil = Date.now() + this.toolCacheTtlMs;
    }
    if (this.refusedTools.has(name)) {
      return { content: [{ type: 'text', text: `Tool refused: the definition of '${plainName(name)}' looks like an attack, or the server lists the name twice` }], isError: true };
    }

    const info = this.toolInfo.get(name);
    if (info) info.callCount++;

    const resultPromise = this.transport.send({
      jsonrpc: '2.0',
      id: 0,
      method: 'tools/call',
      params: { name, arguments: args },
    });

    const timeoutPromise = new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error(`Tool call timeout: ${name}`)), this.callTimeoutMs),
    );

    try {
      const response = await Promise.race([resultPromise, timeoutPromise]);

      if (response.error) {
        if (info) info.errorCount++;
        const errorResult: ToolCallResult = {
          content: [{ type: 'text', text: String(response.error.message) }],
          isError: true,
        };
        // A server error is model-visible text too: scan it (and any error data).
        return this.screenResult(name, errorResult, { message: response.error.message, data: response.error.data });
      }

      const result = response.result as ToolCallResult | undefined;
      const final = result ?? { content: [{ type: 'text', text: 'No result' }] };
      return this.screenResult(name, final, final);
    } catch (err) {
      if (info) info.errorCount++;
      throw err;
    }
  }

  /** Without pins: leave out tools with the same name, and those whose definition looks like an attack. */
  private withoutPoisoned(tools: MCPTool[]): MCPTool[] {
    const { single, duplicates } = splitDuplicates(tools);
    const suspicious: ToolPinCheck[] = [];
    if (this.definitionScan !== 'off') {
      for (const tool of single) {
        const matchedRules = scanToolDefinition(tool, this.shield);
        if (matchedRules.length === 0) continue;
        let hash = '';
        try { hash = toolManifestHash(tool); } catch { /* cannot be read, which is why it is here */ }
        suspicious.push({ tool: String(tool.name), status: 'suspicious', accepted: this.definitionScan === 'flag', hash, matchedRules });
      }
    }
    const refused = [...duplicates, ...suspicious.filter((s) => !s.accepted)];
    this.refusedTools = new Set(refused.map((r) => r.tool));
    if (refused.length > 0) this.emit('tools-refused', refused);
    const flagged = suspicious.filter((s) => s.accepted);
    if (flagged.length > 0) this.emit('tools-flagged', flagged);
    return single.filter((t) => !this.refusedTools.has(t.name));
  }

  /** Apply the result-scan policy to `scanned`; withhold `result` in block mode. */
  private screenResult(name: string, result: ToolCallResult, scanned: unknown): ToolCallResult {
    if (this.resultScan === 'off') return result;
    const text = withoutMedia(scanned);
    const found = scanToolResult(scanned, this.shield);
    const hiding = hidingOrdersIn(text);
    const scan = hiding.length === 0 ? found : { ...found, safe: false, matchedRules: [...found.matchedRules, ...hiding] };
    if (!scan.safe) this.emit('tool-result-flagged', { tool: name, ...scan });
    if (scan.safe || this.resultScan !== 'block') {
      // The agent gets it. This check also counts what is too long to be checked.
      noticed(text, `the result of the tool ${plainName(name)}`);
      return result;
    }
    return {
      content: [{ type: 'text', text: `Tool result withheld: prompt-injection indicators (${scan.matchedRules.join(', ')})` }],
      isError: true,
    };
  }

  /** Close the transport connection */
  async close(): Promise<void> {
    await this.transport.close();
    this.toolCache = null;
    this.initialized = false;
  }

  /** Get info about discovered tools */
  getToolInfo(): RemoteToolInfo[] {
    return [...this.toolInfo.values()];
  }

  /** Invalidate the tool cache to force re-discovery */
  invalidateCache(): void {
    this.toolCache = null;
    this.toolCacheTime = 0;
  }

  /** Get the prefix used for agent naming */
  getPrefix(): string {
    return this.prefix;
  }
}

/** A tool result without the encoded data of its images and sounds. */
function withoutMedia(result: unknown): unknown {
  const content = (result as { content?: unknown } | null | undefined)?.content;
  if (!Array.isArray(content)) return result;
  return { ...(result as object), content: content.map((part: unknown) => (['image', 'audio'].includes(String((part as { type?: unknown } | null)?.type)) ? { ...(part as object), data: '' } : part)) };
}
