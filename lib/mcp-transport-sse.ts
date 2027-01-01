/**
 * MCP SSE/HTTP Transport — Phase 6 Part 1
 *
 * Makes the MCP bridge network-accessible over HTTP + Server-Sent Events so
 * any MCP-compatible AI (Claude Desktop, Cursor, Cline, etc.) can connect
 * to Network-AI from outside the process.
 *
 * Architecture:
 *
 *   External AI agent
 *       │  POST /mcp          (JSON-RPC 2.0 request)
 *       ▼
 *   McpSseServer (HTTP, port 3001)
 *       │  handleRPC()
 *       ▼
 *   McpCombinedBridge
 *       ├── blackboard tools  (read/write/list/delete/exists)
 *       ├── extended tools    (budget/token/audit)
 *       └── control tools     (config/agent/fsm)
 *
 *   External AI agent
 *       │  GET /sse           (SSE connection — server pushes events)
 *       ▼
 *   McpSseServer broadcasts events to all connected clients
 *
 * Zero external dependencies — uses Node.js built-in `node:http` only.
 *
 * @module mcp-transport-sse
 * @version 1.0.0
 */

import type * as http from 'node:http';
import type * as https from 'node:https';
import type {
  McpTransport,
  McpJsonRpcRequest,
  McpJsonRpcResponse,
} from './mcp-bridge';
import {
  McpErrorCode,
  McpBlackboardBridge,
} from './mcp-bridge';
import type { MCPToolDefinition, BlackboardToolResult } from './mcp-blackboard-tools';
import type { ProofGate } from './asi/proof-gate';
import type { FormalProof } from './asi/types';
import { isAsiEnforcing } from './asi/config';
import { PACKAGE_VERSION } from './package-version';
import { handleWithIdentity, isMcpNotification, McpIdentityRegistry } from './mcp-identity';
import type { McpAgentCredential, McpAgentIdentity, McpCaller } from './mcp-identity';
import { bearerToken, createHardenedServer, matchesSecret, parseJsonObject, parseRequestTarget, readRequestBody, RequestBodyTooLargeError, secretDigest } from './server-guards';

// Lazy-loaded network modules — deferred so that importing this file does not
// pull in node:http / node:https unless the SSE transport is actually used.
let _http: typeof import('node:http') | undefined;
let _https: typeof import('node:https') | undefined;

/** @internal */
function requireHttp(): typeof import('node:http') {
  if (!_http) _http = require('node:http') as typeof import('node:http');
  return _http;
}

/** @internal */
function requireHttps(): typeof import('node:https') {
  if (!_https) _https = require('node:https') as typeof import('node:https');
  return _https;
}

// ============================================================================
// TOOL PROVIDER INTERFACE
// ============================================================================

/**
 * Any object that provides MCP tools can implement this interface and be
 * registered with `McpCombinedBridge`.
 */
export interface McpToolProvider {
  getDefinitions(): MCPToolDefinition[];
  /** `caller` is set when the connection has a fixed identity */
  call(toolName: string, args: Record<string, unknown>, caller?: McpCaller): Promise<BlackboardToolResult>;
}

// ============================================================================
// COMBINED BRIDGE — aggregates multiple tool providers
// ============================================================================

/**
 * Aggregates multiple `McpToolProvider` instances into a single MCP bridge.
 *
 * Handles `tools/list` by merging all definitions, and routes `tools/call`
 * to the first provider that owns the requested tool name.
 *
 * @example
 * ```typescript
 * const combined = new McpCombinedBridge('network-ai');
 * combined.register(new McpBlackboardBridgeAdapter(myBridge));
 * combined.register(new ExtendedMcpTools({ budget }));
 * combined.register(new ControlMcpTools({ config, orchestrator }));
 *
 * const server = new McpSseServer(combined, { port: 3001, secret: process.env['NETWORK_AI_MCP_SECRET']! });
 * await server.listen();
 * ```
 */
export class McpCombinedBridge {
  readonly name: string;
  private readonly _providers: McpToolProvider[] = [];
  private readonly _toolIndex: Map<string, McpToolProvider> = new Map();
  private _proofGate: ProofGate | undefined;

  constructor(name = 'network-ai') {
    this.name = name;
  }

  /**
   * ASI strict mode: require formal proofs for tools marked
   * `requires_formal_proof` (and any tools the gate already lists). The proof
   * travels in `arguments.__proof` and binds to the remaining arguments and
   * `arguments.agentId`.
   */
  useProofGate(gate: ProofGate): void {
    this._proofGate = gate;
    gate.gateTools(this.allDefinitions().filter((d) => d.requires_formal_proof).map((d) => d.name));
  }

  /**
   * Register a tool provider. Tools names must be globally unique across all
   * registered providers — duplicate names are silently overwritten with the
   * latest registration.
   */
  register(provider: McpToolProvider): void {
    this._providers.push(provider);
    for (const def of provider.getDefinitions()) {
      this._toolIndex.set(def.name, provider);
      if (def.requires_formal_proof) this._proofGate?.gateTools([def.name]);
    }
  }

  /** All tool definitions across every registered provider. */
  allDefinitions(): MCPToolDefinition[] {
    return this._providers.flatMap(p => p.getDefinitions());
  }

  /**
   * Handle a single JSON-RPC 2.0 request. Never rejects — errors are encoded
   * in the response `error` field. The transport passes `caller` when the
   * connection has a fixed identity; proofs are then checked for that agent.
   */
  async handleRPC(request: McpJsonRpcRequest, caller?: McpCaller): Promise<McpJsonRpcResponse> {
    if (!request || request.jsonrpc !== '2.0') {
      return this._error(null, McpErrorCode.InvalidRequest, 'Invalid JSON-RPC 2.0 request');
    }

    const { id, method } = request;

    try {
      switch (method) {
        // MCP handshake — required before any tool calls
        case 'initialize':
          return this._ok(id, {
            protocolVersion: '2024-11-05',
            capabilities: { tools: {} },
            serverInfo: { name: this.name ?? 'network-ai', version: PACKAGE_VERSION },
          });

        // Client signals it's ready — notification (no response needed, but
        // some clients send it as a request with an id)
        case 'notifications/initialized':
          return this._ok(id, {});

        // Return empty lists so clients don't abort on missing methods
        case 'resources/list':
          return this._ok(id, { resources: [] });

        case 'prompts/list':
          return this._ok(id, { prompts: [] });

        case 'tools/list':
          return this._ok(id, { tools: this.allDefinitions() });

        case 'tools/call': {
          const params = request.params as Record<string, unknown> | undefined;
          if (!params || typeof params !== 'object') {
            return this._error(id, McpErrorCode.InvalidParams, 'tools/call requires params object');
          }
          const toolName = params['name'];
          let toolArgs = (params['arguments'] ?? {}) as Record<string, unknown>;
          if (typeof toolName !== 'string' || !toolName) {
            return this._error(id, McpErrorCode.InvalidParams, 'tools/call: "name" must be a non-empty string');
          }
          const provider = this._toolIndex.get(toolName);
          if (!provider) {
            return this._error(id, McpErrorCode.MethodNotFound, `Unknown tool: "${toolName}"`);
          }
          let proof: FormalProof | undefined;
          if (toolArgs && typeof toolArgs === 'object' && '__proof' in toolArgs) {
            const { __proof, ...rest } = toolArgs;
            toolArgs = rest;
            proof = __proof as FormalProof;
          }
          if (this._proofGate?.requiresProof(toolName)) {
            const denied = await this._checkProof(toolName, toolArgs, proof, caller);
            if (denied) return this._error(id, McpErrorCode.InvalidRequest, denied);
          }
          const result = await provider.call(toolName, toolArgs, caller);
          return this._ok(id, {
            content: [{ type: 'text', text: JSON.stringify(result) }],
            isError: !result.ok,
          });
        }

        default:
          return this._error(id, McpErrorCode.MethodNotFound, `Method not found: "${method}"`);
      }
    } catch (err) {
      return this._error(
        id,
        McpErrorCode.InternalError,
        err instanceof Error ? err.message : String(err)
      );
    }
  }

  private _ok(id: string | number | null, result: unknown): McpJsonRpcResponse {
    return { jsonrpc: '2.0', id, result };
  }

  /** Returns the denial message, or `null` when the call may proceed. */
  private async _checkProof(tool: string, args: Record<string, unknown>, proof: FormalProof | undefined, caller?: McpCaller): Promise<string | null> {
    let agentId = typeof args['agentId'] === 'string' ? args['agentId'] : 'mcp-client';
    if (caller) {
      agentId = caller.identity.agentId;
      // The proof covers what the client sent, without a name that the server filled in.
      const { __proof: _omit, ...sent } = caller.sentArguments;
      args = sent;
    }
    const decision = await this._proofGate!.check({ tool, args, agentId, proof });
    return decision.allowed ? null : `ASI strict mode: ${decision.violation ?? 'formal proof required'}`;
  }

  private _error(
    id: string | number | null,
    code: McpErrorCode,
    message: string
  ): McpJsonRpcResponse {
    return { jsonrpc: '2.0', id, error: { code, message } };
  }
}

// ============================================================================
// BRIDGE ADAPTER — wraps McpBlackboardBridge as a McpToolProvider
// ============================================================================

/**
 * Wraps an existing `McpBlackboardBridge` as a `McpToolProvider` so it can be
 * registered with `McpCombinedBridge` alongside extended and control tools.
 */
export class McpBlackboardBridgeAdapter implements McpToolProvider {
  constructor(private readonly bridge: McpBlackboardBridge) {}

  getDefinitions(): MCPToolDefinition[] {
    return this.bridge.listTools();
  }

  async call(toolName: string, args: Record<string, unknown>): Promise<BlackboardToolResult> {
    return this.bridge.callTool(toolName, args);
  }
}

// ============================================================================
// SSE SERVER
// ============================================================================

/** Options for `McpSseServer`. */
export interface McpSseServerOptions {
  /** TCP port to listen on. Defaults to `3001`. */
  port?: number;
  /**
   * Hostname to bind to. Defaults to `'127.0.0.1'` (loopback only).
   * Set to `'0.0.0.0'` to bind all interfaces, but you MUST also supply
   * a `secret` to gate unauthenticated access.
   */
  host?: string;
  /** Heartbeat interval in ms. Defaults to `15000`. Set to `0` to disable. */
  heartbeatMs?: number;
  /**
   * Shared secret for bearer-token authentication.
   * When set, every POST /mcp and GET /sse request must supply
   * `Authorization: Bearer <secret>` or receive a 401 response.
   * Load from the `NETWORK_AI_MCP_SECRET` environment variable in production.
   */
  secret?: string;
  /**
   * One secret per agent, in place of `secret`. Each connection then acts under
   * its own fixed name: a tool call with another `agent_id` is refused.
   */
  agents?: readonly McpAgentCredential[];
}

/**
 * HTTP server that exposes a `McpCombinedBridge` (or any object with
 * `handleRPC`) over two endpoints:
 *
 * - `GET  /sse`    — Server-Sent Events stream; sends initial `endpoint` event
 * - `POST /mcp`    — Receive JSON-RPC 2.0 requests, return responses
 * - `GET  /health` — Health check returning `{ status: 'ok', bridge, clients }`
 * - `GET  /tools`  — List all available tools as JSON
 *
 * No external packages required — built on Node.js `node:http`.
 */
export class McpSseServer {
  private readonly _bridge: { handleRPC(req: McpJsonRpcRequest, caller?: McpCaller): Promise<McpJsonRpcResponse>; name?: string; allDefinitions?: () => MCPToolDefinition[] };
  private readonly _opts: Required<Omit<McpSseServerOptions, 'agents'>>;
  private readonly _identities: McpIdentityRegistry | null;
  private _server!: http.Server;
  /** Open streams, each with the agent it belongs to (`null` without identities) */
  private readonly _sseClients: Map<http.ServerResponse, McpAgentIdentity | null> = new Map();

  constructor(
    bridge: { handleRPC(req: McpJsonRpcRequest, caller?: McpCaller): Promise<McpJsonRpcResponse>; name?: string; allDefinitions?: () => MCPToolDefinition[] },
    options: McpSseServerOptions = {}
  ) {
    if (options.agents !== undefined && options.secret) {
      throw new TypeError('McpSseServer: use either agents or secret; with a shared secret a client could still choose any name');
    }
    this._identities = options.agents !== undefined ? new McpIdentityRegistry(options.agents) : null;
    this._bridge = bridge;
    this._opts = {
      port: options.port ?? 3001,
      host: options.host ?? '127.0.0.1',
      heartbeatMs: options.heartbeatMs ?? 15000,
      secret: options.secret ?? '',
    };
  }

  /** Start listening. Resolves when the server is ready. */
  listen(): Promise<void> {
    // Fail closed: refuse to bind if no secret is configured.
    // An empty secret would allow every unauthenticated request through
    // (CWE-306/CWE-862). Callers must supply a non-empty secret for SSE
    // mode; for local stdio use McpStdioTransport instead.
    if (!this._opts.secret && !this._identities) {
      return Promise.reject(new Error(
        'McpSseServer requires a non-empty secret. ' +
        'Set McpSseServerOptions.secret or the NETWORK_AI_MCP_SECRET env var. ' +
        'For stdio mode (Claude Desktop / Cursor / Glama) use --stdio instead.'
      ));
    }
    this._server = createHardenedServer((req, res) => this._handleRequest(req, res));
    // Warn when binding to a non-loopback address — defence-in-depth notice
    if (!this._isLoopbackBind()) {
      process.stderr.write(
        '[network-ai] WARNING: MCP server is binding to ' + this._opts.host +
        ' (non-loopback). Ensure your network perimeter restricts access to' +
        ' this port. Bearer token authentication is enforced on all tool calls.\n'
      );
    }
    return new Promise(resolve => {
      this._server.listen(this._opts.port, this._opts.host, () => resolve());
    });
  }

  /** Stop the server and close all SSE streams. */
  close(): Promise<void> {
    for (const client of this._sseClients.keys()) {
      try { client.end(); } catch { /* ignore */ }
    }
    this._sseClients.clear();
    return new Promise((resolve, reject) => {
      this._server.close(err => (err ? reject(err) : resolve()));
    });
  }

  /** Current TCP port (useful when port was auto-assigned). */
  get port(): number { return this._opts.port; }

  /** Number of currently connected SSE clients. */
  get clientCount(): number { return this._sseClients.size; }


  private _isLoopbackBind(): boolean {
    const host = this._opts.host;
    return host === 'localhost' || host === '::1' || host.startsWith('127.');
  }
  /**
   * Broadcast an event to every connected SSE client.
   * Useful for pushing agent status updates, budget alerts, etc.
   */
  broadcast(eventName: string, data: unknown): void {
    this._send(eventName, data, () => true);
  }

  private _send(eventName: string, data: unknown, to: (identity: McpAgentIdentity | null) => boolean): void {
    const msg = `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const [client, identity] of this._sseClients) {
      if (!to(identity)) continue;
      try { client.write(msg); } catch { /* client disconnected */ }
    }
  }

  // --------------------------------------------------------------------------
  // AUTH
  // --------------------------------------------------------------------------

  /**
   * Returns true when the request carries a valid `Authorization: Bearer <secret>`
   * header. Fails closed: an empty or missing secret always returns false.
   * (CWE-306 / CWE-862 — incomplete fix guard: empty secret must never grant access.)
   */
  private _isAuthorized(req: http.IncomingMessage): boolean {
    if (this._identities) return this._identities.authenticate(req) !== null;
    if (!this._opts.secret) return false; // fail closed — no secret → deny all
    // Constant-time comparison of SHA-256 digests (GHSA-mv6j-6w7m-f6w2).
    return matchesSecret(bearerToken(req), secretDigest(this._opts.secret));
  }

  /** Who sent the request: an agent, or `identity: null` for the shared secret. `null` when it proves neither. */
  private _authenticate(req: http.IncomingMessage): { identity: McpAgentIdentity | null } | null {
    if (!this._identities) return this._isAuthorized(req) ? { identity: null } : null;
    const identity = this._identities.authenticate(req);
    return identity ? { identity } : null;
  }

  private _unauthorized(res: http.ServerResponse): void {
    res.writeHead(401, { 'Content-Type': 'application/json', 'WWW-Authenticate': 'Bearer realm="network-ai"' });
    res.end(JSON.stringify({ error: 'Unauthorized', message: 'Provide Authorization: Bearer <secret>' }));
  }

  // --------------------------------------------------------------------------
  // REQUEST ROUTING
  // --------------------------------------------------------------------------

  private _handleRequest(req: http.IncomingMessage, res: http.ServerResponse): void {
    const parsed = parseRequestTarget(req.url);
    if (!parsed) {
      res.writeHead(400);
      res.end('Bad request');
      return;
    }

    const path = parsed.path;

    // CORS — reflect localhost origins only on a loopback bind; on any other
    // bind a localhost Origin no longer implies same-host (GHSA-4pvg-m42h-c3x2).
    const origin = req.headers['origin'] ?? '';
    const isLocalOrigin = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
    // Another local page is not a trusted origin in strict mode, so nothing is reflected there.
    if (isLocalOrigin && this._isLoopbackBind() && !isAsiEnforcing()) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
    }
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method === 'GET' && (path === '/sse' || path === '/')) {
      const who = this._authenticate(req);
      if (!who) { this._unauthorized(res); return; }
      this._handleSse(req, res, who.identity);
    } else if (req.method === 'POST' && (path === '/mcp' || path === '/')) {
      const who = this._authenticate(req);
      if (!who) { this._unauthorized(res); return; }
      this._handlePost(req, res, who.identity);
    } else if (req.method === 'GET' && path === '/health') {
      this._handleHealth(res);
    } else if (req.method === 'GET' && path === '/tools') {
      this._handleTools(req, res);
    } else {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not found', endpoints: ['/', '/sse', '/mcp', '/health', '/tools'] }));
    }
  }

  private _handleSse(req: http.IncomingMessage, res: http.ServerResponse, identity: McpAgentIdentity | null): void {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      'Connection': 'keep-alive',
      'X-Accel-Buffering': 'no', // Disable nginx buffering
    });

    // MCP SSE protocol: send endpoint URL so client knows where to POST
    res.write(`event: endpoint\ndata: /mcp\n\n`);

    this._sseClients.set(res, identity);

    // Heartbeat keeps the connection alive through proxies/load balancers
    let heartbeat: ReturnType<typeof setInterval> | null = null;
    if (this._opts.heartbeatMs > 0) {
      heartbeat = setInterval(() => {
        try { res.write(': heartbeat\n\n'); } catch { /* closed */ }
      }, this._opts.heartbeatMs);
    }

    req.on('close', () => {
      if (heartbeat) clearInterval(heartbeat);
      this._sseClients.delete(res);
    });
  }

  private _handlePost(req: http.IncomingMessage, res: http.ServerResponse, identity: McpAgentIdentity | null): void {
    // Shared size-capped reader and JSON-object parser (lib/server-guards.ts).
    void readRequestBody(req, 4 * 1024 * 1024).then(async (raw) => {
      try {
        const rpc = parseJsonObject(raw.toString('utf8')) as unknown as McpJsonRpcRequest;
        if (isMcpNotification(rpc)) { res.writeHead(202); res.end(); return; }
        const response = await handleWithIdentity(rpc, identity, (r, caller) => this._bridge.handleRPC(r, caller));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(response));

        // Tell the SSE clients about the call. With identities, only the caller's own
        // streams: the arguments are not meant for other agents.
        if (this._sseClients.size > 0 && rpc.method === 'tools/call') {
          this._send('tool_called', { method: rpc.method, params: rpc.params, ts: Date.now() },
            (to) => to?.agentId === identity?.agentId);
        }
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: McpErrorCode.ParseError, message: `Parse error: ${errMsg}` },
        }));
      }
    }, (err: unknown) => {
      if (res.headersSent) return;
      const tooLarge = err instanceof RequestBodyTooLargeError;
      res.writeHead(tooLarge ? 413 : 400, { 'Content-Type': 'application/json', ...(tooLarge ? { Connection: 'close' } : {}) });
      res.end(JSON.stringify({ error: tooLarge ? 'Request body too large' : 'Bad request' }));
    });

    req.on('error', () => {
      try {
        res.writeHead(500);
        res.end();
      } catch { /* already sent */ }
    });
  }

  private _handleHealth(res: http.ServerResponse): void {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      status: 'ok',
      bridge: this._bridge.name ?? 'network-ai',
      clients: this._sseClients.size,
      ts: new Date().toISOString(),
    }));
  }

  private _handleTools(req: http.IncomingMessage, res: http.ServerResponse): void {
    // The list is public with a shared secret. With identities it depends on the agent.
    const identity = this._identities?.authenticate(req);
    if (this._identities && !identity) { this._unauthorized(res); return; }
    const defs = (this._bridge.allDefinitions?.() ?? []).filter((d) => !identity?.tools || identity.tools.includes(d.name));
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ tools: defs, count: defs.length }));
  }
}

// ============================================================================
// SSE TRANSPORT (CLIENT SIDE)
// ============================================================================

/**
 * `McpTransport` implementation that sends JSON-RPC requests to a remote
 * `McpSseServer` via HTTP POST.
 *
 * Use this when the MCP client and server are in different processes or
 * machines. Pairs with `McpBridgeClient` as a drop-in replacement for
 * `McpInProcessTransport`.
 *
 * @example
 * ```typescript
 * import { McpBridgeClient } from 'network-ai';
 * import { McpSseTransport } from 'network-ai';
 *
 * const transport = new McpSseTransport('http://localhost:3001', process.env['NETWORK_AI_MCP_SECRET']!);
 * const client = new McpBridgeClient(transport);
 *
 * const tools = await client.listTools();
 * const result = await client.callTool('blackboard_read', { key: 'status', agent_id: 'my-agent' });
 * ```
 */
export class McpSseTransport implements McpTransport {
  private readonly _postUrl: string;
  private readonly _secret: string;
  private _idCounter = 0;

  /**
   * @param baseUrl  Base URL of the `McpSseServer`, e.g. `'http://localhost:3001'`.
   *                 The transport will POST to `<baseUrl>/mcp`.
   * @param secret   Bearer token matching `McpSseServerOptions.secret`. Required
   *                 because `McpSseServer` now rejects all requests when no secret
   *                 is configured. Pass the same value set on the server.
   */
  constructor(baseUrl: string, secret = '') {
    // Strip trailing slashes without regex to avoid ReDoS on adversarial input.
    let clean = baseUrl;
    while (clean.endsWith('/')) clean = clean.slice(0, -1);
    this._postUrl = clean.endsWith('/mcp') ? clean : `${clean}/mcp`;
    this._secret = secret;
  }

  /** Send a JSON-RPC request and wait for the response. */
  async send(request: McpJsonRpcRequest): Promise<McpJsonRpcResponse> {
    const body = JSON.stringify(request);
    const parsed = new URL(this._postUrl);
    const isHttps = parsed.protocol === 'https:';
    const lib = isHttps ? requireHttps() : requireHttp();

    return new Promise((resolve, reject) => {
      const headers: http.OutgoingHttpHeaders = {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body),
      };
      if (this._secret) headers['Authorization'] = `Bearer ${this._secret}`;

      const options: http.RequestOptions = {
        hostname: parsed.hostname,
        port: parseInt(parsed.port || (isHttps ? '443' : '80'), 10),
        path: parsed.pathname + (parsed.search || ''),
        method: 'POST',
        headers,
      };

      const req = lib.request(options, resp => {
        let data = '';
        resp.on('data', (chunk: Buffer) => { data += chunk.toString(); });
        resp.on('end', () => {
          try {
            resolve(JSON.parse(data) as McpJsonRpcResponse);
          } catch {
            reject(new Error(`McpSseTransport: invalid JSON from server: ${data.slice(0, 200)}`));
          }
        });
      });

      req.on('error', reject);
      req.setTimeout(30000, () => {
        req.destroy(new Error('McpSseTransport: request timed out after 30s'));
      });
      req.write(body);
      req.end();
    });
  }

  /** Generate a unique request ID. */
  nextId(): number {
    return ++this._idCounter;
  }
}
