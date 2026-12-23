/**
 * Distributed Swarm Transport — HTTP/JSON-RPC transport layer
 *
 * Enables multi-node swarm orchestration over the network.
 * Provides:
 *   - SwarmTransportServer — HTTP server that exposes SwarmOrchestrator methods
 *   - SwarmTransportClient — HTTP client that proxies calls to a remote server
 *   - Message envelope with auth, correlation IDs, and TTL
 *
 * Uses Node built-in `http` module — no external dependencies.
 * Communication format: JSON-RPC 2.0 over HTTP POST.
 *
 * Usage (server):
 *   const server = new SwarmTransportServer({ port: 4000, sharedSecret: process.env.SWARM_SECRET });
 *   server.register('delegateTask', async (params) => orchestrator.delegateTask(params));
 *   await server.start();
 *
 * Usage (client):
 *   const client = new SwarmTransportClient({ url: 'http://node-2:4000', sharedSecret: process.env.SWARM_SECRET });
 *   const result = await client.call('delegateTask', { agentId, payload });
 *
 * @module SwarmTransport
 * @version 1.0.0
 */

import { IncomingMessage, ServerResponse, Server } from 'http';
import { EventEmitter } from 'events';
import { randomBytes, createHmac, timingSafeEqual } from 'crypto';
import { assertAuthenticatedBind, createHardenedServer, parseJsonObject, readRequestBody, RequestBodyTooLargeError } from './server-guards';
import { AgentMessageError, type AgentChannel, type SignedAgentMessage, type SignedAgentPrekey } from './agent-channel';

/** Outer method name of a channel-mode request (the real method is inside the signed message). */
const SEALED_METHOD = 'nai.sealed';
/** Outer method name that returns the server agent's current signed prekey (public; no handler runs). */
const PREKEY_METHOD = 'nai.prekey';
/** How long a client waits before asking a server without prekeys again */
const PREKEY_RETRY_MS = 60_000;

// ============================================================================
// TYPES
// ============================================================================

/** Transport message envelope */
export interface TransportEnvelope {
  /** JSON-RPC version */
  jsonrpc: '2.0';
  /** Unique request ID */
  id: string;
  /** Remote method name */
  method: string;
  /** Method parameters */
  params: Record<string, unknown>;
  /** Metadata */
  meta?: TransportMeta;
}

/** Metadata attached to transport messages */
export interface TransportMeta {
  /** Correlation ID for request tracing */
  correlationId: string;
  /** Source node identifier */
  sourceNode: string;
  /** Timestamp of message creation */
  timestamp: number;
  /** Time-to-live in ms (0 = no expiry) */
  ttlMs: number;
  /** HMAC-SHA256 (hex) over id, method, params, sourceNode, timestamp, and ttlMs */
  signature?: string;
  /** Agent-signed request (channel mode); carries the real method and params */
  message?: SignedAgentMessage;
  /** The calling agent's current prekey, so the server can encrypt its reply with forward secrecy */
  prekey?: SignedAgentPrekey;
}

/** Transport response */
export interface TransportResponse {
  jsonrpc: '2.0';
  id: string;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
  /** Server-signed result or error (channel mode) */
  message?: SignedAgentMessage;
  /** The server agent's current prekey, sent when the request was not encrypted to it */
  prekey?: SignedAgentPrekey;
}

/** Server configuration */
export interface TransportServerConfig {
  /** Port to listen on (default: 4000) */
  port?: number;
  /** Hostname to bind (default: '127.0.0.1') */
  hostname?: string;
  /**
   * Shared secret for HMAC authentication. Required unless
   * `allowUnauthenticated` is true; clients must use the same secret.
   */
  sharedSecret?: string;
  /**
   * Explicitly accept unsigned requests (local development only). Ignored
   * when `sharedSecret` is set. The server then refuses any non-loopback
   * bind, and `sourceNode` values are unauthenticated. Default: false.
   */
  allowUnauthenticated?: boolean;
  /**
   * Maximum accepted clock difference for signed requests in ms; older or
   * future-dated messages are rejected and replays inside the window are
   * refused (default: 300000 = 5 min).
   */
  maxClockSkewMs?: number;
  /** Maximum request body size in bytes (default: 1MB) */
  maxBodyBytes?: number;
  /** Allowed source nodes (empty = allow all). When set, requests must name a listed sourceNode. */
  allowedNodes?: string[];
  /** Node identifier for this server */
  nodeId?: string;
  /**
   * Per-agent identity instead of (or on top of) the shared secret: every
   * request must be a message signed by the calling agent's own key and
   * addressed to this channel's agent (encrypted by default); responses are
   * signed back and encrypted when the request was. The authenticated sender
   * replaces `sourceNode`. The server hands out its prekey (`nai.prekey`) and
   * learns callers' prekeys, so encrypted calls get forward secrecy.
   */
  channel?: AgentChannel;
}

/** Client configuration */
export interface TransportClientConfig {
  /** Remote server URL (e.g. 'http://node-2:4000') */
  url: string;
  /** Shared secret for HMAC authentication (must match server) */
  sharedSecret?: string;
  /** This node's identifier */
  nodeId?: string;
  /** Default request timeout in ms (default: 30000) */
  timeoutMs?: number;
  /** Default TTL for messages in ms (default: 60000) */
  ttlMs?: number;
  /** Sign each request with this agent's own key (see `TransportServerConfig.channel`) */
  channel?: AgentChannel;
  /** Agent id of the server's channel (required with `channel`); responses must be signed by it */
  serverId?: string;
  /**
   * Encrypt requests to the server (X25519 + ML-KEM-768, AES-256-GCM, to its
   * prekey when it offers one); responses come back encrypted. Default true
   * with `channel`; `false` sends signed plaintext only when the channel was
   * created with `requireEncryption: false` (otherwise it is ignored).
   */
  encrypt?: boolean;
}

/**
 * Handler function for swarm transport methods.
 * Receives parsed params and returns a result.
 */
export type TransportHandler = (params: Record<string, unknown>) => Promise<unknown>;

/** Canonical bytes covered by the request signature (shared by client and server). */
function signTransport(secret: string, envelope: Pick<TransportEnvelope, 'id' | 'method' | 'params'>, meta: TransportMeta): string {
  const payload = JSON.stringify(['nai-transport-v2', envelope.id, envelope.method, envelope.params,
    meta.sourceNode, meta.timestamp, meta.ttlMs]);
  return createHmac('sha256', secret).update(payload).digest('hex');
}

// ============================================================================
// SERVER
// ============================================================================

/**
 * HTTP transport server for distributed swarm orchestration.
 *
 * Exposes registered methods over HTTP POST with JSON-RPC 2.0 protocol.
 * Requests must carry an HMAC signature from a client sharing `sharedSecret`
 * (unless `allowUnauthenticated` is set for loopback-only development), with
 * freshness and replay checks, node allowlisting, TTL enforcement, and
 * request size limits.
 */
export class SwarmTransportServer extends EventEmitter {
  private server: Server | null = null;
  private handlers = new Map<string, TransportHandler>();
  private readonly config: Required<Omit<TransportServerConfig, 'channel'>>;
  private readonly channel: AgentChannel | undefined;
  private readonly seenSignatures = new Map<string, number>();

  /**
   * @throws Error if neither `sharedSecret` nor `channel` is set and `allowUnauthenticated` is not true.
   */
  constructor(config: TransportServerConfig = {}) {
    super();
    const secret = typeof config.sharedSecret === 'string' ? config.sharedSecret : '';
    this.channel = config.channel;
    if (secret.trim() === '' && !this.channel && config.allowUnauthenticated !== true) {
      throw new Error(
        'SwarmTransportServer: sharedSecret or channel is required. Configure per-agent identity (channel) or a shared HMAC secret, or set '
        + 'allowUnauthenticated: true for loopback-only local development.'
      );
    }
    this.config = {
      port: config.port ?? 4000,
      hostname: config.hostname ?? '127.0.0.1',
      sharedSecret: secret.trim() === '' ? '' : secret,
      allowUnauthenticated: config.allowUnauthenticated === true,
      maxClockSkewMs: config.maxClockSkewMs ?? 300_000,
      maxBodyBytes: config.maxBodyBytes ?? 1_048_576,
      allowedNodes: config.allowedNodes ?? [],
      nodeId: config.nodeId ?? `node-${randomBytes(4).toString('hex')}`,
    };
  }

  /** Register a method handler */
  register(method: string, handler: TransportHandler): void {
    this.handlers.set(method, handler);
  }

  /** Register multiple handlers at once */
  registerAll(handlers: Record<string, TransportHandler>): void {
    for (const [method, handler] of Object.entries(handlers)) {
      this.handlers.set(method, handler);
    }
  }

  /**
   * Start the transport server.
   * @throws Error when running without a shared secret on a non-loopback address.
   */
  async start(): Promise<void> {
    if (this.server) return;
    assertAuthenticatedBind('SwarmTransportServer', this.config.hostname, Boolean(this.config.sharedSecret) || Boolean(this.channel), 'Configure a sharedSecret or channel; unauthenticated mode is loopback-only.');

    this.server = createHardenedServer((req, res) => { void this.handleRequest(req, res); });
    await new Promise<void>((resolve) => {
      this.server!.listen(this.config.port, this.config.hostname, () => {
        this.emit('listening', { port: this.config.port, hostname: this.config.hostname });
        resolve();
      });
    });
  }

  /** Stop the transport server */
  async stop(): Promise<void> {
    if (!this.server) return;
    await new Promise<void>((resolve, reject) => {
      this.server!.close((err) => (err ? reject(err) : resolve()));
    });
    this.server = null;
    this.emit('stopped');
  }

  /** Get the node ID */
  get nodeId(): string {
    return this.config.nodeId;
  }

  /** Whether the server is running */
  get isRunning(): boolean {
    return this.server !== null && this.server.listening;
  }

  // -----------------------------------------------------------------------
  // Internal
  // -----------------------------------------------------------------------

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    res.setHeader('Content-Type', 'application/json');

    // Only POST allowed
    if (req.method !== 'POST') {
      this.sendResponse(res, {
        jsonrpc: '2.0', id: '', error: { code: -32600, message: 'Only POST allowed' },
      });
      return;
    }

    // Health endpoint
    if (req.url === '/health') {
      this.sendResponse(res, {
        jsonrpc: '2.0', id: 'health',
        result: { nodeId: this.config.nodeId, methods: Array.from(this.handlers.keys()), uptime: process.uptime() },
      });
      return;
    }

    try {
      let raw: Buffer;
      try {
        raw = await readRequestBody(req, this.config.maxBodyBytes);
      } catch (err) {
        if (err instanceof RequestBodyTooLargeError) {
          if (!res.headersSent) res.writeHead(413, { 'Content-Type': 'application/json', Connection: 'close' }).end(JSON.stringify({ jsonrpc: '2.0', id: '', error: { code: -32600, message: err.message } }));
          return;
        }
        throw err;
      }
      const envelope = parseJsonObject(raw.toString('utf8')) as unknown as TransportEnvelope;

      // Authenticate before any request-controlled branch, so no field of an
      // unauthenticated request can decide whether verification runs.
      if (this.config.sharedSecret) {
        const authError = this.verifySigned(envelope);
        if (authError) {
          this.sendResponse(res, { jsonrpc: '2.0', id: '', error: authError });
          return;
        }
      }

      // Validate envelope
      if (envelope.jsonrpc !== '2.0' || !envelope.method || !envelope.id) {
        this.sendResponse(res, {
          jsonrpc: '2.0', id: envelope?.id ?? '',
          error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' },
        });
        return;
      }

      // Channel mode: the request is a message signed by the calling agent; its sender is authenticated.
      let method = envelope.method;
      let params = envelope.params;
      let source = envelope.meta?.sourceNode;
      let caller: { from: string; encrypted: boolean; kemKeyId?: string } | null = null;
      if (this.channel && envelope.method === PREKEY_METHOD) {
        // Public and self-authenticating (signed by this agent's key); rotates at most once per half-life.
        let prekey: SignedAgentPrekey;
        try {
          prekey = this.channel.currentPrekey();
        } catch {
          this.sendResponse(res, { jsonrpc: '2.0', id: envelope.id, error: { code: -32000, message: 'prekey unavailable' } });
          return;
        }
        this.sendResponse(res, { jsonrpc: '2.0', id: envelope.id, result: { prekey } });
        return;
      }
      if (this.channel) {
        try {
          if (envelope.method !== SEALED_METHOD) throw new AgentMessageError('malformed', 'agent-signed request required');
          const opened = this.channel.open(envelope.meta?.message);
          const inner = opened.payload as { id?: unknown; method?: unknown; params?: unknown } | null;
          if (opened.kind !== 'rpc' || !inner || inner.id !== envelope.id || typeof inner.method !== 'string' || !inner.method
            || (inner.params !== undefined && (inner.params === null || typeof inner.params !== 'object' || Array.isArray(inner.params)))) {
            throw new AgentMessageError('malformed', 'signed request does not match the envelope');
          }
          method = inner.method;
          params = (inner.params ?? {}) as Record<string, unknown>;
          source = opened.from;
          caller = { from: opened.from, encrypted: opened.encrypted, ...(opened.kemKeyId ? { kemKeyId: opened.kemKeyId } : {}) };
        } catch (err) {
          const code = err instanceof AgentMessageError ? err.code : 'malformed';
          this.sendResponse(res, { jsonrpc: '2.0', id: envelope.id, error: { code: -32006, message: `Agent message refused: ${code}` } });
          return;
        }
        // Learn the authenticated caller's prekey so the reply gets forward secrecy; only its own prekey counts.
        const theirs = envelope.meta?.prekey;
        if (theirs && typeof theirs === 'object' && theirs.prekey?.agentId === caller.from) {
          try {
            this.channel.directory.publishPrekey(theirs);
          } catch {
            // An invalid or stale prekey is ignored; the reply falls back to the caller's card key, unless forward secrecy is required.
          }
        }
        // Refused before the handler runs: its reply could not be sent, and the caller would run it again.
        if (this.channel.forwardSecrecyRequired && !this.channel.directory.lookup(caller.from)?.kemKeyId) {
          this.sendResponse(res, { jsonrpc: '2.0', id: envelope.id, error: { code: -32006, message: 'Agent message refused: caller prekey required' } });
          return;
        }
      }

      // Check node allowlist (a listed sourceNode is mandatory once an allowlist exists)
      if (this.config.allowedNodes.length > 0) {
        if (typeof source !== 'string' || !this.config.allowedNodes.includes(source)) {
          this.reply(res, envelope.id, caller, { error: { code: -32001, message: 'Source node not allowed' } });
          return;
        }
      }

      // Check TTL
      if (envelope.meta?.ttlMs && envelope.meta.ttlMs > 0) {
        const age = Date.now() - envelope.meta.timestamp;
        if (age > envelope.meta.ttlMs) {
          this.reply(res, envelope.id, caller, { error: { code: -32004, message: 'Message expired' } });
          return;
        }
      }

      // Find handler
      const handler = this.handlers.get(method);
      if (!handler) {
        this.reply(res, envelope.id, caller, { error: { code: -32601, message: `Method not found: ${method}` } });
        return;
      }

      // Execute
      this.emit('request', { method, id: envelope.id, source, authenticated: caller !== null });
      let result: unknown;
      try {
        result = await handler(params);
      } catch (err) {
        if (!caller) throw err;
        this.reply(res, envelope.id, caller, { error: { code: -32000, message: err instanceof Error ? err.message : 'Handler failed' } });
        return;
      }
      this.reply(res, envelope.id, caller, { result });
    } catch (err) {
      this.sendResponse(res, {
        jsonrpc: '2.0', id: '',
        error: { code: -32700, message: err instanceof Error ? err.message : 'Parse error' },
      });
    }
  }

  /** Send a result or error; in channel mode it is signed (and encrypted if the request was) for the caller. */
  private reply(res: ServerResponse, id: string, caller: { from: string; encrypted: boolean; kemKeyId?: string } | null, outcome: { result?: unknown; error?: { code: number; message: string } }): void {
    if (!caller || !this.channel) {
      this.sendResponse(res, { jsonrpc: '2.0', id, ...outcome });
      return;
    }
    const message = this.channel.seal(caller.from, { id, ...outcome }, { kind: 'rpc-response', encrypt: caller.encrypted });
    // A caller that did not encrypt to our current prekey gets it, so its next call has forward secrecy.
    let prekey: SignedAgentPrekey | undefined;
    if (caller.encrypted) {
      try {
        const mine = this.channel.currentPrekey();
        if (caller.kemKeyId !== mine.prekey.kemKeyId) prekey = mine;
      } catch {
        // No prekey to offer; the caller keeps using the card key.
      }
    }
    this.sendResponse(res, { jsonrpc: '2.0', id, message, ...(prekey ? { prekey } : {}) });
  }

  private sendResponse(res: ServerResponse, response: TransportResponse): void {
    const body = JSON.stringify(response);
    res.writeHead(response.error ? 400 : 200, { 'Content-Length': Buffer.byteLength(body) });
    res.end(body);
  }

  private verifySigned(envelope: TransportEnvelope): TransportResponse['error'] | null {
    const meta = envelope !== null && typeof envelope === 'object' ? envelope.meta : undefined;
    if (!meta || typeof meta.signature !== 'string' || meta.signature === '') {
      return { code: -32003, message: 'Signature required' };
    }
    if (typeof meta.timestamp !== 'number' || typeof meta.ttlMs !== 'number' || typeof meta.sourceNode !== 'string') {
      return { code: -32002, message: 'Invalid signature' };
    }
    const expected = Buffer.from(signTransport(this.config.sharedSecret, envelope, meta), 'hex');
    const provided = /^[0-9a-f]{64}$/i.test(meta.signature) ? Buffer.from(meta.signature, 'hex') : null;
    if (!provided || !timingSafeEqual(provided, expected)) {
      return { code: -32002, message: 'Invalid signature' };
    }

    const now = Date.now();
    if (Math.abs(now - meta.timestamp) > this.config.maxClockSkewMs) {
      return { code: -32004, message: 'Message expired' };
    }
    for (const [sig, expiry] of this.seenSignatures) {
      if (expiry <= now) this.seenSignatures.delete(sig);
    }
    const key = meta.signature.toLowerCase();
    if (this.seenSignatures.has(key)) {
      return { code: -32005, message: 'Replay detected' };
    }
    this.seenSignatures.set(key, meta.timestamp + this.config.maxClockSkewMs);
    return null;
  }
}

// ============================================================================
// CLIENT
// ============================================================================

/**
 * HTTP transport client for distributed swarm orchestration.
 *
 * Proxies method calls to a remote SwarmTransportServer over HTTP POST.
 * Supports HMAC authentication, correlation IDs, and TTL.
 */
export class SwarmTransportClient extends EventEmitter {
  private readonly config: Required<Omit<TransportClientConfig, 'channel' | 'serverId' | 'encrypt'>>;
  private readonly channel: AgentChannel | undefined;
  private readonly serverId: string | undefined;
  private readonly encrypt: boolean;
  /** Earliest time to ask the server for its prekey again (after a failed or unsupported request) */
  private prekeyRetryAt = 0;
  /** The request for the server's prekey that is under way, if any */
  private prekeyFetch: Promise<string | null> | null = null;
  /** Our prekey id the server has replied with, so it no longer needs sending */
  private ownPrekeyAcked: string | null = null;

  constructor(config: TransportClientConfig) {
    super();
    this.config = {
      url: config.url.replace(/\/$/, ''),
      sharedSecret: config.sharedSecret ?? '',
      nodeId: config.nodeId ?? config.channel?.agentId ?? `client-${randomBytes(4).toString('hex')}`,
      timeoutMs: config.timeoutMs ?? 30_000,
      ttlMs: config.ttlMs ?? 60_000,
    };
    this.channel = config.channel;
    this.serverId = config.serverId;
    if (this.channel && (typeof this.serverId !== 'string' || this.serverId === '')) throw new TypeError('SwarmTransportClient: serverId is required with channel');
    if (config.encrypt === true && !this.channel) throw new TypeError('SwarmTransportClient: encrypt needs a channel');
    this.encrypt = this.channel !== undefined && config.encrypt !== false;
  }

  /**
   * Call a remote method.
   * @returns The result from the remote handler.
   * @throws If the remote returns an error or the request times out.
   */
  async call(method: string, params: Record<string, unknown> = {}): Promise<unknown> {
    const id = randomBytes(8).toString('hex');
    const correlationId = randomBytes(8).toString('hex');
    const timestamp = Date.now();

    const meta: TransportMeta = {
      correlationId,
      sourceNode: this.config.nodeId,
      timestamp,
      ttlMs: this.config.ttlMs,
    };

    // Channel mode: the real method and params travel inside a message signed by this agent.
    let outerMethod = method;
    let outerParams: Record<string, unknown> = params;
    let usedServerPrekey = false;
    if (this.channel) {
      const channel = this.channel;
      const serverId = this.serverId as string;
      const encrypt = this.encrypt || channel.encryptionRequired;
      if (encrypt) {
        if (!channel.directory.lookup(serverId)?.kemKeyId && (this.prekeyFetch || Date.now() >= this.prekeyRetryAt)) {
          // Calls that start together share one request.
          this.prekeyFetch ??= this.fetchServerPrekey().finally(() => { this.prekeyFetch = null; });
          const problem = await this.prekeyFetch;
          // Without a prekey nothing can be sent here, so say why instead of failing later.
          if (channel.forwardSecrecyRequired && !channel.directory.lookup(serverId)?.kemKeyId) {
            this.prekeyRetryAt = 0;
            throw new Error(`no prekey from ${serverId}, and forward secrecy is required: ${problem ?? 'the server offered none'}`);
          }
        }
        usedServerPrekey = channel.directory.lookup(serverId)?.kemKeyId !== undefined;
        const mine = channel.currentPrekey();
        if (this.ownPrekeyAcked !== mine.prekey.kemKeyId) meta.prekey = mine;
      }
      meta.sourceNode = channel.agentId;
      meta.message = channel.seal(serverId, { id, method, params }, { kind: 'rpc', encrypt, ...(this.config.ttlMs > 0 ? { ttlMs: this.config.ttlMs } : {}) });
      outerMethod = SEALED_METHOD;
      outerParams = {};
    }

    const data = await this.post(id, outerMethod, outerParams, meta);

    if (this.channel) {
      // Only a response signed by the expected server counts; an unsigned error's text and code are not trusted.
      if (!data.message) {
        // Whatever went wrong, the server may not hold our prekey: send it again next time.
        this.ownPrekeyAcked = null;
        // It may also have restarted and lost the prekey we used: forget that one and ask again.
        if (usedServerPrekey && data.error?.code === -32006) {
          this.channel.directory.dropPrekey(this.serverId as string);
          this.prekeyRetryAt = 0;
        }
        const err = new Error('unsigned response from server');
        (err as unknown as Record<string, unknown>)['code'] = -32006;
        (err as unknown as Record<string, unknown>)['unverifiedError'] = data.error;
        throw err;
      }
      const opened = this.channel.open(data.message);
      const inner = opened.payload as { id?: unknown; result?: unknown; error?: { code?: number; message?: string } } | null;
      if (opened.from !== this.serverId || opened.kind !== 'rpc-response' || !inner || inner.id !== id) throw new AgentMessageError('malformed', 'response is not from the expected server for this request');
      if (opened.kemKeyId) this.ownPrekeyAcked = opened.kemKeyId;
      this.learnServerPrekey(data.prekey);
      if (inner.error) {
        const err = new Error(String(inner.error.message ?? 'remote error'));
        (err as unknown as Record<string, unknown>)['code'] = inner.error.code;
        throw err;
      }
      this.emit('response', { method, id, correlationId, durationMs: Date.now() - timestamp, authenticated: true });
      return inner.result;
    }

    if (data.error) {
      const err = new Error(data.error.message);
      (err as unknown as Record<string, unknown>)['code'] = data.error.code;
      throw err;
    }

    this.emit('response', { method, id, correlationId, durationMs: Date.now() - timestamp });
    return data.result;
  }

  /** Sign (HMAC, when configured) and POST one envelope; returns the parsed response. */
  private async post(id: string, method: string, params: Record<string, unknown>, meta: TransportMeta): Promise<TransportResponse> {
    if (this.config.sharedSecret) {
      meta.signature = signTransport(this.config.sharedSecret, { id, method, params }, meta);
    }
    const envelope: TransportEnvelope = { jsonrpc: '2.0', id, method, params, meta };
    const body = JSON.stringify(envelope);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.config.timeoutMs);
    try {
      const response = await fetch(this.config.url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(body)) },
        body,
        signal: controller.signal,
      });
      return await response.json() as TransportResponse;
    } finally {
      clearTimeout(timer);
    }
  }

  /** Ask the server for its prekey; servers without prekeys (e.g. 7.3) are asked again after a minute. */
  private async fetchServerPrekey(): Promise<string | null> {
    this.prekeyRetryAt = Date.now() + PREKEY_RETRY_MS;
    try {
      const meta: TransportMeta = { correlationId: randomBytes(8).toString('hex'), sourceNode: this.channel?.agentId ?? this.config.nodeId, timestamp: Date.now(), ttlMs: this.config.ttlMs };
      const data = await this.post(randomBytes(8).toString('hex'), PREKEY_METHOD, {}, meta);
      this.learnServerPrekey((data.result as { prekey?: SignedAgentPrekey } | undefined)?.prekey);
      return null;
    } catch (err) {
      // Unreachable or no prekey support: the call goes to the server's card key instead, unless forward secrecy is required.
      return err instanceof Error ? err.message : 'request failed';
    }
  }

  /** Store a prekey only if it is the server agent's own, signed by its card key (checked by the directory). */
  private learnServerPrekey(prekey: SignedAgentPrekey | undefined): void {
    if (!this.channel || !prekey || typeof prekey !== 'object' || prekey.prekey?.agentId !== this.serverId) return;
    try {
      this.channel.directory.publishPrekey(prekey);
    } catch {
      // Invalid, expired, or unverifiable prekeys are ignored.
    }
  }

  /** Get the node ID */
  get nodeId(): string {
    return this.config.nodeId;
  }

  /** Convenience: delegate a task to a remote orchestrator */
  async delegateTask(agentId: string, payload: Record<string, unknown>): Promise<unknown> {
    return this.call('delegateTask', { agentId, payload });
  }

  /** Convenience: read from remote blackboard */
  async blackboardRead(key: string): Promise<unknown> {
    return this.call('blackboard_read', { key });
  }

  /** Convenience: write to remote blackboard */
  async blackboardWrite(key: string, value: unknown, proposer?: string): Promise<unknown> {
    return this.call('blackboard_write', { key, value, proposer });
  }

  /** Convenience: query remote budget status */
  async budgetStatus(): Promise<unknown> {
    return this.call('budget_status', {});
  }
}
