/**
 * ApprovalInbox — Web-accessible human-in-the-loop approval system
 *
 * Provides an HTTP API and SSE streaming for managing approval requests
 * from AI agents. Designed to work as an ApprovalCallback for ApprovalGate
 * while also exposing a REST-like HTTP interface.
 *
 * Features:
 *   - Queues approval requests with unique IDs and optional timeouts
 *   - REST API: list, get, approve, deny, stats
 *   - SSE stream for real-time notifications
 *   - Auto-expiry for stale requests
 *   - Standalone HTTP server or mountable handler
 *
 * @module ApprovalInbox
 * @version 1.0.0
 */

import { EventEmitter } from 'events';
import { IncomingMessage, ServerResponse, Server } from 'http';
import { randomBytes } from 'crypto';
import { withoutPreview } from './approval-content';
import type { ApprovalRequest, ApprovalDecision, ApprovalCallback } from './agent-runtime';
import { assertAuthenticatedBind, bearerToken, createHardenedServer, matchesSecret, parseJsonObject, parseRequestTarget, readRequestBody, RequestBodyTooLargeError, secretDigest } from './server-guards';

// ============================================================================
// TYPES
// ============================================================================

/** Reason of a request whose action was stopped before anybody decided */
const WITHDRAWN = 'Withdrawn: the action was stopped';

/** Status of an approval entry */
export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'expired';

/** A queued approval entry */
export interface ApprovalEntry {
  /** Unique identifier for this approval */
  id: string;
  /** The original approval request */
  request: ApprovalRequest;
  /** Current status */
  status: ApprovalStatus;
  /** Decision if resolved */
  decision?: ApprovalDecision;
  /** When the request was created */
  createdAt: number;
  /** When the request was resolved */
  resolvedAt?: number;
  /** Timeout for this specific request (ms) */
  timeoutMs: number;
}

/** Options for the ApprovalInbox */
export interface ApprovalInboxOptions {
  /**
   * Bearer token required for every HTTP route (GET list/stats/sse/:id and
   * POST approve/deny). Required to serve HTTP unless `allowUnauthenticated`
   * is set — without it any process that can reach the server could read
   * queued action details and approve/deny agent actions (GHSA-mxjx-28vx-xjjj,
   * GHSA-m4jg-6w3q-gm86). Clients must send: `Authorization: Bearer <secret>`.
   * In-process use (`callback()`, `approve()`, `deny()`) never needs it.
   */
  secret?: string;
  /**
   * Explicitly serve the HTTP API without authentication (local development
   * only). Ignored when `secret` is set. `startServer()` then refuses any
   * non-loopback bind. Default: false.
   */
  allowUnauthenticated?: boolean;
  /** Default timeout for approval requests in ms (default: 300000 = 5 min) */
  defaultTimeoutMs?: number;
  /** Maximum number of pending approvals (default: 100) */
  maxPending?: number;
  /** Maximum history entries to keep (default: 1000) */
  maxHistory?: number;
  /** URL path prefix for HTTP handler (default: '/approvals') */
  pathPrefix?: string;
  /**
   * Allowed CORS origins for cross-origin browser requests. If omitted,
   * no `Access-Control-Allow-Origin` header is sent at all — the safe
   * default, since without it browsers enforce same-origin and no cross-
   * site page can read responses. Pass an explicit list of exact origin
   * strings (e.g. `['https://example.com']`) to opt in to cross-origin
   * access from those origins only. The wildcard `*` is never emitted
   * (GHSA-m4jg-6w3q-gm86).
   */
  allowedOrigins?: string[];
}

/** SSE event types */
export type InboxEventType = 'new' | 'approved' | 'denied' | 'expired';

/** SSE event payload */
export interface InboxEvent {
  type: InboxEventType;
  entry: ApprovalEntry;
}

/** Stats snapshot */
export interface InboxStats {
  pending: number;
  approved: number;
  denied: number;
  expired: number;
  total: number;
}

// ============================================================================
// APPROVAL INBOX
// ============================================================================

/**
 * Web-accessible approval inbox for human-in-the-loop agent workflows.
 *
 * Use `inbox.callback()` to get an ApprovalCallback for ApprovalGate,
 * and `inbox.httpHandler()` to mount the HTTP API on a server.
 *
 * @example
 * ```ts
 * const inbox = new ApprovalInbox({ secret: process.env.INBOX_SECRET });
 * const gate = new ApprovalGate(inbox.callback());
 * const server = inbox.startServer(3002);
 * ```
 */
export class ApprovalInbox extends EventEmitter {
  private readonly pending = new Map<string, {
    entry: ApprovalEntry;
    resolve: (decision: ApprovalDecision) => void;
    timer: ReturnType<typeof setTimeout> | null;
  }>();
  private readonly history: ApprovalEntry[] = [];
  private readonly sseClients = new Set<ServerResponse>();

  private readonly defaultTimeoutMs: number;
  private readonly maxPending: number;
  private readonly maxHistory: number;
  private readonly pathPrefix: string;
  private readonly secret: string | null;
  private readonly secretDigest: Buffer | null;
  private readonly allowUnauthenticated: boolean;
  private readonly allowedOrigins: string[] | null;

  // Counters for stats (history may be truncated)
  private approvedCount = 0;
  private deniedCount = 0;
  private expiredCount = 0;

  constructor(options: ApprovalInboxOptions = {}) {
    super();
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 300_000;
    this.maxPending = options.maxPending ?? 100;
    this.maxHistory = options.maxHistory ?? 1000;
    this.pathPrefix = (options.pathPrefix ?? '/approvals').replace(/\/$/, '');
    this.secret = typeof options.secret === 'string' && options.secret.trim() !== '' ? options.secret : null;
    this.secretDigest = this.secret === null ? null : secretDigest(this.secret);
    this.allowUnauthenticated = options.allowUnauthenticated === true;
    this.allowedOrigins = options.allowedOrigins && options.allowedOrigins.length > 0
      ? options.allowedOrigins
      : null;
  }

  // --------------------------------------------------------------------------
  // CORE API
  // --------------------------------------------------------------------------

  /**
   * Returns an ApprovalCallback suitable for ApprovalGate.
   * Each call enqueues a pending approval and waits for resolution.
   */
  callback(): ApprovalCallback {
    return (request: ApprovalRequest, signal?: AbortSignal): Promise<ApprovalDecision> => {
      return this.enqueue(request, undefined, signal);
    };
  }

  /**
   * Enqueue an approval request. Returns a promise that resolves when
   * the request is approved, denied, or expires. It is denied when `signal`
   * is aborted, because the action was stopped.
   */
  enqueue(request: ApprovalRequest, timeoutMs?: number, signal?: AbortSignal): Promise<ApprovalDecision> {
    if (signal?.aborted) return Promise.resolve({ approved: false, reason: WITHDRAWN });
    if (this.pending.size >= this.maxPending) {
      return Promise.resolve({ approved: false, reason: 'Approval queue is full' });
    }

    const id = randomBytes(8).toString('hex');
    const timeout = timeoutMs ?? this.defaultTimeoutMs;

    const entry: ApprovalEntry = {
      id,
      request,
      status: 'pending',
      createdAt: Date.now(),
      timeoutMs: timeout,
    };

    return new Promise<ApprovalDecision>((settle) => {
      const withdraw = (): void => { this.deny(id, undefined, WITHDRAWN); };
      signal?.addEventListener('abort', withdraw, { once: true });
      const resolve = (decision: ApprovalDecision): void => {
        signal?.removeEventListener('abort', withdraw);
        settle(decision);
      };
      const timer = timeout > 0
        ? setTimeout(() => this.expire(id), timeout)
        : null;

      this.pending.set(id, { entry, resolve, timer });
      this.broadcastSSE({ type: 'new', entry });
      this.emit('new', entry);
    });
  }

  /**
   * Approve a pending request.
   * @returns The resolved entry, or undefined if not found/already resolved.
   */
  approve(id: string, approvedBy: string, reason?: string): ApprovalEntry | undefined {
    const record = this.pending.get(id);
    if (!record) return undefined;

    const decision: ApprovalDecision = {
      approved: true,
      approvedBy,
      reason,
    };

    return this.resolve(id, 'approved', decision);
  }

  /**
   * Deny a pending request.
   * @returns The resolved entry, or undefined if not found/already resolved.
   */
  deny(id: string, deniedBy?: string, reason?: string): ApprovalEntry | undefined {
    const record = this.pending.get(id);
    if (!record) return undefined;

    const decision: ApprovalDecision = {
      approved: false,
      approvedBy: deniedBy,
      reason,
    };

    return this.resolve(id, 'denied', decision);
  }

  /** Get a single entry by ID (pending or historical) */
  get(id: string): ApprovalEntry | undefined {
    const record = this.pending.get(id);
    if (record) return { ...record.entry };
    return this.history.find((e) => e.id === id);
  }

  /** List entries by status (default: 'pending') */
  list(status: ApprovalStatus | 'all' = 'pending'): ApprovalEntry[] {
    if (status === 'pending' || status === 'all') {
      const pendingEntries = Array.from(this.pending.values()).map((r) => ({ ...r.entry }));
      if (status === 'pending') return pendingEntries;
      return [...pendingEntries, ...this.history];
    }
    return this.history.filter((e) => e.status === status);
  }

  /** Get aggregate stats */
  stats(): InboxStats {
    return {
      pending: this.pending.size,
      approved: this.approvedCount,
      denied: this.deniedCount,
      expired: this.expiredCount,
      total: this.approvedCount + this.deniedCount + this.expiredCount + this.pending.size,
    };
  }

  /** Number of pending approvals */
  get pendingCount(): number {
    return this.pending.size;
  }

  // --------------------------------------------------------------------------
  // HTTP HANDLER
  // --------------------------------------------------------------------------

  /**
   * Returns an HTTP request handler for the approval inbox API.
   *
   * Routes (relative to pathPrefix):
   *   GET  /           — List approvals (?status=pending|approved|denied|expired|all)
   *   GET  /stats      — Aggregate stats
   *   GET  /sse        — SSE event stream
   *   GET  /:id        — Get single entry
   *   POST /:id/approve — Approve (body: { approvedBy, reason? })
   *   POST /:id/deny    — Deny (body: { deniedBy?, reason? })
   *
   * @throws Error if no `secret` is configured and `allowUnauthenticated` is not set.
   */
  httpHandler(): (req: IncomingMessage, res: ServerResponse) => void {
    if (this.secret === null && !this.allowUnauthenticated) {
      throw new Error(
        'ApprovalInbox: options.secret is required to serve the HTTP API. Pass a non-empty Bearer '
        + 'secret, or set allowUnauthenticated: true for loopback-only local development.'
      );
    }
    return (req: IncomingMessage, res: ServerResponse) => {
      // Shared parser: never throws, never lets the target or Host header choose a host.
      const target = parseRequestTarget(req.url);
      if (!target) {
        this.sendJson(res, 400, { error: 'Bad request' });
        return;
      }
      const path = target.path;

      // CORS headers — only emitted when the request's Origin is on the
      // configured allowlist. No allowlist configured => no CORS header at
      // all (same-origin only). Never emits a wildcard (GHSA-m4jg-6w3q-gm86).
      const corsOrigin = this.resolveCorsOrigin(req);
      if (corsOrigin) {
        res.setHeader('Access-Control-Allow-Origin', corsOrigin);
        res.setHeader('Vary', 'Origin');
      }
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

      if (req.method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }

      // Strip prefix
      if (!path.startsWith(this.pathPrefix)) {
        this.sendJson(res, 404, { error: 'Not found' });
        return;
      }
      const subPath = path.slice(this.pathPrefix.length) || '/';

      this.routeRequest(req, res, subPath, target.query, corsOrigin);
    };
  }

  /**
   * Resolves the Access-Control-Allow-Origin value for this request.
   * Returns null (no header) unless `allowedOrigins` is configured and the
   * request's Origin header exactly matches an entry — the matched origin
   * is echoed back, never `*` (GHSA-m4jg-6w3q-gm86).
   */
  private resolveCorsOrigin(req: IncomingMessage): string | null {
    if (!this.allowedOrigins) return null;
    const origin = req.headers.origin;
    if (typeof origin !== 'string') return null;
    return this.allowedOrigins.includes(origin) ? origin : null;
  }

  /**
   * Create a standalone HTTP server for the inbox.
   * @returns The HTTP server instance (already listening).
   * @throws Error without a secret (unless `allowUnauthenticated`), or when an
   *   unauthenticated inbox is asked to bind a non-loopback address.
   */
  startServer(port: number, hostname = '127.0.0.1'): Server {
    const handler = this.httpHandler();
    assertAuthenticatedBind('ApprovalInbox', hostname, this.secret !== null, 'Unauthenticated mode is loopback-only; configure options.secret to expose the inbox.');
    const server = createHardenedServer(handler);
    server.listen(port, hostname);
    return server;
  }

  // --------------------------------------------------------------------------
  // SSE
  // --------------------------------------------------------------------------

  /** Broadcast an event to all connected SSE clients */
  private broadcastSSE(event: InboxEvent): void {
    const data = JSON.stringify(event);
    const message = `event: ${event.type}\ndata: ${data}\n\n`;
    for (const client of this.sseClients) {
      try {
        client.write(message);
      } catch {
        this.sseClients.delete(client);
      }
    }
  }

  /** Register an SSE client */
  private addSSEClient(res: ServerResponse, corsOrigin: string | null): void {
    const headers: Record<string, string> = {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    };
    if (corsOrigin) headers['Access-Control-Allow-Origin'] = corsOrigin;
    res.writeHead(200, headers);
    res.write(`event: connected\ndata: ${JSON.stringify({ pending: this.pending.size })}\n\n`);
    this.sseClients.add(res);

    const onClose = (): void => {
      this.sseClients.delete(res);
    };
    res.on('close', onClose);
    res.on('error', onClose);
  }

  // --------------------------------------------------------------------------
  // INTERNAL
  // --------------------------------------------------------------------------

  private resolve(id: string, status: 'approved' | 'denied' | 'expired', decision: ApprovalDecision): ApprovalEntry {
    const record = this.pending.get(id)!;
    if (record.timer) clearTimeout(record.timer);

    record.entry.status = status;
    record.entry.decision = decision;
    record.entry.resolvedAt = Date.now();

    // The preview is for the decision only.
    record.entry.request = withoutPreview(record.entry.request);

    this.pending.delete(id);
    this.addToHistory(record.entry);

    if (status === 'approved') this.approvedCount++;
    else if (status === 'denied') this.deniedCount++;
    else this.expiredCount++;

    const eventType = status as InboxEventType;
    this.broadcastSSE({ type: eventType, entry: record.entry });
    this.emit(status, record.entry);
    record.resolve(decision);

    return { ...record.entry };
  }

  private expire(id: string): void {
    const record = this.pending.get(id);
    if (!record) return;

    const decision: ApprovalDecision = {
      approved: false,
      reason: `Approval request expired after ${record.entry.timeoutMs}ms`,
    };

    this.resolve(id, 'expired', decision);
  }

  private addToHistory(entry: ApprovalEntry): void {
    this.history.push(entry);
    if (this.history.length > this.maxHistory) {
      this.history.splice(0, this.history.length - this.maxHistory);
    }
  }

  private routeRequest(req: IncomingMessage, res: ServerResponse, subPath: string, query: URLSearchParams, corsOrigin: string | null): void {
    // Every route is gated (GHSA-m4jg-6w3q-gm86). A missing secret only gets
    // here under explicit allowUnauthenticated (loopback-only).
    if (!this.checkAuth(req, res)) return;

    // GET / — list
    if (subPath === '/' && req.method === 'GET') {
      const status = (query.get('status') ?? 'pending') as ApprovalStatus | 'all';
      this.sendJson(res, 200, this.list(status));
      return;
    }

    // GET /stats
    if (subPath === '/stats' && req.method === 'GET') {
      this.sendJson(res, 200, this.stats());
      return;
    }

    // GET /sse
    if (subPath === '/sse' && req.method === 'GET') {
      this.addSSEClient(res, corsOrigin);
      return;
    }

    // POST /:id/approve
    const approveMatch = subPath.match(/^\/([a-f0-9]+)\/approve$/);
    if (approveMatch && req.method === 'POST') {
      this.readBody(req).then((body) => {
        const approvedBy = typeof body.approvedBy === 'string' ? body.approvedBy : 'anonymous';
        const reason = typeof body.reason === 'string' ? body.reason : undefined;
        const entry = this.approve(approveMatch[1], approvedBy, reason);
        if (!entry) {
          this.sendJson(res, 404, { error: 'Approval not found or already resolved' });
        } else {
          this.sendJson(res, 200, entry);
        }
      }).catch((err: unknown) => this.bodyError(res, err));
      return;
    }

    // POST /:id/deny
    const denyMatch = subPath.match(/^\/([a-f0-9]+)\/deny$/);
    if (denyMatch && req.method === 'POST') {
      this.readBody(req).then((body) => {
        const deniedBy = typeof body.deniedBy === 'string' ? body.deniedBy : undefined;
        const reason = typeof body.reason === 'string' ? body.reason : undefined;
        const entry = this.deny(denyMatch[1], deniedBy, reason);
        if (!entry) {
          this.sendJson(res, 404, { error: 'Approval not found or already resolved' });
        } else {
          this.sendJson(res, 200, entry);
        }
      }).catch((err: unknown) => this.bodyError(res, err));
      return;
    }

    // GET /:id
    const idMatch = subPath.match(/^\/([a-f0-9]+)$/);
    if (idMatch && req.method === 'GET') {
      const entry = this.get(idMatch[1]);
      if (!entry) {
        this.sendJson(res, 404, { error: 'Approval not found' });
      } else {
        this.sendJson(res, 200, entry);
      }
      return;
    }

    this.sendJson(res, 404, { error: 'Not found' });
  }

  /**
   * Validates the Authorization: Bearer <secret> header. Gates every route
   * (GET list/stats/sse/:id and POST approve/deny) when a secret is
   * configured — closing the read-route disclosure gap from
   * GHSA-m4jg-6w3q-gm86, an incomplete fix for GHSA-mxjx-28vx-xjjj that
   * only gated the two POST routes.
   * Returns true if the request is authorized (or no secret is configured).
   * Sends a 401/403 response and returns false if authorization fails.
   * Uses constant-time comparison to prevent timing attacks (GHSA-mxjx-28vx-xjjj).
   */
  private checkAuth(req: IncomingMessage, res: ServerResponse): boolean {
    if (this.secretDigest === null) return true; // only reachable under explicit allowUnauthenticated
    const token = bearerToken(req);
    if (token === null) {
      this.sendJson(res, 401, { error: 'Authorization: Bearer <token> required' });
      return false;
    }
    if (!matchesSecret(token, this.secretDigest)) {
      this.sendJson(res, 403, { error: 'Forbidden' });
      return false;
    }
    return true;
  }

  private sendJson(res: ServerResponse, status: number, data: unknown): void {
    const body = JSON.stringify(data);
    res.writeHead(status, {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(body),
    });
    res.end(body);
  }

  private async readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
    return parseJsonObject((await readRequestBody(req, 16_384)).toString('utf8'), { allowEmpty: true });
  }

  /** 413 for an oversized body (closing the connection), 400 for anything else. */
  private bodyError(res: ServerResponse, err: unknown): void {
    if (res.headersSent) return;
    if (err instanceof RequestBodyTooLargeError) {
      res.writeHead(413, { 'Content-Type': 'application/json', Connection: 'close' }).end(JSON.stringify({ error: err.message }));
      return;
    }
    this.sendJson(res, 400, { error: 'Invalid request body' });
  }
}
