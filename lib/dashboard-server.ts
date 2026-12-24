/**
 * Dashboard Server — Serves the live agent topology dashboard
 *
 * A zero-dependency HTTP + WebSocket server that streams topology events
 * to a browser-based visualization. Uses only Node.js built-in modules.
 *
 * @module DashboardServer
 * @version 1.0.0
 */

import { IncomingMessage, ServerResponse } from 'http';
import { EventEmitter } from 'events';
import { readFileSync } from 'fs';
import { join } from 'path';
import type { Socket } from 'net';
import type { TopologyTracker, TopologyEvent, TopologySnapshot, TopologyDelta } from './topology';
import { isAllowedHostHeader, isAllowedOriginHeader, type HostGuardConfig } from './http-guards';
import { createHardenedServer, DashboardAuth, parseRequestTarget, WsFrameReader, WsMessageRate, WsProtocolError, encodeWsClose, encodeWsFrame, websocketAcceptKey } from './server-guards';

// ============================================================================
// TYPES
// ============================================================================

/** Options for creating a DashboardServer */
export interface DashboardServerOptions {
  /** TCP port to listen on (default: 4820) */
  port?: number;
  /** Hostname to bind to (default: '127.0.0.1') */
  host?: string;
  /** Whether to open the browser automatically (default: true) */
  open?: boolean;
  /**
   * Accepted `Host` header values (e.g. `'dashboard.internal:4820'`), in
   * addition to loopback names on the server's port. On a loopback bind the
   * loopback names are always enforced, blocking DNS-rebinding reads; on a
   * non-loopback bind the Host header is only enforced when this is set
   * (GHSA-hr6v-mfxm-4438).
   */
  allowedHosts?: string[];
  /**
   * Extra exact `Origin` values allowed to open the WebSocket. The dashboard's
   * own origin is always allowed; any other browser origin is rejected so a
   * third-party page cannot hijack the stream (GHSA-hr6v-mfxm-4438).
   */
  allowedOrigins?: string[];
  /**
   * Sign-in secret (16+ characters). Required to bind a non-loopback address
   * (GHSA-wxq3-qcg9-f8w2). With it, pages, API calls, and the WebSocket need
   * `Authorization: Bearer <secret>` or a session from `/login` (secret in
   * the form, or a single-use link from {@link DashboardServer.createLoginUrl}).
   */
  secret?: string;
  /** Add `Secure` to the session cookie (when served over HTTPS behind a proxy) */
  secureCookie?: boolean;
  /** Most concurrent WebSocket clients (default 64) */
  maxClients?: number;
}

/** Connected WebSocket client */
interface WSClient {
  id: string;
  send: (data: string) => void;
  ping: () => void;
  close: () => void;
  alive: boolean;
  /** Last sequence number this client received (for delta protocol) */
  lastSeq: number;
}

// ============================================================================
// DASHBOARD HTML (inline single-page app)
// ============================================================================

function getDashboardHTML(wsPort: number): string {
  // HTML loaded from the separate dashboard.html asset (Phase 1.2 extraction)
  const htmlPath = join(__dirname, 'dashboard.html');
  const html = readFileSync(htmlPath, 'utf-8');
  return html.replace('__WS_PORT__', String(wsPort));
}

// ============================================================================
// DASHBOARD SERVER
// ============================================================================

/**
 * HTTP + WebSocket server for the live agent topology dashboard.
 *
 * Usage:
 * ```typescript
 * const topo = new TopologyTracker();
 * const dashboard = new DashboardServer(topo, { port: 4820 });
 * await dashboard.start();
 * // Dashboard available at http://127.0.0.1:4820
 * ```
 */
export class DashboardServer extends EventEmitter {
  private readonly tracker: TopologyTracker;
  private port: number;
  private readonly host: string;
  private readonly allowedHosts: string[];
  private readonly allowedOrigins: string[];
  private server: ReturnType<typeof createHardenedServer> | null = null;
  private clients: Map<string, WSClient> = new Map();
  private pingInterval: ReturnType<typeof setInterval> | null = null;
  private eventHandler: ((event: TopologyEvent) => void) | null = null;
  private clientCounter = 0;
  private deltaPending = false;
  private readonly auth: DashboardAuth;
  private readonly maxClients: number;

  constructor(tracker: TopologyTracker, options?: DashboardServerOptions) {
    super();
    this.tracker = tracker;
    this.port = options?.port ?? 4820;
    this.host = options?.host ?? '127.0.0.1';
    this.allowedHosts = (options?.allowedHosts ?? []).map(h => h.toLowerCase());
    this.allowedOrigins = options?.allowedOrigins ?? [];
    this.auth = new DashboardAuth({ secret: options?.secret, secureCookie: options?.secureCookie, serverName: 'Network-AI dashboard' });
    this.maxClients = options?.maxClients ?? 64;
    if (!Number.isInteger(this.maxClients) || this.maxClients < 1 || this.maxClients > 10_000) throw new TypeError('DashboardServer: maxClients must be 1–10,000');
  }

  /**
   * Start the dashboard server.
   * @throws Error when binding a non-loopback address without a secret.
   */
  async start(): Promise<void> {
    this.auth.assertBindAllowed(this.host);
    return new Promise((resolve, reject) => {
      const server = createHardenedServer((req, res) => this.handleHTTP(req, res));

      server.on('upgrade', (req, socket) => {
        this.handleUpgrade(req, socket as Socket);
      });

      server.on('error', (err) => {
        this.emit('error', err);
        reject(err);
      });

      server.listen(this.port, this.host, () => {
        this.server = server;
        const address = server.address();
        if (address && typeof address === 'object') this.port = address.port;
        this.auth.bindPort(this.port);

        // Subscribe to topology events and broadcast deltas
        this.eventHandler = (_event: TopologyEvent) => {
          this.broadcastDelta();
        };
        this.tracker.on('event', this.eventHandler);

        // Ping clients every 30s
        this.pingInterval = setInterval(() => this.pingClients(), 30000);

        this.emit('listening', { port: this.port, host: this.host });
        resolve();
      });
    });
  }

  /**
   * Stop the dashboard server.
   */
  async stop(): Promise<void> {
    if (this.pingInterval) {
      clearInterval(this.pingInterval);
      this.pingInterval = null;
    }

    if (this.eventHandler) {
      this.tracker.off('event', this.eventHandler);
      this.eventHandler = null;
    }

    // Close all WebSocket clients
    for (const client of this.clients.values()) {
      client.close();
    }
    this.clients.clear();

    return new Promise((resolve) => {
      if (!this.server) {
        resolve();
        return;
      }
      this.server.close(() => {
        this.server = null;
        resolve();
      });
    });
  }

  /**
   * Number of connected WebSocket clients.
   */
  clientCount(): number {
    return this.clients.size;
  }

  /**
   * The URL the dashboard is serving on.
   */
  get url(): string {
    return `http://${this.host}:${this.port}`;
  }

  /**
   * Single-use sign-in link for a browser (default lifetime 5 minutes). Open
   * it once to receive a session cookie; the secret never appears in a URL.
   * @throws Error when no secret is configured.
   */
  createLoginUrl(ttlMs?: number): string {
    return `${this.url}/login?token=${this.auth.createLoginToken(ttlMs)}`;
  }

  /**
   * Sign out every browser: ends all sessions, closes their WebSockets, and
   * voids unused sign-in links. Clients that send the secret are not affected.
   */
  signOutAll(): void {
    this.auth.endAllSessions();
  }

  // --------------------------------------------------------------------------
  // REQUEST VALIDATION (GHSA-hr6v-mfxm-4438)
  // --------------------------------------------------------------------------

  private guardConfig(): HostGuardConfig {
    return { bindHost: this.host, port: this.port, allowedHosts: this.allowedHosts, allowedOrigins: this.allowedOrigins };
  }

  private isAllowedHost(req: IncomingMessage): boolean {
    return isAllowedHostHeader(req, this.guardConfig());
  }

  private isAllowedOrigin(req: IncomingMessage): boolean {
    return isAllowedOriginHeader(req, this.guardConfig());
  }

  // --------------------------------------------------------------------------
  // HTTP HANDLER
  // --------------------------------------------------------------------------

  private handleHTTP(req: IncomingMessage, res: ServerResponse): void {
    const parsed = parseRequestTarget(req.url);
    if (!parsed) {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('Bad Request');
      return;
    }
    const url = parsed.path;

    if (!this.isAllowedHost(req)) {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end('Forbidden: unrecognized Host header');
      return;
    }

    if (this.auth.handleLogin(req, res, url, parsed.query)) return;
    if (!this.auth.isAuthorized(req)) {
      this.auth.reject(req, res, url);
      return;
    }

    if (url === '/' || url === '/index.html') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-cache',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end(getDashboardHTML(this.port));
      return;
    }

    if (url === '/api/snapshot') {
      const snapshot = this.tracker.snapshot();
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-cache',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end(JSON.stringify(snapshot));
      return;
    }

    if (url === '/api/health') {
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end(JSON.stringify({
        status: 'ok',
        clients: this.clients.size,
        nodes: this.tracker.nodeCount(),
        edges: this.tracker.edgeCount(),
      }));
      return;
    }

    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found');
  }

  // --------------------------------------------------------------------------
  // WEBSOCKET UPGRADE
  // --------------------------------------------------------------------------

  private handleUpgrade(req: IncomingMessage, socket: Socket): void {
    const key = req.headers['sec-websocket-key'];
    if (!key) {
      socket.destroy();
      return;
    }

    if (!this.isAllowedHost(req) || !this.isAllowedOrigin(req)) {
      socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      return;
    }
    if (!this.auth.isAuthorized(req)) {
      socket.end('HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm="network-ai"\r\nConnection: close\r\n\r\n');
      return;
    }
    if (this.clients.size >= this.maxClients) {
      socket.end('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n');
      return;
    }

    const acceptKey = websocketAcceptKey(key);
    const headers = [
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${acceptKey}`,
      '',
      '',
    ].join('\r\n');

    socket.write(headers);

    const clientId = `ws-${++this.clientCounter}`;
    const client: WSClient = {
      id: clientId,
      send: (data: string) => {
        try {
          socket.write(encodeWsFrame(data));
        } catch {
          // Client disconnected
        }
      },
      ping: () => {
        try { socket.write(encodeWsFrame(Buffer.alloc(0), 0x09)); } catch { /* disconnected */ }
      },
      close: () => {
        try {
          socket.write(encodeWsClose());
          socket.end();
        } catch {
          // Already closed
        }
      },
      alive: true,
      lastSeq: 0,
    };

    const drop = (code: number) => {
      this.clients.delete(clientId);
      try { socket.end(encodeWsClose(code)); } catch { /* closed */ }
      socket.destroy();
      this.emit('client:disconnected', clientId);
    };
    // Signing out, or the session expiring, closes the WebSockets it opened.
    const release = this.auth.bindConnection(req, () => drop(1008));
    this.clients.set(clientId, client);
    this.emit('client:connected', clientId);

    // Send initial snapshot
    const snapshot = this.tracker.snapshotQuiet();
    client.send(JSON.stringify({ type: 'snapshot', data: snapshot }));
    client.lastSeq = this.tracker.currentSeq();

    // Bounded reader: oversized frames, unmasked frames, and floods close the connection (GHSA-vcpg-f7j9-7hrc).
    const reader = new WsFrameReader();
    const rate = new WsMessageRate();
    socket.on('data', (chunk: Buffer) => {
      let frames;
      try {
        frames = reader.push(chunk);
      } catch (err) {
        drop(err instanceof WsProtocolError ? err.closeCode : 1002);
        return;
      }
      for (const frame of frames) {
        if (!rate.allow()) { drop(1008); return; }

        if (frame.opcode === 0x08) {
          // Close frame
          this.clients.delete(clientId);
          socket.end(encodeWsClose());
          this.emit('client:disconnected', clientId);
          return;
        }

        if (frame.opcode === 0x09) {
          try { socket.write(encodeWsFrame(frame.payload, 0x0a)); } catch { /* closed */ }
          continue;
        }

        if (frame.opcode === 0x0a) {
          // Pong
          client.alive = true;
          continue;
        }

        if (frame.opcode === 0x01) {
          // Text message — handle commands
          try {
            const msg = JSON.parse(frame.payload.toString('utf8'));
            if (msg && typeof msg === 'object') this.handleClientMessage(client, msg);
          } catch {
            // Ignore malformed messages
          }
        }
      }
    });

    socket.on('close', () => {
      release();
      this.clients.delete(clientId);
      this.emit('client:disconnected', clientId);
    });

    socket.on('error', () => {
      this.clients.delete(clientId);
    });
  }

  // --------------------------------------------------------------------------
  // WEBSOCKET MESSAGE HANDLING
  // --------------------------------------------------------------------------

  private handleClientMessage(
    client: WSClient,
    msg: { action?: string },
  ): void {
    if (msg.action === 'snapshot') {
      const snapshot = this.tracker.snapshotQuiet();
      snapshot.clusters = this.tracker.computeClusters();
      client.send(JSON.stringify({ type: 'snapshot', data: snapshot }));
      client.lastSeq = this.tracker.currentSeq();
    }
  }

  private broadcast(data: string): void {
    for (const client of this.clients.values()) {
      client.send(data);
    }
  }

  /**
   * Broadcast a delta patch to all connected clients.
   * Each client tracks its own lastSeq so we can compute per-client deltas.
   * For simplicity, we use a single shared delta and reset after broadcast.
   */
  private broadcastDelta(): void {
    if (this.clients.size === 0) return;

    // Debounce: accumulate rapid events into one delta per tick
    if (this.deltaPending) return;
    this.deltaPending = true;

    // Use queueMicrotask so multiple sync events within one tick batch together
    queueMicrotask(() => {
      this.deltaPending = false;
      if (this.clients.size === 0) return;

      // If there are many nodes (>200), send delta; otherwise send full snapshot
      // for simplicity on small topologies
      const nodeCount = this.tracker.nodeCount();
      if (nodeCount <= 200) {
        const snapshot = this.tracker.snapshotQuiet();
        const data = JSON.stringify({ type: 'snapshot', data: snapshot });
        for (const client of this.clients.values()) {
          client.send(data);
          client.lastSeq = this.tracker.currentSeq();
        }
      } else {
        // Delta protocol for large topologies
        const minSeq = Math.min(...Array.from(this.clients.values()).map(c => c.lastSeq));
        const delta = this.tracker.delta(minSeq);
        delta.clusters = this.tracker.computeClusters();
        const data = JSON.stringify({ type: 'delta', data: delta });
        for (const client of this.clients.values()) {
          client.send(data);
          client.lastSeq = this.tracker.currentSeq();
        }
      }
      this.tracker.resetDelta();
    });
  }

  private pingClients(): void {
    this.auth.endExpiredSessions();
    for (const [id, client] of this.clients.entries()) {
      if (!client.alive) {
        this.clients.delete(id);
        client.close();
        this.emit('client:disconnected', id);
        continue;
      }
      client.alive = false;
      client.ping();
    }
  }
}