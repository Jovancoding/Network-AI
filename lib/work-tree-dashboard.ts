/**
 * WorkTreeDashboard — Browser-based live WorkTree visualization
 *
 * Serves a single-page HTML dashboard over HTTP and streams WorkTree
 * state changes over WebSocket. Zero external dependencies — uses only
 * Node.js built-in modules.
 *
 * Follows the same architecture as {@link DashboardServer} for the
 * TopologyTracker but renders a hierarchical task tree instead of a
 * force-directed graph.
 *
 * @module WorkTreeDashboard
 * @version 1.0.0
 */

import { IncomingMessage, ServerResponse } from 'http';
import { EventEmitter } from 'events';
import { readFileSync } from 'fs';
import { join } from 'path';
import type { Socket } from 'net';
import type { WorkTree, WorkNode, WorkTreeStats, WorkTreeSnapshot } from './work-tree';
import { isAllowedHostHeader, isAllowedOriginHeader, type HostGuardConfig } from './http-guards';
import { createHardenedServer, DashboardAuth, parseRequestTarget, WsFrameReader, WsMessageRate, WsProtocolError, encodeWsClose, encodeWsFrame, websocketAcceptKey } from './server-guards';

// ============================================================================
// TYPES
// ============================================================================

/** Options for WorkTreeDashboard */
export interface WorkTreeDashboardOptions {
  /** TCP port to listen on (default: 4821) */
  port?: number;
  /** Hostname to bind to (default: '127.0.0.1') */
  host?: string;
  /**
   * Accepted `Host` header values in addition to loopback names on the
   * server's port. Enforced always on a loopback bind; on a non-loopback bind
   * only when set. Blocks DNS-rebinding reads of the task tree.
   */
  allowedHosts?: string[];
  /**
   * Extra exact `Origin` values allowed to open the WebSocket. The dashboard's
   * own origin is always allowed; other browser origins are rejected.
   */
  allowedOrigins?: string[];
  /**
   * Sign-in secret (16+ characters). Required to bind a non-loopback address
   * (GHSA-wxq3-qcg9-f8w2). With it, pages, API calls, and the WebSocket need
   * `Authorization: Bearer <secret>` or a session from `/login` (secret in
   * the form, or a single-use link from {@link WorkTreeDashboard.createLoginUrl}).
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
}

/** A single agent log entry */
export interface AgentLogEntry {
  time: string;
  message: string;
  level: 'info' | 'warn' | 'error';
}

/** Agent state as sent to the dashboard */
export interface DashboardAgentInfo {
  name: string;
  role: 'orchestrator' | 'worker';
  status: 'idle' | 'busy' | 'error';
  tasks: Array<{ id: string; label: string; status: string }>;
  currentTask: string | null;
  logs: AgentLogEntry[];
  tokens: number;
}

/** A detected system-wide diagnostic entry */
export interface SystemDiagnostic {
  level: 'info' | 'warn' | 'error';
  category: string;
  message: string;
  agent?: string;
  taskId?: string;
}

/** System health summary sent to the dashboard */
export interface SystemHealth {
  status: 'healthy' | 'warning' | 'critical';
  summary: string;
  diagnostics: SystemDiagnostic[];
}

// ============================================================================
// HTML LOADER
// ============================================================================

function getDashboardHTML(wsPort: number): string {
  const htmlPath = join(__dirname, 'work-tree-dashboard.html');
  const html = readFileSync(htmlPath, 'utf-8');
  return html.replace('__WS_PORT__', String(wsPort));
}

// ============================================================================
// WORK TREE DASHBOARD
// ============================================================================

/**
 * HTTP + WebSocket server for live WorkTree visualization.
 *
 * ```typescript
 * const tree = new WorkTree('root', 'My Project');
 * const dashboard = new WorkTreeDashboard(tree, { port: 4821 });
 * await dashboard.start();
 * // Open http://127.0.0.1:4821 in your browser
 * ```
 */
export class WorkTreeDashboard extends EventEmitter {
  private readonly tree: WorkTree;
  private port: number;
  private readonly host: string;
  private readonly allowedHosts: string[];
  private readonly allowedOrigins: string[];
  private server: ReturnType<typeof createHardenedServer> | null = null;
  private clients: Map<string, WSClient> = new Map();
  private pingInterval: ReturnType<typeof setInterval> | null = null;
  private eventHandlers: Array<{ event: string; handler: (...args: unknown[]) => void }> = [];
  private clientCounter = 0;
  private deltaPending = false;
  private agentLogs: Map<string, AgentLogEntry[]> = new Map();
  private orchestratorLogs: AgentLogEntry[] = [];
  private orchestratorAgent: string | null = null;
  private readonly auth: DashboardAuth;
  private readonly maxClients: number;

  constructor(tree: WorkTree, options?: WorkTreeDashboardOptions) {
    super();
    this.tree = tree;
    this.port = options?.port ?? 4821;
    this.host = options?.host ?? '127.0.0.1';
    this.allowedHosts = (options?.allowedHosts ?? []).map(h => h.toLowerCase());
    this.allowedOrigins = options?.allowedOrigins ?? [];
    this.auth = new DashboardAuth({ secret: options?.secret, secureCookie: options?.secureCookie, serverName: 'WorkTree dashboard' });
    this.maxClients = options?.maxClients ?? 64;
    if (!Number.isInteger(this.maxClients) || this.maxClients < 1 || this.maxClients > 10_000) throw new TypeError('WorkTreeDashboard: maxClients must be 1–10,000');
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
        this.subscribeToTree();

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

    this.unsubscribeFromTree();

    for (const client of this.clients.values()) {
      client.close();
    }
    this.clients.clear();

    return new Promise((resolve) => {
      if (!this.server) { resolve(); return; }
      this.server.close(() => {
        this.server = null;
        resolve();
      });
    });
  }

  /** Number of connected WebSocket clients. */
  clientCount(): number {
    return this.clients.size;
  }

  /** The URL the dashboard is serving on. */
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

  /**
   * Designate an agent as the orchestrator (shown at the top of the Agents tab).
   */
  setOrchestrator(agentName: string): void {
    this.orchestratorAgent = agentName;
  }

  /**
   * Push a log entry for an agent. Triggers a broadcast to connected clients.
   *
   * @param agent  - The agent name (must match `node.agent` in the tree)
   * @param message - Log message text
   * @param level   - Severity: 'info' | 'warn' | 'error' (default: 'info')
   */
  pushLog(agent: string, message: string, level: 'info' | 'warn' | 'error' = 'info'): void {
    const entry: AgentLogEntry = {
      time: new Date().toLocaleTimeString(),
      message,
      level,
    };

    if (!this.agentLogs.has(agent)) {
      this.agentLogs.set(agent, []);
    }
    const logs = this.agentLogs.get(agent)!;
    logs.push(entry);
    // Keep max 100 entries per agent
    if (logs.length > 100) logs.splice(0, logs.length - 100);

    // Also add to orchestrator narrative if it's the orchestrator
    if (agent === this.orchestratorAgent) {
      this.orchestratorLogs.push(entry);
      if (this.orchestratorLogs.length > 50) {
        this.orchestratorLogs.splice(0, this.orchestratorLogs.length - 50);
      }
    }

    this.broadcastUpdate();
  }

  /**
   * Push a narrative message to the orchestrator log (not tied to a specific agent).
   */
  pushNarrative(message: string): void {
    const entry: AgentLogEntry = {
      time: new Date().toLocaleTimeString(),
      message,
      level: 'info',
    };
    this.orchestratorLogs.push(entry);
    if (this.orchestratorLogs.length > 50) {
      this.orchestratorLogs.splice(0, this.orchestratorLogs.length - 50);
    }
    this.broadcastUpdate();
  }

  // --------------------------------------------------------------------------
  // TREE EVENT SUBSCRIPTION
  // --------------------------------------------------------------------------

  private subscribeToTree(): void {
    const events = [
      'node:added', 'node:removed', 'node:status',
      'node:tokens', 'node:progress', 'tree:complete',
    ];

    for (const eventName of events) {
      const handler = (..._args: unknown[]) => {
        this.broadcastUpdate();
      };
      this.tree.on(eventName, handler);
      this.eventHandlers.push({ event: eventName, handler });
    }
  }

  private unsubscribeFromTree(): void {
    for (const { event, handler } of this.eventHandlers) {
      this.tree.removeListener(event, handler);
    }
    this.eventHandlers = [];
  }

  // --------------------------------------------------------------------------
  // HTTP
  // --------------------------------------------------------------------------

  private guardConfig(): HostGuardConfig {
    return { bindHost: this.host, port: this.port, allowedHosts: this.allowedHosts, allowedOrigins: this.allowedOrigins };
  }

  private handleHTTP(req: IncomingMessage, res: ServerResponse): void {
    const parsed = parseRequestTarget(req.url);
    if (!parsed) {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('Bad Request');
      return;
    }
    const url = parsed.path;

    if (!isAllowedHostHeader(req, this.guardConfig())) {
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
      const snapshot = this.tree.snapshot();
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
      const stats = this.tree.stats();
      res.end(JSON.stringify({
        status: 'ok',
        clients: this.clients.size,
        nodes: stats.total,
        progress: stats.progress,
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
    if (!key) { socket.destroy(); return; }

    const guard = this.guardConfig();
    if (!isAllowedHostHeader(req, guard) || !isAllowedOriginHeader(req, guard)) {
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
      '', '',
    ].join('\r\n');

    socket.write(headers);

    const clientId = `ws-${++this.clientCounter}`;
    const client: WSClient = {
      id: clientId,
      send: (data: string) => {
        try { socket.write(encodeWsFrame(data)); } catch { /* disconnected */ }
      },
      ping: () => {
        try { socket.write(encodeWsFrame(Buffer.alloc(0), 0x09)); } catch { /* disconnected */ }
      },
      close: () => {
        try {
          socket.write(encodeWsClose());
          socket.end();
        } catch { /* already closed */ }
      },
      alive: true,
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
    this.sendSnapshot(client);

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
          client.alive = true;
          continue;
        }

        if (frame.opcode === 0x01) {
          try {
            const msg = JSON.parse(frame.payload.toString('utf8'));
            if (msg && msg.action === 'snapshot') {
              this.sendSnapshot(client);
            }
          } catch { /* ignore malformed */ }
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
  // BROADCAST
  // --------------------------------------------------------------------------

  private sendSnapshot(client: WSClient): void {
    const snap = this.tree.snapshot();
    const agents = this.buildAgentMap(snap);
    const diagnostics = this.computeDiagnostics(snap, agents);
    client.send(JSON.stringify({
      type: 'snapshot',
      rootId: snap.rootId,
      nodes: snap.nodes,
      stats: snap.stats,
      agents,
      orchestratorLogs: this.orchestratorLogs,
      diagnostics,
    }));
  }

  /**
   * Broadcast a delta (changed nodes + stats) to all clients.
   * Debounced via queueMicrotask to batch rapid events per tick.
   */
  private broadcastUpdate(): void {
    if (this.clients.size === 0) return;
    if (this.deltaPending) return;
    this.deltaPending = true;

    queueMicrotask(() => {
      this.deltaPending = false;
      if (this.clients.size === 0) return;

      // For WorkTree we always send full snapshots since trees are typically
      // small (hundreds of nodes max) and the snapshot is cheap.
      const snap = this.tree.snapshot();
      const agents = this.buildAgentMap(snap);
      const diagnostics = this.computeDiagnostics(snap, agents);
      const data = JSON.stringify({
        type: 'snapshot',
        rootId: snap.rootId,
        nodes: snap.nodes,
        stats: snap.stats,
        agents,
        orchestratorLogs: this.orchestratorLogs,
        diagnostics,
      });

      for (const client of this.clients.values()) {
        client.send(data);
      }
    });
  }

  /**
   * Build agent map from tree snapshot + stored logs.
   */
  private buildAgentMap(snap: WorkTreeSnapshot): Record<string, DashboardAgentInfo> {
    const agents: Record<string, DashboardAgentInfo> = {};

    for (const id of Object.keys(snap.nodes)) {
      const node = snap.nodes[id];
      if (!node.agent) continue;
      const name = node.agent;
      if (!agents[name]) {
        agents[name] = {
          name,
          role: name === this.orchestratorAgent ? 'orchestrator' : 'worker',
          status: 'idle',
          tasks: [],
          currentTask: null,
          logs: this.agentLogs.get(name) ?? [],
          tokens: 0,
        };
      }
      const a = agents[name];
      a.tasks.push({ id: node.id, label: node.label, status: node.status });
      a.tokens += node.ownTokens ?? 0;
      if (node.status === 'running') {
        a.status = 'busy';
        a.currentTask = node.label;
      }
      if (node.status === 'failed') {
        a.status = 'error';
      }
    }

    // Include agents that have logs but no tree nodes
    for (const [name, logs] of this.agentLogs.entries()) {
      if (!agents[name]) {
        agents[name] = {
          name,
          role: name === this.orchestratorAgent ? 'orchestrator' : 'worker',
          status: 'idle',
          tasks: [],
          currentTask: null,
          logs,
          tokens: 0,
        };
      }
    }

    return agents;
  }

  /**
   * Analyze system state and detect issues, stalls, and failures.
   */
  private computeDiagnostics(
    snap: WorkTreeSnapshot,
    agents: Record<string, DashboardAgentInfo>,
  ): SystemHealth {
    const issues: SystemDiagnostic[] = [];

    // Detect failed agents
    for (const [name, agent] of Object.entries(agents)) {
      if (agent.status === 'error') {
        const errorLogs = agent.logs.filter(l => l.level === 'error');
        const lastError = errorLogs.length > 0
          ? errorLogs[errorLogs.length - 1].message
          : 'Unknown error';
        issues.push({
          level: 'error',
          category: 'agent_failure',
          message: `${name} failed: ${lastError}`,
          agent: name,
        });
      }
    }

    // Detect failed tasks
    for (const [id, node] of Object.entries(snap.nodes)) {
      if (node.status === 'failed') {
        issues.push({
          level: 'error',
          category: 'task_failure',
          message: `Task "${node.label}" failed${node.agent ? ` (${node.agent})` : ''}`,
          agent: node.agent,
          taskId: id,
        });
      }
    }

    // Detect blocked tasks
    const blockedCount = snap.stats.blocked;
    if (blockedCount > 0) {
      issues.push({
        level: 'warn',
        category: 'blocked_tasks',
        message: `${blockedCount} task${blockedCount > 1 ? 's' : ''} blocked`,
      });
    }

    // Detect stalled running tasks (no update for >60s)
    for (const [id, node] of Object.entries(snap.nodes)) {
      if (node.status === 'running') {
        const age = Date.now() - new Date(node.updatedAt).getTime();
        if (age > 60_000) {
          issues.push({
            level: 'warn',
            category: 'stalled_task',
            message: `"${node.label}" running ${Math.round(age / 1000)}s with no update`,
            agent: node.agent,
            taskId: id,
          });
        }
      }
    }

    // Detect idle agents with pending work available
    const pendingCount = Object.values(snap.nodes).filter(n => n.status === 'pending').length;
    if (pendingCount > 0) {
      for (const [name, agent] of Object.entries(agents)) {
        if (agent.status === 'idle' && agent.role !== 'orchestrator') {
          issues.push({
            level: 'info',
            category: 'idle_agent',
            message: `${name} idle — ${pendingCount} task${pendingCount > 1 ? 's' : ''} waiting`,
            agent: name,
          });
        }
      }
    }

    // Overall status
    const hasErrors = issues.some(i => i.level === 'error');
    const hasWarns = issues.some(i => i.level === 'warn');
    const status: SystemHealth['status'] = hasErrors ? 'critical' : hasWarns ? 'warning' : 'healthy';

    // Generate summary
    const { stats } = snap;
    const parts: string[] = [];
    parts.push(`${Math.round(stats.progress * 100)}% complete (${stats.completed}/${stats.total} tasks).`);

    const busyAgents = Object.values(agents).filter(a => a.status === 'busy');
    if (busyAgents.length > 0) {
      parts.push(`${busyAgents.length} agent${busyAgents.length > 1 ? 's' : ''} active: ${busyAgents.map(a => a.name).join(', ')}.`);
    }
    if (stats.failed > 0) {
      parts.push(`${stats.failed} task${stats.failed > 1 ? 's' : ''} failed.`);
    }
    if (stats.running > 0) {
      parts.push(`${stats.running} in progress.`);
    }
    if (stats.pending > 0 && stats.running === 0 && stats.completed < stats.total) {
      parts.push(`${stats.pending} waiting.`);
    }
    if (stats.progress >= 1) {
      parts.push('All tasks complete.');
    }

    return { status, summary: parts.join(' '), diagnostics: issues };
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
