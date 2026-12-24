/**
 * ControlPlane — Unified multi-workspace dashboard server
 *
 * Provides a single HTTP + WebSocket server that aggregates multiple
 * WorkTrees and LockedBlackboards into one live dashboard. Users register
 * named workspaces; the browser UI lets operators switch between them
 * and view Task Trees, Agent orchestration, and Blackboard state.
 *
 * ```typescript
 * const cp = new ControlPlane({ port: 4800 });
 * cp.addWorkspace('feature-x', { tree: myTree, blackboard: myBB });
 * cp.addWorkspace('feature-y', { tree: otherTree });
 * await cp.start();
 * // Open http://127.0.0.1:4800
 * ```
 *
 * @module ControlPlane
 * @version 1.0.0
 */

import { IncomingMessage, ServerResponse } from 'http';
import { EventEmitter } from 'events';
import { readFileSync } from 'fs';
import { join } from 'path';
import type { Socket } from 'net';
import type { WorkTree, WorkTreeSnapshot } from './work-tree';
import type { LockedBlackboard, BlackboardEntry, PendingChange } from './locked-blackboard';
import { isAllowedHostHeader, isAllowedOriginHeader, type HostGuardConfig } from './http-guards';
import { packValue } from './plain-data';
import { createHardenedServer, DashboardAuth, parseRequestTarget, WsFrameReader, WsMessageRate, WsProtocolError, encodeWsClose, encodeWsFrame, websocketAcceptKey } from './server-guards';

// ============================================================================
// TYPES
// ============================================================================

/** Configuration for a single workspace */
export interface WorkspaceConfig {
  /** Hierarchical task tree (enables Tree + Agents tabs) */
  tree?: WorkTree;
  /** Shared blackboard (enables Blackboard tab) */
  blackboard?: LockedBlackboard;
}

/** Runtime workspace state */
interface Workspace {
  name: string;
  config: WorkspaceConfig;
  orchestratorAgent: string | null;
  agentLogs: Map<string, AgentLogEntry[]>;
  orchestratorLogs: AgentLogEntry[];
  eventHandlers: Array<{ target: EventEmitter; event: string; handler: (...args: unknown[]) => void }>;
}

/** A log entry for an agent */
export interface AgentLogEntry {
  time: string;
  message: string;
  level: 'info' | 'warn' | 'error';
}

/** Agent info for the dashboard */
export interface CPAgentInfo {
  name: string;
  role: 'orchestrator' | 'worker';
  status: 'idle' | 'busy' | 'error';
  tasks: Array<{ id: string; label: string; status: string }>;
  currentTask: string | null;
  logs: AgentLogEntry[];
  tokens: number;
}

/** Workspace summary for the workspace picker */
export interface WorkspaceSummary {
  name: string;
  hasTree: boolean;
  hasBlackboard: boolean;
  nodeCount: number;
  progress: number;
  bbKeyCount: number;
}

/** Options for the ControlPlane */
export interface ControlPlaneOptions {
  /** TCP port (default: 4800) */
  port?: number;
  /** Hostname (default: '127.0.0.1') */
  host?: string;
  /**
   * Accepted `Host` header values in addition to loopback names on the
   * server's port. Enforced always on a loopback bind; on a non-loopback bind
   * only when set. Blocks DNS-rebinding reads of workspace and blackboard data.
   */
  allowedHosts?: string[];
  /**
   * Extra exact `Origin` values allowed to open the WebSocket. The server's
   * own origin is always allowed; other browser origins are rejected.
   */
  allowedOrigins?: string[];
  /**
   * Sign-in secret (16+ characters). Required to bind a non-loopback address
   * (GHSA-wxq3-qcg9-f8w2). With it, pages, API calls, and the WebSocket need
   * `Authorization: Bearer <secret>` or a session from `/login` (secret in
   * the form, or a single-use link from {@link ControlPlane.createLoginUrl}).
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
  /** Which workspace this client is viewing (null = workspace list) */
  activeWorkspace: string | null;
}

// ============================================================================
// HTML LOADER
// ============================================================================

function getControlPlaneHTML(wsPort: number): string {
  const htmlPath = join(__dirname, 'control-plane.html');
  const html = readFileSync(htmlPath, 'utf-8');
  return html.replace('__WS_PORT__', String(wsPort));
}

// ============================================================================
// CONTROL PLANE
// ============================================================================

/**
 * Unified dashboard server for multiple WorkTrees and Blackboards.
 *
 * Register named workspaces, then open the browser to see them all.
 */
export class ControlPlane extends EventEmitter {
  private port: number;
  private readonly host: string;
  private readonly allowedHosts: string[];
  private readonly allowedOrigins: string[];
  private server: ReturnType<typeof createHardenedServer> | null = null;
  private clients: Map<string, WSClient> = new Map();
  private workspaces: Map<string, Workspace> = new Map();
  private pingInterval: ReturnType<typeof setInterval> | null = null;
  private bbPollInterval: ReturnType<typeof setInterval> | null = null;
  private clientCounter = 0;
  private pendingBroadcasts: Set<string> = new Set();
  private readonly auth: DashboardAuth;
  private readonly maxClients: number;

  constructor(options?: ControlPlaneOptions) {
    super();
    this.port = options?.port ?? 4800;
    this.host = options?.host ?? '127.0.0.1';
    this.allowedHosts = (options?.allowedHosts ?? []).map(h => h.toLowerCase());
    this.allowedOrigins = options?.allowedOrigins ?? [];
    this.auth = new DashboardAuth({ secret: options?.secret, secureCookie: options?.secureCookie, serverName: 'ControlPlane' });
    this.maxClients = options?.maxClients ?? 64;
    if (!Number.isInteger(this.maxClients) || this.maxClients < 1 || this.maxClients > 10_000) throw new TypeError('ControlPlane: maxClients must be 1–10,000');
  }

  // --------------------------------------------------------------------------
  // WORKSPACE MANAGEMENT
  // --------------------------------------------------------------------------

  /**
   * Register a named workspace with an optional WorkTree and/or Blackboard.
   */
  addWorkspace(name: string, config: WorkspaceConfig): void {
    if (this.workspaces.has(name)) {
      throw new Error(`Workspace "${name}" already exists`);
    }
    const ws: Workspace = {
      name,
      config,
      orchestratorAgent: null,
      agentLogs: new Map(),
      orchestratorLogs: [],
      eventHandlers: [],
    };
    this.workspaces.set(name, ws);

    // Subscribe to tree events
    if (config.tree) {
      const events = ['node:added', 'node:removed', 'node:status', 'node:tokens', 'node:progress', 'tree:complete'];
      for (const eventName of events) {
        const handler = () => this.scheduleBroadcast(name);
        config.tree.on(eventName, handler);
        ws.eventHandlers.push({ target: config.tree as unknown as EventEmitter, event: eventName, handler });
      }
    }

    // Broadcast workspace list update
    this.broadcastWorkspaceList();
    this.emit('workspace:added', name);
  }

  /**
   * Remove a workspace.
   */
  removeWorkspace(name: string): boolean {
    const ws = this.workspaces.get(name);
    if (!ws) return false;

    // Unsubscribe
    for (const { target, event, handler } of ws.eventHandlers) {
      target.removeListener(event, handler);
    }

    this.workspaces.delete(name);

    // Disconnect clients viewing this workspace
    for (const client of this.clients.values()) {
      if (client.activeWorkspace === name) {
        client.activeWorkspace = null;
        client.send(JSON.stringify({ type: 'workspace_removed', name }));
      }
    }

    this.broadcastWorkspaceList();
    this.emit('workspace:removed', name);
    return true;
  }

  /**
   * Set the orchestrator agent for a workspace.
   */
  setOrchestrator(workspaceName: string, agentName: string): void {
    const ws = this.workspaces.get(workspaceName);
    if (!ws) throw new Error(`Workspace "${workspaceName}" not found`);
    ws.orchestratorAgent = agentName;
  }

  /**
   * Push a log entry to an agent in a workspace.
   */
  pushLog(workspaceName: string, agent: string, message: string, level: 'info' | 'warn' | 'error' = 'info'): void {
    const ws = this.workspaces.get(workspaceName);
    if (!ws) return;
    const entry: AgentLogEntry = { time: new Date().toLocaleTimeString(), message, level };

    if (!ws.agentLogs.has(agent)) ws.agentLogs.set(agent, []);
    const logs = ws.agentLogs.get(agent)!;
    logs.push(entry);
    if (logs.length > 100) logs.splice(0, logs.length - 100);

    if (agent === ws.orchestratorAgent) {
      ws.orchestratorLogs.push(entry);
      if (ws.orchestratorLogs.length > 50) ws.orchestratorLogs.splice(0, ws.orchestratorLogs.length - 50);
    }

    this.scheduleBroadcast(workspaceName);
  }

  /**
   * Push a narrative message to the orchestrator log for a workspace.
   */
  pushNarrative(workspaceName: string, message: string): void {
    const ws = this.workspaces.get(workspaceName);
    if (!ws) return;
    const entry: AgentLogEntry = { time: new Date().toLocaleTimeString(), message, level: 'info' };
    ws.orchestratorLogs.push(entry);
    if (ws.orchestratorLogs.length > 50) ws.orchestratorLogs.splice(0, ws.orchestratorLogs.length - 50);
    this.scheduleBroadcast(workspaceName);
  }

  /**
   * List all registered workspace names.
   */
  listWorkspaces(): string[] {
    return Array.from(this.workspaces.keys());
  }

  // --------------------------------------------------------------------------
  // SERVER LIFECYCLE
  // --------------------------------------------------------------------------

  /**
   * Start the ControlPlane server.
   * @throws Error when binding a non-loopback address without a secret.
   */
  async start(): Promise<void> {
    this.auth.assertBindAllowed(this.host);
    return new Promise((resolve, reject) => {
      const server = createHardenedServer((req, res) => this.handleHTTP(req, res));
      server.on('upgrade', (req, socket) => this.handleUpgrade(req, socket as Socket));
      server.on('error', (err) => { this.emit('error', err); reject(err); });
      server.listen(this.port, this.host, () => {
        this.server = server;
        const address = server.address();
        if (address && typeof address === 'object') this.port = address.port;
        this.auth.bindPort(this.port);
        this.pingInterval = setInterval(() => this.pingClients(), 30000);
        // Poll blackboards every 500ms for changes
        this.bbPollInterval = setInterval(() => this.pollBlackboards(), 500);
        this.emit('listening', { port: this.port, host: this.host });
        resolve();
      });
    });
  }

  /** Stop the ControlPlane server. */
  async stop(): Promise<void> {
    if (this.pingInterval) { clearInterval(this.pingInterval); this.pingInterval = null; }
    if (this.bbPollInterval) { clearInterval(this.bbPollInterval); this.bbPollInterval = null; }

    // Unsubscribe all workspace events
    for (const ws of this.workspaces.values()) {
      for (const { target, event, handler } of ws.eventHandlers) {
        target.removeListener(event, handler);
      }
      ws.eventHandlers = [];
    }

    for (const client of this.clients.values()) client.close();
    this.clients.clear();

    return new Promise((resolve) => {
      if (!this.server) { resolve(); return; }
      this.server.close(() => { this.server = null; resolve(); });
    });
  }

  /** Number of connected clients. */
  clientCount(): number { return this.clients.size; }

  /** Dashboard URL. */
  get url(): string { return `http://${this.host}:${this.port}`; }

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
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff' });
      res.end(getControlPlaneHTML(this.port));
      return;
    }

    if (url === '/api/workspaces') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff' });
      res.end(JSON.stringify(this.buildWorkspaceList()));
      return;
    }

    if (url === '/api/health') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'X-Content-Type-Options': 'nosniff' });
      res.end(JSON.stringify({ status: 'ok', clients: this.clients.size, workspaces: this.workspaces.size }));
      return;
    }

    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found');
  }

  // --------------------------------------------------------------------------
  // WEBSOCKET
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

    const headers = [
      'HTTP/1.1 101 Switching Protocols', 'Upgrade: websocket', 'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${websocketAcceptKey(key)}`, '', '',
    ].join('\r\n');
    socket.write(headers);

    const clientId = `ws-${++this.clientCounter}`;
    const client: WSClient = {
      id: clientId,
      send: (data: string) => { try { socket.write(encodeWsFrame(data)); } catch { /* disconnected */ } },
      ping: () => { try { socket.write(encodeWsFrame(Buffer.alloc(0), 0x09)); } catch { /* disconnected */ } },
      close: () => { try { socket.write(encodeWsClose()); socket.end(); } catch { /* closed */ } },
      alive: true,
      activeWorkspace: null,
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

    // Send workspace list
    client.send(JSON.stringify({ type: 'workspaces', list: this.buildWorkspaceList() }));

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
        if (frame.opcode === 0x08) { this.clients.delete(clientId); socket.end(encodeWsClose()); this.emit('client:disconnected', clientId); return; }
        if (frame.opcode === 0x09) { try { socket.write(encodeWsFrame(frame.payload, 0x0a)); } catch { /* closed */ } continue; }
        if (frame.opcode === 0x0a) { client.alive = true; continue; }
        if (frame.opcode === 0x01) {
          try {
            const msg = JSON.parse(frame.payload.toString('utf8'));
            if (msg && typeof msg === 'object') this.handleClientMessage(client, msg);
          } catch { /* ignore */ }
        }
      }
    });

    socket.on('close', () => { release(); this.clients.delete(clientId); this.emit('client:disconnected', clientId); });
    socket.on('error', () => { this.clients.delete(clientId); });
  }

  private handleClientMessage(client: WSClient, msg: Record<string, unknown>): void {
    if (msg.action === 'select' && typeof msg.workspace === 'string') {
      const name = msg.workspace;
      if (this.workspaces.has(name)) {
        client.activeWorkspace = name;
        this.sendWorkspaceSnapshot(client, name);
      }
    } else if (msg.action === 'list') {
      client.send(JSON.stringify({ type: 'workspaces', list: this.buildWorkspaceList() }));
    }
  }

  // --------------------------------------------------------------------------
  // DATA BUILDING
  // --------------------------------------------------------------------------

  private buildWorkspaceList(): WorkspaceSummary[] {
    const list: WorkspaceSummary[] = [];
    for (const [name, ws] of this.workspaces.entries()) {
      const tree = ws.config.tree;
      const bb = ws.config.blackboard;
      list.push({
        name,
        hasTree: !!tree,
        hasBlackboard: !!bb,
        nodeCount: tree ? tree.stats().total : 0,
        progress: tree ? tree.stats().progress : 0,
        bbKeyCount: bb ? bb.listKeys().length : 0,
      });
    }
    return list;
  }

  private buildWorkspaceData(ws: Workspace): Record<string, unknown> {
    const data: Record<string, unknown> = {
      type: 'workspace_snapshot',
      name: ws.name,
      hasTree: !!ws.config.tree,
      hasBlackboard: !!ws.config.blackboard,
    };

    if (ws.config.tree) {
      const snap = ws.config.tree.snapshot();
      data.tree = { rootId: snap.rootId, nodes: snap.nodes, stats: snap.stats };
      data.agents = this.buildAgentMap(ws, snap);
      data.orchestratorLogs = ws.orchestratorLogs;
    }

    if (ws.config.blackboard) {
      const bb = ws.config.blackboard;
      data.blackboard = {
        entries: packValue(bb.getSnapshot()).value,
        pending: packValue(bb.listPendingChanges()).value,
        lock: bb.getLockStatus(),
        paused: bb.isPaused(),
      };
    }

    return data;
  }

  private buildAgentMap(ws: Workspace, snap: WorkTreeSnapshot): Record<string, CPAgentInfo> {
    const agents: Record<string, CPAgentInfo> = {};

    for (const id of Object.keys(snap.nodes)) {
      const node = snap.nodes[id];
      if (!node.agent) continue;
      const name = node.agent;
      if (!agents[name]) {
        agents[name] = {
          name,
          role: name === ws.orchestratorAgent ? 'orchestrator' : 'worker',
          status: 'idle',
          tasks: [],
          currentTask: null,
          logs: ws.agentLogs.get(name) ?? [],
          tokens: 0,
        };
      }
      const a = agents[name];
      a.tasks.push({ id: node.id, label: node.label, status: node.status });
      a.tokens += node.ownTokens ?? 0;
      if (node.status === 'running') { a.status = 'busy'; a.currentTask = node.label; }
      if (node.status === 'failed') a.status = 'error';
    }

    // Include agents with logs but no nodes
    for (const [name, logs] of ws.agentLogs.entries()) {
      if (!agents[name]) {
        agents[name] = { name, role: name === ws.orchestratorAgent ? 'orchestrator' : 'worker', status: 'idle', tasks: [], currentTask: null, logs, tokens: 0 };
      }
    }

    return agents;
  }

  // --------------------------------------------------------------------------
  // BROADCAST
  // --------------------------------------------------------------------------

  private sendWorkspaceSnapshot(client: WSClient, name: string): void {
    const ws = this.workspaces.get(name);
    if (!ws) return;
    client.send(JSON.stringify(this.buildWorkspaceData(ws)));
  }

  private scheduleBroadcast(workspaceName: string): void {
    if (this.pendingBroadcasts.has(workspaceName)) return;
    this.pendingBroadcasts.add(workspaceName);

    queueMicrotask(() => {
      this.pendingBroadcasts.delete(workspaceName);
      const ws = this.workspaces.get(workspaceName);
      if (!ws) return;

      const data = JSON.stringify(this.buildWorkspaceData(ws));
      for (const client of this.clients.values()) {
        if (client.activeWorkspace === workspaceName) {
          client.send(data);
        }
      }

      // Also broadcast workspace list (progress may have changed)
      this.broadcastWorkspaceList();
    });
  }

  private broadcastWorkspaceList(): void {
    if (this.clients.size === 0) return;
    const data = JSON.stringify({ type: 'workspaces', list: this.buildWorkspaceList() });
    for (const client of this.clients.values()) {
      client.send(data);
    }
  }

  /** Track last BB snapshot hashes for change detection */
  private bbHashes: Map<string, string> = new Map();

  private pollBlackboards(): void {
    for (const [name, ws] of this.workspaces.entries()) {
      if (!ws.config.blackboard) continue;
      const bb = ws.config.blackboard;
      const keys = bb.listKeys();
      const hash = keys.join(',') + ':' + keys.map(k => {
        const e = bb.getSnapshot()[k];
        return e ? `${e.version}` : '';
      }).join(',');
      const prev = this.bbHashes.get(name);
      if (prev !== hash) {
        this.bbHashes.set(name, hash);
        if (prev !== undefined) { // Skip first poll
          this.scheduleBroadcast(name);
        }
      }
    }
  }

  private pingClients(): void {
    this.auth.endExpiredSessions();
    for (const [id, client] of this.clients.entries()) {
      if (!client.alive) { this.clients.delete(id); client.close(); this.emit('client:disconnected', id); continue; }
      client.alive = false;
      client.ping();
    }
  }
}
