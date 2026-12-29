/**
 * test-server-conformance.ts — every network server in lib/ passes the same
 * attack set (roadmap 12.3).
 *
 * The 2026 advisories were all siblings of earlier fixes: a check applied to
 * some servers and missed on others. This suite finds every server in lib/
 * from the source and fails when one is missing from the table below, then
 * runs one set of attacks against each:
 *
 *   - an unauthenticated (or not explicitly allowed) non-loopback bind is refused
 *   - wrong credentials are refused
 *   - an oversized body gets 413 (declared size, not buffered)
 *   - malformed request targets and Host headers get 4xx and never crash
 *   - slow-client timeouts and a connection cap are set (shared factory)
 *   - browser-facing servers enforce Host (DNS rebinding) and Origin (CSWSH)
 *
 * Plus direct checks of the shared helpers in lib/server-guards.ts.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as net from 'net';
import type * as http from 'http';
import { randomBytes } from 'crypto';
import {
  createHardenedServer,
  parseJsonObject,
  parseRequestTarget,
  readRequestBody,
  RequestBodyTooLargeError,
  InvalidJsonBodyError,
} from './lib/server-guards';
import { A2AServer } from './lib/a2a-server';
import { ApprovalInbox } from './lib/approval-inbox';
import { SwarmTransportServer } from './lib/swarm-transport';
import { ControlPlane } from './lib/control-plane';
import { DirectiveVerifier, EscalationLedger, startEscalationServer } from './lib/governance';
import { LegacyMediator } from './lib/legacy-shield';
import { DashboardServer } from './lib/dashboard-server';
import { WorkTreeDashboard } from './lib/work-tree-dashboard';
import { McpInfluence, startInfluenceServer } from './lib/mcp-influence';
import { McpSseServer } from './lib/mcp-transport-sse';
import { McpStreamableServer } from './lib/mcp-transport-http';
import { TopologyTracker } from './lib/topology';
import { WorkTree } from './lib/work-tree';
import {
  EgressProxy,
  encodeLeaseHeader,
  generateSigningKeyPair,
  LeaseAuthority,
  signPolicy,
  VsockRelay,
  type RenewalPolicy,
} from './lib/perpetual';

let passed = 0;
let failed = 0;
const failures: string[] = [];
function pass(label: string) { passed++; process.stdout.write(`  ✓ ${label}\n`); }
function fail(label: string, reason: string) { failed++; failures.push(`${label}: ${reason}`); process.stdout.write(`  ✗ ${label} — ${reason}\n`); }
function assert(cond: boolean, label: string, detail = '') { if (cond) pass(label); else fail(label, detail || 'assertion failed'); }
function section(name: string) { process.stdout.write(`\n${name}\n`); }
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const secret = () => randomBytes(24).toString('hex');

/** Send a raw HTTP/1.1 request and return the status code (0 when the connection closed without one). */
function raw(port: number, head: string, body: Buffer | string = '', waitMs = 3_000): Promise<{ status: number; text: string }> {
  return new Promise((resolve) => {
    const s = net.connect(port, '127.0.0.1');
    let text = '';
    const done = () => resolve({ status: Number(/^HTTP\/1\.1 (\d+)/.exec(text)?.[1] ?? 0), text });
    const timer = setTimeout(() => { s.destroy(); }, waitMs);
    s.on('connect', () => { s.write(head); if (body.length) s.write(body); });
    s.on('data', (d: Buffer) => { text += d.toString('latin1'); });
    s.on('close', () => { clearTimeout(timer); done(); });
    s.on('error', () => undefined);
  });
}

function request(port: number, method: string, target: string, headers: Record<string, string> = {}, body = ''): Promise<{ status: number; text: string }> {
  const all = { Host: `127.0.0.1:${port}`, Connection: 'close', ...(body ? { 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(body)) } : {}), ...headers };
  return raw(port, `${method} ${target} HTTP/1.1\r\n${Object.entries(all).map(([k, v]) => `${k}: ${v}`).join('\r\n')}\r\n\r\n`, body);
}

/** Declare a body larger than allowed and send only a little of it; a conforming server answers 413 without buffering. */
function oversized(port: number, method: string, target: string, declared: number, headers: Record<string, string> = {}): Promise<{ status: number; text: string }> {
  const all = { Host: `127.0.0.1:${port}`, 'Content-Type': 'application/json', 'Content-Length': String(declared), ...headers };
  return raw(port, `${method} ${target} HTTP/1.1\r\n${Object.entries(all).map(([k, v]) => `${k}: ${v}`).join('\r\n')}\r\n\r\n`, '{"x":"');
}

async function rejects(fn: () => unknown): Promise<string> {
  try { await fn(); return ''; } catch (e) { return String(e); }
}

function portOf(server: http.Server | net.Server): number {
  return (server.address() as net.AddressInfo).port;
}

async function listening(server: http.Server): Promise<void> {
  if (server.listening) return;
  await new Promise<void>((r) => server.once('listening', () => r()));
}

interface Started {
  server: http.Server;
  /** Headers that authenticate a request */
  auth: Record<string, string>;
  stop(): Promise<void>;
}

interface Entry {
  /** Source file, relative to lib/ */
  file: string;
  name: string;
  start(): Promise<Started>;
  /** Try to serve without authentication (or without explicit consent) on a non-loopback address; must fail */
  openBind(): Promise<unknown>;
  /** A request on a protected route with the given headers */
  probe(port: number, headers: Record<string, string>): Promise<{ status: number; text: string }>;
  /** Status codes or text that mean "refused" for this server */
  refused(r: { status: number; text: string }): boolean;
  /** An oversized-body request (with valid credentials), or null with the reason it does not apply */
  big: ((port: number, auth: Record<string, string>) => Promise<{ status: number }>) | null;
  /** Browser-facing: Host and Origin checks apply */
  browser?: boolean;
}

const BAD = { Authorization: `Bearer ${'x'.repeat(48)}` };
const reject401 = (r: { status: number }) => r.status === 401 || r.status === 403;

function policy(): RenewalPolicy {
  return {
    v: 'nai-policy-v1', policyId: `conf-${Date.now()}`, issuedAt: Date.now(), leaseTtlMs: 60_000, autoRenew: true, heartbeatMaxAgeMs: 30_000,
    scope: { tier: 'standard', tools: ['model_call'], destinations: ['llm'] },
    budget: { runCeilingUsd: 10, runCeilingTokens: 1_000_000 }, stopWhen: {},
  };
}

function authority(): LeaseAuthority {
  const operator = generateSigningKeyPair();
  return new LeaseAuthority({ operatorPublicKey: operator.publicKey, authorityKey: generateSigningKeyPair(), policy: signPolicy(policy(), operator) });
}

const executor = async (text: string) => ({ text });
const bridge = { handleRPC: async () => ({ jsonrpc: '2.0' as const, id: null, result: {} }), name: 'conformance' };

const TABLE: Entry[] = [
  {
    file: 'a2a-server.ts', name: 'A2AServer',
    async start() {
      const s = secret();
      const server = new A2AServer({ name: 'conf', secret: s, executor, maxBodyBytes: 4096 }).startServer(0);
      await listening(server);
      return { server, auth: { Authorization: `Bearer ${s}` }, stop: () => new Promise((r) => server.close(() => r())) };
    },
    openBind: async () => new A2AServer({ name: 'open', allowUnauthenticated: true, executor }).startServer(0, '0.0.0.0'),
    probe: (port, h) => request(port, 'POST', '/tasks', h, '{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"id":"x"}}'),
    refused: reject401,
    big: (port, auth) => oversized(port, 'POST', '/tasks', 100_000, auth),
  },
  {
    file: 'approval-inbox.ts', name: 'ApprovalInbox',
    async start() {
      const s = secret();
      const server = new ApprovalInbox({ secret: s }).startServer(0);
      await listening(server);
      return { server, auth: { Authorization: `Bearer ${s}` }, stop: () => new Promise((r) => server.close(() => r())) };
    },
    openBind: async () => new ApprovalInbox({ allowUnauthenticated: true }).startServer(0, '0.0.0.0'),
    probe: (port, h) => request(port, 'GET', '/approvals/', h),
    refused: reject401,
    big: (port, auth) => oversized(port, 'POST', '/approvals/abc/approve', 100_000, auth),
  },
  {
    file: 'swarm-transport.ts', name: 'SwarmTransportServer',
    async start() {
      const t = new SwarmTransportServer({ port: 0, sharedSecret: secret(), maxBodyBytes: 4096 });
      await t.start();
      return { server: (t as unknown as { server: http.Server }).server, auth: {}, stop: () => t.stop() };
    },
    openBind: async () => new SwarmTransportServer({ port: 0, hostname: '0.0.0.0', allowUnauthenticated: true }).start(),
    probe: (port, h) => request(port, 'POST', '/', h, '{"jsonrpc":"2.0","id":"1","method":"run","params":{}}'),
    refused: (r) => /-3200[23]/.test(r.text),
    big: (port) => oversized(port, 'POST', '/', 100_000),
  },
  {
    file: 'control-plane.ts', name: 'ControlPlane', browser: true,
    async start() {
      const s = secret();
      const cp = new ControlPlane({ port: 0, secret: s });
      await cp.start();
      return { server: (cp as unknown as { server: http.Server }).server, auth: { Authorization: `Bearer ${s}` }, stop: () => cp.stop() };
    },
    openBind: async () => new ControlPlane({ port: 0, host: '0.0.0.0' }).start(),
    probe: (port, h) => request(port, 'GET', '/api/workspaces', h),
    refused: reject401,
    big: (port) => oversized(port, 'POST', '/login', 100_000, { 'Content-Type': 'application/x-www-form-urlencoded' }),
  },
  {
    file: 'dashboard-server.ts', name: 'DashboardServer', browser: true,
    async start() {
      const s = secret();
      const d = new DashboardServer(new TopologyTracker(), { port: 0, secret: s });
      await d.start();
      return { server: (d as unknown as { server: http.Server }).server, auth: { Authorization: `Bearer ${s}` }, stop: () => d.stop() };
    },
    openBind: async () => new DashboardServer(new TopologyTracker(), { port: 0, host: '0.0.0.0' }).start(),
    probe: (port, h) => request(port, 'GET', '/api/snapshot', h),
    refused: reject401,
    big: (port) => oversized(port, 'POST', '/login', 100_000, { 'Content-Type': 'application/x-www-form-urlencoded' }),
  },
  {
    file: 'work-tree-dashboard.ts', name: 'WorkTreeDashboard', browser: true,
    async start() {
      const s = secret();
      const d = new WorkTreeDashboard(new WorkTree('root', 'conf'), { port: 0, secret: s });
      await d.start();
      return { server: (d as unknown as { server: http.Server }).server, auth: { Authorization: `Bearer ${s}` }, stop: () => d.stop() };
    },
    openBind: async () => new WorkTreeDashboard(new WorkTree('root', 'open'), { port: 0, host: '0.0.0.0' }).start(),
    probe: (port, h) => request(port, 'GET', '/api/snapshot', h),
    refused: reject401,
    big: (port) => oversized(port, 'POST', '/login', 100_000, { 'Content-Type': 'application/x-www-form-urlencoded' }),
  },
  {
    file: 'mcp-transport-sse.ts', name: 'McpSseServer',
    async start() {
      const s = secret();
      const m = new McpSseServer(bridge, { port: 0, host: '127.0.0.1', secret: s, heartbeatMs: 0 });
      await m.listen();
      return { server: (m as unknown as { _server: http.Server })._server, auth: { Authorization: `Bearer ${s}` }, stop: () => m.close() };
    },
    openBind: async () => new McpSseServer(bridge, { port: 0, host: '0.0.0.0', heartbeatMs: 0 }).listen(),
    probe: (port, h) => request(port, 'POST', '/mcp', h, '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'),
    refused: reject401,
    big: (port, auth) => oversized(port, 'POST', '/mcp', 5 * 1024 * 1024, auth),
  },
  {
    file: 'mcp-transport-http.ts', name: 'McpStreamableServer',
    async start() {
      const s = secret();
      const m = new McpStreamableServer(bridge as never, { port: 0, host: '127.0.0.1', secret: s });
      await m.listen();
      return { server: (m as unknown as { _server: http.Server })._server, auth: { Authorization: `Bearer ${s}` }, stop: () => m.close() };
    },
    openBind: async () => new McpStreamableServer(bridge as never, { port: 0, host: '0.0.0.0' }).listen(),
    probe: (port, h) => request(port, 'POST', '/mcp', h, '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'),
    refused: reject401,
    big: (port, auth) => oversized(port, 'POST', '/mcp', 5 * 1024 * 1024, auth),
  },
  {
    file: 'perpetual/lease-authority.ts', name: 'LeaseAuthority',
    async start() {
      const runner = secret();
      const server = authority().startServer(0, { operator: secret(), runner });
      await listening(server);
      return { server, auth: { Authorization: `Bearer ${runner}` }, stop: () => new Promise((r) => server.close(() => r())) };
    },
    openBind: async () => authority().startServer(0, { operator: secret() }, { host: '0.0.0.0' }),
    probe: (port, h) => request(port, 'GET', '/v1/leases/lease_x/status', h),
    refused: reject401,
    big: (port, auth) => oversized(port, 'POST', '/v1/leases/issue', 100_000, auth),
  },
  {
    file: 'perpetual/egress-proxy.ts', name: 'EgressProxy',
    async start() {
      const a = authority();
      const decision = a.issue('run-conf', 'runner');
      if (!decision.granted || !decision.lease) throw new Error('could not issue a lease');
      const proxy = new EgressProxy({ authorityPublicKey: a.publicKey, isLeaseActive: async (id) => a.isLeaseActive(id), routes: [{ name: 'llm', upstream: 'http://127.0.0.1:9' }] });
      const server = proxy.startServer(0);
      await listening(server);
      return { server, auth: { 'X-Network-AI-Lease': encodeLeaseHeader(decision.lease) }, stop: () => new Promise((r) => server.close(() => r())) };
    },
    openBind: async () => new EgressProxy({ authorityPublicKey: generateSigningKeyPair().publicKey, isLeaseActive: async () => true, routes: [] }).startServer(0, { host: '0.0.0.0' }),
    probe: (port, h) => request(port, 'GET', '/llm/v1/models', h),
    refused: reject401,
    big: (port, auth) => oversized(port, 'POST', '/llm/v1/chat', 2 * 1024 * 1024, auth),
  },
  {
    file: 'legacy-shield/mediator.ts', name: 'LegacyMediator',
    async start() {
      const a = authority();
      const decision = a.issue('run-conf', 'runner');
      if (!decision.granted || !decision.lease) throw new Error('could not issue a lease');
      const server = legacyMediator(a).startServer(0);
      await listening(server);
      return { server, auth: { 'X-Network-AI-Lease': encodeLeaseHeader(decision.lease), 'Content-Type': 'application/json' }, stop: () => new Promise((r) => server.close(() => r())) };
    },
    openBind: async () => legacyMediator(authority()).startServer(0, { host: '0.0.0.0' }),
    probe: (port, h) => request(port, 'POST', '/v1/legacy', { 'Content-Type': 'application/json', ...h }, '{"template":"ping","values":{"n":1}}'),
    refused: (r) => r.status === 403 && /lease required/.test(r.text),
    big: (port, auth) => oversized(port, 'POST', '/v1/legacy', 400_000, auth),
  },
  {
    file: 'governance/escalation-server.ts', name: 'EscalationServer',
    async start() {
      const ledger = escalationLedger();
      const watcher = secret();
      const server = startEscalationServer(ledger, { port: 0, secrets: { operator: secret(), monitors: { watcher } } });
      await listening(server);
      return { server, auth: { Authorization: `Bearer ${watcher}` }, stop: async () => { await new Promise<void>((r) => server.close(() => r())); await ledger.close(); } };
    },
    openBind: async () => {
      const ledger = escalationLedger();
      try {
        startEscalationServer(ledger, { port: 0, host: '0.0.0.0', secrets: { operator: secret(), monitors: { watcher: secret() } } });
      } finally {
        await ledger.close();
      }
    },
    probe: (port, h) => request(port, 'POST', '/v1/reports', h, '{"id":"conformance-report-1","kind":"probe","severity":"low","subject":"x","summary":"x"}'),
    refused: reject401,
    big: (port, auth) => oversized(port, 'POST', '/v1/reports', 400_000, auth),
  },
  {
    file: 'mcp-influence.ts', name: 'InfluenceServer',
    async start() {
      const influence = new McpInfluence({ file: path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'nai-conf-')), 'influence.jsonl'), create: true, agents: ['ann'], operatorPublicKey: generateSigningKeyPair().publicKey, readEntry: () => null });
      const key = secret();
      const server = startInfluenceServer(influence, { port: 0, secret: key });
      await listening(server);
      return { server, auth: { Authorization: `Bearer ${key}` }, stop: async () => { await new Promise<void>((r) => server.close(() => r())); influence.close(); } };
    },
    // It has no option for another host (test-mcp-influence.ts checks the address), so this only tries it without a secret.
    openBind: async () => startInfluenceServer({} as McpInfluence, { port: 0, secret: '' }),
    probe: (port, h) => request(port, 'POST', '/v1/quarantine', h, '{"agentId":"ann","reason":"probe"}'),
    refused: reject401,
    big: (port, auth) => oversized(port, 'POST', '/v1/quarantine', 1_200_000, auth),
  },
];

/** A ledger in a directory of its own, for the table below. */
function escalationLedger(): EscalationLedger {
  return new EscalationLedger({
    file: path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'nai-conf-')), 'escalations.jsonl'), secret: secret(),
    directives: new DirectiveVerifier({ operatorKeys: [generateSigningKeyPair().publicKey] }), notify: () => undefined,
  });
}

/** A mediator with one read-only template, for the table below. */
function legacyMediator(a: LeaseAuthority): LegacyMediator {
  return new LegacyMediator({
    templates: [{ kind: 'sql', name: 'ping', effect: 'read', database: 'db', sql: 'SELECT 1 WHERE 1 = :n', params: [{ slot: 'n', check: { type: 'int', min: 1, max: 1 } }] }],
    databases: { db: { driver: async () => [] } }, workingDirectory: __dirname, authorityPublicKey: a.publicKey, leaseActive: (id) => a.isLeaseActive(id), plans: { check: () => null },
  });
}

/** Non-HTTP servers: checked separately. */
const NON_HTTP = new Set(['perpetual/vsock-relay.ts', 'perpetual/sandbox-selftest.ts']);

function discoverServers(): Set<string> {
  const found = new Set<string>();
  const lib = path.join(__dirname, 'lib');
  const walk = (dir: string) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) { walk(p); continue; }
      if (!e.name.endsWith('.ts') || e.name === 'server-guards.ts') continue;
      const src = fs.readFileSync(p, 'utf8');
      if (/createHardenedServer\(|\bcreateServer\(|\.on\(\s*'upgrade'/.test(src)) found.add(path.relative(lib, p).split(path.sep).join('/'));
    }
  };
  walk(lib);
  return found;
}

function testDiscovery(): void {
  section('Every server in lib/ is in the conformance table');
  const found = discoverServers();
  const known = new Set([...TABLE.map((e) => e.file), ...NON_HTTP]);
  const missing = [...found].filter((f) => !known.has(f));
  const stale = [...known].filter((f) => !found.has(f));
  assert(missing.length === 0, 'no server is missing from the table (add new servers here)', missing.join(', '));
  assert(stale.length === 0, 'no table entry points at a file without a server', stale.join(', '));
  const lib = path.join(__dirname, 'lib');
  const direct = [...found].filter((f) => !NON_HTTP.has(f) && /(?<![A-Za-z.])createServer\(/.test(fs.readFileSync(path.join(lib, f), 'utf8')));
  assert(direct.length === 0, 'every HTTP server is created by createHardenedServer, none directly', direct.join(', '));
}

async function testEntry(e: Entry): Promise<void> {
  section(`${e.name} (lib/${e.file})`);
  const openErr = await rejects(e.openBind);
  assert(/refus|requires|secret|allowRemote|authenticat/i.test(openErr), 'refuses an unauthenticated or unapproved non-loopback bind', openErr || 'did not throw');

  const s = await e.start();
  const port = portOf(s.server);
  try {
    assert(s.server.headersTimeout === 10_000 && s.server.requestTimeout === 30_000 && s.server.keepAliveTimeout === 5_000 && s.server.maxConnections > 0 && s.server.maxConnections <= 256,
      'slow-client timeouts and a connection cap are set', `headers=${s.server.headersTimeout} request=${s.server.requestTimeout} keepAlive=${s.server.keepAliveTimeout} maxConn=${s.server.maxConnections}`);

    const none = await e.probe(port, {});
    const wrong = await e.probe(port, BAD);
    assert(e.refused(none) && e.refused(wrong), 'missing and wrong credentials are refused', `${none.status} / ${wrong.status}`);

    if (e.big) {
      const big = await e.big(port, s.auth);
      assert(big.status === 413, 'an oversized body gets 413 without being buffered', String(big.status));
    }

    const results: number[] = [];
    for (const target of ['//%5B', '//[', 'http://[', '*']) results.push((await request(port, 'GET', target)).status);
    results.push((await raw(port, `GET / HTTP/1.1\r\nHost: [\r\nConnection: close\r\n\r\n`)).status);
    const alive = await e.probe(port, s.auth);
    assert(results.every((st) => st >= 400 && st < 500) && alive.status > 0, 'malformed targets and Host headers get 4xx and the server keeps running', `${results.join(',')} then ${alive.status}`);

    if (e.browser) {
      const rebound = await request(port, 'GET', '/api/health', { ...s.auth, Host: `evil.example:${port}` });
      const ws = await raw(port, `GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: https://evil.example\r\nAuthorization: ${s.auth.Authorization}\r\n\r\n`);
      assert(rebound.status === 403 && ws.status === 403, 'DNS-rebound Host and cross-site WebSocket Origin are refused', `${rebound.status} / ${ws.status}`);
    }
  } finally {
    await s.stop();
  }
}

async function testVsockRelay(): Promise<void> {
  section('VsockRelay (lib/perpetual/vsock-relay.ts) — Unix socket / named pipe');
  // The relay never reaches the lease transport here: the frame is refused first.
  const relay = new VsockRelay({ leases: {} as never, runIds: ['run-conf'] });
  const sock = process.platform === 'win32' ? `\\\\.\\pipe\\nai-conf-${randomBytes(6).toString('hex')}` : path.join(os.tmpdir(), `nai-conf-${randomBytes(6).toString('hex')}.sock`);
  const server = relay.listen(sock);
  await new Promise<void>((r) => server.once('listening', () => r()));
  try {
    assert(server.maxConnections > 0 && server.maxConnections <= 16, 'connection cap is set (local socket, no network)', String(server.maxConnections));
    const closed = await new Promise<boolean>((resolve) => {
      const c = net.connect(sock);
      const t = setTimeout(() => { c.destroy(); resolve(false); }, 3_000);
      c.on('connect', () => { const h = Buffer.alloc(4); h.writeUInt32BE(0xffffffff, 0); c.write(h); });
      c.on('close', () => { clearTimeout(t); resolve(true); });
      c.on('error', () => undefined);
    });
    assert(closed, 'an oversized frame length closes the connection (bounded decoder; fuzzed in test-perpetual-fuzz)');
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
}

async function testSharedHelpers(): Promise<void> {
  section('Shared helpers (lib/server-guards.ts)');
  assert(parseRequestTarget('/a/b?x=1#f')?.path === '/a/b' && parseRequestTarget('/a/b?x=1')?.query.get('x') === '1' && parseRequestTarget('/p?q=%20')?.search === '?q=%20', 'origin-form targets split into path, query, and raw search');
  assert(['//%5B', '//x', 'http://x/', '*', '', 'x'].every((t) => parseRequestTarget(t) === null) && parseRequestTarget('/' + 'a'.repeat(9000)) === null, 'absolute-form, authority-like, asterisk, empty, and over-long targets are refused');

  const bad = (s: string, opts?: { maxDepth?: number; allowEmpty?: boolean }) => { try { parseJsonObject(s, opts); return ''; } catch (e) { return e instanceof InvalidJsonBodyError ? e.message : `other: ${String(e)}`; } };
  assert(/not valid JSON/.test(bad('{')) && /JSON object/.test(bad('[]')) && /JSON object/.test(bad('null')) && /JSON object/.test(bad('"x"')), 'non-JSON and non-object bodies are refused');
  assert(/__proto__/.test(bad('{"a":{"b":[{"__proto__":{"x":1}}]}}')), 'a __proto__ key at any depth is refused');
  assert(/nested/.test(bad(JSON.stringify(JSON.parse('{"a":' .repeat(70) + '1' + '}'.repeat(70))))), 'nesting beyond 64 levels is refused');
  assert(Object.keys(parseJsonObject('', { allowEmpty: true })).length === 0 && parseJsonObject('{"ok":true}').ok === true, 'empty bodies are {} when allowed; normal objects pass');

  // Body reader: declared oversize is refused without reading; streamed oversize is refused and discarded.
  const server = createHardenedServer((req, res) => {
    void readRequestBody(req, 1024).then((b) => res.end(`ok ${b.length}`), (err) => {
      res.writeHead(err instanceof RequestBodyTooLargeError ? 413 : 400, { Connection: 'close' }).end();
    });
  }, { headersTimeoutMs: 1_000, requestTimeoutMs: 1_000, maxConnections: 2 });
  server.listen(0, '127.0.0.1');
  await listening(server);
  const port = portOf(server);
  try {
    assert((await oversized(port, 'POST', '/', 10_000)).status === 413, 'a declared Content-Length above the limit gets 413 at once');
    const chunked = await raw(port, `POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n`, `800\r\n${'a'.repeat(0x800)}\r\n0\r\n\r\n`);
    assert(chunked.status === 413, 'a streamed body above the limit gets 413', String(chunked.status));
    assert((await request(port, 'POST', '/', {}, 'x'.repeat(100))).text.includes('ok 100'), 'bodies within the limit are read whole');

    const t0 = Date.now();
    const slow = await raw(port, 'GET / HTTP/1.1\r\nHost: x\r\n', '', 8_000);
    const took = Date.now() - t0;
    assert(took < 4_000, 'a client that never finishes its headers is cut off (headers timeout, checked every second)', `${took} ms, status ${slow.status}`);

    const held: net.Socket[] = [];
    for (let i = 0; i < 2; i++) { const c = net.connect(port, '127.0.0.1'); c.on('error', () => undefined); held.push(c); }
    await sleep(200);
    const third = await raw(port, 'GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n', '', 2_000);
    held.forEach((c) => c.destroy());
    assert(third.status === 0, 'connections beyond maxConnections are dropped', String(third.status));
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
}

async function main(): Promise<void> {
  process.stdout.write('Server conformance — one attack set for every network server\n');
  testDiscovery();
  for (const e of TABLE) await testEntry(e);
  await testVsockRelay();
  await testSharedHelpers();
  process.stdout.write(`\n${passed + failed} checks — ${passed} passed, ${failed} failed\n`);
  if (failed > 0) {
    process.stdout.write(failures.map((f) => `  - ${f}`).join('\n') + '\n');
    process.exit(1);
  }
  process.stdout.write('ALL SERVER CONFORMANCE TESTS PASSED ✓\n');
  process.exit(0);
}

main().catch((err) => { process.stdout.write(`\nFATAL ${err instanceof Error ? err.stack : String(err)}\n`); process.exit(1); });
