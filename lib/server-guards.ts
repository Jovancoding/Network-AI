/**
 * Shared guards for Network-AI's HTTP and WebSocket servers.
 *
 * One implementation of each boundary check, so a fix reaches every server
 * that uses it (the 2026 advisories all hit a copy that a fix had missed):
 *
 * - **Servers** — {@link createHardenedServer} (slow-client timeouts,
 *   connection cap), {@link assertAuthenticatedBind} (no unauthenticated
 *   non-loopback bind), {@link readRequestBody} (size-capped body),
 *   {@link parseJsonObject} (the one JSON-body parser),
 *   {@link parseRequestTarget} (the one request-target parser).
 * - **Secrets** — {@link secretDigest} / {@link matchesSecret} compare
 *   SHA-256 digests with `timingSafeEqual` (GHSA-mv6j-6w7m-f6w2).
 * - **WebSocket frames** — {@link WsFrameReader} bounds every frame and the
 *   bytes buffered per connection, requires client masking, refuses the
 *   unused high half of 64-bit lengths, and returns every frame a chunk
 *   holds (GHSA-vcpg-f7j9-7hrc). {@link WsMessageRate} caps messages per
 *   connection.
 * - **Dashboard sign-in** — {@link DashboardAuth}: a non-loopback bind needs
 *   a secret; non-browser clients send `Authorization: Bearer <secret>`,
 *   browsers sign in through a single-use link or a login form and receive
 *   an `HttpOnly; SameSite=Strict` session cookie that the WebSocket
 *   handshake carries (GHSA-wxq3-qcg9-f8w2).
 *
 * @module ServerGuards
 */

import { createHash, randomBytes, timingSafeEqual } from 'crypto';
import { createServer, type IncomingMessage, type RequestListener, type Server, type ServerResponse } from 'http';
import { isLoopbackHost } from './http-guards';

// ── HTTP servers ─────────────────────────────────────────────────────────────

/** Limits for {@link createHardenedServer}. */
export interface HardenedServerOptions {
  /** Time allowed to receive the request headers (default 10 s) */
  headersTimeoutMs?: number;
  /** Time allowed to receive a whole request, headers and body (default 30 s) */
  requestTimeoutMs?: number;
  /** Idle time before a keep-alive connection is closed (default 5 s) */
  keepAliveTimeoutMs?: number;
  /** Most simultaneous connections, including upgraded WebSockets (default 256) */
  maxConnections?: number;
  /** Largest request header block in bytes (default: Node's 16 KiB) */
  maxHeaderSize?: number;
}

/** Defaults applied by {@link createHardenedServer}. */
export const HARDENED_SERVER_DEFAULTS = Object.freeze({
  headersTimeoutMs: 10_000,
  requestTimeoutMs: 30_000,
  keepAliveTimeoutMs: 5_000,
  maxConnections: 256,
  maxHeadersCount: 100,
});

/**
 * Create an HTTP server with slow-client timeouts and a connection cap.
 * Every Network-AI HTTP server is created here, so a slow or idle client
 * cannot hold connections open (Node's defaults allow 60 s for headers and
 * 5 min for a request) and one peer cannot exhaust connections.
 */
export function createHardenedServer(handler: RequestListener, opts: HardenedServerOptions = {}): Server {
  const headersTimeout = opts.headersTimeoutMs ?? HARDENED_SERVER_DEFAULTS.headersTimeoutMs;
  const requestTimeout = opts.requestTimeoutMs ?? HARDENED_SERVER_DEFAULTS.requestTimeoutMs;
  if (!Number.isInteger(headersTimeout) || headersTimeout < 1_000 || !Number.isInteger(requestTimeout) || requestTimeout < headersTimeout || requestTimeout > 10 * 60_000) {
    throw new TypeError('createHardenedServer: need 1 s <= headersTimeoutMs <= requestTimeoutMs <= 10 min');
  }
  const server = createServer({
    headersTimeout,
    requestTimeout,
    keepAliveTimeout: opts.keepAliveTimeoutMs ?? HARDENED_SERVER_DEFAULTS.keepAliveTimeoutMs,
    // Node only checks the timeouts above on this interval (default 30 s).
    connectionsCheckingInterval: 1_000,
    ...(opts.maxHeaderSize !== undefined ? { maxHeaderSize: opts.maxHeaderSize } : {}),
  }, handler);
  server.maxConnections = opts.maxConnections ?? HARDENED_SERVER_DEFAULTS.maxConnections;
  server.maxHeadersCount = HARDENED_SERVER_DEFAULTS.maxHeadersCount;
  return server;
}

/**
 * Refuse to serve an unauthenticated server on anything but loopback.
 * @throws Error naming the server and how to fix it.
 */
export function assertAuthenticatedBind(serverName: string, host: string, authenticated: boolean, fix: string): void {
  if (!authenticated && !isLoopbackHost(host)) {
    throw new Error(`${serverName}: refusing to bind ${host} without authentication. ${fix}`);
  }
}

/** A request body was larger than allowed; answer 413 (with `Connection: close`). */
export class RequestBodyTooLargeError extends Error {
  readonly status = 413;
  constructor(readonly limit: number) {
    super(`request body exceeds ${limit} bytes`);
    this.name = 'RequestBodyTooLargeError';
  }
}

/**
 * Read a request body of at most `maxBytes`. A declared or actual size above
 * the limit rejects with {@link RequestBodyTooLargeError}; the rest of the
 * body is discarded (not buffered) and the server's request timeout bounds
 * how long a client can keep sending.
 */
export function readRequestBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  if (!Number.isInteger(maxBytes) || maxBytes < 0 || maxBytes > 64 * 1024 * 1024) throw new TypeError('readRequestBody: maxBytes must be 0–64 MiB');
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers['content-length']);
    if (Number.isFinite(declared) && declared > maxBytes) {
      req.resume();
      reject(new RequestBodyTooLargeError(maxBytes));
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let tooLarge = false;
    req.on('data', (chunk: Buffer) => {
      if (tooLarge) return;
      size += chunk.length;
      if (size > maxBytes) {
        tooLarge = true;
        chunks.length = 0;
        reject(new RequestBodyTooLargeError(maxBytes));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => { if (!tooLarge) resolve(Buffer.concat(chunks)); });
    req.on('error', (err) => { if (!tooLarge) reject(err); });
  });
}

/** A JSON body was not valid for this endpoint. */
export class InvalidJsonBodyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidJsonBodyError';
  }
}

/**
 * The one parser for JSON request bodies: must be a JSON object, nested at
 * most `maxDepth` levels (default 64), with no `__proto__` key anywhere (code
 * that copies the value could otherwise change an object's prototype).
 * An empty body is `{}` when `allowEmpty` is set.
 * @throws InvalidJsonBodyError
 */
export function parseJsonObject(text: string, opts: { maxDepth?: number; allowEmpty?: boolean } = {}): Record<string, unknown> {
  if (text.length === 0 && opts.allowEmpty) return {};
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new InvalidJsonBodyError('body is not valid JSON');
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new InvalidJsonBodyError('body must be a JSON object');
  const maxDepth = opts.maxDepth ?? 64;
  const stack: [unknown, number][] = [[value, 1]];
  while (stack.length > 0) {
    const [node, depth] = stack.pop() as [unknown, number];
    if (node === null || typeof node !== 'object') continue;
    if (depth > maxDepth) throw new InvalidJsonBodyError(`body is nested more than ${maxDepth} levels`);
    if (Array.isArray(node)) {
      for (const v of node) stack.push([v, depth + 1]);
      continue;
    }
    for (const key of Object.keys(node)) {
      if (key === '__proto__') throw new InvalidJsonBodyError('body contains a __proto__ key');
      stack.push([(node as Record<string, unknown>)[key], depth + 1]);
    }
  }
  return value as Record<string, unknown>;
}

// ── Secrets ──────────────────────────────────────────────────────────────────

/** SHA-256 of a secret; compare digests, never raw strings, so length and content leak no timing. */
export function secretDigest(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

/** Constant-time check of `candidate` against a {@link secretDigest}. Fails closed on missing input. */
export function matchesSecret(candidate: string | null | undefined, digest: Buffer | null | undefined): boolean {
  if (typeof candidate !== 'string' || candidate.length === 0 || !digest || digest.length !== 32) return false;
  return timingSafeEqual(secretDigest(candidate), digest);
}

/** Token from an `Authorization: Bearer <token>` header, or `null`. */
export function bearerToken(req: IncomingMessage): string | null {
  const header = req.headers['authorization'];
  if (typeof header !== 'string' || header.length > 4096) return null;
  const m = /^Bearer[ \t]+(\S+)[ \t]*$/i.exec(header);
  return m ? m[1] : null;
}

/**
 * Split a request target into path and query without `new URL` (which throws
 * on targets like `//%5B` and would let the target choose a host). Returns
 * `null` for anything but an origin-form target (`/path?query`, one leading
 * slash, at most 8 KiB) — answer 400. `search` is the raw query including
 * `?` (or `''`), for forwarding unchanged.
 */
export function parseRequestTarget(target: string | undefined): { path: string; query: URLSearchParams; search: string } | null {
  const raw = target ?? '/';
  if (raw.length > 8192 || raw[0] !== '/' || raw[1] === '/') return null;
  const q = raw.indexOf('?');
  const path = q < 0 ? raw : raw.slice(0, q);
  const hash = path.indexOf('#');
  const search = q < 0 ? '' : raw.slice(q);
  return { path: hash < 0 ? path : path.slice(0, hash), query: new URLSearchParams(search), search };
}

// ── WebSocket frames (RFC 6455, server side) ─────────────────────────────────

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

/** `Sec-WebSocket-Accept` value for a client key. */
export function websocketAcceptKey(key: string): string {
  return createHash('sha1').update(key + WS_GUID).digest('base64');
}

/** Encode an unmasked server frame (`opcode` 0x1 text by default). */
export function encodeWsFrame(data: string | Buffer, opcode = 0x01): Buffer {
  const payload = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  const len = payload.length;
  let header: Buffer;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[1] = 127;
    header.writeUInt32BE(Math.floor(len / 0x1_0000_0000), 2);
    header.writeUInt32BE(len >>> 0, 6);
  }
  header[0] = 0x80 | (opcode & 0x0f);
  return Buffer.concat([header, payload]);
}

/** Close frame with a status code (RFC 6455 §7.4). */
export function encodeWsClose(code = 1000): Buffer {
  const body = Buffer.alloc(2);
  body.writeUInt16BE(code, 0);
  return encodeWsFrame(body, 0x08);
}

/** One complete client frame. */
export interface WsFrame {
  /** 0x1 text, 0x2 binary, 0x8 close, 0x9 ping, 0xA pong */
  opcode: number;
  payload: Buffer;
}

/** A client broke the protocol or a limit; close the connection with {@link closeCode}. */
export class WsProtocolError extends Error {
  constructor(readonly closeCode: number, message: string) {
    super(message);
    this.name = 'WsProtocolError';
  }
}

/** Limits for {@link WsFrameReader}. */
export interface WsFrameReaderOptions {
  /** Largest payload accepted (default 64 KiB; the dashboards only receive short JSON commands) */
  maxFrameBytes?: number;
}

/**
 * Incremental, bounded reader for client-to-server WebSocket frames.
 *
 * A frame's declared length is checked as soon as its header arrives, so a
 * connection never buffers more than one maximum-size frame plus a header.
 * Fragmented messages and extensions are refused (no extension is ever
 * negotiated, and browsers send short messages whole).
 */
export class WsFrameReader {
  private buf: Buffer = Buffer.alloc(0);
  private readonly maxFrame: number;

  constructor(opts: WsFrameReaderOptions = {}) {
    this.maxFrame = opts.maxFrameBytes ?? 64 * 1024;
    if (!Number.isInteger(this.maxFrame) || this.maxFrame < 125 || this.maxFrame > 16 * 1024 * 1024) {
      throw new TypeError('WsFrameReader: maxFrameBytes must be between 125 and 16 MiB');
    }
  }

  /**
   * Add received bytes and return every frame now complete (possibly none).
   * @throws WsProtocolError on a protocol violation or an oversized frame.
   */
  push(chunk: Buffer): WsFrame[] {
    this.buf = this.buf.length === 0 ? chunk : Buffer.concat([this.buf, chunk]);
    const frames: WsFrame[] = [];
    for (;;) {
      const frame = this.next();
      if (!frame) break;
      frames.push(frame);
    }
    return frames;
  }

  private next(): WsFrame | null {
    const b = this.buf;
    if (b.length < 2) return null;
    const fin = (b[0] & 0x80) !== 0;
    const opcode = b[0] & 0x0f;
    if ((b[0] & 0x70) !== 0) throw new WsProtocolError(1002, 'reserved bits set');
    if (![0x01, 0x02, 0x08, 0x09, 0x0a].includes(opcode)) throw new WsProtocolError(1002, `unsupported opcode ${opcode}`);
    if (!fin) throw new WsProtocolError(1003, 'fragmented messages are not accepted');
    if ((b[1] & 0x80) === 0) throw new WsProtocolError(1002, 'client frames must be masked');
    let len = b[1] & 0x7f;
    let offset = 2;
    if (len === 126) {
      if (b.length < 4) return null;
      len = b.readUInt16BE(2);
      offset = 4;
    } else if (len === 127) {
      if (b.length < 10) return null;
      if (b.readUInt32BE(2) !== 0) throw new WsProtocolError(1009, 'frame too large');
      len = b.readUInt32BE(6);
      offset = 10;
    }
    if (opcode >= 0x08 && len > 125) throw new WsProtocolError(1002, 'control frame too large');
    if (len > this.maxFrame) throw new WsProtocolError(1009, 'frame too large');
    if (b.length < offset + 4 + len) return null;
    const mask = b.subarray(offset, offset + 4);
    const start = offset + 4;
    const payload = Buffer.allocUnsafe(len);
    for (let i = 0; i < len; i++) payload[i] = b[start + i] ^ mask[i & 3];
    this.buf = b.subarray(start + len);
    return { opcode, payload };
  }
}

/** Sliding-window cap on messages per connection. */
export class WsMessageRate {
  private readonly times: number[] = [];

  constructor(private readonly maxMessages = 100, private readonly windowMs = 10_000, private readonly now: () => number = Date.now) {}

  /** Record one message; `false` when the connection is over its limit. */
  allow(): boolean {
    const t = this.now();
    while (this.times.length > 0 && t - this.times[0] >= this.windowMs) this.times.shift();
    if (this.times.length >= this.maxMessages) return false;
    this.times.push(t);
    return true;
  }
}

// ── Dashboard sign-in ────────────────────────────────────────────────────────

/** Options for {@link DashboardAuth}. */
export interface DashboardAuthOptions {
  /** Shared secret (at least 16 characters). Without it the dashboard binds loopback only and needs no sign-in. */
  secret?: string;
  /** Name of the server, for error messages */
  serverName: string;
  /** Session lifetime (default 12 h) */
  sessionTtlMs?: number;
  /** Add `Secure` to the session cookie (set when the dashboard is served over HTTPS) */
  secureCookie?: boolean;
  now?: () => number;
}

const MAX_SESSIONS = 256;
const MAX_LOGIN_TOKENS = 32;
const MAX_FAILED_LOGINS_PER_MINUTE = 20;
const SECURITY_HEADERS = {
  'Cache-Control': 'no-store',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
} as const;

function cookieValue(req: IncomingMessage, name: string): string | null {
  const header = req.headers['cookie'];
  if (typeof header !== 'string' || header.length > 8192) return null;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

/** Whether `Origin` or `Referer` names another host or port than the request's own `Host`. */
function cameFromElsewhere(req: IncomingMessage): boolean {
  return [req.headers['origin'], req.headers['referer']].some((from) => {
    if (typeof from !== 'string') return false;
    try {
      return new URL(from).host !== (req.headers['host'] ?? '').toLowerCase();
    } catch {
      return true;
    }
  });
}

/** A signed-in browser: when it expires, and how to close its live connections. */
interface DashboardSession {
  expires: number;
  readonly connections: Set<() => void>;
}

/**
 * Sign-in for the browser dashboards (`ControlPlane`, `DashboardServer`,
 * `WorkTreeDashboard`).
 *
 * Without a secret, {@link assertBindAllowed} refuses any non-loopback bind
 * and requests need no credentials (unchanged loopback behaviour). With a
 * secret, every page, API call, and WebSocket handshake needs either
 * `Authorization: Bearer <secret>` or a session cookie obtained at
 * `/login` — with the secret in a form, or with a single-use link from
 * {@link createLoginToken} (the secret itself never goes in a URL).
 *
 * `/logout` ends the session on the server, so a copy of its cookie stops
 * working, and closes the WebSockets opened with it. `/logout?all=1` (from a
 * signed-in browser) and {@link endAllSessions} do this for every session.
 */
export class DashboardAuth {
  /** Whether sign-in is required */
  readonly enabled: boolean;
  private readonly digest: Buffer | null;
  private readonly sessions = new Map<string, DashboardSession>();
  private readonly loginTokens = new Map<string, number>();
  private readonly failedLogins: number[] = [];
  private readonly ttl: number;
  private readonly now: () => number;
  private cookieName = 'nai_session';

  constructor(private readonly opts: DashboardAuthOptions) {
    const s = opts.secret;
    if (s !== undefined && (typeof s !== 'string' || s.length < 16 || s.length > 1024)) {
      throw new TypeError(`${opts.serverName}: secret must be 16–1024 characters`);
    }
    this.enabled = typeof s === 'string';
    this.digest = this.enabled ? secretDigest(s as string) : null;
    this.ttl = opts.sessionTtlMs ?? 12 * 60 * 60_000;
    if (!Number.isInteger(this.ttl) || this.ttl < 60_000 || this.ttl > 30 * 24 * 60 * 60_000) {
      throw new TypeError(`${opts.serverName}: sessionTtlMs must be between 1 minute and 30 days`);
    }
    this.now = opts.now ?? Date.now;
  }

  /**
   * Refuse a non-loopback bind without a secret (GHSA-wxq3-qcg9-f8w2).
   * @throws Error naming the server and the fix.
   */
  assertBindAllowed(host: string): void {
    if (!this.enabled && !isLoopbackHost(host)) {
      throw new Error(`${this.opts.serverName}: refusing to bind ${host} without a secret. Set the secret option (or bind 127.0.0.1); without one anyone who can reach the port reads the dashboard data.`);
    }
  }

  /** Name the session cookie after the bound port, so dashboards on one host do not collide. */
  bindPort(port: number): void {
    this.cookieName = `nai_session_${port}`;
  }

  /**
   * Create a single-use sign-in token (default lifetime 5 minutes). Open
   * `/login?token=<token>` in a browser to receive a session cookie.
   * @throws Error when sign-in is not enabled.
   */
  createLoginToken(ttlMs = 5 * 60_000): string {
    if (!this.enabled) throw new Error(`${this.opts.serverName}: no secret configured; sign-in is not needed`);
    if (!Number.isInteger(ttlMs) || ttlMs < 10_000 || ttlMs > 60 * 60_000) throw new TypeError('login token lifetime must be between 10 s and 1 h');
    this.prune();
    if (this.loginTokens.size >= MAX_LOGIN_TOKENS) this.loginTokens.delete(this.loginTokens.keys().next().value as string);
    const token = randomBytes(32).toString('base64url');
    this.loginTokens.set(secretDigest(token).toString('hex'), this.now() + ttlMs);
    return token;
  }

  /** Whether `req` carries the secret or a live session. Always true when sign-in is disabled. */
  isAuthorized(req: IncomingMessage): boolean {
    if (!this.enabled) return true;
    if (matchesSecret(bearerToken(req), this.digest)) return true;
    return this.liveSessionKey(req) !== null;
  }

  /**
   * Tie a long-lived connection (a WebSocket) to the session it was opened
   * with: `close` runs once when that session ends by sign-out, expiry, or
   * eviction. Returns a function to call when the connection closes by itself.
   * Connections authorised only by the bearer secret have no session.
   */
  bindConnection(req: IncomingMessage, close: () => void): () => void {
    const key = this.enabled ? this.liveSessionKey(req) : null;
    const session = key === null ? undefined : this.sessions.get(key);
    if (!session) {
      // The session expired since the handshake was authorised.
      if (this.enabled && !matchesSecret(bearerToken(req), this.digest)) setImmediate(close);
      return () => { /* nothing to release */ };
    }
    session.connections.add(close);
    return () => { session.connections.delete(close); };
  }

  /** End every session, close their live connections, and void unused sign-in links. */
  endAllSessions(): void {
    this.loginTokens.clear();
    for (const key of [...this.sessions.keys()]) this.endSession(key);
  }

  /** End sessions that have expired, closing their live connections. Servers call this periodically. */
  endExpiredSessions(): void {
    this.prune();
  }

  /** Key of the unexpired session named by the request's cookie, or `null`. */
  private liveSessionKey(req: IncomingMessage): string | null {
    const cookie = cookieValue(req, this.cookieName);
    if (!cookie || cookie.length > 128) return null;
    const key = secretDigest(cookie).toString('hex');
    const session = this.sessions.get(key);
    if (!session) return null;
    if (session.expires <= this.now()) {
      this.endSession(key);
      return null;
    }
    return key;
  }

  private endSession(key: string): void {
    const session = this.sessions.get(key);
    if (!session) return;
    this.sessions.delete(key);
    for (const close of [...session.connections]) {
      try { close(); } catch { /* already closed */ }
    }
    session.connections.clear();
  }

  /**
   * Serve `/login` and `/logout`. Returns `true` when the request was one of
   * them (the response is then handled, possibly asynchronously).
   */
  handleLogin(req: IncomingMessage, res: ServerResponse, path: string, query: URLSearchParams): boolean {
    if (!this.enabled || (path !== '/login' && path !== '/logout')) return false;
    if (path === '/logout') {
      // SameSite=Strict keeps the cookie off cross-site requests, but not off those
      // from another port of this host. Browsers name both in Sec-Fetch-Site, but
      // send it only over HTTPS or to localhost; otherwise use Origin and Referer.
      const site = req.headers['sec-fetch-site'];
      if (site !== undefined ? site !== 'same-origin' && site !== 'none' : cameFromElsewhere(req)) {
        res.writeHead(403, SECURITY_HEADERS).end();
        return true;
      }
      if (!['GET', 'POST'].includes((req.method ?? 'GET').toUpperCase())) {
        res.writeHead(405, { ...SECURITY_HEADERS, Allow: 'GET, POST' }).end();
        return true;
      }
      // Who is asking is decided first and only from the cookie or the secret;
      // the query then chooses how much an authorized caller ends.
      if (this.isAuthorized(req)) {
        const own = this.liveSessionKey(req);
        if (query.get('all') === '1') this.endAllSessions();
        else if (own !== null) this.endSession(own);
      }
      res.writeHead(303, { ...SECURITY_HEADERS, Location: '/login', 'Set-Cookie': `${this.cookieName}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${this.opts.secureCookie ? '; Secure' : ''}` }).end();
      return true;
    }
    const method = (req.method ?? 'GET').toUpperCase();
    if (method === 'POST') {
      this.acceptSignInForm(req, res);
      return true;
    }
    if (method !== 'GET') {
      res.writeHead(405, { ...SECURITY_HEADERS, Allow: 'GET, POST' }).end();
      return true;
    }
    // The only decision is server-side: whether this exact single-use link was issued and is unexpired.
    if (this.redeemSignInLink(query.get('token'))) {
      this.startSession(res);
      return true;
    }
    const linkGiven = query.has('token');
    this.signInPage(res, linkGiven ? 401 : 200, linkGiven ? 'This sign-in link is invalid, expired, or already used.' : undefined);
    return true;
  }

  /** Consume a single-use sign-in link; `true` only if it was issued here and has not expired. */
  private redeemSignInLink(token: string | null): boolean {
    if (token === null || token.length > 128) return false;
    const key = secretDigest(token).toString('hex');
    const expires = this.loginTokens.get(key);
    this.loginTokens.delete(key);
    return expires !== undefined && expires > this.now();
  }

  /** Check a submitted sign-in form (rate-limited, 4 KiB body cap) and start a session on the right secret. */
  private acceptSignInForm(req: IncomingMessage, res: ServerResponse): void {
    if (this.tooManyFailures()) {
      res.writeHead(429, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain', 'Retry-After': '60', Connection: 'close' }).end('Too many failed sign-in attempts; try again in a minute.');
      req.resume();
      return;
    }
    readRequestBody(req, 4096).then((body) => {
      const secret = new URLSearchParams(body.toString('utf8')).get('secret');
      if (matchesSecret(secret, this.digest)) {
        this.startSession(res);
        return;
      }
      this.failedLogins.push(this.now());
      this.signInPage(res, 401, 'Wrong secret.');
    }, (err: unknown) => {
      if (res.headersSent) return;
      res.writeHead(err instanceof RequestBodyTooLargeError ? 413 : 400, { ...SECURITY_HEADERS, Connection: 'close' }).end();
    });
  }

  /** Answer an unauthenticated request: browsers go to `/login`, API clients get 401. */
  reject(req: IncomingMessage, res: ServerResponse, path: string): void {
    const wantsHtml = (path === '/' || path === '/index.html') && (req.method ?? 'GET').toUpperCase() === 'GET';
    if (wantsHtml) {
      res.writeHead(303, { ...SECURITY_HEADERS, Location: '/login' }).end();
      return;
    }
    res.writeHead(401, { ...SECURITY_HEADERS, 'Content-Type': 'application/json', 'WWW-Authenticate': 'Bearer realm="network-ai"' });
    res.end(JSON.stringify({ error: 'Unauthorized', message: 'Sign in at /login or send Authorization: Bearer <secret>' }));
  }

  private startSession(res: ServerResponse): void {
    this.prune();
    if (this.sessions.size >= MAX_SESSIONS) this.endSession(this.sessions.keys().next().value as string);
    const session = randomBytes(32).toString('base64url');
    this.sessions.set(secretDigest(session).toString('hex'), { expires: this.now() + this.ttl, connections: new Set() });
    const cookie = `${this.cookieName}=${session}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.floor(this.ttl / 1000)}${this.opts.secureCookie ? '; Secure' : ''}`;
    res.writeHead(303, { ...SECURITY_HEADERS, Location: '/', 'Set-Cookie': cookie }).end();
  }

  private signInPage(res: ServerResponse, status: number, error?: string): void {
    const html = `<!doctype html><html><head><meta charset="utf-8"><title>Network-AI sign-in</title>`
      + `<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}`
      + `form{background:#1e293b;padding:2rem;border-radius:8px;min-width:280px}input,button{width:100%;box-sizing:border-box;padding:.6rem;margin-top:.6rem;border-radius:4px;border:1px solid #334155}`
      + `button{background:#2563eb;color:#fff;border:0;cursor:pointer}.e{color:#f87171}</style></head><body>`
      + `<form method="post" action="/login"><strong>${escapeHtml(this.opts.serverName)}</strong>`
      + (error ? `<p class="e">${escapeHtml(error)}</p>` : '')
      + `<input type="password" name="secret" placeholder="Dashboard secret" autocomplete="current-password" required autofocus>`
      + `<button type="submit">Sign in</button></form></body></html>`;
    res.writeHead(status, {
      ...SECURITY_HEADERS,
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
    });
    res.end(html);
  }

  private tooManyFailures(): boolean {
    const t = this.now();
    while (this.failedLogins.length > 0 && t - this.failedLogins[0] >= 60_000) this.failedLogins.shift();
    return this.failedLogins.length >= MAX_FAILED_LOGINS_PER_MINUTE;
  }

  private prune(): void {
    const t = this.now();
    for (const [k, s] of [...this.sessions]) if (s.expires <= t) this.endSession(k);
    for (const [k, exp] of this.loginTokens) if (exp <= t) this.loginTokens.delete(k);
  }
}
