/**
 * Perpetual Runtime — Egress Proxy (runs in its own process).
 *
 * The only network path for agents. Agents never hold API keys: they call
 * `http://<proxy>/<route>/<path>` with their signed lease in the
 * `X-Network-AI-Lease` header. The proxy verifies the lease signature, asks
 * the authority whether it is still active (revocation, pause), checks the
 * route against the lease scope, injects the real credential, and scrubs
 * credential values and cookies from the response. Without a valid lease,
 * nothing leaves.
 *
 * Phase 1 is gateway-style (named routes to fixed upstreams). There is no
 * CONNECT tunnelling and no TLS interception.
 *
 * With `requirePqTls`, every upstream connection must negotiate hybrid
 * post-quantum key exchange (TLS 1.3, `X25519MLKEM768`), so recorded
 * provider traffic cannot be decrypted later by a quantum attacker. The
 * proxy refuses to start on a Node.js build that cannot offer it, or with a
 * plain `http://` route, and never falls back to classical key exchange.
 *
 * @module EgressProxy
 */

import type { IncomingMessage, ServerResponse, Server } from 'http';
import { randomUUID } from 'crypto';
import * as https from 'https';
import * as zlib from 'zlib';
import { isLoopbackHost } from '../http-guards';
import { createHardenedServer, parseJsonObject, parseRequestTarget, readRequestBody, RequestBodyTooLargeError } from '../server-guards';
import { verifyLeaseWith } from './lease-guard';
import { PQ_TLS_GROUP, postQuantumTlsSupported } from './pq-tls';
import type { SignedLease } from './types';
import { recordedBody, type ConversationEntry, type ConversationRecorder } from './conversation-log';
import type { PublicKeyLike } from '../pq-crypto';
import { cautionFor } from '../caution';
import { governorVerdict, type ActionGovernor } from '../defence/blast-radius';

/** One upstream an agent may reach by name. */
export interface EgressRoute {
  /** Route name; must appear in the lease's `scope.destinations` */
  name: string;
  /** Upstream base URL, e.g. `https://api.openai.com` */
  upstream: string;
  /** Credential injected on every forwarded request; the value never reaches the agent */
  credential?: { header: string; value: () => string; prefix?: string };
  /** Allowed HTTP methods (default GET, POST) */
  methods?: readonly string[];
  /** Allowed upstream path prefixes (default: all) */
  pathPrefixes?: readonly string[];
  /**
   * Request headers of the agent that may be passed on, besides `Accept` and
   * `Content-Type`. `[]` passes only those two. Without this list, other
   * headers pass too, and {@link EgressEvent.unlistedHeaders} names them.
   * Claims such as `X-Forwarded-User` pass only when listed, or with
   * {@link EgressProxyOptions.allowClaimHeaders}. The lease,
   * cookies, `Authorization`, and connection headers never pass.
   */
  forwardHeaders?: readonly string[];
  /**
   * Credentials that the agent brings itself: `'refuse'` (default) does not pass
   * on headers such as `X-Api-Key`, and refuses an address with one, such as
   * `?api_key=…`. Otherwise an agent could work with an account that is not
   * yours. `'allow'` passes both. A header in `forwardHeaders` always passes.
   */
  agentCredentials?: 'refuse' | 'allow';
  /** Longest path with query that is passed on, in characters: data can be sent out in an address too. Above 8,192 every address is refused. */
  maxUrlLength?: number;
  /**
   * Financial route: every request must carry a JSON body with a numeric amount
   * at `amountField` (dot path, in USD). Requests above `maxPerRequestUsd`, or
   * that would take a run past `maxPerRunUsd`, are refused here, outside the agent.
   */
  financial?: { amountField: string; maxPerRequestUsd: number; maxPerRunUsd: number };
  /**
   * Store every request and answer of this route with {@link EgressProxyOptions.recorder},
   * for example on the route to an AI model. A request that cannot be stored is
   * not forwarded, and an answer that cannot be stored is not returned.
   */
  record?: boolean;
  /**
   * A run under caution (`lib/caution.ts`) gets no answer from this route,
   * unless this is `'allow'`: set it on the route to the agent's own AI model.
   */
  duringCaution?: 'refuse' | 'allow';
}

/** One proxy decision, for the audit trail. */
export interface EgressEvent {
  at: number;
  /** control = an operator action (run block, credential revoke or rotation), not an agent request */
  outcome: 'forwarded' | 'denied' | 'error' | 'control';
  route?: string;
  leaseId?: string;
  runId?: string;
  status?: number;
  reason?: string;
  /**
   * Names of agent headers that `forwardHeaders` does not list. Without a list they were passed on, except
   * claims such as `X-Forwarded-User`, which are dropped unless `allowClaimHeaders` is on.
   */
  unlistedHeaders?: readonly string[];
  /** Names of headers with a credential of the agent that were not passed on */
  agentCredentials?: readonly string[];
  /** Hash of the last entry stored for this exchange (routes with `record`) */
  recordHash?: string;
}

/** Constructor options for {@link EgressProxy}. */
export interface EgressProxyOptions {
  /** Single-authority mode */
  authorityPublicKey?: PublicKeyLike;
  /** k-of-n mode: every forwarded request needs a lease signed by `authorityThreshold` of these keys */
  authorityPublicKeys?: readonly PublicKeyLike[];
  authorityThreshold?: number;
  /** Revocation check against the authority (e.g. `HttpLeaseTransport.isActive`); receives the lease's run id */
  isLeaseActive: (leaseId: string, runId?: string) => Promise<boolean>;
  routes: readonly EgressRoute[];
  /**
   * Turn off the protection against made-up claims (default false). Headers such
   * as `X-Forwarded-User` and `X-HTTP-Method-Override` from the agent then pass on
   * routes without {@link EgressRoute.forwardHeaders}, as they did up to 8.5. A
   * service may believe that they come from you, or let such a header get around
   * `methods` and `pathPrefixes`.
   */
  allowClaimHeaders?: boolean;
  /** How long a positive status check is cached (default 2 s) */
  statusCacheMs?: number;
  /** Max forwarded requests per lease per minute (default 120) */
  ratePerMinute?: number;
  /** Max request body forwarded (default 1 MiB) */
  maxRequestBytes?: number;
  /** Max response body returned (default 10 MiB) */
  maxResponseBytes?: number;
  /** Upstream timeout (default 30 s) */
  timeoutMs?: number;
  /**
   * Require hybrid post-quantum TLS (TLS 1.3 + `X25519MLKEM768`) on every
   * upstream connection (default false). The constructor throws when this
   * Node.js build cannot offer it (needs OpenSSL 3.5+, e.g. Node 22.20+ / 24)
   * or a route is not `https://`; an upstream that only does classical key
   * exchange is refused (502), never used.
   */
  requirePqTls?: boolean;
  /** Extra trusted CA certificates (PEM) for private upstreams; used with `requirePqTls` */
  pqTlsCa?: string | Buffer;
  /** Decoy credentials (`TripwireSet`); any request carrying one is refused and never forwarded, and an answer with one is not given to the agent */
  tripwires?: { scan(value: unknown): readonly { label: string }[] };
  /** Called on every tripwire hit (wire to the authority as the proxy's own sentry identity) */
  onTripwire?: (hit: { label: string; route?: string; runId?: string; leaseId?: string }) => void;
  /**
   * Block a run in this proxy on its first tripwire hit, so it cannot try
   * again before the authority revokes it (default true). Undo with
   * {@link EgressProxy.unblockRun} after a human review.
   */
  blockRunOnTripwire?: boolean;
  /**
   * Blast-radius governor (`BlastRadiusGovernor`); asked before every forward
   * with the run id as the agent id, the route as destination, the credential
   * route as secret, and the size of the body and the query as bytes out. A refusal answers 429.
   */
  governor?: ActionGovernor;
  /** Where routes with `record: true` are stored, e.g. `FileConversationLog` */
  recorder?: ConversationRecorder;
  onEvent?: (event: EgressEvent) => void;
  now?: () => number;
}

const LEASE_HEADER = 'x-network-ai-lease';
/**
 * Max HTTP header bytes the proxy server accepts — room for a lease with a
 * full 16-authority hybrid quorum. Set the same `maxHeaderSize` when mounting
 * {@link EgressProxy.httpHandler} on your own server.
 */
export const LEASE_HEADER_MAX_BYTES = 256 * 1024;
const DROP_REQUEST_HEADERS = new Set([
  'host', 'authorization', 'cookie', 'proxy-authorization', 'proxy-connection', 'connection',
  'keep-alive', 'transfer-encoding', 'te', 'upgrade', 'trailer', 'content-length', LEASE_HEADER,
]);
/** Passed on even when a route lists its own headers */
const BASIC_REQUEST_HEADERS = new Set(['accept', 'content-type']);
/** Sent by most HTTP clients; not worth reporting */
const CLIENT_NOISE_HEADERS = new Set(['user-agent', 'accept-language', 'accept-encoding', 'sec-fetch-mode', 'cache-control', 'pragma']);
/**
 * Claims about who sent the request or which address it was sent to; some
 * servers believe them. Passed on only when the route lists them.
 */
const CLAIM_REQUEST_HEADERS = new Set([
  'forwarded', 'via', 'x-real-ip', 'x-client-ip', 'x-cluster-client-ip', 'true-client-ip', 'cf-connecting-ip',
  'remote-user', 'x-remote-user', 'x-remote-addr', 'x-rewrite-url',
]);
const CLAIM_REQUEST_PREFIXES = ['x-forwarded-', 'x-original-', 'x-auth-request-'] as const;
/** Ask the server for another method than the one checked here. Dropping one would change what the request does, so it is refused. */
const METHOD_REQUEST_HEADERS = new Set(['x-http-method', 'x-http-method-override', 'x-method-override']);
/** Many servers read `X_Api_Key` as `X-Api-Key`, so both are compared in one spelling */
const canonicalHeader = (name: string): string => name.toLowerCase().replace(/_/g, '-');
const isClaimHeader = (canonical: string): boolean =>
  CLAIM_REQUEST_HEADERS.has(canonical) || CLAIM_REQUEST_PREFIXES.some((p) => canonical.startsWith(p));
/** Headers in which services take a credential, in the spelling of {@link canonicalHeader} */
const CREDENTIAL_HEADER = /^(?:(?!(?:[a-z0-9]+-){0,6}(?:csrf|xsrf|idempotency|cache|surrogate|request|correlation|page|next|continuation|partition|routing|sort|public|customer|encryption|websocket|trace|dedup|deduplication|lock|client|sync|change|concurrency|delta|resume|cursor|row|object|file|message)-(?:key|token)$)(?:[a-z0-9]+-){1,6}(?:key|token|secret|password)|api-?key|apikey|password|(?:x-)?(?:token|secret|auth|authorization|access|api-authorization)|x-(?:amz|goog)-security-token|(?:job|deploy)-token)$/;
/** The same in the query of an address, without signs */
const CREDENTIAL_PARAM = /^(?:api|access|auth|private|secret|subscription|client|session|security|app|refresh|id|user|xamz|xgoog)*(?:apikey|token|secret|password|passwd|accesskey|accesskeyid|secretkey|subscriptionkey|credential|authkey|privatekey|authorization)$|^(?:xamzsignature|xgoogsignature)$/;
/** `key=` and the like are normal names too, so the value must look like a credential */
const VAGUE_PARAM = /^(?:key|auth|sig|signature|pass|pwd|k)$/;

/** Whether a route lets the agent use a credential of its own */
const passesOwn = ({ agentCredentials: setting }: EgressRoute): boolean => setting === 'allow';
/** `token=2` and `secret=false` hold none. */
const NO_VALUE = /^(?:true|false|yes|no|on|off|null|\d{1,3})?$/i;
/** A known beginning, or a long run of letters and digits. `reports/2024/summary-final.csv` and `user-settings-v2-production` are names. */
const looksRandom = (value: string): boolean => /^(?:sk-|pk-|rk_|sk_|AIza|AKIA|ASIA|gh[opsu]_|github_pat_|glpat-|xox[a-z]-|eyJ)/.test(value) || /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value) || (value.match(/[A-Za-z0-9]{20,}/g) ?? []).some((run) => /[A-Za-z]/.test(run) && run.replace(/\D/g, '').length >= 3);

/** The name of a parameter that holds a credential, or `null`. */
function credentialParam(query: URLSearchParams): string | null {
  for (const [name, value] of query) {
    if (NO_VALUE.test(value)) continue;
    const plain = name.toLowerCase().replace(/[^a-z0-9]/g, '');
    // `page_token=…` and `next_token=…` are places in a list.
    if (CREDENTIAL_PARAM.test(plain) && !/^id(?:token)?$/.test(plain)) return name;
    if (plain === 'idtoken') return name;
    if (VAGUE_PARAM.test(plain) && looksRandom(value)) return name;
  }
  return null;
}
const PROXY_USER_AGENT = 'network-ai-egress-proxy';
const HEADER_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/;
const DROP_RESPONSE_HEADERS = new Set(['set-cookie', 'connection', 'keep-alive', 'transfer-encoding', 'content-length', 'content-encoding']);
/** Statuses whose response must not carry a body */
const NULL_BODY_STATUS = new Set([204, 205, 304]);
const ROUTE_NAME = /^[A-Za-z0-9_.:-]{1,128}$/;

/** Lease-gated, credential-injecting forward gateway. */
export class EgressProxy {
  private readonly routes = new Map<string, EgressRoute & { base: URL; allowed?: ReadonlySet<string> }>();
  private readonly statusCache = new Map<string, number>();
  private readonly rate = new Map<string, number[]>();
  private readonly runSpend = new Map<string, number>();
  private readonly blockedRuns = new Map<string, string>();
  /** Revoked credentials (route → true) and per-route credential generation */
  private readonly credentialRevoked = new Set<string>();
  private readonly credentialVersions = new Map<string, number>();
  private readonly now: () => number;

  constructor(private readonly options: EgressProxyOptions) {
    this.now = options.now ?? Date.now;
    if (!options.authorityPublicKey && !(options.authorityPublicKeys?.length)) throw new TypeError('EgressProxy: authorityPublicKey(s) required');
    const k = options.authorityThreshold ?? 1;
    if (!Number.isInteger(k) || k < 1 || k > 16 || (k > 1 && (options.authorityPublicKeys?.length ?? 0) < k)) {
      throw new TypeError('EgressProxy: authorityThreshold must be between 1 and the number of authority keys');
    }
    if (options.allowClaimHeaders !== undefined && typeof options.allowClaimHeaders !== 'boolean') throw new TypeError('EgressProxy: allowClaimHeaders must be a boolean');
    if (options.requirePqTls === true && !postQuantumTlsSupported()) {
      throw new Error(`EgressProxy: requirePqTls needs a Node.js build that offers ${PQ_TLS_GROUP} (OpenSSL 3.5+; this one has ${process.versions.openssl})`);
    }
    for (const route of options.routes) {
      if (!ROUTE_NAME.test(route.name)) throw new TypeError(`EgressProxy: invalid route name "${route.name}"`);
      const base = new URL(route.upstream);
      if (base.protocol !== 'https:' && base.protocol !== 'http:') throw new TypeError(`EgressProxy: route ${route.name} must use http(s)`);
      if (options.requirePqTls === true && base.protocol !== 'https:') throw new TypeError(`EgressProxy: route ${route.name} must use https:// with requirePqTls`);
      if (route.credential && !/^[A-Za-z0-9-]{1,64}$/.test(route.credential.header)) {
        throw new TypeError(`EgressProxy: route ${route.name} has an invalid credential header`);
      }
      if (route.record !== undefined && typeof route.record !== 'boolean') throw new TypeError(`EgressProxy: route ${route.name} has an invalid record setting`);
      if (route.record && typeof options.recorder?.record !== 'function') throw new TypeError(`EgressProxy: route ${route.name} is recorded, but no recorder is set`);
      if (route.duringCaution !== undefined && route.duringCaution !== 'refuse' && route.duringCaution !== 'allow') throw new TypeError(`EgressProxy: route ${route.name} has an invalid duringCaution setting`);
      if (route.agentCredentials !== undefined && route.agentCredentials !== 'refuse' && route.agentCredentials !== 'allow') throw new TypeError(`EgressProxy: route ${route.name} has an invalid agentCredentials setting`);
      if (route.maxUrlLength !== undefined && !(Number.isInteger(route.maxUrlLength) && route.maxUrlLength > 0)) throw new TypeError(`EgressProxy: route ${route.name} has an invalid maxUrlLength`);
      const fin = route.financial;
      if (fin && (!/^[A-Za-z0-9_]{1,64}(\.[A-Za-z0-9_]{1,64}){0,7}$/.test(fin.amountField)
        || !(fin.maxPerRequestUsd >= 0 && Number.isFinite(fin.maxPerRequestUsd))
        || !(fin.maxPerRunUsd >= 0 && Number.isFinite(fin.maxPerRunUsd)))) {
        throw new TypeError(`EgressProxy: route ${route.name} has an invalid financial limit`);
      }
      let allowed: Set<string> | undefined;
      if (route.forwardHeaders !== undefined) {
        const list: unknown = route.forwardHeaders;
        if (!Array.isArray(list) || list.length > 256 || !list.every((h): h is string => typeof h === 'string' && HEADER_NAME.test(h))) {
          throw new TypeError(`EgressProxy: route ${route.name} has invalid forwardHeaders`);
        }
        allowed = new Set([...BASIC_REQUEST_HEADERS, ...list.map((h) => h.toLowerCase())]);
        const reserved = new Set([...DROP_REQUEST_HEADERS, ...(route.credential ? [canonicalHeader(route.credential.header)] : [])]);
        const never = list.find((h) => reserved.has(canonicalHeader(h)));
        if (never !== undefined) throw new TypeError(`EgressProxy: route ${route.name} cannot forward the agent's ${never} header`);
      }
      this.routes.set(route.name, { ...route, base, ...(allowed ? { allowed } : {}) });
      if (route.credential) this.credentialVersions.set(route.name, 1);
    }
  }

  /** Refuse every request of `runId` (quarantine, incident containment) until {@link unblockRun}. */
  blockRun(runId: string, reason = 'blocked'): void {
    if (typeof runId !== 'string' || !ROUTE_NAME.test(runId)) throw new TypeError('EgressProxy.blockRun: invalid runId');
    if (!this.blockedRuns.has(runId) && this.blockedRuns.size >= 100_000) throw new Error('EgressProxy.blockRun: too many blocked runs');
    this.blockedRuns.set(runId, String(reason).slice(0, 256));
    this.emit({ outcome: 'control', runId, reason: `run blocked: ${String(reason).slice(0, 128)}` });
  }

  /** Lift a {@link blockRun}; only after a human review (e.g. a signed quarantine release). */
  unblockRun(runId: string): void {
    this.blockedRuns.delete(runId);
  }

  /** Why `runId` is blocked, or `null`. */
  runBlocked(runId: string): string | null {
    return this.blockedRuns.get(runId) ?? null;
  }

  /**
   * Stop injecting the credential of `route` at once (every request answers
   * 503 'credential revoked') — for a suspected leak, before the provider-side
   * key is rotated. Resume with {@link rotateCredential}.
   */
  revokeCredential(route: string): void {
    const r = this.routes.get(route);
    if (!r?.credential) throw new TypeError(`EgressProxy.revokeCredential: route ${route} has no credential`);
    this.credentialRevoked.add(route);
    this.emit({ outcome: 'control', route, reason: 'credential revoked' });
  }

  /**
   * Install a new credential source for `route` (after rotating the key at the
   * provider) and lift a revocation. Returns the new credential generation.
   */
  rotateCredential(route: string, value: () => string): number {
    const r = this.routes.get(route);
    if (!r?.credential) throw new TypeError(`EgressProxy.rotateCredential: route ${route} has no credential`);
    if (typeof value !== 'function') throw new TypeError('EgressProxy.rotateCredential: value must be a function');
    r.credential = { ...r.credential, value };
    this.credentialRevoked.delete(route);
    const version = (this.credentialVersions.get(route) ?? 1) + 1;
    this.credentialVersions.set(route, version);
    this.emit({ outcome: 'control', route, reason: `credential rotated to generation ${version}` });
    return version;
  }

  /** Current credential generation of `route` and whether it is revoked, or `null` for a route without a credential. */
  credentialState(route: string): { version: number; revoked: boolean } | null {
    if (!this.routes.get(route)?.credential) return null;
    return { version: this.credentialVersions.get(route) ?? 1, revoked: this.credentialRevoked.has(route) };
  }

  /** HTTP handler: `/<route>/<path>` with the lease in `X-Network-AI-Lease`. */
  httpHandler(): (req: IncomingMessage, res: ServerResponse) => void {
    return (req, res) => {
      void this.handle(req, res).catch(() => this.deny(res, 502, 'proxy error', {}));
    };
  }

  /** Start on loopback (or an explicit sandbox bridge address with `allowRemote`). */
  startServer(port: number, opts: { host?: string; allowRemote?: boolean } = {}): Server {
    const host = opts.host ?? '127.0.0.1';
    if (!isLoopbackHost(host) && opts.allowRemote !== true) {
      throw new Error('EgressProxy: refusing to bind a non-loopback host without allowRemote: true');
    }
    // Hybrid post-quantum leases (≈10 KB each, +9 KB per co-signature) exceed Node's 16 KB default header limit.
    const server = createHardenedServer(this.httpHandler(), { maxHeaderSize: LEASE_HEADER_MAX_BYTES });
    server.listen(port, host);
    return server;
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    // Origin-form only (shared parser); the WHATWG URL below then resolves dot segments on purpose.
    if (!parseRequestTarget(req.url)) return this.deny(res, 400, 'bad request', {});
    const url = new URL(req.url ?? '/', 'http://proxy.local');
    const [, routeName = '', ...rest] = url.pathname.split('/');
    const early = this.tripwireIn([req.url ?? '', headerText(req)]);
    if (early) {
      const earlyLease = decodeLeaseHeader(req.headers[LEASE_HEADER]);
      const verified = earlyLease !== null && verifyLeaseWith(earlyLease, this.options, this.now()) === null;
      return this.tripped(res, early, { route: routeName || undefined, ...leaseContext(req.headers[LEASE_HEADER]) }, verified);
    }
    const route = this.routes.get(routeName);
    if (!route) return this.deny(res, 404, 'unknown route', {});

    const lease = decodeLeaseHeader(req.headers[LEASE_HEADER]);
    if (!lease) return this.deny(res, 401, 'lease required', { route: routeName });
    const ctx = { route: routeName, leaseId: lease.claims.leaseId, runId: lease.claims.runId };
    const invalid = verifyLeaseWith(lease, this.options, this.now());
    if (invalid) return this.deny(res, 403, invalid, ctx);
    const blocked = this.blockedRuns.get(lease.claims.runId);
    if (blocked !== undefined) return this.deny(res, 403, 'run blocked', ctx);
    if (!(lease.claims.scope.destinations ?? []).includes(routeName)) return this.deny(res, 403, 'route outside lease scope', ctx);
    if (!(await this.leaseActive(lease.claims.leaseId, lease.claims.runId))) return this.deny(res, 403, 'lease revoked or paused', ctx);
    if (route.duringCaution !== 'allow' && cautionFor(ctx.runId) !== null) return this.deny(res, 403, 'run under caution', ctx);
    if (!this.allowRate(lease.claims.leaseId)) return this.deny(res, 429, 'rate limit', ctx);

    const method = (req.method ?? 'GET').toUpperCase();
    if (!(route.methods ?? ['GET', 'POST']).includes(method)) return this.deny(res, 405, 'method not allowed', ctx);
    const methodHeader = Object.keys(req.headers).find((h) => METHOD_REQUEST_HEADERS.has(canonicalHeader(h)) && !(route.allowed ? route.allowed.has(h) : this.options.allowClaimHeaders === true));
    if (methodHeader !== undefined) return this.deny(res, 400, `header ${canonicalHeader(methodHeader)} not allowed`, ctx);
    if (rest.some((seg) => seg === '..' || seg === '.' || decodeURIComponent(seg).includes('/'))) return this.deny(res, 400, 'invalid path', ctx);
    const upstreamPath = `${route.base.pathname.replace(/\/$/, '')}/${rest.join('/')}`;
    if (route.pathPrefixes && !route.pathPrefixes.some((p) => upstreamPath.startsWith(p))) return this.deny(res, 403, 'path not allowed', ctx);
    // Scheme, host, and port always come from the operator's route; the agent only supplies path and query.
    const target = new URL(route.base.origin);
    target.pathname = upstreamPath;
    target.search = url.search;
    if (target.origin !== route.base.origin || target.pathname !== upstreamPath) return this.deny(res, 400, 'invalid path', ctx);

    if (target.pathname.length + target.search.length > (route.maxUrlLength ?? Infinity)) return this.deny(res, 414, 'address too long', ctx);
    if (!passesOwn(route)) {
      const param = credentialParam(target.searchParams);
      if (param !== null) return this.deny(res, 400, `the address must not hold a credential (${param.slice(0, 64)}): this proxy adds the right one`, ctx);
    }

    const body = await readBody(req, this.options.maxRequestBytes ?? 1024 * 1024);
    if (body === null) return this.deny(res, 413, 'request body too large', ctx);
    const inBody = this.tripwireIn([body]);
    if (inBody) return this.tripped(res, inBody, ctx, true);
    if (route.credential && this.credentialRevoked.has(routeName)) return this.deny(res, 503, 'credential revoked', ctx);
    const verdict = governorVerdict(this.options.governor, {
      agentId: ctx.runId, runId: ctx.runId, kind: 'egress', destination: routeName,
      ...(route.credential ? { secret: `egress:${routeName}` } : {}), bytesOut: body.length + Buffer.byteLength(target.search),
    });
    if (!verdict.allowed) return this.deny(res, 429, 'blast-radius limit', ctx);

    let amount = 0;
    if (route.financial) {
      const fin = route.financial;
      amount = readAmount(body, fin.amountField) ?? NaN;
      if (!(amount >= 0 && Number.isFinite(amount))) return this.deny(res, 400, `financial request needs a numeric ${fin.amountField}`, ctx);
      if (amount > fin.maxPerRequestUsd) return this.deny(res, 403, 'amount above the per-request limit', ctx);
      const spent = this.runSpend.get(`${routeName}\0${ctx.runId}`) ?? 0;
      if (spent + amount > fin.maxPerRunUsd) return this.deny(res, 403, 'amount would exceed the per-run limit', ctx);
      // Reserve before forwarding so concurrent requests cannot overshoot.
      this.runSpend.set(`${routeName}\0${ctx.runId}`, spent + amount);
    }
    const release = () => {
      const spendKey = `${routeName}\0${ctx.runId}`;
      if (amount > 0) this.runSpend.set(spendKey, (this.runSpend.get(spendKey) ?? amount) - amount);
    };

    const headers: Record<string, string> = {};
    const unlisted: string[] = [];
    // A header named in Connection is meant for this hop only (RFC 9110, 7.6.1).
    const hopOnly = new Set(String(req.headers['connection'] ?? '').toLowerCase().split(',').map((h) => h.trim()));
    const reserved = new Set([...DROP_REQUEST_HEADERS, ...(route.credential ? [canonicalHeader(route.credential.header)] : [])]);
    const ownCredentials: string[] = [];
    let unnamed = 0;
    for (const [key, value] of Object.entries(req.headers)) {
      const canonical = canonicalHeader(key);
      // The agent never supplies the credential header, in any spelling.
      if (reserved.has(canonical) || hopOnly.has(key) || value === undefined) continue;
      if (!passesOwn(route) && !route.allowed?.has(key) && CREDENTIAL_HEADER.test(canonical)) {
        if (ownCredentials.length < 20) ownCredentials.push(key.slice(0, 64));
        continue;
      }
      const listed = route.allowed ? route.allowed.has(key) : BASIC_REQUEST_HEADERS.has(key);
      if (!listed && !CLIENT_NOISE_HEADERS.has(key)) {
        if (unlisted.length < 100) unlisted.push(key.slice(0, 64));
        else unnamed++;
      }
      if (!listed && (route.allowed || (isClaimHeader(canonical) && this.options.allowClaimHeaders !== true))) continue;
      headers[key] = Array.isArray(value) ? value.join(', ') : value;
    }
    if (unnamed > 0) unlisted.push(`(${unnamed} more)`);
    // Some APIs refuse a request without one.
    headers['user-agent'] ??= PROXY_USER_AGENT;
    // What the upstream gets, without the credential that the proxy adds.
    const shown = { ...headers };
    const secrets: string[] = [];
    if (route.credential) {
      const value = route.credential.value();
      if (!value) return this.deny(res, 503, 'credential unavailable', ctx);
      secrets.push(value);
      headers[route.credential.header] = `${route.credential.prefix ?? ''}${value}`;
    }

    const recorder = route.record ? this.options.recorder : undefined;
    const exchange = { exchangeId: randomUUID(), runId: ctx.runId, leaseId: ctx.leaseId, route: routeName };
    let recordHash: string | undefined;
    let notStored = '';
    const store = async (part: Omit<ConversationEntry, 'at' | keyof typeof exchange>): Promise<boolean> => {
      if (!recorder) return true;
      try {
        recordHash = await recorder.record({ at: this.now(), ...exchange, ...part });
        return true;
      } catch (err) {
        // For the operator only: a full log, a full run, and a full disk need different answers.
        notStored = `: ${err instanceof Error ? err.message : 'unknown error'}`.slice(0, 200);
        return false;
      }
    };
    // The hash goes into the audit event, so that the exchange cannot be removed unnoticed.
    const recorded = () => ({ ...ctx, ...(recordHash ? { recordHash } : {}) });
    const refuse = (status: number, reason: string) => {
      this.emit({ outcome: 'denied', status, ...recorded(), reason: `${reason}${notStored}` });
      return this.deny(res, status, reason, ctx, false);
    };
    const failed = async (reason: string): Promise<void> => {
      await store({ kind: 'failure', reason });
      refuse(502, reason);
    };
    const unreachable = async (reason: string): Promise<void> => {
      await store({ kind: 'failure', reason });
      this.emit({ outcome: 'error', ...recorded(), reason: `${reason}${notStored}` });
      this.deny(res, 502, 'upstream unreachable', ctx, false);
    };
    const sent = body.length && method !== 'GET' && method !== 'HEAD' ? body : undefined;
    const stored = await store({
      kind: 'request', method, path: `${target.pathname}${target.search}`,
      headers: shown, ...recordedBody(sent ?? Buffer.alloc(0)),
    });
    if (!stored) {
      release();
      return refuse(503, 'conversation record unavailable');
    }

    let upstream: Response;
    if (this.options.requirePqTls === true) {
      const r = await this.forwardPq(target, method, headers, sent);
      if (r === 'too-large') return failed('upstream response too large');
      if (r === 'bad-encoding') return failed('upstream response encoding not supported');
      if (typeof r === 'string') return unreachable(r);
      upstream = new Response(r.raw.length > 0 && !NULL_BODY_STATUS.has(r.status) ? new Uint8Array(r.raw) : null, { status: r.status, headers: r.headers });
    } else {
      try {
        upstream = await fetch(target, {
          method,
          headers,
          body: sent,
          redirect: 'manual',
          signal: AbortSignal.timeout(this.options.timeoutMs ?? 30_000),
        });
      } catch {
        return unreachable('upstream unreachable');
      }
    }

    let raw: Buffer;
    try {
      raw = Buffer.from(await upstream.arrayBuffer());
    } catch {
      return failed('upstream response failed');
    }
    const limit = this.options.maxResponseBytes ?? 10 * 1024 * 1024;
    if (raw.length > limit) return failed('upstream response too large');
    const outHeaders: Record<string, string> = {};
    upstream.headers.forEach((value, key) => {
      if (!DROP_RESPONSE_HEADERS.has(key.toLowerCase())) outHeaders[key] = scrub(value, secrets);
    });
    const scrubbed = scrubBytes(raw, secrets);
    const inAnswer = this.tripwireIn([scrubbed, Object.entries(outHeaders).map(([k, v]) => `${k}: ${v}`).join('\n')]);
    const kept = await store({
      kind: 'response', status: upstream.status,
      headers: outHeaders, ...recordedBody(scrubbed),
    });
    // Not 503: the upstream has already acted, and a retry would repeat that.
    if (!kept) return refuse(502, 'the request was sent, but its answer could not be recorded');
    // The agent has found a decoy, for example in a store that it searched. It does not get it.
    if (inAnswer) return this.tripped(res, inAnswer, recorded(), true);
    res.writeHead(upstream.status, { ...outHeaders, 'content-length': String(scrubbed.length) }).end(scrubbed);
    this.emit({ outcome: 'forwarded', ...ctx, status: upstream.status, ...(unlisted.length > 0 ? { unlistedHeaders: unlisted } : {}), ...(ownCredentials.length > 0 ? { agentCredentials: ownCredentials } : {}), ...recorded() });
  }

  private tripwireIn(parts: readonly (string | Buffer)[]): string | null {
    const set = this.options.tripwires;
    if (!set) return null;
    for (const part of parts) {
      let hits: readonly { label: string }[];
      try {
        hits = set.scan(part);
      } catch {
        // A broken detector must not let traffic through silently.
        return 'tripwire scan failed';
      }
      if (hits.length > 0) return hits[0].label;
    }
    return null;
  }

  private tripped(res: ServerResponse, label: string, ctx: Partial<EgressEvent>, leaseVerified = false): void {
    // Generic response: the agent must not learn which value was a decoy.
    this.deny(res, 403, 'forbidden', ctx, false);
    this.emit({ outcome: 'denied', ...ctx, status: 403, reason: `tripwire: ${label.slice(0, 128)}` });
    // Only a verified lease names the run: an unverified header could otherwise get someone else's run blocked.
    if (leaseVerified && ctx.runId && this.options.blockRunOnTripwire !== false && ROUTE_NAME.test(ctx.runId)) {
      try {
        this.blockRun(ctx.runId, 'tripwire');
      } catch {
        // Block table full: the request is still refused, and the authority is alerted below.
      }
    }
    try {
      this.options.onTripwire?.({ label, route: ctx.route, runId: ctx.runId, leaseId: ctx.leaseId });
    } catch {
      // The request is already refused; alert delivery failures must not change that.
    }
  }

  /**
   * Forward over TLS 1.3 offering only the hybrid post-quantum group: an
   * upstream without ML-KEM fails the handshake instead of downgrading.
   * Mirrors the `fetch` path: no redirects followed, timeout, response size
   * limit (enforced while streaming), and gzip/deflate/br decoding.
   */
  private forwardPq(target: URL, method: string, headers: Record<string, string>, body: Buffer | undefined): Promise<
    { status: number; headers: Record<string, string>; raw: Buffer } | 'too-large' | 'bad-encoding' | string
  > {
    const limit = this.options.maxResponseBytes ?? 10 * 1024 * 1024;
    const timeoutMs = this.options.timeoutMs ?? 30_000;
    return new Promise((resolve) => {
      let settled = false;
      const finish = (v: { status: number; headers: Record<string, string>; raw: Buffer } | string) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(v);
      };
      const outHeaders: Record<string, string> = { ...headers, 'accept-encoding': 'gzip, deflate, br' };
      if (body) outHeaders['content-length'] = String(body.length);
      const req = https.request(target, {
        method,
        headers: outHeaders,
        ecdhCurve: PQ_TLS_GROUP,
        minVersion: 'TLSv1.3',
        ...(this.options.pqTlsCa ? { ca: this.options.pqTlsCa } : {}),
        agent: false,
      }, (up) => {
        const chunks: Buffer[] = [];
        let size = 0;
        up.on('data', (chunk: Buffer) => {
          size += chunk.length;
          if (size > limit) {
            req.destroy();
            finish('too-large');
            return;
          }
          chunks.push(chunk);
        });
        up.on('error', () => finish('upstream response failed'));
        up.on('end', () => {
          const status = up.statusCode ?? 0;
          if (status < 200 || status > 599) return finish('upstream sent an invalid status');
          let raw = Buffer.concat(chunks);
          const encoding = String(up.headers['content-encoding'] ?? 'identity').trim().toLowerCase();
          try {
            if (encoding === 'gzip' || encoding === 'x-gzip') raw = zlib.gunzipSync(raw, { maxOutputLength: limit });
            else if (encoding === 'deflate') raw = zlib.inflateSync(raw, { maxOutputLength: limit });
            else if (encoding === 'br') raw = zlib.brotliDecompressSync(raw, { maxOutputLength: limit });
            else if (encoding !== 'identity' && encoding !== '') return finish('bad-encoding');
          } catch (err) {
            return finish(err instanceof RangeError ? 'too-large' : 'bad-encoding');
          }
          const flat: Record<string, string> = {};
          for (const [key, value] of Object.entries(up.headers)) {
            if (value === undefined || key === 'set-cookie') continue;
            flat[key] = Array.isArray(value) ? value.join(', ') : value;
          }
          finish({ status, headers: flat, raw });
        });
      });
      const timer = setTimeout(() => {
        req.destroy();
        finish('upstream timed out');
      }, timeoutMs);
      req.on('error', (err: NodeJS.ErrnoException) => {
        finish(/SSL|TLS|ALERT|HANDSHAKE/i.test(`${err.code ?? ''} ${err.message}`) ? `post-quantum TLS handshake failed (${err.code ?? 'error'})` : 'upstream unreachable');
      });
      req.end(body);
    });
  }

  private async leaseActive(leaseId: string, runId: string): Promise<boolean> {
    const cachedAt = this.statusCache.get(leaseId);
    if (cachedAt !== undefined && this.now() - cachedAt < (this.options.statusCacheMs ?? 2_000)) return true;
    let active = false;
    try {
      active = await this.options.isLeaseActive(leaseId, runId);
    } catch {
      active = false;
    }
    if (active) this.statusCache.set(leaseId, this.now());
    else this.statusCache.delete(leaseId);
    return active;
  }

  private allowRate(leaseId: string): boolean {
    const now = this.now();
    const recent = (this.rate.get(leaseId) ?? []).filter((t) => now - t < 60_000);
    if (recent.length >= (this.options.ratePerMinute ?? 120)) return false;
    recent.push(now);
    this.rate.set(leaseId, recent);
    return true;
  }

  private deny(res: ServerResponse, status: number, reason: string, ctx: Partial<EgressEvent>, audit = true): void {
    if (audit) this.emit({ outcome: 'denied', ...ctx, status, reason });
    if (res.headersSent) return;
    // Denied before the request body was read: close the connection so a keep-alive client cannot hit a reset.
    const early = res.req !== undefined && !res.req.complete;
    res.writeHead(status, { 'Content-Type': 'application/json', ...(early ? { Connection: 'close' } : {}) }).end(JSON.stringify({ error: reason }));
  }

  private emit(event: Omit<EgressEvent, 'at'>): void {
    try {
      this.options.onEvent?.({ ...event, at: this.now() });
    } catch {
      // Audit delivery must never break the proxy decision.
    }
  }
}

/** Header names and values as one string, with HTTP Basic credentials decoded. */
function headerText(req: IncomingMessage): string {
  const parts: string[] = [];
  for (const [key, value] of Object.entries(req.headers)) {
    if (value === undefined) continue;
    for (const v of Array.isArray(value) ? value : [value]) {
      parts.push(`${key}: ${v}`);
      const basic = /^\s*basic\s+([A-Za-z0-9+/=_-]{1,4096})\s*$/i.exec(v);
      if (basic) parts.push(Buffer.from(basic[1], 'base64').toString('utf8'));
    }
  }
  return parts.join('\n');
}

/** Lease/run ids from an (unverified) lease header, for alert context only. */
function leaseContext(header: string | string[] | undefined): { leaseId?: string; runId?: string } {
  const lease = decodeLeaseHeader(header);
  const c = lease?.claims;
  if (!c || typeof c !== 'object') return {};
  const id = (v: unknown) => (typeof v === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(v) ? v : undefined);
  return { leaseId: id(c.leaseId), runId: id(c.runId) };
}

/** Decode an `X-Network-AI-Lease` header value. The result is unverified: check it with `verifyLeaseWith`. */
export function decodeLeaseHeader(header: string | string[] | undefined): SignedLease | null {
  if (typeof header !== 'string' || header.length > LEASE_HEADER_MAX_BYTES) return null;
  try {
    const parsed = parseJsonObject(Buffer.from(header, 'base64url').toString('utf8'), { maxDepth: 16 });
    return 'claims' in parsed ? (parsed as unknown as SignedLease) : null;
  } catch {
    return null;
  }
}

/** Encode a lease for the `X-Network-AI-Lease` header. */
export function encodeLeaseHeader(lease: SignedLease): string {
  return Buffer.from(JSON.stringify(lease), 'utf8').toString('base64url');
}

function readAmount(body: Buffer, field: string): number | null {
  let value: unknown;
  try { value = JSON.parse(body.toString('utf8')); } catch { return null; }
  for (const part of field.split('.')) {
    if (!value || typeof value !== 'object' || Array.isArray(value) || !Object.prototype.hasOwnProperty.call(value, part)) return null;
    value = (value as Record<string, unknown>)[part];
  }
  return typeof value === 'number' ? value : typeof value === 'string' && /^\d+(\.\d+)?$/.test(value) ? Number(value) : null;
}

function scrub(text: string, secrets: readonly string[]): string {
  let out = text;
  for (const s of secrets) {
    if (s.length < 4) continue;
    out = out.split(s).join('[REDACTED]');
    const b64 = Buffer.from(s, 'utf8').toString('base64');
    if (b64.length >= 8) out = out.split(b64).join('[REDACTED]');
  }
  return out;
}

/** {@link scrub} for a body of any type; bytes that are not part of a secret stay as they are. */
function scrubBytes(body: Buffer, secrets: readonly string[]): Buffer {
  if (secrets.length === 0) return body;
  const bytes = secrets.flatMap((s) => [Buffer.from(s, 'utf8'), Buffer.from(Buffer.from(s, 'utf8').toString('base64'))]);
  if (!bytes.some((b) => b.length >= 4 && body.includes(b))) return body;
  // One character per byte, so nothing is lost on the way back.
  let out = body.toString('latin1');
  for (const b of bytes) if (b.length >= 4) out = out.split(b.toString('latin1')).join('[REDACTED]');
  return Buffer.from(out, 'latin1');
}

/** Request body, or `null` when it is larger than `limit` (the caller refuses it). */
function readBody(req: IncomingMessage, limit: number): Promise<Buffer | null> {
  return readRequestBody(req, limit).catch((err: unknown) => {
    if (err instanceof RequestBodyTooLargeError) return null;
    throw err;
  });
}
