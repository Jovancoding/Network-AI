/**
 * Governance — the escalation ledger as a separate process, and its client.
 *
 * Each monitor and agent has its own secret, which decides its name and role;
 * nothing in a request can claim another. There is no route that lowers,
 * changes, or deletes anything. Signed directives need the operator's
 * signature whoever sends them.
 *
 * {@link EscalationClient} never loses a report silently: it writes each one
 * to a local file before sending it, and keeps it there until the ledger has
 * recorded it. When the ledger does not take reports, an alarm goes to the SIEM.
 *
 * @module EscalationServer
 */

import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, writeSync } from 'fs';
import type { IncomingMessage, Server, ServerResponse } from 'http';
import { randomBytes } from 'crypto';
import { dirname, resolve } from 'path';
import { isLoopbackHost } from '../http-guards';
import type { SecurityEvent } from '../defence/siem';
import { bearerToken, createHardenedServer, matchesSecret, parseJsonObject, parseRequestTarget, readRequestBody, RequestBodyTooLargeError, secretDigest } from '../server-guards';
import { EscalationQuotaError, EscalationRefusedError, UnknownGroupError, type EscalationCaller, type EscalationEvidence, type EscalationLedger, type EscalationRaise, type EscalationReport, type EscalationTell } from './escalation-ledger';

const NAME = /^[A-Za-z0-9_.:@-]{1,128}$/;
const MAX_BODY = 64 * 1024;

/** One secret (at least 32 characters, all different) for everybody who may connect. */
export interface EscalationSecrets {
  /** May read the ledger and submit signed directives */
  operator: string;
  /** Monitor name → secret */
  monitors?: Readonly<Record<string, string>>;
  /** Agent name → secret */
  agents?: Readonly<Record<string, string>>;
}

/** Limits per caller and minute. */
export interface EscalationServerOptions {
  secrets: EscalationSecrets;
  /** Requests a monitor may send per minute (default 600), and as many critical ones on top; beyond it the monitor keeps them and tries again */
  monitorPerMinute?: number;
  /** Requests an agent may send per minute (default 30) */
  agentPerMinute?: number;
  now?: () => number;
}

type Caller = EscalationCaller | { name: 'operator'; role: 'operator' };

/** HTTP handler for the ledger. */
export function escalationHandler(ledger: EscalationLedger, options: EscalationServerOptions): (req: IncomingMessage, res: ServerResponse) => void {
  const callers: { caller: Caller; digest: Buffer }[] = [];
  const used = new Set<string>();
  const add = (caller: Caller, secret: unknown): void => {
    if (!NAME.test(caller.name)) throw new TypeError(`escalation server: invalid name "${caller.name}"`);
    if (typeof secret !== 'string' || secret.length < 32) throw new TypeError(`escalation server: the secret of ${caller.name} must be at least 32 characters`);
    if (used.has(secret)) throw new TypeError('escalation server: every caller needs a different secret');
    used.add(secret);
    callers.push({ caller, digest: secretDigest(secret) });
  };
  add({ name: 'operator', role: 'operator' }, options?.secrets?.operator);
  for (const [name, s] of Object.entries(options.secrets.monitors ?? {})) add({ name, role: 'monitor' }, s);
  for (const [name, s] of Object.entries(options.secrets.agents ?? {})) add({ name, role: 'agent' }, s);
  const limits = { monitor: options.monitorPerMinute ?? 600, agent: options.agentPerMinute ?? 30 };
  for (const n of Object.values(limits)) if (!Number.isInteger(n) || n < 1) throw new TypeError('escalation server: limits must be positive integers');
  const now = options.now ?? Date.now;
  const recent = new Map<string, number[]>();
  const allowed = (key: string, max: number): boolean => {
    const at = now();
    if (recent.size > 10_000) for (const [k, v] of recent) if ((v.at(-1) ?? 0) <= at - 60_000) recent.delete(k);
    const times = (recent.get(key) ?? []).filter((t) => t > at - 60_000);
    if (times.length >= max) return false;
    times.push(at);
    recent.set(key, times);
    return true;
  };

  const route = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const target = parseRequestTarget(req.url);
    if (!target) return send(res, 400, { error: 'bad request' });
    const token = bearerToken(req);
    let caller: Caller | undefined;
    for (const c of callers) if (matchesSecret(token, c.digest) && !caller) caller = c.caller;
    if (!caller) return send(res, allowed(`failed\0${req.socket?.remoteAddress ?? ''}`, 60) ? 401 : 429, { error: 'unauthorized' });
    // Asking who is paused is what a PauseGuard does, so it does not show that a monitor works.
    if (caller.role === 'monitor' && target.path !== '/v1/paused') ledger.signIn(caller);
    if (req.method === 'GET') {
      if (target.path === '/v1/paused') {
        if (!allowed(`paused\0${caller.role}\0${caller.name}`, 600)) return send(res, 429, { error: 'too many requests' });
        try {
          return send(res, 200, { paused: ledger.pausedAgents() });
        } catch {
          // Whoever asks must not take this for "nobody".
          return send(res, 503, { error: 'the ledger cannot tell this now' });
        }
      }
      if (target.path === '/v1/head' && caller.role !== 'agent') return send(res, 200, ledger.head());
      if (caller.role !== 'operator') return send(res, 403, { error: 'forbidden' });
      if (target.path === '/v1/groups') return send(res, 200, { groups: ledger.groups() });
      if (target.path === '/v1/entries') return send(res, 200, { entries: ledger.entries(Number(target.query.get('after') ?? 0), 1_000) });
      return send(res, 404, { error: 'not found' });
    }
    if (req.method !== 'POST') return send(res, 405, { error: 'method not allowed' });
    const within = caller.role === 'operator' || allowed(`${caller.role}\0${caller.name}`, limits[caller.role]);
    // A monitor over its limit still gets critical reports through, up to as many again, so that harmless ones cannot block them.
    if (!within && caller.role !== 'monitor') return send(res, 429, { error: 'too many requests' });
    // Its request was enough.
    if (target.path === '/v1/sign-in') return caller.role === 'monitor' ? send(res, within ? 200 : 429, within ? { ok: true } : { error: 'too many requests' }) : send(res, 403, { error: 'forbidden' });
    let body: Record<string, unknown>;
    try {
      body = parseJsonObject((await readRequestBody(req, MAX_BODY)).toString('utf8'));
    } catch (err) {
      if (!within) return send(res, 429, { error: 'too many requests' });
      return send(res, err instanceof RequestBodyTooLargeError ? 413 : 400, { error: 'malformed request' });
    }
    const urgent = body['severity'] === 'critical' && (target.path === '/v1/reports' || target.path === '/v1/raise');
    if (!within && !(urgent && allowed(`critical\0${caller.name}`, limits.monitor))) return send(res, 429, { error: 'too many requests' });
    try {
      if (target.path === '/v1/directives') return caller.role === 'operator' ? send(res, 200, { directive: ledger.applyDirective(body) }) : send(res, 403, { error: 'forbidden' });
      if (caller.role === 'operator') return send(res, 403, { error: 'forbidden' });
      if (target.path === '/v1/reports') return send(res, 200, ledger.report(caller, body as unknown as EscalationReport));
      if (target.path === '/v1/messages') return send(res, 200, ledger.tell(caller, body as unknown as EscalationTell));
      if (target.path === '/v1/evidence') return send(res, 200, ledger.addEvidence(caller, body as unknown as EscalationEvidence));
      if (target.path === '/v1/raise') return send(res, 200, ledger.raise(caller, body as unknown as EscalationRaise));
      return send(res, 404, { error: 'not found' });
    } catch (err) {
      if (err instanceof EscalationRefusedError || err instanceof UnknownGroupError) return send(res, 422, { error: err.message });
      if (err instanceof EscalationQuotaError) return send(res, 429, { error: err.message });
      // Disk full, tampered file: not the sender's fault, so the sender keeps the report and tries again.
      return send(res, 503, { error: 'the ledger cannot record this now' });
    }
  };
  return (req, res) => { void route(req, res).catch(() => send(res, 500, { error: 'internal error' })); };
}

/** Listen on loopback, or on another address behind TLS with `allowRemote`. */
export function startEscalationServer(ledger: EscalationLedger, options: EscalationServerOptions & { port: number; host?: string; allowRemote?: boolean }): Server {
  const host = options.host ?? '127.0.0.1';
  if (!isLoopbackHost(host) && options.allowRemote !== true) throw new Error('escalation server: refusing to bind a non-loopback host without allowRemote: true');
  const server = createHardenedServer(escalationHandler(ledger, options));
  server.listen(options.port, host);
  return server;
}

function send(res: ServerResponse, status: number, body: unknown): void {
  if (res.headersSent) return;
  const early = res.req !== undefined && !res.req.complete;
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...(early ? { Connection: 'close' } : {}) }).end(JSON.stringify(body));
}

// ── Client ───────────────────────────────────────────────────────────────────

type Route = 'reports' | 'messages' | 'evidence' | 'raise';
/** Routes that open a group; the others refer to one */
const opens = (route: Route): boolean => route === 'reports' || route === 'messages';
const UNKNOWN_GROUP = 'unknown escalation group';
interface Queued { route: Route; body: Record<string, unknown> & { id: string } }

/** What happened to a report. */
export interface EscalationReceipt {
  id: string;
  /** `recorded`: in the ledger. `kept`: in the local file, and sent as soon as the ledger takes it. */
  status: 'recorded' | 'kept';
  /** Recorded only: group and entry */
  group?: string;
  seq?: number;
  hash?: string;
}

/** Options for {@link EscalationClient}. */
export interface EscalationClientOptions {
  /** Address of the ledger, e.g. `http://127.0.0.1:4714` */
  url: string;
  /** This monitor's or agent's own secret */
  secret: string;
  /** Local file that holds each report until the ledger has recorded it. One client per file; not writable by agents. */
  spoolFile: string;
  /** Gets an alarm when the ledger cannot be reached or refuses a report */
  siem: { record(event: SecurityEvent): unknown };
  /** Time between attempts (default 30 s) */
  retryMs?: number;
  /**
   * Monitors only: sign in this often, so that the ledger notices when this
   * process ends (`watchMonitors`). This only shows that the process runs. Call
   * {@link EscalationClient.signIn} after each round of work instead when the
   * monitor can also get stuck.
   */
  signInEveryMs?: number;
  timeoutMs?: number;
  fetch?: typeof fetch;
}

type Outcome =
  | { kind: 'recorded'; group?: string; seq: number; hash: string }
  /** The ledger will never take it */
  | { kind: 'refused'; reason: string }
  /** The ledger answered, but not for this request: a limit, a wrong secret, a full disk */
  | { kind: 'later'; reason: string }
  /** No answer at all */
  | { kind: 'unreachable'; reason: string };

/** Sends reports to the ledger, and keeps them until they are recorded. */
export class EscalationClient {
  private readonly base: string;
  private readonly spool: string;
  private readonly timer: ReturnType<typeof setInterval>;
  private readonly signInTimer: ReturnType<typeof setInterval> | null = null;
  /** Not recorded yet, oldest first */
  private readonly waiting = new Map<string, Queued>();
  private readonly sending = new Set<string>();
  private flushing: Promise<number> | null = null;
  /** Lines in the file that only say that something is done */
  private done = 0;
  private troubled = false;

  constructor(private readonly options: EscalationClientOptions) {
    const url = new URL(options.url);
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopbackHost(url.hostname))) throw new TypeError('EscalationClient: use https, or http on loopback');
    if (typeof options.secret !== 'string' || options.secret.length < 32) throw new TypeError('EscalationClient: secret must be at least 32 characters');
    if (typeof options.siem?.record !== 'function') throw new TypeError('EscalationClient: siem is required, so that an unreachable ledger is noticed');
    this.base = url.href.replace(/\/$/, '');
    this.spool = resolve(options.spoolFile);
    mkdirSync(dirname(this.spool), { recursive: true, mode: 0o700 });
    const every = options.retryMs ?? 30_000;
    if (!Number.isInteger(every) || every < 100) throw new TypeError('EscalationClient: retryMs must be at least 100');
    const signIn = options.signInEveryMs;
    if (signIn !== undefined && (!Number.isInteger(signIn) || signIn < 100)) throw new TypeError('EscalationClient: signInEveryMs must be at least 100');
    this.load();
    this.timer = setInterval(() => { void this.flush(); }, every);
    this.timer.unref?.();
    if (signIn !== undefined) {
      this.signInTimer = setInterval(() => { void this.signIn(); }, signIn);
      this.signInTimer.unref?.();
      void this.signIn();
    }
  }

  /** Report a problem (monitors only). A summary or subject that is too long is shortened. */
  report(report: Omit<EscalationReport, 'id'> & { id?: string }): Promise<EscalationReceipt> {
    return this.deliver('reports', { ...report, summary: shorten(report.summary, 2_000), subject: shorten(report.subject, 256) });
  }

  /** Tell a person something, as an agent. A message that is too long is shortened. */
  tell(message: Omit<EscalationTell, 'id'> & { id?: string }): Promise<EscalationReceipt> {
    return this.deliver('messages', { ...message, message: shorten(message.message, 1_900) });
  }

  /** Add evidence to a group. */
  addEvidence(evidence: Omit<EscalationEvidence, 'id'> & { id?: string }): Promise<EscalationReceipt> {
    return this.deliver('evidence', { ...evidence, note: shorten(evidence.note, 2_000) });
  }

  /** Raise the severity of a group. */
  raise(raise: Omit<EscalationRaise, 'id'> & { id?: string }): Promise<EscalationReceipt> {
    return this.deliver('raise', { ...raise, reason: shorten(raise.reason, 2_000) });
  }

  /** Tell the ledger that this monitor works. Never throws; `false` when the ledger did not take it. A report counts as well. */
  async signIn(): Promise<boolean> {
    try {
      const res = await (this.options.fetch ?? fetch)(`${this.base}/v1/sign-in`, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(this.options.timeoutMs ?? 10_000), headers: { Authorization: `Bearer ${this.options.secret}` } });
      await res.arrayBuffer().catch(() => undefined);
      return res.ok;
    } catch {
      return false;
    }
  }

  /** Try to deliver what is kept: critical reports first, then in order. Returns how many are left. */
  flush(): Promise<number> {
    this.flushing ??= this.flushAll().catch((err: unknown) => {
      this.alarm('escalation.stuck', `kept escalations could not be processed: ${text(err)}`);
      return this.waiting.size;
    }).finally(() => { this.flushing = null; });
    return this.flushing;
  }

  /** Number of reports the ledger has not recorded yet. */
  pending(): number {
    return this.waiting.size;
  }

  /** Stop trying again. Kept reports stay in the file for the next start. */
  async close(): Promise<void> {
    clearInterval(this.timer);
    if (this.signInTimer) clearInterval(this.signInTimer);
    await this.flushing;
  }

  private async deliver(route: Route, input: Record<string, unknown>): Promise<EscalationReceipt> {
    const id = typeof input['id'] === 'string' ? input['id'] : randomBytes(16).toString('hex');
    let q: Queued = { route, body: { ...(JSON.parse(JSON.stringify(input)) as Record<string, unknown>), id } };
    if (tooLarge(q)) q = withoutDetails(q, 'too large');
    // On disk before it is sent, so that a crash in between does not lose it.
    let kept: unknown = null;
    try {
      this.append(this.spool, q);
    } catch (err) {
      kept = err ?? new Error('unknown');
    }
    // Evidence about a report that is itself still waiting has to come after it.
    const after = !opens(route) && this.waiting.size > 0;
    this.waiting.set(id, q);
    if (after) {
      await this.flush();
      if (this.waiting.has(id)) return this.keptOrLost(q, kept);
      return { id, status: 'recorded' };
    }
    const r = await this.send(q);
    if (r.kind === 'recorded') return { id, status: 'recorded', seq: r.seq, hash: r.hash, ...(r.group ? { group: r.group } : {}) };
    if (r.kind === 'refused') throw new EscalationRefusedError(`the ledger refused this request: ${r.reason}`);
    return this.keptOrLost(q, kept);
  }

  private keptOrLost(q: Queued, problem: unknown): EscalationReceipt {
    if (problem === null) return { id: q.body.id, status: 'kept' };
    // Still tried from memory, but a restart would lose it.
    this.alarm('escalation.lost', `an escalation could neither be delivered nor written to the local file: ${text(problem)}`, q);
    throw problem instanceof Error ? problem : new Error(text(problem));
  }

  private async flushAll(): Promise<number> {
    // Reports before what refers to them, and critical ones first.
    const place = (q: Queued): number => (q.body['severity'] === 'critical' ? 0 : 2) + (opens(q.route) ? 0 : 1);
    let failed = 0;
    let silent = 0;
    for (const q of [...this.waiting.values()].sort((a, b) => place(a) - place(b))) {
      if (this.sending.has(q.body.id) || !this.waiting.has(q.body.id)) continue;
      const r = await this.send(q);
      // Once can be about this entry; twice in a row is about the ledger.
      silent = r.kind === 'unreachable' ? silent + 1 : 0;
      if (silent >= 2) break;
      // One entry the ledger cannot take now must not hold back the others.
      failed = r.kind === 'later' && r.reason !== UNKNOWN_GROUP ? failed + 1 : 0;
      if (failed >= 5) break;
    }
    return this.waiting.size;
  }

  private async send(q: Queued): Promise<Outcome> {
    const { id } = q.body;
    this.sending.add(id);
    try {
      // A body that is far too large is cut off by the server before it can say so.
      let r: Outcome = tooLarge(q) ? { kind: 'refused', reason: 'too large' } : await this.post(q);
      // Better without the details than not at all.
      if (r.kind === 'refused' && q.body['details'] !== undefined && r.reason !== UNKNOWN_GROUP) {
        const small = withoutDetails(q, r.reason);
        const again: Outcome = tooLarge(small) ? r : await this.post(small);
        if (again.kind !== 'refused') r = again;
      }
      // Its report may be one of those that still wait.
      if (r.kind === 'refused' && r.reason === UNKNOWN_GROUP && [...this.waiting.values()].some((x) => opens(x.route))) r = { kind: 'later', reason: r.reason };
      if (r.kind === 'recorded') {
        this.settle(id);
        if (this.waiting.size === 0) this.troubled = false;
      } else if (r.kind === 'refused') {
        this.alarm('escalation.refused', `the escalation ledger refused a request: ${r.reason}`, q);
        try {
          this.append(`${this.spool}.refused`, q);
        } catch {
          // The alarm has its content.
        }
        this.settle(id);
      } else {
        // One alarm when trouble starts, and one for every critical report meanwhile.
        if (!this.troubled || q.body['severity'] === 'critical') this.alarm('escalation.unreachable', `the escalation ledger does not take reports (${r.reason}); they are kept locally`, q);
        this.troubled = true;
      }
      return r;
    } finally {
      this.sending.delete(id);
    }
  }

  private async post(q: Queued): Promise<Outcome> {
    let res: Response;
    let answer: Record<string, unknown>;
    try {
      res = await (this.options.fetch ?? fetch)(`${this.base}/v1/${q.route}`, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(this.options.timeoutMs ?? 10_000),
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${this.options.secret}` }, body: JSON.stringify(q.body),
      });
      answer = (await res.json().catch(() => null) ?? {}) as Record<string, unknown>;
    } catch (err) {
      return { kind: 'unreachable', reason: text(err) };
    }
    if (res.ok && typeof answer['seq'] === 'number' && typeof answer['hash'] === 'string') return { kind: 'recorded', seq: answer['seq'], hash: answer['hash'], ...(typeof answer['group'] === 'string' ? { group: answer['group'] } : {}) };
    const reason = typeof answer['error'] === 'string' ? answer['error'].slice(0, 200) : `status ${res.status}`;
    return { kind: [400, 413, 422].includes(res.status) ? 'refused' : 'later', reason };
  }

  /** The ledger has it, or never will: forget it. */
  private settle(id: string): void {
    this.waiting.delete(id);
    try {
      if (this.waiting.size === 0) this.write(this.spool, 'w', '');
      else if (++this.done >= 200) {
        const tmp = `${this.spool}.tmp`;
        this.write(tmp, 'w', [...this.waiting.values()].map((q) => `${JSON.stringify(q)}\n`).join(''));
        renameSync(tmp, this.spool);
      } else {
        this.write(this.spool, 'a', `\n${JSON.stringify({ done: id })}\n`);
        return;
      }
      this.done = 0;
    } catch (err) {
      // After a restart it is sent again, and the ledger records it only once.
      this.alarm('escalation.spool', `the local file of the escalation client cannot be written: ${text(err)}`);
    }
  }

  private load(): void {
    if (!existsSync(this.spool)) return;
    for (const l of readFileSync(this.spool, 'utf8').split('\n')) {
      if (!l) continue;
      try {
        const q = JSON.parse(l) as Partial<Queued> & { done?: string };
        if (typeof q.done === 'string') this.waiting.delete(q.done);
        else if ((q.route === 'reports' || q.route === 'messages' || q.route === 'evidence' || q.route === 'raise') && typeof q.body?.id === 'string') this.waiting.set(q.body.id, q as Queued);
      } catch {
        // The last line of a crash; its report was never confirmed as kept.
      }
    }
  }

  private append(file: string, q: Queued): void {
    this.write(file, 'a', `\n${JSON.stringify(q)}\n`);
  }

  private write(file: string, flags: 'a' | 'w', data: string): void {
    const fd = openSync(file, flags, 0o600);
    try {
      const bytes = Buffer.from(data, 'utf8');
      for (let at = 0; at < bytes.length;) at += writeSync(fd, bytes, at);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  }

  private alarm(type: string, message: string, q?: Queued): void {
    const { summary, kind, subject, severity }: Record<string, unknown> = q?.body ?? {};
    try {
      this.options.siem.record({
        time: Date.now(), source: 'escalation-client', type, severity: 'critical', message, outcome: 'failure',
        ...(q ? { details: { id: q.body.id, route: q.route, ...(kind ? { kind, subject, severity, summary: String(summary).slice(0, 500) } : {}), ...(q.route === 'messages' ? { about: q.body['about'], message: String(q.body['message']).slice(0, 500) } : {}) } } : {}),
      });
    } catch {
      // Nobody else is left to tell; the report itself is still handled by the caller.
    }
  }
}

function text(err: unknown): string {
  return (err instanceof Error ? err.message : String(err)).slice(0, 200);
}

function tooLarge(q: Queued): boolean {
  return Buffer.byteLength(JSON.stringify(q.body)) > MAX_BODY - 1_024;
}

function withoutDetails(q: Queued, why: string): Queued {
  const { details: _details, ...rest } = q.body;
  const field = q.route === 'reports' ? 'summary' : 'note';
  return { route: q.route, body: { ...rest, id: q.body.id, [field]: `${shorten(String(q.body[field] ?? ''), 1_900)} [details left out: ${why.slice(0, 60)}]` } };
}

function shorten(v: string, max: number): string {
  return typeof v === 'string' && v.length > max ? `${v.slice(0, max - 14)} … [shortened]`.slice(0, max) : v;
}
