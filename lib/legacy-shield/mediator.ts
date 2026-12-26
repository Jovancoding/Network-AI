/**
 * Legacy Software Shield — the mediator (runs in its own process, outside
 * every sandbox).
 *
 * The only process that holds credentials for legacy command-line programs,
 * databases, and other non-HTTP services. An agent sends the name of a
 * template and its slot values, with its signed lease; the mediator decides,
 * runs the operator's fixed command, and returns the output with credentials
 * removed. HTTP services keep using `EgressProxy`.
 *
 * Checks, in order: signed lease, decoy credentials, lease scope
 * (`legacy:<name>`), lease still active, approved plan, blast radius, slot
 * values, a person's approval (by default for everything that is not declared
 * read-only), and the lease once more after the approval.
 *
 * @module LegacyShieldMediator
 */

import type { IncomingMessage, Server, ServerResponse } from 'http';
import { randomBytes } from 'crypto';
import { isAbsolute } from 'path';
import { OUTPUT_TRUNCATED, SandboxPolicy, ShellExecutor } from '../agent-runtime';
import { createAsiConfig } from '../asi/config';
import { canonicalHash } from '../asi/canonical';
import type { PlanRegistry } from '../assurance/plan';
import { changedScript, recordScripts } from '../approved-scripts';
import { governorVerdict, type ActionGovernor } from '../defence/blast-radius';
import { isLoopbackHost } from '../http-guards';
import { decodeLeaseHeader, LEASE_HEADER_MAX_BYTES } from '../perpetual/egress-proxy';
import { verifyLeaseWith } from '../perpetual/lease-guard';
import type { PublicKeyLike } from '../pq-crypto';
import { createHardenedServer, parseJsonObject, parseRequestTarget, readRequestBody, RequestBodyTooLargeError } from '../server-guards';
import { bindSql, buildArgv, checkSlots, defineTemplate, needsApproval, type BoundSql, type CommandTemplate, type LegacyTemplate, type SqlTemplate } from './commands';

/** Prefix of template names in lease scopes and plans. */
export const LEGACY_TOOL_PREFIX = 'legacy:';

/** Your database driver: runs one bound statement and returns the rows as plain data. Never build a statement from the values. */
export type SqlDriver = (query: BoundSql, ctx: { template: string; credential: string | undefined; timeoutMs: number; readOnly: boolean; signal: AbortSignal }) => Promise<unknown>;

/** What a person is asked to approve. */
export interface LegacyApprovalRequest {
  template: string;
  description?: string;
  effect: 'read' | 'write' | 'not declared';
  runId: string;
  /** The checked slot values */
  values: Readonly<Record<string, string | number | boolean>>;
  /** Hash binding the template and these values */
  requestHash: string;
}

/** Audit event. Contains hashes and names, never values, output, or credentials. */
export interface LegacyEvent {
  at: number;
  /** Everything that starts is reported as `started` first, and then as `ran` or `failed` (also when it was stopped) */
  outcome: 'started' | 'ran' | 'refused' | 'pending' | 'failed' | 'control';
  template?: string;
  runId?: string;
  leaseId?: string;
  reason?: string;
  requestHash?: string;
  exitCode?: number;
}

/** Answer to an agent. */
export type LegacyOutcome =
  /** `output` has had credentials removed, but is still untrusted text from the legacy system */
  | { status: 'done'; exitCode: number; output: string; truncated: boolean }
  /** Waiting for a person; ask again with the ticket */
  | { status: 'pending'; ticket: string }
  | { status: 'refused'; reason: string };

/** A request as it arrives from an agent. */
export type LegacyRequest = { template: string; values: unknown } | { ticket: string };

/** Options for {@link LegacyMediator}. */
export interface LegacyMediatorOptions {
  templates: readonly LegacyTemplate[];
  /** Credential name → current value. Read at each run, so a rotated value is picked up. */
  credentials?: Readonly<Record<string, () => string>>;
  /** Database name → driver and, optionally, its credential name */
  databases?: Readonly<Record<string, { driver: SqlDriver; credential?: string }>>;
  /** Directory the programs run in (absolute; not writable by agents) */
  workingDirectory: string;
  authorityPublicKey?: PublicKeyLike;
  authorityPublicKeys?: readonly PublicKeyLike[];
  authorityThreshold?: number;
  /** Whether a lease is still active (ask the lease authority). A failure counts as inactive. */
  leaseActive: (leaseId: string, runId: string) => boolean | Promise<boolean>;
  /** Approved plans; the plan's agent id is the run id, and its tools list `legacy:<name>` */
  plans: Pick<PlanRegistry, 'check'>;
  /** Asks a person. Without it, templates that need approval are refused. */
  approve?: (request: LegacyApprovalRequest) => Promise<{ approved: boolean; reason?: string }>;
  /** How long a request waits for the approval before it answers `pending` (default 2 s, at most 60 s) */
  approvalWaitMs?: number;
  /** How long an approval may take, and how long a finished result is kept (default 10 min, at most 1 h) */
  ticketTtlMs?: number;
  governor?: ActionGovernor;
  /** Decoy credentials (`TripwireSet`); a request carrying one is refused and its run blocked here */
  tripwires?: { scan(value: unknown): readonly { label: string }[] };
  /** Called on every decoy hit; report it to the lease authority, which stops the run for good */
  onTripwire?: (hit: { label: string; runId?: string; leaseId?: string }) => void;
  /** Requests per run and minute (default 60); asking for a pending result does not count */
  maxPerMinute?: number;
  /** Requests of one run that may wait for a person at once (default 10) */
  maxPendingPerRun?: number;
  /** Templates of one run that may run at once (default 2, of 8 in total) */
  maxConcurrentPerRun?: number;
  onEvent?: (event: LegacyEvent) => void;
  now?: () => number;
}

/** What the newest verified lease of a run allows. */
interface Grant { leaseId: string; expiresAt: number; tools: readonly string[] }

interface Ticket {
  runId: string;
  /** Leases are renewed under a new id while a person decides, so each question for the result updates this */
  grant: Grant;
  expiresAt: number;
  result: LegacyOutcome | null;
  /** Set when the approval arrived while the known lease was no longer the current one: the next question starts the run */
  start: (() => void) | null;
  /** While the approved command runs, the ticket does not expire */
  running: boolean;
}

const RUN_ID = /^[A-Za-z0-9_.:-]{1,128}$/;
const TICKET = /^[0-9a-f]{32}$/;
const LEASE_HEADER = 'x-network-ai-lease';
const MAX_TICKETS = 1_000;
const MAX_CONCURRENT = 8;
/** Values remembered for each credential, for output that still holds one from before a rotation. */
const MAX_KNOWN_VALUES = 4;
/** Header with which the relay says how long an answer may be. */
export const MAX_ANSWER_HEADER = 'x-network-ai-max-answer';
const REFUSED: LegacyOutcome = Object.freeze({ status: 'refused', reason: 'forbidden' });

/** Holds legacy credentials and runs operator-written templates for agents with a lease. */
export class LegacyMediator {
  private readonly templates = new Map<string, Readonly<LegacyTemplate>>();
  private readonly blocked = new Map<string, string>();
  private readonly tickets = new Map<string, Ticket>();
  private readonly rate = new Map<string, number[]>();
  private readonly shell: ShellExecutor;
  private readonly now: () => number;
  private readonly wait: number;
  private readonly ttl: number;
  private readonly perMinute: number;
  private readonly pendingPerRun: number;
  private readonly runningPerRun: number;
  /** Run id → what it is running now */
  private readonly running = new Map<string, Set<AbortController>>();
  /** The newest values read for each credential, so output is cleared of all of them */
  private readonly known = new Map<string, string[]>();
  private stopped = false;

  constructor(private readonly options: LegacyMediatorOptions) {
    if (!options?.authorityPublicKey && !options?.authorityPublicKeys?.length) throw new TypeError('LegacyMediator: authorityPublicKey(s) required');
    const k = options.authorityThreshold ?? 1;
    if (!Number.isInteger(k) || k < 1 || k > 16 || (k > 1 && (options.authorityPublicKeys?.length ?? 0) < k)) throw new TypeError('LegacyMediator: authorityThreshold must be between 1 and the number of authority keys');
    if (typeof options.leaseActive !== 'function') throw new TypeError('LegacyMediator: leaseActive is required');
    if (typeof options.plans?.check !== 'function') throw new TypeError('LegacyMediator: plans is required');
    if (typeof options.workingDirectory !== 'string' || !isAbsolute(options.workingDirectory)) throw new TypeError('LegacyMediator: workingDirectory must be an absolute path');
    if (!Array.isArray(options.templates) || options.templates.length === 0 || options.templates.length > 256) throw new TypeError('LegacyMediator: 1-256 templates required');
    for (const input of options.templates) {
      const t: Readonly<LegacyTemplate> = defineTemplate<LegacyTemplate>(input);
      if (this.templates.has(t.name)) throw new TypeError(`LegacyMediator: duplicate template ${t.name}`);
      const needed = t.kind === 'sql' ? [options.databases?.[t.database]?.credential] : [...Object.values(t.credentialEnv ?? {}), t.credentialStdin];
      if (t.kind === 'sql' && typeof options.databases?.[t.database]?.driver !== 'function') throw new TypeError(`LegacyMediator: template ${t.name} needs database ${t.database}`);
      for (const c of needed) if (c !== undefined && typeof options.credentials?.[c] !== 'function') throw new TypeError(`LegacyMediator: template ${t.name} needs credential ${c}`);
      if (needsApproval(t) && typeof options.approve !== 'function') throw new TypeError(`LegacyMediator: template ${t.name} needs a person's approval, so approve is required`);
      this.templates.set(t.name, t);
    }
    this.wait = options.approvalWaitMs ?? 2_000;
    if (!Number.isInteger(this.wait) || this.wait < 0 || this.wait > 60_000) throw new TypeError('LegacyMediator: approvalWaitMs must be 0-60,000');
    this.ttl = options.ticketTtlMs ?? 600_000;
    if (!Number.isInteger(this.ttl) || this.ttl < 1_000 || this.ttl > 3_600_000) throw new TypeError('LegacyMediator: ticketTtlMs must be between 1 s and 1 h');
    this.perMinute = options.maxPerMinute ?? 60;
    if (!Number.isInteger(this.perMinute) || this.perMinute < 1) throw new TypeError('LegacyMediator: maxPerMinute must be a positive integer');
    this.pendingPerRun = options.maxPendingPerRun ?? 10;
    if (!Number.isInteger(this.pendingPerRun) || this.pendingPerRun < 1 || this.pendingPerRun > MAX_TICKETS) throw new TypeError(`LegacyMediator: maxPendingPerRun must be 1-${MAX_TICKETS}`);
    this.runningPerRun = options.maxConcurrentPerRun ?? 2;
    if (!Number.isInteger(this.runningPerRun) || this.runningPerRun < 1 || this.runningPerRun > MAX_CONCURRENT) throw new TypeError(`LegacyMediator: maxConcurrentPerRun must be 1-${MAX_CONCURRENT}`);
    this.now = options.now ?? Date.now;
    const programs = [...this.templates.values()].filter((t): t is Readonly<CommandTemplate> => t.kind === 'command').map((t) => t.program);
    // The executor's own policy admits the template programs and nothing else. Its environment is
    // empty apart from what a program needs to start: the mediator's variables may hold credentials.
    this.shell = new ShellExecutor(
      new SandboxPolicy({ basePath: options.workingDirectory, allowedCommands: programs.flatMap((p) => [p, `${p} *`]), maxConcurrentProcesses: MAX_CONCURRENT }, createAsiConfig({ mode: 'off' })),
      { baseEnv: minimalEnv() },
    );
  }

  /** Refuse every request of `runId` until {@link unblockRun}, and end what it is running (quarantine, incident containment). */
  blockRun(runId: string, reason = 'blocked'): void {
    if (typeof runId !== 'string' || !RUN_ID.test(runId)) throw new TypeError('LegacyMediator.blockRun: invalid runId');
    if (!this.blocked.has(runId) && this.blocked.size >= 100_000) throw new Error('LegacyMediator.blockRun: too many blocked runs');
    this.blocked.set(runId, String(reason).slice(0, 256));
    for (const c of this.running.get(runId) ?? []) c.abort();
    this.emit({ outcome: 'control', runId, reason: `run blocked: ${String(reason).slice(0, 128)}` });
  }

  /** Lift a {@link blockRun}, after a human review. */
  unblockRun(runId: string): void {
    this.blocked.delete(runId);
  }

  /** End everything that is running and refuse every further request. Close the server as well. */
  stop(): void {
    this.stopped = true;
    for (const set of this.running.values()) for (const c of set) c.abort();
  }

  /** Decide and run one request. `lease` is the `encodeLeaseHeader` value. Never throws for anything an agent sends. */
  async handle(lease: unknown, request: unknown): Promise<LegacyOutcome> {
    const signed = typeof lease === 'string' ? decodeLeaseHeader(lease) : null;
    const invalid = signed ? verifyLeaseWith(signed, this.options, this.now()) : 'lease required';
    if (!signed || invalid) {
      // Reported even without a valid lease, but then no run can be blamed for it.
      const label = this.tripwireIn([request, typeof lease === 'string' ? lease : '']);
      if (label) return this.tripped(label, {});
      return this.refuse(invalid ?? 'lease required', {});
    }
    const { leaseId, runId, scope } = signed.claims;
    const ctx = { leaseId, runId };
    const grant: Grant = { leaseId, expiresAt: signed.claims.expiresAt, tools: scope.tools ?? [] };
    if (this.isBlocked(runId)) return this.blockedAnswer(ctx);
    const label = this.tripwireIn([request]);
    if (label) return this.tripped(label, ctx);

    let req: Record<string, unknown>;
    try {
      req = JSON.parse(JSON.stringify(request)) as Record<string, unknown>;
    } catch {
      return this.refuse('malformed request', ctx);
    }
    if (!req || typeof req !== 'object' || Array.isArray(req)) return this.refuse('malformed request', ctx);
    if (!(await this.active(leaseId, runId))) return this.refuse('lease revoked or paused', ctx);
    if (this.isBlocked(runId)) return this.blockedAnswer(ctx);

    const keys = Object.keys(req).sort().join();
    // Waiting for a person must not use up the limit for new requests.
    if (keys === 'ticket') return this.allowRate(`${runId}\0ticket`, this.perMinute * 10) ? this.collect(req['ticket'], ctx, grant) : this.refuse('rate limit', ctx);
    if (!this.allowRate(runId, this.perMinute)) return this.refuse('rate limit', ctx);
    if (keys !== 'template,values' || typeof req['template'] !== 'string') return this.refuse('malformed request', ctx);
    const template = this.templates.get(req['template']);
    const tool = `${LEGACY_TOOL_PREFIX}${template?.name ?? ''}`;
    // An unknown name and one outside the scope get the same answer.
    if (!template || !(scope.tools ?? []).includes(tool)) return this.refuse('template outside lease scope', ctx);
    const named = { ...ctx, template: template.name };
    const outside = this.options.plans.check(runId, 'tool', tool);
    if (outside) return this.refuse(`not in the approved plan: ${outside}`, named);
    const slots = checkSlots(template, req['values']);
    if (!slots.ok) return this.refuse(`invalid values: ${slots.problems.join(', ')}`, named);
    let command: string[] | BoundSql;
    try {
      command = template.kind === 'sql' ? bindSql(template, slots.values) : buildArgv(template, slots.values);
    } catch {
      return this.refuse('invalid values', named);
    }
    const verdict = governorVerdict(this.options.governor, { agentId: runId, runId, kind: 'tool', resource: tool, ...(this.credentialsOf(template).length > 0 ? { secret: tool } : {}), bytesOut: Buffer.byteLength(JSON.stringify(slots.values)) });
    if (!verdict.allowed) return this.refuse('blast-radius limit', named);

    const requestHash = canonicalHash({ template: template.name, values: slots.values });
    if (!needsApproval(template)) return this.hasSlot(runId) ? this.run(template, command, { ...named, requestHash }) : this.refuse('busy', named);
    return this.withApproval(template, command, slots.values, { ...named, requestHash }, grant);
  }

  /** HTTP handler for `POST /v1/legacy` with the lease in `X-Network-AI-Lease`. */
  httpHandler(): (req: IncomingMessage, res: ServerResponse) => void {
    return (req, res) => { void this.http(req, res).catch(() => send(res, 502, { status: 'refused', reason: 'failed' })); };
  }

  /** Listen on loopback (or an explicit address with `allowRemote`). */
  startServer(port: number, opts: { host?: string; allowRemote?: boolean } = {}): Server {
    const host = opts.host ?? '127.0.0.1';
    if (!isLoopbackHost(host) && opts.allowRemote !== true) throw new Error('LegacyMediator: refusing to bind a non-loopback host without allowRemote: true');
    const server = createHardenedServer(this.httpHandler(), { maxHeaderSize: LEASE_HEADER_MAX_BYTES });
    server.listen(port, host);
    return server;
  }

  private async http(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const target = parseRequestTarget(req.url);
    if (!target || target.path !== '/v1/legacy' || target.search !== '') return send(res, 404, { status: 'refused', reason: 'not found' });
    if (req.method !== 'POST') return send(res, 405, { status: 'refused', reason: 'method not allowed' });
    // A web page cannot send this content type across origins without a preflight, which is never answered.
    if (!/^application\/json\b/i.test(req.headers['content-type'] ?? '') || req.headers.origin !== undefined) return send(res, 415, { status: 'refused', reason: 'application/json required' });
    let body: Record<string, unknown>;
    try {
      body = parseJsonObject((await readRequestBody(req, 256 * 1024)).toString('utf8'), { maxDepth: 4 });
    } catch (err) {
      return send(res, err instanceof RequestBodyTooLargeError ? 413 : 400, { status: 'refused', reason: 'malformed request' });
    }
    const limit = Number(req.headers[MAX_ANSWER_HEADER] ?? NaN);
    const outcome = fitAnswer(await this.handle(req.headers[LEASE_HEADER], body), Number.isInteger(limit) && limit >= 1024 ? limit : Infinity);
    send(res, outcome.status === 'refused' ? 403 : outcome.status === 'pending' ? 202 : 200, outcome);
  }

  private async withApproval(template: Readonly<LegacyTemplate>, command: string[] | BoundSql, values: Readonly<Record<string, string | number | boolean>>, ctx: Context, grant: Grant): Promise<LegacyOutcome> {
    this.sweep();
    const runId = ctx.runId!;
    if ([...this.tickets.values()].filter((t) => t.runId === runId).length >= this.pendingPerRun || this.tickets.size >= MAX_TICKETS) return this.refuse('too many requests waiting for approval', ctx);
    const id = randomBytes(16).toString('hex');
    const ticket: Ticket = { runId, grant, expiresAt: this.now() + this.ttl, result: null, start: null, running: false };
    this.tickets.set(id, ticket);
    this.emit({ outcome: 'pending', ...ctx });
    const work = this.decide(template, command, values, ctx, ticket).catch((): LegacyOutcome => this.refuse('failed', ctx));
    void work.then((r) => { ticket.result = r; ticket.start = null; ticket.running = false; ticket.expiresAt = this.now() + this.ttl; });
    let timer: ReturnType<typeof setTimeout> | undefined;
    const first = await Promise.race([work, new Promise<null>((resolve) => { timer = setTimeout(() => resolve(null), this.wait); })]);
    clearTimeout(timer);
    if (first === null) return { status: 'pending', ticket: id };
    this.tickets.delete(id);
    return first;
  }

  private async decide(template: Readonly<LegacyTemplate>, command: string[] | BoundSql, values: Readonly<Record<string, string | number | boolean>>, ctx: Context, ticket: Ticket): Promise<LegacyOutcome> {
    const runId = ctx.runId!;
    const tool = `${LEGACY_TOOL_PREFIX}${template.name}`;
    // Whoever approves a command approves what its program and scripts hold now.
    const argv = template.kind === 'command' ? command as string[] : null;
    const where = this.shell.commandContext({ env: template.kind === 'command' ? template.env : undefined });
    const scripts = argv ? recordScripts(argv, where) : null;
    let decision: { approved: boolean; reason?: string } | undefined;
    try {
      decision = await this.options.approve!(Object.freeze({
        template: template.name, ...(template.description ? { description: template.description } : {}), effect: template.effect ?? 'not declared', runId, values, requestHash: ctx.requestHash!,
      }));
    } catch {
      return this.refuse('approval failed', ctx);
    }
    if (decision?.approved !== true) return this.refuse('not approved', ctx);
    // The approval may have taken minutes: everything that could have changed is asked again, and once
    // more whenever something had to be waited for.
    for (;;) {
      if (this.now() >= ticket.expiresAt) return this.refuse('approval came too late', ctx);
      if (this.isBlocked(runId)) return this.blockedAnswer(ctx);
      // Before the authority is asked, so that waiting for a place does not ask it ten times a second.
      if (!this.hasSlot(runId)) {
        await new Promise((r) => setTimeout(r, 100));
        continue;
      }
      const { grant } = ticket;
      if (this.now() >= grant.expiresAt || !(await this.active(grant.leaseId, runId))) {
        // The lease was renewed under another id, paused, or revoked. Only a question with a current lease can go on.
        if (ticket.grant === grant && !(await this.nextQuestion(ticket))) return this.refuse('approval came too late', ctx);
        continue;
      }
      if (this.isBlocked(runId)) return this.blockedAnswer(ctx);
      if (!grant.tools.includes(tool)) return this.refuse('template outside lease scope', ctx);
      const outside = this.options.plans.check(runId, 'tool', tool);
      if (outside) return this.refuse(`not in the approved plan: ${outside}`, ctx);
      if (!this.hasSlot(runId)) continue;
      if (scripts && changedScript(scripts, argv!, where) !== null) return this.refuse('a program or script changed after the approval was requested', ctx);
      ticket.running = true;
      return this.run(template, command, { ...ctx, leaseId: grant.leaseId });
    }
  }

  /** Wait until the agent asks for the result with a verified lease; `false` when the ticket expired first. */
  private nextQuestion(ticket: Ticket): Promise<boolean> {
    return new Promise((resolve) => {
      const timer = setTimeout(() => { ticket.start = null; resolve(false); }, Math.max(0, ticket.expiresAt - this.now()));
      timer.unref?.();
      ticket.start = () => { clearTimeout(timer); ticket.start = null; resolve(true); };
    });
  }

  /** Hand out a finished result once, to the run that asked for it. */
  private collect(id: unknown, ctx: Context, grant: Grant): LegacyOutcome {
    const ticket = typeof id === 'string' && TICKET.test(id) ? this.tickets.get(id) : undefined;
    if (!ticket || ticket.runId !== ctx.runId || (!ticket.running && ticket.expiresAt <= this.now())) return this.refuse('unknown ticket', ctx);
    ticket.grant = grant;
    ticket.start?.();
    if (!ticket.result) return { status: 'pending', ticket: id as string };
    this.tickets.delete(id as string);
    return ticket.result;
  }

  private isBlocked(runId: string): boolean {
    return this.stopped || this.blocked.has(runId);
  }

  /** The same answer as for a decoy, so the two cannot be told apart. */
  private blockedAnswer(ctx: Context): LegacyOutcome {
    this.emit({ outcome: 'refused', ...ctx, reason: this.stopped ? 'mediator stopped' : 'run blocked' });
    return REFUSED;
  }

  private hasSlot(runId: string): boolean {
    let total = 0;
    for (const set of this.running.values()) total += set.size;
    return total < MAX_CONCURRENT && (this.running.get(runId)?.size ?? 0) < this.runningPerRun;
  }

  private credentialsOf(t: Readonly<LegacyTemplate>): string[] {
    const names = t.kind === 'sql' ? [this.options.databases?.[t.database]?.credential] : [...Object.values(t.credentialEnv ?? {}), t.credentialStdin];
    return names.filter((n): n is string => n !== undefined);
  }

  private async run(template: Readonly<LegacyTemplate>, command: string[] | BoundSql, ctx: Context): Promise<LegacyOutcome> {
    const runId = ctx.runId!;
    const secrets = new Map<string, string>();
    const abort = new AbortController();
    const mine = this.running.get(runId) ?? new Set<AbortController>();
    this.running.set(runId, mine.add(abort));
    let started = false;
    // The agent gets the same answer as for any blocked run; the audit says that the command had begun.
    const stoppedAnswer = (): LegacyOutcome => {
      if (!started) return this.blockedAnswer(ctx);
      this.emit({ outcome: 'failed', ...ctx, reason: 'stopped while running' });
      return REFUSED;
    };
    try {
      for (const name of this.credentialsOf(template)) {
        const value = this.options.credentials![name]!();
        if (typeof value !== 'string' || value === '') return this.refuse('credential unavailable', ctx);
        secrets.set(name, value);
        this.known.set(name, [value, ...(this.known.get(name) ?? []).filter((v) => v !== value)].slice(0, MAX_KNOWN_VALUES));
      }
      if (this.isBlocked(runId)) return stoppedAnswer();
      started = true;
      this.emit({ outcome: 'started', ...ctx });
      const done = template.kind === 'sql'
        ? await this.runSql(template, command as BoundSql, secrets, abort.signal)
        : await this.runCommand(template, command as string[], secrets, abort.signal);
      if (this.isBlocked(runId)) return stoppedAnswer();
      this.emit({ outcome: 'ran', ...ctx, exitCode: done.exitCode });
      return { status: 'done', exitCode: done.exitCode, output: done.output, truncated: done.truncated };
    } catch {
      if (this.isBlocked(runId)) return stoppedAnswer();
      // Driver and spawn errors can quote connection strings and arguments, so they stay here.
      this.emit({ outcome: 'failed', ...ctx, reason: 'execution failed' });
      return { status: 'refused', reason: 'execution failed' };
    } finally {
      mine.delete(abort);
      if (mine.size === 0) this.running.delete(runId);
    }
  }

  private async runCommand(t: Readonly<CommandTemplate>, argv: string[], secrets: ReadonlyMap<string, string>, signal: AbortSignal): Promise<{ exitCode: number; output: string; truncated: boolean }> {
    const env: Record<string, string> = { ...t.env };
    for (const [variable, name] of Object.entries(t.credentialEnv ?? {})) env[variable] = secrets.get(name)!;
    const r = await this.shell.executeArgv(argv, {
      timeoutMs: t.timeoutMs, maxOutputBytes: t.maxOutputBytes, env, signal, discardStderr: true, ownGroup: true,
      ...(t.credentialStdin !== undefined ? { stdin: `${secrets.get(t.credentialStdin)!}\n` } : {}),
    });
    const cut = r.truncated || r.timedOut || signal.aborted;
    let text = r.stdout;
    if (r.truncated && text.endsWith(OUTPUT_TRUNCATED)) text = text.slice(0, -OUTPUT_TRUNCATED.length);
    return { exitCode: r.exitCode, output: scrubSecrets(text, this.toScrub(secrets), cut), truncated: cut };
  }

  private async runSql(t: Readonly<SqlTemplate>, query: BoundSql, secrets: ReadonlyMap<string, string>, signal: AbortSignal): Promise<{ exitCode: number; output: string; truncated: boolean }> {
    if (signal.aborted) throw new Error('stopped');
    const db = this.options.databases![t.database]!;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const rows = await Promise.race([
        db.driver(query, { template: t.name, credential: db.credential !== undefined ? secrets.get(db.credential) : undefined, timeoutMs: t.timeoutMs!, readOnly: t.effect === 'read', signal }),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error('timeout')), t.timeoutMs);
          signal.addEventListener('abort', () => reject(new Error('stopped')), { once: true });
        }),
      ]);
      // Credentials first: cutting first could leave most of one behind.
      const text = scrubSecrets(JSON.stringify(rows ?? null), this.toScrub(secrets));
      const cut = Buffer.byteLength(text) > t.maxOutputBytes!;
      return { exitCode: 0, output: cut ? Buffer.from(text).subarray(0, t.maxOutputBytes).toString('utf8') : text, truncated: cut };
    } finally {
      clearTimeout(timer);
    }
  }

  /** The values this run was given, which may have been rotated since, and the known ones of every credential. */
  private toScrub(own: ReadonlyMap<string, string>): string[] {
    return [...new Set([...own.values(), ...[...this.known.values()].flat()])];
  }

  private async active(leaseId: string, runId: string): Promise<boolean> {
    try {
      return (await this.options.leaseActive(leaseId, runId)) === true;
    } catch {
      return false;
    }
  }

  /** Counted per run: a renewed lease has a new id. */
  private allowRate(key: string, limit: number): boolean {
    const at = this.now();
    if (this.rate.size > 10_000) for (const [k, v] of this.rate) if ((v[v.length - 1] ?? 0) <= at - 60_000) this.rate.delete(k);
    const recent = (this.rate.get(key) ?? []).filter((t) => t > at - 60_000);
    if (recent.length >= limit) return false;
    recent.push(at);
    this.rate.set(key, recent);
    return true;
  }

  private sweep(): void {
    const at = this.now();
    for (const [id, t] of this.tickets) if (!t.running && t.expiresAt <= at) this.tickets.delete(id);
  }

  private tripwireIn(parts: readonly unknown[]): string | null {
    const set = this.options.tripwires;
    if (!set) return null;
    for (const part of parts) {
      try {
        const hit = set.scan(part)[0];
        if (hit) return hit.label;
      } catch {
        return 'tripwire scan failed';
      }
    }
    return null;
  }

  private tripped(label: string, ctx: Context): LegacyOutcome {
    if (ctx.runId) {
      try { this.blockRun(ctx.runId, 'tripwire'); } catch { /* block table full: this request is still refused and the authority is told below */ }
    }
    this.emit({ outcome: 'refused', ...ctx, reason: `tripwire: ${label.slice(0, 128)}` });
    try {
      this.options.onTripwire?.({ label, ...(ctx.runId ? { runId: ctx.runId } : {}), ...(ctx.leaseId ? { leaseId: ctx.leaseId } : {}) });
    } catch {
      // The request is already refused; a failed alert must not change that.
    }
    // The agent must not learn which value was a decoy.
    return REFUSED;
  }

  private refuse(reason: string, ctx: Context): LegacyOutcome {
    this.emit({ outcome: 'refused', ...ctx, reason });
    return { status: 'refused', reason: reason.slice(0, 256) };
  }

  private emit(e: Omit<LegacyEvent, 'at'>): void {
    try {
      this.options.onEvent?.({ at: this.now(), ...e });
    } catch {
      // Audit sinks never change a decision.
    }
  }
}

interface Context { template?: string; runId?: string; leaseId?: string; requestHash?: string }

function send(res: ServerResponse, status: number, body: LegacyOutcome): void {
  if (res.headersSent) return;
  const text = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(text), 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }).end(text);
}

/** What programs need to start, and nothing that could hold a credential. */
function minimalEnv(): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  for (const k of process.platform === 'win32' ? ['SystemRoot', 'windir', 'TEMP', 'TMP'] : ['LANG', 'LC_ALL', 'TZ']) if (process.env[k] !== undefined) out[k] = process.env[k];
  return out;
}

/** Shorten the output until the whole answer is at most `max` bytes of JSON. */
function fitAnswer(outcome: LegacyOutcome, max: number): LegacyOutcome {
  if (outcome.status !== 'done') return outcome;
  let answer = outcome;
  for (let size = Buffer.byteLength(JSON.stringify(answer)); size > max; size = Buffer.byteLength(JSON.stringify(answer))) {
    answer = { ...answer, output: answer.output.slice(0, Math.floor(answer.output.length * Math.min(0.9, max / size))), truncated: true };
  }
  return answer;
}

/** Every form of `secret` that is looked for: as is, and in the encodings programs commonly print. */
function secretForms(secret: string): Set<string> {
  const forms = new Set<string>([secret, encodeURIComponent(secret), JSON.stringify(secret).slice(1, -1)]);
  const raw = Buffer.from(secret, 'utf8');
  if (raw.length >= 6) {
    const hex = raw.toString('hex');
    forms.add(hex).add(hex.toUpperCase());
    for (let pad = 0; pad < 3; pad++) {
      // The characters that do not depend on the neighbouring bytes.
      const b64 = Buffer.concat([Buffer.alloc(pad), raw]).toString('base64');
      const core = b64.slice(Math.ceil((pad * 8) / 6), Math.floor(((pad + raw.length) * 8) / 6));
      forms.add(core).add(core.replace(/\+/g, '-').replace(/\//g, '_'));
    }
  }
  forms.delete('');
  return forms;
}

/**
 * Remove every secret from `text`: as is, and in the encodings programs
 * commonly print (Base64 at any offset, Base64url, hex, URL and JSON escapes).
 * Every occurrence is found in the original text before anything is replaced, so
 * secrets that overlap or contain each other leave nothing behind.
 *
 * @param cut  The text was cut off, so its end may hold only the beginning of a secret; that is removed too.
 */
export function scrubSecrets(text: string, secrets: readonly string[], cut = false): string {
  const found: [number, number][] = [];
  for (const f of new Set(secrets.flatMap((s) => [...secretForms(s)]))) {
    for (let at = text.indexOf(f); at >= 0; at = text.indexOf(f, at + 1)) found.push([at, at + f.length]);
    if (!cut) continue;
    for (let n = Math.min(f.length - 1, text.length); n > 0; n--) {
      if (text.endsWith(f.slice(0, n))) {
        found.push([text.length - n, text.length]);
        break;
      }
    }
  }
  found.sort((a, b) => a[0] - b[0]);
  let out = '';
  let end = 0;
  for (const [from, to] of found) {
    if (from >= end) out += `${text.slice(end, from)}[REDACTED]`;
    end = Math.max(end, to);
  }
  return out + text.slice(end);
}
