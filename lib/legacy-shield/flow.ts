/**
 * Legacy Software Shield — the agent side: from an untrusted document to a
 * checked result.
 *
 * 1. The quarantined extractor turns the document into typed values.
 * 2. The planner sees those values (text fields only by length) and names one
 *    template and, for each slot, the field that fills it. It cannot supply a
 *    value of its own.
 * 3. The mediator decides and runs it (see {@link LegacyMediator}).
 * 4. The output is untrusted too, so it goes through its own extractor before
 *    the planner or anyone else uses it.
 *
 * @module LegacyShieldFlow
 */

import { FramedLeaseTransport } from '../perpetual/vsock-relay';
import { describeTemplate, slotsOf, type LegacyTemplate } from './commands';
import { ExtractedRecord, fieldOf, QuarantinedExtractor, type PlannerView } from './extractor';
import type { LegacyOutcome, LegacyRequest } from './mediator';

/** Sends requests to the mediator. */
export interface LegacyClient {
  send(request: LegacyRequest): Promise<LegacyOutcome>;
}

function parseOutcome(value: unknown): LegacyOutcome {
  const v = value as Record<string, unknown> | null;
  if (v && typeof v === 'object') {
    if (v['status'] === 'done' && Number.isInteger(v['exitCode']) && typeof v['output'] === 'string') return { status: 'done', exitCode: v['exitCode'] as number, output: v['output'], truncated: v['truncated'] === true };
    if (v['status'] === 'pending' && typeof v['ticket'] === 'string') return { status: 'pending', ticket: v['ticket'] };
    if (v['status'] === 'refused' && typeof v['reason'] === 'string') return { status: 'refused', reason: v['reason'] };
  }
  throw new Error('LegacyClient: malformed answer from the mediator');
}

/** Talks to a mediator on the same host. `lease` returns the current `encodeLeaseHeader` value. */
export class HttpLegacyClient implements LegacyClient {
  private readonly url: string;

  constructor(baseUrl: string, private readonly lease: () => string, private readonly timeoutMs = 70_000) {
    if (!/^https?:\/\/[^/?#\s@]+\/?$/.test(baseUrl)) throw new TypeError('HttpLegacyClient: baseUrl must be an http(s) origin');
    this.url = `${baseUrl.replace(/\/$/, '')}/v1/legacy`;
  }

  async send(request: LegacyRequest): Promise<LegacyOutcome> {
    const res = await fetch(this.url, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(this.timeoutMs),
      headers: { 'Content-Type': 'application/json', 'X-Network-AI-Lease': this.lease() },
      body: JSON.stringify(request),
    });
    return parseOutcome(await res.json());
  }
}

/** Talks to the mediator from inside a sandbox, through the `VsockRelay` socket. */
export class RelayLegacyClient implements LegacyClient {
  private readonly transport: FramedLeaseTransport;

  constructor(socketPath: string, private readonly lease: () => string, timeoutMs = 70_000) {
    this.transport = new FramedLeaseTransport(socketPath, timeoutMs);
  }

  async send(request: LegacyRequest): Promise<LegacyOutcome> {
    return parseOutcome(await this.transport.legacy({ ...request, lease: this.lease() }));
  }
}

/** The planner's choice: a template name, and for each slot the name of an extracted field. */
export interface LegacyPlan {
  command: string;
  slots: Record<string, string>;
}

/** Your planning model or code. It sees checked values and the commands available, never the document. Return `null` to do nothing. */
export type LegacyPlanner = (input: {
  task: string;
  values: PlannerView;
  commands: readonly ReturnType<typeof describeTemplate>[];
}) => Promise<LegacyPlan | null>;

/** Options for {@link LegacyShield}. */
export interface LegacyShieldOptions {
  extractor: QuarantinedExtractor;
  planner: LegacyPlanner;
  /** The templates the planner may choose from (the mediator holds its own copy and decides) */
  templates: readonly LegacyTemplate[];
  client: LegacyClient;
  /** Template name → extractor for its output. A template without one reports only its exit code. */
  outputs?: Readonly<Record<string, QuarantinedExtractor>>;
  /** Pause between questions while a person decides (default 5 s) */
  pollMs?: number;
  /** Longest wait for a person (default 10 min) */
  maxWaitMs?: number;
}

/** Result of {@link LegacyShield.run}. Contains checked values only. */
export type LegacyShieldResult =
  | { status: 'done'; command: string; exitCode: number; truncated: boolean; values?: PlannerView; record?: ExtractedRecord; outputProblem?: string }
  | { status: 'nothing-to-do' }
  | { status: 'stopped'; step: 'extract' | 'plan' | 'run'; reason: string };

/** Runs the whole flow for one document. */
export class LegacyShield {
  private readonly templates: ReadonlyMap<string, LegacyTemplate>;

  constructor(private readonly options: LegacyShieldOptions) {
    if (!(options?.extractor instanceof QuarantinedExtractor)) throw new TypeError('LegacyShield: extractor is required');
    if (typeof options.planner !== 'function') throw new TypeError('LegacyShield: planner is required');
    if (typeof options.client?.send !== 'function') throw new TypeError('LegacyShield: client is required');
    if (!Array.isArray(options.templates) || options.templates.length === 0) throw new TypeError('LegacyShield: templates are required');
    this.templates = new Map(options.templates.map((t) => [t.name, t]));
  }

  /** Process `document` for `task` (operator-written). */
  async run(task: string, document: string): Promise<LegacyShieldResult> {
    const extracted = await this.options.extractor.extract(document);
    if (!extracted.ok) return { status: 'stopped', step: 'extract', reason: [extracted.reason, ...extracted.problems].join(': ') };
    const { record } = extracted;

    let plan: LegacyPlan | null;
    try {
      const answer = await this.options.planner({ task, values: record.forPlanner(), commands: [...this.templates.values()].map(describeTemplate) });
      plan = JSON.parse(JSON.stringify(answer ?? null)) as LegacyPlan | null;
    } catch {
      return { status: 'stopped', step: 'plan', reason: 'planner failed' };
    }
    if (plan === null) return { status: 'nothing-to-do' };
    const filled = this.fill(plan, record);
    if ('reason' in filled) return { status: 'stopped', step: 'plan', reason: filled.reason };

    let outcome: LegacyOutcome;
    try {
      outcome = await this.send({ template: plan.command, values: filled.values });
    } catch {
      return { status: 'stopped', step: 'run', reason: 'mediator unreachable' };
    }
    if (outcome.status !== 'done') return { status: 'stopped', step: 'run', reason: outcome.status === 'refused' ? outcome.reason : 'still waiting for approval' };

    const result = { status: 'done' as const, command: plan.command, exitCode: outcome.exitCode, truncated: outcome.truncated };
    const reader = Object.prototype.hasOwnProperty.call(this.options.outputs ?? {}, plan.command) ? this.options.outputs![plan.command]! : undefined;
    if (!reader) return result;
    const read = await reader.extract(outcome.output);
    return read.ok ? { ...result, values: read.record.forPlanner(), record: read.record } : { ...result, outputProblem: [read.reason, ...read.problems].join(': ') };
  }

  /** Turn field names into values. The planner can only point at what was extracted. */
  private fill(plan: LegacyPlan, record: ExtractedRecord): { values: Record<string, unknown> } | { reason: string } {
    if (typeof plan !== 'object' || typeof plan.command !== 'string' || !plan.slots || typeof plan.slots !== 'object' || Array.isArray(plan.slots)) return { reason: 'malformed plan' };
    const template = this.templates.get(plan.command);
    if (!template) return { reason: 'unknown command' };
    const slots = slotsOf(template);
    if (Object.keys(plan.slots).some((s) => !slots.has(s))) return { reason: 'unknown slot' };
    const values: Record<string, unknown> = {};
    for (const [name, spec] of slots) {
      const from = Object.prototype.hasOwnProperty.call(plan.slots, name) ? plan.slots[name] : undefined;
      const field = typeof from === 'string' ? fieldOf(record, from) : null;
      if (!field) return { reason: `slot ${name} is not filled from an extracted field` };
      if (field.untrustedText && spec.acceptsUntrustedText !== true) return { reason: `slot ${name} does not accept text from a document` };
      values[name] = field.value;
    }
    return { values };
  }

  private async send(request: LegacyRequest): Promise<LegacyOutcome> {
    const poll = this.options.pollMs ?? 5_000;
    const until = Date.now() + (this.options.maxWaitMs ?? 600_000);
    let outcome = await this.options.client.send(request);
    while (outcome.status === 'pending' && Date.now() < until) {
      await new Promise((r) => setTimeout(r, poll));
      outcome = await this.options.client.send({ ticket: outcome.ticket });
    }
    return outcome;
  }
}
