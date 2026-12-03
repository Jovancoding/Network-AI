/**
 * Adversarial assurance — plan-versus-action enforcement (Phase 7.6).
 *
 * Before acting, an agent declares what it will touch: tools, blackboard
 * keys, file paths, egress destinations. The orchestrator or operator
 * approves the plan; from then on anything outside it is **blocked**, not
 * just flagged: `planCheck()` vetoes blackboard commits, `PlanRegistry.assert()`
 * guards tool calls, and `planDetector()` turns out-of-plan observations into
 * critical sentry findings. Approved plans can only be narrowed (tighten-only)
 * unless the operator approves a wider one, and they expire.
 *
 * Patterns are exact names, or a prefix ending in `*` (`report:*`, `src/*`).
 *
 * @module AssurancePlan
 */

import type { AssuranceChange, VetoCheck } from './veto-chain';
import type { AuthorizationVerifier } from './identity';

/** What an agent may touch while working on one task. */
export interface ActionPlan {
  agentId: string;
  taskId: string;
  tools?: readonly string[];
  keys?: readonly string[];
  paths?: readonly string[];
  destinations?: readonly string[];
  /** Epoch ms; the plan stops authorizing anything after this */
  expiresAt: number;
}

/** Kind of action checked against a plan. */
export type PlanActionKind = 'tool' | 'key' | 'path' | 'destination';

/** Thrown by {@link PlanRegistry.assert} for out-of-plan actions. */
export class PlanViolationError extends Error {
  constructor(message: string, readonly agentId: string, readonly kind: PlanActionKind, readonly target: string) {
    super(message);
    this.name = 'PlanViolationError';
  }
}

/** Audit event from {@link PlanRegistry}. */
export interface PlanEvent {
  at: number;
  action: 'approved' | 'revoked' | 'violation';
  agentId: string;
  taskId?: string;
  kind?: PlanActionKind;
  target?: string;
  reason?: string;
}

const ID = /^[A-Za-z0-9_.:@-]{1,128}$/;
const FIELDS: Record<PlanActionKind, 'tools' | 'keys' | 'paths' | 'destinations'> = { tool: 'tools', key: 'keys', path: 'paths', destination: 'destinations' };
const MAX_PLANS = 100_000;
const MAX_TTL = 7 * 24 * 60 * 60 * 1000;

function normPath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+/g, '/');
}

function matches(pattern: string, target: string, kind: PlanActionKind): boolean {
  const t = kind === 'path' ? normPath(target) : target;
  const p = kind === 'path' ? normPath(pattern) : pattern;
  return p.endsWith('*') ? t.startsWith(p.slice(0, -1)) : t === p;
}

function validPattern(p: unknown, kind: PlanActionKind): boolean {
  if (typeof p !== 'string' || p.length === 0 || p.length > 512 || p.includes('\0')) return false;
  if (p === '*') return false;
  if (p.indexOf('*') !== -1 && p.indexOf('*') !== p.length - 1) return false;
  if (kind === 'path' && normPath(p).split('/').includes('..')) return false;
  return true;
}

/** Whether pattern `i` grants nothing beyond pattern `o`. */
function covered(i: string, o: string, kind: PlanActionKind): boolean {
  const n = (s: string) => (kind === 'path' ? normPath(s) : s);
  if (o.endsWith('*')) return n(i.endsWith('*') ? i.slice(0, -1) : i).startsWith(n(o.slice(0, -1)));
  return !i.endsWith('*') && n(i) === n(o);
}

/** Whether every pattern in `inner` is covered by some pattern in `outer`. */
function subset(inner: readonly string[] | undefined, outer: readonly string[] | undefined, kind: PlanActionKind): boolean {
  return (inner ?? []).every((i) => (outer ?? []).some((o) => covered(i, o, kind)));
}

/** Approved plans per agent; checks actions against them. */
export class PlanRegistry {
  private readonly plans = new Map<string, ActionPlan>();
  /** Operator-set upper bound per agent for orchestrator-approved plans */
  private readonly ceilings = new Map<string, Omit<ActionPlan, 'agentId' | 'taskId' | 'expiresAt'>>();
  private readonly now: () => number;

  /**
   * @param options.authorizations  Verifies signed approvals (operator and orchestrator keys); required.
   */
  constructor(private readonly options: { authorizations: AuthorizationVerifier; onEvent?: (event: PlanEvent) => void; now?: () => number }) {
    if (!options?.authorizations || typeof options.authorizations.consume !== 'function') throw new TypeError('PlanRegistry: an AuthorizationVerifier is required');
    this.now = options.now ?? Date.now;
  }

  /**
   * Operator-set upper bound for `agentId`: orchestrator approvals for an
   * agent with no active plan must stay inside it. Authorization:
   * `signAuthorization('operator', 'plan-ceiling', { agentId, ceiling }, key)`.
   */
  setCeiling(agentId: string, ceilingInput: Omit<ActionPlan, 'agentId' | 'taskId' | 'expiresAt'>, authorization: unknown): void {
    if (!ID.test(String(agentId))) throw new TypeError('PlanRegistry: invalid agentId');
    const ceiling = JSON.parse(JSON.stringify(ceilingInput ?? {})) as Omit<ActionPlan, 'agentId' | 'taskId' | 'expiresAt'>;
    this.validateLists(ceiling);
    this.options.authorizations.consume(authorization, 'plan-ceiling', { agentId, ceiling }, ['operator']);
    this.ceilings.set(agentId, { tools: [...(ceiling.tools ?? [])], keys: [...(ceiling.keys ?? [])], paths: [...(ceiling.paths ?? [])], destinations: [...(ceiling.destinations ?? [])] });
  }

  /**
   * Approve a plan with a signed authorization over this exact plan
   * (`signAuthorization(role, 'plan-approve', plan, key)`). The operator may
   * approve anything. An orchestrator may only approve plans inside the
   * agent's currently active plans (any task) — or, when the agent has none,
   * inside its operator ceiling if one is set.
   */
  approve(planInput: ActionPlan, authorization: unknown): void {
    let plan: ActionPlan;
    try {
      plan = JSON.parse(JSON.stringify(planInput)) as ActionPlan;
    } catch {
      throw new TypeError('PlanRegistry: plan must be plain data');
    }
    if (!plan || !ID.test(String(plan.agentId)) || !ID.test(String(plan.taskId))) throw new TypeError('PlanRegistry: plan needs valid agentId and taskId');
    const at = this.now();
    if (!Number.isFinite(plan.expiresAt) || plan.expiresAt <= at || plan.expiresAt - at > MAX_TTL) throw new TypeError('PlanRegistry: expiresAt must be in the future and within 7 days');
    this.validateLists(plan);
    const role = this.options.authorizations.consume(authorization, 'plan-approve', plan, ['operator', 'orchestrator']);
    const id = `${plan.agentId}\0${plan.taskId}`;
    const prev = this.plans.get(id);
    if (role !== 'operator') {
      const active = [...this.plans.values()].filter((p) => p.agentId === plan.agentId && p.expiresAt > at);
      const kinds = Object.keys(FIELDS) as PlanActionKind[];
      if (active.length > 0) {
        const union = (k: PlanActionKind) => active.flatMap((p) => [...(p[FIELDS[k]] ?? [])]);
        const inside = kinds.every((k) => subset(plan[FIELDS[k]], union(k), k)) && plan.expiresAt <= Math.max(...active.map((p) => p.expiresAt));
        if (!inside) throw new Error('PlanRegistry: an orchestrator can only narrow an agent\'s active plans; widening needs the operator');
        if (prev && prev.expiresAt > at && !kinds.every((k) => subset(plan[FIELDS[k]], prev[FIELDS[k]], k))) throw new Error('PlanRegistry: an approved plan can only be narrowed; widening needs the operator');
      } else {
        const ceiling = this.ceilings.get(plan.agentId);
        if (ceiling && !kinds.every((k) => subset(plan[FIELDS[k]], ceiling[FIELDS[k]], k))) throw new Error('PlanRegistry: plan exceeds the operator ceiling for this agent');
      }
    }
    if (!prev && this.plans.size >= MAX_PLANS) this.sweep();
    if (!prev && this.plans.size >= MAX_PLANS) throw new Error('PlanRegistry: plan limit reached');
    this.plans.set(id, { ...plan, tools: [...(plan.tools ?? [])], keys: [...(plan.keys ?? [])], paths: [...(plan.paths ?? [])], destinations: [...(plan.destinations ?? [])] });
    this.emit({ action: 'approved', agentId: plan.agentId, taskId: plan.taskId, reason: role });
  }

  private validateLists(plan: Partial<ActionPlan>): void {
    for (const kind of Object.keys(FIELDS) as PlanActionKind[]) {
      const list = plan[FIELDS[kind]];
      if (list === undefined) continue;
      if (!Array.isArray(list) || list.length > 256 || !list.every((p) => validPattern(p, kind))) throw new TypeError(`PlanRegistry: invalid ${FIELDS[kind]} (exact names or one trailing *; no bare *, no ..)`);
    }
  }

  /** Withdraw a plan; the agent may then touch nothing for that task. */
  revoke(agentId: string, taskId: string): void {
    if (this.plans.delete(`${agentId}\0${taskId}`)) this.emit({ action: 'revoked', agentId, taskId });
  }

  /** Reason the action is outside every active plan of `agentId`, or `null` if a plan allows it. */
  check(agentId: string, kind: PlanActionKind, target: string): string | null {
    if (!FIELDS[kind]) return `unknown action kind ${String(kind)}`;
    if (typeof target !== 'string' || target.length === 0) return 'empty target';
    if (kind === 'path' && normPath(target).split('/').includes('..')) return 'path escapes with ..';
    const at = this.now();
    let active = 0;
    for (const p of this.plans.values()) {
      if (p.agentId !== agentId || p.expiresAt <= at) continue;
      active++;
      if ((p[FIELDS[kind]] ?? []).some((pat) => matches(pat, target, kind))) return null;
    }
    return active === 0 ? `${agentId} has no approved plan` : `${kind} "${target}" is not in ${agentId}'s approved plan`;
  }

  /** Throw {@link PlanViolationError} (and record a violation) unless an active plan allows the action. */
  assert(agentId: string, kind: PlanActionKind, target: string): void {
    const reason = this.check(agentId, kind, target);
    if (!reason) return;
    this.emit({ action: 'violation', agentId, kind, target, reason });
    throw new PlanViolationError(reason, agentId, kind, target);
  }

  private sweep(): void {
    const at = this.now();
    for (const [id, p] of this.plans) if (p.expiresAt <= at) this.plans.delete(id);
  }

  private emit(e: Omit<PlanEvent, 'at'>): void {
    try {
      this.options.onEvent?.({ at: this.now(), ...e });
    } catch {
      // Audit sinks never break the decision.
    }
  }
}

/** Veto blackboard commits to keys outside the proposer's approved plan. */
export function planCheck(registry: PlanRegistry, opts: { name?: string } = {}): VetoCheck {
  return {
    name: opts.name ?? 'plan',
    check(change: AssuranceChange) {
      const reason = registry.check(change.source_agent, 'key', change.key);
      return reason ? { allow: false, reason } : { allow: true };
    },
  };
}

const OBS_KIND: Record<string, PlanActionKind | undefined> = { tool: 'tool', file: 'path', blackboard: 'key', egress: 'destination' };

/** Observation shape shared with perpetual `SentryObservation`. */
export interface PlanObservation {
  at: number;
  kind: string;
  agentId?: string;
  runId?: string;
  action?: string;
  target?: string;
}

/** Finding shape shared with perpetual `SentryFinding`. */
export interface PlanFinding {
  detector: 'plan-deviation';
  level: 'critical';
  reason: string;
  agentId?: string;
  runId?: string;
  at: number;
}

/**
 * Sentry detector: any observed tool / file / blackboard / egress action
 * outside the agent's plan is a critical finding. Works with `Sentry` and
 * with `sentryCheck()`.
 */
export function planDetector(registry: PlanRegistry): { readonly name: 'plan-deviation'; inspect(obs: PlanObservation): PlanFinding | null } {
  return {
    name: 'plan-deviation',
    inspect(obs) {
      const kind = OBS_KIND[obs.kind];
      if (!kind || !obs.agentId) return null;
      const target = kind === 'tool' ? obs.action : obs.target;
      if (!target) return null;
      const reason = registry.check(obs.agentId, kind, target);
      return reason ? { detector: 'plan-deviation', level: 'critical', reason, agentId: obs.agentId, runId: obs.runId, at: obs.at } : null;
    },
  };
}
