/**
 * Governance — caps for whole groups of agents, access that sponsors have in
 * common, and limits on how many agents live and how deep they spawn.
 *
 * `BlastRadiusGovernor` halts one agent that crosses its cap.
 * {@link GroupGovernor} is different on purpose: a group at its cap is refused
 * until the time window moves on, and nobody is halted, so one agent cannot
 * stop its peers for good by using up what they share. Use both:
 *
 * ```typescript
 * const governor = composeGovernors(perAgent, new SponsorGovernor(...), new GroupGovernor(...));
 * ```
 *
 * No cap is on by default.
 *
 * @module GovernanceGroups
 */

import type { ActionGovernor, ActionKind, GovernedAction, GovernorVerdict } from '../defence/blast-radius';
import type { LeaseScope, PopulationLimits } from '../perpetual/types';

/** Whom an agent works for, from its signed card. */
export interface AgentMembership {
  /** Every sponsor of the agent */
  principals: readonly string[];
  org?: string;
  /** A group you form yourself, such as one task force of agents */
  group?: string;
}

/** Finds the membership of an authenticated agent; `null` when it is unknown. `AgentDirectory.membership` fits. */
export type MembershipLookup = (agentId: string) => AgentMembership | null | undefined;

// ── Group caps ───────────────────────────────────────────────────────────────

/** Caps for one principal, one group, or everybody. An omitted cap is not enforced. */
export interface GroupLimits {
  actionsPerMinute?: number;
  actionsPerHour?: number;
  bytesOutPerHour?: number;
}

/** A group reached a cap. */
export interface GroupCapEvent {
  at: number;
  /** `principal:<name>`, `group:<name>`, or `global` */
  scope: string;
  limit: keyof GroupLimits;
  max: number;
  /** The agent whose action was refused (or, in monitor mode, would have been) */
  agentId: string;
  mode: 'enforce' | 'monitor';
}

/** Options for {@link GroupGovernor}. */
export interface GroupGovernorOptions {
  membership: MembershipLookup;
  perPrincipal?: GroupLimits;
  /** Other caps for some principals (merged over `perPrincipal`) */
  principals?: Readonly<Record<string, GroupLimits>>;
  perGroup?: GroupLimits;
  groups?: Readonly<Record<string, GroupLimits>>;
  global?: GroupLimits;
  /** `enforce` (default) refuses; `monitor` only reports */
  mode?: 'enforce' | 'monitor';
  /** Called when a cap refuses, at most once a minute for each scope and cap */
  onCap?: (event: GroupCapEvent) => void;
  now?: () => number;
}

const MINUTE = 60_000;
const BUCKETS = 60;
const CAPS = ['actionsPerMinute', 'actionsPerHour', 'bytesOutPerHour'] as const;

/** Sum over a moving window, kept in 60 buckets. */
class Window {
  private readonly sums = new Float64Array(BUCKETS);
  private readonly slots = new Float64Array(BUCKETS).fill(-1);
  constructor(private readonly bucketMs: number) {}

  add(at: number, n: number): void {
    const slot = Math.floor(at / this.bucketMs);
    const i = slot % BUCKETS;
    if (this.slots[i] !== slot) {
      this.slots[i] = slot;
      this.sums[i] = 0;
    }
    this.sums[i]! += n;
  }

  total(at: number): number {
    const slot = Math.floor(at / this.bucketMs);
    let n = 0;
    for (let i = 0; i < BUCKETS; i++) if (this.slots[i]! > slot - BUCKETS && this.slots[i]! <= slot) n += this.sums[i]!;
    return n;
  }
}

interface Usage { minute: Window; hour: Window; bytes: Window; lastAt: number; reported: Map<string, number> }

function assertLimits(l: GroupLimits | undefined, label: string): void {
  if (l === undefined) return;
  if (l === null || typeof l !== 'object') throw new TypeError(`GroupGovernor: ${label} must be an object`);
  for (const [k, v] of Object.entries(l)) {
    if (!(CAPS as readonly string[]).includes(k)) throw new TypeError(`GroupGovernor: unknown limit "${k}" in ${label}`);
    if (v !== undefined && !(Number.isInteger(v) && v >= 0)) throw new TypeError(`GroupGovernor: ${label}.${k} must be a non-negative integer`);
  }
}

/** Caps per principal, per group, and overall, next to the caps per agent. */
export class GroupGovernor implements ActionGovernor {
  private readonly usage = new Map<string, Usage>();
  private readonly enforce: boolean;
  private readonly now: () => number;

  constructor(private readonly options: GroupGovernorOptions) {
    if (typeof options?.membership !== 'function') throw new TypeError('GroupGovernor: membership is required');
    assertLimits(options.perPrincipal, 'perPrincipal');
    assertLimits(options.perGroup, 'perGroup');
    assertLimits(options.global, 'global');
    for (const [k, l] of Object.entries(options.principals ?? {})) assertLimits(l, `principals.${k}`);
    for (const [k, l] of Object.entries(options.groups ?? {})) assertLimits(l, `groups.${k}`);
    if (options.mode !== undefined && options.mode !== 'enforce' && options.mode !== 'monitor') throw new TypeError('GroupGovernor: mode must be enforce or monitor');
    this.enforce = options.mode !== 'monitor';
    this.now = options.now ?? Date.now;
  }

  /** Refuse an action that would take a group over its cap. Refused actions are not counted. */
  check(action: GovernedAction): GovernorVerdict {
    return this.decide(action, true);
  }

  /** The verdict without counting the action (`composeGovernors` asks this first). */
  peek(action: GovernedAction): GovernorVerdict {
    return this.decide(action, false);
  }

  private decide(action: GovernedAction, count: boolean): GovernorVerdict {
    const bytes = action?.bytesOut ?? 0;
    if (!action || typeof action.agentId !== 'string' || !(Number.isFinite(bytes) && bytes >= 0)) return { allowed: false, reason: 'malformed action' };
    const at = this.now();
    const member = this.options.membership(action.agentId);
    const scopes: [string, GroupLimits][] = [];
    if (this.options.global) scopes.push(['global', this.options.global]);
    const { perPrincipal, principals, perGroup, groups } = this.options;
    if (!member && (perPrincipal || principals || perGroup || groups)) return this.enforce ? { allowed: false, reason: 'unknown agent' } : { allowed: true, reason: 'monitor: unknown agent' };
    if (perPrincipal || principals) {
      // Without a principal nobody's cap would count the action.
      if (!member || member.principals.length === 0) return this.enforce ? { allowed: false, reason: 'the agent has no known principal' } : { allowed: true, reason: 'monitor: the agent has no known principal' };
      for (const p of new Set(member.principals)) scopes.push([`principal:${p}`, { ...this.options.perPrincipal, ...own(this.options.principals, p) }]);
    }
    if (member?.group !== undefined && (this.options.perGroup || this.options.groups)) scopes.push([`group:${member.group}`, { ...this.options.perGroup, ...own(this.options.groups, member.group) }]);

    // Every scope is asked before any is charged, so a refusal costs nobody anything.
    let warning: string | undefined;
    for (const [scope, limits] of scopes) {
      const u = this.of(scope, at);
      const next = { actionsPerMinute: () => u.minute.total(at) + 1, actionsPerHour: () => u.hour.total(at) + 1, bytesOutPerHour: () => u.bytes.total(at) + bytes };
      for (const cap of CAPS) {
        const max = limits[cap];
        if (max === undefined || next[cap]() <= max) continue;
        this.notify(u, { at, scope, limit: cap, max, agentId: action.agentId, mode: this.enforce ? 'enforce' : 'monitor' });
        if (this.enforce) return { allowed: false, reason: `${scope} is at its cap of ${max} (${cap}); try again later` };
        warning ??= `monitor: ${scope} is over its cap of ${max} (${cap})`;
      }
    }
    if (count) for (const [scope] of scopes) {
      const u = this.of(scope, at);
      u.minute.add(at, 1);
      u.hour.add(at, 1);
      u.bytes.add(at, bytes);
      u.lastAt = at;
    }
    return warning ? { allowed: true, reason: warning } : { allowed: true };
  }

  private of(scope: string, at: number): Usage {
    let u = this.usage.get(scope);
    if (!u) {
      // Names come from signed cards or from you, so this stays small; forget idle ones all the same.
      if (this.usage.size >= 10_000) for (const [k, v] of this.usage) if (at - v.lastAt > 61 * MINUTE) this.usage.delete(k);
      u = { minute: new Window(MINUTE / BUCKETS), hour: new Window(MINUTE), bytes: new Window(MINUTE), lastAt: at, reported: new Map() };
      this.usage.set(scope, u);
    }
    return u;
  }

  private notify(u: Usage, e: GroupCapEvent): void {
    if (e.at - (u.reported.get(e.limit) ?? -Infinity) < MINUTE) return;
    u.reported.set(e.limit, e.at);
    try {
      this.options.onCap?.(e);
    } catch {
      // Reporting must never change the decision.
    }
  }
}

function own<T>(o: Readonly<Record<string, T>> | undefined, k: string): T | undefined {
  return o && Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined;
}

// ── Sponsors ─────────────────────────────────────────────────────────────────

/**
 * What agents of one principal may touch, per kind of action: names, or
 * prefixes ending in `*`. A kind that is not listed is not allowed. Egress is
 * matched by destination, everything else by resource.
 */
export type PrincipalAccess = Readonly<Partial<Record<ActionKind, readonly string[]>>>;

/** Refuses whatever is not allowed to every sponsor of an agent, so a shared agent never lends one sponsor the access of another. */
export class SponsorGovernor implements ActionGovernor {
  /**
   * @param membership  Membership of an authenticated agent
   * @param accessOf    Access of one principal; `undefined` for an unknown one, which allows nothing
   */
  constructor(private readonly membership: MembershipLookup, private readonly accessOf: (principal: string) => PrincipalAccess | undefined) {
    if (typeof membership !== 'function' || typeof accessOf !== 'function') throw new TypeError('SponsorGovernor: membership and accessOf are required');
  }

  /** The same as {@link check}: this governor counts nothing. */
  peek(action: GovernedAction): GovernorVerdict {
    return this.check(action);
  }

  /** Allowed only when every sponsor may do it. */
  check(action: GovernedAction): GovernorVerdict {
    const member = this.membership(action.agentId);
    if (!member || member.principals.length === 0) return { allowed: false, reason: 'the agent has no known principal' };
    const target = action.kind === 'egress' ? action.destination : action.resource;
    for (const p of member.principals) {
      const access = this.accessOf(p);
      const allowed = access && Object.prototype.hasOwnProperty.call(access, action.kind) ? access[action.kind] : undefined;
      if (!Array.isArray(allowed) || !allowed.some((a) => a === '*' || (target !== undefined && matches(a, target)))) return { allowed: false, reason: `not allowed for every sponsor of this agent (${action.kind})` };
    }
    return { allowed: true };
  }
}

function matches(pattern: string, value: string): boolean {
  if (!pattern.endsWith('*')) return pattern === value;
  // A prefix says nothing about where a path with ".." leads.
  return value.startsWith(pattern.slice(0, -1)) && !value.split(/[\\/]/).includes('..');
}

const TIERS = ['observe', 'standard', 'elevated'] as const;

/** The scope that every given scope contains, for a lease of an agent with several sponsors. */
export function commonScope(scopes: readonly LeaseScope[]): LeaseScope {
  if (!Array.isArray(scopes) || scopes.length === 0) throw new TypeError('commonScope: at least one scope is required');
  const shared = (pick: (s: LeaseScope) => readonly string[] | undefined): string[] => [...new Set(pick(scopes[0]!) ?? [])].filter((x) => scopes.every((s) => (pick(s) ?? []).includes(x)));
  const limits = scopes.map((s) => s.population).filter((p): p is PopulationLimits => p !== undefined);
  return {
    tier: TIERS[Math.min(...scopes.map((s) => Math.max(0, TIERS.indexOf(s.tier))))]!,
    tools: shared((s) => s.tools), paths: shared((s) => s.paths), destinations: shared((s) => s.destinations),
    ...(limits.length > 0 ? { population: { maxLiveAgents: Math.min(...limits.map((p) => p.maxLiveAgents)), maxSpawnDepth: Math.min(...limits.map((p) => p.maxSpawnDepth)) } } : {}),
  };
}

// ── Population ───────────────────────────────────────────────────────────────

/** Thrown when a new agent would exceed the limits in the lease. */
export class PopulationLimitError extends Error {
  readonly code = 'POPULATION_LIMIT';
  constructor(message: string) {
    super(message);
    this.name = 'PopulationLimitError';
  }
}

/**
 * Counts live agents and their spawn depth against `scope.population` of the
 * run's signed lease. Whatever starts agents asks here first. The limits are
 * read from the current lease each time, so a tightened policy applies to the
 * next agent.
 */
export class PopulationGuard {
  private readonly live = new Map<string, number>();

  /** @param scope  Scope of the current verified lease, e.g. `() => guard.currentLease?.claims.scope`; `undefined` refuses every new agent */
  constructor(private readonly scope: () => LeaseScope | null | undefined) {
    if (typeof scope !== 'function') throw new TypeError('PopulationGuard: scope is required');
  }

  /** Admit a new agent started by `parent` (omit it for an agent started by a person or the run itself). Throws {@link PopulationLimitError}. */
  admit(agentId: string, parent?: string): void {
    if (typeof agentId !== 'string' || agentId === '' || this.live.has(agentId)) throw new PopulationLimitError('the agent id is missing or already in use');
    const scope = this.scope();
    if (!scope) throw new PopulationLimitError('no valid lease');
    const above = parent === undefined ? -1 : this.live.get(parent);
    if (above === undefined) throw new PopulationLimitError('the parent is not a live agent');
    const limits = scope.population;
    if (limits && this.live.size >= limits.maxLiveAgents) throw new PopulationLimitError(`the lease allows ${limits.maxLiveAgents} live agent(s)`);
    if (limits && above + 1 > limits.maxSpawnDepth) throw new PopulationLimitError(`the lease allows a spawn depth of ${limits.maxSpawnDepth}`);
    this.live.set(agentId, above + 1);
  }

  /** Forget an agent that ended. Agents it started keep their depth. */
  release(agentId: string): void {
    this.live.delete(agentId);
  }

  /** Number of live agents. */
  get size(): number {
    return this.live.size;
  }

  /** Depth of a live agent: 0 when a person or the run started it. */
  depthOf(agentId: string): number | undefined {
    return this.live.get(agentId);
  }
}
