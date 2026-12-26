/**
 * Runtime Defence — blast-radius and velocity caps (roadmap 13.1).
 *
 * One governor shared by every choke point an agent's actions pass through
 * (`AdapterRegistry`, `AgentRuntime`, `EgressProxy`, `LockedBlackboard`,
 * `AgentChannel`). Each records the action before doing it; the governor
 * counts per agent — actions per minute, total actions, distinct secrets,
 * distinct resources, distinct destinations, bytes sent out — and once an
 * agent crosses a cap it refuses every further action from that agent until
 * it is released (see `QuarantineManager`, which requires a signed human
 * approval). A compromised agent therefore cannot do more damage than the
 * caps allow, however fast it acts.
 *
 * `mode: 'monitor'` reports breaches without refusing, for tuning caps on a
 * real workload before enforcing them.
 *
 * @module BlastRadius
 */

/** The kind of action recorded at a choke point. */
export type ActionKind = 'agent' | 'tool' | 'shell' | 'file-read' | 'file-write' | 'egress' | 'blackboard' | 'message';

/** One action an agent is about to take. Never carries secret values. */
export interface GovernedAction {
  agentId: string;
  kind: ActionKind;
  /** Run the action belongs to, when known (perpetual runs) */
  runId?: string;
  /** What is touched: file path, blackboard key, tool or agent name, message recipient */
  resource?: string;
  /** Network destination: egress route name or host */
  destination?: string;
  /** Identifier (never the value) of a secret or credential read or used */
  secret?: string;
  /** Bytes leaving the system with this action */
  bytesOut?: number;
}

/** Decision for one action. */
export interface GovernorVerdict {
  allowed: boolean;
  /** Why it was refused (or, in monitor mode, which cap it crossed) */
  reason?: string;
}

/** Anything a choke point can ask before acting. Must be synchronous. */
export interface ActionGovernor {
  check(action: GovernedAction): GovernorVerdict;
  /** Why every action of `agentId` is refused, or `null`. Asked again, without counting anything, when an action waited for approval. */
  haltedReason?(agentId: string): string | null;
  /** The verdict without counting the action, for a governor that counts */
  peek?(action: GovernedAction): GovernorVerdict;
}

/** Caps per agent; an omitted cap is not enforced. */
export interface BlastRadiusLimits {
  /** Actions in any rolling 60 s window */
  actionsPerMinute?: number;
  /** Actions over the agent's lifetime (until released) */
  totalActions?: number;
  /** Distinct secrets or credentials used */
  distinctSecrets?: number;
  /** Distinct resources touched (paths, keys, tools, recipients) */
  distinctResources?: number;
  /** Distinct network destinations */
  distinctDestinations?: number;
  /** Total bytes sent out */
  bytesOut?: number;
}

/** A cap an agent crossed. */
export interface BlastRadiusBreach {
  agentId: string;
  runId?: string;
  limit: keyof BlastRadiusLimits;
  value: number;
  max: number;
  at: number;
  action: GovernedAction;
  mode: 'enforce' | 'monitor';
}

/** Options for {@link BlastRadiusGovernor}. */
export interface BlastRadiusOptions {
  limits: BlastRadiusLimits;
  /** Different caps for specific agents (matched by exact id; merged over `limits`) */
  perAgent?: Record<string, BlastRadiusLimits>;
  /** `enforce` (default) refuses and halts the agent; `monitor` only reports */
  mode?: 'enforce' | 'monitor';
  /** Called once per crossed cap per agent (wire to `QuarantineManager.quarantine`); errors are ignored */
  onBreach?: (breach: BlastRadiusBreach) => void;
  /** Most agents tracked at once (default 100,000); beyond it new agents are refused in enforce mode */
  maxAgents?: number;
  now?: () => number;
}

interface Counters {
  recent: number[];
  total: number;
  secrets: Set<string>;
  resources: Set<string>;
  destinations: Set<string>;
  bytesOut: number;
  halted: string | null;
  reported: Set<string>;
}

const LIMIT_KEYS: readonly (keyof BlastRadiusLimits)[] = ['actionsPerMinute', 'totalActions', 'distinctSecrets', 'distinctResources', 'distinctDestinations', 'bytesOut'];
/** Agent ids accepted by the governor (the union of the formats used by the choke points). */
export const GOVERNED_AGENT_ID = /^[A-Za-z0-9_.:@/-]{1,256}$/;

function validateLimits(limits: BlastRadiusLimits, label: string): void {
  if (!limits || typeof limits !== 'object') throw new TypeError(`${label}: limits must be an object`);
  for (const key of Object.keys(limits)) {
    if (!LIMIT_KEYS.includes(key as keyof BlastRadiusLimits)) throw new TypeError(`${label}: unknown limit "${key}"`);
    const v = limits[key as keyof BlastRadiusLimits];
    if (v !== undefined && !(Number.isInteger(v) && v >= 0)) throw new TypeError(`${label}: ${key} must be a non-negative integer`);
  }
}

function emptyCounters(): Counters {
  return { recent: [], total: 0, secrets: new Set(), resources: new Set(), destinations: new Set(), bytesOut: 0, halted: null, reported: new Set() };
}

/** Thrown by choke points that refuse an action on a governor's verdict. */
export class ActionRefusedError extends Error {
  readonly code = 'ACTION_REFUSED';
  constructor(readonly action: GovernedAction, readonly reason: string) {
    super(`Action refused: ${reason}`);
    this.name = 'ActionRefusedError';
  }
}

/** The verdict of `governor` for `action`: allowed when there is no governor, refused when it throws (fail closed). */
export function governorVerdict(governor: ActionGovernor | undefined, action: GovernedAction): GovernorVerdict {
  if (!governor) return { allowed: true };
  try {
    const v = governor.check(action);
    return v && typeof v.allowed === 'boolean' ? v : { allowed: false, reason: 'governor returned no verdict' };
  } catch (err) {
    return { allowed: false, reason: `governor failed: ${err instanceof Error ? err.message : String(err)}` };
  }
}

/** Ask `governor` about `action`; throws {@link ActionRefusedError} when refused. */
export function assertActionAllowed(governor: ActionGovernor | undefined, action: GovernedAction): void {
  const verdict = governorVerdict(governor, action);
  if (!verdict.allowed) throw new ActionRefusedError(action, verdict.reason ?? 'refused');
}

/**
 * Combine several governors into one: every governor sees the action, in
 * order, until one refuses (the first refusal is returned). A governor that
 * throws counts as a refusal. Governors that can (`peek`) are asked before
 * anything is counted, so an action that one of them refuses does not use up
 * the caps of another.
 */
export function composeGovernors(...governors: ActionGovernor[]): ActionGovernor {
  const list = governors.filter((g): g is ActionGovernor => g !== undefined && g !== null);
  const peek = (action: GovernedAction): GovernorVerdict => {
    for (const g of list) {
      if (!g.peek) continue;
      const verdict = governorVerdict({ check: (a) => g.peek!(a) }, action);
      if (!verdict.allowed) return verdict;
    }
    return { allowed: true };
  };
  return {
    peek,
    haltedReason(agentId: string): string | null {
      for (const g of list) {
        const reason = g.haltedReason?.(agentId) ?? null;
        if (reason !== null) return reason;
      }
      return null;
    },
    check(action: GovernedAction): GovernorVerdict {
      const before = peek(action);
      if (!before.allowed) return before;
      for (const g of list) {
        const verdict = governorVerdict(g, action);
        if (!verdict.allowed) return verdict;
      }
      return { allowed: true };
    },
  };
}

/** Per-agent blast-radius and velocity caps, shared by every choke point. */
export class BlastRadiusGovernor implements ActionGovernor {
  private readonly agents = new Map<string, Counters>();
  private readonly mode: 'enforce' | 'monitor';
  private readonly maxAgents: number;
  private readonly now: () => number;

  constructor(private readonly options: BlastRadiusOptions) {
    validateLimits(options?.limits, 'BlastRadiusGovernor');
    for (const [id, l] of Object.entries(options.perAgent ?? {})) validateLimits(l, `BlastRadiusGovernor.perAgent[${id}]`);
    this.mode = options.mode ?? 'enforce';
    if (this.mode !== 'enforce' && this.mode !== 'monitor') throw new TypeError('BlastRadiusGovernor: mode must be enforce or monitor');
    this.maxAgents = options.maxAgents ?? 100_000;
    if (!Number.isInteger(this.maxAgents) || this.maxAgents < 1) throw new TypeError('BlastRadiusGovernor: maxAgents must be a positive integer');
    this.now = options.now ?? Date.now;
  }

  /** Refused when the agent is halted already. Whether the action crosses a cap is decided by {@link check}. */
  peek(action: GovernedAction): GovernorVerdict {
    const halted = this.agents.get(action?.agentId)?.halted ?? null;
    return halted !== null ? { allowed: false, reason: `agent halted: ${halted}` } : { allowed: true };
  }

  /** Record `action` and decide whether it may happen. */
  check(action: GovernedAction): GovernorVerdict {
    if (!action || typeof action.agentId !== 'string' || !GOVERNED_AGENT_ID.test(action.agentId)) return { allowed: false, reason: 'action has no valid agentId' };
    const bytes = action.bytesOut ?? 0;
    if (!(Number.isFinite(bytes) && bytes >= 0)) return { allowed: false, reason: 'bytesOut must be a non-negative number' };
    let c = this.agents.get(action.agentId);
    if (!c) {
      if (this.agents.size >= this.maxAgents) {
        return this.mode === 'enforce' ? { allowed: false, reason: 'too many agents tracked' } : { allowed: true };
      }
      c = emptyCounters();
      this.agents.set(action.agentId, c);
    }
    if (c.halted !== null) return { allowed: false, reason: `agent halted: ${c.halted}` };

    const at = this.now();
    const limits: BlastRadiusLimits = { ...this.options.limits, ...this.options.perAgent?.[action.agentId] };
    c.recent = c.recent.filter((t) => at - t < 60_000);
    // Values the agent would reach if this action went ahead.
    const next: Record<keyof BlastRadiusLimits, number> = {
      actionsPerMinute: c.recent.length + 1,
      totalActions: c.total + 1,
      distinctSecrets: c.secrets.size + (action.secret !== undefined && !c.secrets.has(action.secret) ? 1 : 0),
      distinctResources: c.resources.size + (action.resource !== undefined && !c.resources.has(action.resource) ? 1 : 0),
      distinctDestinations: c.destinations.size + (action.destination !== undefined && !c.destinations.has(action.destination) ? 1 : 0),
      bytesOut: c.bytesOut + bytes,
    };
    const crossed = LIMIT_KEYS.find((k) => limits[k] !== undefined && next[k] > (limits[k] as number));
    if (crossed) {
      const reason = `${crossed} cap ${limits[crossed]} exceeded`;
      if (!c.reported.has(crossed)) {
        c.reported.add(crossed);
        this.report({ agentId: action.agentId, ...(action.runId ? { runId: action.runId } : {}), limit: crossed, value: next[crossed], max: limits[crossed] as number, at, action, mode: this.mode });
      }
      if (this.mode === 'enforce') {
        c.halted = reason;
        return { allowed: false, reason };
      }
    }
    c.recent.push(at);
    c.total++;
    // Sets stop growing just past their cap: an enforcing governor has halted the agent by then, a monitoring one has reported it.
    const room = (set: Set<string>, cap: number | undefined) => set.size <= (cap ?? 1_000_000);
    if (action.secret !== undefined && room(c.secrets, limits.distinctSecrets)) c.secrets.add(action.secret);
    if (action.resource !== undefined && room(c.resources, limits.distinctResources)) c.resources.add(action.resource);
    if (action.destination !== undefined && room(c.destinations, limits.distinctDestinations)) c.destinations.add(action.destination);
    c.bytesOut += bytes;
    return crossed ? { allowed: true, reason: `monitor: ${crossed} cap ${limits[crossed]} exceeded` } : { allowed: true };
  }

  /** Refuse every further action of `agentId`, in either mode (e.g. on quarantine raised by another detector). */
  halt(agentId: string, reason: string): void {
    if (typeof agentId !== 'string' || !GOVERNED_AGENT_ID.test(agentId)) throw new TypeError('BlastRadiusGovernor.halt: invalid agentId');
    const c = this.agents.get(agentId) ?? emptyCounters();
    c.halted = String(reason || 'halted').slice(0, 256);
    this.agents.set(agentId, c);
  }

  /** Why `agentId` is halted, or `null` when it is not. */
  haltedReason(agentId: string): string | null {
    return this.agents.get(agentId)?.halted ?? null;
  }

  /**
   * Clear the halt and counters of `agentId`. Only for the code path that
   * checked a signed human release (`QuarantineManager.release`); agents
   * must never hold a reference to the governor.
   */
  release(agentId: string): void {
    this.agents.delete(agentId);
  }

  /** Current counters of `agentId` (for reports), or `null` when untracked. */
  usage(agentId: string): { actionsLastMinute: number; totalActions: number; distinctSecrets: number; distinctResources: number; distinctDestinations: number; bytesOut: number; halted: string | null } | null {
    const c = this.agents.get(agentId);
    if (!c) return null;
    const at = this.now();
    return {
      actionsLastMinute: c.recent.filter((t) => at - t < 60_000).length,
      totalActions: c.total,
      distinctSecrets: c.secrets.size,
      distinctResources: c.resources.size,
      distinctDestinations: c.destinations.size,
      bytesOut: c.bytesOut,
      halted: c.halted,
    };
  }

  private report(breach: BlastRadiusBreach): void {
    try {
      this.options.onBreach?.(breach);
    } catch {
      // Reporting must never change the decision.
    }
  }
}
