/**
 * Runtime detection (Phase 13.8).
 *
 * {@link DetectionEngine} watches governed actions for signs of a compromised
 * or manipulated agent and reacts per rule, in `monitor` (report only) or
 * `enforce` (refuse the action and quarantine the agent) mode:
 *
 *  - `exfiltration-volume` — bytes sent in a sliding window above a ceiling,
 *  - `unusual-destination` — egress to a destination outside the allowlist,
 *  - `credential-outside-plan` — a secret used that the agent's plan does not list,
 *  - `message-injection` — prompt-injection indicators in an inter-agent message,
 *  - `repeated-refusals` — many refused actions in a short window (probing).
 *
 * The engine is an {@link ActionGovernor}: pass it (or
 * {@link DetectionEngine.guard} around another governor) to the choke points.
 *
 * @module DefenceDetection
 */

import { PromptInjectionShield } from '../../security';
import type { ActionGovernor, GovernedAction, GovernorVerdict } from './blast-radius';
import { GOVERNED_AGENT_ID, governorVerdict } from './blast-radius';
import type { QuarantineTarget } from './quarantine';

/** Names of the built-in rules. */
export type DetectionRule = 'exfiltration-volume' | 'unusual-destination' | 'credential-outside-plan' | 'message-injection' | 'repeated-refusals';

/** Per-rule reaction. */
export type DetectionMode = 'monitor' | 'enforce';

/** A detection raised by the engine. */
export interface Detection {
  rule: DetectionRule;
  mode: DetectionMode;
  severity: 'medium' | 'high' | 'critical';
  agentId: string;
  runId?: string;
  at: number;
  message: string;
  action?: GovernedAction;
}

/** Rule configuration. Omit a rule to disable it. */
export interface DetectionRules {
  exfiltration?: { maxBytes: number; windowMs?: number; mode?: DetectionMode };
  /** `allowed` applies to every agent; `perAgent` adds agent-specific destinations. */
  unusualDestination?: { allowed?: readonly string[]; perAgent?: Record<string, readonly string[]>; mode?: DetectionMode };
  /** Secrets each agent's plan allows it to use (agents missing from `plan` may use none). */
  credentialPlan?: { plan: Record<string, readonly string[]>; mode?: DetectionMode };
  messageInjection?: { shield?: PromptInjectionShield; mode?: DetectionMode };
  repeatedRefusals?: { threshold: number; windowMs?: number; mode?: DetectionMode };
}

/** Options for {@link DetectionEngine}. */
export interface DetectionEngineOptions {
  rules: DetectionRules;
  /** Contain agents on enforce-mode detections (`QuarantineManager` satisfies this). */
  quarantine?: { quarantine(target: QuarantineTarget): Promise<unknown> | unknown };
  onDetection?: (detection: Detection) => void;
  /** Maximum agents tracked (default 10,000; new agents beyond it are refused). */
  maxAgents?: number;
  now?: () => number;
}

interface AgentWindow {
  bytes: Array<{ at: number; n: number }>;
  refusals: number[];
}

const DEFAULT_WINDOW = 60_000;
const MAX_WINDOW_ENTRIES = 100_000;

/** Watches governed actions and inter-agent messages for compromise indicators. */
export class DetectionEngine implements ActionGovernor {
  private readonly windows = new Map<string, AgentWindow>();
  private readonly detections: Detection[] = [];
  private readonly now: () => number;
  private readonly maxAgents: number;
  private readonly shield?: PromptInjectionShield;

  constructor(private readonly options: DetectionEngineOptions) {
    if (!options || typeof options.rules !== 'object' || options.rules === null) throw new TypeError('DetectionEngine: rules are required');
    const r = options.rules;
    if (r.exfiltration && !(Number.isInteger(r.exfiltration.maxBytes) && r.exfiltration.maxBytes >= 0)) {
      throw new RangeError('DetectionEngine: exfiltration.maxBytes must be a non-negative integer');
    }
    if (r.repeatedRefusals && !(Number.isInteger(r.repeatedRefusals.threshold) && r.repeatedRefusals.threshold >= 1)) {
      throw new RangeError('DetectionEngine: repeatedRefusals.threshold must be a positive integer');
    }
    if (r.credentialPlan && (typeof r.credentialPlan.plan !== 'object' || r.credentialPlan.plan === null)) {
      throw new TypeError('DetectionEngine: credentialPlan.plan must be an object');
    }
    this.now = options.now ?? Date.now;
    this.maxAgents = options.maxAgents ?? 10_000;
    if (r.messageInjection) this.shield = r.messageInjection.shield ?? new PromptInjectionShield();
  }

  /** {@link ActionGovernor} entry point: evaluate one action. */
  check(action: GovernedAction): GovernorVerdict {
    if (!action || typeof action.agentId !== 'string' || !GOVERNED_AGENT_ID.test(action.agentId)) return { allowed: false, reason: 'detection: action has no valid agentId' };
    const w = this.window(action.agentId);
    if (!w) return { allowed: false, reason: 'detection: too many agents tracked' };
    const r = this.options.rules;
    const now = this.now();

    if (r.exfiltration && typeof action.bytesOut === 'number' && action.bytesOut > 0) {
      const windowMs = r.exfiltration.windowMs ?? DEFAULT_WINDOW;
      w.bytes = w.bytes.filter((b) => now - b.at < windowMs);
      if (w.bytes.length >= MAX_WINDOW_ENTRIES) w.bytes.shift();
      w.bytes.push({ at: now, n: action.bytesOut });
      const total = w.bytes.reduce((s, b) => s + b.n, 0);
      if (total > r.exfiltration.maxBytes) {
        const v = this.raise('exfiltration-volume', r.exfiltration.mode, 'critical', action,
          `${total} bytes sent in ${windowMs} ms (max ${r.exfiltration.maxBytes})`);
        if (v) return v;
      }
    }

    if (r.unusualDestination && action.destination !== undefined) {
      const allowed = new Set([...(r.unusualDestination.allowed ?? []), ...(r.unusualDestination.perAgent?.[action.agentId] ?? [])]);
      if (!allowed.has(action.destination)) {
        const v = this.raise('unusual-destination', r.unusualDestination.mode, 'high', action,
          `egress to unexpected destination '${action.destination}'`);
        if (v) return v;
      }
    }

    if (r.credentialPlan && action.secret !== undefined) {
      const planned = Object.prototype.hasOwnProperty.call(r.credentialPlan.plan, action.agentId) ? r.credentialPlan.plan[action.agentId] : [];
      if (!planned.includes(action.secret)) {
        const v = this.raise('credential-outside-plan', r.credentialPlan.mode, 'critical', action,
          `credential '${action.secret}' is not in the agent's plan`);
        if (v) return v;
      }
    }

    return { allowed: true };
  }

  /**
   * Inspect a received inter-agent message (text or a structured payload,
   * which is inspected as JSON). Returns a refusal verdict when the
   * `message-injection` rule is enforced and the content looks like an
   * injection, or when the payload cannot be inspected at all.
   */
  inspectMessage(fromAgentId: string, payload: unknown, runId?: string): GovernorVerdict {
    const rule = this.options.rules.messageInjection;
    if (!rule || !this.shield) return { allowed: true };
    if (typeof fromAgentId !== 'string' || !GOVERNED_AGENT_ID.test(fromAgentId)) {
      return { allowed: false, reason: 'detection: message has no valid sender id' };
    }
    const action: GovernedAction = { agentId: fromAgentId, kind: 'message', runId };
    let text: string;
    try {
      text = typeof payload === 'string' ? payload : (JSON.stringify(payload) ?? '');
    } catch {
      return this.raise('message-injection', rule.mode, 'high', action, 'message payload could not be inspected') ?? { allowed: true };
    }
    const verdict = this.shield.analyze(text);
    if (verdict.safe) return { allowed: true };
    return this.raise('message-injection', rule.mode, 'high', action,
      `prompt-injection indicators in message (${verdict.matchedRules.join(', ')})`) ?? { allowed: true };
  }

  /** Record a refusal by any control (feeds the `repeated-refusals` rule). */
  recordRefusal(agentId: string, runId?: string): void {
    const rule = this.options.rules.repeatedRefusals;
    if (!rule || typeof agentId !== 'string' || !GOVERNED_AGENT_ID.test(agentId)) return;
    const w = this.window(agentId);
    if (!w) return;
    const now = this.now();
    const windowMs = rule.windowMs ?? DEFAULT_WINDOW;
    w.refusals = w.refusals.filter((t) => now - t < windowMs);
    if (w.refusals.length >= MAX_WINDOW_ENTRIES) w.refusals.shift();
    w.refusals.push(now);
    if (w.refusals.length >= rule.threshold) {
      this.raise('repeated-refusals', rule.mode, 'high', { agentId, kind: 'agent', runId },
        `${w.refusals.length} refused actions in ${windowMs} ms`);
      w.refusals = [];
    }
  }

  /**
   * Wrap another governor: its refusals are counted for `repeated-refusals`,
   * and actions it allows are then evaluated by this engine.
   */
  guard(inner: ActionGovernor): ActionGovernor {
    return {
      haltedReason: (agentId: string): string | null => inner.haltedReason?.(agentId) ?? null,
      check: (action: GovernedAction): GovernorVerdict => {
        const verdict = governorVerdict(inner, action);
        if (!verdict.allowed) {
          this.recordRefusal(action.agentId, action.runId);
          return verdict;
        }
        return this.check(action);
      },
    };
  }

  /** Detections raised so far (most recent last, capped at 1,000). */
  list(): Detection[] {
    return [...this.detections];
  }

  private window(agentId: string): AgentWindow | null {
    let w = this.windows.get(agentId);
    if (!w) {
      if (this.windows.size >= this.maxAgents) return null;
      w = { bytes: [], refusals: [] };
      this.windows.set(agentId, w);
    }
    return w;
  }

  private raise(rule: DetectionRule, mode: DetectionMode | undefined, severity: Detection['severity'], action: GovernedAction, message: string): GovernorVerdict | null {
    const m: DetectionMode = mode ?? 'monitor';
    const detection: Detection = { rule, mode: m, severity, agentId: action.agentId, runId: action.runId, at: this.now(), message, action };
    this.detections.push(detection);
    if (this.detections.length > 1_000) this.detections.shift();
    try {
      this.options.onDetection?.(detection);
    } catch {
      // A failing observer must not change the verdict.
    }
    if (m !== 'enforce') return null;
    if (this.options.quarantine) {
      try {
        const pending = this.options.quarantine.quarantine({
          agentId: action.agentId, runId: action.runId, reason: message, source: `detection:${rule}`,
        });
        if (pending && typeof (pending as Promise<unknown>).catch === 'function') (pending as Promise<unknown>).catch(() => undefined);
      } catch {
        // Containment failures are recorded by the quarantine manager itself.
      }
    }
    return { allowed: false, reason: `detection ${rule}: ${message}` };
  }
}
