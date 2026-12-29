/**
 * Governance — pause agents while a critical alert about them waits for you.
 *
 * The escalation ledger decides who is paused (`pauseAfterMs`). A
 * {@link PauseGuard} in the process that runs the agents asks it regularly,
 * and refuses what a paused agent wants to do: commands, file changes,
 * permissions, and whatever else asks a governor. Nothing that runs already is
 * ended, and nothing is deleted.
 *
 * When the ledger does not answer for `graceMs`, every agent is paused:
 * otherwise it would be enough to switch the ledger off.
 *
 * @module PauseGuard
 */

import type { ActionGovernor, GovernedAction, GovernorVerdict } from '../defence/blast-radius';
import { isLoopbackHost } from '../http-guards';

/** Something changed for the agents behind a {@link PauseGuard}. */
export interface PauseEvent {
  /** `unreachable`: no answer from the ledger for too long, so every agent is paused. `reachable`: it answers again. */
  type: 'paused' | 'resumed' | 'unreachable' | 'reachable';
  /** The agents concerned; empty for the ledger itself */
  agents: string[];
  at: number;
}

/** Options for {@link PauseGuard}. */
export interface PauseGuardOptions {
  /** Address of the ledger, e.g. `http://127.0.0.1:4714` */
  url: string;
  /** A secret of its own, set up at the ledger like that of an agent. Agents must not have it: with it, one could keep the ledger from answering. */
  secret: string;
  /** Time between questions (default 10 s) */
  everyMs?: number;
  /** Without an answer for this long, every agent is paused (default 2 min) */
  graceMs?: number;
  /** Time for one answer (default 5 s) */
  timeoutMs?: number;
  /** Called when something changed; errors are ignored */
  onChange?: (event: PauseEvent) => void;
  fetch?: typeof fetch;
  now?: () => number;
}

/**
 * Refuses the actions of agents that the escalation ledger paused. Give it as
 * `governor` to `AgentRuntime`, `AdapterRegistry`, and `AuthGuardian`, alone or
 * with `composeGovernors()`. Reading files stays allowed.
 *
 * Until the first answer every agent is paused; `await guard.refresh()` before
 * you start them.
 */
export class PauseGuard implements ActionGovernor {
  private readonly url: string;
  private readonly graceMs: number;
  private readonly timeoutMs: number;
  private readonly now: () => number;
  private readonly timer: ReturnType<typeof setInterval>;
  /** Agent → the entry that paused it */
  private paused = new Map<string, number>();
  private answeredAt: number | null = null;
  private reachable = true;
  private asking: Promise<boolean> | null = null;
  private closed = false;

  constructor(private readonly options: PauseGuardOptions) {
    const url = new URL(options.url);
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopbackHost(url.hostname))) throw new TypeError('PauseGuard: use https, or http on loopback');
    if (typeof options.secret !== 'string' || options.secret.length < 32) throw new TypeError('PauseGuard: secret must be at least 32 characters');
    const everyMs = options.everyMs ?? 10_000;
    this.graceMs = options.graceMs ?? 120_000;
    this.timeoutMs = options.timeoutMs ?? 5_000;
    if (!Number.isInteger(everyMs) || everyMs < 100) throw new TypeError('PauseGuard: everyMs must be at least 100');
    if (!Number.isInteger(this.timeoutMs) || this.timeoutMs < 100) throw new TypeError('PauseGuard: timeoutMs must be at least 100');
    if (!Number.isInteger(this.graceMs) || this.graceMs < everyMs + this.timeoutMs || this.graceMs > 60 * 60_000) throw new TypeError('PauseGuard: graceMs must be at least everyMs + timeoutMs, and at most 1 h');
    this.url = `${url.href.replace(/\/$/, '')}/v1/paused`;
    this.now = options.now ?? Date.now;
    this.timer = setInterval(() => { void this.refresh(); }, everyMs);
    this.timer.unref?.();
    void this.refresh();
  }

  /** Ask the ledger now. `false` when it did not answer; then the last answer counts until `graceMs` is over. */
  refresh(): Promise<boolean> {
    if (this.closed) return Promise.resolve(false);
    this.asking ??= this.ask().finally(() => { this.asking = null; });
    return this.asking;
  }

  /** Whether `action` may happen now. Reading files is not refused. */
  check(action: GovernedAction): GovernorVerdict {
    if (!action || typeof action.agentId !== 'string' || action.agentId === '') return { allowed: false, reason: 'action has no valid agentId' };
    if (action.kind === 'file-read') return { allowed: true };
    const reason = this.haltedReason(action.agentId);
    return reason === null ? { allowed: true } : { allowed: false, reason };
  }

  /** The same as {@link check}: this governor counts nothing. */
  peek(action: GovernedAction): GovernorVerdict {
    return this.check(action);
  }

  /** Why `agentId` is paused, or `null`. */
  haltedReason(agentId: string): string | null {
    if (this.stale()) return 'paused, because the escalation ledger does not answer';
    const entry = this.paused.get(agentId);
    return entry === undefined ? null : `paused, because a critical alert about this agent was not confirmed (ledger entry ${entry}); the operator can let it continue`;
  }

  /** Stop asking. From then on every agent counts as paused. */
  close(): void {
    this.closed = true;
    clearInterval(this.timer);
  }

  private stale(): boolean {
    if (this.closed || this.answeredAt === null) return true;
    const age = this.now() - this.answeredAt;
    // An answer from the future comes from a clock that moved; the next one settles it.
    return age > this.graceMs || age < -5_000;
  }

  private async ask(): Promise<boolean> {
    const before = this.now();
    let next: Map<string, number> | null = null;
    try {
      const res = await (this.options.fetch ?? fetch)(this.url, { redirect: 'error', signal: AbortSignal.timeout(this.timeoutMs), headers: { Authorization: `Bearer ${this.options.secret}` } });
      const answer = await res.json() as { paused?: unknown } | null;
      if (res.ok) next = pausedIn(answer?.paused);
    } catch {
      // No answer; what that means depends on how long ago the last one was.
    }
    if (next === null) {
      if (this.reachable && this.stale()) {
        this.reachable = false;
        this.tell('unreachable', []);
      }
      return false;
    }
    const old = this.paused;
    const known = new Set(next.keys());
    this.paused = next;
    this.answeredAt = before;
    if (!this.reachable) {
      this.reachable = true;
      this.tell('reachable', []);
    }
    const added = [...known].filter((a) => !old.has(a));
    const gone = [...old.keys()].filter((a) => !known.has(a));
    if (added.length > 0) this.tell('paused', added);
    if (gone.length > 0) this.tell('resumed', gone);
    return true;
  }

  private tell(type: PauseEvent['type'], agents: string[]): void {
    try {
      this.options.onChange?.({ type, agents, at: this.now() });
    } catch {
      // Reporting must never change the decision.
    }
  }
}

/** The agents in an answer of the ledger, or `null` when it is something else. */
function pausedIn(v: unknown): Map<string, number> | null {
  if (!Array.isArray(v)) return null;
  const out = new Map<string, number>();
  for (const p of v as { agentId?: unknown; seq?: unknown }[]) {
    if (typeof p?.agentId !== 'string' || typeof p.seq !== 'number') return null;
    out.set(p.agentId, p.seq);
  }
  return out;
}
