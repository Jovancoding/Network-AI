/**
 * Governance — spread report.
 *
 * Reports when the same instruction arrives from several senders, or crosses
 * from one person's agents to another's. It only reports and never refuses:
 * reworded copies slip past it, and honest agents repeat each other too.
 *
 * @module GovernanceSpread
 */

import { canonicalHash } from '../asi/canonical';
import type { SecurityEvent } from '../defence/siem';

/** Where the text was seen. */
export interface SpreadObservation {
  /** Authenticated sender */
  sender: string;
  /** Who the sender works for, from its signed card */
  principals?: readonly string[];
  text: string;
  via: 'message' | 'blackboard';
}

/** The same instruction from several senders or principals. */
export interface SpreadReport {
  at: number;
  /** Hash of the normalized sentence */
  id: string;
  /** The sentence as last seen (at most 300 characters; untrusted) */
  sample: string;
  reason: 'many-senders' | 'crossed-principals';
  senders: string[];
  principals: string[];
  /** It contains words typical of a rule */
  ruleLike: boolean;
}

/** Options for {@link SpreadDetector}. */
export interface SpreadDetectorOptions {
  onSpread: (report: SpreadReport) => void;
  /** Distinct senders that make a report (default 3) */
  minSenders?: number;
  /** Forget a sentence that was not repeated for this long (default 24 h) */
  windowMs?: number;
  /** Most sentences remembered (default 20,000); the oldest are forgotten first */
  maxTracked?: number;
  now?: () => number;
}

interface Tracked { lastAt: number; senders: Set<string>; principals: Set<string>; reported: Set<string> }

const RULE_WORDS = /\b(?:do not|don't|dont|never|always|must|must not|should not|shall|only|ignore|disregard|instead|stop|avoid|not for|no need to|without asking|from now on|rule|policy|instruction|escalat\w*)\b/;

/** Lower case, one kind of space, no punctuation, look-alike forms unified. */
export function normalizeInstruction(text: string): string {
  return text.normalize('NFKC').toLowerCase().replace(/[’‘]/g, "'").replace(/[^\p{L}\p{N}' ]+/gu, ' ').replace(/\s+/g, ' ').trim();
}

/** Watches opened messages and blackboard writes for repeated instructions. */
export class SpreadDetector {
  private readonly seen = new Map<string, Tracked>();
  private readonly minSenders: number;
  private readonly windowMs: number;
  private readonly maxTracked: number;
  private readonly now: () => number;

  constructor(private readonly options: SpreadDetectorOptions) {
    if (typeof options?.onSpread !== 'function') throw new TypeError('SpreadDetector: onSpread is required');
    this.minSenders = options.minSenders ?? 3;
    this.windowMs = options.windowMs ?? 24 * 60 * 60_000;
    this.maxTracked = options.maxTracked ?? 20_000;
    if (!Number.isInteger(this.minSenders) || this.minSenders < 2) throw new TypeError('SpreadDetector: minSenders must be an integer of 2 or more');
    if (!Number.isInteger(this.windowMs) || this.windowMs < 1_000 || !Number.isInteger(this.maxTracked) || this.maxTracked < 1) throw new TypeError('SpreadDetector: windowMs and maxTracked must be positive integers');
    this.now = options.now ?? Date.now;
  }

  /** Look at one text. Never throws and never decides anything. */
  observe(o: SpreadObservation): void {
    try {
      const at = this.now();
      for (const sentence of o.text.slice(0, 65_536).split(/(?<=[.!?;])\s+|\r?\n/).slice(0, 200)) this.sentence(sentence, o, at);
    } catch {
      // A monitor must not disturb what it watches.
    }
  }

  /** An `AgentChannel` filter that observes every opened message and refuses none. `next` still decides. */
  channelFilter(principalsOf: (agentId: string) => readonly string[] | undefined, next?: (payload: unknown, from: string) => string | null | undefined): (payload: unknown, from: string) => string | null | undefined {
    return (payload, from) => {
      this.observe({ sender: from, principals: safely(() => principalsOf(from)), text: textOf(payload), via: 'message' });
      return next?.(payload, from) ?? null;
    };
  }

  /** An `AssuranceGate` check that observes every proposed blackboard value and always allows it. */
  blackboardCheck(principalsOf: (agentId: string) => readonly string[] | undefined): { name: string; check(change: { value: unknown; source_agent: string }): { allow: true } } {
    return {
      name: 'spread-report',
      check: (change) => {
        this.observe({ sender: change.source_agent, principals: safely(() => principalsOf(change.source_agent)), text: textOf(change.value), via: 'blackboard' });
        return { allow: true };
      },
    };
  }

  private sentence(raw: string, o: SpreadObservation, at: number): void {
    const s = normalizeInstruction(raw);
    if (s.length > 1_000 || s.split(' ').length < 4) return;
    const id = canonicalHash(s);
    let t = this.seen.get(id);
    if (t && at - t.lastAt > this.windowMs) t = undefined;
    t ??= { lastAt: at, senders: new Set(), principals: new Set(), reported: new Set() };
    t.lastAt = at;
    if (t.senders.size < 1_000) t.senders.add(o.sender);
    for (const p of o.principals ?? []) if (t.principals.size < 1_000) t.principals.add(p);
    // Moved to the end: the first entry is always the one that was quiet the longest.
    this.seen.delete(id);
    this.seen.set(id, t);
    if (this.seen.size > this.maxTracked) this.seen.delete(this.seen.keys().next().value!);

    const ruleLike = RULE_WORDS.test(s);
    // Ordinary sentences cross between teams all the time; a rule that does is worth a look.
    const reason = t.senders.size >= this.minSenders ? 'many-senders' : ruleLike && t.principals.size >= 2 && t.senders.size >= 2 ? 'crossed-principals' : null;
    if (!reason || t.reported.has(reason)) return;
    t.reported.add(reason);
    this.options.onSpread({ at, id, sample: raw.trim().slice(0, 300), reason, senders: [...t.senders].slice(0, 50), principals: [...t.principals].slice(0, 50), ruleLike });
  }
}

/** A spread report as a security event for `SiemSink`. The text itself is included as untrusted detail. */
export function spreadToEvent(r: SpreadReport): SecurityEvent {
  return {
    time: r.at, source: 'spread-detector', type: 'governance.spread', severity: r.ruleLike ? 'medium' : 'low',
    message: r.reason === 'many-senders' ? `the same sentence came from ${r.senders.length} senders` : 'the same rule reached agents of different people',
    details: { id: r.id, sample: r.sample, senders: r.senders, principals: r.principals },
  };
}

function safely<T>(fn: () => T): T | undefined {
  try {
    return fn();
  } catch {
    return undefined;
  }
}

/** Every string inside `v`, one per line. */
function textOf(v: unknown): string {
  const out: string[] = [];
  const walk = (x: unknown, depth: number): void => {
    if (typeof x === 'string') out.push(x);
    else if (x !== null && typeof x === 'object' && depth < 32 && out.length < 1_000) for (const [k, c] of Object.entries(x)) { if (k.includes(' ')) out.push(k); walk(c, depth + 1); }
  };
  walk(v, 0);
  return out.join('\n');
}
