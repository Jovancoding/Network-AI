/**
 * Governance — what the topology dashboard shows: whom each agent works for,
 * what is tainted, and which escalations are open. Display only.
 *
 * @module GovernanceView
 */

import type { EscalationGroup } from './escalation-ledger';
import type { MembershipLookup } from './groups';
import type { LineageTracker } from './lineage';

/** Governance part of a topology snapshot. */
export interface GovernanceView {
  /** Agent → whom it works for */
  principals: Record<string, string[]>;
  /** Agents with tainted material in their context */
  taintedAgents: string[];
  /** Sources that could not be read; what they would show is missing, not empty */
  unavailable: ('principals' | 'lineage' | 'escalations')[];
  tainted: { id: string; kind: 'entry' | 'message' | 'earlier'; author: string; label: string; reason: string }[];
  /** Total number of tainted entries and messages */
  taintedCount: number;
  /** Total number of escalation groups */
  escalationCount: number;
  escalations: { id: string; kind: string; subject: string; severity: string; count: number; lastAt: number; mutedUntil?: number }[];
}

const MAX_ROWS = 50;

/** Build the view for `TopologyTracker({ governance })`. A source that fails is left out and never breaks the dashboard. */
export function governanceView(sources: { membership?: MembershipLookup; lineage?: Pick<LineageTracker, 'tainted' | 'taintedCount' | 'affected'>; escalations?: () => readonly EscalationGroup[] }): (agentIds: readonly string[]) => GovernanceView {
  return (agentIds) => {
    const unavailable = new Set<GovernanceView['unavailable'][number]>();
    const from = <T>(source: GovernanceView['unavailable'][number], fn: () => T, otherwise: T): T => {
      try {
        return fn();
      } catch {
        unavailable.add(source);
        return otherwise;
      }
    };
    const tainted = from('lineage', () => sources.lineage?.tainted(MAX_ROWS) ?? [], []);
    const groups = from('escalations', () => sources.escalations?.() ?? [], []);
    const view = {
      principals: Object.fromEntries(agentIds.map((a): [string, string[]] => [a, [...from('principals', () => sources.membership?.(a)?.principals ?? [], [])]]).filter(([, p]) => p.length > 0)),
      taintedAgents: from('lineage', () => sources.lineage?.affected().map((a) => a.agentId) ?? [], []),
      tainted: tainted.reverse().map((n) => ({ id: n.id, kind: n.kind, author: n.author, label: n.label.slice(0, 200), reason: (n.taint?.causes ?? []).join('; ').slice(0, 300) })),
      taintedCount: from('lineage', () => sources.lineage?.taintedCount ?? 0, 0),
      escalationCount: groups.length,
      escalations: groups.slice(0, MAX_ROWS).map((g) => ({ id: g.id, kind: g.kind, subject: g.subject.slice(0, 200), severity: g.severity, count: g.count, lastAt: g.lastAt, ...(g.mutedUntil !== undefined ? { mutedUntil: g.mutedUntil } : {}) })),
    };
    return { ...view, unavailable: [...unavailable] };
  };
}
