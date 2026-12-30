/**
 * Which agent started which: one list of all agents that work now. With it,
 * `QuarantineManager` stops an agent together with everything it started, and
 * what it started in turn.
 *
 * `AdapterRegistry` keeps the list by itself (`family` option). Tell it about
 * agents that you start in another way with {@link AgentFamily.started}.
 *
 * @module AgentFamily
 */

import { GOVERNED_AGENT_ID } from './blast-radius';

/** An agent that works now. */
export interface FamilyMember {
  agentId: string;
  /** The agent that started it; nothing for one that you started */
  startedBy?: string;
  /** Perpetual run of the agent, if it has one */
  runId?: string;
  /** Other names of the same agent, e.g. `worker` for `custom:worker` */
  alsoKnownAs?: readonly string[];
  /** When it was started */
  at: number;
}

const MAX_MEMBERS = 100_000;
const RUN_ID = /^[A-Za-z0-9_.:-]{1,128}$/;

/** The list of running agents. Keep one for the whole program. */
export class AgentFamily {
  private readonly members = new Set<FamilyMember>();
  private readonly listeners = new Set<(member: FamilyMember) => void>();

  constructor(private readonly now: () => number = Date.now) {}

  /** An agent has started. Call the returned function when it has ended. */
  started(member: Omit<FamilyMember, 'at'>): () => void {
    for (const name of [member?.agentId, ...(member?.startedBy === undefined ? [] : [member.startedBy]), ...(member?.alsoKnownAs ?? [])]) {
      if (typeof name !== 'string' || !GOVERNED_AGENT_ID.test(name)) throw new TypeError('AgentFamily.started: invalid agent id');
    }
    if (member.runId !== undefined && (typeof member.runId !== 'string' || !RUN_ID.test(member.runId))) throw new TypeError('AgentFamily.started: invalid runId');
    if (this.members.size >= MAX_MEMBERS) throw new Error('AgentFamily.started: too many running agents');
    const entry: FamilyMember = { ...member, at: this.now() };
    this.members.add(entry);
    for (const listener of this.listeners) listener({ ...entry });
    return () => { this.members.delete(entry); };
  }

  /** Every running agent, the oldest first. The same agent is listed once for each task it works on. */
  list(): FamilyMember[] {
    return [...this.members].map((m) => ({ ...m }));
  }

  /** The other names of a running agent. */
  otherNames(agentId: string): string[] {
    const names = new Set([...this.members].filter((m) => m.agentId === agentId || m.alsoKnownAs?.includes(agentId)).flatMap(namesOf));
    names.delete(agentId);
    return [...names];
  }

  /** The running agents that `agentId` started, and that these started, and so on. Each once, without `agentId` itself. */
  descendants(agentId: string): FamilyMember[] {
    const byParent = new Map<string, FamilyMember[]>();
    for (const m of this.members) {
      if (m.startedBy === undefined) continue;
      const children = byParent.get(m.startedBy);
      if (children) children.push(m);
      else byParent.set(m.startedBy, [m]);
    }
    const found = new Map<string, FamilyMember>();
    const names = [agentId, ...[...this.members].filter((m) => m.agentId === agentId || m.alsoKnownAs?.includes(agentId)).flatMap(namesOf)];
    const itself = new Set(names);
    const seen = new Set(names);
    for (let i = 0; i < names.length; i++) {
      for (const child of byParent.get(names[i]) ?? []) {
        if (!itself.has(child.agentId)) found.set(`${child.agentId}\0${child.runId ?? ''}`, { ...child });
        for (const name of namesOf(child)) if (!seen.has(name)) { seen.add(name); names.push(name); }
      }
    }
    return [...found.values()];
  }

  /** Called for every agent that starts. Returns a function that ends this. */
  onStarted(listener: (member: FamilyMember) => void): () => void {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  }
}

const namesOf = (m: FamilyMember): string[] => [m.agentId, ...(m.alsoKnownAs ?? [])];
