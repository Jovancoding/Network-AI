/**
 * Governance — lineage and taint.
 *
 * Records which entries and messages an agent had read before it wrote
 * something. When an agent is quarantined, everything it wrote is tainted, and
 * so is everything written later by an agent that had read any of it, however
 * many steps away. New blackboard commits based on tainted material are
 * refused.
 *
 * Nobody else is stopped automatically, because one bad agent could then take
 * down everyone who read its message. {@link LineageTracker.affected} lists
 * those agents, and pausing them is the operator's decision.
 *
 * Only observed reads count: `LockedBlackboard.readAs`, the MCP blackboard and
 * context tools, and opened `AgentChannel` messages. Influence that takes
 * another way, such as a file, is not recorded.
 *
 * @module GovernanceLineage
 */

import { createHash, randomBytes } from 'crypto';
import { canonicalHash } from '../asi/canonical';
import type { DirectiveVerifier } from './directives';

/** A blackboard entry, in the shape of any backend. */
export interface LineageEntry {
  key: string;
  /** Not looked at */
  value?: unknown;
  timestamp: string;
  source_agent?: string;
  sourceAgent?: string;
}

/** Something an agent wrote. */
export interface LineageNode {
  id: string;
  kind: 'entry' | 'message';
  author: string;
  /** Blackboard key, or the recipient of a message */
  label: string;
  at: number;
  taint?: {
    /** When it was last tainted. An order to clear it must be younger. */
    at: number;
    /** Why, the first cause first (at most 5) */
    causes: string[];
  };
}

/** An agent with tainted material in its current context. */
export interface AffectedAgent {
  agentId: string;
  /** What it read or wrote, in order (at most 100) */
  material: LineageNode[];
  count: number;
}

/** What a tracker reports. */
export interface LineageEvent {
  at: number;
  action: 'tainted' | 'cleared' | 'refused' | 'forgotten' | 'large';
  /** The agent whose quarantine caused it, or whose commit was refused */
  agentId?: string;
  /** Ids (at most 1,000) and how many there are */
  ids: string[];
  count: number;
}

/** Options for {@link LineageTracker}. */
export interface LineageTrackerOptions {
  /** Verifies orders to clear taint; without it nothing can be cleared */
  directives?: DirectiveVerifier;
  /**
   * Entries and messages remembered (default 200,000). Beyond it the oldest
   * untainted ones are forgotten (`forgotten`): influence through them can no
   * longer be traced. Tainted and recent ones are always kept, so the tracker
   * can grow beyond this, which is reported as `large` each time it doubles.
   */
  maxNodes?: number;
  onEvent?: (event: LineageEvent) => void;
  now?: () => number;
}

/** Persisted {@link LineageTracker} state. */
export interface LineageState {
  v: 'nai-lineage-v1';
  nodes: LineageNode[];
  contexts: { id: string; agent: string; clock: number; ends: number[]; bad: boolean; known: [id: string, seq: number][]; writes: [id: string, after: number][] }[];
  sources: string[];
  used: string[];
}

/** What one agent has seen and written since it started with an empty memory. */
interface Context {
  id: string;
  agent: string;
  /** Counts reads and writes. After each restart it continues far ahead, see `ends`. */
  clock: number;
  /** Where it stood at each restart. A position after such an end was lost with the crash, and is not one that was counted since. */
  ends: number[];
  /** Its agent was quarantined while this was current: nothing from it can be relied on */
  bad: boolean;
  /** Node → position at which it entered the context (read or written) */
  known: Map<string, number>;
  /** The tainted ones of these */
  tainted: Map<string, number>;
  /** What was written, with the position up to which it is based on the context; ascending */
  writes: { id: string; after: number }[];
}

const NODE_ID = /^[0-9a-f]{64}$/;
const CONTEXT_ID = /^[0-9a-f]{32}$/;
const MAX_NAME = 512;
/** Distance between the positions before and after a restart */
const RUN = 1_000_000_000;

/** Any string is a valid name; a very long one is replaced by its hash. */
function name(v: unknown): string {
  const s = typeof v === 'string' && v !== '' ? v : 'unknown';
  return s.length > MAX_NAME ? `sha256:${createHash('sha256').update(s, 'utf8').digest('hex')}` : s;
}

/** Id of a blackboard entry. It does not depend on the value, which a reader could change in memory. */
export function lineageEntryId(e: LineageEntry): string {
  return canonicalHash({ v: 'nai-lineage-entry-v1', key: String(e.key), author: name(e.source_agent ?? e.sourceAgent), at: String(e.timestamp) });
}

/** Records reads and writes, and follows taint through them. Reads and writes never throw. */
export class LineageTracker {
  private readonly nodes = new Map<string, LineageNode>();
  private readonly byAuthor = new Map<string, Set<string>>();
  /** Agent → its contexts; the last one is current */
  private readonly contexts = new Map<string, Context[]>();
  private readonly byId = new Map<string, Context>();
  /** Node → contexts that know it */
  private readonly knownBy = new Map<string, Set<Context>>();
  /** Quarantined agents */
  private readonly sources = new Set<string>();
  /** Clearing orders already applied */
  private readonly used = new Set<string>();
  private taintedNodes = 0;
  private readonly maxNodes: number;
  private warnAt: number;
  /** Size at which it is worth looking for room again */
  private lookAt = 0;
  private readonly now: () => number;

  constructor(private readonly options: LineageTrackerOptions = {}) {
    this.maxNodes = options.maxNodes ?? 200_000;
    if (!Number.isInteger(this.maxNodes) || this.maxNodes < 100) throw new TypeError('LineageTracker: maxNodes must be at least 100');
    this.warnAt = this.maxNodes * 2;
    this.now = options.now ?? Date.now;
  }

  /** `agentId` read a blackboard entry. */
  readEntry(agentId: string, entry: LineageEntry): string {
    const id = lineageEntryId(entry);
    this.read(name(agentId), { id, kind: 'entry', author: name(entry.source_agent ?? entry.sourceAgent), label: name(entry.key), at: this.now() });
    return id;
  }

  /** `agentId` wrote a blackboard entry. `basis` is from {@link basisOf}; without it, everything the agent knows now counts. */
  wroteEntry(agentId: string, entry: LineageEntry, basis?: string): string {
    const id = lineageEntryId(entry);
    this.write(name(agentId), { id, kind: 'entry', author: name(agentId), label: name(entry.key), at: this.now() }, basis);
    return id;
  }

  /** `from` sent a message. */
  sentMessage(from: string, to: string, messageId: string): void {
    this.write(name(from), { id: messageNode(name(from), messageId), kind: 'message', author: name(from), label: name(to), at: this.now() });
  }

  /** `to` opened a message. */
  openedMessage(to: string, from: string, messageId: string): void {
    this.read(name(to), { id: messageNode(name(from), messageId), kind: 'message', author: name(from), label: name(to), at: this.now() });
  }

  /**
   * `agentId` starts again with an empty context. Call it from whatever starts
   * agents, and only when the agent really remembers nothing: it may then
   * commit again. During a quarantine this has no effect until the release. What it wrote or proposed before keeps its lineage.
   */
  startContext(agentId: string): void {
    const c = this.current(name(agentId));
    if (c.known.size > 0 || c.bad) this.newContext(c.agent);
  }

  /** What a proposal made now is based on. Keep it with the proposal, and give it to {@link commitProblem} and {@link wroteEntry}. */
  basisOf(agentId: string): string {
    const c = this.current(name(agentId));
    return `${c.id}:${c.clock}`;
  }

  /**
   * Why `agentId` may not commit, or `null`. With the `basis` of a proposal,
   * only what the agent knew then counts. A basis this tracker does not know
   * is judged by everything the agent ever knew.
   */
  commitProblem(agentId: string, basis?: string): string | null {
    const agent = name(agentId);
    if (this.sources.has(agent)) return 'the agent is quarantined';
    const b = this.resolve(agent, basis);
    let problem: string | null = null;
    let ids: string[] = [];
    for (const { context, after } of b) {
      if (context.bad) problem = 'proposed or written before the agent was released from quarantine; it needs a new context';
      const based = [...context.tainted].filter(([, seq]) => seq <= after).map(([id]) => id);
      ids = ids.concat(based);
    }
    if (ids.length > 0) problem ??= `based on tainted material: ${ids.slice(-3).map((id) => this.nodes.get(id)!).map((n) => `${n.kind} ${n.label.slice(0, 100)}`).join(', ')}`;
    if (problem !== null) this.emit({ action: 'refused', agentId: agent }, ids);
    return problem;
  }

  /** Taint everything `agentId` wrote and everything derived from it. Returns the number of newly tainted entries and messages. */
  taintAgent(agentId: string, reason = 'quarantined'): number {
    const agent = name(agentId);
    this.sources.add(agent);
    for (const c of this.contexts.get(agent) ?? []) c.bad = true;
    const fresh = this.spread([...(this.byAuthor.get(agent) ?? [])], `written by ${agent.slice(0, 100)} (${String(reason).slice(0, 200)})`);
    if (fresh.length > 0) this.emit({ action: 'tainted', agentId: agent }, fresh);
    return fresh.length;
  }

  /** The agent was released from quarantine. What it wrote stays tainted until an operator clears it, and it needs a new context to commit. */
  releaseAgent(agentId: string): void {
    this.sources.delete(name(agentId));
  }

  /**
   * Clear the entries and messages named in an operator-signed order
   * (`clear-taint`). Each order works once. It does not cover what was tainted
   * again after it was signed: the operator did not know about that. Those ids
   * are returned as `newer`.
   */
  clear(signed: unknown): { cleared: string[]; newer: string[] } {
    if (!this.options.directives) throw new Error('LineageTracker.clear: no operator keys configured');
    const v = this.options.directives.verify(signed);
    if (!v.ok) throw new Error(`LineageTracker.clear: ${v.reason}`);
    const { id, body, issuedAt } = v.directive;
    if (body.kind !== 'clear-taint') throw new Error('LineageTracker.clear: not an order to clear taint');
    if (this.used.has(id)) throw new Error('LineageTracker.clear: this order was already used');
    this.used.add(id);
    const cleared: string[] = [];
    const newer: string[] = [];
    for (const nodeId of new Set(body.ids)) {
      const n = this.nodes.get(nodeId);
      if (!n?.taint) continue;
      if (n.taint.at > issuedAt) {
        newer.push(nodeId);
        continue;
      }
      delete n.taint;
      this.taintedNodes--;
      for (const c of this.knownBy.get(nodeId) ?? []) c.tainted.delete(nodeId);
      cleared.push(nodeId);
    }
    if (cleared.length > 0) this.emit({ action: 'cleared' }, cleared);
    return { cleared, newer };
  }

  /** Why an entry or message is tainted, or `null`. */
  taintOf(id: string): string | null {
    return this.nodes.get(id)?.taint?.causes[0] ?? null;
  }

  /** Tainted entries and messages, the newest `limit` of them, oldest first. */
  tainted(limit = Infinity): LineageNode[] {
    const all: LineageNode[] = [];
    if (this.taintedNodes > 0) for (const n of this.nodes.values()) if (n.taint) all.push(n);
    return (all.length > limit ? all.slice(-limit) : all).map(copy);
  }

  /** Number of tainted entries and messages. */
  get taintedCount(): number {
    return this.taintedNodes;
  }

  /** Agents that have tainted material in their current context. They keep running until you decide otherwise. */
  affected(): AffectedAgent[] {
    const out: AffectedAgent[] = [];
    for (const [agentId, list] of this.contexts) {
      const { tainted } = list[list.length - 1]!;
      if (tainted.size > 0 && !this.sources.has(agentId)) out.push({ agentId, count: tainted.size, material: [...tainted].sort((a, b) => a[1] - b[1]).slice(0, 100).map(([id]) => copy(this.nodes.get(id)!)) });
    }
    return out;
  }

  /** Plain data to keep across a restart. */
  exportState(): LineageState {
    return JSON.parse(JSON.stringify({
      v: 'nai-lineage-v1', nodes: [...this.nodes.values()], sources: [...this.sources], used: [...this.used],
      contexts: [...this.contexts.values()].flat().map((c) => ({ id: c.id, agent: c.agent, clock: c.clock, ends: c.ends, bad: c.bad, known: [...c.known], writes: c.writes.map((w) => [w.id, w.after]) })),
    })) as LineageState;
  }

  /** Continue from {@link exportState}. Only on a new tracker. */
  restoreState(input: LineageState): void {
    if (this.nodes.size > 0 || this.contexts.size > 0 || this.sources.size > 0) throw new Error('LineageTracker.restoreState: the tracker is already in use');
    const s = JSON.parse(JSON.stringify(input)) as LineageState;
    const str = (v: unknown): v is string => typeof v === 'string' && v.length <= MAX_NAME && v !== '';
    const pairs = (v: unknown): boolean => Array.isArray(v) && v.every((p) => Array.isArray(p) && NODE_ID.test(String(p[0])) && Number.isInteger(p[1]) && p[1] >= 0);
    const ok = s?.v === 'nai-lineage-v1' && [s.nodes, s.contexts, s.sources, s.used].every(Array.isArray) && s.sources.every(str) && s.used.every(str)
      && s.nodes.every((n) => n && NODE_ID.test(String(n.id)) && str(n.author) && str(n.label) && (n.kind === 'entry' || n.kind === 'message') && Number.isFinite(n.at)
        && (n.taint === undefined || (n.taint !== null && Number.isFinite(n.taint.at) && Array.isArray(n.taint.causes) && n.taint.causes.every((c) => typeof c === 'string'))))
      && s.contexts.every((c) => c && CONTEXT_ID.test(String(c.id)) && str(c.agent) && Number.isInteger(c.clock) && Array.isArray(c.ends) && c.ends.every((n) => Number.isInteger(n)) && typeof c.bad === 'boolean' && pairs(c.known) && pairs(c.writes));
    if (!ok) throw new TypeError('LineageTracker.restoreState: malformed state');
    for (const n of s.nodes) this.insert(n);
    for (const x of s.contexts) {
      const known = x.known.filter(([id]) => this.nodes.has(id));
      const ends = [...x.ends, x.clock];
      const c: Context = { id: x.id, agent: x.agent, clock: ends.length * RUN, ends, bad: x.bad, known: new Map(known), tainted: new Map(known.filter(([id]) => this.nodes.get(id)!.taint)), writes: x.writes.filter(([id]) => this.nodes.has(id)).map(([id, after]) => ({ id, after })).sort((a, b) => a.after - b.after) };
      this.contexts.set(c.agent, [...(this.contexts.get(c.agent) ?? []), c]);
      this.byId.set(c.id, c);
      for (const id of c.known.keys()) this.knowersOf(id).add(c);
    }
    for (const a of s.sources) this.sources.add(a);
    for (const u of s.used) this.used.add(u);
  }

  // ── internals ──────────────────────────────────────────────────────────────

  private current(agent: string): Context {
    return this.contexts.get(agent)?.at(-1) ?? this.newContext(agent);
  }

  private newContext(agent: string): Context {
    const list = this.contexts.get(agent) ?? [];
    // A context that begins during a quarantine is as unreliable as the agent. The random id is never that of another tracker.
    const c: Context = { id: randomBytes(16).toString('hex'), agent, clock: 0, ends: [], bad: this.sources.has(agent), known: new Map(), tainted: new Map(), writes: [] };
    list.push(c);
    this.contexts.set(agent, list);
    this.byId.set(c.id, c);
    return c;
  }

  /** The contexts a commit has to answer for, and up to which position. */
  private resolve(agent: string, basis: string | undefined): { context: Context; after: number }[] {
    if (basis === undefined) return [{ context: this.current(agent), after: Infinity }];
    const i = basis.lastIndexOf(':');
    const context = this.byId.get(basis.slice(0, i));
    const after = Number(basis.slice(i + 1));
    if (context && context.agent === agent && Number.isInteger(after) && after >= 0 && after <= (context.ends[Math.floor(after / RUN)] ?? context.clock)) return [{ context, after }];
    return (this.contexts.get(agent) ?? []).map((c) => ({ context: c, after: Infinity }));
  }

  private knowersOf(id: string): Set<Context> {
    let set = this.knownBy.get(id);
    if (!set) this.knownBy.set(id, set = new Set());
    return set;
  }

  private insert(n: LineageNode): void {
    this.nodes.set(n.id, n);
    if (n.taint) this.taintedNodes++;
    let mine = this.byAuthor.get(n.author);
    if (!mine) this.byAuthor.set(n.author, mine = new Set());
    mine.add(n.id);
  }

  private learn(c: Context, id: string): void {
    // Reading it again adds nothing: the first time is what later writes depend on.
    if (c.known.has(id)) return;
    c.known.set(id, ++c.clock);
    if (this.nodes.get(id)!.taint) c.tainted.set(id, c.clock);
    this.knowersOf(id).add(c);
  }

  private read(agent: string, node: LineageNode): void {
    if (!this.nodes.has(node.id)) {
      // Written before tracking began, or in another process.
      if (this.sources.has(node.author)) node.taint = { at: this.now(), causes: [`written by ${node.author.slice(0, 100)}`] };
      this.insert(node);
    }
    this.learn(this.current(agent), node.id);
    this.makeRoom();
  }

  private write(agent: string, node: LineageNode, basis?: string): void {
    const based = this.resolve(agent, basis);
    const causes: string[] = [];
    for (const { context, after } of based) {
      if (this.sources.has(agent) || context.bad) causes.push(`written by ${agent.slice(0, 100)}, which was quarantined`);
      for (const [id, seq] of context.tainted) if (seq <= after) { causes.push(this.derived(this.nodes.get(id)!)); break; }
    }
    // The same agent wrote the same key twice within a millisecond: one node, tainted if either is.
    if (!this.nodes.has(node.id)) this.insert(node);
    if (causes.length > 0) this.spread([node.id], causes[0]!);
    for (const { context, after } of based) {
      const w = { id: node.id, after: Math.min(after, context.clock) };
      let i = context.writes.length;
      while (i > 0 && context.writes[i - 1]!.after > w.after) i--;
      context.writes.splice(i, 0, w);
    }
    // The author remembers what it wrote.
    this.learn(this.current(agent), node.id);
    if (causes.length > 0) this.emit({ action: 'tainted', agentId: agent }, [node.id]);
    this.makeRoom();
  }

  private derived(n: LineageNode): string {
    return `derived from ${n.kind} ${n.label.slice(0, 100)} of ${n.author.slice(0, 100)}`;
  }

  /**
   * Taint the given nodes and everything written after any of them was known,
   * step by step. What is tainted already gets the new cause and time too.
   * Each node and each write is visited once.
   */
  private spread(start: readonly string[], why: string): string[] {
    const at = this.now();
    const fresh: string[] = [];
    const seen = new Set<string>();
    /** Context → position from which its writes were already followed */
    const from = new Map<Context, number>();
    const queue: [string, string][] = start.map((id) => [id, why]);
    for (let next = queue.pop(); next; next = queue.pop()) {
      const [id, cause] = next;
      const n = this.nodes.get(id);
      if (!n || seen.has(id)) continue;
      seen.add(id);
      if (n.taint) {
        n.taint.at = at;
        if (n.taint.causes.length < 5 && !n.taint.causes.includes(cause)) n.taint.causes.push(cause);
      } else {
        n.taint = { at, causes: [cause] };
        this.taintedNodes++;
        fresh.push(id);
      }
      for (const c of this.knownBy.get(id) ?? []) {
        const seq = c.known.get(id)!;
        c.tainted.set(id, seq);
        const done = from.get(c) ?? Infinity;
        if (seq >= done) continue;
        from.set(c, seq);
        for (let i = firstFrom(c.writes, seq); i < c.writes.length && c.writes[i]!.after < done; i++) queue.push([c.writes[i]!.id, this.derived(n)]);
      }
    }
    return fresh;
  }

  /** Forget a tenth, the oldest untainted nodes first, and never one of the newest half. */
  private makeRoom(): void {
    if (this.nodes.size <= this.maxNodes) return;
    if (this.nodes.size >= this.warnAt) {
      this.warnAt *= 2;
      this.emit({ action: 'large' }, []);
    }
    // Looking again for every new node would be slow when most of the old ones are tainted.
    if (this.nodes.size < this.lookAt || this.nodes.size - this.taintedNodes <= this.maxNodes / 2) return;
    const drop = new Set<string>();
    const goal = Math.max(1, Math.floor(this.maxNodes / 10));
    let left = Math.floor(this.nodes.size / 2);
    for (const n of this.nodes.values()) {
      if (drop.size >= goal || left-- <= 0) break;
      if (!n.taint) drop.add(n.id);
    }
    if (drop.size < goal / 2) {
      this.lookAt = this.nodes.size + goal;
      return;
    }
    this.lookAt = 0;
    const touched = new Set<Context>();
    for (const id of drop) {
      const n = this.nodes.get(id)!;
      this.nodes.delete(id);
      const mine = this.byAuthor.get(n.author)!;
      mine.delete(id);
      if (mine.size === 0) this.byAuthor.delete(n.author);
      for (const c of this.knownBy.get(id) ?? []) {
        c.known.delete(id);
        touched.add(c);
      }
      this.knownBy.delete(id);
    }
    for (const c of touched) c.writes = c.writes.filter((w) => !drop.has(w.id));
    for (const c of touched) {
      const list = this.contexts.get(c.agent)!;
      if (c.known.size > 0 || c.bad || list[list.length - 1] === c) continue;
      this.contexts.set(c.agent, list.filter((x) => x !== c));
      this.byId.delete(c.id);
    }
    this.emit({ action: 'forgotten' }, [...drop]);
  }

  private emit(e: Omit<LineageEvent, 'at' | 'ids' | 'count'>, ids: string[]): void {
    try {
      this.options.onEvent?.({ at: this.now(), ...e, ids: ids.slice(0, 1_000), count: ids.length });
    } catch {
      // Reporting must not change a decision.
    }
  }
}

/** Index of the first write based on position `seq` or later. */
function firstFrom(writes: readonly { after: number }[], seq: number): number {
  let [lo, hi] = [0, writes.length];
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (writes[mid]!.after >= seq) hi = mid;
    else lo = mid + 1;
  }
  return lo;
}

function copy(n: LineageNode): LineageNode {
  return { ...n, ...(n.taint ? { taint: { at: n.taint.at, causes: [...n.taint.causes] } } : {}) };
}

function messageNode(from: string, messageId: string): string {
  return canonicalHash({ v: 'nai-lineage-message-v1', from, id: String(messageId) });
}
