/**
 * Runtime Defence — automatic quarantine (roadmap 13.5).
 *
 * One call contains a compromised agent everywhere at once: its run's lease
 * is revoked, its directory card and prekeys are withdrawn (no one accepts
 * its messages any more), the egress proxy blocks its run and optionally
 * revokes the credentials it could reach, the blast-radius governor refuses
 * all its actions, `AgentRuntime` ends the programs it runs, and an optional
 * host hook freezes its process (cgroup freeze, container pause). Each step runs independently; a failing step is
 * recorded and never stops the others.
 *
 * With an `AgentFamily`, everything that the agent started is contained in the
 * same moment, also agents that start later. {@link QuarantineManager.drill}
 * is a practice run.
 *
 * Release needs a human: an operator-signed {@link SignedQuarantineRelease}
 * bound to the quarantine id, valid for at most one hour and usable once.
 * Release lifts the governor halt and the egress block only — the revoked
 * lease and directory card stay revoked, so the agent comes back with fresh
 * credentials issued on purpose, not with whatever it held when it was caught.
 *
 * @module Quarantine
 */

import { randomBytes } from 'crypto';
import { ensureKey, keyIdOf, signWith, verifyCanonical, type SigningKey } from '../perpetual/signing';
import { isSignatureAlg, type PublicKeyLike, type SignatureAlg } from '../pq-crypto';
import type { ControlRole } from '../perpetual/types';
import type { AgentFamily, FamilyMember } from './agent-family';
import { GOVERNED_AGENT_ID } from './blast-radius';

/** Who and why. */
export interface QuarantineTarget {
  agentId: string;
  /** Perpetual run of the agent (lease revocation and egress block need it) */
  runId?: string;
  reason: string;
  /** Detector or person that raised it, e.g. `blast-radius:bytesOut`, `detection:exfiltration`, `operator` */
  source: string;
}

/** Outcome of one containment step. */
export interface QuarantineStep {
  step: 'governor' | 'programs' | 'lease' | 'directory' | 'egress' | 'credentials' | 'freeze' | 'lineage';
  ok: boolean;
  error?: string;
}

/** A quarantine and what was done. */
export interface QuarantineRecord extends QuarantineTarget {
  id: string;
  at: number;
  steps: QuarantineStep[];
  /** Other names of the agent, halted as well */
  alsoKnownAs?: string[];
  /** More runs of the agent, cut off as well */
  moreRuns?: string[];
  /** Quarantined together with the agent that started it: the id of that quarantine */
  because?: string;
  releasedAt?: number;
  releasedBy?: string;
}

/** Outcome of {@link QuarantineManager.drill}. */
export interface QuarantineDrill {
  ok: boolean;
  /** From the order to stop until everything had stopped */
  tookMs: number;
  /** What did not work */
  problems: string[];
}

/** Persisted {@link QuarantineManager} state. */
export interface QuarantineState {
  v: 'nai-quarantines-v1';
  records: QuarantineRecord[];
  usedNonces: string[];
}

/** Event for the audit trail / SIEM. */
export interface QuarantineEvent {
  action: 'quarantine' | 'release' | 'release-refused' | 'drill';
  id: string;
  agentId: string;
  runId?: string;
  at: number;
  reason: string;
  steps?: QuarantineStep[];
}

/** Containment targets; every one is optional, give the ones you run. */
export interface QuarantineOptions {
  /** `BlastRadiusGovernor` (or anything with halt/release) */
  governor?: { halt(agentId: string, reason: string): void; release(agentId: string): void; haltedReason?(agentId: string): string | null };
  /** Which agent started which (`AgentFamily`): what an agent started is quarantined with it. An agent of an adapter, such as `lc:worker`, is also stopped as `worker`, and so is every other `worker`. */
  family?: AgentFamily;
  /** `AgentRuntime`: the running commands of the agent end, and what waits for approval is refused. New ones are refused by the governor, so give both. */
  runtime?: { stopAgent(agentId: string, reason: string): { leftRunning: number } };
  /** `LeaseAuthority`; revoked as `leaseRole` (default `sentry`); with a sentry quorum a critical alert is raised instead */
  leases?: { revoke(target: { runId: string }, role: ControlRole, reason?: string): void; reportAlert?(level: 'critical', source: string, role: ControlRole): void };
  leaseRole?: ControlRole;
  /** `AgentDirectory`: the card and prekeys of the agent are revoked */
  directory?: { revoke(agentId: string): void };
  /** `EgressProxy`: the run is blocked */
  egress?: { blockRun(runId: string, reason?: string): void; unblockRun(runId: string): void };
  /** Revoke or rotate credentials the agent could reach (e.g. `EgressProxy.revokeCredential` per route) */
  revokeCredentials?: (target: QuarantineTarget) => void | Promise<void>;
  /** Freeze the agent's host process (cgroup v2 `cgroup.freeze`, `docker pause`); `thaw` runs on release */
  freeze?: (target: QuarantineTarget) => void | Promise<void>;
  thaw?: (record: QuarantineRecord) => void | Promise<void>;
  /** `LineageTracker`: everything the agent wrote, and everything derived from it, is tainted. A release does not clear it. */
  lineage?: { taintAgent(agentId: string, reason?: string): unknown; releaseAgent(agentId: string): void };
  /** Operator public key that signs releases (hybrid PQ) */
  operatorPublicKey: PublicKeyLike;
  onEvent?: (event: QuarantineEvent) => void;
  /** Records kept (default 10,000); the oldest released ones are dropped first */
  maxRecords?: number;
  now?: () => number;
}

/** The claims inside a release. */
export interface QuarantineRelease {
  v: 'nai-quarantine-release-v1';
  quarantineId: string;
  agentId: string;
  issuedAt: number;
  notAfter: number;
  nonce: string;
  /** Why the operator released it (audit) */
  note: string;
  /** Also release the agents that were quarantined because of this one */
  withFamily?: true;
}

/** A release signed by the operator key. */
export interface SignedQuarantineRelease {
  release: QuarantineRelease;
  alg: SignatureAlg;
  keyId: string;
  signature: string;
}

/** Longest window between signing and using a release. */
export const MAX_RELEASE_VALIDITY_MS = 60 * 60 * 1000;
const QID = /^q-[0-9a-f]{24}$/;
const RUN_ID = /^[A-Za-z0-9_.:-]{1,128}$/;

/** Sign a release for one quarantine (operator side, outside every agent environment). */
export function signQuarantineRelease(input: { quarantineId: string; agentId: string; note: string; withFamily?: boolean; now?: number; validForMs?: number }, operator: SigningKey): SignedQuarantineRelease {
  const issuedAt = input.now ?? Date.now();
  const validFor = input.validForMs ?? 10 * 60 * 1000;
  if (!(Number.isInteger(validFor) && validFor > 0 && validFor <= MAX_RELEASE_VALIDITY_MS)) throw new TypeError(`validForMs must be between 1 ms and ${MAX_RELEASE_VALIDITY_MS}`);
  const release: QuarantineRelease = {
    v: 'nai-quarantine-release-v1',
    quarantineId: input.quarantineId,
    agentId: input.agentId,
    issuedAt,
    notAfter: issuedAt + validFor,
    nonce: randomBytes(16).toString('hex'),
    note: String(input.note ?? '').slice(0, 512),
    ...(input.withFamily === true ? { withFamily: true as const } : {}),
  };
  const shape = releaseShapeError(release);
  if (shape) throw new TypeError(shape);
  const { alg, keyId, signature } = signWith(release, operator, 'operator');
  return { release, alg, keyId, signature };
}

function releaseShapeError(r: QuarantineRelease): string | null {
  if (!r || r.v !== 'nai-quarantine-release-v1') return 'unsupported release version';
  if (typeof r.quarantineId !== 'string' || !QID.test(r.quarantineId)) return 'release.quarantineId is invalid';
  if (typeof r.agentId !== 'string' || !GOVERNED_AGENT_ID.test(r.agentId)) return 'release.agentId is invalid';
  if (!Number.isFinite(r.issuedAt) || !Number.isFinite(r.notAfter) || r.notAfter <= r.issuedAt || r.notAfter - r.issuedAt > MAX_RELEASE_VALIDITY_MS) return 'release validity window invalid';
  if (typeof r.nonce !== 'string' || !/^[0-9a-f]{32}$/.test(r.nonce)) return 'release.nonce is invalid';
  if (typeof r.note !== 'string' || r.note.length > 512) return 'release.note is invalid';
  if (r.withFamily !== undefined && r.withFamily !== true) return 'release.withFamily is invalid';
  return null;
}

function message(err: unknown): string {
  return (err instanceof Error ? err.message : String(err)).slice(0, 256);
}

/** What a member of the family is quarantined for. */
function targetOf(member: FamilyMember, parent: QuarantineRecord): QuarantineTarget {
  return { agentId: member.agentId, ...(member.runId ? { runId: member.runId } : {}), reason: `started by ${parent.agentId}: ${parent.reason}`.slice(0, 512), source: parent.source };
}

/** Contain compromised agents at every layer at once; release only on a signed human decision. */
export class QuarantineManager {
  private readonly records = new Map<string, QuarantineRecord>();
  private readonly active = new Map<string, string>();
  private readonly usedNonces = new Set<string>();
  private readonly now: () => number;
  private readonly maxRecords: number;

  constructor(private readonly options: QuarantineOptions) {
    ensureKey(options?.operatorPublicKey, 'public', 'QuarantineManager.operatorPublicKey');
    this.now = options.now ?? Date.now;
    this.maxRecords = options.maxRecords ?? 10_000;
    if (!Number.isInteger(this.maxRecords) || this.maxRecords < 1) throw new TypeError('QuarantineManager: maxRecords must be a positive integer');
    options.family?.onStarted((member) => {
      const parent = this.quarantineOver(member);
      // Contains it at once, before its first step.
      if (parent) void this.contain(targetOf(member, parent), parent.because ?? parent.id, member.alsoKnownAs).catch(() => undefined);
    });
  }

  /**
   * Quarantine an agent. Idempotent: an agent already in quarantine keeps its
   * record (the governor halt and the end of its programs are re-applied). With `family`, what it started is
   * quarantined too, each with its own record ({@link QuarantineManager.familyOf}). Never throws for a failing
   * step; check `steps`.
   */
  async quarantine(target: QuarantineTarget): Promise<QuarantineRecord> {
    if (!target || typeof target.agentId !== 'string' || !GOVERNED_AGENT_ID.test(target.agentId)) throw new TypeError('QuarantineManager.quarantine: invalid agentId');
    if (target.runId !== undefined && (typeof target.runId !== 'string' || !RUN_ID.test(target.runId))) throw new TypeError('QuarantineManager.quarantine: invalid runId');
    const reason = String(target.reason ?? '').slice(0, 512) || 'quarantined';
    const source = String(target.source ?? '').slice(0, 128) || 'unknown';
    const t: QuarantineTarget = { agentId: target.agentId, ...(target.runId ? { runId: target.runId } : {}), reason, source };
    const own = this.contain(t, undefined, this.options.family?.otherNames(t.agentId));
    const root = this.records.get(this.active.get(t.agentId) as string) as QuarantineRecord;
    // The first step of each is done before anything waits, so the whole family is halted at the same moment.
    const contained = new Set<string>();
    for (;;) {
      const more = this.options.family?.descendants(t.agentId).filter((m) => !contained.has(`${m.agentId}\0${m.runId ?? ''}`)) ?? [];
      if (more.length === 0) break;
      for (const m of more) contained.add(`${m.agentId}\0${m.runId ?? ''}`);
      await Promise.all(more.map((m) => this.contain(targetOf(m, root), root.because ?? root.id, m.alsoKnownAs)));
    }
    return own;
  }

  /** The quarantines of the agents that were stopped because of quarantine `id`. */
  familyOf(id: string): QuarantineRecord[] {
    return this.list().filter((r) => r.because === id);
  }

  /** The active quarantine of the agent that started `member`, or `null`. */
  private quarantineOver(member: FamilyMember): QuarantineRecord | null {
    const parents = this.options.family?.list().filter((m) => m.agentId === member.startedBy || m.alsoKnownAs?.includes(member.startedBy ?? '')) ?? [];
    for (const name of [member.startedBy, ...parents.flatMap((p) => [p.agentId, ...(p.alsoKnownAs ?? [])])]) {
      const id = name === undefined ? undefined : this.active.get(name);
      if (id !== undefined) return this.records.get(id) ?? null;
    }
    return this.list().find((r) => member.startedBy !== undefined && r.alsoKnownAs?.includes(member.startedBy)) ?? null;
  }

  private async step(rec: QuarantineRecord, step: QuarantineStep['step'], fn: () => void | Promise<void>): Promise<void> {
    try {
      await fn();
      rec.steps.push({ step, ok: true });
    } catch (err) {
      rec.steps.push({ step, ok: false, error: message(err) });
    }
  }

  /** Block the way out of a run, and revoke its lease. */
  private async cutRun(rec: QuarantineRecord, runId: string): Promise<void> {
    const o = this.options;
    if (o.egress) await this.step(rec, 'egress', () => o.egress!.blockRun(runId, `quarantined: ${rec.reason}`));
    if (o.leases) {
      await this.step(rec, 'lease', () => {
        try {
          o.leases!.revoke({ runId }, o.leaseRole ?? 'sentry', `quarantined: ${rec.reason}`);
        } catch (err) {
          // A configured sentry quorum forbids acting alone: raise a critical alert so the quorum decides.
          if (!o.leases!.reportAlert) throw err;
          o.leases!.reportAlert('critical', `quarantine:${rec.source}`.slice(0, 128), o.leaseRole ?? 'sentry');
        }
      });
    }
  }

  /** Quarantine one agent. `because` is the quarantine that it belongs to. */
  private async contain(t: QuarantineTarget, because?: string, otherNames: readonly string[] = []): Promise<QuarantineRecord> {
    const { reason } = t;
    const names = [t.agentId, ...otherNames];
    const existing = this.active.get(t.agentId);
    if (existing) {
      const rec = this.records.get(existing) as QuarantineRecord;
      for (const name of names) {
        this.options.governor?.halt(name, `quarantined: ${rec.reason}`);
        try {
          this.options.runtime?.stopAgent(name, `quarantined: ${rec.reason}`);
        } catch {
          // As in the first call, a failing step does not throw; the governor refuses the agent already.
        }
      }
      for (const name of otherNames) if (!rec.alsoKnownAs?.includes(name)) (rec.alsoKnownAs ??= []).push(name);
      // The same agent can work in several runs.
      if (t.runId && t.runId !== rec.runId && !rec.moreRuns?.includes(t.runId)) {
        (rec.moreRuns ??= []).push(t.runId);
        await this.cutRun(rec, t.runId);
      }
      return rec;
    }
    const rec: QuarantineRecord = { ...t, id: `q-${randomBytes(12).toString('hex')}`, at: this.now(), steps: [], ...(otherNames.length > 0 ? { alsoKnownAs: [...otherNames] } : {}), ...(because !== undefined ? { because } : {}) };
    this.active.set(t.agentId, rec.id);
    this.records.set(rec.id, rec);
    this.trim();

    const run = (step: QuarantineStep['step'], fn: () => void | Promise<void>) => this.step(rec, step, fn);
    const o = this.options;
    // Cheapest, most local step first: the governor stops new actions in this process immediately.
    if (o.governor) await run('governor', () => { for (const name of names) o.governor!.halt(name, `quarantined: ${reason}`); });
    if (o.runtime) {
      await run('programs', () => {
        const leftRunning = names.reduce((n, name) => n + o.runtime!.stopAgent(name, `quarantined: ${reason}`).leftRunning, 0);
        if (leftRunning > 0) throw new Error(`${leftRunning} command(s) left a program behind that may still run`);
      });
    }
    // Before anybody can commit something based on what the agent wrote.
    if (o.lineage) await run('lineage', () => { o.lineage!.taintAgent(t.agentId, reason); });
    if (t.runId) await this.cutRun(rec, t.runId);
    if (o.directory) await run('directory', () => o.directory!.revoke(t.agentId));
    if (o.revokeCredentials) await run('credentials', () => o.revokeCredentials!(t));
    if (o.freeze) await run('freeze', () => o.freeze!(t));
    this.emit({ action: 'quarantine', id: rec.id, agentId: t.agentId, ...(t.runId ? { runId: t.runId } : {}), at: rec.at, reason, steps: [...rec.steps] });
    return rec;
  }

  /** Plain data to keep across a restart. */
  exportState(): QuarantineState {
    return JSON.parse(JSON.stringify({ v: 'nai-quarantines-v1', records: [...this.records.values()], usedNonces: [...this.usedNonces] })) as QuarantineState;
  }

  /**
   * Continue from {@link exportState}. Only on a new manager. It restores the
   * decisions, not the steps: put the governor halt, lease, or egress block
   * back yourself when these do not keep their own state.
   */
  restoreState(input: QuarantineState): void {
    if (this.records.size > 0) throw new Error('QuarantineManager.restoreState: the manager is already in use');
    const s = JSON.parse(JSON.stringify(input)) as QuarantineState;
    const text = (v: unknown): v is string => typeof v === 'string' && v.length <= 512;
    const active = new Map<string, string>();
    const ok = s?.v === 'nai-quarantines-v1' && Array.isArray(s.records) && Array.isArray(s.usedNonces) && s.usedNonces.every((n) => typeof n === 'string' && /^[0-9a-f]{32}$/.test(n))
      && s.records.every((r) => {
        if (!r || typeof r.id !== 'string' || !QID.test(r.id) || typeof r.agentId !== 'string' || !GOVERNED_AGENT_ID.test(r.agentId) || !Number.isFinite(r.at) || !text(r.reason) || !text(r.source) || !Array.isArray(r.steps)) return false;
        if (r.because !== undefined && (typeof r.because !== 'string' || !QID.test(r.because))) return false;
        if (r.alsoKnownAs !== undefined && !(Array.isArray(r.alsoKnownAs) && r.alsoKnownAs.every((n) => typeof n === 'string' && GOVERNED_AGENT_ID.test(n)))) return false;
        if (r.moreRuns !== undefined && !(Array.isArray(r.moreRuns) && r.moreRuns.every((n) => typeof n === 'string' && RUN_ID.test(n)))) return false;
        if (r.runId !== undefined && (typeof r.runId !== 'string' || !RUN_ID.test(r.runId))) return false;
        if (r.releasedAt !== undefined) return Number.isFinite(r.releasedAt);
        if (active.has(r.agentId)) return false;
        active.set(r.agentId, r.id);
        return true;
      });
    if (!ok) throw new TypeError('QuarantineManager.restoreState: malformed state');
    for (const r of s.records) this.records.set(r.id, r);
    for (const [agentId, id] of active) this.active.set(agentId, id);
    for (const n of s.usedNonces) this.usedNonces.add(n);
  }

  /** Whether `agentId` is in quarantine. */
  isQuarantined(agentId: string): boolean {
    return this.active.has(agentId);
  }

  /** The record of a quarantine id, or `null`. */
  get(id: string): QuarantineRecord | null {
    const r = this.records.get(id);
    return r ? { ...r, steps: [...r.steps] } : null;
  }

  /** Every active quarantine. */
  list(): QuarantineRecord[] {
    return [...this.active.values()].map((id) => this.get(id) as QuarantineRecord);
  }

  /**
   * Release a quarantine on an operator-signed decision. Throws with the
   * reason when the release is invalid, expired, reused, or for another
   * quarantine.
   */
  async release(signed: SignedQuarantineRelease): Promise<QuarantineRecord> {
    const reason = this.releaseError(signed);
    if (reason) {
      const r = signed?.release;
      this.emit({ action: 'release-refused', id: typeof r?.quarantineId === 'string' ? r.quarantineId.slice(0, 64) : '', agentId: typeof r?.agentId === 'string' ? r.agentId.slice(0, 256) : '', at: this.now(), reason });
      throw new Error(`QuarantineManager.release: ${reason}`);
    }
    const r = signed.release;
    const rec = this.records.get(r.quarantineId) as QuarantineRecord;
    this.usedNonces.add(r.nonce);
    if (this.usedNonces.size > this.maxRecords * 2) this.usedNonces.delete(this.usedNonces.values().next().value as string);
    const family = r.withFamily ? [...this.active.values()].map((id) => this.records.get(id) as QuarantineRecord).filter((f) => f.because === rec.id) : [];
    await this.lift(rec, signed.keyId, r.note);
    for (const member of family) if (member.releasedAt === undefined) await this.lift(member, signed.keyId, r.note);
    return { ...rec, steps: [...rec.steps] };
  }

  private async lift(rec: QuarantineRecord, by: string, note: string): Promise<void> {
    rec.releasedAt = this.now();
    rec.releasedBy = by;
    this.active.delete(rec.agentId);
    const o = this.options;
    for (const name of [rec.agentId, ...(rec.alsoKnownAs ?? [])]) {
      // Another agent in quarantine may have the same short name.
      if (this.list().some((r) => r.agentId === name || r.alsoKnownAs?.includes(name))) continue;
      try { o.governor?.release(name); } catch { /* recorded by the caller's audit through the event below */ }
    }
    try { o.lineage?.releaseAgent(rec.agentId); } catch { /* idem */ }
    for (const runId of [...(rec.runId ? [rec.runId] : []), ...(rec.moreRuns ?? [])]) {
      try { o.egress?.unblockRun(runId); } catch { /* idem */ }
    }
    try { await o.thaw?.(rec); } catch { /* idem */ }
    this.emit({ action: 'release', id: rec.id, agentId: rec.agentId, ...(rec.runId ? { runId: rec.runId } : {}), at: rec.releasedAt, reason: note || 'released' });
  }

  /**
   * Practice run: three made-up agents, each started by the one before, are
   * stopped as in a quarantine. It uses your governor, your runtime, and your
   * family, and nothing that acts outside of them: no lease, credential,
   * directory entry, or freeze. Do it regularly, and after changes.
   *
   * @param options.start - Starts something harmless that runs long under the
   *   name it gets, e.g. `(agentId) => runtime.exec(agentId, 'sleep 60')`, and
   *   settles when that ends. It gets the last of the three agents.
   * @param options.timeoutMs - How long it may take to end (default 10 s)
   */
  async drill(options: { start?: (agentId: string) => Promise<unknown>; timeoutMs?: number } = {}): Promise<QuarantineDrill> {
    const { governor, runtime, family } = this.options;
    const problems: string[] = [];
    const id = randomBytes(6).toString('hex');
    const agents = ['a', 'b', 'c'].map((n) => `drill-${id}-${n}`);
    const last = agents[2];
    if (!family) problems.push('no family is set, so agents that an agent started are not stopped with it');
    if (!governor) problems.push('no governor is set, so a stopped agent can go on with new actions');
    const ended = family ? agents.map((agentId, i) => family.started({ agentId, ...(i > 0 ? { startedBy: agents[i - 1] } : {}) })) : [];
    let settled = false;
    let early = true;
    const program = options.start ? Promise.resolve().then(() => options.start!(last)).then(() => { settled = true; }, () => { settled = true; }) : undefined;
    // Time to really start
    if (program) await Promise.race([program, new Promise((resolve) => setTimeout(resolve, 500))]);
    if (settled) problems.push('the program ended before it was stopped, so stopping it was not tested');
    else early = false;
    const from = performance.now();
    let tookMs = 0;
    try {
      const members = family ? family.descendants(agents[0]).map((m) => m.agentId) : [last];
      if (family && members.length !== 2) problems.push('the family does not know all agents that were started');
      for (const agentId of [agents[0], ...members]) {
        governor?.halt(agentId, 'practice run');
        const left = runtime?.stopAgent(agentId, 'practice run').leftRunning ?? 0;
        if (left > 0) problems.push(`${left} command(s) left a program behind that may still run`);
      }
      if (governor?.haltedReason) for (const agentId of agents) if (governor.haltedReason(agentId) === null) problems.push(`the governor did not halt agent ${agentId.at(-1)} of the practice run`);
      if (program && !early) {
        if (!runtime) problems.push('no runtime is set, so running programs are not ended');
        let timer: NodeJS.Timeout | undefined;
        await Promise.race([program, new Promise((resolve) => { timer = setTimeout(resolve, options.timeoutMs ?? 10_000); })]);
        clearTimeout(timer);
        if (!settled) problems.push('the program did not end in time');
      }
    } catch (err) {
      problems.push(message(err));
    } finally {
      tookMs = Math.round(performance.now() - from);
      for (const end of ended) end();
      for (const agentId of agents) try { governor?.release(agentId); } catch { /* made-up agents only */ }
    }
    this.emit({ action: 'drill', id: `drill-${id}`, agentId: agents[0], at: this.now(), reason: problems.length === 0 ? `passed in ${tookMs} ms` : problems.join('; ').slice(0, 512) });
    return { ok: problems.length === 0, tookMs, problems };
  }

  private releaseError(signed: SignedQuarantineRelease): string | null {
    if (!signed || typeof signed !== 'object' || !signed.release || !isSignatureAlg(signed.alg)) return 'malformed release';
    if (signed.keyId !== keyIdOf(this.options.operatorPublicKey)) return 'release signed by an unknown key';
    if (!verifyCanonical(signed.release, signed.signature, this.options.operatorPublicKey, signed.alg)) return 'release signature invalid';
    const shape = releaseShapeError(signed.release);
    if (shape) return shape;
    const r = signed.release;
    const at = this.now();
    if (r.issuedAt > at + 30_000) return 'release issued in the future';
    if (at > r.notAfter) return 'release expired';
    if (this.usedNonces.has(r.nonce)) return 'release already used';
    const rec = this.records.get(r.quarantineId);
    if (!rec) return 'unknown quarantine';
    if (rec.agentId !== r.agentId) return 'release is for another agent';
    if (rec.releasedAt !== undefined) return 'quarantine already released';
    if (r.issuedAt + 30_000 < rec.at) return 'release predates the quarantine';
    return null;
  }

  private trim(): void {
    if (this.records.size <= this.maxRecords) return;
    for (const [id, rec] of this.records) {
      if (this.records.size <= this.maxRecords) break;
      if (rec.releasedAt !== undefined) this.records.delete(id);
    }
  }

  private emit(event: QuarantineEvent): void {
    try {
      this.options.onEvent?.(event);
    } catch {
      // Audit delivery must never change a containment decision.
    }
  }
}
