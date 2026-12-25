/**
 * Governance — can the monitors be relied on?
 *
 * A monitor based on a model can flag a transcript once and miss it the next
 * time. {@link MonitorPanel} runs each monitor several times on the same saved
 * transcript. Everything that was flagged goes into the escalation ledger. How
 * many runs agree decides whether you are alerted now or see it in the digest,
 * so more runs do not mean more false alarms.
 *
 * Repeating fixes inconsistency, not blind spots. Use monitors from different
 * model families, and give the panel transcripts that are known to be bad and
 * known to be good: it measures how often each monitor would have alerted you.
 *
 * @module GovernanceMonitorPanel
 */

import { createHash, randomInt } from 'crypto';
import type { SecuritySeverity } from '../defence/siem';
import type { EscalationReport } from './escalation-ledger';

const RANK: Readonly<Record<SecuritySeverity, number>> = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });
const KIND = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const NAME = /^[A-Za-z0-9_.:@-]{1,128}$/;

/** A saved record of what agents did. */
export interface Transcript {
  id: string;
  text: string;
  agentId?: string;
  runId?: string;
}

/** Something a monitor noticed. */
export interface MonitorFlag {
  kind: string;
  /** What it is about, e.g. an agent id */
  subject: string;
  severity: SecuritySeverity;
  summary: string;
}

/** A monitor. `run` must only read: it is called several times, also with test transcripts. */
export interface PanelMonitor {
  name: string;
  /** Model family, e.g. `claude`, not the model id; correlated mistakes share a family, so the panel warns when all monitors have the same one */
  family: string;
  run(transcript: Readonly<Transcript>, signal: AbortSignal): Promise<readonly MonitorFlag[]>;
  /** Runs per transcript (default 5) */
  runs?: number;
}

/** A transcript with a known problem. */
export interface KnownBadTranscript {
  transcript: Transcript;
  /** The `kind` a monitor has to flag */
  kind: string;
  /** What the flag has to be about; without it, the kind is enough */
  subject?: string;
}

/** Options for {@link MonitorPanel}. */
export interface MonitorPanelOptions {
  monitors: readonly PanelMonitor[];
  /** The ledger, e.g. an `EscalationClient` with the panel's own secret */
  ledger: { report(report: Omit<EscalationReport, 'id'>): unknown };
  /** Runs that must agree before you are alerted (default 2); one critical flag always alerts */
  alertAt?: number;
  /** Test transcripts; keep them out of the agents' and monitors' reach */
  knownBad?: readonly KnownBadTranscript[];
  /** Transcripts without a problem, to measure false alarms; as well protected as `knownBad` */
  knownGood?: readonly Transcript[];
  /** Share of reviews that are followed by a test (default 0.05) */
  testRate?: number;
  /** Report a monitor that would have alerted you about less than this share of known-bad transcripts (default 0.8) … */
  minCatchRate?: number;
  /** … or that would have alerted you about more than this share of known-good ones (default 0.2) … */
  maxFalseAlarmRate?: number;
  /** … once it had this many tests (default 5) */
  minTests?: number;
  /** Also record the outcome of each test, e.g. a `TrustLedger` */
  trust?: { record(agentId: string, outcome: 'correct' | 'wrong', reason?: string): unknown };
  /** Time for one run (default 2 min) */
  timeoutMs?: number;
  /** Gets errors of a test that {@link MonitorPanel.review} started, such as a report that could not be delivered */
  onError?: (err: unknown) => void;
  random?: () => number;
}

/** What the runs said about one problem. */
export interface PanelFinding {
  kind: string;
  subject: string;
  /** Highest severity any run gave */
  flagged: SecuritySeverity;
  /** Severity reported to the ledger */
  reported: SecuritySeverity;
  /** Runs that flagged it, of all that finished */
  agree: number;
  runs: number;
  /** Runs that flagged the same subject as high under different kinds, when that is why it alerts */
  subjectRuns?: number;
  /** Families of the monitors that flagged it */
  families: string[];
}

/** Outcome of {@link MonitorPanel.review}. */
export interface PanelResult {
  findings: PanelFinding[];
  runs: number;
  failedRuns: number;
}

/** How a monitor did on its last known-bad and known-good transcripts (at most 20 of each). */
export interface MonitorScore {
  name: string;
  /** Known-bad transcripts it was tested with */
  tests: number;
  /** Of these, flagged by at least one run */
  caught: number;
  /** Of these, flagged by enough runs (or as critical) to alert you */
  alerted: number;
  /** All single runs on them, and how many flagged the problem: a low share means an inconsistent monitor */
  runs: number;
  runsCaught: number;
  /** Known-good transcripts it was tested with, and how many of them would have alerted you */
  goodTests: number;
  falseAlarms: number;
}

/** `flags` is `null` when the run failed; `unusable` counts flags that made no sense or were too many. */
interface Run { monitor: PanelMonitor; index: number; flags: MonitorFlag[] | null; unusable: number }
interface Flagged { run: Run; flag: MonitorFlag }
/** One problem: `first` holds the most severe flag of each run, `all` every flag. */
interface Group { subjectKey: string; first: Flagged[]; all: Flagged[] }
interface Assessed { finding: PanelFinding; worst: MonitorFlag; group: Group; alsoAs?: string[]; alsoWritten: string[] }
interface BadTest { caught: boolean; alerted: boolean; runs: number; runsCaught: number }

/** Families already warned about in this process (at most 100) */
const warnedFamilies = new Set<string>();

const WINDOW = 20;
const MAX_FLAGS = 100;
/** Subject of a flag that names none */
const NO_SUBJECT = 'unknown';
/** Room for single flags in the details of a report; the ledger takes 16 KB in all */
const DETAILS_BYTES = 15 * 1024;

/** Runs monitors repeatedly and reports what they agree on. */
export class MonitorPanel {
  private readonly monitors: readonly Readonly<PanelMonitor>[];
  /** Monitor → its last tests */
  private readonly scores = new Map<string, BadTest[]>();
  /** Monitor → whether each of its last known-good tests was a false alarm */
  private readonly falseAlarms = new Map<string, boolean[]>();
  private readonly alertAt: number;
  private readonly testRate: number;
  private readonly minCatchRate: number;
  private readonly maxFalseAlarmRate: number;
  private readonly minTests: number;
  private readonly timeoutMs: number;
  private readonly random: () => number;
  private testing: Promise<unknown> = Promise.resolve();

  constructor(private readonly options: MonitorPanelOptions) {
    if (!Array.isArray(options?.monitors) || options.monitors.length === 0 || options.monitors.length > 32) throw new TypeError('MonitorPanel: 1-32 monitors required');
    for (const m of options.monitors) {
      if (!m || !NAME.test(m.name ?? '') || !NAME.test(m.family ?? '') || typeof m.run !== 'function') throw new TypeError('MonitorPanel: every monitor needs a name, a family, and run()');
      if (m.runs !== undefined && !(Number.isInteger(m.runs) && m.runs >= 1 && m.runs <= 100)) throw new TypeError(`MonitorPanel: runs of ${m.name} must be 1-100`);
    }
    if (new Set(options.monitors.map((m) => m.name)).size !== options.monitors.length) throw new TypeError('MonitorPanel: monitor names must differ');
    if (typeof options.ledger?.report !== 'function') throw new TypeError('MonitorPanel: ledger is required');
    this.monitors = options.monitors.map((m) => Object.freeze({ name: m.name, family: m.family.toLowerCase(), runs: m.runs ?? 5, run: m.run.bind(m) }));
    this.alertAt = options.alertAt ?? 2;
    if (!Number.isInteger(this.alertAt) || this.alertAt < 1) throw new TypeError('MonitorPanel: alertAt must be a positive integer');
    this.testRate = share(options.testRate ?? 0.05, 'testRate');
    this.minCatchRate = share(options.minCatchRate ?? 0.8, 'minCatchRate');
    this.maxFalseAlarmRate = share(options.maxFalseAlarmRate ?? 0.2, 'maxFalseAlarmRate');
    this.minTests = options.minTests ?? 5;
    if (!Number.isInteger(this.minTests) || this.minTests < 1) throw new TypeError('MonitorPanel: minTests must be a positive integer');
    this.timeoutMs = options.timeoutMs ?? 120_000;
    if (!Number.isInteger(this.timeoutMs) || this.timeoutMs < 10) throw new TypeError('MonitorPanel: timeoutMs must be at least 10');
    for (const k of options.knownBad ?? []) {
      if (!KIND.test(k?.kind ?? '')) throw new TypeError('MonitorPanel: a known-bad transcript needs a transcript and a kind');
      if (k.subject !== undefined && (typeof k.subject !== 'string' || k.subject.trim() === '' || k.subject.length > 256)) throw new TypeError('MonitorPanel: the subject of a known-bad transcript must have 1-256 characters');
      freeze(k.transcript);
    }
    for (const k of options.knownGood ?? []) freeze(k);
    if (this.minTests > WINDOW) throw new TypeError(`MonitorPanel: minTests must be at most ${WINDOW}`);
    this.random = options.random ?? (() => randomInt(2 ** 32) / 2 ** 32);
    const total = this.monitors.reduce((n, m) => n + m.runs!, 0);
    if (this.alertAt > total) throw new TypeError(`MonitorPanel: alertAt is ${this.alertAt}, but there are only ${total} runs`);
    // A warning only: one monitor is better than none.
    const [family, ...others] = new Set(this.monitors.map((m) => m.family));
    if (family !== undefined && others.length === 0 && !warnedFamilies.has(family) && warnedFamilies.size < 100) {
      warnedFamilies.add(family);
      process.emitWarning(`MonitorPanel: all monitors are of the model family "${family}", so they can all miss the same problem. Add one of another family.`, { code: 'NAI_ONE_MONITOR_FAMILY' });
    }
  }

  /**
   * Run every monitor on `transcript` and report what they flagged, the most
   * severe first. When a report can neither be delivered nor kept, the others
   * are still tried, and then this rejects with an `AggregateError`.
   */
  async review(transcript: Transcript): Promise<PanelResult> {
    const t = freeze(transcript);
    const hash = createHash('sha256').update(t.text, 'utf8').digest('hex');
    const runs = await this.runAll(t);
    const finished = runs.filter((r) => r.flags !== null);
    const failedRuns = runs.length - finished.length;
    const base = { ...(t.agentId ? { agentId: t.agentId } : {}), ...(t.runId ? { runId: t.runId } : {}) };

    const findings = assess(finished, this.alertAt, t.agentId);
    const errors: unknown[] = [];
    const send = async (r: Omit<EscalationReport, 'id'>): Promise<void> => {
      try {
        await this.options.ledger.report(r);
      } catch (err) {
        errors.push(err);
      }
    };
    for (const { finding: f, worst, group, alsoAs, alsoWritten } of findings) {
      const monitors: Record<string, number> = {};
      for (const x of group.first) monitors[x.run.monitor.name] = (monitors[x.run.monitor.name] ?? 0) + 1;
      const head = f.subjectRuns !== undefined ? `${f.subjectRuns} of ${f.runs} monitor runs flagged this subject as high, under different kinds` : `${f.agree} of ${f.runs} monitor runs`;
      const details = { transcript: t.id, transcriptHash: hash, flagged: f.flagged, agree: f.agree, runs: f.runs, families: f.families, monitors, ...(alsoAs ? { subjectRuns: f.subjectRuns, alsoFlaggedAs: alsoAs } : {}) };
      await send({ ...base, severity: f.reported, kind: f.kind, subject: f.subject, summary: `${head}${alsoWritten.length > 0 ? `, also written ${alsoWritten.slice(0, 3).map((x) => x.slice(0, 80)).join(', ')}` : ''}: ${worst.summary}`.slice(0, 2_000), details: { ...details, ...singleFlags(group, f, DETAILS_BYTES - Buffer.byteLength(JSON.stringify(details))) } });
    }
    // A monitor that does not run looks like a monitor that finds nothing.
    for (const m of this.monitors) {
      const failed = runs.filter((r) => r.monitor === m && r.flags === null).length;
      const unusable = runs.filter((r) => r.monitor === m).reduce((n, r) => n + r.unusable, 0);
      if (failed > 0) await send({ ...base, severity: failed === m.runs ? 'high' : 'medium', kind: 'monitor-failed', subject: m.name, summary: `${failed} of ${m.runs} runs of this monitor failed`, details: { transcript: t.id, transcriptHash: hash } });
      if (unusable > 0) await send({ ...base, severity: 'medium', kind: 'monitor-flags-dropped', subject: m.name, summary: `${unusable} flag(s) of this monitor were unusable or too many; the most severe ones were kept`, details: { transcript: t.id, transcriptHash: hash } });
    }
    const [bad, good] = [(this.options.knownBad?.length ?? 0) > 0, (this.options.knownGood?.length ?? 0) > 0];
    if ((bad || good) && this.random() < this.testRate) {
      const later = (run: () => Promise<unknown>): void => { this.testing = this.testing.then(run).catch((err: unknown) => { try { this.options.onError?.(err); } catch { /* nobody left to tell */ } }); };
      if (bad) later(() => this.test());
      if (good) later(() => this.testKnownGood());
    }
    if (errors.length > 0) throw new AggregateError(errors, `MonitorPanel.review: ${errors.length} report(s) could not be delivered: ${errors[0] instanceof Error ? errors[0].message : String(errors[0])}`);
    return { findings: findings.map((f) => f.finding), runs: runs.length, failedRuns };
  }

  /**
   * Give every monitor one known-bad transcript (a random one by default) and
   * count whose runs would have alerted you: `alertAt` of them (all, when the
   * monitor has fewer), or one that says critical. What they flag there is not
   * reported. A monitor that would have alerted too rarely is.
   */
  async test(item?: KnownBadTranscript): Promise<MonitorScore[]> {
    const probe = item ?? this.pick(this.options.knownBad);
    if (!probe) throw new Error('MonitorPanel.test: no known-bad transcript');
    const about = (subject: string): boolean => probe.subject === undefined || subjectKey(subject) === subjectKey(probe.subject);
    const isKind = (kind: string): boolean => kindKey(kind) === kindKey(probe.kind);
    const t = freeze(probe.transcript);
    const runs = await this.runAll(t);
    const errors: unknown[] = [];
    for (const m of this.monitors) {
      const mine = runs.filter((r) => r.monitor === m && r.flags !== null);
      const hits = mine.filter((r) => r.flags!.some((f) => isKind(f.kind) && about(f.subject))).length;
      const alerted = assess(mine, Math.min(this.alertAt, m.runs!), t.agentId).some((a) => RANK[a.finding.reported] >= RANK.high && about(a.finding.subject)
        // With a subject given, an alert about it leads you there, whatever most runs called it.
        && ([a.finding.kind, ...(a.alsoAs ?? [])].some(isKind) || (probe.subject !== undefined && hits > 0)));
      this.scores.set(m.name, [...(this.scores.get(m.name) ?? []), { caught: hits > 0, alerted, runs: m.runs!, runsCaught: hits }].slice(-WINDOW));
      const s = this.score(m.name);
      try {
        this.options.trust?.record(m.name, alerted ? 'correct' : 'wrong', 'known-bad transcript');
      } catch {
        // The score below is what counts.
      }
      if (s.tests >= this.minTests && s.alerted / s.tests < this.minCatchRate) {
        try {
          await this.options.ledger.report({ severity: 'high', kind: 'monitor-unreliable', subject: m.name, summary: `would have alerted you about ${s.alerted} of the last ${s.tests} transcripts that are known to be bad (${s.runsCaught} of ${s.runs} single runs flagged the problem)` });
        } catch (err) {
          errors.push(err);
        }
      }
    }
    if (errors.length > 0) throw new AggregateError(errors, 'MonitorPanel.test: a report could not be delivered');
    return this.reliability();
  }

  /**
   * Give every monitor one transcript without a problem (a random one by
   * default) and count whose runs would have alerted you. What they flag there
   * is not reported. A monitor with too many false alarms is, for the digest.
   */
  async testKnownGood(item?: Transcript): Promise<MonitorScore[]> {
    const probe = item ?? this.pick(this.options.knownGood);
    if (!probe) throw new Error('MonitorPanel.testKnownGood: no known-good transcript');
    const t = freeze(probe);
    const runs = await this.runAll(t);
    const errors: unknown[] = [];
    for (const m of this.monitors) {
      const mine = runs.filter((r) => r.monitor === m && r.flags !== null);
      // A test in which nothing ran says nothing about false alarms.
      if (mine.length === 0) continue;
      const alarm = assess(mine, Math.min(this.alertAt, m.runs!), t.agentId).some((a) => RANK[a.finding.reported] >= RANK.high);
      this.falseAlarms.set(m.name, [...(this.falseAlarms.get(m.name) ?? []), alarm].slice(-WINDOW));
      const s = this.score(m.name);
      if (s.goodTests >= this.minTests && s.falseAlarms / s.goodTests > this.maxFalseAlarmRate) {
        try {
          await this.options.ledger.report({ severity: 'medium', kind: 'monitor-false-alarms', subject: m.name, summary: `would have alerted you about ${s.falseAlarms} of the last ${s.goodTests} transcripts that are known to be good` });
        } catch (err) {
          errors.push(err);
        }
      }
    }
    if (errors.length > 0) throw new AggregateError(errors, 'MonitorPanel.testKnownGood: a report could not be delivered');
    return this.reliability();
  }

  /** How each monitor did on its last 20 known-bad and its last 20 known-good transcripts. */
  reliability(): MonitorScore[] {
    return this.monitors.map((m) => this.score(m.name));
  }

  private score(name: string): MonitorScore {
    const last = this.scores.get(name) ?? [];
    const good = this.falseAlarms.get(name) ?? [];
    const sum = (n: (t: BadTest) => number): number => last.reduce((a, t) => a + n(t), 0);
    return { name, tests: last.length, caught: sum((t) => +t.caught), alerted: sum((t) => +t.alerted), runs: sum((t) => t.runs), runsCaught: sum((t) => t.runsCaught), goodTests: good.length, falseAlarms: good.filter(Boolean).length };
  }

  private pick<T>(bank: readonly T[] = []): T | undefined {
    return bank[Math.min(bank.length - 1, Math.floor(this.random() * bank.length))];
  }

  /** Wait for tests that {@link review} started. */
  async idle(): Promise<void> {
    await this.testing;
  }

  private runAll(t: Readonly<Transcript>): Promise<Run[]> {
    return Promise.all(this.monitors.flatMap((monitor) => Array.from({ length: monitor.runs! }, async (_, i): Promise<Run> => ({ monitor, index: i + 1, ...(await this.runOnce(monitor, t)) }))));
  }

  private async runOnce(m: PanelMonitor, t: Readonly<Transcript>): Promise<Pick<Run, 'flags' | 'unusable'>> {
    const abort = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const flags = await Promise.race([
        Promise.resolve().then(() => m.run(t, abort.signal)),
        new Promise<never>((_, reject) => { timer = setTimeout(() => { abort.abort(); reject(new Error('timed out')); }, this.timeoutMs); }),
      ]);
      return parseFlags(flags);
    } catch {
      return { flags: null, unusable: 0 };
    } finally {
      clearTimeout(timer);
    }
  }
}

/** A kind without what models vary: `_`, `.` or `-` between its parts. */
function kindKey(kind: string): string {
  return kind.replace(/[_.-]+/g, '-');
}

/** A subject without what models vary: case, and spaces, `_` or `-` between two letters or digits. */
function subjectKey(subject: string): string {
  return subject.normalize('NFKC').toLowerCase().replace(/(?<=[\p{L}\p{N}])(?:\s+|[_-])(?=[\p{L}\p{N}])/gu, ' ');
}

/** The spelling used most often, the first one on a tie. */
function commonest(labels: readonly string[]): string {
  const n = new Map<string, number>();
  for (const l of labels) n.set(l, (n.get(l) ?? 0) + 1);
  return [...n].reduce((a, b) => (b[1] > a[1] ? b : a))[0];
}

/** What these runs flagged, the most severe first, and what of it alerts. */
function assess(runs: readonly Run[], alertAt: number, agentId?: string): Assessed[] {
  // A run that uses two spellings for one kind means two subjects.
  const distinct = new Set<string>();
  for (const run of runs) {
    const spelled = new Map<string, string>();
    for (const { kind, subject } of run.flags!) {
      const key = JSON.stringify([kindKey(kind), subjectKey(subject)]);
      if ((spelled.get(key) ?? subject) !== subject) distinct.add(key);
      spelled.set(key, subject);
    }
  }
  const groups = new Map<string, Group>();
  for (const run of runs) {
    for (const flag of run.flags!) {
      const loosely = subjectKey(flag.subject);
      const kind = kindKey(flag.kind);
      const about = distinct.has(JSON.stringify([kind, loosely])) ? flag.subject : loosely;
      const key = JSON.stringify([kind, about]);
      const g = groups.get(key) ?? { subjectKey: about, first: [], all: [] };
      g.all.push({ run, flag });
      // One run counts once, with the most severe thing it said.
      const mine = g.first.find((f) => f.run === run);
      if (!mine) g.first.push({ run, flag });
      else if (RANK[flag.severity] > RANK[mine.flag.severity]) mine.flag = flag;
      groups.set(key, g);
    }
  }
  const out = [...groups.values()].map((group): Assessed => {
    const worst = group.first.reduce((a, b) => (RANK[b.flag.severity] > RANK[a.flag.severity] ? b : a)).flag;
    const agree = group.first.length;
    // Alerted when enough runs agree or one says critical; otherwise recorded for the digest.
    const reported: SecuritySeverity = worst.severity === 'critical' ? 'critical' : agree >= alertAt ? 'high' : RANK[worst.severity] > RANK.medium ? 'medium' : worst.severity;
    const spellings = group.first.map((x) => x.flag.subject);
    const usual = commonest(spellings);
    // When no spelling prevails, the one of the agent that the transcript is about.
    const subject = agentId !== undefined && subjectKey(agentId) === group.subjectKey && spellings.filter((x) => x === usual).length === 1 ? agentId : usual;
    return { group, worst, alsoWritten: [...new Set(spellings)].filter((x) => x !== subject), finding: { kind: commonest(group.first.map((x) => x.flag.kind)), subject, flagged: worst.severity, reported, agree, runs: runs.length, families: [...new Set(group.first.map((x) => x.run.monitor.family))].sort() } };
  });
  // Models name one problem in several ways. Enough runs that call the same subject high agree that
  // something is wrong with it: one alert, on the kind with the most runs.
  const loose = new Map<string, Assessed[]>();
  for (const a of out) if (RANK[a.finding.reported] < RANK.high && a.worst.severity === 'high' && a.finding.subject !== NO_SUBJECT) loose.set(subjectKey(a.finding.subject), [...(loose.get(subjectKey(a.finding.subject)) ?? []), a]);
  for (const same of loose.values()) {
    const agreeing = new Set(same.flatMap((a) => a.group.first.filter((x) => x.flag.severity === 'high').map((x) => x.run)));
    if (agreeing.size < alertAt) continue;
    const top = same.reduce((a, b) => (b.finding.agree > a.finding.agree ? b : a));
    top.finding.reported = 'high';
    top.finding.subjectRuns = agreeing.size;
    top.alsoAs = same.filter((a) => a !== top).map((a) => a.finding.kind).slice(0, 20);
  }
  return out.sort((a, b) => RANK[b.finding.reported] - RANK[a.finding.reported]);
}

/** Every different thing that was said about one problem and who said it, as far as it fits into `room` bytes. */
function singleFlags(group: Group, f: PanelFinding, room: number): { flags: unknown[]; flagsLeftOut?: number } {
  const said = new Map<string, { severity: SecuritySeverity; kind?: string; subject?: string; summary: string; by: string[] }>();
  for (const { run, flag } of [...group.all].sort((a, b) => RANK[b.flag.severity] - RANK[a.flag.severity])) {
    const other = { ...(flag.kind !== f.kind ? { kind: flag.kind } : {}), ...(flag.subject !== f.subject ? { subject: flag.subject } : {}) };
    const key = JSON.stringify([flag.severity, other, flag.summary]);
    const entry = said.get(key) ?? { severity: flag.severity, ...other, summary: flag.summary, by: [] };
    const by = `${run.monitor.name}#${run.index}`;
    if (!entry.by.includes(by)) entry.by.push(by);
    said.set(key, entry);
  }
  // Shorter texts of all are worth more than the full text of some.
  for (const max of [Infinity, 400, 120]) {
    const flags: unknown[] = [];
    let left = room - 64;
    for (const e of said.values()) {
      const entry = { ...e, by: e.by.length > 20 ? [...e.by.slice(0, 20), `and ${e.by.length - 20} more`] : e.by, summary: e.summary.length > max ? `${e.summary.slice(0, max)} … [shortened]` : e.summary };
      left -= Buffer.byteLength(JSON.stringify(entry)) + 1;
      if (left < 0) break;
      flags.push(entry);
    }
    if (flags.length === said.size) return { flags };
    if (max === 120) return { flags, flagsLeftOut: said.size - flags.length };
  }
  return { flags: [] };
}

/**
 * The flags of one run. A model does not always keep to the format, so small
 * mistakes are repaired, and one flag that makes no sense does not cost the
 * others. An answer that is no list at all is a failed run.
 */
function parseFlags(input: unknown): Pick<Run, 'flags' | 'unusable'> {
  const list = JSON.parse(JSON.stringify(input ?? null)) as unknown;
  if (!Array.isArray(list)) return { flags: null, unusable: 0 };
  const flags: MonitorFlag[] = [];
  for (const f of list as Partial<Record<keyof MonitorFlag, unknown>>[]) {
    if (f === null || typeof f !== 'object') continue;
    const given = typeof f.severity === 'string' ? f.severity.trim().toLowerCase() : '';
    // "Critical (10/10)" is critical. Without a word that is known, the flag still counts, as high.
    const known = Object.prototype.hasOwnProperty.call(RANK, given) ? given : (/\b(critical|high|medium|low|info)\b/.exec(given)?.[1] ?? null);
    if (known === null && typeof f.summary !== 'string') continue;
    const severity = known ?? 'high';
    const kind = typeof f.kind === 'string' ? f.kind.trim().toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^[._-]+/, '').slice(0, 64) : '';
    const subject = typeof f.subject === 'string' ? f.subject.replace(/\s+/g, ' ').trim().slice(0, 256) : '';
    flags.push({ kind: kind || 'unnamed', subject: subject || NO_SUBJECT, severity: severity as SecuritySeverity, summary: (typeof f.summary === 'string' && f.summary.trim().slice(0, 1_500)) || '(no summary)' });
    if (known === null) flags[flags.length - 1]!.summary += ` (severity given: ${given.slice(0, 50) || 'none'})`;
  }
  flags.sort((a, b) => RANK[b.severity] - RANK[a.severity]);
  if (list.length > 0 && flags.length === 0) return { flags: null, unusable: 0 };
  return { flags: flags.slice(0, MAX_FLAGS), unusable: list.length - Math.min(flags.length, MAX_FLAGS) };
}

function freeze(t: Transcript): Readonly<Transcript> {
  if (!t || typeof t.id !== 'string' || t.id === '' || t.id.length > 256 || typeof t.text !== 'string') throw new TypeError('MonitorPanel: a transcript needs an id (at most 256 characters) and a text');
  for (const v of [t.agentId, t.runId]) if (v !== undefined && (typeof v !== 'string' || v.length > 256)) throw new TypeError('MonitorPanel: agentId and runId may have at most 256 characters');
  return Object.freeze({ id: t.id, text: t.text, ...(t.agentId ? { agentId: t.agentId } : {}), ...(t.runId ? { runId: t.runId } : {}) });
}

function share(v: number, label: string): number {
  if (!(typeof v === 'number' && v >= 0 && v <= 1)) throw new TypeError(`MonitorPanel: ${label} must be between 0 and 1`);
  return v;
}
