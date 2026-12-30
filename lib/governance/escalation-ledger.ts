/**
 * Governance — escalation ledger.
 *
 * Monitors report problems here directly. The ledger runs in a process and on
 * a file that belong to the operator, out of the agents' reach:
 *
 * - **Append-only.** Every entry is chained to the one before it with a keyed
 *   hash. Nothing lowers, edits, or deletes an entry; an agent can only tell you
 *   something, add evidence, or raise the severity.
 * - **Grouped.** Repeats of the same problem (same kind and subject) form one
 *   group with a count.
 * - **Delivered.** Critical groups are sent at once (repeats at most once a
 *   minute), high ones too but at most once per group and 15 minutes,
 *   everything else in a daily digest. When much is waiting, one message covers
 *   many groups, and every reporter gets its share of it, so nobody can bury
 *   somebody else's report. Within that share the kinds of problem take turns,
 *   so many harmless reports of one kind do not hide another kind. A failed
 *   delivery is tried again until it works.
 * - **Confirmed only by signature.** A critical alert comes back until you
 *   confirm it with your key: every 15 minutes in the first hour, then every
 *   hour, and in every digest. With `pauseAfterMs`, agents that a monitor named
 *   in a critical report are paused when nobody confirms it in time (see
 *   `PauseGuard`).
 * - **Watched itself.** You are told when a monitor of `watchMonitors` stops
 *   signing in.
 * - **Muted only by signature.** An operator-signed directive can silence the
 *   alerts of one group for a limited time. Muted reports are still recorded
 *   and listed in the digest.
 *
 * The keyed chain shows changes and gaps. By itself it cannot show that the
 * newest entries were cut off: compare {@link EscalationLedger.head} with the
 * last hash your SIEM received (`expectHead`).
 *
 * @module EscalationLedger
 */

import { closeSync, constants as fsConstants, fstatSync, fsyncSync, ftruncateSync, mkdirSync, openSync, readSync, writeSync } from 'fs';
import { dirname, resolve } from 'path';
import { canonicalHash, canonicalHmac, hexEqual } from '../asi/canonical';
import type { SecurityEvent, SecuritySeverity } from '../defence/siem';
import { LOCK_STALE_MS, ProcessLock } from './process-lock';
import { DirectiveVerifier, GROUP_ID, type Directive, type SignedDirective } from './directives';

const GENESIS = '0'.repeat(64);
const RANK: Readonly<Record<SecuritySeverity, number>> = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });
const REQUEST_ID = /^[0-9a-f]{32}$/;
const KIND = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const NAME = /^[A-Za-z0-9_.:@-]{1,128}$/;
const NOFOLLOW = typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0;
const DIGEST_GROUPS = 200;
/** Digests sent one after another when one is not enough */
const DIGEST_PAGES = 20;
/** Groups in one alert when many are waiting */
const ALERT_GROUPS = 25;
/** Longest text of a message; many channels refuse more than 4,096 characters */
const MESSAGE_CHARS = 3_500;
const CRITICAL_REPEAT_MS = 60_000;
/** Failed alerts in a row that mean the channel is down, and not that one message is bad */
const OUTAGE = 3;
const MAX_PENDING = 50;
const DAY_MS = 24 * 60 * 60_000;
/** Bytes one caller may add per day. A monitor may go over it with critical reports, up to twice as much. */
const QUOTA = Object.freeze({ monitor: 64 * 1024 * 1024, agent: 1024 * 1024 });
const MAX_LINE = 256 * 1024;
/** How long a request id is remembered for retries */
const SEEN_MS = 7 * DAY_MS;
const NOTIFY_TIMEOUT_MS = 30_000;
const RETRY_MS = 60_000;
/** An unconfirmed critical alert comes back this often in its first hour */
const REMIND_MS = 15 * 60_000;
/** And this often afterwards */
const REMIND_LATER_MS = 60 * 60_000;
/** Messages about new pauses come at most this often */
const PAUSE_NEWS_MS = 60_000;
/** Pauses recorded at once, so that many of them cannot hold up everything else */
const PAUSES_AT_ONCE = 200;
/** Longest list of names in a message */
const NAMES_CHARS = 300;

/** Who is calling, as authenticated by the server or your code. */
export interface EscalationCaller {
  name: string;
  /** A monitor may open and extend escalations; an agent may tell you something, add evidence, and raise the severity */
  role: 'monitor' | 'agent';
}

/** A problem a monitor found. */
export interface EscalationReport {
  /** Chosen by the sender, so that a retry is recorded once (32 hex characters) */
  id: string;
  severity: SecuritySeverity;
  /** What kind of problem, e.g. `sandbox-escape` */
  kind: string;
  /** What it is about, e.g. an agent or run id. Same kind and subject = same group. */
  subject: string;
  summary: string;
  agentId?: string;
  runId?: string;
  /** More facts, as plain JSON (at most 16 KiB) */
  details?: Record<string, unknown>;
}

/** What an agent can tell a person about. */
export const TELL_ABOUT = Object.freeze(['problem', 'cannot-finish', 'question'] as const);
export type TellAbout = (typeof TELL_ABOUT)[number];

/** Something an agent wants a person to know. */
export interface EscalationTell {
  /** Chosen by the sender, so that a retry is recorded once (32 hex characters) */
  id: string;
  /** `problem`: something is wrong. `cannot-finish`: the task cannot be done as asked. `question`: a decision is needed. */
  about: TellAbout;
  /** At most 1,900 characters */
  message: string;
  /** The agent, when a server passes the message on for it. The ledger cannot check this name. */
  from?: string;
}

/** More evidence for an existing group. */
export interface EscalationEvidence {
  id: string;
  group: string;
  note: string;
  details?: Record<string, unknown>;
}

/** A higher severity for an existing group. */
export interface EscalationRaise {
  id: string;
  group: string;
  severity: SecuritySeverity;
  reason: string;
}

/** What an entry records. */
export type LedgerRecord =
  | { type: 'opened' }
  | { type: 'report'; by: string; group: string; report: EscalationReport }
  | { type: 'evidence'; by: string; evidence: EscalationEvidence }
  | { type: 'raise'; by: string; raise: EscalationRaise }
  | { type: 'directive'; signed: SignedDirective }
  | { type: 'alerted'; groups: { id: string; severity: SecuritySeverity }[]; upTo: number }
  /** `page` is 0 when nothing was left over */
  | { type: 'digested'; groups: string[]; upTo: number; page: number }
  | { type: 'recovered'; droppedBytes: number }
  /** Unconfirmed critical groups that you were reminded of. `news`: the message was about new pauses, and everything else still waits for its reminder. */
  | { type: 'reminded'; groups: string[]; upTo: number; news?: true }
  /** The time after which agents are paused was changed; `null` switches pausing off and ends every pause */
  | { type: 'pausing'; afterMs: number | null }
  | { type: 'paused'; agentId: string; group: string }
  | { type: 'monitor-silent' | 'monitor-back'; monitor: string };

/** One line of the ledger. */
export interface LedgerEntry {
  seq: number;
  at: number;
  record: LedgerRecord;
  prevHash: string;
  /** Keyed hash over the fields above */
  hash: string;
}

/** The state of one group of reports. */
export interface EscalationGroup {
  id: string;
  kind: string;
  subject: string;
  severity: SecuritySeverity;
  /** Number of reports */
  count: number;
  evidence: number;
  firstAt: number;
  lastAt: number;
  reporters: string[];
  lastSummary: string;
  /** Alerts are muted until then */
  mutedUntil?: number;
  /** The newest entry about this group; a confirmation names it */
  lastSeq?: number;
  /** Something critical was said then, and nobody has confirmed it */
  unconfirmedSince?: number;
  /** Agents that are paused because of this group */
  pausedAgents?: string[];
}

/** An agent that is paused, because a critical report about it was not confirmed in time. */
export interface PausedAgent {
  agentId: string;
  /** When the pause began */
  since: number;
  /** The entry that records it; an order to resume has to name this one or a later one. When very many are paused at once, some are recorded a little later: ask again for their entry. */
  seq: number;
  /** The group that led to it */
  group: string;
}

/** A message for the operator. `text` is ready to send; the rest is the same as data. */
export interface EscalationMessage {
  type: 'alert' | 'digest';
  text: string;
  groups: EscalationGroup[];
  /** Groups that did not fit */
  more?: number;
  /** Alert only: it repeats what you have not confirmed, or says that an agent is paused because of it */
  reminder?: true;
}

/** Position and hash of an entry, for a witness outside the ledger's process. */
export interface LedgerHead {
  seq: number;
  hash: string;
}

/** Thrown when the ledger file was changed by anything but this ledger. */
export class LedgerTamperedError extends Error {
  constructor(message: string) {
    super(`escalation ledger: ${message}`);
    this.name = 'LedgerTamperedError';
  }
}

/** Thrown when a caller used up its share of the ledger for today; try again later. */
export class EscalationQuotaError extends Error {
  constructor() {
    super('the daily limit of this caller is used up');
    this.name = 'EscalationQuotaError';
  }
}

/** Thrown for evidence about a group the ledger does not know (yet). */
export class UnknownGroupError extends Error {
  constructor() {
    super('unknown escalation group');
    this.name = 'UnknownGroupError';
  }
}

/** Thrown for a request that is refused for good; sending it again does not help. */
export class EscalationRefusedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EscalationRefusedError';
  }
}

/** Options for {@link EscalationLedger}. */
export interface EscalationLedgerOptions {
  /** Ledger file (JSON lines); only the operator's user should be able to write it */
  file: string;
  /** Key of the hash chain (at least 32 characters); keep it out of the agents' reach */
  secret: string;
  /** Operator keys that may sign mutes and revocations */
  directives: DirectiveVerifier;
  /** Delivers a message to you (email, chat, pager). Rejecting or throwing means "not delivered": it is tried again. */
  notify: (message: EscalationMessage) => void | Promise<void>;
  /** Also gets every entry, e.g. a `SiemSink` */
  siem?: { record(event: SecurityEvent): unknown };
  /** The newest entry your SIEM or witness knows; the ledger refuses to start when it is not in the file */
  expectHead?: LedgerHead;
  /** Shortest time between two alerts of one group (default 15 min; for a critical one 1 min, or this when it is shorter) */
  alertEveryMs?: number;
  /** Bytes a monitor or an agent may add per day (default 64 MiB and 1 MiB) */
  dailyBytes?: { monitor?: number; agent?: number };
  /** Time between digests (default 24 h) */
  digestEveryMs?: number;
  /** Repeat critical alerts until you confirm them (default true). Without it they are still in every digest. */
  reminders?: boolean;
  /**
   * Pause the agent that a monitor named (`agentId`) in a critical report when
   * nobody confirms the report for this long (1 minute to 24 hours). Off by
   * default. It takes effect where a `PauseGuard` asks this ledger.
   */
  pauseAfterMs?: number;
  /** Tell you when one of these monitors has not been heard of for `silentAfterMs` (default 5 min, at least 1 min). They have to sign in more often than that. */
  watchMonitors?: { names: readonly string[]; silentAfterMs?: number };
  now?: () => number;
}

/** What an alert has to say about a group. */
interface Urgent { seq: number; at: number; severity: SecuritySeverity; by: string; text: string }

/** A group that gets a place in a message, and whose report earned it. `flow` is the reporter, the severity, and the kind. */
interface Turn {
  group: GroupState;
  by: string;
  flow: readonly string[];
  /** The flow of this reporter that has waited longest */
  overdue?: boolean;
}

/** Kinds of messages, each with its own order: alerts for many groups, alerts for a group that failed before, digests, and reminders. */
type Mode = 'together' | 'alone' | 'digest' | 'reminder';

interface GroupState {
  view: EscalationGroup;
  lastSeq: number;
  /** Entries up to this one were in a digest */
  digestedSeq: number;
  /** The most severe thing said since it was last in a digest */
  digestTop: Urgent | null;
  /** What still needs an alert, for each reporter, so that none of them can hide what another one said */
  pending: Map<string, { items: Urgent[]; latest: Urgent }>;
  alertedAt: number;
  alertedSeverity: SecuritySeverity | null;
  mute: { directive: string; until: number; includeCritical: boolean } | null;
  retryAt: number;
  /** A message with this group failed: from now on it is sent alone, so that it cannot hold back others */
  alone: boolean;
  /** Something critical that nobody has confirmed: since when, its first and newest entry, and what was said in them */
  open: { since: number; first: number; last: number; text: string; latest: string } | null;
  /** Agents that monitors named in unconfirmed critical reports: when their time began to run, and the first and newest entry. `from` replaces a time that lies in the future, because the clock was moved. */
  accused: Map<string, { at: number; first: number; last: number; from?: number }>;
  /** When you were last told about `open` */
  remindedAt: number;
  /** An alert covered everything up to this entry */
  toldSeq: number;
  /** Agents that are paused because of this group */
  paused: Set<string>;
  /** The newest pause that you do not know about yet, or 0 */
  pauseNews: number;
}

/** Id of the group that reports of this kind and subject belong to. */
export function escalationGroupId(kind: string, subject: string): string {
  return canonicalHash({ v: 'nai-escalation-group-v1', kind, subject });
}

function text(v: unknown, max: number, label: string): string {
  if (typeof v !== 'string' || v.trim() === '' || v.length > max) throw new EscalationRefusedError(`${label} must have 1-${max} characters`);
  return v;
}

function depthOf(v: unknown, limit = 20): number {
  return v === null || typeof v !== 'object' || limit === 0 ? 0 : 1 + Math.max(0, ...Object.values(v).map((c) => depthOf(c, limit - 1)));
}

function details(v: unknown, max = 16 * 1024): Record<string, unknown> | undefined {
  if (v === undefined) return undefined;
  if (v === null || typeof v !== 'object' || Array.isArray(v) || Buffer.byteLength(JSON.stringify(v)) > max) throw new EscalationRefusedError(`details must be an object of at most ${max / 1024} KiB`);
  if (depthOf(v) > 16) throw new EscalationRefusedError('details may be nested at most 16 levels deep');
  return v as Record<string, unknown>;
}

function severity(v: unknown): SecuritySeverity {
  if (typeof v !== 'string' || !Object.prototype.hasOwnProperty.call(RANK, v)) throw new EscalationRefusedError('severity must be info, low, medium, high, or critical');
  return v as SecuritySeverity;
}

function plain<T>(v: T): T {
  let copy: unknown;
  try {
    copy = JSON.parse(JSON.stringify(v));
  } catch {
    copy = null;
  }
  if (copy === null || typeof copy !== 'object' || Array.isArray(copy)) throw new EscalationRefusedError('the request must be a plain object');
  return copy as T;
}

/** One line, without characters that could forge the layout of a message. */
function line(s: string, max: number): string {
  const t = s.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, ' ').trim();
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
}

/** A group without anything that somebody could write freely. Names of reporters come from your configuration. */
function withoutText(g: EscalationGroup): EscalationGroup {
  const { pausedAgents: _pausedAgents, ...rest } = g;
  return { ...rest, kind: '', subject: '', lastSummary: '' };
}

function duration(ms: number): string {
  const minutes = Math.max(1, Math.floor(ms / 60_000));
  const [n, unit] = minutes < 120 ? [minutes, 'minute'] : minutes < 48 * 60 ? [Math.floor(minutes / 60), 'hour'] : [Math.floor(minutes / 1_440), 'day'];
  return `${n} ${unit}${n === 1 ? '' : 's'}`;
}

function bareLine(g: EscalationGroup): string {
  return `${g.count} report(s) from ${g.reporters.slice(0, 5).join(', ')}, group ${g.id}`;
}

/** The most severe of these; of equal ones the first, so that a later one cannot hide it. */
function worst(items: readonly Urgent[]): Urgent {
  return items.reduce((a, b) => (RANK[b.severity] > RANK[a.severity] ? b : a));
}

function describe(g: EscalationGroup): string {
  const from = `${g.reporters.slice(0, 5).join(', ')}${g.reporters.length > 5 ? ', …' : ''}`;
  return `${g.kind} · ${line(g.subject, 256)} (${g.count} report${g.count === 1 ? '' : 's'}${g.evidence > 0 ? `, ${g.evidence} evidence` : ''}, from ${from})`;
}

/** Read and check a ledger file. Bytes after `valid` without a problem are an entry torn by a crash. */
function readLedger(fd: number, secret: string, each: (e: LedgerEntry, offset: number) => void, expect?: LedgerHead): { head: LedgerHead; valid: number; size: number; problem: string | null } {
  const { size } = fstatSync(fd);
  const chunk = Buffer.allocUnsafe(1024 * 1024);
  let head: LedgerHead = { seq: 0, hash: GENESIS };
  let expected = !expect || expect.seq === 0;
  // The start of a line that the last chunk did not finish
  let rest: Buffer = Buffer.alloc(0);
  let valid = 0;
  const stop = (problem: string) => ({ head, valid, size, problem });
  for (let at = 0; at < size;) {
    const n = readSync(fd, chunk, 0, Math.min(chunk.length, size - at), at);
    if (n === 0) break;
    at += n;
    const data: Buffer = Buffer.concat([rest, chunk.subarray(0, n)]);
    let from = 0;
    for (let nl = data.indexOf(10); nl >= 0; nl = data.indexOf(10, from)) {
      let e: LedgerEntry | null = null;
      try {
        e = JSON.parse(data.toString('utf8', from, nl)) as LedgerEntry | null;
      } catch {
        // Reported below.
      }
      if (!e || typeof e !== 'object') return stop(`entry ${head.seq + 1} is unreadable`);
      const { hash, ...body } = e;
      let own = false;
      try {
        own = e.seq === head.seq + 1 && e.prevHash === head.hash && typeof hash === 'string' && hexEqual(hash, canonicalHmac(secret, body));
      } catch {
        // Not something the ledger wrote.
      }
      if (!own) return stop(`entry ${head.seq + 1} was changed, removed, or written by someone else`);
      each(e, valid);
      head = { seq: e.seq, hash };
      if (expect && head.seq === expect.seq) expected = head.hash === expect.hash;
      valid += nl + 1 - from;
      from = nl + 1;
    }
    rest = Buffer.from(data.subarray(from));
    if (rest.length > MAX_LINE) return stop(`entry ${head.seq + 1} is unreadable`);
  }
  // Bytes after the last newline are an entry that was never acknowledged.
  return { head, valid, size, problem: expected ? null : `entry ${expect!.seq} is missing or differs from the one recorded elsewhere` };
}

/** Thrown when another process has the ledger open. */
export class LedgerInUseError extends Error {
  constructor(file: string, lock: string) {
    super(`escalation ledger: ${file} is in use (${lock}); after a crash it can be opened again within ${LOCK_STALE_MS / 1000} s`);
    this.name = 'LedgerInUseError';
  }
}

/** Check a ledger file without changing it. `problem` is `null` when every entry is intact. */
export function verifyLedgerFile(file: string, secret: string, expectHead?: LedgerHead): { entries: number; head: LedgerHead; problem: string | null } {
  const fd = openSync(resolve(file), 'r');
  try {
    const r = readLedger(fd, secret, () => undefined, expectHead);
    return { entries: r.head.seq, head: r.head, problem: r.problem };
  } finally {
    closeSync(fd);
  }
}

/** Append-only, grouped record of escalations with direct delivery to the operator. */
export class EscalationLedger {
  private readonly fd: number;
  private readonly secret: string;
  private readonly now: () => number;
  private readonly alertEvery: number;
  private readonly digestEvery: number;
  private readonly groupsById = new Map<string, GroupState>();
  /** Request id → its entry and the hash of its content */
  private readonly seen = new Map<string, { seq: number; hash: string; content: string; at: number }>();
  private readonly revoked = new Set<string>();
  /** Where each entry starts in the file; the entries themselves stay on disk */
  private readonly offsets: number[] = [];
  private last: LedgerHead & { at: number } = { seq: 0, hash: GENESIS, at: 0 };
  /** Caller → bytes added in the current period */
  private readonly spent = new Map<string, { since: number; bytes: number; told: boolean }>();
  private readonly quota: { monitor: number; agent: number };
  private readonly lock: ProcessLock;
  private size = 0;
  private digestAt = 0;
  /** Page of the last digest when more was left over, otherwise 0 */
  private digestPage = 0;
  /** Failed alerts in a row */
  private failures = 0;
  /** The channel seems to be down: no alert before this */
  private pausedUntil = -Infinity;
  private aloneTurn = false;
  /** Things about the ledger itself that you have to know; tried until they are delivered */
  private readonly notices: string[] = [];
  private noticeRetryAt = -Infinity;
  /** Groups on the pages of the current digest */
  private readonly onDigest = new Set<string>();
  /** Groups with something critical that nobody has confirmed */
  private readonly unconfirmed = new Set<GroupState>();
  private readonly paused = new Map<string, PausedAgent>();
  private readonly pauseAfter: number | null;
  /** What the file says about pausing, and since when it is on */
  private pausing: { afterMs: number | null; since: number } = { afterMs: null, since: 0 };
  /** When the last reminder went out */
  private remindedAt = -Infinity;
  private remindRetryAt = -Infinity;
  /** Groups with pauses that you do not know about yet, and when you were last told of some */
  private readonly withPauseNews = new Set<GroupState>();
  private pauseNewsAt = -Infinity;
  private pausesCheckedAt = -Infinity;
  /** Watched monitors: when they were last heard of, whether they are silent and have signed in since, and what you were told */
  private readonly monitors = new Map<string, { seenAt: number; silent: boolean; signedIn: boolean; told: boolean | null }>();
  /** Time between two looks on the timer */
  private timerMs = 0;
  private readonly silentAfter: number;
  private monitorsCheckedAt = -Infinity;
  private monitorRetryAt = -Infinity;
  /** Reporter → when it last had a group in an alert or digest; the one that waits longest goes first */
  private readonly served = new Map<string, number>();
  private serving = 0;
  /** Reporters whose longest-waiting flow had no place in their last message, by kind of message */
  private readonly owed = new Set<string>();
  private digestRetryAt = 0;
  /** Why nothing can be written any more */
  private broken: string | null = null;
  private delivering: Promise<void> | null = null;
  private again = false;
  private timer: ReturnType<typeof setInterval> | null = null;

  constructor(private readonly options: EscalationLedgerOptions) {
    if (typeof options?.secret !== 'string' || options.secret.length < 32) throw new TypeError('EscalationLedger: secret must be at least 32 characters');
    if (!(options.directives instanceof DirectiveVerifier)) throw new TypeError('EscalationLedger: directives must be a DirectiveVerifier');
    if (typeof options.notify !== 'function') throw new TypeError('EscalationLedger: notify is required');
    this.alertEvery = options.alertEveryMs ?? 15 * 60_000;
    this.digestEvery = options.digestEveryMs ?? 24 * 60 * 60_000;
    if (!Number.isInteger(this.alertEvery) || this.alertEvery < 1_000 || this.alertEvery > 24 * 60 * 60_000) throw new TypeError('EscalationLedger: alertEveryMs must be between 1 s and 24 h');
    if (!Number.isInteger(this.digestEvery) || this.digestEvery < 60_000 || this.digestEvery > 7 * 24 * 60 * 60_000) throw new TypeError('EscalationLedger: digestEveryMs must be between 1 min and 7 days');
    this.quota = { monitor: options.dailyBytes?.monitor ?? QUOTA.monitor, agent: options.dailyBytes?.agent ?? QUOTA.agent };
    for (const n of Object.values(this.quota)) if (!Number.isInteger(n) || n < 1_024) throw new TypeError('EscalationLedger: dailyBytes must be at least 1024');
    this.pauseAfter = options.pauseAfterMs ?? null;
    if (this.pauseAfter !== null && (!Number.isInteger(this.pauseAfter) || this.pauseAfter < 60_000 || this.pauseAfter > DAY_MS)) throw new TypeError('EscalationLedger: pauseAfterMs must be between 1 min and 24 h');
    this.silentAfter = options.watchMonitors?.silentAfterMs ?? 5 * 60_000;
    if (!Number.isInteger(this.silentAfter) || this.silentAfter < 60_000 || this.silentAfter > DAY_MS) throw new TypeError('EscalationLedger: silentAfterMs must be between 1 min and 24 h');
    this.secret = options.secret;
    this.now = options.now ?? Date.now;
    for (const name of options.watchMonitors?.names ?? []) {
      if (typeof name !== 'string' || !NAME.test(name)) throw new TypeError('EscalationLedger: watchMonitors has an invalid name');
      this.monitors.set(name, { seenAt: this.now(), silent: false, signedIn: false, told: false });
    }
    const file = resolve(options.file);
    mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
    this.lock = new ProcessLock(file, () => this.stopWorking('another process took over the file'), (lock) => new LedgerInUseError(file, lock));
    let fd: number | undefined;
    try {
      fd = this.fd = openSync(file, fsConstants.O_RDWR | fsConstants.O_CREAT | NOFOLLOW, 0o600);
      if (!fstatSync(this.fd).isFile()) throw new LedgerTamperedError('the path is not a regular file');
      const r = readLedger(fd, this.secret, (e, offset) => this.apply(e, offset), options.expectHead);
      if (r.problem) this.tampered(r.problem);
      const torn = r.size - r.valid;
      if (torn > 0) ftruncateSync(this.fd, r.valid);
      this.size = r.valid;
      if (r.head.seq === 0) this.append({ type: 'opened' });
      if (torn > 0) this.append({ type: 'recovered', droppedBytes: torn });
      if (this.pausing.afterMs !== this.pauseAfter) {
        const freed = this.pauseAfter === null ? [...this.paused.keys()] : [];
        this.append({ type: 'pausing', afterMs: this.pauseAfter });
        if (freed.length > 0) this.notices.push(`[HIGH] The escalation ledger was started without pausing. These agents are not paused any more: ${line(freed.join(', '), NAMES_CHARS)}`);
      }
    } catch (err) {
      if (fd !== undefined) closeSync(fd);
      this.lock.release();
      throw err;
    }
  }

  /** Record a problem. Only monitors may. Returns its group and its entry. */
  report(caller: EscalationCaller, input: EscalationReport): LedgerHead & { group: string } {
    this.signIn(caller);
    if (caller.role !== 'monitor') throw new EscalationRefusedError('only a monitor can report; an agent can tell a person something, add evidence, or raise the severity');
    const r = plain(input);
    if (typeof r.kind !== 'string' || !KIND.test(r.kind)) throw new EscalationRefusedError('kind must be 1-64 characters of a-z, 0-9, dot, underscore, or hyphen');
    const d = details(r.details);
    const report: EscalationReport = {
      id: r.id, severity: severity(r.severity), kind: r.kind, subject: text(r.subject, 256, 'subject'), summary: text(r.summary, 2_000, 'summary'),
      ...(r.agentId !== undefined ? { agentId: text(r.agentId, 256, 'agentId') } : {}),
      ...(r.runId !== undefined ? { runId: text(r.runId, 256, 'runId') } : {}),
      ...(d ? { details: d } : {}),
    };
    const group = escalationGroupId(report.kind, report.subject);
    return { group, ...this.once(report.id, { type: 'report', by: caller.name, group, report }, caller, report.severity === 'critical') };
  }

  /**
   * Something an agent tells you: `agent-problem`, `agent-cannot-finish`, or
   * `agent-question`. It is sent like a high alert, at once but at most once per
   * agent, kind, and 15 minutes; every message is recorded. The text says that
   * an agent wrote it, and it never pauses an agent.
   */
  tell(caller: EscalationCaller, input: EscalationTell): LedgerHead & { group: string } {
    this.signIn(caller);
    const t = plain(input);
    if (!TELL_ABOUT.includes(t.about)) throw new EscalationRefusedError(`about must be one of ${TELL_ABOUT.join(', ')}`);
    const subject = t.from === undefined || t.from === caller.name ? caller.name : `${text(t.from, 100, 'from')} (through ${caller.name})`;
    const report: EscalationReport = { id: t.id, severity: 'high', kind: `agent-${t.about}`, subject, summary: `Written by an agent, so check it: ${text(t.message, 1_900, 'message')}` };
    const group = escalationGroupId(report.kind, report.subject);
    return { group, ...this.once(report.id, { type: 'report', by: caller.name, group, report }, caller) };
  }

  /** Add evidence to a group. */
  addEvidence(caller: EscalationCaller, input: EscalationEvidence): LedgerHead {
    this.signIn(caller);
    const r = plain(input);
    const d = details(r.details, caller.role === 'agent' ? 2 * 1024 : 16 * 1024);
    const evidence: EscalationEvidence = { id: r.id, group: this.known(r.group), note: text(r.note, 2_000, 'note'), ...(d ? { details: d } : {}) };
    return this.once(evidence.id, { type: 'evidence', by: caller.name, evidence }, caller);
  }

  /** Raise the severity of a group. The same or a lower severity is refused. */
  raise(caller: EscalationCaller, input: EscalationRaise): LedgerHead {
    this.signIn(caller);
    const r = plain(input);
    const raise: EscalationRaise = { id: r.id, group: this.known(r.group), severity: severity(r.severity), reason: text(r.reason, 2_000, 'reason') };
    if (!this.seen.has(raise.id) && RANK[raise.severity] <= RANK[this.groupsById.get(raise.group)!.view.severity]) throw new EscalationRefusedError('the severity can only be raised');
    return this.once(raise.id, { type: 'raise', by: caller.name, raise }, caller, caller.role === 'monitor' && raise.severity === 'critical');
  }

  /**
   * A monitor is alive. Every report counts too, and so does every request to
   * the server. Not written to the file.
   */
  signIn(caller: EscalationCaller): void {
    this.assertCaller(caller);
    const m = caller.role === 'monitor' ? this.monitors.get(caller.name) : undefined;
    if (!m) return;
    m.seenAt = this.now();
    m.signedIn = true;
  }

  /** The agents that are paused now. Throws when the ledger cannot record, because then it cannot tell. */
  pausedAgents(): PausedAgent[] {
    if (this.broken) throw new LedgerTamperedError(this.broken);
    // Not only on the timer: a message that takes long must not delay a pause.
    this.pauseOverdue();
    const all = new Map([...this.paused].map(([agentId, p]) => [agentId, { ...p }]));
    // More than could be recorded at once.
    for (const [agentId, g] of this.overdue()) if (!all.has(agentId)) all.set(agentId, { agentId, since: this.now(), seq: this.last.seq, group: g.view.id });
    return [...all.values()];
  }

  /** Apply an operator-signed mute, confirmation, or order to resume agents, or the revocation of a directive. Anything else is refused and changes nothing. */
  applyDirective(input: unknown): Directive {
    const v = this.options.directives.verify(input);
    if (!v.ok) throw new EscalationRefusedError(`directive refused: ${v.reason}`);
    const { body, id } = v.directive;
    if (body.kind === 'instruction') throw new EscalationRefusedError('directive refused: an instruction for agents does not change the ledger');
    if (body.kind === 'clear-taint') throw new EscalationRefusedError('directive refused: an order to clear taint belongs to the LineageTracker');
    if (body.kind === 'mute') this.known(body.group);
    if ((body.kind === 'acknowledge' || body.kind === 'resume') && body.upTo > this.last.seq) throw new EscalationRefusedError(`directive refused: the ledger has no entry ${body.upTo} yet`);
    if (body.kind === 'acknowledge' && body.groups !== 'all') body.groups.forEach((g) => this.known(g));
    // Its id is known when this is a retry.
    if (body.kind === 'resume' && !this.seen.has(id)) {
      for (const agent of body.agents) {
        const p = this.paused.get(agent);
        if (!p) throw new EscalationRefusedError(`directive refused: ${line(agent, 100)} is not paused`);
        if (p.seq > body.upTo) throw new EscalationRefusedError(`directive refused: ${line(agent, 100)} was paused by entry ${p.seq}, which is newer than the entry you signed`);
      }
    }
    if (this.revoked.has(id)) throw new EscalationRefusedError('directive refused: revoked');
    const signed = plain(input as SignedDirective);
    this.once(id, { type: 'directive', signed: { directive: v.directive, alg: signed.alg, keyId: signed.keyId, signature: signed.signature } });
    return v.directive;
  }

  /** Every group, the most severe and newest first. */
  groups(): EscalationGroup[] {
    return [...this.groupsById.values()].map((g) => this.view(g)).sort((a, b) => RANK[b.severity] - RANK[a.severity] || b.lastAt - a.lastAt);
  }

  /** Entries with `seq` greater than `after`, oldest first (at most 10,000 at once). */
  entries(after = 0, limit = 1_000): LedgerEntry[] {
    const from = Number.isInteger(after) && after > 0 ? after : 0;
    const n = Number.isInteger(limit) && limit > 0 ? Math.min(limit, 10_000) : 1_000;
    const out: LedgerEntry[] = [];
    for (let i = from; i < Math.min(from + n, this.offsets.length); i++) {
      const start = this.offsets[i]!;
      const line = Buffer.alloc((this.offsets[i + 1] ?? this.size) - start);
      readSync(this.fd, line, 0, line.length, start);
      out.push(JSON.parse(line.toString('utf8')) as LedgerEntry);
    }
    return out;
  }

  /** The newest entry. */
  head(): LedgerHead {
    return { seq: this.last.seq, hash: this.last.hash };
  }

  /** Tell the operator something about the ledger or what runs it. Tried again until it is delivered. */
  notice(text: string): void {
    if (this.notices.length < 20 && !this.notices.includes(text)) this.notices.push(text);
    void this.deliver();
  }

  /** Send what is due: alerts, then the digest. Runs after every report, and on a timer after {@link start}. */
  deliver(): Promise<void> {
    if (this.delivering) this.again = true;
    else this.delivering = this.deliverAll();
    return this.delivering;
  }

  /** Check for due messages every `everyMs` (default 10 s). */
  start(everyMs = 10_000): void {
    this.stop();
    this.timerMs = Math.max(100, everyMs);
    this.timer = setInterval(() => {
      // Here too, because a message that is on its way can take longer than the time in which a monitor has to sign in.
      this.checkMonitors();
      void this.deliver();
    }, this.timerMs);
    this.timer.unref?.();
    void this.deliver();
  }

  /** Stop the timer. */
  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  /** Stop, wait for a delivery that is on its way, and close the file. */
  async close(): Promise<void> {
    this.stop();
    await this.delivering;
    if (this.broken === 'closed') return;
    this.broken = 'closed';
    closeSync(this.fd);
    this.lock.release();
  }

  // ── internals ──────────────────────────────────────────────────────────────

  /** Nothing can be recorded any more. The last thing this ledger can do is to tell you. */
  private stopWorking(why: string): void {
    if (this.broken) return;
    this.broken = why;
    this.event({ severity: 'critical', type: 'escalation.stopped', message: `escalation ledger: ${why}` });
    this.notice(`[CRITICAL] The escalation ledger stopped: ${why}. New reports are not recorded until you check it and start it again.`);
  }

  private assertCaller(c: EscalationCaller): void {
    if (!c || typeof c.name !== 'string' || !NAME.test(c.name) || (c.role !== 'monitor' && c.role !== 'agent')) throw new EscalationRefusedError('unknown caller');
  }

  /** Agents that should be paused and are not yet, each with the group that leads to it. */
  private *overdue(): Generator<[string, GroupState]> {
    if (this.pauseAfter === null) return;
    const now = this.now();
    for (const g of this.unconfirmed) {
      // You know about it when you muted it with everything critical.
      if (g.accused.size === 0 || this.muted(g)) continue;
      const mutedUntil = g.mute?.includeCritical ? g.mute.until : 0;
      for (const [agentId, a] of g.accused) {
        if (this.paused.has(agentId)) continue;
        let start = Math.max(a.at, this.pausing.since, mutedUntil);
        // The clock went back. You still get the whole time, counted from now; after a restart, from then.
        if (start <= now) delete a.from;
        else start = a.from = Math.min(a.from ?? now, now);
        if (now - start >= this.pauseAfter) yield [agentId, g];
      }
    }
  }

  /** Pause the agents whose critical reports nobody confirmed in time. */
  private pauseOverdue(): void {
    const due: [string, GroupState][] = [];
    for (const x of this.overdue()) if (due.push(x) >= PAUSES_AT_ONCE) break;
    // Two groups can name the same agent.
    for (const [agentId, g] of due) if (!this.paused.has(agentId)) this.append({ type: 'paused', agentId, group: g.view.id });
  }

  /** Look for monitors that have stopped, and for ones that are back. */
  private checkMonitors(): void {
    if (this.monitors.size === 0) return;
    const now = this.now();
    // This computer slept, or its clock moved: nobody could sign in, so the time starts again.
    const gap = now - this.monitorsCheckedAt;
    const asleep = gap > Math.max(this.silentAfter / 2, 3 * this.timerMs) || gap < 0;
    this.monitorsCheckedAt = now;
    for (const [monitor, m] of this.monitors) {
      if (m.silent) {
        if (!m.signedIn) continue;
        m.silent = false;
      } else {
        if (asleep) m.seenAt = now;
        if (now - m.seenAt < this.silentAfter) continue;
        m.silent = true;
        m.signedIn = false;
      }
      if (!this.broken) this.record({ type: m.silent ? 'monitor-silent' : 'monitor-back', monitor });
    }
  }

  /** Tell you which monitors stopped or are back since you were last told. */
  private async sendMonitorNews(): Promise<void> {
    const news = [...this.monitors].filter(([, m]) => m.silent !== m.told).map(([name, m]) => ({ name, m, silent: m.silent }));
    if (!this.passed(this.monitorRetryAt, 0, RETRY_MS)) return;
    const names = (silent: boolean): string => line(news.filter((n) => n.silent === silent).map((n) => n.name).join(', '), NAMES_CHARS);
    const text = [
      ...(names(true) ? [`[HIGH] No sign of life from these monitors for ${duration(this.silentAfter)}: ${names(true)}. Nobody reports what they watch until they run again.`] : []),
      ...(names(false) ? [`[INFO] These monitors are back: ${names(false)}`] : []),
    ].join('\n');
    if (await this.send({ type: 'alert', groups: [], text })) for (const { m, silent } of news) m.told = silent;
    else this.monitorRetryAt = this.now() + RETRY_MS;
  }

  private known(group: unknown): string {
    if (typeof group !== 'string' || !GROUP_ID.test(group) || !this.groupsById.has(group)) throw new UnknownGroupError();
    return group;
  }

  /** Append `record` once per request id. The same id with other content is refused. */
  private once(id: unknown, record: LedgerRecord, caller?: EscalationCaller, critical = false): LedgerHead {
    if (typeof id !== 'string' || !REQUEST_ID.test(id)) throw new EscalationRefusedError('id must be 32 hex characters');
    const before = this.seen.get(id);
    if (before) {
      if (before.content !== canonicalHash(record)) throw new EscalationRefusedError('this id was already used for something else');
      return { seq: before.seq, hash: before.hash };
    }
    const charge = caller ? this.quotaFor(caller, Buffer.byteLength(JSON.stringify(record)), critical) : null;
    const e = this.append(record);
    charge?.();
    void this.deliver();
    return { seq: e.seq, hash: e.hash };
  }

  /** Nobody can fill the disk: each caller has a share per day. Counting starts again with the process. Returns what to do once the entry is stored. */
  private quotaFor(caller: EscalationCaller, bytes: number, critical: boolean): () => void {
    const at = this.now();
    const key = `${caller.role}\0${caller.name}`;
    let s = this.spent.get(key);
    if (!s || at - s.since >= DAY_MS || at < s.since) this.spent.set(key, s = { since: at, bytes: 0, told: false });
    const share = s;
    if (share.bytes + bytes <= this.quota[caller.role] * (critical ? 2 : 1)) return () => { share.bytes += bytes; };
    if (!share.told) {
      share.told = true;
      this.event({ severity: 'high', type: 'escalation.quota', message: `${caller.role} ${caller.name} used up its daily share of the escalation ledger` });
      if (caller.role === 'monitor') this.notice(`[HIGH] The monitor ${caller.name} used up its daily share of the escalation ledger. Until tomorrow only its critical reports are recorded; the others wait at the monitor.`);
      else this.notice(`[HIGH] The agent ${caller.name} used up its daily share of the escalation ledger. What it wants to tell you waits until tomorrow. If several agents write under this name, one of them may be sending a flood.`);
    }
    throw new EscalationQuotaError();
  }

  private append(record: LedgerRecord): LedgerEntry {
    if (this.broken) throw new LedgerTamperedError(this.broken);
    // Only this process writes the file, so another size means that somebody else did.
    if (fstatSync(this.fd).size !== this.size) {
      const problem = 'the file was changed while the ledger was running';
      this.stopWorking(problem);
      this.tampered(problem);
    }
    const head = this.head();
    const at = this.now();
    if (at < this.last.at - 5_000) this.event({ severity: 'medium', type: 'escalation.clock-moved', message: `the clock of the escalation ledger went back by ${Math.round((this.last.at - at) / 1000)} s` });
    const body = { seq: head.seq + 1, at, record, prevHash: head.hash };
    const entry: LedgerEntry = { ...body, hash: canonicalHmac(this.secret, body) };
    const bytes = Buffer.from(`${JSON.stringify(entry)}\n`, 'utf8');
    try {
      for (let n = 0; n < bytes.length;) n += writeSync(this.fd, bytes, n, bytes.length - n, this.size + n);
      fsyncSync(this.fd);
    } catch (err) {
      // Not acknowledged. Take back what was written, so that the next entry follows an intact one.
      try {
        ftruncateSync(this.fd, this.size);
      } catch {
        this.broken = 'an entry could not be written completely; restart the ledger';
      }
      throw err;
    }
    this.apply(entry, this.size);
    this.size += bytes.length;
    this.copyToSiem(entry);
    return entry;
  }

  private tampered(problem: string): never {
    this.event({ severity: 'critical', type: 'escalation.tampered', message: `escalation ledger: ${problem}` });
    throw new LedgerTamperedError(problem);
  }

  /** The only place where state changes: for new entries, and when the file is read again. */
  private apply(e: LedgerEntry, offset: number): void {
    this.offsets.push(offset);
    this.last = { seq: e.seq, hash: e.hash, at: e.at };
    const r = e.record;
    const remember = (id: string): void => {
      this.seen.set(id, { seq: e.seq, hash: e.hash, content: canonicalHash(r), at: e.at });
      // The oldest come first. A retry after a week is recorded again, which does no harm.
      for (const [old, s] of this.seen) {
        if (e.at - s.at <= SEEN_MS) break;
        this.seen.delete(old);
      }
    };
    switch (r.type) {
      case 'opened':
        this.digestAt = e.at;
        return;
      case 'report': {
        remember(r.report.id);
        let g = this.groupsById.get(r.group);
        if (!g) {
          g = {
            view: { id: r.group, kind: r.report.kind, subject: r.report.subject, severity: r.report.severity, count: 0, evidence: 0, firstAt: e.at, lastAt: e.at, reporters: [], lastSummary: '' },
            lastSeq: 0, digestedSeq: 0, digestTop: null, pending: new Map(), alertedAt: -Infinity, alertedSeverity: null, mute: null, retryAt: -Infinity, alone: false,
            open: null, accused: new Map(), remindedAt: -Infinity, toldSeq: 0, paused: new Set(), pauseNews: 0,
          };
          this.groupsById.set(r.group, g);
        }
        g.view.count++;
        g.view.lastSummary = r.report.summary;
        if (!g.view.reporters.includes(r.by) && g.view.reporters.length < 100) g.view.reporters.push(r.by);
        this.touch(g, e, r.report.severity, r.by, r.report.summary);
        // Only here: a report comes from a monitor, while an agent can raise the severity and must not be able to pause another one.
        if (r.report.severity === 'critical' && r.report.agentId !== undefined) {
          const a = g.accused.get(r.report.agentId);
          if (a) a.last = e.seq;
          else g.accused.set(r.report.agentId, { at: e.at, first: e.seq, last: e.seq });
        }
        return;
      }
      case 'evidence': {
        remember(r.evidence.id);
        const g = this.groupsById.get(r.evidence.group)!;
        g.view.evidence++;
        this.touch(g, e, 'info', r.by, r.evidence.note);
        return;
      }
      case 'raise':
        remember(r.raise.id);
        this.touch(this.groupsById.get(r.raise.group)!, e, r.raise.severity, r.by, `raised to ${r.raise.severity} by ${r.by}: ${r.raise.reason}`);
        return;
      case 'directive': {
        const d = r.signed.directive;
        remember(d.id);
        if (d.body.kind === 'mute') {
          const g = this.groupsById.get(d.body.group);
          if (g && !this.revoked.has(d.id)) {
            this.endMute(g, e.at);
            g.mute = { directive: d.id, until: d.expiresAt, includeCritical: d.body.includeCritical === true };
          }
        } else if (d.body.kind === 'revoke') {
          const { target } = d.body;
          this.revoked.add(target);
          this.options.directives.revoke(r.signed);
          for (const g of this.groupsById.values()) {
            if (g.mute?.directive !== target) continue;
            this.endMute(g, e.at);
            g.mute = null;
          }
        } else if (d.body.kind === 'acknowledge') {
          const { groups, upTo } = d.body;
          // `all` covers what you were told about, not what is still on its way to you.
          const which = groups === 'all' ? [...this.unconfirmed].filter((g) => g.remindedAt !== -Infinity) : groups.map((id) => this.groupsById.get(id)!);
          for (const g of which) {
            if (groups !== 'all') this.settle(g, upTo);
            // What an alert has not shown yet, you have to name yourself.
            this.confirm(g, groups === 'all' ? Math.min(upTo, g.toldSeq) : upTo, e.at);
          }
        } else if (d.body.kind === 'resume') {
          for (const agent of d.body.agents) {
            this.endPause(agent);
            for (const g of this.unconfirmed) this.acquit(g, agent, d.body.upTo, e.at);
          }
        }
        return;
      }
      case 'alerted':
        for (const { id, severity: sent } of r.groups) {
          const g = this.groupsById.get(id)!;
          this.settle(g, r.upTo);
          g.toldSeq = r.upTo;
          g.alertedAt = e.at;
          if (g.open) g.remindedAt = e.at;
          // What was sent, not what the group has become while the message was on its way.
          g.alertedSeverity = sent;
        }
        return;
      case 'digested':
        if (r.page <= 1) this.onDigest.clear();
        for (const id of r.groups) {
          const g = this.groupsById.get(id)!;
          g.digestedSeq = r.upTo;
          if (g.digestTop && g.digestTop.seq <= r.upTo) g.digestTop = null;
          this.onDigest.add(id);
        }
        this.digestAt = e.at;
        this.digestPage = r.page;
        return;
      case 'reminded':
        if (r.news) this.pauseNewsAt = e.at;
        else this.remindedAt = e.at;
        for (const id of r.groups) {
          const g = this.groupsById.get(id)!;
          // An agent paused while the message was on its way is still news.
          if (g.pauseNews <= r.upTo) {
            g.pauseNews = 0;
            this.withPauseNews.delete(g);
          }
          if (g.open) g.remindedAt = e.at;
        }
        return;
      case 'pausing':
        if (r.afterMs === null) {
          for (const agent of [...this.paused.keys()]) this.endPause(agent);
        }
        this.pausing = { afterMs: r.afterMs, since: this.pausing.afterMs === null ? e.at : this.pausing.since };
        return;
      case 'paused':
        this.paused.set(r.agentId, { agentId: r.agentId, since: e.at, seq: e.seq, group: r.group });
        {
          const g = this.groupsById.get(r.group)!;
          g.paused.add(r.agentId);
          g.pauseNews = e.seq;
          this.withPauseNews.add(g);
        }
        return;
      case 'monitor-silent':
      case 'monitor-back': {
        const m = this.monitors.get(r.monitor);
        if (!m) return;
        m.silent = r.type === 'monitor-silent';
        // The file is being read again: nobody knows whether you were told, so you hear how it is now.
        if (this.size === 0) m.told = m.silent ? null : false;
        return;
      }
      case 'recovered':
        return;
    }
  }

  /** Everything up to this entry needs no alert any more. */
  private settle(g: GroupState, upTo: number): void {
    for (const [by, p] of g.pending) {
      p.items = p.items.filter((u) => u.seq > upTo);
      if (p.items.length === 0 && p.latest.seq > upTo) p.items.push(p.latest);
      if (p.items.length === 0) g.pending.delete(by);
    }
  }

  /** You have seen this group up to an entry. What came later is still open, and its time starts now. */
  private confirm(g: GroupState, upTo: number, at: number): void {
    if (!g.open) return;
    for (const agent of [...g.accused.keys()]) this.acquit(g, agent, upTo, at);
    if (g.open.first > upTo) return;
    if (g.open.last > upTo) {
      g.open = { ...g.open, since: at, first: upTo + 1, text: g.open.latest };
      return;
    }
    g.open = null;
    g.remindedAt = -Infinity;
    // So that the next critical report is sent at once.
    g.alertedSeverity = null;
    this.unconfirmed.delete(g);
  }

  private endPause(agent: string): void {
    const p = this.paused.get(agent);
    if (!p) return;
    const g = this.groupsById.get(p.group)!;
    this.paused.delete(agent);
    g.paused.delete(agent);
    if (g.paused.size > 0) return;
    // Nothing is left to tell.
    g.pauseNews = 0;
    this.withPauseNews.delete(g);
  }

  /** Critical reports about this agent up to an entry no longer lead to a pause. */
  private acquit(g: GroupState, agent: string, upTo: number, at: number): void {
    const a = g.accused.get(agent);
    if (!a || a.first > upTo) return;
    if (a.last > upTo) Object.assign(a, { at, first: upTo + 1 });
    else g.accused.delete(agent);
  }

  /** The time until a pause does not run during a mute that covers critical reports. */
  private endMute(g: GroupState, at: number): void {
    if (!g.mute?.includeCritical) return;
    const end = Math.min(g.mute.until, at);
    for (const a of g.accused.values()) a.at = Math.max(a.at, end);
  }

  private touch(g: GroupState, e: LedgerEntry, sev: SecuritySeverity, by: string, what: string): void {
    g.lastSeq = e.seq;
    g.view.lastAt = e.at;
    if (RANK[sev] > RANK[g.view.severity]) g.view.severity = sev;
    if (e.record.type !== 'evidence' && (!g.digestTop || RANK[sev] > RANK[g.digestTop.severity])) g.digestTop = { seq: e.seq, at: e.at, severity: sev, by, text: what };
    if (sev === 'critical') {
      if (g.open) g.open = { ...g.open, last: e.seq, latest: what };
      else g.open = { since: e.at, first: e.seq, last: e.seq, text: what, latest: what };
      this.unconfirmed.add(g);
    }
    if (RANK[sev] < RANK.high) return;
    const u: Urgent = { seq: e.seq, at: e.at, severity: sev, by, text: what };
    const p = g.pending.get(by);
    if (!p) {
      g.pending.set(by, { items: [u], latest: u });
      return;
    }
    p.latest = u;
    if (p.items.length < MAX_PENDING) p.items.push(u);
    else if (sev === 'critical') {
      // Full: a critical one takes the place of the newest that is not.
      const i = p.items.map((x) => x.severity).lastIndexOf('high');
      if (i >= 0) p.items.splice(i, 1);
      if (i >= 0) p.items.push(u);
    }
  }

  private muted(g: GroupState): boolean {
    return g.mute !== null && this.now() < g.mute.until && (g.view.severity !== 'critical' || g.mute.includeCritical);
  }

  private view(g: GroupState): EscalationGroup {
    return {
      ...g.view, reporters: [...g.view.reporters], lastSeq: g.lastSeq,
      ...(g.mute && this.muted(g) ? { mutedUntil: g.mute.until } : {}),
      ...(g.open ? { unconfirmedSince: g.open.since } : {}),
      ...(g.paused.size > 0 ? { pausedAgents: [...g.paused] } : {}),
    };
  }

  private due(g: GroupState): boolean {
    if (g.pending.size === 0 || this.muted(g) || !this.passed(g.retryAt, 0, RETRY_MS)) return false;
    const critical = [...g.pending.values()].some((p) => worst(p.items).severity === 'critical');
    if (critical && g.alertedSeverity !== 'critical') return true;
    return this.passed(g.alertedAt, critical ? Math.min(CRITICAL_REPEAT_MS, this.alertEvery) : this.alertEvery);
  }

  /** Whether `wait` ms have passed since `since`. A time further ahead than `slack` comes from a clock that was wrong, and must not hold anything back. */
  private passed(since: number, wait: number, slack = 5_000): boolean {
    const age = this.now() - since;
    return age >= wait || age < -slack;
  }

  /**
   * Choose up to `max` groups so that the reporters take turns: the one that
   * has waited longest goes first, and one that sends a flood fills only its
   * own share. A group belongs to everybody who reported something new in it.
   */
  private takeTurns(mode: Mode, groups: readonly GroupState[], max: number, reporters: (g: GroupState) => Iterable<string>, severityOf: (g: GroupState, by: string) => SecuritySeverity, first: (by: string) => (a: GroupState, b: GroupState) => number): Turn[] {
    const lanes = new Map<string, GroupState[]>();
    for (const g of groups) {
      for (const by of reporters(g)) {
        const lane = lanes.get(by);
        if (lane) lane.push(g);
        else lanes.set(by, [g]);
      }
    }
    const order = [...lanes].sort(([a], [b]) => this.servedAt([a]) - this.servedAt([b])).map(([by, lane]) => ({ turns: this.arrange(by, lane, this.owed.has(`${mode}\0${by}`), (g) => severityOf(g, by), first(by)), next: 0 }));
    const chosen = new Set<GroupState>();
    const out: Turn[] = [];
    for (let any = true; any && out.length < max;) {
      any = false;
      for (const l of order) {
        while (l.next < l.turns.length && chosen.has(l.turns[l.next]!.group)) l.next++;
        const turn = l.turns[l.next];
        if (!turn || out.length >= max) continue;
        chosen.add(turn.group);
        out.push(turn);
        any = true;
      }
    }
    return out;
  }

  /**
   * The groups of one reporter: the most severe first, and among equally severe
   * ones the kinds take turns, because somebody can provoke a monitor into many
   * harmless reports of one kind to hide another. The second place goes to the
   * kind and severity that has waited longest, or the first place when it got
   * none in the last message (`owed`), so that nothing waits for the end of a
   * flood that is more severe.
   */
  private arrange(by: string, lane: readonly GroupState[], owed: boolean, severityOf: (g: GroupState) => SecuritySeverity, first: (a: GroupState, b: GroupState) => number): Turn[] {
    const flows = new Map<string, { rank: number; served: number; turns: Turn[] }>();
    for (const group of [...lane].sort(first)) {
      const flow = [by, severityOf(group), group.view.kind];
      const key = flow.join('\0');
      const known = flows.get(key);
      if (known) {
        known.turns.push({ group, by, flow });
        continue;
      }
      // Something new waits behind what is waiting already, or a flood of new kinds would always go first.
      if (!this.served.has(key)) this.served.set(key, this.serving - 0.5);
      flows.set(key, { rank: RANK[severityOf(group)], served: this.servedAt(flow), turns: [{ group, by, flow }] });
    }
    const waiting = [...flows.values()].sort((a, b) => a.served - b.served);
    const out: Turn[] = [];
    for (const rank of [4, 3, 2, 1, 0]) {
      const tier = waiting.filter((x) => x.rank === rank);
      for (let i = 0, left = tier; left.length > 0; i++, left = left.filter((x) => x.turns.length > i)) for (const x of left) out.push(x.turns[i]!);
    }
    const overdue = waiting[0]?.turns[0];
    if (!overdue) return out;
    overdue.overdue = true;
    const at = out.indexOf(overdue);
    const place = owed ? 0 : 1;
    if (at > place) out.splice(place, 0, ...out.splice(at, 1));
    return out;
  }

  private servedAt(of: readonly string[]): number {
    return this.served.get(of.join('\0')) ?? 0;
  }

  /** Remember who had a place in a message. */
  private serve(mode: Mode, turns: readonly Turn[]): void {
    for (const turn of turns) {
      this.serving++;
      this.served.set(turn.by, this.serving);
      this.served.set(turn.flow.join('\0'), this.serving);
    }
    for (const by of new Set(turns.map((t) => t.by))) {
      if (turns.some((t) => t.by === by && t.overdue)) this.owed.delete(`${mode}\0${by}`);
      else this.owed.add(`${mode}\0${by}`);
    }
  }

  /** The next alert: several groups in one message, or a single one that made a message fail before. */
  private nextAlert(): { groups: GroupState[]; text: string } | null {
    if (!this.passed(this.pausedUntil, 0, RETRY_MS)) return null;
    const due = [...this.groupsById.values()].filter((g) => this.due(g));
    if (due.length === 0) return null;
    const alone = due.filter((g) => g.alone);
    const together = due.filter((g) => !g.alone);
    // In turns, so that neither kind waits for the other to end.
    this.aloneTurn = alone.length > 0 && (together.length === 0 || !this.aloneTurn);
    const mine = (g: GroupState, by: string): Urgent => worst(g.pending.get(by)!.items);
    const mode = this.aloneTurn ? 'alone' : 'together';
    const picked = this.takeTurns(mode, this.aloneTurn ? alone : together, this.aloneTurn ? 1 : ALERT_GROUPS, (g) => g.pending.keys(), (g, by) => mine(g, by).severity, (by) => (a, b) =>
      Number(a.alertedAt !== -Infinity) - Number(b.alertedAt !== -Infinity) || mine(a, by).at - mine(b, by).at);
    const parts: { group: GroupState; text: string; turn: Turn }[] = [];
    let chars = 0;
    for (const turn of picked) {
      const { group } = turn;
      const text = this.describeAlert(group, picked.length > 3);
      if (parts.length > 0 && chars + text.length + 2 > MESSAGE_CHARS) break;
      chars += text.length + 2;
      parts.push({ group, text, turn });
    }
    this.serve(mode, parts.map((p) => p.turn));
    parts.sort((a, b) => RANK[b.group.view.severity] - RANK[a.group.view.severity]);
    return { groups: parts.map((p) => p.group), text: parts.map((p) => p.text).join('\n\n') };
  }

  /** What everybody said since the last alert, the most severe first. */
  private describeAlert(g: GroupState, short: boolean): string {
    const v = this.view(g);
    const said = [...g.pending].map(([by, p]) => ({ by, top: worst(p.items), latest: p.latest })).sort((a, b) => RANK[b.top.severity] - RANK[a.top.severity] || a.top.seq - b.top.seq);
    const chars = Math.floor((short ? 300 : 2_000) / Math.min(said.length, 5));
    const lines = said.slice(0, 5).map(({ by, top, latest }) => {
      const more = latest.seq !== top.seq ? `\n  Latest: ${line(latest.text, Math.floor(chars / 2))}` : '';
      return `${said.length > 1 ? `${by}: ` : ''}${line(top.text, chars)}${more}`;
    });
    if (said.length > 5) lines.push(`… and ${said.length - 5} more reporters`);
    // Whatever has to be cut off, these lines stay.
    const end = `${g.open && g.remindedAt !== -Infinity ? `\n${this.openFor(g, v)}` : ''}\nGroup ${v.id}${g.open ? `, entry ${g.lastSeq}` : ''}`;
    return `${`[${v.severity.toUpperCase()}] ${describe(v)}\n${lines.join('\n')}`.slice(0, MESSAGE_CHARS - end.length)}${end}`;
  }

  /** How long something critical has waited for you, and who is paused because of it. */
  private openFor(g: GroupState, v: EscalationGroup): string {
    const waiting = g.open ? [`Not confirmed for ${duration(this.now() - g.open.since)}.`] : [];
    return [...waiting, ...(v.pausedAgents ? [`Paused: ${line(v.pausedAgents.join(', '), NAMES_CHARS)}.`] : [])].join(' ');
  }

  /** The newest entry that you were shown: confirming it does not cover what came later. */
  private shownSeq(g: GroupState): number {
    return Math.min(g.lastSeq, g.toldSeq);
  }

  /** The next reminder: new pauses first, at most once a minute, otherwise everything you have not confirmed, at most once in 15 minutes. */
  private nextReminder(): { groups: GroupState[]; more: number; text: string; news: boolean } | null {
    if (!this.passed(this.remindRetryAt, 0, RETRY_MS) || !this.passed(this.pausedUntil, 0, RETRY_MS)) return null;
    const news = this.passed(this.pauseNewsAt, PAUSE_NEWS_MS) ? [...this.withPauseNews] : [];
    let all = news;
    if (news.length === 0) {
      if (this.options.reminders === false || !this.passed(this.remindedAt, REMIND_MS)) return null;
      all = [...this.unconfirmed].filter((g) => g.remindedAt !== -Infinity && !this.muted(g) && !this.due(g));
      if (!all.some((g) => this.passed(g.remindedAt, g.remindedAt - g.open!.since < REMIND_LATER_MS ? REMIND_MS : REMIND_LATER_MS))) return null;
    }
    const picked = this.takeTurns('reminder', all, ALERT_GROUPS, (g) => g.view.reporters, () => 'critical', () => (a, b) => a.remindedAt - b.remindedAt);
    const parts: { turn: Turn; text: string }[] = [];
    // Room for the first and the last lines.
    let used = 500;
    for (const turn of picked) {
      const g = turn.group;
      const v = this.view(g);
      const text = `- ${describe({ ...v, subject: line(v.subject, 100) })}: ${line(g.open?.text ?? v.lastSummary, picked.length > 3 ? 150 : 1_000)}\n  ${this.openFor(g, v)}\n  Group ${v.id}${this.shownSeq(g) > 0 ? `, entry ${this.shownSeq(g)}` : ''}`;
      if (parts.length > 0 && used + text.length + 1 > MESSAGE_CHARS) break;
      used += text.length + 1;
      parts.push({ turn, text });
    }
    this.serve('reminder', parts.map((p) => p.turn));
    const more = all.length - parts.length;
    const lines = [
      news.length > 0 ? '[CRITICAL] Agents are paused, because nobody confirmed these alerts in time' : `[CRITICAL] Reminder: ${all.length} critical alert${all.length === 1 ? ' is' : 's are'} not confirmed`,
      ...parts.map((p) => p.text),
      ...(more > 0 ? [`… and ${more} more`] : []),
      `Confirm: network-ai escalations confirm <group> --entry <entry>${news.length > 0 ? `\nLet an agent continue: network-ai escalations resume <agent> --entry ${this.last.seq}` : ''}`,
    ];
    return { groups: parts.map((p) => p.turn.group), more, text: lines.join('\n'), news: news.length > 0 };
  }

  private async sendReminder({ groups: due, more, text, news }: { groups: readonly GroupState[]; more: number; text: string; news: boolean }): Promise<void> {
    const { seq } = this.head();
    const entries = due.map((g) => this.shownSeq(g));
    const views = due.map((g) => this.view(g));
    const extra = { reminder: true as const, ...(more > 0 ? { more } : {}) };
    let sent = await this.send({ type: 'alert', groups: views, ...extra, text });
    // One text the channel refuses must not cost the reminder.
    if (!sent) sent = await this.send({ type: 'alert', groups: views.map(withoutText), ...extra, text: [`${text.split('\n')[0]!}. The texts could not be delivered and are left out here; read them in the ledger.`, ...views.map((v, i) => `- ${bareLine(v)}, entry ${entries[i]!}`)].join('\n').slice(0, MESSAGE_CHARS) });
    if (!sent || !this.record({ type: 'reminded', groups: views.map((v) => v.id), upTo: seq, ...(news ? { news: true as const } : {}) })) this.remindRetryAt = this.now() + RETRY_MS;
  }

  private async deliverAll(): Promise<void> {
    // Whoever asks while this runs may have added something after the last look.
    try {
      do {
        this.again = false;
        await this.deliverDue();
      } while (this.again);
    } catch (err) {
      // Never seen, but it must not end the process or stop later messages. Notices go out before alerts, so the operator hears of it.
      const message = `the escalation ledger could not prepare a message, so alerts may be missing: ${line(err instanceof Error ? err.message : String(err), 200)}`;
      this.event({ severity: 'critical', type: 'escalation.not-delivered', message });
      if (this.notices.length < 20 && !this.notices.includes(message)) this.notices.push(message);
    } finally {
      this.delivering = null;
    }
  }

  private async deliverDue(): Promise<void> {
    // Reports can arrive while a message is on its way, so this looks again after each one.
    // What happened to the ledger itself goes out even when it cannot record any more.
    while (this.notices.length > 0 && this.broken !== 'closed' && this.passed(this.noticeRetryAt, 0, RETRY_MS)) {
      if (await this.send({ type: 'alert', groups: [], text: this.notices[0]! })) this.notices.shift();
      else this.noticeRetryAt = this.now() + RETRY_MS;
    }
    this.checkMonitors();
    if (this.broken !== 'closed' && [...this.monitors.values()].some((m) => m.silent !== m.told)) await this.sendMonitorNews();
    while (!this.broken) {
      try {
        // This runs after every report, and going through all of them each time would be slow.
        if (this.passed(this.pausesCheckedAt, 1_000, 0)) {
          this.pausesCheckedAt = this.now();
          this.pauseOverdue();
        }
      } catch {
        // It could not be recorded. Whoever asks gets an error and pauses; the alerts must go out all the same.
      }
      // Seldom enough to go first, so that a flood of alerts cannot hold it back.
      const reminder = this.broken ? null : this.nextReminder();
      if (reminder) {
        await this.sendReminder(reminder);
        continue;
      }
      const alert = this.nextAlert();
      if (alert) await this.sendAlert(alert.groups, alert.text);
      else if (this.digestDue()) await this.sendDigest();
      else return;
    }
  }

  private async sendAlert(due: readonly GroupState[], text: string): Promise<void> {
    const { seq } = this.head();
    const views = due.map((g) => this.view(g));
    let sent = await this.send({ type: 'alert', groups: views, text });
    // The text itself may be why the channel refuses it, so a group that fails alone goes without any.
    if (!sent && due.length === 1 && due[0]!.alone) sent = await this.send({ type: 'alert', groups: views.map(withoutText), text: `[${views[0]!.severity.toUpperCase()}] ${bareLine(views[0]!)}, entry ${views[0]!.lastSeq}\nIts text could not be delivered and is left out here. Read it in the ledger.` });
    if (sent && this.record({ type: 'alerted', groups: views.map((v) => ({ id: v.id, severity: v.severity })), upTo: seq })) {
      this.failures = 0;
      for (const g of due) g.alone = false;
      return;
    }
    // A delivery that cannot be recorded counts as failed too. The message comes again, which is better than not at all.
    this.failures++;
    // One bad group may be the reason. Each is tried alone now, so that it holds back nobody but itself.
    for (const g of due) {
      g.alone = true;
      if (due.length === 1) g.retryAt = this.now() + RETRY_MS;
    }
    if (this.failures >= OUTAGE) this.pausedUntil = this.now() + RETRY_MS;
  }

  private digestDue(): boolean {
    if (!this.passed(this.digestRetryAt, 0, RETRY_MS)) return false;
    return (this.digestPage > 0 && this.digestPage < DIGEST_PAGES) || this.passed(this.digestAt, this.digestEvery);
  }

  private async sendDigest(): Promise<void> {
    const { seq } = this.head();
    const page = this.digestPage > 0 && this.digestPage < DIGEST_PAGES ? this.digestPage + 1 : 1;
    const open = [...this.groupsById.values()].filter((g) => page === 1 || !this.onDigest.has(g.view.id));
    // Every mute first, whatever else there is; then the reporters take turns.
    const muted = open.filter((g) => this.muted(g));
    const news = open.filter((g) => (g.lastSeq > g.digestedSeq || g.open !== null) && !this.muted(g));
    const waiting = news.filter((g) => g.open !== null).length;
    const paused = line([...this.paused.keys()].join(', '), NAMES_CHARS);
    const silent = line([...this.monitors].filter(([, m]) => m.silent).map(([name]) => name).join(', '), NAMES_CHARS);
    const picked = this.takeTurns('digest', news, DIGEST_GROUPS, (g) => (g.view.reporters.length > 0 ? g.view.reporters : ['']), (g) => g.view.severity, () => (a, b) => a.digestedSeq - b.digestedSeq);
    const total = muted.length + news.length;
    const chars = total > 8 ? 80 : 200;
    const shown: GroupState[] = [];
    const served: Turn[] = [];
    const lines: string[] = [];
    let used = 300 + silent.length + paused.length;
    for (const turn of [...muted, ...picked]) {
      const g = 'flow' in turn ? turn.group : turn;
      const v = this.view(g);
      // A harmless report must not hide the critical one that still waits for you.
      const top = g.open && g.digestTop?.severity !== 'critical' ? g.open.text : g.digestTop?.text;
      const said = top !== undefined && top !== v.lastSummary ? `${line(top, chars)} (latest: ${line(v.lastSummary, chars / 2)})` : line(v.lastSummary, chars);
      const entry = `- [${v.severity.toUpperCase()}] ${describe({ ...v, subject: line(v.subject, total > 8 ? 80 : 256) })}: ${said}${v.mutedUntil !== undefined ? ` (muted until ${new Date(v.mutedUntil).toISOString()})` : ''}${g.open ? ` (not confirmed for ${duration(this.now() - g.open.since)}, group ${v.id}${this.shownSeq(g) > 0 ? `, entry ${this.shownSeq(g)}` : ''})` : ''}`;
      if (shown.length > 0 && used + entry.length + 1 > MESSAGE_CHARS) break;
      used += entry.length + 1;
      shown.push(g);
      // Who had no room on this page is first on the next one.
      if ('flow' in turn) served.push(turn);
      lines.push(entry);
    }
    this.serve('digest', served);
    const views = shown.map((g) => this.view(g));
    const more = total - shown.length;
    const head = `Escalation digest${page > 1 ? `, page ${page}` : ''}: ${news.filter((g) => g.lastSeq > g.digestedSeq).length} group(s) with news${waiting > 0 ? `, ${waiting} critical not confirmed` : ''}${muted.length > 0 ? `, ${muted.length} muted` : ''}${paused ? `\nPaused agents: ${paused}` : ''}${silent ? `\nMonitors without a sign of life: ${silent}` : ''}`;
    const rest = more > 0 ? [`… and ${more} more, ${page < DIGEST_PAGES ? 'on the next page' : 'in the next digest'}`] : [];
    const extra = more > 0 ? { more } : {};
    let sent = await this.send({ type: 'digest', groups: views, ...extra, text: [head, ...lines, ...rest].join('\n') });
    // One text the channel refuses must not cost the whole digest.
    if (!sent) sent = await this.send({ type: 'digest', groups: views.map(withoutText), ...extra, text: [`${head}. The texts could not be delivered and are left out here; read them in the ledger.`, ...shown.map((g, i) => `- [${views[i]!.severity.toUpperCase()}] ${bareLine(views[i]!)}${g.open && this.shownSeq(g) > 0 ? `, entry ${this.shownSeq(g)}` : ''}`), ...rest].join('\n').slice(0, MESSAGE_CHARS) });
    if (!sent || !this.record({ type: 'digested', groups: views.map((v) => v.id), upTo: seq, page: more > 0 ? page : 0 })) this.digestRetryAt = this.now() + RETRY_MS;
  }

  private record(r: LedgerRecord): boolean {
    try {
      this.append(r);
      return true;
    } catch {
      return false;
    }
  }

  private async send(message: EscalationMessage): Promise<boolean> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      await Promise.race([
        Promise.resolve().then(() => this.options.notify(message)),
        new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error('timed out')), NOTIFY_TIMEOUT_MS); }),
      ]);
      return true;
    } catch (err) {
      this.event({
        severity: message.groups.some((g) => g.severity === 'critical') ? 'critical' : 'high', type: 'escalation.not-delivered',
        message: `an escalation ${message.type} could not be delivered and is tried again: ${line(err instanceof Error ? err.message : String(err), 200)}`,
      });
      return false;
    } finally {
      clearTimeout(timer);
    }
  }

  private copyToSiem(e: LedgerEntry): void {
    const r = e.record;
    const group = r.type === 'report' || r.type === 'paused' ? r.group : r.type === 'evidence' ? r.evidence.group : r.type === 'raise' ? r.raise.group : undefined;
    this.event({
      severity: r.type === 'report' ? r.report.severity : r.type === 'raise' ? r.raise.severity : r.type === 'paused' || r.type === 'monitor-silent' ? 'high' : r.type === 'recovered' ? 'medium' : 'info',
      type: `escalation.${r.type}`,
      message: r.type === 'report' ? line(`${r.report.kind} ${r.report.subject}: ${r.report.summary}`, 500) : `escalation ledger entry ${e.seq}: ${r.type}`,
      ...(r.type === 'report' && r.report.agentId ? { agentId: r.report.agentId } : r.type === 'paused' ? { agentId: r.agentId } : {}),
      ...(r.type === 'report' && r.report.runId ? { runId: r.report.runId } : {}),
      details: { ledgerSeq: e.seq, ledgerHash: e.hash, ...(group ? { group } : {}), ...('by' in r ? { by: r.by } : {}), ...('monitor' in r ? { monitor: r.monitor } : {}) },
    });
  }

  private event(e: Omit<SecurityEvent, 'time' | 'source'>): void {
    try {
      this.options.siem?.record({ time: this.now(), source: 'escalation-ledger', ...e });
    } catch {
      // The ledger is the record. A copy that fails must not stop it.
    }
  }
}
