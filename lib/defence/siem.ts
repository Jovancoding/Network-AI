/**
 * SIEM export (Phase 13.7).
 *
 * Network-AI security events (refused actions, blast-radius breaches,
 * quarantines, tripwires, detections) are converted to the formats enterprise
 * security tooling ingests:
 *
 *  - **OCSF** 1.1 Detection Finding (JSON),
 *  - **CEF** (ArcSight / most SIEMs),
 *  - **RFC 5424 syslog** with structured data,
 *  - **OTLP** JSON log records (OpenTelemetry collectors).
 *
 * {@link SiemSink} hash-chains every event (`seq`, `prevHash`, `hash`) so a
 * receiver can detect dropped, reordered or edited events with
 * {@link verifySiemChain}, then delivers batches over a BYO transport.
 *
 * @module DefenceSiem
 */

import { canonicalHash } from '../asi/canonical';
import { PACKAGE_VERSION } from '../package-version';
import type { BlastRadiusBreach } from './blast-radius';
import type { QuarantineEvent } from './quarantine';
import type { StagingEvent } from '../assurance/staging';
import type { ComplianceViolation } from '../compliance-monitor';
import type { ITelemetryProvider } from '../telemetry-provider';

/** Severity of a security event. */
export type SecuritySeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

/** A security event in Network-AI's neutral shape. */
export interface SecurityEvent {
  /** Epoch milliseconds. */
  time: number;
  /** Emitting component, e.g. `egress-proxy`, `blast-radius`, `quarantine`, `detection`. */
  source: string;
  /** Event type, e.g. `action.refused`, `agent.quarantined`. */
  type: string;
  severity: SecuritySeverity;
  message: string;
  agentId?: string;
  runId?: string;
  outcome?: 'success' | 'failure' | 'denied' | 'blocked';
  details?: Record<string, unknown>;
}

/** A security event with its hash-chain fields. */
export interface ChainedSecurityEvent extends SecurityEvent {
  seq: number;
  prevHash: string;
  hash: string;
}

const GENESIS = '0'.repeat(64);
const SEVERITY_ID: Record<SecuritySeverity, number> = { info: 1, low: 2, medium: 3, high: 4, critical: 5 };
const CEF_SEVERITY: Record<SecuritySeverity, number> = { info: 1, low: 3, medium: 5, high: 8, critical: 10 };
const SYSLOG_SEVERITY: Record<SecuritySeverity, number> = { info: 6, low: 5, medium: 4, high: 3, critical: 2 };
const OTLP_SEVERITY: Record<SecuritySeverity, number> = { info: 9, low: 10, medium: 13, high: 17, critical: 21 };

/** Hash-chain fields of an event, if present. */
function chainOf(e: SecurityEvent): { seq?: number; prevHash?: string; hash?: string } {
  const c = e as Partial<ChainedSecurityEvent>;
  return { seq: c.seq, prevHash: c.prevHash, hash: c.hash };
}

// ============================================================================
// FORMATTERS
// ============================================================================

/** OCSF 1.1 Detection Finding (class 2004) object for `event`. */
export function formatOcsf(event: SecurityEvent): Record<string, unknown> {
  const chain = chainOf(event);
  return {
    class_uid: 2004,
    class_name: 'Detection Finding',
    category_uid: 2,
    category_name: 'Findings',
    activity_id: 1,
    type_uid: 200401,
    time: event.time,
    severity_id: SEVERITY_ID[event.severity],
    severity: event.severity.charAt(0).toUpperCase() + event.severity.slice(1),
    status_id: event.outcome === 'denied' || event.outcome === 'blocked' ? 1 : 99,
    message: event.message,
    metadata: {
      version: '1.1.0',
      product: { name: 'Network-AI', vendor_name: 'Network-AI', version: PACKAGE_VERSION },
      ...(chain.hash ? { uid: chain.hash, sequence: chain.seq } : {}),
    },
    finding_info: { title: event.type, uid: chain.hash ?? canonicalHash(event), analytic: { name: event.source, type_id: 1 } },
    ...(event.agentId ? { actor: { user: { uid: event.agentId, type: 'AI Agent' } } } : {}),
    unmapped: {
      ...(event.runId ? { run_id: event.runId } : {}),
      ...(event.outcome ? { outcome: event.outcome } : {}),
      ...(chain.prevHash ? { prev_hash: chain.prevHash } : {}),
      ...(event.details ? { details: event.details } : {}),
    },
  };
}

function cefHeader(v: string): string {
  return v.replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/[\r\n]+/g, ' ');
}

function cefValue(v: string): string {
  return v.replace(/\\/g, '\\\\').replace(/=/g, '\\=').replace(/\r?\n|\r/g, '\\n');
}

/** CEF line for `event`. */
export function formatCef(event: SecurityEvent): string {
  const chain = chainOf(event);
  const ext: Array<[string, string | number | undefined]> = [
    ['rt', event.time],
    ['suser', event.agentId],
    ['act', event.outcome],
    ['msg', event.message],
    ['cs1Label', event.runId ? 'runId' : undefined],
    ['cs1', event.runId],
    ['cs2Label', chain.hash ? 'hash' : undefined],
    ['cs2', chain.hash],
    ['cs3Label', chain.prevHash ? 'prevHash' : undefined],
    ['cs3', chain.prevHash],
    ['cn1Label', chain.seq !== undefined ? 'seq' : undefined],
    ['cn1', chain.seq],
    ['cs4Label', event.details ? 'details' : undefined],
    ['cs4', event.details ? JSON.stringify(event.details) : undefined],
  ];
  const extension = ext
    .filter(([, v]) => v !== undefined && v !== '')
    .map(([k, v]) => `${k}=${cefValue(String(v))}`)
    .join(' ');
  return [
    'CEF:0', 'Network-AI', 'Network-AI', cefHeader(PACKAGE_VERSION),
    cefHeader(event.type), cefHeader(`${event.source}: ${event.type}`), String(CEF_SEVERITY[event.severity]),
    extension,
  ].join('|');
}

function sdValue(v: string): string {
  return v.replace(/[\\"\]]/g, (c) => `\\${c}`).replace(/[\r\n]+/g, ' ');
}

function syslogToken(v: string, max: number): string {
  const t = v.replace(/[^\x21-\x7e]/g, '').slice(0, max);
  return t.length > 0 ? t : '-';
}

/** Options for {@link formatSyslog}. */
export interface SyslogOptions {
  hostname?: string;
  appName?: string;
  /** Syslog facility (default 16 = local0). */
  facility?: number;
}

/** RFC 5424 syslog line for `event` (structured-data id `nai@32473`). */
export function formatSyslog(event: SecurityEvent, options: SyslogOptions = {}): string {
  const facility = options.facility ?? 16;
  if (!Number.isInteger(facility) || facility < 0 || facility > 23) throw new RangeError('formatSyslog: facility must be 0-23');
  const chain = chainOf(event);
  const pri = facility * 8 + SYSLOG_SEVERITY[event.severity];
  const params: Array<[string, string | number | undefined]> = [
    ['source', event.source], ['agentId', event.agentId], ['runId', event.runId], ['outcome', event.outcome],
    ['seq', chain.seq], ['prevHash', chain.prevHash], ['hash', chain.hash],
  ];
  const sd = params
    .filter(([, v]) => v !== undefined)
    .map(([k, v]) => `${k}="${sdValue(String(v))}"`)
    .join(' ');
  const msg = event.message.replace(/[\r\n]+/g, ' ');
  return `<${pri}>1 ${new Date(event.time).toISOString()} ${syslogToken(options.hostname ?? '-', 255)} ${syslogToken(options.appName ?? 'network-ai', 48)} - ${syslogToken(event.type, 32)} [nai@32473 ${sd}] ${msg}`;
}

/** OTLP JSON log record for `event`. */
export function formatOtlpLogRecord(event: SecurityEvent): Record<string, unknown> {
  const chain = chainOf(event);
  const attrs: Array<[string, string | number | undefined]> = [
    ['event.name', event.type], ['network_ai.source', event.source], ['network_ai.agent_id', event.agentId],
    ['network_ai.run_id', event.runId], ['network_ai.outcome', event.outcome],
    ['network_ai.seq', chain.seq], ['network_ai.prev_hash', chain.prevHash], ['network_ai.hash', chain.hash],
    ['network_ai.details', event.details ? JSON.stringify(event.details) : undefined],
  ];
  return {
    timeUnixNano: `${BigInt(Math.trunc(event.time)) * 1_000_000n}`,
    severityNumber: OTLP_SEVERITY[event.severity],
    severityText: event.severity.toUpperCase(),
    body: { stringValue: event.message },
    attributes: attrs
      .filter(([, v]) => v !== undefined)
      .map(([key, v]) => ({ key, value: typeof v === 'number' ? { intValue: String(v) } : { stringValue: v } })),
  };
}

/** A full OTLP `/v1/logs` JSON payload for `events`. */
export function toOtlpLogsPayload(events: readonly SecurityEvent[], serviceName = 'network-ai'): Record<string, unknown> {
  return {
    resourceLogs: [{
      resource: { attributes: [{ key: 'service.name', value: { stringValue: serviceName } }] },
      scopeLogs: [{ scope: { name: 'network-ai.defence', version: PACKAGE_VERSION }, logRecords: events.map(formatOtlpLogRecord) }],
    }],
  };
}

// ============================================================================
// EVENT MAPPERS
// ============================================================================

/** Map a blast-radius breach to a security event. */
export function breachToEvent(breach: BlastRadiusBreach): SecurityEvent {
  return {
    time: breach.at,
    source: 'blast-radius',
    type: 'blast_radius.breach',
    severity: breach.mode === 'enforce' ? 'high' : 'medium',
    message: `${breach.agentId} exceeded ${breach.limit} (${breach.value} > ${breach.max})`,
    agentId: breach.agentId,
    runId: breach.runId,
    outcome: breach.mode === 'enforce' ? 'blocked' : 'success',
    details: { limit: breach.limit, value: breach.value, max: breach.max, kind: breach.action.kind, mode: breach.mode },
  };
}

/** Map a quarantine event to a security event. */
export function quarantineToEvent(event: QuarantineEvent): SecurityEvent {
  return {
    time: event.at,
    source: 'quarantine',
    type: `agent.${event.action}`,
    severity: event.action === 'quarantine' ? 'critical' : event.action === 'release-refused' ? 'high' : 'medium',
    message: `${event.action} ${event.agentId}: ${event.reason}`,
    agentId: event.agentId,
    runId: event.runId,
    outcome: event.action === 'release-refused' ? 'denied' : 'success',
    details: { id: event.id, ...(event.steps ? { steps: event.steps } : {}) },
  };
}

/** Map a `ComplianceMonitor` violation to a security event (pass it to `onViolation`). */
export function complianceToEvent(violation: ComplianceViolation): SecurityEvent {
  const time = Date.parse(violation.timestamp);
  return {
    time: Number.isFinite(time) ? time : Date.now(),
    source: 'compliance-monitor',
    type: `compliance.${violation.type.toLowerCase()}`,
    severity: violation.severity,
    message: violation.message,
    agentId: violation.agentId,
    outcome: 'failure',
    details: { id: violation.id, ...(violation.metadata ?? {}) },
  };
}

/** Map a `DelayedFinality` event to a security event (pass it to `onEvent`). */
export function stagingToEvent(event: StagingEvent): SecurityEvent {
  // `held` means the change was refused for now; a retry of a vetoed change is reported that way too.
  const vetoed = event.action === 'vetoed' || (event.action === 'held' && /^vetoed by /.test(event.reason ?? ''));
  const stopped = vetoed || event.action === 'held';
  return {
    time: event.at,
    source: 'delayed-finality',
    type: `staging.${event.action}`,
    severity: vetoed ? 'high' : stopped ? 'low' : 'info',
    message: `${event.action} ${event.key}${event.reason ? `: ${event.reason}` : ''}`,
    agentId: event.proposer,
    outcome: stopped ? 'blocked' : 'success',
    details: { changeHash: event.changeHash, key: event.key, ...(event.by ? { by: event.by } : {}) },
  };
}

/** Map a decoy hit (`onTripwire` of `EgressProxy` or `LegacyMediator`) to a security event. The decoy value itself is never included. */
export function tripwireToEvent(hit: { label: string; route?: string; runId?: string; leaseId?: string }, at: number = Date.now()): SecurityEvent {
  return {
    time: at,
    source: 'tripwire',
    type: 'tripwire.hit',
    severity: 'critical',
    message: `decoy credential used: ${hit.label}`,
    ...(hit.runId ? { runId: hit.runId } : {}),
    outcome: 'blocked',
    details: { label: hit.label, ...(hit.route ? { route: hit.route } : {}), ...(hit.leaseId ? { leaseId: hit.leaseId } : {}) },
  };
}

/**
 * Record a security event as a span of your telemetry provider (OpenTelemetry
 * through `ITelemetryProvider`). A provider that fails never disturbs the
 * component that reported the event.
 */
export function recordSecurityEvent(provider: ITelemetryProvider, event: SecurityEvent): void {
  try {
    const id = provider.startSpan(`security.${event.type}`, {
      'security.source': event.source, 'security.severity': event.severity, 'security.message': event.message,
      ...(event.agentId ? { 'agent.id': event.agentId } : {}), ...(event.runId ? { 'run.id': event.runId } : {}), ...(event.outcome ? { 'security.outcome': event.outcome } : {}),
    });
    provider.endSpan(id, event.outcome === 'success' ? 'ok' : 'error');
  } catch {
    // Telemetry must not break the monitor or decide anything.
  }
}

// ============================================================================
// SINK
// ============================================================================

/** Output format of a {@link SiemSink}. */
export type SiemFormat = 'ocsf' | 'cef' | 'syslog' | 'otlp';

/** BYO delivery: receives formatted records (one string per event). */
export interface SiemTransport {
  send(records: string[]): Promise<void>;
}

/** Options for {@link SiemSink}. */
export interface SiemSinkOptions {
  format: SiemFormat;
  transport: SiemTransport;
  /** Events per delivery (default 100). */
  batchSize?: number;
  /** Maximum undelivered events kept; the oldest are dropped beyond it (default 10,000). */
  maxQueue?: number;
  syslog?: SyslogOptions;
  /** Called when events are dropped because the queue is full. */
  onDropped?: (count: number) => void;
}

/**
 * Hash-chains security events and delivers them in order over a BYO
 * transport. A failed delivery keeps the batch for the next `flush()`.
 */
export class SiemSink {
  private prevHash = GENESIS;
  private seq = 0;
  private readonly queue: ChainedSecurityEvent[] = [];
  private flushing: Promise<void> = Promise.resolve();
  private failures = 0;
  private dropped = 0;
  private readonly batchSize: number;
  private readonly maxQueue: number;

  constructor(private readonly options: SiemSinkOptions) {
    if (!options || typeof options.transport?.send !== 'function') throw new TypeError('SiemSink: transport.send is required');
    if (!['ocsf', 'cef', 'syslog', 'otlp'].includes(options.format)) throw new TypeError('SiemSink: unknown format');
    this.batchSize = options.batchSize ?? 100;
    this.maxQueue = options.maxQueue ?? 10_000;
    if (!Number.isInteger(this.batchSize) || this.batchSize < 1) throw new RangeError('SiemSink: batchSize must be a positive integer');
    if (!Number.isInteger(this.maxQueue) || this.maxQueue < 1) throw new RangeError('SiemSink: maxQueue must be a positive integer');
  }

  /** Chain and queue an event. Returns the chained event. */
  record(event: SecurityEvent): ChainedSecurityEvent {
    if (!event || typeof event !== 'object' || !Number.isFinite(event.time) || !Object.prototype.hasOwnProperty.call(SEVERITY_ID, event.severity)
      || typeof event.source !== 'string' || typeof event.type !== 'string' || typeof event.message !== 'string') {
      throw new TypeError('SiemSink.record: event needs a finite time, a known severity, and string source/type/message');
    }
    const base: SecurityEvent = { ...event };
    const seq = ++this.seq;
    const hash = canonicalHash({ ...base, seq, prevHash: this.prevHash });
    const chained: ChainedSecurityEvent = { ...base, seq, prevHash: this.prevHash, hash };
    this.prevHash = hash;
    this.queue.push(chained);
    if (this.queue.length > this.maxQueue) {
      const n = this.queue.length - this.maxQueue;
      this.queue.splice(0, n);
      this.dropped += n;
      this.options.onDropped?.(n);
    }
    return chained;
  }

  /** Deliver every queued event, in order, batch by batch. */
  flush(): Promise<void> {
    this.flushing = this.flushing.then(() => this.drain());
    return this.flushing;
  }

  /** Format one event as this sink would deliver it. */
  format(event: SecurityEvent): string {
    switch (this.options.format) {
      case 'ocsf': return JSON.stringify(formatOcsf(event));
      case 'cef': return formatCef(event);
      case 'syslog': return formatSyslog(event, this.options.syslog);
      case 'otlp': return JSON.stringify(formatOtlpLogRecord(event));
    }
  }

  /** Delivery statistics. */
  stats(): { queued: number; deliveryFailures: number; dropped: number; lastHash: string; seq: number } {
    return { queued: this.queue.length, deliveryFailures: this.failures, dropped: this.dropped, lastHash: this.prevHash, seq: this.seq };
  }

  private async drain(): Promise<void> {
    while (this.queue.length > 0) {
      const batch = this.queue.slice(0, this.batchSize);
      try {
        await this.options.transport.send(batch.map((e) => this.format(e)));
      } catch {
        this.failures++;
        return;
      }
      // Remove exactly the delivered events (the queue may have been trimmed meanwhile).
      const firstSeq = batch[0].seq;
      const lastSeq = batch[batch.length - 1].seq;
      while (this.queue.length > 0 && this.queue[0].seq >= firstSeq && this.queue[0].seq <= lastSeq) this.queue.shift();
    }
  }
}

/**
 * Verify a chain produced by {@link SiemSink}. Returns the index of the first
 * broken link, or -1. Pass `startHash` when verifying a later segment.
 */
export function verifySiemChain(events: readonly ChainedSecurityEvent[], startHash: string = GENESIS): number {
  let prev = startHash;
  let lastSeq: number | undefined;
  for (let i = 0; i < events.length; i++) {
    const { hash, prevHash, seq, ...event } = events[i];
    if (prevHash !== prev) return i;
    if (lastSeq !== undefined && seq !== lastSeq + 1) return i;
    if (canonicalHash({ ...event, seq, prevHash }) !== hash) return i;
    prev = hash;
    lastSeq = seq;
  }
  return -1;
}
