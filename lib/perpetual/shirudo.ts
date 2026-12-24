/**
 * Perpetual Runtime — kernel-level shields with Shirudo (Phases 9.2, 9.3).
 *
 * Shirudo (OpenAI + Cisco, open source) protects running Linux hosts with
 * signed eBPF "upatches" that the kernel verifies against an enrolled
 * ML-DSA-87 keyring and measures into a TPM register. Network-AI uses it in
 * two ways:
 *
 * - **9.2 Agent-host integrity gates the lease.** {@link ShirudoAttestationVerifier}
 *   plugs into attestation-gated renewal: the agent host must present fresh
 *   `shirudo attest` evidence for the lease nonce, verified against a pinned
 *   TPM attestation key and an expected register value. A host whose shields
 *   were unloaded or tampered with cannot renew. {@link ShieldedSandboxRunner}
 *   refuses to launch sandboxes on such a host, and {@link shirudoHostStatus}
 *   reads `shirudo status --json` for posture checks.
 * - **9.3 Governance for shield-writing agents.** Agents may *propose*
 *   upatch sources; {@link ShieldGovernance} stages each proposal, requires
 *   k-of-n hybrid-signed approvals of the exact source hash (never the
 *   proposer), and only then lets the operator host build and sign it with
 *   its own keys. It also predicts the register value the target must attest
 *   after the load, so deployment is verified, not assumed.
 *
 * The `shirudo` binary is run without a shell through an injectable runner.
 * Linux targets only; see https://docs.shirudo.dev.
 *
 * @module PerpetualShirudo
 */

import { isAsiEnforcing } from '../asi/config';
import { anchorPcrProblem } from './tpm-anchor';
import { spawnSync } from 'child_process';
import { resolveProgram } from '../program-path';
import { createHash, randomBytes } from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { DelayedFinality, type ApproverKey, type StageApproval } from '../assurance/staging';
import type { AttestationResult, AttestationVerifier } from './attestation';
import type { ISandboxRunner, SandboxRequest, SandboxResult } from './sandbox';

/** Runs `shirudo` (or its helper) with arguments, no shell. */
export type ShirudoRunner = (args: readonly string[]) => { status: number; stdout: string; stderr: string };

/** Default runner: spawns `binary` without a shell. */
export function shirudoRunner(binary = 'shirudo', timeoutMs = 120_000): ShirudoRunner {
  if (typeof binary !== 'string' || binary.length === 0 || binary.includes('\0')) throw new TypeError('shirudoRunner: invalid binary');
  return (args) => {
    const program = resolveProgram(binary);
    if (program === null) return { status: -1, stdout: '', stderr: `${binary} was not found in PATH` };
    const r = spawnSync(program, [...args], { argv0: binary, encoding: 'utf8', timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024, windowsHide: true, shell: false });
    return { status: r.error ? -1 : r.status ?? -1, stdout: r.stdout ?? '', stderr: r.error ? r.error.message : r.stderr ?? '' };
  };
}

const HEX64 = /^[0-9a-f]{64}$/i;
const NAME = /^[A-Za-z0-9_-]{1,64}$/;

function safeArg(v: string, label: string): string {
  if (typeof v !== 'string' || v.length === 0 || v.length > 4096 || v.includes('\0') || /[\r\n]/.test(v) || v.startsWith('-')) throw new TypeError(`${label} is invalid`);
  return v;
}

// ── 9.2 Host status and attestation ─────────────────────────────────────────

/** Summary of `shirudo status --json`. */
export interface ShirudoStatus {
  /** `ok`, `degraded`, `tampered`, `lsm-off`, `init-pending`, `reboot-pending`, `unreachable`, `unparseable` */
  verdict: string;
  ok: boolean;
  /** Conditions that are not `OK` (type → status) */
  failing: Record<string, string>;
}

/** Read the target's own status report. Only `verdict: ok` passes; anything unreadable is `unparseable`. */
export function shirudoHostStatus(run: ShirudoRunner): ShirudoStatus {
  const r = run(['status', '--json']);
  if (r.status !== 0) return { verdict: 'unreachable', ok: false, failing: { shirudo: r.stderr.trim().slice(0, 200) || `exit ${r.status}` } };
  let doc: Record<string, unknown>;
  try {
    doc = JSON.parse(r.stdout) as Record<string, unknown>;
  } catch {
    return { verdict: 'unparseable', ok: false, failing: {} };
  }
  const verdict = String(doc.verdict ?? doc.status ?? 'unparseable').toLowerCase();
  const failing: Record<string, string> = {};
  const conds = doc.conditions;
  const list: unknown[] = Array.isArray(conds) ? conds : conds && typeof conds === 'object' ? Object.entries(conds as Record<string, unknown>).map(([type, v]) => (v && typeof v === 'object' ? { type, ...(v as object) } : { type, status: v })) : [];
  for (const c of list) {
    if (!c || typeof c !== 'object') continue;
    const type = String((c as Record<string, unknown>).type ?? (c as Record<string, unknown>).name ?? '?');
    const status = String((c as Record<string, unknown>).status ?? '?').toUpperCase();
    if (status !== 'OK') failing[type] = status;
  }
  return { verdict, ok: verdict === 'ok' && Object.keys(failing).length === 0, failing };
}

/**
 * Nonce the agent host passes to `shirudo attest --nonce=…` for a lease
 * challenge: SHA-256 of the lease nonce, so it is always 32 bytes and bound
 * to exactly one challenge.
 */
export function shirudoNonce(leaseNonce: string): string {
  if (typeof leaseNonce !== 'string' || !/^[0-9a-f]{16,128}$/i.test(leaseNonce)) throw new TypeError('shirudoNonce: invalid lease nonce');
  return createHash('sha256').update(leaseNonce.toLowerCase(), 'utf8').digest('hex');
}

/**
 * Sandbox backend that runs the inner runner (container or microVM) only on
 * a host whose Shirudo shields are intact: `shirudo status` must be `ok`
 * with every condition `OK` immediately before each launch.
 */
export class ShieldedSandboxRunner implements ISandboxRunner {
  readonly name: string;
  readonly isolation: ISandboxRunner['isolation'];

  constructor(private readonly inner: ISandboxRunner, private readonly shirudo: ShirudoRunner, private readonly onRefuse?: (status: ShirudoStatus) => void) {
    if (!inner || typeof inner.run !== 'function') throw new TypeError('ShieldedSandboxRunner: inner runner is required');
    if (typeof shirudo !== 'function') throw new TypeError('ShieldedSandboxRunner: shirudo runner is required');
    this.name = `shirudo+${inner.name}`;
    this.isolation = inner.isolation;
  }

  async run(request: SandboxRequest): Promise<SandboxResult> {
    const status = shirudoHostStatus(this.shirudo);
    if (!status.ok) {
      try {
        this.onRefuse?.(status);
      } catch {
        // Audit sinks never break the decision.
      }
      const failing = Object.entries(status.failing).map(([k, v]) => `${k}=${v}`).join(', ');
      throw new Error(`ShieldedSandboxRunner: host shields not intact (${status.verdict}${failing ? `: ${failing}` : ''})`);
    }
    return this.inner.run(request);
  }
}

/** Options for {@link ShirudoAttestationVerifier}. */
export interface ShirudoAttestationOptions {
  run: ShirudoRunner;
  /** Attestation key name pinned at enrollment (never taken from the evidence) */
  akName: string;
  /** Register values the target may attest (from `shirudo attest predict`); the policy lists the same values */
  expectChains: readonly string[];
  /** Approved config root and its PCR (`--expect-config-root`, `--expect-config-pcr`) */
  configRoot?: { root: string; pcr: number };
  /**
   * Accept a `configRoot.pcr` above 15, which can be reset without a reboot.
   * For development; without it such a PCR warns, and is refused under
   * `ASI_STRICT_MODE=enforce`.
   */
  allowResettablePcr?: boolean;
}

/**
 * {@link AttestationVerifier} over `shirudo attest verify`. The evidence is
 * the JSON document `shirudo attest --nonce=<shirudoNonce(lease nonce)>`
 * wrote on the agent host (it must fit the 32 KiB attestation limit); the
 * measurement returned is the register value it proved.
 */
export class ShirudoAttestationVerifier implements AttestationVerifier {
  readonly kind = 'tpm-quote' as const;

  constructor(private readonly opts: ShirudoAttestationOptions) {
    if (typeof opts?.run !== 'function') throw new TypeError('ShirudoAttestationVerifier: run is required');
    if (typeof opts.akName !== 'string' || !/^[0-9a-f]{8,256}$/i.test(opts.akName)) throw new TypeError('ShirudoAttestationVerifier: akName must be the pinned hex key name');
    if (!Array.isArray(opts.expectChains) || opts.expectChains.length === 0 || opts.expectChains.length > 64 || !opts.expectChains.every((c) => HEX64.test(c))) {
      throw new TypeError('ShirudoAttestationVerifier: expectChains must list 1–64 register values (64 hex)');
    }
    if (opts.configRoot && (!HEX64.test(opts.configRoot.root) || !Number.isInteger(opts.configRoot.pcr) || opts.configRoot.pcr < 0 || opts.configRoot.pcr > 23)) throw new TypeError('ShirudoAttestationVerifier: invalid configRoot');
    const pcrProblem = opts.configRoot ? anchorPcrProblem(opts.configRoot.pcr) : null;
    if (pcrProblem !== null && opts.allowResettablePcr !== true) {
      const problem = `ShirudoAttestationVerifier: ${pcrProblem}, so a changed configuration could be measured again as the approved one; use a PCR in 0–15`;
      if (isAsiEnforcing()) throw new TypeError(`${problem} (or allowResettablePcr for development)`);
      process.emitWarning(problem, { code: 'NAI_RESETTABLE_PCR' });
    }
  }

  verify(evidence: string, nonce: string): AttestationResult {
    if (typeof evidence !== 'string' || evidence.length === 0 || evidence.length > 4 * 1024 * 1024) return { ok: false, reason: 'evidence missing or too large' };
    if (typeof nonce !== 'string' || !/^[0-9a-f]{16,128}$/i.test(nonce)) return { ok: false, reason: 'invalid nonce' };
    try {
      JSON.parse(evidence);
    } catch {
      return { ok: false, reason: 'evidence is not a shirudo attestation document' };
    }
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-shirudo-'));
    const file = path.join(dir, 'ev.json');
    try {
      fs.writeFileSync(file, evidence, { mode: 0o600, flag: 'wx' });
      let last = 'register matches no expected value';
      for (const chain of this.opts.expectChains) {
        const args = ['attest', 'verify', `--evidence=${file}`, `--nonce=${shirudoNonce(nonce)}`, `--ak-name=${this.opts.akName}`, `--expect-chain=${chain.toLowerCase()}`];
        if (this.opts.configRoot) args.push(`--expect-config-root=${this.opts.configRoot.root}`, `--expect-config-pcr=${this.opts.configRoot.pcr}`);
        const r = this.opts.run(args);
        if (r.status === 0 && /^verdict:\s*ok\s*$/m.test(r.stdout)) return { ok: true, measurement: chain.toLowerCase() };
        const fail = r.stdout.split('\n').find((l) => /^\s*FAIL\b/.test(l));
        if (fail) last = fail.trim().slice(0, 200);
      }
      return { ok: false, reason: `shirudo attest: ${last}` };
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
}

// ── 9.3 Governance for shield-writing agents ────────────────────────────────

/** A shield (upatch) proposed by an agent. */
export interface ShieldProposal {
  id: string;
  name: string;
  proposer: string;
  sourceSha256: string;
  sourceFile: string;
  /** Vulnerability or ticket the shield addresses */
  reason: string;
}

/** Built, operator-signed artifact. */
export interface BuiltShield {
  proposalId: string;
  artifact: string;
  payloadSha256: string;
}

/** Audit event from {@link ShieldGovernance}. */
export interface ShieldEvent {
  at: number;
  action: 'proposed' | 'approved' | 'refused' | 'built' | 'predicted';
  proposalId: string;
  name: string;
  by?: string;
  reason?: string;
}

/** Options for {@link ShieldGovernance}. */
export interface ShieldGovernanceOptions {
  /** Runs the operator-side `shirudo` (with its build helper and the signing keys) */
  run: ShirudoRunner;
  /** Directory for proposals and artifacts on the operator host (not agent-writable) */
  workDir: string;
  /** Authenticates proposing agents (`AgentIdentityIssuer`, `guardianIdentity()`); the proposer id comes from the credential */
  identity: { authenticate(credential: unknown): string | null };
  /**
   * Approver keys bound to fixed ids (humans or roles; keep these keys out of
   * agent processes) and the threshold; every shield needs k distinct
   * approvals of its exact source, each under its key's own id.
   */
  approvers: { keys: readonly ApproverKey[]; threshold: number };
  /** Review window before a shield may be built (default 1 h) */
  holdMs?: number;
  onEvent?: (event: ShieldEvent) => void;
  now?: () => number;
}

/**
 * Agent proposes → staged + k-of-n approvals → operator builds and signs →
 * target loads → attestation proves the predicted register.
 */
export class ShieldGovernance {
  private readonly finality: DelayedFinality;
  private readonly proposals = new Map<string, ShieldProposal>();
  private readonly approverIds: ReadonlySet<string>;
  private readonly now: () => number;

  constructor(private readonly opts: ShieldGovernanceOptions) {
    if (typeof opts?.run !== 'function') throw new TypeError('ShieldGovernance: run is required');
    if (typeof opts.workDir !== 'string' || opts.workDir.length === 0) throw new TypeError('ShieldGovernance: workDir is required');
    if (typeof opts.identity?.authenticate !== 'function') throw new TypeError('ShieldGovernance: identity authenticator is required');
    if (!Array.isArray(opts.approvers?.keys) || !opts.approvers.keys.every((k) => k && typeof k.id === 'string' && k.key)) throw new TypeError('ShieldGovernance: approvers.keys must bind each key to an id ({ id, key })');
    this.approverIds = new Set(opts.approvers.keys.map((k) => k.id));
    this.now = opts.now ?? Date.now;
    this.finality = new DelayedFinality({ holdMs: opts.holdMs ?? 60 * 60 * 1000, irreversible: () => true, approvers: opts.approvers, now: this.now });
    fs.mkdirSync(path.resolve(opts.workDir), { recursive: true, mode: 0o700 });
  }

  /** The change approvers sign for a proposal (pass to `signStageApproval`). */
  approvalSubject(p: ShieldProposal): { change_id: string; key: string; value: unknown; source_agent: string; previous_hash: null } {
    return { change_id: p.id, key: `shield:${p.name}`, value: { name: p.name, sourceSha256: p.sourceSha256, reason: p.reason }, source_agent: p.proposer, previous_hash: null };
  }

  /**
   * An agent proposes a shield source with its credential. The source is
   * copied off the agent's reach and hashed. Approvers cannot propose.
   */
  propose(credential: unknown, name: string, source: string, reason: string): ShieldProposal {
    if (typeof name !== 'string' || !NAME.test(name)) throw new TypeError('ShieldGovernance: name must be 1–64 of A-Z a-z 0-9 _ -');
    if (typeof source !== 'string' || source.length === 0 || source.length > 1024 * 1024) throw new TypeError('ShieldGovernance: source must be 1 B – 1 MiB of text');
    if (typeof reason !== 'string' || reason.length === 0 || reason.length > 512) throw new TypeError('ShieldGovernance: reason is required');
    let proposer: string | null = null;
    try {
      proposer = this.opts.identity.authenticate(credential);
    } catch {
      proposer = null;
    }
    if (typeof proposer !== 'string' || !/^[A-Za-z0-9_.:@-]{1,128}$/.test(proposer)) throw new Error('ShieldGovernance: proposer credential is not valid');
    if (this.approverIds.has(proposer)) throw new Error('ShieldGovernance: an approver cannot propose shields');
    const id = `shp_${randomBytes(12).toString('hex')}`;
    // shirudo names the upatch after the source file, so each proposal gets its own directory.
    const dir = path.join(path.resolve(this.opts.workDir), id);
    fs.mkdirSync(dir, { mode: 0o700 });
    const sourceFile = path.join(dir, `${name}.bpf.c`);
    fs.writeFileSync(sourceFile, source, { mode: 0o600, flag: 'wx' });
    const p: ShieldProposal = { id, name, proposer, sourceSha256: createHash('sha256').update(source, 'utf8').digest('hex'), sourceFile, reason };
    this.proposals.set(id, p);
    this.finality.check(this.approvalSubject(p));
    this.emit('proposed', p, proposer, reason);
    return { ...p };
  }

  /** Add an approver's signed approval (`signStageApproval(gov.approvalSubject(p), approverId, key)`). */
  approve(proposalId: string, approval: StageApproval): number {
    const p = this.get(proposalId);
    const { count, approver } = this.finality.approveVerified(this.approvalSubject(p), approval);
    this.emit('approved', p, approver);
    return count;
  }

  /** Refuse a proposal (operator or sentry); latched. */
  refuse(proposalId: string, by: { role: 'operator' | 'sentry'; id: string }, reason: string): void {
    const p = this.get(proposalId);
    this.finality.veto(this.approvalSubject(p), by, reason);
    this.emit('refused', p, `${by.role}:${by.id}`, reason);
  }

  /**
   * Build and sign the approved shield on the operator host. Refuses until
   * the review window passed and k approvals are in, and if the source file
   * changed since the proposal.
   */
  build(proposalId: string, opts: { keysDir: string; vmlinuxHeader: string }): BuiltShield {
    const p = this.get(proposalId);
    const gate = this.finality.check(this.approvalSubject(p));
    if (!gate.allow) throw new Error(`ShieldGovernance: ${gate.reason}`);
    const current = createHash('sha256').update(fs.readFileSync(p.sourceFile)).digest('hex');
    if (current !== p.sourceSha256) throw new Error('ShieldGovernance: source changed after approval');
    const artifact = path.join(path.dirname(p.sourceFile), `${p.name}.upatch`);
    const built = this.opts.run(['build', p.sourceFile, '--keys-dir', safeArg(opts.keysDir, 'keysDir'), '--vmlinux', safeArg(opts.vmlinuxHeader, 'vmlinuxHeader'), '-o', artifact]);
    if (built.status !== 0) throw new Error(`ShieldGovernance: shirudo build failed: ${built.stderr.trim().slice(0, 300)}`);
    const info = this.opts.run(['upatch', 'info', '--json', artifact]);
    let payload = '';
    try {
      payload = String((JSON.parse(info.stdout) as { payload_sha256?: unknown }).payload_sha256 ?? '');
    } catch {
      payload = '';
    }
    if (info.status !== 0 || !HEX64.test(payload)) throw new Error('ShieldGovernance: could not read the artifact payload digest');
    const out: BuiltShield = { proposalId: p.id, artifact, payloadSha256: payload.toLowerCase() };
    this.emit('built', p, undefined, out.payloadSha256);
    return out;
  }

  /**
   * Register value the target must attest after loading `shields` on top of
   * its enrolled certificates (`shirudo attest predict`). Feed it to
   * {@link ShirudoAttestationVerifier} and the lease policy's measurements.
   */
  predictChain(certFiles: readonly string[], events: readonly { op: 'load' | 'unload'; name: string; payloadSha256: string }[]): string {
    if (!Array.isArray(certFiles) || certFiles.length === 0) throw new TypeError('ShieldGovernance.predictChain: certificates are required');
    const args = ['attest', 'predict', ...certFiles.map((c) => `--cert=${safeArg(c, 'cert')}`)];
    for (const e of events) {
      if ((e.op !== 'load' && e.op !== 'unload') || !NAME.test(e.name) || !HEX64.test(e.payloadSha256)) throw new TypeError('ShieldGovernance.predictChain: invalid event');
      args.push(`--event=${e.op}:${e.name}=${e.payloadSha256.toLowerCase()}`);
    }
    const r = this.opts.run(args);
    const m = /^register_after_events:\s*([0-9a-f]{64})\s*$/im.exec(r.stdout);
    if (r.status !== 0 || !m) throw new Error('ShieldGovernance: shirudo attest predict failed');
    return m[1].toLowerCase();
  }

  private get(id: string): ShieldProposal {
    const p = this.proposals.get(id);
    if (!p) throw new Error('ShieldGovernance: unknown proposal');
    return p;
  }

  private emit(action: ShieldEvent['action'], p: ShieldProposal, by?: string, reason?: string): void {
    try {
      this.opts.onEvent?.({ at: this.now(), action, proposalId: p.id, name: p.name, by, reason });
    } catch {
      // Audit sinks never break the decision.
    }
  }
}
