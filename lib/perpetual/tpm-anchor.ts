/**
 * Perpetual Runtime — hardware-anchored audit (Phase 9.1).
 *
 * A signed Merkle tree head proves what the log said when it was signed —
 * but whoever holds the log key could re-sign a rewritten history. Anchoring
 * fixes that in hardware: periodically, the tree head is *extended* into a
 * TPM PCR (`pcr = SHA-256(pcr ‖ digest)`). PCRs 0–15 cannot be set or
 * reset, only extended (or reset at reboot), so a rewritten log can no
 * longer replay to the value the TPM holds. PCRs 16 and 23 can be reset by
 * any local process and are refused by default.
 *
 * - {@link AnchoredAuditLog.anchor} extends `H("nai-anchor-v1" ‖ size ‖ root)`
 *   and appends the entry to a journal kept by the operator.
 * - {@link verifyAnchorJournal} replays the journal to the PCR value, checks
 *   sizes only grow, and checks each journaled root against the log
 *   (directly, or by RFC 9162 consistency proofs).
 *
 * Backends: {@link Tpm2ToolsAnchor} (tpm2-tools, no shell, injectable runner)
 * and {@link SoftwareAnchor} (in-memory — tests and development only; it
 * gives no hardware guarantee). Use a PCR in 0–15 your platform does not
 * otherwise extend, and quote it with your attestation flow to prove its
 * value remotely.
 *
 * @module PerpetualTpmAnchor
 */

import { spawnSync } from 'child_process';
import { requireProgram } from '../program-path';
import { createHash } from 'crypto';
import { verifyConsistency } from './merkle-audit';

const HEX64 = /^[0-9a-f]{64}$/;
const ZERO = '0'.repeat(64);

/** Something that holds an extend-only measurement register. */
export interface MeasurementAnchor {
  readonly id: string;
  /** Extend the register with a 32-byte digest (hex) */
  extend(digestHex: string): void | Promise<void>;
  /** Current register value (hex) */
  read(): string | Promise<string>;
}

/** PCR extend: `SHA-256(previous ‖ digest)`. */
export function pcrExtend(previousHex: string, digestHex: string): string {
  if (!HEX64.test(previousHex) || !HEX64.test(digestHex)) throw new TypeError('pcrExtend: values must be 32-byte hex');
  return createHash('sha256').update(Buffer.from(previousHex, 'hex')).update(Buffer.from(digestHex, 'hex')).digest('hex');
}

/** Digest anchored for a tree head. */
export function anchorDigest(size: number, rootHex: string): string {
  if (!Number.isSafeInteger(size) || size < 0 || !HEX64.test(rootHex)) throw new TypeError('anchorDigest: invalid size or root');
  return createHash('sha256').update(`nai-anchor-v1\0${size}\0${rootHex}`, 'utf8').digest('hex');
}

/** In-memory anchor for tests and development. Gives no hardware guarantee. */
export class SoftwareAnchor implements MeasurementAnchor {
  readonly id = 'software';
  private value: string;
  constructor(initial: string = ZERO) {
    if (!HEX64.test(initial)) throw new TypeError('SoftwareAnchor: initial value must be 32-byte hex');
    this.value = initial;
  }
  extend(digestHex: string): void {
    this.value = pcrExtend(this.value, digestHex);
  }
  read(): string {
    return this.value;
  }
}

/** Runs a program without a shell; returns stdout or throws. */
export type CommandRunner = (command: string, args: readonly string[]) => string;

const defaultRunner: CommandRunner = (command, args) => {
  const r = spawnSync(requireProgram(command, {}, `${command} failed`), [...args], { argv0: command, encoding: 'utf8', timeout: 15_000, maxBuffer: 64 * 1024, windowsHide: true, shell: false });
  if (r.error || r.status !== 0) throw new Error(`${command} failed: ${r.error ? r.error.message : (r.stderr || `exit ${r.status}`).toString().trim()}`);
  return r.stdout;
};

/** PCRs a locality-0 process can reset with `TPM2_PCR_Reset` (PC Client profile): 16 (debug) and 23 (application). */
const RESETTABLE_PCRS = new Set([16, 23]);

/**
 * Why `pcr` cannot anchor anything, or `null` for 0–15, which only a reboot
 * resets: 16 and 23 can be reset by any process that reaches the TPM, and
 * 17–22 by a dynamic launch.
 */
export function anchorPcrProblem(pcr: number): string | null {
  if (!Number.isInteger(pcr) || pcr < 0 || pcr > 23) return 'not a PCR (0–23)';
  if (RESETTABLE_PCRS.has(pcr)) return `PCR ${pcr} can be reset without a reboot`;
  return pcr >= 17 ? `PCR ${pcr} belongs to dynamic launch (DRTM), which resets it without a reboot` : null;
}

/** Whether any process that reaches the TPM can reset this PCR without a reboot (16 and 23). */
export function isResettablePcr(pcr: number): boolean {
  return RESETTABLE_PCRS.has(pcr);
}

/**
 * TPM 2.0 PCR (SHA-256 bank) through tpm2-tools (`tpm2_pcrextend`, `tpm2_pcrread`).
 *
 * The PCR must be given explicitly. PCRs 16 and 23 are refused: any process
 * that reaches the TPM can reset them, re-anchor a forged log from zero, and
 * make it replay. Use a PCR in 0–15 your platform does not otherwise extend
 * (those reset only at reboot), and record the value read at start-up.
 * `allowResettablePcr: true` lifts the restriction for development only.
 */
export class Tpm2ToolsAnchor implements MeasurementAnchor {
  readonly id: string;
  private readonly runner: CommandRunner;

  constructor(private readonly opts: { pcr: number; toolsDir?: string; runner?: CommandRunner; allowResettablePcr?: boolean }) {
    const pcr = opts?.pcr;
    if (!Number.isInteger(pcr) || pcr < 0 || pcr > 23) throw new TypeError('Tpm2ToolsAnchor: pcr must be given (0–23)');
    if (pcr >= 17 && pcr <= 22) throw new TypeError('Tpm2ToolsAnchor: PCRs 17–22 belong to dynamic launch (DRTM) and cannot be extended from locality 0');
    if (RESETTABLE_PCRS.has(pcr) && opts.allowResettablePcr !== true) throw new TypeError(`Tpm2ToolsAnchor: PCR ${pcr} can be reset without a reboot, so a forged log could be re-anchored; use a PCR in 0–15 (or allowResettablePcr for development)`);
    if (opts.toolsDir !== undefined && (typeof opts.toolsDir !== 'string' || opts.toolsDir.includes('\0'))) throw new TypeError('Tpm2ToolsAnchor: invalid toolsDir');
    this.opts = { ...opts, pcr };
    this.id = `tpm2:sha256:${pcr}`;
    this.runner = opts.runner ?? defaultRunner;
  }

  private tool(name: string): string {
    return this.opts.toolsDir ? `${this.opts.toolsDir.replace(/[\\/]+$/, '')}/${name}` : name;
  }

  extend(digestHex: string): void {
    if (!HEX64.test(digestHex)) throw new TypeError('Tpm2ToolsAnchor.extend: digest must be 32-byte hex');
    this.runner(this.tool('tpm2_pcrextend'), [`${this.opts.pcr}:sha256=${digestHex}`]);
  }

  read(): string {
    const out = this.runner(this.tool('tpm2_pcrread'), [`sha256:${this.opts.pcr}`]);
    const m = new RegExp(`^\\s*${this.opts.pcr}\\s*:\\s*0x([0-9A-Fa-f]{64})\\s*$`, 'm').exec(out);
    if (!m) throw new Error('Tpm2ToolsAnchor: could not parse tpm2_pcrread output');
    return m[1].toLowerCase();
  }
}

/** One anchored tree head. */
export interface AnchorJournalEntry {
  v: 'nai-anchor-v1';
  size: number;
  root: string;
  digest: string;
  /** Register value after this extend */
  pcr: string;
  at: number;
}

/** A log whose roots can be computed at past sizes (structurally `MerkleAuditLog`). */
export interface RootedLog {
  readonly size: number;
  root(size?: number): string;
  consistencyProof?(first: number, second?: number): string[];
}

/** Anchors a Merkle audit log's tree heads into a {@link MeasurementAnchor}. */
export class AnchoredAuditLog {
  private readonly journal: AnchorJournalEntry[] = [];

  /** @param initialPcr  Register value before the first anchor (read it once at start-up and record it) */
  constructor(private readonly log: RootedLog, private readonly anchorBackend: MeasurementAnchor, private readonly initialPcr: string, private readonly now: () => number = Date.now) {
    if (!HEX64.test(initialPcr)) throw new TypeError('AnchoredAuditLog: initialPcr must be 32-byte hex');
  }

  /** Extend the anchor with the current tree head; returns the journal entry to store off-host. */
  async anchor(): Promise<AnchorJournalEntry> {
    const size = this.log.size;
    const last = this.journal[this.journal.length - 1];
    if (last && size < last.size) throw new Error('AnchoredAuditLog: log shrank since the last anchor');
    const root = this.log.root(size);
    const digest = anchorDigest(size, root);
    const before = await this.anchorBackend.read();
    const expectedBefore = last ? last.pcr : this.initialPcr;
    if (before !== expectedBefore) throw new Error('AnchoredAuditLog: anchor register changed outside this log (another writer, or a reboot)');
    await this.anchorBackend.extend(digest);
    const pcr = await this.anchorBackend.read();
    if (pcr !== pcrExtend(before, digest)) throw new Error('AnchoredAuditLog: anchor register did not extend as expected');
    const entry: AnchorJournalEntry = { v: 'nai-anchor-v1', size, root, digest, pcr, at: this.now() };
    this.journal.push(entry);
    return { ...entry };
  }

  /** Copy of the journal. */
  entries(): AnchorJournalEntry[] {
    return this.journal.map((e) => ({ ...e }));
  }
}

/**
 * Verify a journal against the anchor's current register and the log.
 * Returns the reason it fails, or `null`. Roots must be checked one of two
 * ways: with `log`, each root is compared directly; with
 * `consistencyProofs[i]` (proof from entry i to i+1), a verifier holding only
 * the journal checks the history only grew — a proof is then required for
 * every step that grows a non-empty log. With neither, verification fails.
 */
export function verifyAnchorJournal(
  journal: readonly AnchorJournalEntry[],
  registerValue: string,
  initialPcr: string,
  opts: { log?: RootedLog; consistencyProofs?: readonly (readonly string[])[] } = {},
): string | null {
  if (!Array.isArray(journal)) return 'journal must be an array';
  if (!HEX64.test(registerValue) || !HEX64.test(initialPcr)) return 'register values must be 32-byte hex';
  if (!opts.log && !opts.consistencyProofs) return 'nothing to check the anchored roots against (pass the log or consistency proofs)';
  if (opts.consistencyProofs !== undefined && !Array.isArray(opts.consistencyProofs)) return 'consistencyProofs must be an array';
  let pcr = initialPcr;
  let prev: AnchorJournalEntry | null = null;
  for (const [i, e] of journal.entries()) {
    if (!e || e.v !== 'nai-anchor-v1' || !Number.isSafeInteger(e.size) || !HEX64.test(String(e.root))) return `entry ${i}: malformed`;
    if (e.digest !== anchorDigest(e.size, e.root)) return `entry ${i}: digest does not match its size and root`;
    pcr = pcrExtend(pcr, e.digest);
    if (e.pcr !== pcr) return `entry ${i}: register value does not replay`;
    if (prev) {
      if (e.size < prev.size) return `entry ${i}: log shrank`;
      if (opts.consistencyProofs && prev.size > 0 && e.size > prev.size) {
        const proof = opts.consistencyProofs[i - 1];
        if (!Array.isArray(proof)) return `entry ${i}: consistency proof missing`;
        if (!verifyConsistency(prev.size, e.size, prev.root, e.root, proof)) return `entry ${i}: history was rewritten (consistency proof fails)`;
      }
      if (e.size === prev.size && e.root !== prev.root) return `entry ${i}: same size, different root`;
    }
    if (opts.log) {
      if (e.size > opts.log.size) return `entry ${i}: log is shorter than the anchored size`;
      if (opts.log.root(e.size) !== e.root) return `entry ${i}: log no longer matches the anchored root (rewritten)`;
    }
    prev = e;
  }
  if (pcr !== registerValue) return 'journal does not replay to the anchor register (entries missing or forged)';
  return null;
}
