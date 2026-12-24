/**
 * Perpetual Runtime — monotonic counters for authority state (Phase 15.3).
 *
 * A PCR anchor detects an older state file put back in place, but PCRs reset
 * at reboot, so an anchored authority starts paused after every reboot. A TPM
 * NV counter (`nt=counter`) only ever goes up and survives reboots. The
 * authority increments it *before* saving any change that stops or narrows
 * work (pause, latch, revocations, stopped runs, tightening, new policy,
 * operator-key rotation) and records the value in the signed state. On load
 * the two must match, so a restored copy from before a stop is refused even
 * after a reboot; with a PCR anchor as well, the PCR still covers changes
 * between stops (e.g. spend) until the next reboot.
 *
 * Keep the agent user out of the `tss` group (posture check
 * `agent-user-in-tss`): anything that can reach the TPM can increment the
 * counter (which only fails closed) or extend the PCR.
 *
 * Provision once, as the authority's OS user:
 *
 * ```sh
 * tpm2_nvdefine 0x01500016 -C o -s 8 -a "ownerread|ownerwrite|nt=counter|orderly"
 * tpm2_nvincrement -C o 0x01500016   # a counter cannot be read until it was incremented once
 * ```
 *
 * @module PerpetualTpmCounter
 */

import { spawnSync } from 'child_process';
import { requireProgram } from '../program-path';

/** An increment-only counter. Both calls must be synchronous. */
export interface MonotonicCounter {
  readonly id: string;
  read(): number;
  increment(): void;
}

/** In-memory counter for tests and development. Gives no hardware guarantee. */
export class SoftwareCounter implements MonotonicCounter {
  readonly id = 'software-counter';
  constructor(private value = 0) {
    if (!Number.isSafeInteger(value) || value < 0) throw new TypeError('SoftwareCounter: initial value must be a non-negative integer');
  }
  read(): number {
    return this.value;
  }
  increment(): void {
    this.value += 1;
  }
}

/** Runs a program without a shell and returns raw stdout, or throws. */
export type BinaryCommandRunner = (command: string, args: readonly string[]) => Buffer;

const defaultRunner: BinaryCommandRunner = (command, args) => {
  const r = spawnSync(requireProgram(command, {}, `${command} failed`), [...args], { argv0: command, timeout: 15_000, maxBuffer: 64 * 1024, windowsHide: true, shell: false });
  if (r.error || r.status !== 0) throw new Error(`${command} failed: ${r.error ? r.error.message : (r.stderr?.toString() || `exit ${r.status}`).trim()}`);
  return Buffer.isBuffer(r.stdout) ? r.stdout : Buffer.from(String(r.stdout ?? ''));
};

/** Owner-range NV indices (`TPM_HT_NV_INDEX`). */
const NV_MIN = 0x01000000;
const NV_MAX = 0x01ffffff;

/**
 * TPM 2.0 NV counter through tpm2-tools (`tpm2_nvincrement`, `tpm2_nvread`).
 * `hierarchy` is the authorization used: `o` (owner, default), `p`
 * (platform), or `index` (the index's own auth value).
 */
export class Tpm2NvCounter implements MonotonicCounter {
  readonly id: string;
  private readonly index: string;
  private readonly auth: string;
  private readonly runner: BinaryCommandRunner;

  constructor(private readonly opts: { nvIndex: number; hierarchy?: 'o' | 'p' | 'index'; toolsDir?: string; runner?: BinaryCommandRunner }) {
    const nv = opts?.nvIndex;
    if (!Number.isInteger(nv) || nv < NV_MIN || nv > NV_MAX) throw new TypeError('Tpm2NvCounter: nvIndex must be an NV index in 0x01000000–0x01FFFFFF');
    const h = opts.hierarchy ?? 'o';
    if (h !== 'o' && h !== 'p' && h !== 'index') throw new TypeError('Tpm2NvCounter: hierarchy must be o, p, or index');
    if (opts.toolsDir !== undefined && (typeof opts.toolsDir !== 'string' || /[\0\r\n]/.test(opts.toolsDir))) throw new TypeError('Tpm2NvCounter: invalid toolsDir');
    this.index = `0x${nv.toString(16).padStart(8, '0')}`;
    this.auth = h === 'index' ? this.index : h;
    this.id = `tpm2:nv:${this.index}`;
    this.runner = opts.runner ?? defaultRunner;
  }

  private tool(name: string): string {
    return this.opts.toolsDir ? `${this.opts.toolsDir.replace(/[\\/]+$/, '')}/${name}` : name;
  }

  read(): number {
    const out = this.runner(this.tool('tpm2_nvread'), ['-C', this.auth, '-s', '8', this.index]);
    if (!Buffer.isBuffer(out) || out.length !== 8) throw new Error('Tpm2NvCounter: tpm2_nvread did not return 8 bytes (is the index a counter, incremented at least once?)');
    const v = out.readBigUInt64BE(0);
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('Tpm2NvCounter: counter exceeds the safe integer range');
    return Number(v);
  }

  increment(): void {
    this.runner(this.tool('tpm2_nvincrement'), ['-C', this.auth, this.index]);
  }
}
