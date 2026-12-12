/**
 * Perpetual Runtime — durable lease-authority state.
 *
 * Revocations, the stop latch, pause, spend, lease sequence numbers,
 * checkpoints, and runtime key rotations must survive a restart, or
 * restarting the authority would undo a stop. The state file is:
 *
 * - **signed** by the authority's own (hybrid post-quantum) key, so a
 *   tampered file or one from another authority is rejected;
 * - **anchored** (optional) in an extend-only register such as a TPM PCR:
 *   every save extends `H(state)`, so an older copy put back in place no
 *   longer replays to the register;
 * - **written atomically** (temp file, fsync, rename).
 *
 * Loading never trusts a file it cannot verify: the authority then starts
 * paused and latched until an operator resumes it (see `LeaseAuthority`).
 *
 * @module PerpetualAuthorityState
 */

import * as fs from 'fs';
import * as path from 'path';
import { randomBytes } from 'crypto';
import { canonicalHash } from '../asi/canonical';
import { algOf, isSignatureAlg, type PublicKeyLike, type SignatureAlg } from '../pq-crypto';
import { readBounded } from './files';
import { keyIdOf, signWith, verifyCanonical, type SigningKeyPair, type Signer } from './signing';
import { pcrExtend, type MeasurementAnchor } from './tpm-anchor';
import type { MonotonicCounter } from './tpm-counter';

/** Where and how a lease authority keeps its state. */
export interface AuthorityStateOptions {
  /** State file; keep it in a directory only the authority's OS user can write */
  file: string;
  /**
   * First start: create the state when the file does not exist. Without it,
   * a missing file starts the authority paused (it may have been deleted).
   */
  init?: boolean;
  /**
   * Extend-only register (e.g. `Tpm2ToolsAnchor` on a dedicated PCR in 0–15)
   * that detects an older state file put back in place. Must be synchronous.
   * The register resets at reboot, so the authority then starts paused.
   */
  anchor?: MeasurementAnchor;
  /**
   * Increment-only counter (e.g. `Tpm2NvCounter`) bumped before every save
   * that changes stop-relevant state; the state records its value and a load
   * must match it. Survives reboots, unlike `anchor`.
   */
  counter?: MonotonicCounter;
}

/** Largest state file read (bytes). */
export const AUTHORITY_STATE_MAX_BYTES = 64 * 1024 * 1024;

interface StoredState {
  v: 'nai-authority-state-v1';
  generation: number;
  savedAt: number;
  authorityKeyId: string;
  /** Anchor register value before this state was extended into it */
  anchorBefore?: string;
  /** Monotonic counter value when this state was saved */
  epoch?: number;
  /** Hash of the stop-relevant part of `data` */
  stopDigest?: string;
  data: unknown;
}

interface StateFile {
  state: StoredState;
  alg: SignatureAlg;
  keyId: string;
  signature: string;
}

/** Outcome of {@link loadAuthorityState}. */
export type LoadedAuthorityState =
  /** `note` explains an accepted anchor reset (reboot) covered by the counter */
  | { status: 'ok'; data: unknown; generation: number; epoch?: number; stopDigest?: string; note?: string }
  | { status: 'missing' }
  /**
   * `data` is present when the file is authentic (signed by this authority)
   * but failed the anchor or counter check: it is a real past state, so
   * callers restore it and latch on top rather than discard it.
   */
  | { status: 'fault'; reason: string; data?: unknown; generation?: number };

const ZERO_REGISTER = '0'.repeat(64);

function readCounter(counter: MonotonicCounter): number {
  const v = counter.read();
  if (!Number.isSafeInteger(v) || v < 0) throw new TypeError('authority state counter must synchronously return a non-negative integer');
  return v;
}

function readAnchor(anchor: MeasurementAnchor): string {
  const v = anchor.read();
  if (typeof v !== 'string') throw new TypeError('authority state anchor must be synchronous');
  return v;
}

/** Validate state options; throws on anything unusable. */
export function checkAuthorityStateOptions(opts: AuthorityStateOptions): AuthorityStateOptions {
  if (!opts || typeof opts.file !== 'string' || opts.file.length === 0 || opts.file.includes('\0')) throw new TypeError('authority state: file is required');
  if (opts.anchor !== undefined && (typeof opts.anchor.read !== 'function' || typeof opts.anchor.extend !== 'function')) throw new TypeError('authority state: anchor must have read() and extend()');
  if (opts.counter !== undefined && (typeof opts.counter.read !== 'function' || typeof opts.counter.increment !== 'function')) throw new TypeError('authority state: counter must have read() and increment()');
  return { ...opts, file: path.resolve(opts.file) };
}

/**
 * Read and verify the state file. Anything that cannot be verified is a
 * `fault` (never silently ignored); a file that does not exist is `missing`.
 */
export function loadAuthorityState(opts: AuthorityStateOptions, authorityPublicKey: PublicKeyLike): LoadedAuthorityState {
  let st: fs.Stats;
  try {
    st = fs.lstatSync(opts.file);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { status: 'missing' };
    return { status: 'fault', reason: `state file cannot be read (${(err as Error).message})` };
  }
  if (st.isSymbolicLink() || !st.isFile()) return { status: 'fault', reason: 'state file is not a regular file' };
  let parsed: StateFile;
  try {
    parsed = JSON.parse(readBounded(opts.file, AUTHORITY_STATE_MAX_BYTES)) as StateFile;
  } catch (err) {
    return { status: 'fault', reason: `state file is unreadable (${(err as Error).message})` };
  }
  const s = parsed?.state;
  if (!s || typeof s !== 'object' || s.v !== 'nai-authority-state-v1' || !Number.isSafeInteger(s.generation) || s.generation < 1 || !Number.isFinite(s.savedAt)) {
    return { status: 'fault', reason: 'state file is malformed' };
  }
  const ownId = keyIdOf(authorityPublicKey);
  if (s.authorityKeyId !== ownId || parsed.keyId !== ownId) return { status: 'fault', reason: 'state file belongs to another authority key' };
  if (!isSignatureAlg(parsed.alg) || parsed.alg !== algOf(authorityPublicKey) || typeof parsed.signature !== 'string') return { status: 'fault', reason: 'state file signature is malformed' };
  if (!verifyCanonical(s, parsed.signature, authorityPublicKey, parsed.alg)) return { status: 'fault', reason: 'state file signature is invalid (tampered)' };
  const authentic = { data: s.data, generation: s.generation };
  if (opts.counter) {
    if (!Number.isSafeInteger(s.epoch) || (s.epoch as number) < 0 || typeof s.stopDigest !== 'string') return { status: 'fault', reason: 'state file has no counter epoch, but a counter is configured', ...authentic };
    let counter: number;
    try {
      counter = readCounter(opts.counter);
    } catch (err) {
      return { status: 'fault', reason: `monotonic counter cannot be read (${(err as Error).message})`, ...authentic };
    }
    if (counter !== s.epoch) {
      return {
        status: 'fault',
        reason: counter > (s.epoch as number)
          ? `state file epoch ${s.epoch} is behind the counter (${counter}): an older copy was restored, or a save was interrupted`
          : `counter (${counter}) is behind the state file epoch ${s.epoch}: the counter was reset or replaced`,
        ...authentic,
      };
    }
  }
  let note: string | undefined;
  if (opts.anchor) {
    if (typeof s.anchorBefore !== 'string' || !/^[0-9a-f]{64}$/.test(s.anchorBefore)) return { status: 'fault', reason: 'state file was not anchored, but an anchor is configured', ...authentic };
    let register: string;
    try {
      register = readAnchor(opts.anchor);
    } catch (err) {
      return { status: 'fault', reason: `anchor register cannot be read (${(err as Error).message})`, ...authentic };
    }
    if (pcrExtend(s.anchorBefore, canonicalHash(s)) !== register) {
      // A reset register (reboot) is expected; the counter already proved no stop was rolled back.
      if (!opts.counter || register !== ZERO_REGISTER) {
        return { status: 'fault', reason: 'state file does not match the anchor register (an older copy was restored, the host rebooted, or something else extended the register)', ...authentic };
      }
      note = 'anchor register was reset (reboot); stop state verified by the monotonic counter, re-anchoring';
    }
  }
  return { status: 'ok', data: s.data, generation: s.generation, ...(opts.counter ? { epoch: s.epoch, stopDigest: s.stopDigest } : {}), ...(note ? { note } : {}) };
}

/**
 * Sign and atomically write the state, then extend the anchor. With a
 * counter, `stop` is required: the counter is incremented *before* the write
 * whenever `stop.digest` differs from `stop.previous`, and the new value is
 * recorded (and returned). A crash between steps leaves file, counter, and
 * register out of step, which the next load reports as a fault (fail closed).
 */
export function saveAuthorityState(
  opts: AuthorityStateOptions,
  key: SigningKeyPair | Signer,
  data: unknown,
  generation: number,
  now: number,
  stop?: { digest: string; previous?: string | null },
): { epoch?: number } {
  let epoch: number | undefined;
  if (opts.counter) {
    if (!stop || typeof stop.digest !== 'string') throw new TypeError('authority state: a counter needs the stop digest');
    if (stop.previous !== stop.digest) opts.counter.increment();
    epoch = readCounter(opts.counter);
  }
  const state: StoredState = {
    v: 'nai-authority-state-v1',
    generation,
    savedAt: now,
    authorityKeyId: keyIdOf(key.publicKey),
    ...(opts.anchor ? { anchorBefore: readAnchor(opts.anchor) } : {}),
    ...(epoch !== undefined && stop ? { epoch, stopDigest: stop.digest } : {}),
    data,
  };
  const { alg, keyId, signature } = signWith(state, key, 'authority');
  const body: StateFile = { state, alg, keyId, signature };
  const dir = path.dirname(opts.file);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir, `.${path.basename(opts.file)}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`);
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try {
    fs.writeSync(fd, JSON.stringify(body));
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try {
    fs.renameSync(tmp, opts.file);
  } catch (err) {
    fs.rmSync(tmp, { force: true });
    throw err;
  }
  // Make the rename itself durable, so a power loss cannot bring back the previous state.
  if (process.platform !== 'win32') {
    const dfd = fs.openSync(dir, 'r');
    try {
      fs.fsyncSync(dfd);
    } finally {
      fs.closeSync(dfd);
    }
  }
  if (opts.anchor) {
    const r = opts.anchor.extend(canonicalHash(state));
    if (r !== undefined) throw new TypeError('authority state anchor must be synchronous');
  }
  return epoch !== undefined ? { epoch } : {};
}

/**
 * Copy a state file that cannot be used aside for inspection (the original
 * stays until the next successful save replaces it), returning the copy's path.
 */
export function quarantineAuthorityState(opts: AuthorityStateOptions, now: number): string | null {
  const target = `${opts.file}.rejected-${now}`;
  try {
    // Never follow a planted symlink into another file.
    if (!fs.lstatSync(opts.file).isFile()) return null;
    fs.copyFileSync(opts.file, target, fs.constants.COPYFILE_EXCL);
    return target;
  } catch {
    return null;
  }
}
