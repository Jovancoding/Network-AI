/**
 * Perpetual Runtime — split hybrid signer (Phase 6.11).
 *
 * Builds a hybrid post-quantum signature from two independently held halves,
 * so keys can live in hardware that supports only one of the algorithms:
 *
 * - **Ed25519 half** — an in-memory key or an external program (HSM, YubiKey,
 *   TPM, cloud KMS wrapper). The program receives `ed25519Prefix ‖ message` on
 *   stdin and writes a 64-byte signature (raw or hex) on stdout.
 * - **Post-quantum half** — a seed held by this process or an external
 *   program (e.g. a KMS with ML-DSA support). The program receives the message
 *   on stdin, must sign it with the scheme's context string (see
 *   `hybridSchemeParams`), and writes the signature (raw or hex) on stdout.
 *
 * Every assembled signature is verified against the hybrid public key before
 * it is returned; anything else throws (fail closed). No shell is used.
 *
 * @module PerpetualHybridSigner
 */

import { spawnSync } from 'child_process';
import { requireProgram } from '../program-path';
import { sign, type KeyObject } from 'crypto';
import {
  hybridSchemeParams,
  isHybridPublicKey,
  keyIdOf,
  signPostQuantumHalf,
  verifyBytes,
  type HybridPublicKey,
} from '../pq-crypto';
import type { Signer } from './signing';

/** An external signing program. */
export interface SignerProgram {
  command: string;
  args?: readonly string[];
}

/** Options for {@link SplitHybridSigner}. */
export interface SplitHybridSignerOptions {
  /** The hybrid public key the two halves must add up to */
  publicKey: HybridPublicKey;
  /** Ed25519 half: an in-memory private key, or a program */
  ed25519: { privateKey: KeyObject } | SignerProgram;
  /** Post-quantum half: a seed held in this process, or a program */
  pq: { seed: Uint8Array } | SignerProgram;
  /** Per-program timeout (default 30 s; SLH-DSA signing takes ~1.5 s in JS) */
  timeoutMs?: number;
}

function checkProgram(p: SignerProgram, label: string): void {
  if (typeof p.command !== 'string' || p.command.length === 0 || p.command.includes('\0')) throw new TypeError(`${label}: command is required`);
  const args = p.args ?? [];
  if (!Array.isArray(args) || args.some((a) => typeof a !== 'string' || a.includes('\0'))) throw new TypeError(`${label}: args must be strings`);
}

/** Run a signer program: `input` on stdin, exactly `bytes` bytes (raw or hex) expected on stdout. */
export function runSignerProgram(p: SignerProgram, input: Buffer, bytes: number, timeoutMs: number, label: string): Buffer {
  checkProgram(p, label);
  const r = spawnSync(requireProgram(p.command, {}, label), [...(p.args ?? [])], { argv0: p.command, input, timeout: timeoutMs, maxBuffer: bytes * 2 + 64, windowsHide: true, shell: false });
  if (r.error || r.status !== 0) throw new Error(`${label}: signer exited ${r.error ? r.error.message : `with status ${r.status}`}`);
  const out = r.stdout as Buffer;
  const text = out.toString('latin1').trim();
  const sig = text.length === bytes * 2 && /^[0-9a-f]+$/i.test(text) ? Buffer.from(text, 'hex') : out;
  if (sig.length !== bytes) throw new Error(`${label}: signer returned ${sig.length} bytes, expected ${bytes}`);
  return sig;
}

/**
 * {@link Signer} that assembles a hybrid signature from separately held
 * Ed25519 and post-quantum halves. Use it in-process (e.g. as a
 * `LeaseAuthority` `authorityKey`), or through `network-ai perpetual
 * hybrid-sign` as a `--signer-cmd` program.
 */
export class SplitHybridSigner implements Signer {
  readonly keyId: string;
  readonly publicKey: HybridPublicKey;
  private readonly timeoutMs: number;

  constructor(private readonly options: SplitHybridSignerOptions) {
    if (!isHybridPublicKey(options?.publicKey)) throw new TypeError('SplitHybridSigner: publicKey must be a hybrid public key');
    const ed = options.ed25519 as { privateKey?: KeyObject } & Partial<SignerProgram>;
    if (ed?.privateKey !== undefined) {
      if (ed.privateKey.asymmetricKeyType !== 'ed25519' || ed.privateKey.type !== 'private') throw new TypeError('SplitHybridSigner: ed25519.privateKey must be an Ed25519 private key');
    } else {
      checkProgram(ed as SignerProgram, 'SplitHybridSigner ed25519');
    }
    const pq = options.pq as { seed?: Uint8Array } & Partial<SignerProgram>;
    const params = hybridSchemeParams(options.publicKey.scheme);
    if (pq?.seed !== undefined) {
      if (!(pq.seed instanceof Uint8Array) || pq.seed.length !== params.pqSeedBytes) throw new TypeError(`SplitHybridSigner: pq.seed must be ${params.pqSeedBytes} bytes`);
    } else {
      checkProgram(pq as SignerProgram, 'SplitHybridSigner pq');
    }
    this.publicKey = options.publicKey;
    this.keyId = keyIdOf(options.publicKey);
    this.timeoutMs = options.timeoutMs ?? 30_000;
  }

  sign(data: Buffer): Buffer {
    const params = hybridSchemeParams(this.publicKey.scheme);
    const edInput = Buffer.concat([params.ed25519Prefix, data]);
    const ed = 'privateKey' in this.options.ed25519
      ? sign(null, edInput, this.options.ed25519.privateKey)
      : runSignerProgram(this.options.ed25519, edInput, 64, this.timeoutMs, 'SplitHybridSigner ed25519');
    const pq = 'seed' in this.options.pq
      ? signPostQuantumHalf(this.publicKey.scheme, this.options.pq.seed, data)
      : runSignerProgram(this.options.pq, data, params.pqSignatureBytes, this.timeoutMs, 'SplitHybridSigner pq');
    const sig = Buffer.concat([ed, pq]);
    if (!verifyBytes(data, sig, this.publicKey)) throw new Error('SplitHybridSigner: assembled signature does not verify against the public key');
    return sig;
  }
}
