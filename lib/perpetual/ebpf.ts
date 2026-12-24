/**
 * Perpetual Runtime — kernel-level network cut-off with operator-signed eBPF
 * programs (Phase 15.6).
 *
 * Stopping a run's processes is not enough if a socket it already opened
 * stays up. A cut-off attaches BPF programs to the run's cgroup that refuse
 * new connections (`cgroup/connect4`, `cgroup/connect6`, optionally
 * `cgroup/sendmsg4|6` for UDP and `cgroup_skb/egress` for everything else)
 * and then destroys the sockets the run already holds (`iter/tcp` with
 * `bpf_sock_destroy`, Linux 6.5+).
 *
 * Network-AI does not ship or compile BPF objects and adds no dependency on
 * libbpf: bring a {@link BpfLoader} (for example a small helper around
 * `bpftool` or libbpf running as root, outside the agent's reach). What this
 * module guarantees is that only objects the operator signed are loaded: the
 * manifest pins each object's SHA-256, the bytes are hashed once, and *those
 * same bytes* are handed to the loader (no re-read between check and load).
 *
 * @module PerpetualEbpf
 */

import { createHash } from 'crypto';
import * as fs from 'fs';
import { isIP } from 'net';
import * as path from 'path';
import { algOf } from '../pq-crypto';
import { ensureKey, keyIdOf, signWith, verifyCanonical, type PublicKeyLike, type SigningKey } from './signing';
import { checkCgroupParent } from './cgroup';

/** BPF program attach points the cut-off understands. */
export type BpfProgramKind = 'cgroup/connect4' | 'cgroup/connect6' | 'cgroup/sendmsg4' | 'cgroup/sendmsg6' | 'cgroup_skb/egress' | 'iter/tcp';

/** All accepted {@link BpfProgramKind} values. */
export const BPF_PROGRAM_KINDS: readonly BpfProgramKind[] = ['cgroup/connect4', 'cgroup/connect6', 'cgroup/sendmsg4', 'cgroup/sendmsg6', 'cgroup_skb/egress', 'iter/tcp'];

/** A BPF object file pinned by the manifest. */
export interface BpfManifestEntry {
  /** Base name of the object file (no directories) */
  file: string;
  /** Lower-case hex SHA-256 of the file */
  sha256: string;
  programs: BpfProgramKind[];
}

/** The operator's list of BPF objects allowed to load. */
export interface BpfManifest {
  v: 'nai-bpf-manifest-v1';
  issuedAt: number;
  objects: BpfManifestEntry[];
}

/** A {@link BpfManifest} with the operator's signature. */
export interface SignedBpfManifest {
  manifest: BpfManifest;
  alg: string;
  keyId: string;
  signature: string;
}

/** An object whose bytes matched the signed manifest. Pass `bytes` to the loader as-is. */
export interface VerifiedBpfObject {
  file: string;
  sha256: string;
  programs: readonly BpfProgramKind[];
  bytes: Buffer;
}

/** A destination the cut-off still allows (for example the lease authority). */
export interface NetworkAllowRule {
  /** Literal IPv4 or IPv6 address (no host names: the cut-off must not depend on DNS) */
  address: string;
  /** 1–65535; omit for any port */
  port?: number;
}

/**
 * Bring-your-own BPF loader. Runs with the privileges needed to attach to
 * the cgroup; it must never be reachable from the agent.
 */
export interface BpfLoader {
  /** Attach the verified programs to the cgroup, allowing only `allow`. */
  attachNetworkCutoff(cgroupPath: string, objects: readonly VerifiedBpfObject[], allow: readonly NetworkAllowRule[]): void | Promise<void>;
  /** Destroy sockets owned by the cgroup; returns how many were closed. */
  destroySockets(cgroupPath: string): number | Promise<number>;
  /** Remove the programs again (operator restore). */
  detach(cgroupPath: string): void | Promise<void>;
}

const MAX_OBJECTS = 16;
const MAX_ALLOW = 16;
/** BPF objects are small; anything bigger is refused. */
export const BPF_OBJECT_MAX_BYTES = 4 * 1024 * 1024;
const SHA256 = /^[0-9a-f]{64}$/;
const BASENAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;

/** Validate a manifest's shape. Throws a `TypeError` describing the first problem. */
export function validateBpfManifest(m: BpfManifest): void {
  if (!m || typeof m !== 'object' || m.v !== 'nai-bpf-manifest-v1') throw new TypeError('BPF manifest: unsupported version');
  if (!Number.isFinite(m.issuedAt) || m.issuedAt <= 0) throw new TypeError('BPF manifest: issuedAt must be a positive timestamp');
  if (!Array.isArray(m.objects) || m.objects.length === 0 || m.objects.length > MAX_OBJECTS) throw new TypeError(`BPF manifest: objects must hold 1–${MAX_OBJECTS} entries`);
  const files = new Set<string>();
  for (const o of m.objects) {
    if (!o || typeof o.file !== 'string' || !BASENAME.test(o.file)) throw new TypeError('BPF manifest: object file must be a plain base name');
    if (files.has(o.file)) throw new TypeError(`BPF manifest: duplicate object ${o.file}`);
    files.add(o.file);
    if (typeof o.sha256 !== 'string' || !SHA256.test(o.sha256)) throw new TypeError(`BPF manifest: ${o.file} needs a lower-case hex sha256`);
    if (!Array.isArray(o.programs) || o.programs.length === 0 || o.programs.some((p) => !BPF_PROGRAM_KINDS.includes(p))) throw new TypeError(`BPF manifest: ${o.file} lists an unknown program kind`);
  }
}

/** Sign a BPF manifest with the operator key (or an operator signer). */
export function signBpfManifest(manifest: BpfManifest, operator: SigningKey): SignedBpfManifest {
  validateBpfManifest(manifest);
  const { alg, keyId, signature } = signWith(manifest, operator, 'operator');
  return { manifest, alg, keyId, signature };
}

/** Verify an operator-signed BPF manifest. Returns the reason it is invalid, or `null`. */
export function verifyBpfManifest(signed: SignedBpfManifest, operatorPublicKey: PublicKeyLike): string | null {
  ensureKey(operatorPublicKey, 'public', 'operatorPublicKey');
  if (!signed || typeof signed !== 'object' || signed.alg !== algOf(operatorPublicKey)) return `BPF manifest is not ${algOf(operatorPublicKey)}-signed`;
  if (signed.keyId !== keyIdOf(operatorPublicKey)) return 'BPF manifest signed by an unknown key';
  if (!verifyCanonical(signed.manifest, signed.signature, operatorPublicKey, signed.alg)) return 'BPF manifest signature invalid';
  try {
    validateBpfManifest(signed.manifest);
  } catch (err) {
    return (err as Error).message;
  }
  return null;
}

/** SHA-256 of a manifest entry's file, for building a manifest. */
export function bpfObjectDigest(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function readObject(file: string): Buffer {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new Error(`${file} is not a regular file`);
    if (st.size > BPF_OBJECT_MAX_BYTES) throw new Error(`${file} is larger than ${BPF_OBJECT_MAX_BYTES} bytes`);
    return fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Verify the manifest, read each object from `dir`, and check its hash.
 * Throws on any mismatch. The returned bytes are the ones that were hashed.
 */
export function loadVerifiedBpfObjects(signed: SignedBpfManifest, operatorPublicKey: PublicKeyLike, dir: string): VerifiedBpfObject[] {
  const reason = verifyBpfManifest(signed, operatorPublicKey);
  if (reason) throw new Error(reason);
  if (typeof dir !== 'string' || !path.isAbsolute(dir) || dir.includes('\0')) throw new TypeError('BPF object directory must be an absolute path');
  return signed.manifest.objects.map((o) => {
    const bytes = readObject(path.join(dir, o.file));
    const sha256 = bpfObjectDigest(bytes);
    if (sha256 !== o.sha256) throw new Error(`BPF object ${o.file} does not match the signed manifest`);
    return { file: o.file, sha256, programs: [...o.programs], bytes };
  });
}

/** Validate allow rules (literal addresses only). */
export function checkNetworkAllowRules(rules: readonly NetworkAllowRule[]): NetworkAllowRule[] {
  if (!Array.isArray(rules) || rules.length > MAX_ALLOW) throw new TypeError(`network allow rules must be an array of at most ${MAX_ALLOW}`);
  return rules.map((r) => {
    if (!r || typeof r.address !== 'string' || isIP(r.address) === 0) throw new TypeError('network allow rule address must be a literal IP address');
    if (r.port !== undefined && (!Number.isInteger(r.port) || r.port < 1 || r.port > 65535)) throw new TypeError('network allow rule port must be 1–65535');
    return r.port === undefined ? { address: r.address } : { address: r.address, port: r.port };
  });
}

/** Where the kernel exposes its type information (needs `CONFIG_DEBUG_INFO_BTF=y`). */
export const KERNEL_BTF_FILE = '/sys/kernel/btf/vmlinux';

/** Whether this kernel exposes BTF, which socket destruction (`bpf_sock_destroy`) and relocatable BPF objects need. */
export function checkBtf(opts: { file?: string; platform?: NodeJS.Platform } = {}): { ok: boolean; detail: string } {
  const file = opts.file ?? KERNEL_BTF_FILE;
  if ((opts.platform ?? process.platform) !== 'linux') return { ok: false, detail: 'the BPF network cut-off needs Linux 6.5 or later' };
  try {
    if (fs.statSync(file).isFile()) return { ok: true, detail: `kernel type information is available (${file})` };
  } catch {
    // Reported below.
  }
  return { ok: false, detail: `${file} is missing: the kernel was built without CONFIG_DEBUG_INFO_BTF, so open sockets cannot be destroyed and relocatable BPF objects cannot load` };
}

/** Constructor options for {@link BpfNetworkCutoff}. */
export interface BpfNetworkCutoffOptions {
  loader: BpfLoader;
  /** From {@link loadVerifiedBpfObjects} */
  objects: readonly VerifiedBpfObject[];
  /** Destinations still allowed after the cut-off (default none) */
  allow?: readonly NetworkAllowRule[];
  /** Allow cgroups outside `/sys/fs/cgroup` (tests only) */
  allowAnyRoot?: boolean;
  /** Checks for kernel type information when loading fails (default {@link checkBtf}) */
  btf?: () => { ok: boolean; detail: string };
}

/** Outcome of {@link BpfNetworkCutoff.cut}. */
export interface BpfCutoffResult {
  ok: boolean;
  attached: boolean;
  /** Sockets closed, when the loader reported it */
  destroyed: number;
  errors: string[];
}

/**
 * Cuts a run's network at the kernel: attach the signed programs, then
 * destroy the sockets the run already holds. Never throws from `cut`.
 */
export class BpfNetworkCutoff {
  private readonly loader: BpfLoader;
  private readonly objects: readonly VerifiedBpfObject[];
  private readonly allow: NetworkAllowRule[];
  private readonly allowAnyRoot: boolean;
  private readonly btf: () => { ok: boolean; detail: string };

  constructor(options: BpfNetworkCutoffOptions) {
    const l = options?.loader;
    if (!l || typeof l.attachNetworkCutoff !== 'function' || typeof l.destroySockets !== 'function' || typeof l.detach !== 'function') {
      throw new TypeError('BpfNetworkCutoff: loader must implement attachNetworkCutoff, destroySockets, and detach');
    }
    if (!Array.isArray(options.objects) || options.objects.length === 0) throw new TypeError('BpfNetworkCutoff: objects are required (use loadVerifiedBpfObjects)');
    for (const o of options.objects) {
      if (!o || !Buffer.isBuffer(o.bytes) || bpfObjectDigest(o.bytes) !== o.sha256) throw new TypeError('BpfNetworkCutoff: every object must be a verified object with matching bytes');
    }
    const kinds = new Set(options.objects.flatMap((o) => o.programs));
    if (!kinds.has('cgroup/connect4') || !kinds.has('cgroup/connect6')) throw new TypeError('BpfNetworkCutoff: objects must cover cgroup/connect4 and cgroup/connect6');
    this.loader = l;
    this.objects = options.objects.map((o) => ({ ...o, bytes: Buffer.from(o.bytes) }));
    this.allow = checkNetworkAllowRules(options.allow ?? []);
    this.allowAnyRoot = options.allowAnyRoot === true;
    this.btf = options.btf ?? (() => checkBtf());
  }

  /** Whether the objects include socket destruction (`iter/tcp`). */
  get destroysSockets(): boolean {
    return this.objects.some((o) => o.programs.includes('iter/tcp'));
  }

  /** Cut the cgroup's network. Socket destruction runs even if the attach failed. */
  async cut(cgroupPath: string): Promise<BpfCutoffResult> {
    const errors: string[] = [];
    let cg: string;
    try {
      cg = checkCgroupParent(cgroupPath, this.allowAnyRoot);
    } catch (err) {
      return { ok: false, attached: false, destroyed: 0, errors: [(err as Error).message] };
    }
    let attached = false;
    try {
      await this.loader.attachNetworkCutoff(cg, this.objects, this.allow);
      attached = true;
    } catch (err) {
      errors.push(`attach: ${(err as Error).message}`);
    }
    let destroyed = 0;
    try {
      const n = await this.loader.destroySockets(cg);
      destroyed = Number.isSafeInteger(n) && n >= 0 ? n : 0;
    } catch (err) {
      errors.push(`destroy sockets: ${(err as Error).message}`);
    }
    if (errors.length > 0) {
      // Loaders report a missing BTF as an unspecific failure of either step; name it.
      try {
        const btf = this.btf();
        if (!btf.ok) errors.push(`btf: ${btf.detail}`);
      } catch {
        // The errors above already say that the cut-off failed.
      }
    }
    return { ok: attached && errors.length === 0, attached, destroyed, errors };
  }

  /** Remove the cut-off (operator action after review). */
  async restore(cgroupPath: string): Promise<void> {
    await this.loader.detach(checkCgroupParent(cgroupPath, this.allowAnyRoot));
  }
}
