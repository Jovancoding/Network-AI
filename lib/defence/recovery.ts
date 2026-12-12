/**
 * Recovery after compromise (Phase 13.10).
 *
 * Ransomware and destructive agents go after the records you would recover
 * from. This module keeps them out of reach:
 *
 *  - {@link AppendOnlyStore} — hash-chained records that can only be appended
 *    ({@link MemoryAppendOnlyStore}, {@link FileAppendOnlyStore}); tampering
 *    with the file breaks the chain and is reported on open.
 *  - {@link OffHostReplicator} — copies new records to a BYO off-host target
 *    (object storage with retention lock, a WORM bucket, another host) as
 *    content-addressed segments plus an operator-signed manifest.
 *  - {@link restoreDrill} — fetches the latest manifest from the target,
 *    verifies signature, segment hashes and the record chain, and returns the
 *    records for restore. Run it on a schedule to prove backups restore.
 *
 * @module DefenceRecovery
 */

import { createHash } from 'crypto';
import { promises as fsp } from 'fs';
import * as path from 'path';
import { canonicalHash } from '../asi/canonical';
import { ensureKey, keyIdOf, signWith, verifyCanonical, type SigningKey } from '../perpetual/signing';
import { isSignatureAlg, type PublicKeyLike, type SignatureAlg } from '../pq-crypto';

/** One chained record. */
export interface AppendRecord {
  i: number;
  prevHash: string;
  hash: string;
  data: string;
}

/** Append-only, hash-chained record store. */
export interface AppendOnlyStore {
  /** Append `data`; returns the chained record. */
  append(data: string): Promise<AppendRecord>;
  /** Records with index in `[from, to)`. */
  read(from?: number, to?: number): Promise<AppendRecord[]>;
  /** Number of records and the hash of the last one. */
  head(): Promise<{ length: number; hash: string }>;
}

/** Hash chain genesis value. */
export const APPEND_GENESIS = '0'.repeat(64);
/** Largest record accepted (1 MiB of UTF-16 code units). */
export const MAX_RECORD_CHARS = 1_048_576;
const HASH_RE = /^[0-9a-f]{64}$/;

/** Hash of record `i` with data `data` chained after `prevHash`. */
export function recordHash(i: number, prevHash: string, data: string): string {
  return canonicalHash({ i, prevHash, data });
}

/** Index of the first record that breaks the chain (starting at `start`), or -1. */
export function verifyRecords(records: readonly AppendRecord[], start: { index: number; hash: string } = { index: 0, hash: APPEND_GENESIS }): number {
  let prev = start.hash;
  for (let k = 0; k < records.length; k++) {
    const r = records[k];
    if (!r || r.i !== start.index + k || r.prevHash !== prev || typeof r.data !== 'string' || r.hash !== recordHash(r.i, r.prevHash, r.data)) return k;
    prev = r.hash;
  }
  return -1;
}

function checkData(data: string): void {
  if (typeof data !== 'string') throw new TypeError('AppendOnlyStore: data must be a string');
  if (data.length > MAX_RECORD_CHARS) throw new RangeError('AppendOnlyStore: record too large');
}

/** In-memory {@link AppendOnlyStore} (tests, short-lived processes). */
export class MemoryAppendOnlyStore implements AppendOnlyStore {
  private readonly records: AppendRecord[] = [];

  async append(data: string): Promise<AppendRecord> {
    checkData(data);
    const i = this.records.length;
    const prevHash = i === 0 ? APPEND_GENESIS : this.records[i - 1].hash;
    const record: AppendRecord = { i, prevHash, hash: recordHash(i, prevHash, data), data };
    this.records.push(record);
    return { ...record };
  }

  async read(from = 0, to?: number): Promise<AppendRecord[]> {
    return this.records.slice(from, to).map((r) => ({ ...r }));
  }

  async head(): Promise<{ length: number; hash: string }> {
    const n = this.records.length;
    return { length: n, hash: n === 0 ? APPEND_GENESIS : this.records[n - 1].hash };
  }
}

/**
 * JSONL-file {@link AppendOnlyStore}. The file is opened append-only with mode
 * 0600; its chain is verified when first used and a broken chain throws.
 */
export class FileAppendOnlyStore implements AppendOnlyStore {
  private readonly file: string;
  private state: { length: number; hash: string } | null = null;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(file: string) {
    if (typeof file !== 'string' || file.length === 0 || file.includes('\0')) throw new TypeError('FileAppendOnlyStore: invalid path');
    if (file.split(/[\\/]/).includes('..')) throw new TypeError('FileAppendOnlyStore: path must not contain ".."');
    this.file = path.resolve(file);
  }

  /** Verify the whole file; returns the first broken index or -1. */
  async verify(): Promise<{ length: number; brokenAt: number }> {
    const records = await this.loadAll();
    return { length: records.length, brokenAt: verifyRecords(records) };
  }

  append(data: string): Promise<AppendRecord> {
    checkData(data);
    const run = this.queue.then(async () => {
      const head = await this.ensureLoaded();
      const record: AppendRecord = { i: head.length, prevHash: head.hash, hash: recordHash(head.length, head.hash, data), data };
      const handle = await fsp.open(this.file, 'a', 0o600);
      try {
        await handle.appendFile(`${JSON.stringify(record)}\n`, 'utf8');
      } finally {
        await handle.close();
      }
      this.state = { length: head.length + 1, hash: record.hash };
      return record;
    });
    this.queue = run.catch(() => undefined);
    return run;
  }

  async read(from = 0, to?: number): Promise<AppendRecord[]> {
    await this.ensureLoaded();
    return (await this.loadAll()).slice(from, to);
  }

  async head(): Promise<{ length: number; hash: string }> {
    return { ...(await this.ensureLoaded()) };
  }

  private async ensureLoaded(): Promise<{ length: number; hash: string }> {
    if (this.state) return this.state;
    const records = await this.loadAll();
    const broken = verifyRecords(records);
    if (broken !== -1) throw new Error(`FileAppendOnlyStore: chain broken at record ${broken}`);
    this.state = { length: records.length, hash: records.length === 0 ? APPEND_GENESIS : records[records.length - 1].hash };
    return this.state;
  }

  private async loadAll(): Promise<AppendRecord[]> {
    let text: string;
    try {
      text = await fsp.readFile(this.file, 'utf8');
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return [];
      throw err;
    }
    const out: AppendRecord[] = [];
    for (const line of text.split('\n')) {
      if (line.trim() === '') continue;
      try {
        out.push(JSON.parse(line) as AppendRecord);
      } catch {
        out.push({ i: -1, prevHash: '', hash: '', data: '' });
      }
    }
    return out;
  }
}

// ============================================================================
// OFF-HOST REPLICATION
// ============================================================================

/** BYO off-host destination (ideally write-once / retention-locked). */
export interface ReplicaTarget {
  put(name: string, body: string): Promise<void>;
  /** Object body, or `null` when it does not exist. */
  get(name: string): Promise<string | null>;
}

/** One replicated segment. */
export interface ReplicaSegment {
  name: string;
  from: number;
  /** Exclusive end index. */
  to: number;
  sha256: string;
}

/** The replica manifest (signed by the operator key). */
export interface ReplicaManifest {
  v: 'nai-replica-manifest-v1';
  storeId: string;
  length: number;
  headHash: string;
  segments: ReplicaSegment[];
  createdAt: number;
}

/** A signed {@link ReplicaManifest}. */
export interface SignedReplicaManifest {
  manifest: ReplicaManifest;
  alg: SignatureAlg;
  keyId: string;
  signature: string;
}

/** Options for {@link OffHostReplicator}. */
export interface OffHostReplicatorOptions {
  store: AppendOnlyStore;
  target: ReplicaTarget;
  /** Operator signing key (key pair or HSM-backed signer). */
  signer: SigningKey;
  /** Name of this store on the target, e.g. `audit-prod-eu1`. */
  storeId: string;
  /** Records per segment (default 10,000). */
  maxSegmentRecords?: number;
  now?: () => number;
}

const STORE_ID_RE = /^[A-Za-z0-9_.-]{1,64}$/;

function sha256(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/** Name of the latest-manifest object for `storeId`. */
export function latestManifestName(storeId: string): string {
  return `${storeId}/manifest-latest.json`;
}

/**
 * Copies new records of an {@link AppendOnlyStore} to an off-host target as
 * segments, then publishes a signed manifest naming every segment.
 */
export class OffHostReplicator {
  private segments: ReplicaSegment[] = [];
  private replicated = 0;
  private replicatedHash = APPEND_GENESIS;
  private readonly maxSegment: number;
  private readonly now: () => number;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(private readonly options: OffHostReplicatorOptions) {
    if (!options || !options.store || !options.target) throw new TypeError('OffHostReplicator: store and target are required');
    if (typeof options.storeId !== 'string' || !STORE_ID_RE.test(options.storeId)) throw new TypeError('OffHostReplicator: invalid storeId');
    this.maxSegment = options.maxSegmentRecords ?? 10_000;
    if (!Number.isInteger(this.maxSegment) || this.maxSegment < 1) throw new RangeError('OffHostReplicator: maxSegmentRecords must be a positive integer');
    this.now = options.now ?? Date.now;
  }

  /**
   * Continue from a manifest already on the target (after a restart). The
   * manifest must verify against `publicKey` and match the local store.
   */
  async resume(publicKey: PublicKeyLike): Promise<void> {
    const drill = await restoreDrill({ target: this.options.target, storeId: this.options.storeId, publicKey, verifyOnly: true });
    if (drill.length === 0 && drill.problems.length === 1 && drill.problems[0] === 'no manifest on target') return;
    if (!drill.ok || !drill.manifest) throw new Error(`OffHostReplicator: cannot resume: ${drill.problems.join('; ')}`);
    const local = drill.length === 0 ? [] : await this.options.store.read(drill.length - 1, drill.length);
    if (drill.length > 0 && (local.length !== 1 || local[0].hash !== drill.headHash)) {
      throw new Error('OffHostReplicator: local store diverges from the replica');
    }
    this.segments = drill.manifest.segments.map((s) => ({ ...s }));
    this.replicated = drill.length;
    this.replicatedHash = drill.headHash;
  }

  /** Replicate all new records. Returns the signed manifest (unchanged when nothing is new). */
  replicate(): Promise<SignedReplicaManifest> {
    const run = this.queue.then(() => this.replicateNow());
    this.queue = run.catch(() => undefined);
    return run;
  }

  private async replicateNow(): Promise<SignedReplicaManifest> {
    const { store, target, storeId } = this.options;
    const head = await store.head();
    while (this.replicated < head.length) {
      const from = this.replicated;
      const to = Math.min(head.length, from + this.maxSegment);
      const records = await store.read(from, to);
      if (verifyRecords(records, { index: from, hash: this.replicatedHash }) !== -1 || records.length !== to - from) {
        throw new Error(`OffHostReplicator: local chain broken between ${from} and ${to}`);
      }
      const body = records.map((r) => JSON.stringify(r)).join('\n') + '\n';
      const segment: ReplicaSegment = { name: `${storeId}/segment-${from}-${to}.jsonl`, from, to, sha256: sha256(body) };
      await target.put(segment.name, body);
      this.segments.push(segment);
      this.replicated = to;
      this.replicatedHash = records[records.length - 1].hash;
    }
    const manifest: ReplicaManifest = {
      v: 'nai-replica-manifest-v1',
      storeId,
      length: this.replicated,
      headHash: this.replicatedHash,
      segments: this.segments.map((s) => ({ ...s })),
      createdAt: this.now(),
    };
    const { alg, keyId, signature } = signWith(manifest, this.options.signer, 'replica signer');
    const signed: SignedReplicaManifest = { manifest, alg, keyId, signature };
    const body = JSON.stringify(signed);
    await target.put(`${storeId}/manifest-${manifest.length}.json`, body);
    await target.put(latestManifestName(storeId), body);
    return signed;
  }
}

/** Result of {@link restoreDrill}. */
export interface RestoreDrillResult {
  ok: boolean;
  length: number;
  headHash: string;
  problems: string[];
  manifest?: ReplicaManifest;
  /** The restored records (omitted with `verifyOnly`). */
  records?: AppendRecord[];
}

/**
 * Fetch the latest signed manifest for `storeId`, verify the signature, every
 * segment hash and the full record chain, and return the records.
 */
export async function restoreDrill(input: {
  target: ReplicaTarget;
  storeId: string;
  publicKey: PublicKeyLike;
  verifyOnly?: boolean;
}): Promise<RestoreDrillResult> {
  const fail = (problem: string, extra: Partial<RestoreDrillResult> = {}): RestoreDrillResult =>
    ({ ok: false, length: 0, headHash: APPEND_GENESIS, problems: [problem], ...extra });
  if (typeof input.storeId !== 'string' || !STORE_ID_RE.test(input.storeId)) return fail('invalid storeId');
  ensureKey(input.publicKey, 'public', 'publicKey');

  const raw = await input.target.get(latestManifestName(input.storeId));
  if (raw === null) return fail('no manifest on target');
  let signed: SignedReplicaManifest;
  try {
    signed = JSON.parse(raw) as SignedReplicaManifest;
  } catch {
    return fail('manifest is not JSON');
  }
  if (!signed || typeof signed !== 'object' || !signed.manifest || !isSignatureAlg(signed.alg)) return fail('malformed manifest');
  if (signed.keyId !== keyIdOf(input.publicKey)) return fail('manifest signed by an unknown key');
  if (!verifyCanonical(signed.manifest, signed.signature, input.publicKey, signed.alg)) return fail('manifest signature invalid');
  const m = signed.manifest;
  if (m.v !== 'nai-replica-manifest-v1' || m.storeId !== input.storeId || !Array.isArray(m.segments)
    || !Number.isInteger(m.length) || m.length < 0 || typeof m.headHash !== 'string' || !HASH_RE.test(m.headHash)) {
    return fail('manifest shape invalid');
  }

  const problems: string[] = [];
  const records: AppendRecord[] = [];
  let expectFrom = 0;
  let prev = APPEND_GENESIS;
  for (const seg of m.segments) {
    if (!seg || seg.from !== expectFrom || !(seg.to > seg.from) || seg.name !== `${m.storeId}/segment-${seg.from}-${seg.to}.jsonl`) {
      problems.push(`segment ${seg?.name ?? '?'} is out of order`);
      break;
    }
    const body = await input.target.get(seg.name);
    if (body === null) { problems.push(`segment ${seg.name} missing`); break; }
    if (sha256(body) !== seg.sha256) { problems.push(`segment ${seg.name} hash mismatch`); break; }
    let segRecords: AppendRecord[];
    try {
      segRecords = body.split('\n').filter((l) => l.trim() !== '').map((l) => JSON.parse(l) as AppendRecord);
    } catch {
      problems.push(`segment ${seg.name} is not JSONL`);
      break;
    }
    if (segRecords.length !== seg.to - seg.from || verifyRecords(segRecords, { index: seg.from, hash: prev }) !== -1) {
      problems.push(`segment ${seg.name} chain invalid`);
      break;
    }
    prev = segRecords[segRecords.length - 1].hash;
    expectFrom = seg.to;
    if (!input.verifyOnly) records.push(...segRecords);
  }
  if (problems.length === 0) {
    if (expectFrom !== m.length) problems.push('segments do not cover the manifest length');
    else if (prev !== m.headHash) problems.push('head hash mismatch');
  }
  return {
    ok: problems.length === 0,
    length: m.length,
    headHash: m.headHash,
    problems,
    manifest: m,
    ...(input.verifyOnly ? {} : { records }),
  };
}
