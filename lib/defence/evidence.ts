/**
 * Incident evidence bundles (Phase 13.9).
 *
 * `network-ai incident snapshot` copies the files an investigation needs
 * (audit logs, blackboard state, proxy logs) into a bundle with a manifest of
 * SHA-256 hashes; `incident export` signs the manifest with the operator key;
 * `incident verify` checks the signature and every file. A bundle that
 * verifies has not been altered since it was signed.
 *
 * @module DefenceEvidence
 */

import { createHash, randomBytes } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { ensureKey, keyIdOf, signWith, verifyCanonical, type SigningKey } from '../perpetual/signing';
import { isSignatureAlg, type PublicKeyLike, type SignatureAlg } from '../pq-crypto';

/** One file in an evidence bundle. */
export interface EvidenceFile {
  /** Path inside the bundle's `evidence/` directory (forward slashes). */
  path: string;
  /** Where it was collected from. */
  source: string;
  sha256: string;
  bytes: number;
}

/** The evidence manifest. */
export interface EvidenceManifest {
  v: 'nai-evidence-v1';
  incidentId: string;
  createdAt: number;
  reason?: string;
  files: EvidenceFile[];
}

/** A signed {@link EvidenceManifest}. */
export interface SignedEvidenceManifest {
  manifest: EvidenceManifest;
  alg: SignatureAlg;
  keyId: string;
  signature: string;
}

/** Options for {@link snapshotEvidence}. */
export interface SnapshotOptions {
  /** Files or directories to collect (directories are walked; symlinks are skipped). */
  sources: readonly string[];
  /** Bundle directory to create; must not already exist. */
  outDir: string;
  incidentId?: string;
  reason?: string;
  /** Largest single file collected (default 256 MiB). */
  maxFileBytes?: number;
  /** Most files collected (default 10,000). */
  maxFiles?: number;
  now?: number;
}

/** Valid incident ids. */
export const INCIDENT_ID_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const MANIFEST = 'manifest.json';
const SIGNATURE = 'manifest.sig.json';

/** A fresh incident id: `inc-<yyyymmddhhmmss>-<6 hex>`. */
export function newIncidentId(now = Date.now()): string {
  const stamp = new Date(now).toISOString().replace(/[-:T]/g, '').slice(0, 14);
  return `inc-${stamp}-${randomBytes(3).toString('hex')}`;
}

function sha256File(file: string): string {
  const hash = createHash('sha256');
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.alloc(1 << 16);
    let n: number;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) hash.update(buf.subarray(0, n));
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

function walk(source: string, maxFiles: number, out: string[]): void {
  const st = fs.lstatSync(source);
  if (st.isSymbolicLink()) return;
  if (st.isFile()) {
    if (out.length >= maxFiles) throw new RangeError(`snapshotEvidence: more than ${maxFiles} files`);
    out.push(source);
    return;
  }
  if (st.isDirectory()) {
    for (const entry of fs.readdirSync(source).sort()) walk(path.join(source, entry), maxFiles, out);
  }
}

/**
 * Copy `sources` into a new bundle directory and write its manifest. Returns
 * the manifest. The bundle is not signed yet ({@link signEvidence}).
 */
export function snapshotEvidence(options: SnapshotOptions): EvidenceManifest {
  const incidentId = options.incidentId ?? newIncidentId(options.now);
  if (!INCIDENT_ID_RE.test(incidentId)) throw new TypeError('snapshotEvidence: invalid incidentId');
  if (!Array.isArray(options.sources) || options.sources.length === 0) throw new TypeError('snapshotEvidence: sources required');
  const maxFileBytes = options.maxFileBytes ?? 256 * 1024 * 1024;
  const maxFiles = options.maxFiles ?? 10_000;
  const outDir = path.resolve(options.outDir);
  if (fs.existsSync(outDir)) throw new Error(`snapshotEvidence: ${outDir} already exists (evidence is never overwritten)`);

  const files: string[] = [];
  for (const s of options.sources) {
    const abs = path.resolve(s);
    if (!fs.existsSync(abs)) throw new Error(`snapshotEvidence: source not found: ${abs}`);
    if (abs === outDir || abs.startsWith(outDir + path.sep)) throw new Error('snapshotEvidence: a source is inside the bundle directory');
    walk(abs, maxFiles, files);
  }

  const evidenceDir = path.join(outDir, 'evidence');
  fs.mkdirSync(evidenceDir, { recursive: true, mode: 0o700 });
  const used = new Set<string>();
  const entries: EvidenceFile[] = [];
  files.forEach((file, idx) => {
    const size = fs.statSync(file).size;
    if (size > maxFileBytes) throw new RangeError(`snapshotEvidence: ${file} exceeds maxFileBytes`);
    let name = `${String(idx).padStart(5, '0')}-${path.basename(file).replace(/[^A-Za-z0-9_.-]/g, '_')}`;
    while (used.has(name)) name = `_${name}`;
    used.add(name);
    const dest = path.join(evidenceDir, name);
    fs.copyFileSync(file, dest, fs.constants.COPYFILE_EXCL);
    fs.chmodSync(dest, 0o400);
    entries.push({ path: name, source: file, sha256: sha256File(dest), bytes: size });
  });

  const manifest: EvidenceManifest = {
    v: 'nai-evidence-v1',
    incidentId,
    createdAt: options.now ?? Date.now(),
    ...(options.reason ? { reason: options.reason.slice(0, 1024) } : {}),
    files: entries,
  };
  fs.writeFileSync(path.join(outDir, MANIFEST), JSON.stringify(manifest, null, 2) + '\n', { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  return manifest;
}

function readManifest(bundleDir: string): EvidenceManifest {
  const m = JSON.parse(fs.readFileSync(path.join(path.resolve(bundleDir), MANIFEST), 'utf8')) as EvidenceManifest;
  if (!m || m.v !== 'nai-evidence-v1' || !INCIDENT_ID_RE.test(String(m.incidentId)) || !Array.isArray(m.files)) {
    throw new Error('evidence manifest malformed');
  }
  return m;
}

/** Sign a bundle's manifest; writes `manifest.sig.json` and returns it. */
export function signEvidence(bundleDir: string, signer: SigningKey): SignedEvidenceManifest {
  const manifest = readManifest(bundleDir);
  const problems = checkFiles(path.resolve(bundleDir), manifest);
  if (problems.length > 0) throw new Error(`refusing to sign: ${problems.join('; ')}`);
  const { alg, keyId, signature } = signWith(manifest, signer, 'evidence signer');
  const signed: SignedEvidenceManifest = { manifest, alg, keyId, signature };
  fs.writeFileSync(path.join(path.resolve(bundleDir), SIGNATURE), JSON.stringify(signed, null, 2) + '\n', { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  return signed;
}

function checkFiles(bundleDir: string, manifest: EvidenceManifest): string[] {
  const problems: string[] = [];
  const evidenceDir = path.join(bundleDir, 'evidence');
  const listed = new Set<string>();
  for (const f of manifest.files) {
    if (!f || typeof f.path !== 'string' || !/^[A-Za-z0-9_.-]{1,255}$/.test(f.path) || f.path === '.' || f.path === '..') {
      problems.push(`invalid file entry ${JSON.stringify(f?.path)}`);
      continue;
    }
    listed.add(f.path);
    const file = path.join(evidenceDir, f.path);
    let st: fs.Stats;
    try {
      st = fs.lstatSync(file);
    } catch {
      problems.push(`${f.path} missing`);
      continue;
    }
    if (!st.isFile()) { problems.push(`${f.path} is not a regular file`); continue; }
    if (st.size !== f.bytes) { problems.push(`${f.path} size changed`); continue; }
    if (sha256File(file) !== f.sha256) problems.push(`${f.path} hash mismatch`);
  }
  try {
    for (const name of fs.readdirSync(evidenceDir)) if (!listed.has(name)) problems.push(`${name} is not in the manifest`);
  } catch {
    problems.push('evidence directory missing');
  }
  return problems;
}

/** Verify a signed bundle: signature, key, every file hash, no extra files. */
export function verifyEvidence(bundleDir: string, publicKey: PublicKeyLike): { ok: boolean; incidentId?: string; files: number; problems: string[] } {
  ensureKey(publicKey, 'public', 'publicKey');
  const dir = path.resolve(bundleDir);
  let signed: SignedEvidenceManifest;
  try {
    signed = JSON.parse(fs.readFileSync(path.join(dir, SIGNATURE), 'utf8')) as SignedEvidenceManifest;
  } catch {
    return { ok: false, files: 0, problems: ['manifest.sig.json missing or not JSON'] };
  }
  if (!signed || !signed.manifest || !isSignatureAlg(signed.alg)) return { ok: false, files: 0, problems: ['signature file malformed'] };
  if (signed.keyId !== keyIdOf(publicKey)) return { ok: false, files: 0, problems: ['bundle signed by an unknown key'] };
  if (!verifyCanonical(signed.manifest, signed.signature, publicKey, signed.alg)) return { ok: false, files: 0, problems: ['signature invalid'] };
  const m = signed.manifest;
  if (m.v !== 'nai-evidence-v1' || !Array.isArray(m.files)) return { ok: false, files: 0, problems: ['manifest malformed'] };
  const problems = checkFiles(dir, m);
  return { ok: problems.length === 0, incidentId: m.incidentId, files: m.files.length, problems };
}
