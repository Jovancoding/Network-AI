/**
 * Perpetual Runtime — key, policy, and route files for the CLI.
 *
 * Private keys are written once with mode 0600 and never overwritten.
 * Route files name the environment variable holding each upstream credential;
 * the credential itself is never stored in a file.
 *
 * @module PerpetualFiles
 */

import * as fs from 'fs';
import * as path from 'path';
import { createPublicKey, generateKeyPairSync, randomBytes, type KeyObject } from 'crypto';
import {
  HybridPublicKey,
  derivePostQuantumPublicKey,
  exportPrivateKeyPem,
  exportPublicKeyPem,
  hybridSchemeParams,
  parsePrivateKeyPem,
  parsePublicKeyPem,
  postQuantumSeedPem,
  publicKeyOf,
  type PqScheme,
  type PublicKeyLike,
} from '../pq-crypto';
import { generateSigningKeyPair, keyIdOf, type SigningKeyPair } from './signing';
import type { ControlRole } from './types';
import type { EgressRoute } from './egress-proxy';
import type { AuthoritySecrets } from './lease-authority';

const KEY_NAME = /^[A-Za-z0-9_-]{1,64}$/;
const ENV_NAME = /^[A-Z_][A-Z0-9_]{0,127}$/;
const MAX_FILE_BYTES = 1024 * 1024;

/** Paths written by {@link writeKeyPair}. */
export interface WrittenKeyPair {
  keyId: string;
  privateKeyPath: string;
  publicKeyPath: string;
}

/** Paths written by {@link writeSplitKeyPair}. */
export interface WrittenSplitKeyPair {
  keyId: string;
  publicKeyPath: string;
  /** Ed25519-only PKCS#8 PEM; absent when the Ed25519 half lives in an HSM (`ed25519PublicPem` given) */
  ed25519KeyPath?: string;
  /** Post-quantum seed-only PEM */
  pqSeedPath: string;
}

/**
 * Exclusive create claims every path first, so nothing is ever overwritten
 * (no check-then-write window); on any failure, files already claimed are removed.
 */
function claimExclusive(root: string, name: string, files: ReadonlyArray<{ file: string; mode: number }>): number[] {
  const fds: number[] = [];
  try {
    for (const f of files) fds.push(fs.openSync(f.file, 'wx', f.mode));
    return fds;
  } catch (err) {
    fds.forEach((fd, i) => { fs.closeSync(fd); fs.unlinkSync(files[i].file); });
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') throw new Error(`refusing to overwrite existing key files for "${name}" in ${root}`);
    throw err;
  }
}

function writeAll(fds: number[], contents: string[]): void {
  try {
    fds.forEach((fd, i) => fs.writeFileSync(fd, contents[i]));
  } finally {
    fds.forEach((fd) => fs.closeSync(fd));
  }
}

function keyDir(dir: string, name: string): string {
  if (!KEY_NAME.test(name)) throw new TypeError('key name must be 1-64 characters of A-Z, a-z, 0-9, _ or -');
  const root = path.resolve(dir);
  fs.mkdirSync(root, { recursive: true });
  return root;
}

/**
 * Generate a hybrid key pair (Ed25519 + ML-DSA-65 by default) and write
 * `<name>.key` (PKCS#8 PEM + post-quantum seed block, 0600) and `<name>.pub`
 * (SPKI PEM + post-quantum public key block). Fails if either file already exists.
 */
export function writeKeyPair(dir: string, name: string, scheme: PqScheme = 'ml-dsa-65'): WrittenKeyPair {
  const root = keyDir(dir, name);
  const privateKeyPath = path.join(root, `${name}.key`);
  const publicKeyPath = path.join(root, `${name}.pub`);
  const fds = claimExclusive(root, name, [{ file: privateKeyPath, mode: 0o600 }, { file: publicKeyPath, mode: 0o644 }]);
  const pair = generateSigningKeyPair(scheme);
  writeAll(fds, [exportPrivateKeyPem(pair.privateKey), exportPublicKeyPem(pair.publicKey)]);
  return { keyId: pair.keyId, privateKeyPath, publicKeyPath };
}

/**
 * Generate a hybrid key whose halves are stored apart (Phase 6.11): writes
 * `<name>.pq.key` (seed-only PEM, 0600), `<name>.pub`, and — unless the
 * Ed25519 half already lives in hardware — `<name>.ed25519.key` (0600).
 * Pass `ed25519PublicPem` (SPKI PEM exported from an HSM/KMS) to generate only
 * the post-quantum half and bind it to that Ed25519 key. Sign with
 * `SplitHybridSigner` or `network-ai perpetual hybrid-sign`.
 */
export function writeSplitKeyPair(dir: string, name: string, scheme: PqScheme = 'ml-dsa-65', ed25519PublicPem?: string): WrittenSplitKeyPair {
  const root = keyDir(dir, name);
  let edPublic: KeyObject;
  let edPrivatePem: string | undefined;
  if (ed25519PublicPem !== undefined) {
    if (typeof ed25519PublicPem !== 'string' || ed25519PublicPem.length > 16_384) throw new TypeError('ed25519PublicPem must be a PEM string');
    edPublic = createPublicKey(ed25519PublicPem);
    if (edPublic.asymmetricKeyType !== 'ed25519') throw new TypeError('ed25519PublicPem is not an Ed25519 public key');
  } else {
    const ed = generateKeyPairSync('ed25519');
    edPublic = ed.publicKey;
    edPrivatePem = ed.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  }
  const seed = randomBytes(hybridSchemeParams(scheme).pqSeedBytes);
  const publicKey = new HybridPublicKey(edPublic, derivePostQuantumPublicKey(scheme, seed), scheme);
  const publicKeyPath = path.join(root, `${name}.pub`);
  const pqSeedPath = path.join(root, `${name}.pq.key`);
  const ed25519KeyPath = edPrivatePem !== undefined ? path.join(root, `${name}.ed25519.key`) : undefined;
  const files = [{ file: pqSeedPath, mode: 0o600 }, { file: publicKeyPath, mode: 0o644 }, ...(ed25519KeyPath ? [{ file: ed25519KeyPath, mode: 0o600 }] : [])];
  const fds = claimExclusive(root, name, files);
  writeAll(fds, [postQuantumSeedPem(scheme, seed), exportPublicKeyPem(publicKey), ...(edPrivatePem !== undefined ? [edPrivatePem] : [])]);
  return { keyId: keyIdOf(publicKey), publicKeyPath, pqSeedPath, ...(ed25519KeyPath ? { ed25519KeyPath } : {}) };
}

/**
 * Read a text file of at most `maxBytes`. The size is checked on the opened
 * descriptor and the same descriptor is read, so the file cannot be swapped
 * between the check and the read.
 */
export function readBounded(file: string, maxBytes: number = MAX_FILE_BYTES): string {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) throw new TypeError('readBounded: maxBytes must be a positive integer');
  const resolved = path.resolve(file);
  const fd = fs.openSync(resolved, 'r');
  try {
    if (fs.fstatSync(fd).size > maxBytes) throw new Error(`${resolved} is larger than ${maxBytes} bytes`);
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

/** Read a public key file (hybrid PEM, or Ed25519 SPKI PEM while legacy keys are allowed). */
export function readPublicKey(file: string): PublicKeyLike {
  return parsePublicKeyPem(readBounded(file), file);
}

/** Read a private key file (hybrid, or Ed25519 while legacy keys are allowed) and derive its public half. */
export function readKeyPair(file: string): SigningKeyPair {
  const privateKey = parsePrivateKeyPem(readBounded(file), file);
  const publicKey = publicKeyOf(privateKey);
  return { privateKey, publicKey, keyId: keyIdOf(publicKey) };
}

/** Read and parse a JSON file of at most 1 MiB. */
export function readJsonFile(file: string): unknown {
  return JSON.parse(readBounded(file)) as unknown;
}

/**
 * Load egress routes from a JSON array:
 * `[{ name, upstream, methods?, pathPrefixes?, forwardHeaders?, agentCredentials?, maxUrlLength?, record?, credential?: { header, env, prefix? } }]`.
 * Each `credential.env` must name a set environment variable.
 */
export function loadRoutes(file: string, env: NodeJS.ProcessEnv = process.env): EgressRoute[] {
  const raw = readJsonFile(file);
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > 256) throw new TypeError('routes file must be a JSON array of 1-256 routes');
  return raw.map((entry: unknown, i): EgressRoute => {
    if (!entry || typeof entry !== 'object') throw new TypeError(`route ${i} must be an object`);
    const r = entry as Record<string, unknown>;
    // A misspelled list would silently let every header through.
    const misspelled = Object.keys(r).find((k) => k !== 'forwardHeaders' && /header|^forward/i.test(k));
    if (misspelled !== undefined) throw new TypeError(`route ${i} has an unknown field "${misspelled.slice(0, 64)}"; did you mean forwardHeaders?${/claim/i.test(misspelled) ? ' (--allow-claim-headers is an option of the proxy command)' : ''}`);
    const notRecord = Object.keys(r).find((k) => k !== 'record' && /record/i.test(k));
    if (notRecord !== undefined) throw new TypeError(`route ${i} has an unknown field "${notRecord.slice(0, 64)}"; did you mean record?`);
    if (r['record'] !== undefined && typeof r['record'] !== 'boolean') throw new TypeError(`route ${i}.record must be true or false`);
    if (r['agentCredentials'] !== undefined && r['agentCredentials'] !== 'refuse' && r['agentCredentials'] !== 'allow') throw new TypeError(`route ${i}.agentCredentials must be "refuse" or "allow"`);
    if (r['maxUrlLength'] !== undefined && typeof r['maxUrlLength'] !== 'number') throw new TypeError(`route ${i}.maxUrlLength must be a number`);
    if (typeof r['name'] !== 'string' || typeof r['upstream'] !== 'string') throw new TypeError(`route ${i} needs string name and upstream`);
    const route: EgressRoute = {
      name: r['name'],
      upstream: r['upstream'],
      methods: stringList(r['methods'], `route ${i}.methods`),
      pathPrefixes: stringList(r['pathPrefixes'], `route ${i}.pathPrefixes`),
      forwardHeaders: stringList(r['forwardHeaders'], `route ${i}.forwardHeaders`),
      ...(r['agentCredentials'] === 'allow' ? { agentCredentials: 'allow' as const } : {}),
      ...(typeof r['maxUrlLength'] === 'number' ? { maxUrlLength: r['maxUrlLength'] } : {}),
      ...(r['record'] === true ? { record: true } : {}),
    };
    const fin = r['financial'];
    if (fin !== undefined) {
      const f = fin as Record<string, unknown>;
      if (!f || typeof f !== 'object' || typeof f['amountField'] !== 'string' || typeof f['maxPerRequestUsd'] !== 'number' || typeof f['maxPerRunUsd'] !== 'number') {
        throw new TypeError(`route ${i}.financial needs amountField, maxPerRequestUsd, maxPerRunUsd`);
      }
      route.financial = { amountField: f['amountField'], maxPerRequestUsd: f['maxPerRequestUsd'], maxPerRunUsd: f['maxPerRunUsd'] };
    }
    const cred = r['credential'];
    if (cred !== undefined) {
      if (!cred || typeof cred !== 'object') throw new TypeError(`route ${i}.credential must be an object`);
      const c = cred as Record<string, unknown>;
      if ('value' in c) throw new TypeError(`route ${i}.credential must reference an environment variable (env), not contain a value`);
      const envName = c['env'];
      if (typeof envName !== 'string' || !ENV_NAME.test(envName)) throw new TypeError(`route ${i}.credential.env must be an environment variable name`);
      if (typeof c['header'] !== 'string') throw new TypeError(`route ${i}.credential.header is required`);
      if (c['prefix'] !== undefined && typeof c['prefix'] !== 'string') throw new TypeError(`route ${i}.credential.prefix must be a string`);
      if (!env[envName]) throw new Error(`route ${i}: environment variable ${envName} is not set`);
      route.credential = {
        header: c['header'],
        prefix: c['prefix'] as string | undefined,
        value: () => {
          const v = env[envName];
          if (!v) throw new Error(`environment variable ${envName} is no longer set`);
          return v;
        },
      };
    }
    return route;
  });
}

function stringList(value: unknown, label: string): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || !value.every((v) => typeof v === 'string')) throw new TypeError(`${label} must be an array of strings`);
  return value as string[];
}

/** Environment variable holding each role's bearer secret. */
export const ROLE_SECRET_ENV: Readonly<Record<ControlRole, string>> = {
  operator: 'NETWORK_AI_LEASE_OPERATOR_SECRET',
  sentry: 'NETWORK_AI_LEASE_SENTRY_SECRET',
  runner: 'NETWORK_AI_LEASE_RUNNER_SECRET',
};

/** Prefix for per-sentry secrets: `NETWORK_AI_LEASE_SENTRY_SECRET_<ID>` gives sentry `<id>` its own identity. */
export const SENTRY_SECRET_ENV_PREFIX = 'NETWORK_AI_LEASE_SENTRY_SECRET_';

/** Read the role secrets that are set; unset roles cannot connect. */
export function readRoleSecrets(env: NodeJS.ProcessEnv = process.env): AuthoritySecrets {
  const out: AuthoritySecrets = {};
  for (const role of Object.keys(ROLE_SECRET_ENV) as ControlRole[]) {
    const value = env[ROLE_SECRET_ENV[role]];
    if (value) out[role] = value;
  }
  const sentries: Record<string, string> = {};
  for (const [name, value] of Object.entries(env)) {
    if (name.startsWith(SENTRY_SECRET_ENV_PREFIX) && value) sentries[name.slice(SENTRY_SECRET_ENV_PREFIX.length).toLowerCase()] = value;
  }
  if (Object.keys(sentries).length > 0) out.sentries = sentries;
  return out;
}
