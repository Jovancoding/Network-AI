/**
 * Secure inter-agent messaging (OWASP Agentic ASI-07).
 *
 * Agents that talk to each other — in one process, across processes, or
 * across hosts — need to know who sent a message, that nobody changed or
 * replayed it, and (for sensitive content) that nobody else can read it.
 * Shared secrets cannot tell agents apart, so this module gives every agent
 * its own keys:
 *
 * - **Directory.** An operator or orchestrator key signs an
 *   {@link AgentKeyCard} binding an agent id to its hybrid post-quantum
 *   signing key (Ed25519 + ML-DSA-65) and its key-exchange key
 *   (X25519 + ML-KEM-768). {@link AgentDirectory} accepts only cards signed
 *   by its configured authority keys, so a key cannot be swapped in.
 * - **Authenticity and integrity.** Every {@link SignedAgentMessage} is
 *   signed by the sender's own key over the sender, the recipient, the
 *   message id, the time window, and the body.
 * - **Replay and misdelivery.** Messages name exactly one recipient, expire
 *   (default 60 s, at most 10 min), and each id is accepted once.
 * - **Confidentiality (optional, or required by policy).** The body is
 *   encrypted to the recipient with hybrid X25519 + ML-KEM-768 and
 *   AES-256-GCM, bound to the signed header; the sender signs the ciphertext.
 * - **Content filter.** An optional check (e.g. a prompt-injection detector)
 *   runs on every opened payload before it is handed to the agent.
 *
 * Keep each agent's private keys in that agent's process only, and the
 * directory authority key with the operator or orchestrator.
 *
 * @module AgentChannel
 */

import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'crypto';
import { canonicalHash, canonicalJson } from './asi/canonical';
import { algOf, exportPublicKeyPem, isPostQuantumAlg, parsePublicKeyPem, type PublicKeyLike } from './pq-crypto';
import { generateSigningKeyPair, keyIdOf, signWith, verifyCanonical, type SigningKeyPair, type Signer } from './perpetual/signing';

const AGENT = /^[A-Za-z0-9_.:@-]{1,128}$/;
const KIND = /^[A-Za-z0-9_.:-]{1,64}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;
const MSG_ID = /^[0-9a-f]{32}$/;
const KEM_PUBLIC_BYTES = 1216;
const KEM_CIPHERTEXT_BYTES = 1120;
const KEM_SECRET_BYTES = 32;
/** Encryption scheme name carried in encrypted message bodies. */
export const AGENT_MESSAGE_ENCRYPTION = 'x25519-mlkem768+aes-256-gcm' as const;

interface Kem {
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  encapsulate(publicKey: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array };
  decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array;
}

let kemImpl: Kem | null = null;
function kem(): Kem {
  // Lazy: @noble/post-quantum is ESM; require(esm) needs Node >= 20.19.
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  if (!kemImpl) kemImpl = (require('@noble/post-quantum/hybrid.js') as { ml_kem768_x25519: Kem }).ml_kem768_x25519;
  return kemImpl;
}

const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64url');
function unb64(s: unknown, bytes: number, label: string): Uint8Array {
  if (typeof s !== 'string' || !B64URL.test(s)) throw new AgentMessageError('malformed', `${label} is not base64url`);
  const out = new Uint8Array(Buffer.from(s, 'base64url'));
  if (out.length !== bytes) throw new AgentMessageError('malformed', `${label} has the wrong length`);
  return out;
}

/** Why a message was refused. */
export type AgentMessageErrorCode =
  | 'malformed'
  | 'too-large'
  | 'not-for-me'
  | 'unknown-sender'
  | 'bad-signature'
  | 'expired'
  | 'replay'
  | 'encryption-required'
  | 'decrypt-failed'
  | 'filtered';

/** Thrown when a message cannot be sealed or must be refused. */
export class AgentMessageError extends Error {
  constructor(readonly code: AgentMessageErrorCode, message: string) {
    super(message);
    this.name = 'AgentMessageError';
  }
}

// ── Keys and directory ───────────────────────────────────────────────────────

/** An agent's own keys. Keep them in that agent's process only. */
export interface AgentKeys {
  agentId: string;
  /** Hybrid post-quantum signing key pair (or an HSM-backed `Signer`) */
  signing: SigningKeyPair | Signer;
  /** X25519 + ML-KEM-768 secret key (32-byte seed) */
  kemSecretKey: Uint8Array;
  /** X25519 + ML-KEM-768 public key */
  kemPublicKey: Uint8Array;
}

/** Generate signing and key-exchange keys for `agentId`. */
export function generateAgentKeys(agentId: string): AgentKeys {
  if (typeof agentId !== 'string' || !AGENT.test(agentId)) throw new TypeError('generateAgentKeys: invalid agentId');
  const { publicKey, secretKey } = kem().keygen(new Uint8Array(randomBytes(KEM_SECRET_BYTES)));
  return { agentId, signing: generateSigningKeyPair(), kemSecretKey: secretKey, kemPublicKey: publicKey };
}

/** Binds an agent id to its public keys. */
export interface AgentKeyCard {
  v: 'nai-agent-card-v1';
  agentId: string;
  /** Hybrid post-quantum signing public key (PEM) */
  signingKeyPem: string;
  /** X25519 + ML-KEM-768 public key (base64url); without it the agent cannot receive encrypted messages */
  kemPublicKey?: string;
  issuedAt: number;
  expiresAt: number;
}

/** A key card signed by a directory authority (operator or orchestrator key). */
export interface SignedAgentKeyCard {
  card: AgentKeyCard;
  alg: string;
  keyId: string;
  signature: string;
}

/** Sign a key card for `keys` with a directory authority key (default lifetime 30 days, at most 1 year). */
export function signAgentKeyCard(
  keys: Pick<AgentKeys, 'agentId' | 'kemPublicKey'> & { signing: { publicKey: PublicKeyLike } },
  authorityKey: SigningKeyPair | Signer,
  opts: { ttlMs?: number; now?: number } = {},
): SignedAgentKeyCard {
  if (typeof keys?.agentId !== 'string' || !AGENT.test(keys.agentId)) throw new TypeError('signAgentKeyCard: invalid agentId');
  if (!isPostQuantumAlg(algOf(keys.signing.publicKey))) throw new TypeError('signAgentKeyCard: agent signing keys must be hybrid post-quantum keys');
  if (keys.kemPublicKey !== undefined && keys.kemPublicKey.length !== KEM_PUBLIC_BYTES) throw new TypeError('signAgentKeyCard: invalid key-exchange public key');
  const ttl = opts.ttlMs ?? 30 * 24 * 60 * 60 * 1000;
  if (!Number.isInteger(ttl) || ttl < 60_000 || ttl > 366 * 24 * 60 * 60 * 1000) throw new TypeError('signAgentKeyCard: ttlMs must be between 1 minute and 1 year');
  const issuedAt = opts.now ?? Date.now();
  const card: AgentKeyCard = {
    v: 'nai-agent-card-v1',
    agentId: keys.agentId,
    signingKeyPem: exportPublicKeyPem(keys.signing.publicKey),
    ...(keys.kemPublicKey ? { kemPublicKey: b64(keys.kemPublicKey) } : {}),
    issuedAt,
    expiresAt: issuedAt + ttl,
  };
  const { alg, keyId, signature } = signWith(card, authorityKey, 'directory authority key');
  return { card, alg, keyId, signature };
}

interface DirectoryEntry {
  card: AgentKeyCard;
  signingKey: PublicKeyLike;
  keyId: string;
  kemPublicKey?: Uint8Array;
}

/** Persisted {@link AgentDirectory} revocations. */
export interface AgentDirectoryState {
  v: 'nai-agent-directory-v1';
  revokedBefore: [string, number][];
}

/** Agent id → verified public keys, accepting only cards signed by its authority keys. */
export class AgentDirectory {
  private readonly authorities = new Map<string, PublicKeyLike>();
  private readonly entries = new Map<string, DirectoryEntry>();
  private readonly revokedBefore = new Map<string, number>();
  private readonly now: () => number;

  constructor(opts: { authorityKeys: readonly PublicKeyLike[]; now?: () => number }) {
    if (!Array.isArray(opts?.authorityKeys) || opts.authorityKeys.length === 0 || opts.authorityKeys.length > 16) throw new TypeError('AgentDirectory: 1–16 authority keys required');
    for (const k of opts.authorityKeys) {
      if (!isPostQuantumAlg(algOf(k))) throw new TypeError('AgentDirectory: authority keys must be hybrid post-quantum keys');
      this.authorities.set(keyIdOf(k), k);
    }
    this.now = opts.now ?? Date.now;
  }

  /** Add or replace an agent's card. Refuses unsigned, foreign, expired, revoked, or older cards. */
  add(signedInput: SignedAgentKeyCard): void {
    let signed: SignedAgentKeyCard;
    try {
      signed = JSON.parse(JSON.stringify(signedInput)) as SignedAgentKeyCard;
    } catch {
      throw new TypeError('AgentDirectory.add: card is not plain data');
    }
    const c = signed?.card;
    if (!c || c.v !== 'nai-agent-card-v1' || typeof c.agentId !== 'string' || !AGENT.test(c.agentId) || typeof c.signingKeyPem !== 'string' || c.signingKeyPem.length > 16_384 || !Number.isFinite(c.issuedAt) || !Number.isFinite(c.expiresAt)) {
      throw new TypeError('AgentDirectory.add: malformed card');
    }
    const authority = this.authorities.get(signed.keyId);
    if (!authority || !verifyCanonical(c, signed.signature, authority, signed.alg)) throw new Error('AgentDirectory.add: card is not signed by a directory authority');
    const now = this.now();
    if (c.expiresAt <= now || c.issuedAt > now + 30_000) throw new Error('AgentDirectory.add: card is expired or not yet valid');
    const cutoff = this.revokedBefore.get(c.agentId);
    if (cutoff !== undefined && c.issuedAt <= cutoff) throw new Error('AgentDirectory.add: card was revoked');
    const existing = this.entries.get(c.agentId);
    if (existing && c.issuedAt <= existing.card.issuedAt) throw new Error('AgentDirectory.add: card is not newer than the current one');
    const signingKey = parsePublicKeyPem(c.signingKeyPem, `card ${c.agentId}`);
    if (!isPostQuantumAlg(algOf(signingKey))) throw new TypeError('AgentDirectory.add: agent signing key is not a hybrid post-quantum key');
    if (this.authorities.has(keyIdOf(signingKey))) throw new TypeError('AgentDirectory.add: an agent may not use a directory authority key');
    const kemPublicKey = c.kemPublicKey !== undefined ? unb64(c.kemPublicKey, KEM_PUBLIC_BYTES, 'card key-exchange key') : undefined;
    this.entries.set(c.agentId, { card: c, signingKey, keyId: keyIdOf(signingKey), ...(kemPublicKey ? { kemPublicKey } : {}) });
  }

  /** Remove an agent and refuse every card issued for it up to now. */
  revoke(agentId: string): void {
    if (typeof agentId !== 'string' || !AGENT.test(agentId)) throw new TypeError('AgentDirectory.revoke: invalid agentId');
    this.revokedBefore.set(agentId, this.now());
    this.entries.delete(agentId);
  }

  /** Verified keys of `agentId`, or `null` when unknown, revoked, or expired. */
  lookup(agentId: string): { signingKey: PublicKeyLike; keyId: string; kemPublicKey?: Uint8Array } | null {
    const e = this.entries.get(agentId);
    if (!e || e.card.expiresAt <= this.now()) return null;
    return { signingKey: e.signingKey, keyId: e.keyId, ...(e.kemPublicKey ? { kemPublicKey: e.kemPublicKey } : {}) };
  }

  /** Plain-data revocations to persist across restarts. */
  exportState(): AgentDirectoryState {
    return { v: 'nai-agent-directory-v1', revokedBefore: [...this.revokedBefore] };
  }

  /** Restore {@link exportState} revocations. Only ever adds revocations. */
  restoreState(state: AgentDirectoryState): void {
    const s = JSON.parse(JSON.stringify(state)) as AgentDirectoryState;
    if (!s || s.v !== 'nai-agent-directory-v1' || !Array.isArray(s.revokedBefore) || s.revokedBefore.length > 100_000) throw new TypeError('AgentDirectory.restoreState: malformed state');
    for (const e of s.revokedBefore) {
      if (!Array.isArray(e) || typeof e[0] !== 'string' || !AGENT.test(e[0]) || !Number.isFinite(e[1])) throw new TypeError('AgentDirectory.restoreState: malformed entry');
    }
    for (const [agentId, t] of s.revokedBefore) {
      this.revokedBefore.set(agentId, Math.max(t, this.revokedBefore.get(agentId) ?? -Infinity));
      const e = this.entries.get(agentId);
      if (e && e.card.issuedAt <= t) this.entries.delete(agentId);
    }
  }
}

// ── Messages ─────────────────────────────────────────────────────────────────

/** Plaintext or encrypted message body. */
export type AgentMessageBody =
  | { enc: 'none'; payload: unknown }
  | { enc: typeof AGENT_MESSAGE_ENCRYPTION; kem: string; iv: string; ct: string; tag: string };

/** A signed message from one agent to one other agent. */
export interface SignedAgentMessage {
  v: 'nai-msg-v1';
  id: string;
  from: string;
  to: string;
  kind: string;
  issuedAt: number;
  expiresAt: number;
  body: AgentMessageBody;
  alg: string;
  keyId: string;
  signature: string;
}

/** A verified (and decrypted) message. */
export interface OpenedAgentMessage {
  id: string;
  from: string;
  to: string;
  kind: string;
  issuedAt: number;
  payload: unknown;
  encrypted: boolean;
}

/** Options for {@link AgentChannel}. */
export interface AgentChannelOptions {
  keys: AgentKeys;
  directory: AgentDirectory;
  /** Refuse plaintext messages and encrypt every message sent (default false) */
  requireEncryption?: boolean;
  /** Default message lifetime (default 60 s) */
  defaultTtlMs?: number;
  /** Longest lifetime accepted (default 10 min) */
  maxTtlMs?: number;
  /** Accepted clock difference (default 30 s) */
  maxClockSkewMs?: number;
  /** Largest serialized message accepted (default 1 MiB) */
  maxMessageBytes?: number;
  /** Most unexpired messages remembered per sender (default 100,000); beyond it that sender is refused until some expire */
  maxPendingPerSender?: number;
  /** Runs on every opened payload; return a reason to refuse it (e.g. prompt injection found) */
  filter?: (payload: unknown, from: string) => string | null | undefined;
  now?: () => number;
}

/** Persisted {@link AgentChannel} replay state (entries are `sender\0messageId`). */
export interface AgentChannelState {
  v: 'nai-agent-channel-v1';
  seen: [string, number][];
}

/** Whether `value` contains a `__proto__` key at any depth (refused: downstream copies could pollute prototypes). */
function hasProtoKey(value: unknown, depth = 0): boolean {
  if (depth > 64 || value === null || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.some((v) => hasProtoKey(v, depth + 1));
  for (const k of Object.keys(value)) {
    if (k === '__proto__' || hasProtoKey((value as Record<string, unknown>)[k], depth + 1)) return true;
  }
  return false;
}

const SEEN_KEY = /^[A-Za-z0-9_.:@-]{1,128}\0[0-9a-f]{32}$/;

/** One agent's end of authenticated, replay-protected, optionally encrypted messaging. */
export class AgentChannel {
  readonly agentId: string;
  private readonly keys: AgentKeys;
  private readonly directory: AgentDirectory;
  /** `sender\0messageId` → time after which the entry can be forgotten */
  private readonly seen = new Map<string, number>();
  private readonly perSender = new Map<string, number>();
  private nextPruneAt = 0;
  private readonly perSenderCap: number;
  private readonly defaultTtl: number;
  private readonly maxTtl: number;
  private readonly skew: number;
  private readonly maxBytes: number;
  private readonly now: () => number;

  constructor(private readonly opts: AgentChannelOptions) {
    const k = opts?.keys;
    if (!k || typeof k.agentId !== 'string' || !AGENT.test(k.agentId)) throw new TypeError('AgentChannel: keys.agentId is invalid');
    if (!(k.kemSecretKey instanceof Uint8Array) || k.kemSecretKey.length !== KEM_SECRET_BYTES) throw new TypeError('AgentChannel: keys.kemSecretKey is invalid');
    if (!(opts.directory instanceof AgentDirectory)) throw new TypeError('AgentChannel: directory is required');
    this.agentId = k.agentId;
    this.keys = k;
    this.directory = opts.directory;
    this.now = opts.now ?? Date.now;
    this.defaultTtl = opts.defaultTtlMs ?? 60_000;
    this.maxTtl = opts.maxTtlMs ?? 10 * 60_000;
    this.skew = opts.maxClockSkewMs ?? 30_000;
    this.maxBytes = opts.maxMessageBytes ?? 1024 * 1024;
    this.perSenderCap = opts.maxPendingPerSender ?? 100_000;
    if (!Number.isInteger(this.perSenderCap) || this.perSenderCap < 1 || this.perSenderCap > 1_000_000) throw new TypeError('AgentChannel: maxPendingPerSender must be 1–1,000,000');
    if (!(this.defaultTtl >= 1_000 && this.defaultTtl <= this.maxTtl && this.maxTtl <= 24 * 60 * 60_000)) throw new TypeError('AgentChannel: invalid ttl settings');
    if (!(this.skew >= 0 && this.skew <= 10 * 60_000) || !(this.maxBytes >= 1_024 && this.maxBytes <= 64 * 1024 * 1024)) throw new TypeError('AgentChannel: invalid limits');
    const own = this.directory.lookup(this.agentId);
    if (!own || own.keyId !== keyIdOf(k.signing.publicKey)) throw new Error('AgentChannel: the directory has no current card for this agent\'s signing key');
  }

  /** Seal `payload` for `to`. Encrypts when asked or when the channel requires encryption. */
  seal(to: string, payload: unknown, opts: { kind?: string; ttlMs?: number; encrypt?: boolean } = {}): SignedAgentMessage {
    if (typeof to !== 'string' || !AGENT.test(to)) throw new TypeError('AgentChannel.seal: invalid recipient');
    const kind = opts.kind ?? 'message';
    if (!KIND.test(kind)) throw new TypeError('AgentChannel.seal: invalid kind');
    const ttl = opts.ttlMs ?? this.defaultTtl;
    if (!Number.isInteger(ttl) || ttl < 1_000 || ttl > this.maxTtl) throw new TypeError(`AgentChannel.seal: ttlMs must be between 1 s and ${this.maxTtl} ms`);
    let plain: string;
    try {
      plain = canonicalJson(payload ?? null);
    } catch (err) {
      throw new TypeError(`AgentChannel.seal: payload is not serializable (${(err as Error).message})`);
    }
    if (hasProtoKey(JSON.parse(plain))) throw new TypeError('AgentChannel.seal: payload contains a __proto__ key');
    const issuedAt = this.now();
    const header = { v: 'nai-msg-v1' as const, id: randomBytes(16).toString('hex'), from: this.agentId, to, kind, issuedAt, expiresAt: issuedAt + ttl };
    let body: AgentMessageBody;
    if (opts.encrypt === true || this.opts.requireEncryption === true) {
      const recipient = this.directory.lookup(to);
      if (!recipient?.kemPublicKey) throw new Error(`AgentChannel.seal: no key-exchange key for ${to} in the directory`);
      const { cipherText, sharedSecret } = kem().encapsulate(recipient.kemPublicKey);
      const key = messageKey(sharedSecret, cipherText, header);
      const iv = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', key, iv);
      cipher.setAAD(Buffer.from(canonicalHash(header), 'hex'));
      const ct = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
      body = { enc: AGENT_MESSAGE_ENCRYPTION, kem: b64(cipherText), iv: b64(iv), ct: b64(ct), tag: b64(cipher.getAuthTag()) };
    } else {
      body = { enc: 'none', payload: JSON.parse(plain) as unknown };
    }
    const message = { ...header, body };
    const { alg, keyId, signature } = signWith(message, this.keys.signing, `agent ${this.agentId}`);
    const sealed: SignedAgentMessage = { ...message, alg, keyId, signature };
    if (Buffer.byteLength(JSON.stringify(sealed)) > this.maxBytes) throw new AgentMessageError('too-large', 'message exceeds maxMessageBytes');
    return sealed;
  }

  /** Verify, decrypt, and filter a message addressed to this agent; throws {@link AgentMessageError}. */
  open(input: unknown): OpenedAgentMessage {
    let raw: string;
    try {
      raw = JSON.stringify(input);
    } catch {
      throw new AgentMessageError('malformed', 'message is not plain data');
    }
    if (typeof raw !== 'string') throw new AgentMessageError('malformed', 'message is missing');
    if (Buffer.byteLength(raw) > this.maxBytes) throw new AgentMessageError('too-large', 'message exceeds maxMessageBytes');
    const m = JSON.parse(raw) as SignedAgentMessage;
    if (!m || m.v !== 'nai-msg-v1' || typeof m.id !== 'string' || !MSG_ID.test(m.id) || typeof m.from !== 'string' || !AGENT.test(m.from)
      || typeof m.to !== 'string' || typeof m.kind !== 'string' || !KIND.test(m.kind) || !Number.isFinite(m.issuedAt) || !Number.isFinite(m.expiresAt) || !m.body || typeof m.body !== 'object') {
      throw new AgentMessageError('malformed', 'message is malformed');
    }
    if (m.to !== this.agentId) throw new AgentMessageError('not-for-me', `message is for ${m.to}`);
    const sender = this.directory.lookup(m.from);
    if (!sender) throw new AgentMessageError('unknown-sender', `${m.from} is not in the directory (unknown, revoked, or expired)`);
    const { alg, keyId, signature, ...signedPart } = m;
    if (keyId !== sender.keyId || alg !== algOf(sender.signingKey) || !verifyCanonical(signedPart, signature, sender.signingKey, alg)) {
      throw new AgentMessageError('bad-signature', `signature does not verify for ${m.from}`);
    }
    const now = this.now();
    if (m.issuedAt > now + this.skew || m.expiresAt <= now - this.skew || m.expiresAt <= m.issuedAt || m.expiresAt - m.issuedAt > this.maxTtl) {
      throw new AgentMessageError('expired', 'message is expired or outside the accepted time window');
    }
    // Keyed by sender, so another agent cannot use up a legitimate message's id.
    const seenKey = `${m.from}\0${m.id}`;
    this.prune(now);
    if (this.seen.has(seenKey)) throw new AgentMessageError('replay', `message ${m.id} from ${m.from} was already accepted`);
    if ((this.perSender.get(m.from) ?? 0) >= this.perSenderCap) throw new AgentMessageError('replay', `too many unexpired messages from ${m.from}`);
    if (this.seen.size >= 1_000_000) throw new AgentMessageError('replay', 'too many messages in flight');

    let payload: unknown;
    const encrypted = m.body.enc !== 'none';
    if (m.body.enc === 'none') {
      if (this.opts.requireEncryption === true) throw new AgentMessageError('encryption-required', 'plaintext messages are refused on this channel');
      payload = m.body.payload;
    } else if (m.body.enc === AGENT_MESSAGE_ENCRYPTION) {
      const b = m.body;
      const header = { v: m.v, id: m.id, from: m.from, to: m.to, kind: m.kind, issuedAt: m.issuedAt, expiresAt: m.expiresAt };
      try {
        const sharedSecret = kem().decapsulate(unb64(b.kem, KEM_CIPHERTEXT_BYTES, 'kem'), this.keys.kemSecretKey);
        const decipher = createDecipheriv('aes-256-gcm', messageKey(sharedSecret, unb64(b.kem, KEM_CIPHERTEXT_BYTES, 'kem'), header), unb64(b.iv, 12, 'iv'));
        decipher.setAAD(Buffer.from(canonicalHash(header), 'hex'));
        decipher.setAuthTag(Buffer.from(unb64(b.tag, 16, 'tag')));
        if (typeof b.ct !== 'string' || !B64URL.test(b.ct)) throw new Error('bad ciphertext');
        const plain = Buffer.concat([decipher.update(Buffer.from(b.ct, 'base64url')), decipher.final()]).toString('utf8');
        payload = JSON.parse(plain) as unknown;
      } catch {
        throw new AgentMessageError('decrypt-failed', 'message could not be decrypted');
      }
    } else {
      throw new AgentMessageError('malformed', 'unknown message encryption');
    }

    if (hasProtoKey(payload)) throw new AgentMessageError('malformed', 'payload contains a __proto__ key');
    if (this.opts.filter) {
      let reason: string | null | undefined;
      try {
        reason = this.opts.filter(payload, m.from);
      } catch (err) {
        reason = `filter failed: ${err instanceof Error ? err.message : String(err)}`;
      }
      if (reason) throw new AgentMessageError('filtered', String(reason).slice(0, 256));
    }
    this.remember(seenKey, m.from, m.expiresAt + this.skew);
    return { id: m.id, from: m.from, to: m.to, kind: m.kind, issuedAt: m.issuedAt, payload, encrypted };
  }

  private remember(key: string, from: string, until: number): void {
    if (!this.seen.has(key)) this.perSender.set(from, (this.perSender.get(from) ?? 0) + 1);
    this.seen.set(key, Math.max(until, this.seen.get(key) ?? -Infinity));
  }

  /** Forget expired entries; runs at most once a second, or when a cap is reached. */
  private prune(now: number): void {
    if (now < this.nextPruneAt && this.seen.size < 1_000_000) return;
    this.nextPruneAt = now + 1_000;
    for (const [key, until] of this.seen) {
      if (until >= now) continue;
      this.seen.delete(key);
      const from = key.slice(0, key.indexOf('\0'));
      const n = (this.perSender.get(from) ?? 1) - 1;
      if (n > 0) this.perSender.set(from, n);
      else this.perSender.delete(from);
    }
  }

  /** Plain-data accepted message ids, so a restart cannot reopen the replay window. */
  exportState(): AgentChannelState {
    const now = this.now();
    return { v: 'nai-agent-channel-v1', seen: [...this.seen].filter(([, until]) => until >= now) };
  }

  /** Restore {@link exportState} ids. Only ever adds ids. */
  restoreState(state: AgentChannelState): void {
    const s = JSON.parse(JSON.stringify(state)) as AgentChannelState;
    if (!s || s.v !== 'nai-agent-channel-v1' || !Array.isArray(s.seen) || s.seen.length > 1_000_000) throw new TypeError('AgentChannel.restoreState: malformed state');
    for (const e of s.seen) {
      if (!Array.isArray(e) || typeof e[0] !== 'string' || !SEEN_KEY.test(e[0]) || !Number.isFinite(e[1])) throw new TypeError('AgentChannel.restoreState: malformed entry');
    }
    for (const [key, until] of s.seen) this.remember(key, key.slice(0, key.indexOf('\0')), until);
  }
}

function messageKey(sharedSecret: Uint8Array, kemCipherText: Uint8Array, header: object): Buffer {
  return Buffer.from(hkdfSync('sha256', sharedSecret, kemCipherText, Buffer.from(`nai-msg-v1\0${canonicalJson(header)}`, 'utf8'), 32));
}
