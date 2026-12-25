/**
 * Conversation log: the full requests and answers of recorded egress routes,
 * written by the proxy, outside the agent's reach.
 *
 * Every run gets its own files. Each entry is encrypted with AES-256-GCM and
 * linked to the one before it by a hash. The proxy puts the hash of the last
 * entry of an exchange in its audit event (`recordHash`), so a log whose end or
 * whole file was removed can be recognized by comparing it with the audit log.
 *
 * @module ConversationLog
 */

import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, scryptSync } from 'node:crypto';
import { closeSync, constants, fstatSync, ftruncateSync, lstatSync, mkdirSync, openSync, readdirSync, statSync, unlinkSync, writeSync } from 'node:fs';
import { basename, join } from 'node:path';
import { readTextFile } from '../safe-fs';

/** One recorded half of an exchange. */
export interface ConversationEntry {
  at: number;
  kind: 'request' | 'response' | 'failure';
  /** Same value for a request and its answer */
  exchangeId: string;
  runId: string;
  leaseId: string;
  route: string;
  method?: string;
  /** Path and query at the upstream */
  path?: string;
  status?: number;
  /** Headers as sent to the upstream, without the credential, or as returned to the agent */
  headers?: Record<string, string>;
  /** Why no answer was returned (`failure`) */
  reason?: string;
  body?: string;
  bodyEncoding?: 'utf8' | 'base64';
}

/** Where {@link EgressProxy} writes recorded routes. A throw or rejection refuses the request. */
export interface ConversationRecorder {
  /** Store one entry before returning; returns its hash. */
  record(entry: ConversationEntry): string | Promise<string>;
}

/** Constructor options for {@link FileConversationLog}. */
export interface FileConversationLogOptions {
  /** Directory of the log; the agent's OS user must not be able to read or write it */
  dir: string;
  /** Encryption secret, at least 32 characters (e.g. `openssl rand -hex 32`) */
  key: string;
  /** Stop recording, and so refuse requests on recorded routes, when the directory holds this much (default 10 GiB) */
  maxTotalBytes?: number;
  /** The same for one run, so that it cannot use up the space of the others (default 1 GiB) */
  maxRunBytes?: number;
  /** Go on in a new file at this size (default 64 MiB) */
  maxFileBytes?: number;
  /** Called once when 80% of `maxTotalBytes`, or of `maxRunBytes` for a run, is used, and again after space was made */
  onWarning?: (message: string) => void;
}

/** Result of {@link readConversationLog}. */
export interface ConversationFile {
  /** The name the file was written under; another name means that it was copied or renamed */
  name: string;
  runId: string;
  startedAt: number;
  entries: ConversationEntry[];
  /** Hash of each entry; every `recordHash` in the proxy audit should be among them */
  hashes: string[];
  /** Line number (from 1) of the first line that is damaged, changed, or out of order; `null` when all are good */
  brokenAt: number | null;
  /** The end of the run's file before this one, unless the proxy was restarted or recorded very many other runs in between; its hash should be among the known ones */
  after?: ConversationEnd;
}

interface Segment { file: string; id: string; seq: number; prev: string; size: number }

/** Where the file before this one ended. */
export interface ConversationEnd {
  /** Hash of its last entry */
  hash: string;
  /** Time of that entry (epoch ms) */
  at: number;
}

const SUFFIX = '.conversation.jsonl';
const MAX_OPEN_RUNS = 10_000;
const MIN_KEY_CHARS = 32;
const RUN_NAME_CHARS = 32;
const NOFOLLOW = constants.O_NOFOLLOW ?? 0;

/** Split a body into text, or base64 when it is not valid UTF-8. */
export function recordedBody(body: Buffer): Pick<ConversationEntry, 'body' | 'bodyEncoding'> {
  const text = body.toString('utf8');
  return Buffer.from(text, 'utf8').equals(body) ? { body: text, bodyEncoding: 'utf8' } : { body: body.toString('base64'), bodyEncoding: 'base64' };
}

/**
 * Encrypted, hash-linked conversation files, one or more per run.
 *
 * @example
 * ```typescript
 * const recorder = new FileConversationLog({ dir: '/var/lib/network-ai/conversations', key: process.env.NETWORK_AI_CONVERSATION_KEY! });
 * new EgressProxy({ ...options, recorder, routes: [{ name: 'model', upstream: 'https://api.example.com', record: true }] });
 * ```
 */
export class FileConversationLog implements ConversationRecorder {
  private readonly segments = new Map<string, Segment>();
  /** The end of the newest file. Each new file names it, so that a cut end is noticed once a later file exists; the audit log covers the newest. */
  private readonly ends = new Map<string, ConversationEnd>();
  private readonly salt = randomBytes(16);
  private readonly secret: Buffer;
  private readonly limits: { total: number; run: number; file: number };
  private total = 0;
  /** Bytes per run, by the hash in the file name */
  private perRun = new Map<string, number>();
  private measuredAt = 0;
  private readonly warned = new Set<string>();

  constructor(private readonly options: FileConversationLogOptions) {
    if (typeof options.dir !== 'string' || options.dir.trim() === '') throw new TypeError('FileConversationLog: dir is required');
    assertKey(options.key);
    this.limits = {
      total: positive(options.maxTotalBytes ?? 10 * 1024 ** 3, 'maxTotalBytes'),
      run: positive(options.maxRunBytes ?? 1024 ** 3, 'maxRunBytes'),
      file: positive(options.maxFileBytes ?? 64 * 1024 ** 2, 'maxFileBytes'),
    };
    mkdirSync(options.dir, { recursive: true, mode: 0o700 });
    if (process.platform !== 'win32' && (statSync(options.dir).mode & 0o077) !== 0) {
      throw new Error('FileConversationLog: other users can open the log directory; run chmod 700 on it');
    }
    this.secret = deriveKey(options.key, this.salt);
    this.measure();
  }

  /** @inheritdoc */
  record(entry: ConversationEntry): string {
    let segment = this.segments.get(entry.runId);
    if (segment && segment.size >= this.limits.file) segment = undefined;
    const fresh = segment ? null : this.newSegment(entry.runId);
    const to = segment ?? fresh!.segment;
    const line = seal(this.secret, to.id, to.seq + 1, to.prev, entry);
    const data = Buffer.from((fresh?.head ?? '') + line.text, 'utf8');
    this.reserve(entry.runId, data.length);
    try {
      this.append(to.file, data, fresh !== null);
    } catch (err) {
      this.segments.delete(entry.runId);
      throw err;
    }
    const run = runName(entry.runId);
    this.total += data.length;
    this.perRun.set(run, (this.perRun.get(run) ?? 0) + data.length);
    to.seq++;
    to.prev = line.hash;
    to.size += data.length;
    this.ends.delete(entry.runId);
    if (this.ends.size >= MAX_OPEN_RUNS) this.ends.delete(this.ends.keys().next().value as string);
    this.ends.set(entry.runId, { hash: line.hash, at: entry.at });
    if (fresh) {
      if (this.segments.size >= MAX_OPEN_RUNS) this.segments.delete(this.segments.keys().next().value as string);
      this.segments.set(entry.runId, to);
    }
    return line.hash;
  }

  private newSegment(runId: string): { segment: Segment; head: string } {
    const id = randomBytes(16).toString('hex');
    const startedAt = Date.now();
    const head = JSON.stringify({ v: 1, id, runId, startedAt, salt: this.salt.toString('hex'), check: keyCheck(this.secret), after: this.ends.get(runId) });
    const file = join(this.options.dir, fileName(runId, startedAt, id));
    return { segment: { file, id, seq: 0, prev: sha256(head), size: 0 }, head: `${head}\n` };
  }

  /** Throws when there is no room; nothing has been written then. */
  private reserve(runId: string, bytes: number): void {
    const run = runName(runId);
    const full = () => (this.total + bytes > this.limits.total ? 'maxTotalBytes' : (this.perRun.get(run) ?? 0) + bytes > this.limits.run ? 'maxRunBytes' : null);
    // Files may have been moved away, or another proxy may use the directory. A full log is not measured for every request.
    const age = Date.now() - this.measuredAt;
    if (age > 60_000 || age < 0 || (full() && age > 5_000)) this.measure();
    const reason = full();
    if (reason) throw new Error(`FileConversationLog: no room left (${reason})`);
    this.warnAt('', this.total + bytes, this.limits.total, 'the conversation log uses');
    this.warnAt(run, (this.perRun.get(run) ?? 0) + bytes, this.limits.run, `the run ${JSON.stringify(runId)} uses`);
  }

  private warnAt(what: string, used: number, limit: number, who: string): void {
    if (used <= limit * 0.8) {
      this.warned.delete(what);
      return;
    }
    if (this.warned.has(what)) return;
    this.warned.add(what);
    try {
      this.options.onWarning?.(`${who} more than 80% of ${limit} bytes; recorded requests are refused when that is full`);
    } catch {
      // A failing alert must not stop the record.
    }
  }

  /** Write all of `data` or nothing. */
  private append(file: string, data: Buffer, create: boolean): void {
    const fd = openSync(file, constants.O_WRONLY | constants.O_APPEND | NOFOLLOW | (create ? constants.O_CREAT | constants.O_EXCL : 0), 0o600);
    let before = 0;
    let ok = false;
    try {
      before = fstatSync(fd).size;
      for (let done = 0; done < data.length;) done += writeSync(fd, data, done);
      ok = true;
    } finally {
      try {
        closeSync(fd);
      } finally {
        if (!ok) this.takeBack(file, create ? null : before);
      }
    }
  }

  /** Remove what a failed write left behind. When that fails too, the reader reports the damaged file. */
  private takeBack(file: string, size: number | null): void {
    try {
      if (size === null) {
        unlinkSync(file);
        return;
      }
      // Windows cannot shorten a file that is open for appending.
      const fd = openSync(file, constants.O_RDWR | NOFOLLOW);
      try {
        ftruncateSync(fd, size);
      } finally {
        closeSync(fd);
      }
    } catch {
      // Nothing more to do here.
    }
  }

  private measure(): void {
    this.total = 0;
    this.perRun = new Map();
    this.measuredAt = Date.now();
    for (const file of listConversationLogs(this.options.dir)) {
      let size = 0;
      try {
        size = lstatSync(file).size;
      } catch {
        continue;
      }
      const run = basename(file).slice(0, RUN_NAME_CHARS);
      this.total += size;
      this.perRun.set(run, (this.perRun.get(run) ?? 0) + size);
    }
  }
}

/** Conversation files in `dir`. */
export function listConversationLogs(dir: string): string[] {
  return readdirSync(dir).filter((f) => f.endsWith(SUFFIX)).sort().map((f) => join(dir, f));
}

/**
 * Decrypt and check one conversation file. Entries after a broken line are not returned.
 *
 * @param file - Path of the file
 * @param key - The secret it was written with
 * @param cache - Pass the same map for several files, so that the key is prepared once per proxy start
 * @throws When the first line is not a valid header, or the file was written with another key
 */
export function readConversationLog(file: string, key: string, cache: Map<string, Buffer> = new Map()): ConversationFile {
  assertKey(key);
  const lines = readTextFile(file).split('\n');
  const head = parseHead(lines[0] ?? '');
  const secret = cache.get(head.salt) ?? deriveKey(key, Buffer.from(head.salt, 'hex'));
  cache.set(head.salt, secret);
  if (head.check !== keyCheck(secret)) throw new Error('written with another key, or the first line was changed');
  const out: ConversationFile = { name: fileName(head.runId, head.startedAt, head.id), runId: head.runId, startedAt: head.startedAt, entries: [], hashes: [], brokenAt: null, ...(head.after ? { after: head.after } : {}) };
  let prev = sha256(lines[0] ?? '');
  // A complete file ends in a line break, so the last part is empty.
  const complete = lines[lines.length - 1] === '';
  const last = complete ? lines.length - 1 : lines.length;
  for (let i = 1; i < last; i++) {
    const opened = complete || i < last - 1 ? unseal(secret, head.id, i, prev, lines[i]!) : null;
    if (opened === null || opened.entry.runId !== head.runId) {
      out.brokenAt = i + 1;
      break;
    }
    out.entries.push(opened.entry);
    out.hashes.push(opened.hash);
    prev = opened.hash;
  }
  // The first line is written together with an entry, and only the entries prove that it is genuine.
  if (out.hashes.length === 0) out.brokenAt ??= 2;
  return out;
}

function assertKey(key: unknown): asserts key is string {
  if (typeof key !== 'string' || key.length < MIN_KEY_CHARS) throw new TypeError(`conversation log: the key needs at least ${MIN_KEY_CHARS} characters`);
}

function positive(value: number, name: string): number {
  if (!Number.isSafeInteger(value) || value < 1) throw new TypeError(`FileConversationLog: ${name} must be a positive integer`);
  return value;
}

/** Run names may differ only by case, or be reserved on some systems, so files are named by hash. */
function runName(runId: string): string {
  return sha256(runId).slice(0, RUN_NAME_CHARS);
}

function fileName(runId: string, startedAt: number, id: string): string {
  return `${runName(runId)}-${startedAt}-${id.slice(0, 8)}${SUFFIX}`;
}

/** Tells a wrong key from a damaged file. */
function keyCheck(secret: Buffer): string {
  return createHmac('sha256', secret).update('network-ai conversation log').digest('hex').slice(0, 16);
}

function deriveKey(key: string, salt: Buffer): Buffer {
  return scryptSync(key, salt, 32);
}

function sha256(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/** The position is authenticated too: a line does not open in another file or place. */
function seal(secret: Buffer, id: string, seq: number, prev: string, entry: ConversationEntry): { text: string; hash: string } {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', secret, iv);
  cipher.setAAD(Buffer.from(`${id}:${seq}:${prev}`, 'utf8'));
  const ct = Buffer.concat([cipher.update(JSON.stringify(entry), 'utf8'), cipher.final()]);
  const data = Buffer.concat([iv, cipher.getAuthTag(), ct]).toString('base64');
  return { text: `${data}\n`, hash: sha256(`${prev}:${data}`) };
}

function unseal(secret: Buffer, id: string, seq: number, prev: string, data: string): { entry: ConversationEntry; hash: string } | null {
  try {
    const raw = Buffer.from(data, 'base64');
    if (raw.toString('base64') !== data || raw.length < 28) return null;
    const decipher = createDecipheriv('aes-256-gcm', secret, raw.subarray(0, 12), { authTagLength: 16 });
    decipher.setAAD(Buffer.from(`${id}:${seq}:${prev}`, 'utf8'));
    decipher.setAuthTag(raw.subarray(12, 28));
    const text = Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString('utf8');
    return { entry: JSON.parse(text) as ConversationEntry, hash: sha256(`${prev}:${data}`) };
  } catch {
    return null;
  }
}

function parseHead(line: string): { id: string; runId: string; startedAt: number; salt: string; check: unknown; after?: ConversationEnd } {
  let raw: unknown;
  try {
    raw = JSON.parse(line);
  } catch {
    raw = null;
  }
  const h = raw as { v?: unknown; id?: unknown; runId?: unknown; startedAt?: unknown; salt?: unknown; check?: unknown; after?: { hash?: unknown; at?: unknown } } | null;
  if (!h || h.v !== 1 || typeof h.id !== 'string' || typeof h.runId !== 'string' || typeof h.startedAt !== 'number'
    || typeof h.salt !== 'string' || !/^[0-9a-f]{32}$/.test(h.salt)) {
    throw new Error('not a conversation log (the first line is damaged)');
  }
  return { id: h.id, runId: h.runId, startedAt: h.startedAt, salt: h.salt, check: h.check, ...(typeof h.after?.hash === 'string' && typeof h.after.at === 'number' ? { after: { hash: h.after.hash, at: h.after.at } } : {}) };
}
