/**
 * Tracks influence between the agents of an MCP server.
 *
 * {@link McpInfluence} connects the parts that already exist: a
 * `LineageTracker` records what each agent read and wrote through the tools,
 * and a `QuarantineManager` holds the operator's decisions. It adds what a
 * running server needs:
 *
 * - **A file.** What is new is written to it before an agent gets its answer.
 *   When that fails, every tool call is refused until a restart: the server
 *   does not go on with a record that has a gap.
 * - **A gate.** A quarantined agent gets no tool call through. An agent that
 *   read tainted material can still read, but not write.
 * - **A door for the operator** ({@link startInfluenceServer}), on a port of
 *   its own and only on this computer. Releasing an agent and clearing taint
 *   also need the operator's signature.
 *
 * It does not find a compromised agent; somebody has to name it.
 *
 * @module McpInfluence
 */

import { closeSync, existsSync, fstatSync, fsyncSync, ftruncateSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeSync } from 'fs';
import { createHash } from 'crypto';
import type { IncomingMessage, Server, ServerResponse } from 'http';
import { dirname, resolve } from 'path';
import { QuarantineManager, type QuarantineRecord, type QuarantineState, type SignedQuarantineRelease } from './defence/quarantine';
import { DirectiveVerifier } from './governance/directives';
import { LineageTracker, type AffectedAgent, type LineageEntry, type LineageEvent, type LineageNode, type LineageState } from './governance/lineage';
import { LOCK_STALE_MS, ProcessLock } from './governance/process-lock';
import { McpErrorCode, type McpJsonRpcRequest, type McpJsonRpcResponse } from './mcp-bridge';
import type { MCPToolDefinition } from './mcp-blackboard-tools';
import type { McpCaller } from './mcp-identity';
import type { ControlLineage } from './mcp-tools-control';
import type { PublicKeyLike } from './pq-crypto';
import { storedBlackboardKey } from './shared-blackboard';
import { bearerToken, createHardenedServer, matchesSecret, parseJsonObject, parseRequestTarget, readRequestBody, RequestBodyTooLargeError, secretDigest } from './server-guards';

const FORMAT = 'nai-mcp-influence-v1';
/** Room for a signed order that clears 10,000 entries */
const MAX_BODY = 1024 * 1024;
const COMPACT_BYTES = 64 * 1024 * 1024;

/** Thrown for a request of the operator that cannot be carried out. Nothing was changed. */
export class InfluenceRefusedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InfluenceRefusedError';
  }
}

/** Thrown when another process has the file open. */
export class InfluenceFileInUseError extends Error {
  constructor(file: string, lock: string) {
    super(`${file} is in use (${lock}); after a crash it can be opened again within ${LOCK_STALE_MS / 1000} s`);
    this.name = 'InfluenceFileInUseError';
  }
}

/** Something the operator should see in the log. */
export type InfluenceEvent =
  | ({ type: 'lineage' } & LineageEvent)
  | { type: 'quarantine' | 'release' | 'restarted'; at: number; agentId: string; id?: string; reason?: string }
  /** The record can no longer be trusted or written; every tool call is refused */
  | { type: 'stopped'; at: number; reason: string };

/** Options for {@link McpInfluence}. */
export interface McpInfluenceOptions {
  /** The record, in a directory that agents can neither read nor write */
  file: string;
  /**
   * Start a new record. The file must not exist then. Without this, a missing
   * file is an error, because the quarantines in it would be forgotten.
   */
  create?: boolean;
  /** Names of the agents that may connect */
  agents: readonly string[];
  /** Verifies releases and orders to clear taint; hybrid post-quantum */
  operatorPublicKey: PublicKeyLike;
  /** Entry of the blackboard, to finish what a crash cut off between writing an entry and recording it */
  readEntry: (key: string) => LineageEntry | null | undefined;
  /** Name under which the board stores a key, when it is not a `SharedBlackboard` */
  storedKey?: (key: string) => string;
  /** Entries remembered one by one (default 50,000), see `LineageTracker` */
  maxNodes?: number;
  /** The file is written anew when this much was added to it, and more than it had (default 64 MiB) */
  compactBytes?: number;
  onEvent?: (event: InfluenceEvent) => void;
  now?: () => number;
}

/** What the operator sees. */
export interface InfluenceStatus {
  /** Why every tool call is refused, or `null` */
  stopped: string | null;
  quarantined: { id: string; agentId: string; at: number; reason: string }[];
  /** Agents that read or wrote tainted material; they can read, but not write */
  affected: AffectedAgent[];
  /** Number of tainted entries */
  tainted: number;
}

/** A bridge that `McpSseServer` can serve. */
export interface InfluenceBridge {
  handleRPC(request: McpJsonRpcRequest, caller?: McpCaller): Promise<McpJsonRpcResponse>;
  name?: string;
  allDefinitions?: () => MCPToolDefinition[];
}

interface Snapshot { v: typeof FORMAT; lineage: LineageState; quarantines: QuarantineState }
/** A line after the first: an entry was read (`r`), is about to be written (`i`), or was written (`w`) */
type Op =
  | { o: 'r' | 'w'; t: number; a: string; e: { key: string; sourceAgent: string; timestamp: string } }
  | { o: 'i'; t: number; a: string; k: string };

interface Announced { t: number; a: string; k: string }

/** Records influence between agents and holds back what a quarantined agent influenced. */
export class McpInfluence {
  /** Give this to the tool providers of the server as `lineage`. */
  readonly lineage: ControlLineage;
  private readonly file: string;
  private readonly agents: ReadonlySet<string>;
  private readonly tracker: LineageTracker;
  private readonly quarantines: QuarantineManager;
  private readonly lock: ProcessLock;
  private readonly clock: () => number;
  /** Time of the line that is being read back, or `null` */
  private replayed: number | null = null;
  private fd: number | null = null;
  private last = '';
  private waiting: string[] = [];
  private snapshotBytes = 0;
  private addedBytes = 0;
  private problem: string | null = null;
  /** A write that was announced and not yet recorded */
  private announced: Announced | null = null;
  private operating: Promise<unknown> = Promise.resolve();

  constructor(private readonly options: McpInfluenceOptions) {
    if (typeof options?.file !== 'string' || options.file === '') throw new TypeError('McpInfluence: file is required');
    if (!Array.isArray(options.agents) || options.agents.length === 0) throw new TypeError('McpInfluence: agents with fixed names are required');
    if (typeof options.readEntry !== 'function') throw new TypeError('McpInfluence: readEntry is required');
    this.file = resolve(options.file);
    this.agents = new Set(options.agents);
    this.clock = options.now ?? Date.now;
    const now = (): number => this.replayed ?? this.clock();
    this.tracker = new LineageTracker({
      directives: new DirectiveVerifier({ operatorKeys: [options.operatorPublicKey], now }), maxNodes: options.maxNodes ?? 50_000, now,
      onEvent: (e) => { if (this.replayed === null) this.emit({ type: 'lineage', ...e }); },
    });
    this.quarantines = new QuarantineManager({ operatorPublicKey: options.operatorPublicKey, lineage: this.tracker, now });
    this.lineage = {
      readEntry: (agentId, entry) => {
        this.settle();
        // Nothing new: an agent that lists the board every second must not fill the disk.
        if (!this.tracker.hasRead(agentId, entry)) this.waiting.push(this.line({ o: 'r', t: this.clock(), a: agentId, e: slim(entry) }));
        return this.tracker.readEntry(agentId, entry);
      },
      willWrite: (agentId, key) => {
        this.settle();
        const next = { t: this.clock(), a: agentId, k: (options.storedKey ?? storedBlackboardKey)(key) };
        this.waiting.push(this.line({ o: 'i', ...next }));
        if (!this.flush()) throw new Error(this.refusal());
        this.announced = next;
      },
      wroteEntry: (agentId, entry) => {
        this.announced = null;
        this.waiting.push(this.line({ o: 'w', t: this.clock(), a: agentId, e: slim(entry) }));
        return this.tracker.wroteEntry(agentId, entry);
      },
      commitProblem: (agentId) => this.tracker.commitProblem(agentId),
      taintOfEntry: (entry) => this.tracker.taintOfEntry(entry),
    };

    if (options.create) mkdirSync(dirname(this.file), { recursive: true, mode: 0o700 });
    this.lock = new ProcessLock(this.file, () => this.stop('another process took over the file'), (lock) => new InfluenceFileInUseError(this.file, lock));
    try {
      if (options.create) {
        if (existsSync(this.file)) throw new Error(`${this.file} exists already; start without creating a new record`);
      } else {
        this.load();
      }
      // From here on the file holds one line with the state, and what is new after it.
      this.rewrite();
    } catch (err) {
      this.closeFile();
      this.lock.release();
      throw err;
    }
  }

  /** `bridge` behind the gate. Serve this one to the agents. */
  protect(bridge: InfluenceBridge): InfluenceBridge {
    return {
      ...(bridge.name !== undefined ? { name: bridge.name } : {}),
      ...(bridge.allDefinitions ? { allDefinitions: () => bridge.allDefinitions!() } : {}),
      handleRPC: async (request, caller) => {
        if (request?.method !== 'tools/call') return bridge.handleRPC(request, caller);
        const refuse = (message: string): McpJsonRpcResponse => ({ jsonrpc: '2.0', id: request.id ?? null, error: { code: McpErrorCode.InvalidRequest, message } });
        if (!caller) return refuse('Refused: this server needs a connection with a fixed agent name');
        const { agentId } = caller.identity;
        const denied = (): string | null => (this.problem !== null ? this.refusal() : this.quarantines.isQuarantined(agentId) ? 'Refused: this agent is quarantined' : null);
        const before = denied();
        if (before) return refuse(before);
        const response = await bridge.handleRPC(request, caller);
        // What the agent is about to learn is on disk first.
        if (this.flush() && this.addedBytes > (this.options.compactBytes ?? COMPACT_BYTES) && this.addedBytes > this.snapshotBytes) {
          try { this.save(); } catch { /* `denied` says so */ }
        }
        const after = denied();
        return after ? refuse(after) : response;
      },
    };
  }

  /** Stop an agent: no more tool calls, and everything based on what it wrote is tainted. */
  quarantine(agentId: string, reason: string): Promise<QuarantineRecord> {
    return this.operate(async () => {
      this.known(agentId);
      const text = typeof reason === 'string' ? reason.trim() : '';
      if (text === '') throw new InfluenceRefusedError('give a reason');
      const again = this.quarantines.isQuarantined(agentId);
      const rec = await this.quarantines.quarantine({ agentId, reason: text, source: 'operator' });
      if (again) return rec;
      this.save();
      this.emit({ type: 'quarantine', at: rec.at, agentId, id: rec.id, reason: rec.reason });
      return rec;
    });
  }

  /** End a quarantine with a release signed by the operator. The agent can write again after {@link restarted}. */
  release(signed: SignedQuarantineRelease): Promise<QuarantineRecord> {
    return this.operate(async () => {
      const rec = await this.quarantines.release(signed).catch((err: unknown) => { throw new InfluenceRefusedError(message(err)); });
      this.save();
      this.emit({ type: 'release', at: rec.releasedAt!, agentId: rec.agentId, id: rec.id });
      return rec;
    });
  }

  /** Clear the entries named in an order signed by the operator (`clear-taint`). */
  clear(signed: unknown): Promise<{ cleared: string[]; newer: string[]; gone: string[] }> {
    return this.operate(async () => {
      let result: { cleared: string[]; newer: string[]; gone: string[] };
      try {
        result = this.tracker.clear(signed);
      } catch (err) {
        throw new InfluenceRefusedError(message(err));
      }
      this.save();
      return result;
    });
  }

  /** The agent was started again and remembers nothing, so what it read before no longer counts against it. */
  restarted(agentId: string): Promise<void> {
    return this.operate(async () => {
      this.known(agentId);
      if (this.quarantines.isQuarantined(agentId)) throw new InfluenceRefusedError('the agent is quarantined; release it first');
      this.tracker.startContext(agentId);
      this.save();
      this.emit({ type: 'restarted', at: this.clock(), agentId });
    });
  }

  /** Quarantines, the agents they affect, and whether the server works. */
  status(): InfluenceStatus {
    return {
      stopped: this.problem,
      quarantined: this.quarantines.list().map(({ id, agentId, at, reason }) => ({ id, agentId, at, reason })),
      affected: this.tracker.affected(),
      tainted: this.tracker.taintedCount,
    };
  }

  /** Tainted entries, the newest `limit` (default 1,000), oldest first. */
  tainted(limit = 1_000): LineageNode[] {
    return this.tracker.tainted(limit);
  }

  /** Write what is left and let go of the file. */
  close(): void {
    this.flush();
    this.stop('closed', false);
    this.lock.release();
  }

  // ── internals ──────────────────────────────────────────────────────────────

  /** A misspelled name would look like a quarantine and stop nobody. */
  private known(agentId: string): void {
    if (typeof agentId !== 'string' || !(this.agents.has(agentId) || this.tracker.knowsAgent(agentId))) throw new InfluenceRefusedError('no agent has this name');
  }

  /** One request of the operator at a time. */
  private operate<T>(run: () => Promise<T>): Promise<T> {
    const next = this.operating.then(() => {
      this.settle();
      if (this.problem !== null) throw new Error(this.refusal());
      return run();
    });
    this.operating = next.catch(() => undefined);
    return next;
  }

  /**
   * A write that failed can still have reached the board, for example when only
   * saving the board failed. Then others can read the entry, so it counts.
   */
  private settle(): void {
    const open = this.announced;
    this.announced = null;
    const entry = open && this.reached(open);
    if (entry) this.lineage.wroteEntry(open.a, entry);
  }

  /** The entry an announced write left on the board, or `null`. */
  private reached({ t, a, k }: Announced): LineageEntry | null {
    let entry: LineageEntry | null | undefined;
    try {
      entry = this.options.readEntry(k);
    } catch {
      return null; // Not a name the board accepts
    }
    return entry && (entry.source_agent ?? entry.sourceAgent) === a && Date.parse(entry.timestamp) >= t ? entry : null;
  }

  private refusal(): string {
    return `Refused: influence cannot be recorded (${this.problem ?? 'unknown'}); the server needs a restart`;
  }

  private stop(reason: string, report = true): void {
    if (this.problem !== null) return;
    this.problem = reason;
    this.waiting = [];
    this.closeFile();
    if (report) this.emit({ type: 'stopped', at: this.clock(), reason });
  }

  private closeFile(): void {
    if (this.fd === null) return;
    const fd = this.fd;
    this.fd = null;
    try { closeSync(fd); } catch { /* nothing more to do */ }
  }

  /** Each line carries a hash over itself and the line before, so that damage is noticed. */
  private line(value: Op | Snapshot): string {
    const json = JSON.stringify(value);
    this.last = chain(this.last, json);
    return `${this.last} ${json}\n`;
  }

  /** Put the waiting lines on disk. Returns whether the server can go on. */
  private flush(): boolean {
    this.settle();
    if (this.problem !== null || this.fd === null) return false;
    if (this.waiting.length === 0) return true;
    const data = Buffer.from(this.waiting.join(''), 'utf8');
    this.waiting = [];
    try {
      writeAll(this.fd, data);
      fsyncSync(this.fd);
    } catch (err) {
      this.stop(message(err));
      return false;
    }
    this.addedBytes += data.length;
    return true;
  }

  /** Write the state after a decision of the operator. When it cannot be kept, nobody goes on. */
  private save(): void {
    try {
      this.rewrite();
    } catch (err) {
      this.stop(message(err));
      throw new Error(`${this.refusal()}. This order was not kept; give it again after the restart`);
    }
  }

  private rewrite(): void {
    // The state contains what the waiting lines would add.
    this.waiting = [];
    this.last = '';
    const data = Buffer.from(this.line({ v: FORMAT, lineage: this.tracker.exportState(), quarantines: this.quarantines.exportState() }), 'utf8');
    const next = `${this.file}.new`;
    rmSync(next, { force: true });
    const fd = openSync(next, 'wx', 0o600);
    try {
      writeAll(fd, data);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    // Windows does not replace a file that is open.
    this.closeFile();
    replaceFile(next, this.file);
    syncDirectory(dirname(this.file));
    this.fd = openSync(this.file, 'a', 0o600);
    this.snapshotBytes = data.length;
    this.addedBytes = 0;
  }

  /** Read the file back, and finish what a crash cut off. */
  private load(): void {
    let data: Buffer;
    try {
      const fd = openSync(this.file, 'r+');
      try {
        if (!fstatSync(fd).isFile()) throw new Error('not a regular file');
        data = readFileSync(fd);
        // Bytes after the last newline belong to an answer that no agent got.
        const end = data.lastIndexOf(10) + 1;
        if (end > 0 && end < data.length) { ftruncateSync(fd, end); data = data.subarray(0, end); }
      } finally {
        closeSync(fd);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') throw new Error(`${this.file} does not exist. Quarantines would be forgotten without it. For the first start, create a new record.`);
      throw err;
    }
    const damaged = (n: number): Error => new Error(`${this.file} is damaged at line ${n}. Restore it from a backup; without it, quarantines would be forgotten.`);
    /** The write announced in the line before. When another line follows, the server went on after it. */
    let open: Announced | null = null;
    let n = 0;
    try {
      for (let from = 0; from < data.length; n++) {
        const to = data.indexOf(10, from);
        const text = data.toString('utf8', from, to < 0 ? data.length : to);
        const json = text.slice(33);
        if (to < 0 || text.slice(0, 33) !== `${chain(this.last, json)} `) throw damaged(n + 1);
        this.last = text.slice(0, 32);
        from = to + 1;
        if (n === 0) {
          const s = JSON.parse(json) as Snapshot;
          if (s.v !== FORMAT) throw new Error('unknown format');
          this.tracker.restoreState(s.lineage);
          this.quarantines.restoreState(s.quarantines);
          continue;
        }
        const op = JSON.parse(json) as Op;
        this.replayed = op.t;
        open = op.o === 'i' ? op : null;
        if (op.o === 'r') this.tracker.readEntry(op.a, op.e);
        else if (op.o === 'w') this.tracker.wroteEntry(op.a, op.e);
        else if (op.o !== 'i') throw new Error('unknown line');
      }
      if (n === 0) throw damaged(1);
      const entry = open && this.reached(open);
      if (open && entry) {
        this.replayed = open.t;
        this.tracker.wroteEntry(open.a, entry);
      }
    } catch (err) {
      throw err instanceof SyntaxError || err instanceof TypeError ? damaged(n + 1) : err;
    } finally {
      this.replayed = null;
    }
  }

  private emit(event: InfluenceEvent): void {
    try {
      this.options.onEvent?.(event);
    } catch {
      // A log that fails must not change a decision.
    }
  }
}

/** Options for {@link startInfluenceServer}. */
export interface InfluenceServerOptions {
  /** Secret of the operator, at least 32 characters. No agent may have it. */
  secret: string;
  port: number;
}

/**
 * The operator's door, always on 127.0.0.1. It listens on a port of its own,
 * so nothing that agents can reach leads to it.
 *
 * `GET /v1/status`, `GET /v1/tainted`, `POST /v1/quarantine`,
 * `POST /v1/release`, `POST /v1/clear`, `POST /v1/restarted`.
 */
export function startInfluenceServer(influence: McpInfluence, options: InfluenceServerOptions): Server {
  if (typeof options?.secret !== 'string' || !/^[\x21-\x7e]{32,}$/.test(options.secret)) throw new TypeError('influence server: the secret must have at least 32 characters, without spaces');
  const digest = secretDigest(options.secret);
  /** Times of the last failed attempts */
  let failed: number[] = [];
  const route = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const target = parseRequestTarget(req.url);
    if (!target) return send(res, 400, { error: 'bad request' });
    if (!matchesSecret(bearerToken(req), digest)) {
      const at = Date.now();
      failed = failed.filter((t) => t > at - 60_000);
      if (failed.length < 60) failed.push(at);
      else return send(res, 429, { error: 'too many requests' });
      return send(res, 401, { error: 'unauthorized' });
    }
    if (req.method === 'GET') {
      if (target.path === '/v1/status') return send(res, 200, influence.status());
      if (target.path === '/v1/tainted') return send(res, 200, { entries: influence.tainted() });
      return send(res, 404, { error: 'not found' });
    }
    if (req.method !== 'POST') return send(res, 405, { error: 'method not allowed' });
    let body: Record<string, unknown>;
    try {
      body = parseJsonObject((await readRequestBody(req, MAX_BODY)).toString('utf8'));
    } catch (err) {
      return send(res, err instanceof RequestBodyTooLargeError ? 413 : 400, { error: 'malformed request' });
    }
    try {
      if (target.path === '/v1/quarantine') return send(res, 200, await influence.quarantine(body['agentId'] as string, body['reason'] as string));
      if (target.path === '/v1/release') return send(res, 200, await influence.release(body as unknown as SignedQuarantineRelease));
      if (target.path === '/v1/clear') return send(res, 200, await influence.clear(body));
      if (target.path === '/v1/restarted') { await influence.restarted(body['agentId'] as string); return send(res, 200, { ok: true }); }
      return send(res, 404, { error: 'not found' });
    } catch (err) {
      return send(res, err instanceof InfluenceRefusedError ? 422 : 503, { error: message(err) });
    }
  };
  const server = createHardenedServer((req, res) => { void route(req, res).catch(() => send(res, 500, { error: 'internal error' })); });
  server.listen(options.port, '127.0.0.1');
  return server;
}

function send(res: ServerResponse, status: number, body: unknown): void {
  if (res.headersSent) return;
  const early = res.req !== undefined && !res.req.complete;
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...(early ? { Connection: 'close' } : {}) }).end(JSON.stringify(body));
}

/** What identifies an entry. Its value stays out of the file. */
function slim(e: LineageEntry): { key: string; sourceAgent: string; timestamp: string } {
  return { key: e.key, sourceAgent: e.source_agent ?? e.sourceAgent ?? '', timestamp: e.timestamp };
}

function chain(before: string, json: string): string {
  return createHash('sha256').update(before).update(json, 'utf8').digest('hex').slice(0, 32);
}

function writeAll(fd: number, data: Buffer): void {
  for (let done = 0; done < data.length;) done += writeSync(fd, data, done);
}

/** On Windows, a program that reads the file for a moment, such as a backup or a virus scanner, blocks this. Wait up to two seconds. */
function replaceFile(from: string, to: string): void {
  for (let tries = 0; ; tries++) {
    try {
      return renameSync(from, to);
    } catch (err) {
      if (tries >= 20 || !['EPERM', 'EACCES', 'EBUSY'].includes((err as NodeJS.ErrnoException).code ?? '')) throw err;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
    }
  }
}

/** Make a rename last. Windows cannot open a directory, and does not need to. */
function syncDirectory(dir: string): void {
  if (process.platform === 'win32') return;
  const fd = openSync(dir, 'r');
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

function message(err: unknown): string {
  return (err instanceof Error ? err.message : String(err)).slice(0, 500);
}
