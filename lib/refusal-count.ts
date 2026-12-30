/**
 * Counts the calls that the coding-agent hook refused in a session. Every hook
 * call is a process of its own, so the count is read from the end of the audit
 * log, which the hook writes anyway and protects from changes by the agent.
 *
 * @module RefusalCount
 */

import { closeSync, fstatSync, openSync, readSync } from 'fs';
import { ValidationError } from './errors';

/** When an agent has been refused too often. 0 switches one of them off. */
export interface RefusalLimits {
  /** Refusals in a row (default 3) */
  inARow: number;
  /** Refusals in a session, since the last stop (default 20) */
  total: number;
}

/** How much of the end of the log is read: several thousand calls. */
const TAIL_BYTES = 2 * 1024 * 1024;
/**
 * Calls that an agent makes in one message are refused before it learns of the
 * first refusal, so they count once. Programs run the hooks of one message at
 * the same moment or right after each other; between two messages the model
 * has to answer first.
 */
const TOGETHER_MS = 750;
const MAX_REMEMBERED = 10_000;

interface Entry { decision: 'deny' | 'other'; at: number; stopped: boolean; turnId?: string; together?: boolean }

export class RefusalCount {
  private readonly limits: RefusalLimits;
  /** Without a log: the calls that this process saw, oldest first */
  private readonly memory: Array<Entry & { sessionId?: string }> = [];

  constructor(private readonly file: string | null, limits: Partial<RefusalLimits> = {}) {
    this.limits = { inARow: limits.inARow ?? 3, total: limits.total ?? 20 };
    for (const [name, n] of Object.entries(this.limits)) if (!Number.isInteger(n) || n < 0) throw new ValidationError(`refusalLimits.${name} must be a whole number from 0`);
  }

  /**
   * Count one more refusal, which is recorded afterwards.
   *
   * @param startedAt  When the call began, which is earlier than now when the hook is a program that had to start.
   */
  next(sessionId: string | undefined, startedAt?: number, now = Date.now()): { inARow: number; total: number; stop: boolean; together: boolean } {
    let inARow = 1;
    let total = 1;
    let open = true;
    let last = now;
    let together: boolean | undefined;
    // Whether the refusal looked at last came together with the one before it
    let joined = false;
    for (const e of this.entries(sessionId).reverse()) {
      if (e.stopped) break;
      if (e.decision !== 'deny') { open = false; continue; }
      total++;
      if (!open) continue;
      if (together === undefined) {
        together = Math.min(startedAt ?? now, now) - e.at < TOGETHER_MS;
        joined = together;
      }
      if (!joined && last - e.at >= TOGETHER_MS) inARow++;
      last = e.at;
      joined = e.together === true;
    }
    const { inARow: row, total: all } = this.limits;
    return { inARow, total, stop: (row > 0 && inARow >= row) || (all > 0 && total >= all), together: together === true };
  }

  /** Remember a call. Only needed without a log. */
  record(sessionId: string | undefined, decision: string, stopped: boolean, turnId?: string, together?: boolean): void {
    if (this.file !== null || decision === 'ask') return;
    this.memory.push({ sessionId, decision: decision === 'deny' ? 'deny' : 'other', at: Date.now(), stopped, turnId, together });
    if (this.memory.length > MAX_REMEMBERED) this.memory.splice(0, MAX_REMEMBERED / 2);
  }

  /** Whether the limit was reached in this turn. Without turns: in this session. */
  isStopped(sessionId: string | undefined, turnId: string | undefined): boolean {
    return this.entries(sessionId).some((e) => e.stopped && e.turnId === turnId);
  }

  private entries(sessionId: string | undefined): Entry[] {
    if (this.file === null) return this.memory.filter((e) => e.sessionId === sessionId);
    const out: Entry[] = [];
    for (const line of tailOf(this.file).split('\n')) {
      // Cheap first: other sessions and the entries after a call are not parsed.
      if (!line.includes('"PreToolUse"') || (sessionId !== undefined && !line.includes(JSON.stringify(sessionId)))) continue;
      try {
        const e = JSON.parse(line) as { event?: unknown; timestamp?: unknown; decision?: unknown; sessionId?: unknown; stopped?: unknown; turnId?: unknown; together?: unknown };
        if (e.event !== 'PreToolUse' || e.sessionId !== sessionId) continue;
        // Nobody knows yet how a question was answered.
        if (e.decision === 'ask') continue;
        out.push({ decision: e.decision === 'deny' ? 'deny' : 'other', at: Date.parse(String(e.timestamp)), stopped: e.stopped === true, together: e.together === true, ...(typeof e.turnId === 'string' ? { turnId: e.turnId } : {}) });
      } catch {
        // A line that was cut off, or is being written.
      }
    }
    return out;
  }
}

/** The end of a log, or `''` when it cannot be read. */
export function tailOf(file: string): string {
  let fd: number;
  try {
    fd = openSync(file, 'r');
  } catch {
    return '';
  }
  try {
    const { size } = fstatSync(fd);
    const buffer = Buffer.alloc(Math.min(size, TAIL_BYTES));
    const read = readSync(fd, buffer, 0, buffer.length, size - buffer.length);
    return buffer.toString('utf8', 0, read);
  } catch {
    return '';
  } finally {
    closeSync(fd);
  }
}
