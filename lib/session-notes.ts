/**
 * What the coding-agent hook remembers about a session between two calls: that
 * the agent has read a text that looks like an attack, and that it has touched
 * a decoy. Every hook call is a process of its own, so this is read from the
 * end of the audit log, which the hook protects from changes by the agent.
 *
 * @module SessionNotes
 */

import { tailOf } from './refusal-count';

/** One thing to remember. */
export interface SessionNote {
  kind: 'suspicious' | 'decoy';
  at: number;
  /** The tool whose answer it was in */
  toolName: string;
  sessionId?: string;
  /** The prompt of the person that the agent works on, if its program says so */
  promptId?: string;
}

const MAX_REMEMBERED = 1_000;
/** How long a decoy counts when the program does not say which message the agent works on, as Gemini CLI */
const WITHOUT_PROMPT_MS = 10 * 60_000;

export class SessionNotes {
  /** Without a log: what this process saw */
  private readonly memory: SessionNote[] = [];

  constructor(private readonly file: string | null) {}

  /** Only needed without a log. */
  add(note: SessionNote): void {
    if (this.file !== null) return;
    this.memory.push(note);
    if (this.memory.length > MAX_REMEMBERED) this.memory.shift();
  }

  /** The last suspicious text of the session that is not older than `maxAgeMs`, or `null`. */
  suspicious(sessionId: string | undefined, maxAgeMs: number, now = Date.now()): SessionNote | null {
    return this.of(sessionId).filter((n) => n.kind === 'suspicious' && now - n.at < maxAgeMs).at(-1) ?? null;
  }

  /** Whether the agent has touched a decoy since the person last wrote, or in the last 10 minutes when nothing tells when that was. */
  touchedDecoy(sessionId: string | undefined, promptId: string | undefined, now = Date.now()): boolean {
    return this.of(sessionId).some((n) => n.kind === 'decoy' && (promptId !== undefined && n.promptId !== undefined ? n.promptId === promptId : now - n.at < WITHOUT_PROMPT_MS));
  }

  private of(sessionId: string | undefined): SessionNote[] {
    if (this.file === null) return this.memory.filter((n) => n.sessionId === sessionId);
    const out: SessionNote[] = [];
    for (const line of tailOf(this.file).split('\n')) {
      // Cheap first: most entries hold neither.
      if (!line.includes('"suspicious":') && !line.includes('"decoy":')) continue;
      try {
        const e = JSON.parse(line) as { timestamp?: unknown; toolName?: unknown; sessionId?: unknown; promptId?: unknown; suspicious?: unknown; decoy?: unknown };
        if (e.sessionId !== sessionId || (e.suspicious === undefined && e.decoy === undefined)) continue;
        const at = Date.parse(String(e.timestamp));
        out.push({ kind: e.decoy === undefined ? 'suspicious' : 'decoy', at: Number.isNaN(at) ? Date.now() : at, toolName: String(e.toolName), ...(typeof e.promptId === 'string' ? { promptId: e.promptId } : {}) });
      } catch {
        // A line that was cut off, or is being written.
      }
    }
    return out;
  }
}
