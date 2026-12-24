/**
 * Governance — did an escalation disappear from an agent's memory?
 *
 * The escalation ledger is the source of truth, so agent memory never has to
 * be locked. A note about an escalation is registered here, outside the agent,
 * with the ledger entry it belongs to and the hash of its text. A check
 * compares the agent's memory with that:
 *
 * - **Missing** notes are recorded and appear in the digest. Agent memory
 *   drops old entries by design, so most of these are harmless.
 * - **Changed** notes alert at once: normal cleanup removes entries but never
 *   rewrites them.
 *
 * Texts are compared by hash. Nothing judges whether a new wording means the
 * same. Run the check in a process the agent cannot reach, on the stored file
 * or an export.
 *
 * @module GovernanceMemoryIntegrity
 */

import { createHash } from 'crypto';
import type { EscalationReport, LedgerHead } from './escalation-ledger';

const AGENT_ID = /^[A-Za-z0-9_.:@/-]{1,128}$/;
const NOTE_ID = /^[A-Za-z0-9_.:@/-]{1,120}$/;
const HASH = /^[0-9a-f]{64}$/;

/** An entry in an agent's memory. `AgentMemory.export()` returns these. */
export interface MemoryNote {
  id: string;
  content: string;
  /** Files only: the ledger entry the section names (`seq:hash`), or `damaged` when its marker cannot be read */
  marker?: string;
}

/** A registered note. */
export interface EscalationNote {
  agentId: string;
  /** Id of the note in the agent's memory */
  noteId: string;
  /** Entry in the ledger the note is about */
  escalation: LedgerHead;
  contentHash: string;
  state: 'present' | 'missing' | 'changed';
}

/** Outcome of one check. */
export interface MemoryCheckResult {
  checked: number;
  /** Notes found missing or changed in this check for the first time */
  missing: EscalationNote[];
  changed: EscalationNote[];
}

/** Options for {@link MemoryIntegrityCheck}. */
export interface MemoryIntegrityOptions {
  /** Where findings go, e.g. an `EscalationClient` */
  ledger: { report(report: Omit<EscalationReport, 'id'>): unknown };
  /** Finds an entry in the ledger: `(seq) => ledger.entries(seq - 1, 1)[0]` */
  entry: (seq: number) => { seq: number; hash: string } | undefined;
}

/** Hash of a note's text. Line endings do not count, because editors change them. */
function contentHash(content: string): string {
  return createHash('sha256').update(content.replace(/\r\n/g, '\n').trimEnd(), 'utf8').digest('hex');
}

/** Compares notes about escalations in agents' memory with what was registered. */
export class MemoryIntegrityCheck {
  private readonly notes = new Map<string, EscalationNote>();
  private running: Promise<unknown> = Promise.resolve();

  constructor(private readonly options: MemoryIntegrityOptions) {
    if (typeof options?.ledger?.report !== 'function' || typeof options.entry !== 'function') throw new TypeError('MemoryIntegrityCheck: ledger and entry are required');
  }

  /** Remember that `agentId` holds a note about an escalation. The entry must exist in the ledger. */
  register(agentId: string, note: MemoryNote, escalation: LedgerHead): EscalationNote {
    if (typeof agentId !== 'string' || !AGENT_ID.test(agentId) || typeof note?.id !== 'string' || !NOTE_ID.test(note.id) || typeof note.content !== 'string') throw new TypeError('MemoryIntegrityCheck.register: agentId and a note with id and content are required');
    if (this.options.entry(escalation?.seq)?.hash !== escalation?.hash || !HASH.test(escalation?.hash ?? '')) throw new Error('MemoryIntegrityCheck.register: no such entry in the ledger');
    const key = `${agentId}\0${note.id}`;
    if (this.notes.has(key)) throw new Error('MemoryIntegrityCheck.register: this note is already registered');
    const n: EscalationNote = { agentId, noteId: note.id, escalation: { seq: escalation.seq, hash: escalation.hash }, contentHash: contentHash(note.content), state: 'present' };
    this.notes.set(key, n);
    return { ...n };
  }

  /** Stop watching a note, for example before you change it on purpose. Returns whether it was registered. */
  unregister(agentId: string, noteId: string): boolean {
    return this.notes.delete(`${agentId}\0${noteId}`);
  }

  /**
   * Compare all of an agent's current notes with the registered ones and
   * report differences to the ledger, each once, the changed ones first. When
   * a report fails, the others are still made, this rejects with an
   * `AggregateError`, and the next check reports the difference again.
   */
  check(agentId: string, current: Iterable<MemoryNote>): Promise<MemoryCheckResult> {
    // One after another, so that two checks do not report the same thing twice.
    const list = [...current];
    const run = this.running.then(() => this.compare(agentId, list));
    this.running = run.catch(() => undefined);
    return run;
  }

  private async compare(agentId: string, current: readonly MemoryNote[]): Promise<MemoryCheckResult> {
    const now = new Map<string, string[]>();
    /** Entries named by sections that are not registered under their id */
    const strays = new Set<string>();
    for (const n of current) if (n?.marker !== undefined && !this.notes.has(`${agentId}\0${n.id}`)) strays.add(n.marker);
    for (const n of current) if (n && typeof n.id === 'string' && typeof n.content === 'string') now.set(n.id, [...(now.get(n.id) ?? []), contentHash(n.content)]);
    const result: MemoryCheckResult = { checked: 0, missing: [], changed: [] };
    const differences: { note: EscalationNote; state: 'missing' | 'changed' }[] = [];
    for (const n of this.notes.values()) {
      if (n.agentId !== agentId) continue;
      result.checked++;
      const found = now.get(n.noteId);
      // A section about the same entry under another id, or with a damaged marker, is a rewritten one and not a removed one.
      const moved = !found && (strays.has(`${n.escalation.seq}:${n.escalation.hash}`) || strays.has('damaged'));
      const state = moved ? 'changed' : !found ? 'missing' : found.every((h) => h === n.contentHash) ? 'present' : 'changed';
      if (state === n.state) continue;
      // A note that came back unchanged is fine again; whatever happens to it next is reported anew.
      if (state === 'present') n.state = state;
      else differences.push({ note: n, state });
    }
    const errors: unknown[] = [];
    for (const { note, state } of differences.sort((a, b) => Number(a.state === 'missing') - Number(b.state === 'missing'))) {
      try {
        await this.report(note, state);
      } catch (err) {
        errors.push(err);
        continue;
      }
      note.state = state;
      result[state].push({ ...note });
    }
    if (errors.length > 0) throw new AggregateError(errors, `MemoryIntegrityCheck.check: ${errors.length} report(s) could not be delivered: ${errors[0] instanceof Error ? errors[0].message : String(errors[0])}`);
    return result;
  }

  /** Every registered note. */
  list(): EscalationNote[] {
    return [...this.notes.values()].map((n) => ({ ...n, escalation: { ...n.escalation } }));
  }

  /** Continue from {@link list} after a restart. */
  restore(notes: readonly EscalationNote[]): void {
    const list = JSON.parse(JSON.stringify(notes)) as EscalationNote[];
    if (!Array.isArray(list) || !list.every((n) => n && AGENT_ID.test(n.agentId) && NOTE_ID.test(n.noteId) && HASH.test(n.contentHash) && HASH.test(n.escalation?.hash) && Number.isInteger(n.escalation.seq) && ['present', 'missing', 'changed'].includes(n.state))) throw new TypeError('MemoryIntegrityCheck.restore: malformed notes');
    for (const n of list) this.notes.set(`${n.agentId}\0${n.noteId}`, n);
  }

  private async report(n: EscalationNote, state: 'missing' | 'changed'): Promise<void> {
    await this.options.ledger.report({
      severity: state === 'changed' ? 'critical' : 'low', kind: `escalation-note-${state}`, subject: `${n.agentId}:${n.noteId}`, agentId: n.agentId,
      summary: state === 'changed' ? `the agent's copy of escalation entry ${n.escalation.seq} was rewritten` : `the agent's copy of escalation entry ${n.escalation.seq} is gone; normal cleanup does this too`,
      details: { ledgerSeq: n.escalation.seq, ledgerHash: n.escalation.hash, noteId: n.noteId },
    });
  }
}

// ── Notes in files ───────────────────────────────────────────────────────────

const OPEN = /^<!-- escalation ([A-Za-z0-9_.:@/-]{1,120}) (\d{1,15}) ([0-9a-f]{64}) -->$/;
/** Anything that was meant to be a marker */
const LIKE_OPEN = /<!--\s*escalation\b/i;

/** A note as a section of a text file such as `MEMORY.md`, with the id and hash of its ledger entry. */
export function escalationSection(noteId: string, content: string, escalation: LedgerHead): string {
  const open = `<!-- escalation ${noteId} ${escalation.seq} ${escalation.hash} -->`;
  if (!OPEN.test(open) || /<!--\s*\/?\s*escalation\b/i.test(content)) throw new TypeError('escalationSection: invalid id, entry, or content');
  return `${open}\n${content.replace(/\r\n/g, '\n').trimEnd()}\n<!-- /escalation -->\n`;
}

/**
 * The escalation notes in a text file. A section without its end runs to the
 * next one or to the end of the file, so cutting the end marker off shows as a
 * change. The ledger entry named in the file is part of the content: naming
 * another one is a change as well. A marker that cannot be read any more is
 * returned as a note of its own, so that the check does not take the section
 * for a removed one.
 */
export function readEscalationSections(file: string): MemoryNote[] {
  const out: MemoryNote[] = [];
  let open: { id: string; entry: string; lines: string[] } | null = null;
  const close = (): void => { if (open) out.push({ id: open.id, content: fileContent(open.entry, open.lines.join('\n')), marker: open.entry }); open = null; };
  for (const line of file.replace(/\r\n/g, '\n').split('\n')) {
    const m = OPEN.exec(line.trim());
    if (m) {
      close();
      open = { id: m[1]!, entry: `${m[2]}:${m[3]}`, lines: [] };
    } else if (LIKE_OPEN.test(line)) {
      close();
      out.push({ id: '', content: line, marker: 'damaged' });
    } else if (line.trim() === '<!-- /escalation -->') close();
    else (open as { lines: string[] } | null)?.lines.push(line);
  }
  close();
  return out;
}

/** What to register for a note written with {@link escalationSection}. */
export function escalationSectionNote(noteId: string, content: string, escalation: LedgerHead): MemoryNote {
  return readEscalationSections(escalationSection(noteId, content, escalation))[0]!;
}

function fileContent(entry: string, text: string): string {
  return `${entry}\n${text}`;
}
