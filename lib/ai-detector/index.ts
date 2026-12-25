/**
 * AI detector: a report, when you ask for one, of the AI programs on this
 * computer (Windows and Linux). It reads and reports. It never stops, deletes,
 * or changes a program or a setting; the only file it writes is its own
 * memory of earlier checks.
 *
 * @module AiDetector
 */

import { mkdirSync, renameSync, statSync, unlinkSync } from 'fs';
import { homedir } from 'os';
import { dirname, join, resolve } from 'path';
import { randomBytes } from 'crypto';
import { readTextFile, writeFileNoLinks } from '../safe-fs';
import { collectSnapshot, type SystemSnapshot } from './collect';
import { analyzeSnapshot, cleanText, emptyDetectorState, parseDetectorState, serializeDetectorState, trustFinding, untrustFinding, type DetectorReport, type DetectorState } from './report';
import { AI_SERVICES, AI_TOOLS } from './signatures';

export { AI_SERVICES, AI_TOOLS } from './signatures';
export type { AiServiceSignature, AiToolSignature } from './signatures';
export { collectSnapshot } from './collect';
export type { CollectOptions, DetectorSection, SnapshotConnection, SnapshotInstalled, SnapshotProcess, SnapshotStartup, SystemSnapshot } from './collect';
export { analyzeSnapshot, emptyDetectorState, formatDetectorReport, parseDetectorState, serializeDetectorState, trustFinding, untrustFinding } from './report';
export type { DetectorFinding, DetectorReport, DetectorState, FindingReason, FindingStatus } from './report';

/** Options of {@link detectAi}. */
export interface DetectAiOptions {
  /** Where earlier checks are remembered (default {@link defaultDetectorStatePath}) */
  statePath?: string;
  /** Remember this check (default true). Without it, this call writes nothing. */
  save?: boolean;
  /** Ask DNS for the addresses of AI services, to recognise connections (default true) */
  lookUpServices?: boolean;
  /** Longest wait for Windows PowerShell in ms (default 60 000) */
  timeoutMs?: number;
  /** Use this snapshot instead of reading the computer */
  snapshot?: SystemSnapshot;
}

/** `~/.network-ai/ai-detector.json`: one memory per user, whatever folder a check starts in. */
export function defaultDetectorStatePath(): string {
  return join(homedir(), '.network-ai', 'ai-detector.json');
}

const said = (err: unknown): string => cleanText(err instanceof Error ? err.message : String(err), 500);

/** Whether the home folder belongs to someone else, as with `sudo` that keeps `HOME`. Files made there would lock that user out. */
function foreignHome(): boolean {
  const uid = process.getuid?.();
  if (uid === undefined) return false;
  try { return statSync(homedir()).uid !== uid; } catch { return false; }
}

const FOREIGN_HOME = 'The home folder belongs to another user, as with sudo.';

function loadState(path: string): { state: DetectorState; problem?: string } {
  try {
    return { state: parseDetectorState(readTextFile(path)) };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { state: emptyDetectorState() };
    return { state: emptyDetectorState(), problem: `The results of earlier checks could not be read (${said(err)}). This counts as a first check, and nothing is marked as yours. If you did not change that file, find out who did.` };
  }
}

function saveState(path: string, state: DetectorState): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  // Written aside first, so that a crash cannot leave half a file.
  const aside = `${path}.${randomBytes(6).toString('hex')}.tmp`;
  try {
    writeFileNoLinks(aside, serializeDetectorState(state), 0o600);
    renameSync(aside, path);
  } catch (err) {
    try { unlinkSync(aside); } catch { /* not written */ }
    throw err;
  }
}

/**
 * Check this computer for AI programs.
 *
 * @throws {Error} On an operating system other than Windows and Linux, or when the computer could not be read.
 */
export async function detectAi(options: DetectAiOptions = {}): Promise<DetectorReport> {
  const path = resolve(options.statePath ?? defaultDetectorStatePath());
  const snapshot = options.snapshot ?? await collectSnapshot({
    hosts: options.lookUpServices === false ? [] : AI_SERVICES.flatMap((s) => s.hosts),
    commands: AI_TOOLS.flatMap((t) => t.programs ?? []),
    ...(options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs }),
  });
  const { state: before, problem } = loadState(path);
  const { report, state } = analyzeSnapshot(snapshot, before);
  if (problem !== undefined) report.gaps.unshift(problem);
  if (options.save !== false && options.statePath === undefined && foreignHome()) {
    report.gaps.unshift(`${FOREIGN_HOME} This check was not remembered; choose a file with --state (statePath) to do that.`);
  } else if (options.save !== false) {
    try {
      saveState(path, state);
    } catch (err) {
      report.gaps.unshift(`This check could not be remembered (${said(err)}), so the next one cannot tell what is new.`);
    }
  }
  return report;
}

/** Earlier results, for a change to them. Unreadable ones are refused, so that they are not overwritten unseen. */
function loadForChange(path: string): DetectorState {
  const { state, problem } = loadState(path);
  if (problem !== undefined) throw new Error(problem);
  return state;
}

/**
 * Mark a finding of an earlier, remembered report as yours, by its id.
 * @returns The finding's title, or `null` when no remembered report has that id.
 * @throws {Error} When the earlier results cannot be read or saved.
 */
export function trustDetected(id: string, options: Pick<DetectAiOptions, 'statePath'> = {}): string | null {
  if (options.statePath === undefined && foreignHome()) throw new Error(`${FOREIGN_HOME} Choose the file with --state (statePath).`);
  const path = resolve(options.statePath ?? defaultDetectorStatePath());
  const marked = trustFinding(loadForChange(path), id);
  if (!marked) return null;
  saveState(path, marked.state);
  return marked.title;
}

/**
 * Take back {@link trustDetected}.
 * @returns Whether the finding was marked as yours.
 * @throws {Error} When the earlier results cannot be read or saved.
 */
export function untrustDetected(id: string, options: Pick<DetectAiOptions, 'statePath'> = {}): boolean {
  if (options.statePath === undefined && foreignHome()) throw new Error(`${FOREIGN_HOME} Choose the file with --state (statePath).`);
  const path = resolve(options.statePath ?? defaultDetectorStatePath());
  const state = loadForChange(path);
  if (!state.trusted.has(id)) return false;
  saveState(path, untrustFinding(state, id));
  return true;
}
