/**
 * Caution: while an agent works on a task whose context may hold an attack,
 * its commands and file changes need a person's approval, and its permission
 * requests are refused, as are requests of a run with its name to the proxy.
 * The same starts in the middle of a task when the agent reads such a text:
 * a blackboard entry, a result of another agent, or a result of a tool
 * ({@link noticed}). It lasts until the task ends, or a person has checked
 * the text.
 *
 * `SwarmOrchestrator` starts and ends it, and `AdapterRegistry` passes it on. `AgentRuntime`, `AuthGuardian`, and
 * `EgressProxy` ask {@link cautionFor}. They find the agent in two ways: the
 * call was made while the agent's adapter ran the task in this process, or the
 * agent has the name (or, for the proxy, the run id) the task was sent to.
 * An agent that acts without these classes is not covered.
 *
 * @module Caution
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import { ValidationError } from './errors';

/** When a task puts its agent under caution: after a warning, for every task with context, or never. */
export type CautionSetting = 'flagged' | 'always' | 'off';

/** Checks what an agent reads during its task, see `MaterialWatch`. */
export interface Watch {
  /** The id of a text that looks like an attack, or `null` */
  suspicious(value: unknown): string | null;
  isChecked(id: string): boolean;
}

/** Told once for each suspicious text that a task has read. */
export type OnNoticed = (source: string, id: string) => void;

/** How a task is watched. */
export interface Watched {
  watch: Watch;
  onNoticed?: OnNoticed;
  /** What the task was given besides its context: the source of a suspicious text by its id */
  given?: ReadonlyMap<string, string>;
}

/** Why a task is under caution: fixed, or asked each time for one that was passed on, because a person may check the text that caused it. */
export type Reason = string | (() => string | null) | null;

interface Task {
  /** Why it is under caution from the start, or `null` */
  readonly reason: Reason;
  active: boolean;
  readonly parent: Task | undefined;
  readonly watched?: Watched;
  /** Suspicious texts it has read: id and source */
  readonly read: Map<string, string>;
  /** The agent whose call to its adapter is still to come: the result of that call goes to its caller, not to itself */
  starts?: string;
}

const running = new AsyncLocalStorage<Task | undefined>();
const byName = new Map<string, Set<Task>>();

/** Validate the `caution` option. */
export function cautionSettingOf(value: unknown): CautionSetting {
  if (value === undefined) return 'flagged';
  if (value !== 'flagged' && value !== 'always' && value !== 'off') throw new ValidationError("caution must be 'flagged', 'always', or 'off'");
  return value;
}

/** Why the calling agent is under caution, or `null`. */
export function cautionFor(agentId: string): string | null {
  const [task] = cautiousTasks(agentId);
  return task ? reasonOf(task) : null;
}

/** The caution of `agentId` for work that it passes on, or `null`. */
export function cautionToPass(agentId: string): Reason {
  const tasks = cautiousTasks(agentId);
  if (tasks.length === 0) return null;
  return () => tasks.map(reasonOf).find((reason) => reason !== null) ?? null;
}

/** Tasks of the calling agent that are under caution. */
function cautiousTasks(agentId: string): Task[] {
  const found = new Set<Task>();
  for (let task = running.getStore(); task; task = task.parent) if (task.active && reasonOf(task) !== null) found.add(task);
  for (const name of namesOf(agentId)) for (const task of byName.get(name) ?? []) if (reasonOf(task) !== null) found.add(task);
  return [...found];
}

function reasonOf(task: Task): string | null {
  const reason = typeof task.reason === 'function' ? task.reason() : task.reason;
  if (reason !== null) return reason;
  for (const [id, source] of task.read) if (!task.watched?.watch.isChecked(id)) return `it has read ${source}, which may hold an attack (text ${id})`;
  return null;
}

/**
 * The running task has read `value`: check it, and start caution if it looks
 * like an attack. Does nothing outside a watched task.
 *
 * @param value - What was read
 * @param source - Shown to whoever approves an action, so without text that somebody could write freely: see {@link plainName}
 * @param agentId - The agent that reads, when it may have lost the task it works on
 */
export function noticed(value: unknown, source: string, agentId?: string): void {
  const tasks = new Set<Task>();
  for (let task = running.getStore(); task; task = task.parent) {
    if (!task.active || !task.watched) continue;
    tasks.add(task);
    break;
  }
  if (agentId !== undefined) for (const name of namesOf(agentId)) for (const task of byName.get(name) ?? []) if (task.watched) tasks.add(task);
  for (const task of tasks) {
    const id = task.watched!.watch.suspicious(value);
    if (id === null || task.read.has(id)) continue;
    task.read.set(id, source);
    task.watched!.onNoticed?.(source, id);
  }
}

/** {@link noticed} for the result of `target`, or the text of its error, which `callerId` gets. */
export function noticedResult(result: { data?: unknown; error?: { message?: string } } | null | undefined, target: unknown, callerId?: string): void {
  const source = `the result of the agent ${plainName(target)}`;
  noticed(result?.data, source, callerId);
  noticed(result?.error?.message, source, callerId);
}

/**
 * Whether this call is the one with which the running task of `agentId` starts.
 * True once: whoever started the task checks that result.
 */
export function startsTask(agentId: string): boolean {
  const task = running.getStore();
  if (task?.starts === undefined || task.starts !== agentId) return false;
  delete task.starts;
  return true;
}

/** {@link noticed} for a blackboard entry. Its key and author are text of an agent too. */
export function noticedEntry(entry: { key: string; value: unknown; sourceAgent?: string } | null | undefined, agentId?: string): void {
  if (!entry) return;
  const source = entrySource(entry);
  for (const text of textsOf(entry)) noticed(text, source, agentId);
}

/**
 * What to check of a blackboard entry. The parts of a kept agent result
 * separately, so that a text that a person has checked as a result has the
 * same id here.
 */
function textsOf(entry: { key: string; value: unknown; sourceAgent?: string }): unknown[] {
  const name = `${entry.key} ${entry.sourceAgent ?? ''}`;
  const value = entry.value as { success?: unknown; data?: unknown; error?: unknown } | null | undefined;
  if (!entry.key.startsWith('task:') || typeof value !== 'object' || value === null || typeof value.success !== 'boolean' || !('data' in value)) return [entry.value, name];
  const { data, ...rest } = value;
  return [data, rest, name];
}

/** How a blackboard entry is named in a reason. */
export function entrySource(entry: { key: string; sourceAgent?: string }): string {
  return `the blackboard entry ${plainName(entry.key)}, written by ${plainName(entry.sourceAgent)}`;
}

/** Suspicious entries of a snapshot: the source of each by its id. */
export function suspiciousEntries(watch: Watch, snapshot: Readonly<Record<string, { key: string; value: unknown; sourceAgent?: string }>>): Map<string, string> {
  const found = new Map<string, string>();
  for (const entry of Object.values(snapshot)) {
    for (const value of textsOf(entry)) {
      const id = watch.suspicious(value);
      if (id !== null) found.set(id, entrySource(entry));
    }
  }
  return found;
}

/** `name` if it is an ordinary name, otherwise `?`: a reason must not carry text of an attacker to the person who decides. */
export function plainName(name: unknown): string {
  return typeof name === 'string' && /^[\w.:@/-]{1,120}$/.test(name) ? name : '?';
}

/** Run `work` without watching what it reads, for reads that are not made for the running task. */
export function unwatched<T>(work: () => T): T {
  return running.run(undefined, work);
}

/** A name, and how `AuthGuardian` writes it: without signs and cut, so that another spelling does not help. */
function namesOf(agentId: string): Set<string> {
  const plain = agentId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64);
  return new Set(plain === '' ? [agentId] : [agentId, plain]);
}

/**
 * Run `work` with `agentId` under caution until it has settled. After a failure,
 * calls that `work` left behind stay under caution: adapters report a timeout
 * while the agent still works.
 *
 * @param agentId - The agent as it is addressed; `custom:worker` also covers `worker`
 * @param reason - Shown to whoever approves an action
 */
export function withCaution<T>(agentId: string, reason: string, work: () => Promise<T>): Promise<T> {
  return runTask(agentId, reason, undefined, work);
}

/**
 * Run a task of `agentId`, and start caution when it reads a suspicious text.
 *
 * @param reason - Why it is under caution from the start, or `null`
 * @param watched - How it is watched; without it only `reason` counts
 */
export async function runTask<T>(agentId: string, reason: Reason, watched: Watched | undefined, work: () => Promise<T>): Promise<T> {
  if (reason === null && !watched) return work();
  const task: Task = { reason, active: true, parent: running.getStore(), ...(watched ? { watched } : {}), read: new Map(watched?.given ?? []), ...(watched ? { starts: agentId } : {}) };
  const names = new Set([...namesOf(agentId), ...namesOf(agentId.slice(agentId.indexOf(':') + 1))]);
  for (const name of names) byName.set(name, (byName.get(name) ?? new Set()).add(task));
  try {
    return await settle(task, work);
  } finally {
    for (const name of names) {
      const tasks = byName.get(name);
      tasks?.delete(task);
      if (tasks?.size === 0) byName.delete(name);
    }
  }
}

/**
 * Pass work on: if the caller is under caution, so is all of `work`, also when
 * the caller does not wait for it. Call it before the first `await`.
 *
 * @param callerId - The agent that passes the work on
 * @param agentId - The agent that gets it, or `null` for several steps that each pass it on
 */
export function passCaution<T>(callerId: string | undefined, agentId: string | null, work: () => Promise<T>): Promise<T> {
  const reason = cautionToPass(String(callerId ?? ''));
  if (reason === null) return work();
  return agentId === null ? settle({ reason, active: true, parent: running.getStore(), read: new Map() }, work) : runTask(agentId, reason, undefined, work);
}

/** Run `work` for `task`, which ends with it unless it fails. */
async function settle<T>(task: Task, work: () => Promise<T>): Promise<T> {
  const result = await running.run(task, work);
  task.active = (result as { success?: unknown } | null | undefined)?.success === false;
  return result;
}
