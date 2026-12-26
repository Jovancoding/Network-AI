/**
 * Caution: while an agent works on a task whose context may hold an attack,
 * its commands and file changes need a person's approval, and its permission
 * requests are refused, as are requests of a run with its name to the proxy.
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

interface Task { readonly reason: string; active: boolean; readonly parent: Task | undefined }

const running = new AsyncLocalStorage<Task>();
const byName = new Map<string, Set<Task>>();

/** Validate the `caution` option. */
export function cautionSettingOf(value: unknown): CautionSetting {
  if (value === undefined) return 'flagged';
  if (value !== 'flagged' && value !== 'always' && value !== 'off') throw new ValidationError("caution must be 'flagged', 'always', or 'off'");
  return value;
}

/** Why the calling agent is under caution, or `null`. */
export function cautionFor(agentId: string): string | null {
  for (let task = running.getStore(); task; task = task.parent) if (task.active) return task.reason;
  for (const name of namesOf(agentId)) for (const task of byName.get(name) ?? []) return task.reason;
  return null;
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
export async function withCaution<T>(agentId: string, reason: string, work: () => Promise<T>): Promise<T> {
  const task: Task = { reason, active: true, parent: running.getStore() };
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
  const reason = cautionFor(String(callerId ?? ''));
  if (reason === null) return work();
  return agentId === null ? settle({ reason, active: true, parent: running.getStore() }, work) : withCaution(agentId, reason, work);
}

/** Run `work` for `task`, which ends with it unless it fails. */
async function settle<T>(task: Task, work: () => Promise<T>): Promise<T> {
  const result = await running.run(task, work);
  task.active = (result as { success?: unknown } | null | undefined)?.success === false;
  return result;
}
