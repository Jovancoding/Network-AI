/**
 * Original requests: what the person asked for, in their own words.
 *
 * When agents hand work to each other, each one rewrites the task, and the
 * result can drift away from what was asked. The host stores the request once.
 * Agents pass on only its id, so they cannot change the text that the checker
 * compares a result with.
 *
 * @module OriginalRequest
 */

import { createHash, randomUUID } from 'node:crypto';
import { deserialize, serialize } from 'node:v8';
import { ValidationError } from './errors';
import { CONFIG } from './orchestrator-types';
import type { AgentPayload } from '../types/agent-adapter';

/** Longest request that is stored, in characters. */
export const MAX_ORIGINAL_REQUEST_CHARS = 200_000;

/** A stored request. */
export interface OriginalRequest {
  readonly id: string;
  readonly text: string;
}

/** Approved results that are kept for one request. */
const MAX_RESULTS = 1_000;

/**
 * A copy that shares nothing with the original, so that nobody can change a
 * task or a result after it was checked.
 *
 * @throws For values that cannot be copied, e.g. with functions in them
 */
export function detached<T>(value: T): T {
  return deserialize(serialize(value)) as T;
}

/** Give an agent the request. The handoff is read-only then, because a second attempt gets the same payload. */
export function attachRequest(payload: AgentPayload, request: OriginalRequest): void {
  if (!payload.handoff) return;
  Object.defineProperty(payload, 'handoff', { value: Object.freeze({ ...payload.handoff, originalRequest: request.text }), enumerable: true, writable: false, configurable: false });
}

/** The requests an orchestrator works on, and the results approved for them. Keep it out of the agents' reach. */
export class OriginalRequestStore {
  private readonly requests = new Map<string, OriginalRequest>();
  /** By request, then by task. Not on the blackboard, where an agent could write one. */
  private readonly results = new Map<string, Map<string, { value: Buffer; until: number }>>();

  /** @param maxRequests - Requests kept at the same time (default 10,000) */
  constructor(private readonly maxRequests = 10_000) {
    if (!Number.isSafeInteger(maxRequests) || maxRequests < 1) throw new ValidationError('maxRequests must be a positive integer');
  }

  /**
   * Store a request.
   *
   * @param text - The request as the person wrote it
   * @returns The id to pass on as `requestId`
   * @throws When the text is empty or too long, or too many requests are open
   */
  register(text: string): string {
    if (typeof text !== 'string' || text.trim() === '') throw new ValidationError('the original request must be a non-empty string');
    if (text.length > MAX_ORIGINAL_REQUEST_CHARS) throw new ValidationError(`the original request is longer than ${MAX_ORIGINAL_REQUEST_CHARS} characters`);
    if (this.requests.size >= this.maxRequests) throw new ValidationError('too many open original requests; forget those that are done');
    const id = randomUUID();
    this.requests.set(id, Object.freeze({ id, text }));
    return id;
  }

  /** The stored request, or `undefined` for an unknown id. */
  get(id: unknown): OriginalRequest | undefined {
    return typeof id === 'string' ? this.requests.get(id) : undefined;
  }

  /** Names a task by its full content: the action, the agent, and what it is asked to do. */
  taskKey(action: string, agent: string, task: unknown): string {
    return createHash('sha256').update(serialize([action, agent, task])).digest('hex');
  }

  /** Keep an approved result for the same task of the same request. */
  keep(id: string, taskKey: string, value: unknown, ttlMs: number): void {
    if (!this.requests.has(id)) return;
    const stored = serialize(value);
    // The same limit as on the blackboard. The task simply runs again.
    if (stored.length > CONFIG.maxBlackboardValueSize) return;
    const results = this.results.get(id) ?? new Map<string, { value: Buffer; until: number }>();
    this.results.set(id, results);
    for (const [key, r] of results) if (Date.now() >= r.until) results.delete(key);
    if (results.size >= MAX_RESULTS) results.delete(results.keys().next().value as string);
    results.set(taskKey, { value: stored, until: Date.now() + ttlMs });
  }

  /** A copy of the approved result, if there is one. */
  recall(id: string, taskKey: string): { value: unknown } | undefined {
    const found = this.results.get(id)?.get(taskKey);
    return found && Date.now() < found.until ? { value: deserialize(found.value) } : undefined;
  }

  /** Remove a finished request and its results. */
  forget(id: string): boolean {
    this.results.delete(id);
    return this.requests.delete(id);
  }
}
