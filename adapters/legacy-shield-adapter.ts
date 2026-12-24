/**
 * Legacy Shield Adapter
 *
 * Runs legacy software (command-line programs, databases, old services) as
 * agents of the SwarmOrchestrator, through the Legacy Software Shield: a
 * quarantined model reads the document, a planner picks an operator-written
 * template by name, and a mediator outside the sandbox runs it with
 * credentials the agent never sees.
 *
 * BYOC: you bring the extraction model, the planner, and the database driver.
 *
 * Usage:
 *   const adapter = new LegacyShieldAdapter();
 *   await adapter.initialize({});
 *   adapter.registerShield('order-desk', shield, 'Look up the order the letter is about');
 *   // payload.params.document holds the untrusted text
 *
 * @module LegacyShieldAdapter
 * @version 1.0.0
 */

import { BaseAdapter } from './base-adapter';
import type { AdapterCapabilities, AgentContext, AgentPayload, AgentResult } from '../types/agent-adapter';
import type { LegacyShieldResult } from '../lib/legacy-shield';

/** Anything that runs one document through the shield (normally a `LegacyShield`). */
export interface LegacyShieldRunner {
  run(task: string, document: string): Promise<LegacyShieldResult>;
}

/** Adapter for {@link LegacyShieldRunner}s. */
export class LegacyShieldAdapter extends BaseAdapter {
  readonly name = 'legacy-shield';
  readonly version = '1.0.0';
  private readonly shields = new Map<string, { shield: LegacyShieldRunner; task: string }>();

  get capabilities(): AdapterCapabilities {
    return { streaming: false, parallel: true, bidirectional: false, discovery: true, authentication: true, statefulSessions: false };
  }

  /**
   * Register a shield as an agent.
   * @param task  What the planner is asked to do. Written by you: the caller's payload cannot change it.
   */
  registerShield(agentId: string, shield: LegacyShieldRunner, task: string): void {
    if (typeof agentId !== 'string' || agentId === '') throw new TypeError('LegacyShieldAdapter: agentId is required');
    if (typeof shield?.run !== 'function') throw new TypeError('LegacyShieldAdapter: a shield with run() is required');
    if (typeof task !== 'string' || task.trim() === '') throw new TypeError('LegacyShieldAdapter: a task description is required');
    this.shields.set(agentId, { shield, task });
    this.registerLocalAgent({ id: agentId, name: agentId, description: task, status: 'available' });
  }

  async shutdown(): Promise<void> {
    this.shields.clear();
    await super.shutdown();
  }

  /** Run `payload.params.document` through the agent's shield. The result holds checked values only. */
  async executeAgent(agentId: string, payload: AgentPayload, _context: AgentContext): Promise<AgentResult> {
    this.ensureReady();
    const entry = this.shields.get(agentId);
    if (!entry) return this.errorResult('AGENT_NOT_FOUND', `Legacy shield agent "${agentId}" is not registered`, false);
    const document = payload.params?.['document'];
    if (typeof document !== 'string' || document === '') return this.errorResult('INVALID_PAYLOAD', 'params.document must be the text to process', false);
    const started = Date.now();
    try {
      const r = await entry.shield.run(entry.task, document);
      if (r.status === 'stopped') return this.errorResult('LEGACY_STOPPED', `Stopped at ${r.step}: ${r.reason}`, r.step === 'extract');
      if (r.status === 'nothing-to-do') return this.successResult({ status: r.status }, Date.now() - started);
      const { record: _record, ...plain } = r;
      return this.successResult(plain, Date.now() - started);
    } catch {
      return this.errorResult('LEGACY_FAILED', 'The legacy shield failed', true);
    }
  }
}
