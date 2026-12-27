/**
 * Task decomposition engine for parallel multi-agent execution.
 *
 * Breaks complex tasks into parallel sub-agent calls, routes them through
 * the adapter registry, caches results on the blackboard, and synthesizes
 * outputs using configurable strategies (merge, vote, chain, first-success).
 *
 * @module TaskDecomposer
 */

import { randomUUID } from 'crypto';
import { AdapterRegistry } from '../adapters/adapter-registry';
import { InputSanitizer, PromptInjectionShield, type PromptInjectionResult } from '../security';
import { ValidationError } from './errors';
import { checkInstruction, injectionMessage, instructionProblem } from './instruction-limit';
import { attachRequest, detached, type OriginalRequest, type OriginalRequestStore } from './original-request';
import { SharedBlackboard } from './shared-blackboard';
import { checkMaterial, contextCheckOf, cautionReason, contextWarning, type ContextCheck, type MaterialResult } from './task-material';
import { AuthGuardian } from './auth-guardian';
import { cautionToPass, cautionSettingOf, noticed, passCaution, plainName, runTask, suspiciousEntries, unwatched, type CautionSetting, type OnNoticed } from './caution';
import { MaterialWatch } from './material-watch';
import { CONFIG } from './orchestrator-types';
import type {
  SkillContext,
  TaskPayload,
  HandoffMessage,
  ParallelTask,
  ParallelExecutionResult,
  SynthesisStrategy,
} from './orchestrator-types';
import type { AgentPayload, AgentContext } from '../types/agent-adapter';

/** The person's original request, and the check of each result against it. */
export interface ParallelRequest extends OriginalRequest {
  /** Keeps the approved results */
  store: OriginalRequestStore;
  /** Returns why a result is refused, or `null` when it is approved */
  review: (result: unknown, agent: string, task: TaskPayload) => Promise<string | null>;
}

export class TaskDecomposer {
  private blackboard: SharedBlackboard;
  private authGuardian: AuthGuardian;
  private adapterRegistry: AdapterRegistry;
  /** Maximum number of tasks to run concurrently (0 = unlimited). */
  private maxConcurrency: number;
  private systemToken: string | undefined;
  private readonly injectionShield: PromptInjectionShield;
  private readonly onInjection: ((result: PromptInjectionResult, agentId: string) => void) | undefined;
  private readonly contextCheck: ContextCheck;
  private readonly caution: CautionSetting;
  private readonly watch: MaterialWatch | null;
  private readonly onNoticed: ((source: string, id: string, agentId: string) => void) | undefined;
  private readonly onMaterial: ((result: MaterialResult, agentId: string, targetAgent: string) => void) | undefined;

  constructor(
    blackboard: SharedBlackboard,
    authGuardian: AuthGuardian,
    adapterRegistry: AdapterRegistry,
    options?: {
      maxConcurrency?: number;
      systemToken?: string;
      /** Checks every instruction (default: a new shield) */
      injectionShield?: PromptInjectionShield;
      /** Told when an instruction is refused, with the agent that sent it */
      onInjection?: (result: PromptInjectionResult, agentId: string) => void;
      /** What to do when `context` looks like it holds an attack (default `'flag'`) */
      contextCheck?: ContextCheck;
      /** Which tasks put their agent under caution (default `'flagged'`) */
      caution?: CautionSetting;
      /** Checks what agents read while they work (default: a new one, unless `contextCheck` or `caution` is `'off'`) */
      watch?: MaterialWatch;
      /** Told when an agent has read a suspicious text */
      onNoticed?: (source: string, id: string, agentId: string) => void;
      /** Told when `context`, `constraints`, or `expectedOutput` is flagged or refused, with the sender and the agent it is for */
      onMaterial?: (result: MaterialResult, agentId: string, targetAgent: string) => void;
    }
  ) {
    if (!blackboard || !(blackboard instanceof SharedBlackboard)) {
      throw new ValidationError('blackboard must be an instance of SharedBlackboard');
    }
    if (!authGuardian || !(authGuardian instanceof AuthGuardian)) {
      throw new ValidationError('authGuardian must be an instance of AuthGuardian');
    }
    if (!adapterRegistry || !(adapterRegistry instanceof AdapterRegistry)) {
      throw new ValidationError('adapterRegistry must be an instance of AdapterRegistry');
    }
    this.blackboard = blackboard;
    this.authGuardian = authGuardian;
    this.adapterRegistry = adapterRegistry;
    this.maxConcurrency = options?.maxConcurrency ?? 5;
    this.systemToken = options?.systemToken;
    this.injectionShield = options?.injectionShield ?? new PromptInjectionShield();
    this.onInjection = options?.onInjection;
    this.contextCheck = contextCheckOf(options?.contextCheck);
    this.caution = cautionSettingOf(options?.caution);
    this.watch = this.contextCheck === 'off' || this.caution === 'off' ? null : options?.watch ?? new MaterialWatch(this.injectionShield);
    this.onNoticed = options?.onNoticed;
    this.onMaterial = options?.onMaterial;
  }

  /**
   * Decomposes a complex task into parallel sub-agent calls
   * This is the "Wall Breaker" - transforms impossible monolithic tasks
   * into manageable parallel executions
   */
  async executeParallel(
    tasks: ParallelTask[],
    synthesisStrategy: SynthesisStrategy = 'merge',
    context: SkillContext,
    request?: ParallelRequest
  ): Promise<ParallelExecutionResult> {
    if (!tasks || !Array.isArray(tasks)) {
      throw new ValidationError('tasks must be an array');
    }
    if (tasks.length === 0) {
      throw new ValidationError('tasks array must not be empty');
    }
    if (!context || typeof context !== 'object' || !context.agentId) {
      throw new ValidationError('context is required and must include agentId');
    }
    return passCaution(context.agentId, null, () => this.runParallel(tasks, synthesisStrategy, context, request));
  }

  private async runParallel(
    tasks: ParallelTask[],
    synthesisStrategy: SynthesisStrategy,
    context: SkillContext,
    request?: ParallelRequest
  ): Promise<ParallelExecutionResult> {
    // No hard parallel limit — caller controls concurrency via task count

    const startTime = Date.now();
    const individualResults: ParallelExecutionResult['individualResults'] = [];

    // Check blackboard for cached results first
    const cachedTasks: ParallelTask[] = [];
    const uncachedTasks: ParallelTask[] = [];

    for (const task of tasks) {
      const cached = request ? request.store.recall(request.id, this.taskKey(task, request)) : unwatched(() => this.blackboard.read(this.cacheKey(task)));

      if (cached) {
        individualResults.push({
          agentType: task.agentType,
          success: true,
          result: cached.value,
          executionTime: 0, // From cache
        });
        cachedTasks.push(task);
      } else {
        uncachedTasks.push(task);
      }
    }

    // Execute uncached tasks with concurrency cap
    if (uncachedTasks.length > 0) {
      const results = await this.runWithConcurrencyLimit(
        uncachedTasks,
        task => this.executeSingleTask(task, context, request),
        this.maxConcurrency
      );

      for (let i = 0; i < results.length; i++) {
        const task = uncachedTasks[i];
        const result = results[i];

        individualResults.push(result);

        // Cache successful results
        if (result.success) {
          if (request) request.store.keep(request.id, this.taskKey(task, request), result.result, 3_600_000);
          else this.blackboard.cacheResult(this.cacheKey(task), result.result, context.agentId, 3600, this.systemToken); // 1 hour TTL
        }
      }
    }

    // The caller reads every result, also the text of an error.
    for (const { agentType, result } of individualResults) noticed(result, `the result of the agent ${plainName(agentType)}`, context.agentId);

    // Synthesize results based on strategy
    const synthesizedResult = this.synthesize(individualResults, synthesisStrategy);

    const totalTime = Date.now() - startTime;
    const successCount = individualResults.filter(r => r.success).length;

    return {
      synthesizedResult,
      individualResults,
      executionMetrics: {
        totalTime,
        successRate: successCount / individualResults.length,
        synthesisStrategy,
      },
    };
  }

  private async executeSingleTask(
    task: ParallelTask,
    context: SkillContext,
    request?: ParallelRequest
  ): Promise<ParallelExecutionResult['individualResults'][0]> {
    const taskStart = Date.now();

    try {
      // Build the handoff message
      const handoff: HandoffMessage = {
        handoffId: randomUUID(),
        sourceAgent: context.agentId,
        targetAgent: task.agentType,
        taskType: 'delegate',
        payload: task.taskPayload,
        metadata: {
          priority: 1,
          deadline: Date.now() + CONFIG.defaultTimeout,
          parentTaskId: context.taskId ?? null,
        },
      };

      // The agent gets the instruction unchanged, or not at all: never a part of it.
      const instruction = task.taskPayload.instruction;
      const problem = instructionProblem(instruction);
      if (problem) throw new Error(problem.message);
      const injection = checkInstruction(this.injectionShield, instruction);
      if (!injection.safe) {
        this.onInjection?.(injection, context.agentId);
        throw new Error(injectionMessage(injection));
      }
      const material = checkMaterial(this.injectionShield, task.taskPayload, this.contextCheck);
      if (material.refusal !== null || material.incomplete || material.findings.length > 0) this.onMaterial?.(material, context.agentId, task.agentType);
      if (material.refusal !== null) throw new Error(material.refusal);

      // Use namespace-scoped snapshot -- target agent only sees keys it's allowed to see
      const scopedSnapshot = unwatched(() => this.blackboard.getScopedSnapshot(task.agentType));
      const given = this.watch ? suspiciousEntries(this.watch, scopedSnapshot) : new Map<string, string>();
      const warning = contextWarning(material, given.size > 0);

      // Route through the adapter registry (framework-agnostic)
      const agentPayload: AgentPayload = {
        action: 'execute',
        params: {},
        handoff: {
          handoffId: handoff.handoffId,
          sourceAgent: handoff.sourceAgent,
          targetAgent: handoff.targetAgent,
          taskType: handoff.taskType,
          instruction,
          context: handoff.payload.context,
          constraints: handoff.payload.constraints,
          expectedOutput: handoff.payload.expectedOutput,
          // The agent gets its own copy, so that it cannot change what the reviewer sees.
          ...(request ? detached({ context: task.taskPayload.context, constraints: task.taskPayload.constraints, expectedOutput: task.taskPayload.expectedOutput }) : {}),
          ...(warning ? { contextWarning: warning } : {}),
          metadata: handoff.metadata as unknown as Record<string, unknown>,
        },
        blackboardSnapshot: scopedSnapshot as Record<string, unknown>,
      };
      if (request) attachRequest(agentPayload, request);

      const agentContext: AgentContext = {
        agentId: context.agentId,
        taskId: context.taskId,
        sessionId: context.sessionId,
        ...(request ? { requestId: request.id } : {}),
      };

      const execute = () => this.adapterRegistry.executeAgent(task.agentType, agentPayload, agentContext);
      // An agent under caution cannot shake it off by passing the work on.
      const caution = cautionReason(material, task.taskPayload, this.caution) ?? cautionToPass(context.agentId);
      const onNoticed: OnNoticed = (source, id) => this.onNoticed?.(source, id, task.agentType);
      for (const [id, source] of given) onNoticed(source, id);
      const result = await runTask(task.agentType, caution, this.watch ? { watch: this.watch, onNoticed, given } : undefined, execute);

      // Drop unsafe keys from adapter output before returning/caching; its text stays as it is
      let sanitizedData = result.data;
      try {
        sanitizedData = InputSanitizer.dropUnsafeKeys(result.data);
      } catch { /* use raw when it is nested too deeply */ }

      let refused: string | null = null;
      if (request) {
        if (result.success !== true) throw new Error(result.error?.message ?? `Agent ${task.agentType} reported a failure`);
        // Nobody may change the result after the review.
        sanitizedData = detached(sanitizedData);
        refused = await request.review(sanitizedData, task.agentType, task.taskPayload);
      }
      if (refused !== null) {
        return {
          agentType: task.agentType,
          success: false,
          result: { error: `Result not approved: ${refused}`, recoverable: true },
          executionTime: Date.now() - taskStart,
        };
      }

      return {
        agentType: task.agentType,
        success: true,
        result: sanitizedData,
        executionTime: Date.now() - taskStart,
      };
    } catch (error) {
      return {
        agentType: task.agentType,
        success: false,
        result: {
          error: error instanceof Error ? error.message : 'Unknown error',
          recoverable: true,
        },
        executionTime: Date.now() - taskStart,
      };
    }
  }

  private synthesize(
    results: ParallelExecutionResult['individualResults'],
    strategy: SynthesisStrategy
  ): unknown {
    const successfulResults = results.filter(r => r.success);

    if (successfulResults.length === 0) {
      return {
        error: 'All parallel tasks failed',
        individualErrors: results.map(r => ({
          agent: r.agentType,
          error: r.result,
        })),
      };
    }

    switch (strategy) {
      case 'merge':
        // Combine all results into a unified object
        return {
          merged: true,
          contributions: successfulResults.map(r => ({
            source: r.agentType,
            data: r.result,
          })),
          summary: this.generateMergeSummary(successfulResults),
        };

      case 'vote':
        // Return the result with highest "confidence" (simplified: most data)
        const scored = successfulResults.map(r => ({
          result: r,
          score: JSON.stringify(r.result).length,
        }));
        scored.sort((a, b) => b.score - a.score);
        return {
          voted: true,
          winner: scored[0].result.agentType,
          result: scored[0].result.result,
        };

      case 'chain':
        // Results should already be ordered; return the final one
        return {
          chained: true,
          finalResult: successfulResults[successfulResults.length - 1].result,
          chainLength: successfulResults.length,
        };

      case 'first-success':
        // Return the first successful result
        return {
          firstSuccess: true,
          source: successfulResults[0].agentType,
          result: successfulResults[0].result,
        };

      default:
        return successfulResults.map(r => r.result);
    }
  }

  private generateMergeSummary(results: ParallelExecutionResult['individualResults']): string {
    const agents = results.map(r => r.agentType).join(', ');
    return `Synthesized from ${results.length} agents: ${agents}`;
  }

  private cacheKey(task: ParallelTask): string {
    return `task:${task.agentType}:${this.hashPayload(task.taskPayload)}`;
  }

  private taskKey(task: ParallelTask, request: ParallelRequest): string {
    return request.store.taskKey('spawn_parallel_agents', task.agentType, task.taskPayload);
  }

  private hashPayload(payload: TaskPayload): string {
    // Simple hash for cache key generation
    const str = JSON.stringify(payload);
    let hash = 0;
    for (let i = 0; i < str.length; i++) {
      const char = str.charCodeAt(i);
      hash = ((hash << 5) - hash) + char;
      hash = hash & hash;
    }
    return Math.abs(hash).toString(16);
  }

  /**
   * Execute async functions with a bounded concurrency pool.
   * @param items Items to process
   * @param fn Async function to apply to each item
   * @param limit Max concurrent executions (0 = unlimited)
   */
  private async runWithConcurrencyLimit<T, R>(
    items: T[],
    fn: (item: T) => Promise<R>,
    limit: number
  ): Promise<R[]> {
    if (limit <= 0 || items.length <= limit) {
      return Promise.all(items.map(fn));
    }

    const results: R[] = new Array(items.length);
    let nextIndex = 0;

    async function worker(): Promise<void> {
      while (nextIndex < items.length) {
        const idx = nextIndex++;
        results[idx] = await fn(items[idx]);
      }
    }

    const workers: Promise<void>[] = [];
    for (let i = 0; i < Math.min(limit, items.length); i++) {
      workers.push(worker());
    }
    await Promise.all(workers);
    return results;
  }
}
