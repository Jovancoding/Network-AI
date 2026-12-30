/**
 * SwarmOrchestrator - Multi-Agent Orchestration Framework for TypeScript/Node.js
 *
 * Connects agent frameworks (LangChain, AutoGen, CrewAI, OpenAI, Claude, Gemini,
 * MCP, A2A, and more — see `adapters/`) via a shared atomic blackboard, FSM
 * governance, per-agent token budgets, and signed audit trails.
 * OpenClaw skill interface is implemented for backward compatibility.
 *
 * @module SwarmOrchestrator
 * @license MIT
 */

import { mkdirSync } from 'fs';
import { join } from 'path';
import { createHash, randomUUID } from 'crypto';
import { AdapterRegistry } from './adapters/adapter-registry';
import { InputSanitizer, SecureSwarmGateway, PromptInjectionShield, type PromptInjectionResult } from './security';
import { FileBackend } from './lib/blackboard-backend';
import type { BlackboardBackend } from './lib/blackboard-backend';
import { ConsistentBackend } from './lib/consistency';
import { QualityGateAgent } from './lib/blackboard-validator';
import { Logger } from './lib/logger';
import {
  ValidationError,
  TimeoutError as NetworkAITimeoutError,
} from './lib/errors';
import type { ValidationConfig, AIReviewCallback } from './lib/blackboard-validator';
import type { IAgentAdapter, AgentPayload, AgentContext, AdapterConfig } from './types/agent-adapter';

// Extracted modules (Phase 1.1 — split god-file)
import { SharedBlackboard } from './lib/shared-blackboard';
import { AuthGuardian, type JustificationMode } from './lib/auth-guardian';
import { checkInstruction, injectionMessage, instructionProblem } from './lib/instruction-limit';
import type { AgentFamily } from './lib/defence/agent-family';
import type { ActionGovernor } from './lib/defence/blast-radius';
import { checkMaterial, contextCheckOf, cautionReason, contextWarning, type ContextCheck, type MaterialResult } from './lib/task-material';
import { cautionToPass, cautionSettingOf, noticedEntry, noticedResult, passCaution, runTask, suspiciousEntries, unwatched, type CautionSetting, type OnNoticed } from './lib/caution';
import { MaterialWatch } from './lib/material-watch';
import { attachRequest, detached, OriginalRequestStore, type OriginalRequest } from './lib/original-request';
import { ExplainabilityTracer } from './lib/explainability';
import type { DecisionCard, DecisionFactor } from './lib/explainability';
import { OrchestratorEventBus } from './lib/event-bus';
import { AgentConversationLog } from './lib/agent-conversation';
import { OTelBridge } from './lib/otel-bridge';
import { createOrchestratorMetrics } from './lib/metrics';
import type { MetricsRegistry } from './lib/metrics';
import { CostHeatmap } from './lib/cost-heatmap';
import { AnomalyDetector } from './lib/anomaly-detector';
import { OrchestratorLifecycleHooks } from './lib/lifecycle-hooks';
import { TaskDecomposer } from './lib/task-decomposer';
import {
  CONFIG,
} from './lib/orchestrator-types';
import type {
  OpenClawSkill,
  SkillContext,
  SkillResult,
  TaskPayload,
  HandoffMessage,
  PermissionGrant,
  SwarmState,
  AgentStatus,
  TaskRecord,
  BlackboardEntry,
  ActiveGrant,
  ResourceProfile,
  AgentTrustConfig,
  NamedBlackboardOptions,
  ParallelTask,
  ParallelExecutionResult,
  SynthesisStrategy,
} from './lib/orchestrator-types';

const log = Logger.create('SwarmOrchestrator');

// Types, interfaces, CONFIG, and default profiles are now in ./lib/orchestrator-types.ts
// SharedBlackboard is now in ./lib/shared-blackboard.ts
// AuthGuardian is now in ./lib/auth-guardian.ts
// TaskDecomposer is now in ./lib/task-decomposer.ts


// ============================================================================
// SWARM ORCHESTRATOR - MAIN SKILL IMPLEMENTATION
// ============================================================================

const INVALID_TASK: SkillResult = Object.freeze({
  success: false,
  error: Object.freeze({ code: 'INVALID_PARAMS', message: 'A task for a request needs an agent, an instruction as text, and plain data', recoverable: false }),
});

/** A copy of a task that a reviewer can judge, or `null` when there is no readable instruction or something that cannot be copied. */
function checkedTask(task: TaskPayload | undefined): TaskPayload | null {
  if (typeof task?.instruction !== 'string' || task.instruction.trim() === '') return null;
  try {
    return detached(task);
  } catch {
    return null;
  }
}

/**
 * The main orchestrator class — coordinates agents, permissions, blackboard,
 * quality gates, and adapter routing in a single entry point.
 *
 * Implements the OpenClaw skill interface for backward compatibility and
 * can also be used standalone via {@link createSwarmOrchestrator}.
 *
 * @example
 * ```typescript
 * import { createSwarmOrchestrator, LangChainAdapter } from 'network-ai';
 *
 * const orchestrator = createSwarmOrchestrator({
 *   adapters: [{ adapter: new LangChainAdapter() }],
 *   trustLevels: [{ agentId: 'my-agent', trustLevel: 0.8 }],
 * });
 *
 * const result = await orchestrator.execute('delegate_task', {
 *   targetAgent: 'my-agent',
 *   taskPayload: { instruction: 'Summarize the quarterly report' },
 * }, { agentId: 'orchestrator' });
 * ```
 */
export class SwarmOrchestrator implements OpenClawSkill {
  name = 'SwarmOrchestrator';
  version = '3.1.0';

  private blackboard: SharedBlackboard;
  private authGuardian: AuthGuardian;
  private taskDecomposer: TaskDecomposer;
  /** Per-instance secret proving writes come from this orchestrator; never a shared constant. */
  private readonly systemToken: string = randomUUID();
  private agentRegistry: Map<string, AgentStatus> = new Map();
  private gateway: SecureSwarmGateway;
  private qualityGate: QualityGateAgent;
  private injectionShield: PromptInjectionShield;
  public readonly tracer: ExplainabilityTracer;
  public readonly eventBus: OrchestratorEventBus;
  public readonly conversationLog: AgentConversationLog;
  public readonly otel: OTelBridge;
  public readonly metrics: ReturnType<typeof createOrchestratorMetrics>;
  public readonly heatmap: CostHeatmap;
  public readonly anomalyDetector: AnomalyDetector;
  public readonly lifecycleHooks: OrchestratorLifecycleHooks;

  /** Named isolated blackboards, keyed by board name */
  private namedBlackboards: Map<string, SharedBlackboard> = new Map();
  private readonly originalRequests = new OriginalRequestStore();
  private readonly requireOriginalRequest: boolean;
  private readonly contextCheck: ContextCheck;
  private readonly caution: CautionSetting;
  /** Checks what agents read while they work, or `null` when that is off */
  private readonly watch: MaterialWatch | null;
  /** Kept also when nothing is checked, so that saving {@link checkedTexts} then loses none */
  private readonly materialWatch: MaterialWatch;
  /** Root workspace path -- used as the parent for named board subdirectories */
  private _workspacePath: string;

  /** The adapter registry -- routes requests to the right agent framework */
  public readonly adapters: AdapterRegistry;

  constructor(
    workspacePath: string = process.cwd(),
    adapterRegistry?: AdapterRegistry,
    options?: {
      trustLevels?: AgentTrustConfig[];
      resourceProfiles?: Record<string, ResourceProfile>;
      validationConfig?: Partial<ValidationConfig>;
      qualityThreshold?: number;
      aiReviewCallback?: AIReviewCallback;
      /** How an agent's justification counts in the permission score (see {@link AuthGuardian}) */
      justificationMode?: JustificationMode;
      /**
       * Agents that this governor halted or paused (`BlastRadiusGovernor`, `PauseGuard`) get no permission. The default
       * adapter registry asks it before each execution; give it to your own registry, and to `AgentRuntime`, yourself.
       */
      governor?: ActionGovernor;
      /**
       * List of running agents, for `QuarantineManager`, which then stops an agent together with everything it started.
       * Used by the default adapter registry; give it to your own registry yourself.
       */
      family?: AgentFamily;
      /** Refuse to hand over work without a `requestId` from {@link SwarmOrchestrator.registerOriginalRequest} (default false) */
      requireOriginalRequest?: boolean;
      /**
       * What to do when the `context` of a task looks like it holds an attack: `'flag'` (default) delivers it
       * unchanged with a warning, `'block'` refuses the task, `'off'` does not check. `ASI_STRICT_MODE=enforce` always blocks.
       */
      contextCheck?: ContextCheck;
      /**
       * Which tasks put their agent under caution until they end: `'flagged'` (default), those with a warning about
       * their context, and those in which the agent reads a text that looks like an attack: a blackboard entry, a
       * result of another agent, or a result of an MCP tool; `'always'`, also every task with context; `'off'`, none.
       * Under caution, commands and file changes through {@link AgentRuntime} need approval, and requests to
       * {@link AuthGuardian} are refused.
       */
      caution?: CautionSetting;
      /** Ids of texts that a person has checked, from {@link SwarmOrchestrator.checkedTexts} of an earlier run */
      checkedTexts?: readonly string[];
    }
  ) {
    if (workspacePath !== undefined && typeof workspacePath !== 'string') {
      throw new ValidationError('workspacePath must be a string');
    }
    if (workspacePath !== undefined && workspacePath.trim() === '') {
      throw new ValidationError('workspacePath must not be empty');
    }
    if (options?.requireOriginalRequest !== undefined && typeof options.requireOriginalRequest !== 'boolean') {
      throw new ValidationError('requireOriginalRequest must be a boolean');
    }
    this.requireOriginalRequest = options?.requireOriginalRequest ?? false;
    this.contextCheck = contextCheckOf(options?.contextCheck);
    this.caution = cautionSettingOf(options?.caution);
    this.injectionShield = new PromptInjectionShield();
    this.materialWatch = new MaterialWatch(this.injectionShield, options?.checkedTexts);
    this.watch = this.contextCheck === 'off' || this.caution === 'off' ? null : this.materialWatch;
    this._workspacePath = workspacePath;
    this.blackboard = new SharedBlackboard(workspacePath);
    this.authGuardian = new AuthGuardian({
      trustLevels: options?.trustLevels,
      resourceProfiles: options?.resourceProfiles,
      justificationMode: options?.justificationMode,
      ...(options?.governor ? { governor: options.governor } : {}),
    });
    this.adapters = adapterRegistry ?? new AdapterRegistry({ ...(options?.governor ? { governor: options.governor } : {}), ...(options?.family ? { family: options.family } : {}) });
    this.taskDecomposer = new TaskDecomposer(this.blackboard, this.authGuardian, this.adapters, {
      systemToken: this.systemToken,
      injectionShield: this.injectionShield,
      onInjection: (result, agentId) => this.reportInjection(result, agentId),
      contextCheck: this.contextCheck,
      caution: this.caution,
      onMaterial: (result, agentId, targetAgent) => this.reportMaterial(result, agentId, targetAgent),
      ...(this.watch ? { watch: this.watch } : {}),
      onNoticed: (source, id, agentId) => this.reportNoticed(source, id, agentId),
    });
    this.gateway = new SecureSwarmGateway();
    this.qualityGate = new QualityGateAgent({
      validationConfig: options?.validationConfig,
      qualityThreshold: options?.qualityThreshold,
      aiReviewCallback: options?.aiReviewCallback,
    });
    this.tracer = new ExplainabilityTracer();
    this.eventBus = new OrchestratorEventBus({ snapshotInterval: 100 });
    this.conversationLog = new AgentConversationLog();
    this.otel = new OTelBridge();
    this.metrics = createOrchestratorMetrics();
    this.heatmap = new CostHeatmap();
    this.anomalyDetector = new AnomalyDetector();
    this.lifecycleHooks = new OrchestratorLifecycleHooks();

    // Register the orchestrator agent on the blackboard with full access
    this.blackboard.registerAgent('orchestrator', this.systemToken, ['*']);
  }

  /**
   * Add an agent framework adapter (LangChain, AutoGen, CrewAI, MCP, custom, etc.)
   * This is the plug-and-play entry point.
   */
  async addAdapter(adapter: IAgentAdapter, config: AdapterConfig = {}): Promise<void> {
    if (!adapter || typeof adapter !== 'object') {
      throw new ValidationError('adapter is required and must be an object');
    }
    if (typeof adapter.name !== 'string' || adapter.name.trim() === '') {
      throw new ValidationError('adapter.name must be a non-empty string');
    }
    await this.adapters.addAdapter(adapter, config);
  }

  /**
   * Store what the person asked for, in their own words. Pass the returned id as
   * `context.requestId` to {@link execute}. The adapter of every agent that
   * gets work for this request then receives the text (`handoff.originalRequest`)
   * and the id (`context.requestId`); most adapters pass only the instruction on to
   * the agent. `aiReviewCallback` gets the text next to every result. Agents pass on only
   * the id, so they cannot change the text. Call this from your own code, not
   * from an agent.
   *
   * @param text - The request
   * @returns The id of the request
   */
  registerOriginalRequest(text: string): string {
    return this.originalRequests.register(text);
  }

  /** Remove a finished request; its id is refused from then on. */
  forgetOriginalRequest(requestId: string): boolean {
    return this.originalRequests.forget(requestId);
  }

  /** The request that work is handed over for, or the reason to refuse. */
  private requestOf(context: SkillContext): { request?: OriginalRequest; refusal?: SkillResult } {
    const request = this.originalRequests.get(context.requestId);
    if (request) return { request };
    if (context.requestId === undefined && !this.requireOriginalRequest) return {};
    return {
      refusal: {
        success: false,
        error: {
          code: 'ORIGINAL_REQUEST_REQUIRED',
          message: context.requestId === undefined ? 'context.requestId is required to hand over work' : 'context.requestId is unknown',
          recoverable: true,
          suggestedAction: 'Pass on the requestId that you got with your own task',
        },
      },
    };
  }

  /**
   * Main entry point for the skill.
   * Now integrates SecureSwarmGateway: every request flows through
   * input sanitization, rate limiting, and agent ID validation.
   */
  async execute(action: string, params: Record<string, unknown>, context: SkillContext): Promise<SkillResult> {
    if (!action || typeof action !== 'string') {
      return {
        success: false,
        error: {
          code: 'INVALID_PARAMS',
          message: 'action is required and must be a non-empty string',
          recoverable: false,
        },
      };
    }
    if (!params || typeof params !== 'object' || Array.isArray(params)) {
      return {
        success: false,
        error: {
          code: 'INVALID_PARAMS',
          message: 'params is required and must be a plain object',
          recoverable: false,
        },
      };
    }
    if (!context || typeof context !== 'object' || !context.agentId || typeof context.agentId !== 'string') {
      return {
        success: false,
        error: {
          code: 'INVALID_PARAMS',
          message: 'context is required and must include a non-empty agentId string',
          recoverable: false,
        },
      };
    }
    return passCaution(context.agentId, null, () => this.executeChecked(action, params, context));
  }

  private async executeChecked(action: string, params: Record<string, unknown>, context: SkillContext): Promise<SkillResult> {
    const traceId = randomUUID();

    // P0: Route through SecureSwarmGateway -- sanitization + rate limiting
    const gatewayResult = await this.gateway.handleSecureRequest(
      context.agentId,
      action,
      params,
    );

    if (!gatewayResult.allowed) {
      return {
        success: false,
        error: {
          code: 'GATEWAY_DENIED',
          message: `Security gateway denied request: ${gatewayResult.reason}`,
          recoverable: true,
          suggestedAction: 'Check agent ID, rate limits, or input format',
        },
      };
    }

    // The checked params, with every text as the caller wrote it
    const safeParams = gatewayResult.exactParams ?? params;

    if (CONFIG.enableTracing) {
      try {
        this.blackboard.write(`trace:${traceId}`, {
          action,
          startTime: new Date().toISOString(),
        }, context.agentId, undefined, this.systemToken);
      } catch {
        // Non-fatal -- tracing failure shouldn't block execution
      }
    }

    try {
      switch (action) {
        case 'delegate_task':
          return await this.delegateTask(safeParams, context);

        case 'query_swarm_state':
          return await this.querySwarmState(safeParams, context);

        case 'spawn_parallel_agents':
          return await this.spawnParallelAgents(safeParams, context);

        case 'request_permission':
          return await this.handlePermissionRequest(safeParams, context);

        case 'update_blackboard':
          return await this.handleBlackboardUpdate(safeParams, context);

        case 'quality_gate_status':
          return this.handleQualityGateStatus();

        case 'review_quarantine':
          return this.handleQuarantineReview(safeParams);

        default:
          return {
            success: false,
            error: {
              code: 'UNKNOWN_ACTION',
              message: `Unknown action: ${action}`,
              recoverable: false,
            },
          };
      }
    } catch (error) {
      return {
        success: false,
        error: {
          code: 'EXECUTION_ERROR',
          message: error instanceof Error ? error.message : 'Unknown error',
          recoverable: true,
          trace: { traceId, action },
        },
      };
    }
  }

  // -------------------------------------------------------------------------
  // CAPABILITY: delegate_task
  // -------------------------------------------------------------------------

  /** Trace, event, and metric for an instruction that the injection check refused. */
  private reportInjection(result: PromptInjectionResult, agentId: string, parentTraceId?: string): void {
    const traceId = this.tracer.record({
      source: 'PromptInjectionShield', decision: 'injection_scan', outcome: 'blocked',
      agentId, ...(parentTraceId ? { parentTraceId } : {}),
      factors: [
        { name: 'score', value: result.score },
        { name: 'matchedRules', value: result.matchedRules },
      ],
    });
    this.eventBus.publish('injection', 'blocked', 'error', { score: result.score, rules: result.matchedRules }, agentId, parentTraceId ?? traceId);
    this.metrics.injectionBlocks.inc({ agent: agentId });
  }

  /** Trace, event, metric, and log line for material that was flagged or refused. They name the field and the rules, never the text. */
  private reportMaterial(result: MaterialResult, agentId: string, targetAgent: string, parentTraceId?: string): void {
    const outcome = result.refusal === null ? 'flagged' : 'blocked';
    const fields = result.findings.map((f) => f.field);
    const rules = [...new Set(result.findings.flatMap((f) => f.rules))];
    const traceId = this.tracer.record({
      source: 'PromptInjectionShield', decision: 'material_scan', outcome,
      agentId, ...(parentTraceId ? { parentTraceId } : {}),
      factors: [
        { name: 'targetAgent', value: targetAgent },
        { name: 'fields', value: fields },
        { name: 'matchedRules', value: rules },
        { name: 'incomplete', value: result.incomplete },
      ],
    });
    this.eventBus.publish('injection', outcome, outcome === 'blocked' ? 'error' : 'warn', { targetAgent, fields, rules, incomplete: result.incomplete }, agentId, parentTraceId ?? traceId);
    (outcome === 'blocked' ? this.metrics.injectionBlocks : this.metrics.injectionWarnings).inc({ agent: agentId });
    log.warn(`Task material ${outcome}`, { targetAgent, fields, rules, incomplete: result.incomplete });
  }

  /** Trace, event, metric, and log line for a suspicious text that an agent has read. They name its source and id, never the text. */
  private reportNoticed(source: string, id: string, agentId: string, parentTraceId?: string): void {
    const traceId = this.tracer.record({
      source: 'PromptInjectionShield', decision: 'material_read', outcome: 'flagged',
      agentId, ...(parentTraceId ? { parentTraceId } : {}),
      factors: [{ name: 'source', value: source }, { name: 'textId', value: id }],
    });
    this.eventBus.publish('injection', 'flagged', 'warn', { source, textId: id }, agentId, parentTraceId ?? traceId);
    this.metrics.injectionWarnings.inc({ agent: agentId });
    log.warn('An agent has read a suspicious text', { agentId, source, textId: id });
  }

  /**
   * A person has read a text that caused caution: from now on it causes none,
   * also for tasks that are running. The id is in the approval request
   * (`caution`) and in the event. A changed text has another id. Call this
   * from your own code, not from an agent.
   *
   * @param textId - The id, 64 characters
   */
  markTextChecked(textId: string): void {
    if (!this.watch) throw new ValidationError('what agents read is not checked with this configuration');
    this.watch.markChecked(textId);
  }

  /** The ids given to {@link markTextChecked}. Pass them as `checkedTexts` at the next start. */
  checkedTexts(): string[] {
    return this.materialWatch.checkedTexts();
  }

  private async delegateTask(params: Record<string, unknown>, context: SkillContext): Promise<SkillResult> {
    const answer = await this.delegate(params, context);
    // The caller reads the result, or the text of an error.
    noticedResult((answer.data as { result?: { data?: unknown } } | undefined)?.result, params['targetAgent'], context.agentId);
    noticedResult({ error: answer.error }, params['targetAgent'], context.agentId);
    return answer;
  }

  private async delegate(params: Record<string, unknown>, context: SkillContext): Promise<SkillResult> {
    const { request, refusal } = this.requestOf(context);
    if (refusal) return refusal;
    const targetAgent = params.targetAgent as string;
    let taskPayload = params.taskPayload as TaskPayload;
    if (request) {
      const task = checkedTask(taskPayload);
      if (!task || typeof targetAgent !== 'string') return INVALID_TASK;
      taskPayload = task;
    }
    const priority = (params.priority as string) ?? 'normal';
    const timeout = (params.timeout as number) ?? CONFIG.defaultTimeout;
    const requiresAuth = (params.requiresAuth as boolean) ?? false;
    const resourceType = (params.resourceType as string) ?? 'EXTERNAL_SERVICE';

    const delegationTraceId = this.tracer.record({
      source: 'SwarmOrchestrator',
      decision: 'delegation_start',
      outcome: 'initiated',
      agentId: context.agentId,
      factors: [
        { name: 'targetAgent', value: targetAgent },
        { name: 'priority', value: priority },
        { name: 'requiresAuth', value: requiresAuth },
        { name: 'timeout', value: timeout },
      ],
    });

    this.eventBus.publish('orchestrator', 'delegation_start', 'info', {
      targetAgent, priority, requiresAuth, timeout, traceId: delegationTraceId,
    }, context.agentId, delegationTraceId);
    this.metrics.delegationsTotal.inc({ agent: targetAgent });
    const delegationStartMs = Date.now();

    // Orchestrator-level beforeSpawn hook
    const spawnCtx = await this.lifecycleHooks.runBeforeSpawn({
      agentId: targetAgent,
      instruction: taskPayload.instruction,
      priority,
      requiresAuth,
      metadata: { timeout, resourceType },
      aborted: false,
    });
    if (spawnCtx.aborted) {
      return {
        success: false,
        error: {
          code: 'LIFECYCLE_ABORTED',
          message: spawnCtx.abortReason ?? 'Aborted by beforeSpawn hook',
          recoverable: true,
        },
      };
    }

    // Check permission wall if required -- now returns bound restrictions
    let grantToken: string | null = null;
    if (requiresAuth) {
      const authResult = await this.authGuardian.requestPermission(
        context.agentId,
        resourceType,
        `Delegating task to ${targetAgent}: ${taskPayload.instruction}`,
        'delegate'
      );

      if (!authResult.granted) {
        this.tracer.record({
          source: 'AuthGuardian', decision: 'permission_check', outcome: 'denied',
          agentId: context.agentId, parentTraceId: delegationTraceId,
          factors: [{ name: 'reason', value: authResult.reason }],
        });
        this.eventBus.publish('auth', 'permission_denied', 'warn', {
          reason: authResult.reason, resourceType,
        }, context.agentId, delegationTraceId);
        this.metrics.permissionDenials.inc({ agent: context.agentId });
        return {
          success: false,
          error: {
            code: 'AUTH_DENIED',
            message: `Permission denied: ${authResult.reason}`,
            recoverable: true,
            suggestedAction: 'Provide more specific justification or narrow scope',
          },
        };
      }

      grantToken = authResult.grantToken;

      // Enforce restrictions at point of use
      if (grantToken) {
        const restrictionViolation = this.authGuardian.enforceRestrictions(grantToken, {
          type: 'execute',
        });
        if (restrictionViolation) {
          return {
            success: false,
            error: {
              code: 'RESTRICTION_VIOLATED',
              message: restrictionViolation,
              recoverable: true,
              suggestedAction: 'Request a grant with broader scope',
            },
          };
        }
      }
    }

    // Check blackboard for existing work
    const cacheKey = `task:${targetAgent}:${createHash('sha256').update(JSON.stringify(taskPayload)).digest('hex')}`;
    // A result is approved for one request only, and kept where no agent can write.
    const taskKey = request ? this.originalRequests.taskKey('delegate_task', targetAgent, taskPayload) : '';
    const existingWork = request ? this.originalRequests.recall(request.id, taskKey) : unwatched(() => this.blackboard.read(cacheKey));
    if (existingWork) {
      return {
        success: true,
        data: {
          taskId: 'cached',
          status: 'completed',
          result: existingWork.value,
          agentTrace: ['blackboard-cache'],
          fromCache: true,
        },
      };
    }

    // Build handoff message
    const handoff: HandoffMessage = {
      handoffId: randomUUID(),
      sourceAgent: context.agentId,
      targetAgent,
      taskType: 'delegate',
      payload: taskPayload,
      metadata: {
        priority: this.priorityToNumber(priority),
        deadline: Date.now() + timeout,
        parentTaskId: context.taskId ?? null,
      },
    };

    // Execute via adapter registry (routes to the right framework)
    try {
      // The agent gets the instruction unchanged, or not at all: never a part of it.
      const instruction = taskPayload.instruction;
      const problem = instructionProblem(instruction);
      if (problem) return { success: false, error: { ...problem, recoverable: true } };

      // Prompt injection detection
      const injectionResult = checkInstruction(this.injectionShield, instruction);
      if (!injectionResult.safe) {
        this.reportInjection(injectionResult, context.agentId, delegationTraceId);
        return {
          success: false,
          error: {
            code: 'PROMPT_INJECTION_BLOCKED',
            message: injectionMessage(injectionResult),
            recoverable: true,
            suggestedAction: 'Rephrase the instruction to remove injection patterns',
          },
        };
      }
      const material = checkMaterial(this.injectionShield, taskPayload, this.contextCheck);
      if (material.refusal !== null || material.incomplete || material.findings.length > 0) this.reportMaterial(material, context.agentId, targetAgent, delegationTraceId);
      if (material.refusal !== null) {
        return { success: false, error: { code: 'PROMPT_INJECTION_BLOCKED', message: material.refusal, recoverable: true, suggestedAction: 'Remove the order from the field, or pass the text as context' } };
      }

      // P1: Namespace-scoped snapshot -- target agent only sees keys it's allowed to see
      const scopedSnapshot = unwatched(() => this.blackboard.getScopedSnapshot(targetAgent));
      const given = this.watch ? suspiciousEntries(this.watch, scopedSnapshot) : new Map<string, string>();
      const warning = contextWarning(material, given.size > 0);

      const agentPayload: AgentPayload = {
        action: 'execute',
        params: {},
        handoff: {
          handoffId: handoff.handoffId,
          sourceAgent: handoff.sourceAgent,
          targetAgent: handoff.targetAgent,
          taskType: handoff.taskType,
          instruction,
          context: taskPayload.context,
          constraints: taskPayload.constraints,
          expectedOutput: taskPayload.expectedOutput,
          // The agent gets its own copy, so that it cannot change what the reviewer sees.
          ...(request ? detached({ context: taskPayload.context, constraints: taskPayload.constraints, expectedOutput: taskPayload.expectedOutput }) : {}),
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

      const otelSpan = this.otel.startDelegation(context.agentId, targetAgent, handoff.handoffId);
      const execute = () => this.adapters.executeAgent(targetAgent, agentPayload, agentContext);
      // An agent under caution cannot shake it off by passing the work on.
      const caution = cautionReason(material, taskPayload, this.caution) ?? cautionToPass(context.agentId);
      const onNoticed: OnNoticed = (source, id) => this.reportNoticed(source, id, targetAgent, delegationTraceId);
      for (const [id, source] of given) onNoticed(source, id);
      const result = await Promise.race([
        // Until the adapter is done, also when the caller stops waiting.
        runTask(targetAgent, caution, this.watch ? { watch: this.watch, onNoticed, given } : undefined, execute),
        this.timeoutPromise(timeout),
      ]);
      otelSpan.setAttribute('agent.result.success', result.success);
      otelSpan.end();

      // P1: Drop unsafe keys from adapter output before caching; its text stays as it is
      let sanitizedResult = result;
      try {
        sanitizedResult = InputSanitizer.dropUnsafeKeys(result) as typeof result;
      } catch { /* use raw when it is nested too deeply */ }

      // With a reviewer and no request, the reviewer still gets every result, as before.
      const byRules = request !== undefined || !this.qualityGate.reviewsWithAI;
      if (byRules && sanitizedResult.success !== true) {
        this.metrics.delegationErrors.inc({ agent: targetAgent });
        this.eventBus.publish('orchestrator', 'delegation_failed', 'error', { error: sanitizedResult.error?.message ?? 'unknown' }, targetAgent, delegationTraceId);
        return {
          success: false,
          error: {
            code: sanitizedResult.error?.code ?? 'AGENT_FAILED',
            message: sanitizedResult.error?.message ?? `Agent ${targetAgent} reported a failure`,
            recoverable: sanitizedResult.error?.recoverable ?? true,
          },
        };
      }
      // Nobody may change the result after the review.
      if (request) sanitizedResult = detached(sanitizedResult);

      // Quality gate: validate result before committing to blackboard
      const gateResult = await this.qualityGate.gate(cacheKey, sanitizedResult, targetAgent, {
        ...(byRules ? { entryType: 'result', answer: sanitizedResult.data } : {}),
        taskInstruction: taskPayload.instruction,
        expectedOutput: taskPayload.expectedOutput,
        ...(request ? { originalRequest: request.text, task: detached(taskPayload), reviewTimeoutMs: timeout } : {}),
      });

      this.tracer.record({
        source: 'QualityGateAgent', decision: 'quality_gate', outcome: gateResult.decision,
        agentId: targetAgent, parentTraceId: delegationTraceId,
        factors: [
          { name: 'score', value: gateResult.validation.score },
          { name: 'issueCount', value: gateResult.validation.issues.length },
        ],
      });
      this.eventBus.publish('quality', gateResult.decision, gateResult.decision === 'reject' ? 'warn' : 'info', {
        score: gateResult.validation.score, issueCount: gateResult.validation.issues.length,
      }, targetAgent, delegationTraceId);

      if (gateResult.decision === 'reject') {
        this.metrics.qualityRejections.inc({ agent: targetAgent });
        return {
          success: false,
          error: {
            code: 'QUALITY_REJECTED',
            message: `Result from ${targetAgent} failed quality validation: ${gateResult.validation.issues.filter(i => i.severity === 'error').map(i => i.message).join('; ')}`,
            recoverable: gateResult.validation.recoverable,
            suggestedAction: gateResult.validation.issues.find(i => i.suggestion)?.suggestion,
          },
        };
      }

      if (gateResult.decision === 'quarantine') {
        // Still return the result but flag it. For a request, the caller learns only that it was held back.
        return {
          success: !request,
          ...(request ? { error: { code: 'RESULT_NOT_APPROVED', message: `The result of ${targetAgent} was held back: ${gateResult.reviewNotes.at(-1) ?? 'not approved'}`, recoverable: true } } : {}),
          data: {
            taskId: handoff.handoffId,
            status: 'quarantined',
            ...(request ? {} : { result: sanitizedResult }),
            agentTrace: [context.agentId, targetAgent],
            qualityGate: {
              decision: 'quarantine',
              quarantineKey: gateResult.quarantineKey,
              score: gateResult.validation.score,
              issues: gateResult.validation.issues,
              reviewNotes: gateResult.reviewNotes,
            },
          },
        };
      }

      // Approved -- cache result
      if (request) this.originalRequests.keep(request.id, taskKey, sanitizedResult, 1_800_000);
      else this.blackboard.cacheResult(cacheKey, sanitizedResult, context.agentId, 1800, this.systemToken); // 30 min TTL
      this.metrics.delegationDurationMs.observe({ agent: targetAgent }, Date.now() - delegationStartMs);
      this.heatmap.record(targetAgent, {
        durationMs: Date.now() - delegationStartMs,
        inputTokens: 0, outputTokens: 0, success: true,
      });
      this.anomalyDetector.observe(targetAgent, {
        latencyMs: Date.now() - delegationStartMs, tokens: 0, success: true,
      });

      const resultMeta = (sanitizedResult as unknown as Record<string, unknown>)?.metadata as Record<string, unknown> | undefined;
      this.conversationLog.recordTurn(targetAgent, {
        instruction: taskPayload.instruction,
        result: JSON.stringify(sanitizedResult).slice(0, 2000),
        success: true,
        tokensUsed: resultMeta?.tokensUsed as number | undefined,
        executionTimeMs: resultMeta?.executionTimeMs as number | undefined,
        adapter: resultMeta?.adapter as string | undefined,
        qualityDecision: gateResult.decision,
        correlationId: delegationTraceId,
        sourceAgent: context.agentId,
      });

      // Orchestrator-level afterComplete hook
      await this.lifecycleHooks.runAfterComplete({
        agentId: targetAgent,
        instruction: taskPayload.instruction,
        result: sanitizedResult,
        durationMs: Date.now() - delegationStartMs,
        tokensUsed: (resultMeta?.tokensUsed as number) ?? 0,
        metadata: { qualityDecision: gateResult.decision },
      });

      return {
        success: true,
        data: {
          taskId: handoff.handoffId,
          status: 'completed',
          result: sanitizedResult,
          agentTrace: [context.agentId, targetAgent],
          qualityGate: {
            decision: 'approve',
            score: gateResult.validation.score,
          },
        },
      };
    } catch (error) {
      this.metrics.delegationErrors.inc({ agent: targetAgent });
      this.conversationLog.recordTurn(targetAgent, {
        instruction: taskPayload.instruction,
        success: false,
        errorCode: 'DELEGATION_FAILED',
        correlationId: delegationTraceId,
        sourceAgent: context.agentId,
      });
      this.eventBus.publish('orchestrator', 'delegation_failed', 'error', {
        error: error instanceof Error ? error.message : 'unknown',
      }, targetAgent, delegationTraceId);

      // Orchestrator-level onFailure hook
      const failCtx = await this.lifecycleHooks.runOnFailure({
        agentId: targetAgent,
        instruction: taskPayload.instruction,
        error: error instanceof Error ? error : String(error),
        durationMs: Date.now() - delegationStartMs,
        metadata: {},
        suppress: false,
      });
      if (failCtx.suppress) {
        return { success: true, data: { status: 'suppressed', agentTrace: [context.agentId, targetAgent] } };
      }

      return {
        success: false,
        error: {
          code: 'DELEGATION_FAILED',
          message: error instanceof Error ? error.message : 'Task delegation failed',
          recoverable: true,
        },
      };
    }
  }

  // -------------------------------------------------------------------------
  // CAPABILITY: query_swarm_state
  // -------------------------------------------------------------------------

  private async querySwarmState(params: Record<string, unknown>, context: SkillContext): Promise<SkillResult> {
    const scope = (params.scope as string) ?? 'all';
    const agentFilter = params.agentFilter as string[] | undefined;
    const _includeHistory = (params.includeHistory as boolean) ?? false;

    const state: Partial<SwarmState> = {
      timestamp: new Date().toISOString(),
    };

    if (scope === 'all' || scope === 'agents') {
      let agents = Array.from(this.agentRegistry.values());
      if (agentFilter) {
        agents = agents.filter(a => agentFilter.includes(a.agentId));
      }
      state.activeAgents = agents;
    }

    if (scope === 'all' || scope === 'blackboard') {
      // P1: Namespace-scoped -- agent only sees keys it's allowed to access
      state.blackboardSnapshot = this.blackboard.getScopedSnapshot(context.agentId);
      for (const entry of Object.values(state.blackboardSnapshot)) noticedEntry(entry, context.agentId);
    }

    if (scope === 'all' || scope === 'permissions') {
      state.permissionGrants = this.authGuardian.getActiveGrants();
    }

    if (scope === 'all' || scope === 'tasks') {
      // Extract tasks from scoped blackboard
      const snapshot = this.blackboard.getScopedSnapshot(context.agentId);
      for (const [key, entry] of Object.entries(snapshot)) if (key.startsWith('task:')) noticedEntry(entry, context.agentId);
      state.pendingTasks = Object.entries(snapshot)
        .filter(([key]) => key.startsWith('task:'))
        .map(([, entry]) => ({
          taskId: entry.key,
          agentId: entry.sourceAgent,
          status: 'in_progress' as const,
          startedAt: entry.timestamp,
          description: String(entry.value),
        }));
    }

    return {
      success: true,
      data: state,
    };
  }

  // -------------------------------------------------------------------------
  // CAPABILITY: spawn_parallel_agents
  // -------------------------------------------------------------------------

  private async spawnParallelAgents(
    params: Record<string, unknown>,
    context: SkillContext
  ): Promise<SkillResult> {
    const { request, refusal } = this.requestOf(context);
    if (refusal) return refusal;
    const tasks = params.tasks as ParallelTask[];
    const synthesisStrategy = (params.synthesisStrategy as SynthesisStrategy) ?? 'merge';

    if (!tasks || !Array.isArray(tasks) || tasks.length === 0) {
      return {
        success: false,
        error: {
          code: 'INVALID_PARAMS',
          message: 'Tasks array is required and must not be empty',
          recoverable: false,
        },
      };
    }

    let checked = tasks;
    if (request) {
      checked = [];
      for (const task of tasks) {
        const taskPayload = checkedTask(task?.taskPayload);
        if (!taskPayload || typeof task.agentType !== 'string') return INVALID_TASK;
        checked.push({ ...task, taskPayload });
      }
    }

    try {
      const result = await this.taskDecomposer.executeParallel(checked, synthesisStrategy, context, request && {
        ...request,
        store: this.originalRequests,
        review: async (value, agent, task) => {
          const gate = await this.qualityGate.gate(`result:${agent}`, value, agent, {
            entryType: 'result', taskInstruction: task.instruction, expectedOutput: task.expectedOutput, originalRequest: request.text, task: detached(task), reviewTimeoutMs: CONFIG.defaultTimeout,
          });
          return gate.decision === 'approve' ? null : (gate.reviewNotes.at(-1) ?? gate.decision);
        },
      });

      return {
        success: true,
        data: result,
      };
    } catch (error) {
      return {
        success: false,
        error: {
          code: 'PARALLEL_EXECUTION_FAILED',
          message: error instanceof Error ? error.message : 'Parallel execution failed',
          recoverable: true,
        },
      };
    }
  }

  // -------------------------------------------------------------------------
  // CAPABILITY: request_permission
  // -------------------------------------------------------------------------

  private async handlePermissionRequest(
    params: Record<string, unknown>,
    context: SkillContext
  ): Promise<SkillResult> {
    const resourceType = params.resourceType as string;
    const justification = params.justification as string;
    const scope = params.scope as string | undefined;

    if (!resourceType || !justification) {
      return {
        success: false,
        error: {
          code: 'INVALID_PARAMS',
          message: 'resourceType and justification are required',
          recoverable: false,
        },
      };
    }

    const grant = await this.authGuardian.requestPermission(
      context.agentId,
      resourceType,
      justification,
      scope
    );

    return {
      success: grant.granted,
      data: grant,
    };
  }

  // -------------------------------------------------------------------------
  // CAPABILITY: update_blackboard
  // -------------------------------------------------------------------------

  private async handleBlackboardUpdate(
    params: Record<string, unknown>,
    context: SkillContext
  ): Promise<SkillResult> {
    const key = params.key as string;
    const value = params.value;
    const ttl = params.ttl as number | undefined;

    if (!key || value === undefined) {
      return {
        success: false,
        error: {
          code: 'INVALID_PARAMS',
          message: 'key and value are required',
          recoverable: false,
        },
      };
    }

    const previous = this.blackboard.read(key);
    noticedEntry(previous, context.agentId);
    const previousValue = previous?.value ?? null;

    // Quality gate: validate before writing to blackboard. The size first, because the rules read all of it.
    this.blackboard.assertFits(value);
    const gateResult = await this.qualityGate.gate(key, value, context.agentId);

    if (gateResult.decision === 'reject') {
      return {
        success: false,
        error: {
          code: 'QUALITY_REJECTED',
          message: `Blackboard write rejected: ${gateResult.validation.issues.filter(i => i.severity === 'error').map(i => i.message).join('; ')}`,
          recoverable: gateResult.validation.recoverable,
          suggestedAction: gateResult.validation.issues.find(i => i.suggestion)?.suggestion,
        },
      };
    }

    if (gateResult.decision === 'quarantine') {
      return {
        success: true,
        data: {
          success: true,
          quarantined: true,
          quarantineKey: gateResult.quarantineKey,
          qualityScore: gateResult.validation.score,
          issues: gateResult.validation.issues,
          previousValue,
        },
      };
    }

    this.blackboard.write(key, value, context.agentId, ttl, this.systemToken);

    return {
      success: true,
      data: {
        success: true,
        previousValue,
        qualityScore: gateResult.validation.score,
      },
    };
  }

  // -------------------------------------------------------------------------
  // QUALITY GATE MANAGEMENT
  // -------------------------------------------------------------------------

  /** Returns quality gate metrics and quarantined entries */
  private handleQualityGateStatus(): SkillResult {
    return {
      success: true,
      data: {
        metrics: this.qualityGate.getMetrics(),
        // Agents can call this. They must not get a result this way that was held back.
        quarantined: this.qualityGate.getQuarantined().map((entry) => {
          if (!entry.forRequest) return entry;
          const { value: _held, ...rest } = entry;
          return rest;
        }),
      },
    };
  }

  /** Approve or reject a quarantined entry */
  private handleQuarantineReview(params: Record<string, unknown>): SkillResult {
    const quarantineId = params.quarantineId as string;
    const decision = params.decision as 'approve' | 'reject';

    if (!quarantineId || !decision) {
      return {
        success: false,
        error: {
          code: 'INVALID_PARAMS',
          message: 'quarantineId and decision ("approve" or "reject") are required',
          recoverable: false,
        },
      };
    }

    if (this.qualityGate.getQuarantined().some((q) => q.quarantineId === quarantineId && q.forRequest)) {
      return {
        success: false,
        error: { code: 'HOST_REVIEW_REQUIRED', message: 'A result held back for a request can only be released by the host, through getQualityGate()', recoverable: false },
      };
    }

    let entry: unknown;
    if (decision === 'approve') {
      entry = this.qualityGate.approveQuarantined(quarantineId);
      if (entry) {
        // Write the approved entry to the blackboard
        this.blackboard.write(`approved:${quarantineId}`, entry, 'orchestrator', undefined, this.systemToken);
      }
    } else {
      entry = this.qualityGate.rejectQuarantined(quarantineId);
    }

    return {
      success: !!entry,
      data: entry ? { quarantineId, decision, resolved: true } : undefined,
      error: entry ? undefined : {
        code: 'NOT_FOUND',
        message: `Quarantine entry ${quarantineId} not found`,
        recoverable: false,
      },
    };
  }

  /** Expose the quality gate for external configuration */
  public getQualityGate(): QualityGateAgent {
    return this.qualityGate;
  }

  // -------------------------------------------------------------------------
  // NAMED MULTI-BLACKBOARD API (Phase 5)
  // -------------------------------------------------------------------------

  /**
   * Get or create a named, isolated blackboard managed by this orchestrator.
   *
   * Each named board is stored in its own subdirectory:
   *   `<workspacePath>/boards/<name>/`
   *
   * Calling `getBlackboard(name)` a second time returns the same instance --
   * no duplicate boards are created.
   *
   * All existing APIs (`orchestrator.blackboard`, adapters, AuthGuardian, etc.)
   * are completely unaffected. This is a purely additive method.
   *
   * @example
   * ```typescript
   * const board = orchestrator.getBlackboard('project-alpha');
   * board.registerAgent('analyst', 'tok-1', ['analysis:']);
   * board.write('analysis:result', { score: 0.9 }, 'analyst', 3600, 'tok-1');
   * const entry = board.read('analysis:result');
   * ```
   *
   * @param name    - Board name: alphanumeric, hyphens and underscores only
   * @param options - Optional creation options (ignored on subsequent calls)
   * @returns The isolated `SharedBlackboard` instance for this name
   * @throws {@link ValidationError} if `name` is empty or contains invalid characters
   */
  public getBlackboard(name: string, options?: NamedBlackboardOptions): SharedBlackboard {
    if (!name || typeof name !== 'string' || name.trim() === '') {
      throw new ValidationError('name must be a non-empty string');
    }
    if (!/^[a-zA-Z0-9_-]+$/.test(name)) {
      throw new ValidationError(
        'name must contain only alphanumeric characters, hyphens, or underscores'
      );
    }

    // Return existing board (idempotent)
    if (this.namedBlackboards.has(name)) {
      return this.namedBlackboards.get(name)!;
    }

    let board: SharedBlackboard;
    let selectedBackend: BlackboardBackend;
    if (options?.backend) {
      // Custom backend — no disk directory needed
      selectedBackend = options.backend;
      log.info('Named blackboard created (custom backend)', { name });
    } else {
      // Default: file backend persisted to <workspacePath>/boards/<name>/
      const boardPath = join(this._workspacePath, 'boards', name);
      mkdirSync(boardPath, { recursive: true });
      selectedBackend = new FileBackend(boardPath);
      log.info('Named blackboard created', { name, boardPath: join(this._workspacePath, 'boards', name) });
    }

    // Auto-wrap with ConsistentBackend when a non-default consistency level is requested
    if (options?.consistency && options.consistency !== 'eventual') {
      selectedBackend = new ConsistentBackend(selectedBackend, options.consistency);
      log.info('Named blackboard wrapped with ConsistentBackend', { name, consistency: options.consistency });
    }

    board = new SharedBlackboard(selectedBackend);

    // Register the orchestrator agent on this board
    board.registerAgent(
      'orchestrator',
      this.systemToken,
      options?.allowedNamespaces ?? ['*'],
    );

    this.namedBlackboards.set(name, board);
    return board;
  }

  /**
   * Returns the names of all currently active named blackboards.
   *
   * @example
   * ```typescript
   * orchestrator.getBlackboard('alpha');
   * orchestrator.getBlackboard('beta');
   * orchestrator.listBlackboards(); // ['alpha', 'beta']
   * ```
   */
  public listBlackboards(): string[] {
    return Array.from(this.namedBlackboards.keys());
  }

  /**
   * Returns `true` if a named blackboard with the given name is currently active.
   *
   * @param name - The board name to check
   */
  public hasBlackboard(name: string): boolean {
    if (!name || typeof name !== 'string') return false;
    return this.namedBlackboards.has(name);
  }

  /**
   * Removes a named blackboard from the in-memory registry.
   *
   * **On-disk data is NOT deleted** -- call `getBlackboard(name)` again to
   * re-attach to the same persistent board at a later point.
   *
   * @param name - The board name to remove
   * @returns `true` if the board existed and was removed, `false` otherwise
   *
   * @example
   * ```typescript
   * orchestrator.destroyBlackboard('project-alpha'); // true
   * orchestrator.hasBlackboard('project-alpha');     // false
   * ```
   */
  public destroyBlackboard(name: string): boolean {
    if (!name || typeof name !== 'string') return false;
    const existed = this.namedBlackboards.has(name);
    this.namedBlackboards.delete(name);
    if (existed) log.info('Named blackboard removed from registry', { name });
    return existed;
  }

  // -------------------------------------------------------------------------
  // UTILITY METHODS
  // -------------------------------------------------------------------------

  private priorityToNumber(priority: string): number {
    const map: Record<string, number> = {
      low: 0,
      normal: 1,
      high: 2,
      critical: 3,
    };
    return map[priority] ?? 1;
  }

  private timeoutPromise(ms: number): Promise<never> {
    return new Promise((_, reject) => {
      setTimeout(() => reject(new NetworkAITimeoutError(ms)), ms);
    });
  }

  /**
   * Register an agent with the swarm
   */
  registerAgent(agentId: string, status: AgentStatus['status'] = 'available'): void {
    if (!agentId || typeof agentId !== 'string' || agentId.trim() === '') {
      throw new ValidationError('agentId must be a non-empty string');
    }
    const validStatuses = ['available', 'busy', 'waiting_auth', 'offline'] as const;
    if (!validStatuses.includes(status as any)) {
      throw new ValidationError(`status must be one of: ${validStatuses.join(', ')}`);
    }
    this.agentRegistry.set(agentId, {
      agentId,
      status,
      currentTask: null,
      lastHeartbeat: new Date().toISOString(),
    });
  }

  /**
   * Update agent status
   */
  updateAgentStatus(agentId: string, status: AgentStatus['status'], currentTask?: string): void {
    if (!agentId || typeof agentId !== 'string' || agentId.trim() === '') {
      throw new ValidationError('agentId must be a non-empty string');
    }
    const existing = this.agentRegistry.get(agentId);
    if (existing) {
      existing.status = status;
      existing.currentTask = currentTask ?? null;
      existing.lastHeartbeat = new Date().toISOString();
    }
  }
}

// ============================================================================
// EXPORTS & MODULE INITIALIZATION
// ============================================================================

// Default export for OpenClaw skill loader (backward compatible)
export default SwarmOrchestrator;

// Named exports for direct usage (re-exported from extracted modules)
export { SharedBlackboard, storedBlackboardKey } from './lib/shared-blackboard';
export { AuthGuardian } from './lib/auth-guardian';
export type { JustificationMode } from './lib/auth-guardian';
export type { ContextCheck, MaterialFinding, MaterialResult } from './lib/task-material';
export { cautionFor, withCaution } from './lib/caution';
export type { CautionSetting } from './lib/caution';
export { TaskDecomposer } from './lib/task-decomposer';
export { ExplainabilityTracer } from './lib/explainability';
export type { DecisionCard, DecisionFactor } from './lib/explainability';
export { OrchestratorEventBus } from './lib/event-bus';
export type { BusEvent, StateSnapshot, ReplayOptions, ReplayResult, EventSource, EventSeverity } from './lib/event-bus';
export { AgentConversationLog } from './lib/agent-conversation';
export type { AgentTurn, AgentStats, AgentConversation } from './lib/agent-conversation';
export { OTelBridge, SpanStatus } from './lib/otel-bridge';
export type { OTelSpan, OTelTracer, OTelSpanOptions } from './lib/otel-bridge';
export { MetricsRegistry, Counter, Gauge, Histogram, createOrchestratorMetrics } from './lib/metrics';
export type { Labels, HistogramBuckets } from './lib/metrics';
export { CostHeatmap } from './lib/cost-heatmap';
export type { HeatmapCell, HeatmapSnapshot, CostRate, ExecutionSample } from './lib/cost-heatmap';
export { TimelineScrubber } from './lib/timeline-scrubber';
export type { TimelineFrame, TimelineRange } from './lib/timeline-scrubber';
export { AnomalyDetector } from './lib/anomaly-detector';
export type { Anomaly, AnomalyMetric, BaselineSummary } from './lib/anomaly-detector';
export { CostGovernor, LookupCostModel } from './lib/cost-governor';
export type { DAGCostPrediction, NodeCostEstimate, CostModel, CostDAGNode, CostBudget } from './lib/cost-governor';
export { DryRunSimulator } from './lib/dry-run';
export type { DryRunReport, SimulatedNode, DryRunNode, DryRunBudget } from './lib/dry-run';
export { ConfigWatcher } from './lib/config-watcher';
export type { ReloadableConfig, TrustEntry, BudgetOverrides, ConfigTargets, ReloadEvent, ReloadError } from './lib/config-watcher';
export { OrchestratorLifecycleHooks } from './lib/lifecycle-hooks';
export type { LifecyclePhase, BeforeSpawnContext, AfterCompleteContext, OnFailureContext, LifecycleHandler, LifecycleHookEntry } from './lib/lifecycle-hooks';
export { AgentMemory, EpisodicMemory, ProceduralMemory, SharedLongTermMemory } from './lib/agent-memory';
export type { MemoryEntry, EpisodicEntry, ProceduralEntry, SharedEntry, RecallOptions } from './lib/agent-memory';
export { LearningLoop } from './lib/learning-loop';
export type { DAGPattern, PatternStep, DAGOutcome, PatternMatch } from './lib/learning-loop';
export { SpeculativeExecutor } from './lib/speculative-executor';
export type { SpeculativeCandidate, SpeculativeResult, SpeculativeOutcome, SpeculativeOptions, SpeculativeExecutorFn } from './lib/speculative-executor';
export { AgentDebate } from './lib/agent-debate';
export type { DebateTurn, DebateConfig, DebateOutcome, CritiqueResult, RevisionResult, ProposerFn, CriticFn } from './lib/agent-debate';
// Basis tier — SAP-inspired transport and landscape agents
export { TransportAgent } from './lib/transport-agent';
export type { TransportRequest, TransportStatusRecord, TransportStatus, TransportAgentOptions } from './lib/transport-agent';
export { LandscapeAgent } from './lib/landscape-agent';
export type { EnvironmentHealth, EnvironmentHealthStatus, LandscapeAgentOptions } from './lib/landscape-agent';
export { ApprovalInbox } from './lib/approval-inbox';
export type { ApprovalEntry, ApprovalInboxOptions, ApprovalStatus, InboxEvent, InboxEventType, InboxStats } from './lib/approval-inbox';
export { ClaudeHookBridge, DEFAULT_TOOL_RESOURCE_MAP } from './lib/claude-hooks';
export { isDestructiveCommand } from './lib/destructive-commands';
export type { DestructiveCommandOptions } from './lib/destructive-commands';
export type { ClaudeHookBridgeOptions, ClaudeHookInput, ClaudeHookEvent, HookPermissionDecision, PreToolUseHookOutput, BeforeToolHookOutput, UserPromptExpansionHookOutput, HookAuditEntry, RefusalAlert } from './lib/claude-hooks';
export type { RefusalLimits } from './lib/refusal-count';
export { SkillApprovals, defaultApprovedSkillsPath, listInstalledSkills } from './lib/installed-skills';
export type { CheckedSkill, InstalledSkill, SkillPlaces, SkillStatus } from './lib/installed-skills';
export { createElicitationApprovalCallback, StdioElicitationChannel } from './lib/mcp-elicitation';
export type { ElicitationCreateParams, ElicitationResult, ElicitationRequestSender, ElicitationRequestedSchema, ElicitationSchemaProperty, ElicitationApprovalOptions } from './lib/mcp-elicitation';
export { A2AServer } from './lib/a2a-server';
export type { A2AServerOptions, A2AServerTask, A2AServerTaskState, A2ATaskExecutor } from './lib/a2a-server';
export { ContextComposer, estimateTokens, createSemanticMemoryRanker } from './lib/context-composer';
export type { ContextSource, RankedContextItem, ComposedContext, ComposeOptions, ContextComposerOptions, ScoreWeights, SemanticRanker, SemanticSearchLike, ExclusionReason, ExcludedItem } from './lib/context-composer';
export { ContextMcpTools, CONTEXT_TOOL_DEFINITIONS } from './lib/mcp-tools-context';
export type { ContextMcpToolsOptions } from './lib/mcp-tools-context';
export { PersonMcpTools, PERSON_TOOL_DEFINITIONS } from './lib/mcp-tools-person';
export type { PersonMcpToolsOptions } from './lib/mcp-tools-person';
// ASI Strict Mode — opt-in controls for highly capable agents (ASI_STRICT_MODE=audit|enforce)
export * from './lib/asi';
// Perpetual Runtime — long-running agents under operator-signed, renewable leases (opt-in)
export * from './lib/perpetual';
// Adversarial assurance — veto chain at commit, separation of duties (opt-in)
export * from './lib/assurance';
// Runtime defence — blast-radius caps, quarantine, tool pinning, detection, SIEM, recovery (opt-in)
export * from './lib/defence';

// Governance for large groups of agents (Phase 6a)
export * from './lib/governance';
export { createAdapterTestSuite } from './lib/adapter-test-harness';
export type { AdapterTestSuiteConfig, AdapterTestResult, AssertFn, SectionFn } from './lib/adapter-test-harness';
export { SwarmTransportServer, SwarmTransportClient } from './lib/swarm-transport';
export { AgentChannel, AgentDirectory, AgentMessageError, generateAgentKeys, signAgentKeyCard, AGENT_MESSAGE_ENCRYPTION } from './lib/agent-channel';
export type { AgentKeys, AgentKeyCard, SignedAgentKeyCard, SignedAgentMessage, OpenedAgentMessage, AgentMessageBody, AgentMessageErrorCode, AgentChannelOptions, AgentChannelState, AgentDirectoryState } from './lib/agent-channel';
export type { TransportEnvelope, TransportMeta, TransportResponse, TransportServerConfig, TransportClientConfig, TransportHandler } from './lib/swarm-transport';
export { JobQueue, FileJobStore } from './lib/job-queue';
export type { JobRecord, JobCreateOptions, JobHandler, JobQueueConfig, JobQueueStats, JobStatus, JobPriority, IJobStore } from './lib/job-queue';
export { startPlayground, MockAgentRegistry } from './lib/playground';
export type { PlaygroundConfig, PlaygroundInstance } from './lib/playground';
export { parseGoal, goalFromObject, validateGoal, compileGoal } from './lib/goal-dsl';
export type { GoalDefinition, GoalTask, GoalConstraints, GoalOutput, GoalValidationError, GoalValidationResult, ExecutionLayer, CompiledGoal } from './lib/goal-dsl';
export { AgentVCR } from './lib/agent-vcr';
export type { VCRMode, VCRInteraction, VCRCassette, VCRConfig, VCRHandler, VCRMatchResult } from './lib/agent-vcr';
export { CoverageReporter } from './lib/coverage-reporter';
export type { FileCoverage, CoverageReport, CoverageThresholds, CoverageReporterConfig } from './lib/coverage-reporter';
export { ComparisonRunner } from './lib/comparison-runner';
export type { ComparisonHandler, ComparisonOutput, ComparisonConfig, ComparisonInput, RunResult, SideResult, ComparisonResult } from './lib/comparison-runner';
export { NoOpAuthValidator } from './lib/auth-validator';
export type { IAuthValidator, PermissionRequest, PermissionResult, AgentTrust } from './lib/auth-validator';

// Quality gate & validation exports
export { BlackboardValidator, QualityGateAgent, validateJsonSchema } from './lib/blackboard-validator';
export type { JsonSchema } from './lib/blackboard-validator';
export type {
  ValidationResult,
  ValidationIssue,
  ValidationConfig,
  QualityGateResult,
  GateDecision,
  AIReviewCallback,
  CustomValidationRule,
} from './lib/blackboard-validator';

// Adapter system re-exports for convenience
export { AdapterRegistry } from './adapters/adapter-registry';
export type { AdapterFactory } from './adapters/adapter-registry';
export { BaseAdapter } from './adapters/base-adapter';
export { OpenClawAdapter } from './adapters/openclaw-adapter';
export { LangChainAdapter } from './adapters/langchain-adapter';
export { AutoGenAdapter } from './adapters/autogen-adapter';
export { CrewAIAdapter } from './adapters/crewai-adapter';
export { MCPAdapter } from './adapters/mcp-adapter';
export { CustomAdapter } from './adapters/custom-adapter';
export { MCPToolConsumer, StdioClientTransport, HttpClientTransport } from './lib/mcp-tool-consumer';
export type { MCPConsumerOptions, RemoteToolInfo, MCPClientTransport, JsonRpcRequest, JsonRpcResponse, ToolCallResult } from './lib/mcp-tool-consumer';

// Type exports (re-exported from orchestrator-types)
export type {
  TaskPayload,
  HandoffMessage,
  PermissionGrant,
  SwarmState,
  AgentStatus,
  TaskRecord,
  BlackboardEntry,
  ActiveGrant,
  ParallelTask,
  ParallelExecutionResult,
  SynthesisStrategy,
  ResourceProfile,
  AgentTrustConfig,
  NamedBlackboardOptions,
} from './lib/orchestrator-types';

export type {
  IAgentAdapter,
  AgentPayload,
  AgentContext,
  AgentResult,
  AgentInfo,
  AdapterConfig,
  AdapterCapabilities,
} from './types/agent-adapter';

// Backward-compatible OpenClaw types
export type { OpenClawSkill, SkillContext, SkillResult } from './lib/orchestrator-types';

// Phase 3: Priority & Preemption types
export type { ConflictResolutionStrategy, AgentPriority, LockedBlackboardOptions, LockedBlackboardAsiOptions, BlackboardEntryMetadata, AssuranceCommitCheck, AssuranceReviewer, BlackboardLineage } from './lib/locked-blackboard';
// LockedBlackboard WAL / sweep public API
export { LockedBlackboard, AssuranceRequiredError, TaintedWriteError, detectNetworkFilesystem } from './lib/locked-blackboard';
export { packValue, unpackValue } from './lib/plain-data';
export type { PackedValue, ValueTypes } from './lib/plain-data';

// Phase 5 Part 2: Pluggable Backend API
export { FileBackend, MemoryBackend } from './lib/blackboard-backend';
export type { BlackboardBackend } from './lib/blackboard-backend';

// Phase 5 Part 3: Redis Backend
export { RedisBackend } from './lib/blackboard-backend-redis';
export type { RedisClient, RedisPipeline, RedisBackendOptions } from './lib/blackboard-backend-redis';

// Phase 5 Part 4: CRDT Backend
export { CrdtBackend } from './lib/blackboard-backend-crdt';
export type { CrdtBackendOptions, VectorClock, CrdtEntry } from './lib/blackboard-backend-crdt';
export { tickClock, mergeClock, happensBefore, isConcurrent, compareClock, mergeEntry } from './lib/crdt';

// Phase 5 Part 5: Configurable Consistency Levels
export { ConsistentBackend, isFlushable } from './lib/consistency';
export type { ConsistencyLevel, FlushableBackend } from './lib/consistency';

// Phase 5 Part 6: Federated Budget Tracking
export { FederatedBudget } from './lib/federated-budget';
export type { FederatedBudgetOptions, SpendResult, SpendLogEntry } from './lib/federated-budget';

// Phase 5 Part 7: MCP Networking
export {
  McpBlackboardBridge,
  McpBridgeClient,
  McpBridgeRouter,
  McpInProcessTransport,
  createServerIdentityBlackboard,
} from './lib/mcp-bridge';
export type {
  McpJsonRpcRequest,
  McpJsonRpcResponse,
  McpJsonRpcError,
  McpListToolsResult,
  McpCallToolResult,
  McpContentBlock,
  McpTransport,
  McpBlackboardBridgeOptions,
} from './lib/mcp-bridge';

// Logger
export { Logger, LogLevel } from './lib/logger';
export type { LogEntry, LogTransport, LoggerConfig } from './lib/logger';

// Typed errors
export {
  NetworkAIError,
  IdentityVerificationError,
  NamespaceViolationError,
  ValidationError,
  LockAcquisitionError,
  ConflictError,
  AdapterAlreadyRegisteredError,
  AdapterNotFoundError,
  AdapterNotInitializedError,
  ParallelLimitError,
  TimeoutError,
  mapErrorToSkillResult,
} from './lib/errors';

// ============================================================================
// Phase 4: Behavioral Control Plane
// ============================================================================

// FSM Journey Layer
export {
  JourneyFSM,
  ToolAuthorizationMatrix,
  ComplianceMiddleware,
  ComplianceViolationError,
  createDeliveryPipelineFSM,
  WORKFLOW_STATES,
} from './lib/fsm-journey';
export type {
  WorkflowStateDefinition,
  StateTransition,
  TransitionResult,
  ComplianceCheckResult,
  JourneyFSMOptions,
} from './lib/fsm-journey';

// Real-Time Compliance Monitor
export { ComplianceMonitor } from './lib/compliance-monitor';
export type {
  ComplianceViolation,
  ViolationType,
  AgentAction,
  AgentMonitorConfig,
  ComplianceMonitorOptions,
} from './lib/compliance-monitor';

// Claim Verifier (Tier 1 Agent Honesty / Lie Detector)
export { ClaimVerifier } from './lib/claim-verifier';
export type {
  ActionManifest,
  VerificationOutcome,
  VerificationResult,
  ClaimVerifierOptions,
} from './lib/claim-verifier';

// QA Orchestrator Agent
export { QAOrchestratorAgent } from './lib/qa-orchestrator';
export type {
  QAScenario,
  QAScenarioResult,
  QAFeedback,
  QASnapshot,
  QAOrchestratorOptions,
  Contradiction,
  QAHarnessResult,
  RegressionReport,
} from './lib/qa-orchestrator';

// Adapter Hook Middleware (Phase 7b)
export { AdapterHookManager, matchGlob, matchToolPattern } from './lib/adapter-hooks';
export type {
  HookPhase,
  HookContext,
  ExecutionHook,
  HookMatcher,
} from './lib/adapter-hooks';

// Skill Composer (Phase 7d)
export { SkillComposer } from './lib/skill-composer';
export type {
  ComposableStep,
  ComposedResult,
  LoopOptions,
  VerifyOptions,
} from './lib/skill-composer';

// Semantic Memory Search (Phase 7e)
export { SemanticMemory } from './lib/semantic-search';
export type {
  EmbeddingFn,
  SearchResult,
} from './lib/semantic-search';

// Phase Pipeline — Multi-phase workflows with approval gates (Phase 8a)
export { PhasePipeline } from './lib/phase-pipeline';
export type {
  PhaseDefinition,
  PhaseResult,
  PhaseStatus,
  PipelineResult,
  PipelineExecutionContext,
  ApprovalCallback,
  PhasePipelineOptions,
  CompactionOptions,
} from './lib/phase-pipeline';

// Confidence Filter — Multi-agent result scoring & filtering (Phase 8b)
export { ConfidenceFilter } from './lib/confidence-filter';
export type {
  Finding,
  FilterResult,
  AggregationStrategy,
  AggregatedResult,
  ConfidenceFilterOptions,
} from './lib/confidence-filter';

// Fan-Out / Fan-In — Parallel agent aggregation (Phase 8d)
export { FanOutFanIn } from './lib/fan-out';
export type {
  FanOutStep,
  TaggedResult,
  FanInStrategy,
  FanInResult,
  FanInReducer,
  FanOutOptions,
} from './lib/fan-out';

// Agent Runtime — Sandboxed execution environment (Phase 9a)
export {
  SandboxPolicy,
  ShellExecutor,
  FileAccessor,
  ApprovalGate,
  AgentRuntime,
  RuntimePolicyError,
  RuntimeApprovalError,
  RuntimeExecutionError,
} from './lib/agent-runtime';
export type {
  SandboxPolicyConfig,
  ShellResult,
  ShellOptions,
  FileResult,
  ApprovalRequest,
  ApprovalDecision,
  ApprovalCallback as RuntimeApprovalCallback,
  RuntimeAuditEntry,
  RuntimeEvents,
  AgentRuntimeOptions,
  StopResult,
} from './lib/agent-runtime';
export { approvalContent, formatApprovalContent, visibleLine } from './lib/approval-content';
export type { ApprovalContent } from './lib/approval-content';
export type { ApprovedScript } from './lib/approved-scripts';
export type { ExecutionReceipt } from './security';

// Console UI — Interactive terminal dashboard (Phase 9b)
export { ConsoleUI, ansi } from './lib/console-ui';
export type {
  ConsoleStatus,
  FeedEntry,
  CommandHandler,
  ConsoleUIOptions,
} from './lib/console-ui';

// Strategy Agent — AI Meta-Orchestrator (Phase 9c)
export {
  AgentPool,
  WorkloadPartitioner,
  StrategyAgent,
  adaptiveStrategy,
} from './lib/strategy-agent';
export type {
  AgentTemplate,
  ManagedAgent,
  WorkChunk,
  StrategyPlan,
  SystemSnapshot,
  PoolStatus,
  StrategyFunction,
  StrategyEvents,
  StrategyAgentOptions,
} from './lib/strategy-agent';

// Goal Decomposer — LLM-powered goal → task DAG → parallel execution (Phase 10)
export {
  GoalDecomposer,
  TeamRunner,
  runTeam,
  createLLMPlanner,
  validateDAG,
  topologicalLayers,
  parsePlanJSON,
} from './lib/goal-decomposer';
export type {
  TaskNode,
  TaskDAG,
  TeamAgent,
  PlannedTask,
  PlannerFunction,
  ExecutorFunction,
  RunTeamOptions,
  TeamResult,
  TeamRunnerEvents,
} from './lib/goal-decomposer';

// Context Throttler — Metadata-driven blackboard pruning (Phase 12)
export { ContextThrottler, filterState } from './lib/context-throttler';
export type {
  ScopeMetadata,
  BlackboardSnapshot,
  ThrottleResult,
  ContextThrottlerOptions,
} from './lib/context-throttler';

// Partition Planner — Logical work partitioning to prevent redundant research (Phase 12)
export {
  PartitionPlanner,
  createLexicalOverlapChecker,
  createLLMPartitionPlanner,
  parsePartitionJSON,
} from './lib/partition-planner';
export type {
  PartitionEntry,
  PartitionSchema,
  PartitionPlannerFunction,
  OverlapCheckFunction,
  PartitionPlannerOptions,
  PartitionResult,
} from './lib/partition-planner';

// Coverage Gate — Recursive refinement loop with score-gated completion (Phase 12)
export {
  CoverageGate,
  createKeywordEvaluator,
  createLLMEvaluator,
} from './lib/coverage-gate';
export type {
  CoverageResult,
  CoverageEvaluatorFunction,
  CoverageGateOptions,
  CoverageGateResult,
  RefinementRound,
} from './lib/coverage-gate';

// Route Classifier — Short-circuit routing for factual lookups (Phase 12)
export {
  RouteClassifier,
  createHeuristicClassifier,
  createLLMClassifier,
} from './lib/route-classifier';
export type {
  RouteCategory,
  ClassificationResult,
  ClassifierFunction,
  RouteResult,
  RouteClassifierOptions,
} from './lib/route-classifier';

// Live Agent Topology — Real-time agent graph + dashboard (Phase 11)
export { TopologyTracker } from './lib/topology';
export type {
  AgentNode,
  AgentNodeStatus,
  AgentRole,
  TopologyEdge,
  EdgeType,
  TopologyEvent,
  TopologyEventType,
  TopologySnapshot,
  TopologyTrackerEvents,
  TopologyTrackerOptions,
  PhaseMilestone,
  PhaseProgress,
  AttentionItem,
  AttentionPanel,
  TimelineSpan,
  AgentCluster,
  TopologyDelta,
} from './lib/topology';
export { DashboardServer } from './lib/dashboard-server';
export type { DashboardServerOptions } from './lib/dashboard-server';

// WorkTree — Hierarchical task decomposition tree with rollup
export { WorkTree } from './lib/work-tree';
export type {
  WorkNode,
  WorkNodeStatus,
  WorkTreeStats,
  WorkTreeSnapshot,
  WorkTreeEvents,
  WorkTreeOptions,
} from './lib/work-tree';

// WorkTreeUI — Terminal renderer for WorkTree hierarchies
export { WorkTreeUI } from './lib/work-tree-ui';
export type {
  WorkTreeUIOptions,
  RenderResult,
} from './lib/work-tree-ui';

// WorkTreeDashboard — Browser-based live WorkTree visualization
export { WorkTreeDashboard } from './lib/work-tree-dashboard';
export type { WorkTreeDashboardOptions, AgentLogEntry, DashboardAgentInfo, SystemDiagnostic, SystemHealth } from './lib/work-tree-dashboard';

// ControlPlane — Multi-workspace unified dashboard
export { ControlPlane } from './lib/control-plane';
export type { ControlPlaneOptions, WorkspaceConfig, WorkspaceSummary, CPAgentInfo } from './lib/control-plane';

// ============================================================================
// Phase 13 (v5.4.0): Multi-Environment Isolation
// ============================================================================

// Environment Manager — isolated data dirs, promotion chain, backup/restore
export { EnvironmentManager } from './lib/env-manager';
export type {
  EnvName,
  GateType,
  EnvConfig,
  PromotionResult,
  EnvFileDiff,
  EnvDiff,
  BackupResult,
  BackupEntry,
  RestoreResult,
  PromoteOptions,
} from './lib/env-manager';

// Source Protection — blocks agent access to source code files
export { SourceProtectionError } from './lib/agent-runtime';
export { resolveProgram } from './lib/program-path';
export type { ResolveProgramOptions } from './lib/program-path';

// QuadTree — Barnes-Hut spatial indexing (Tier 1 scalability)
export { QuadTree } from './lib/quadtree';
export type { QTPoint, QTBounds, QTMass } from './lib/quadtree';

// MCP Blackboard Tool Bindings
export {
  BlackboardMCPTools,
  registerBlackboardTools,
  BLACKBOARD_TOOL_DEFINITIONS,
} from './lib/mcp-blackboard-tools';
export type {
  MCPToolDefinition,
  MCPJsonSchema,
  BlackboardToolResult,
  IBlackboard,
} from './lib/mcp-blackboard-tools';

/**
 * Factory function for creating a configured SwarmOrchestrator instance.
 * 
 * For plug-and-play with other agent systems, pass adapters:
 * 
 *   const orchestrator = createSwarmOrchestrator({
 *     adapters: [{ adapter: new LangChainAdapter(), config: {} }],
 *   });
 */
/**
 * Factory function for creating a fully configured {@link SwarmOrchestrator}.
 *
 * Accepts optional configuration for adapters, trust levels, resource profiles,
 * quality gate settings, and runtime overrides.
 *
 * @param config - Optional configuration object. Pass `undefined` for all defaults.
 * @returns A ready-to-use SwarmOrchestrator instance.
 *
 * @example
 * ```typescript
 * import { createSwarmOrchestrator, LangChainAdapter } from 'network-ai';
 *
 * // Minimal
 * const orc = createSwarmOrchestrator();
 *
 * // With adapters and trust
 * const orc2 = createSwarmOrchestrator({
 *   adapters: [{ adapter: new LangChainAdapter() }],
 *   trustLevels: [{ agentId: 'analyst', trustLevel: 0.8 }],
 *   qualityThreshold: 0.7,
 * });
 * ```
 */
export function createSwarmOrchestrator(config?: Partial<typeof CONFIG> & {
  adapters?: Array<{ adapter: IAgentAdapter; config?: AdapterConfig }>;
  adapterRegistry?: AdapterRegistry;
  trustLevels?: AgentTrustConfig[];
  resourceProfiles?: Record<string, ResourceProfile>;
  validationConfig?: Partial<ValidationConfig>;
  qualityThreshold?: number;
  aiReviewCallback?: AIReviewCallback;
  justificationMode?: JustificationMode;
  /** See the option of the same name of {@link SwarmOrchestrator} */
  governor?: ActionGovernor;
  /** See the option of the same name of {@link SwarmOrchestrator} */
  family?: AgentFamily;
  requireOriginalRequest?: boolean;
  /** See the option of the same name of {@link SwarmOrchestrator} */
  contextCheck?: ContextCheck;
  /** See the option of the same name of {@link SwarmOrchestrator} */
  caution?: CautionSetting;
  /** See the option of the same name of {@link SwarmOrchestrator} */
  checkedTexts?: readonly string[];
}): SwarmOrchestrator {
  if (config !== undefined && (typeof config !== 'object' || config === null || Array.isArray(config))) {
    throw new ValidationError('config must be a plain object');
  }
  if (config) {
    const { adapters: adapterList, adapterRegistry, trustLevels, resourceProfiles, validationConfig, qualityThreshold, aiReviewCallback, justificationMode, governor, family, requireOriginalRequest, contextCheck, caution, checkedTexts, ...rest } = config;
    Object.assign(CONFIG, rest);

    const registry = adapterRegistry ?? new AdapterRegistry({ ...(governor ? { governor } : {}), ...(family ? { family } : {}) });
    const orchestrator = new SwarmOrchestrator(undefined, registry, {
      trustLevels,
      resourceProfiles,
      validationConfig,
      qualityThreshold,
      aiReviewCallback,
      justificationMode,
      governor,
      requireOriginalRequest,
      contextCheck,
      caution,
      checkedTexts,
    });

    // Initialize adapters if provided
    if (adapterList) {
      Promise.all(
        adapterList.map(({ adapter, config: adapterConfig }) =>
          orchestrator.addAdapter(adapter, adapterConfig ?? {})
        )
      ).catch(err => log.error('Adapter init error', { error: err instanceof Error ? err.message : String(err) }));
    }

    return orchestrator;
  }
  return new SwarmOrchestrator();
}

// ============================================================================
// Phase 6: Full AI Control — config accessors
// ============================================================================

/**
 * Read the current value of a CONFIG key, or the entire CONFIG snapshot.
 *
 * @example
 * ```typescript
 * const cfg = getConfig(); // { maxParallelAgents: Infinity, ... }
 * const timeout = getConfig('defaultTimeout'); // 30000
 * ```
 */
export function getConfig(): Readonly<typeof CONFIG>;
export function getConfig(key: string): unknown;
export function getConfig(key?: string): unknown {
  if (key !== undefined) return (CONFIG as Record<string, unknown>)[key];
  return { ...CONFIG };
}

/**
 * Update a CONFIG key at runtime.  Changes take effect immediately for all
 * subsequent orchestrator operations.
 *
 * @example
 * ```typescript
 * setConfig('maxParallelAgents', 10);
 * setConfig('enableTracing', false);
 * ```
 */
export function setConfig(key: string, value: unknown): void {
  (CONFIG as Record<string, unknown>)[key] = value;
}

// Phase 6: SSE transport + extended/control tools
export {
  McpSseServer,
  McpSseTransport,
  McpCombinedBridge,
  McpBlackboardBridgeAdapter,
} from './lib/mcp-transport-sse';
export type { McpToolProvider, McpSseServerOptions } from './lib/mcp-transport-sse';

// Fixed agent identities for MCP connections
export { InfluenceFileInUseError, InfluenceRefusedError, McpInfluence, startInfluenceServer } from './lib/mcp-influence';
export type { InfluenceBridge, InfluenceEvent, InfluenceServerOptions, InfluenceStatus, McpInfluenceOptions } from './lib/mcp-influence';
export { McpIdentityRegistry, bindMcpIdentity, loadMcpAgents, mcpAgentIdentity } from './lib/mcp-identity';
export type { McpAgentCredential, McpAgentIdentity, McpCaller } from './lib/mcp-identity';

// MCP Streamable HTTP Transport — 2025 MCP spec (tools + resources + prompts)
export {
  McpStreamableServer,
  BlackboardResourceProvider,
  OrchestrationPromptProvider,
} from './lib/mcp-transport-http';
export type {
  McpStreamableServerOptions,
  McpResourceProvider,
  McpPromptProvider,
  McpResource,
  McpResourceContent,
  McpPrompt,
  McpPromptArgument,
  McpPromptMessage,
  McpPromptResult,
} from './lib/mcp-transport-http';

export { ExtendedMcpTools } from './lib/mcp-tools-extended';
export type { IBudget, ITokenManager, ExtendedMcpToolsOptions } from './lib/mcp-tools-extended';

export { ControlMcpTools } from './lib/mcp-tools-control';
export type { IConfig, IAgentStatus, ControlMcpToolsOptions } from './lib/mcp-tools-control';

// Streaming adapters
export { StreamingBaseAdapter, collectStream } from './adapters/streaming-base-adapter';
export { LangChainStreamingAdapter } from './adapters/langchain-streaming-adapter';
export { CustomStreamingAdapter } from './adapters/custom-streaming-adapter';
export type { StreamingAgentHandler } from './adapters/custom-streaming-adapter';

// A2A (Agent-to-Agent) protocol adapter
export { A2AAdapter } from './adapters/a2a-adapter';
export type {
  A2AAgentCard,
  A2ATask,
  A2ATaskResponse,
  A2ATaskState,
  A2AArtifact,
  A2AAdapterConfig,
} from './adapters/a2a-adapter';

// Codex adapter (OpenAI Codex CLI / chat / completion)
export { CodexAdapter } from './adapters/codex-adapter';
export type {
  CodexMode,
  CodexAgentConfig,
  CodexChatClient,
  CodexCompletionClient,
  CodexCLIExecutor,
} from './adapters/codex-adapter';

// MiniMax adapter (MiniMax LLM API)
export { MiniMaxAdapter } from './adapters/minimax-adapter';
export type { MiniMaxAgentConfig, MiniMaxChatClient } from './adapters/minimax-adapter';

// Legacy Software Shield (opt-in): typed extraction, fixed command and SQL templates, credential mediator
export * from './lib/legacy-shield';
export * from './lib/ai-detector';
export * from './lib/host-guard';
export { LegacyShieldAdapter } from './adapters/legacy-shield-adapter';
export type { LegacyShieldRunner } from './adapters/legacy-shield-adapter';

// NemoClaw adapter (NVIDIA NemoClaw — sandboxed agent execution via OpenShell)
export { NemoClawAdapter } from './adapters/nemoclaw-adapter';
export type {
  NemoClawAgentConfig,
  OpenShellExecutor,
  CreateSandboxOptions,
  PolicyRule,
  SandboxFilesystem,
  SandboxState,
  SandboxStatus,
  NetworkPolicy,
  PolicyEndpoint,
} from './adapters/nemoclaw-adapter';

// Copilot adapter (GitHub Copilot — code generation, review, analysis)
export { CopilotAdapter } from './adapters/copilot-adapter';
export type { CopilotTaskType, CopilotOptions, CopilotConnection } from './adapters/copilot-adapter';

// LangGraph adapter
export { LangGraphAdapter } from './adapters/langgraph-adapter';
export type { LangGraphRunnable, LangGraphStreamable, LangGraphAgentConfig } from './adapters/langgraph-adapter';

// Anthropic Computer Use adapter
export { AnthropicComputerUseAdapter } from './adapters/anthropic-computer-use-adapter';
export type { ComputerAction, ComputerToolCall, ComputerToolResult, ComputerActionHandler, AnthropicMessagesClient, ComputerUseAgentConfig } from './adapters/anthropic-computer-use-adapter';

// Anthropic Messages adapter — governed refusal → fallback → billing lifecycle (v5.13.0)
export { AnthropicMessagesAdapter, createAnthropicCaller, normalizeAnthropicResponse } from './adapters/anthropic-messages-adapter';
export type { AnthropicMessagesApiClient, AnthropicRawResponse, AnthropicMessagesAgentConfig } from './adapters/anthropic-messages-adapter';

// OpenAI Agents SDK adapter
export { OpenAIAgentsAdapter } from './adapters/openai-agents-adapter';
export type { OAIAgentTool, OAIAgentRunResult, OAIAgentRunner, OAIAgentsConfig } from './adapters/openai-agents-adapter';

// Vertex AI adapter
export { VertexAIAdapter } from './adapters/vertex-ai-adapter';
export type { VertexFunctionDeclaration, VertexContentPart, VertexGenerateResponse, VertexGenerativeClient, VertexFunctionExecutor, VertexAIAgentConfig } from './adapters/vertex-ai-adapter';

// Pydantic AI adapter
export { PydanticAIAdapter } from './adapters/pydantic-ai-adapter';
export type { PydanticAIRunResult, PydanticAIRunner, PydanticAIHttpConfig, PydanticAIAgentConfig } from './adapters/pydantic-ai-adapter';

// Browser Agent adapter
export { BrowserAgentAdapter } from './adapters/browser-agent-adapter';
export type { BrowserMode, BrowserStep, BrowserActionResult, BrowserDriver, BrowserAgentConfig } from './adapters/browser-agent-adapter';

// Orchestrator adapter (hierarchical multi-orchestrator coordination)
export { OrchestratorAdapter } from './adapters/orchestrator-adapter';
export type { ChildOrchestratorConfig, OrchestratorLike, ChildOrchestratorState } from './adapters/orchestrator-adapter';

// Streaming types
export type { StreamingChunk, IStreamingAdapter, StreamCollector } from './types/streaming-adapter';

// Circuit Breaker (v5.6.1)
export { CircuitBreaker, CircuitOpenError } from './lib/circuit-breaker';
export type { CircuitBreakerConfig, CircuitState } from './lib/circuit-breaker';

// Telemetry Provider — BYOT (v5.7.0)
export { NullTelemetryProvider, CapturingTelemetryProvider, createOtelHooks } from './lib/telemetry-provider';
export type { ITelemetryProvider, SpanAttributes, CapturedSpan } from './lib/telemetry-provider';

// Model-interaction lifecycle governance — refusal → fallback → billing (v5.13.0)
export { GovernedModelGateway, isRefusal } from './lib/model-gateway';
export type {
  EffortLevel,
  RefusalCategory,
  ModelMessage,
  ModelContentBlock,
  ModelUsage,
  RefusalDetails,
  ModelRequest,
  ModelResponse,
  ModelCaller,
  BudgetSink,
  AuditSink,
  ThinkingSink,
  EffortSink,
  RefusalTelemetrySink,
  CognitiveSink,
  GatewayAsiOptions,
  GovernedModelGatewayConfig,
  GatewayAttempt,
  GovernedSendRequest,
  GovernedModelResult,
} from './lib/model-gateway';
export { ModelBudget, costOfUsage } from './lib/model-budget';
export type { ModelPricing, UsageLike, TokenBudgetLike, ModelBudgetOptions, UsageIteration } from './lib/model-budget';
export { RefusalTelemetry, REFUSAL_EVENT, FALLBACK_SERVED_EVENT } from './lib/telemetry-provider';
export type { RefusalEventInfo, FallbackServedInfo, RefusalSnapshot } from './lib/telemetry-provider';

// Orchestration resilience — per-sub-agent fallback + effort governance (v5.13.0)
export { RetryBudget } from './lib/retry-budget';
export type { RetryBudgetOptions } from './lib/retry-budget';
export { EffortPolicy } from './lib/effort-policy';
export type { EffortPolicyOptions, EffortDecision } from './lib/effort-policy';

// Thinking-block lifecycle + OWASP Agentic Top 10 coverage (v5.13.0)
export { ThinkingBlockManager } from './lib/thinking-blocks';
export type { ReasoningExtractionCheck } from './lib/thinking-blocks';
export { OWASP_AGENTIC_TOP10_2026, verifyOwaspCoverage, formatOwaspReport } from './lib/owasp-compliance';
export type { OwaspControl, OwaspCoverageReport, CoverageStatus, OwaspEvidence } from './lib/owasp-compliance';