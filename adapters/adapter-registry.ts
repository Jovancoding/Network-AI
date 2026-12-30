/**
 * Adapter Registry -- Routes agent requests to the correct adapter
 * 
 * The registry is the single entry point the SwarmOrchestrator uses.
 * It manages multiple adapters, routes requests based on agent ID patterns,
 * and provides unified agent discovery across all registered adapters.
 * 
 * @module AdapterRegistry
 * @version 1.0.0
 */

import type {
  IAgentAdapter,
  AdapterConfig,
  AdapterRoute,
  RegistryConfig,
  AgentPayload,
  AgentContext,
  AgentResult,
  AgentInfo,
  AdapterEvent,
  AdapterEventHandler,
  AdapterEventType,
} from '../types/agent-adapter';
import { noticedResult, passCaution, startsTask } from '../lib/caution';
import { AdapterAlreadyRegisteredError, AdapterNotFoundError, ValidationError } from '../lib/errors';
import { CircuitBreaker, CircuitOpenError } from '../lib/circuit-breaker';
import type { CircuitBreakerConfig, CircuitState } from '../lib/circuit-breaker';
import type { AgentFamily } from '../lib/defence/agent-family';
import { governorVerdict, type ActionGovernor } from '../lib/defence/blast-radius';

/**
 * Factory function that creates an adapter instance on demand.
 * Used with registerDeferred() for lazy initialization.
 */
export type AdapterFactory = () => IAgentAdapter;

/**
 * Configurable retry behaviour for adapter execution.
 *
 * The policy uses exponential backoff with optional jitter.
 * Only errors marked `recoverable` in the {@link AgentResult} trigger a retry.
 */
export interface RetryPolicy {
  /** Maximum number of retry attempts (0 = no retries, default). */
  maxRetries: number;
  /** Base delay in ms before the first retry (doubled each attempt). */
  baseDelayMs: number;
  /** Maximum delay cap in ms. */
  maxDelayMs: number;
  /** Optional fallback adapter name to try when all retries are exhausted. */
  fallbackAdapter?: string;
}

const DEFAULT_RETRY_POLICY: RetryPolicy = {
  maxRetries: 0,
  baseDelayMs: 200,
  maxDelayMs: 5000,
};

/** How long an agent stays on the list of running agents after its call timed out */
const LEFT_BEHIND_MS = 60 * 60_000;

/**
 * Central registry that manages multiple agent framework adapters and
 * routes execution requests to the correct one.
 *
 * Supports pattern-based routing, automatic prefix detection, default
 * adapter fallback, agent caching, unified discovery, and lifecycle events.
 *
 * @example
 * ```typescript
 * import { AdapterRegistry, LangChainAdapter, CustomAdapter } from 'network-ai';
 *
 * const registry = new AdapterRegistry();
 * await registry.addAdapter(new LangChainAdapter());
 * await registry.addAdapter(new CustomAdapter());
 *
 * // Route by prefix: "lc:research" -> LangChainAdapter
 * registry.addRoute({ pattern: 'lc:*', adapterName: 'langchain' });
 *
 * const result = await registry.executeAgent('lc:research', payload, context);
 * ```
 */
export class AdapterRegistry {
  private adapters: Map<string, IAgentAdapter> = new Map();
  private routes: AdapterRoute[] = [];
  private defaultAdapterName: string | null = null;
  private eventHandlers: Map<AdapterEventType, AdapterEventHandler[]> = new Map();
  private agentCache: Map<string, string> = new Map(); // agentId -> adapterName
  private deferredFactories: Map<string, { factory: AdapterFactory; config: AdapterConfig }> = new Map();
  /** Opt-in retry policy for adapter execution. */
  private retryPolicy: RetryPolicy;
  /** Per-adapter circuit breakers. */
  private circuitBreakers: Map<string, CircuitBreaker> = new Map();
  /** Circuit breaker configuration applied to all new breakers. */
  private circuitBreakerConfig: CircuitBreakerConfig;
  /** Ordered list of fallback adapter names tried when the primary circuit opens. */
  private fallbackChain: string[];
  /** Blast-radius governor asked before every execution (roadmap 13.1). */
  private readonly governor: ActionGovernor | undefined;
  /** Is told which agent starts which. An agent that is stopped between two attempts is noticed through `haltedReason` of the governor. */
  private readonly family: AgentFamily | undefined;

  constructor(config?: RegistryConfig & { retryPolicy?: Partial<RetryPolicy>; circuitBreaker?: CircuitBreakerConfig; fallbackChain?: string[]; governor?: ActionGovernor; family?: AgentFamily }) {
    if (config) {
      this.defaultAdapterName = config.defaultAdapter ?? null;
      this.routes = config.routes ?? [];
    }
    this.retryPolicy = { ...DEFAULT_RETRY_POLICY, ...config?.retryPolicy };
    this.circuitBreakerConfig = config?.circuitBreaker ?? {};
    this.fallbackChain = config?.fallbackChain ?? [];
    this.governor = config?.governor;
    this.family = config?.family;
  }

  /**
   * Update the retry policy at runtime.
   */
  setRetryPolicy(policy: Partial<RetryPolicy>): void {
    this.retryPolicy = { ...this.retryPolicy, ...policy };
  }

  /**
   * Update the circuit breaker configuration at runtime.
   * Only affects breakers created after this call.
   */
  setCircuitBreakerConfig(config: CircuitBreakerConfig): void {
    this.circuitBreakerConfig = { ...this.circuitBreakerConfig, ...config };
  }

  /**
   * Return the current state of the circuit breaker for a given adapter.
   * Returns `'CLOSED'` if no breaker has been created yet (no traffic).
   */
  getCircuitState(adapterName: string): CircuitState {
    return this.circuitBreakers.get(adapterName)?.getState() ?? 'CLOSED';
  }

  /**
   * Force-reset the circuit breaker for a given adapter to CLOSED.
   * Useful for manual recovery or tests.
   */
  resetCircuit(adapterName: string): void {
    this.circuitBreakers.get(adapterName)?.reset();
  }

  /** Get or lazily create the circuit breaker for `adapterName`. @internal */
  private getBreaker(adapterName: string): CircuitBreaker {
    if (!this.circuitBreakers.has(adapterName)) {
      this.circuitBreakers.set(adapterName, new CircuitBreaker(adapterName, {
        ...this.circuitBreakerConfig,
        onStateChange: (from, to, name) => {
          const eventType: AdapterEventType =
            to === 'OPEN'      ? 'circuit:open'      :
            to === 'HALF_OPEN' ? 'circuit:half-open' :
            'circuit:close';
          this.emit(eventType, name, { from, to });
          // Forward to user callback if supplied
          this.circuitBreakerConfig.onStateChange?.(from, to, name);
        },
      }));
    }
    return this.circuitBreakers.get(adapterName)!;
  }

  // =========================================================================
  // ADAPTER MANAGEMENT
  // =========================================================================

  /**
   * Register an adapter with the registry.
   * Call this for each agent framework you want to support.
   */
  registerAdapter(adapter: IAgentAdapter): void {
    if (!adapter || typeof adapter !== 'object') {
      throw new ValidationError('adapter is required and must be an object');
    }
    if (typeof adapter.name !== 'string' || adapter.name.trim() === '') {
      throw new ValidationError('adapter.name must be a non-empty string');
    }
    if (this.adapters.has(adapter.name)) {
      throw new AdapterAlreadyRegisteredError(adapter.name);
    }
    this.adapters.set(adapter.name, adapter);
    this.emit('adapter:registered', adapter.name);
  }

  /**
   * Initialize a registered adapter with its configuration
   */
  async initializeAdapter(adapterName: string, config: AdapterConfig = {}): Promise<void> {
    if (!adapterName || typeof adapterName !== 'string') {
      throw new ValidationError('adapterName must be a non-empty string');
    }
    const adapter = this.adapters.get(adapterName);
    if (!adapter) {
      throw new AdapterNotFoundError(adapterName);
    }
    await adapter.initialize(config);
    this.emit('adapter:initialized', adapterName);
  }

  /**
   * Register + initialize in one call (convenience)
   */
  async addAdapter(adapter: IAgentAdapter, config: AdapterConfig = {}): Promise<void> {
    this.registerAdapter(adapter);
    await this.initializeAdapter(adapter.name, config);
  }

  /**
   * Remove an adapter and shut it down
   */
  async removeAdapter(adapterName: string): Promise<void> {
    const adapter = this.adapters.get(adapterName);
    if (adapter) {
      await adapter.shutdown();
      this.adapters.delete(adapterName);
      // Clear agent cache entries for this adapter
      for (const [agentId, name] of this.agentCache.entries()) {
        if (name === adapterName) this.agentCache.delete(agentId);
      }
      this.emit('adapter:shutdown', adapterName);
    }
  }

  /**
   * Register an adapter factory for deferred (lazy) initialization.
   * The adapter instance is created and initialized only when first needed.
   * @param name Unique adapter name
   * @param factory Function that creates the adapter instance
   * @param config Configuration to pass during initialization
   */
  registerDeferred(name: string, factory: AdapterFactory, config: AdapterConfig = {}): void {
    if (this.adapters.has(name)) {
      throw new AdapterAlreadyRegisteredError(name);
    }
    this.deferredFactories.set(name, { factory, config });
    this.emit('adapter:deferred', name);
  }

  /**
   * Materialize a deferred adapter: create instance, initialize, and move to active map.
   * @returns The initialized adapter, or null if no deferred factory exists
   */
  private async materializeDeferred(name: string): Promise<IAgentAdapter | null> {
    const deferred = this.deferredFactories.get(name);
    if (!deferred) return null;

    const adapter = deferred.factory();
    await adapter.initialize(deferred.config);
    this.adapters.set(name, adapter);
    this.deferredFactories.delete(name);
    this.emit('adapter:registered', name);
    this.emit('adapter:initialized', name);
    return adapter;
  }

  /**
   * Check whether a deferred factory is registered for the given name.
   */
  hasDeferred(name: string): boolean {
    return this.deferredFactories.has(name);
  }

  /**
   * Get a registered adapter by name
   */
  getAdapter(adapterName: string): IAgentAdapter | undefined {
    return this.adapters.get(adapterName);
  }

  /**
   * List all registered adapters (active and deferred)
   */
  listAdapters(): Array<{ name: string; version: string; ready: boolean; deferred?: boolean }> {
    const active = Array.from(this.adapters.values()).map(a => ({
      name: a.name,
      version: a.version,
      ready: a.isReady(),
    }));
    const deferred = Array.from(this.deferredFactories.keys()).map(name => ({
      name,
      version: 'deferred',
      ready: false,
      deferred: true,
    }));
    return [...active, ...deferred];
  }

  /**
   * Set the default adapter for unrouted requests
   */
  setDefaultAdapter(adapterName: string): void {
    if (!this.adapters.has(adapterName)) {
      throw new AdapterNotFoundError(adapterName);
    }
    this.defaultAdapterName = adapterName;
  }

  // =========================================================================
  // ROUTING
  // =========================================================================

  /**
   * Add a routing rule: agent IDs matching the pattern go to the specified adapter.
   * 
   * Patterns:
   *   "lc:*"        -> all agents prefixed with "lc:" go to the LangChain adapter
   *   "autogen:*"   -> AutoGen agents
   *   "crew:*"      -> CrewAI agents
   *   "*"           -> catch-all
   *   "data_analyst" -> exact match
   */
  addRoute(route: AdapterRoute): void {
    this.routes.push(route);
    // Sort by priority (highest first)
    this.routes.sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0));
  }

  /**
   * Resolve which adapter should handle a given agent ID
   */
  resolveAdapter(agentId: string): IAgentAdapter | null {
    // 1. Check cache
    const cached = this.agentCache.get(agentId);
    if (cached) {
      const adapter = this.adapters.get(cached);
      if (adapter?.isReady()) return adapter;
      this.agentCache.delete(agentId); // Stale cache
    }

    // 2. Check routing rules
    for (const route of this.routes) {
      if (this.matchPattern(agentId, route.pattern)) {
        const adapter = this.adapters.get(route.adapterName);
        if (adapter?.isReady()) {
          this.agentCache.set(agentId, route.adapterName);
          return adapter;
        }
      }
    }

    // 3. Check if agent ID has a prefix indicating the adapter (convention: "adapter:agentId")
    const colonIndex = agentId.indexOf(':');
    if (colonIndex > 0) {
      const prefix = agentId.substring(0, colonIndex);
      const adapter = this.adapters.get(prefix);
      if (adapter?.isReady()) {
        this.agentCache.set(agentId, prefix);
        return adapter;
      }
    }

    // 4. Fall back to default adapter
    if (this.defaultAdapterName) {
      const adapter = this.adapters.get(this.defaultAdapterName);
      if (adapter?.isReady()) return adapter;
    }

    // 5. If only one adapter is registered, use it
    if (this.adapters.size === 1) {
      const adapter = Array.from(this.adapters.values())[0];
      if (adapter.isReady()) return adapter;
    }

    return null;
  }

  /**
   * Async version of resolveAdapter that materializes deferred adapters on demand.
   * Prefer this over resolveAdapter() when deferred factories may be registered.
   */
  async resolveAdapterAsync(agentId: string): Promise<IAgentAdapter | null> {
    // Try synchronous resolution first
    const resolved = this.resolveAdapter(agentId);
    if (resolved) return resolved;

    // Check deferred factories via routing rules
    for (const route of this.routes) {
      if (this.matchPattern(agentId, route.pattern) && this.deferredFactories.has(route.adapterName)) {
        const adapter = await this.materializeDeferred(route.adapterName);
        if (adapter?.isReady()) {
          this.agentCache.set(agentId, route.adapterName);
          return adapter;
        }
      }
    }

    // Check deferred via prefix convention
    const colonIndex = agentId.indexOf(':');
    if (colonIndex > 0) {
      const prefix = agentId.substring(0, colonIndex);
      if (this.deferredFactories.has(prefix)) {
        const adapter = await this.materializeDeferred(prefix);
        if (adapter?.isReady()) {
          this.agentCache.set(agentId, prefix);
          return adapter;
        }
      }
    }

    // Check deferred default adapter
    if (this.defaultAdapterName && this.deferredFactories.has(this.defaultAdapterName)) {
      const adapter = await this.materializeDeferred(this.defaultAdapterName);
      if (adapter?.isReady()) return adapter;
    }

    return null;
  }

  private matchPattern(agentId: string, pattern: string): boolean {
    if (pattern === '*') return true;
    if (pattern === agentId) return true;

    // Simple glob: "prefix:*" or "prefix*"
    if (pattern.endsWith('*')) {
      const prefix = pattern.slice(0, -1);
      return agentId.startsWith(prefix);
    }

    // Regex pattern (wrapped in /.../)
    // Safety: reject patterns with catastrophic-backtracking constructs before
    // building the RegExp, so attacker-controlled input cannot trigger ReDoS.
    if (pattern.startsWith('/') && pattern.endsWith('/')) {
      try {
        const inner = pattern.slice(1, -1);
        // Block nested quantifiers and excessively complex patterns
        if (/(\(.*[+*]\))[+*?]|(\[[^\]]*\])[+*]{2}|([+*]){2,}/.test(inner)) return false;
        if (inner.length > 200) return false;
        return new RegExp(inner).test(agentId);
      } catch {
        return false;
      }
    }

    return false;
  }

  // =========================================================================
  // EXECUTION -- The main interface the orchestrator uses
  // =========================================================================

  /**
   * Execute an agent task, automatically routing to the correct adapter.
   * This is the primary method the SwarmOrchestrator calls.
   */
  async executeAgent(
    agentId: string,
    payload: AgentPayload,
    context: AgentContext
  ): Promise<AgentResult> {
    const starts = startsTask(agentId);
    const result = await passCaution(context?.agentId, agentId, () => this.route(agentId, payload, context));
    // An agent that calls another one reads its result.
    if (!starts) noticedResult(result, agentId, context?.agentId);
    return result;
  }

  private async route(
    agentId: string,
    payload: AgentPayload,
    context: AgentContext
  ): Promise<AgentResult> {
    if (this.governor) {
      // The calling agent is the one being governed; the target agent is the resource it touches.
      const verdict = governorVerdict(this.governor, { agentId: context?.agentId || agentId, kind: 'agent', resource: agentId });
      if (!verdict.allowed) {
        return { success: false, error: { code: 'ACTION_REFUSED', message: `Refused by the blast-radius governor: ${verdict.reason ?? 'refused'}`, recoverable: false } };
      }
    }
    // Try sync resolution first, then async (materializes deferred adapters)
    const adapter = this.resolveAdapter(agentId) ?? await this.resolveAdapterAsync(agentId);
    if (!adapter) {
      return {
        success: false,
        error: {
          code: 'NO_ADAPTER',
          message: `No adapter found for agent "${agentId}". Register an adapter or add a routing rule.`,
          recoverable: false,
          suggestedAction: 'Register an adapter using registry.addAdapter() and optionally add routes with registry.addRoute()',
        },
      };
    }

    let ended: (() => void) | undefined;
    if (this.family) {
      try {
        const inner = agentId.slice(agentId.indexOf(':') + 1);
        const caller = context?.agentId;
        ended = this.family.started({ agentId, ...(caller && caller !== agentId ? { startedBy: caller } : {}), ...(inner !== agentId && inner !== '' ? { alsoKnownAs: [inner] } : {}) });
      } catch (err) {
        // An agent that is not on the list could not be stopped with the others.
        return { success: false, error: { code: 'ACTION_REFUSED', message: `Not started, because it cannot be put on the list of running agents: ${err instanceof Error ? err.message : String(err)}`, recoverable: false } };
      }
    }
    let result: AgentResult | undefined;
    try {
      // It can have been stopped while an adapter was loaded, or in the moment it was put on the list.
      result = this.stopped(agentId, context) ?? await this.executeWithFallback(adapter, agentId, payload, context);
      return result;
    } finally {
      // After a timeout the agent may still work, so it stays on the list for a while.
      if (ended && /TIMEOUT/.test(result?.error?.code ?? '')) setTimeout(ended, LEFT_BEHIND_MS).unref();
      else ended?.();
    }
  }

  /** The refusal when the caller, or the agent that is about to work, was stopped meanwhile. Counts nothing. */
  private stopped(agentId: string, context: AgentContext): AgentResult | null {
    const names = [context?.agentId, ...(this.family ? [agentId, agentId.slice(agentId.indexOf(':') + 1)] : [])];
    for (const name of names) {
      const reason = name ? this.governor?.haltedReason?.(name) ?? null : null;
      if (reason !== null) return { success: false, error: { code: 'ACTION_REFUSED', message: `Refused by the blast-radius governor: ${reason}`, recoverable: false } };
    }
    return null;
  }

  private async executeWithFallback(adapter: IAgentAdapter, agentId: string, payload: AgentPayload, context: AgentContext): Promise<AgentResult> {
    const result = await this.executeWithRetry(adapter, agentId, payload, context);

    // If all retries exhausted and a fallback adapter is configured, try it
    if (!result.success && result.error?.recoverable && this.retryPolicy.fallbackAdapter) {
      const fallback = this.adapters.get(this.retryPolicy.fallbackAdapter);
      if (fallback && fallback !== adapter) {
        const stopped = this.stopped(agentId, context);
        if (stopped) return stopped;
        this.emit('agent:execution:fallback', this.retryPolicy.fallbackAdapter, { agentId, originalAdapter: adapter.name });
        return this.executeOnce(fallback, agentId, payload, context);
      }
    }

    return result;
  }

  /**
   * Execute with exponential-backoff retries for recoverable errors.
   */
  private async executeWithRetry(
    adapter: IAgentAdapter,
    agentId: string,
    payload: AgentPayload,
    context: AgentContext
  ): Promise<AgentResult> {
    let lastResult = await this.executeOnce(adapter, agentId, payload, context);

    let attempt = 0;
    while (
      attempt < this.retryPolicy.maxRetries &&
      !lastResult.success &&
      lastResult.error?.recoverable
    ) {
      attempt++;
      const delay = Math.min(
        this.retryPolicy.baseDelayMs * Math.pow(2, attempt - 1),
        this.retryPolicy.maxDelayMs
      );
      await new Promise(r => setTimeout(r, delay));
      const stopped = this.stopped(agentId, context);
      if (stopped) return stopped;
      this.emit('agent:execution:retry', adapter.name, { agentId, attempt, delayMs: delay });
      lastResult = await this.executeOnce(adapter, agentId, payload, context);
    }

    if (lastResult.metadata) {
      lastResult.metadata.retryAttempts = attempt;
    }
    return lastResult;
  }

  /**
   * Single adapter execution attempt with event emission.
   */
  private executeOnce(
    adapter: IAgentAdapter,
    agentId: string,
    payload: AgentPayload,
    context: AgentContext
  ): Promise<AgentResult> {
    // One task for each attempt: what a failed one left behind stays under caution
    return passCaution(context?.agentId, agentId, () => this.attempt(adapter, agentId, payload, context));
  }

  private async attempt(
    adapter: IAgentAdapter,
    agentId: string,
    payload: AgentPayload,
    context: AgentContext
  ): Promise<AgentResult> {

    this.emit('agent:execution:start', adapter.name, { agentId, payload });
    const startTime = Date.now();
    const breaker = this.getBreaker(adapter.name);

    try {
      const result = await breaker.execute(async () => {
        // Strip adapter prefix from agentId if present (e.g., "lc:research" -> "research")
        const colonIndex = agentId.indexOf(':');
        const resolvedAgentId = colonIndex > 0 && this.adapters.has(agentId.substring(0, colonIndex))
          ? agentId.substring(colonIndex + 1)
          : agentId;

        return adapter.executeAgent(resolvedAgentId, payload, context);
      });

      // Enrich result with routing metadata
      result.metadata = {
        ...result.metadata,
        adapter: adapter.name,
        executionTimeMs: Date.now() - startTime,
      };

      this.emit('agent:execution:complete', adapter.name, { agentId, result });
      return result;
    } catch (error) {
      if (error instanceof CircuitOpenError) {
        // Circuit is OPEN — attempt fallback chain before giving up
        for (const fallbackName of this.fallbackChain) {
          if (fallbackName === adapter.name) continue;
          const fallback = this.adapters.get(fallbackName);
          if (fallback?.isReady()) {
            this.emit('agent:execution:fallback', fallbackName, { agentId, originalAdapter: adapter.name, reason: 'circuit-open' });
            return this.executeOnce(fallback, agentId, payload, context);
          }
        }
        // Also check retryPolicy.fallbackAdapter for backward compat
        if (this.retryPolicy.fallbackAdapter && this.retryPolicy.fallbackAdapter !== adapter.name) {
          const fallback = this.adapters.get(this.retryPolicy.fallbackAdapter);
          if (fallback?.isReady()) {
            this.emit('agent:execution:fallback', this.retryPolicy.fallbackAdapter, { agentId, originalAdapter: adapter.name, reason: 'circuit-open' });
            return this.executeOnce(fallback, agentId, payload, context);
          }
        }
        this.emit('agent:execution:error', adapter.name, { agentId, error });
        return {
          success: false,
          error: {
            code: 'CIRCUIT_OPEN',
            message: error.message,
            recoverable: false,
            nativeError: error,
          },
          metadata: {
            adapter: adapter.name,
            executionTimeMs: Date.now() - startTime,
          },
        };
      }

      this.emit('agent:execution:error', adapter.name, { agentId, error });
      return {
        success: false,
        error: {
          code: 'ADAPTER_ERROR',
          message: error instanceof Error ? error.message : 'Unknown adapter error',
          recoverable: true,
          nativeError: error,
        },
        metadata: {
          adapter: adapter.name,
          executionTimeMs: Date.now() - startTime,
        },
      };
    }
  }

  // =========================================================================
  // DISCOVERY -- Unified agent listing across all adapters
  // =========================================================================

  /**
   * Discover all agents across all registered adapters
   */
  async discoverAgents(): Promise<AgentInfo[]> {
    const allAgents: AgentInfo[] = [];

    for (const adapter of this.adapters.values()) {
      if (!adapter.isReady()) continue;

      try {
        const agents = await adapter.listAgents();
        allAgents.push(...agents);
        for (const agent of agents) {
          this.agentCache.set(agent.id, adapter.name);
          this.emit('agent:discovered', adapter.name, { agent });
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.warn(`[AdapterRegistry] Adapter "${adapter.name}" dropped during agent discovery: ${msg}`);
      }
    }

    return allAgents;
  }

  /**
   * Check if any adapter can handle a specific agent
   */
  async isAgentAvailable(agentId: string): Promise<boolean> {
    const adapter = this.resolveAdapter(agentId);
    if (!adapter) return false;

    const colonIndex = agentId.indexOf(':');
    const resolvedId = colonIndex > 0 && this.adapters.has(agentId.substring(0, colonIndex))
      ? agentId.substring(colonIndex + 1)
      : agentId;

    return adapter.isAgentAvailable(resolvedId);
  }

  // =========================================================================
  // HEALTH -- System-wide health status
  // =========================================================================

  async healthCheck(): Promise<Record<string, { healthy: boolean; details?: string }>> {
    const results: Record<string, { healthy: boolean; details?: string }> = {};

    for (const [name, adapter] of this.adapters.entries()) {
      try {
        results[name] = await adapter.healthCheck();
      } catch (error) {
        results[name] = {
          healthy: false,
          details: error instanceof Error ? error.message : 'Health check failed',
        };
      }
    }

    return results;
  }

  // =========================================================================
  // EVENTS
  // =========================================================================

  on(event: AdapterEventType, handler: AdapterEventHandler): void {
    const handlers = this.eventHandlers.get(event) ?? [];
    handlers.push(handler);
    this.eventHandlers.set(event, handlers);
  }

  off(event: AdapterEventType, handler: AdapterEventHandler): void {
    const handlers = this.eventHandlers.get(event) ?? [];
    this.eventHandlers.set(event, handlers.filter(h => h !== handler));
  }

  private emit(type: AdapterEventType, adapter: string, data?: unknown): void {
    const event: AdapterEvent = {
      type,
      adapter,
      timestamp: new Date().toISOString(),
      data,
    };

    const handlers = this.eventHandlers.get(type) ?? [];
    for (const handler of handlers) {
      try {
        handler(event);
      } catch {
        // Don't let event handler errors break execution
      }
    }
  }

  // =========================================================================
  // CLEANUP
  // =========================================================================

  /**
   * Shut down all adapters and clear the registry
   */
  async shutdownAll(): Promise<void> {
    for (const [name, adapter] of this.adapters.entries()) {
      try {
        await adapter.shutdown();
        this.emit('adapter:shutdown', name);
      } catch {
        // Best-effort shutdown
      }
    }
    this.adapters.clear();
    this.agentCache.clear();
    this.deferredFactories.clear();
    this.routes = [];
  }
}

// Default singleton registry
let defaultRegistry: AdapterRegistry | null = null;

export function getRegistry(config?: RegistryConfig): AdapterRegistry {
  if (!defaultRegistry || config) {
    defaultRegistry = new AdapterRegistry(config);
  }
  return defaultRegistry;
}
