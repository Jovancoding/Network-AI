/**
 * SpeculativeExecutor — Dispatch the same task to multiple agents in parallel,
 * then pick the best result.
 *
 * Without a `judge`, the winner is the agent that is surest of itself, and an
 * agent that always says 100 always wins. Give a `judge` that checks the
 * results, such as a test run or another model, whenever the choice matters.
 *
 * @module SpeculativeExecutor
 */

// ============================================================================
// TYPES
// ============================================================================

/** A candidate agent for speculative execution */
export interface SpeculativeCandidate {
  agentId: string;
  /** Optional label for logging/tracing */
  label?: string;
  /** Per-candidate timeout override (ms) */
  timeoutMs?: number;
}

/** Scored result from a speculative candidate */
export interface SpeculativeResult {
  agentId: string;
  label?: string;
  success: boolean;
  data: unknown;
  /** What the agent says about itself (0-100) */
  confidence: number;
  /** What the judge says (0-100), or `null` when it failed. Only with a `judge`. */
  score?: number | null;
  durationMs: number;
}

/** Final outcome of speculative execution */
export interface SpeculativeOutcome {
  /** The winning result (highest score of the judge, or else highest confidence, above the threshold) */
  winner: SpeculativeResult | null;
  /** All candidate results, best first */
  candidates: SpeculativeResult[];
  /** Whether a winner was selected */
  hasWinner: boolean;
  /** Total wall-clock time for the speculative run */
  totalMs: number;
  /** How many candidates succeeded */
  successCount: number;
  /** What decided: a judge, or only what the agents say about themselves */
  decidedBy?: 'judge' | 'self-reported';
}

/** Configuration for speculative execution */
export interface SpeculativeOptions {
  /** Minimum confidence, or score of the judge, of a winner (0-100, default 50) */
  minConfidence?: number;
  /** Global timeout for all candidates (ms, default 30000) */
  timeoutMs?: number;
  /** How many candidates run at the same time (default: all). One that timed out no longer counts, although its call may still go on. */
  concurrency?: number;
  /**
   * Scores a successful result from 0 to 100. It decides instead of the
   * confidence that the agents report. A result whose judge fails or takes
   * longer than `timeoutMs` cannot win.
   */
  judge?: (result: SpeculativeResult, payload: Record<string, unknown>) => number | Promise<number>;
}

/** Executor function: (agentId, payload) → { success, data, confidence } */
export type SpeculativeExecutorFn = (
  agentId: string,
  payload: Record<string, unknown>,
) => Promise<{ success: boolean; data: unknown; confidence: number }>;

// ============================================================================
// SPECULATIVE EXECUTOR
// ============================================================================

/**
 * Dispatch one task to multiple agents, pick the best result.
 *
 * @example
 * ```ts
 * const executor = new SpeculativeExecutor(async (agentId, payload) => {
 *   const result = await adapters.executeAgent(agentId, payload, ctx);
 *   return {
 *     success: result.success,
 *     data: result.data,
 *     confidence: result.data?.confidence ?? 70,
 *   };
 * });
 *
 * const outcome = await executor.race(
 *   { instruction: 'Summarize this document', context: { doc: '...' } },
 *   [{ agentId: 'gpt4' }, { agentId: 'claude' }, { agentId: 'gemini' }],
 *   { judge: async (result) => (await passesMyTests(result.data)) ? 100 : 0 },
 * );
 * if (outcome.hasWinner) {
 *   console.log(`Winner: ${outcome.winner!.agentId} (${outcome.winner!.confidence})`);
 * }
 * ```
 */
export class SpeculativeExecutor {
  private executeFn: SpeculativeExecutorFn;

  constructor(executeFn: SpeculativeExecutorFn) {
    this.executeFn = executeFn;
  }

  /**
   * Race the same payload across multiple candidate agents.
   * Returns the best successful result: by the `judge`, or else by confidence.
   */
  async race(
    payload: Record<string, unknown>,
    candidates: SpeculativeCandidate[],
    options: SpeculativeOptions = {},
  ): Promise<SpeculativeOutcome> {
    const minConfidence = options.minConfidence ?? 50;
    const globalTimeout = options.timeoutMs ?? 30_000;
    const concurrency = options.concurrency ?? Infinity;
    if (concurrency !== Infinity && !(Number.isInteger(concurrency) && concurrency >= 1)) throw new RangeError('SpeculativeExecutor: concurrency must be a whole number of at least 1');
    const { judge } = options;
    const startMs = Date.now();

    // A candidate starts only when there is a place for it.
    const results = new Array<SpeculativeResult>(candidates.length);
    let next = 0;
    const work = async (): Promise<void> => {
      while (next < candidates.length) {
        const at = next++;
        const { agentId, label, timeoutMs } = candidates[at];
        const result: SpeculativeResult = { ...await this.executeWithTimeout(agentId, payload, timeoutMs ?? globalTimeout), agentId, label };
        if (judge && result.success) result.score = await this.scoreOf(judge, result, payload, globalTimeout);
        results[at] = result;
      }
    };
    await Promise.all(Array.from({ length: Math.min(concurrency, candidates.length) }, work));

    // Sort by what decides. Equal ones stay in the order of the candidates.
    const rank = (r: SpeculativeResult): number => (judge ? r.score ?? -1 : r.confidence);
    results.sort((a, b) => rank(b) - rank(a));

    // Pick winner: the best that is successful and above threshold
    const winner = results.find(r => r.success && rank(r) >= 0 && rank(r) >= minConfidence) ?? null;

    return {
      winner,
      candidates: results,
      hasWinner: winner !== null,
      totalMs: Date.now() - startMs,
      successCount: results.filter(r => r.success).length,
      decidedBy: judge ? 'judge' : 'self-reported',
    };
  }

  // --------------------------------------------------------------------------
  // INTERNAL
  // --------------------------------------------------------------------------

  private async executeWithTimeout(
    agentId: string,
    payload: Record<string, unknown>,
    timeoutMs: number,
  ): Promise<{ success: boolean; data: unknown; confidence: number; durationMs: number }> {
    const start = Date.now();

    try {
      const result = await withTimeout(() => this.executeFn(agentId, payload), timeoutMs, `Speculative timeout for ${agentId}`);
      return { ...result, success: result.success === true, confidence: percent(result.confidence) ?? 0, durationMs: Date.now() - start };
    } catch {
      return { success: false, data: null, confidence: 0, durationMs: Date.now() - start };
    }
  }

  private async scoreOf(judge: NonNullable<SpeculativeOptions['judge']>, result: SpeculativeResult, payload: Record<string, unknown>, timeoutMs: number): Promise<number | null> {
    try {
      return percent(await withTimeout(async () => judge({ ...result }, payload), timeoutMs, `Judge timeout for ${result.agentId}`));
    } catch {
      return null;
    }
  }
}

/** A number from 0 to 100, or `null` for something else. */
const percent = (value: unknown): number | null => (typeof value === 'number' && !Number.isNaN(value) ? Math.min(100, Math.max(0, value)) : null);

/** Run something for a limited time, and leave no timer behind. */
async function withTimeout<T>(run: () => Promise<T>, ms: number, message: string): Promise<T> {
  // A timer cannot wait longer: it would end at once.
  if (ms > 2 ** 31 - 1) return run();
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([run(), new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error(message)), ms); })]);
  } finally {
    clearTimeout(timer);
  }
}
