/**
 * ComparisonRunner — Run the same goal across two adapter configurations side-by-side
 *
 * Executes identical tasks through two different adapter setups and produces
 * a structured comparison of results, timing, cost, and quality.
 *
 * The two sides take turns (A B, B A, A B, …) and never run at the same time,
 * so that neither slows the other down. A winner is only named when the
 * difference between the pairs is larger than chance explains. That takes at
 * least 7 runs; with fewer, the result is always `TIE`.
 *
 * Usage:
 *   const runner = new ComparisonRunner();
 *   const result = await runner.compare({
 *     goal: { action: 'review', params: { code: '...' } },
 *     configA: { name: 'GPT-4', adapter: openaiAdapter },
 *     configB: { name: 'Claude', adapter: anthropicAdapter },
 *     runs: 10,
 *   });
 *   runner.printReport(result);
 *
 * @module ComparisonRunner
 * @version 1.0.0
 */

// ============================================================================
// TYPES
// ============================================================================

/** A handler that executes a goal payload and returns a result */
export type ComparisonHandler = (
  payload: Record<string, unknown>,
) => Promise<ComparisonOutput>;

/** Output from a single execution */
export interface ComparisonOutput {
  /** Whether execution succeeded */
  success: boolean;
  /** Result data */
  data?: unknown;
  /** Error message if failed */
  error?: string;
  /** Token usage (if available) */
  tokens?: { input?: number; output?: number };
  /** Estimated cost in USD (if available) */
  costUsd?: number;
  /** Any additional metadata */
  metadata?: Record<string, unknown>;
}

/** Configuration for one side of the comparison */
export interface ComparisonConfig {
  /** Human-readable name (e.g. 'GPT-4o', 'Claude Sonnet') */
  name: string;
  /** Handler to execute the goal */
  handler: ComparisonHandler;
}

/** Input to a comparison run */
export interface ComparisonInput {
  /** The goal/task payload to execute */
  goal: Record<string, unknown>;
  /** First configuration */
  configA: ComparisonConfig;
  /** Second configuration */
  configB: ComparisonConfig;
  /**
   * Number of runs per config (default: 1). Each run costs a call to both sides.
   * With fewer than 7, `winner` is always `TIE`, because nothing can be told.
   */
  runs?: number;
  /** Optional quality scorer (0-100) */
  scorer?: (output: ComparisonOutput) => number;
}

/** Result from a single run */
export interface RunResult {
  output: ComparisonOutput;
  durationMs: number;
  runIndex: number;
}

/** Side result (all runs for one config) */
export interface SideResult {
  name: string;
  runs: RunResult[];
  avgDurationMs: number;
  avgScore: number | null;
  avgCostUsd: number | null;
  successRate: number;
}

/** Full comparison result */
export interface ComparisonResult {
  goal: Record<string, unknown>;
  a: SideResult;
  b: SideResult;
  /** `TIE` also means that the runs do not show which side is better */
  winner: 'A' | 'B' | 'TIE';
  winReason: string;
  /** How likely chance alone makes such a difference (0 to 1). `null` without a winner. */
  pValue?: number | null;
  comparedAt: number;
}

// ============================================================================
// RUNNER
// ============================================================================

/**
 * ComparisonRunner — Side-by-side adapter comparison.
 */
export class ComparisonRunner {
  /**
   * Run the same goal through two configurations and compare results.
   */
  async compare(input: ComparisonInput): Promise<ComparisonResult> {
    const runs = input.runs ?? 1;
    if (!Number.isInteger(runs) || runs < 1) throw new RangeError('ComparisonRunner: runs must be a whole number of at least 1');

    const runsA: RunResult[] = [];
    const runsB: RunResult[] = [];
    for (let i = 0; i < runs; i++) {
      // In turns, so that a warm cache or a busy moment does not always help the same side.
      const order = i % 2 === 0 ? [[input.configA, runsA], [input.configB, runsB]] as const : [[input.configB, runsB], [input.configA, runsA]] as const;
      for (const [config, results] of order) results.push(await this.runOnce(config, input.goal, i));
    }

    const scoresA = input.scorer ? runsA.map((r) => input.scorer!(r.output)) : null;
    const scoresB = input.scorer ? runsB.map((r) => input.scorer!(r.output)) : null;
    const a = this.aggregateSide(input.configA.name, runsA, scoresA);
    const b = this.aggregateSide(input.configB.name, runsB, scoresB);

    const { winner, winReason, pValue } = this.determineWinner(a, b, scoresA, scoresB);

    return {
      goal: input.goal,
      a,
      b,
      winner,
      winReason,
      pValue,
      comparedAt: Date.now(),
    };
  }

  /**
   * Print a human-readable comparison report.
   */
  printReport(result: ComparisonResult): void {
    const { a, b } = result;
    console.log('═'.repeat(60));
    console.log('  COMPARISON REPORT');
    console.log('═'.repeat(60));
    console.log(`  A: ${a.name}`);
    console.log(`  B: ${b.name}`);
    console.log('─'.repeat(60));

    const rows: Array<[string, string, string]> = [
      ['Metric', a.name, b.name],
      ['Success Rate', `${pct(a.successRate)}`, `${pct(b.successRate)}`],
      ['Avg Duration', `${a.avgDurationMs.toFixed(0)}ms`, `${b.avgDurationMs.toFixed(0)}ms`],
    ];

    if (a.avgScore !== null) {
      rows.push(['Avg Score', `${a.avgScore.toFixed(1)}`, `${b.avgScore?.toFixed(1) ?? 'N/A'}`]);
    }
    if (a.avgCostUsd !== null) {
      rows.push(['Avg Cost', `$${a.avgCostUsd.toFixed(4)}`, `$${b.avgCostUsd?.toFixed(4) ?? 'N/A'}`]);
    }

    for (const [label, va, vb] of rows) {
      console.log(`  ${label.padEnd(20)} ${va.padEnd(18)} ${vb}`);
    }

    console.log('─'.repeat(60));
    console.log(`  Winner: ${result.winner === 'TIE' ? 'TIE' : result.winner === 'A' ? a.name : b.name}`);
    console.log(`  Reason: ${result.winReason}`);
    console.log('═'.repeat(60));
  }

  // --------------------------------------------------------------------------
  // Internal
  // --------------------------------------------------------------------------

  private async runOnce(config: ComparisonConfig, goal: Record<string, unknown>, runIndex: number): Promise<RunResult> {
    const start = performance.now();
    let output: ComparisonOutput;
    try {
      output = await config.handler(goal);
    } catch (err: unknown) {
      output = { success: false, error: err instanceof Error ? err.message : String(err) };
    }
    return { output, durationMs: performance.now() - start, runIndex };
  }

  private aggregateSide(
    name: string,
    runs: RunResult[],
    scores: readonly number[] | null,
  ): SideResult {
    const avgDurationMs = runs.reduce((s, r) => s + r.durationMs, 0) / runs.length;
    const successRate = runs.filter((r) => r.output.success).length / runs.length;

    const avgScore = scores ? mean(scores) : null;

    let avgCostUsd: number | null = null;
    const costs = runs.map((r) => r.output.costUsd).filter((c): c is number => c !== undefined);
    if (costs.length > 0) {
      avgCostUsd = costs.reduce((s, c) => s + c, 0) / costs.length;
    }

    return { name, runs, avgDurationMs, avgScore, avgCostUsd, successRate };
  }

  private determineWinner(a: SideResult, b: SideResult, scoresA: readonly number[] | null, scoresB: readonly number[] | null): { winner: 'A' | 'B' | 'TIE'; winReason: string; pValue: number | null } {
    const runs = a.runs.length;
    const succeeded = a.runs.map((r, i) => r.output.success && b.runs[i].output.success);
    // Priority: success rate > score > speed. A positive difference is good for A.
    const success = a.runs.map((r, i) => Number(Boolean(r.output.success)) - Number(Boolean(b.runs[i].output.success)));
    const measures: { differences: number[]; matters: boolean; reason: string }[] = [
      { differences: success, matters: true, reason: `Higher success rate (${pct(Math.max(a.successRate, b.successRate))})` },
    ];
    if (scoresA && scoresB) {
      const differences = scoresA.map((s, i) => s - scoresB[i]);
      measures.push({ differences, matters: Math.abs(mean(differences)) > 1, reason: 'Higher quality score' });
    }
    // A run that failed says nothing about speed.
    const timed = a.runs.map((r, i) => ({ a: r.durationMs, b: b.runs[i].durationMs })).filter((_, i) => succeeded[i]);
    const speed = timed.map((t) => t.b - t.a);
    measures.push({ differences: speed, matters: timed.length > 0 && Math.abs(mean(speed)) > Math.min(mean(timed.map((t) => t.a)), mean(timed.map((t) => t.b))) * 0.1, reason: 'Faster execution' });

    // Each measure is one more chance to be wrong, so they share the 5 %.
    const limit = 0.05 / measures.length;
    const leaning = new Set<number>();
    for (const { differences, matters, reason } of measures) {
      const towards = Math.sign(mean(differences));
      if (!matters || !(towards !== 0)) continue;
      const pValue = chanceOf(differences);
      if (pValue <= limit) {
        // What counts more points the other way, though not clearly: `faster` must not win over `fails now and then`.
        if (leaning.has(-towards)) return { winner: 'TIE', winReason: `${reason}, but the other side may be better in what counts more`, pValue: null };
        return { winner: towards > 0 ? 'A' : 'B', winReason: reason, pValue };
      }
      // A single failure in many runs is no reason to doubt.
      if (pValue < 0.3) leaning.add(towards);
    }
    // The smallest value that a number of pairs can give is 2 / 2^n.
    const needed = Math.ceil(1 + Math.log2(1 / limit));
    return { winner: 'TIE', winReason: runs < needed ? `Too few runs to tell (${runs}, at least ${needed} are needed)` : `No clear difference in ${runs} runs`, pValue: null };
  }
}

const mean = (values: readonly number[]): number => values.reduce((s, v) => s + v, 0) / values.length;

/**
 * How likely the differences of the pairs are at least this large when both
 * sides are equal: then each could as well have the other sign. All
 * combinations of signs are tried. For many pairs they are counted when all
 * differences have the same size, and otherwise the normal curve is used.
 */
function chanceOf(differences: readonly number[]): number {
  if (differences.some((d) => !Number.isFinite(d))) return 1;
  const sizes = differences.filter((d) => d !== 0).map(Math.abs);
  if (sizes.length === 0) return 1;
  const seen = Math.abs(differences.reduce((s, d) => s + d, 0));
  if (sizes.length > 16 && sizes.every((d) => d === sizes[0])) return sameSize(sizes.length, Math.round((sizes.length + seen / sizes[0]) / 2));
  if (sizes.length > 16) return twoSided(Math.max(0, seen - sizes.reduce((s, d) => Math.min(s, d))) / Math.sqrt(sizes.reduce((s, d) => s + d * d, 0)));
  const total = 2 ** sizes.length;
  const slack = seen * 1e-9;
  let asLarge = 0;
  for (let signs = 0; signs < total; signs++) {
    let sum = 0;
    for (let i = 0; i < sizes.length; i++) sum += (signs >> i) & 1 ? sizes[i] : -sizes[i];
    if (Math.abs(sum) >= seen - slack) asLarge++;
  }
  return asLarge / total;
}

/** How likely at least `most` of `n` coins show the same side */
function sameSize(n: number, most: number): number {
  if (2 * most <= n) return 1;
  let log = -n * Math.LN2;
  let sum = 0;
  for (let k = 0; k <= n; k++) {
    if (k >= most) sum += Math.exp(log);
    log += Math.log((n - k) / (k + 1));
  }
  return Math.min(1, 2 * sum);
}

/** Two-sided tail of the normal curve (Abramowitz and Stegun 7.1.26) */
function twoSided(z: number): number {
  const x = z / Math.SQRT2;
  const t = 1 / (1 + 0.3275911 * x);
  return Math.min(1, Math.max(0, t * (0.254829592 + t * (-0.284496736 + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429)))) * Math.exp(-x * x)));
}

function pct(n: number): string {
  return `${(n * 100).toFixed(0)}%`;
}
