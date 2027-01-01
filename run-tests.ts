/**
 * Test runner — executes all test suites sequentially as isolated child
 * processes. Each suite is fully cleaned up before the next one starts,
 * preventing memory accumulation that crashes VS Code's integrated terminal.
 *
 * Usage: npx ts-node run-tests.ts            every suite, one after the other
 *
 * CI splits the suites over several machines:
 *   --shard 2/4 [--out FILE]    run the second of four parts, save its results
 *   --shard 2/4 --list          print the suites of that part and stop
 *   --verify DIR                join the saved results; fails unless every suite
 *                               ran exactly once and passed
 */

import { spawnSync } from 'child_process';
import { readdirSync, readFileSync, writeFileSync } from 'fs';
import { join, resolve } from 'path';

const SUITES = [
  'test.ts',
  'test-standalone.ts',
  'test-security.ts',
  'test-adapters.ts',
  'test-priority.ts',
  'test-phase4.ts',
  'test-phase5.ts',
  'test-phase5b.ts',
  'test-phase5c.ts',
  'test-phase5d.ts',
  'test-phase5e.ts',
  'test-phase5f.ts',
  'test-phase5g.ts',
  'test-phase6.ts',
  'test-streaming.ts',
  'test-a2a.ts',
  'test-codex.ts',
  'test-minimax.ts',
  'test-nemoclaw.ts',
  'test-sandbox-selftest.ts',
  'test-cli.ts',
  'test-qa.ts',
  'test-phase7.ts',
  'test-phase8.ts',
  'test-phase9.ts',
  'test-phase10.ts',
  'test-phase11.ts',
  'test-topology.ts',
  'test-rlm-phases.ts',
  'test-phase12.ts',
  'test-env-manager.ts',
  'test-transport.ts',
  'test-claim-verifier.ts',
  'test-phase13.ts',
  'test-phase14.ts',
  'test-phase15.ts',
  'test-phase16.ts',
  'test-phase17.ts',
  'test-phase18.ts',
  'test-hook-tripwires.ts',
  'test-safety-lessons.ts',
  'test-fair-results.ts',
  'test-phase19.ts',
  'test-phase20.ts',
  'test-phase21.ts',
  'test-phase22.ts',
  'test-value-types.ts',
  'test-exact-text.ts',
  'test-task-material.ts',
  'test-caution.ts',
  'test-agent-reads.ts',
  'test-installed-skills.ts',
  'test-approval-stop.ts',
  'test-governance.ts',
  'test-unanswered-alerts.ts',
  'test-influence.ts',
  'test-mcp-influence.ts',
  'test-asi.ts',
  'test-perpetual.ts',
  'test-perpetual-safety.ts',
  'test-perpetual-phase5.ts',
  'test-perpetual-fuzz.ts',
  'test-hw-enforcement.ts',
  'test-pq-crypto.ts',
  'test-assurance.ts',
  'test-skill-scripts.ts',
  'test-plugin-pins.ts',
  'test-server-conformance.ts',
  'test-defence.ts',
  'test-legacy-shield.ts',
  'test-ai-detector.ts',
  'test-host-guard.ts',
  'test-adversarial.ts',
  'test-owasp.ts',
];

/**
 * Rough seconds of the slow suites on a CI machine, used only to give each part
 * about the same work. A wrong or missing number makes a part slower, never
 * incomplete.
 */
const SLOW: Record<string, number> = {
  'test-perpetual.ts': 170,
  'test-governance.ts': 95,
  'test-phase21.ts': 90,
  'test-legacy-shield.ts': 90,
  'test-perpetual-phase5.ts': 80,
  'test-mcp-influence.ts': 72,
  'test-unanswered-alerts.ts': 60,
  'test-rlm-phases.ts': 39,
  'test-task-material.ts': 39,
  'test-caution.ts': 39,
  'test-defence.ts': 36,
  'test-hw-enforcement.ts': 33,
  'test-phase20.ts': 28,
  'test-phase9.ts': 28,
  'test-phase18.ts': 27,
  'test-approval-stop.ts': 26,
  'test-pq-crypto.ts': 26,
  'test-ai-detector.ts': 20,
  'test-influence.ts': 19,
  'test-safety-lessons.ts': 35,
  'test-phase22.ts': 14,
};
const DEFAULT_SECONDS = 5;

const WIDTH = 60;
const cwd = resolve(__dirname);

interface SuiteResult { suite: string; passed: number; failed: number; ok: boolean }

function usage(message: string): never {
  console.error(`run-tests: ${message}`);
  process.exit(2);
}

/** The suites of part `index` of `count`. Every suite is in exactly one part. */
function shardSuites(index: number, count: number): string[] {
  const seconds = (suite: string) => SLOW[suite] ?? DEFAULT_SECONDS;
  const parts = Array.from({ length: count }, () => ({ load: 0, suites: new Set<string>() }));
  for (const suite of [...SUITES].sort((a, b) => seconds(b) - seconds(a))) {
    const lightest = parts.reduce((min, part) => (part.load < min.load ? part : min));
    lightest.load += seconds(suite);
    lightest.suites.add(suite);
  }
  return SUITES.filter((suite) => parts[index - 1].suites.has(suite));
}

function isSuiteResult(value: unknown): value is SuiteResult {
  const r = value as Partial<SuiteResult> | null;
  return typeof r === 'object' && r !== null && typeof r.suite === 'string'
    && Number.isInteger(r.passed) && Number.isInteger(r.failed) && typeof r.ok === 'boolean';
}

/** Joins the result files in `dir`. Exits 1 unless every suite ran exactly once and passed. */
function verify(dir: string): void {
  const problems: string[] = [];
  const all: SuiteResult[] = [];
  for (const file of readdirSync(dir, { recursive: true, encoding: 'utf8' }).filter((f) => f.endsWith('.json')).sort()) {
    try {
      const parsed: unknown = JSON.parse(readFileSync(join(dir, file), 'utf8'));
      if (!Array.isArray(parsed) || !parsed.every(isSuiteResult)) throw new Error('not a list of suite results');
      all.push(...parsed);
    } catch (e) {
      problems.push(`${file} is unreadable: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  for (const suite of SUITES) {
    const runs = all.filter((r) => r.suite === suite);
    if (runs.length !== 1) problems.push(`${suite} ${runs.length === 0 ? 'did not run' : `ran ${runs.length} times`}`);
    for (const r of runs) {
      console.log(`${r.ok ? 'OK  ' : 'FAIL'}  ${suite} (${r.passed} passed, ${r.failed} failed)`);
      if (!r.ok || r.failed > 0) problems.push(`${suite} failed (${r.failed} failed)`);
    }
  }
  for (const r of all) if (!SUITES.includes(r.suite)) problems.push(`${r.suite} is not a known suite`);

  const sum = (key: 'passed' | 'failed') => all.reduce((total, r) => total + r[key], 0);
  console.log(`\n  Results: ${sum('passed')} passed, ${sum('failed')} failed, ${new Set(all.map((r) => r.suite)).size} of ${SUITES.length} suites`);
  if (problems.length > 0) {
    console.log('\nPROBLEMS:');
    for (const p of problems) console.log(`  - ${p}`);
    process.exit(1);
  }
  console.log(`\nALL ${sum('passed')} TESTS PASSED\n`);
}

const options: Record<string, string> = {};
let list = false;
const args = process.argv.slice(2);
while (args.length > 0) {
  const arg = args.shift() as string;
  if (arg === '--list') { list = true; continue; }
  if (!['--shard', '--out', '--verify'].includes(arg)) usage(`unknown argument ${arg}`);
  const value = args.shift();
  if (value === undefined || value.startsWith('--')) usage(`${arg} needs a value`);
  options[arg] = value;
}

if (options['--verify'] !== undefined) {
  if (list || options['--shard'] !== undefined || options['--out'] !== undefined) usage('--verify takes no other option');
  verify(options['--verify']);
  process.exit(0);
}

let selected = SUITES;
if (options['--shard'] !== undefined) {
  const [, index, count] = (/^([1-9]\d?)\/([1-9]\d?)$/.exec(options['--shard']) ?? []).map(Number);
  if (!index || !count || index > count) usage(`--shard ${options['--shard']} is not a part such as 2/4`);
  selected = shardSuites(index, count);
}
if (list) {
  console.log(selected.join('\n'));
  process.exit(0);
}

let totalPassed = 0;
let totalFailed = 0;
const results: SuiteResult[] = [];

console.log('='.repeat(WIDTH));
console.log(options['--shard'] === undefined ? '  Network-AI Full Test Suite' : `  Network-AI tests, part ${options['--shard']}`);
console.log('='.repeat(WIDTH));

for (const suite of selected) {
  process.stdout.write(`\nRunning ${suite} ... `);

  const result = spawnSync(
    process.execPath,                       // node
    ['-e', `require('ts-node/register'); require('./${suite}')`],
    {
      cwd,
      encoding: 'utf8',
      maxBuffer: 10 * 1024 * 1024,          // 10 MB output buffer
      env: {
        ...process.env,
        NODE_OPTIONS: '--max-old-space-size=512',  // cap per-process RAM
      },
    }
  );

  // Count pass/fail markers — suites use either [PASS]/[FAIL], [v]/[x], or ✓/✗
  const stdout = result.stdout ?? '';
  const stderr = result.stderr ?? '';
  const passed = (stdout.match(/\[PASS\]|\[v\]|✓/g) ?? []).length;
  const failed  = (stdout.match(/\[FAIL\]|\[x\]|✗/g) ?? []).length;
  const ok = result.status === 0 && failed === 0;

  totalPassed += passed;
  totalFailed += failed;
  results.push({ suite, passed, failed, ok });

  if (ok) {
    console.log(`OK  (${passed} passed)`);
  } else {
    console.log(`FAIL  (${passed} passed, ${failed} failed)`);
    // Print the last 20 lines of output for quick diagnosis
    const lines = (stdout + stderr).split('\n').filter(Boolean);
    lines.slice(-20).forEach(l => console.log('   ' + l));
  }
}

console.log('\n' + '='.repeat(WIDTH));
console.log(`  Results: ${totalPassed} passed, ${totalFailed} failed`);
console.log('='.repeat(WIDTH));

if (options['--out'] !== undefined) writeFileSync(options['--out'], JSON.stringify(results, null, 1));

const allOk = results.every(r => r.ok);
if (allOk) {
  console.log(`\nALL ${totalPassed} TESTS PASSED\n`);
} else {
  console.log('\nFAILED SUITES:');
  results.filter(r => !r.ok).forEach(r =>
    console.log(`  - ${r.suite} (${r.failed} failed)`)
  );
  process.exit(1);
}
