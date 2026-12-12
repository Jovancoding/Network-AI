/**
 * test-owasp.ts — keeps the OWASP Agentic Top 10 evidence honest (Phase 13.12).
 *
 * Every risk must cite at least three evidence tests; each must name a suite
 * that the full test run executes, and a test name that suite really prints.
 * docs/owasp-evidence.md must list every risk and test and show them passing.
 *
 * Run with: npx ts-node test-owasp.ts
 */

import * as fs from 'fs';
import * as path from 'path';
import { OWASP_AGENTIC_TOP10_2026, verifyOwaspCoverage } from './lib/owasp-compliance';

const colors = { green: '\x1b[32m', red: '\x1b[31m', reset: '\x1b[0m', bold: '\x1b[1m' } as const;
let passed = 0;
let failed = 0;
function log(msg: string, color: keyof typeof colors = 'reset') { console.log(`${colors[color]}${msg}${colors.reset}`); }
function pass(test: string) { log(`  [PASS] ${test}`, 'green'); passed++; }
function fail(test: string, err?: string) {
  log(`  [FAIL] ${test}`, 'red');
  if (err) log(`         ${err}`, 'red');
  failed++;
}
function assert(cond: boolean, name: string, err?: string) { if (cond) pass(name); else fail(name, err ?? 'Assertion failed'); }

const ROOT = __dirname;
const runner = fs.readFileSync(path.join(ROOT, 'run-tests.ts'), 'utf8');
const sources = new Map<string, string>();
function source(suite: string): string | null {
  if (!sources.has(suite)) {
    const p = path.join(ROOT, suite);
    sources.set(suite, /^test-[\w-]+\.ts$/.test(suite) && fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : '');
  }
  return sources.get(suite) || null;
}

log('\nOWASP Agentic Top 10 — evidence', 'bold');
assert(verifyOwaspCoverage().allAddressed, 'every applicable risk is addressed');

const docPath = path.join(ROOT, 'docs', 'owasp-evidence.md');
const doc = fs.existsSync(docPath) ? fs.readFileSync(docPath, 'utf8') : '';
assert(doc.length > 0, 'docs/owasp-evidence.md exists');

for (const c of OWASP_AGENTIC_TOP10_2026) {
  const evidence = c.evidence ?? [];
  assert(evidence.length >= 3, `${c.id}: at least three evidence tests`, `${evidence.length}`);
  const problems: string[] = [];
  for (const e of evidence) {
    const src = source(e.suite);
    if (!src) { problems.push(`${e.suite} does not exist`); continue; }
    if (!runner.includes(`'${e.suite}'`)) problems.push(`${e.suite} is not run by run-tests.ts`);
    if (![`'${e.test}'`, `"${e.test}"`, `\`${e.test}\``].some((q) => src.includes(q))) problems.push(`"${e.test}" not found in ${e.suite}`);
    const row = `| ${e.test.replace(/\\/g, '\\\\').replace(/\|/g, '\\|')} | \`${e.suite}\` | pass |`;
    if (!doc.includes(row)) problems.push(`docs/owasp-evidence.md does not show "${e.test}" passing (run npm run owasp:evidence)`);
  }
  assert(problems.length === 0, `${c.id}: evidence tests exist, run, and are documented as passing`, problems.join('; '));
  assert(doc.includes(`## ${c.id} — ${c.risk}`), `${c.id}: documented`);
}
assert(!doc.includes('NOT PASSING'), 'the evidence document shows no failing evidence');

console.log('\n' + '='.repeat(64));
log(`  Results: ${passed} passed, ${failed} failed`, failed > 0 ? 'red' : 'green');
console.log('='.repeat(64));
if (failed > 0) process.exit(1);
