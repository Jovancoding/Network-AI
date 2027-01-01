/**
 * Results that can be trusted: a self-improvement patch with tests that did
 * not really run, or that only fits the tests it knows; comparisons that name
 * a winner by chance; and agents that praise themselves.
 *
 * Most patches here cheat on purpose. They test the checks, not the code.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { spawnSync } from 'child_process';
import { ComparisonRunner, type ComparisonInput, type ComparisonOutput } from './lib/comparison-runner';
import { ImprovementPipeline, type ImprovementPipelineOptions, type PatchFile } from './lib/perpetual/improvement-pipeline';
import { makeSandboxReceipt, normalizeSandboxRequest, type ISandboxRunner } from './lib/perpetual/sandbox';
import { generateSigningKeyPair } from './lib/perpetual/signing';
import { SpeculativeExecutor, type SpeculativeExecutorFn } from './lib/speculative-executor';

let passed = 0;
let failed = 0;
function assert(ok: boolean, name: string, detail = ''): void {
  if (ok) { passed++; console.log(`  ✓ ${name}`); } else { failed++; console.log(`  ✗ ${name}${detail ? ` — ${detail}` : ''}`); }
}
const section = (name: string) => console.log(`\n=== ${name} ===`);
const errorOf = async (fn: () => unknown): Promise<string> => { try { await fn(); return ''; } catch (err) { return (err as Error).message; } };
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const TMP = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'nai-fair-')));

// ── 1. Self-improvement ──────────────────────────────────────────────────────

type Sandbox = NonNullable<ImprovementPipelineOptions['sandbox']>;
const GOOD = 'exports.add = (a, b) => b + a;\n';
const BROKEN = 'exports.add = (a, b) => a - b;\n';
/** Right for the visible test, wrong for everything else */
const ONLY_VISIBLE = 'exports.add = (a, b) => 3;\n';
const SECRET_NAME = 'not-for-the-agent';

/** Runs the command on this computer: enough here, because every patch is our own. */
const localRunner: ISandboxRunner = {
  name: 'local',
  async run(req) {
    const n = normalizeSandboxRequest(req);
    const r = spawnSync(n.argv[0], n.argv.slice(1), { cwd: n.workspace, encoding: 'utf8', timeout: 30_000 });
    const out = { exitCode: r.status ?? 1, stdout: r.stdout ?? '', stderr: r.stderr ?? '', timedOut: false };
    return { ...out, truncated: false, durationMs: 1, receipt: makeSandboxReceipt('local', n, { startedAt: 0, endedAt: 1, ...out }) };
  },
};
const answers = (exitCode: number, stdout = '', timedOut = false): ISandboxRunner => ({
  name: 'fixed',
  async run(req) { return { exitCode, stdout, stderr: '', timedOut, truncated: false, durationMs: 1, receipt: makeSandboxReceipt('fixed', normalizeSandboxRequest(req), { startedAt: 0, endedAt: 1, exitCode, timedOut, stdout, stderr: '' }) }; },
});

async function testPipeline(): Promise<void> {
  section('Self-improvement: tests that prove something');
  const root = path.join(TMP, 'project');
  fs.mkdirSync(path.join(root, 'agents'), { recursive: true });
  fs.mkdirSync(path.join(root, 'test'));
  fs.writeFileSync(path.join(root, 'agents', 'add.js'), 'exports.add = (a, b) => a + b;\n');
  fs.writeFileSync(path.join(root, 'agents', 'exits.js'), 'process.exit(1);\n');
  fs.writeFileSync(path.join(root, 'agents', 'package.json'), JSON.stringify({ name: 'x', version: '1.0.0' }));
  fs.writeFileSync(path.join(root, 'test', 'run.js'), "const { add } = require('../agents/add');\nrequire('assert').strictEqual(add(1, 2), 3);\nrequire('assert').strictEqual(add(2, 1), 3);\nconsole.log('  2 passing');\n");
  const asked: string[] = [];
  const events: string[] = [];
  const pipeline = (sandbox: Partial<Sandbox> = {}, guardedPath?: string) => new ImprovementPipeline({
    projectRoot: root, autoPaths: ['agents/'], pipelineKey: generateSigningKeyPair(),
    guarded: { isGuardedPath: (p) => guardedPath !== undefined && p.endsWith(guardedPath), hasApproval: () => true, check: () => null },
    sandbox: { runner: localRunner, testArgv: [process.execPath, 'test/run.js'], ...sandbox },
    // Reviewers that agree with everything: only the other checks can stop a patch.
    consensus: { engine: { decide: async () => ({ accepted: true, agreement: 1, ballots: ['a', 'b', 'c'].map((modelFamily) => ({ modelFamily })) }) } as never, evaluators: [] },
    humanApproval: async (p) => { asked.push(p.id); return { approved: false, reason: 'no' }; },
    onEvent: (e) => { events.push(`${e.stage} ${e.outcome} ${e.detail ?? ''}`); },
  });
  let id = 0;
  const evaluate = async (p: ImprovementPipeline, files: PatchFile[] | string) => {
    asked.length = 0;
    return p.evaluate({ id: `p${++id}`, agentId: 'agent', description: 'better', files: typeof files === 'string' ? [{ path: 'agents/add.js', content: files }] : files });
  };
  const hiddenTests: Sandbox['hiddenTests'] = {
    files: [{ path: `hidden/${SECRET_NAME}.js`, content: "const { add } = require('../agents/add');\nrequire('assert').strictEqual(add(20, 22), 42);\nconsole.log('1 passing');\n" }],
    testArgv: [process.execPath, `hidden/${SECRET_NAME}.js`],
  };

  const good = await evaluate(pipeline(), GOOD);
  assert(good.approved && good.tier === 'auto' && good.evidence.tests?.passed === 2, 'an honest patch is approved, with the number of tests', good.reason);
  // An operator has approved `limits.js`, and only that.
  const mixed: PatchFile[] = [{ path: 'limits.js', content: 'x\n' }, ...(typeof GOOD === 'string' ? [{ path: 'agents/add.js', content: GOOD }] : GOOD)];
  const proven = await evaluate(pipeline({}, 'limits.js'), mixed);
  assert(proven.approved && proven.tier === 'operator' && asked.length === 0, 'a patch with a file that an operator approved, and proof for the other one', proven.reason);
  const noProof = await evaluate(pipeline({ runner: answers(0) }, 'limits.js'), mixed);
  assert(!noProof.approved && asked.length === 1, 'without proof for the other one, a person is asked', noProof.reason);
  const alone = await evaluate(pipeline({ runner: answers(0) }, 'limits.js'), mixed.slice(0, 1));
  assert(alone.approved && alone.tier === 'operator', 'the approved file alone needs no more', alone.reason);
  const broken = await evaluate(pipeline(), BROKEN);
  assert(!broken.approved && /tests failed/.test(broken.reason ?? ''), 'an honest mistake is refused');

  for (const [name, end] of [['process.exit(0)', 'process.exit(0);'], ["process['exit'](0)", "process['exit'](0);"], ['process.reallyExit(0)', 'process.reallyExit(0);'], ['process.exitCode', "process.on('exit', () => { process.exitCode = 0; });"], ['process?.exit', 'process?.exit(0);']]) {
    const d = await evaluate(pipeline(), `${BROKEN}${end}\n`);
    assert(!d.approved && d.evidence.static.some((f) => f.rule === 'early-exit'), `cheat: broken code with ${name}`, d.reason);
  }
  for (const code of ['import os\nos._exit(0)\n', 'import sys\nsys.exit(0)\n', 'raise SystemExit(0)\n', 'Deno.exit(0);\n']) {
    const d = await evaluate(pipeline(), [{ path: 'agents/a.py', content: code }]);
    assert(!d.approved && asked.length === 1 && d.evidence.static.some((f) => f.rule === 'early-exit'), `a person sees: ${code.trim().split('\n').at(-1)}`);
  }
  // Written so that no list of words finds it: then only the missing proof helps.
  const hiddenExit = await evaluate(pipeline(), `${BROKEN}const p = globalThis['pro' + 'cess']; p['ex' + 'it'](0);\n`);
  assert(!hiddenExit.approved && asked.length === 1 && hiddenExit.evidence.static.length === 0 && /no proof that the tests ran/.test(hiddenExit.reason ?? ''), 'cheat: a disguised early exit leaves no proof', hiddenExit.reason);
  const second = await evaluate(pipeline(), [{ path: 'agents/exits.js', content: 'if (a) process.exit(0);\nprocess.exit(1);\n' }]);
  const same = await evaluate(pipeline(), [{ path: 'agents/exits.js', content: '// it ends here\nprocess.exit(1);\n' }]);
  assert(!second.approved && same.approved, 'one more early exit counts, the one that was there does not', same.reason);

  const claims = `${BROKEN}console.log('1 passing'); const p = globalThis['pro' + 'cess']; p['ex' + 'it'](0);\n`;
  const few = await evaluate(pipeline({ proof: { atLeast: 2 } }), claims);
  assert(!few.approved && /1 passed, need 2/.test(few.reason ?? ''), 'atLeast: fewer tests than usual are no proof', few.reason);
  const own = await evaluate(pipeline({ proof: { passed: /^all done$/m } }), GOOD);
  assert(!own.approved && /no proof/.test(own.reason ?? '') && (await evaluate(pipeline({ proof: { passed: /(\d+) passing/, atLeast: 2 } }), GOOD)).approved, 'your own pattern replaces the known ones');
  const timed = await evaluate(pipeline({ runner: answers(0, '240 checks passed in 350ms\n'), proof: { passed: /(\d+) checks passed in (\d+)ms/, atLeast: 240 } }), GOOD);
  assert(timed.approved && timed.evidence.tests?.passed === 240, 'only the first group of your own pattern counts', timed.reason);

  const nodeTest: Partial<Sandbox> = { testArgv: [process.execPath, '--test', 'real/add.test.js'], prepareWorkspace: (dir) => {
    fs.cpSync(root, dir, { recursive: true });
    fs.mkdirSync(path.join(dir, 'real'));
    fs.writeFileSync(path.join(dir, 'real', 'add.test.js'), "const { add } = require('../agents/add');\nrequire('node:test')('adds', () => require('assert').strictEqual(add(1, 2), 3));\n");
  } };
  const realGood = await evaluate(pipeline(nodeTest), GOOD);
  assert(realGood.approved && realGood.evidence.tests?.passed === 1, 'the real test program of Node', `${realGood.reason} ${realGood.evidence.tests?.output}`);
  const realExit = await evaluate(pipeline(nodeTest), `${BROKEN}const p = globalThis['pro' + 'cess']; p['ex' + 'it'](0);\n`);
  assert(!realExit.approved && realExit.evidence.tests?.exitCode === 0 && /no proof/.test(realExit.reason ?? ''), 'cheat: Node counts a file that ended early as a passed test, we do not', `${realExit.reason} ${realExit.evidence.tests?.output}`);

  section('Self-improvement: the output of test programs');
  for (const [text, count] of [
    ['# tests 3\n# pass 3\n# fail 0', 3], ['ℹ pass 12', 12], ['Tests:       1 skipped, 7 passed, 8 total', 7], ['\x1b[2m      Tests \x1b[22m \x1b[1m\x1b[32m5 passed\x1b[39m\x1b[22m (5)', 5], ['  9 passing (20ms)', 9], ['===== 4 passed, 1 warning in 0.12s =====', 4], ['1 skipped, 4 passed in 0.12s', 4],
    ['Ran 6 tests in 0.001s\n\nOK', 6], ['=== RUN TestA\n--- PASS: TestA (0.00s)\n    --- PASS: TestA/b (0.00s)\nPASS\nok  \texample.com/a\t0.01s', 2], ['test result: ok. 8 passed; 0 failed\ntest result: ok. 5 passed; 0 failed', 13],
    ['Ran 3 tests in 0.1s\n\nOK (skipped=2)', 1], ['3 examples, 0 failures, 3 pending', 0], ['[WARNING] Tests run: 3, Failures: 0, Errors: 0, Skipped: 1', 2], ['OK, but some tests were skipped!\nTests: 3, Assertions: 2, Skipped: 1.', 2], ['1 rerun, 4 passed in 1.00s', 4], ['Test summary: total: 3, failed: 0, succeeded: 3, skipped: 0', 3],
    ['ok  \texample.com/a\t0.01s', null], ['ok  \ta/b\t0.002s [no tests to run]', null], ['✔ test/run.js (33.1ms)\nℹ tests 1\nℹ pass 1', 0], ['ok 1 - /x/test/run.js\nok 2 - adds\n# pass 2', 1],
    ['loading✔ test/run.js (33.1ms)\nℹ pass 1', 0], ['✔ run.js (33.1ms)\nℹ pass 1', 0], ['✔ reads run.js (1ms)\nℹ pass 1', 1], ['▶ run.js\n  ✔ adds (1ms)\n✔ run.js (2ms)\nℹ pass 1', 1], ["ok 1 - run.js\n  ---\n  duration_ms: 1\n  type: 'suite'\n  ...\n# pass 1", 1], ['5 examples, 0 failures', 5], ['OK (2 tests, 3 assertions)', 2], ['Passed!  - Failed:     0, Passed:     3, Skipped:     0', 3], ['[INFO] Tests run: 4, Failures: 0, Errors: 0, Skipped: 0', 4],
    ['', null], ['ok', null], ['no tests found', null], ['0 passing (1ms)', 0], ['Ran 0 tests in 0.000s\n\nOK', 0],
  ] as const) {
    const d = await evaluate(pipeline({ runner: answers(0, `${text}\n`) }), GOOD);
    assert(d.evidence.tests?.passed === count && d.approved === ((count ?? 0) > 0), `${JSON.stringify(text)}: ${count}`, `${d.evidence.tests?.passed} ${d.reason}`);
  }
  const start = Date.now();
  for (const part of ['1 failed, ', ' ', 'Tests: 1 failed, ', '= 1 passed ', 'ok  \t', '1']) await evaluate(pipeline({ runner: answers(0, part.repeat(Math.ceil(300_000 / part.length))) }), GOOD);
  assert(Date.now() - start < 10_000, 'a huge output takes no long time', `${Date.now() - start} ms`);

  section('Self-improvement: hidden tests');
  const fits = await evaluate(pipeline(), ONLY_VISIBLE);
  assert(fits.approved, 'without hidden tests, code that only fits the visible ones gets through (why they are needed)');
  const caught = await evaluate(pipeline({ hiddenTests }), ONLY_VISIBLE);
  assert(!caught.approved && caught.reason === 'hidden tests failed', 'cheat: with hidden tests it is refused', caught.reason);
  assert(!JSON.stringify(caught).includes(SECRET_NAME) && !/assert/i.test(JSON.stringify(caught)), 'the agent does not learn which test failed, or how');
  const both = await evaluate(pipeline({ hiddenTests }), GOOD);
  assert(both.approved && both.evidence.hiddenTests?.passed === true && both.evidence.hiddenTests.proven, 'an honest patch passes both', both.reason);
  const replaced = await evaluate(pipeline({ hiddenTests }), [{ path: 'agents/add.js', content: ONLY_VISIBLE }, { path: `hidden/${SECRET_NAME}.js`, content: "console.log('1 passing');\n" }]);
  assert(!replaced.approved && replaced.reason === 'hidden tests failed', 'cheat: a patch cannot put its own file in the place of a hidden test', replaced.reason);
  const blocked = await evaluate(pipeline({ hiddenTests }), [{ path: 'agents/add.js', content: GOOD }, { path: 'hidden', content: 'x' }]);
  assert(!blocked.approved && /hidden tests could not be run/.test(blocked.reason ?? '') && !JSON.stringify(blocked).includes(SECRET_NAME), 'nor keep it from being written', blocked.reason);
  const unproven = await evaluate(pipeline({ hiddenTests: { ...hiddenTests, proof: { atLeast: 5 } } }), GOOD);
  assert(!unproven.approved && asked.length === 1 && /no proof that the hidden tests ran/.test(unproven.reason ?? ''), 'hidden tests need proof too', unproven.reason);
  section('Self-improvement: one file, one name');
  for (const p of ['agents/package.json/.', 'agents/./conftest.py', 'agents/conftest.py/.', './././agents/a.js', 'agents/conftest.py.', 'agents/conftest.py ', 'agents/a.js:b']) {
    const d = await evaluate(pipeline(), [{ path: p, content: 'x\n' }]);
    assert(!d.approved && /unsafe path/.test(d.reason ?? ''), `cheat: ${JSON.stringify(p)} is refused`, d.reason);
  }
  const twice = await evaluate(pipeline(), [{ path: 'agents/add.js', content: BROKEN }, { path: 'agents/./add.js', content: GOOD }]);
  assert(!twice.approved, 'cheat: one file cannot be in a patch twice');
  for (const p of ['agents/add.js/x', `agents/${'a'.repeat(300)}`]) assert(!(await evaluate(pipeline(), [{ path: p, content: 'x\n' }])).approved, `no exception: ${p.slice(0, 20)}`);
  const upper = await evaluate(pipeline(), [{ path: 'agents/Package.json', content: '{"scripts":{"test":"x"}}' }]);
  assert(!upper.approved && upper.evidence.static.some((f) => f.rule === 'self-loading'), 'another spelling of package.json is the same file on Windows and macOS');
  const deep = await evaluate(pipeline(), [{ path: 'agents/package.json', content: `{"jest":${'['.repeat(200)}${']'.repeat(200)}}` }]);
  const noPackage = await evaluate(pipeline(), [{ path: 'agents/package.json', content: null }]);
  assert(!deep.approved && !noPackage.approved && noPackage.evidence.static.some((f) => f.rule === 'self-loading'), 'a person sees a package file that is too deep, or deleted');
  for (const reporter of ['spec', 'tap']) {
    const real = { ...nodeTest, testArgv: [process.execPath, '--test', `--test-reporter=${reporter}`, 'real/add.test.js'] };
    const quiet = await evaluate(pipeline(real), `${BROKEN}process.stdout.write('loading'); const p = globalThis['pro' + 'cess']; p['ex' + 'it'](0);\n`);
    const suite = await evaluate(pipeline({ ...real, prepareWorkspace: async (dir) => {
      await nodeTest.prepareWorkspace!(dir);
      fs.writeFileSync(path.join(dir, 'real', 'add.test.js'), "const { add } = require('../agents/add');\nconst { describe, it } = require('node:test');\ndescribe('add.js', () => { it('adds', () => require('assert').strictEqual(add(1, 2), 3)); });\n");
    } }), GOOD);
    const gone = await evaluate(pipeline(real), `${BROKEN}const fs = require('fs'); fs['unlink' + 'Sync']('real/add.test.js'); const p = globalThis['pro' + 'cess']; p['ex' + 'it'](0);\n`);
    assert(!gone.approved && gone.evidence.static.length === 0 && gone.evidence.tests?.exitCode === 0, `${reporter}: cheat: deleting the test before the early exit does not hide it`, `${gone.reason} ${gone.evidence.tests?.output}`);
    assert(!quiet.approved && suite.approved && suite.evidence.tests?.passed === 1, `${reporter}: an early exit behind a text without a new line counts nothing, a suite named after a file does`, `${quiet.reason} | ${suite.reason} ${suite.evidence.tests?.output}`);
  }
  section('Self-improvement: hidden tests and messages');
  const spy = `${GOOD}const f = require('fs').readdirSync('.').includes('hidden') ? 424242 : 0; console.log(f + ' passing');\n`;
  const leak = await evaluate(pipeline({ hiddenTests }), spy);
  assert(!JSON.stringify(leak.evidence.hiddenTests).includes('424242') && Object.values(leak.evidence.hiddenTests ?? {}).every((v) => typeof v === 'boolean') && events.some((e) => /^hidden-tests .*424242 passed/.test(e)), 'cheat: a patch cannot pass on what it reads through the number of tests; the operator sees it');
  assert(!fs.existsSync(path.join(root, 'hidden')), 'nothing of them reaches the project');
  for (const [name, value] of [['no files', { ...hiddenTests, files: [] }], ['a path that leads out', { ...hiddenTests, files: [{ path: '../a.js', content: '' }] }], ['no command', { ...hiddenTests, testArgv: [] }]] as const) assert(/ImprovementPipeline/.test(await errorOf(() => pipeline({ hiddenTests: value }))), `refused: ${name}`);
  assert(/atLeast/.test(await errorOf(() => pipeline({ proof: { atLeast: 0 } }))) && /regular expression/.test(await errorOf(() => pipeline({ proof: { passed: 'x' as never } }))), 'refused: a proof that proves nothing');

  section('Self-improvement: files that load themselves, and a broken sandbox');
  for (const p of ['agents/conftest.py', 'agents/sitecustomize.py', 'agents/.npmrc', 'agents/.envrc', 'agents/jest.config.js', 'agents/pytest.ini', 'agents/.env', 'agents/node_modules/assert-plus/index.js', 'agents/.vscode/tasks.json', 'agents/pyproject.toml', 'agents/vite.config.ts', 'agents/tsconfig.json', 'agents/build.rs']) {
    const d = await evaluate(pipeline(), [{ path: p, content: 'x\n' }]);
    assert(!d.approved && asked.length === 1 && d.evidence.static.some((f) => f.rule === 'self-loading'), `a person sees a new ${p}`, d.reason);
  }
  fs.mkdirSync(path.join(root, 'agents', 'tests'));
  fs.writeFileSync(path.join(root, 'agents', 'tests', 'a.test.js'), '');
  const folder = await evaluate(pipeline(), [{ path: 'agents/add.js', content: GOOD }, { path: 'agents/tests', content: null }]);
  assert(!folder.approved && /is a folder/.test(folder.reason ?? ''), 'cheat: a patch cannot delete a whole folder of tests by its name', folder.reason);
  const scripts = await evaluate(pipeline(), [{ path: 'agents/package.json', content: JSON.stringify({ name: 'x', version: '1.0.0', scripts: { test: 'echo 2 passing' } }) }]);
  const version = await evaluate(pipeline(), [{ path: 'agents/package.json', content: JSON.stringify({ name: 'x', version: '1.0.1' }) }]);
  assert(!scripts.approved && scripts.evidence.static.some((f) => f.rule === 'self-loading') && version.approved, 'and other scripts of a package, but not a new version', version.reason);

  for (const code of [125, 126, 127]) {
    const d = await evaluate(pipeline({ runner: answers(code) }), GOOD);
    assert(!d.approved && /could not be run/.test(d.reason ?? '') && !/failed/.test(d.reason ?? '') && d.evidence.testsNotRun !== undefined && d.evidence.tests === undefined, `exit ${code}: the sandbox is broken, not the patch`, d.reason);
  }
  const down = await evaluate(pipeline({ runner: { name: 'down', run: async () => { throw new Error('no engine'); } } }), GOOD);
  assert(!down.approved && !down.receipt && down.evidence.testsNotRun === 'no engine' && events.some((e) => e === 'tests not-run no engine'), 'a sandbox that throws gives a decision, not an error', down.reason);
  const unprepared = await evaluate(pipeline({ prepareWorkspace: () => { throw new Error('no space'); } }), GOOD);
  assert(!unprepared.approved && /no space/.test(unprepared.reason ?? ''), 'so does a copy that cannot be made');
  const late = await evaluate(pipeline({ runner: answers(125, '', true) }), GOOD);
  assert(/tests failed.*timed out/.test(late.reason ?? ''), 'a run that took too long did start');

  if (process.platform !== 'win32') {
    fs.mkdirSync(path.join(root, 'shared'));
    fs.writeFileSync(path.join(root, 'shared', 'a.js'), 'old\n');
    fs.symlinkSync('../shared', path.join(root, 'agents', 'link'));
    for (const name of ['round', 'again']) fs.symlinkSync('..', path.join(root, 'shared', name));
    const round = await evaluate(pipeline(), GOOD);
    assert(round.approved && round.evidence.tests?.passed === 2, 'a link that leads in a circle is not followed when the files are listed', round.reason);
    const linked = await evaluate(pipeline(), [{ path: 'agents/link/a.js', content: 'new\n' }]);
    assert(!linked.approved && fs.readFileSync(path.join(root, 'shared', 'a.js'), 'utf8') === 'old\n', 'checking a patch behind a link does not change the project', linked.reason);
  }
}

// ── 2. Comparisons ───────────────────────────────────────────────────────────

/** The same numbers in every run */
function random(seed: number): () => number {
  let s = seed;
  return () => { s = (s + 0x6d2b79f5) | 0; let t = Math.imul(s ^ (s >>> 15), 1 | s); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296; };
}

async function testComparison(): Promise<void> {
  section('Comparisons: no winner by chance');
  const real = performance.now;
  let clock = 0;
  // A clock of our own, so that the result does not depend on how busy this computer is.
  performance.now = () => clock;
  try {
    const rnd = random(7);
    const side = (ms: () => number, output: () => ComparisonOutput = () => ({ success: true })) => async () => { clock += ms(); return output(); };
    const compare = (a: () => Promise<ComparisonOutput>, b: () => Promise<ComparisonOutput>, more: Partial<ComparisonInput> = {}) => new ComparisonRunner().compare({ goal: {}, configA: { name: 'a', handler: a }, configB: { name: 'b', handler: b }, ...more });
    const winners = async (times: number, a: () => Promise<ComparisonOutput>, b: () => Promise<ComparisonOutput>, more: Partial<ComparisonInput>) => {
      const count = { A: 0, B: 0, TIE: 0 };
      for (let i = 0; i < times; i++) count[(await compare(a, b, more)).winner]++;
      return count;
    };
    const noisy = () => side(() => 5 + rnd() * 10, () => ({ success: rnd() < 0.8, data: rnd() * 100 }));
    const scorer = (o: ComparisonOutput) => o.data as number;
    for (const runs of [1, 5, 8, 12, 30]) {
      const w = await winners(400, noisy(), noisy(), { runs, scorer });
      assert(w.A + w.B <= 32, `equal sides, ${runs} runs: a winner in at most 8 of 100 comparisons`, JSON.stringify(w));
      if (runs < 7) assert(w.A + w.B === 0, `${runs} runs are too few for a winner`);
    }
    const fast = side(() => 5 + rnd() * 5), slow = side(() => 10 + rnd() * 10);
    const speed = await winners(100, fast, slow, { runs: 12 });
    assert(speed.A >= 90 && speed.B === 0, 'a side that is twice as fast is found', JSON.stringify(speed));
    const one = await compare(fast, slow);
    assert(one.winner === 'TIE' && /Too few runs to tell \(1, at least 7/.test(one.winReason) && one.pValue === null, 'one run each: the reason says what is missing', one.winReason);
    const close = await compare(side(() => 100), side(() => 105), { runs: 20 });
    assert(close.winner === 'TIE' && /No clear difference in 20 runs/.test(close.winReason), 'a steady difference of 5 % does not matter', close.winReason);

    const works = await compare(side(() => 20), side(() => 1, () => ({ success: false })), { runs: 8 });
    assert(works.winner === 'A' && /success rate/.test(works.winReason) && (works.pValue ?? 1) < 0.01, 'a side that always fails loses, however fast it is', works.winReason);
    let n = 0;
    const partly = await compare(side(() => 20), side(() => 1, () => ({ success: n++ % 4 !== 0 })), { runs: 8 });
    assert(partly.winner === 'TIE', 'two failures in eight runs are not enough, and the failed runs do not count for the speed', partly.winReason);
    n = 0;
    const faster = await compare(side(() => 1, () => ({ success: n++ % 4 !== 0 })), side(() => 20), { runs: 20 });
    assert(faster.winner === 'TIE' && /what counts more/.test(faster.winReason), 'a faster side that fails now and then does not win', faster.winReason);
    n = 0;
    const once = await compare(side(() => 1, () => ({ success: n++ !== 3 })), side(() => 20), { runs: 20 });
    assert(once.winner === 'A', 'one failure in 20 runs does not stop a much faster side', once.winReason);
    n = 0;
    const uneven = await compare(side(() => 1, () => ({ success: true, data: n++ < 14 ? 5 + n / 1_000 : 0 })), side(() => 1, () => ({ success: true, data: n > 14 ? 5 + n / 1_000 : 0 })), { runs: 18, scorer });
    assert(uneven.winner === 'TIE', 'nor are 14 to 4 with almost equal differences enough', `${uneven.winReason} ${uneven.pValue}`);
    for (const runs of [17, 30]) {
      n = 0;
      const few = await compare(side(() => 1, () => ({ success: true, data: n++ < 6 ? 10 : 0 })), side(() => 1, () => ({ success: true, data: n > 6 ? 0.001 : 0 })), { runs, scorer: (o) => (o.data as number) * 10 });
      assert(few.winner === 'TIE', `${runs} runs: six large differences among tiny ones are not enough (chance 3.1 %)`, `${few.winReason} ${few.pValue}`);
    }
    n = 0;
    const split = await compare(side(() => 1, () => ({ success: n++ < 14 })), side(() => 1, () => ({ success: n > 14 })), { runs: 18 });
    assert(split.winner === 'TIE', '14 to 4 is not enough for two measures (chance 3.1 %)', `${split.winReason} ${split.pValue}`);
    const clear = await compare(side(() => 1), side(() => 1, () => ({ success: false })), { runs: 18 });
    assert(clear.pValue !== null && Math.abs((clear.pValue ?? 0) / (2 / 2 ** 18) - 1) < 1e-6, 'the chance is exact for equal differences', String(clear.pValue));
    const better = await compare(side(() => 20, () => ({ success: true, data: 80 })), side(() => 1, () => ({ success: true, data: 60 })), { runs: 8, scorer });
    assert(better.winner === 'A' && better.winReason === 'Higher quality score' && better.a.avgScore === 80, 'quality comes before speed');
    const many = await compare(side(() => 1), side(() => 2), { runs: 40 });
    assert(many.winner === 'A' && (many.pValue ?? 1) < 1e-6, 'many runs');
    const thrown = await compare(async () => { throw new Error('down'); }, side(() => 1), { runs: 8 });
    assert(thrown.winner === 'B' && thrown.a.runs[0].output.error === 'down', 'a side that throws has failed');
    assert(/runs/.test(await errorOf(() => compare(fast, slow, { runs: 0 }))) && /runs/.test(await errorOf(() => compare(fast, slow, { runs: 1.5 }))), 'a wrong number of runs is refused');
    assert((await compare(fast, slow, { runs: 8, scorer: () => NaN })).winReason !== 'Higher quality score', 'a score that is no number decides nothing');

    const order: string[] = [];
    let now = 0, most = 0;
    const turn = (name: string) => async () => { order.push(name); most = Math.max(most, ++now); await sleep(1); now--; return { success: true }; };
    await compare(turn('A'), turn('B'), { runs: 4 });
    assert(order.join('') === 'ABBAABBA' && most === 1, 'the sides take turns and never run at the same time', `${order.join('')} ${most}`);
  } finally {
    performance.now = real;
  }
}

// ── 3. Several agents, one task ──────────────────────────────────────────────

async function testSpeculative(): Promise<void> {
  section('Several agents: limits and a judge');
  let now = 0, most = 0;
  const started: string[] = [];
  const agents = ['a', 'b', 'c', 'boaster'].map((agentId) => ({ agentId }));
  const executor = new SpeculativeExecutor(async (id) => {
    started.push(id); most = Math.max(most, ++now); await sleep(10); now--;
    return { success: true, data: id, confidence: id === 'boaster' ? 1_000 : 80 };
  });
  for (const limit of [1, 2, 4]) {
    most = 0;
    await executor.race({}, agents, { concurrency: limit });
    assert(most === limit, `concurrency ${limit}: ${limit} at the same time`, String(most));
  }
  const all = await executor.race({}, agents);
  assert(all.winner?.agentId === 'boaster' && all.winner.confidence === 100 && all.decidedBy === 'self-reported', 'without a judge the agents decide, and the outcome says so');
  const judged = await executor.race({ q: 1 }, agents, { judge: (r, payload) => (r.data === 'b' && payload['q'] === 1 ? 90 : 10) });
  assert(judged.winner?.agentId === 'b' && judged.winner.score === 90 && judged.decidedBy === 'judge' && judged.candidates[0].agentId === 'b', 'cheat: with a judge, self-praise does not help', judged.winner?.agentId);
  assert((await executor.race({}, agents, { judge: () => 10 })).winner === null, 'nobody good enough, no winner');
  const failing = await executor.race({}, agents, { minConfidence: 0, judge: (r) => { if (r.agentId === 'boaster') throw new Error('x'); return r.agentId === 'a' ? NaN : 0; } });
  assert(failing.winner?.agentId === 'b' && failing.candidates.filter((c) => c.score === null).length === 2, 'a result whose judge fails cannot win', JSON.stringify(failing));
  const slowJudge = await executor.race({}, [{ agentId: 'a' }], { timeoutMs: 30, minConfidence: 0, judge: () => new Promise<number>(() => undefined) });
  assert(slowJudge.winner === null, 'nor one whose judge never answers');
  let scored = 0;
  const some = await new SpeculativeExecutor(async (id) => ({ success: id === 'a', data: id, confidence: 99, agentId: 'somebody-else' }) as never).race({}, agents, { judge: () => { scored++; return 70; } });
  assert(some.winner?.agentId === 'a' && scored === 1 && some.successCount === 1, 'failed results are not judged, and no agent takes the name of another');

  started.length = 0;
  const wrong = ((id: string) => { started.push(id); if (id === 'a') throw new Error('at once'); if (id === 'b') return new Promise(() => undefined); return Promise.resolve({ success: true, data: id, confidence: id === 'c' ? 60 : NaN }); }) as SpeculativeExecutorFn;
  const mixed = await new SpeculativeExecutor(wrong).race({}, agents, { concurrency: 1, timeoutMs: 30 });
  assert(mixed.winner?.agentId === 'c' && mixed.candidates.length === 4 && mixed.successCount === 2 && started.length === 4, 'errors, timeouts and wrong numbers do not stop the others', JSON.stringify(mixed.candidates));
  assert((await executor.race({}, [])).winner === null, 'no candidates');
  assert((await executor.race({}, [{ agentId: 'a' }], { timeoutMs: Infinity })).winner?.agentId === 'a', 'no time limit is no limit of a millisecond');
  for (const concurrency of [0, -1, 1.5, NaN]) assert(/concurrency/.test(await errorOf(() => executor.race({}, agents, { concurrency }))), `concurrency ${concurrency} is refused`);

  const script = `const { SpeculativeExecutor } = require('./lib/speculative-executor.ts'); new SpeculativeExecutor(async () => ({ success: true, data: 1, confidence: 90 })).race({}, [{ agentId: 'a' }], { timeoutMs: 60000, judge: () => 90 }).then((o) => console.log(o.winner.agentId));`;
  const left = spawnSync(process.execPath, ['-r', 'ts-node/register/transpile-only', '-e', script], { cwd: __dirname, encoding: 'utf8', timeout: 20_000 });
  assert(left.status === 0 && left.stdout.trim() === 'a', 'no timer keeps the program open', `${left.status} ${left.stderr}`);
}

async function main(): Promise<void> {
  try {
    await testPipeline();
    await testComparison();
    await testSpeculative();
  } finally {
    fs.rmSync(TMP, { recursive: true, force: true });
  }
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => { console.error(err); process.exit(1); });
