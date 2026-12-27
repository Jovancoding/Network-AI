/**
 * test-plugin-pins.ts — every launcher and run instruction that fetches the
 * package names an exact version, and that version is the one being released.
 *
 * Plugin marketplaces (Claude Code, Gemini CLI, MCP registry) reject launchers
 * like `npx network-ai` or `network-ai@latest` because the code they run can
 * change after review. This suite fails a release that forgets to bump a pin.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFileSync, spawnSync } from 'child_process';

let passed = 0;
let failed = 0;
const failures: string[] = [];
function pass(label: string) { passed++; process.stdout.write(`  ✓ ${label}\n`); }
function fail(label: string, reason: string) { failed++; failures.push(`${label}: ${reason}`); process.stdout.write(`  ✗ ${label} — ${reason}\n`); }
function assert(cond: boolean, label: string, detail = '') { if (cond) pass(label); else fail(label, detail || 'assertion failed'); }
function section(name: string) { process.stdout.write(`\n${name}\n`); }

const root = __dirname;
const read = (rel: string) => fs.readFileSync(path.join(root, rel), 'utf8');
const json = <T = Record<string, unknown>>(rel: string) => JSON.parse(read(rel)) as T;
const version = json<{ version: string }>('package.json').version;
const PIN = `network-ai@${version}`;

function trackedFiles(): string[] {
  try {
    return execFileSync('git', ['ls-files'], { cwd: root, encoding: 'utf8' }).split('\n').filter(Boolean);
  } catch {
    return [];
  }
}

function testManifests(): void {
  section(`Launchers run ${PIN}`);
  const launcherArgs = (rel: string) => {
    const servers = json<{ mcpServers: Record<string, { command: string; args: string[] }> }>(rel).mcpServers;
    return servers['network-ai'];
  };
  for (const rel of ['.mcp.json', 'plugins/network-ai/.mcp.json', 'gemini-extension.json']) {
    const l = launcherArgs(rel);
    assert(l.command === 'npx' && l.args.includes(PIN) && !l.args.includes('network-ai'), `${rel} launches ${PIN}`, JSON.stringify(l.args));
  }
  const server = json<{ version: string; packages: { version: string; runtimeArguments: { value: string }[] }[] }>('server.json');
  assert(server.version === version && server.packages.every((p) => p.version === version), 'server.json versions match package.json');
  assert(server.packages.every((p) => p.runtimeArguments.some((a) => a.value === PIN)), `server.json runtime arguments pin ${PIN}`);
  assert(read('.codex/config.toml').includes(`"${PIN}"`), `.codex/config.toml pins ${PIN}`);

  section('Plugin and manifest versions match package.json');
  for (const rel of ['plugins/network-ai/.claude-plugin/plugin.json', 'gemini-extension.json', 'skill.json']) {
    assert(json<{ version: string }>(rel).version === version, `${rel} version is ${version}`);
  }
  const market = json<{ plugins?: { version?: string; source?: string }[]; metadata?: { version?: string } }>('.claude-plugin/marketplace.json');
  assert((market.plugins ?? []).every((p) => p.source === './plugins/network-ai'), 'marketplace.json points at plugins/network-ai');
  for (const rel of ['plugins/network-ai/README.md', 'plugins/network-ai/LICENSE', 'plugins/network-ai/.claude-plugin/icon.png']) {
    assert(fs.existsSync(path.join(root, rel)), `${rel} exists`);
  }
  const pluginFiles = trackedFiles().filter((f) => f.startsWith('plugins/network-ai/'));
  assert(pluginFiles.every((f) => /^(plugins\/network-ai\/)(\.claude-plugin\/(plugin\.json|icon\.png)|\.mcp\.json|README\.md|LICENSE|commands\/[a-z-]+\.md)$/.test(f)), 'the plugin folder holds only manifest, icon, MCP config, commands, README, and LICENSE', pluginFiles.join(', '));
  const marketVersions = [...(market.plugins ?? []).map((p) => p.version), market.metadata?.version].filter((v): v is string => typeof v === 'string');
  assert(marketVersions.length > 0 && marketVersions.every((v) => v === version), `.claude-plugin/marketplace.json versions are ${version}`, marketVersions.join(','));

  section('package.json scripts never fetch through npx');
  const scripts = json<{ scripts: Record<string, string> }>('package.json').scripts;
  const npxScripts = Object.entries(scripts).filter(([, v]) => /\bnpx\b/.test(v)).map(([k]) => k);
  assert(npxScripts.length === 0, 'no npm script uses npx (local bins are on PATH)', npxScripts.join(', '));
}

function testTextPins(): void {
  section('Run instructions pin the package everywhere');
  // Files that intentionally contain historical or test text.
  const skip = new Set(['CHANGELOG.md', 'package-lock.json', 'test-phase18.ts', 'test-plugin-pins.ts']);
  const files = trackedFiles().filter((f) => /\.(md|ts|js|json|ya?ml|toml|html)$/.test(f) && !skip.has(f));
  if (files.length === 0) {
    pass('skipped: git is not available to list tracked files');
    return;
  }
  const unpinned: string[] = [];
  const stale: string[] = [];
  const latest: string[] = [];
  for (const f of files) {
    let text: string;
    try {
      text = read(f);
    } catch {
      continue;
    }
    text.split('\n').forEach((line, i) => {
      if (/npx (?:-y )?(?:-p )?network-ai(?![-@\w])/.test(line) || /npx (?:-y )?network-ai-(?:server|console|dashboard)\b/.test(line)) unpinned.push(`${f}:${i + 1}`);
      if (/"-p",\s*"network-ai"/.test(line)) unpinned.push(`${f}:${i + 1}`);
      for (const m of line.matchAll(/(?:network-ai@|Network-AI\/v)(\d+\.\d+\.\d+)/g)) if (m[1] !== version) stale.push(`${f}:${i + 1} (${m[1]})`);
      if (/@latest\b/.test(line)) latest.push(`${f}:${i + 1}`);
    });
  }
  assert(unpinned.length === 0, 'no unpinned `npx network-ai…` launch', unpinned.slice(0, 10).join(', '));
  assert(stale.length === 0, `every network-ai@x.y.z pin is ${version}`, stale.slice(0, 10).join(', '));
  assert(latest.length === 0, 'no `@latest` anywhere', latest.slice(0, 10).join(', '));
}

function testClawHubTags(): void {
  section('ClawHub tags (offline)');
  // Loading the publish script must only export; it publishes when run directly.
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const { PUBLISH_TAGS, buildPublishArgs } = require('./scripts/clawhub-publish.js') as {
    PUBLISH_TAGS: string[];
    buildPublishArgs: (folder: string, version: string) => string[];
  };
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const { findTagProblems } = require('./scripts/clawhub-tags-check.js') as {
    findTagProblems: (record: unknown, expected: string) => string[];
  };
  const wanted = ['latest', 'audit', 'autogen', 'blackboard', 'crewai', 'langchain', 'mcp', 'multi-agent', 'orchestration', 'permissions', 'security', 'swarm'];
  assert(wanted.every((t) => PUBLISH_TAGS.includes(t)) && new Set(PUBLISH_TAGS).size === PUBLISH_TAGS.length, 'the publish list holds latest and the 11 keyword tags', PUBLISH_TAGS.join(','));
  const args = buildPublishArgs('stage', '8.0.1');
  assert(args[args.indexOf('--tags') + 1] === PUBLISH_TAGS.join(','), 'a publish passes every tag in the list', args.join(' '));

  const record = (tags: unknown) => ({ skill: { slug: 'network-ai', tags } });
  const all = (v: string, over: Record<string, unknown> = {}) => record({ ...Object.fromEntries(PUBLISH_TAGS.map((t) => [t, v])), ...over });

  assert(findTagProblems(all('8.0.1'), '8.0.1').length === 0, 'all tags on the current version pass');
  assert(findTagProblems(all('8.0.1', { latest: '8.0.2' }), '8.0.1').length === 0, 'a newer tag passes');

  const stale = findTagProblems(all('8.0.1', { swarm: '4.0.4', mcp: '8.0.0' }), '8.0.1');
  assert(stale.length === 2 && stale.some((p) => p.startsWith('swarm ')) && stale.some((p) => p.startsWith('mcp ')), 'every older tag is reported by name', stale.join('; '));
  assert(findTagProblems(all('8.0.1', { extra: '4.0.4' }), '8.0.1').length === 1, 'a stale tag outside the list is reported too');
  assert(findTagProblems(all('9.9.9'), '10.0.0').length === PUBLISH_TAGS.length, 'versions compare as numbers, not text');
  assert(findTagProblems(all('10.0.0'), '9.9.9').length === 0, 'a two-digit major version is newer than 9.x');

  const missing = findTagProblems(record({ latest: '8.0.1' }), '8.0.1');
  assert(missing.length === PUBLISH_TAGS.length - 1, 'every missing listed tag is reported', missing.join('; '));
  const okTags = all('8.0.1').skill.tags;
  for (const bad of [null, 'text', {}, { skill: null }, { skill: { slug: 'other', tags: okTags } }, record(undefined), record([])]) {
    assert(findTagProblems(bad, '8.0.1').length > 0, `an unreadable record fails: ${JSON.stringify(bad)?.slice(0, 50)}`);
  }
  for (const bad of [null, 'v8', '8.0']) {
    assert(findTagProblems(all('8.0.1', { swarm: bad }), '8.0.1').length === 1, `an unreadable tag version fails: ${JSON.stringify(bad)}`);
  }
  assert(findTagProblems(all('8.0.1'), 'next').length === 1, 'an unreadable skill.json version fails');

  const scripts = json<{ scripts: Record<string, string> }>('package.json').scripts;
  assert(scripts['clawhub:tags'] === 'node scripts/clawhub-tags-check.js', 'npm run clawhub:tags runs the check');
  const beforePublish = `${scripts['clawhub:check']} ${scripts['clawhub:publish']} ${scripts['prepublishOnly']}`;
  assert(!beforePublish.includes('clawhub-tags-check') && !beforePublish.includes('clawhub:tags'), 'the tag check never runs before a publish, when latest is still behind');
}

/** Runs run-tests.ts without running any suite. */
function runner(...args: string[]): { status: number | null; out: string } {
  const r = spawnSync(process.execPath, ['-r', 'ts-node/register/transpile-only', 'run-tests.ts', ...args], { cwd: root, encoding: 'utf8' });
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

function testSplitRun(): void {
  section('CI runs every suite, split over several machines');
  const suites = runner('--list').out.trim().split('\n').map((l) => l.trim());
  const ci = read('.github/workflows/ci.yml').replace(/\r\n/g, '\n');
  const shards = (/^ {8}shard: \[([\d, ]+)\]$/m.exec(ci)?.[1] ?? '').split(',').map((n) => Number(n));
  assert(shards.length > 1 && shards.every((n, i) => n === i + 1), 'ci.yml starts parts 1, 2, 3, ...', shards.join());
  assert(ci.includes(`--shard \${{ matrix.shard }}/${shards.length} --out suite-results.json`), `ci.yml splits into ${shards.length} parts`);
  const parts = shards.map((n) => runner('--shard', `${n}/${shards.length}`, '--list').out.trim().split('\n').map((l) => l.trim()));
  assert(suites.length > 60 && parts.flat().sort().join() === [...suites].sort().join(), 'every suite is in exactly one part');
  const job = (name: string) => new RegExp(`^  ${name}:\\n((?:(?: {4}.*)?\\n)+)`, 'm').exec(ci)?.[1] ?? '';
  assert(/^ {4}needs: suites$/m.test(job('test')) && /^ {4}if: always\(\)$/m.test(job('test')), 'the required test checks run even when a part failed');
  assert(job('test').includes('--verify suite-results') && job('test').includes('needs.suites.result'), 'the required test checks look at every part');
  assert(/^ {4}needs: \[test, build\]$/m.test(job('publish')), 'publishing waits for the tests and the build');
  assert(json<{ scripts: Record<string, string> }>('package.json').scripts['prepublishOnly'].endsWith('npm run test:all'), 'publishing runs every suite again, in one piece');

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'suite-results-'));
  const good = parts.map((p) => p.map((suite) => ({ suite, passed: 2, failed: 0, ok: true })));
  const verify = (saved: unknown[]) => {
    fs.rmSync(dir, { recursive: true, force: true });
    saved.forEach((part, i) => {
      fs.mkdirSync(path.join(dir, `part-${i}`), { recursive: true });
      fs.writeFileSync(path.join(dir, `part-${i}`, 'suite-results.json'), typeof part === 'string' ? part : JSON.stringify(part));
    });
    return runner('--verify', dir);
  };
  const altered = (change: object) => [[{ ...good[0][0], ...change }, ...good[0].slice(1)], ...good.slice(1)];
  const all = verify(good);
  assert(all.status === 0 && all.out.includes(`ALL ${suites.length * 2} TESTS PASSED`), 'complete results pass', all.out.slice(-300));
  const refused: [string, unknown[], string][] = [
    ['a missing part', good.slice(1), `${good[0][0].suite} did not run`],
    ['a missing suite', [good[0].slice(1), ...good.slice(1)], `${good[0][0].suite} did not run`],
    ['a suite that ran twice', [...good, [good[0][0]]], 'ran 2 times'],
    ['a failed check', altered({ failed: 1, ok: false }), `${good[0][0].suite} failed`],
    ['a suite that crashed', altered({ ok: false }), `${good[0][0].suite} failed`],
    ['an unknown suite', [...good, [{ ...good[0][0], suite: 'test-other.ts' }]], 'not a known suite'],
    ['a cut-off result file', [...good, '[{"suite":'], 'unreadable'],
  ];
  for (const [label, saved, message] of refused) {
    const r = verify(saved);
    assert(r.status === 1 && r.out.includes(message), `${label} fails the run`, r.out.slice(-300));
  }
  fs.rmSync(dir, { recursive: true, force: true });
  for (const bad of [['--shard', '5/4'], ['--shard', '0/4'], ['--shard'], ['--shards', '1/4']]) {
    assert(runner(...bad).status === 2, `${bad.join(' ')} is refused`);
  }
}

function main(): void {
  process.stdout.write(`Release pins — ${PIN}\n`);
  testManifests();
  testTextPins();
  testClawHubTags();
  testSplitRun();
  process.stdout.write(`\n${passed} passed, ${failed} failed\n`);
  if (failed > 0) {
    for (const f of failures) process.stdout.write(`  - ${f}\n`);
    process.exit(1);
  }
}

main();
