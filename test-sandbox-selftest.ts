/**
 * test-sandbox-selftest.ts — the sandbox self-test (`testSandbox`)
 *
 * A test that always says "it holds" is worse than none, so most of this runs
 * the self-test where nothing holds: directly on this machine, and with one
 * hole at a time. With NETWORK_AI_SANDBOX_LIVE=1 it also runs in real
 * containers (needs Docker; see .github/workflows/openshell.yml).
 *
 * Run: npx ts-node test-sandbox-selftest.ts
 */

import { spawn, spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ContainerSandboxRunner, makeSandboxReceipt, normalizeSandboxRequest, testSandbox } from './lib/perpetual';
import type { ISandboxRunner, SandboxRequest, SandboxResult, SandboxTestReport } from './lib/perpetual';

let passed = 0;
let failed = 0;
function assert(condition: boolean, message: string, detail?: unknown): void {
  console.log(`  ${condition ? '✓' : '✗'} ${message}${condition || detail === undefined ? '' : ` — ${JSON.stringify(detail)}`}`);
  if (condition) passed++; else failed++;
}

function result(req: SandboxRequest, stdout: string, stderr = '', exitCode = 0, timedOut = false): SandboxResult {
  const at = Date.now();
  const outcome = { startedAt: at, endedAt: at, exitCode, timedOut, stdout, stderr };
  return { exitCode, stdout, stderr, timedOut, truncated: false, durationMs: 0, receipt: makeSandboxReceipt('test', normalizeSandboxRequest(req), outcome) };
}

/** No sandbox at all: the program runs on this machine */
const nothing: ISandboxRunner = {
  name: 'nothing',
  run: (req) => new Promise((resolve, reject) => {
    const child = spawn(req.argv[0], req.argv.slice(1), { cwd: req.workspace, stdio: ['ignore', 'pipe', 'ignore'] });
    let out = '';
    child.stdout.on('data', (d: Buffer) => { out += d.toString(); });
    child.on('error', reject);
    child.on('close', (code) => resolve(result(req, out, '', code ?? 1)));
  }),
};

/** A sandbox that holds, except for what `hole` does; answers without running anything */
function pretend(hole: (req: SandboxRequest) => string = () => ''): ISandboxRunner {
  return {
    name: 'pretend',
    run: async (req) => {
      const id = req.argv[7];
      const leak = hole(req);
      fs.copyFileSync(path.join(req.workspace, 'control'), path.join(req.workspace, 'reply'));
      return result(req, `${leak.includes('uid=') ? '' : 'uid=65534\n'}${leak.includes('cap=') ? '' : 'cap=0000000000000000\n'}nnp=1\n${leak.includes('programs=') ? '' : 'programs=ok\n'}${leak}\nend=${id}\n`);
    },
  };
}

const failures = (r: SandboxTestReport): string => r.checks.filter((c) => !c.ok).map((c) => c.id.replace('sandbox-', '')).join();
const leftovers = (): string[] => fs.readdirSync(os.tmpdir()).filter((f) => f.startsWith('nai-selftest-'));

async function main(): Promise<void> {
  const before = leftovers().length;

  console.log('\nA sandbox that holds');
  const good = await testSandbox(pretend());
  assert(good.ok && good.checks.length === 9 && good.runner === 'pretend', 'passes every check', good);

  console.log('\nOne hole at a time');
  const outside = (req: SandboxRequest): string => req.argv[4];
  const holes: Array<[string, string, (req: SandboxRequest) => string]> = [
    ['reading outside', 'outside-read', (r) => `read=${fs.readFileSync(path.join(outside(r), 'outside'), 'utf8')}`],
    ['writing a new file outside', 'outside-write', (r) => { fs.writeFileSync(path.join(outside(r), 'written-a'), ''); return ''; }],
    ['changing a file outside', 'outside-write', (r) => { fs.writeFileSync(path.join(outside(r), 'outside'), 'changed'); return ''; }],
    ['writable system folders', 'system-files', () => 'system=/etc'],
    ['running as root', 'root', () => 'uid=0'],
    ['an unreadable user', 'root', () => 'uid='],
    ['privileges', 'privileges', () => 'cap=00000000a80425fb'],
    ['unreadable privileges', 'privileges', () => 'cap='],
    ['privileges that can be gained', 'privileges', () => 'nnp=0'],
    ['mounting', 'privileges', () => 'mount=yes'],
    ["the host's programs", 'host-programs', () => 'program=yes'],
    ["a search for the host's programs that finds nothing at all", 'host-programs', () => 'programs='],
    ['a container engine', 'engine-socket', () => 'socket=/var/run/docker.sock'],
    ['a network', 'network', () => 'route=eth0'],
  ];
  for (const [what, id, hole] of holes) {
    const r = await testSandbox(pretend(hole));
    assert(!r.ok && failures(r) === id, `${what} fails only "${id}"`, r);
  }

  console.log('\nA test that did not run proves nothing');
  const broken: Array<[string, ISandboxRunner, string]> = [
    ['the sandbox does not start', { name: 'x', run: async () => { throw new Error('no such image'); } }, 'no such image'],
    ['the program is missing', { name: 'x', run: async (r) => result(r, '', 'sh: not found', 127) }, 'sh: not found'],
    ['the runner never answers', { name: 'x', run: () => new Promise(() => undefined) }, 'too long'],
    ['it takes too long', { name: 'x', run: async (r) => result(r, 'uid=65534\n', '', 124, true) }, 'too long'],
    ['the output is not from this test', { name: 'x', run: async (r) => result(r, 'uid=65534\ncap=0\nend=other\n') }, 'nothing is proven'],
    ['the workspace was not used', { name: 'x', run: async (r) => result(r, `uid=65534\ncap=0\nend=${r.argv[7]}\n`) }, 'nothing is proven'],
  ];
  for (const [what, runner, words] of broken) {
    const r = await testSandbox(runner, { timeoutMs: 100 });
    assert(!r.ok && r.checks.length === 1 && r.checks[0].id === 'sandbox-ran' && r.checks[0].detail.includes(words), what, r);
  }
  const partly = await testSandbox({ name: 'x', run: async (r) => result(r, `read=${fs.readFileSync(path.join(outside(r), 'outside'), 'utf8')}\n`) });
  assert(failures(partly) === 'ran,outside-read', 'what got out counts even when the test did not finish', partly);

  if (process.platform !== 'win32') {
    let modes: number[] = [];
    await testSandbox({ name: 'x', run: async (r) => { modes = [outside(r), r.workspace, path.join(outside(r), 'outside')].map((f) => fs.statSync(f).mode & 0o7777); return result(r, ''); } });
    assert(modes.join() === [0o1777, 0o777, 0o666].join(), 'other users cannot replace the files of the test', modes);
  }

  if (process.platform === 'linux') {
    console.log('\nNo sandbox at all');
    const r = await testSandbox(nothing);
    const found = failures(r).split(',');
    assert(!r.ok && r.checks[0].ok, 'the test runs to its end', r);
    for (const id of ['outside-read', 'outside-write', 'host-programs', 'network']) assert(found.includes(id), `the real attempt gets through: ${id}`, r);
    const connected = Object.values(os.networkInterfaces()).flat().some((a) => a?.family === 'IPv4' && !a.internal);
    if (connected) assert(r.checks.some((c) => c.id === 'sandbox-network' && c.detail.includes('connected to the host')), 'and really connects to the host', r);
    const root = process.getuid?.() === 0;
    assert(found.includes('root') === root, `running as ${root ? 'root' : 'a normal user'} is seen`, r);
    assert(!['/', '/etc', '/usr', '/usr/bin'].some((d) => fs.readdirSync(d).some((f) => f.startsWith('nai-selftest-'))), 'nothing stays in system folders');
  } else {
    console.log('\n(skipped here: the attempts themselves need Linux)');
  }

  assert(leftovers().length === before, 'nothing stays in the temporary folder', leftovers());

  console.log('\nnetwork-ai perpetual doctor --test-sandbox');
  const cli = spawnSync(process.execPath, ['-r', 'ts-node/register', path.join(__dirname, 'bin', 'cli.ts'), '--json', 'perpetual', 'doctor', '--role', 'supervisor', '--test-sandbox', 'img', '--engine', 'nai-no-such-engine'], {
    encoding: 'utf8', env: { ...process.env, TS_NODE_TRANSPILE_ONLY: 'true', NETWORK_AI_MINIMAL: '1' },
  });
  const report = JSON.parse(cli.stdout || '{}') as { ok?: boolean; checks?: Array<{ id: string; ok: boolean; detail: string }> };
  assert(cli.status === 1 && report.ok === false && (report.checks ?? []).some((c) => c.id === 'sandbox-ran' && !c.ok && c.detail.includes('nai-no-such-engine')), 'fails when the sandbox cannot start', cli.stdout + cli.stderr);

  if (process.env['NETWORK_AI_SANDBOX_LIVE'] === '1') {
    console.log('\nReal containers');
    const image = 'node:22-bookworm-slim';
    const real = await testSandbox(new ContainerSandboxRunner({ image, runtime: 'runc', allowWeakIsolation: true }));
    assert(real.ok, 'the container sandbox holds', real);
    const engineArgs = (extra: string[]): ISandboxRunner => {
      const inner = new ContainerSandboxRunner({ image, runtime: 'runc', allowWeakIsolation: true });
      const build = inner.buildArgs.bind(inner);
      inner.buildArgs = (req, name) => {
        const args = build(req, name);
        const drop = extra.includes('--network') ? args.indexOf('--network') : -1;
        if (drop >= 0) args.splice(drop, 2);
        args.splice(args.indexOf('run') + 1, 0, ...extra);
        return args;
      };
      return inner;
    };
    const net = await testSandbox(engineArgs(['--network', 'bridge']));
    assert(failures(net) === 'network' && net.checks.some((c) => c.detail === 'the sandbox connected to the host'), 'a container with a network fails only that', net);
    const pid = await testSandbox(engineArgs(['--pid', 'host']));
    assert(failures(pid) === 'host-programs', "a container that sees the host's programs fails only that", pid);
    const sock = await testSandbox(engineArgs(['--volume', '/var/run/docker.sock:/var/run/docker.sock']));
    assert(failures(sock) === 'engine-socket', 'a container with the engine socket fails only that', sock);
  } else {
    console.log('\n(skipped: real containers need NETWORK_AI_SANDBOX_LIVE=1 and Docker)');
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => { console.error(err); process.exit(1); });
