/**
 * test-openshell.ts — NemoClawAdapter against the real OpenShell
 *
 * test-nemoclaw.ts uses a stand-in, so it can't notice when OpenShell changes.
 * This suite creates real sandboxes. It needs a running OpenShell gateway with
 * Docker and `openshell` on PATH, and runs only with NETWORK_AI_OPENSHELL_LIVE=1
 * (see .github/workflows/openshell.yml).
 *
 * Run: NETWORK_AI_OPENSHELL_LIVE=1 npx ts-node test-openshell.ts
 */

import { createServer } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { NemoClawAdapter } from './adapters/nemoclaw-adapter';
import type { NemoClawAgentConfig, NetworkPolicy } from './adapters/nemoclaw-adapter';
import type { AgentContext, AgentPayload, AgentResult } from './types/agent-adapter';

let passed = 0;
let failed = 0;

function assert(condition: boolean, message: string, detail?: unknown): void {
  console.log(`  ${condition ? '\x1b[32m[v]' : '\x1b[31m[x]'}\x1b[0m ${message}`);
  if (condition) passed++;
  else {
    failed++;
    if (detail !== undefined) console.log(`      ${typeof detail === 'string' ? detail : JSON.stringify(detail)}`);
  }
}

const IMAGE = 'node:22-bookworm-slim';
const NODE = '/usr/local/bin/node';
const context: AgentContext = { agentId: 'test', taskId: 'live' };

/** Prints what the program was given, and what each request got: a status, or "failed" */
const AGENT = `
const [,, ...rest] = process.argv;
const out = { params: rest, key: process.env.API_KEY, context: process.env.NETWORK_AI_CONTEXT, got: {} };
(async () => {
  for (const [method, url] of JSON.parse(process.env.REQUESTS || '[]')) {
    try { out.got[method + ' ' + new URL(url).pathname] = (await fetch(url, { method })).status; }
    catch { out.got[method + ' ' + new URL(url).pathname] = 'failed'; }
  }
  console.log(JSON.stringify(out));
})();`;

interface Answer {
  params: string[];
  key?: string;
  context?: string;
  got: Record<string, number | string>;
}

async function run(): Promise<void> {
  const id = randomBytes(4).toString('hex');
  const name = (part: string): string => `nai-${part}-${id}`;
  const adapter = new NemoClawAdapter();
  await adapter.initialize({ options: { sandboxImage: IMAGE } });

  const reached: string[] = [];
  const server = createServer((req, res) => { reached.push(`${req.method} ${req.url}`); res.end('ok'); });
  await new Promise<void>(resolve => server.listen(0, '0.0.0.0', resolve));
  const port = (server.address() as AddressInfo).port;
  const url = (path: string): string => `http://host.openshell.internal:${port}${path}`;
  const requests = JSON.stringify([['POST', url('/mcp')], ['GET', url('/sse')], ['POST', url('/other')]]);

  const agent = (agentId: string, config: Partial<NemoClawAgentConfig>): void => adapter.registerSandboxAgent(agentId, {
    sandboxName: name(agentId),
    ...config,
  });
  const ask = (agentId: string, payload: Partial<AgentPayload> = {}): Promise<AgentResult> =>
    adapter.executeAgent(agentId, { action: 'run', params: {}, ...payload }, context);
  const nodeAgent = `node -e "${AGENT.replace(/"/g, '\'').replace(/\n/g, ' ')}"`;
  const mcp = (binary: string): NetworkPolicy => NemoClawAdapter.mcpServerPolicy([binary], undefined, port);

  const made: string[] = [];
  try {
    console.log('\n> An agent with network rules');
    const secret = randomBytes(12).toString('hex');
    made.push(name('ruled'));
    agent('ruled', { command: nodeAgent, policies: [mcp(NODE)], env: { API_KEY: secret, REQUESTS: requests } });
    const ruled = await ask('ruled', { blackboardSnapshot: { note: "it's here" } });
    const a = ruled.data as Answer;
    assert(ruled.success, 'the sandbox starts and the agent runs', ruled.error);
    assert(a?.key === secret, 'the environment of the agent arrives');
    assert(JSON.parse(a?.context ?? '{}').note === "it's here", 'the blackboard snapshot arrives', a?.context);
    assert(a?.got?.['POST /mcp'] === 200 && a.got['GET /sse'] === 200, 'the requests of the MCP rule go through on the first run', a?.got);
    assert(a?.got?.['POST /other'] === 403 && !reached.includes('POST /other'), 'another request to the same server is refused', a?.got);

    console.log('\n> Rules hold for the named programs only');
    made.push(name('other'));
    agent('other', { command: nodeAgent, policies: [mcp('/usr/bin/true')], env: { REQUESTS: requests } });
    reached.length = 0;
    const other = await ask('other');
    assert(other.success && reached.length === 0, 'a program that the rule does not name reaches nothing', other);

    console.log('\n> An agent without rules');
    made.push(name('closed'));
    agent('closed', { policies: [], env: { REQUESTS: requests } });
    const params = { text: 'it\'s "quoted" $HOME; ls', list: [1] };
    const echoed = await ask('closed', { action: `node -p process.argv[2] --`, params });
    assert(echoed.success && JSON.stringify(echoed.data) === JSON.stringify(params), 'parameters with quotes arrive unchanged', echoed);
    reached.length = 0;
    await adapter.execInSandbox(name('closed'), nodeAgent);
    assert(reached.length === 0, 'an empty list of rules allows no network');
    const direct = await adapter.execInSandbox(name('closed'), `bash -c '(exec 3<>/dev/tcp/1.1.1.1/443) 2>/dev/null && echo open || echo closed'`);
    assert(direct.trim() === 'closed', 'a direct connection is refused', direct);
    const files = await adapter.execInSandbox(name('closed'), `sh -c 'ls /root >/dev/null 2>&1 && echo read; (: > /etc/nai) 2>/dev/null && echo wrote; echo ok > /tmp/a && cat /tmp/a'`);
    assert(files.trim() === 'ok', 'only the allowed folders can be used', files);

    console.log('\n> Changing the rules of a running sandbox');
    await adapter.applyPolicies(name('closed'), [mcp(NODE)]);
    const opened = JSON.parse(await adapter.execInSandbox(name('closed'), nodeAgent, { REQUESTS: requests })) as Answer;
    assert(opened.got['POST /mcp'] === 200, 'new rules are in force when applyPolicies returns', opened.got);
    const again = new NemoClawAdapter();
    again.registerSandboxAgent('again', { sandboxName: name('closed'), command: nodeAgent, policies: [], env: { REQUESTS: requests } });
    const second = await again.executeAgent('again', { action: 'run', params: {} }, context);
    assert(second.success && (second.data as Answer).got['POST /mcp'] !== 200, 'an agent that finds the sandbox gets its own rules, not the old ones', second);

    console.log('\n> A policy for the whole gateway');
    const { execFileSync } = await import('node:child_process');
    const dir = mkdtempSync(join(tmpdir(), 'nai-global-'));
    try {
      writeFileSync(join(dir, 'policy.json'), JSON.stringify({ version: 1, network_policies: {} }));
      execFileSync('openshell', ['policy', 'set', '--global', '--policy', join(dir, 'policy.json'), '--yes'], { stdio: 'ignore' });
      const under = await ask('ruled');
      assert(!under.success && (under.error?.message.includes('global policy') ?? false), 'replaces the rules of the agent, so the agent does not run', under);
    } finally {
      execFileSync('openshell', ['policy', 'delete', '--global', '--yes'], { stdio: 'ignore' });
      rmSync(dir, { recursive: true, force: true });
    }

    console.log('\n> Errors');
    const secretArg = randomBytes(12).toString('hex');
    let message = '';
    try { await adapter.execInSandbox(name('closed'), `sh -c 'echo broken >&2; exit 7'`, { TOKEN: secretArg }); } catch (e) { message = (e as Error).message; }
    assert(message.includes('(7)') && message.includes('broken') && !message.includes(secretArg), 'a failing program is reported without its environment', message);
    const started = Date.now();
    message = '';
    try { await adapter.execInSandbox(name('closed'), 'sleep 30', undefined, 2_000); } catch (e) { message = (e as Error).message; }
    assert(message !== '' && Date.now() - started < 12_000, 'a program that takes too long is not waited for', message);

    console.log('\n> Stopping and removing');
    execFileSync('openshell', ['sandbox', 'stop', name('ruled')], { stdio: 'ignore' });
    const restarted = await ask('ruled');
    assert(restarted.success && (restarted.data as Answer).got['POST /mcp'] === 200, 'a stopped sandbox is started again on the next run', restarted);
    const newestPolicy = (): string => execFileSync('openshell', ['policy', 'list', name('ruled'), '-o', 'json', '--page-size', '1'], { encoding: 'utf8' });
    const rulesBefore = newestPolicy();
    const repeated = await ask('ruled');
    assert(repeated.success && newestPolicy() === rulesBefore, 'a run without changes sets no new rules', newestPolicy());
    await new NemoClawAdapter().applyPolicies(name('ruled'), []);
    const own = await ask('ruled');
    assert(own.success && (own.data as Answer).got['POST /mcp'] === 200, 'rules changed by another program are set again before the next run', own);

    console.log('\n> Forwarded ports');
    const free = createServer();
    await new Promise<void>(resolve => free.listen(0, '127.0.0.1', resolve));
    const forwarded = (free.address() as AddressInfo).port;
    await new Promise(resolve => free.close(resolve));
    const forwards = (): string => execFileSync('openshell', ['forward', 'list'], { encoding: 'utf8' });
    for (const round of ['first', 'second']) {
      // A new adapter does not know which ports are forwarded already
      const other = new NemoClawAdapter();
      const status = await other.createSandbox(name('ruled'), IMAGE, [forwarded]);
      assert(status.state === 'running' && forwards().includes(String(forwarded)), `an existing sandbox gets its forwarded port (${round} time)`, forwards());
    }
    await adapter.destroySandbox(name('ruled'));
    const recreated = await ask('ruled');
    assert(recreated.success && (recreated.data as Answer).key === secret, 'a removed sandbox is created again', recreated.error);
    await adapter.destroySandbox(name('ruled'));
    let state = '';
    for (let i = 0; i < 40 && state !== 'unknown'; i++) {
      state = (await adapter.getSandboxStatus(name('ruled'))).state;
      if (state !== 'unknown') await new Promise(r => setTimeout(r, 500));
    }
    assert(state === 'unknown', 'destroySandbox removes it', state);
  } finally {
    for (const sandbox of made) await adapter.destroySandbox(sandbox).catch(() => undefined);
    server.close();
    server.closeAllConnections();
  }
}

if (process.env['NETWORK_AI_OPENSHELL_LIVE'] !== '1') {
  console.log('Skipped: set NETWORK_AI_OPENSHELL_LIVE=1 on a machine with a running OpenShell gateway.');
} else {
  run()
    .catch((err) => { console.error(err); failed++; })
    .finally(() => {
      console.log(`\nResults: ${passed} passed, ${failed} failed`);
      process.exit(failed > 0 ? 1 : 0);
    });
}
