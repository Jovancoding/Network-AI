/**
 * test-nemoclaw.ts — NemoClaw Adapter Test Suite
 *
 * Tests:
 *   - NemoClawAdapter initialisation and lifecycle
 *   - registerSandboxAgent() registration and validation
 *   - executeAgent() — sandbox execution via mock executor
 *   - executeAgent() — unregistered agent returns error result
 *   - executeAgent() — executor throws, returns error result
 *   - Sandbox lifecycle (create, status, destroy)
 *   - Network policy file: contents, refusals, given at creation
 *   - Commands as OpenShell 0.1.14 accepts them, untested versions
 *   - Handoff and blackboard snapshot forwarding
 *   - Static policy presets (mcpServerPolicy, nvidiaPolicy)
 *   - Capabilities / listAgents
 *   - Multiple agents on same adapter
 *   - Type exports (smoke check)
 *
 * OpenShell is a stand-in here; test-openshell.ts uses the real one.
 *
 * Run: npx ts-node test-nemoclaw.ts
 */

import { NemoClawAdapter } from './adapters/nemoclaw-adapter';
import type {
  NemoClawAgentConfig,
  OpenShellExecutor,
  SandboxState,
  SandboxStatus,
  NetworkPolicy,
  PolicyEndpoint,
} from './adapters/nemoclaw-adapter';
import type { AgentPayload, AgentContext } from './types/agent-adapter';
import { randomBytes } from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

// ─── Colours ─────────────────────────────────────────────────────────────────

const c = {
  green: '\x1b[32m',
  red:   '\x1b[31m',
  cyan:  '\x1b[36m',
  bold:  '\x1b[1m',
  reset: '\x1b[0m',
};

let passed = 0;
let failed = 0;

function assert(condition: boolean, message: string): void {
  if (condition) {
    console.log(`  ${c.green}[v]${c.reset} ${message}`);
    passed++;
  } else {
    console.log(`  ${c.red}[x]${c.reset} ${message}`);
    failed++;
  }
}

function section(title: string): void {
  console.log(`\n${c.cyan}${c.bold}> ${title}${c.reset}`);
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

const defaultPayload: AgentPayload = {
  action: 'analyze',
  params: { topic: 'security audit', depth: 'thorough' },
};

const defaultContext: AgentContext = {
  agentId: 'test-caller',
  taskId: 'task-001',
  sessionId: 'sess-001',
};

/** Build a mock OpenShell executor that captures calls and returns configurable responses */
function makeMockExecutor(responses?: Record<string, string>): OpenShellExecutor & {
  calls: Array<{ subcommand: string; args: string[]; options?: Record<string, unknown>; policy?: string }>;
} {
  const calls: Array<{ subcommand: string; args: string[]; options?: Record<string, unknown>; policy?: string }> = [];
  // As OpenShell does it: a policy with new content gets the next version
  let version = 1;
  let content: string | undefined;

  const executor: OpenShellExecutor & { calls: typeof calls } = async (subcommand, args, options) => {
    // The policy file exists only during the call
    const file = args.includes('--policy') ? args[args.indexOf('--policy') + 1] : undefined;
    const policy = file ? fs.readFileSync(file, 'utf8') : undefined;
    calls.push({ subcommand, args, options: options as Record<string, unknown>, ...(policy === undefined ? {} : { policy }) });
    if (subcommand === 'policy' && args[0] === 'set' && policy !== content) { content = policy; version++; }

    // Match response by subcommand + first arg
    const key = `${subcommand}:${args[0] ?? ''}`;
    if (responses?.[key]) return responses[key];

    // Default responses for sandbox operations
    if (subcommand === 'sandbox' && args[0] === 'get') {
      return JSON.stringify({ phase: 'Ready', id: 'sb-1', current_policy_version: version });
    }
    if (subcommand === 'sandbox' && args[0] === 'create') {
      return 'sandbox created';
    }
    if (subcommand === 'sandbox' && args[0] === 'exec') {
      return 'command output';
    }
    if (subcommand === 'sandbox' && args[0] === 'delete') {
      return 'sandbox deleted';
    }
    if (subcommand === 'policy' && args[0] === 'list') {
      return JSON.stringify({ revisions: [{ version, status: 'loaded' }] });
    }
    if (subcommand === 'policy') {
      return 'policy applied';
    }

    return '';
  };

  executor.calls = calls;
  return executor;
}

/** The environment that `sandbox exec` gives to the program */
function envOf(args: string[] | undefined): Record<string, string> {
  const env: Record<string, string> = {};
  args?.forEach((arg, i) => {
    if (arg === '--env') env[args[i + 1].slice(0, args[i + 1].indexOf('='))] = args[i + 1].slice(args[i + 1].indexOf('=') + 1);
  });
  return env;
}

/** An OpenShell stand-in that knows no sandbox until one is created */
function makeFreshExecutor(phases: string[] = ['Ready']): ReturnType<typeof makeMockExecutor> {
  const inner = makeMockExecutor();
  let exists = false;
  let made = 0;
  const executor = (async (subcommand, args, options) => {
    const output = await inner(subcommand, args, options);
    if (subcommand !== 'sandbox') return output;
    if (args[0] === 'create') { exists = true; made++; }
    if (args[0] === 'delete') exists = false;
    if (args[0] !== 'get') return output;
    if (!exists) throw new Error('sandbox not found');
    return JSON.stringify({ phase: phases.length > 1 ? phases.shift() : phases[0], id: `sb-${made}`, current_policy_version: 1 });
  }) as ReturnType<typeof makeMockExecutor>;
  executor.calls = inner.calls;
  return executor;
}

// ─── Tests ───────────────────────────────────────────────────────────────────

async function runTests(): Promise<void> {

  // ── 1. Lifecycle ────────────────────────────────────────────────────────────
  section('1. Lifecycle');

  const adapter = new NemoClawAdapter();
  assert(adapter.name === 'nemoclaw', 'name is "nemoclaw"');
  assert(adapter.version === '2.0.0', 'version is 2.0.0');
  assert(!adapter.isReady(), 'not ready before initialize()');

  const mockExec = makeMockExecutor();
  await adapter.initialize({ options: { executor: mockExec } });
  assert(adapter.isReady(), 'ready after initialize()');

  const health = await adapter.healthCheck();
  assert(health.healthy === true, 'healthCheck() returns healthy');

  await adapter.shutdown();
  assert(!adapter.isReady(), 'not ready after shutdown()');

  // ── 2. Registration ─────────────────────────────────────────────────────────
  section('2. Registration');

  const a2 = new NemoClawAdapter();
  const exec2 = makeMockExecutor();
  await a2.initialize({ options: { executor: exec2 } });

  a2.registerSandboxAgent('worker-1', { sandboxName: 'test-sandbox' });
  const agents = await a2.listAgents();
  assert(agents.length === 1, 'listAgents() returns 1 agent');
  assert(agents[0].id === 'worker-1', 'agent id is "worker-1"');
  assert(await a2.isAgentAvailable('worker-1'), 'isAgentAvailable() true for registered agent');
  assert(!(await a2.isAgentAvailable('ghost')), 'isAgentAvailable() false for unknown agent');

  // ── 3. Registration validation ──────────────────────────────────────────────
  section('3. Registration validation — sandboxName required');

  const a3 = new NemoClawAdapter();
  await a3.initialize({ options: { executor: makeMockExecutor() } });

  let threw = false;
  try {
    a3.registerSandboxAgent('bad-agent', { sandboxName: '' });
  } catch (e) {
    threw = true;
    assert(e instanceof Error && e.message.includes('sandboxName'), 'error mentions sandboxName');
  }
  assert(threw, 'registering with empty sandboxName throws');

  // ── 4. Execute agent — sandbox execution via mock executor ────────────────
  section('4. Execute agent — sandbox execution');

  const exec4 = makeMockExecutor({
    'sandbox:exec': JSON.stringify({ result: 'analysis complete', score: 95 }),
  });
  const a4 = new NemoClawAdapter();
  await a4.initialize({ options: { executor: exec4 } });
  a4.registerSandboxAgent('analyst', { sandboxName: 'analysis-sandbox' });

  const r4 = await a4.executeAgent('analyst', defaultPayload, defaultContext);
  assert(r4.success === true, 'execution returns success=true');
  assert(typeof r4.data === 'object' && r4.data !== null, 'result.data is an object');
  const d4 = r4.data as Record<string, unknown>;
  assert(d4['result'] === 'analysis complete', 'result.data contains parsed JSON output');
  assert(d4['score'] === 95, 'result.data.score is 95');
  assert(r4.metadata?.['adapter'] === 'nemoclaw', 'metadata.adapter is "nemoclaw"');
  assert(typeof r4.metadata?.executionTimeMs === 'number', 'metadata.executionTimeMs present');

  // Verify sandbox was created first, then command executed
  assert(exec4.calls.length >= 2, 'at least 2 executor calls (create check + exec)');
  const connectCall = exec4.calls.find(c => c.subcommand === 'sandbox' && c.args[0] === 'exec');
  assert(connectCall !== undefined, 'sandbox exec was called');
  assert(connectCall?.args.includes('analysis-sandbox') ?? false, 'exec targets correct sandbox');

  // ── 5. Execute agent — plain text output ──────────────────────────────────
  section('5. Execute agent — plain text output');

  const exec5 = makeMockExecutor({
    'sandbox:exec': 'Hello from the sandbox!',
  });
  const a5 = new NemoClawAdapter();
  await a5.initialize({ options: { executor: exec5 } });
  a5.registerSandboxAgent('greeter', { sandboxName: 'greet-sandbox' });

  const r5 = await a5.executeAgent('greeter', { action: 'greet', params: {} }, defaultContext);
  assert(r5.success === true, 'plain text execution succeeds');
  assert(r5.data === 'Hello from the sandbox!', 'plain text output preserved');

  // ── 6. Execute agent — unregistered agent returns error ───────────────────
  section('6. Unregistered agent — error result');

  const a6 = new NemoClawAdapter();
  await a6.initialize({ options: { executor: makeMockExecutor() } });
  const r6 = await a6.executeAgent('ghost', defaultPayload, defaultContext);
  assert(r6.success === false, 'unregistered agent returns success=false');
  assert(r6.error?.code === 'AGENT_NOT_FOUND', 'error code is AGENT_NOT_FOUND');
  assert(r6.error?.message?.includes('ghost') ?? false, 'error message mentions agent id');
  assert(r6.metadata?.['adapter'] === 'nemoclaw', 'metadata.adapter is "nemoclaw"');

  // ── 7. Execute agent — executor throws ────────────────────────────────────
  section('7. Executor throws — error captured');

  const throwingExec: OpenShellExecutor = async () => {
    throw new Error('sandbox connection refused');
  };
  const a7 = new NemoClawAdapter();
  await a7.initialize({ options: { executor: throwingExec } });
  a7.registerSandboxAgent('broken', { sandboxName: 'broken-sandbox' });

  const r7 = await a7.executeAgent('broken', defaultPayload, defaultContext);
  assert(r7.success === false, 'executor error returns success=false');
  assert(r7.error?.code === 'NEMOCLAW_ERROR', 'error code is NEMOCLAW_ERROR');
  assert(r7.error?.message?.includes('sandbox connection refused') ?? false, 'error message propagated');
  assert(r7.error?.recoverable === true, 'error is recoverable');

  // ── 8. Sandbox lifecycle — create, status, destroy ────────────────────────
  section('8. Sandbox lifecycle');

  const exec8 = makeMockExecutor();
  const a8 = new NemoClawAdapter();
  await a8.initialize({ options: { executor: exec8 } });

  // Create
  const created = await a8.createSandbox('lifecycle-test', undefined, [8080, 3001]);
  assert(created.name === 'lifecycle-test', 'createSandbox returns correct name');
  assert(created.state === 'running', 'sandbox state is running');

  // Status
  const status = await a8.getSandboxStatus('lifecycle-test');
  assert(status.name === 'lifecycle-test', 'getSandboxStatus returns correct name');
  assert(status.state === 'running', 'status shows running');

  // Destroy
  await a8.destroySandbox('lifecycle-test');
  const deleteCall = exec8.calls.find(c => c.subcommand === 'sandbox' && c.args[0] === 'delete');
  assert(deleteCall !== undefined, 'destroySandbox calls sandbox delete');
  assert(deleteCall?.args.includes('lifecycle-test') ?? false, 'delete targets correct sandbox');
  assert(deleteCall?.args.length === 2, 'delete has no option that OpenShell refuses');

  // ── 9. Network policies applied during execution ──────────────────────────
  section('9. Network policies applied during execution');

  const exec9 = makeMockExecutor();
  const a9 = new NemoClawAdapter();
  await a9.initialize({ options: { executor: exec9 } });

  const policies: NetworkPolicy[] = [
    {
      name: 'nvidia',
      endpoints: [
        { host: 'api.nvidia.com', port: 443, tls: 'skip' },
      ],
      binaries: ['/usr/bin/python3'],
    },
    {
      name: 'mcp_server',
      endpoints: [
        { host: 'host.openshell.internal', port: 3001, protocol: 'rest', access: 'full' },
      ],
      binaries: ['/usr/bin/python3'],
    },
  ];

  a9.registerSandboxAgent('policy-agent', {
    sandboxName: 'policy-sandbox',
    policies,
  });

  await a9.executeAgent('policy-agent', defaultPayload, defaultContext);

  const policyCall = exec9.calls.find(c => c.subcommand === 'policy');
  assert(policyCall !== undefined, 'policy set was called during execution');

  // ── 10. Policy YAML generation — static mcpServerPolicy ──────────────────
  section('10. Static policy presets');

  const mcpPolicy = NemoClawAdapter.mcpServerPolicy(['/usr/bin/node'], 'mcp.internal', 4000);
  assert(mcpPolicy.name === 'network_ai_mcp', 'MCP policy name is "network_ai_mcp"');
  assert(mcpPolicy.endpoints.length === 1, 'MCP policy has 1 endpoint');
  assert(mcpPolicy.endpoints[0].host === 'mcp.internal', 'MCP policy host is correct');
  assert(mcpPolicy.endpoints[0].port === 4000, 'MCP policy port is correct');
  assert(mcpPolicy.endpoints[0].rules?.map(r => `${r.allow.method} ${r.allow.path}`).join() === 'GET /sse,GET /mcp,POST /mcp', 'MCP policy allows the addresses that the MCP server answers');
  assert(NemoClawAdapter.mcpServerPolicy(['/a']).endpoints[0].host === 'host.openshell.internal', "the default host is OpenShell's name for this computer");

  const nvidiaPolicy = NemoClawAdapter.nvidiaPolicy(['/usr/bin/python3']);
  assert(nvidiaPolicy.name === 'nvidia', 'NVIDIA policy name is "nvidia"');
  assert(nvidiaPolicy.endpoints.length === 2, 'NVIDIA policy has 2 endpoints');
  assert(nvidiaPolicy.endpoints[0].host === 'integrate.api.nvidia.com', 'NVIDIA endpoint 1 correct');
  assert(nvidiaPolicy.endpoints[1].host === 'inference-api.nvidia.com', 'NVIDIA endpoint 2 correct');

  // ── 11. What OpenShell is given ───────────────────────────────────────────
  section('11. A new sandbox gets everything when it is created');

  const exec11 = makeFreshExecutor(['Provisioning', 'Ready']);
  const a11 = new NemoClawAdapter();
  await a11.initialize({ options: { executor: exec11, sandboxImage: 'node:22' } });
  const secret11 = randomBytes(8).toString('hex');
  a11.registerSandboxAgent('worker', {
    sandboxName: 'new-sandbox', policies, filesystem: { readOnly: ['/app'], readWrite: ['/data'] },
    env: { API_KEY: secret11, PATH: '/evil' }, forwardPorts: [8080, 9090], command: 'node /app/a.js', timeoutMs: 1_500,
  });
  const r11 = await a11.executeAgent('worker', defaultPayload, defaultContext);
  assert(r11.success === true, 'the agent runs once the sandbox is ready');
  const order = exec11.calls.map(c => `${c.subcommand} ${c.args[0]}`);
  assert(order.join() === 'sandbox get,sandbox create,sandbox get,sandbox get,forward start,forward start,sandbox exec', 'one sandbox, no separate policy command');
  const create11 = exec11.calls[1];
  assert(['--detach', '--no-tty', '--no-auto-providers'].every(o => create11.args.includes(o)), 'the sandbox is created without questions and without the credentials of this computer');
  assert(!create11.args.join(' ').includes(secret11), 'a secret is not among the arguments');
  const fromEnv = create11.args.filter((_, i) => create11.args[i - 1] === '--env-from');
  const cliEnv = create11.options?.['env'] as Record<string, string>;
  assert(fromEnv.length === 2 && fromEnv[0].startsWith('API_KEY=') && cliEnv[fromEnv[0].split('=')[1]] === secret11, 'the secret reaches the sandbox through the environment of openshell');
  assert(cliEnv['PATH'] === undefined, 'a variable of the agent does not change openshell itself');
  const policy11 = JSON.parse(create11.policy ?? '{}');
  assert(Object.keys(policy11.network_policies).join() === 'nvidia,mcp_server', 'the network rules are given at creation');
  assert(policy11.network_policies.mcp_server.endpoints[0].enforcement === 'enforce', 'requests outside the rules are refused, not only logged');
  assert(policy11.network_policies.nvidia.binaries[0].path === '/usr/bin/python3', 'the programs are named');
  assert(policy11.filesystem_policy.read_only.includes('/app') && policy11.filesystem_policy.read_only.includes('/usr') && policy11.filesystem_policy.read_write.includes('/data'), 'extra folders are added to the usual ones');
  assert(!fs.existsSync(create11.args[create11.args.indexOf('--policy') + 1]), 'the policy file is removed afterwards');
  const run11 = exec11.calls[6].args;
  assert(run11.join(' ') === 'exec --name new-sandbox --no-tty --no-login-shell --timeout 2 -- node /app/a.js', 'the run repeats no secret of the sandbox');

  section('11b. A sandbox that exists already');
  const exec11b = makeMockExecutor();
  const a11b = new NemoClawAdapter();
  await a11b.initialize({ options: { executor: exec11b } });
  a11b.registerSandboxAgent('worker', { sandboxName: 'old-sandbox', policies: [], command: 'true' });
  await a11b.executeAgent('worker', defaultPayload, defaultContext);
  const set11b = exec11b.calls.findIndex(c => c.subcommand === 'policy');
  assert(set11b >= 0 && set11b < exec11b.calls.findIndex(c => c.args[0] === 'exec'), 'gets the rules before the agent runs');
  assert(exec11b.calls[set11b].args.slice(0, 2).join(' ') === 'set old-sandbox' && exec11b.calls[set11b].args.includes('--wait'), 'and the adapter waits until they are in force');
  assert(Object.keys(JSON.parse(exec11b.calls[set11b].policy ?? '{}').network_policies).length === 0, 'an empty list allows no network');

  const exec11c = makeMockExecutor();
  const refusing: OpenShellExecutor = async (sub, args, options) => {
    if (sub === 'policy') throw new Error('policy refused');
    return exec11c(sub, args, options);
  };
  const a11c = new NemoClawAdapter();
  await a11c.initialize({ options: { executor: refusing } });
  a11c.registerSandboxAgent('worker', { sandboxName: 'old-sandbox', policies: [], command: 'true' });
  const r11c = await a11c.executeAgent('worker', defaultPayload, defaultContext);
  assert(!r11c.success && !exec11c.calls.some(c => c.args[0] === 'exec'), 'the agent does not run when the rules cannot be set');

  for (const [phase, state] of [['Error', 'error'], ['Unheard', 'unknown']]) {
    const e = makeMockExecutor({ 'sandbox:get': JSON.stringify({ phase, conditions: [{ status: 'False', message: 'no such image' }] }) });
    const a = new NemoClawAdapter();
    await a.initialize({ options: { executor: e } });
    a.registerSandboxAgent('worker', { sandboxName: 'broken', command: 'true' });
    const r = await a.executeAgent('worker', defaultPayload, defaultContext);
    assert(r.error?.code === 'SANDBOX_NOT_READY' && r.error.message.includes(state) && r.error.message.includes('no such image') && !e.calls.some(c => c.args[0] === 'exec'), `phase ${phase}: the agent does not run, and the message says why`);
  }

  const exec11d = makeFreshExecutor();
  const a11d = new NemoClawAdapter();
  await a11d.initialize({ options: { executor: exec11d } });
  for (const id of ['one', 'two']) a11d.registerSandboxAgent(id, { sandboxName: 'shared', policies, command: 'true' });
  const both = await Promise.all(['one', 'two'].map(id => a11d.executeAgent(id, defaultPayload, defaultContext)));
  assert(both.every(r => r.success) && exec11d.calls.filter(c => c.args[0] === 'create').length === 1, 'two agents at once create a shared sandbox once');
  await a11d.destroySandbox('shared');
  await a11d.executeAgent('one', defaultPayload, defaultContext);
  assert(exec11d.calls.filter(c => c.args[0] === 'create').length === 2, 'after destroySandbox it is created again');

  section('11b2. Rules must be in force, not only sent');
  const setup = async (executor: OpenShellExecutor, config: Partial<NemoClawAgentConfig> = {}): Promise<NemoClawAdapter> => {
    const a = new NemoClawAdapter();
    await a.initialize({ options: { executor } });
    a.registerSandboxAgent('worker', { sandboxName: 'box', policies: [], command: 'true', ...config });
    return a;
  };
  const run = (a: NemoClawAdapter): ReturnType<NemoClawAdapter['executeAgent']> => a.executeAgent('worker', defaultPayload, defaultContext);
  const count = (e: ReturnType<typeof makeMockExecutor>, words: string): number => e.calls.filter(c => `${c.subcommand} ${c.args.join(' ')}`.startsWith(words)).length;

  for (const [what, answer] of [['failed', JSON.stringify({ revisions: [{ version: 2, status: 'failed' }] })], ['cannot be read', 'garbage']]) {
    const e = makeMockExecutor({ 'policy:list': answer });
    const r = await run(await setup(e));
    assert(!r.success && (r.error?.message.includes('could not be confirmed') ?? false) && count(e, 'sandbox exec') === 0, `the state of the rules ${what}: the agent does not run`);
  }

  // "policy set --wait" answers at once although the rules are not in force yet
  const inner1 = makeMockExecutor();
  let asked = 0;
  const pending = (async (sub, args, options) => {
    const out = await inner1(sub, args, options);
    if (sub === 'policy' && args[0] === 'list') return JSON.stringify({ revisions: [{ version: 2, status: ++asked < 3 ? 'pending' : 'loaded' }] });
    if (sub === 'sandbox' && args[0] === 'exec') return `asked ${asked}`;
    return out;
  }) as OpenShellExecutor;
  const rPending = await run(await setup(pending));
  assert(rPending.success && Number(String(rPending.data).split(' ')[1]) >= 3, 'rules that are still pending: the agent waits until they are in force');

  // Someone else's rules arrive right after ours
  const inner2 = makeMockExecutor();
  let latest = '';
  let revision = 1;
  let intruded = false;
  const contested = (async (sub, args, options) => {
    const out = await inner2(sub, args, options);
    if (sub !== 'policy') return out;
    if (args[0] === 'set') {
      const mine = inner2.calls[inner2.calls.length - 1].policy ?? '';
      if (mine !== latest) { latest = mine; revision++; }
      if (!intruded) { intruded = true; latest = 'theirs'; revision++; }
      return out;
    }
    return JSON.stringify({ revisions: [{ version: revision, status: 'loaded' }] });
  }) as OpenShellExecutor;
  const rContested = await run(await setup(contested));
  assert(rContested.success && latest !== 'theirs' && revision === 4, "someone else's newer rules are replaced before the agent runs");

  // Ids and versions, as other programs could change them between two runs
  const inner3 = makeMockExecutor();
  const now = { id: 'a', version: 1, content: '' };
  const watched = (async (sub, args, options) => {
    const out = await inner3(sub, args, options);
    if (sub === 'policy' && args[0] === 'set') {
      const mine = inner3.calls[inner3.calls.length - 1].policy ?? '';
      if (mine !== now.content) { now.content = mine; now.version++; }
    }
    if (sub === 'policy' && args[0] === 'list') return JSON.stringify({ revisions: [{ version: now.version, status: 'loaded' }] });
    if (sub === 'sandbox' && args[0] === 'get') return JSON.stringify({ phase: 'Ready', id: now.id, current_policy_version: now.version });
    return out;
  }) as OpenShellExecutor;
  const aWatched = await setup(watched, { forwardPorts: [8080] });
  await run(aWatched);
  const firstSets = count(inner3, 'policy set');
  await run(aWatched);
  assert(firstSets > 0 && count(inner3, 'policy set') === firstSets, 'nothing changed: the next run sets no rules again');
  now.version++; now.content = 'theirs';
  await run(aWatched);
  assert(now.content !== 'theirs', 'rules changed by someone else are set again before the next run');
  now.id = 'b'; now.version = 1; now.content = 'theirs';
  await run(aWatched);
  assert(now.content !== 'theirs' && count(inner3, 'forward start') === 4, 'a sandbox replaced by someone else gets the rules again, and the port is checked before every run');
  await aWatched.applyPolicies('box', policies);
  await run(aWatched);
  assert(Object.keys(JSON.parse(now.content).network_policies).length === 0, 'after applyPolicies the agent still runs with its own rules');

  const envFresh = makeFreshExecutor();
  const aEnv = await setup(envFresh, { env: { MODE: 'x' } });
  await Promise.all([run(aEnv), run(aEnv)]);
  assert(count(envFresh, 'sandbox create') === 1 && envFresh.calls.filter(c => c.args[0] === 'exec').every(c => envOf(c.args)['MODE'] === undefined), 'two first runs at once: neither shows the environment in its arguments');

  const inner4 = makeFreshExecutor();
  let broken = true;
  const flaky = (async (sub, args, options) => {
    const out = await inner4(sub, args, options);
    if (sub === 'forward' && broken) throw new Error('port is busy');
    return out;
  }) as OpenShellExecutor;
  const aFlaky = await setup(flaky, { forwardPorts: [8080], env: { MODE: 'x' } });
  const rBusy = await run(aFlaky);
  broken = false;
  const rFree = await run(aFlaky);
  assert(!rBusy.success && (rBusy.error?.message.includes('port is busy') ?? false) && rFree.success && count(inner4, 'forward start') === 2, 'a port that could not be forwarded is reported and tried again');
  assert(envOf(inner4.calls.find(c => c.args[0] === 'exec')?.args)['MODE'] === undefined, 'and the run after it does not show the environment in its arguments');

  for (const [what, fresh] of [['a new', true], ['an existing', false]] as const) {
    let made = !fresh;
    const e = makeMockExecutor();
    const underGlobal = (async (sub, args, options) => {
      const out = await e(sub, args, options);
      if (sub === 'sandbox' && args[0] === 'create') made = true;
      if (sub !== 'sandbox' || args[0] !== 'get') return out;
      if (!made) throw new Error('sandbox not found');
      return JSON.stringify({ phase: 'Ready', id: 'a', current_policy_version: 1, policy_source: 'global' });
    }) as OpenShellExecutor;
    const r = await run(await setup(underGlobal));
    assert(!r.success && (r.error?.message.includes('global policy') ?? false) && count(e, 'sandbox exec') === 0, `a policy for the whole gateway replaces the rules of ${what} sandbox: the agent does not run`);
  }

  const noId = makeFreshExecutor();
  const aNoId = await setup((async (sub, args, options) => {
    const out = await noId(sub, args, options);
    return sub === 'sandbox' && args[0] === 'get' ? out.replace(/sb-\d+/, '') : out;
  }) as OpenShellExecutor, { env: { MODE: 'x' } });
  await run(aNoId);
  assert(envOf(noId.calls.find(c => c.args[0] === 'exec')?.args)['MODE'] === 'x', 'without an id of the sandbox, the agent still gets its environment');
  const already = makeMockExecutor();
  const rAlready = await run(await setup((async (sub, args, options) => {
    if (sub === 'forward') throw new Error("× Port 8080 is already forwarded to\n  │ sandbox 'box'.");
    return already(sub, args, options);
  }) as OpenShellExecutor, { forwardPorts: [8080] }));
  assert(rAlready.success, 'a port that is already forwarded to this sandbox is fine');

  section('11c. Refused before anything starts');
  const a11e = new NemoClawAdapter();
  await a11e.initialize({ options: { executor: makeMockExecutor() } });
  const refused = (what: string, config: Partial<NemoClawAgentConfig>, words: string): void => {
    let message = '';
    try { a11e.registerSandboxAgent('bad', { sandboxName: 'ok', ...config }); } catch (e) { message = (e as Error).message; }
    assert(message.includes(words), what);
  };
  const rule = (endpoint: Partial<PolicyEndpoint>, more: Partial<NetworkPolicy> = {}): Partial<NemoClawAgentConfig> =>
    ({ policies: [{ name: 'p', endpoints: [{ host: 'a.example', ...endpoint }], binaries: ['/usr/bin/curl'], ...more }] });
  refused('a rule that names no programs', rule({}, { binaries: [] }), 'names no programs');
  refused('a rule from an older version, without binaries', rule({}, { binaries: undefined }), 'names no programs');
  refused('a program without its full path', rule({}, { binaries: ['curl'] }), 'absolute paths');
  refused('rules without a protocol, which OpenShell would ignore', rule({ rules: [{ allow: { method: 'GET', path: '/' } }] }), 'without a protocol');
  refused('a protocol without allowed requests', rule({ protocol: 'rest' }), 'does not say which requests');
  refused('requests that OpenShell could not see', rule({ protocol: 'rest', access: 'read-only', tls: 'skip' }), 'skips TLS');
  refused('an invalid port', rule({ port: 0 }), 'invalid port');
  refused('two rules with the same name', { policies: [...policies, { ...policies[0] }] }, 'name of its own');
  refused('a sandbox name that looks like an option', { sandboxName: '--policy' }, 'lowercase');
  refused('a variable name with "="', { env: { 'A=B': '1' } }, 'not a valid environment variable');
  refused('a variable that is not a text', { env: { COUNT: 5 as unknown as string } }, 'COUNT is not a text');
  refused('a variable with a NUL character', { env: { KEY: 'a\0b' } }, 'KEY is not a text');
  refused("a variable of OpenShell's own", { env: { OPENSHELL_GATEWAY: 'x' } }, 'reserved');
  const odd = makeFreshExecutor();
  await run(await setup(odd, { policies: [{ ...policies[0], name: '__proto__' }] }));
  assert((odd.calls.find(c => c.args[0] === 'create')?.policy ?? '').replace(/\s/g, '').includes('"__proto__":{'), 'no rule gets lost because of its name');
  a11e.registerSandboxAgent('first', { sandboxName: 'ok', policies });
  refused('other rules for a sandbox that another agent uses', { policies: [] }, 'share sandbox');

  section('11d. Versions and errors');
  const failing = (version: string): OpenShellExecutor => async (sub) => {
    if (sub === '--version') return version;
    throw new Error('unexpected argument');
  };
  const errorWith = async (version: string): Promise<string> => {
    const a = new NemoClawAdapter();
    await a.initialize({ options: { executor: failing(version) } });
    a.registerSandboxAgent('worker', { sandboxName: 'ok', command: 'true' });
    return (await a.executeAgent('worker', defaultPayload, defaultContext)).error?.message ?? '';
  };
  assert((await errorWith('openshell 0.2.0\n')).includes('OpenShell 0.2.0 is not tested'), 'an error with an untested version says so');
  assert((await errorWith('openshell 0.0.37')).includes('OpenShell 0.0.37 is not tested'), 'also for an old version');
  assert((await errorWith('openshell 0.1.14')) === 'unexpected argument' && (await errorWith('')) === 'unexpected argument', 'and nothing with a tested or unreadable one');

  if (process.platform !== 'win32') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-openshell-'));
    const oldPath = process.env['PATH'];
    try {
      fs.writeFileSync(path.join(dir, 'openshell'), '#!/bin/sh\necho "the gateway is down" >&2\nexit 3\n', { mode: 0o755 });
      process.env['PATH'] = `${dir}${path.delimiter}${oldPath}`;
      const secretArg = randomBytes(8).toString('hex');
      let message = '';
      try { await new NemoClawAdapter().execInSandbox('ok', 'true', { TOKEN: secretArg }); } catch (e) { message = (e as Error).message; }
      assert(message === 'openshell sandbox exec failed (3): the gateway is down', "the error of the real program shows its message, not the agent's environment");
    } finally {
      process.env['PATH'] = oldPath;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  } else {
    console.log('  (skipped on Windows: the error of a program on PATH)');
  }

  const exec11f = makeMockExecutor();
  const a11f = new NemoClawAdapter();
  await a11f.initialize({ options: { executor: exec11f } });
  a11f.registerSandboxAgent('worker', { sandboxName: 'ok' });
  const quoted = { text: 'it\'s "here"; rm -rf /' };
  await a11f.executeAgent('worker', { action: 'python3 /app/a.py', params: quoted }, defaultContext);
  const args11f = exec11f.calls.find(c => c.args[0] === 'exec')?.args ?? [];
  assert(args11f.slice(args11f.indexOf('--') + 1).join('|') === `python3|/app/a.py|--params|${JSON.stringify(quoted)}`, 'parameters with quotes stay one argument');

  // ── 12. Handoff forwarded to sandbox env ──────────────────────────────────
  section('12. Handoff context forwarded');

  const exec12 = makeMockExecutor();
  const a12 = new NemoClawAdapter();
  await a12.initialize({ options: { executor: exec12 } });
  a12.registerSandboxAgent('handoff-agent', { sandboxName: 'handoff-sandbox' });

  const handoffPayload: AgentPayload = {
    action: 'review',
    params: {},
    handoff: {
      handoffId: 'h-001',
      sourceAgent: 'orchestrator',
      targetAgent: 'handoff-agent',
      taskType: 'delegate',
      instruction: 'Review the auth module carefully',
    },
  };

  await a12.executeAgent('handoff-agent', handoffPayload, defaultContext);

  const handoffCall = exec12.calls.find(c => c.subcommand === 'sandbox' && c.args[0] === 'exec');
  const handoffEnv = envOf(handoffCall?.args);
  assert(handoffEnv?.['NETWORK_AI_HANDOFF'] !== undefined, 'NETWORK_AI_HANDOFF env var set');

  const handoffData = JSON.parse(handoffEnv?.['NETWORK_AI_HANDOFF'] ?? '{}');
  assert(handoffData['handoffId'] === 'h-001', 'handoff ID forwarded');
  assert(handoffData['instruction'] === 'Review the auth module carefully', 'handoff instruction forwarded');

  // ── 13. Blackboard snapshot forwarded to sandbox env ──────────────────────
  section('13. Blackboard snapshot forwarded');

  const exec13 = makeMockExecutor();
  const a13 = new NemoClawAdapter();
  await a13.initialize({ options: { executor: exec13 } });
  a13.registerSandboxAgent('bb-agent', { sandboxName: 'bb-sandbox' });

  const bbPayload: AgentPayload = {
    action: 'summarize',
    params: {},
    blackboardSnapshot: {
      'task:current': 'audit network policies',
      'analysis:score': 95,
    },
  };

  await a13.executeAgent('bb-agent', bbPayload, defaultContext);

  const bbCall = exec13.calls.find(c => c.subcommand === 'sandbox' && c.args[0] === 'exec');
  const bbEnv = envOf(bbCall?.args);
  assert(bbEnv?.['NETWORK_AI_CONTEXT'] !== undefined, 'NETWORK_AI_CONTEXT env var set');

  const bbData = JSON.parse(bbEnv?.['NETWORK_AI_CONTEXT'] ?? '{}');
  assert(bbData['task:current'] === 'audit network policies', 'blackboard key forwarded');
  assert(bbData['analysis:score'] === 95, 'blackboard value forwarded');

  // ── 14. Custom command in agent config ────────────────────────────────────
  section('14. Custom command in agent config');

  const exec14 = makeMockExecutor();
  const a14 = new NemoClawAdapter();
  await a14.initialize({ options: { executor: exec14 } });
  a14.registerSandboxAgent('custom-cmd', {
    sandboxName: 'cmd-sandbox',
    command: 'python3 /app/agent.py --mode production',
  });

  await a14.executeAgent('custom-cmd', { action: 'run', params: {} }, defaultContext);

  const cmdCall = exec14.calls.find(c => c.subcommand === 'sandbox' && c.args[0] === 'exec');
  assert(cmdCall !== undefined, 'sandbox exec was called');
  // The command should contain python3
  const cmdArgs = cmdCall?.args ?? [];
  assert(cmdArgs.includes('python3'), 'custom command passed to sandbox');

  // ── 15. Agent-level executor override ─────────────────────────────────────
  section('15. Agent-level executor override');

  const adapterExec = makeMockExecutor({ 'sandbox:exec': 'adapter-level' });
  const agentExec = makeMockExecutor({ 'sandbox:exec': 'agent-level' });
  const a15 = new NemoClawAdapter();
  await a15.initialize({ options: { executor: adapterExec } });
  a15.registerSandboxAgent('override-agent', {
    sandboxName: 'override-sandbox',
    executor: agentExec,
  });

  const r15 = await a15.executeAgent('override-agent', defaultPayload, defaultContext);
  assert(r15.success === true, 'agent-level executor succeeds');
  assert(agentExec.calls.length > 0, 'agent-level executor was called');
  // The adapter-level executor should not have been used for the run
  const adapterConnects = adapterExec.calls.filter(c => c.subcommand === 'sandbox' && c.args[0] === 'exec');
  assert(adapterConnects.length === 0, 'adapter-level executor NOT used for the run');

  // ── 16. Multiple agents on same adapter ───────────────────────────────────
  section('16. Multiple agents on same adapter');

  const exec16 = makeMockExecutor();
  const a16 = new NemoClawAdapter();
  await a16.initialize({ options: { executor: exec16 } });
  a16.registerSandboxAgent('agent-a', { sandboxName: 'sandbox-a' });
  a16.registerSandboxAgent('agent-b', { sandboxName: 'sandbox-b' });

  const agents16 = await a16.listAgents();
  assert(agents16.length === 2, 'two agents registered');

  const rA = await a16.executeAgent('agent-a', defaultPayload, defaultContext);
  const rB = await a16.executeAgent('agent-b', defaultPayload, defaultContext);
  assert(rA.success === true, 'agent-a executes successfully');
  assert(rB.success === true, 'agent-b executes successfully');

  // Verify each used the correct sandbox name
  const callsA = exec16.calls.filter(c =>
    c.subcommand === 'sandbox' && c.args[0] === 'exec' && c.args.includes('sandbox-a')
  );
  const callsB = exec16.calls.filter(c =>
    c.subcommand === 'sandbox' && c.args[0] === 'exec' && c.args.includes('sandbox-b')
  );
  assert(callsA.length === 1, 'agent-a used sandbox-a');
  assert(callsB.length === 1, 'agent-b used sandbox-b');

  // ── 17. Capabilities ─────────────────────────────────────────────────────
  section('17. Capabilities');

  const caps = new NemoClawAdapter().capabilities;
  assert(caps.parallel === true, 'capabilities.parallel is true');
  assert(caps.authentication === true, 'capabilities.authentication is true');
  assert(caps.discovery === true, 'capabilities.discovery is true');
  assert(caps.statefulSessions === true, 'capabilities.statefulSessions is true');
  assert(caps.streaming === false, 'capabilities.streaming is false');
  assert(caps.bidirectional === false, 'capabilities.bidirectional is false');

  // ── 18. Exec in sandbox — direct API ──────────────────────────────────────
  section('18. execInSandbox direct API');

  const exec18 = makeMockExecutor({ 'sandbox:exec': 'ls output: bin etc lib' });
  const a18 = new NemoClawAdapter();
  await a18.initialize({ options: { executor: exec18 } });

  const output = await a18.execInSandbox('my-sandbox', 'ls -la /');
  assert(output === 'ls output: bin etc lib', 'execInSandbox returns executor output');
  const lsCall = exec18.calls.find(c => c.subcommand === 'sandbox' && c.args.includes('my-sandbox'));
  assert(lsCall !== undefined, 'executor called with correct sandbox name');

  // ── 19. Environment variables forwarded ───────────────────────────────────
  section('19. Environment variables forwarded');

  const exec19 = makeMockExecutor();
  const a19 = new NemoClawAdapter();
  await a19.initialize({ options: { executor: exec19 } });
  const nvidiaKey = randomBytes(8).toString('hex');
  a19.registerSandboxAgent('env-agent', {
    sandboxName: 'env-sandbox',
    env: { NVIDIA_API_KEY: nvidiaKey, CUSTOM_VAR: 'custom-value' },
  });

  await a19.executeAgent('env-agent', defaultPayload, defaultContext);
  const envCall = exec19.calls.find(c => c.subcommand === 'sandbox' && c.args[0] === 'exec');
  const envVars = envOf(envCall?.args);
  assert(envVars?.['NVIDIA_API_KEY'] === nvidiaKey, 'NVIDIA_API_KEY forwarded');
  assert(envVars?.['CUSTOM_VAR'] === 'custom-value', 'CUSTOM_VAR forwarded');

  // ── 20. Pre-init registration ─────────────────────────────────────────────
  section('20. Pre-init registration');

  const a20 = new NemoClawAdapter();
  assert(!a20.isReady(), 'adapter not ready before anything');

  a20.registerSandboxAgent('early-bird', { sandboxName: 'early-sandbox' });
  assert(a20.isReady(), 'registerSandboxAgent sets adapter ready');

  const agents20 = await a20.listAgents();
  assert(agents20.length === 1, 'pre-init agent registered');
  assert(agents20[0].id === 'early-bird', 'pre-init agent has correct id');

  // ── 21. Type exports smoke check ──────────────────────────────────────────
  section('21. Type exports');

  const configCheck: NemoClawAgentConfig = { sandboxName: 'test' };
  assert(configCheck.sandboxName === 'test', 'NemoClawAgentConfig type usable');

  const policyCheck: NetworkPolicy = { name: 'test', endpoints: [{ host: 'api.nvidia.com' }], binaries: ['/usr/bin/python3'] };
  assert(policyCheck.name === 'test', 'NetworkPolicy type usable');

  const endpointCheck: PolicyEndpoint = { host: 'api.nvidia.com', port: 443, protocol: 'rest' };
  assert(endpointCheck.host === 'api.nvidia.com', 'PolicyEndpoint type usable');

  const stateCheck: SandboxState = 'running';
  assert(stateCheck === 'running', 'SandboxState type usable');

  const statusCheck: SandboxStatus = { name: 'test', state: 'running' };
  assert(statusCheck.state === 'running', 'SandboxStatus type usable');

  // ── Summary ─────────────────────────────────────────────────────────────────
  console.log(`\n${c.bold}Results: ${c.green}${passed} passed${c.reset}${c.bold}, ${failed > 0 ? c.red : c.green}${failed} failed${c.reset}`);
  if (failed > 0) process.exit(1);
}

runTests().catch((err) => {
  console.error('Unexpected error:', err);
  process.exit(1);
});
