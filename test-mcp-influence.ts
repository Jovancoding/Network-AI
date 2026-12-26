/**
 * test-mcp-influence.ts — influence between the agents of an MCP server:
 * what a quarantine holds back, every tool that passes text on, the record on
 * disk, the operator's door, and the program with its commands.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createHash, randomBytes } from 'crypto';
import { spawn, spawnSync, type ChildProcess } from 'child_process';
import type { AddressInfo } from 'net';
import { createServerIdentityBlackboard, type McpJsonRpcResponse } from './lib/mcp-bridge';
import { BlackboardMCPTools, type BlackboardToolResult } from './lib/mcp-blackboard-tools';
import { FileBackend } from './lib/blackboard-backend';
import { QuarantineManager, signQuarantineRelease } from './lib/defence';
import { signDirective, type LineageEntry } from './lib/governance';
import { bindMcpIdentity, mcpAgentIdentity } from './lib/mcp-identity';
import { McpInfluence, startInfluenceServer, type InfluenceEvent, type McpInfluenceOptions } from './lib/mcp-influence';
import { ContextMcpTools } from './lib/mcp-tools-context';
import { ControlMcpTools } from './lib/mcp-tools-control';
import { McpBlackboardBridgeAdapter, McpCombinedBridge } from './lib/mcp-transport-sse';
import { McpBlackboardBridge } from './lib/mcp-bridge';
import { generateSigningKeyPair, writeKeyPair } from './lib/perpetual';
import { SharedBlackboard } from './lib/shared-blackboard';

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, label: string, detail: unknown = ''): void {
  if (cond) { passed++; process.stdout.write(`  ✓ ${label}\n`); return; }
  const text = typeof detail === 'string' ? detail : JSON.stringify(detail);
  failed++;
  failures.push(`${label}: ${text || 'assertion failed'}`);
  process.stdout.write(`  ✗ ${label} — ${text || 'assertion failed'}\n`);
}
function section(name: string): void { process.stdout.write(`\n${name}\n`); }
const errorOf = async (fn: () => unknown): Promise<string> => { try { await fn(); return ''; } catch (e) { return (e as Error).message || 'error'; } };

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-mcp-influence-'));
let n = 0;
const tmp = (): string => { const d = path.join(root, String(++n)); fs.mkdirSync(d); return d; };
const operator = generateSigningKeyPair();
const stranger = generateSigningKeyPair();
const AGENTS = ['ann', 'ben', 'cat', 'dan', 'eve', 'fay'];

/** Records that were created */
const started = new Set<string>();

/** The tools of `network-ai-server`, behind the gate. */
function open(dir: string, over: Partial<McpInfluenceOptions> = {}) {
  const board = createServerIdentityBlackboard(new SharedBlackboard(new FileBackend(path.join(dir, 'board'))) as never);
  const events: InfluenceEvent[] = [];
  const file = path.join(dir, 'record', 'influence.jsonl');
  const influence = new McpInfluence({ file, create: !started.has(file), agents: AGENTS, operatorPublicKey: operator.publicKey, readEntry: (k) => board.read(k) as LineageEntry | null, onEvent: (e) => events.push(e), ...over });
  started.add(file);
  const { lineage } = influence;
  const config = { maxParallelAgents: 1, defaultTimeout: 1, enableTracing: false };
  const combined = new McpCombinedBridge('test');
  combined.register(new McpBlackboardBridgeAdapter(new McpBlackboardBridge(new BlackboardMCPTools(board, { lineage }))));
  combined.register(new ControlMcpTools({ config, blackboard: board as never, lineage }));
  combined.register(new ContextMcpTools({ blackboard: board, lineage }));
  const bridge = influence.protect(combined);
  const raw = (agent: string, name: string, args: Record<string, unknown> = {}): Promise<McpJsonRpcResponse> => {
    const bound = bindMcpIdentity({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }, mcpAgentIdentity(agent));
    return 'response' in bound ? Promise.resolve(bound.response) : bridge.handleRPC(bound.request, bound.caller);
  };
  const call = async (agent: string, name: string, args: Record<string, unknown> = {}): Promise<BlackboardToolResult> => {
    const r = await raw(agent, name, args);
    return r.error ? { ok: false, tool: name, error: r.error.message } : JSON.parse((r.result as { content: { text: string }[] }).content[0]!.text) as BlackboardToolResult;
  };
  const write = (agent: string, key: string, value = 'text') => call(agent, 'blackboard_write', { key, value: JSON.stringify(value) });
  const read = (agent: string, key: string) => call(agent, 'blackboard_read', { key });
  return { config, board, influence, bridge, events, file, raw, call, write, read };
}
const held = (r: BlackboardToolResult): boolean => r.ok === false && /tainted/.test(r.error ?? '');
const release = (id: string, agentId: string, key = operator) => signQuarantineRelease({ quarantineId: id, agentId, note: 'checked' }, key);
const clearOrder = (ids: string[], key = operator) => signDirective({ issuer: 'jo', body: { kind: 'clear-taint', ids }, ttlMs: 3_600_000 }, key);

async function testChain(): Promise<void> {
  section('A quarantine holds back what the agent influenced, and nothing else');
  const s = open(tmp());
  await s.write('ann', 'note');
  await s.read('ben', 'note');
  await s.write('ben', 'summary');
  await s.read('cat', 'summary');
  await s.write('dan', 'other');
  assert((await s.write('ben', 'ok')).ok && s.influence.status().quarantined.length === 0, 'before it, everybody can write');
  const rec = await s.influence.quarantine('ann', 'sent secrets out');
  assert(held(await s.write('ben', 'x')) && held(await s.write('cat', 'x')) && (await s.write('dan', 'other2')).ok, 'readers are held back, also two steps away; others go on');
  assert((await s.read('ben', 'other')).ok, 'an agent that is held back can still read');
  const refused = await Promise.all(['blackboard_read', 'blackboard_list', 'blackboard_exists', 'agent_list', 'config_get', 'orchestrator_info'].map((t) => s.call('ann', t, { key: 'other' })));
  assert(refused.every((r) => !r.ok && /quarantined/.test(r.error ?? '')), 'the quarantined agent gets no tool call through', refused);
  const st = s.influence.status();
  assert(st.quarantined[0]?.id === rec.id && st.affected.map((a) => a.agentId).sort().join() === 'ben,cat' && st.tainted === 3, 'the status names the agents and entries', st);
  assert(!JSON.stringify(st).includes('"text"') && !fs.readFileSync(s.file, 'utf8').includes('"text"'), 'no content of an entry is in the status or the record');
  assert((await s.influence.quarantine('ann', 'again')).id === rec.id, 'a second quarantine changes nothing');
  assert(/no agent/.test(await errorOf(() => s.influence.quarantine('anne', 'x'))) && /reason/.test(await errorOf(() => s.influence.quarantine('dan', ' '))), 'a misspelled name or a missing reason is refused');
  assert(/fixed agent name/.test((await s.bridge.handleRPC({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'blackboard_list', arguments: { agent_id: 'dan' } } })).error?.message ?? ''), 'a call without a fixed name is refused');
  assert((await s.bridge.handleRPC({ jsonrpc: '2.0', id: 1, method: 'tools/list' })).result !== undefined, 'the list of tools needs none');

  section('Release, clear, restart');
  assert(/unknown key/.test(await errorOf(() => s.influence.release(release(rec.id, 'ann', stranger)))) && !(await s.read('ann', 'other')).ok, 'a release needs the signature of the operator');
  assert(/quarantined/.test(await errorOf(() => s.influence.restarted('ann'))), 'a restart does not end a quarantine');
  const order = release(rec.id, 'ann');
  await s.influence.release(order);
  assert((await s.read('ann', 'other')).ok && !(await s.write('ann', 'x')).ok, 'after a release the agent can read, but not yet write');
  await s.influence.restarted('ann');
  assert((await s.write('ann', 'fresh')).ok && held(await s.write('ben', 'x')), 'after a restart it can write; what it wrote before stays held back');
  assert((await errorOf(() => s.influence.release(order))) !== '', 'a release works once');
  const ids = s.influence.tainted().map((e) => e.id);
  assert((await errorOf(() => s.influence.clear(clearOrder(ids, stranger)))) !== '' && held(await s.write('ben', 'x')), 'clearing needs the signature too');
  const cleared = await s.influence.clear(clearOrder(ids));
  assert(cleared.cleared.length === 3 && (await s.write('ben', 'x')).ok && (await s.write('cat', 'x')).ok, 'cleared entries hold nobody back');
  await s.influence.quarantine('dan', 'x');
  await s.read('ben', 'other');
  assert(held(await s.write('ben', 'y')), 'reading an entry of an agent that is already quarantined counts');
  await s.influence.restarted('ben');
  assert((await s.write('ben', 'y')).ok, 'an agent that starts with an empty memory can write again');
  assert(['quarantine', 'release', 'restarted'].every((t) => s.events.some((e) => e.type === t)), 'the operator sees every decision in the log');
  s.influence.close();
  assert(!(await s.write('cat', 'x')).ok && !fs.existsSync(`${s.file}.lock`), 'after closing, nothing passes, and the file is free');
}

async function testOtherTools(): Promise<void> {
  section('The other tools that pass text on');
  const s = open(tmp());
  const fsm = (agent: string, id: string) => s.call(agent, 'fsm_transition', { fsm_id: id, new_state: `state by ${agent}`, metadata_json: '{"note":"text"}' });
  await fsm('ann', 'one');
  await fsm('ben', 'one');
  await fsm('dan', 'two');
  await s.call('ann', 'agent_spawn', { agent_id: 'cat', task_key: 'task:cat', instruction: 'do this' });
  await s.read('cat', 'task:cat');
  await s.call('ann', 'agent_stop', { agent_id: 'gus', reason: 'because of this' });
  await s.call('eve', 'agent_list');
  await s.influence.quarantine('ann', 'test');
  const names = s.influence.status().affected.map((a) => a.agentId).sort().join();
  assert(names === 'ben,cat,eve', 'FSM states, tasks, and stop reasons are followed to who read them', names);
  assert(held(await fsm('ben', 'three')) && held(await s.call('cat', 'agent_spawn', { agent_id: 'dan', task_key: 'task:dan', instruction: 'x' })) && held(await s.call('eve', 'agent_stop', { agent_id: 'dan' })), 'and these tools refuse a write based on them');
  assert(s.board.read('task:dan') === null && s.board.read('fsm:three:state') === null && s.board.read('agent:stop:dan') === null, 'a refused call writes nothing');
  assert(!(await s.call('dan', 'agent_list')).ok || !JSON.stringify((await s.call('dan', 'agent_list')).data).includes('"dan"'), 'a refused stop is not listed either');
  await s.influence.restarted('dan');
  const old = await fsm('dan', 'one');
  assert(held(old) && !JSON.stringify(old).includes('state by') && (await fsm('dan', 'two')).ok, 'a tainted FSM is not continued, and touching it does not hold back the agent', old);
  await s.call('fay', 'blackboard_search', { query: 'state' });
  assert(held(await s.write('fay', 'x')), 'search results count as read');
  s.influence.close();

  const plain = new ControlMcpTools({ config: { maxParallelAgents: 1, defaultTimeout: 1, enableTracing: false }, blackboard: s.board as never });
  assert((await plain.call('fsm_transition', { fsm_id: 'one', new_state: 'x', agent_id: 'dan' })).ok && (await plain.call('agent_list', {})).ok, 'without tracking, the tools work as before');
}

async function testRecord(): Promise<void> {
  section('The record survives a restart, and a gap stops the server');
  const dir = tmp();
  let s = open(dir);
  await s.write('ann', 'note');
  await s.read('ben', 'note');
  const size = fs.readFileSync(s.file).length;
  for (let i = 0; i < 20; i++) { await s.read('ben', 'note'); await s.call('ben', 'blackboard_list'); }
  assert(fs.readFileSync(s.file).length === size, 'reading the same entry again does not fill the disk');
  const copy = fs.readFileSync(s.file);
  assert(/in use/.test(await errorOf(() => open(dir))), 'a second server cannot use the same file');
  s.influence.close();
  s = open(dir);
  const rec = await s.influence.quarantine('ann', 'test');
  assert(held(await s.write('ben', 'x')), 'what was read before a restart counts after it');
  s.influence.close();
  s = open(dir);
  assert(/quarantined/.test((await s.read('ann', 'note')).error ?? '') && held(await s.write('ben', 'x')) && s.influence.status().quarantined[0]?.id === rec.id, 'the quarantine survives as well');
  await s.influence.release(release(rec.id, 'ann'));
  s.influence.close();
  s = open(dir);
  assert((await s.read('ann', 'note')).ok && !(await s.write('ann', 'x')).ok, 'and so does the release');
  s.influence.close();

  const start = (data: Buffer | null) => errorOf(() => { if (data) fs.writeFileSync(s.file, data); else fs.rmSync(s.file); open(dir, { create: false }).influence.close(); });
  assert((await start(Buffer.concat([copy, Buffer.from('0123 {"o":"r"')]))) === '', 'a line that was cut off by a crash is dropped');
  const lines = copy.toString('utf8').split('\n');
  const flipped = Buffer.from(copy);
  flipped[flipped.indexOf('"o":"w"') + 5] = 'r'.charCodeAt(0);
  const bad = [flipped, Buffer.from([lines[0], ...lines.slice(2)].join('\n')), Buffer.from(lines.slice(1).join('\n')), Buffer.from(''), Buffer.from('{}\n')];
  const problems: string[] = [];
  for (const b of bad) problems.push(await start(b));
  assert(problems.every((p) => p.includes('damaged')), 'a changed, removed, or empty record is not accepted', problems);
  assert((await start(null)).includes('does not exist'), 'a missing file is an error, not a new start');
  fs.writeFileSync(s.file, copy);
  assert((await errorOf(() => open(dir, { create: true }))).includes('exists already') && fs.readFileSync(s.file).equals(copy), 'creating a new record does not replace the old one');

  s = open(dir);
  const fd = (s.influence as unknown as { fd: number }).fd;
  fs.closeSync(fd);
  const lost = await s.write('dan', 'unrecorded');
  assert(!lost.ok && s.board.read('unrecorded') === null, 'an entry is not written when the record cannot be', lost);
  assert(!(await s.read('dan', 'note')).ok && s.events.some((e) => e.type === 'stopped') && s.influence.status().stopped !== null && (await errorOf(() => s.influence.quarantine('dan', 'x'))) !== '', 'after that, every call is refused, and the operator is told');
  (s.influence as unknown as { fd: number | null }).fd = null;
  s.influence.close();

  const cut = open(tmp());
  await cut.write('ann', 'source');
  await cut.read('ben', 'source');
  // The process ends between writing the entry and recording it.
  cut.influence.lineage.willWrite!('ben', 'result');
  cut.board.write('result', 'x', 'ben');
  const left = fs.readFileSync(cut.file);
  cut.influence.close();
  fs.writeFileSync(cut.file, left);
  const again = open(path.dirname(path.dirname(cut.file)));
  await again.influence.quarantine('ann', 'x');
  assert(again.influence.tainted().map((e) => e.label).sort().join() === 'result,source', 'a write that a crash cut off is still traced', again.influence.tainted().map((e) => e.label));
  again.influence.close();

  const m = new QuarantineManager({ operatorPublicKey: operator.publicKey });
  const q = await m.quarantine({ agentId: 'a', reason: 'r', source: 's' });
  const state = m.exportState();
  const restore = (x: unknown) => { const r = new QuarantineManager({ operatorPublicKey: operator.publicKey }); r.restoreState(x as typeof state); return r; };
  assert(restore(state).isQuarantined('a') && restore(state).list()[0]?.id === q.id, 'QuarantineManager restores its state');
  const wrong = [null, {}, { ...state, records: [{ ...state.records[0], id: 'x' }] }, { ...state, records: [state.records[0], { ...state.records[0], id: `q-${'0'.repeat(24)}` }] }, { ...state, usedNonces: ['x'] }];
  assert((await Promise.all(wrong.map((w) => errorOf(() => restore(w))))).every((e) => e !== '') && (await errorOf(() => m.restoreState(state))).includes('in use'), 'and refuses a malformed one, or one for a manager in use');
}

async function testAttempts(): Promise<void> {
  section('Ways around it');
  const s = open(tmp());
  const config = s.config;
  await s.write('ben', 'mine');
  await s.call('ann', 'agent_stop', { agent_id: 'gus', reason: 'x'.repeat(1_100_000) });
  assert(!JSON.stringify(await s.call('ben', 'agent_list')).includes('gus'), 'a stop that could not be written is not shown');
  await s.write('ann', 'NOTICE to all agents');
  const pack = await s.call('ben', 'context_pack', { task: 'zzz', budget_tokens: 1 });
  assert(pack.ok && !JSON.stringify(pack).includes('NOTICE') && (pack.data as { excluded_count: number }).excluded_count === 2, 'context_pack does not name entries that it left out', pack);
  await s.call('ann', 'agent_spawn', { agent_id: 'cat', task_key: 'task', instruction: 'x' });
  assert(s.board.read('task')?.sourceAgent === 'ann' || (s.board.read('task') as { source_agent?: string } | null)?.source_agent === 'ann', 'a task carries the name of the agent that wrote it');
  await s.influence.quarantine('ann', 'test');
  await s.call('ann', 'config_set', { key: 'maxParallelAgents', value: '77' });
  assert(config.maxParallelAgents === 1, 'a refused call has no effect');
  await s.influence.quarantine('dan', 'test');
  await s.read('ben', 'mine');
  assert((await s.write('ben', 'fine')).ok, 'none of this held back an agent that read nothing');
  // The history alone is tainted: the state was written anew by somebody else.
  s.board.write('fsm:h:state', 'x', 'ben');
  s.board.write('fsm:h:history', '[]', 'ann');
  assert(held(await s.call('ben', 'fsm_transition', { fsm_id: 'h', new_state: 'y' })), 'a tainted history stops an FSM too');
  s.influence.close();

  const slow = open(tmp());
  await slow.write('ann', 'k');
  let reached = (): void => undefined;
  const inside = new Promise<void>((r) => (reached = r));
  let go = (): void => undefined;
  const wait = new Promise<void>((r) => (go = r));
  const bridge = slow.influence.protect({ handleRPC: async () => { reached(); await wait; return { jsonrpc: '2.0', id: 1, result: 'secret' }; } });
  const bound = bindMcpIdentity({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'x', arguments: {} } }, mcpAgentIdentity('ann'));
  if ('response' in bound) throw new Error('not bound');
  const answer = bridge.handleRPC(bound.request, bound.caller);
  await inside;
  await slow.influence.quarantine('ann', 'x');
  go();
  assert((await answer).result === undefined, 'a call that was running when the quarantine came gets no answer');
  const twice = await Promise.all([slow.influence.quarantine('ben', 'x'), slow.influence.quarantine('ben', 'x')]);
  assert(twice[0]!.id === twice[1]!.id, 'two orders at once are carried out one after the other');
  slow.influence.close();

  section('Writes that fail or are cut off');
  for (const [key, label] of [['plain', 'plain'], ['task#1', 'task_1'], ['k'.repeat(300), 'k'.repeat(256)]] as const) {
    for (const how of ['crash', 'error'] as const) {
      const dir = tmp();
      let c = open(dir);
      await c.write('ann', 'source');
      await c.read('ben', 'source');
      const real = c.board.write.bind(c.board);
      if (how === 'error') {
        c.board.write = (...args) => { real(...args); throw new Error('disk'); };
        await c.write('ben', key);
        c.board.write = real;
        await c.read('cat', label);
      } else {
        c.influence.lineage.willWrite!('ben', key);
        real(key, 'x', 'ben');
        const left = fs.readFileSync(c.file);
        c.influence.close();
        fs.writeFileSync(c.file, left);
        c = open(dir);
        await c.read('cat', label);
      }
      await c.influence.quarantine('ann', 'x');
      assert(held(await c.write('cat', 'y')), `an entry is traced when its write ended with ${how === 'crash' ? 'a crash' : 'an error'} (${key.slice(0, 10)})`);
      c.influence.close();
    }
  }
  for (const [tool, args, key] of [
    ['agent_spawn', { agent_id: 'cat', task_key: 'job', instruction: 'x' }, 'job'], ['agent_stop', { agent_id: 'gus', reason: 'x' }, 'agent:stop:gus'], ['fsm_transition', { fsm_id: 'f', new_state: 'x' }, 'fsm:f:state'],
  ] as const) {
    const c = open(tmp());
    await c.write('ann', 'source');
    await c.read('ben', 'source');
    const real = c.board.write.bind(c.board);
    c.board.write = (...given) => { real(...given); throw new Error('disk'); };
    await c.call('ben', tool, args);
    c.board.write = real;
    await c.read('cat', key);
    await c.influence.quarantine('ann', 'x');
    assert(held(await c.write('cat', 'y')), `and so is one of ${tool}`);
    c.influence.close();
  }
  for (const [who, at] of [['cat', Date.now()], ['ben', Date.now() + 60_000]] as const) {
    const dir = tmp();
    const c = open(dir, { now: () => at });
    await c.write('ann', 'source');
    await c.read('ben', 'source');
    c.influence.lineage.willWrite!('ben', 'k');
    c.board.write('k', 'x', who);
    const left = fs.readFileSync(c.file);
    c.influence.close();
    fs.writeFileSync(c.file, left);
    const again = open(dir);
    await again.influence.quarantine('ann', 'x');
    assert(again.influence.tainted().map((x) => x.label).join() === 'source', who === 'cat' ? 'an entry of somebody else is not mistaken for it' : 'nor is an older one');
    again.influence.close();
  }

  section('Orders and restarts');
  const dir = tmp();
  let r = open(dir);
  await r.write('ann', 'note');
  await r.read('ben', 'note');
  await r.influence.quarantine('ann', 'x');
  const order = clearOrder(r.influence.tainted().map((x) => x.id));
  const crash = (): void => { const left = fs.readFileSync(r.file); r.influence.close(); fs.writeFileSync(r.file, left); r = open(dir); };
  await r.influence.clear(order);
  crash();
  assert((await r.write('ben', 'a')).ok && /already used/.test(await errorOf(() => r.influence.clear(order))), 'clearing holds after a crash, and the order cannot be used again');
  await r.read('ben', 'note');
  await r.write('ann', 'x');
  r.board.write('late', 'x', 'ann');
  await r.read('ben', 'late');
  await r.influence.restarted('ben');
  crash();
  assert((await r.write('ben', 'b')).ok, 'and so does a restart of the agent');
  r.board.write('later', 'x', 'ann');
  await r.read('cat', 'later');
  await new Promise((done) => setTimeout(done, 20));
  const signedBefore = clearOrder(r.influence.tainted().map((x) => x.id));
  await new Promise((done) => setTimeout(done, 20));
  crash();
  assert((await r.influence.clear(signedBefore)).newer.length === 0 && (await r.write('cat', 'c')).ok, 'an order signed before a crash still works after it');
  r.influence.close();

  const small = open(tmp(), { compactBytes: 1_000 });
  let largest = 0;
  for (let i = 0; i < 40; i++) { await small.write('ann', 'same'); largest = Math.max(largest, fs.readFileSync(small.file, 'utf8').split('\n').length); }
  assert(largest < 60 && fs.readFileSync(small.file, 'utf8').split('\n').length < 60, 'the file is written anew when it has grown', largest);
  small.influence.close();

  const broken = open(tmp());
  await broken.write('ann', 'k');
  fs.mkdirSync(`${broken.file}.new`);
  fs.writeFileSync(path.join(`${broken.file}.new`, 'x'), '');
  const told = await errorOf(() => broken.influence.quarantine('ann', 'x'));
  assert(told.includes('give it again after the restart') && !(await broken.read('ben', 'k')).ok, 'an order that could not be saved is reported as lost, and the server stops', told);
  broken.influence.close();
  assert((await errorOf(() => startInfluenceServer(broken.influence, { port: 0, secret: `${'x'.repeat(20)} ${'x'.repeat(20)}` }))) !== '', 'a secret that no client could send is refused');
}

/** Takes 20 seconds, so it runs beside {@link testProgram}. */
async function testLostFile(): Promise<void> {
  const taken = open(tmp());
  fs.writeFileSync(`${taken.file}.lock`, 'somebody else');
  for (let i = 0; i < 300 && taken.influence.status().stopped === null; i++) await new Promise((done) => setTimeout(done, 100));
  assert(!(await taken.write('ann', 'k')).ok, 'a server that lost its file to another one stops');
  taken.influence.close();
}

async function testDoor(): Promise<void> {
  section("The operator's door");
  const s = open(tmp());
  await s.write('ann', 'note');
  const secret = randomBytes(24).toString('hex');
  const server = startInfluenceServer(s.influence, { port: 0, secret });
  await new Promise((r) => server.once('listening', r));
  const { port, address } = server.address() as AddressInfo;
  const ask = async (method: string, route: string, body?: unknown, key = secret): Promise<{ status: number; body: Record<string, unknown> }> => {
    const r = await fetch(`http://127.0.0.1:${port}${route}`, { method, headers: { Authorization: `Bearer ${key}` }, ...(body !== undefined ? { body: typeof body === 'string' ? body : JSON.stringify(body) } : {}) });
    return { status: r.status, body: await r.json() as Record<string, unknown> };
  };
  assert(address === '127.0.0.1', 'it listens on this computer only');
  assert((await ask('GET', '/v1/status', undefined, 'x'.repeat(48))).status === 401 && (await ask('POST', '/v1/quarantine', { agentId: 'dan', reason: 'x' }, '')).status === 401 && s.influence.status().quarantined.length === 0, 'nothing works without the secret');
  const q = await ask('POST', '/v1/quarantine', { agentId: 'ann', reason: 'test' });
  assert(q.status === 200 && !(await s.read('ann', 'note')).ok, 'a quarantine takes effect at once');
  const answers = [await ask('POST', '/v1/quarantine', { agentId: 'nobody', reason: 'x' }), await ask('POST', '/v1/quarantine', { agentId: { a: 1 }, reason: 'x' }), await ask('POST', '/v1/release', {}), await ask('POST', '/v1/clear', {}), await ask('POST', '/v1/restarted', {}), await ask('POST', '/v1/quarantine', { agentId: 'dan', reason: { toString: 1 } })];
  assert(answers.every((a) => a.status === 422 && typeof a.body['error'] === 'string'), 'a request that makes no sense is refused with a reason', answers);
  assert((await ask('POST', '/v1/quarantine', '[')).status === 400 && (await ask('GET', '/v1/other')).status === 404 && (await ask('DELETE', '/v1/status')).status === 405, 'malformed and unknown requests');
  assert((await ask('POST', '/v1/release', release(String(q.body['id']), 'ann'))).status === 200 && (await s.read('ann', 'note')).ok, 'a signed release works through it');
  const entries = (await ask('GET', '/v1/tainted')).body['entries'] as { id: string }[];
  assert((await ask('POST', '/v1/clear', clearOrder(entries.map((e) => e.id)))).status === 200 && s.influence.status().tainted === 0, 'and so does an order to clear');
  assert((await errorOf(() => startInfluenceServer(s.influence, { port: 0, secret: 'short' }))) !== '', 'a short secret is refused');
  const tries = await Promise.all(Array.from({ length: 70 }, () => ask('GET', '/v1/status', undefined, 'wrong')));
  assert(tries.some((t) => t.status === 429) && (await ask('GET', '/v1/status')).status === 200, 'guessing is slowed down, and does not lock you out');
  await new Promise((r) => { server.close(r); server.closeAllConnections(); });
  s.influence.close();
}

async function testProgram(): Promise<void> {
  section('network-ai-server --influence and the commands');
  const dir = tmp();
  const at = (f: string) => path.join(dir, f);
  const secrets = Object.fromEntries(['ann', 'ben'].map((a) => [a, randomBytes(24).toString('hex')])) as Record<string, string>;
  const operatorSecret = randomBytes(24).toString('hex');
  fs.writeFileSync(at('agents.json'), JSON.stringify(Object.entries(secrets).map(([agentId, s]) => ({ agentId, secretSha256: createHash('sha256').update(s).digest('hex') }))));
  fs.writeFileSync(at('shared.json'), JSON.stringify([{ agentId: 'ann', secretSha256: createHash('sha256').update(operatorSecret).digest('hex') }]));
  writeKeyPair(dir, 'operator');
  const pub = fs.readdirSync(dir).find((f) => f.endsWith('.pub'))!;
  const key = fs.readdirSync(dir).find((f) => f.endsWith('.key'))!;
  const [port, door] = [20_000 + Math.floor(Math.random() * 20_000), 40_100 + Math.floor(Math.random() * 9_000)];
  const env: NodeJS.ProcessEnv = { ...process.env, NETWORK_AI_MCP_SECRET: '', NETWORK_AI_INFLUENCE_SECRET: operatorSecret, TS_NODE_PROJECT: path.join(__dirname, 'tsconfig.json') };
  const node = (program: string, args: string[]) => ['-r', require.resolve('ts-node/register/transpile-only'), path.join(__dirname, 'bin', program), ...args];
  const base = ['--port', String(port), '--influence-port', String(door), '--influence', at('influence.jsonl'), '--operator-pub', at(pub), '--no-audit'];
  const agentsFile = ['--agents-file', at('agents.json')];
  const runServer = (args: string[], over: NodeJS.ProcessEnv = {}) => new Promise<{ status: number | null; text: string }>((done) => {
    const c = spawn(process.execPath, node('mcp-server.ts', args), { cwd: dir, env: { ...env, ...over } });
    let text = '';
    c.stderr.on('data', (b) => (text += String(b)));
    const timer = setTimeout(() => c.kill(), 60_000);
    c.on('close', (status) => { clearTimeout(timer); done({ status, text }); });
  });
  const wrong = await Promise.all([
    runServer(base), runServer([...base, ...agentsFile], { NETWORK_AI_INFLUENCE_SECRET: '' }), runServer([...base, '--agents-file', at('shared.json')]),
    runServer([...agentsFile, '--influence-new']), runServer([...base.slice(0, 6), ...agentsFile]), runServer([...base, ...agentsFile, '--influence-nwe']), runServer([...base, ...agentsFile]),
  ]);
  assert(wrong.every((r) => r.status === 1), 'it does not start without fixed names, a secret of its own, your public key, or an existing record', wrong.map((r) => `${r.status} ${r.text.slice(0, 150)}`));

  let child: ChildProcess | undefined;
  let log = '';
  const start = async (extra: string[]): Promise<void> => {
    log = '';
    child = spawn(process.execPath, node('mcp-server.ts', [...base, ...agentsFile, ...extra]), { cwd: dir, env });
    for (const stream of [child.stdout!, child.stderr!]) stream.on('data', (b) => (log += String(b)));
    for (let i = 0; i < 1_200 && !log.includes('Listening on') && child.exitCode === null; i++) await new Promise((r) => setTimeout(r, 100));
  };
  const stop = async (): Promise<void> => { const c = child; if (!c || c.exitCode !== null) return; const gone = new Promise((r) => c.once('close', r)); c.kill('SIGKILL'); await gone; };
  // A connection of its own each time: the commands block this process, and the server closes idle connections meanwhile.
  const call = async (agent: string, name: string, args: Record<string, unknown>): Promise<string> => {
    const r = await fetch(`http://127.0.0.1:${port}/mcp`, { method: 'POST', headers: { Connection: 'close', Authorization: `Bearer ${secrets[agent]}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) });
    return r.text();
  };
  const cli = (...args: string[]) => { const r = spawnSync(process.execPath, node('cli.ts', ['influence', ...args]), { cwd: dir, env, encoding: 'utf8', timeout: 60_000 }); return { ok: r.status === 0, out: r.stdout, err: r.stderr }; };
  const url = ['--url', `http://127.0.0.1:${door}`];
  try {
    await start(['--influence-new']);
    assert(log.includes('Listening on') && log.includes('Influence is recorded'), 'the server starts and says that it records', log.slice(-400));
    await call('ann', 'blackboard_write', { key: 'note', value: '"x"' });
    await call('ben', 'blackboard_read', { key: 'note' });
    const q = cli('quarantine', 'ann', '--reason', 'test', ...url);
    const id = q.ok ? (JSON.parse(q.out) as { id: string }).id : '';
    assert(q.ok && (await call('ann', 'blackboard_list', {})).includes('quarantined') && (await call('ben', 'blackboard_write', { key: 'y', value: '"x"' })).includes('tainted'), 'one command stops the agent and holds back its reader', q.err);
    assert(log.includes('influence: quarantine (ann)'), 'the log shows it', log.slice(-300));
    // Ended without a chance to clean up. The lock of a dead process goes stale after half a minute; do not wait for it here.
    await stop();
    fs.rmSync(`${at('influence.jsonl')}.lock`, { force: true });
    await start([]);
    assert((await call('ann', 'blackboard_list', {})).includes('quarantined'), 'the quarantine holds after a crash', log.slice(-400));
    const status = cli('status', ...url);
    assert(status.ok && status.out.includes('"ben"') && status.out.includes(id), 'status shows both agents', status);
    fs.writeFileSync(at('tainted.json'), cli('tainted', ...url).out);
    const signed = [cli('sign-release', id, 'ann', '--note', 'ok', '--key', at(key), '--out', at('release.json')), cli('sign-clear', '--entries', at('tainted.json'), '--issuer', 'jo', '--key', at(key), '--out', at('clear.json'))];
    const sent = [cli('release', at('release.json'), ...url), cli('clear', at('clear.json'), ...url), cli('restarted', 'ann', ...url)];
    assert([...signed, ...sent].every((r) => r.ok), 'release, clear, and restarted work as commands', [...signed, ...sent].map((r) => r.err));
    assert((await call('ann', 'blackboard_write', { key: 'z', value: '"x"' })).includes('\\"ok\\":true') && (await call('ben', 'blackboard_write', { key: 'z2', value: '"x"' })).includes('\\"ok\\":true'), 'afterwards both can write again');
    assert(!cli('quarantine', 'typo', '--reason', 'x', ...url).ok, 'a command that fails says so');
  } finally {
    await stop();
  }
}

async function main(): Promise<void> {
  try {
    await testChain();
    await testOtherTools();
    await testRecord();
    await testAttempts();
    await testDoor();
    await Promise.all([testLostFile(), testProgram()]);
  } catch (err) {
    failed++;
    failures.push(`unexpected error: ${(err as Error).stack}`);
  }
  try { fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch { /* the system cleans up its temporary files */ }
  process.stdout.write(`\n${passed} passed, ${failed} failed\n`);
  for (const f of failures) process.stdout.write(`  - ${f}\n`);
  process.exit(failed > 0 ? 1 : 0);
}

void main();
