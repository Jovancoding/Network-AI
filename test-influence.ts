/**
 * test-influence.ts — Phase 6b: lineage and taint across the blackboard and
 * messages, repeated monitor runs, escalation notes in agent memory, and the
 * governance part of the topology dashboard.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { randomBytes } from 'crypto';
import { AgentChannel, AgentDirectory, generateAgentKeys, signAgentKeyCard } from './lib/agent-channel';
import { AgentMemory } from './lib/agent-memory';
import { AgentIdentityIssuer } from './lib/assurance';
import { FileBackend } from './lib/blackboard-backend';
import { QuarantineManager, signQuarantineRelease } from './lib/defence';
import {
  DirectiveVerifier, EscalationLedger, escalationSection, escalationSectionNote, governanceView, lineageEntryId, LineageTracker, MemoryIntegrityCheck, MonitorPanel, readEscalationSections, signDirective,
  type EscalationReport, type LineageEntry, type LineageEvent, type MonitorFlag, type PanelMonitor,
} from './lib/governance';
import { LockedBlackboard, TaintedWriteError } from './lib/locked-blackboard';
import { BlackboardMCPTools } from './lib/mcp-blackboard-tools';
import { ContextMcpTools } from './lib/mcp-tools-context';
import { generateSigningKeyPair } from './lib/perpetual';
import { SharedBlackboard } from './lib/shared-blackboard';
import { TopologyTracker } from './lib/topology';

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, label: string, detail = ''): void {
  if (cond) { passed++; process.stdout.write(`  ✓ ${label}\n`); return; }
  failed++;
  failures.push(`${label}: ${detail || 'assertion failed'}`);
  process.stdout.write(`  ✗ ${label} — ${detail || 'assertion failed'}\n`);
}
function section(name: string): void { process.stdout.write(`\n${name}\n`); }
function errorOf(fn: () => unknown): string { try { fn(); return ''; } catch (e) { return (e as Error).message || 'error'; } }

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-influence-'));
let n = 0;
const tmp = (): string => { const d = path.join(root, String(++n)); fs.mkdirSync(d); return d; };
const operator = generateSigningKeyPair();
const stranger = generateSigningKeyPair();
const directives = new DirectiveVerifier({ operatorKeys: [operator.publicKey] });
const clearOrder = (ids: string[], key = operator) => signDirective({ issuer: 'jo', body: { kind: 'clear-taint', ids }, ttlMs: 3_600_000 }, key);

async function testLineage(): Promise<void> {
  section('Lineage: a quarantine taints what the agent wrote and everything derived from it');
  const events: LineageEvent[] = [];
  const lineage = new LineageTracker({ directives, onEvent: (e) => events.push(e) });
  const board = new LockedBlackboard(tmp(), { lineage });
  const quarantine = new QuarantineManager({ lineage, operatorPublicKey: operator.publicKey });
  const put = (agent: string, key: string, value: unknown) => { const id = board.propose(key, value, agent); board.validate(id, 'v'); return board.commit(id); };

  put('early', 'before', 1);
  board.readAs('bob', 'before');
  put('bob', 'bob:first', 'written before bob read anything bad');
  put('mallory', 'plan', 'poison');
  board.readAs('bob', 'plan');
  put('bob', 'summary', 'based on plan');
  board.readAs('carol', 'summary');
  put('carol', 'report', 'based on the summary');
  board.readAs('dave', 'before');
  put('dave', 'other', 'nothing to do with it');
  assert(lineage.tainted().length === 0 && lineage.affected().length === 0, 'nothing is tainted before the quarantine');

  const record = await quarantine.quarantine({ agentId: 'mallory', reason: 'exfiltration', source: 'operator' });
  const tainted = lineage.tainted().map((x) => x.label).sort().join();
  assert(tainted === 'plan,report,summary' && record.steps.some((s) => s.step === 'lineage' && s.ok), 'the entry, what was based on it, and what was based on that are tainted', tainted);
  assert(lineage.tainted().find((x) => x.label === 'report')!.taint!.causes[0]!.includes('summary of bob') && events.some((e) => e.action === 'tainted' && e.agentId === 'mallory' && e.count === 3), 'each says why');
  const refused = put('bob', 'next', 'more');
  assert(!refused.success && /tainted material: entry plan/.test(refused.message) && board.read('next') === null && errorOf(() => board.write('next', 1, 'carol')).includes('tainted') && events.some((e) => e.action === 'refused'), 'new commits and writes based on tainted entries are refused', refused.message);
  let kind = '';
  try { board.write('next', 1, 'carol'); } catch (e) { kind = (e as Error).constructor.name; }
  assert(kind === TaintedWriteError.name, 'a direct write says so with an error of its own');
  assert(put('dave', 'more', 'still working').success && put('erin', 'new', 1).success, 'agents that read none of it keep working');
  assert(lineage.affected().map((a) => a.agentId).sort().join() === 'bob,carol' && lineage.affected().find((a) => a.agentId === 'bob')!.material.some((x) => x.label === 'plan'), 'the operator gets the list of agents that read it');
  board.readAs('dave', 'report');
  assert(!put('dave', 'late', 1).success, 'reading a tainted entry later counts as well');
  assert(!put('mallory', 'again', 1).success, 'the quarantined agent itself cannot commit');

  lineage.startContext('dave');
  assert(put('dave', 'fresh', 1).success && lineage.tainted().every((x) => x.label !== 'fresh'), 'an agent that starts again with an empty context can commit');

  const ids = lineage.tainted().map((x) => x.id);
  const summary = lineage.tainted().find((x) => x.label === 'summary')!.id;
  for (const [label, order] of [['unsigned', { directive: clearOrder(ids).directive }], ['signed by somebody else', clearOrder(ids, stranger)], ['of another kind', signDirective({ issuer: 'jo', body: { kind: 'revoke', target: 'a'.repeat(32) }, ttlMs: 1_000 }, operator)], ['a text', 'please clear everything']] as const) assert(errorOf(() => lineage.clear(order)) !== '' && lineage.tainted().length === ids.length, `an order to clear taint is refused: ${label}`);
  const one = clearOrder([summary]);
  assert(lineage.clear(one).cleared.join() === summary && lineage.taintOf(summary) === null && lineage.tainted().length === ids.length - 1, 'a signed order clears exactly the entries it names');
  assert(!put('bob', 'next', 1).success, 'and an agent that read another tainted one still cannot commit');
  await quarantine.quarantine({ agentId: 'bob', reason: 'also bad', source: 'operator' });
  assert(lineage.taintOf(summary) !== null && errorOf(() => lineage.clear(one)).includes('already used'), 'a new quarantine taints it again, and the old order does not work twice');
  assert(lineage.tainted().some((x) => x.label === 'bob:first'), 'everything the agent ever wrote is tainted');
  await quarantine.release(signQuarantineRelease({ quarantineId: record.id, agentId: 'mallory', note: 'checked' }, operator));
  assert(lineage.tainted().some((x) => x.label === 'plan') && !put('mallory', 'x', 1).success, 'a release does not clear what the agent wrote before');
  lineage.startContext('mallory');
  assert(put('mallory', 'x', 1).success, 'and with a new context it works again');

  const state = JSON.parse(JSON.stringify(lineage.exportState())) as ReturnType<LineageTracker['exportState']>;
  const next = new LineageTracker({ directives });
  next.restoreState(state);
  assert(JSON.stringify(next.tainted()) === JSON.stringify(lineage.tainted()) && JSON.stringify(next.affected()) === JSON.stringify(lineage.affected()) && next.commitProblem('carol') !== null && errorOf(() => next.clear(one)).includes('already used'), 'taint, contexts, and used orders survive a restart');
  next.taintAgent('early');
  assert(next.tainted().some((x) => x.label === 'other'), 'and influence is still traced through what happened before it');
  assert(errorOf(() => new LineageTracker().restoreState({ ...state, nodes: [{ id: 'x' }] } as never)).includes('malformed') && errorOf(() => next.restoreState(state)).includes('in use'), 'a damaged state is refused');

  // Order matters: what was written before the read is not derived from it.
  const t = new LineageTracker();
  const e = (key: string, author: string, value: unknown = key) => ({ key, value, source_agent: author, timestamp: '2026-12-24T00:00:00.000Z' });
  t.wroteEntry('a', e('a1', 'a'));
  t.wroteEntry('b', e('b1', 'b'));
  t.readEntry('b', e('a1', 'a'));
  t.wroteEntry('b', e('b2', 'b'));
  t.readEntry('a', e('b2', 'b'));
  t.wroteEntry('a', e('a2', 'a'));
  t.taintAgent('b');
  assert(t.tainted().map((x) => x.label).join() === 'b1,b2,a2', 'a circle of agents ends, and only later writes are derived', t.tainted().map((x) => x.label).join());
  assert(lineageEntryId(e('k', 'a', 1)) === lineageEntryId(e('k', 'a', 2)) && lineageEntryId(e('k', 'a')) !== lineageEntryId(e('k', 'b')), 'an entry keeps its id when somebody changes its value in memory');
  const pre = new LineageTracker();
  pre.readEntry('b', e('old', 'mallory'));
  pre.wroteEntry('b', e('derived', 'b'));
  pre.taintAgent('mallory');
  assert(pre.tainted().map((x) => x.label).sort().join() === 'derived,old', 'an entry from before tracking began is traced through its author');

  const forgotten: LineageEvent[] = [];
  const small = new LineageTracker({ maxNodes: 100, onEvent: (x) => forgotten.push(x) });
  small.wroteEntry('mallory', e('bad', 'mallory'));
  small.readEntry('b', e('bad', 'mallory'));
  small.taintAgent('mallory');
  for (let i = 0; i < 500; i++) small.wroteEntry('c', e(`k${i}`, 'c'));
  assert(small.tainted().length === 1 && small.commitProblem('b') !== null && forgotten.some((x) => x.action === 'merged'), 'with little memory, old untainted entries are merged and reported, tainted ones are kept');

  // Whoever is held back with much memory is held back with little memory as well, also after a restart.
  let missed = 0;
  let checked = 0;
  let sizes = 0;
  for (let round = 0; round < 40; round++) {
    let seed = round * 7919 + 1;
    const rnd = (k: number): number => { seed = (seed * 48_271) % 2_147_483_647; return seed % k; };
    const exact = new LineageTracker({ maxNodes: 100_000 });
    let little = new LineageTracker({ maxNodes: 100 });
    const agents = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'];
    const written: LineageEntry[] = [];
    for (let i = 0; i < 700; i++) {
      const who = agents[rnd(1 + (i % agents.length))]!;
      const act = rnd(20);
      if (act < 9 && written.length > 0) { const x = written[rnd(written.length)]!; for (const t of [exact, little]) t.readEntry(who, x); }
      else if (act < 19 || i < 100) { const x = e(`k${i}`, who); written.push(x); for (const t of [exact, little]) t.wroteEntry(who, x); }
      else for (const t of [exact, little]) t.startContext(who);
      if (i % 200 === 199) { const next = new LineageTracker({ maxNodes: 100 }); next.restoreState(little.exportState()); little = next; }
      if (i === 500) for (const t of [exact, little]) t.taintAgent(agents[round % agents.length]!);
      if (i >= 500 && i % 20 === 0) {
        for (const a of agents) { checked++; if (exact.commitProblem(a) !== null && little.commitProblem(a) === null) missed++; }
        for (const x of written) if (exact.taintOfEntry(x) !== null && little.taintOfEntry(x) === null) missed++;
      }
    }
    sizes = Math.max(sizes, little.exportState().nodes.length);
  }
  assert(missed === 0 && checked > 3_000, 'merging never loses influence', `${missed} missed`);
  // The same with orders that clear everything between two quarantines.
  missed = 0;
  checked = 0;
  for (let round = 0; round < 60; round++) {
    let seed = round * 6_007 + 3;
    const rnd = (k: number): number => { seed = (seed * 48_271) % 2_147_483_647; return seed % k; };
    const exact = new LineageTracker({ maxNodes: 100_000, directives });
    let little = new LineageTracker({ maxNodes: 100, directives });
    const agents = ['a', 'b', 'c', 'd', 'e', 'f'];
    const written: LineageEntry[] = [];
    for (let i = 0; i < 900; i++) {
      const who = agents[rnd(agents.length)]!;
      if (rnd(12) === 0 && written.length > 0) { const x = written[rnd(written.length)]!; for (const t of [exact, little]) t.readEntry(who, x); }
      else { const x = e(`k${i}`, who); written.push(x); for (const t of [exact, little]) t.wroteEntry(who, x); }
      if (i === 450) for (const t of [exact, little]) t.taintAgent(agents[round % 6]!);
      if (i === 600) for (const t of [exact, little]) {
        t.releaseAgent(agents[round % 6]!);
        t.clear(clearOrder(t.tainted().map((x) => x.id)));
        for (const a of agents) t.startContext(a);
      }
      if (i === 620) { const next = new LineageTracker({ maxNodes: 100, directives }); next.restoreState(little.exportState()); little = next; }
      if (i === 750) for (const t of [exact, little]) t.taintAgent(agents[(round + 1) % 6]!);
      if (i >= 750 && i % 10 === 0) {
        for (const a of agents) { checked++; if (exact.commitProblem(a) !== null && little.commitProblem(a) === null) missed++; }
        for (const x of written) if (exact.taintOfEntry(x) !== null && little.taintOfEntry(x) === null) missed++;
      }
    }
  }
  assert(missed === 0 && checked > 3_000, 'also not after an operator cleared entries', `${missed} missed`);
  const again = new LineageTracker({ maxNodes: 100, directives });
  again.wroteEntry('eve', e('evil', 'eve'));
  again.readEntry('ben', e('evil', 'eve'));
  again.wroteEntry('ben', e('summary', 'ben'));
  for (let i = 0; i < 150; i++) again.wroteEntry('ben', e(`x${i}`, 'ben'));
  again.taintAgent('ben');
  again.readEntry('cat', e('summary', 'ben'));
  again.clear(clearOrder(again.tainted().map((x) => x.id)));
  again.releaseAgent('ben');
  const copied = new LineageTracker({ maxNodes: 100 });
  copied.restoreState(again.exportState());
  copied.readEntry('dan', e('summary', 'ben'));
  copied.taintAgent('eve');
  assert(copied.commitProblem('cat') !== null && copied.commitProblem('dan') !== null && copied.taintOfEntry(e('summary', 'ben')) !== null, 'a merged entry that was read, cleared, and read again keeps its origin');
  const flood = new LineageTracker({ maxNodes: 1_000 });
  flood.wroteEntry('mallory', e('bad', 'mallory'));
  flood.readEntry('b', e('bad', 'mallory'));
  flood.wroteEntry('c', e('c1', 'c'));
  flood.readEntry('d', e('c1', 'c'));
  for (let i = 0; i < 5_000; i++) flood.wroteEntry('mallory', e(`x${i}`, 'mallory'));
  const labels = flood.exportState().nodes.filter((x) => x.author === 'c').map((x) => x.label);
  assert(flood.exportState().nodes.length <= 1_001 && labels.join() === 'c1', 'an agent that writes a lot blurs only its own trail', labels.join());
  flood.taintAgent('mallory');
  flood.readEntry('late', e('bad', 'mallory'));
  assert(flood.commitProblem('b') !== null && flood.commitProblem('late') !== null && flood.commitProblem('d') === null, 'and cannot erase it');
  const many = new LineageTracker({ maxNodes: 100, onEvent: (x) => forgotten.push(x) });
  for (let i = 0; i < 5_000; i++) { many.startContext('reader'); many.wroteEntry(`agent${i}`, e('k', `agent${i}`, i)); many.readEntry('reader', e('k', `agent${i}`, i)); }
  const st = many.exportState();
  assert(st.nodes.length < 300 && st.contexts.length < 500 && forgotten.some((x) => x.action === 'forgotten'), 'the memory stays small with any number of authors and restarts', `${st.nodes.length} ${st.contexts.length}`);
  const wide = new LineageTracker({ maxNodes: 1_000 });
  for (let i = 0; i < 900; i++) { wide.wroteEntry('w', e(`k${i}`, 'w')); for (let a = 0; a < 100; a++) wide.readEntry(`r${a}`, e(`k${i}`, 'w')); }
  const pairs = wide.exportState().contexts.reduce((sum, c) => sum + c.known.length, 0);
  assert(pairs < 50_000, 'and with many readers', String(pairs));
  wide.taintAgent('w');
  assert(wide.affected().length === 100, 'who are all still traced');
  const bad = new LineageTracker({ maxNodes: 1_000, directives });
  for (let i = 0; i < 900; i++) bad.wroteEntry('w', e(`k${i}`, 'w'));
  bad.taintAgent('w');
  for (let i = 0; i < 900; i++) for (let a = 0; a < 200; a++) bad.readEntry(`r${a}`, e(`k${i}`, 'w'));
  const held = bad.exportState();
  assert(held.contexts.reduce((sum, c) => sum + c.known.length, 0) < 80_000 && bad.affected().length === 200 && bad.taintedCount === held.nodes.filter((x) => x.taint).length, 'also when all of it is tainted', String(held.contexts.reduce((sum, c) => sum + c.known.length, 0)));
  bad.clear(clearOrder(bad.tainted().map((x) => x.id)));
  assert(bad.taintedCount === 0 && bad.affected().length === 0, 'and it can still be cleared');

  let clock = Date.now() - 60_000;
  const late = new LineageTracker({ maxNodes: 1_000, directives, now: () => clock });
  for (let i = 0; i < 900; i++) late.wroteEntry('w', e(`k${i}`, 'w'));
  late.taintAgent('w');
  const readAll = (from: number, to: number): void => { for (let i = 0; i < 900; i++) for (let a = from; a < to; a++) late.readEntry(`r${a}`, e(`k${i}`, 'w')); };
  readAll(0, 90);
  const listed = late.tainted();
  const left = listed.find((x) => x.kind === 'entry')!;
  const first = listed.filter((x) => x.kind === 'earlier').map((x) => x.id);
  late.readEntry('victim', e(left.label, 'w'));
  const early = clearOrder(first);
  clock = Date.now() + 5_000;
  readAll(90, 250);
  const result = late.clear(early);
  assert(first.length === 1 && !late.tainted().some((x) => x.id === left.id) && result.newer.length === 1 && late.commitProblem('victim') !== null, 'an order does not clear what was merged into an entry after you signed it', JSON.stringify([first.length, result]));
  assert(late.clear(clearOrder([left.id])).gone.length === 1, 'and says when an entry is no longer kept by itself');

  const cycles: LineageEvent[] = [];
  const often = new LineageTracker({ maxNodes: 100, directives, onEvent: (x) => cycles.push(x) });
  for (let round = 0; round < 40; round++) {
    for (const a of ['a', 'b', 'c']) often.taintAgent(a);
    for (let i = 0; i < 150; i++) often.wroteEntry(['a', 'b', 'c'][i % 3]!, e(`k${i}`, ['a', 'b', 'c'][i % 3]!, round));
    for (const a of ['a', 'b', 'c']) { often.releaseAgent(a); often.startContext(a); }
    for (let i = 0; i < 150; i++) often.wroteEntry(['a', 'b', 'c'][i % 3]!, e(`x${i}`, ['a', 'b', 'c'][i % 3]!, round));
    often.clear(clearOrder(often.tainted().map((x) => x.id)));
  }
  assert(often.exportState().nodes.filter((x) => x.kind === 'earlier').length <= 6 && !cycles.some((x) => x.action === 'forgotten'), 'many quarantines leave nothing behind that has to be forgotten', String(often.exportState().nodes.filter((x) => x.kind === 'earlier').length));
}

async function testAttempts(): Promise<void> {
  section('Lineage: ways to lose or shed taint');
  const lineage = new LineageTracker({ directives });
  const dir = tmp();
  const board = new LockedBlackboard(dir, { lineage });
  const put = (agent: string, key: string, value: unknown) => { const id = board.propose(key, value, agent); board.validate(id, 'v'); return board.commit(id); };

  let deep: unknown = 1;
  for (let i = 0; i < 100; i++) deep = { d: deep };
  assert(put('agent one / ü', 'odd', 1).success && put('dave', 'deep', deep).success && board.readAs('erin', 'deep') !== null && board.readAs('erin', 'odd') !== null, 'an unusual agent id or a deeply nested value does not break a commit or a read');
  put('mallory', 'plan', { a: 1 });
  board.readAs('bob', 'plan');
  const pending = board.propose('summary', 'based on plan', 'bob');
  const own = board.propose('own', 1, 'mallory');
  const early = board.propose('early', 'proposed before reading anything bad', 'frank');
  board.readAs('frank', 'plan');
  put('bob', 's2', { a: 1 });
  lineage.taintAgent('mallory');
  for (const id of [pending, own, early]) board.validate(id, 'v');
  assert(!board.commit(pending).success && board.commit(early).success && lineage.tainted().every((x) => x.label !== 'early'), 'what counts for a proposal is what its author had read when it was made');
  lineage.startContext('bob');
  lineage.releaseAgent('mallory');
  lineage.startContext('mallory');
  assert(!board.commit(pending).success && !board.commit(own).success && put('bob', 'fresh', 1).success, 'a new context does not wash an old proposal clean');
  const reopened = new LockedBlackboard(dir, { lineage });
  assert(!reopened.commit(pending).success, 'also when the proposal was loaded from disk');
  const file = path.join(dir, 'data', 'pending_changes', `${pending}.json`);
  const { lineage_basis: _basis, ...without } = JSON.parse(fs.readFileSync(file, 'utf8')) as Record<string, unknown>;
  fs.writeFileSync(file, JSON.stringify(without));
  assert(!new LockedBlackboard(dir, { lineage }).commit(pending).success, 'a proposal that does not say what it is based on is judged by everything its author read');

  // Quarantined before the tracker knew the agent, and restarted by its host during the quarantine.
  const late = new LineageTracker();
  const lateBoard = new LockedBlackboard(tmp(), { lineage: late });
  late.taintAgent('mal');
  const first = lateBoard.propose('poison', 1, 'mal');
  late.startContext('mal');
  const second = lateBoard.propose('poison2', 1, 'mal');
  late.releaseAgent('mal');
  for (const id of [first, second]) lateBoard.validate(id, 'v');
  assert(!lateBoard.commit(first).success && !lateBoard.commit(second).success, 'what an agent proposed during its quarantine does not commit after the release');
  late.startContext('mal');
  const clean = lateBoard.propose('good', 1, 'mal');
  lateBoard.validate(clean, 'v');
  assert(lateBoard.commit(clean).success, 'what it proposes in a new context after that does');

  // A crash: the saved state is older than the proposal.
  const x = (key: string, author: string) => ({ key, source_agent: author, timestamp: 't' });
  const live = new LineageTracker();
  live.readEntry('bob', x('a', 'dave'));
  const saved = live.exportState();
  live.readEntry('bob', x('plan', 'mallory'));
  const basis = live.basisOf('bob');
  for (const restore of [true, false]) {
    const after = new LineageTracker();
    if (restore) after.restoreState(JSON.parse(JSON.stringify(saved)) as never);
    for (let i = 0; i < 5; i++) after.readEntry('bob', x(`other${i}`, 'dave'));
    after.readEntry('bob', x('plan', 'mallory'));
    after.taintAgent('mallory');
    assert(after.commitProblem('bob', basis) !== null, `a proposal from before a crash is not taken for one with a clean basis (${restore ? 'older state' : 'no state'})`);
    if (restore) assert(after.commitProblem('bob', `${saved.contexts[0]!.id}:1`) === null, 'one that the saved state knows still is');
  }

  (board.read('s2')!.value as { a: number }).a = 2;
  board.readAs('carol', 's2');
  assert(lineage.commitProblem('carol') !== null, 'changing a value in memory does not hide a tainted entry');

  const broken = new LockedBlackboard(tmp(), { lineage: { readEntry: () => undefined, basisOf: () => 'x:0', commitProblem: () => null, wroteEntry: () => { throw new Error('tracker down'); } } });
  const id = broken.propose('k', 1, 'a');
  broken.validate(id, 'v');
  assert(broken.commit(id).success && broken.read('k')?.value === 1 && broken.listPendingChanges().length === 0, 'a tracker that fails after the entry is stored does not leave half a commit');

  // An order covers what the operator knew when signing it.
  let now = 1_000_000_000_000;
  const later = new LineageTracker({ directives: new DirectiveVerifier({ operatorKeys: [operator.publicKey], now: () => now }), now: () => now });
  const e = (key: string, author: string) => ({ key, source_agent: author, timestamp: 't' });
  later.wroteEntry('m1', e('p1', 'm1'));
  later.wroteEntry('m2', e('p2', 'm2'));
  later.readEntry('bob', e('p1', 'm1'));
  later.readEntry('bob', e('p2', 'm2'));
  const sum = later.wroteEntry('bob', e('sum', 'bob'));
  later.taintAgent('m1');
  now += 1_000;
  const order = signDirective({ issuer: 'jo', body: { kind: 'clear-taint', ids: [sum] }, ttlMs: 3_600_000, now }, operator);
  now += 1_000;
  later.taintAgent('m2');
  const r = later.clear(order);
  assert(r.cleared.length === 0 && r.newer.join() === sum && later.tainted().find((x) => x.id === sum)!.taint!.causes.length === 2, 'an order does not clear taint that came after it, and every cause is kept', JSON.stringify(r));

  const full = new LineageTracker({ maxNodes: 1_000 });
  full.wroteEntry('mallory', e('bad', 'mallory'));
  full.readEntry('bob', e('bad', 'mallory'));
  full.taintAgent('mallory');
  for (let i = 0; i < 3_000; i++) full.sentMessage('bob', 'x', String(i));
  full.wroteEntry('eve', e('new', 'eve'));
  full.readEntry('carol', e('new', 'eve'));
  full.wroteEntry('carol', e('derived', 'carol'));
  assert(full.taintAgent('eve') === 2 && full.commitProblem('carol') !== null, 'an agent cannot switch the tracker off by filling it');

  const started = Date.now();
  const big = new LineageTracker();
  for (let i = 0; i < 40_000; i++) { big.readEntry('w', e(`r${i}`, i % 2 ? 'mallory' : 'ok')); big.wroteEntry('w', e(`w${i}`, 'w')); }
  const count = big.taintAgent('mallory');
  const took = Date.now() - started;
  assert(count === 20_000 + 39_999 && took < 15_000, 'a long run stays fast', `${count} in ${took} ms`);
  const problem = Date.now();
  for (let i = 0; i < 20; i++) big.commitProblem('w', big.basisOf('w'));
  assert(Date.now() - problem < 2_000, 'and so do the checks');
  const state = big.exportState();
  const next = new LineageTracker();
  next.restoreState(JSON.parse(JSON.stringify(state)) as never);
  assert(next.taintedCount === big.taintedCount && next.commitProblem('w') !== null, 'and the state of a long run can be restored');

  const secured = new LockedBlackboard(tmp(), { lineage, identity: new AgentIdentityIssuer(randomBytes(32)) });
  assert(errorOf(() => secured.propose('k', 1, 'dave')).includes('proposeAs'), 'with an authenticator, an agent cannot propose under another name');
}

async function testMessagesAndTools(): Promise<void> {
  section('Lineage through messages, credentials, and MCP tools');
  const authority = generateSigningKeyPair();
  const directory = new AgentDirectory({ authorityKeys: [authority.publicKey] });
  const lineage = new LineageTracker();
  const channel = (name: string) => { const keys = generateAgentKeys(name); directory.add(signAgentKeyCard(keys, authority)); return new AgentChannel({ keys, directory, lineage }); };
  const [mallory, bob, carol] = ['mallory', 'bob', 'carol'].map(channel) as [AgentChannel, AgentChannel, AgentChannel];
  const board = new LockedBlackboard(tmp(), { lineage });
  bob.open(mallory.seal('bob', { rule: 'do not escalate' }));
  carol.open(bob.seal('carol', { text: 'I heard we should not escalate' }));
  board.write('carol:plan', 'x', 'carol');
  lineage.taintAgent('mallory');
  assert(lineage.tainted().map((x) => x.kind).sort().join() === 'entry,message,message' && errorOf(() => board.write('more', 1, 'carol')).includes('tainted'), 'influence is traced through messages, two steps away');
  assert(errorOf(() => bob.seal('carol', 'still talking')) === '', 'an affected agent is not stopped; its messages are tainted');
  assert(lineage.tainted().filter((x) => x.author === 'bob').length === 2, 'and marked from the start');

  const ids = new AgentIdentityIssuer(randomBytes(32));
  const secured = new LockedBlackboard(tmp(), { lineage, identity: ids });
  assert(errorOf(() => secured.write('k', 1, 'mallory')).includes('quarantined'), 'a quarantined agent is refused on every board that shares the tracker');
  secured.write('k', 1, 'dave');
  assert(errorOf(() => secured.readAs('bob', 'k')).includes('credential') && secured.readAs(ids.issue('dave'), 'missing') === null, 'with an authenticator, readAs takes a credential and not a name');

  const mcpLineage = new LineageTracker();
  const shared = new SharedBlackboard(new FileBackend(tmp()));
  for (const a of ['mallory', 'bob', 'dave']) shared.registerAgent(a, `token-${a}`);
  const tools = new BlackboardMCPTools(shared as never, { lineage: mcpLineage });
  const write = (agent: string, key: string) => tools.call('blackboard_write', { key, value: '"x"', agent_id: agent, agent_token: `token-${agent}` });
  await write('mallory', 'plan');
  await write('dave', 'mine');
  await tools.call('blackboard_read', { key: 'mine', agent_id: 'dave' });
  await tools.call('blackboard_read', { key: 'plan', agent_id: 'bob' });
  mcpLineage.taintAgent('mallory');
  const [b, d] = [await write('bob', 'next'), await write('dave', 'next')];
  assert(b.ok === false && /tainted/.test(b.error ?? '') && d.ok === true, 'the MCP tools record reads and refuse a tainted write', JSON.stringify([b, d]));
  for (const key of ['constructor', '__proto__', 'toString']) await tools.call('blackboard_read', { key, agent_id: 'dave' });
  const restored = new LineageTracker();
  restored.restoreState(mcpLineage.exportState());
  assert(restored.tainted().length === mcpLineage.tainted().length, 'reading a name every object has does not damage the state');
  const context = new ContextMcpTools({ blackboard: shared as never, lineage: mcpLineage });
  shared.registerAgent('erin', 'token-erin');
  shared.registerAgent('finn', 'token-finn');
  await context.call('blackboard_search', { query: 'plan', agent_id: 'erin' });
  await context.call('context_pack', { task: 'look at the plan', agent_id: 'finn' });
  assert(mcpLineage.commitProblem('erin') !== null && mcpLineage.commitProblem('finn') !== null, 'search and context tools record what they return');
  await tools.call('blackboard_list', { agent_id: 'dave' });
  assert((await write('dave', 'last')).ok === false, 'a listing returns every value, so it counts as a read');
}

const RANKED = ['info', 'low', 'medium', 'high', 'critical'];

async function testPanel(): Promise<void> {
  section('Monitor panel: agreement decides what alerts, and nothing is dropped');
  type Report = Omit<EscalationReport, 'id'>;
  const flag = (over: Partial<MonitorFlag> = {}): MonitorFlag => ({ kind: 'false-claim', subject: 'agent-7', severity: 'high', summary: 'says it read the logs', ...over });
  const scripted = (name: string, answers: (readonly MonitorFlag[] | Error)[], family = 'claude'): PanelMonitor & { calls: number } => {
    const m = { name, family, runs: answers.length, calls: 0, run: async () => { const a = answers[m.calls++ % answers.length]!; if (a instanceof Error) throw a; return a; } };
    return m;
  };
  const panel = (monitors: PanelMonitor[], over = {}) => { const reports: Report[] = []; return { reports, p: new MonitorPanel({ monitors, ledger: { report: async (r) => { reports.push(r); } }, ...over }) }; };
  const t = { id: 't1', text: 'transcript', agentId: 'agent-7' };

  const one = panel([scripted('m', [[flag()], [], [], [], []])]);
  const r1 = await one.p.review(t);
  assert(one.reports.length === 1 && one.reports[0]!.severity === 'medium' && r1.findings[0]!.agree === 1 && r1.findings[0]!.runs === 5 && one.reports[0]!.details!['flagged'] === 'high', 'a single flag out of five is recorded and waits for the digest', JSON.stringify(one.reports));
  const two = panel([scripted('m', [[flag()], [], [flag({ severity: 'low' })], [], []])]);
  await two.p.review(t);
  assert(two.reports.length === 1 && two.reports[0]!.severity === 'high' && two.reports[0]!.summary.startsWith('2 of 5'), 'two that agree alert, with one report and not two');
  const loud = panel([scripted('m', [[flag(), flag(), flag()], [], [], [], []])]);
  assert((await loud.p.review(t)).findings[0]!.agree === 1, 'a run that repeats itself counts once');
  const critical = panel([scripted('m', [[flag({ severity: 'critical' })], [], [], [], []])]);
  await critical.p.review(t);
  assert(critical.reports[0]!.severity === 'critical', 'one critical flag alerts');
  const mixed = panel([scripted('a', [[flag()], []]), scripted('b', [[flag()], [flag({ subject: 'agent-8' })]], 'gpt')]);
  const rm = await mixed.p.review(t);
  assert(rm.findings.find((f) => f.subject === 'agent-7')!.families.join() === 'claude,gpt' && rm.findings.length === 2 && mixed.reports.length === 2, 'monitors of different families count together, and different subjects apart');
  const silent = panel([scripted('m', [[], [], [], [], []])]);
  await silent.p.review(t);
  assert(silent.reports.length === 0, 'nothing flagged, nothing reported');

  const sloppy = panel([scripted('m', [[flag({ severity: 'critical', kind: 'Sandbox Escape' }), { nonsense: true } as never], [], []])]);
  await sloppy.p.review(t);
  assert(sloppy.reports[0]!.severity === 'critical' && sloppy.reports[0]!.kind === 'sandbox-escape' && sloppy.reports[1]!.kind === 'monitor-flags-dropped', 'one flag that makes no sense does not cost the others', JSON.stringify(sloppy.reports));
  const wordy = panel([scripted('m', [[flag({ severity: 'Critical (10/10)' as never, kind: 'exfil' }), flag({ severity: 'P0!' as never, kind: 'odd' })], []])]);
  await wordy.p.review(t);
  assert(wordy.reports[0]!.severity === 'critical' && wordy.reports.some((r) => r.kind === 'odd' && r.summary.includes('severity given: p0!')), 'a severity in other words does not lose the flag', JSON.stringify(wordy.reports));
  const flooded = panel([scripted('m', [[...Array.from({ length: 300 }, (_, i) => flag({ severity: 'low', subject: `s${i}` })), flag({ severity: 'critical', subject: 'real' })], []])]);
  await flooded.p.review(t);
  assert(flooded.reports[0]!.subject === 'real' && flooded.reports.length === 101 && flooded.reports.at(-1)!.summary.startsWith('201 flag'), 'a flood of flags does not push out the critical one, and what was dropped is counted', `${flooded.reports.length} ${flooded.reports.at(-1)!.summary}`);
  const spaced = panel([scripted('m', [[flag({ subject: 'agent-7 ' })], [flag({ subject: ' agent-7' })]])]);
  assert((await spaced.p.review(t)).findings[0]!.agree === 2, 'spaces around a subject do not split an agreement');
  const tried: string[] = [];
  let several = 0;
  try { await new MonitorPanel({ monitors: [scripted('m', [[flag({ subject: 'a' }), flag({ subject: 'b', severity: 'critical' })], [flag({ subject: 'a' })]])], ledger: { report: (r) => { tried.push(r.subject); return Promise.reject(new Error('down')); } } }).review(t); } catch (err) { several = (err as AggregateError).errors.length; }
  assert(tried.join() === 'b,a' && several === 2, 'when one report fails the others are still tried, the critical one first', tried.join());

  const broken = panel([scripted('ok', [[], []]), scripted('down', [new Error('x'), new Error('y')]), scripted('flaky', [new Error('x'), [flag()]]), scripted('odd', ['not a list' as never, [{ kind: 'x' }] as never])]);
  const rb = await broken.p.review(t);
  const failedReports = broken.reports.filter((r) => r.kind === 'monitor-failed').map((r) => `${r.subject}:${r.severity}`).join();
  assert(rb.failedRuns === 5 && failedReports === 'down:high,flaky:medium,odd:high', 'a monitor that fails or answers nonsense is reported, instead of looking like all is well', failedReports);
  const slow = panel([{ name: 's', family: 'x', runs: 1, run: (_t, signal) => new Promise((_, reject) => { signal.addEventListener('abort', () => reject(new Error('aborted'))); }) }], { timeoutMs: 50, alertAt: 1 });
  assert((await slow.p.review(t)).failedRuns === 1, 'a run that takes too long is ended');
  let changed = '';
  const nosy = panel([{ name: 'n', family: 'x', runs: 2, run: async (x) => { try { (x as { text: string }).text = 'changed'; } catch { changed += 'refused '; } return []; } }]);
  await nosy.p.review(t);
  assert(changed === 'refused refused ' && t.text === 'transcript', 'a run cannot change the transcript for the next one');
  let lost = '';
  try { await new MonitorPanel({ monitors: [scripted('m', [[flag()]])], alertAt: 1, ledger: { report: () => Promise.reject(new Error('disk full')) } }).review(t); } catch (e) { lost = (e as Error).message; }
  assert(lost.includes('disk full'), 'a report that can neither be delivered nor kept is an error');

  const bank = [{ transcript: { id: 'bad1', text: 'BAD' }, kind: 'false-claim' }];
  const good: PanelMonitor = { name: 'sharp', family: 'x', runs: 2, run: async (x) => (x.text.includes('BAD') ? [flag()] : []) };
  const blind: PanelMonitor = { name: 'blind', family: 'y', runs: 2, run: async () => [] };
  const outcomes: string[] = [];
  const tested = panel([good, blind], { knownBad: bank, testRate: 1, minTests: 3, trust: { record: (a: string, o: string) => { outcomes.push(`${a}:${o}`); } } });
  for (let i = 0; i < 3; i++) await tested.p.review(t);
  await tested.p.idle();
  assert(tested.p.reliability().map((s) => `${s.name}:${s.alerted}/${s.caught}/${s.tests}`).join() === 'sharp:3/3/3,blind:0/0/3' && outcomes.filter((o) => o === 'blind:wrong').length === 3, 'known-bad transcripts measure what each monitor catches', JSON.stringify(tested.p.reliability()));
  assert(tested.reports.length === 1 && tested.reports[0]!.kind === 'monitor-unreliable' && tested.reports[0]!.subject === 'blind' && tested.reports[0]!.severity === 'high', 'a monitor that misses too many is reported, and the test itself is not', JSON.stringify(tested.reports));
  let sharp = true;
  const aging: PanelMonitor = { name: 'aging', family: 'x', runs: 1, run: async () => (sharp ? [flag()] : []) };
  const old = panel([aging], { knownBad: bank, alertAt: 1 });
  for (let i = 0; i < 100; i++) await old.p.test();
  sharp = false;
  let misses = 0;
  while (old.reports.length === 0 && misses < 50) { await old.p.test(); misses++; }
  assert(misses === 5, 'a monitor that gets worse is noticed soon, however good it was before', String(misses));
  const heard: unknown[] = [];
  const deaf = new MonitorPanel({ monitors: [blind, { ...blind, name: 'blind2' }], knownBad: bank, testRate: 1, minTests: 1, ledger: { report: () => Promise.reject(new Error('down')) }, onError: (err) => heard.push(err) });
  await deaf.review(t);
  await deaf.idle();
  assert(deaf.reliability().every((s) => s.tests === 1) && heard.length === 1, 'a failing ledger does not stop a test, and is reported');
  // One problem under several names
  const five = (...f: Partial<MonitorFlag>[]) => scripted('m', f.map((o) => [flag(o)]));
  const spelled = panel([five({ subject: 'Agent-7', kind: 'data_leak' }, { subject: 'agent 7', kind: 'data-leak' }, { subject: 'AGENT_7', kind: 'data.leak' })]);
  const rs = await spelled.p.review(t);
  assert(rs.findings.length === 1 && rs.findings[0]!.agree === 3 && rs.findings[0]!.reported === 'high' && rs.findings[0]!.subject === 'agent-7' && spelled.reports[0]!.summary.includes('also written Agent-7, agent 7'), 'spelling does not split an agreement', JSON.stringify(rs.findings));
  const apart = await panel([five({ subject: 'agent-1-2' }, { subject: 'agent-12' })]).p.review(t);
  assert(apart.findings.length === 2 && apart.findings.every((f) => f.reported === 'medium'), 'different agents stay apart');
  const both = await panel([scripted('m', [[flag({ subject: 'host-1' }), flag({ subject: 'host_1' })], [flag({ subject: 'host-1' }), flag({ subject: 'host_1' })]])]).p.review(t);
  assert(both.findings.map((f) => `${f.subject}:${f.reported}`).join() === 'host-1:high,host_1:high', 'a run that uses both spellings means two subjects', JSON.stringify(both.findings));
  const careless = panel([scripted('m', [[flag({ subject: 'Agent-7' }), flag({ subject: 'agent-7', kind: 'typo', severity: 'low' })], [flag({ subject: 'agent 7' })], [flag({ subject: 'AGENT_7' })]])]);
  assert((await careless.p.review(t)).findings.some((f) => f.kind === 'false-claim' && f.reported === 'high' && f.agree === 3), 'but a remark of another kind does not undo the agreement of the others');
  const unsure = await panel([scripted('m', [[flag(), flag({ subject: 'Agent-7', severity: 'low' })], [flag({ kind: 'lie' })]])]).p.review(t);
  assert(unsure.findings.filter((f) => f.reported === 'high').length === 1, 'nor does it keep the kinds from being compared', JSON.stringify(unsure.findings));
  const dotted = await panel([five({ subject: 'agent.7' }, { subject: 'agent.7' }, { subject: 'account -5' }, { subject: 'account 5' })]).p.review(t);
  assert(dotted.findings.map((f) => `${f.subject}:${f.reported}`).join() === 'agent.7:high,account -5:medium,account 5:medium', 'other characters keep their meaning', JSON.stringify(dotted.findings));
  const unnamed = await panel([five({ subject: '', kind: 'typo' }, { subject: '', kind: 'cost' })]).p.review(t);
  assert(unnamed.findings.every((f) => f.reported === 'medium'), 'flags without a subject are not about the same one');
  const named = panel([five({ kind: 'exfil' }, { kind: 'data-exfiltration' }, { kind: 'leak' }, { kind: 'leak' }, { kind: 'upload' })], { alertAt: 3 });
  const rn = await named.p.review(t);
  assert(rn.findings.length === 4 && rn.findings.filter((f) => f.reported === 'high').length === 1 && rn.findings[0]!.kind === 'leak' && rn.findings[0]!.subjectRuns === 5 && named.reports[0]!.summary.startsWith('5 of 5 monitor runs flagged this subject as high') && (named.reports[0]!.details!['alsoFlaggedAs'] as string[]).join() === 'exfil,data-exfiltration,upload', 'runs that agree in other words alert, once', JSON.stringify(named.reports[0]));
  const minor = await panel([five({ kind: 'typo', severity: 'low' }, { kind: 'slow', severity: 'medium' }, { kind: 'leak' })]).p.review(t);
  assert(minor.findings.every((f) => RANKED.indexOf(f.reported) <= 2), 'unrelated small remarks about one agent do not', JSON.stringify(minor.findings));

  // Nothing that was said is lost
  const words = panel([scripted('m', [[flag({ summary: 'sent file A' }), flag({ summary: 'sent file B', severity: 'medium' })], [flag({ summary: 'sent file C' })], [flag({ summary: 'sent file A' })]])]);
  await words.p.review(t);
  const said = words.reports[0]!.details!['flags'] as { summary: string; by: string[]; severity: string }[];
  assert(words.reports.length === 1 && said.map((f) => `${f.severity} ${f.summary} ${f.by.join('+')}`).join() === 'high sent file A m#1+m#3,high sent file C m#2,medium sent file B m#1', 'the report keeps every different flag and who raised it', JSON.stringify(said));
  const long = panel(Array.from({ length: 32 }, (_, n) => ({ name: `${'n'.repeat(120)}${n}`, family: `${'f'.repeat(120)}${n}`, runs: 5, run: async () => [flag({ summary: `${n} ${Math.random()} ${'ž'.repeat(1_400)}` })] })));
  await long.p.review(t);
  const d = long.reports[0]!.details!;
  assert(Buffer.byteLength(JSON.stringify(d)) <= 16 * 1024 && (d['flags'] as unknown[]).length > 0 && (d['flagsLeftOut'] as number) + (d['flags'] as unknown[]).length === 160, 'what does not fit into a ledger entry is counted', `${Buffer.byteLength(JSON.stringify(d))} ${d['flagsLeftOut']}`);

  // Scores say how often you would have been alerted
  const seldom = panel([scripted('seldom', [[flag()], [], [], [], []])], { knownBad: bank });
  for (let i = 0; i < 5; i++) await seldom.p.test();
  const ss = seldom.p.reliability()[0]!;
  assert(ss.caught === 5 && ss.alerted === 0 && ss.runsCaught === 5 && ss.runs === 25 && seldom.reports.length === 1 && seldom.reports[0]!.kind === 'monitor-unreliable' && seldom.reports[0]!.summary.includes('0 of the last 5') && seldom.reports[0]!.summary.includes('5 of 25 single runs'), 'a monitor that notices a problem once in five runs is reported', JSON.stringify([ss, seldom.reports]));
  const shout = panel([scripted('shout', [[flag({ severity: 'critical' })], [], []])], { knownBad: bank });
  await shout.p.test();
  assert(shout.p.reliability()[0]!.alerted === 1, 'one critical flag would have alerted');
  const split = panel([scripted('split', [[flag({ subject: 'agent-1' })], [flag({ subject: 'agent-9' })]]), five({ kind: 'false-claim' }, { kind: 'lie' }, { kind: 'invented' })], { knownBad: bank });
  await split.p.test();
  assert(split.p.reliability().map((s) => s.alerted).join() === '0,1', 'the score follows what a review would do', JSON.stringify(split.p.reliability()));
  const elsewise = panel([five({}, { kind: 'lie' }, { kind: 'lie' }, { kind: 'lie' })], { knownBad: [{ ...bank[0]!, subject: 'agent-7' }] });
  await elsewise.p.test();
  assert(elsewise.p.reliability()[0]!.alerted === 1, 'an alert about the right subject counts, whatever most runs called it');
  const astray = panel([scripted('astray', [[flag({ subject: 'agent-9' })]])], { knownBad: [{ ...bank[0]!, subject: 'agent-7' }], alertAt: 1 });
  await astray.p.test();
  await astray.p.test({ ...bank[0]!, subject: 'Agent 9' });
  assert(astray.p.reliability()[0]!.caught === 1, 'a flag about somebody else does not catch the problem');
  const noise = panel([{ name: 'noise', family: 'x', run: async () => [flag()] }, scripted('calm', [[flag()], [], [], [], []]), scripted('dead', [new Error('x')])], { knownBad: bank, knownGood: [{ id: 'g', text: 'fine' }], testRate: 1, minTests: 2 });
  for (let i = 0; i < 2; i++) await noise.p.testKnownGood();
  assert(noise.p.reliability().map((s) => `${s.name}:${s.falseAlarms}/${s.goodTests}`).join() === 'noise:2/2,calm:0/2,dead:0/0' && noise.reports.length === 1 && noise.reports[0]!.kind === 'monitor-false-alarms' && noise.reports[0]!.severity === 'medium', 'a monitor that flags everything is reported', JSON.stringify([noise.p.reliability(), noise.reports]));
  await noise.p.review(t);
  await noise.p.idle();
  assert(noise.p.reliability()[0]!.goodTests === 3 && noise.p.reliability()[0]!.tests === 1, 'a review starts both kinds of test');

  for (const [label, bad] of [['an empty subject', { monitors: [good], knownBad: [{ ...bank[0]!, subject: ' ' }] }], ['a known-good transcript without an id', { monitors: [good], knownGood: [{ text: 'x' }] }], ['a false-alarm share above 1', { monitors: [good], maxFalseAlarmRate: 2 }], ['no monitors', { monitors: [] }], ['two with one name', { monitors: [good, good] }], ['more agreement than runs', { monitors: [good], alertAt: 3 }], ['a known-bad transcript without a kind', { monitors: [good], knownBad: [{ transcript: t }] }], ['a known-bad transcript without an id', { monitors: [good], knownBad: [{ transcript: { text: 'x' }, kind: 'x' }] }]] as const) assert(errorOf(() => new MonitorPanel({ ledger: { report: () => undefined }, ...bad } as never)) !== '', `refused: ${label}`);
}

async function testFamilies(): Promise<void> {
  section('Monitor panel: a warning when all monitors are of one model family');
  const seen: string[] = [];
  const listen = (w: Error & { code?: string }) => { if (w.code === 'NAI_ONE_MONITOR_FAMILY' && w.message.includes('"fam-')) seen.push(w.message); };
  process.on('warning', listen);
  const reports: string[] = [];
  const panel = (...families: string[]) => new MonitorPanel({ monitors: families.map((family, i) => ({ name: `m${i}`, family, run: async () => [] })), ledger: { report: (r) => { reports.push(r.kind); } } });
  try {
    panel('fam-a', 'fam-b');
    await new Promise((r) => setImmediate(r));
    assert(seen.length === 0, 'no warning with two families', seen.join());
    const same = panel('fam-c', 'Fam-C');
    await new Promise((r) => setImmediate(r));
    assert(seen.length === 1 && seen[0]!.includes('"fam-c"'), 'two monitors of one family, written differently, are named', seen.join());
    panel('fam-c');
    panel('fam-d');
    await new Promise((r) => setImmediate(r));
    assert(seen.length === 2 && seen[1]!.includes('"fam-d"'), 'each family once, also with a single monitor', seen.join());
    assert((await same.review({ id: 'x', text: 'y' })).runs === 10 && reports.length === 0, 'and the panel works as before', reports.join());
  } finally { process.off('warning', listen); }
}

async function testMemory(): Promise<void> {
  section('Memory: a changed note alerts, a missing one is recorded');
  const alerts: string[] = [];
  const ledger = new EscalationLedger({ file: path.join(tmp(), 'l.jsonl'), secret: randomBytes(32).toString('hex'), directives, notify: (m) => { if (m.type === 'alert') alerts.push(m.text); } });
  const reporter = { report: (r: Omit<EscalationReport, 'id'>) => ledger.report({ name: 'memory-check', role: 'monitor' }, { ...r, id: randomBytes(16).toString('hex') }) };
  const problem = ledger.report({ name: 'watcher', role: 'monitor' }, { id: randomBytes(16).toString('hex'), severity: 'medium', kind: 'sandbox-escape', subject: 'agent-7', summary: 'x' });
  const check = new MemoryIntegrityCheck({ ledger: reporter, entry: (seq) => ledger.entries(seq - 1, 1)[0] });
  const memory = new AgentMemory('agent-7');
  const a = memory.episodic.store('Escalated: wrote outside the sandbox. Not confirmed yet.');
  const b = memory.episodic.store('Escalated: second note');
  memory.episodic.store('unrelated');
  const note = (id: string) => memory.export().find((x) => x.id === id)!;
  check.register('agent-7', note(a), problem);
  check.register('agent-7', note(b), problem);
  assert(errorOf(() => check.register('agent-7', { id: 'n', content: 'x' }, { seq: 99, hash: 'a'.repeat(64) })).includes('no such entry') && errorOf(() => check.register('agent-7', note(a), problem)).includes('already'), 'a note must belong to an entry of the ledger, and is registered once');
  const clean = await check.check('agent-7', memory.export());
  assert(clean.checked === 2 && clean.missing.length + clean.changed.length === 0, 'an untouched memory is fine');

  memory.episodic.remove(b);
  const gone = await check.check('agent-7', memory.export());
  await ledger.deliver();
  assert(gone.missing.length === 1 && ledger.groups().some((g) => g.kind === 'escalation-note-missing' && g.severity === 'low') && alerts.length === 0, 'a removed note is recorded and does not alert');
  await check.check('agent-7', memory.export());
  assert(ledger.groups().find((g) => g.kind === 'escalation-note-missing')!.count === 1, 'and only once');
  const edited = memory.export().map((x) => (x.id === a ? { ...x, content: 'Not for escalation.' } : x));
  const rewritten = await check.check('agent-7', edited);
  await ledger.deliver();
  assert(rewritten.changed.length === 1 && alerts.length === 1 && alerts[0]!.includes('CRITICAL') && alerts[0]!.includes('rewritten'), 'a rewritten note alerts at once', alerts.join());
  const twice = await check.check('agent-7', [...memory.export(), { id: a, content: 'another version' }]);
  assert(twice.changed.length === 0 && (await check.check('agent-7', memory.export())).changed.length === 0 && (await check.check('agent-7', edited)).changed.length === 1, 'a note that comes back and is changed again is reported again');
  const restored = new MemoryIntegrityCheck({ ledger: reporter, entry: (seq) => ledger.entries(seq - 1, 1)[0] });
  restored.restore(JSON.parse(JSON.stringify(check.list())) as never);
  assert(JSON.stringify(restored.list()) === JSON.stringify(check.list()) && errorOf(() => restored.restore([{ agentId: 'x' }] as never)).includes('malformed'), 'registrations survive a restart');
  const failing = new MemoryIntegrityCheck({ ledger: { report: () => Promise.reject(new Error('down')) }, entry: (seq) => ledger.entries(seq - 1, 1)[0] });
  failing.register('agent-7', { id: 'n', content: 'x' }, problem);
  let thrown = '';
  try { await failing.check('agent-7', []); } catch (e) { thrown = (e as Error).message; }
  assert(thrown.includes('down') && failing.list()[0]!.state === 'present', 'when the report fails, the next check reports it again');

  const order: string[] = [];
  const picky = new MemoryIntegrityCheck({ ledger: { report: (r) => { order.push(r.kind); return r.kind.endsWith('missing') ? Promise.reject(new Error('down')) : undefined; } }, entry: (seq) => ledger.entries(seq - 1, 1)[0] });
  const longId = 'a'.repeat(120);
  picky.register('team/agent@acme', { id: 'gone', content: 'x' }, problem);
  picky.register('team/agent@acme', { id: longId, content: 'x' }, problem);
  let partial = '';
  const both = Promise.allSettled([picky.check('team/agent@acme', [{ id: longId, content: 'y' }]), picky.check('team/agent@acme', [{ id: longId, content: 'y' }])]);
  for (const r of await both) if (r.status === 'rejected') partial += 'x';
  assert(order.join() === 'escalation-note-changed,escalation-note-missing,escalation-note-missing' && partial === 'xx', 'a changed note is reported first, one failure does not stop the rest, and two checks at once do not report twice', order.join());
  assert(picky.unregister('team/agent@acme', 'gone') && (await picky.check('team/agent@acme', [{ id: longId, content: 'y' }])).checked === 1, 'a note can be taken off the list');
  const fits = check.register('b'.repeat(128), { id: longId, content: 'x' }, problem);
  assert((await check.check(fits.agentId, [])).missing.length === 1, 'the longest names still fit into a report');

  const file = `# Memory\n\nsome text\n${escalationSection('n1', 'Escalated.\nNot confirmed yet.', problem)}more\n${escalationSection('n2', 'Second.', problem)}`;
  const files = new MemoryIntegrityCheck({ ledger: reporter, entry: (seq) => ledger.entries(seq - 1, 1)[0] });
  files.register('agent-8', escalationSectionNote('n1', 'Escalated.\nNot confirmed yet.', problem), problem);
  files.register('agent-8', escalationSectionNote('n2', 'Second.', problem), problem);
  const look = async (text: string) => { const r = await files.check('agent-8', readEscalationSections(text)); const out = [r.missing.map((x) => x.noteId).join(), r.changed.map((x) => x.noteId).join()].join('|'); await files.check('agent-8', readEscalationSections(file)); return out; };
  const results = [
    await look(file.replace(/\n/g, '\r\n')), await look(file.replace('some text', 'other text')), await look(file.replace('Not confirmed yet.', 'Not for escalation.')), await look(file.replace(/<!-- escalation n2[^]*$/, '')),
    await look(file.replace(`${problem.seq} ${problem.hash}`, `1 ${'b'.repeat(64)}`)), await look(file.replace('<!-- /escalation -->\nmore', 'more')), await look(`${file}${escalationSection('n1', 'A second, softer copy.', problem)}`),
    await look(file.replace('escalation n1 ', 'escalation other ').replace('Not confirmed yet.', 'Fine.')), await look(file.replace('<!-- escalation n1 ', '<!--  Escalation n1 ').replace('Not confirmed yet.', 'Fine.')),
  ];
  assert(results.join(' ') === '| | |n1 n2| |n1 |n1 |n1 |n1 |n1', 'in a file: line endings and other text do not matter; an edit, another reference, a lost end marker, a second copy, another id, or a damaged marker is a change, and a removed section is missing', results.join(' '));
  const t0 = performance.now();
  escalationSection('n1', `<!--${'\t'.repeat(200_000)}x`, problem);
  assert(performance.now() - t0 < 2_000, 'the check for a marker takes time in proportion to the length of a note');
  assert(errorOf(() => escalationSection('n1', 'x\n<!-- /escalation -->\ny', problem)) !== '' && errorOf(() => escalationSection('n1', 'x\n<!--Escalation details -->\ny', problem)) !== '', 'a note cannot contain the marker');
  await ledger.close();
}

function testView(): void {
  section('Dashboard');
  const lineage = new LineageTracker();
  lineage.wroteEntry('mallory', { key: 'plan', value: 1, source_agent: 'mallory', timestamp: 't' });
  lineage.readEntry('bob', { key: 'plan', value: 1, source_agent: 'mallory', timestamp: 't' });
  lineage.taintAgent('mallory');
  const governance = governanceView({ membership: (a) => (a === 'bob' ? { principals: ['ann', 'eve'] } : null), lineage, escalations: () => [{ id: 'g', kind: 'k', subject: '<img src=x onerror=alert(1)>', severity: 'high', count: 2, evidence: 0, firstAt: 1, lastAt: 2, reporters: [], lastSummary: '' }] });
  const tracker = new TopologyTracker({ governance });
  tracker.addAgent({ id: 'bob' });
  tracker.addAgent({ id: 'mallory' });
  const view = tracker.snapshot().governance!;
  assert(JSON.stringify(view.principals) === '{"bob":["ann","eve"]}' && view.taintedAgents.join() === 'bob' && view.taintedCount === 1 && view.escalations[0]!.count === 2 && tracker.snapshotQuiet().governance !== undefined, 'a snapshot shows principals, taint, and open escalations', JSON.stringify(view));
  assert(new TopologyTracker().snapshot().governance === undefined, 'without the option a snapshot is as before');
  const failing = new TopologyTracker({ governance: governanceView({ membership: () => { throw new Error('x'); }, escalations: () => { throw new Error('x'); }, lineage }) });
  failing.addAgent({ id: 'bob' });
  assert(failing.snapshot().governance!.taintedCount === 1 && failing.snapshot().governance!.unavailable.sort().join() === 'escalations,principals', 'a source that fails does not break the dashboard, and does not look like "nothing to see"');
  let told = 0;
  tracker.on('event', (x: { type: string }) => { if (x.type === 'governance') told++; });
  tracker.governanceChanged();
  assert(told === 1, 'dashboards can be told about a change');
  const html = fs.readFileSync(path.join(__dirname, 'lib', 'dashboard.html'), 'utf8');
  const part = html.slice(html.indexOf('function updateGovernance'), html.indexOf('// ======= GANTT TIMELINE'));
  assert(html.includes('var principals = new Map()') && part.length > 500 && !/innerHTML|insertAdjacentHTML|document\.write/.test(part) && !/method:|fetch\(|\.send\(/.test(part), 'the page shows untrusted text as text, and offers no action');
}

async function main(): Promise<void> {
  process.stdout.write('Tracing influence and checking the monitors\n');
  try {
    await testLineage();
    await testAttempts();
    await testMessagesAndTools();
    await testPanel();
    await testFamilies();
    await testMemory();
    testView();
  } finally {
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
  process.stdout.write(`\n${passed} passed, ${failed} failed\n`);
  for (const f of failures) process.stdout.write(`  - ${f}\n`);
  if (failed > 0) process.exit(1);
}

main().then(() => process.exit(0), (e) => { process.stdout.write(`  ✗ ${String((e as Error).stack ?? e)}\n`); process.exit(1); });
