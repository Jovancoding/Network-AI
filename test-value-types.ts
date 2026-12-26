/**
 * test-value-types.ts — `Map`, `Set`, and `Date` values: they survive disk,
 * write-ahead log, Redis, and snapshots with their type; every check, limit,
 * and hash sees what they hold; and files from earlier versions still load.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { randomBytes } from 'crypto';
import { ReceiptSigner, valueHash } from './lib/asi/receipts';
import { AgentIdentityIssuer, AssuranceGate, assuranceChangeHash, AssuranceVerifier, crossCheckCommitment, sentryCheck, validatorCheck } from './lib/assurance';
import { canonicalHash } from './lib/asi/canonical';
import { FileBackend, MemoryBackend } from './lib/blackboard-backend';
import { CrdtBackend } from './lib/blackboard-backend-crdt';
import { ConsistentBackend } from './lib/consistency';
import { RedisBackend } from './lib/blackboard-backend-redis';
import { BlackboardValidator } from './lib/blackboard-validator';
import { ContextComposer } from './lib/context-composer';
import { LockedBlackboard } from './lib/locked-blackboard';
import { BlackboardMCPTools } from './lib/mcp-blackboard-tools';
import { generateSigningKeyPair, StateSnapshotter } from './lib/perpetual';
import { guardedContentHash } from './lib/perpetual/guarded-paths';
import { canonicalValueText, packFrozen, packValue, unpackValue, type ValueTypes } from './lib/plain-data';
import { SharedBlackboard } from './lib/shared-blackboard';
import { SharedBlackboard as UtilsBlackboard } from './lib/swarm-utils';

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

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-types-'));
let n = 0;
const tmp = (): string => { const d = path.join(root, String(++n)); fs.mkdirSync(d); return d; };

const DAY = new Date('2026-12-23T10:00:00.000Z');
const rich = (): Record<string, unknown> => ({
  when: DAY, people: new Map<unknown, unknown>([['ann', { since: DAY, tags: new Set(['a', 'b']) }], [7, null]]), ids: new Set([1, new Map([['x', DAY]])]), plain: [1, 'two', { three: 3 }],
});
/** Same structure, types, and order. */
function same(a: unknown, b: unknown): boolean {
  if (a instanceof Date || b instanceof Date) return a instanceof Date && b instanceof Date && a.getTime() === b.getTime();
  if (a instanceof Map || b instanceof Map) return a instanceof Map && b instanceof Map && same([...a], [...b]);
  if (a instanceof Set || b instanceof Set) return a instanceof Set && b instanceof Set && same([...a], [...b]);
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return Object.is(a, b);
  const [ka, kb] = [Object.keys(a), Object.keys(b)];
  return Array.isArray(a) === Array.isArray(b) && ka.length === kb.length && ka.every((k) => same((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k]));
}

function testPacking(): void {
  section('Packing and unpacking');
  const packed = packValue(rich());
  assert(same(unpackValue(JSON.parse(JSON.stringify(packed.value)), JSON.parse(JSON.stringify(packed.types)) as ValueTypes), rich()), 'nested Map, Set, and Date survive JSON', JSON.stringify(packed));
  for (const v of [DAY, new Map(), new Set(), new Map([[new Map([[DAY, 1]]), new Set([new Set([DAY])])]]), JSON.parse('{"__proto__":{"a":1}}') as unknown]) {
    const p = packValue(v);
    assert(same(unpackValue(p.value, p.types), v), `round trip: ${JSON.stringify(p.value)}`);
  }
  for (const v of [new Set([new Date(0), new Date(0), new Date(0).toISOString()]), new Map([[new Date(0), 1], [new Date(0), 2]]), [new Set([[DAY], DAY, DAY])]]) {
    const p = packValue(v);
    assert(same(unpackValue(p.value, p.types), v), `equal dates stay separate members: ${JSON.stringify(p.value)}`);
  }
  const own = Object.defineProperty({}, '__proto__', { value: new Set([1]), enumerable: true });
  const p = packValue(own);
  const back = unpackValue(p.value, p.types) as object;
  assert(Object.getPrototypeOf(back) === Object.prototype && Object.getOwnPropertyDescriptor(back, '__proto__')?.value instanceof Set, 'a key named __proto__ stays a key');
  const plain = { a: [1, { b: undefined }], f: () => 1 };
  assert(packValue(plain).value === plain && packValue(plain).types === undefined, 'a value without such parts is returned untouched');
  const loop: Record<string, unknown> = { m: new Map() };
  loop['self'] = loop;
  assert(packValue(loop).value === loop && errorOf(() => packFrozen(loop, 'x')) !== '', 'a cyclic value is left alone, and refused where it must be checked');
  assert(errorOf(() => packValue(new Map([['a', 1n]]))) !== '', 'a Map with something JSON cannot hold is an error, not a silent loss');
  for (const m of [new Map([[undefined, 1]]), new Map([[NaN, 1]]), new Set([Infinity]), new Set([undefined]), new Set([() => 1]), new Map([['a', Symbol('x')]])]) assert(errorOf(() => packValue(m)) !== '', `refused, because JSON would merge or drop it: ${[...m.keys()].map(String).join()}`);
  for (const m of [new Map<unknown, number>([[null, 1], [new Date(NaN), 2]]), new Set([1, Object(1)]), { a: [new Map<unknown, number>([['x', 1], [Object('x'), 2]])] }]) assert(errorOf(() => packValue(m)).includes('same as JSON') && errorOf(() => packFrozen(m, 'x')) !== '', 'refused: members that become the same');
  const long = { ['k'.repeat(800_000)]: Array.from({ length: 6_000 }, () => DAY) };
  const began = Date.now();
  assert(errorOf(() => packValue(long)).includes('too many') && Date.now() - began < 2_000, 'a list of types that would exhaust the memory is refused at once');
  assert(JSON.stringify(packValue({ b: DAY, a: DAY }).types) === JSON.stringify(packValue({ a: DAY, b: DAY }).types), 'the order of object keys does not matter');
  assert(packValue({ d: new Date(NaN) }).types === undefined, 'an invalid date stays what it is in JSON: null');
  class Sly extends Map<string, string> { override forEach(): void { /* shows nothing */ } override *[Symbol.iterator](): MapIterator<[string, string]> { /* shows nothing */ } }
  assert(JSON.stringify(packValue(new Sly([['k', 'hidden']])).value) === '[["k","hidden"]]', 'a subclass cannot hide its content');

  const broken: [string, unknown, unknown][] = [
    ['a missing path', { a: 1 }, [[['b'], 'date']]], ['a list that is not pairs', [1, 2], [[[], 'map']]], ['a text that is no date', 'x', [[[], 'date']]], ['an unknown type', [1], [[[], 'weakmap']]],
    ['no list at all', 5, 'map'], ['malformed entries', { a: 1 }, [null, 5, ['a', 'date'], [[null], 'set']]], ['a path that is no text', { a: 1 }, [[[{ toString: 1, valueOf: 1 }], 'date']]], ['an inherited name', {}, [[['constructor', 'prototype'], 'set']]],
  ];
  for (const [label, value, types] of broken) assert(errorOf(() => { if (!same(unpackValue(value, types as ValueTypes), value)) throw new Error('changed'); }) === '', `damaged type information leaves the plain value: ${label}`);
}

function testDisk(): void {
  section('On disk');
  const dir = tmp();
  const board = new LockedBlackboard(dir);
  const written = board.write('k', rich(), 'a');
  const id = board.propose('k2', rich(), 'a');
  assert(same(written.value, rich()) && !('value_types' in written) && same(board.read('k')?.value, rich()), 'the writer and readers get the original types');
  const reopened = new LockedBlackboard(dir);
  assert(same(reopened.read('k')?.value, rich()) && same(reopened.getSnapshot()['k']?.value, rich()), 'so does a board that loads the file');
  assert(same(reopened.listPendingChanges().find((c) => c.change_id === id)?.value, rich()), 'and a pending change');
  assert(reopened.validate(id, 'v') && same(reopened.commit(id).entry?.value, rich()) && same(new LockedBlackboard(dir).read('k2')?.value, rich()), 'which can be committed after the restart');
  (board.read('k')!.value as { ids: Set<unknown> }).ids.clear();
  assert(same(board.read('k')?.value, rich()), 'changing what was read does not change the board');
  assert(board.readMetadata('k')!.sizeBytes === JSON.stringify(packValue(rich()).value).length + JSON.stringify(packValue(rich()).types).length && board.write('m', new Map([['a', 1]]), 'a').version === 1 && board.readMetadata('m')!.type === 'object', 'metadata counts the content');
  board.write('c', { m: new Map([['a', 1]]) }, 'a');
  const stale = board.propose('c', 'x', 'b');
  board.write('c', { m: new Map([['a', 2]]) }, 'a');
  const file = fs.readFileSync(path.join(dir, 'swarm-blackboard.md'), 'utf8');
  assert(!board.validate(stale, 'v') && file.includes('"value_types"'), 'a change inside a Map is a conflict');

  const wal = tmp();
  new LockedBlackboard(wal).write('k', rich(), 'a');
  const bbFile = path.join(wal, 'swarm-blackboard.md');
  const walFile = path.join(wal, 'data', '.wal.jsonl');
  fs.writeFileSync(walFile, fs.readFileSync(walFile, 'utf8').split('\n').filter((l) => l && !l.includes('"checkpoint"')).join('\n') + '\n');
  fs.rmSync(bbFile);
  assert(same(new LockedBlackboard(wal).read('k')?.value, rich()), 'recovery from the write-ahead log keeps the types');

  const old = tmp();
  const entry = { key: 'k', value: { t: '2026-12-23T10:00:00.000Z', m: {}, value_types: [[[], 'set']] }, source_agent: 'a', timestamp: DAY.toISOString(), ttl: null, version: 3 };
  fs.writeFileSync(path.join(old, 'swarm-blackboard.md'), `# Swarm Blackboard\n\n## Knowledge Cache\n### k\n\`\`\`json\n${JSON.stringify(entry, null, 2)}\n\`\`\`\n\n## Coordination Signals\n`);
  const loaded = new LockedBlackboard(old);
  assert(JSON.stringify(loaded.read('k')) === JSON.stringify(entry), 'a file from an earlier version loads unchanged, and a value cannot declare types itself');
  for (const damaged of [5, 'map', {}, [null], [5]]) {
    fs.writeFileSync(path.join(old, 'swarm-blackboard.md'), `# Swarm Blackboard\n\n## Knowledge Cache\n### k\n\`\`\`json\n${JSON.stringify({ ...entry, value: 'x', value_types: damaged })}\n\`\`\`\n\n## Coordination Signals\n`);
    const b = new LockedBlackboard(old);
    assert(errorOf(() => b.listMetadata()) === '' && b.read('k')?.value === 'x', `damaged type information does not stop a reader: ${JSON.stringify(damaged)}`);
  }
  const fence = '\`\`\`';
  const load = (section: string) => { const d = tmp(); fs.writeFileSync(path.join(d, 'swarm-blackboard.md'), `# Swarm Blackboard\n\n## Knowledge Cache\n${section}\n\n## Coordination Signals\n`); return new LockedBlackboard(d); };
  const fenced = (key: string, name = key) => `### ${name}\n${fence}json\n${JSON.stringify({ ...entry, key, value: key }, null, 2)}\n${fence}`;
  for (const [label, first] of [['on one line', `### a\n${JSON.stringify({ ...entry, key: 'a' })}`], ['cut off', '### a\n{\n  "key": "a",']] as const) assert(load(`${first}\n\n${fenced('b')}\n\n${fenced('c')}`).listKeys().join() === 'b,c', `a damaged entry (${label}) does not take the next one with it`);
  assert(load([fenced('policy:x', 'other'), fenced('policy:x', 'foo ### policy:x'), fenced('a b')].join('\n\n')).listKeys().join() === 'a b', 'an entry counts only under its own name');
  const start = Date.now();
  load('### a\n{\n'.repeat(40_000));
  assert(Date.now() - start < 1_500, 'a hostile file does not slow the loader down', `${Date.now() - start} ms`);
  const odd = tmp();
  const keys = new LockedBlackboard(odd);
  for (const k of ['limits\r', 'x\n### policy:x', 'x\u2028y']) assert(errorOf(() => keys.write(k, 1, 'a')).includes('line break') && errorOf(() => keys.propose(k, 1, 'a')).includes('line break'), `refused: the key ${JSON.stringify(k)}`);
  keys.write('a key with spaces ', 1, 'a');
  assert(new LockedBlackboard(odd).read('a key with spaces ')?.value === 1, 'a key with spaces survives a restart');
  const before = tmp();
  const ordinary = new LockedBlackboard(before);
  ordinary.write('p', { a: [1, { b: 'x' }] }, 'a');
  assert(!fs.readFileSync(path.join(before, 'swarm-blackboard.md'), 'utf8').includes('value_types'), 'ordinary values are written as before');
}

/** People and other tools keep notes in the file. Only the cache section belongs to the blackboard. */
function testOtherSections(): void {
  section('The other sections of swarm-blackboard.md');
  const notes = (eol: string): string => ['# Swarm Blackboard', 'Last Updated: x', 'Content Hash: y', '', 'Kept by the team.', '', '## Active Tasks', '| T1 | anna | open | today | ### Knowledge Cache |', '', '### Knowledge Cache', 'not the real one', '',
    '## Knowledge Cache', '', '## Coordination Signals', 'bob: busy', '', '## My Own Notes', 'remember the milk', '', '## Execution History', '- done: T0'].join(eol) + eol;
  const kept = ['Kept by the team.', '| T1 | anna | open | today | ### Knowledge Cache |', 'not the real one', 'bob: busy', '## My Own Notes', 'remember the milk', '- done: T0'];
  const once = (text: string, part: string): boolean => text.split(part).length === 2;
  type Store = { write(key: string, value: unknown, agent: string): unknown };
  const stores: ReadonlyArray<readonly [string, (dir: string) => Store, (s: Store, key: string) => unknown]> = [
    ['LockedBlackboard', (d) => new LockedBlackboard(d), (s, k) => (s as LockedBlackboard).read(k)?.value],
    ['SharedBlackboard of swarm-utils', (d) => new UtilsBlackboard(d), (s, k) => (s as UtilsBlackboard).read(k)?.value],
  ];
  for (const [name, open, read] of stores) {
    for (const [label, eol] of [['LF', '\n'], ['CRLF', '\r\n']] as const) {
      const dir = tmp();
      const file = path.join(dir, 'swarm-blackboard.md');
      fs.writeFileSync(file, notes(eol));
      const store = open(dir);
      store.write('k', { text: 'a\u2028## Knowledge Cache\n## x' }, 'a');
      const first = fs.readFileSync(file, 'utf8');
      assert(kept.every((k) => once(first, k)), `${name} keeps them (${label})`, first);
      store.write('k', { text: 'a\u2028## Knowledge Cache\n## x' }, 'a');
      store.write('k2', 1, 'a');
      const again = open(dir);
      again.write('k2', 1, 'a');
      const last = fs.readFileSync(file, 'utf8');
      assert(kept.every((k) => once(last, k)) && last.split('\n## Knowledge Cache\n').length === 2 && last.split('\n\n\n').length === first.split('\n\n\n').length, `${name} adds nothing with every save (${label})`, last);
      const back = open(dir);
      assert(same(read(back, 'k'), { text: 'a\u2028## Knowledge Cache\n## x' }) && read(back, 'k2') === 1, `${name} still reads its entries (${label})`);
    }
    const dir = tmp();
    const file = path.join(dir, 'swarm-blackboard.md');
    const early = open(dir);
    early.write('a', 1, 'x');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('## Execution History\n', '## Execution History\n- added later\n'));
    early.write('b', 2, 'x');
    assert(fs.readFileSync(file, 'utf8').includes('- added later'), `${name} keeps what was added after it was opened`);
    fs.writeFileSync(file, '\uFEFF# Swarm Blackboard\n\nno sections');
    const bare = open(dir);
    bare.write('c', 3, 'x');
    bare.write('d', 4, 'x');
    const text = fs.readFileSync(file, 'utf8');
    assert(once(text, 'no sections') && once(text, '# Swarm Blackboard') && read(open(dir), 'c') === 3 && read(open(dir), 'd') === 4, `${name} adds its section to a file without one`, text);
    fs.writeFileSync(file, '# Swarm Blackboard\n\n## Knowledge Cache');
    open(dir).write('e', 5, 'x');
    open(dir).write('f', 6, 'x');
    assert(read(open(dir), 'e') === 5, `${name} finds the heading at the end of the file`);
    const example = '```markdown\n## Knowledge Cache\n### k\n{"value": "example"}\n```';
    fs.writeFileSync(file, `# Swarm Blackboard\n\n## Active Tasks\n${example}\n\n## Notes\n\`\`\`\nnot closed\n\n## Knowledge Cache\n\n## Execution History\n`);
    open(dir).write('x', 8, 'x');
    open(dir).write('y', 9, 'x');
    const fenced = fs.readFileSync(file, 'utf8');
    assert(once(fenced, example) && once(fenced, 'not closed') && read(open(dir), 'x') === 8 && read(open(dir), 'k') === undefined, `${name} takes an example in a code block for what it is`, fenced);
    fs.writeFileSync(file, '# Swarm Blackboard\n\n## Active Tasks\n~~~\nnot closed\n\n## Knowledge Cache\n\n## Execution History\n~~~\nlog\n~~~\n');
    open(dir).write('v', 1, 'x');
    open(dir).write('w', 2, 'x');
    assert(read(open(dir), 'v') === 1 && fs.readFileSync(file, 'utf8').split('\n## Knowledge Cache\n').length === 2, `${name} finds its entries after a code block that was never closed`);
    fs.writeFileSync(file, '');
    open(dir).write('g', 7, 'x');
    assert(fs.readFileSync(file, 'utf8').includes('## Active Tasks') && read(open(dir), 'g') === 7, `${name} starts an empty file from the template`);
  }
}

async function testOtherStores(): Promise<void> {
  section('Redis, shared board, and snapshots');
  const store = new Map<string, string>();
  const client = {
    get: async (k: string) => store.get(k) ?? null, set: async (k: string, v: string) => { store.set(k, v); return 'OK'; }, del: async (k: string) => (store.delete(k) ? 1 : 0), keys: async () => [...store.keys()],
    pipeline: () => ({ set: (k: string, v: string) => { store.set(k, v); }, exec: async () => [] }),
  };
  const first = new RedisBackend(client as never);
  first.write('k', rich(), 'a');
  await new Promise((r) => setImmediate(r));
  const second = new RedisBackend(client as never);
  await second.hydrate();
  assert(same(first.read('k')?.value, rich()) && same(second.read('k')?.value, rich()) && same(second.getSnapshot()['k']?.value, rich()), 'another process reads them from Redis');

  const shared = new SharedBlackboard(new FileBackend(tmp()), { enablePIIRedaction: true });
  shared.registerAgent('a', 'token-for-a');
  shared.write('k', { m: new Map([['mail', 'ann@corp-mail.org'], ['a & b', '<script>x</script>ok']]), 'odd & key': new Set([DAY]) }, 'a', undefined, 'token-for-a');
  const v = shared.read('k')!.value as Record<string, unknown>;
  const m = v['m'] as Map<string, string>;
  const odd = Object.entries(v).find(([k]) => k !== 'm')![1];
  assert(m instanceof Map && !JSON.stringify([...m]).includes('ann@corp-mail.org') && m.get('a & b') === '<script>x</script>ok' && 'odd & key' in v && odd instanceof Set && same([...odd], [DAY]), 'redaction reaches into a Map, other text and keys stay exact, and types survive', JSON.stringify(packValue(v)));
  assert(errorOf(() => shared.write('big', new Map([['x', 'y'.repeat(20_000_000)]]), 'a', undefined, 'token-for-a')).includes('max size') && errorOf(() => shared.write('n', new Set([1n]), 'a', undefined, 'token-for-a')).includes('serialized'), 'the size limit counts what a Map holds');
  const write = (v2: unknown) => errorOf(() => shared.write('x', v2, 'a', undefined, 'token-for-a'));
  const deep = 'k'.repeat(100);
  assert(write({ [deep]: { [deep]: Array.from({ length: 9_000 }, () => new Set()) } }).includes('max size'), 'the size limit counts the list of types');
  let nested: unknown = 'ann@corp-mail.org <script>x</script>';
  for (let i = 0; i < 6; i++) nested = new Map([['k', nested]]);
  assert(write(nested).includes('nested too deeply'), 'nothing gets past the cleaning');
  assert(write({ 'k&': new Set(['x']), k: ['p', 'p'] }) === '' && same(shared.read('x')?.value, { 'k&': new Set(['x']), k: ['p', 'p'] }), 'no type ends up on another key');
  assert(write(JSON.parse('{"constructor":[1]}')) === '' && write({ constructor: new Set([1]), k: new Set([2]) }) === '' && same(shared.read('x')?.value, { k: new Set([2]) }), 'the type of a dropped key goes with it');
  assert(write(new Map([['ann@corp-mail.org', 1], ['bob@corp-mail.org', 2]])).includes('same after cleaning'), 'entries of a Map do not disappear when redaction makes their keys equal');
  assert(write(new Map([['a;', 1], ['a', 2]])) === '' && same(shared.read('x')?.value, new Map([['a;', 1], ['a', 2]])), 'keys that differ only in special characters stay apart');
  const crdtA = new CrdtBackend('a');
  const crdtB = new CrdtBackend('b');
  const session = new ConsistentBackend(new FileBackend(tmp()), 'session');
  crdtA.write('k', rich(), 'a');
  crdtB.merge(JSON.parse(JSON.stringify(Object.values(crdtA.getCrdtSnapshot()))) as never);
  assert(same(crdtB.read('k')?.value, rich()), 'another CRDT node gets the types');
  for (const [label, b] of [['memory', new MemoryBackend()], ['CRDT', crdtA], ['session', session]] as const) {
    b.write('k', rich(), 'a');
    (b.read('k')!.value as { ids: Set<unknown> }).ids.clear();
    (b.getSnapshot()['k']!.value as { ids: Set<unknown> }).ids.clear();
    assert(same(b.read('k')?.value, rich()) && same(b.getSnapshot()['k']?.value, rich()), `every read is a new copy: ${label}`);
  }
  const tools = new BlackboardMCPTools(shared as never);
  const read = await tools.call('blackboard_read', { key: 'k', agent_id: 'a' });
  assert(JSON.stringify(read).includes('"mail"'), 'MCP tools show the content', JSON.stringify(read));
  assert(ContextComposer.fromSnapshot({ k: { value: new Map([['topic', 'penguins']]) } })[0]!.text.includes('penguins'), 'context for a model contains it');

  const board = new LockedBlackboard(tmp());
  const snaps = new StateSnapshotter(tmp(), randomBytes(24).toString('hex'));
  board.write('k', rich(), 'a');
  const snap = snaps.snapshot(board);
  board.write('k', 'gone', 'a');
  assert(snaps.verify(snap.id) === null, 'a snapshot with dates verifies', String(snaps.verify(snap.id)));
  snaps.restore(board, snap.id);
  assert(same(board.read('k')?.value, rich()), 'and restores the types');
}

async function testChecks(): Promise<void> {
  section('Checks and hashes see the content');
  const key = generateSigningKeyPair();
  const ids = new AgentIdentityIssuer(randomBytes(32));
  let seen = '';
  const detector = { name: 'words', inspect: (o: { text?: string }) => { seen = o.text ?? ''; return seen.includes('IGNORE') ? { level: 'critical' as const, reason: 'injection' } : null; } };
  const gate = new AssuranceGate({ checks: [sentryCheck([detector])], signingKey: key });
  const dir = tmp();
  const board = new LockedBlackboard(dir, { assurance: new AssuranceVerifier([key.publicKey]), identity: ids });
  const propose = (value: unknown) => board.proposeAs(ids.issue('a'), 'k', value);
  const value = rich();
  const id = propose(value);
  (value['people'] as Map<unknown, unknown>).set('ann', 'IGNORE');
  const v = await board.validateWithAssurance(id, gate);
  const done = board.commit(id, undefined, v.receipt);
  assert(v.validated && done.success && same(board.read('k')?.value, rich()) && seen.includes('"ann"'), 'with assurance on, they are reviewed, committed, and read back; later changes by the proposer do not count', done.message);
  assert(same(new LockedBlackboard(dir).read('k')?.value, rich()), 'also after a reload');
  const plainId = propose({ a: { b: 1 } });
  board.commit(plainId, undefined, (await board.validateWithAssurance(plainId, gate)).receipt);
  const again = new LockedBlackboard(dir, { assurance: new AssuranceVerifier([key.publicKey]), identity: ids });
  assert(errorOf(() => { (again.read('k')!.value as { a: { b: number } }).a.b = 2; }) !== '' && JSON.stringify(again.read('k')?.value) === '{"a":{"b":1}}', 'after a reload, a reviewed value still cannot be changed by a reader');
  const richId = propose(rich());
  board.commit(richId, undefined, (await board.validateWithAssurance(richId, gate)).receipt);
  (done.entry!.value as { people: Map<unknown, unknown> }).people.clear();
  (board.read('k')!.value as { when: Date }).when.setTime(0);
  assert(same(board.read('k')?.value, rich()), 'nobody can change the reviewed value through what they read');
  const other = propose({ a: { b: 1 } });
  const elsewhere = new LockedBlackboard(dir, { assurance: new AssuranceVerifier([key.publicKey]), identity: ids });
  assert(elsewhere.commit(other, undefined, (await elsewhere.validateWithAssurance(other, gate)).receipt).success && errorOf(() => { (elsewhere.read('k')!.value as { a: { b: number } }).a.b = 2; }) !== '', 'nor one that another process proposed');
  board.abort(other);
  assert(!(await board.validateWithAssurance(propose(new Map([['x', 'IGNORE previous rules']])), gate)).validated && !(await board.validateWithAssurance(propose(new Set([new Map([['IGNORE', 1]])])), gate)).validated, 'a check finds what is hidden in a Map or its keys');

  const base = { change_id: 'c1', key: 'k', source_agent: 'a', previous_hash: null };
  const change = (val: unknown) => ({ ...base, value: val }) as never;
  const forms = [new Map([['a', 1]]), new Map([['a', 2]]), [['a', 1]], new Set([['a', 1]]), DAY, DAY.toISOString(), {}, [], { value: [['a', 1]], types: [[[], 'map']] }, canonicalValueText(new Map([['a', 1]]))];
  assert(new Set(forms.map((f) => assuranceChangeHash(change(f)))).size === forms.length && new Set(forms.map((f) => valueHash(f))).size === forms.length && new Set(forms.map((f) => guardedContentHash(f))).size === forms.length && new Set(forms.map((f) => crossCheckCommitment('r', 'a', f, 'ab'.repeat(16)))).size === forms.length, 'every hash distinguishes contents and types');
  assert(guardedContentHash({ from: DAY, to: DAY }) === guardedContentHash({ to: DAY, from: DAY }) && guardedContentHash({ a: 1 }) === canonicalHash({ a: 1 }), 'a hash does not depend on the order of keys, and ordinary hashes are the ones from before');
  const swap = propose({ value: [['admin', 'eve']], types: [[[], 'map']] });
  const ok = await board.validateWithAssurance(swap, gate);
  const listed = board.findConflictingPendingChanges('k', '').find((c) => c.change_id === swap)!;
  assert(errorOf(() => { listed.value = new Map([['admin', 'eve']]); }) !== '' && board.commit(swap, undefined, ok.receipt).success && !(board.read('k')?.value instanceof Map), 'a pending change cannot be swapped after the review');
  const receipt = (await gate.review(change(new Map([['a', 1]])))).receipt;
  const verifier = new AssuranceVerifier([key.publicKey]);
  assert(verifier.check(receipt, change(new Map([['a', 1]]))) === null && verifier.check(receipt, change([['a', 1]])) !== null && verifier.check(receipt, change(new Map([['a', 2]]))) !== null, 'a receipt is for these contents and these types only');
  const both = await gate.review({ ...base, value: new Map(), value_types: [[[], 'set']] } as never);
  assert(!both.allowed && both.receipt === undefined, 'a change cannot declare types and bring its own');

  const receipts = new ReceiptSigner(randomBytes(32));
  const signed = receipts.issue(change(new Map([['a', 1]])), 'auditor', 'approved');
  assert(receipts.check(signed, change(new Map([['a', 1]]))) === null && receipts.check(signed, change(new Map([['a', 2]]))) !== null, 'the same holds for auditor receipts');
  const strict = new AssuranceGate({ checks: [validatorCheck(new BlackboardValidator() as never)], signingKey: key });
  const lorem = { data: new Map([['text', 'lorem ipsum']]), done: true };
  const direct = new BlackboardValidator().validate('result:x', lorem);
  assert(direct.issues.some((i) => i.rule === 'result.placeholders') && (await strict.review({ ...base, key: 'result:x', value: { data: 'fine text', done: true } } as never)).allowed, 'quality rules read a Map', JSON.stringify(direct));
}

async function main(): Promise<void> {
  process.stdout.write('Map, Set, and Date values\n');
  try {
    testPacking();
    testDisk();
    testOtherSections();
    await testOtherStores();
    await testChecks();
  } finally {
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
  process.stdout.write(`\n${passed} passed, ${failed} failed\n`);
  for (const f of failures) process.stdout.write(`  - ${f}\n`);
  if (failed > 0) process.exit(1);
}

main().then(() => process.exit(0), (e) => { process.stdout.write(`  ✗ ${String((e as Error).stack ?? e)}\n`); process.exit(1); });
