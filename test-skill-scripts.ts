/**
 * test-skill-scripts.ts — regression checks for the ClawHub Python skill
 * scripts that need a real interpreter and a real file system.
 *
 * Covers the SkillSpector "Excessive Agency" findings for the skill scripts:
 * pending-change files must never be resolved or followed through a symlink,
 * the containment check must work by path components (a sibling such as
 * pending_changes_extra/ is not "inside" pending_changes/), and no script may
 * read, write, delete, rename, or create anything through a linked data/,
 * data/<env>/, or inner directory, or write to a file with other hard links.
 *
 * Each check runs against a copy of the script in a temporary project, so the
 * repository's data/ is never touched. File-symlink cases run where the OS
 * allows them (Linux/macOS CI); directory-junction and non-regular-file cases
 * run everywhere. Skips cleanly when no Python 3 is installed.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { spawn, spawnSync } from 'child_process';
import { LockedBlackboard } from './lib/locked-blackboard';

let passed = 0;
let failed = 0;
const failures: string[] = [];
function pass(label: string) { passed++; process.stdout.write(`  ✓ ${label}\n`); }
function fail(label: string, reason: string) { failed++; failures.push(`${label}: ${reason}`); process.stdout.write(`  ✗ ${label} — ${reason}\n`); }
function assert(cond: boolean, label: string, detail = '') { if (cond) pass(label); else fail(label, detail || 'assertion failed'); }
function section(name: string) { process.stdout.write(`\n${name}\n`); }

function findPython(): string | null {
  for (const cmd of process.platform === 'win32' ? ['python', 'py'] : ['python3', 'python']) {
    const r = spawnSync(cmd, ['-c', 'import sys; print(sys.version_info[0])'], { encoding: 'utf8', timeout: 30_000 });
    if (r.status === 0 && r.stdout.trim() === '3') return cmd;
  }
  return null;
}

/** A throwaway project: <tmp>/scripts/blackboard.py and <tmp>/data/. */
function makeProject(): { root: string; data: string; pending: string } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-skill-'));
  fs.mkdirSync(path.join(root, 'scripts'));
  fs.copyFileSync(path.join(__dirname, 'scripts', 'blackboard.py'), path.join(root, 'scripts', 'blackboard.py'));
  const data = path.join(root, 'data');
  const pending = path.join(data, 'pending_changes');
  fs.mkdirSync(pending, { recursive: true });
  return { root, data, pending };
}

/** Run Python code with `bb` = SharedBlackboard() of the project; prints one JSON result line. */
function runPy(python: string, root: string, body: string): { ok: boolean; out: Record<string, unknown>; raw: string } {
  const code = [
    'import json, sys',
    `sys.path.insert(0, ${JSON.stringify(path.join(root, 'scripts'))})`,
    'import blackboard as m',
    'res = {}',
    'try:',
    '    bb = m.SharedBlackboard()',
    ...body.split('\n').map((l) => `    ${l}`),
    'except Exception as e:',
    '    res["error"] = type(e).__name__ + ": " + str(e)',
    'print(json.dumps(res, default=str))',
  ].join('\n');
  const r = spawnSync(python, ['-c', code], { encoding: 'utf8', timeout: 60_000, env: { ...process.env, NETWORK_AI_ENV: '' } });
  const raw = `${r.stdout ?? ''}${r.stderr ?? ''}`;
  const line = (r.stdout ?? '').trim().split('\n').pop() ?? '';
  try {
    return { ok: r.status === 0, out: JSON.parse(line) as Record<string, unknown>, raw };
  } catch {
    return { ok: false, out: {}, raw };
  }
}

function canSymlinkFiles(dir: string): boolean {
  const t = path.join(dir, '.probe-target');
  const l = path.join(dir, '.probe-link');
  try {
    fs.writeFileSync(t, 'x');
    fs.symlinkSync(t, l, 'file');
    return true;
  } catch {
    return false;
  } finally {
    fs.rmSync(l, { force: true });
    fs.rmSync(t, { force: true });
  }
}

function testSharedFile(python: string): void {
  section('blackboard.py and the Node.js engine share one file');
  const p = makeProject();
  try {
    const file = path.join(p.data, 'swarm-blackboard.md');
    new LockedBlackboard(p.data).write('ts', { m: new Map([['a', 1]]), text: 'a ``` fence and\nžluťoučký' }, 'node');
    const r = runPy(python, p.root, ['res["seen"] = bb.read("ts")["value"]', 'bb.write("py", {"v": [1, "x"]}, "python")', 'res["keys"] = sorted(bb.cache.keys())'].join('\n'));
    assert(JSON.stringify(r.out['seen']) === JSON.stringify({ m: [['a', 1]], text: 'a ``` fence and\nžluťoučký' }) && JSON.stringify(r.out['keys']) === '["py","ts"]', 'the script reads an entry of the engine', r.raw.slice(0, 400));
    const board = new LockedBlackboard(p.data);
    const back = board.read('ts')?.value as { m?: unknown } | undefined;
    assert(back?.m instanceof Map && JSON.stringify(board.read('py')?.value) === '{"v":[1,"x"]}', 'after a write of the script, the engine still has its entry, with its types, and sees the new one', fs.readFileSync(file, 'utf8').slice(0, 600));
    const strange = runPy(python, p.root, ['bb.write("a b", 1)', 'res["spaces"] = m.SharedBlackboard().read("a b")["value"]', 'refused = 0', 'for k, v in [("x", float("nan")), ("x\\n### y", 1)]:', '    try:', '        bb.write(k, v)', '    except ValueError:', '        refused += 1', 'res["refused"] = refused'].join('\n'));
    assert(strange.out['spaces'] === 1 && strange.out['refused'] === 2 && new LockedBlackboard(p.data).read('a b')?.value === 1, 'keys with spaces work on both sides, and what would damage the file is refused', strange.raw.slice(0, 400));
    assert(board.write('py', 2, 'node').version === 1 && board.write('py', 3, 'node').version === 2, 'an entry without a version can be updated');
    fs.writeFileSync(file, `# Swarm Blackboard\n\n## Knowledge Cache\n### old\n${JSON.stringify({ key: 'old', value: { a: 1 }, source_agent: 'x', timestamp: new Date().toISOString(), ttl: null }, null, 2)}\n\n### old2\n${JSON.stringify({ key: 'old2', value: 2, source_agent: 'x', timestamp: new Date().toISOString(), ttl: null }, null, 2)}\n\n## Coordination Signals\n`);
    const earlier = new LockedBlackboard(p.data);
    assert(JSON.stringify(earlier.read('old')?.value) === '{"a":1}' && earlier.read('old2')?.value === 2, 'the engine reads files that earlier scripts wrote');
  } finally {
    fs.rmSync(p.root, { recursive: true, force: true });
  }
}

/** The other sections of the shared file belong to people and other tools. */
function testOtherSections(python: string): void {
  section('swarm-blackboard.md — the other sections stay');
  const p = makeProject();
  try {
    const file = path.join(p.data, 'swarm-blackboard.md');
    const node = new LockedBlackboard(p.data);
    node.write('n', 1, 'node');
    fs.writeFileSync(file, `\uFEFF${fs.readFileSync(file, 'utf8')
      .replace('\n\n## Active Tasks\n', '\n\nKept by the team.\n\n## Active Tasks\n### Knowledge Cache\nnot the real one\n')
      .replace('## Execution History\n', '## My Own Notes\nžućko\n\n## Execution History\n- done: T0\n')}`);
    const kept = ['Kept by the team.', 'not the real one', '## My Own Notes', 'žućko', '- done: T0', '# Swarm Blackboard'];
    const once = (text: string): boolean => kept.every((k) => text.split(k).length === 2);
    const r = runPy(python, p.root, "bb.write('a', 1, 'py')\nbb.write('b', 2, 'py')\nbb.delete('a')\nres['n'] = bb.read('n')");
    const text = fs.readFileSync(file, 'utf8');
    assert(r.ok && once(text), 'blackboard.py keeps them', r.raw + text);
    assert(typeof r.out['n'] === 'object' && r.out['n'] !== null, 'and finds the real cache section');
    new LockedBlackboard(p.data).write('c', 3, 'node');
    runPy(python, p.root, "bb.write('d', 4, 'py')");
    const last = fs.readFileSync(file, 'utf8');
    assert(once(last) && last.split('\n## Knowledge Cache\n').length === 2 && ['### n', '### b', '### c', '### d'].every((k) => last.includes(k)), 'also when Python and Node.js write in turn', last);
    fs.writeFileSync(file, 'only a note');
    runPy(python, p.root, "bb.write('e', 5, 'py')\nbb.write('f', 6, 'py')");
    const bare = fs.readFileSync(file, 'utf8');
    assert(bare.split('only a note').length === 2 && new LockedBlackboard(p.data).read('e')?.value === 5, 'a file without the cache section gets one', bare);
    const example = '```markdown\n## Knowledge Cache\n### k\n{"value": "example"}\n```';
    fs.writeFileSync(file, `\uFEFF## Knowledge Cache\n## Coordination Signals\n### agent-1\n{"value": "a note"}\n\n## Notes\n${example}\n`);
    const notes = runPy(python, p.root, "res['agent'] = bb.read('agent-1')\nbb.write('g', 7, 'py')\nbb.write('h', 8, 'py')\nres['g'] = bb.read('g')\nres['k'] = bb.read('k')");
    const kept2 = fs.readFileSync(file, 'utf8');
    fs.writeFileSync(file, '## Active Tasks\n~~~\nnot closed\n\n## Knowledge Cache\n\n## Execution History\n  ~~~\nlog\n  ~~~\n');
    const open = runPy(python, p.root, "bb.write('v', 1, 'py')\nbb.write('w', 2, 'py')\nres['v'] = m.SharedBlackboard().read('v')");
    assert(typeof open.out['v'] === 'object' && open.out['v'] !== null, 'a code block that was never closed does not hide the entries', open.raw);
    assert(notes.out['agent'] === null && notes.out['k'] === null && notes.out['g'] !== null && kept2.split('### agent-1').length === 2 && kept2.split(example).length === 2, 'notes that look like entries do not become entries', notes.raw + kept2);
  } finally {
    fs.rmSync(p.root, { recursive: true, force: true });
  }
}

function testPendingPaths(python: string): void {
  section('blackboard.py: normal propose → validate → commit still works');
  {
    const p = makeProject();
    try {
      const r = runPy(python, p.root, [
        'res["propose"] = bb.propose_change("chg_1", "task:a", {"v": 1}, "agent")["success"]',
        'res["validate"] = bb.validate_change("chg_1")["valid"]',
        'res["commit"] = bb.commit_change("chg_1").get("committed")',
        'res["value"] = bb.read("task:a")["value"]',
        'res["pending"] = len(bb.list_pending_changes())',
      ].join('\n'));
      assert(r.out['propose'] === true && r.out['validate'] === true && r.out['commit'] === true, 'propose, validate, and commit succeed', r.raw.slice(0, 400));
      assert(JSON.stringify(r.out['value']) === '{"v":1}' || JSON.stringify(r.out['value']) === '{"v": 1}', 'committed value is readable', r.raw.slice(0, 400));
      assert(r.out['pending'] === 0 && fs.existsSync(path.join(p.pending, 'archive', 'chg_1.committed.json')), 'the change is archived, nothing left pending');
    } finally {
      fs.rmSync(p.root, { recursive: true, force: true });
    }
  }

  section('blackboard.py: pending entries are never followed');
  {
    const p = makeProject();
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-skill-outside-'));
    try {
      // A directory (or junction) planted at the pending-file name is not a regular file.
      fs.mkdirSync(path.join(p.pending, 'dirent.pending.json'));
      const r1 = runPy(python, p.root, 'res["r"] = bb.propose_change("dirent", "k", 1, "a")');
      assert(String(r1.out['error'] ?? '').includes('PermissionError'), 'a non-regular entry at the pending path is refused', r1.raw.slice(0, 300));
      const r1b = runPy(python, p.root, 'res["n"] = len(bb.list_pending_changes())');
      assert(r1b.out['n'] === 0 && r1b.out['error'] === undefined, 'listing skips non-regular entries without failing', r1b.raw.slice(0, 300));

      if (canSymlinkFiles(p.pending)) {
        const victim = path.join(outside, 'victim.json');
        const original = JSON.stringify({ change_id: 'evil', key: 'k', status: 'pending', operation: 'write', value: 'x', source_agent: 'a', proposed_at: 'now', base_hash: null });
        fs.writeFileSync(victim, original);
        fs.symlinkSync(victim, path.join(p.pending, 'evil.pending.json'), 'file');
        const r2 = runPy(python, p.root, 'res["r"] = bb.propose_change("evil", "k", 1, "a")');
        assert(String(r2.out['error'] ?? '').includes('PermissionError'), 'propose refuses a symlink at the pending path', r2.raw.slice(0, 300));
        const r3 = runPy(python, p.root, 'res["r"] = bb.validate_change("evil")');
        assert(String(r3.out['error'] ?? '').includes('PermissionError'), 'validate refuses to read through a symlink', r3.raw.slice(0, 300));
        const r4 = runPy(python, p.root, 'res["r"] = bb.abort_change("evil")');
        assert(String(r4.out['error'] ?? '').includes('PermissionError'), 'abort refuses to archive or delete through a symlink', r4.raw.slice(0, 300));
        assert(fs.readFileSync(victim, 'utf8') === original && fs.lstatSync(path.join(p.pending, 'evil.pending.json')).isSymbolicLink(), 'the link target outside data/ is untouched');
        const r5 = runPy(python, p.root, 'res["n"] = len(bb.list_pending_changes())');
        assert(r5.out['n'] === 0, 'listing never reads through a symlink');
        // A link planted between the path check and a later open is refused by O_NOFOLLOW.
        const r6 = runPy(python, p.root, [
          'import os',
          'target = bb._safe_pending_path("late")',
          `os.symlink(${JSON.stringify(victim)}, target)`,
          'res["r"] = bb._read_pending(target)',
        ].join('\n'));
        assert(/PermissionError|OSError|ELOOP|Too many levels/.test(String(r6.out['error'] ?? '')), 'a link planted after the path check is refused at open (O_NOFOLLOW)', r6.raw.slice(0, 300));
      } else {
        pass('file-symlink cases skipped: this OS account cannot create file symlinks (they run on Linux CI)');
      }
    } finally {
      fs.rmSync(p.root, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  }

  section('blackboard.py: containment is by path components, not string prefix');
  {
    const p = makeProject();
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-skill-outside-'));
    try {
      // pending_changes redirected outside data/ (junction on Windows, symlink elsewhere).
      fs.rmSync(p.pending, { recursive: true, force: true });
      fs.symlinkSync(outside, p.pending, process.platform === 'win32' ? 'junction' : 'dir');
      const r1 = runPy(python, p.root, 'res["ok"] = True');
      assert(String(r1.out['error'] ?? '').includes('PermissionError') && fs.readdirSync(outside).length === 0, 'a pending_changes directory redirected outside data/ is refused', r1.raw.slice(0, 300));
    } finally {
      fs.rmSync(p.root, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
    const q = makeProject();
    try {
      const r2 = runPy(python, q.root, [
        'from pathlib import Path',
        `sibling = Path(${JSON.stringify(path.join(q.data, 'pending_changes_extra'))})`,
        'try:',
        '    m._require_inside(sibling, bb.pending_dir)',
        '    res["sibling_inside"] = True',
        'except PermissionError:',
        '    res["sibling_inside"] = False',
        'res["child_inside"] = (m._require_inside(bb.pending_dir / "archive", bb.pending_dir) is None)',
      ].join('\n'));
      assert(r2.out['sibling_inside'] === false && r2.out['child_inside'] === true, 'pending_changes_extra is not inside pending_changes; archive/ is', r2.raw.slice(0, 300));
      const r3 = runPy(python, q.root, 'res["p"] = str(bb._safe_pending_path("ok_id"))');
      assert(String(r3.out['p'] ?? '') === path.join(q.pending, 'ok_id.pending.json'), 'the returned path is the unresolved name inside pending_changes', r3.raw.slice(0, 300));
      for (const bad of ['../x', 'a/b', '..', 'a\\b', '']) {
        const r = runPy(python, q.root, `res["r"] = str(bb._safe_pending_path(${JSON.stringify(bad)}))`);
        assert(String(r.out['error'] ?? '').includes('ValueError'), `change id ${JSON.stringify(bad)} rejected`, r.raw.slice(0, 200));
      }
    } finally {
      fs.rmSync(q.root, { recursive: true, force: true });
    }
  }
}

const WRITERS: { script: string; write: string }[] = [
  { script: 'swarm_guard.py', write: 'm._write_confined(target, "x")' },
  { script: 'revoke_token.py', write: 'm._write_confined(target, "x")' },
  { script: 'check_permission.py', write: 'm._write_confined(target, "x")' },
  { script: 'context_manager.py', write: 'import os\nos.close(m._open_confined(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC))' },
  { script: 'blackboard.py', write: 'm._write_confined(target, "x")' },
];

/** Run `body` with module `m` = scripts/<script> of a project; `target` is built from `rel` under the project root. */
function runScriptPy(python: string, root: string, script: string, rel: string, body: string): { out: Record<string, unknown>; raw: string } {
  const code = [
    'import json, sys',
    'from pathlib import Path',
    `sys.path.insert(0, ${JSON.stringify(path.join(root, 'scripts'))})`,
    `import ${script.replace(/\.py$/, '')} as m`,
    'res = {}',
    'try:',
    `    target = m._PROJECT_ROOT.joinpath(*${JSON.stringify(rel.split('/'))})`,
    ...body.split('\n').map((l) => `    ${l}`),
    '    res["ok"] = True',
    'except Exception as e:',
    '    res["error"] = type(e).__name__ + ": " + str(e)',
    'print(json.dumps(res, default=str))',
  ].join('\n');
  const r = spawnSync(python, ['-c', code], { encoding: 'utf8', timeout: 60_000, env: { ...process.env, NETWORK_AI_ENV: '' } });
  const raw = `${r.stdout ?? ''}${r.stderr ?? ''}`;
  try {
    return { out: JSON.parse((r.stdout ?? '').trim().split('\n').pop() ?? '') as Record<string, unknown>, raw };
  } catch {
    return { out: {}, raw };
  }
}

const SCRIPTS = ['blackboard.py', 'check_permission.py', 'context_manager.py', 'revoke_token.py', 'swarm_guard.py', 'validate_token.py'];

/** A throwaway project holding every skill script and an empty data/. */
function withScriptsProject(fn: (root: string, outside: string) => void): void {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-skill-'));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-skill-outside-'));
  try {
    fs.mkdirSync(path.join(root, 'scripts'));
    for (const s of SCRIPTS) fs.copyFileSync(path.join(__dirname, 'scripts', s), path.join(root, 'scripts', s));
    fn(root, outside);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
}

function testConfinedReadsDeletesAndLinks(python: string): void {
  section('All skill scripts: reads, deletes, renames, mkdir, and hard links stay inside data/');
  const linkType = process.platform === 'win32' ? 'junction' : 'dir';
  const isPerm = (r: { out: Record<string, unknown> }) => String(r.out['error'] ?? '').includes('PermissionError');

  for (const script of SCRIPTS) {
    withScriptsProject((root, outside) => {
      fs.writeFileSync(path.join(outside, 'active_grants.json'), '{"secret": true}');
      fs.symlinkSync(outside, path.join(root, 'data'), linkType);
      const r = runScriptPy(python, root, script, 'data/active_grants.json', 'res["text"] = m._read_confined(target)');
      assert(isPerm(r) && r.out['text'] === undefined, `${script}: a read through a linked data/ is refused`, r.raw.slice(0, 300));
    });
  }

  withScriptsProject((root) => {
    fs.mkdirSync(path.join(root, 'data'));
    fs.writeFileSync(path.join(root, 'data', 'active_grants.json'), '{"a": 1}');
    const r = runScriptPy(python, root, 'validate_token.py', 'data/active_grants.json', 'res["text"] = m._read_confined(target)');
    assert(r.out['text'] === '{"a": 1}', 'normal reads inside a real data/ still work', r.raw.slice(0, 300));
  });

  for (const { script, write } of WRITERS) {
    withScriptsProject((root, outside) => {
      const victim = path.join(outside, 'victim.txt');
      fs.writeFileSync(victim, 'keep me');
      fs.mkdirSync(path.join(root, 'data'));
      fs.linkSync(victim, path.join(root, 'data', 'audit_log.jsonl'));
      const r = runScriptPy(python, root, script, 'data/audit_log.jsonl', write);
      assert(isPerm(r) && fs.readFileSync(victim, 'utf8') === 'keep me', `${script}: a hard-linked state file is refused and its other copy is not truncated`, r.raw.slice(0, 300));
    });
  }

  withScriptsProject((root, outside) => {
    const victim = path.join(outside, 'victim.lock');
    fs.writeFileSync(victim, 'keep me');
    fs.mkdirSync(path.join(root, 'data'));
    fs.linkSync(victim, path.join(root, 'data', '.blackboard.lock'));
    const started = Date.now();
    const r = runScriptPy(python, root, 'blackboard.py', 'data/.blackboard.lock', 'res["acquired"] = m.FileLock(target, timeout=5).acquire()');
    assert(isPerm(r) && Date.now() - started < 4_000 && fs.readFileSync(victim, 'utf8') === 'keep me', 'blackboard.py: a hard-linked lock file is refused at once, not retried until timeout', r.raw.slice(0, 300));
  });

  for (const script of ['blackboard.py', 'check_permission.py']) {
    withScriptsProject((root, outside) => {
      fs.writeFileSync(path.join(outside, '.signing_key'), 'k');
      fs.symlinkSync(outside, path.join(root, 'data'), linkType);
      const r = runScriptPy(python, root, script, 'data/.signing_key', 'm._unlink_confined(target, missing_ok=True)');
      assert(isPerm(r) && fs.existsSync(path.join(outside, '.signing_key')), `${script}: a delete through a linked data/ is refused`, r.raw.slice(0, 300));
    });
  }

  withScriptsProject((root, outside) => {
    fs.writeFileSync(path.join(outside, 'x.tmp'), 'new');
    fs.writeFileSync(path.join(outside, 'board.md'), 'old');
    fs.symlinkSync(outside, path.join(root, 'data'), linkType);
    const r = runScriptPy(python, root, 'blackboard.py', 'data/board.md', 'm._replace_confined(target.with_name("x.tmp"), target, m._PROJECT_ROOT)');
    assert(isPerm(r) && fs.readFileSync(path.join(outside, 'board.md'), 'utf8') === 'old', 'blackboard.py: a rename through a linked data/ is refused', r.raw.slice(0, 300));
  });

  withScriptsProject((root) => {
    fs.mkdirSync(path.join(root, 'data'));
    fs.writeFileSync(path.join(root, 'data', 'b.tmp'), 'new');
    const r = runScriptPy(python, root, 'blackboard.py', 'data/board.md', 'm._replace_confined(target.with_name("b.tmp"), target, m._PROJECT_ROOT)\nm._unlink_confined(target.with_name("gone"), missing_ok=True)');
    assert(r.out['ok'] === true && fs.readFileSync(path.join(root, 'data', 'board.md'), 'utf8') === 'new', 'blackboard.py: rename and missing-ok delete inside a real data/ still work', r.raw.slice(0, 300));
  });

  for (const { script } of WRITERS) {
    withScriptsProject((root, outside) => {
      fs.symlinkSync(outside, path.join(root, 'data'), linkType);
      const r = runScriptPy(python, root, script, 'data/prod/pending_changes', 'm._mkdir_confined(target)');
      assert(isPerm(r) && fs.readdirSync(outside).length === 0, `${script}: mkdir through a linked data/ is refused, nothing created outside`, r.raw.slice(0, 300));
    });
    withScriptsProject((root) => {
      const r = runScriptPy(python, root, script, 'data/prod/pending_changes', 'm._mkdir_confined(target)');
      assert(r.out['ok'] === true && fs.statSync(path.join(root, 'data', 'prod', 'pending_changes')).isDirectory(), `${script}: mkdir of nested data/ directories still works`, r.raw.slice(0, 300));
    });
  }
}

function testJustificationMode(python: string): void {
  section('check_permission.py: the justification can lower the score, not raise it');
  const ask = (mode: string) => `import os\nos.environ["NETWORK_AI_JUSTIFICATION_MODE"] = "${mode}"\nres["r"] = m.evaluate_permission("strategy_advisor", "FILE_EXPORT", "Need the specific quarterly sales figures for the annual board report, ticket 42", None, True)\nres["log"] = m.AUDIT_LOG.read_text(encoding="utf-8")`;
  const run = (mode: string) => {
    let r: { out: Record<string, unknown>; raw: string } = { out: {}, raw: '' };
    withScriptsProject((root) => { fs.mkdirSync(path.join(root, 'data')); r = runScriptPy(python, root, 'check_permission.py', 'data/x', ask(mode)); });
    return { g: (r.out['r'] ?? {}) as { granted?: boolean; warning?: string; reason?: string; scores?: { justification: number; trust: number; risk: number; weighted: number } }, log: String(r.out['log'] ?? ''), raw: r.raw.slice(0, 400) };
  };
  const warn = run('');
  assert(warn.g.granted === true && /justification/.test(warn.g.warning ?? ''), 'default: still granted, with a warning', warn.raw);
  assert(/"permission_granted".*"warning"/.test(warn.log), 'the audit entry carries the warning', warn.log.slice(0, 400));
  withScriptsProject((root) => {
    const r = spawnSync(python, [path.join(root, 'scripts', 'check_permission.py'), '--agent', 'strategy_advisor', '--resource', 'FILE_EXPORT', '--confirm-high-risk', '--justification', 'Need the specific quarterly sales figures for the annual board report, ticket 42'], { encoding: 'utf8', timeout: 60_000, env: { ...process.env, NETWORK_AI_ENV: '', NETWORK_AI_JUSTIFICATION_MODE: '', PYTHONIOENCODING: 'utf-8' } });
    assert(/WARNING: Granted only because of the justification/.test(r.stdout ?? ''), 'the text output shows the warning', `${r.stdout}${r.stderr}`.slice(0, 400));
  });
  const strict = run('lower-only');
  assert(strict.g.granted === false && /below threshold/.test(strict.g.reason ?? ''), 'lower-only: refused', strict.raw);
  const w = warn.g.scores, s = strict.g.scores;
  assert(w !== undefined && Math.abs(w.weighted - (w.justification * 0.4 + w.trust * 0.3 + (1 - w.risk) * 0.3)) < 1e-9 && s?.weighted === 0.45, 'the formulas: 40/30/30, and trust with risk alone, rounded', JSON.stringify([w, s]));
  const typo = run('lower_only');
  assert(typo.g.granted === false && /must be/.test(typo.g.reason ?? ''), 'a misspelled mode is refused', typo.raw);
}

function testRedirectedDataDirectory(python: string): void {
  section('All skill scripts: a redirected data/ directory is refused (ClawHub "write helper follows a symlinked data directory")');
  const linkType = process.platform === 'win32' ? 'junction' : 'dir';
  for (const { script, write } of WRITERS) {
    for (const [label, linkRel, fileRel] of [
      ['data/ itself', 'data', 'data/audit_log.jsonl'],
      ['data/<env>/', 'data/prod', 'data/prod/audit_log.jsonl'],
      ['a directory inside data/', 'data/pending_changes', 'data/pending_changes/x.json'],
    ] as const) {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-skill-'));
      const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-skill-outside-'));
      try {
        fs.mkdirSync(path.join(root, 'scripts'));
        fs.copyFileSync(path.join(__dirname, 'scripts', script), path.join(root, 'scripts', script));
        fs.mkdirSync(path.dirname(path.join(root, linkRel)), { recursive: true });
        fs.symlinkSync(outside, path.join(root, linkRel), linkType);
        const r = runScriptPy(python, root, script, fileRel, write);
        assert(String(r.out['error'] ?? '').includes('PermissionError') && fs.readdirSync(outside).length === 0, `${script}: write through a linked ${label} is refused, nothing lands outside`, r.raw.slice(0, 300));
      } finally {
        fs.rmSync(root, { recursive: true, force: true });
        fs.rmSync(outside, { recursive: true, force: true });
      }
    }
    const ok = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-skill-'));
    try {
      fs.mkdirSync(path.join(ok, 'scripts'));
      fs.copyFileSync(path.join(__dirname, 'scripts', script), path.join(ok, 'scripts', script));
      fs.mkdirSync(path.join(ok, 'data', 'prod'), { recursive: true });
      const r = runScriptPy(python, ok, script, 'data/prod/audit_log.jsonl', write);
      assert(r.out['ok'] === true && fs.existsSync(path.join(ok, 'data', 'prod', 'audit_log.jsonl')), `${script}: normal writes inside a real data/ still work`, r.raw.slice(0, 300));
      const esc = runScriptPy(python, ok, script, 'data/../escape.json', write);
      assert(String(esc.out['error'] ?? '').includes('PermissionError') && !fs.existsSync(path.join(ok, 'escape.json')), `${script}: ".." out of data/ is refused`, esc.raw.slice(0, 300));
    } finally {
      fs.rmSync(ok, { recursive: true, force: true });
    }
  }
}

async function testBudget(python: string): Promise<void> {
  section('swarm_guard.py: a budget cannot be raised by spending');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-skill-'));
  try {
    fs.mkdirSync(path.join(root, 'scripts'));
    fs.mkdirSync(path.join(root, 'data'));
    fs.copyFileSync(path.join(__dirname, 'scripts', 'swarm_guard.py'), path.join(root, 'scripts', 'swarm_guard.py'));
    const guard = (...args: string[]): { status: number | null; out: Record<string, unknown>; raw: string } => {
      const r = spawnSync(python, [path.join(root, 'scripts', 'swarm_guard.py'), ...args, '--json'], { encoding: 'utf8', timeout: 60_000, env: { ...process.env, NETWORK_AI_ENV: '', PYTHONIOENCODING: 'utf-8' } });
      let out: Record<string, unknown> = {};
      try { out = JSON.parse(r.stdout) as Record<string, unknown>; } catch { /* the checks below show the raw text */ }
      return { status: r.status, out, raw: `${r.stdout}${r.stderr}`.slice(0, 300) };
    };
    const spend = (tokens: string) => guard('budget-spend', '--task-id', 't', '--tokens', tokens, '--reason', 'r');

    for (const budget of ['0', '-5']) {
      const r = guard('budget-init', '--task-id', 't', '--budget', budget);
      assert(r.status === 1 && r.out['initialized'] === false, `a budget of ${budget} is refused`, r.raw);
    }
    assert(guard('budget-init', '--task-id', 't', '--budget', '1000').out['initialized'] === true, 'a normal budget is accepted');
    assert(spend('900').out['remaining_tokens'] === 100, 'normal spending is counted');
    const negative = spend('-5000');
    assert(negative.status === 1 && negative.out['allowed'] === false, 'a negative amount is refused', negative.raw);
    const after = guard('budget-check', '--task-id', 't');
    assert(after.out['used_tokens'] === 900 && after.out['remaining_tokens'] === 100 && after.out['spending_count'] === 1, 'and changes nothing', after.raw);
    const over = spend('101');
    assert(over.status === 2 && over.out['blocked'] === true, 'spending more than is left stops the task', over.raw);
    const stopped = guard('budget-check', '--task-id', 't');
    assert(stopped.out['status'] === 'EXHAUSTED' && stopped.out['can_continue'] === false, 'and budget-check says so', stopped.raw);

    const file = path.join(root, 'data', 'budget_tracking.json');
    const tasks = path.join(root, 'data', 'task_tracking.json');
    const saved = JSON.parse(fs.readFileSync(tasks, 'utf8')) as Record<string, unknown>;
    const now = new Date().toISOString();
    fs.writeFileSync(tasks, JSON.stringify({ ...saved, t: { created_at: now, handoffs: [], artifacts: 1, status: 'active' } }));
    const review = guard('supervisor-review', '--task-id', 't');
    assert(review.status === 2 && review.out['verdict'] === 'BLOCKED', 'and the supervisor review blocks it', review.raw);
    fs.rmSync(tasks);
    assert(guard('budget-check', '--task-id', 't').out['status'] === 'EXHAUSTED', 'a missing task file does not reset the budgets');
    assert(guard('budget-spend', '--task-id', 'unknown', '--tokens', '5', '--reason', 'r').status === 1, 'spending without a budget is an error for the caller too');

    const budgets = JSON.parse(fs.readFileSync(file, 'utf8')) as Record<string, unknown>;
    fs.writeFileSync(file, JSON.stringify({ ...budgets, old: { max_tokens: 1000, used_tokens: -4100, remaining_tokens: 5100, status: 'active', created_at: now, spending_log: [{ tokens: 900 }, { tokens: -5000 }] } }));
    const old = guard('budget-check', '--task-id', 'old');
    assert(old.out['used_tokens'] === 900 && old.out['remaining_tokens'] === 100, 'a budget that was raised with an older version is corrected', old.raw);

    guard('budget-init', '--task-id', 'many', '--budget', '1000');
    const codes = await Promise.all(Array.from({ length: 8 }, () => new Promise<number | null>((resolve) => {
      const child = spawn(python, [path.join(root, 'scripts', 'swarm_guard.py'), 'budget-spend', '--task-id', 'many', '--tokens', '10', '--reason', 'r', '--json'], { stdio: 'ignore', env: { ...process.env, NETWORK_AI_ENV: '', PYTHONIOENCODING: 'utf-8' } });
      child.on('error', () => resolve(null));
      child.on('close', resolve);
    })));
    const many = guard('budget-check', '--task-id', 'many');
    assert(codes.every((c) => c === 0) && many.out['used_tokens'] === 80, 'commands at the same time do not lose spending', `${codes.join()} ${many.raw}`);

    const good = fs.readFileSync(file, 'utf8');
    for (const content of ['', 'null']) {
      fs.writeFileSync(file, content);
      const unreadable = guard('budget-init', '--task-id', 't', '--budget', '77777');
      assert(unreadable.status === 1 && unreadable.raw.includes('cannot be read') && fs.readFileSync(file, 'utf8') === content, `an unreadable budget file (${content || 'empty'}) stops the script instead of resetting every budget`, unreadable.raw);
    }
    fs.writeFileSync(file, good);

    const direct = runScriptPy(python, root, 'swarm_guard.py', 'data/x', [
      'g = m.SwarmGuard()',
      'g.init_budget("d", 1000)',
      'res["allowed"] = [g.spend_budget("d", v, "r").get("allowed") for v in (-1, 0, True, 1.5, float("nan"), "5", None)]',
      'res["used"] = g.check_budget("d")["used_tokens"]',
    ].join('\n'));
    assert(direct.out['used'] === 0 && Array.isArray(direct.out['allowed']) && direct.out['allowed'].every((a) => a === false), 'only whole numbers above zero count as spending', direct.raw.slice(0, 300));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

async function main(): Promise<void> {
  process.stdout.write('ClawHub skill scripts — file-system safety\n');
  const python = findPython();
  if (!python) {
    pass('skipped: no Python 3 interpreter found');
  } else {
    testSharedFile(python);
    testOtherSections(python);
    testPendingPaths(python);
    testRedirectedDataDirectory(python);
    testJustificationMode(python);
    testConfinedReadsDeletesAndLinks(python);
    await testBudget(python);
  }
  process.stdout.write(`\n${passed} passed, ${failed} failed\n`);
  if (failed > 0) {
    for (const f of failures) process.stdout.write(`  - ${f}\n`);
    process.exit(1);
  }
}

main().catch((err) => { console.error(err); process.exit(1); });
