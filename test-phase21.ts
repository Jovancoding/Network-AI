/**
 * test-phase21.ts — edge boundaries: command rules matched per argument,
 * open-ended interpreter rules, git option injection, proof binding, files
 * reached through links, the strict-mode blackboard and CORS defaults, and
 * fixed agent names for MCP connections.
 *
 * File-symlink cases need a privilege on Windows; directory cases use
 * junctions there and run everywhere.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { spawnSync } from 'child_process';
import { AgentRuntime, FileAccessor, SandboxPolicy, ShellExecutor } from './lib/agent-runtime';
import { createAsiConfig } from './lib/asi/config';
import type { AsiEvent } from './lib/asi/types';
import { allowRuleMatches, denyRuleMatches, gitOptionInjection, openEndedRule, programName } from './lib/command-policy';
import { copyFileNoLinks, isRealPathInside, openForRead, readTextFile, realPathOf, UnsafePathError, writeFileNoLinks } from './lib/safe-fs';
import { requireProgram, resolveProgram } from './lib/program-path';
import { FileJobStore, type JobRecord } from './lib/job-queue';
import { AgentVCR } from './lib/agent-vcr';
import { EnvironmentManager } from './lib/env-manager';
import { LockedBlackboard } from './lib/locked-blackboard';
import { createHash, randomBytes } from 'crypto';
import type * as http from 'http';
import { McpCombinedBridge, McpSseServer } from './lib/mcp-transport-sse';
import { McpStreamableServer } from './lib/mcp-transport-http';
import { ControlMcpTools } from './lib/mcp-tools-control';
import { bindMcpIdentity, loadMcpAgents, mcpAgentIdentity, McpIdentityRegistry, type McpAgentCredential } from './lib/mcp-identity';

let passed = 0;
let failed = 0;
const failures: string[] = [];
function pass(label: string) { passed++; process.stdout.write(`  ✓ ${label}\n`); }
function fail(label: string, reason: string) { failed++; failures.push(`${label}: ${reason}`); process.stdout.write(`  ✗ ${label} — ${reason}\n`); }
function assert(cond: boolean, label: string, detail = '') { if (cond) pass(label); else fail(label, detail || 'assertion failed'); }
function section(name: string) { process.stdout.write(`\n${name}\n`); }
function threw(fn: () => unknown): Error | null { try { fn(); return null; } catch (e) { return e as Error; } }

const OFF = createAsiConfig({ mode: 'off' });
const ENFORCE = createAsiConfig({ mode: 'enforce' });
const dirs: string[] = [];
function tmp(): string { const d = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'nai-p21-'))); dirs.push(d); return d; }
const dirLink = process.platform === 'win32' ? 'junction' : 'dir';
function fileLinksWork(): boolean {
  const d = tmp();
  fs.writeFileSync(path.join(d, 't'), 'x');
  try { fs.symlinkSync(path.join(d, 't'), path.join(d, 'l'), 'file'); return true; } catch { return false; }
}
const policy = (allowed: string[], over: Record<string, unknown> = {}, asi = OFF) => new SandboxPolicy({ basePath: os.tmpdir(), allowedCommands: allowed, ...over }, asi);

// ── Command rules ────────────────────────────────────────────────────────────

function testAllowRules(): void {
  section('Allow rules cover the whole argv, one token at a time');
  const p = policy(['npm test', 'git commit -m *', 'tool a*c end', 'ls*', 'deploy * staging']);
  assert(p.isCommandAllowed('npm test') && !p.isCommandAllowed('npm "test"x') && !p.isCommandAllowed('npm test --x'), 'an exact rule allows only that argv');
  assert(!p.isCommandAllowed('"npm test"'), 'one argument with a space is not two arguments');
  assert(p.isCommandAllowed('git commit -m "a b c"') && !p.isCommandAllowed('git commit -m'), 'a final * needs at least one argument');
  assert(p.isCommandAllowed('tool abc end') && !p.isCommandAllowed('tool a x c end'), '* inside a token never spans to the next token');
  assert(p.isCommandAllowed('deploy app staging') && !p.isCommandAllowed('deploy app --prod staging'), '* in the middle covers exactly one argument');
  assert(p.isCommandAllowed('ls -la') && p.isCommandAllowed('lsblk'), 'a rule ending in an attached * keeps admitting arguments outside strict mode');
  assert(!policy(['ls*'], {}, ENFORCE).isCommandAllowed('ls -la') && policy(['ls *'], {}, ENFORCE).isCommandAllowed('ls -la'), 'strict mode needs a separate * for extra arguments');
  assert(policy(['*']).isCommandAllowed('anything at all'), 'a lone * still allows any command');
  // Nothing may be allowed now that the joined-string match refused before.
  const before = (rule: string, argv: string[]) => new RegExp(`^${rule.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`, 'i').test(argv.join(' '));
  const words = ['git', 'push', '-x', 'a b', '', 'a\nb', '/tmp', '*', 'ls', '?', 'file?.txt', 'https://evil.com/x'];
  const rules = ['git *', 'git push*', 'git', '*', 'git * a', '* push', 'git -x', 'gi* p*', 'git push ?*', 'ls ?', 'ls file?.txt', 'ls https?://evil*', 'git ?*'];
  let widened = 0;
  let weakened = 0;
  for (const a of words) for (const b of words) for (const c of words) for (const argv of [[a], [a, b], [a, b, c]]) for (const r of rules) {
    for (const strict of [false, true]) if (allowRuleMatches(r, argv, strict) && !before(r, argv)) widened++;
    if (!denyRuleMatches(r, argv) && before(r, argv)) weakened++;
  }
  assert(widened === 0, 'no command is allowed that the previous matcher refused', `${widened}`);
  assert(weakened === 0, 'no command is let past a deny rule that the previous matcher stopped', `${weakened}`);
  const spaced = 'C:\\Program Files\\nodejs\\node.exe';
  assert(policy([`${spaced} build.js`]).isCommandAllowed(`"${spaced}" build.js`) && policy([`${spaced} *`]).isCommandAllowed(`"${spaced}" a b`), 'a rule still covers a program whose path contains spaces');
  for (const [rule, cmd] of [['C:\\Program Files\\*', '"C:\\Program Files\\My App\\app.exe"'], ['C:\\Program Files\\* --version', '"C:\\Program Files\\My App\\app.exe" --version'], ['/opt/my tools/*', '"/opt/my tools/a b.sh"'], ['my tool.exe *', '"my tool.exe" x']] as const) {
    assert(policy([rule]).isCommandAllowed(cmd), `a rule for a folder or program with spaces still works: ${rule}`);
  }
  assert(!policy([`${spaced} *`], {}, ENFORCE).isCommandAllowed(`"${spaced}" -e 1`) && openEndedRule(`${spaced} *`) === 'node', 'and is recognised as open-ended');
}

function testDenyRules(): void {
  section('Deny and approval rules are never weaker than before');
  const cfg = new SandboxPolicy({ basePath: os.tmpdir() }).getConfig();
  const examples: Record<string, string[]> = {
    'rm -rf /': ['rm -rf /', "rm -rf '/'"], 'rm -rf /*': ['rm -rf /etc', 'rm -rf /home/x /y'], 'rmdir /s /q C:\\': ['rmdir /s /q C:\\'],
    'format *': ['format C:', 'format D: /q'], 'mkfs*': ['mkfs /dev/sda', 'mkfs.ext4 /dev/sda1'], 'dd if=*': ['dd if=/dev/zero of=/dev/sda'],
    'shutdown*': ['shutdown', 'shutdown -h now'], 'reboot*': ['reboot', 'reboot -f'], 'halt*': ['halt', 'halt -p'], 'init 0': ['init 0'], 'init 6': ['init 6'],
    'del /f /s /q C:\\*': ['del /f /s /q C:\\Windows', 'del /f /s /q C:\\a D:\\b'], 'reg delete*': ['reg delete HKLM\\x /f'], 'net user*': ['net user bob pw /add'], 'net localgroup*': ['net localgroup admins bob /add'],
  };
  const all = policy(['*']);
  const missing = cfg.blockedCommands.filter((r) => !examples[r] && !/[{}();&|]/.test(r));
  assert(missing.length === 0, 'every default blocked pattern has a case here', missing.join(' | '));
  const slipped = Object.values(examples).flat().filter((c) => all.isCommandAllowed(c));
  assert(slipped.length === 0, 'every default blocked pattern still blocks its commands, with arguments', slipped.join(' | '));
  const approvals: Record<string, string[]> = {
    'rm *': ['rm a', 'rm -rf a b'], 'del *': ['del a b'], 'rmdir *': ['rmdir /s a'], 'git push*': ['git push', 'git push origin main'], 'git reset --hard*': ['git reset --hard', 'git reset --hard HEAD~1'],
    'npm publish*': ['npm publish', 'npm publish --access public'], 'docker *': ['docker run -it x'], 'kubectl *': ['kubectl delete pod x'],
  };
  assert(cfg.approvalRequired.every((r) => approvals[r]), 'every default approval pattern has a case here');
  const silent = Object.values(approvals).flat().filter((c) => !all.requiresApproval(c));
  assert(silent.length === 0, 'every default approval pattern still asks', silent.join(' | '));

  assert(!all.isCommandAllowed('rm -rf / --no-preserve-root'), 'a blocked command stays blocked with extra arguments');
  assert(!all.isCommandAllowed('/bin/rm -rf /') && !all.isCommandAllowed('RM.EXE -rf /'), 'a path or .exe spelling of the program is blocked too');
  for (const c of ['/usr/bin/git push origin main', 'git.exe push', 'git -C repo push', 'git -c a=b push origin main', 'git --no-pager push', 'npm --prefix x publish', 'git push "a\nb"', 'git.exe. push', '"git.exe " push']) {
    assert(all.requiresApproval(c), `asks for approval: ${JSON.stringify(c)}`);
  }
  assert(!all.requiresApproval('git status') && !all.requiresApproval('npm test') && !all.requiresApproval('echo push'), 'unrelated commands do not ask');
  const started = Date.now();
  const long = '.'.repeat(200_000);
  assert(!policy(['npm test']).isCommandAllowed(`${long}x`) && !policy(['npm test']).isCommandAllowed(`x${long}`) && Date.now() - started < 5_000, 'a very long program name is refused quickly', `${Date.now() - started} ms`);
  assert(denyRuleMatches('git push*', ['git', 'push x']) && denyRuleMatches('a b', ['a b']), 'a deny rule still matches however the arguments were quoted');
}

function testOpenEnded(): void {
  section('Rules that open an interpreter, shell, package runner, or git');
  for (const r of ['node *', 'node*', 'node -*', 'npm *', 'npx *', 'python *', 'python3.12 *', 'bash *', '/bin/sh *', 'git *', 'powershell.exe *', 'env *', '*', 'node --no-warnings *', 'npm --silent *', 'python -u *', 'python -m *', 'node -r x *', 'bash -x *', 'env -i *', 'git --no-pager *', 'node20 *', 'python3-dbg *', 'find *', 'ssh *', 'timeout 30 *', 'nice -n 10 *', 'env CI=1 *', 'sudo -u bob *', 'time -p *', 'taskset -c 0 *', 'npx -p typescript *', 'find . *', 'make -C sub *', 'git -C sub *', 'timeout 30 npm *', 'env sh *']) assert(openEndedRule(r) !== null, `open-ended: ${r}`);
  for (const r of ['node script.js *', 'npm test', 'npm run *', 'git status', 'git diff *', 'ls *', 'python manage.py *', 'node', 'node -p *', 'bash -c *', 'python -m pytest *', 'cat *', 'nodemon *', 'timeout 30 npm test *', 'env CI=1 node build.js *', 'make build', 'cmd /c dir *']) assert(openEndedRule(r) === null, `specific: ${r}`);
  assert(programName('C:\\Tools\\Git.EXE') === 'git' && programName('/usr/bin/node') === 'node', 'program names ignore directory, case, and extension');

  for (const [rule, cmd] of [['node *', 'node -e 1'], ['npm *', 'npm exec x'], ['npx *', 'npx x'], ['python *', 'python -c 1'], ['bash *', 'bash -c id'], ['git *', 'git status'], ['*', 'node x.js'], ['*', '/usr/bin/env sh'], ['*', 'echo hi'], ['/opt/*', '/opt/../bin/x'], ['node --no-warnings *', 'node --no-warnings -e 1'], ['node.exe. *', 'node.exe. -e 1'], ['timeout 30 *', 'timeout 30 sh -c id'], ['npx -p typescript *', 'npx -p typescript sh'], ['make -C sub *', 'make -C sub --eval=x']] as const) {
    assert(policy([rule]).isCommandAllowed(cmd) && !policy([rule], {}, ENFORCE).isCommandAllowed(cmd), `"${rule}" allows "${cmd}" outside strict mode and is refused in it`);
  }
  assert(policy(['echo *', 'node -p *'], {}, ENFORCE).isCommandAllowed('echo hi') && policy(['node -p *'], {}, ENFORCE).isCommandAllowed('node -p 1'), 'strict mode keeps rules that name an ordinary program or an explicit eval option');
  assert(policy(['node *', 'node build.js'], {}, ENFORCE).isCommandAllowed('node build.js'), 'a specific rule beside an open one still counts');

  const events: AsiEvent[] = [];
  const audit = createAsiConfig({ mode: 'audit', sink: { record: (e) => { events.push(e); } } });
  assert(policy(['node *'], {}, audit).isCommandAllowed('node -e 1') && events.some((e) => e.outcome === 'would-deny' && e.kind === 'runtime'), 'audit mode allows and reports it');

  const script = "require('ts-node/register');const {SandboxPolicy}=require('./lib/agent-runtime');new SandboxPolicy({basePath:'.',allowedCommands:['node *','npm test']});const p=new SandboxPolicy({basePath:'.',allowedCommands:['node *']});p.allowCommand('bash *');";
  const r = spawnSync(process.execPath, ['-e', script], { cwd: __dirname, encoding: 'utf8', env: { ...process.env, ASI_STRICT_MODE: '' } });
  assert(r.status === 0 && (r.stderr.match(/NAI_OPEN_COMMAND_RULE/g) ?? []).length === 2 && !r.stderr.includes('"npm test" lets'), 'each open-ended rule warns once', r.stderr.slice(0, 400));
}

function testGit(): void {
  section('Git options that run a program or leave the repository');
  const bad = [
    'git -c alias.x=!sh x', 'git -ccore.sshCommand=x fetch', 'git -C /tmp/evil status', 'git --git-dir=/tmp/x status', 'git --exec-path=/tmp status', 'git --config-env=a=B status',
    'git fetch --upload-pack=x origin', 'git fetch --upload-p x origin', 'git push --receive-pack=x', 'git push --exec x', 'git clone -c core.x=y u', 'git clone -qu x u', 'git clone --config a=b u', 'git clone --template=/tmp/x u',
    'git diff --ext-diff', 'git log --output=/etc/x', 'git diff --outp /etc/x', 'git grep -O x', 'git grep --open-files-in-pager=x y', 'git rebase -x x', 'git submodule foreach x', 'git submodule --quiet foreach x', 'git bisect run x', 'git filter-branch', 'git difftool -yx x',
    'git fetch -o -- --upload-pack=x origin', 'git clone -o -- -ux . y', 'git grep -3Ox foo', 'git archive -o ../a.tar HEAD', 'git instaweb --httpd=x', 'git merge-index x -a', 'git remote-ext x y', 'git --namespace foo -c alias.x=y x', 'git --attr-source x status', 'git --paginate log', 'git bugreport -o ../x', 'git mailsplit -o../x m',
  ];
  const good = ['git status', 'git diff --stat', 'git diff --text', 'git log --oneline --cc', 'git commit -c HEAD', 'git switch -c topic', 'git show-ref --head', 'git submodule update', 'git --no-pager log', 'git push origin main', 'git clone -b main u', 'git grep -n foo', 'git archive --format=tar HEAD'];
  const p = policy(['git status']);
  const argv = (c: string) => p.tokenizeCommand(c)!;
  const missed = bad.filter((c) => gitOptionInjection(argv(c)) === null);
  assert(missed.length === 0, 'each one is recognised, including abbreviations and clusters', missed.join(' | '));
  const wrong = good.filter((c) => gitOptionInjection(argv(c)) !== null);
  assert(wrong.length === 0, 'ordinary git commands are not', wrong.join(' | '));
  assert(!policy(['git fetch *'], {}, ENFORCE).isCommandAllowed('git fetch --upload-pack=x o') && policy(['git fetch *'], {}, ENFORCE).isCommandAllowed('git fetch origin'), 'strict mode refuses them even under a specific rule');
}

function testProofBinding(): void {
  section('A proof is bound to the exact arguments');
  const p = policy(['*']);
  assert(p.canonicalCommand('rm "a b"') !== p.canonicalCommand('rm a b') && p.canonicalCommand('x ""') !== p.canonicalCommand('x'), 'different argument lists have different canonical forms');
  assert(p.canonicalCommand('rm   "a"  b') === 'rm a b' && p.canonicalCommand('x "a b"') === p.canonicalCommand("x 'a b'"), 'spacing and quote style do not matter');
  const seen = new Map<string, string>();
  let clash = 0;
  const parts = ['a', 'a b', '"', '\\', '\\"', '', ' ', "'"];
  const q = (s: string) => (s.includes('"') ? `'${s}'` : `"${s}"`);
  for (const x of parts) for (const y of parts) for (const args of [[x], [x, y]]) {
    const c = p.canonicalCommand(`run ${args.map(q).join(' ')}`);
    const k = JSON.stringify(args);
    if (c === null) continue;
    if (seen.has(c) && seen.get(c) !== k) clash++;
    seen.set(c, k);
  }
  assert(clash === 0 && seen.size > 50, 'no two argument lists share a canonical form', `${clash} of ${seen.size}`);
}

// ── Files ────────────────────────────────────────────────────────────────────

async function testRuntimeFiles(fileLinks: boolean): Promise<void> {
  section('FileAccessor and AgentRuntime follow links only inside the allowed scope');
  const outside = tmp();
  fs.writeFileSync(path.join(outside, 'secret.txt'), 'outside');
  const base = tmp();
  fs.mkdirSync(path.join(base, 'real'));
  fs.writeFileSync(path.join(base, 'real', 'ok.txt'), 'inside');
  fs.symlinkSync(outside, path.join(base, 'out'), dirLink);
  fs.symlinkSync(path.join(base, 'real'), path.join(base, 'in'), dirLink);
  const files = new FileAccessor(policy([], { basePath: base, allowedPaths: ['.'] }));

  assert(!(await files.read('out/secret.txt', 'a')).success, 'reading through a linked directory that leaves the scope is refused');
  assert(!(await files.write('out/new.txt', 'x', 'a')).success && !fs.existsSync(path.join(outside, 'new.txt')), 'writing through it is refused');
  assert(!(await files.write('out/deep/new.txt', 'x', 'a')).success && !fs.existsSync(path.join(outside, 'deep')), 'no directory is created through it either');
  assert(!(await files.list('out', 'a')).success, 'listing it is refused');
  assert((await files.read('in/ok.txt', 'a')).content === 'inside' && (await files.write('in/w.txt', 'w', 'a')).success, 'a link that stays inside the scope works');

  const linkedRoot = new FileAccessor(policy([], { basePath: base, allowedPaths: ['out'] }));
  assert((await linkedRoot.read('out/secret.txt', 'a')).content === 'outside', 'a link the operator lists as an allowed path keeps working');
  const blocked = new FileAccessor(policy([], { basePath: base, allowedPaths: ['.'], blockedPaths: ['real'] }));
  assert(!(await blocked.read('in/ok.txt', 'a')).success, 'a link does not open a blocked path under another name');
  if (process.platform === 'win32') assert(!policy([], { basePath: base, allowedPaths: ['.'], blockedPaths: ['Real'] }).isPathAllowed('rEAL/ok.txt'), 'blocked paths ignore case on Windows');

  fs.mkdirSync(path.join(base, 'data', 'dev'), { recursive: true });
  fs.symlinkSync(path.join(base, 'real'), path.join(base, 'data', 'dev', 'src'), dirLink);
  const protectedFiles = new FileAccessor(policy([], { basePath: base, allowedPaths: ['.'], sourceProtection: true, env: 'dev' }));
  assert(!(await protectedFiles.read('data/dev/src/ok.txt', 'a')).success, 'source protection holds when data/ contains a link to source');
  assert((await protectedFiles.write('data/dev/n.txt', 'n', 'a')).success, 'and still allows ordinary data files');

  const guarded = { check: (t: { kind: string; name: string }) => (t.name.split(path.sep).includes('real') ? 'guarded' : null) };
  const rt = new AgentRuntime({ policy: { basePath: base, allowedPaths: ['.'] }, autoApproveAll: true, guarded: guarded as never });
  assert(!(await rt.writeFile('in/ok.txt', 'changed', 'a')).success && fs.readFileSync(path.join(base, 'real', 'ok.txt'), 'utf8') === 'inside', 'a guarded file stays guarded when reached through a link');

  // The name is checked, then a person takes a while to approve; the name must still lead to the same file.
  fs.mkdirSync(path.join(base, 'free'));
  const swapped = new AgentRuntime({
    policy: { basePath: base, allowedPaths: ['.'] }, guarded: guarded as never,
    onApproval: async () => {
      fs.rmSync(path.join(base, 'free'), { recursive: true });
      fs.symlinkSync(path.join(base, 'real'), path.join(base, 'free'), dirLink);
      return { approved: true };
    },
  });
  assert(!(await swapped.writeFile('free/ok.txt', 'HACK', 'a')).success && fs.readFileSync(path.join(base, 'real', 'ok.txt'), 'utf8') === 'inside', 'a link swapped in during the approval does not redirect the write');

  let stopped = false;
  const lease = { assertActive: () => { if (stopped) throw new Error('lease revoked'); } };
  const late = new AgentRuntime({ policy: { basePath: base, allowedPaths: ['.'], allowedCommands: ['node --version'], approvalRequired: ['node --version'] }, lease: lease as never, onApproval: async () => { stopped = true; return { approved: true }; } });
  assert((await late.writeFile('late.txt', 'x', 'a')).error === 'lease revoked' && !fs.existsSync(path.join(base, 'late.txt')), 'a lease revoked while a write waits for approval stops the write');
  stopped = false;
  let refusedExec = '';
  try { await late.exec('node --version', 'a'); } catch (e) { refusedExec = (e as Error).message; }
  assert(refusedExec === 'lease revoked', 'and stops a command the same way', refusedExec);

  const sh = new ShellExecutor(policy(['node --version'], { basePath: base }));
  let cwdError = '';
  try { await sh.execute('node --version', { cwd: 'out' }); } catch (e) { cwdError = (e as Error).message; }
  assert(cwdError.startsWith('Working directory not allowed') && (await sh.execute('node --version', { cwd: 'in' })).exitCode === 0, 'a working directory may not leave the base directory through a link');

  if (process.platform === 'win32') {
    fs.mkdirSync(path.join(base, 'secretfolder'));
    fs.writeFileSync(path.join(base, 'secretfolder', 's.txt'), 's');
    fs.writeFileSync(path.join(base, 'blocked.txt'), 'b');
    const aliases = new FileAccessor(policy([], { basePath: base, allowedPaths: ['.'], blockedPaths: ['secretfolder', 'blocked.txt'] }));
    for (const name of ['SECRET~1/s.txt', 'blocked.txt::$DATA', 'blocked.txt.', 'blocked.txt ']) assert(!(await aliases.read(name, 'a')).success, `a second Windows spelling does not open a blocked file: ${JSON.stringify(name)}`);
    assert((await aliases.read(path.join(base, 'real', 'ok.txt'), 'a')).success, 'an absolute path with a drive letter still works');
  }

  const hard = path.join(base, 'hard.txt');
  fs.linkSync(path.join(outside, 'secret.txt'), hard);
  const w = await files.write('hard.txt', 'mine', 'a');
  assert(w.success && fs.readFileSync(path.join(outside, 'secret.txt'), 'utf8') === 'outside' && fs.readFileSync(hard, 'utf8') === 'mine', 'writing to a hard link replaces it and leaves the other file alone');
  fs.rmSync(hard);
  fs.linkSync(path.join(outside, 'secret.txt'), hard);
  assert(!(await new FileAccessor(policy([], { basePath: base, allowedPaths: ['.'] }, ENFORCE)).read('hard.txt', 'a')).success, 'strict mode refuses to read a hard link');

  if (fileLinks) {
    fs.symlinkSync(path.join(outside, 'secret.txt'), path.join(base, 'l.txt'), 'file');
    fs.symlinkSync(path.join(outside, 'later.txt'), path.join(base, 'dangling.txt'), 'file');
    assert(!(await files.read('l.txt', 'a')).success && !(await files.write('l.txt', 'x', 'a')).success && fs.readFileSync(path.join(outside, 'secret.txt'), 'utf8') === 'outside', 'a file symlink that leaves the scope is refused');
    assert(!(await files.write('dangling.txt', 'x', 'a')).success && !fs.existsSync(path.join(outside, 'later.txt')), 'a dangling symlink cannot create a file outside');
  } else pass('file-symlink cases skipped: this account cannot create file symlinks (they run on Linux CI)');
}

function testSafeFs(fileLinks: boolean): void {
  section('Link-safe helpers');
  const d = tmp();
  const f = path.join(d, 'a.txt');
  writeFileNoLinks(f, 'long content');
  writeFileNoLinks(f, 'short');
  assert(readTextFile(f) === 'short', 'an overwrite leaves nothing of the old content');
  assert(realPathOf(path.join(d, 'no', 'such')) === path.join(d, 'no', 'such'), 'missing parts are appended');
  assert(threw(() => openForRead(d)) !== null, 'a directory is not a regular file');
  const big = path.join(d, 'big');
  fs.writeFileSync(big, Buffer.alloc(3 * 1024 * 1024 + 7, 9));
  copyFileNoLinks(big, path.join(d, 'copy'));
  assert(fs.readFileSync(path.join(d, 'copy')).equals(fs.readFileSync(big)), 'copies larger than the buffer are complete');
  const h = path.join(d, 'h');
  fs.linkSync(f, h);
  assert(threw(() => readTextFile(h, { refuseHardLinks: true })) instanceof UnsafePathError && readTextFile(h) === 'short', 'hard links are refused when asked');
  assert(isRealPathInside(d, h) && !isRealPathInside(d, path.dirname(d)), 'containment is checked on the real path');
  if (process.platform !== 'win32') {
    fs.chmodSync(f, 0o640);
    writeFileNoLinks(h, 'x');
    assert((fs.statSync(h).mode & 0o777) === 0o640 && fs.statSync(h).nlink === 1, 'replacing a hard link keeps the permissions');
    const r = spawnSync('mkfifo', [path.join(d, 'pipe')]);
    if (r.status === 0) assert(threw(() => readTextFile(path.join(d, 'pipe'))) instanceof UnsafePathError, 'a named pipe is refused without blocking');
  }
  if (fileLinks) {
    fs.symlinkSync(f, path.join(d, 's'), 'file');
    assert(threw(() => readTextFile(path.join(d, 's'))) instanceof UnsafePathError, 'a symbolic link is refused on read');
    const before = fs.readFileSync(f, 'utf8');
    writeFileNoLinks(path.join(d, 's'), 'new');
    assert(fs.readFileSync(f, 'utf8') === before && !fs.lstatSync(path.join(d, 's')).isSymbolicLink(), 'and replaced on write');
  }
}

async function testStores(fileLinks: boolean): Promise<void> {
  section('Job store, cassettes, and environments do not write through links');
  const out = tmp();
  const victim = path.join(out, 'victim.json');
  fs.writeFileSync(victim, '{"v":1}');
  const jobs = tmp();
  const store = new FileJobStore(jobs);
  const job = { id: 'j1', type: 't', payload: {}, status: 'pending', priority: 2, attempts: 0, maxAttempts: 1, createdAt: 1, updatedAt: 1, timeoutMs: 1 } as unknown as JobRecord;
  fs.linkSync(victim, path.join(jobs, 'j1.json'));
  await store.save(job);
  assert(fs.readFileSync(victim, 'utf8') === '{"v":1}' && (await store.get('j1'))?.id === 'j1', 'FileJobStore.save replaces a planted hard link');
  const tapes = tmp();
  fs.linkSync(victim, path.join(tapes, 'c1.json'));
  await new AgentVCR({ mode: 'record', cassettePath: tapes }).save('c1');
  assert(fs.readFileSync(victim, 'utf8') === '{"v":1}', 'AgentVCR.save replaces a planted hard link');
  if (fileLinks) {
    fs.symlinkSync(victim, path.join(jobs, 'j2.json'), 'file');
    fs.symlinkSync(victim, path.join(tapes, 'c2.json'), 'file');
    assert((await store.get('j2')) === null && (await store.listByStatus('pending')).length === 1, 'a symlink is not read as a job');
    let refused = false;
    try { await new AgentVCR({ mode: 'replay', cassettePath: tapes }).load('c2'); } catch (e) { refused = e instanceof UnsafePathError; }
    assert(refused, 'a symlink is not loaded as a cassette');
  }

  const data = tmp();
  const mgr = new EnvironmentManager(data);
  mgr.init('dev');
  const trust = path.join(data, 'dev', 'trust_levels.json');
  fs.writeFileSync(trust, '{"a":1}');
  fs.mkdirSync(path.join(data, 'dev', 'sub'));
  fs.writeFileSync(path.join(data, 'dev', 'sub', 'x.json'), 'saved');
  const { backupId } = mgr.backup('dev');
  fs.rmSync(trust);
  fs.linkSync(victim, trust);
  fs.rmSync(path.join(data, 'dev', 'sub'), { recursive: true });
  fs.symlinkSync(out, path.join(data, 'dev', 'sub'), dirLink);
  mgr.restore('dev', backupId);
  assert(fs.readFileSync(victim, 'utf8') === '{"v":1}' && fs.readFileSync(trust, 'utf8') === '{"a":1}', 'restore replaces a hard-linked file instead of writing through it');
  assert(!fs.existsSync(path.join(out, 'x.json')), 'restore does not write into a linked directory');
  mgr.init('st');
  fs.symlinkSync(out, path.join(data, 'dev', 'cfg'), dirLink);
  fs.linkSync(trust, path.join(out, 'mirror.json'));
  assert(mgr.promote('dev', 'st').configsCopied.includes('trust_levels.json') && fs.readFileSync(path.join(data, 'st', 'trust_levels.json'), 'utf8') === '{"a":1}', 'promote copies a config file that has other hard links');
  if (fileLinks) {
    fs.symlinkSync(victim, path.join(data, 'dev', 'validation_rules.json'), 'file');
    fs.writeFileSync(trust, '{"a":2}');
    assert(threw(() => mgr.promote('dev', 'st')) instanceof UnsafePathError && fs.readFileSync(path.join(data, 'st', 'trust_levels.json'), 'utf8') === '{"a":1}', 'a config linked from outside is refused before anything is promoted');
    fs.rmSync(path.join(data, 'dev', 'validation_rules.json'));
  }
  const again = mgr.backup('dev');
  assert(fs.existsSync(path.join(again.path, 'trust_levels.json')), 'a backup still includes files that have other hard links');
  fs.rmSync(path.join(data, 'dev', '.backups'), { recursive: true });
  fs.symlinkSync(out, path.join(data, 'dev', '.backups'), dirLink);
  const before = fs.readdirSync(out).sort().join();
  assert(threw(() => mgr.backup('dev')) instanceof UnsafePathError && threw(() => mgr.pruneBackups('dev', 0)) instanceof UnsafePathError && fs.readdirSync(out).sort().join() === before, 'a linked .backups directory is neither written nor pruned');
}

// ── Strict-mode defaults ─────────────────────────────────────────────────────

function testBlackboard(): void {
  section('Blackboard under strict mode');
  const child = (env: Record<string, string>, opts: string) => spawnSync(process.execPath, ['-e', `require('ts-node/register');const {LockedBlackboard}=require('./lib/locked-blackboard');const b=new LockedBlackboard(process.argv[1],${opts});console.log('fs='+b.networkFilesystem);process.exit(0)`, tmp()], { cwd: __dirname, encoding: 'utf8', env: { ...process.env, NETWORK_AI_MINIMAL: '', NETWORK_AI_FSYNC: '', ...env } });
  for (const [env, opts, label] of [[{}, "{durability:'none'}", "durability 'none'"], [{ NETWORK_AI_FSYNC: '0' }, '{}', 'NETWORK_AI_FSYNC=0'], [{ NETWORK_AI_MINIMAL: '1' }, '{}', 'NETWORK_AI_MINIMAL=1']] as const) {
    const strict = child({ ...env, ASI_STRICT_MODE: 'enforce' }, opts);
    assert(strict.status !== 0 && strict.stderr.includes('refused under ASI_STRICT_MODE=enforce'), `${label} is refused in strict mode`, strict.stderr.slice(-300));
    assert(child({ ...env, ASI_STRICT_MODE: '' }, opts).status === 0, `${label} still works otherwise`);
  }
  assert(child({ ASI_STRICT_MODE: 'enforce' }, '{}').stdout.includes('fs=refuse'), 'network filesystems are refused by default in strict mode');
  assert(child({ ASI_STRICT_MODE: '' }, '{}').stdout.includes('fs=warn') && child({ ASI_STRICT_MODE: 'enforce' }, "{networkFilesystem:'warn'}").stdout.includes('fs=warn'), 'the default is unchanged otherwise, and an explicit choice is kept');
  assert(new LockedBlackboard(tmp()) instanceof LockedBlackboard, 'the plain constructor is unaffected');
}

function testCors(): void {
  section('MCP servers do not reflect localhost origins under strict mode');
  const code = (mod: string, cls: string) => `require('ts-node/register');const {${cls}}=require('./lib/${mod}');const {McpCombinedBridge}=require('./lib/mcp-transport-sse');
    const s=new ${cls}(new McpCombinedBridge('t'),{port:0,host:'127.0.0.1',secret:'x'.repeat(32)});
    s.listen().then(async()=>{const p=s._server.address().port;const r=await fetch('http://127.0.0.1:'+p+'/health',{headers:{Origin:'http://localhost:9999'}});console.log('acao='+r.headers.get('access-control-allow-origin'));process.exit(0)});`;
  for (const [mod, cls] of [['mcp-transport-sse', 'McpSseServer'], ['mcp-transport-http', 'McpStreamableServer']] as const) {
    const run = (mode: string) => spawnSync(process.execPath, ['-e', code(mod, cls)], { cwd: __dirname, encoding: 'utf8', timeout: 60_000, env: { ...process.env, ASI_STRICT_MODE: mode } });
    const strict = run('enforce');
    const plain = run('');
    assert(strict.stdout.includes('acao=null') && plain.stdout.includes('acao=http://localhost:9999'), `${cls}: reflected by default, not in strict mode`, `${strict.stdout}${strict.stderr.slice(-200)} / ${plain.stdout}`);
  }
}

type Rpc = { result?: { tools?: { name: string }[]; content?: { text: string }[] }; error?: { message: string } };

async function testMcpIdentity(): Promise<void> {
  section('An MCP connection acts under one fixed agent name');
  const secretOf = (): string => randomBytes(24).toString('hex');
  const alice = secretOf();
  const bob = secretOf();
  const board = new Map<string, { value: unknown; by: string }>();
  const calls: { tool: string; args: Record<string, unknown> }[] = [];
  const bridge = new McpCombinedBridge('t');
  const tool = (name: string) => ({ name, description: name, inputSchema: { type: 'object' as const, properties: {} } });
  bridge.register({
    getDefinitions: () => [tool('note'), tool('token_create'), tool('config_set')] as never,
    call: async (name, args) => { calls.push({ tool: name, args }); return { ok: true, tool: name, data: args }; },
  });
  bridge.register(new ControlMcpTools({
    config: {} as never,
    blackboard: { write: (k: string, value: unknown, by: string) => { board.set(k, { value, by }); return {}; }, read: () => null } as never,
  }));
  const agents: McpAgentCredential[] = [
    { agentId: 'alice', secret: alice },
    { agentId: 'bob', secretSha256: createHash('sha256').update(bob).digest('hex'), tools: ['note'] },
  ];

  for (const [name, server] of [
    ['McpSseServer', new McpSseServer(bridge, { port: 0, agents, heartbeatMs: 0 })],
    ['McpStreamableServer', new McpStreamableServer(bridge, { port: 0, agents, heartbeatMs: 0 })],
  ] as const) {
    calls.length = 0;
    board.clear();
    await server.listen();
    const port = ((server as unknown as { _server: http.Server })._server.address() as { port: number }).port;
    const post = async (secret: string, method: string, params?: unknown, headers: Record<string, string> = {}): Promise<{ status: number; rpc: Rpc }> => {
      const r = await fetch(`http://127.0.0.1:${port}/mcp`, { method: 'POST', headers: { Authorization: `Bearer ${secret}`, ...headers }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
      const text = await r.text();
      return { status: r.status, rpc: JSON.parse(text.startsWith('event:') ? text.slice(text.indexOf('data: ') + 6) : text) as Rpc };
    };
    const call = (secret: string, toolName: string, args?: unknown, headers?: Record<string, string>) => post(secret, 'tools/call', { name: toolName, arguments: args }, headers);
    try {
      const told = await fetch(`http://127.0.0.1:${port}/mcp`, { method: 'POST', headers: { Authorization: `Bearer ${alice}`, Accept: 'application/json, text/event-stream' }, body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) });
      assert(told.status === 202 && (await told.text()) === '', `${name}: a notification is accepted without an answer`, String(told.status));
      await call(alice, 'note', { agent_id: 'alice', text: 'a' });
      await call(alice, 'note', { text: 'b' });
      await call(alice, 'note');
      assert(calls.length === 3 && calls.every((c) => c.args['agent_id'] === 'alice'), `${name}: every call carries the name of the connection`, JSON.stringify(calls));
      const refused = [
        await call(alice, 'note', { agent_id: 'bob' }), await call(alice, 'note', { agent_id: ['alice'] }), await call(alice, 'note', { agent_id: 'Alice' }),
        await call(alice, 'note', { agent_id: 'alice', agentId: 'bob' }), await call(alice, 'token_create', { agent_id: 'bob' }), await call(alice, 'note', [1]),
        await call(alice, 'note', { agent_id: 'bob' }, { Accept: 'text/event-stream' }),
      ];
      assert(refused.every((r) => r.rpc.error !== undefined) && calls.length === 3, `${name}: another name never reaches a tool`, JSON.stringify(refused));

      await call(alice, 'agent_spawn', { agent_id: 'carol', task_key: 'task:1', instruction: 'go', requested_by: 'bob', requestedBy: 'bob' });
      await call(alice, 'agent_stop', { agent_id: 'carol' });
      const task = JSON.parse(String(board.get('task:1')?.value ?? '{}')) as Record<string, unknown>;
      const stop = JSON.parse(String(board.get('agent:stop:carol')?.value ?? '{}')) as Record<string, unknown>;
      assert(task['agentId'] === 'carol' && task['requestedBy'] === 'alice' && stop['requestedBy'] === 'alice', `${name}: tools that act on another agent keep it and record the caller`, JSON.stringify([task, stop]));

      const listed = (await post(bob, 'tools/list')).rpc.result?.tools?.map((t) => t.name);
      const limited = await call(bob, 'config_set', { key: 'x' });
      assert(JSON.stringify(listed) === '["note"]' && limited.rpc.error !== undefined && (await call(bob, 'note')).rpc.error === undefined && calls.at(-1)!.args['agent_id'] === 'bob', `${name}: an agent sees and calls only its own tools`, JSON.stringify([listed, limited]));
      assert(((await post(alice, 'tools/list')).rpc.result?.tools?.length ?? 0) > 3, `${name}: without a tool list, all tools`);
      const toolsPage = async (h: Record<string, string>) => fetch(`http://127.0.0.1:${port}/tools`, { headers: h });
      assert((await toolsPage({})).status === 401 && ((await (await toolsPage({ Authorization: `Bearer ${bob}` })).json()) as { count: number }).count === 1, `${name}: GET /tools shows an agent its own tools`);
      assert((await post(secretOf(), 'tools/list')).status === 401 && (await post(agents[1]!.secretSha256!, 'tools/list')).status === 401, `${name}: an unknown secret, or the hash of one, is refused`);

      if (name === 'McpSseServer') {
        const stop1 = new AbortController();
        const seen: Record<string, string> = { alice: '', bob: '' };
        const readers = await Promise.all(([['alice', alice], ['bob', bob]] as const).map(async ([who, s]) => {
          const r = await fetch(`http://127.0.0.1:${port}/sse`, { headers: { Authorization: `Bearer ${s}` }, signal: stop1.signal });
          // Wrapped, so that awaiting the connection does not await the end of the stream.
          return { done: (async () => { for await (const chunk of r.body as unknown as AsyncIterable<Uint8Array>) seen[who] += Buffer.from(chunk).toString(); })().catch(() => undefined) };
        }));
        await call(alice, 'note', { text: 'for-alice-only' });
        await call(bob, 'note', { text: 'for-bob-only' });
        for (let i = 0; i < 100 && !(seen['alice']!.includes('for-alice-only') && seen['bob']!.includes('for-bob-only')); i++) await new Promise((r) => setTimeout(r, 20));
        stop1.abort();
        await Promise.all(readers.map((r) => r.done));
        assert(seen['alice']!.includes('for-alice-only') && !seen['alice']!.includes('for-bob-only') && seen['bob']!.includes('for-bob-only') && !seen['bob']!.includes('for-alice-only'), 'call events go only to the agent that called', JSON.stringify(seen));
      }
    } finally { await server.close(); }
  }

  // Proofs are checked for the name of the connection, against the arguments as it sent them.
  const checks: { agentId: string; args: Record<string, unknown>; proof: unknown }[] = [];
  const gated = new McpCombinedBridge('g');
  gated.register({ getDefinitions: () => [tool('agent_stop'), tool('note')] as never, call: async (name, args) => ({ ok: true, tool: name, data: args }) });
  gated.useProofGate({ gateTools: () => undefined, requiresProof: () => true, check: async (c: { agentId: string; args: Record<string, unknown>; proof: unknown }) => { checks.push(c); return { allowed: true }; } } as never);
  for (const server of [new McpSseServer(gated, { port: 0, agents, heartbeatMs: 0 }), new McpStreamableServer(gated, { port: 0, agents, heartbeatMs: 0 })]) {
    await server.listen();
    const port = ((server as unknown as { _server: http.Server })._server.address() as { port: number }).port;
    for (const params of [{ name: 'agent_stop', arguments: { agent_id: 'carol', __proof: 'p' } }, { name: 'note', arguments: { text: 'x', __proof: 'p' } }]) {
      await (await fetch(`http://127.0.0.1:${port}/mcp`, { method: 'POST', headers: { Authorization: `Bearer ${alice}` }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params }) })).text();
    }
    await server.close();
  }
  assert(checks.length === 4 && checks.every((c) => c.agentId === 'alice' && c.proof === 'p') && JSON.stringify(checks.map((c) => c.args)) === JSON.stringify([{ agent_id: 'carol' }, { text: 'x' }, { agent_id: 'carol' }, { text: 'x' }]), 'a proof is checked for the fixed name and the arguments as sent', JSON.stringify(checks));
  board.clear();
  await bridge.handleRPC({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'agent_stop', arguments: { agent_id: 'carol', requested_by: 'bob' } } });
  assert(!String(board.get('agent:stop:carol')?.value).includes('bob'), 'without a fixed name, a caller cannot claim one in the record');

  const bad: (() => unknown)[] = [
    () => new McpSseServer(bridge, { secret: secretOf(), agents }), () => new McpStreamableServer(bridge, { secret: secretOf(), agents }),
    () => new McpSseServer(bridge, { agents: [] }), () => new McpIdentityRegistry([{ agentId: 'a', secret: 'short' }]),
    () => new McpIdentityRegistry([{ agentId: 'a' }]), () => new McpIdentityRegistry([{ agentId: 'a', secret: alice, secretSha256: 'a'.repeat(64) }]),
    () => new McpIdentityRegistry([{ agentId: 'a', secret: alice }, { agentId: 'a', secret: bob }]),
    () => new McpIdentityRegistry([{ agentId: 'a', secret: alice }, { agentId: 'b', secretSha256: createHash('sha256').update(alice).digest('hex').toUpperCase() }]),
    () => mcpAgentIdentity(''), () => mcpAgentIdentity('al.ice'), () => mcpAgentIdentity('a'.repeat(65)), () => mcpAgentIdentity('--stdio'), () => mcpAgentIdentity('a\nb'), () => mcpAgentIdentity('a', ['']), () => mcpAgentIdentity('a', 'note' as never),
  ];
  const slipped = bad.map((f, i) => (threw(f) instanceof TypeError ? -1 : i)).filter((i) => i >= 0);
  assert(slipped.length === 0, 'unsafe settings are refused: both kinds of secret, weak or shared secrets, duplicate or invalid names', slipped.join());
  const own = { jsonrpc: '2.0' as const, id: 1, method: 'tools/call', params: { name: 'note', arguments: { agent_id: '' } } };
  const bound = bindMcpIdentity(own, mcpAgentIdentity('alice'));
  assert('request' in bound && (bound.request.params as typeof own.params).arguments.agent_id === 'alice' && own.params.arguments.agent_id === '', 'the request of the caller is not changed');

  const dir = tmp();
  const file = path.join(dir, 'agents.json');
  const hash = createHash('sha256').update(alice).digest('hex');
  const load = (v: unknown): unknown => { fs.writeFileSync(file, JSON.stringify(v)); return loadMcpAgents(file); };
  fs.writeFileSync(file, '\uFEFF' + JSON.stringify([{ agentId: 'alice', secretSha256: hash, tools: ['note'] }]));
  assert(loadMcpAgents(file)[0]!.agentId === 'alice', 'an agents file is read, also with a byte order mark');
  assert([[{ agentId: 'a', secret: alice }], [{ agentId: 'a', secretSha256: hash, tool: ['note'] }], [{ agentId: 'a', secretSha256: hash, tools: null }], {}, [null]].every((v) => threw(() => load(v)) !== null), 'a plain secret, a misspelled field, or a wrong shape in it is refused');

  load([{ agentId: 'alice', secretSha256: hash }]);
  const env: NodeJS.ProcessEnv = { ...process.env, NETWORK_AI_MCP_SECRET: '' };
  const cli = (args: string[], input = '', over: NodeJS.ProcessEnv = {}) =>
    spawnSync(process.execPath, ['-r', 'ts-node/register/transpile-only', path.join(__dirname, 'bin', 'mcp-server.ts'), ...args, '--no-audit'], { cwd: __dirname, encoding: 'utf8', timeout: 60_000, input, env: { ...env, ...over } });
  const line = (args: Record<string, unknown>, name = 'budget_spend') => JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) + '\n';
  const stdio = cli(['--stdio', '--agent=alice', '--agent-tools', 'budget_spend, budget_status'], line({ agent_id: 'bob', tokens: 1 }) + line({}, 'config_get') + line({ tokens: 5 }));
  const out = stdio.stdout.trim().split('\n').map((l) => { try { return JSON.parse(l) as Rpc; } catch { return {}; } });
  assert(out.filter((r) => r.error).length === 2 && out.some((r) => r.result?.content?.[0]?.text.includes('"ok":true')), 'network-ai-server --stdio --agent holds the connection to one name and its tools', stdio.stdout + stdio.stderr.slice(-300));
  const wrong = [cli(['--agent', 'alice']), cli(['--stdio', '--agents-file', file]), cli(['--stdio', '--agent']), cli(['--stdio', '--agent-tools', 'a']), cli(['--agents-file', file], '', { NETWORK_AI_MCP_SECRET: alice }),
    cli([`--agents-file=${file}`], '', { NETWORK_AI_MCP_SECRET: alice }), cli(['--stdio', '--agent', 'alice', '--agent-tool', 'a']), cli(['--stdio', '--agent', 'alice', '--agent-tools=']), cli(['--secret', '--agents-file', file]),
    cli(['--stdio', '--board', '--agent', 'alice']), cli(['--stdio', '-agent', 'alice']), cli(['--stdio', '--Agent', 'alice']), cli(['--stdio', '--agent', 'alice', '--agent', 'bob'])];
  assert(wrong.every((r) => r.status === 1 && r.stderr.includes('ERROR')), 'the server does not start with settings that would leave the name open', wrong.map((r) => r.status).join());
}

function testProgramPath(): void {
  section('A program named without a path comes only from PATH');
  const windows = process.platform === 'win32';
  const work = tmp();
  const bin = tmp();
  const plant = (dir: string, name: string): string => {
    const file = path.join(dir, windows ? `${name}.exe` : name);
    if (windows) fs.copyFileSync(path.join(process.env['SystemRoot'] ?? 'C:\\Windows', 'System32', 'whoami.exe'), file);
    else fs.writeFileSync(file, '#!/bin/sh\necho planted\n', { mode: 0o755 });
    return file;
  };
  plant(work, 'node');
  const real = plant(bin, 'nai-tool');
  plant(work, 'nai-tool');

  // End to end, with the lookup rules an ordinary machine has: no opt-out variable, and an empty PATH entry first.
  const env: NodeJS.ProcessEnv = { ...process.env, NAI_WORK: work };
  for (const k of Object.keys(env)) if (/^(?:nodefaultcurrentdirectoryinexepath|path)$/i.test(k)) delete env[k];
  env['PATH'] = ['', '.', path.dirname(process.execPath), process.env['PATH'] ?? ''].join(path.delimiter);
  const child = (code: string) => spawnSync(process.execPath, ['-e', code], { cwd: __dirname, encoding: 'utf8', timeout: 60_000, env });
  const direct = child("const r=require('child_process').spawnSync('node',['--version'],{cwd:process.env.NAI_WORK,encoding:'utf8'});console.log('out='+r.stdout.trim()+' err='+r.stderr.trim()+' started='+!r.error)");
  assert(direct.stdout.includes('started=true') && !direct.stdout.includes(`out=${process.version}`) && (windows || direct.stdout.includes('out=planted')), 'spawn itself runs the planted program, so the next check means something', direct.stdout + direct.stderr.slice(-200));
  const shell = child(`require('ts-node/register');const {ShellExecutor,SandboxPolicy}=require('./lib/agent-runtime');
    const x=new ShellExecutor(new SandboxPolicy({basePath:process.env.NAI_WORK,allowedCommands:['node --version','nai-tool *','nai-missing *']}));
    (async()=>{console.log('out='+(await x.execute('node --version')).stdout.trim());for(const c of ['nai-tool x','nai-missing x'])await x.execute(c).then(()=>console.log('ran '+c),(e)=>console.log(e.name+' '+e.message))})()`);
  assert(shell.stdout.includes(`out=${process.version}`), 'ShellExecutor runs the program from PATH, not the one in the working directory', shell.stdout + shell.stderr.slice(-300));
  assert(shell.stdout.includes('RuntimeExecutionError Failed to spawn: spawn nai-tool ENOENT') && shell.stdout.includes('spawn nai-missing ENOENT') && !shell.stdout.includes('ran '), 'a program that is only in the working directory is not found', shell.stdout);

  assert(resolveProgram('nai-tool', { env: { PATH: bin } }) === real, 'an absolute entry is searched');
  const relative = path.relative(process.cwd(), work);
  const entries = ['', '.', '..', ...(path.isAbsolute(relative) ? [] : [relative]), ...(windows ? ['C:', 'C:.', work.slice(2), '%CD%'] : [])];
  assert(entries.every((e) => resolveProgram('nai-tool', { env: { PATH: e } }) === null), 'empty, relative, and drive-relative entries are not');
  assert(resolveProgram('nai-tool', { env: { PATH: ['', bin].join(path.delimiter) } }) === real, 'and the search goes on after them');
  const explicit = windows ? ['.\\nai-tool', './nai-tool', 'C:nai-tool', real] : ['./nai-tool', 'sub/nai-tool', real];
  assert(explicit.every((e) => resolveProgram(e, { env: { PATH: bin } }) === e), 'a name with a directory is left alone');
  fs.mkdirSync(path.join(work, 'dir', windows ? 'nai-tool.exe' : 'nai-tool'), { recursive: true });
  assert(resolveProgram('nai-tool', { env: { PATH: [path.join(work, 'dir'), bin].join(path.delimiter) } }) === real, 'a directory with that name is skipped');
  if (windows) {
    assert(resolveProgram('nai-tool:x.exe', { env: { PATH: bin } }) === null, 'a stream of a file is not a program name');
    const semi = path.join(work, 'a;b');
    fs.mkdirSync(semi);
    assert(resolveProgram('nai-tool', { env: { PATH: `"${semi}";x` } }) === null && resolveProgram('nai-semi', { env: { PATH: `C:\\nai-none;"${path.dirname(plant(semi, 'nai-semi'))}"` } }) === path.join(semi, 'nai-semi.exe'), 'a quoted entry may hold a semicolon');
    assert(resolveProgram('nai-tool.exe', { env: { Path: `"${bin}"` } }) === real && resolveProgram('nai-tool', { env: {} }) === null, 'quoted entries, extensions, and any spelling of PATH work');
    fs.writeFileSync(path.join(bin, 'nai-script.cmd'), '');
    assert(resolveProgram('nai-script', { env: { PATH: bin } }) === null, 'scripts of cmd.exe are not started');
  } else {
    fs.writeFileSync(path.join(work, 'dir', 'nai-plain'), 'x', { mode: 0o644 });
    assert(resolveProgram('nai-plain', { env: { PATH: path.join(work, 'dir') } }) === null, 'a file that is not executable is skipped');
    assert(resolveProgram('sh', { env: {} }) !== null, 'without PATH the system directories are searched');
  }
  let code: unknown;
  try { requireProgram('nai-missing', { env: { PATH: bin } }); } catch (e) { code = (e as NodeJS.ErrnoException).code; }
  assert(code === 'ENOENT', 'a missing program is reported as spawn does it');
  let refused = 0;
  for (const bad of ['', 'a\0b']) try { resolveProgram(bad); } catch (e) { if (e instanceof TypeError) refused++; }
  assert(refused === 2, 'invalid names are refused');

  // Every call that starts a program has to use the lookup.
  const missing: string[] = [];
  for (const dir of ['lib', 'bin', 'adapters']) {
    for (const f of fs.readdirSync(path.join(__dirname, dir), { recursive: true, encoding: 'utf8' })) {
      if (!f.endsWith('.ts')) continue;
      const src = fs.readFileSync(path.join(__dirname, dir, f), 'utf8');
      if (!/(?:from|import\(|require\()\s*['"](?:node:)?child_process['"]/.test(src.replace(/import type .*|typeof import\([^)]*\)/g, ''))) continue;
      if (!/(?:require|resolve)Program\(/.test(src)) missing.push(`${dir}/${f}`);
      for (const m of src.matchAll(/(?<![.\w])(?:spawn|spawnSync|execFile|execFileSync|execFileAsync|fork)\(\s*([^,()]+[,(])/g)) {
        if (!/^(?:requireProgram\(|(?:program|engine),)$/.test(m[1]!)) missing.push(`${dir}/${f}: ${m[1]}`);
      }
    }
  }
  assert(missing.length === 0, 'every call that starts a program resolves its name first', missing.join(', '));
}

async function main(): Promise<void> {
  process.stdout.write('Edge boundaries\n');
  const fileLinks = fileLinksWork();
  testAllowRules();
  testDenyRules();
  testOpenEnded();
  testGit();
  testProofBinding();
  testSafeFs(fileLinks);
  await testRuntimeFiles(fileLinks);
  await testStores(fileLinks);
  testBlackboard();
  testCors();
  await testMcpIdentity();
  testProgramPath();
  for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
  process.stdout.write(`\n${passed} passed, ${failed} failed\n`);
  if (failed > 0) {
    for (const f of failures) process.stdout.write(`  - ${f}\n`);
    process.exit(1);
  }
}

main().catch((e) => { process.stdout.write(`  ✗ ${String((e as Error).stack ?? e)}\n`); process.exit(1); });
