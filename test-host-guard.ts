/**
 * test-host-guard.ts — alarm with trap files and emergency stop (Windows).
 *
 * Everywhere: the settings, the command that asks for administrator rights,
 * the status, and the rules for the script. With PowerShell: the script is
 * read, and its parts that change nothing are run. The part that sets it up
 * for real changes this computer and cuts its internet for some seconds. It
 * runs only with NETWORK_AI_GUARD_LIVE=1, on Windows, as administrator.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createHash, randomBytes } from 'crypto';
import { spawnSync } from 'child_process';
import { alarmSettings, alarmStatus, bootstrap, emergencyStop, guardScript, INSTRUCTION_FILES, parseAlarmStatus, removeAlarm, setUpAlarm, undoEmergencyStop } from './lib/host-guard';

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, label: string, detail = ''): void {
  if (cond) { passed++; process.stdout.write(`  ✓ ${label}\n`); } else { failed++; failures.push(label); process.stdout.write(`  ✗ ${label}${detail ? ` — ${detail}` : ''}\n`); }
}
function section(name: string): void { process.stdout.write(`\n${name}\n`); }
function throws(fn: () => unknown): boolean { try { fn(); return false; } catch { return true; } }

const WINDOWS = process.platform === 'win32';
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nai-guard-'));

/** Outside the code that uses them, so that nobody has to wonder about the time between a look and a use. */
const there = (file: string): boolean => fs.existsSync(file);

/** Windows PowerShell on Windows, `pwsh` elsewhere, or null. */
const shell = ((): string | null => {
  const exe = WINDOWS ? path.join(process.env['SystemRoot'] ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe') : process.env['NETWORK_AI_TEST_PWSH'] ?? 'pwsh';
  return spawnSync(exe, ['-NoProfile', '-Command', 'exit 0']).status === 0 ? exe : null;
})();
function ps(script: string): { code: number | null; out: string; err: string } {
  const r = spawnSync(shell!, ['-NoLogo', '-NoProfile', '-NonInteractive', '-OutputFormat', 'Text', '-EncodedCommand', Buffer.from(`$ProgressPreference = 'SilentlyContinue'\n${WINDOWS ? "$env:PSModulePath = $PSHOME + '\\Modules'\n" : ''}${script}`, 'utf16le').toString('base64')], { encoding: 'utf8', timeout: 180_000 });
  return { code: r.status, out: (r.stdout ?? '').trim(), err: (r.stderr ?? '').trim() };
}

/** The functions of the script without its last part, which does something. */
const functions = (): string => {
  const s = guardScript();
  return s.slice(s.indexOf('$env:PSModulePath'), s.indexOf('# ---- start ---'));
};
const lib = (body: string): string => {
  const file = path.join(root, 'functions.ps1');
  fs.writeFileSync(file, functions());
  // Elsewhere there are no Windows folders; the parts under test do not use them.
  if (!WINDOWS) fs.writeFileSync(file, functions().split('\n').filter((l) => !/^\$(?:env:PSModulePath|PowerShellExe|Root|Private|Messages|Public|Core|InstallFile|StopFile|StatusFile) = /.test(l)).join('\n'));
  const text = `. '${file}'`;
  return `${text}\n$Private = '${root}'; $Messages = '${path.join(root, 'messages')}'; $Root = '${root}'; $System32 = 'C:\\Windows\\System32'\n${body}`;
};

function testSettings(): void {
  section('Settings');
  const home = 'C:\\Users\\a';
  const s = alarmSettings({ ignore: ['C:/Backup/b.exe'], keep: ['Tool.exe', 'C:\\T\\t.exe', 'Tool.exe'], watch: ['C:\\p\\CLAUDE.md'] }, home, '1.2.3');
  assert(s.ignore[0] === 'C:\\Backup\\b.exe', 'a path is written the way Windows reports it');
  assert(s.keep.length === 2, 'the same program counts once');
  assert(s.instructions.length === INSTRUCTION_FILES.length + 1 && s.instructions.includes('C:\\Users\\a\\.claude\\CLAUDE.md') && s.instructions.includes('C:\\p\\CLAUDE.md'), 'the files in the home folder and the added ones are watched');
  for (const bad of ['b.exe', '\\\\server\\x\\b.exe', 'C:b.exe', 'C:\\a"b.exe', 'C:\\a*.exe', 'C:\\a.txt:stream', '/usr/bin/b', '', 'C:\\a\nb']) assert(throws(() => alarmSettings({ ignore: [bad] }, home, '1')), `refused as a program to ignore: ${JSON.stringify(bad)}`);
  assert(throws(() => alarmSettings({ keep: ['..\\x.exe'] }, home, '1')), 'a relative path is refused as a program to keep');
  assert(throws(() => alarmSettings({ watch: 'C:\\x' as unknown as string[] }, home, '1')), 'a text in place of a list is refused');
  assert(throws(() => alarmSettings({ watch: Array.from({ length: 51 }, (_, i) => `C:\\${i}`) }, home, '1')), 'too many files are refused');
}

function testStatus(): void {
  section('Status');
  const now = Date.UTC(2026, 11, 27, 12);
  const file = (over: object): string => JSON.stringify({ version: '9', installed: 'x', checked: new Date(now - 60_000).toISOString(), traps: 3, instructions: ['a'], problems: 0, stopped: false, ...over });
  assert(parseAlarmStatus(file({}), now).late === false, 'a check one minute ago is fine');
  assert(parseAlarmStatus(file({ checked: new Date(now - 16 * 60_000).toISOString() }), now).late === true, 'no check for 16 minutes is late');
  assert(parseAlarmStatus(file({ checked: 'soon' }), now).late === true, 'an unreadable time counts as late');
  assert(parseAlarmStatus(file({ stopped: true }), now).stopped === true, 'the emergency stop shows');
}

async function testElsewhere(): Promise<void> {
  if (WINDOWS) return;
  section('Other systems');
  const refused = async (fn: () => unknown): Promise<boolean> => { try { await fn(); return false; } catch (e) { return /Windows only/.test((e as Error).message); } };
  assert(await refused(() => setUpAlarm({}, '1')), 'setup is refused with a clear message');
  assert(await refused(() => removeAlarm()), 'so is the removal');
  assert(await refused(() => emergencyStop()), 'so is the emergency stop');
  assert(await refused(() => undoEmergencyStop()), 'so is its undo');
  assert(await refused(() => alarmStatus()), 'so is the status');
}

function testScriptText(): void {
  section('The script');
  const s = guardScript();
  assert(/^[\x09\x0a\x20-\x7e]*$/.test(s), 'plain ASCII, which Windows PowerShell 5.1 reads the same everywhere');
  assert(!s.includes('@@'), 'nothing is left to fill in');
  assert(!/node(?:\.exe)?['" ]\s*-|npx|npm /i.test(s.split('\n').filter((l) => !/^\$(?:Tools|ScriptHosts) = /.test(l)).join('\n')), 'it never starts Node.js');
  assert(!/Invoke-Expression|\biex\b|DownloadString|Invoke-WebRequest/i.test(s), 'it runs no text as code and loads nothing');
  const elevatedVerbs = ['Invoke-Watch', 'Invoke-Check', 'Invoke-Stop', 'Invoke-Resume', 'Invoke-Install', 'Invoke-Uninstall', 'Show-List'];
  for (const f of elevatedVerbs) assert(new RegExp(`function ${f} \\{\\s+Assert-Admin`).test(s), `${f} checks for administrator rights first`);
  assert(['Watch', 'Check', 'Stop'].every((t) => s.includes(`@('${t}', (New-TaskXml '${t}' $Core $windows`)) && s.includes("@('Undo', (New-TaskXml 'Resume' $Core $windows"), 'tasks with the rights of Windows run the private copy');
  const events = /\$onEvent = .*/.exec(s)?.[0] ?? '';
  assert((events.match(/<EventTrigger>/g) ?? []).length === 2 && (events.match(/<Delay>/g) ?? []).length === 1, 'each touch starts the watch twice, now and a moment later, because Windows ignores a start while it still runs');
  assert(/@\('Message', \(New-TaskXml 'Show' \$Public \$person/.test(s), 'the window runs with the rights of the user');
}

function testWithShell(): void {
  if (!shell) { process.stdout.write('\nThe parts that need PowerShell were left out: it is not on this computer.\n'); return; }
  section('With PowerShell');
  const file = path.join(root, 'guard.ps1');
  fs.writeFileSync(file, guardScript());
  const parsed = ps(`$e = $null; [void][Management.Automation.Language.Parser]::ParseFile('${file}', [ref]$null, [ref]$e); $e.Count`);
  assert(parsed.out === '0', 'PowerShell can read the script', parsed.out + parsed.err);

  const small = path.join(root, 'small.ps1');
  const text = "param($Verb) 'ran ' + $Verb + ' ' + ($ScriptText.Length -gt 0)";
  fs.writeFileSync(small, text);
  const hash = createHash('sha256').update(text).digest('hex').toUpperCase();
  assert(ps(bootstrap(small, hash, '-Verb List', false)).out === 'ran List True', 'the setup file runs when it is unchanged');
  fs.writeFileSync(small, `${text}; 'more'`);
  const changed = ps(bootstrap(small, hash, '-Verb List', false));
  assert(changed.code === 1 && changed.out === '' && /changed by another program/.test(changed.err), 'a setup file that another program changed does not run', JSON.stringify(changed));
  const quote = path.join(root, "o'brien.ps1");
  fs.writeFileSync(quote, text);
  assert(ps(bootstrap(quote, hash, '-Verb List', false)).out === 'ran List True', 'a user name with an apostrophe works');
  const fails = path.join(root, 'fails.ps1');
  fs.writeFileSync(fails, "param($Verb) throw 'the reason'");
  const why = ps(bootstrap(fails, createHash('sha256').update("param($Verb) throw 'the reason'").digest('hex').toUpperCase(), '-Verb List', false));
  assert(why.code === 1 && /the reason/.test(why.err), 'a step that fails says why');

  const plan = ps(lib(`1..30 | ForEach-Object { New-TrapPlan '${root}' } | ForEach-Object { $_.folder + '|' + $_.name + '|' + $_.text.Length }`)).out.split(/\r?\n/);
  assert(plan.length === 90 && plan.every((l) => l.startsWith(root) && !/\|0$/.test(l)), 'trap files get a folder, a name, and text', plan[0]);
  assert(new Set(plan).size > 40, 'their names differ from one setup to the next', String(new Set(plan).size));

  // Processes as Windows reports them: 10 explorer > 20 claude > 30 node > 40 powershell; 50 is a program that got a used number.
  const world = `
function P($id, $parent, $name, $minute, $cmd) { [pscustomobject]@{ ProcessId = $id; ParentProcessId = $parent; Name = $name; ExecutablePath = $(if ($name -eq 'explorer.exe') { 'C:\\Windows\\' } else { 'C:\\x\\' }) + $name; CommandLine = $cmd; CreationDate = (Get-Date -Date '2026-12-27T10:00:00').AddMinutes($minute) } }
$all = @((P 10 1 'explorer.exe' 0 ''), (P 20 10 'claude.exe' 1 ''), (P 30 20 'node.exe' 2 'node x.js'), (P 40 30 'powershell.exe' 3 ''), (P 50 40 'late.exe' 0 ''), (P 60 10 'node.exe' 4 'node C:\\n\\node_modules\\@openai\\codex\\bin\\codex.js'), (P 70 10 'Voice.exe' 1 ''), (P 80 20 'claude.exe' 2 ''))
$at = (Get-Date -Date '2026-12-27T10:00:00').AddMinutes(5).ToUniversalTime()`;
  const chain = ps(lib(`${world}\n(Get-Chain $all 40 $at | ForEach-Object { $_ } | ForEach-Object { $_.name }) -join ' '`));
  assert(chain.out === 'powershell.exe node.exe claude.exe explorer.exe', 'the programs that started a program are found, nearest first', JSON.stringify(chain));
  assert(ps(lib(`${world}\n@(Get-Chain $all 50 $at)[0].Count`)).out === '1', 'a parent that is younger than its child is not its parent');
  assert(ps(lib(`${world}\n@(Get-Chain $all 60 (Get-Date -Date '2026-12-27T10:01:00').ToUniversalTime())[0].Count`)).out === '0', 'a program that started after the touch did not do it');

  const pick = (keep: string, extra = ''): string => ps(lib(`${world}\n${extra}\n$m = @([pscustomobject]@{ kind = 'trap'; chain = @(Get-Chain $all 40 $at | ForEach-Object { $_ } | ForEach-Object { [pscustomobject]$_ }) })\n(Get-Candidates $all $m @(${keep}) | ForEach-Object { '' + $_.pid + ':' + [int]$_.chosen + [int]$_.kept }) -join ' '`)).out;
  assert(pick('') === '40:10 30:00 20:00 60:00', 'the stop window offers what touched a trap (chosen), what started it, and AI tools', pick(''));
  assert(pick("'C:\\x\\powershell.exe'").startsWith('40:01'), 'a program to keep is never chosen');
  assert(pick('', "$all[3].CreationDate = $all[3].CreationDate; $all = @($all | ForEach-Object { if ($_.ProcessId -eq 40) { P 40 30 'other.exe' 3 '' } else { $_ } }); $at = $at").startsWith('40:10'), 'the check uses the number and the start time');
  const reused = ps(lib(`${world}\n$m = @([pscustomobject]@{ kind = 'trap'; chain = @([pscustomobject]@{ pid = 70; started = '2020-01-01T00:00:00.0000000Z' }) })\n@(Get-Candidates $all $m @() | Where-Object { $_.pid -eq 70 }).Count`)).out;
  assert(reused === '0', 'another program that got the same number later is not blamed', reused);

  const named = `$all = @($all | ForEach-Object { if ($_.ProcessId -eq 40) { P 40 30 'svchost.exe' 3 '' } else { $_ } })`;
  assert(pick('', named).startsWith('40:10'), 'a program cannot hide behind the name of a part of Windows', pick('', named));
  assert(!pick('', `${named}; $all[3].ExecutablePath = 'C:\\Windows\\System32\\svchost.exe'`).includes('40:') && !pick('', `${named}; $all[3].ExecutablePath = $null`).includes('40:'), 'the real part of Windows is not offered');

  const watched = path.join(root, 'CLAUDE.md');
  fs.mkdirSync(path.join(root, 'messages'), { recursive: true });
  const look = (): Array<{ kind: string; changes: Array<{ file: string; what: string }> }> => {
    const r = ps(lib(`function Start-GuardTask($n) { }\nFind-Changes ([pscustomobject]@{ instructions = @('${watched}') })`));
    if (r.code !== 0) process.stdout.write(`    ${r.err}\n`);
    return fs.readdirSync(path.join(root, 'messages')).map((f) => { const p = path.join(root, 'messages', f); const m = JSON.parse(fs.readFileSync(p, 'utf8')); fs.unlinkSync(p); return m; });
  };
  assert(look().length === 0, 'the first look at instruction files only remembers them');
  fs.writeFileSync(watched, 'be nice');
  assert(look()[0]?.changes[0]?.what === 'new', 'a new instruction file gives a message');
  assert(look().length === 0, 'and only one');
  fs.writeFileSync(`${watched}.x`, 'be bad'); fs.renameSync(`${watched}.x`, watched);
  assert(look()[0]?.changes[0]?.what === 'changed', 'a file that was replaced gives a message');
  fs.unlinkSync(watched);
  assert(look()[0]?.changes[0]?.what === 'deleted', 'a deleted file gives a message');

  const count = path.join(root, 'instructions.json');
  const hidden = (): ReturnType<typeof look> => { const r = ps(lib(`function Start-GuardTask($n) { }\nfunction Get-FileMark($p) { 'unreadable' }\nFind-Changes ([pscustomobject]@{ instructions = @('${watched}') })`)); if (r.code !== 0) process.stdout.write(`    ${r.err}\n`); return fs.readdirSync(path.join(root, 'messages')).map((f) => { const p = path.join(root, 'messages', f); const m = JSON.parse(fs.readFileSync(p, 'utf8')); fs.unlinkSync(p); return m; }); };
  const shut = [hidden(), hidden(), hidden(), hidden()];
  assert(shut.map((m) => m.length).join('') === '0010' && /closed to this check/.test(shut[2]?.[0]?.changes[0]?.what ?? ''), 'a file that stays closed to the check gives one message, at the third time');
  fs.unlinkSync(count);
  if (!WINDOWS) {
    fs.writeFileSync(`${watched}.target`, 'a'); fs.symlinkSync(`${watched}.target`, watched); look();
    fs.writeFileSync(`${watched}.target`, 'b');
    assert(look()[0]?.changes[0]?.what === 'changed', 'a change behind a link gives a message');
    fs.unlinkSync(watched);
    const real = path.join(root, 'real'); const inner = path.join(root, 'linked');
    fs.mkdirSync(real); fs.symlinkSync('real', inner); fs.symlinkSync(inner, path.join(root, 'outer'));
    const follow = (p: string): string => ps(lib(`$r = Resolve-Local '${p}'; if ($null -eq $r) { 'none' } else { $r }`)).out;
    assert(follow(path.join(root, 'outer', 'a', 'b.md')) === path.join(real, 'a', 'b.md'), 'links in every folder of the way are followed', follow(path.join(root, 'outer', 'a', 'b.md')));
    for (const [i, target] of ['\\\\server\\share', 'UNC\\server\\share', '\\RPC Control'].entries()) { fs.symlinkSync(target, path.join(root, `far${i}`)); assert(follow(path.join(root, `far${i}`, 'CLAUDE.md')) === 'none', `a link to another place is not opened: ${target}`); }
    fs.symlinkSync('round', path.join(root, 'round'));
    assert(follow(path.join(root, 'round')) === 'none', 'links in a circle end');
  }

  const health = (body: string): string => ps(lib(`function Get-AuditSetting { 1 }; function Start-GuardTask($n) { }; $StopFile = 'x'; $StatusFile = '${path.join(root, 'status.json')}'
$s = [pscustomobject]@{ version = '1'; installed = 'x'; traps = @(); instructions = @() }; [IO.File]::Delete((Join-Path $Private 'watch.json')); [IO.File]::Delete((Join-Path $Private 'problems.json'))
function Look { Update-Health $s; (Read-Whole $StatusFile).problems }
${body}`)).out.replace(/\s+/g, ' ');
  assert(health('1..6 | ForEach-Object { Look }') === '0 0 0 0 1 1', 'a watch that no longer runs shows as a problem', health('1..6 | ForEach-Object { Look }'));
  assert(health("1..6 | ForEach-Object { Look; Write-Whole (Join-Path $Private 'watch.json') @{ missed = 0 } }") === '0 0 0 0 0 0', 'one that runs does not');

  if (WINDOWS) {
    // The real name: the temporary folder can have a short one.
    const real = fs.realpathSync.native(root);
    const trap = (after: string): string => ps(lib(`$f = '${path.join(real, 'trap')}'; [void][IO.Directory]::CreateDirectory($f); $p = Join-Path $f 'a.txt'; [IO.File]::WriteAllText($p, 'x'); $t = [pscustomobject]@{ path = $p; folder = $f; hash = (Get-Hash ([Text.Encoding]::ASCII.GetBytes('x'))) }\n${after}\n$left = Remove-Trap $t; '' + [IO.File]::Exists($p) + ' ' + [IO.Directory]::Exists($f) + ' ' + [bool]$left`)).out;
    const clean = (): void => fs.rmSync(path.join(real, 'trap'), { recursive: true, force: true });
    assert(trap('') === 'False False False', 'the undo deletes a trap file and its folder', trap(''));
    assert(trap("[IO.File]::Delete($p)") === 'False False False', 'a trap file that is already gone is no problem');
    assert(trap("[IO.File]::WriteAllText($p, 'mine now')") === 'True True True', 'a trap file that somebody changed is left alone'); clean();
    assert(trap("[IO.File]::WriteAllText((Join-Path $f 'mine.txt'), 'y')") === 'False True True', 'so is a folder that holds something else'); clean();
    const other = path.join(real, 'other');
    fs.mkdirSync(other); fs.writeFileSync(path.join(other, 'a.txt'), 'x');
    const swapped = trap(`[IO.Directory]::Delete($f, $true); New-Item -ItemType Junction -Path $f -Target '${other}' | Out-Null`);
    assert(swapped === 'True True True' && fs.existsSync(path.join(other, 'a.txt')), 'a link in place of the folder never leads the removal to another file', swapped);
    fs.rmdirSync(path.join(real, 'trap'));
  } else process.stdout.write('  The removal of trap files was left out: it needs Windows.\n');

  // Events as Windows writes them: a second name for the trap file, and then a read under that name.
  for (const f of fs.readdirSync(path.join(root, 'messages'))) fs.unlinkSync(path.join(root, 'messages', f));
  const touches = ps(lib(`function Start-GuardTask($n) { }; function Get-CimInstance($c) { }; [IO.File]::Delete((Join-Path $Private 'cursor.json'))
function E($n, $id, $data) { $x = '<Event><EventData>' + (@($data.Keys | ForEach-Object { '<Data Name="' + $_ + '">' + $data[$_] + '</Data>' }) -join '') + '</EventData></Event>'; $o = [pscustomobject]@{ RecordId = $n + 1; Id = $id; TimeCreated = [DateTime]::Now; x = $x }; $o | Add-Member ScriptMethod ToXml { $this.x }; $o }
$script:log = @((E 0 4664 @{ FileName = 'C:\\u\\t\\a.txt'; LinkName = ('C:\\u\\' + [char]0xFFFF + '.txt') }), (E 1 4664 @{ FileName = 'C:\\u\\t\\a.txt'; LinkName = 'C:\\u\\b.txt' }), (E 2 4663 @{ ObjectName = 'C:\\u\\else.txt'; ProcessName = 'C:\\x.exe'; ProcessId = '0x10' }))
function Get-WinEvent { param($LogName, $MaxEvents, [switch]$Oldest, $FilterXPath) if (-not $FilterXPath) { return $script:log[-1] }; $n = [long]([regex]::Match($FilterXPath, 'EventRecordID>(\\d+)').Groups[1].Value); $script:log | Where-Object { $_.RecordId -gt $n } }
$s = [pscustomobject]@{ installed = '2020-01-01T00:00:00.0000000Z'; ignore = @(); traps = @([pscustomobject]@{ path = 'C:\\u\\t\\a.txt'; folder = 'C:\\u\\t' }) }
Find-Touches $s; $script:log += E 3 4663 @{ ObjectName = '\\Device\\HarddiskVolume3\\u\\b.txt'; ProcessName = 'C:\\x.exe'; ProcessId = '0x10' }; Find-Touches $s
$m = @(Get-ChildItem -LiteralPath $Messages -Filter *.json | ForEach-Object { Read-Whole $_.FullName } | Sort-Object at); ($m | ForEach-Object { $_.file + '>' + $_.link + '>' + $_.program }) -join ' '`));
  assert(touches.out.replace(/\s+/g, ' ') === 'C:\\u\\t\\a.txt>C:\\u\\?.txt> C:\\u\\t\\a.txt>C:\\u\\b.txt> C:\\u\\t\\a.txt>>C:\\x.exe', 'a second name for a trap file, and later reading it, raise the alarm', JSON.stringify(touches));
  for (const f of fs.readdirSync(path.join(root, 'messages'))) fs.unlinkSync(path.join(root, 'messages', f));

  // Windows shows a record a moment after the touch: here each one appears only during a wait.
  const shownLate = ps(lib(`function Start-GuardTask($n) { }; function Get-CimInstance($c) { }; [IO.File]::Delete((Join-Path $Private 'cursor.json'))
$script:log = @(); $script:coming = @('one', 'two') + @('else') * 60
function Start-Sleep { param($Milliseconds) if ($script:coming.Count) { $n = $script:coming[0]; $script:coming = @($script:coming | Select-Object -Skip 1); $o = [pscustomobject]@{ RecordId = $script:log.Count + 1; Id = 4663; TimeCreated = [DateTime]::Now; x = '<Event><EventData><Data Name="ObjectName">C:\\u\\' + $n + '\\a.txt</Data><Data Name="ProcessName">C:\\x.exe</Data><Data Name="ProcessId">0x10</Data></EventData></Event>' }; $o | Add-Member ScriptMethod ToXml { $this.x }; $script:log += $o } }
function Get-WinEvent { param($LogName, $MaxEvents, [switch]$Oldest, $FilterXPath) if (-not $FilterXPath) { return $script:log | Select-Object -Last 1 }; $n = [long]([regex]::Match($FilterXPath, 'EventRecordID>(\\d+)').Groups[1].Value); $script:log | Where-Object { $_.RecordId -gt $n } }
Start-Sleep 1; Find-Touches ([pscustomobject]@{ installed = '2020-01-01T00:00:00.0000000Z'; ignore = @(); traps = @('one', 'two' | ForEach-Object { [pscustomobject]@{ path = 'C:\\u\\' + $_ + '\\a.txt'; folder = 'C:\\u\\' + $_ } }) })
(@(Get-ChildItem -LiteralPath $Messages -Filter *.json | ForEach-Object { (Read-Whole $_.FullName).file } | Sort-Object)) -join ' '
'unseen ' + ($script:log.Count - (Read-Whole (Join-Path $Private 'cursor.json')).record)`)).out.split(/\r?\n/);
  assert(shownLate[0] === 'C:\\u\\one\\a.txt C:\\u\\two\\a.txt', 'a second touch that Windows shows late raises the alarm in the same run', shownLate.join(' '));
  assert(shownLate[1] === 'unseen 0', 'a look follows every wait, also when records keep coming', shownLate.join(' '));
  for (const f of fs.readdirSync(path.join(root, 'messages'))) fs.unlinkSync(path.join(root, 'messages', f));

  const net = (body: string): string => { const r = ps(lib(`
$script:net = @(@{ InterfaceGuid = '{1}'; Name = 'Ethernet'; InterfaceDescription = 'e'; Status = 'Up'; InterfaceAdminStatus = 1 }, @{ InterfaceGuid = '{2}'; Name = 'Wi-Fi'; InterfaceDescription = 'w'; Status = 'Disconnected'; InterfaceAdminStatus = 1 }, @{ InterfaceGuid = '{3}'; Name = 'Old'; InterfaceDescription = 'o'; Status = 'Disabled'; InterfaceAdminStatus = 2 }) | ForEach-Object { [pscustomobject]$_ }
function Get-NetAdapter([switch]$IncludeHidden) { $script:net }
function Disable-NetAdapter { param([Parameter(ValueFromPipeline = $true)]$a, [switch]$Confirm) process { $a.InterfaceAdminStatus = 2 } }
function Enable-NetAdapter { param([Parameter(ValueFromPipeline = $true)]$a, [switch]$Confirm) process { if ($script:broken -contains $a.Name) { throw 'no' }; $a.InterfaceAdminStatus = 1 } }
function Assert-Admin { }; function Start-GuardTask($n) { }
$StopFile = '${path.join(root, 'stopped.json')}'; Remove-Twice $StopFile; [void][IO.Directory]::CreateDirectory($Messages)
function State { ($script:net | ForEach-Object { $_.InterfaceAdminStatus }) -join '' }
${body}`)); return r.out + (r.code === 0 ? '' : ` ERROR ${r.err}`); };
  assert(net('Invoke-Stop; State') === '222', 'the stop switches off every connection, also one that is not in use', net('Invoke-Stop; State'));
  assert(net('Invoke-Stop; [void](Restore-Network); State; [IO.File]::Exists($StopFile)').replace(/\s+/g, ' ') === '112 False', 'the undo switches on only what the stop switched off');
  assert(net('Invoke-Stop; Invoke-Stop; [void](Restore-Network); State') === '112', 'pressing the stop twice does not lose the list for the undo');
  assert(net("Invoke-Stop; $script:broken = @('Wi-Fi'); $r = Restore-Network; '' + $r.ok + ' ' + ($r.text -like '*not be switched on: Wi-Fi.*') + ' ' + (State); $script:broken = @(); [void](Restore-Network); State").replace(/\s+/g, ' ') === 'False True 122 112', 'a connection that could not be switched on can be tried again');
  assert(net("Invoke-Stop; $script:net = @($script:net[0], $script:net[2]); $r = Restore-Network; '' + $r.ok + ' ' + ($r.text -like '*Not in this computer now: Wi-Fi.*') + ' ' + (State)") === 'True True 12', 'an adapter that was unplugged does not block the undo');
  assert(net('(Restore-Network).text').startsWith('The emergency stop was not on'), 'an undo without a stop changes nothing');
  const damage = (which: string): string => `Invoke-Stop; foreach ($p in ${which}) { [IO.File]::WriteAllBytes($p, (New-Object byte[] 40)) }; $r = Restore-Network; '' + $r.ok + ' ' + (State)`;
  assert(net(damage('@($StopFile)')) === 'True 112', 'a list that the power cut damaged is read from its copy', net(damage('@($StopFile)')));
  assert(net(damage("@($StopFile, ($StopFile + '.copy'))")) === 'False 222', 'two damaged lists are never taken for "the stop was not on"');
  // A stop goes ahead after some seconds without the lock. These tests do not wait for that; the last but one does.
  const free = 'function Use-Lock($name, $seconds, $anyway, $code) { & $code }';
  const during = (first: string): string => `${free}
Invoke-Stop
function Enable-NetAdapter { param([Parameter(ValueFromPipeline = $true)]$a, [switch]$Confirm) process { $a.InterfaceAdminStatus = 1; if ($a.Name -eq '${first}') { Start-Sleep -Milliseconds 20; Invoke-Stop } } }
$r = Restore-Network; '' + $r.ok + ' ' + (State)
function Enable-NetAdapter { param([Parameter(ValueFromPipeline = $true)]$a, [switch]$Confirm) process { $a.InterfaceAdminStatus = 1 } }
$r = Restore-Network; '' + $r.ok + ' ' + (State)`;
  for (const first of ['Ethernet', 'Wi-Fi']) assert(net(during(first)).replace(/\s+/g, ' ') === 'False 222 True 112', `a stop during the undo (at ${first}) wins, and the next undo works`, net(during(first)));
  const last = (gone: string): string => `${free}
Invoke-Stop
function Get-NetAdapter([switch]$IncludeHidden) { if ($IncludeHidden -and $script:net[0].InterfaceAdminStatus -eq 1 -and -not $script:done) { $script:done = $true; if (${gone}) { Start-Sleep -Milliseconds 20; Invoke-Stop; return @() } }; $script:net }
function Enable-NetAdapter { param([Parameter(ValueFromPipeline = $true)]$a, [switch]$Confirm) process { if ($a.Name -eq 'Wi-Fi' -and -not (${gone}) -and -not $script:once) { $script:once = $true; Start-Sleep -Milliseconds 20; Invoke-Stop; throw 'no' }; $a.InterfaceAdminStatus = 1 } }
$r = Restore-Network; '' + $r.ok + ' ' + (State); $script:done = $true; [void](Restore-Network); State`;
  assert(net(last('$false')).replace(/\s+/g, ' ') === 'False 222 112', 'a stop while the last connection fails to come on keeps its list', net(last('$false')));
  assert(net(last('$true')).replace(/\s+/g, ' ') === 'False 222 112', 'so does a stop while the last adapter is gone', net(last('$true')));
  const late = `${free}
Invoke-Stop
function Enable-NetAdapter { param([Parameter(ValueFromPipeline = $true)]$a, [switch]$Confirm) process { Start-Sleep -Milliseconds 20; Invoke-Stop; $a.InterfaceAdminStatus = 1 } }
[void](Restore-Network); State`;
  assert(net(late) === '222', 'a connection that comes on just after the new stop goes off again', net(late));
  assert(net("$l = [IO.File]::Open((Join-Path $Private 'lock-network'), 'OpenOrCreate', 'ReadWrite', 'None'); Invoke-Stop; State; $l.Dispose()") === '222', 'a step that hangs cannot hold up the stop');
  assert(net("$StopFile = '/nowhere/at/all/x'; Invoke-Stop; State").includes('222'), 'the stop works even when its list cannot be saved');
}

async function testLive(): Promise<void> {
  if (process.env['NETWORK_AI_GUARD_LIVE'] !== '1') { process.stdout.write('\nThe real setup was left out: it changes the computer. See the top of this file.\n'); return; }
  if (!WINDOWS) throw new Error('NETWORK_AI_GUARD_LIVE needs Windows');
  section('For real, on this computer');
  const folder = path.join(process.env['ProgramFiles']!, 'Network-AI Guard');
  const read = (body: string): string => { const r = ps(body); if (r.code !== 0 || r.err) process.stdout.write(`    ${r.err}\n`); return r.out; };
  const audit = (): string => read("$f = [IO.Path]::Combine([IO.Path]::GetTempPath(), [Guid]::NewGuid().ToString('N') + '.csv'); auditpol /backup /file:$f | Out-Null; @(Get-Content $f | Where-Object { $_ -match '0CCE921D' })[0]; [IO.File]::Delete($f)");
  const adapters = (): string => read("(Get-NetAdapter | Sort-Object Name | ForEach-Object { $_.Name + '=' + $_.InterfaceAdminStatus }) -join ' '");
  const messages = (kind: string): Array<Record<string, unknown>> => fs.readdirSync(path.join(folder, 'messages')).filter((f) => f.endsWith('.json')).map((f) => JSON.parse(fs.readFileSync(path.join(folder, 'messages', f), 'utf8')) as Record<string, unknown>).filter((m) => m['kind'] === kind);
  const wait = async (test: () => boolean, seconds: number): Promise<boolean> => { for (let i = 0; i < seconds * 2; i++) { try { if (test()) return true; } catch { /* not there yet */ } await new Promise((r) => setTimeout(r, 500)); } return false; };
  const watched = path.join(root, 'AGENTS.md');
  fs.writeFileSync(watched, 'one');
  if (fs.existsSync(folder)) throw new Error('The alarm is already set up here');
  const auditBefore = audit();
  let netBefore = adapters();
  process.stdout.write(`    before: ${auditBefore} | ${netBefore}\n`);
  try {
    const said = await setUpAlarm({ watch: [watched] }, '0.0.0-test');
    const traps = said.split(/\r?\n/).filter((l) => /^ {2}[A-Z]:\\/.test(l)).map((l) => l.trim());
    assert(traps.length === 3 && traps.every(there), 'setup makes three trap files', said);
    assert(alarmStatus().on && alarmStatus().problems === 0, 'the status is on, without problems', JSON.stringify(alarmStatus()));
    assert(!JSON.stringify(alarmStatus()).includes(path.basename(traps[0]!)), 'the status does not give the names away');
    assert(/,[13]\s*$/.test(audit()), 'file auditing is on', audit());
    const rights = read(`(Get-Acl -LiteralPath '${path.join(folder, 'private')}').Sddl; (Get-Acl -LiteralPath '${path.join(folder, 'guard.ps1')}').Sddl`).split(/\r?\n/);
    assert(!/;;;(?:BU|WD|AU|IU)\)/.test(rights[0] ?? '') && /;0x1200a9;;;BU\)/.test(rights[1] ?? ''), 'other programs can read the script and nothing in the private folder', rights.join(' | '));
    let twice = '';
    try { await setUpAlarm({}, '0.0.0-test'); } catch (e) { twice = (e as Error).message; }
    assert(/already set up/.test(twice) && there(traps[0]!), 'a second setup is refused and breaks nothing', twice);

    read(`(Get-Item -LiteralPath '${traps[0]}' -Force).Length`);
    fs.readdirSync(path.dirname(traps[0]!));
    await new Promise((r) => setTimeout(r, 8_000));
    assert(messages('trap').length === 0, 'looking at the folder raises no alarm', JSON.stringify(messages('trap')));
    const t0 = Date.now();
    fs.readFileSync(traps[0]!);
    assert(await wait(() => messages('trap').length > 0, 60), 'reading a trap file raises the alarm');
    process.stdout.write(`    after ${Date.now() - t0} ms\n`);
    const m = messages('trap')[0] ?? {};
    assert(String(m['program']).toLowerCase() === process.execPath.toLowerCase() && m['pid'] === process.pid && m['file'] === traps[0], 'with the right program and file', JSON.stringify(m));
    assert(Array.isArray(m['chain']) && m['chain'].length > 1, 'and what started it');

    // Ways around the name of the file.
    fs.linkSync(traps[1]!, path.join(root, 'other-name.txt'));
    assert(await wait(() => messages('trap').some((x) => x['file'] === traps[1]), 60), 'a second name for a trap file raises the alarm', read("@(Get-WinEvent -LogName Security -MaxEvents 300 | Where-Object { $_.Id -in 4663, 4664 } | Select-Object -First 5 | ForEach-Object { $_.ToXml() }) -join ' '"));
    fs.readFileSync(path.join(root, 'other-name.txt'));
    assert(await wait(() => messages('trap').some((x) => x['file'] === traps[1] && x['pid'] === process.pid), 60), 'reading it under that name raises the alarm with the program', JSON.stringify(messages('trap')));
    const folder2 = path.dirname(traps[2]!);
    fs.renameSync(folder2, `${folder2}-x`); fs.renameSync(`${folder2}-x`, folder2);
    assert(await wait(() => messages('trap').some((x) => x['file'] === traps[2]), 60), 'so does renaming its folder');

    // A touch at any moment after another one, also just when the watch ends. Each by its own program, so that each is its own alarm.
    const touch = (file: string): string => { const r = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid)); require("fs").readFileSync(process.argv[1])', file], { encoding: 'utf8' }); return r.stdout; };
    const alarm = (pid: string, since: number): (() => boolean) => () => messages('trap').some((x) => String(x['pid']) === pid && Date.parse(String(x['touchedAt'])) >= since); // Windows uses numbers again
    const times: number[] = [];
    for (let i = 0; i < 60 && times.filter((t) => t < 0).length < 3; i++) {
      await new Promise((r) => setTimeout(r, (i % 6) * 100));
      const start = Date.now();
      times.push(await wait(alarm(touch(traps[i % 2 ? 2 : 0]!), start), 45) ? Date.now() - start : -1);
    }
    process.stdout.write(`    alarm after ms: ${times.join(' ')}\n`);
    assert(!times.includes(-1), 'a touch soon after another one raises its own alarm');
    // Temporary measurement.
    const lastRun = (): string => read("$s = New-Object -ComObject 'Schedule.Service'; $s.Connect(); $s.GetFolder('\\Network-AI Guard').GetTask('Watch').LastRunTime.ToString('s')");
    await new Promise((r) => setTimeout(r, 25_000));
    const runs = new Set<string>();
    const idleFrom = new Date().toISOString();
    for (let i = 0; i < 45; i++) { runs.add(lastRun()); await new Promise((r) => setTimeout(r, 1_000)); }
    process.stdout.write(`    idle from ${idleFrom}: watch started ${runs.size - 1} times: ${[...runs].join(' ')}\n`);
    process.stdout.write(`    idle events: ${read(`@(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4663, 4664; StartTime = [DateTime]::Parse('${idleFrom}') } -ErrorAction SilentlyContinue | ForEach-Object { $x = [xml]$_.ToXml(); ($x.Event.EventData.Data | Where-Object { $_.Name -in 'ObjectName', 'ProcessName' } | ForEach-Object { $_.'#text' }) -join ' < ' }) -join ' ; '`)}\n`);
    const alone: number[] = [];
    for (let i = 0; i < 20; i++) {
      await wait(alarm(touch(traps[0]!), Date.now() - 1_000), 45);
      await new Promise((r) => setTimeout(r, (i % 6) * 100));
      const start = Date.now();
      alone.push(await wait(alarm(touch(traps[2]!), start), 45) ? Date.now() - start : -1);
      await new Promise((r) => setTimeout(r, 15_000));
    }
    process.stdout.write(`    pairs after quiet, ms: ${alone.join(' ')}\n`);

    fs.writeFileSync(watched, 'two');
    read("$s = New-Object -ComObject 'Schedule.Service'; $s.Connect(); [void]$s.GetFolder('\\Network-AI Guard').GetTask('Check').Run($null)");
    assert(await wait(() => messages('instructions').some((x) => JSON.stringify(x).includes('AGENTS.md')), 60), 'a changed instruction file gives a message');

    // The whole way of the command and the shortcut, with its window.
    netBefore = adapters(); // again: a new computer can still get an adapter after its start
    await emergencyStop();
    const off = await wait(() => messages('stopped').length > 0, 90);
    const during = adapters();
    const window = (): string => read("@(Get-Process powershell | Where-Object { $_.MainWindowTitle -eq 'Network-AI emergency stop' }).Count");
    assert(await wait(() => window() === '1', 60), 'the stop window shows', window());
    const back = await undoEmergencyStop();
    process.stdout.write(`    during: ${during}\n    undo: ${back}\n`);
    assert(off && !/=1\b/.test(during) && during.length > 0, 'the emergency stop switches every connection off', during);
    assert(adapters() === netBefore, 'the undo switches the same connections on again', adapters());

    for (const w of ['New-MessageWindow', "New-StopWindow @([pscustomobject]@{ pid = 1; name = 'tool.exe'; path = 'C:\\Tools\\tool.exe'; started = ''; why = 'touched a trap file'; kept = $false; chosen = $true }, [pscustomobject]@{ pid = 2; name = 'Voice.exe'; path = 'C:\\Voice\\Voice.exe'; started = ''; why = 'Claude'; kept = $true; chosen = $false }) (Get-StopResult ([pscustomobject]@{ off = @('Ethernet', 'Wi-Fi'); left = @(); note = '' }))"]) {
      const shot = path.join(process.env['NETWORK_AI_GUARD_SHOTS'] ?? root, `${w.slice(4, 14)}.png`);
      const code = `. '${path.join(root, 'functions.ps1')}'\nInitialize-Forms\n$f = ${w}\nif ($script:Fill) { & $script:Fill }\n$f.ShowInTaskbar = $false; $f.Show(); [Windows.Forms.Application]::DoEvents()\n$b = New-Object Drawing.Bitmap $f.Width, $f.Height; $f.DrawToBitmap($b, (New-Object Drawing.Rectangle 0, 0, $f.Width, $f.Height)); $b.Save('${shot}'); $f.Dispose(); 'ok'`;
      fs.writeFileSync(path.join(root, 'functions.ps1'), functions());
      assert(read(code).endsWith('ok') && fs.existsSync(shot), `the window can be shown: ${w.slice(0, 18)}`);
    }
    read("Get-Process powershell | Where-Object { $_.MainWindowTitle -eq 'Network-AI emergency stop' } | Stop-Process -Force");
    fs.appendFileSync(traps[2]!, 'x');
    // The removal while the stop is on.
    read("$s = New-Object -ComObject 'Schedule.Service'; $s.Connect(); [void]$s.GetFolder('\\Network-AI Guard').GetTask('Stop').Run($null)");
    assert(await wait(() => messages('stopped').length > 1, 90) && !/=1\b/.test(adapters()), 'the stop works a second time', adapters());
  } finally {
    const said = await removeAlarm();
    process.stdout.write(`    ${said}\n`);
    assert(/left alone/.test(said) && /Switched on again/.test(said), 'the removal names a trap file that was changed and the connections it switched on', said);
  }
  assert(!fs.existsSync(folder), 'the removal deletes its folder');
  assert(/0CCE921D/i.test(auditBefore) && audit() === auditBefore, 'file auditing is as before', audit());
  assert(adapters() === netBefore, 'the connections are as before', adapters());
  assert(read("$s = New-Object -ComObject 'Schedule.Service'; $s.Connect(); try { [void]$s.GetFolder('\\Network-AI Guard'); 'there' } catch { 'gone' }") === 'gone', 'the tasks are gone');
  assert(!fs.existsSync(path.join(process.env['PUBLIC']!, 'Desktop', 'Emergency stop.lnk')), 'the shortcuts are gone');
}

/** The same setup for a user without administrator rights, seen from a program of that user. */
async function testPlainUser(): Promise<void> {
  if (process.env['NETWORK_AI_GUARD_LIVE'] !== '1') return;
  section('A program without administrator rights');
  const shared = path.join(process.env['PUBLIC']!, 'nai-try');
  const answer = path.join(shared, 'answer.txt');
  const file = path.join(shared, 'try.ps1');
  const secret = `Aa1!${randomBytes(12).toString('hex')}`;
  const run = (text: string): string => {
    fs.writeFileSync(file, text);
    fs.rmSync(answer, { force: true });
    const r = ps(`$c = New-Object Management.Automation.PSCredential 'nai-plain', (ConvertTo-SecureString '${secret}' -AsPlainText -Force)
Start-Process -FilePath '${shell}' -Credential $c -LoadUserProfile -WorkingDirectory 'C:\\Windows' -Wait -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File ${file}'`);
    if (r.err) process.stdout.write(`    ${r.err}\n`);
    return fs.existsSync(answer) ? fs.readFileSync(answer, 'utf8').trim() : 'no answer';
  };
  try {
    const made = ps(`New-LocalUser -Name 'nai-plain' -Password (ConvertTo-SecureString '${secret}' -AsPlainText -Force) | Out-Null
try { Add-LocalGroupMember -SID 'S-1-5-32-545' -Member 'nai-plain' } catch { }
[void][IO.Directory]::CreateDirectory('${shared}'); & icacls '${shared}' /grant '*S-1-1-0:(OI)(CI)F' | Out-Null
(Get-LocalUser 'nai-plain').SID.Value`);
    if (made.code !== 0 || made.err) process.stdout.write(`    ${made.err}\n`);
    const sid = made.out.split(/\r?\n/).pop() ?? '';
    const home = run(`[IO.File]::WriteAllText('${answer}', $env:USERPROFILE)`);
    const script = path.join(root, 'plain.ps1');
    fs.writeFileSync(script, guardScript());
    const settings = Buffer.from(JSON.stringify({ ...alarmSettings({}, home, '0.0.0-test'), sid })).toString('base64');
    const said = ps(bootstrap(script, createHash('sha256').update(guardScript()).digest('hex').toUpperCase(), `-Verb Install -Settings '${settings}'`, false));
    const trap = said.out.split(/\r?\n/).find((l) => /^ {2}[A-Z]:\\/.test(l))?.trim() ?? '';
    assert(said.code === 0 && trap.toLowerCase().startsWith(home.toLowerCase()), 'the alarm can be set up for a user without administrator rights', JSON.stringify(said));
    const got = run(`function Try-It($name, $code) { try { $null = & $code; $name + '=yes' } catch { $name + '=no' } }
$g = '${path.join(process.env['ProgramFiles']!, 'Network-AI Guard')}'
$t = '\\Network-AI Guard'
$s = New-Object -ComObject 'Schedule.Service'; $s.Connect()
$r = @(
  (Try-It 'read' { [IO.File]::ReadAllText($g + '\\guard.ps1') }), (Try-It 'trap' { [IO.File]::ReadAllText('${trap}') }), (Try-It 'message' { $s.GetFolder($t).GetTask('Message').Run($null) }),
  (Try-It 'write' { [IO.File]::AppendAllText($g + '\\guard.ps1', 'x') }), (Try-It 'add' { [IO.File]::WriteAllText($g + '\\messages\\x.json', 'x') }), (Try-It 'private' { [IO.Directory]::GetFiles($g + '\\private') }), (Try-It 'core' { [IO.File]::ReadAllText($g + '\\private\\guard.ps1') }),
  (Try-It 'undo' { $s.GetFolder($t).GetTask('Undo').Run($null) }), (Try-It 'delete' { $s.GetFolder($t).DeleteTask('Watch', 0) }), (Try-It 'disable' { $s.GetFolder($t).GetTask('Stop').Enabled = $false }), (Try-It 'remessage' { $s.GetFolder($t).GetTask('Message').Enabled = $false }))
[IO.File]::WriteAllText('${answer}', $r -join ' ')`);
    assert(got === 'read=yes trap=yes message=yes write=no add=no private=no core=no undo=no delete=no disable=no remessage=no', 'it can start the message and read a trap file, but change nothing and undo nothing', got);
    const folder = path.join(process.env['ProgramFiles']!, 'Network-AI Guard', 'messages');
    let alarm = false;
    for (let i = 0; i < 120 && !alarm; i++) { alarm = fs.readdirSync(folder).some((f) => f.endsWith('.json') && fs.readFileSync(path.join(folder, f), 'utf8').includes('nai-plain')); if (!alarm) await new Promise((r) => setTimeout(r, 500)); }
    assert(alarm, 'reading the trap file raised the alarm, with the name of the user');
  } finally {
    process.stdout.write(`    ${await removeAlarm()}\n`);
    ps(`Remove-LocalUser -Name 'nai-plain'; [IO.Directory]::Delete('${shared}', $true)`);
  }
}

async function main(): Promise<void> {
  try {
    testSettings();
    testStatus();
    await testElsewhere();
    testScriptText();
    testWithShell();
    await testLive();
    await testPlainUser();
  } catch (err) {
    assert(false, 'the suite runs to its end', err instanceof Error ? err.stack : String(err));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
  process.stdout.write(`\n${passed} passed, ${failed} failed\n`);
  if (failed > 0) { process.stdout.write(`Failed:\n${failures.map((f) => `  - ${f}`).join('\n')}\n`); process.exit(1); }
}

void main();
