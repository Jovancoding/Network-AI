/**
 * Host guard (Windows): an alarm with trap files, a message when the
 * instruction files of AI tools change, and an emergency stop that cuts the
 * internet. Opt-in: nothing happens until {@link setUpAlarm} is called and a
 * person agrees to the administrator question of Windows.
 *
 * @module HostGuard
 */

import { spawn } from 'child_process';
import { createHash, randomBytes } from 'crypto';
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'fs';
import { homedir, tmpdir } from 'os';
import { join, win32 } from 'path';
import { requireProgram } from '../program-path';
import { readTextFile, writeFileNoLinks } from '../safe-fs';
import { guardScript } from './windows-script';

export { guardScript } from './windows-script';

/** Options of {@link setUpAlarm}. */
export interface AlarmOptions {
  /** Programs that may open the trap files, such as a backup program. Full paths. */
  ignore?: readonly string[];
  /** Programs that the emergency stop never closes: a full path, or a file name such as `Tool.exe`. */
  keep?: readonly string[];
  /** More instruction files to watch. Full paths. */
  watch?: readonly string[];
}

/** What {@link alarmStatus} can say without administrator rights. */
export interface AlarmStatus {
  /** Whether the alarm is set up */
  on: boolean;
  /** Version of Network-AI that set it up */
  version?: string;
  installed?: string;
  /** When Windows last ran the check. It runs every five minutes. */
  checked?: string;
  /** Number of trap files. Their names are not shown here, because every program can read this. */
  traps?: number;
  /** Instruction files that are watched */
  instructions?: string[];
  /** Number of problems that the last check found. `network-ai alarm list` shows them. */
  problems?: number;
  /** Whether the emergency stop was on at the last check */
  stopped?: boolean;
  /** Whether the last check is older than it should be */
  late?: boolean;
}

/** Files in the home folder that tell AI tools what to do, or which programs to start. */
export const INSTRUCTION_FILES: readonly string[] = [
  '.claude/CLAUDE.md', '.claude/settings.json', '.codex/AGENTS.md', '.codex/config.toml', '.gemini/GEMINI.md', '.gemini/settings.json',
  '.cursor/mcp.json', '.copilot/copilot-instructions.md', '.copilot/mcp-config.json', '.codeium/windsurf/mcp_config.json', '.codeium/windsurf/memories/global_rules.md',
];

const CHECK_EVERY_MS = 5 * 60_000;
const MAX_LIST = 50;

function requireWindows(): void {
  if (process.platform !== 'win32') throw new Error(`The alarm and the emergency stop work on Windows only, not on ${process.platform}.`);
}

function systemRoot(): string {
  const root = process.env['SystemRoot'] ?? 'C:\\Windows';
  if (!/^[a-z]:\\[^"']*$/i.test(root)) throw new Error('SystemRoot is not a full path');
  return root;
}

/** The folder that setup makes. Only an administrator can change it. */
function guardFolder(): string {
  const files = process.env['ProgramW6432'] ?? process.env['ProgramFiles'] ?? 'C:\\Program Files';
  if (!/^[a-z]:\\[^"']*$/i.test(files)) throw new Error('ProgramFiles is not a full path');
  return win32.join(files, 'Network-AI Guard');
}

/** A path on a drive of this computer, without characters that a Windows path cannot have. */
function checkPath(value: unknown, what: string): string {
  if (typeof value !== 'string' || value.length > 1_000 || !/^[a-z]:[\\/][^"<>|*?:\x00-\x1f]*$/i.test(value)) throw new TypeError(`${what} must be a full path such as C:\\Tools\\tool.exe`);
  return win32.normalize(value);
}

function checkList(value: unknown, what: string, check: (v: unknown) => string): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > MAX_LIST) throw new TypeError(`${what} must be a list of at most ${MAX_LIST}`);
  return [...new Set(value.map(check))];
}

/** The checked settings that setup hands to the script. Exported for tests. */
export function alarmSettings(options: AlarmOptions, home: string, version: string): { version: string; ignore: string[]; keep: string[]; instructions: string[] } {
  const keep = checkList(options.keep, 'keep', (v) => (typeof v === 'string' && /^[^\\/"<>|*?:\x00-\x1f]{1,200}\.exe$/i.test(v) ? v : checkPath(v, 'keep')));
  const ignore = checkList(options.ignore, 'ignore', (v) => checkPath(v, 'ignore'));
  const watch = checkList(options.watch, 'watch', (v) => checkPath(v, 'watch'));
  return { version, ignore, keep, instructions: [...new Set([...INSTRUCTION_FILES.map((f) => win32.join(home, f)), ...watch])] };
}

const quoted = (s: string): string => `'${s.replace(/'/g, "''")}'`;

/**
 * The command that runs the script with administrator rights. The file is in
 * a folder that other programs of the user can change, so its text is read
 * once, compared with the hash in this command, and run from memory.
 * Exported for tests.
 */
export function bootstrap(file: string, hash: string, call: string, pause: boolean): string {
  return [
    "$ErrorActionPreference = 'Stop'",
    ...(pause ? [] : ['[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false']),
    'try {',
    `  $b = [IO.File]::ReadAllBytes(${quoted(file)})`,
    "  $h = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-', '')",
    `  if ($h -ne ${quoted(hash)}) { throw 'The setup file was changed by another program. Nothing was done.' }`,
    '  $ScriptText = [Text.Encoding]::UTF8.GetString($b)',
    `  & ([ScriptBlock]::Create($ScriptText)) ${call}`,
    '  $code = 0',
    '} catch { $code = 1; [Console]::Error.WriteLine($_.Exception.Message) }',
    ...(pause ? ["Read-Host 'Press Enter to close this window' | Out-Null"] : []),
    'exit $code',
  ].join('\n');
}

const encoded = (script: string): string => Buffer.from(script, 'utf16le').toString('base64');

/** Run Windows PowerShell from its own folder and return what it printed. */
function powershell(script: string, show = false): Promise<{ code: number; out: string; err: string }> {
  const home = win32.join(systemRoot(), 'System32', 'WindowsPowerShell', 'v1.0');
  const program = requireProgram('powershell', { env: { PATH: home } });
  return new Promise((done, fail) => {
    const child = spawn(program, ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-OutputFormat', 'Text', '-EncodedCommand', encoded(script)], { cwd: home, windowsHide: !show, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.setEncoding('utf8').on('data', (c: string) => { if (out.length < 1_000_000) out += c; });
    child.stderr.setEncoding('utf8').on('data', (c: string) => { if (err.length < 1_000_000) err += c; });
    child.on('error', fail);
    child.on('close', (code) => done({ code: code ?? 1, out: out.trim(), err: err.trim() }));
  });
}

async function identity(): Promise<{ sid: string; elevated: boolean }> {
  const r = await powershell("$i = [Security.Principal.WindowsIdentity]::GetCurrent(); $i.User.Value + ' ' + ([Security.Principal.WindowsPrincipal]$i).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)");
  const m = /^(S-1-[0-9-]+) (True|False)$/.exec(r.out);
  if (r.code !== 0 || !m) throw new Error('Windows PowerShell gave no usable answer');
  return { sid: m[1]!, elevated: m[2] === 'True' };
}

const powershellExe = (): string => win32.join(systemRoot(), 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');

/** Starts a program with administrator rights and waits. Windows asks the person first. */
async function asAdmin(exe: string, args: string): Promise<void> {
  const r = await powershell([
    "$ErrorActionPreference = 'Stop'",
    `try { $p = Start-Process -FilePath ${quoted(exe)} -Verb RunAs -PassThru -Wait -ArgumentList ${quoted(args)} } catch { exit 5 }`,
    'if ($p.ExitCode -ne 0) { exit 6 }',
  ].join('\n'));
  if (r.code === 5) throw new Error('Windows did not give administrator rights, so nothing was changed.');
  if (r.code !== 0) throw new Error('The step failed. The administrator window showed why.');
}

/** Setup: the only step that runs this package's own text with administrator rights. */
async function install(settings: object, isAdmin: boolean): Promise<string> {
  const script = guardScript();
  const folder = mkdtempSync(join(tmpdir(), `network-ai-${randomBytes(4).toString('hex')}-`));
  try {
    const file = join(folder, 'guard.ps1');
    writeFileNoLinks(file, script, 0o600);
    const call = `-Verb Install -Settings ${quoted(Buffer.from(JSON.stringify(settings), 'utf8').toString('base64'))}`;
    const inner = bootstrap(file, createHash('sha256').update(script, 'utf8').digest('hex').toUpperCase(), call, !isAdmin);
    if (encoded(inner).length > 8_000) throw new Error('These are too many or too long paths for one setup.');
    if (!isAdmin) { await asAdmin(powershellExe(), `-NoLogo -NoProfile -ExecutionPolicy Bypass -EncodedCommand ${encoded(inner)}`); return ''; }
    const r = await powershell(inner);
    if (r.code !== 0) throw new Error(r.err || 'The step failed.');
    return r.out;
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

/** Every other step runs the copy that setup put where only an administrator can change it. */
async function installed(verb: 'Uninstall' | 'List'): Promise<string> {
  const script = requireSetUp();
  if (!(await identity()).elevated) { await asAdmin(powershellExe(), `-NoLogo -NoProfile -ExecutionPolicy Bypass -File "${script}" -Verb ${verb} -Pause`); return ''; }
  const r = await powershell(`[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false\n& ${quoted(powershellExe())} -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ${quoted(script)} -Verb ${verb}\nexit $LASTEXITCODE`);
  if (r.code !== 0) throw new Error(r.err || 'The step failed.');
  return r.out;
}

/**
 * Set the alarm and the emergency stop up. Makes three trap files, switches
 * file auditing of Windows on, and adds five scheduled tasks and two desktop
 * shortcuts. {@link removeAlarm} takes all of it back.
 *
 * @returns What was done, with the names of the trap files when this process has administrator rights. Otherwise the administrator window shows them.
 */
export async function setUpAlarm(options: AlarmOptions, version: string): Promise<string> {
  const settings = alarmSettings(options, homedir(), version);
  requireWindows();
  const who = await identity();
  return install({ ...settings, sid: who.sid }, who.elevated);
}

/** Undo {@link setUpAlarm}. An emergency stop that is still on is undone first. */
export async function removeAlarm(): Promise<string> {
  requireWindows();
  if (!existsSync(guardFolder())) return 'The alarm is not set up. Nothing was changed.';
  return installed('Uninstall');
}

/** Show the trap files and the problems of the last check. Needs administrator rights, so that a rogue program cannot ask. */
export async function listAlarm(): Promise<string> {
  requireWindows();
  return installed('List');
}

/** Turn `status.json` into a status. Exported for tests. */
export function parseAlarmStatus(text: string, now: number): AlarmStatus {
  const raw = JSON.parse(text.replace(/^\uFEFF/, '')) as Record<string, unknown>;
  const checked = typeof raw['checked'] === 'string' ? raw['checked'] : undefined;
  const at = checked === undefined ? NaN : Date.parse(checked);
  return {
    on: true,
    version: String(raw['version']),
    installed: String(raw['installed']),
    ...(checked === undefined ? {} : { checked }),
    traps: Number(raw['traps']),
    instructions: Array.isArray(raw['instructions']) ? raw['instructions'].map(String) : [],
    problems: Number(raw['problems']),
    stopped: raw['stopped'] === true,
    late: !(now - at < 3 * CHECK_EVERY_MS),
  };
}

/** Whether the alarm is set up and when it last looked. Needs no administrator rights. */
export function alarmStatus(): AlarmStatus {
  requireWindows();
  const folder = guardFolder();
  if (!existsSync(folder)) return { on: false };
  return parseAlarmStatus(readTextFile(win32.join(folder, 'status.json')), Date.now());
}

function requireSetUp(): string {
  requireWindows();
  const script = win32.join(guardFolder(), 'guard.ps1');
  if (!existsSync(script)) throw new Error(existsSync(guardFolder()) ? `The setup was cut off at its start. Delete the folder ${guardFolder()} and run "network-ai alarm on" again.` : 'This is not set up yet. Run "network-ai alarm on" first.');
  return script;
}

/** Cut the internet now and show the programs that can be closed, as the desktop shortcut does. */
export async function emergencyStop(): Promise<void> {
  const script = requireSetUp();
  // Its own process, so that closing this terminal does not close the window.
  const r = await powershell(`Start-Process -FilePath ${quoted(powershellExe())} -ArgumentList ${quoted(`-NoLogo -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "${script}" -Verb StopUi`)}`);
  if (r.code !== 0) throw new Error(r.err || 'The emergency stop could not be started.');
}

/** Switch the connections on again that {@link emergencyStop} switched off, and say what was done. */
export async function undoEmergencyStop(): Promise<string> {
  requireSetUp();
  const start = Date.now();
  // Not PowerShell: see Start-Resume in the script.
  const tasks = win32.join(systemRoot(), 'System32', 'schtasks.exe');
  const args = '/run /tn "\\Network-AI Guard\\Undo"';
  if ((await identity()).elevated) {
    const r = await powershell(`Start-Process -FilePath ${quoted(tasks)} -Wait -WindowStyle Hidden -ArgumentList ${quoted(args)}`);
    if (r.code !== 0) throw new Error(r.err || 'The undo could not be started.');
  } else {
    await asAdmin(tasks, args);
  }
  const folder = win32.join(guardFolder(), 'messages');
  const asked = Date.now(); // the person has answered by now
  while (Date.now() - asked < 120_000) {
    for (const f of readdirSync(folder)) {
      if (!f.endsWith('.json')) continue;
      let m: Record<string, unknown>;
      try { m = JSON.parse(readTextFile(win32.join(folder, f))) as Record<string, unknown>; } catch { continue; }
      if (m['kind'] !== 'resumed' || !(Date.parse(String(m['at'])) >= start)) continue;
      if (m['ok'] !== true) throw new Error(String(m['text']));
      return String(m['text']);
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error('Windows did not answer in time. Open Windows Settings, Network and internet, Advanced network settings, and press Enable.');
}
