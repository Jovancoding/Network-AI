/**
 * AI detector: reads the state of the computer. It starts nothing but Windows
 * PowerShell (to list processes, connections, and startup programs), changes no
 * setting, and writes no file. (Windows PowerShell itself may refresh its own
 * start-up cache in your profile, as it does whenever it runs.)
 *
 * What could not be read is listed in `gaps` and `failed`, so that a missing
 * answer is never taken for "nothing there".
 *
 * @module AiDetectorCollect
 */

import { spawn } from 'child_process';
import { lookup } from 'dns';
import { closeSync, constants, fstatSync, openSync, readdirSync, readFileSync, readlinkSync, readSync, realpathSync } from 'fs';
import { endianness, homedir } from 'os';
import { delimiter, isAbsolute, join, win32 } from 'path';
import { requireProgram } from '../program-path';
import { isPublicAddress } from './report';
import { SCRIPT_HOSTS } from './signatures';

/** The parts of a check. Each can fail on its own. */
export type DetectorSection = 'processes' | 'connections' | 'startup' | 'installed';

/** A running program. `commandLine` is used for matching only and never reported. */
export interface SnapshotProcess {
  pid: number;
  name: string;
  path?: string;
  commandLine?: string;
  /** Other names it goes by: the one it set for itself, and the command it was started as (Linux) */
  aliases?: string[];
  /** The script that Node.js, Python, or a similar host runs, with links followed (Linux) */
  script?: string;
  /** `ProductName` in the program file (Windows) */
  product?: string;
  /** `OriginalFilename` in the program file (Windows) */
  originalName?: string;
}

/** An open connection to another computer. */
export interface SnapshotConnection {
  pid?: number;
  address: string;
  port: number;
}

/** Something that starts with the computer or at sign-in. `command` is used for matching only and never reported. */
export interface SnapshotStartup {
  /** Kind of place, such as `registry`, `task`, `service`, `startup-folder`, `systemd`, `cron` */
  source: string;
  /** The list or folder it was read from; see {@link SystemSnapshot.startupAreas} */
  area: string;
  /** Where it is, with its name. Together with `source` this identifies the entry. */
  location: string;
  command: string;
  /** Program file, when the system lists it apart from the arguments */
  program?: string;
  /** The commands in it, when `command` is a whole file or no command at all */
  commands?: string[];
}

/** Something installed. */
export interface SnapshotInstalled {
  source: 'program-list' | 'command' | 'editor-extension';
  name: string;
  location?: string;
}

/** What {@link collectSnapshot} read. */
export interface SystemSnapshot {
  platform: string;
  takenAt: number;
  /** With administrator (root) rights more is visible. */
  elevated: boolean;
  processes: SnapshotProcess[];
  connections: SnapshotConnection[];
  startup: SnapshotStartup[];
  /** Which lists and folders of startup entries were read in full, and which were not */
  startupAreas: { read: string[]; unread: string[] };
  installed: SnapshotInstalled[];
  /** Addresses that the given AI host names have now, as `address → host` */
  serviceAddresses: Record<string, string>;
  /** Host names that lead to this computer or its own network, so something blocks or redirects them */
  blockedHosts?: string[];
  /** Parts that could not be read, or not in full */
  failed: DetectorSection[];
  /** What could not be looked at, in plain words */
  gaps: string[];
}

/** Options of {@link collectSnapshot}. */
export interface CollectOptions {
  /** Host names to look up, so that connections can be recognised. Leave empty to ask no DNS server. */
  hosts?: readonly string[];
  /** Command names to look for in `PATH` and the usual program folders */
  commands?: readonly string[];
  /** Stop waiting for Windows PowerShell after this many ms (default 60 000) */
  timeoutMs?: number;
}

const MAX_OUTPUT = 64 * 1024 * 1024;
const MAX_FILE = 1024 * 1024;
const MAX_COMMAND_LINE = 64 * 1024;
const DNS_WAIT_MS = 5_000;

// No double quotes in here: the script is one command line argument.
// Every part reports its own error, and no command changes anything.
const WINDOWS_SCRIPT = `
$env:PSModulePath = $PSHOME + '\\Modules'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$r = @{ errors = @{} }
function Part($name, $code) { try { $r[$name] = @(& $code) } catch { $r[$name] = @(); $r.errors[$name] = [string]$_.Exception.Message } }
$r.self = $PID
$r.elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Part 'processes' { Get-CimInstance Win32_Process | ForEach-Object { @{ pid = $_.ProcessId; name = $_.Name; path = $_.ExecutablePath; cmd = $_.CommandLine } } }
Part 'versions' { $r.processes | ForEach-Object { $_.path } | Where-Object { $_ -match '^[A-Za-z]:' } | Sort-Object -Unique | ForEach-Object { try { $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($_); @{ path = $_; product = $v.ProductName; original = $v.OriginalFilename } } catch { } } }
Part 'connections' { Get-NetTCPConnection | Where-Object { $_.State -eq 'Established' } | ForEach-Object { @{ pid = $_.OwningProcess; address = $_.RemoteAddress; port = $_.RemotePort } } }
Part 'dns' { Get-DnsClientCache | ForEach-Object { @{ name = $_.Entry; data = $_.Data } } }
Part 'registry' {
  foreach ($root in 'HKLM:\\SOFTWARE', 'HKLM:\\SOFTWARE\\WOW6432Node', 'HKCU:\\SOFTWARE') {
    foreach ($key in 'Run', 'RunOnce', 'Policies\\Explorer\\Run') {
      $path = $root + '\\Microsoft\\Windows\\CurrentVersion\\' + $key
      if (Test-Path -LiteralPath $path) { $k = Get-Item -LiteralPath $path; foreach ($n in $k.GetValueNames()) { @{ location = $path + '\\' + $n; command = [string]$k.GetValue($n) } } }
    }
  }
  foreach ($root in 'HKLM:', 'HKCU:') {
    $path = $root + '\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon'
    if (Test-Path -LiteralPath $path) { $k = Get-Item -LiteralPath $path; foreach ($n in 'Shell', 'Userinit') { $c = $k.GetValue($n); if ($c) { @{ location = $path + '\\' + $n; command = [string]$c } } } }
  }
}
Part 'folders' { foreach ($f in 'Startup', 'CommonStartup') { $d = [Environment]::GetFolderPath($f); if ($d) { if (Test-Path -LiteralPath $d) { Get-ChildItem -LiteralPath $d -File -Force | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object { @{ location = $_.FullName; command = [string]$_.Length + ' ' + $_.LastWriteTimeUtc.Ticks } } } } } }
Part 'tasks' { Get-ScheduledTask | Where-Object { [string]$_.State -ne 'Disabled' } | ForEach-Object { $t = $_; $c = @($t.Actions | ForEach-Object { if ($_.Execute) { [string]$_.Execute + ' ' + $_.Arguments } else { 'COM ' + $_.ClassId } }); @{ location = $t.TaskPath + $t.TaskName; command = $c -join '; '; commands = $c; program = [string](@($t.Actions)[0].Execute) } } }
Part 'services' { Get-CimInstance Win32_Service | Where-Object { $_.StartMode -eq 'Auto' } | ForEach-Object { $n = $_.Name; if ($_.ServiceType -eq 'Unknown') { $n = $n -replace '_[0-9a-f]{3,}$', '' }; @{ location = $n; command = $_.PathName } } }
Part 'programs' {
  foreach ($root in 'HKLM:\\SOFTWARE', 'HKLM:\\SOFTWARE\\WOW6432Node', 'HKCU:\\SOFTWARE') {
    $path = $root + '\\Microsoft\\Windows\\CurrentVersion\\Uninstall'
    if (Test-Path -LiteralPath $path) { Get-ChildItem -LiteralPath $path | ForEach-Object { $n = $_.GetValue('DisplayName'); if ($n) { @{ name = [string]$n; location = [string]$_.GetValue('InstallLocation') } } } }
  }
}
Part 'apps' { Get-AppxPackage | ForEach-Object { @{ name = $_.Name; location = $_.InstallLocation } } }
ConvertTo-Json -InputObject $r -Depth 4 -Compress
`;

function message(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** Run Windows PowerShell with a minimal environment, from its own folder. */
function runPowerShell(script: string, timeoutMs: number): Promise<string> {
  const root = process.env['SystemRoot'] ?? 'C:\\Windows';
  if (!/^[a-z]:\\/i.test(root)) return Promise.reject(new Error('SystemRoot is not a full path'));
  const home = win32.join(root, 'System32', 'WindowsPowerShell', 'v1.0');
  const env: NodeJS.ProcessEnv = { PATH: win32.join(root, 'System32') };
  for (const k of ['SystemRoot', 'windir', 'SystemDrive', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'ProgramData', 'TEMP', 'TMP', 'USERNAME', 'USERDOMAIN']) {
    if (process.env[k] !== undefined) env[k] = process.env[k];
  }
  return new Promise((done, fail) => {
    const program = requireProgram('powershell', { env: { PATH: home } });
    const child = spawn(program, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script], {
      cwd: home, env, windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'],
    });
    const chunks: Buffer[] = [];
    let size = 0;
    let problem: Error | null = null;
    const stop = (why: string): void => { problem = new Error(why); child.kill(); };
    const timer = setTimeout(() => stop(`Windows PowerShell took longer than ${Math.round(timeoutMs / 1000)} seconds`), timeoutMs);
    child.stdout.on('data', (c: Buffer) => {
      size += c.length;
      if (size > MAX_OUTPUT) stop('Windows PowerShell returned too much');
      else chunks.push(c);
    });
    child.on('error', (err) => { clearTimeout(timer); fail(err); });
    child.on('close', () => { clearTimeout(timer); if (problem) fail(problem); else done(Buffer.concat(chunks).toString('utf8')); });
  });
}

type Row = Record<string, unknown>;
const text = (v: unknown): string | undefined => (typeof v === 'string' && v.length > 0 ? v : undefined);

/** Turn the output of the Windows script into a snapshot. Exported for tests. */
export function parseWindowsOutput(output: string, takenAt: number): SystemSnapshot & { dnsNames: Array<{ name: string; address: string }> } {
  let raw: Row;
  // The error of JSON.parse quotes the output, which holds command lines.
  try { raw = JSON.parse(output.replace(/^\uFEFF/, '')) as Row; } catch { throw new Error('Windows PowerShell gave no usable answer'); }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('Windows PowerShell gave no usable answer');
  const errors = (raw['errors'] ?? {}) as Row;
  const rows = (name: string): Row[] => {
    const v = raw[name];
    if (!Array.isArray(v)) { errors[name] ??= 'no answer'; return []; }
    return v.filter((x): x is Row => typeof x === 'object' && x !== null);
  };
  const failed: DetectorSection[] = [];
  const gaps: string[] = [];
  const note = (name: string, what: string, section?: DetectorSection): void => {
    if (errors[name] === undefined) return;
    gaps.push(`${what} could not be read: ${String(errors[name])}`);
    if (section && !failed.includes(section)) failed.push(section);
  };

  const versions = new Map(rows('versions').map((v) => [String(v['path']).toLowerCase(), v]));
  const processes: SnapshotProcess[] = rows('processes').filter((p) => p['pid'] !== raw['self']).map((p) => {
    const path = text(p['path']);
    const v = path === undefined ? undefined : versions.get(path.toLowerCase());
    return { pid: Number(p['pid']), name: text(p['name']) ?? '?', path, commandLine: text(p['cmd']), product: text(v?.['product']), originalName: text(v?.['original']) };
  });
  const connections = rows('connections').map((c) => ({ pid: Number(c['pid']), address: String(c['address']), port: Number(c['port']) }));
  const startup: SnapshotStartup[] = [];
  const startupAreas: SystemSnapshot['startupAreas'] = { read: [], unread: [] };
  for (const [name, source] of [['registry', 'registry'], ['folders', 'startup-folder'], ['tasks', 'task'], ['services', 'service']] as const) {
    for (const s of rows(name)) {
      const program = text(s['program']);
      const commands = source === 'startup-folder' ? [] : Array.isArray(s['commands']) ? s['commands'].filter((x): x is string => typeof x === 'string') : undefined;
      startup.push({ source, area: source, location: String(s['location']), command: text(s['command']) ?? '', ...(program === undefined ? {} : { program }), ...(commands === undefined ? {} : { commands }) });
    }
    startupAreas[errors[name] === undefined ? 'read' : 'unread'].push(source);
  }
  const installed: SnapshotInstalled[] = [...rows('programs'), ...rows('apps')].map((i) => ({ source: 'program-list', name: String(i['name']), location: text(text(i['location'])?.replace(/"/g, '').trim()) }));
  const dnsNames = rows('dns').flatMap((d) => (text(d['name']) && text(d['data']) ? [{ name: String(d['name']).toLowerCase(), address: String(d['data']) }] : []));

  note('processes', 'Running programs', 'processes');
  note('versions', 'The maker\'s name inside program files');
  note('connections', 'Connections', 'connections');
  note('registry', 'Startup programs in the registry', 'startup');
  note('folders', 'The startup folders', 'startup');
  note('tasks', 'Scheduled tasks', 'startup');
  note('services', 'Services', 'startup');
  note('programs', 'The list of installed programs', 'installed');
  note('apps', 'The list of Microsoft Store apps', 'installed');
  const elevated = raw['elevated'] === true;
  if (!elevated) gaps.push('This check ran without administrator rights. Windows then leaves out some scheduled tasks and details of other users\' programs, without saying which.');
  return { platform: 'win32', takenAt, elevated, processes, connections, startup, startupAreas, installed, serviceAddresses: {}, failed, gaps, dnsNames };
}

// ── Linux ───────────────────────────────────────────────────────────────────

function tryList(dir: string): string[] | null {
  try { return readdirSync(dir); } catch (err) { return (err as NodeJS.ErrnoException).code === 'ENOENT' ? [] : null; }
}

function listOrSay(dir: string, gaps: string[]): string[] {
  const names = tryList(dir);
  if (names === null) gaps.push(`${dir} could not be read`);
  return names ?? [];
}

/** A regular file of at most `max` bytes. Never waits on a pipe or device. */
function readSmall(file: string, max = MAX_FILE): { content: string; whole: boolean } | 'missing' | 'unreadable' {
  let fd: number;
  try {
    fd = openSync(file, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return code === 'ENOENT' || code === 'ENOTDIR' || code === 'ESRCH' ? 'missing' : 'unreadable';
  }
  try {
    if (!fstatSync(fd).isFile()) return 'missing';
    const buf = Buffer.alloc(max + 1);
    let n = 0;
    while (n <= max) {
      const got = readSync(fd, buf, n, max + 1 - n, null);
      if (got === 0) break;
      n += got;
    }
    return { content: buf.toString('utf8', 0, Math.min(n, max)), whole: n <= max };
  } catch (err) { return (err as NodeJS.ErrnoException).code === 'ESRCH' ? 'missing' : 'unreadable'; } finally { closeSync(fd); }
}

/** `0100007F:1F90` in `/proc/net/tcp` as an address and port. Exported for tests. */
export function parseProcAddress(hex: string, littleEndian = endianness() === 'LE'): { address: string; port: number } | null {
  const m = /^([0-9A-F]{8}|[0-9A-F]{32}):([0-9A-F]{4})$/i.exec(hex);
  if (!m) return null;
  // Each 32-bit word is in the byte order of the computer.
  const bytes = m[1]!.match(/.{8}/g)!.flatMap((w) => {
    const word = w.match(/../g)!.map((b) => parseInt(b, 16));
    return littleEndian ? word.reverse() : word;
  });
  const port = parseInt(m[2]!, 16);
  if (bytes.length === 4) return { address: bytes.join('.'), port };
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) groups.push(((bytes[i]! << 8) | bytes[i + 1]!).toString(16));
  return { address: groups.join(':'), port };
}

/** The commands that a startup file of Linux runs, without schedules and user names. Exported for tests. */
export function startupCommands(source: string, file: string, content: string): string[] {
  // A backslash at the end continues the line, but not a comment, and not in a cron table.
  const table = source === 'cron' && !/[\\/]cron\.(?:hourly|daily|weekly|monthly)[\\/]/.test(file);
  const lines: string[] = [];
  let open = false;
  for (const raw of content.split(/\r?\n/)) {
    if (!open && /^\s*(?:[#;]|$)/.test(raw)) continue;
    const more = !table && raw.endsWith('\\');
    const l = more ? `${raw.slice(0, -1)} ` : raw;
    if (open) lines[lines.length - 1] += l; else lines.push(l);
    open = more;
  }
  if (source === 'systemd' || source === 'autostart') {
    return lines.flatMap((l) => { const m = /^\s*(?:Exec\w*|TryExec)\s*=\s*[-@:+!|]*(.*)$/.exec(l); return m ? [m[1]!] : []; });
  }
  if (!table) return lines;
  const ana = file.endsWith('anacrontab');
  const withUser = !file.startsWith('/var/spool/');
  return lines.filter((l) => !/^\s*\w+\s*=/.test(l)).map((l) => {
    const schedule = /^\s*@/.test(l) ? 1 : 5;
    const words = ana ? 3 : schedule + (withUser ? 1 : 0);
    return l.trim().split(/\s+/).slice(words).join(' ');
  });
}

function linuxStartup(home: string, gaps: string[]): { entries: SnapshotStartup[]; areas: SystemSnapshot['startupAreas'] } {
  const entries: SnapshotStartup[] = [];
  const areas: SystemSnapshot['startupAreas'] = { read: [], unread: [] };
  let whole = true;
  const add = (source: string, area: string, file: string): void => {
    const got = readSmall(file);
    if (got === 'missing') return;
    if (got === 'unreadable') { gaps.push(`${file} could not be read`); whole = false; return; }
    if (!got.whole) { gaps.push(`${file} is too long; only its beginning was read`); whole = false; }
    entries.push({ source, area, location: file, command: got.content, commands: startupCommands(source, file, got.content) });
  };
  const folder = (source: string, area: string, dir: string, pick: (name: string) => boolean = () => true): string[] => {
    const names = tryList(dir);
    if (names === null) { gaps.push(`${dir} could not be read without root rights`); whole = false; return []; }
    for (const n of names) if (pick(n)) add(source, area, join(dir, n));
    return names;
  };
  const area = (name: string, read: () => void): void => {
    whole = true;
    read();
    areas[whole ? 'read' : 'unread'].push(name);
  };
  const config = process.env['XDG_CONFIG_HOME'] && isAbsolute(process.env['XDG_CONFIG_HOME']) ? process.env['XDG_CONFIG_HOME'] : join(home, '.config');
  for (const dir of [join(config, 'autostart'), '/etc/xdg/autostart']) area(dir, () => folder('autostart', dir, dir, (n) => n.endsWith('.desktop')));
  for (const base of [join(config, 'systemd', 'user'), join(home, '.local/share/systemd/user'), '/etc/systemd/user', '/etc/systemd/system', '/usr/local/lib/systemd/system', '/usr/local/lib/systemd/user']) {
    area(base, () => {
      for (const n of folder('systemd', base, base, (x) => /\.(?:service|timer|path|socket)$/.test(x))) {
        if (/\.(?:wants|requires|upholds)$/.test(n)) folder('systemd', base, join(base, n));
        else if (n.endsWith('.d')) folder('systemd', base, join(base, n), (x) => x.endsWith('.conf'));
      }
    });
  }
  for (const dir of ['/etc/cron.d', '/etc/cron.hourly', '/etc/cron.daily', '/etc/cron.weekly', '/etc/cron.monthly', '/var/spool/cron', '/var/spool/cron/crontabs']) area(dir, () => folder('cron', dir, dir, (n) => n !== 'crontabs'));
  for (const file of ['/etc/crontab', '/etc/anacrontab']) area(file, () => add('cron', file, file));
  area('/etc/profile.d', () => folder('shell', '/etc/profile.d', '/etc/profile.d'));
  for (const file of [...['.profile', '.bash_profile', '.bash_login', '.bashrc', '.zprofile', '.zshenv', '.zshrc'].map((n) => join(home, n)), '/etc/profile', '/etc/bash.bashrc', '/etc/rc.local', '/etc/ld.so.preload']) {
    area(file, () => add('shell', file, file));
  }
  return { entries, areas };
}

/** Whether `/proc/<pid>/stat` is of a program that has ended and only waits for its parent to notice. Exported for tests. */
export function hasEnded(stat: string): boolean {
  // The name is in brackets and can itself hold brackets.
  return /^\) [ZXx] /.test(stat.slice(stat.lastIndexOf(')')));
}

/** Words of `/proc/<pid>/cmdline`. */
function commandWords(raw: string): string[] {
  const words = raw.split('\0');
  while (words.length > 0 && words[words.length - 1] === '') words.pop();
  return words;
}

/** The script that `node /usr/local/bin/tool` runs, with links followed. */
function scriptOf(program: string, words: readonly string[]): string | undefined {
  if (!SCRIPT_HOSTS.includes(program.slice(0, 64).toLowerCase().replace(/[\d.]+$/, ''))) return undefined;
  const script = words.slice(1).find((w) => !w.startsWith('-'));
  if (script === undefined || !isAbsolute(script)) return undefined;
  try { return realpathSync(script); } catch { return script; }
}

function collectLinux(takenAt: number, home: string): SystemSnapshot {
  const failed: DetectorSection[] = [];
  const gaps: string[] = [];
  const processes: SnapshotProcess[] = [];
  const owners = new Map<string, number>();
  const pids = (tryList('/proc') ?? []).filter((n) => /^\d+$/.test(n));
  if (pids.length === 0) { failed.push('processes', 'connections'); gaps.push('Running programs and connections could not be read: /proc is not available'); }
  let hiddenSockets = 0;
  let hiddenPrograms = 0;
  for (const n of pids) {
    const pid = Number(n);
    let path: string | undefined;
    const comm = readSmall(`/proc/${n}/comm`, 256);
    const line = readSmall(`/proc/${n}/cmdline`, MAX_COMMAND_LINE);
    if (comm === 'missing' || line === 'missing') continue; // it ended while we were looking
    if (comm === 'unreadable' || line === 'unreadable') { hiddenPrograms++; continue; }
    const stat = readSmall(`/proc/${n}/stat`, 4_096);
    if (typeof stat !== 'string' && hasEnded(stat.content)) continue;
    const words = commandWords(line.content);
    const own = comm.content.trim();
    try { path = readlinkSync(`/proc/${n}/exe`).replace(/ \(deleted\)$/, ''); } catch { /* another user's program */ }
    const name = path !== undefined ? path.slice(path.lastIndexOf('/') + 1) : own;
    const script = scriptOf(name, words);
    // An installed program can be a file named after its version; the name it was started as says more.
    const started = [words[0], words.slice(1).find((w) => !w.startsWith('-'))].filter((w, i): w is string => w !== undefined && (i === 0 || script !== undefined)).map((w) => w.slice(w.lastIndexOf('/') + 1));
    processes.push({ pid, name, path, commandLine: text(words.join(' ')), aliases: [own, ...started], ...(script === undefined ? {} : { script }) });
    try {
      for (const fd of readdirSync(`/proc/${n}/fd`)) {
        let target: string;
        try { target = readlinkSync(`/proc/${n}/fd/${fd}`); } catch { continue; }
        const inode = /^socket:\[(\d+)\]$/.exec(target)?.[1];
        if (inode !== undefined && !owners.has(inode)) owners.set(inode, pid);
      }
    } catch { hiddenSockets++; }
  }
  if (hiddenPrograms > 0) gaps.push(`${hiddenPrograms} programs could not be read.`);
  if (pids.length > 0 && !pids.includes('1')) gaps.push('This system hides the programs of other users. Root rights would show them.');
  if (hiddenSockets > 0) gaps.push(`The connections of ${hiddenSockets} programs of other users are shown without a program name; root rights would show it.`);
  const connections: SnapshotConnection[] = [];
  for (const file of ['/proc/net/tcp', '/proc/net/tcp6']) {
    let table: string;
    try { table = readFileSync(file, 'utf8'); } catch (err) {
      if (file.endsWith('6') && (err as NodeJS.ErrnoException).code === 'ENOENT') continue; // IPv6 is off
      if (!failed.includes('connections')) { failed.push('connections'); gaps.push(`Connections could not be read: ${message(err)}`); }
      continue;
    }
    for (const line of table.split('\n').slice(1)) {
      const f = line.trim().split(/\s+/);
      if (f[3] !== '01') continue; // established
      const remote = parseProcAddress(f[2] ?? '');
      if (remote) connections.push({ ...remote, pid: owners.get(f[9] ?? '') });
    }
  }
  const startup = linuxStartup(home, gaps);
  if (startup.areas.unread.length > 0) failed.push('startup');
  const installed: SnapshotInstalled[] = [];
  for (const dir of ['/usr/share/applications', '/usr/local/share/applications', join(home, '.local/share/applications'), '/var/lib/flatpak/exports/share/applications', '/var/lib/snapd/desktop/applications']) {
    for (const n of listOrSay(dir, gaps)) {
      if (!n.endsWith('.desktop')) continue;
      const got = readSmall(join(dir, n));
      const name = typeof got === 'string' ? undefined : /^Name[ \t]*=[ \t]*(.+)$/m.exec(got.content)?.[1]?.trim();
      installed.push({ source: 'program-list', name: name ?? n.slice(0, -8), location: join(dir, n) });
    }
  }
  return { platform: 'linux', takenAt, elevated: process.getuid?.() === 0, processes, connections, startup: startup.entries, startupAreas: startup.areas, installed, serviceAddresses: {}, failed, gaps };
}

// ── both ────────────────────────────────────────────────────────────────────

function findCommands(names: readonly string[], home: string, windows: boolean, gaps: string[]): SnapshotInstalled[] {
  const wanted = new Set(names.map((n) => n.toLowerCase()));
  const dirs = new Set((process.env['PATH'] ?? '').split(delimiter).map((d) => d.replace(/"/g, '').trim()).filter((d) => (windows ? /^[a-z]:[\\/]/i.test(d) : isAbsolute(d))));
  for (const d of windows
    ? [join(home, '.local', 'bin'), join(home, '.bun', 'bin'), join(home, 'AppData', 'Roaming', 'npm')]
    : [join(home, '.local/bin'), join(home, 'bin'), join(home, '.bun/bin'), join(home, '.npm-global/bin'), '/usr/local/bin', '/usr/bin', '/opt/homebrew/bin']) dirs.add(d);
  const found = new Map<string, SnapshotInstalled>();
  for (const dir of dirs) {
    for (const file of listOrSay(dir, gaps)) {
      const base = (windows ? file.replace(/\.(exe|cmd|bat|ps1)$/i, '') : file).toLowerCase();
      if (!wanted.has(base) || (windows && base === file.toLowerCase() && !/\./.test(file))) continue;
      const key = join(dir, base);
      if (!found.has(key)) found.set(key, { source: 'command', name: base, location: join(dir, file) });
    }
  }
  return [...found.values()];
}

function findExtensions(home: string, gaps: string[]): SnapshotInstalled[] {
  const found: SnapshotInstalled[] = [];
  for (const app of ['.vscode', '.vscode-insiders', '.vscode-server', '.vscode-oss', '.cursor', '.windsurf', '.antigravity', '.kiro', '.trae']) {
    const dir = join(home, app, 'extensions');
    for (const n of listOrSay(dir, gaps)) {
      const id = /^([\w-]+\.[\w-]+?)-\d+\./.exec(n)?.[1];
      if (id !== undefined) found.push({ source: 'editor-extension', name: id.toLowerCase(), location: join(dir, n) });
    }
  }
  return found;
}

/**
 * Ask the computer's own name lookup which addresses the hosts have now, so
 * that the answers are the ones its programs get. Waits at most five seconds;
 * names without an answer by then are returned in `missing`.
 */
async function lookUp(hosts: readonly string[]): Promise<{ addresses: Record<string, string>; missing: string[]; blocked: string[] }> {
  const addresses: Record<string, string> = Object.create(null) as Record<string, string>;
  const answered = new Set<string>();
  const blocked = new Set<string>();
  let late = false;
  const ask = (host: string): Promise<void> => new Promise((done) => {
    lookup(host, { all: true }, (err, list) => {
      if (!err && !late) {
        for (const { address } of list) {
          answered.add(host);
          if (isPublicAddress(address)) addresses[address] ??= host; else blocked.add(host);
        }
      }
      done();
    });
  });
  let timer: NodeJS.Timeout | undefined;
  await Promise.race([Promise.all(hosts.map(ask)), new Promise<void>((done) => { timer = setTimeout(done, DNS_WAIT_MS); })]);
  clearTimeout(timer);
  late = true;
  return { addresses, missing: hosts.filter((h) => !answered.has(h)), blocked: [...blocked] };
}

/**
 * Read what runs, connects, starts, and is installed on this computer.
 * Windows and Linux only.
 *
 * @throws {Error} On another operating system, or when Windows PowerShell gives no usable answer.
 */
export async function collectSnapshot(options: CollectOptions = {}): Promise<SystemSnapshot> {
  const timeoutMs = options.timeoutMs ?? 60_000;
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1_000 || timeoutMs > 600_000) throw new TypeError('collectSnapshot: timeoutMs must be between 1000 and 600000');
  const hosts = [...new Set((options.hosts ?? []).map((h) => h.toLowerCase()))];
  const takenAt = Date.now();
  const home = homedir();
  const windows = process.platform === 'win32';
  if (!windows && process.platform !== 'linux') throw new Error(`The AI detector supports Windows and Linux, not ${process.platform}.`);

  const asking = lookUp(hosts);
  let snapshot: SystemSnapshot;
  let cached: Array<{ name: string; address: string }> = [];
  if (windows) {
    const { dnsNames, ...rest } = parseWindowsOutput(await runPowerShell(WINDOWS_SCRIPT, timeoutMs), takenAt);
    snapshot = rest;
    cached = dnsNames;
  } else {
    snapshot = collectLinux(takenAt, home);
  }
  snapshot.processes = snapshot.processes.filter((p) => p.pid !== process.pid);
  snapshot.installed.push(...findCommands(options.commands ?? [], home, windows, snapshot.gaps), ...findExtensions(home, snapshot.gaps));

  const { addresses, missing, blocked } = await asking;
  // Only names on the list are kept from the DNS cache of Windows.
  for (const { name, address } of cached) if (hosts.includes(name)) addresses[address] ??= name;
  snapshot.serviceAddresses = addresses;
  snapshot.blockedHosts = blocked;
  if (hosts.length === 0) snapshot.gaps.push('AI services were not looked up, so most connections to them are not recognised.');
  else if (missing.length > 0) snapshot.gaps.push(`No address was found for ${missing.join(', ')}, so connections there may not be recognised.`);
  return snapshot;
}
