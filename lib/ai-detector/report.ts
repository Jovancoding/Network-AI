/**
 * AI detector: turns what was read from the computer into a report.
 *
 * Every finding is `known`, `new`, or `suspicious`, with the reasons in plain
 * words. Command lines are matched but never reported, because they can hold
 * passwords. An empty report means that nothing known was found, not that
 * there is no AI on the computer, and the report says so.
 *
 * @module AiDetectorReport
 */

import { createHash, createHmac, randomBytes } from 'crypto';
import { BlockList, isIP, isIPv4 } from 'net';
import { AI_SERVICES, AI_TOOLS, BROWSERS, SCRIPT_HOSTS, type AiServiceSignature, type AiToolSignature } from './signatures';
import type { DetectorSection, SnapshotProcess, SnapshotStartup, SystemSnapshot } from './collect';

/** `known`: seen before. `new`: not in the earlier checks. `suspicious`: something does not fit. */
export type FindingStatus = 'known' | 'new' | 'suspicious';

/** Why a finding is reported. */
export type FindingReason =
  | 'ai-tool-running' | 'ai-tool-installed' | 'ai-tool-at-startup' | 'ai-connection' | 'browser-connection'
  | 'first-seen' | 'startup-added' | 'startup-changed'
  | 'renamed' | 'other-name' | 'temporary-folder' | 'hidden-command' | 'remote-command' | 'unknown-program-to-ai';

/** One line of the report. */
export interface DetectorFinding {
  /** Stable id, for {@link trustFinding} */
  id: string;
  kind: 'running' | 'connection' | 'startup' | 'installed';
  status: FindingStatus;
  title: string;
  /** Program file, or the place of a startup entry */
  location?: string;
  /** AI services it is connected to. `certain` is false when other websites can share the address. */
  services: Array<{ name: string; certain: boolean }>;
  reasons: Array<{ code: FindingReason; text: string }>;
  /** How many programs or entries this line stands for */
  count: number;
  /** When a check first saw it (ms since 1970) */
  firstSeen: number;
  /** You marked it as yours */
  trusted: boolean;
}

/** Result of one check. */
export interface DetectorReport {
  v: 1;
  platform: string;
  takenAt: number;
  /** No earlier check to compare with, so nothing can be called added or changed */
  firstCheck: boolean;
  previousCheck?: number;
  elevated: boolean;
  findings: DetectorFinding[];
  /** Lists and folders of startup entries that no earlier check read, so that additions there cannot be told */
  notCompared: string[];
  /** How many startup entries were looked at */
  startupEntries: number;
  /** Parts of the check that failed or are incomplete */
  failed: DetectorSection[];
  /** What this check could not look at */
  gaps: string[];
  /** What no check of this kind can see */
  limits: string[];
}

interface SeenEntry {
  first: number;
  last: number;
  elevated: boolean;
  /** The list or folder of a startup entry */
  area?: string;
  /** Keyed hash of a startup command */
  mark?: string;
  /** What the last report with this finding said, so that it can be marked as yours */
  shown?: { title: string; reasons: FindingReason[] };
}

/** What is remembered between checks. Holds names and places, never command lines. */
export interface DetectorState {
  v: 1;
  /** Key for the marks of startup commands, so that they differ on every computer. Whoever has this file can still test guesses. */
  salt: string;
  lastCheck?: number;
  elevatedBefore: boolean;
  /** Lists and folders of startup entries that a check has read in full */
  startupRead: Set<string>;
  seen: Map<string, SeenEntry>;
  /** Finding id → the reasons it had when you marked it as yours, and the hash of its startup command */
  trusted: Map<string, { reasons: FindingReason[]; mark?: string }>;
}

const REMEMBER_MS = 180 * 24 * 60 * 60 * 1000;

const LIMITS: readonly string[] = [
  'It looks only at this moment. A program that has already stopped, or starts later, is missed.',
  'An AI program that was renamed or is not on the list is missed, unless something else about it stands out.',
  'A program with the same rights as you could hide from this check or change its saved results.',
  'AI in Google, Azure, or AWS data centres, AI reached through a proxy or VPN, and connections over UDP (HTTP/3) are not recognised.',
  'It does not look inside virtual machines, containers, WSL, or browser extensions, and it does not know every place from which a program can start.',
];

/** Remove control, direction, and invisible characters, and runs of spaces, so a name cannot change how the report reads. */
export function cleanText(value: string, max = 300): string {
  const s = value.slice(0, max * 4).replace(/[\s\u2800\u3164\u115f\u1160\uffa0]+/g, ' ').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}\p{Cs}]/gu, '\ufffd');
  return s.length > max ? `${s.slice(0, max)}…` : s;
}

const digest = (s: string): string => createHash('sha256').update(s).digest('hex');
const baseName = (p: string): string => p.slice(Math.max(p.lastIndexOf('/'), p.lastIndexOf('\\')) + 1);
const programName = (n: string): string => n.slice(0, 255).toLowerCase().replace(/\.exe$/, '');

/** The folder in which an AppImage of Linux shows its own files while it runs. Its name ends in six random characters. */
const APP_IMAGE = /^\/tmp\/\.mount_([^/]{0,64}?)[A-Za-z0-9]{6}\//;

/** The same program after an update keeps its key: version numbers in the path do not count. */
function placeKey(path: string, windows: boolean): string {
  const p = path.slice(0, 4_096);
  return (windows ? p.toLowerCase() : p.replace(APP_IMAGE, '/tmp/.mount_$1*/')).replace(/\d{1,20}(?:[.-]\d{1,20}){1,9}/g, '*');
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const PACKAGES = AI_TOOLS.flatMap((tool) => (tool.packages ?? []).map((name) => {
  const p = escapeRegExp(name).replace(/\//g, '[\\\\/]');
  const short = name.startsWith('@') ? '' : `|\\s-m\\s+${p}(?=[\\s".]|$)|[\\\\/](?:bin|scripts)[\\\\/]${p}(?:\\.exe|\\.py|-script\\.py)?(?=["\\s]|$)`;
  return { tool, inPath: new RegExp(`[\\\\/]node_modules[\\\\/]${p}(?=[\\\\/"\\s]|$)`, 'i'), inCommand: new RegExp(`[\\\\/]node_modules[\\\\/]${p}(?=[\\\\/"\\s]|$)${short}|\\s${p}@[\\w.]`, 'i') };
}));

/** Programs that run others, so that their file has another name than what they run. */
const RUNNER = /^(?:(?:ba|z|da|k)?sh|perl|ruby|busybox|ld-linux.*)$/;
const isScriptHost = (base: string): boolean => SCRIPT_HOSTS.includes(base.replace(/[\d.]+$/, '')) || SCRIPT_HOSTS.includes(base);
const byProgram = (base: string): AiToolSignature | undefined => AI_TOOLS.find((t) => t.programs?.includes(base));

interface ToolMatch { tool: AiToolSignature; named: 'yes' | 'renamed' | 'other' | 'claimed' }

/** Which AI tool a program is, by the maker's name in the file, its own name, or the package it runs. */
function matchTool(p: Pick<SnapshotProcess, 'name' | 'path' | 'commandLine' | 'product' | 'originalName' | 'aliases' | 'script'>): ToolMatch | null {
  const base = programName(p.name);
  const named = byProgram(base);
  const folders = (p.path ?? '').toLowerCase().split(/[\\/]/);
  const own = named?.notUnder?.some((f) => folders.includes(f)) ? undefined : named;
  const product = p.product?.trim().toLowerCase();
  const byProduct = product === undefined ? undefined : AI_TOOLS.find((t) => t.products?.some((x) => x.toLowerCase() === product));
  const original = p.originalName === undefined ? '' : programName(p.originalName.trim());
  const byOriginal = original === '' ? undefined : byProgram(original);
  if (byProduct) return { tool: byProduct, named: own ? 'yes' : byOriginal && original !== base ? 'renamed' : 'other' };
  if (own) return { tool: own, named: 'yes' };
  if (byOriginal) return { tool: byOriginal, named: 'renamed' };
  for (const file of [p.path, p.script]) {
    const inPath = file === undefined ? undefined : PACKAGES.find((x) => x.inPath.test(file.slice(0, 4_096)));
    if (inPath) return { tool: inPath.tool, named: 'yes' };
  }
  const alias = (p.aliases ?? []).map((a) => byProgram(programName(a))).find((t) => t !== undefined);
  const wrapped = /^\.(.+)-wrapped$/.exec(base)?.[1];
  // Installers name the file after its version, and a script has the name of its host. Anything else only says that it is the tool.
  if (alias) return { tool: alias, named: p.path === undefined || /^\d+(?:\.\d+)+(?:[-+][\w.]+)?$/.test(base) || (wrapped !== undefined && byProgram(wrapped) === alias) || isScriptHost(base) || RUNNER.test(base) ? 'yes' : 'claimed' };
  if (p.commandLine !== undefined && isScriptHost(base)) {
    const line = p.commandLine.slice(0, 32_768);
    const hit = PACKAGES.find((x) => x.inCommand.test(line));
    if (hit) return { tool: hit.tool, named: 'yes' };
  }
  return null;
}

/** First program in a command line. A guess, for matching only: it can hold arguments. */
function startOf(command: string): string {
  const c = command.trimStart().slice(0, 4_096);
  const quoted = /^"([^"]+)"/.exec(c)?.[1];
  if (quoted !== undefined) return quoted;
  // A path with spaces but no quotes, unless options or a second path show that arguments have begun.
  const spaced = /^[a-z]:\\[^":]+?\.(?:exe|com|bat|cmd|ps1|vbs|js|scr|dll)(?=[\s,;]|$)/i.exec(c)?.[0];
  return spaced !== undefined && !/\s[-/]/.test(spaced) ? spaced : /^\S*/.exec(c)![0];
}

const PROGRAM_FILE = /\.(?:exe|com|bat|cmd|ps1|vbs|js|scr|dll)$/i;

/** Whether `s` is only a file name or path, and cannot be hiding an argument. */
function isPlainPath(s: string): boolean {
  return s.length > 0 && !/\s[-/\\]|[=&|<>"'`;@$]|:\/\/|^.[^:]*[^:]:|:.*:/.test(s);
}

/**
 * The program that a command line starts, for the report, or `undefined` when
 * it cannot be told apart from the arguments, which can hold passwords.
 */
export function programOf(command: string): string | undefined {
  const c = command.trimStart().slice(0, 4_096);
  const quoted = /^"([^"]+)"/.exec(c)?.[1];
  if (quoted !== undefined) return isPlainPath(quoted) && !/\.\w{1,4}\s/.test(quoted) && (!/\s/.test(baseName(quoted)) || PROGRAM_FILE.test(quoted)) && /^(?:[a-z]:)?[\\/%]|^\S+$/i.test(quoted) ? quoted : undefined;
  // Without quotes, `tool secret folder\x.exe` looks like a path with spaces, so only well-known folders may hold them.
  const known = /^[a-z]:\\Program Files(?: \(x86\))?\\(?:Common Files\\)?/i.exec(c)?.[0] ?? '';
  const first = known + /^\S*/.exec(c.slice(known.length))![0];
  if (!isPlainPath(first) || /\.(?:exe|com|bat|cmd|ps1|vbs|scr|dll)[/,]/i.test(first)) return undefined;
  // The path may go on after a space: leave it out sooner than show half of it.
  return /^(?:[a-z]:|\\\\|%)/i.test(first) && !PROGRAM_FILE.test(first) && first.length < c.trimEnd().length ? undefined : first;
}

const TEMPORARY = /[\\/](?:appdata[\\/]local[\\/]temp|windows[\\/]temp|downloads)[\\/]|^%te?mp%|^\/(?:tmp|var\/tmp|dev\/shm)\//i;
/** Programs that run what they are given: `sudo x`, `python x`, `cmd /c x`. */
const RUNS_ITS_ARGUMENT = /^(?:powershell|pwsh|cmd|conhost|start|start-process|saps|call|wscript|cscript|mshta|msiexec|rundll32|regsvr32|(?:ba|z|da|k)?sh|perl|ruby|sudo|env|nohup|nice|timeout|setsid|exec|source|\.|&)$/;
const REMOTE = /\b(?:mshta|regsvr32|rundll32|msiexec)(?:\.exe)?\b.{0,400}https?:|\b(?:curl|wget)\b[^|]{0,400}\|\s?(?:sudo\s)?(?:ba|z|da)?sh\b|\b(?:ba|z|da)?sh\s.{0,100}(?<!=["']?)(?:\$\(|<\(|`)\s?(?:curl|wget)\b|\beval\s.{0,20}(?:\$\(|`)\s?(?:curl|wget)\b|\b(?:iex|invoke-expression)\b.{0,400}https?:|\b(?:irm|iwr|curl|wget|invoke-restmethod|invoke-webrequest)\b[^|]{0,400}\|\s?(?:iex|invoke-expression)\b/i;

const wordsOf = (command: string): string[] => (command.match(/"[^"]*"|'[^']*'|[^\s"']+/g) ?? []).map((w) => w.replace(/^["']|["']$/g, ''));
const PARTS = /&&|\|\||[;|]/;

/** Whether the program that is started in the end lies in a temporary folder. */
function runsFromTemporary(command: string, depth = 0): boolean {
  if (TEMPORARY.test(startOf(command))) return true;
  const words = wordsOf(command);
  let host = '';
  for (let i = 0; i < words.length; i++) {
    const word = words[i]!;
    // These options have a value that is not the program.
    if ((host === 'sudo' && /^-[ugUhpCDRT]$|^--(?:user|group)$/.test(word)) || (isScriptHost(host) && /^(?:-r|--require|--import)$/.test(word))) { i++; continue; }
    // A quoted word in the place of the program can be a command of its own: `bash -c "..."`.
    if (depth < 3 && i > 0 && word.includes(' ') && word.split(PARTS).some((part) => runsFromTemporary(part, depth + 1))) return true;
    // Words with a space count only when they are one path, not text that names one.
    if (TEMPORARY.test(word) && !/^\w+=/.test(word) && (!word.includes(' ') || /^(?:[a-z]:[\\/]|[%/])[^:<>|&]*$/i.test(word))) return true;
    // Options, their usual values, numbers, and `NAME=value` come before the program.
    if (word === '' || /^[-\u2013\u2014\u2015]|^\/{1,2}[\w:?]*$|^\d+\w?$|^\w+=|^(?:bypass|unrestricted|remotesigned|allsigned|hidden|minimized|normal|sta|mta)$/i.test(word)) continue;
    host = programName(baseName(word));
    if (!RUNS_ITS_ARGUMENT.test(host) && !isScriptHost(host)) return false;
  }
  return false;
}

/** What stands out in one command of a startup entry. */
function oddities(command: string, depth = 0): FindingReason[] {
  const odd = new Set<FindingReason>();
  const line = command.slice(0, 65_536).replace(/\s+/g, ' ');
  if (REMOTE.test(line)) odd.add('remote-command');
  for (const part of line.split(PARTS)) {
    const words = wordsOf(part);
    if (depth === 0 && runsFromTemporary(part)) odd.add('temporary-folder');
    const shell = words.findIndex((w) => /^(?:powershell|pwsh)$/.test(programName(baseName(w))));
    if (shell >= 0 && words.some((w, i) => {
      const option = i > shell ? /^[-/\u2013\u2014\u2015](\w{1,20})$/.exec(w)?.[1]?.toLowerCase() : undefined;
      return option !== undefined && ('encodedcommand'.startsWith(option) || option === 'ec') && /^[A-Za-z0-9+/=]{16}/.test(words[i + 1] ?? '');
    })) odd.add('hidden-command');
    // A quoted word can be a command of its own: `cmd /c "..."`.
    if (depth < 3) for (const w of words) if (w.includes(' ')) for (const code of oddities(w, depth + 1)) odd.add(code);
  }
  return [...odd];
}

const ODD_TEXT: Partial<Record<FindingReason, string>> = {
  'temporary-folder': 'It starts something from a folder for downloads or temporary files.',
  'hidden-command': 'Its command is encoded, so it cannot be read.',
  'remote-command': 'It runs code straight from a website.',
};

/** One spelling per address. IPv4 inside IPv6 becomes IPv4. */
function canonicalAddress(address: string): string | null {
  const a = address.split('%', 1)[0]!;
  if (isIPv4(a)) return a;
  if (isIP(a) !== 6) return null;
  const host = new URL(`http://[${a}]`).hostname.slice(1, -1);
  const v4 = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(host);
  if (!v4) return host;
  const n = (parseInt(v4[1]!, 16) * 65_536) + parseInt(v4[2]!, 16);
  return [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.');
}

/** Addresses that are never a service on the internet, such as the ones a site blocker answers with. */
const NOT_PUBLIC = new BlockList();
for (const [a, bits] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.168.0.0', 16]] as const) NOT_PUBLIC.addSubnet(a, bits, 'ipv4');
for (const [a, bits] of [['::', 127], ['fc00::', 7], ['fe80::', 10]] as const) NOT_PUBLIC.addSubnet(a, bits, 'ipv6');
const family = (a: string): 'ipv4' | 'ipv6' => (isIPv4(a) ? 'ipv4' : 'ipv6');

/** Whether an address can be a service on the internet. */
export function isPublicAddress(address: string): boolean {
  const a = canonicalAddress(address);
  return a !== null && !NOT_PUBLIC.check(a, family(a));
}

const RANGES = AI_SERVICES.filter((s) => s.ranges).map((service) => {
  const list = new BlockList();
  for (const r of service.ranges!) {
    const [address, bits] = r.split('/') as [string, string];
    list.addSubnet(address, Number(bits), isIPv4(address) ? 'ipv4' : 'ipv6');
  }
  return { service, list };
});

const isReasons = (v: unknown): v is FindingReason[] => Array.isArray(v) && v.every((c) => typeof c === 'string');

/** State before the first check. */
export function emptyDetectorState(): DetectorState {
  return { v: 1, salt: randomBytes(32).toString('hex'), elevatedBefore: false, startupRead: new Set(), seen: new Map(), trusted: new Map() };
}

/** Text form of the state, for a file. */
export function serializeDetectorState(state: DetectorState): string {
  return `${JSON.stringify({ ...state, startupRead: [...state.startupRead], seen: [...state.seen], trusted: [...state.trusted] }, null, 1)}\n`;
}

/**
 * Read {@link serializeDetectorState} output.
 * @throws {Error} When it is not a valid state.
 */
export function parseDetectorState(json: string): DetectorState {
  let o: Record<string, unknown> | null = null;
  // The error of JSON.parse quotes the file, which may hold anything.
  try { o = JSON.parse(json) as Record<string, unknown> | null; } catch { /* refused below */ }
  const bad = (): never => { throw new Error('not a saved result of the AI detector'); };
  const time = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v) && v >= 0 && v < 8.64e15;
  if (!o || typeof o !== 'object' || o['v'] !== 1 || typeof o['salt'] !== 'string' || !/^[0-9a-f]{64}$/.test(o['salt'])) return bad();
  if (!Array.isArray(o['seen']) || !Array.isArray(o['trusted'])) return bad();
  if (!isReasons(o['startupRead'])) return bad();
  if (o['lastCheck'] !== undefined && !time(o['lastCheck'])) return bad();
  const seen = new Map<string, SeenEntry>();
  for (const e of o['seen'] as unknown[]) {
    const [key, v] = (Array.isArray(e) ? e : []) as [unknown, Record<string, unknown> | undefined];
    if (typeof key !== 'string' || !v || typeof v !== 'object' || !time(v['first']) || !time(v['last'])) return bad();
    if ((v['mark'] !== undefined && typeof v['mark'] !== 'string') || (v['area'] !== undefined && typeof v['area'] !== 'string')) return bad();
    const shown = v['shown'] as Record<string, unknown> | null | undefined;
    if (shown !== undefined && (!shown || typeof shown !== 'object' || typeof shown['title'] !== 'string' || !isReasons(shown['reasons']))) return bad();
    seen.set(key, {
      first: v['first'], last: v['last'], elevated: v['elevated'] === true, ...(v['area'] === undefined ? {} : { area: v['area'] as string }), ...(v['mark'] === undefined ? {} : { mark: v['mark'] as string }),
      ...(shown === undefined ? {} : { shown: { title: shown['title'] as string, reasons: shown['reasons'] as FindingReason[] } }),
    });
  }
  const trusted: DetectorState['trusted'] = new Map();
  for (const e of o['trusted'] as unknown[]) {
    const [id, v] = (Array.isArray(e) ? e : []) as [unknown, Record<string, unknown> | undefined];
    if (typeof id !== 'string' || !v || typeof v !== 'object' || !isReasons(v['reasons']) || (v['mark'] !== undefined && typeof v['mark'] !== 'string')) return bad();
    trusted.set(id, { reasons: v['reasons'], ...(v['mark'] === undefined ? {} : { mark: v['mark'] as string }) });
  }
  return { v: 1, salt: o['salt'], elevatedBefore: o['elevatedBefore'] === true, startupRead: new Set<string>(o['startupRead']), seen, trusted, ...(o['lastCheck'] === undefined ? {} : { lastCheck: o['lastCheck'] as number }) };
}

/** Reasons that make a finding suspicious. */
const SUSPICIOUS: ReadonlySet<FindingReason> = new Set(['renamed', 'temporary-folder', 'hidden-command', 'remote-command', 'unknown-program-to-ai']);

const STARTUP_PLACE: Record<string, string> = {
  registry: 'registry', task: 'scheduled task', service: 'service', 'startup-folder': 'startup folder',
  autostart: 'starts at sign-in', systemd: 'systemd', cron: 'cron', shell: 'shell start file',
};

interface Draft extends Omit<DetectorFinding, 'id' | 'status' | 'firstSeen' | 'trusted'> { key: string }

/**
 * Compare a snapshot with the earlier checks. Neither argument is changed;
 * save the returned state so that the next check can tell what is new.
 */
export function analyzeSnapshot(snapshot: SystemSnapshot, before: DetectorState): { report: DetectorReport; state: DetectorState } {
  const now = snapshot.takenAt;
  const windows = snapshot.platform === 'win32';
  const drafts = new Map<string, Draft>();
  const quiet = new Set<string>(); // seen now, but not worth a line of its own
  const marks = new Map<string, string>();
  const draft = (key: string, d: Omit<Draft, 'key' | 'count' | 'services' | 'reasons'>): Draft => {
    let x = drafts.get(key);
    if (!x) drafts.set(key, x = { key, ...d, services: [], reasons: [], count: 0 });
    x.count++;
    return x;
  };
  const because = (d: Draft, code: FindingReason, why: string): void => { if (!d.reasons.some((r) => r.code === code)) d.reasons.push({ code, text: why }); };

  // ── connections, per program ──
  const services = new Map<string, { name: string; certain: boolean }>();
  const blocked = new Set<string>(snapshot.blockedHosts);
  for (const [address, host] of Object.entries(snapshot.serviceAddresses)) {
    const a = canonicalAddress(address);
    if (a !== null && !isPublicAddress(a)) { blocked.add(host); continue; }
    const s = AI_SERVICES.find((x: AiServiceSignature) => x.hosts.includes(host));
    if (a !== null && s) services.set(a, { name: s.name, certain: false });
  }
  const serviceAt = (address: string): { name: string; certain: boolean } | undefined => {
    const a = canonicalAddress(address);
    if (a === null) return undefined;
    const own = RANGES.find((r) => r.list.check(a, family(a)));
    return own ? { name: own.service.name, certain: true } : services.get(a);
  };
  const connected = new Map<number | undefined, Map<string, { name: string; certain: boolean }>>();
  for (const c of snapshot.connections) {
    const s = serviceAt(c.address);
    if (!s) continue;
    if (!connected.has(c.pid)) connected.set(c.pid, new Map());
    const m = connected.get(c.pid)!;
    if (!m.get(s.name)?.certain) m.set(s.name, s);
  }
  const addServices = (d: Draft, found: Map<string, { name: string; certain: boolean }>): void => {
    for (const s of found.values()) {
      const old = d.services.find((x) => x.name === s.name);
      if (!old) d.services.push({ ...s });
      else old.certain ||= s.certain;
    }
  };

  // ── running programs ──
  const running = new Set<string>();
  const pids = new Set<number>();
  for (const p of snapshot.processes) {
    pids.add(p.pid);
    const hit = matchTool(p);
    const talks = connected.get(p.pid);
    if (!hit && !talks) continue;
    const place = placeKey(p.path ?? p.name, windows);
    let d: Draft;
    if (hit) {
      running.add(hit.tool.id);
      d = draft(`running|${hit.tool.id}|${place}`, { kind: 'running', title: hit.tool.name, location: p.path ?? p.name });
      because(d, 'ai-tool-running', 'An AI tool is running.');
      if (hit.named === 'renamed') because(d, 'renamed', `The program file was renamed: its maker called it ${cleanText(p.originalName ?? '', 80)}.`);
      if (hit.named === 'claimed') because(d, 'renamed', `It calls itself ${hit.tool.name}, but its program file has another name.`);
      if (hit.named === 'other') because(d, 'other-name', `The file name does not say ${hit.tool.name}, but the maker's name inside the file does.`);
      if (talks) because(d, 'ai-connection', 'It is connected to an AI service.');
    } else {
      const browser = BROWSERS.includes(programName(p.name));
      d = draft(`connection|${place}`, { kind: 'connection', title: p.name, location: p.path ?? p.name });
      if (browser) because(d, 'browser-connection', 'A web browser has a page of an AI service open, or of a website that shares its address.');
      else {
        because(d, 'ai-connection', 'It is connected to an address of an AI service, but it is not on the list of AI tools.');
        if ([...talks!.values()].some((s) => s.certain)) because(d, 'unknown-program-to-ai', 'The address belongs only to that AI service.');
      }
    }
    if (talks) addServices(d, talks);
    if (p.path !== undefined && TEMPORARY.test(p.path) && !(hit && APP_IMAGE.test(p.path))) because(d, 'temporary-folder', 'It runs from a folder for downloads or temporary files.');
  }
  for (const [pid, found] of connected) {
    if (pid !== undefined && pids.has(pid)) continue;
    const d = draft('connection|?', { kind: 'connection', title: 'A program that could not be named' });
    because(d, 'ai-connection', 'It is connected to an address of an AI service.');
    addServices(d, found);
  }

  // ── startup ──
  const startupKey = (s: SnapshotStartup): string => `startup|${s.source}|${windows ? s.location.toLowerCase() : s.location}`;
  // Two entries can share a place (a service per signed-in user), so their commands count together.
  const places = new Map<string, SnapshotStartup[]>();
  for (const s of snapshot.startup) places.set(startupKey(s), [...(places.get(startupKey(s)) ?? []), s]);
  for (const [key, entries] of places) {
    const commands = [...new Set(entries.map((s) => s.command))].sort();
    const mark = createHmac('sha256', Buffer.from(before.salt, 'hex')).update(JSON.stringify(commands)).digest('hex');
    marks.set(key, mark);
    const s = entries[0]!;
    const old = before.seen.get(key);
    const lines = entries.flatMap((e) => e.commands ?? [e.command]);
    const hit = lines.reduce<ToolMatch | null>((found, line) => {
      if (found) return found;
      const start = startOf(line);
      return matchTool({ name: baseName(start), path: start, commandLine: line });
    }, null) ?? (s.source === 'startup-folder' ? matchTool({ name: baseName(s.location).replace(/\.(?:lnk|url|exe|cmd|bat)$/i, '') }) : null);
    const odd = new Set(lines.flatMap(oddities));
    const comparable = before.startupRead.has(s.area);
    const added = comparable && !old;
    const changed = old !== undefined && old.mark !== mark;
    if (!hit && odd.size === 0 && !added && !changed) { quiet.add(key); continue; }
    const program = s.program !== undefined ? programOf(`"${s.program.replace(/"/g, '')}"`) : s.source === 'registry' || s.source === 'service' ? programOf(s.command) : undefined;
    const d = draft(key, {
      kind: 'startup',
      title: `${hit ? `${hit.tool.name}: ` : ''}${s.source === 'registry' || s.source === 'task' ? s.location.slice(s.location.lastIndexOf('\\') + 1) : baseName(s.location)} (${STARTUP_PLACE[s.source] ?? s.source})`,
      location: program ?? s.location,
    });
    d.count = entries.length;
    if (hit) because(d, 'ai-tool-at-startup', 'An AI tool starts with the computer or at sign-in.');
    if (added) because(d, 'startup-added', 'It was added since the last check. Normal software does this too.');
    if (changed) because(d, 'startup-changed', 'It was changed since the last check. Updates of normal software do this too.');
    for (const code of odd) because(d, code, ODD_TEXT[code]!);
  }

  // ── installed ──
  for (const i of snapshot.installed) {
    const name = i.name.toLowerCase();
    const tool = AI_TOOLS.find((t) => {
      if (i.source === 'editor-extension') return t.extensions?.includes(name);
      if (i.source === 'command') return t.programs?.includes(name);
      return t.installed?.some((x) => name.startsWith(x.toLowerCase()) && !/^[a-z0-9]/.test(name.slice(x.length)));
    });
    if (!tool) continue;
    const key = `installed|${tool.id}`;
    // Already reported as running: remember it, so that it is not new once it stops.
    if (running.has(tool.id)) { quiet.add(key); continue; }
    const d = draft(key, { kind: 'installed', title: tool.name, location: i.location ?? i.name });
    because(d, 'ai-tool-installed', 'An AI tool is installed. It is not running now, as far as this check can see.');
  }

  // ── status ──
  const shown = new Map<string, SeenEntry['shown']>();
  const trust = new Map(before.trusted);
  const findings = [...drafts.values()].map(({ key, ...d }): DetectorFinding => {
    const id = digest(key).slice(0, 12);
    const old = before.seen.get(key);
    const changed = d.reasons.some((r) => r.code === 'startup-changed');
    const odd = d.reasons.filter((r) => SUSPICIOUS.has(r.code));
    const accepted = before.trusted.get(id);
    // A new reason for suspicion, or a changed command, needs a new look.
    // The mark also covers an entry that was removed and came back with another command.
    const trusted = accepted !== undefined && accepted.mark === marks.get(key) && odd.every((r) => accepted.reasons.includes(r.code));
    if (accepted !== undefined && accepted.mark !== marks.get(key)) trust.delete(id);
    const isNew = old === undefined || changed;
    if (old === undefined && !d.reasons.some((r) => r.code === 'startup-added')) d.reasons.push({ code: 'first-seen', text: 'This is the first check that saw it.' });
    const status: FindingStatus = odd.length > 0 && !trusted ? 'suspicious' : isNew && !trusted ? 'new' : 'known';
    const title = cleanText(d.title);
    shown.set(key, { title, reasons: d.reasons.map((r) => r.code) });
    return {
      ...d, id, status, trusted, firstSeen: old?.first ?? now, title,
      ...(d.location === undefined ? {} : { location: cleanText(d.location, 1_000) }),
      services: d.services.sort((a, b) => a.name.localeCompare(b.name)),
    };
  });
  const order: Record<FindingStatus, number> = { suspicious: 0, new: 1, known: 2 };
  findings.sort((a, b) => Number(a.trusted) - Number(b.trusted) || order[a.status] - order[b.status] || a.kind.localeCompare(b.kind) || a.title.localeCompare(b.title) || a.id.localeCompare(b.id));

  // ── what to remember ──
  const areaOf = new Map(snapshot.startup.map((s) => [startupKey(s), s.area]));
  const readNow = new Set(snapshot.startupAreas.read);
  const state: DetectorState = {
    v: 1, salt: before.salt, lastCheck: now, elevatedBefore: before.elevatedBefore || snapshot.elevated,
    startupRead: new Set([...before.startupRead, ...readNow]), seen: new Map(), trusted: trust,
  };
  for (const [key, e] of before.seen) {
    if (key.startsWith('startup|')) {
      // Gone, unless this check could not see it. A place that returns later is new again.
      if (e.area !== undefined && readNow.has(e.area) && (snapshot.elevated || !e.elevated)) continue;
    } else if (now - e.last > REMEMBER_MS) continue;
    state.seen.set(key, e);
  }
  for (const key of [...drafts.keys(), ...quiet]) {
    const old = before.seen.get(key);
    const mark = marks.get(key);
    const line = shown.get(key) ?? old?.shown;
    // Seen without administrator rights once means it can be seen without them.
    state.seen.set(key, { first: old?.first ?? now, last: now, elevated: snapshot.elevated && (old?.elevated ?? true), ...(areaOf.has(key) ? { area: areaOf.get(key)! } : {}), ...(mark === undefined ? {} : { mark }), ...(line === undefined ? {} : { shown: line }) });
  }

  const gaps = snapshot.gaps.map((g) => cleanText(g, 500));
  if (blocked.size > 0) gaps.push(cleanText(`${[...blocked].join(', ')}: blocked or redirected on this computer or network, so connections there are not recognised.`, 1_000));
  const notCompared = before.lastCheck === undefined ? [] : snapshot.startupAreas.read.filter((a) => !before.startupRead.has(a));
  if (notCompared.length > 0) gaps.push(cleanText(`This is the first check that could read these startup places in full, so it cannot tell what was added there: ${notCompared.join(', ')}.`, 1_000));
  const noPath = snapshot.processes.filter((p) => p.path === undefined).length;
  if (noPath > 0) gaps.push(`${noPath} of ${snapshot.processes.length} running programs belong to the system or to other users. Only their names could be checked.`);
  if (snapshot.elevated && !before.elevatedBefore && before.lastCheck !== undefined) gaps.push('This is the first check with administrator rights. It sees more than the earlier ones, so entries called new may be old.');
  return {
    report: {
      v: 1, platform: snapshot.platform, takenAt: now, firstCheck: before.lastCheck === undefined, ...(before.lastCheck === undefined ? {} : { previousCheck: before.lastCheck }),
      elevated: snapshot.elevated, findings, startupEntries: places.size, notCompared, failed: [...snapshot.failed], gaps, limits: [...LIMITS],
    },
    state,
  };
}

/**
 * Mark a finding of a remembered report as yours. It stays in the report as
 * `known`, until a new reason for suspicion appears or its startup command changes.
 *
 * @returns The new state and the finding's title, or `null` when no remembered report has this id.
 */
export function trustFinding(state: DetectorState, id: string): { state: DetectorState; title: string } | null {
  for (const [key, e] of state.seen) {
    if (e.shown && digest(key).slice(0, 12) === id) return { state: { ...state, trusted: new Map(state.trusted).set(id, { reasons: e.shown.reasons, ...(e.mark === undefined ? {} : { mark: e.mark }) }) }, title: cleanText(e.shown.title) };
  }
  return null;
}

/** Take back {@link trustFinding}. */
export function untrustFinding(state: DetectorState, id: string): DetectorState {
  const trusted = new Map(state.trusted);
  trusted.delete(id);
  return { ...state, trusted };
}

const day = (t: number): string => new Date(t).toISOString().slice(0, 10);

/** The report as plain text. */
export function formatDetectorReport(report: DetectorReport): string {
  const out: string[] = ['AI detector report', ''];
  const count = (s: FindingStatus): number => report.findings.filter((f) => f.status === s && !f.trusted).length;
  const yours = report.findings.filter((f) => f.trusted).length;
  if (report.failed.length > 0) out.push(`This check is not complete. Not fully read: ${report.failed.join(', ')}. See the end of the report.`, '');
  if (report.findings.length === 0) {
    out.push('Nothing known was found. This does not prove that there is no AI on this computer.');
  } else {
    out.push(`${count('suspicious')} suspicious, ${count('new')} new, ${count('known')} known${yours > 0 ? `, ${yours} marked as yours` : ''}.`);
  }
  if (report.firstCheck) out.push(`This is the first check, so it cannot tell which of the ${report.startupEntries} startup entries were added lately. The next check can.`);
  const head: Record<FindingStatus, string> = { suspicious: 'SUSPICIOUS (something does not fit; it can still be harmless)', new: 'NEW', known: 'KNOWN' };
  const show = (title: string, list: readonly DetectorFinding[]): void => {
    if (list.length === 0) return;
    out.push('', title);
    for (const f of list) {
      out.push(`  ${f.title}${f.count > 1 && (f.kind === 'running' || f.kind === 'connection') ? ` (${f.count} times)` : ''}  [${f.id}]`);
      if (f.location !== undefined) out.push(`    Where: ${f.location}`);
      if (f.services.length > 0) out.push(`    Connected to: ${f.services.map((s) => (s.certain ? s.name : `${s.name}, possibly (other websites can share the address)`)).join('; ')}`);
      for (const r of f.reasons) if (!(report.firstCheck && r.code === 'first-seen')) out.push(`    - ${r.text}`);
      out.push(`    First seen: ${day(f.firstSeen)}`);
    }
  };
  for (const s of ['suspicious', 'new', 'known'] as const) show(head[s], report.findings.filter((f) => f.status === s && !f.trusted));
  show('MARKED AS YOURS', report.findings.filter((f) => f.trusted));
  if (report.gaps.length > 0) out.push('', 'NOT LOOKED AT THIS TIME', ...report.gaps.map((g) => `  - ${g}`));
  out.push('', 'WHAT THIS CHECK CANNOT SEE', ...report.limits.map((l) => `  - ${l}`));
  return out.join('\n');
}
