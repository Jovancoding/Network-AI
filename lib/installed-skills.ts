/**
 * Installed skills: instructions, often with scripts, that AI tools load from
 * a folder. Lists them, remembers which ones a person has approved, and tells
 * which are new or have changed since. An approval covers every file of the
 * skill. `network-ai skills` shows the list, and the Claude Code hook asks
 * before a skill that is not approved is used ({@link SkillApprovals}).
 *
 * @module InstalledSkills
 */

import { createHash, randomBytes } from 'crypto';
import { closeSync, fstatSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, realpathSync, renameSync, statSync, unlinkSync, type Dirent } from 'fs';
import { homedir } from 'os';
import { basename, dirname, join, resolve } from 'path';
import { ValidationError } from './errors';
import { InputSanitizer } from '../security';
import { openForRead, readTextFile, writeFileNoLinks } from './safe-fs';

/** Folders in which common AI tools look for skills, in a project and in the home folder. */
export const SKILL_FOLDERS: readonly string[] = [
  '.claude/skills', '.agents/skills', '.github/skills', '.openclaw/skills', '.copilot/skills', '.cursor/skills',
  '.gemini/skills', '.codex/skills', '.codeium/windsurf/skills', '.windsurf/skills',
];

/** File name of the approvals, which the hook protects wherever it is kept. */
export const APPROVED_SKILLS_FILE = 'approved_skills.json';

/** A skill with more than this cannot be approved: checking it would hold up every use. */
const MAX_FILES = 5_000;
const MAX_BYTES = 100 * 1024 * 1024;
const MAX_DEPTH = 32;
/** Folders of a project that are searched for further `.claude/skills` */
const MAX_FOLDERS = 5_000;
const HEAD_BYTES = 16 * 1024;

/** `'unreadable'`: it cannot be checked, so an approval cannot cover it. */
export type SkillStatus = 'approved' | 'new' | 'changed' | 'unreadable';

/** One installed skill, or one custom command of Claude Code. */
export interface InstalledSkill {
  /** What an approval belongs to: where the skill really is, or for a plugin its name, which stays the same after an update */
  id: string;
  /** The name to show and to approve it by */
  name: string;
  /** Every name by which it may be started */
  names: string[];
  /** The folder, or the file of a command, with links resolved */
  path: string;
  /** Where AI tools find it */
  foundIn: string[];
  /** Whether Claude Code loads it */
  claude: boolean;
  /** It declares its name in a way that this module does not read, so it may have any name */
  oddName: boolean;
}

/** A skill with the result of the check. */
export interface CheckedSkill extends InstalledSkill {
  status: SkillStatus;
  /** For `'changed'`: the files that were added, changed, or removed since the approval */
  changedFiles: string[];
  /** For `'unreadable'`: why */
  problem?: string;
}

/** Where to look. */
export interface SkillPlaces {
  /** Folder in which the AI tool works; its parents up to the outermost repository count too (default: the current one) */
  cwd?: string;
  /** Folder in which it was started, when it may work elsewhere by now (default: `CLAUDE_PROJECT_DIR`) */
  startedIn?: string;
  /** Home folder (default: that of the user) */
  home?: string;
  /** Configuration folder of Claude Code (default: `CLAUDE_CONFIG_DIR`, or `.claude` in the home folder) */
  claudeConfigDir?: string;
}

/** `~/.network-ai/approved_skills.json`: one list per user, whatever folder an agent works in. */
export function defaultApprovedSkillsPath(): string {
  return join(homedir(), '.network-ai', APPROVED_SKILLS_FILE);
}

const said = (err: unknown): string => (err instanceof Error ? err.message : String(err));

function entriesOf(folder: string): Dirent[] {
  try {
    return readdirSync(folder, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1));
  } catch {
    return [];
  }
}

function isKind(path: string, kind: 'file' | 'folder'): boolean {
  try {
    const s = statSync(path);
    return kind === 'file' ? s.isFile() : s.isDirectory();
  } catch {
    return false;
  }
}

function realOf(path: string): string {
  try { return realpathSync.native(path); } catch { return resolve(path); }
}

/** The `name` in the front matter of a skill file. */
function declaredName(file: string): { name?: string; odd: boolean } {
  let head: string;
  try {
    const fd = openSync(file, 'r');
    try {
      const buffer = Buffer.alloc(HEAD_BYTES);
      head = buffer.toString('utf8', 0, readSync(fd, buffer, 0, HEAD_BYTES, 0));
    } finally {
      closeSync(fd);
    }
  } catch {
    return { odd: true };
  }
  const lines = head.replace(/^\uFEFF/, '').split(/\r\n|\r|\n/);
  if (lines[0].trim() !== '---') return { odd: false };
  const end = lines.findIndex((line, i) => i > 0 && line.trim() === '---');
  const top = lines.slice(1, end === -1 ? undefined : end);
  const named = top.filter((line) => /^name\s*:/.test(line));
  const plain = /^name\s*:\s*(["']?)([\w][\w .:/-]{0,127})\1\s*$/.exec(named[0] ?? '');
  // A quoted key, a key in braces, an alias, or a second name: YAML may read another name than this function.
  const odd = named.length > 1 || (named.length === 1 && !plain) || top.some((line) => /^\s*["'?{!&*]/.test(line)) || end === -1;
  return { ...(plain ? { name: plain[2].trim() } : {}), odd };
}

/**
 * Where a plugin keeps its skills or commands: the usual folder, and those
 * that its manifest names inside the plugin. Each with its part of the id.
 */
function declaredPlaces(folder: string, kind: 'skills' | 'commands'): [part: string, place: string][] {
  const places = new Map<string, string>([[resolve(folder, kind), '']]);
  let value: unknown;
  try {
    value = (JSON.parse(readFileSync(join(folder, '.claude-plugin', 'plugin.json'), 'utf8')) as Record<string, unknown> | null)?.[kind];
  } catch { /* has none */ }
  // A path, a list of paths, or commands by name: { "go": { "source": "./go.md" } }
  const list = typeof value === 'string' ? [value] : value !== null && typeof value === 'object' ? Object.values(value).map((v: unknown) => (v as { source?: unknown } | null)?.source ?? v) : [];
  for (const path of list.slice(0, 100)) {
    if (typeof path !== 'string') continue;
    const place = resolve(folder, path);
    if (!places.has(place) && InputSanitizer.isPathInside(folder, place)) places.set(place, ` ${path}`);
  }
  return [...places].map(([place, part]) => [part, place]);
}

/** The installed plugins of Claude Code: `name@marketplace`, and where each is installed. */
function installedPlugins(configDir: string): [key: string, installs: unknown][] {
  try {
    const list = (JSON.parse(readFileSync(join(configDir, 'plugins', 'installed_plugins.json'), 'utf8')) as { plugins?: unknown } | null)?.plugins;
    return list !== null && typeof list === 'object' ? Object.entries(list) : [];
  } catch {
    return [];
  }
}

function configDirOf(places: SkillPlaces): string {
  return resolve(places.claudeConfigDir ?? (process.env['CLAUDE_CONFIG_DIR'] || join(places.home ?? homedir(), '.claude')));
}

class Collector {
  readonly found = new Map<string, InstalledSkill>();

  add(path: string, marker: string, place: string, names: string[], options: { claude: boolean; id?: string; prefix?: string }): void {
    const real = realOf(path);
    const id = options.id ?? real;
    const declared = declaredName(marker);
    const own = declared.name === undefined ? names : [...names, declared.name];
    const all = own.map((n) => `${options.prefix ?? ''}${n}`);
    const known = this.found.get(id);
    if (known) {
      known.names = [...new Set([...known.names, ...all])];
      known.foundIn = [...new Set([...known.foundIn, place])];
      known.claude ||= options.claude;
      return;
    }
    this.found.set(id, { id, name: all[0], names: [...new Set(all)], path: real, foundIn: [place], claude: options.claude, oddName: declared.odd });
  }

  /** The skills in a folder such as `.claude/skills`. */
  skills(place: string, options: { claude: boolean; idPrefix?: string; prefix?: string }): void {
    for (const entry of entriesOf(place)) {
      const folder = join(place, entry.name);
      const marker = join(folder, 'SKILL.md');
      if (isKind(marker, 'file')) this.add(folder, marker, place, [entry.name], { ...options, ...(options.idPrefix ? { id: `${options.idPrefix}${entry.name}` } : {}) });
    }
  }

  /** The files in a folder such as `.claude/commands`; a file in a subfolder is started as `subfolder:name`. */
  commands(place: string, options: { idPrefix?: string; prefix?: string } = {}, below: readonly string[] = []): void {
    if (below.length > 8) return;
    for (const entry of entriesOf(join(place, ...below))) {
      const path = join(place, ...below, entry.name);
      if (/\.md$/i.test(entry.name) && isKind(path, 'file')) {
        const name = entry.name.slice(0, -3);
        this.add(path, path, place, [[...below, name].join(':'), name], { claude: true, prefix: options.prefix, ...(options.idPrefix ? { id: `${options.idPrefix}${[...below, name].join('/')}` } : {}) });
      } else if (entry.isDirectory()) {
        this.commands(place, options, [...below, entry.name]);
      }
    }
  }

  /** What an installed plugin brings with it. */
  plugins(configDir: string): void {
    for (const [key, installs] of installedPlugins(configDir)) {
      for (const install of Array.isArray(installs) ? installs : [installs]) {
        const { installPath: folder, scope, projectPath } = (install ?? {}) as Record<string, unknown>;
        if (typeof folder !== 'string' || folder === '') continue;
        // The same plugin can be installed for the user and for a project, in two versions.
        const plugin = ['plugin', key, scope, projectPath].filter((part) => typeof part === 'string').join(' ');
        const short = key.split('@')[0];
        const prefix = `${short}:`;
        for (const [part, place] of declaredPlaces(folder, 'skills')) {
          this.skills(place, { claude: true, idPrefix: `${plugin} skill${part} `, prefix });
          const marker = join(place, 'SKILL.md');
          if (isKind(marker, 'file')) this.add(place, marker, folder, [basename(place), short], { claude: true, id: `${plugin} skill${part}`, prefix });
        }
        for (const [part, place] of declaredPlaces(folder, 'commands')) {
          if (isKind(place, 'file')) this.add(place, place, folder, [basename(place).replace(/\.md$/i, '')], { claude: true, id: `${plugin} command${part}`, prefix });
          else this.commands(place, { idPrefix: `${plugin} command${part} `, prefix });
        }
        const marker = join(folder, 'SKILL.md');
        if (isKind(marker, 'file')) this.add(folder, marker, folder, [short], { claude: true, id: plugin, prefix });
      }
    }
  }
}

/** `cwd` and its parents up to the outermost repository, because a repository can lie in another one; without one, only `cwd`. */
function projectFolders(cwd: string): { folders: string[]; repositories: string[] } {
  const folders = [resolve(cwd)];
  const repositories: string[] = [];
  let count = 1;
  for (;;) {
    const last = folders[folders.length - 1];
    try {
      statSync(join(last, '.git'));
      count = folders.length;
      repositories.push(last);
    } catch { /* no repository starts here */ }
    const parent = dirname(last);
    if (parent === last || folders.length > 64) return { folders: folders.slice(0, count), repositories };
    folders.push(parent);
  }
}

/** Whether `folder` is `other` or one of its parents. */
function isInside(folder: string, other: string): boolean {
  return folder === other || InputSanitizer.isPathInside(folder, other);
}

/** Skills that Claude Code loads when it works in a subfolder of the project. */
function nested(collector: Collector, root: string): void {
  const queue = [root];
  for (let i = 0; i < queue.length && i < MAX_FOLDERS; i++) {
    if (i > 0) {
      collector.skills(join(queue[i], '.claude', 'skills'), { claude: true });
      collector.commands(join(queue[i], '.claude', 'commands'));
    }
    for (const entry of entriesOf(queue[i])) {
      if (entry.isDirectory() && entry.name !== 'node_modules' && !entry.name.startsWith('.')) queue.push(join(queue[i], entry.name));
    }
  }
}

/**
 * The skills that AI tools find in a project and in the home folder, and the
 * custom commands and plugins of Claude Code. Reads only. Skills that a
 * program has built in, that an organization installs, or that are only named
 * on the command line of an AI tool are not in the list.
 */
export function listInstalledSkills(places: SkillPlaces = {}): InstalledSkill[] {
  const home = resolve(places.home ?? homedir());
  const configDir = configDirOf(places);
  const collector = new Collector();
  const projects = [places.cwd ?? process.cwd(), places.startedIn ?? process.env['CLAUDE_PROJECT_DIR']]
    .filter((folder): folder is string => typeof folder === 'string' && folder !== '').map(projectFolders);
  const project = [...new Set(projects.flatMap((p) => p.folders))];
  for (const root of new Set([...project, home])) {
    for (const folder of SKILL_FOLDERS) collector.skills(join(root, ...folder.split('/')), { claude: folder === '.claude/skills' });
  }
  for (const root of project) collector.commands(join(root, '.claude', 'commands'));
  collector.skills(join(configDir, 'skills'), { claude: true });
  collector.skills(join(configDir, 'skills', 'synced'), { claude: true, prefix: 'anthropic-skills:' });
  collector.commands(join(configDir, 'commands'));
  collector.plugins(configDir);
  // Not from the home folder: that would search everything the user has.
  const roots = projects.flatMap(({ folders, repositories }) => {
    const searched = (repositories.length > 0 ? repositories : folders.slice(0, 1)).filter((root) => !isInside(root, home));
    // The innermost first, and then the outermost, which may be too large to be searched completely.
    return [...searched.slice(0, 1), ...searched.slice(-1)];
  });
  for (const root of new Set(roots)) nested(collector, root);
  return [...collector.found.values()];
}

/** The hash of every file of a skill by its path in it. Follows links, because AI tools do too. */
function hashesOf(root: string): Map<string, string> {
  const hashes = new Map<string, string>();
  let bytes = 0;
  const visit = (path: string, name: string, above: readonly string[]): void => {
    const real = realpathSync.native(path);
    if (isKind(real, 'folder')) {
      if (above.includes(real)) { hashes.set(`${name}/`, 'contains itself'); return; }
      if (above.length > MAX_DEPTH) throw new Error('its folders are nested too deeply');
      for (const entry of readdirSync(real)) visit(join(real, entry), name === '' ? entry : `${name}/${entry}`, [...above, real]);
      return;
    }
    const fd = openForRead(real, { refuseHardLinks: false });
    try {
      bytes += fstatSync(fd).size;
      if (hashes.size >= MAX_FILES || bytes > MAX_BYTES) throw new Error(`it has more than ${MAX_FILES} files or ${MAX_BYTES / 1024 / 1024} MB`);
      hashes.set(name === '' ? basename(real) : name, createHash('sha256').update(readFileSync(fd)).digest('hex'));
    } finally {
      closeSync(fd);
    }
  };
  visit(root, '', []);
  return hashes;
}

/** A name as it is compared: Claude Code also takes `/name`. */
function foldName(name: string): string {
  return name.trim().replace(/^\//, '').normalize('NFC').toLowerCase();
}

interface Approval {
  approvedAt: string;
  files: Record<string, string>;
}

/** What a person has approved, in a file. */
export class SkillApprovals {
  private approvals: Map<string, Approval> | null;

  /**
   * @param path - The file (default {@link defaultApprovedSkillsPath})
   * @throws {Error} When the file is there but cannot be read
   */
  constructor(private readonly path: string = defaultApprovedSkillsPath()) {
    if (typeof path !== 'string' || path === '') throw new ValidationError('the path of the approved skills must be a non-empty string');
    this.approvals = load(path);
  }

  /** Whether a person has approved skills on this computer. Before that, nothing asks about the use of skills. */
  get started(): boolean {
    return this.approvals !== null;
  }

  /** Compare a skill with its approval. */
  check(skill: InstalledSkill): CheckedSkill {
    let now: Map<string, string>;
    try {
      now = hashesOf(skill.path);
    } catch (err) {
      return { ...skill, status: 'unreadable', changedFiles: [], problem: said(err) };
    }
    const approval = this.approvals?.get(skill.id);
    if (!approval) return { ...skill, status: 'new', changedFiles: [] };
    const before = new Map(Object.entries(approval.files));
    const changedFiles = [...new Set([...now.keys(), ...before.keys()])].filter((f) => now.get(f) !== before.get(f)).sort();
    return { ...skill, status: changedFiles.length === 0 ? 'approved' : 'changed', changedFiles };
  }

  /**
   * Approve skills as they are now, and save that. With an empty list, only the checks start.
   *
   * @returns The skills that could not be approved
   * @throws {Error} When the file cannot be written
   */
  approve(skills: readonly InstalledSkill[]): CheckedSkill[] {
    const next = new Map(this.approvals ?? []);
    const refused: CheckedSkill[] = [];
    for (const skill of skills) {
      try {
        next.set(skill.id, { approvedAt: new Date().toISOString(), files: Object.fromEntries(hashesOf(skill.path)) });
      } catch (err) {
        refused.push({ ...skill, status: 'unreadable', changedFiles: [], problem: said(err) });
      }
    }
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    // Written aside first, so that a crash cannot leave half a file.
    const aside = `${this.path}.${randomBytes(6).toString('hex')}.tmp`;
    try {
      writeFileNoLinks(aside, `${JSON.stringify({ version: 1, skills: Object.fromEntries(next) }, null, 1)}\n`, 0o600);
      renameSync(aside, this.path);
    } catch (err) {
      try { unlinkSync(aside); } catch { /* not written */ }
      throw err;
    }
    this.approvals = next;
    return refused;
  }

  /** Forget every approval, which also ends the checks. Works for a damaged file too. */
  static reset(path: string = defaultApprovedSkillsPath()): void {
    try {
      unlinkSync(path);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
    }
  }

  /**
   * Whether `name` belongs to an installed plugin but is not in the list, for
   * example because only the marketplace names its place.
   */
  isHiddenPluginSkill(name: string, places: SkillPlaces = {}): boolean {
    const wanted = foldName(name);
    const names = listInstalledSkills(places).flatMap((s) => s.names).map(foldName);
    return this.started && !names.includes(wanted) && installedPlugins(configDirOf(places)).some(([key]) => wanted.startsWith(foldName(`${key.split('@')[0]}:`)));
  }

  /**
   * The skill that Claude Code would start under `name`, if a person has to
   * approve it first; otherwise `null`, also for a name that is not in the list.
   */
  needsApproval(name: string, places: SkillPlaces = {}): CheckedSkill | null {
    if (!this.started) return null;
    const wanted = foldName(name);
    // `apps/web:deploy` is the skill `deploy` of the folder `apps/web`.
    const colon = wanted.indexOf(':');
    const inFolder = wanted.slice(0, Math.max(colon, 0)).includes('/') ? wanted.slice(colon + 1) : null;
    const skills = listInstalledSkills(places).filter((s) => s.claude);
    const named = skills.filter((s) => s.names.some((n) => foldName(n) === wanted || foldName(n) === inFolder));
    // One that hides its name could have this one.
    for (const skill of new Set([...named, ...skills.filter((s) => s.oddName)])) {
      const checked = this.check(skill);
      if (checked.status !== 'approved') return checked;
    }
    return null;
  }
}

function load(path: string): Map<string, Approval> | null {
  let text: string;
  try {
    text = readTextFile(path);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw new Error(`The list of approved skills cannot be read (${said(err)})`);
  }
  const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
  let parsed: unknown;
  try { parsed = JSON.parse(text); } catch { /* reported below */ }
  const skills = isRecord(parsed) && parsed['version'] === 1 ? parsed['skills'] : undefined;
  if (!isRecord(skills) || !Object.values(skills).every((a) => isRecord(a) && isRecord(a['files']))) throw new Error('The list of approved skills is damaged');
  return new Map(Object.entries(skills)) as unknown as Map<string, Approval>;
}
