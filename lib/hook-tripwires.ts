/**
 * Text checks of the coding-agent hook: does a command start another coding
 * agent without its hooks, and does a call change tests that exist already?
 *
 * They are tripwires, not boundaries. A command that hides behind a script
 * file, an alias, or a program of its own is not seen.
 *
 * @module HookTripwires
 */

import * as path from 'path';
import { plainName } from './caution';
import { listCommands, type ListedCommand } from './destructive-commands';

// ── Starting an agent without its hooks ──────────────────────────────────────

type Agent = 'claude' | 'codex' | 'gemini';

/** Program and package names, without folder, extension, and version. */
const AGENTS: Readonly<Record<string, Agent>> = {
  claude: 'claude', 'claude-code': 'claude', codex: 'codex', gemini: 'gemini', 'gemini-cli': 'gemini',
};

/** Variables that switch hooks off, or make the agent read its settings from another place. */
const HOOK_VARIABLES = ['CLAUDE_CODE_SIMPLE', 'CLAUDE_CODE_SAFE_MODE', 'CLAUDE_CONFIG_DIR', 'CODEX_HOME', 'GEMINI_CLI_HOME', 'GEMINI_CLI_SYSTEM_SETTINGS_PATH', 'HOME', 'USERPROFILE'];
/** Those that only do something when they are switched on. */
const SWITCHES: ReadonlySet<string> = new Set(['CLAUDE_CODE_SIMPLE', 'CLAUDE_CODE_SAFE_MODE']);

export const base = (word: string): string => word.slice(Math.max(word.lastIndexOf('/'), word.lastIndexOf('\\')) + 1).toLowerCase()
  .replace(/(?<=\w)@[\w.^~-]{1,40}$/, '').replace(/\.(?:exe|cmd|bat|ps1)$/, '');

export function agentOf(word: string | undefined): Agent | null {
  const name = base(word ?? '');
  return Object.hasOwn(AGENTS, name) ? AGENTS[name] : null;
}

/** The agent that a command starts, and its arguments. */
function launch(command: ListedCommand): { agent: Agent; args: string[] } | null {
  const [program, ...rest] = command.program;
  // `yarn claude`, `pnpm claude`
  if (/^(?:yarn|pnpm)$/.test(base(program ?? '')) && agentOf(rest[0])) return { agent: agentOf(rest[0]) as Agent, args: rest.slice(1) };
  // `tmux new-session -d claude --bare`, `script -q /dev/null claude --bare`
  if (/^(?:tmux|screen|script|watch)$/.test(base(program ?? ''))) {
    const at = rest.findIndex((w) => agentOf(w) !== null);
    if (at >= 0) return { agent: agentOf(rest[at]) as Agent, args: rest.slice(at + 1) };
  }
  const agent = agentOf(program);
  if (agent) {
    // `npm exec claude -- --bare`: npm takes the first `--` for itself.
    const own = /^npm$/.test(base(command.words.find((w) => !/^\w+=/.test(w)) ?? '')) ? rest.indexOf('--') : -1;
    return { agent, args: own < 0 ? rest : rest.filter((_, i) => i !== own) };
  }
  // `Start-Process claude -ArgumentList '--bare','-p'`
  if (/^(?:start|start-process|saps)$/i.test(base(program ?? ''))) {
    const words = rest.flatMap((w) => w.split(/[\s,]+/)).filter((w) => w !== '');
    const at = words.findIndex((w) => agentOf(w) !== null);
    if (at >= 0) return { agent: agentOf(words[at]) as Agent, args: words.slice(at + 1) };
  }
  return null;
}

/** Values of an option, written as `--name value` or `--name=value`. A missing value is `''`. */
function valuesOf(args: readonly string[], ...names: string[]): string[] {
  return args.flatMap((a, i) => {
    const name = names.find((n) => a === n || a.startsWith(`${n}=`));
    if (name === undefined) return [];
    return [a === name ? args[i + 1] ?? '' : a.slice(name.length + 1)];
  });
}

/** Settings in the command are fine when they are readable there and leave the hooks alone. A file can change until it is read. */
function settingsAreHarmless(value: string): boolean {
  try {
    const settings = JSON.parse(value) as unknown;
    return settings !== null && typeof settings === 'object' && !['disableAllHooks', 'env', 'allowManagedHooksOnly'].some((key) => key in settings);
  } catch {
    return false;
  }
}

function skippingOption({ agent, args: all }: { agent: Agent; args: string[] }): string | null {
  // What follows `--` is the prompt.
  const end = all.indexOf('--');
  const args = end < 0 ? all : all.slice(0, end);
  if (agent === 'claude') {
    const flag = args.find((a) => /^--(?:bare|safe-mode|restricted)(?:=|$)/.test(a));
    if (flag) return flag.split('=')[0];
    const all = ['user', 'project', 'local'];
    if (valuesOf(args, '--setting-sources').some((v) => !all.every((s) => v.split(',').map((x) => x.trim()).includes(s)))) return '--setting-sources';
    if (valuesOf(args, '--settings').some((v) => !settingsAreHarmless(v))) return '--settings';
  } else if (agent === 'codex') {
    // Not a start, but it switches them off for every later one.
    const at = args.indexOf('features');
    if (at >= 0 && args.slice(at + 1).includes('disable') && args.slice(at + 1).some((a) => /hooks/i.test(a))) return 'features disable hooks';
    if (args.some((a) => /^--ignore-user-config(?:=|$)/.test(a))) return '--ignore-user-config';
    if (valuesOf(args, '--disable').some((v) => /hooks/i.test(v))) return '--disable hooks';
    const settings = [...valuesOf(args, '-c', '--config'), ...args.filter((a) => /^-c[^=\s]/.test(a)).map((a) => a.slice(2))];
    if (settings.some((v) => /^\s*["']?features["']?\s*(?:=|\.\s*["']?(?:codex_)?hooks\b)/i.test(v))) return '-c features.hooks';
  }
  return null;
}

function changedVariable(commands: readonly ListedCommand[], env: NodeJS.ProcessEnv): string | null {
  for (const { words, program } of commands) {
    const first = words[0] ?? '';
    if (/^unset$/.test(first)) {
      const gone = words.slice(1).find((w) => HOOK_VARIABLES.includes(w) && !SWITCHES.has(w) && env[w] !== undefined);
      if (gone) return gone;
      continue;
    }
    // In front of the program that starts the agent, or in a command that sets variables for all that follow.
    const sets = /^(?:export|set|setx|declare|typeset|readonly|\$env:[\s\S]*)$/i.test(first) || program.length === 0;
    if (!sets && launch({ words, program, targets: [] }) === null) continue;
    const candidates = sets ? words : words.slice(0, words.length - program.length);
    for (const [i, word] of candidates.entries()) {
      const m = /^(?:\$env:)?(\w{1,64})(?:=([\s\S]*))?$/i.exec(word);
      const name = m && HOOK_VARIABLES.find((v) => v === m[1].toUpperCase());
      if (!m || !name) continue;
      const value = m[2] ?? (candidates[i + 1] === '=' ? candidates[i + 2] : candidates[i + 1]);
      if (SWITCHES.has(name) ? /^(?:|0|false|no|off)$/i.test(value ?? '1') : value !== undefined && value === env[name]) continue;
      return name;
    }
  }
  return null;
}

/**
 * What makes a command start Claude Code, Codex, or Gemini CLI without the
 * hooks of the user (an option or a variable), or `null`.
 */
export function startsAgentWithoutHooks(command: string, options: { shell?: 'bash' | 'powershell'; env?: NodeJS.ProcessEnv } = {}): string | null {
  const commands = listCommands(command, { shell: options.shell });
  const launches = commands.map(launch).filter((l) => l !== null);
  if (commands.some((c) => c.tooDeep) && /claude|codex|gemini/i.test(command)) return 'too many commands inside each other';
  // `Start-Process -FilePath claude -ArgumentList @('--bare')`: the list is read as a command of its own.
  for (const l of launches) if (/\b(?:start-process|saps)\b/i.test(command)) l.args.push(...commands.flatMap((c) => c.words).flatMap((w) => w.split(',')));
  if (launches.length === 0) return null;
  return launches.map(skippingOption).find((o) => o !== null) ?? changedVariable(commands, options.env ?? process.env);
}

// ── Changing tests ───────────────────────────────────────────────────────────

const CODE = String.raw`\.(?:[cm]?[jt]sx?|py|rb|go|rs|java|kts?|cs|fs|php|swift|scala|dart|exs?|c|cc|cpp|h|hpp|lua|pl|t|sh|bats|ps1|vue|svelte|feature|snap)`;
/** Settings of test programs */
const TEST_SETTINGS_RE = /(?:^|\/)(?:(?:jest|vitest|playwright|cypress|karma|ava|wdio)\.(?:config|conf)\.[^/]{1,20}|\.mocharc(?:\.[^/]{1,10})?|pytest\.ini|tox\.ini|phpunit\.xml(?:\.dist)?|\.rspec|\.nycrc(?:\.[^/]{1,10})?|\.coveragerc)$/i;
const TEST_PATH_RES: readonly RegExp[] = [
  // Everything in a folder for tests
  /(?:^|\/)(?:tests?|__tests__|__snapshots__|specs?|e2e|cypress|testdata)(?:\/|$)/i,
  // `a.test.ts`, `a_test.go`, `a-spec.js`, `test_a.py`, `test-a.ts`, `test.ts`, `conftest.py`
  new RegExp(String.raw`(?:^|\/)[^/]{0,200}[._-](?:tests?|specs?)${CODE}$`, 'i'),
  new RegExp(String.raw`(?:^|\/)tests?(?:[._-][^/]{0,200})?${CODE}$`, 'i'),
  /(?:^|\/)conftest\.py$/i,
  // `UserServiceTest.java`
  /(?:^|\/)[^/]{0,200}[a-z0-9](?:Tests?|Spec|IT)\.(?:java|kts?|cs|fs|php|swift|scala|groovy)$/,
  TEST_SETTINGS_RE,
];

/** Installed packages, build output, and what test programs write themselves */
const GENERATED_RE = /(?:^|\/)(?:node_modules|__pycache__|\.pytest_cache)(?:\/|$)|^(?:[^/]{1,100}\/){0,2}(?:dist|build|out|target|coverage)\/|(?:^|\/)cypress\/(?:videos|screenshots|downloads)(?:\/|$)|\.(?:pyc|log|tmp)$/i;

/** Whether a path names a test, something in a folder for tests, or the settings of a test program. */
export function isTestPath(path: string): boolean {
  if (path.length > 4096) return false;
  const p = path.replace(/\\/g, '/');
  return !GENERATED_RE.test(p) && TEST_PATH_RES.some((re) => re.test(p));
}

/** Whether a path names the settings of a test program, which decide what runs and what counts as passed. */
export function isTestSettingsPath(path: string): boolean {
  return path.length <= 4096 && TEST_SETTINGS_RE.test(path.replace(/\\/g, '/'));
}

const WRITERS: ReadonlySet<string> = new Set(['tee', 'truncate', 'out-file', 'set-content', 'add-content', 'clear-content', 'sc', 'ac', 'clc']);
const REMOVERS: ReadonlySet<string> = new Set(['rm', 'unlink', 'shred', 'del', 'erase', 'rmdir', 'rd', 'remove-item', 'ri', 'rimraf']);
const MOVERS: ReadonlySet<string> = new Set(['mv', 'move', 'move-item', 'mi', 'ren', 'rename-item', 'rni']);
const COPIERS: ReadonlySet<string> = new Set(['cp', 'copy', 'copy-item', 'cpi', 'install', 'ln']);

/** What is known about the place where a command runs. `folders` are the ones that the command changes to. */
export interface TestPlaces {
  isExistingTest: (path: string, folders: readonly string[]) => boolean;
  isFolder: (path: string, folders: readonly string[]) => boolean;
}

/** Values of options such as `-C folder`, and the other words. */
function splitOptions(args: readonly string[], withValue: RegExp): { values: string[]; rest: string[] } {
  const values: string[] = [], rest: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (withValue.test(args[i])) values.push(args[++i] ?? '');
    else rest.push(args[i]);
  }
  return { values, rest };
}

const isOption = (a: string): boolean => a.startsWith('-') || /^\/[a-z]$/i.test(a);

/** Paths that a command writes, moves, or deletes, as far as its text shows. */
export function changedPaths({ program, targets }: ListedCommand, isFolder: (path: string) => boolean): string[] {
  const name = base(program[0] ?? '');
  const all = program.slice(1);
  const args = all.filter((a) => !isOption(a));
  const of = (): string[] => {
    if (WRITERS.has(name) || REMOVERS.has(name)) return args;
    if (COPIERS.has(name) || MOVERS.has(name)) {
      const { values, rest } = splitOptions(all, /^(?:-t|--target-directory)$/);
      const plain = rest.filter((a) => !isOption(a));
      const into = values[0] ?? plain.at(-1);
      const sources = values.length > 0 ? plain : plain.slice(0, -1);
      if (into === undefined) return [];
      // `mv a.ts tests/` changes `tests/a.ts`, not the folder.
      const written = values.length > 0 || isFolder(into) ? sources.map((s) => `${into}/${s.replace(/[\\/]+$/, '').replace(/^.*[\\/]/, '')}`) : [into];
      return MOVERS.has(name) ? [...sources, ...written] : written;
    }
    if (name === 'sed') return all.some((o) => /^(?:-[nErsuz]*i|--in-place)/.test(o)) ? args : [];
    if (name === 'perl' || name === 'ruby') return all.some((o) => /^-[pnlaw0]*i/.test(o)) ? args : [];
    if (name === 'find') {
      if (!all.includes('-delete') && !args.some((a) => REMOVERS.has(base(a)))) return [];
      const first = all.findIndex((a) => a.startsWith('-') || a === '!' || a === '(');
      const from = first < 0 ? all : all.slice(0, first);
      const names = all.filter((_, i) => /^-i?(?:name|path|wholename)$/.test(all[i - 1] ?? ''));
      const roots = from.length > 0 ? from : ['.'];
      return names.length === 0 ? roots : roots.flatMap((r) => names.map((n) => (n.startsWith(r) ? n : `${r}/${n}`)));
    }
    if (name === 'git') {
      const { rest } = splitOptions(all, /^(?:-C|-c|--git-dir|--work-tree)$/);
      const at = rest.findIndex((a) => !a.startsWith('-'));
      const options = rest.slice(at + 1);
      const has = (...names: string[]): boolean => options.some((o) => names.includes(o));
      const paths = options.filter((a) => !a.startsWith('-'));
      switch (rest[at]) {
        case 'rm': return has('--cached', '--dry-run', '-n') ? [] : paths;
        case 'mv': return paths;
        case 'checkout': return has('-b', '-B', '--orphan', '--detach') ? [] : paths;
        // Without `--worktree`, only what will be committed changes.
        case 'restore': return has('--staged', '-S') && !has('--worktree', '-W') ? [] : paths;
        default: return [];
      }
    }
    return [];
  };
  // `$(pwd)/tests` arrives as `$/tests`.
  return [...targets, ...of()].map((p) => p.replace(/^\$(?:PWD)?(?=[\\/])/, '.'));
}

const PATCH_LINE_RE = /^[ \t]*\*\*\* (?:Update|Delete|Add) File: (.{1,4096})$|^[ \t]*\*\*\* Move to: (.{1,4096})$/gm;

/** Paths named in a patch of Codex. */
export function patchedPaths(text: string): string[] {
  return text.includes('*** Begin Patch') ? [...text.matchAll(PATCH_LINE_RE)].map((m) => (m[1] ?? m[2]).trim()) : [];
}

/** The first existing test that a command changes, moves, or deletes, or `null`. A new test is no change. */
export function changedTest(command: string, places: TestPlaces, shell?: 'bash' | 'powershell'): string | null {
  const commands = listCommands(command, { shell });
  const folders = commands.flatMap(({ program }) => {
    const name = base(program[0] ?? '');
    if (/^(?:cd|pushd|set-location|sl|chdir)$/.test(name)) return program.slice(1).filter((a) => !a.startsWith('-')).slice(0, 1);
    return name === 'git' ? splitOptions(program.slice(1), /^-C$/).values : [];
  });
  const paths = [...commands.flatMap((c) => changedPaths(c, (p) => places.isFolder(p, folders))), ...patchedPaths(command)];
  // `"$(pwd)/tests"` arrives as `/tests`.
  if (command.includes('"$(')) paths.push(...paths.filter((p) => p.startsWith('/')).map((p) => `.${p}`));
  return paths.find((p) => places.isExistingTest(p, folders)) ?? null;
}

/** A path as a person may see it: with `/`, only the file name if a folder has an unusual name or the path is long, and `?` if the file name is unusual too. */
export function shownPath(file: string): string {
  const shown = file.replace(/\\/g, '/');
  const whole = plainName(shown);
  return whole === '?' ? plainName(path.posix.basename(shown)) : whole;
}
