/**
 * Ties the approval of a command to the files it runs.
 *
 * A person approves `node build.js` for what `build.js` holds at that moment.
 * Without this check, an agent that may write in the working directory could
 * change the script while the question is open, and the changed one would run.
 *
 * Covered are the program, the scripts that the command line names (for a
 * program we do not know: the ones it names by a usual ending), and the file
 * a package or task runner takes its commands from (`package.json`,
 * `Makefile`). Files that a script loads by itself are not covered, and there
 * is a short moment between the check and the start of the program. Network
 * paths on Windows and commands put together at run time are not covered. For an
 * agent you do not trust, run commands in a sandbox as well.
 *
 * @module ApprovedScripts
 */

import { createHash } from 'crypto';
import { closeSync, constants, fstatSync, openSync, readdirSync, readFileSync, readSync, statSync, type BigIntStats } from 'fs';
import { dirname, join, relative, resolve } from 'path';
import { isOpenEndedProgram, isLauncher, programName } from './command-policy';
import { resolveProgram } from './program-path';
import { isRealPathInside, realPathOf } from './safe-fs';

/** A file that a command runs, as shown for approval. */
export interface ApprovedScript {
  /** Absolute path */
  path: string;
  /** SHA-256 of its content */
  sha256: string;
}

/** Where a command runs. */
export interface CommandContext {
  cwd: string;
  /** Files in here are compared by content; a program elsewhere by its place, size, and times. */
  basePath: string;
  env?: NodeJS.ProcessEnv;
  /** Directory name that stands for `cwd` in the command, as in a sandbox */
  mountedAs?: string;
}

/** What {@link recordScripts} found: every file with a mark of its state. */
export type ScriptRecord = ReadonlyMap<string, string>;

const HASHED = 'sha256:';
const ABSENT = 'absent';
/** A larger file is compared by its place, size, and times: reading it would hold up everything else. */
const MAX_HASHED = 64 * 1024 * 1024;

/** Files in a directory that decide what a runner does there. */
const RUNNER_FILES: readonly (readonly [RegExp, readonly string[]])[] = [
  [/^(?:npm|npx|pnpm|pnpx|yarn|yarnpkg|bun|bunx|corepack)$/, ['package.json']],
  [/^(?:make|gmake|nmake)$/, ['GNUmakefile', 'makefile', 'Makefile']],
  [/^just$/, ['justfile', 'Justfile', '.justfile']],
  [/^rake$/, ['Rakefile', 'rakefile', 'Rakefile.rb', 'rakefile.rb']],
  [/^cargo$/, ['Cargo.toml', 'build.rs']],
  [/^gradle$/, ['build.gradle', 'build.gradle.kts', 'settings.gradle', 'settings.gradle.kts']],
  [/^mvn$/, ['pom.xml']],
];
const PACKAGE_RUNNER = RUNNER_FILES[0]![0];
const NODE_LIKE = /^(?:node|nodejs|deno|bun|tsx|ts-node)(?:-?[\d.]+)?$/;
const PYTHON = /^(?:pythonw?|pyw?|pypy)(?:-?[\d.]+)?(?:-dbg)?$/;
/** Programs that start others, but whose arguments are not scripts that an agent could swap. */
const NOT_SCRIPTED = /^(?:git|docker|podman|kubectl|nerdctl|vim?|nvim|emacs|ed|ex)$/;
/** Words that come before the script: `deno run x.ts`, `go run x.go`. */
const SUBCOMMAND = /^(?:run|exec|x|watch|test|start|tool|dlx)$/;
/** Files that some program runs, told by their name. */
const SCRIPT_ENDING = /\.(?:[cm]?[jt]s|[jt]sx|go|pyw?|pyz|sh|bash|zsh|fish|ps1|bat|cmd|vbs|wsf|rb|pl|php|lua|tcl|r|jl|groovy|jar|exe|com)$/i;
const NODE_ENDINGS = ['.js', '.cjs', '.mjs', '.json', '.ts', '.cts', '.mts', '.tsx'];

function isFile(path: string): boolean {
  try { return statSync(path).isFile(); } catch { return false; }
}
function namesIn(dir: string): string[] {
  try { return readdirSync(dir); } catch { return []; }
}
function isDirectory(path: string): boolean {
  try { return statSync(path).isDirectory(); } catch { return false; }
}

/** Options that move a launcher to another directory: `env -C dir`, `sudo -D dir`. */
const CHANGES_DIRECTORY = /^(?:-C|-D|--chdir)$/;
const WINDOWS_HOST = /^(?:cmd|cscript|wscript|mshta|forfiles)$/;
const SHELL = /^(?:(?:ba|z|da|k|mk|pdk|a)?sh|env)$/;

/** Network paths are not opened before a person has agreed: on Windows that alone signs in to the other computer. */
function isRemote(path: string, basePath: string): boolean {
  return process.platform === 'win32' && /^[\\/]{2}/.test(path) && !/^[\\/]{2}/.test(basePath);
}

/** Kernel files such as `/proc/uptime`, which differ at every read and are not scripts. */
function isKernelFile(path: string): boolean {
  return /^\/(?:proc|sys)\//.test(path) && /^\/(?:proc|sys)\//.test(realPathOf(path) ?? path);
}

/** One search: the files found so far, and how many names were looked up. */
interface Search {
  found: Set<string>;
  lookups: number;
}
/** Beyond these, a command is refused: looking up its files would hold up everything else. */
const MAX_LOOKUPS = 50_000;
const MAX_NESTING = 32;

/** Collects the files that running `argv` would execute, as far as the command line shows them. The first is the program, if it is found. */
function filesOf(argv: readonly string[], ctx: CommandContext, search: Search, depth = 0): void {
  if (depth > MAX_NESTING) throw new RangeError('the command starts too many programs through each other to check its scripts');
  const { found } = search;
  const file = argv[0]!;
  const name = programName(file);
  const add = (path: string | null): void => { if (path !== null) found.add(path); };
  const at = (arg: string, from: string = ctx.cwd): string | null => {
    if (arg === '' || arg.includes('\0')) return null;
    if (++search.lookups > MAX_LOOKUPS) throw new RangeError('the command names too many files to check its scripts');
    const mount = ctx.mountedAs;
    const inMount = mount !== undefined && (arg === mount || arg.startsWith(`${mount}/`));
    const path = inMount ? resolve(ctx.cwd, `.${arg.slice(mount.length)}`) : resolve(from, arg);
    return isRemote(path, ctx.basePath) || isKernelFile(path) ? null : path;
  };

  // Not found: it cannot start, or only the image of the sandbox has it. Its scripts count anyway.
  const place = resolveProgram(file, { env: ctx.env });
  const program = place === null ? null : at(place);
  add(program);
  if (process.platform === 'win32' && program !== null && !isFile(program)) for (const end of ['.com', '.exe']) add(program + end);
  if (NOT_SCRIPTED.test(name)) return;

  // Whatever the program is, it may run a file with such a name, now or by way of another program.
  for (const arg of argv.slice(1)) {
    const path = SCRIPT_ENDING.test(arg) ? at(arg) : null;
    if (path !== null && isFile(path)) add(path);
  }
  if (!isOpenEndedProgram(file)) return;

  const runnerFiles = RUNNER_FILES.find(([re]) => re.test(name))?.[1] ?? [];

  const visited = new Set<string>();
  const inDirectory = (dir: string): void => {
    if (visited.has(dir)) return; // a package script may name its own directory
    visited.add(dir);
    if (name === 'go') for (const f of namesIn(dir)) if (f.endsWith('.go')) add(join(dir, f));
    for (const f of runnerFiles) add(join(dir, f));
    if (PACKAGE_RUNNER.test(name)) packageRunner(dir, argv, text, add);
    if (PYTHON.test(name)) add(join(dir, '__main__.py'));
    if (!NODE_LIKE.test(name)) return;
    add(join(dir, 'package.json'));
    for (const end of NODE_ENDINGS) add(join(dir, `index${end}`));
    const main = packageJson(join(dir, 'package.json'))['main'];
    if (typeof main === 'string') for (const end of ['', ...NODE_ENDINGS, '/index.js']) add(at(main + end, dir));
  };

  /** A arg that names a script, or could. */
  const script = (path: string | null): void => {
    if (path === null) return;
    if (isDirectory(path)) return inDirectory(path);
    add(path);
    // Not there: these are the names the interpreter tries next.
    if (NODE_LIKE.test(name) && !isFile(path)) for (const end of NODE_ENDINGS) add(path + end);
  };

  /** Program text: the files it names, seen from `from` and from every directory it changes to. */
  function text(value: string, from: string = ctx.cwd): void {
    const places = [from];
    for (const m of value.matchAll(/(?:^|[\s;&|(])(?:cd|pushd)\s+["']?([^\s;&|"')]+)/g)) {
      const dir = places.length < 16 ? at(m[1]!, places[places.length - 1]) : null;
      if (dir !== null && !places.includes(dir) && isDirectory(dir)) places.push(dir);
    }
    // A shell writes to the file after `>`. It counts only if its name says that it can be run.
    const read = SHELL.test(name) ? value.replace(/(?<!=)>>?[ \t]*([\w./-]+)(?=[\s;&|]|$)/g, (all, target: string) => (SCRIPT_ENDING.test(target) ? all : ' ')) : value;
    for (const word of new Set(read.split(/[^\p{L}\p{N}_.\-+@~:\\/]+/u))) {
      if (word === '.' || word === '..') continue;
      for (const dir of places) {
        const path = at(word, dir);
        if (path !== null && (/^\.{1,2}[\\/]/.test(word) || isFile(path))) script(path);
      }
    }
  }

  const launcher = isLauncher(name);
  let nested = false;
  if (!launcher) {
    // A runner uses the nearest file above the working directory.
    for (let dir = ctx.cwd; runnerFiles.length > 0; dir = dirname(dir)) {
      for (const f of runnerFiles) add(join(dir, f));
      if (runnerFiles.some((f) => isFile(join(dir, f))) || dirname(dir) === dir || relative(ctx.basePath, dir) === '') {
        inDirectory(dir);
        break;
      }
    }
  }

  let afterOption = false;
  let mainSeen = false;
  for (let i = 1; i < argv.length && !nested; i++) {
    const arg = argv[i]!;
    if (arg.startsWith('-') && arg !== '-') {
      const value = arg.startsWith('--') ? arg.slice(arg.indexOf('=') + 1 || arg.length) : arg.slice(2);
      const dir = value === '' || mainSeen ? null : at(value);
      if (dir !== null && isDirectory(dir)) {
        inDirectory(dir);
        if (launcher && /^(?:-C|-D|--chdir=)/.test(arg)) ctx = { ...ctx, cwd: dir, mountedAs: undefined };
      } else if (!mainSeen) text(value);
      if (PYTHON.test(name) && arg.startsWith('-m') && !mainSeen) {
        const module = (arg.slice(2) || argv[i + 1] || '').replace(/\./g, '/');
        if (module !== '') for (const f of [`${module}.py`, `${module}/__init__.py`, `${module}/__main__.py`]) add(at(f));
        mainSeen = true; // what follows belongs to the module
      }
      afterOption = arg !== '--';
      continue;
    }
    // `cmd /c x.bat`, `cscript //nologo x.vbs`
    if (WINDOWS_HOST.test(name) && /^\/{1,2}[a-z]+(?::\S*)?$/i.test(arg)) continue;
    // `npx node x.js`, `uv run python x.py`, `env CI=1 bash x.sh`
    if (isOpenEndedProgram(arg) && !(mainSeen && (NODE_LIKE.test(name) || PYTHON.test(name) || SHELL.test(name)))) {
      nested = true;
      filesOf(argv.slice(i), ctx, search, depth + 1);
      break;
    }
    if (mainSeen) continue;
    const dir = launcher && CHANGES_DIRECTORY.test(argv[i - 1]!) ? at(arg) : null;
    if (dir !== null && isDirectory(dir)) {
      ctx = { ...ctx, cwd: dir, mountedAs: undefined };
      continue;
    }
    script(at(arg));
    text(arg);
    if (launcher) {
      // Its own values come first (`timeout 30`, `env CI=1`), so every word may be the program.
      const inPath = arg === '' || /[\\/=]/.test(arg) ? null : resolveProgram(arg, { env: ctx.env });
      if (inPath !== null) { add(at(inPath)); mainSeen = true; }
      continue;
    }
    // The word after an option may be its value, and a subcommand is not the script yet.
    if (!afterOption && !SUBCOMMAND.test(arg)) mainSeen = true;
    afterOption = false;
  }
}

function packageJson(path: string): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
    return typeof parsed === 'object' && parsed !== null ? parsed as Record<string, unknown> : {};
  } catch {
    return {};
  }
}

/**
 * What `npm run <name>` and `npx <name>` start: the files named by the script
 * in `package.json`, by the scripts that this one names, and the local program.
 */
function packageRunner(dir: string, argv: readonly string[], text: (value: string, from: string) => void, add: (path: string) => void): void {
  const scripts = packageJson(join(dir, 'package.json'))['scripts'];
  const names = new Set(argv.slice(1));
  for (const word of names) { // grows while it is read
    const local = join(dir, 'node_modules', '.bin', word);
    if (/^[\w@][\w@.-]*$/.test(word) && isFile(local)) add(local);
    if (typeof scripts !== 'object' || scripts === null) continue;
    for (const key of [`pre${word}`, word, `post${word}`]) {
      const line: unknown = Object.prototype.hasOwnProperty.call(scripts, key) ? (scripts as Record<string, unknown>)[key] : undefined;
      if (typeof line !== 'string') continue;
      text(line, dir);
      for (const w of line.split(/[\s;&|"']+/)) if (w !== '') names.add(w);
    }
  }
}

/** A mark without reading the file. The change time cannot be set back by a program. */
function stateOf(st: BigIntStats): string {
  return `file:${st.dev}:${st.ino}:${st.size}:${st.mtimeNs}:${st.ctimeNs}`;
}

function markOf(path: string, isOtherProgram: boolean): string {
  let fd: number;
  try {
    if (isOtherProgram) {
      return stateOf(statSync(path, { bigint: true }));
    }
    // Without O_NONBLOCK, opening a named pipe would wait forever.
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? 'error';
    return ['ENOENT', 'ENOTDIR', 'ENAMETOOLONG', 'EISDIR', 'EINVAL'].includes(code) ? ABSENT : `unreadable:${code}`;
  }
  try {
    const st = fstatSync(fd);
    if (st.isDirectory()) return ABSENT;
    if (!st.isFile()) return `special:${st.dev}:${st.ino}`;
    if (st.size > MAX_HASHED) return stateOf(fstatSync(fd, { bigint: true }));
    const hash = createHash('sha256');
    const chunk = Buffer.allocUnsafe(1 << 20);
    for (let n = readSync(fd, chunk); n > 0; n = readSync(fd, chunk)) hash.update(chunk.subarray(0, n));
    return HASHED + hash.digest('hex');
  } catch (err) {
    return `unreadable:${(err as NodeJS.ErrnoException).code ?? 'error'}`;
  } finally {
    closeSync(fd);
  }
}

/**
 * Record the files that `argv` runs, before a person is asked.
 * @throws {RangeError} When the command names too many files to look at them all.
 */
export function recordScripts(argv: readonly string[], ctx: CommandContext): ScriptRecord {
  const found = new Set<string>();
  if (argv.length > 0) filesOf(argv, ctx, { found, lookups: 0 });
  const record = new Map<string, string>();
  const place = argv.length > 0 ? resolveProgram(argv[0]!, { env: ctx.env }) : null;
  const program = place === null ? null : resolve(ctx.cwd, place);
  for (const path of found) record.set(path, markOf(path, path === program && !isRealPathInside(ctx.basePath, path)));
  return record;
}

/** The first file whose state is no longer the one in `before`, or `null`. Call it right before the command starts. */
export function changedScript(before: ScriptRecord, argv: readonly string[], ctx: CommandContext): string | null {
  const now = recordScripts(argv, ctx);
  for (const path of new Set([...before.keys(), ...now.keys()])) if (before.get(path) !== now.get(path)) return path;
  return null;
}

/** The files with their hashes, for the person who decides. A program outside the base directory and a file over 64 MB are not in it. */
export function approvedScripts(record: ScriptRecord): ApprovedScript[] {
  return [...record].filter(([, mark]) => mark.startsWith(HASHED)).map(([path, mark]) => ({ path, sha256: mark.slice(HASHED.length) }));
}
