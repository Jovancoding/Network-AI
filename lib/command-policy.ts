/**
 * Command rule matching for `SandboxPolicy`, on the argv the executor runs.
 *
 * Rules are globs (`git diff *`), split at spaces into one pattern per argv
 * token. Allow rules and deny rules are matched differently on purpose, so a
 * mismatch always errs on the refusing side:
 *
 * - An **allow** rule must cover the whole argv, token by token. `*` never
 *   crosses into the next token, except that a final `*` stands for one or
 *   more remaining arguments.
 * - A **deny** rule (blocked, approval required) matches when it covers any
 *   prefix of the argv, however the program is spelled (`/bin/rm`, `rm.exe`)
 *   and whatever options come before the subcommand (`git -C x push`).
 *
 * Both also use the match on the joined command line that earlier releases
 * used: a deny rule applies if either form matches, an allow rule only if
 * both do. So no rule refuses less than it did.
 *
 * @module CommandPolicy
 */

/**
 * The expression earlier releases built for a rule. `?` is deliberately not
 * escaped (it makes the character before it optional), because existing deny
 * rules depend on it. `null` when the rule is not a valid expression.
 */
function globRegExp(glob: string, flags: string): RegExp | null {
  try {
    return new RegExp(`^${glob.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`, flags);
  } catch {
    return null;
  }
}

/** Pattern for one token. A leading `?` belonged to the space before the token, so it is dropped. */
function tokenRegExp(token: string, flags: string): RegExp | null {
  return globRegExp(token.replace(/^\?+/, ''), flags);
}

function ruleTokens(rule: string): string[] {
  return rule.trim().split(/\s+/).filter((t) => t !== '');
}

/** Lower-case program name without directory or Windows extension: `C:\\bin\\Git.EXE` → `git`. */
export function programName(file: string): string {
  // Index loops, not `/[. ]+$/`: that expression is quadratic on input an agent controls.
  const trimEnd = (s: string): string => {
    let end = s.length;
    while (end > 0 && (s[end - 1] === '.' || s[end - 1] === ' ')) end--; // Windows ignores these
    return s.slice(0, end);
  };
  const base = trimEnd(file.slice(Math.max(file.lastIndexOf('/'), file.lastIndexOf('\\')) + 1).toLowerCase());
  const dot = base.lastIndexOf('.');
  return dot > 0 && ['exe', 'cmd', 'bat', 'com', 'ps1'].includes(base.slice(dot + 1)) ? trimEnd(base.slice(0, dot)) : base;
}

/**
 * Every way an allow rule covers `argv`, as the number of rule tokens that
 * spell the program: more than one when its path contains spaces
 * (`C:\\Program Files\\x.exe`). Empty when the rule does not cover it.
 */
function coverings(rule: string, argv: readonly string[], strict: boolean): number[] {
  if (argv.length === 0) return [];
  // The joined form was the whole check before; keeping it means no command is newly allowed.
  if (!(globRegExp(rule, 'i')?.test(argv.join(' ')) ?? false)) return [];
  const raw = ruleTokens(rule);
  const file = argv[0]!;
  const spaced = file.includes(' ') && (/[\\/]/.test(file) || /\.(?:exe|cmd|bat|com|ps1)$/i.test(file));
  const found: number[] = [];
  for (let n = 1; n <= (spaced ? raw.length : Math.min(1, raw.length)); n++) {
    const tokens = [raw.slice(0, n).join(' '), ...raw.slice(n)];
    const last = tokens[tokens.length - 1]!;
    const open = /^\*+$/.test(last) || (!strict && last.endsWith('*'));
    if (open ? argv.length < tokens.length : argv.length !== tokens.length) continue;
    if (tokens.every((t, i) => tokenRegExp(t, 'i')?.test(argv[i]!) ?? false)) found.push(n);
  }
  return found;
}

/**
 * Whether an allow rule covers `argv`.
 *
 * @param strict  Refuse extra arguments after a rule whose last token merely
 *   ends in `*` (`git diff*`). Otherwise such a rule keeps admitting them, as
 *   it always has.
 */
export function allowRuleMatches(rule: string, argv: readonly string[], strict: boolean): boolean {
  return coverings(rule, argv, strict).length > 0;
}

/** A test for blocked and approval-required rules against one `argv` (see the module notes). */
export function denyMatcher(argv: readonly string[]): (rule: string) => boolean {
  if (argv.length === 0) return () => false;
  const name = programName(argv[0]!);
  const joined = argv.join(' ');
  const named = [name, ...argv.slice(1)].join(' ');
  return (rule) => {
    const whole = globRegExp(rule, 'is');
    // An invalid rule cannot be evaluated: refuse rather than ignore it.
    if (!whole) return true;
    if (whole.test(joined) || whole.test(named)) return true;
    const tokens = ruleTokens(rule).map((t) => tokenRegExp(t, 'is'));
    if (tokens.length === 0) return false;
    if (tokens.some((t) => t === null)) return true;
    if (!tokens[0]!.test(argv[0]!) && !tokens[0]!.test(name)) return false;
    const rest = tokens.slice(1);
    const coversFrom = (start: number): boolean => rest.length <= argv.length - start && rest.every((t, i) => t!.test(argv[start + i]!));
    if (coversFrom(1)) return true;
    // Options before the subcommand, with or without a value: `git --no-pager push`, `git -C dir push`.
    if (rest.length > 0 && argv.length > 1 && argv[1]!.startsWith('-')) {
      for (let start = 2; start < argv.length; start++) if (coversFrom(start)) return true;
    }
    return false;
  };
}

/** Whether a blocked or approval-required rule applies to `argv`. */
export function denyRuleMatches(rule: string, argv: readonly string[]): boolean {
  return denyMatcher(argv)(rule);
}

/**
 * Programs that run whatever their arguments say, so a rule that leaves the
 * first argument open (`node *`, `bash *`, `git *`) allows any program at all.
 * Names may carry a version (`python3.12`, `node20`) or a `-dbg` suffix.
 */
const OPEN_ENDED = new RegExp(`^(?:${[
  // interpreters and runtimes
  'node', 'nodejs', 'deno', 'bun', 'tsx', 'ts-node', 'pythonw?', 'pyw?', 'pypy', 'ruby', 'perl', 'php', 'lua', 'luajit', 'tclsh', 'wish', 'expect',
  'rscript', 'osascript', 'java', 'jshell', 'groovy', 'scala', 'julia', 'ghci', 'gawk', 'mawk', 'nawk', 'awk', 'gdb', 'lldb',
  // package and task runners
  'npm', 'npx', 'pnpm', 'pnpx', 'yarn', 'yarnpkg', 'bunx', 'corepack', 'pip', 'pipx', 'uv', 'uvx', 'go', 'cargo', 'dotnet', 'make', 'gmake', 'nmake', 'just', 'rake', 'gradle', 'mvn',
  // shells
  '(?:ba|z|da|k|mk|pdk|rba|c|tc|fi|a)?sh', 'busybox', 'toybox', 'cmd', 'powershell', 'pwsh', 'wsl', 'cscript', 'wscript', 'mshta', 'rundll32', 'regsvr32', 'forfiles',
  // programs that start another program
  'env', 'xargs', 'nohup', 'nice', 'ionice', 'timeout', 'time', 'sudo', 'doas', 'su', 'runuser', 'pkexec', 'setsid', 'stdbuf', 'chroot', 'unshare', 'nsenter', 'flock', 'taskset',
  'chrt', 'watch', 'script', 'strace', 'ltrace', 'parallel', 'systemd-run', 'find', 'ssh', 'docker', 'podman', 'kubectl', 'nerdctl', 'vim?', 'nvim', 'emacs', 'ed', 'ex', 'start', 'git',
].join('|')})(?:-?[\\d.]+)?(?:-dbg)?$`);

/** Whether `file` is an interpreter, shell, package runner, launcher, or git. */
export function isOpenEndedProgram(file: string): boolean {
  return OPEN_ENDED.test(programName(file));
}

/** Programs whose only job is to start the program named in their arguments. */
const LAUNCHER = /^(?:env|xargs|nohup|nice|ionice|timeout|time|sudo|doas|su|runuser|pkexec|setsid|stdbuf|chroot|unshare|nsenter|flock|taskset|chrt|watch|script|strace|ltrace|parallel|systemd-run|find|ssh|start|busybox|toybox|wsl|forfiles)$/;
/** Whether `file` is a program that starts the one named in its arguments (`env`, `timeout`). */
export function isLauncher(file: string): boolean {
  return LAUNCHER.test(programName(file));
}
/** Interpreters and shells, where {@link EVAL_OPTION} applies. */
const EVALUATES = /^(?:node|nodejs|deno|bun|tsx|ts-node|pythonw?|pyw?|pypy|ruby|perl|php|lua|luajit|tclsh|expect|rscript|osascript|julia|groovy|scala|(?:ba|z|da|k|mk|pdk|rba|c|tc|fi|a)?sh|cmd|powershell|pwsh)(?:-?[\d.]+)?(?:-dbg)?$/;
/** Options that take the program text itself, so naming one in a rule is a deliberate choice. */
const EVAL_OPTION = /^(?:-c|-e|-p|-pe|--eval|--print|-[Cc]ommand|-[Ee]ncoded[Cc]ommand|-[Ff]ile|\/[ckCK])$/;
/** Options whose next token is their value, not the script or subcommand. */
const VALUE_OPTION = /^(?:-r|--require|--import|--loader|--experimental-loader|--prefix|-W|-X|-I|-C|-c|-p|--package|--namespace|-f|-D)$/;

/** Whether the argument tokens of a rule for `program` reach a wildcard before anything names what it runs. */
function argumentsOpen(program: string, tokens: readonly string[]): boolean {
  if (LAUNCHER.test(program)) {
    // Its first words may be its own values (`timeout 30`, `env CI=1`), so only a program we know counts as named.
    for (let i = 0; i < tokens.length; i++) {
      if (/^[-?]*\*/.test(tokens[i]!)) return true;
      const name = programName(tokens[i]!);
      if (OPEN_ENDED.test(name)) return argumentsOpen(name, tokens.slice(i + 1));
    }
    return false;
  }
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]!;
    if (/^[-?]*\*/.test(t)) return true;
    if (EVALUATES.test(program) && EVAL_OPTION.test(t)) return false;
    if (!t.startsWith('-')) return false;
    if (VALUE_OPTION.test(t) && i + 1 < tokens.length && !tokens[i + 1]!.startsWith('-') && !tokens[i + 1]!.startsWith('*')) i++;
  }
  return false;
}

/**
 * Whether `rule` is too open to allow `argv` by itself in strict mode: the
 * program part contains a wildcard (`*`, `/opt/*`), or the program is
 * open-ended and the rule names neither a script nor a subcommand.
 */
export function isOpenRuleFor(rule: string, argv: readonly string[]): boolean {
  const tokens = ruleTokens(rule);
  if (tokens.length === 0 || argv.length === 0) return true;
  const name = programName(argv[0]!);
  // Every way the rule covers the command must be too open; one that names the program and what it runs is enough.
  return coverings(rule, argv, true).every((n) => tokens.slice(0, n).some((t) => t.includes('*'))
    || (OPEN_ENDED.test(name) && argumentsOpen(name, tokens.slice(n))));
}

/** The interpreter-like program that `rule` opens up completely (`*` for every program), or `null`. */
export function openEndedRule(rule: string): string | null {
  const tokens = ruleTokens(rule);
  if (tokens.length === 0) return null;
  if (/^\*+$/.test(tokens[0]!)) return tokens.length === 1 || argumentsOpen('*', tokens.slice(1)) ? '*' : null;
  // A path with spaces spans several tokens; try every way to read the program.
  for (let n = 1; n <= tokens.length && (n === 1 || /[\\/]/.test(tokens[0]!)); n++) {
    const program = tokens.slice(0, n).join(' ');
    let end = program.length;
    while (end > 0 && program[end - 1] === '*') end--;
    const name = programName(program.slice(0, end));
    if (OPEN_ENDED.test(name) && (program.endsWith('*') ? n === tokens.length : argumentsOpen(name, tokens.slice(n)))) return name;
  }
  return null;
}

/** The only options accepted before a git subcommand in strict mode; the others load configuration, move the repository, or run programs. */
const GIT_GLOBAL_SAFE = new Set(['--no-pager', '-P', '--version', '-v', '--help', '-h', '--no-replace-objects', '--no-optional-locks', '--no-advice', '--no-lazy-fetch', '--literal-pathspecs', '--glob-pathspecs', '--noglob-pathspecs', '--icase-pathspecs']);
// Subcommand options that run a program, load configuration, or write a chosen file.
const GIT_LONG = [
  'config-env', 'config', 'exec-path', 'exec', 'upload-pack', 'receive-pack', 'git-dir', 'work-tree', 'separate-git-dir', 'template',
  'ext-diff', 'textconv', 'open-files-in-pager', 'output', 'output-directory', 'extcmd', 'httpd', 'access-hook',
  'smtp-server', 'sendmail-cmd', 'to-cmd', 'cc-cmd', 'header-cmd',
];
/** Real, harmless options that happen to be a prefix of one above. */
const GIT_LONG_SAFE = new Set(['text', 'cc', 'to', 'head']);
/** Short options with such an effect, per subcommand (they can be clustered: `-qc`, `-3O`). */
const GIT_SHORT: Readonly<Record<string, RegExp>> = {
  clone: /^-[A-Za-z0-9]*[cu]/, grep: /^-[A-Za-z0-9]*O/, rebase: /^-[A-Za-z0-9]*x/, difftool: /^-[A-Za-z0-9]*x/,
  'format-patch': /^-[A-Za-z0-9]*o/, archive: /^-[A-Za-z0-9]*o/, bugreport: /^-[A-Za-z0-9]*o/, diagnose: /^-[A-Za-z0-9]*o/, mailsplit: /^-[A-Za-z0-9]*o/,
};
/** Subcommands that run a program given as an argument; an empty list means always. */
const GIT_RUNS_ARGUMENT: Readonly<Record<string, readonly string[]>> = {
  submodule: ['foreach'], bisect: ['run'], 'filter-branch': [], 'merge-index': [], 'remote-ext': [], 'remote-fd': [], daemon: [], 'http-backend': [], instaweb: [],
};

/**
 * Why a git command could run another program, load configuration, or leave
 * the repository through its options, or `null`. Git accepts any unambiguous
 * prefix of a long option, so prefixes are treated like the option itself.
 * Scanning does not stop at `--`, which may be the value of another option.
 */
export function gitOptionInjection(argv: readonly string[]): string | null {
  if (argv.length === 0 || programName(argv[0]!) !== 'git') return null;
  let i = 1;
  for (; i < argv.length && argv[i]!.startsWith('-'); i++) {
    if (!GIT_GLOBAL_SAFE.has(argv[i]!)) return `git ${argv[i]!.slice(0, 32)}`;
  }
  const sub = argv[i]?.toLowerCase();
  if (sub === undefined) return null;
  const args = argv.slice(i + 1);
  const runs = Object.prototype.hasOwnProperty.call(GIT_RUNS_ARGUMENT, sub) ? GIT_RUNS_ARGUMENT[sub]! : null;
  if (runs && (runs.length === 0 || args.some((a) => runs.includes(a.toLowerCase())))) return `git ${sub}`;
  const short = Object.prototype.hasOwnProperty.call(GIT_SHORT, sub) ? GIT_SHORT[sub]! : null;
  for (const arg of args) {
    const long = dangerousLongOption(arg);
    if (long) return long;
    if (short?.test(arg)) return `git ${sub} ${arg.slice(0, 16)}`;
  }
  return null;
}

function dangerousLongOption(arg: string): string | null {
  const m = /^--([a-z][a-z-]*)(?:=|$)/i.exec(arg);
  if (!m) return null;
  const name = m[1]!.toLowerCase();
  if (GIT_LONG_SAFE.has(name)) return null;
  return GIT_LONG.some((o) => o.startsWith(name)) ? `git --${name}` : null;
}

/** Quote argv so that different argument lists never look alike: `rm "a b"` is not `rm a b`. */
export function canonicalArgv(argv: readonly string[]): string {
  return argv.map((t) => (t === '' || /[\s"']/.test(t) ? JSON.stringify(t) : t)).join(' ');
}
