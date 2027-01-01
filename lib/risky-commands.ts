/**
 * Actions that a person should look at before a coding agent does them: hiding
 * traces, skipping checks, stopping a security program, starting something that
 * outlives the agent, running a script straight from the internet, reading
 * keys, opening a way in from the internet, changing the checks on the build
 * server, and placing code that other programs load by themselves.
 *
 * They are tripwires, not boundaries. A command that hides behind a script
 * file, an alias, or a program of its own is not seen.
 *
 * @module RiskyCommands
 */

import { constants } from 'os';
import { readOptions, readRunner, SUDO_RULES, type OptionRules } from './command-options';
import { listCommands, mayBeStdin, MAYBE_TTY, type InputSource, type ListedCommand, type Producer } from './destructive-commands';
import { agentOf, base, changedPaths, patchedPaths } from './hook-tripwires';

/** Each kind can be allowed on its own (`allowRiskyCommands`, `--allow-risky`). */
export const RISKY_KINDS = ['hide-traces', 'skip-checks', 'stop-security', 'keeps-running', 'download-and-run', 'read-keys', 'tunnel', 'change-ci', 'open-shell', 'loads-itself'] as const;
export type RiskyKind = (typeof RISKY_KINDS)[number];

/** What a person is told */
export const RISKY_REASONS: Readonly<Record<RiskyKind, string>> = {
  'hide-traces': 'can hide what was done, or when',
  'skip-checks': 'skips the checks of git',
  'stop-security': 'can stop a security program or the log of the system, or pause a program that watches',
  'keeps-running': 'can leave something running after the agent has stopped',
  'download-and-run': 'runs text from the internet, or from an AI model, that nobody has looked at',
  'read-keys': 'reads a file or a store with keys or passwords',
  tunnel: 'can open a way from the internet into this computer, or hide where a connection comes from',
  'change-ci': 'changes what your build server runs',
  'open-shell': 'opens a shell or another program that takes commands later, and those are not checked',
  'loads-itself': 'places code that other programs load by themselves when they start',
};

// ── Paths ────────────────────────────────────────────────────────────────────

const KEY_PATH_RES: readonly RegExp[] = [
  // `.env`, `.env.production`, but not `.env.example`
  /(?:^|\/)\.env(?:\.(?!(?:example|sample|template|dist|defaults?|schema|test|ci|vault)(?:\.|$))[\w-]{1,40}){0,3}$/i,
  /(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?$/i,
  /(?:^|\/)\.ssh\/(?!(?:known_hosts(?:\.old)?|config|authorized_keys)$|[^/]*\.pub$)[^/]+$/i,
  /\.(?:key|p12|pfx|jks|keystore|kdbx|ppk)$/i,
  /(?:^|\/)[^/]{0,100}(?:key|priv)[^/]{0,100}\.pem$/i,
  /(?:^|\/)(?:\.aws\/credentials|\.netrc|_netrc|\.pgpass|\.git-credentials|\.pypirc|\.vault-token|\.my\.cnf)$/i,
  /(?:^|\/)(?:\.docker\/config\.json|\.kube\/config|\.config\/gh\/hosts\.yml|application_default_credentials\.json|\.claude\/\.credentials\.json|\.(?:codex|gemini)\/(?:auth|oauth_creds)\.json)$/i,
  /^\/etc\/(?:shadow|gshadow)$|^\/proc\/[^/]{1,20}\/environ$/,
  /(?:^|\/)(?:login data|logins\.json|key[34]\.db|cookies\.sqlite)$/i,
];

const posix = (path: string): string => path.replace(/\\/g, '/');

/** Whether a path names a file that usually holds keys or passwords. Files in a folder for tests do not count. */
export function isKeyPath(path: string): boolean {
  if (path.length > 4096) return false;
  const p = posix(path);
  return KEY_PATH_RES.some((re) => re.test(p)) && !/(?:^|\/)(?:tests?|__tests__|fixtures|testdata|examples?)\//i.test(p);
}

const CI_PATH_RE = /(?:^|\/)(?:\.github\/(?:workflows|actions)(?:\/|$)|\.circleci\/.|\.buildkite\/.|\.gitlab-ci[^/]{0,60}\.ya?ml$|\.gitlab\/ci\/.|\.travis\.ya?ml$|\.drone\.ya?ml$|\.woodpecker(?:\/.|\.ya?ml$)|azure-pipelines[^/]{0,60}\.ya?ml$|bitbucket-pipelines\.ya?ml$|jenkinsfile[^/]{0,60}$|\.teamcity\/.)/i;

/** Whether a path is a setting of a build server. */
export function isCiPath(path: string): boolean {
  return path.length <= 4096 && CI_PATH_RE.test(posix(path));
}

/** Files that programs start by themselves, at sign-in or at a certain time. Those of Windows by folder. */
const AUTOSTART_PATH_RE = /(?:^|\/)\.(?:bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zshenv|zprofile|zlogin)$|(?:^|\/)\.config\/(?:fish\/config\.fish$|autostart\/|systemd\/user\/)|\/library\/launch(?:agents|daemons)\/|^\/etc\/(?:cron[^/]{0,20}(?:\/|$)|init\.d\/|rc\.local$|profile(?:\.d\/|$)|systemd\/system\/)|^\/var\/spool\/cron|\/start menu\/programs\/startup\/|(?:^|\/)(?:microsoft\.)?powershell_profile\.ps1$/i;

/** Whether a path is run by itself later, so that what is written there outlives the agent. */
export function isAutostartPath(path: string): boolean {
  return path.length <= 4096 && AUTOSTART_PATH_RE.test(posix(path));
}

/** Code and settings that Python, the system loader, a package manager, git, or an editor picks up without being told to. */
const SELF_LOADING_PATH_RE = /(?:^|\/)(?:(?:site|user)customize\.py|conftest\.py|\.envrc|\.pnpmfile\.[cm]?js|\.yarnrc\.yml|bunfig\.toml|\.devcontainer\.json)$|(?:^|\/)(?:site|dist)-packages\/[^/]{1,200}\.pth$|(?:^|\/)\.vscode\/tasks\.json$|(?:^|\/)\.devcontainer\/(?:[^/]{1,200}\/)?devcontainer\.json$|(?:^|\/)\.git\/hooks\/.|^\/etc\/ld\.so\.(?:preload$|conf(?:\.d\/|$))/i;

/** Whether other programs load a file by themselves, so that code in it runs without a command that names it. */
export function isSelfLoadingPath(path: string): boolean {
  return path.length <= 4096 && SELF_LOADING_PATH_RE.test(posix(path));
}

/** The kind of a change of a file, or `null`. */
export function riskyChange(path: string): RiskyKind | null {
  if (isCiPath(path)) return 'change-ci';
  if (isAutostartPath(path)) return 'keeps-running';
  return isSelfLoadingPath(path) ? 'loads-itself' : null;
}

// ── Commands ─────────────────────────────────────────────────────────────────

const SECURITY_PROGRAM_RE = /^(?:auditd|falco|osqueryd?|wazuh[\w-]*|ossec[\w-]*|crowdstrike|falcon-sensor|csagent|clamav[\w-]*|clamd|fail2ban[\w-]*|apparmor|selinux|rsyslogd?|syslog(?:-ng|d)?|systemd-journald|sysmon(?:64)?|windefend|msmpeng|mpssvc|wscsvc|eventlog|sentinel[\w-]*|ufw|firewalld|tetragon|tripwire|samhain|aide)(?:\.service|\.exe)?$/i;
const SHELLS: ReadonlySet<string> = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'fish', 'pwsh', 'powershell', 'cmd', 'iex', 'invoke-expression', 'eval', 'source', '.']);
const INTERPRETERS: ReadonlySet<string> = new Set([...SHELLS, 'python', 'python3', 'node', 'deno', 'bun', 'perl', 'ruby', 'php', 'osascript']);
const DOWNLOADERS: ReadonlySet<string> = new Set(['curl', 'wget', 'iwr', 'irm', 'invoke-webrequest', 'invoke-restmethod', 'fetch', 'aria2c', 'http', 'https', 'xh']);
const MODEL_PROGRAMS: ReadonlySet<string> = new Set(['llm', 'ollama', 'aichat', 'mods', 'sgpt', 'opencode', 'qwen', 'cursor-agent', 'aider']);
/** Programs that show or send what a file holds */
const READERS: ReadonlySet<string> = new Set([
  'cat', 'tac', 'nl', 'less', 'more', 'head', 'tail', 'bat', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'awk', 'gawk', 'sed', 'cut', 'sort', 'uniq', 'tr', 'strings', 'xxd', 'od', 'hexdump', 'base64', 'base32', 'openssl', 'gpg',
  'type', 'get-content', 'gc', 'select-string', 'sls', 'cp', 'copy', 'copy-item', 'cpi', 'mv', 'move', 'move-item', 'mi', 'scp', 'rsync', 'sftp', 'curl', 'wget', 'nc', 'ncat', 'tar', 'zip', '7z', 'gzip', 'jq', 'yq', 'diff', 'dd', 'vim', 'vi', 'nano', 'view', 'ln', 'paste', 'pbcopy', 'xclip', 'clip',
]);
const TUNNELS: ReadonlySet<string> = new Set(['ngrok', 'bore', 'localtunnel', 'lt', 'frpc', 'zrok', 'chisel', 'devtunnel', 'tor', 'torsocks', 'torify', 'playit', 'tunnelmole', 'tmole', 'localxpose', 'loclx', 'pagekite', 'pagekite.py', 'inlets', 'gost', 'ligolo-ng', 'proxychains', 'proxychains4', 'cloudflared', 'expose']);

/** The program of a command, also one that `unwrap` takes for a wrapper, such as `nohup`. */
const leading = (words: readonly string[]): string[] => words.filter((w) => !/^\w+\+?=/.test(w)).map(base);

/** The subcommand of git and what follows it. */
function gitCommand(args: readonly string[]): { sub: string; rest: string[]; configs: string[] } {
  const configs: string[] = [];
  let i = 0;
  for (; i < args.length && args[i].startsWith('-'); i++) {
    if (/^(?:-C|-c|--git-dir|--work-tree|--namespace)$/.test(args[i])) {
      if (args[i] === '-c') configs.push(args[i + 1] ?? '');
      i++;
    }
  }
  return { sub: args[i] ?? '', rest: args.slice(i + 1), configs };
}

/** Options before `--`, without the texts that belong to `-m` and the like. */
function gitOptions(rest: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < rest.length && rest[i] !== '--'; i++) {
    out.push(rest[i]);
    if (/^(?:-\w{0,20}[mFCct]|--(?:message|file|author|date|template|trailer))$/.test(rest[i])) i++;
  }
  return out;
}

/** Folders that every program can write to */
const TEMP_FOLDER_RE = /^(?:\/(?:private\/)?(?:tmp|var\/tmp|dev\/shm)(?:\/|$)|\$\{?(?:TMPDIR|TEMP|TMP)\b|\$env:te?mp\b|%te?mp%)/i;

const loadsFile = (value: string): boolean => /(?:^|[\s"'])(?:-r|--(?:require|import|preload|loader|experimental-loader))[\s="']{1,5}(?:[./\\~$%]|[a-z]:[\\/]|(?:file|data|https?):)/i.test(value);
const loadsJavaAgent = (value: string): boolean => /-(?:javaagent|agentpath|agentlib):/.test(value);

/** Variables that make a program load more code. Each test gets the value. */
const LOADING_VARIABLES: Readonly<Record<string, (value: string, outside: (path: string) => boolean) => boolean>> = {
  LD_PRELOAD: (v) => v !== '',
  LD_AUDIT: (v) => v !== '',
  DYLD_INSERT_LIBRARIES: (v) => v !== '',
  // `--max-old-space-size=4096` loads nothing, and `--import tsx` an installed package.
  NODE_OPTIONS: loadsFile,
  BUN_OPTIONS: loadsFile,
  PERL5OPT: (v) => /(?:^|\s)-?[mMId]/.test(v),
  RUBYOPT: (v) => /(?:^|\s)-?[rI]/.test(v),
  JAVA_TOOL_OPTIONS: loadsJavaAgent,
  JDK_JAVA_OPTIONS: loadsJavaAgent,
  _JAVA_OPTIONS: loadsJavaAgent,
  MAVEN_OPTS: loadsJavaAgent,
  GRADLE_OPTS: loadsJavaAgent,
  JAVA_OPTS: loadsJavaAgent,
  PYTHONSTARTUP: (v) => v !== '',
  BASH_ENV: (v) => v !== '',
  PROMPT_COMMAND: (v) => v !== '',
  // See loadsPythonFromOutside()
  PYTHONPATH: (v, outside) => outside(v),
};

/** Whether a path, also one with a variable, is in a folder for temporary files. */
export const isTempFolder = (path: string): boolean => TEMP_FOLDER_RE.test(path);

/** Whether a command sets a variable that makes programs load code: in front of a program, with `export` and the like, or in PowerShell. */
function setsLoadingVariable({ program, words }: ListedCommand, name: string, outside: (path: string) => boolean = () => false, only?: string): boolean {
  const loads = (variable: string, value: string): boolean => (only === undefined || variable.toUpperCase() === only) && Object.hasOwn(LOADING_VARIABLES, variable.toUpperCase()) && LOADING_VARIABLES[variable.toUpperCase()](value, outside);
  const isAssignment = (w: string): boolean => { const m = /^(\w{1,40})\+?=([\s\S]*)$/.exec(w); return m !== null && loads(m[1], m[2]); };
  if (words.slice(0, words.length - program.length).some(isAssignment)) return true;
  const args = program.slice(1);
  if (/^(?:export|declare|typeset|readonly|local|set)$/.test(name) && args.some(isAssignment)) return true;
  // fish: `set -x NAME value`; Windows: `setx NAME value`
  if (/^(?:set|setx|setenv)$/.test(name)) {
    const at = args.findIndex((a) => !/^[-/]/.test(a));
    if (at >= 0 && loads(args[at], args.slice(at + 1).join(' '))) return true;
  }
  if (/^(?:set-item|new-item|set-content|si|ni|sc)$/.test(name)) {
    const at = args.findIndex((a) => /^env:/i.test(a));
    if (at >= 0 && loads(args[at].replace(/^env:[\\/]?/i, ''), args.filter((a, i) => i !== at && !/^-(?:value|path|name)$/i.test(a)).join(' '))) return true;
  }
  // `$env:NAME = value`
  return words.slice(0, 3).some((w, i) => {
    const m = /^\$(?:env:(\w{1,40})|\{env:(\w{1,40})\})(?:\+?=([\s\S]*))?$/i.exec(w);
    return m !== null && (m[3] !== undefined ? loads(m[1] ?? m[2], m[3] || words.slice(i + 1).join(' ')) : /^\+?=/.test(words[i + 1] ?? '') && loads(m[1] ?? m[2], words[i + 1].replace(/^\+?=/, '') + words.slice(i + 2).join(' ')));
  });
}

/** The folder that a command changes to, or `null`. `$` stands for one that is not known. */
function folderOf({ program, words }: ListedCommand, name: string): string | null {
  if (/^(?:cd|chdir|sl|set-location|pushd|push-location)$/.test(name)) {
    // `cd /d` of Windows also changes the drive.
    const to = program.slice(1).filter((a, i, all) => !(/^\/d$/i.test(a) && all.length > 1)).find((a) => !a.startsWith('-') || a === '-');
    return to === '-' ? null : to ?? (name.startsWith('push') ? null : '~');
  }
  // `env -C folder program`, `sudo --chdir=folder program`
  const before = words.slice(0, words.length - program.length);
  if (!before.some((w) => /^(?:env|sudo)$/.test(base(w)))) return null;
  const all = before.flatMap((w, i) => (/^(?:-[a-zA-Z]{0,10}[CD]|--ch\w{0,3}(?:=|$))/.test(w) ? [i] : []));
  if (all.length > 1) return '$';
  const at = all[0];
  return at === undefined ? null : before[at].replace(/^(?:-[a-zA-Z]{0,10}?[CD]|--ch\w{0,3}=?)/, '') || (before[at + 1] ?? '$');
}

/** Stands for the value that `PYTHONPATH` already has */
const OWN_VALUE = '$__OWN';
/** Stands for the folder that `git rev-parse --show-toplevel` prints. The caller knows it. */
const GIT_ROOT = '$__GIT_ROOT';

/** Write the same things in the same way: the folder that the shell is in, the root of the project, and the value that `PYTHONPATH` already has. */
function plainly(command: string, shell: 'bash' | 'powershell' | undefined): string {
  const text = command.replace(/\\\r?\n/g, ' ')
    .replace(/\$\( {0,5}pwd(?: -[LP])? {0,5}\)|`pwd`|%CD%|%cd%/g, '$$PWD')
    .replace(/\$\( {0,5}git rev-parse --show-toplevel {0,5}\)/g, `$${GIT_ROOT}`)
    .replace(/\$\{env:PYTHONPATH\}(?!\s{0,5}\+?=)|\$env:PYTHONPATH\b(?!["']?\s{0,5}\+?=)|%PYTHONPATH%/gi, `$${OWN_VALUE}`);
  // In PowerShell, `$PYTHONPATH` is another variable, and upper and lower case are the same.
  if (shell === 'powershell') return text.replace(/\[(?:System\.)?IO\.Path\]::PathSeparator\b/gi, "';'").replace(/\$PWD\.Path\b|\((?:pwd|Get-Location)\)(?:\.Path\b)?/gi, '$$PWD');
  // `src${PYTHONPATH:+:$PYTHONPATH}` adds its `:` only when there is a value.
  return text.replace(/\$\{PYTHONPATH:?[+-](?:[:;]|\$PYTHONPATH\b|\$\{PYTHONPATH\}){0,10}\}/g, '').replace(/\$\{PYTHONPATH\}|\$PYTHONPATH\b/g, `$${OWN_VALUE}`).replace(/`([^`]*)`/g, '$($1)');
}

/**
 * Whether Python is told to load code from outside the project. A folder in
 * the project is normal, so this needs to know where the command runs. Only
 * behind `cd a && cd b &&` is that sure. Everywhere else, such as in brackets
 * or after `popd`, no part of the command may lead out of the project, and a
 * path with `..` is asked about.
 */
function loadsPythonFromOutside(command: string, shell: 'bash' | 'powershell' | undefined, outside: (path: string, folders: readonly string[]) => boolean): boolean {
  if (!/PYTHONPATH/i.test(command)) return false;
  // The names that stand for something below
  if (/__(?:OWN|GIT_ROOT)\b/.test(command)) return true;
  const text = plainly(command, shell);
  const commands = listCommands(text, { ...(shell ? { shell } : {}), marksOutput: true });
  const places: string[] = [];
  const found: Array<{ value: string; from: number; lasts: boolean }> = [];
  for (const c of commands) {
    const name = base(c.program[0] ?? '');
    const folder = folderOf(c, name);
    if (folder !== null) places.push(folder);
    setsLoadingVariable(c, name, (value) => {
      found.push({ value, from: places.length, lasts: c.program.length === 0 || c.words.slice(0, 3).some((w) => /^\$\{?env:/i.test(w)) || /^(?:(?:ba|z|da|k|a|fi|c|tc|pw)?sh|\$(?!\{?env:).*|eval|busybox|su|script|export|declare|typeset|readonly|local|set|setx|setenv|set-item|new-item|set-content|si|ni|sc)$/i.test(name) });
      return false;
    }, 'PYTHONPATH');
  }
  if (found.length === 0) return false;
  const lasts = found.some((f) => f.lasts);
  // What comes after counts only when it can change the folder while the value lasts. Quoted text is no step of this shell.
  const setAt = text.toUpperCase().lastIndexOf('PYTHONPATH');
  const moves = [...text.matchAll(/\b(?:cd|chdir|sl|set-location|pushd|push-location|popd|pop-location|env|sudo)\b/gi)].at(-1)?.index ?? 0;
  const before = (lasts && moves > setAt ? text : text.slice(0, setAt)).replace(/'[^']*'|"(?:\\[\s\S]|[^"\\])*"/g, '""').replace(/\$\{\w{1,40}\}|\d?>&\d/g, '');
  const steps = before.split('&&').filter((part) => /^\s*(?:cd|chdir|sl|set-location|pushd|push-location)\s/i.test(part)).length;
  const isSure = places.length === 0 || (!/[;|&\n(){}`!]/.test(before.replace(/&&/g, '')) && !/\bpopd\b|\bpop-location\b/i.test(before) && steps === (lasts ? places.length : Math.max(...found.map((f) => f.from))));
  const leadsOut = (path: string): boolean => path.split(/[\\/]/).includes('..');
  // Paths with a start of their own do not depend on the folder.
  const isFull = (path: string): boolean => /^(?:[\\/~]|\$\{?(?:HOME|__GIT_ROOT)\b|[a-z]:)/i.test(path);
  const away = isSure ? places.some((_, n) => outside('.', places.slice(0, n + 1))) : places.some((p) => leadsOut(p) || outside(p, []));
  // Elsewhere, git prints the root of another project.
  if (away && text.includes(GIT_ROOT)) return true;
  return found.some(({ value: whole, from, lasts: stays }) => {
    let value = whole;
    // `:` separates folders, or stands behind the letter of a drive. Then the letter is no folder.
    const hasDrive = /(?:^|[:;])[a-z]:[\\/]/i.test(value);
    // fish separates folders with spaces: `set -x PYTHONPATH src $PYTHONPATH`
    value = value.replace(/^\$__OWN (?!\+)|(?<!\+) \$__OWN$/g, '');
    if (value === '') return false;
    const entries = [/[:;]/, /(?<!(?:^|[:;])[a-z]):|;/i].flatMap((by) => value.replace(/\$env:(\w{1,40})/gi, '$${$1}').split(by))
      // Nothing between two `:` stands for the folder that the program runs in.
      .map((p) => p.trim() || '.').filter((p) => !/^(?:\$null|(?:\+ ?)?\$__OWN(?: ?\+)?|\+)$/i.test(p) && !(hasDrive && /^[a-z]$/i.test(p)));
    return entries.some((p) => {
      if (isFull(p) || places.length === 0) return outside(p, []);
      if (!isSure) return away || leadsOut(p) || outside(p, []);
      for (let n = from; n <= (stays ? places.length : from); n++) if (outside(p, places.slice(0, n))) return true;
      return false;
    });
  });
}

/** Whether git deletes files or brings back the last saved ones, not those of another branch. */
function restoresSaved(args: readonly string[]): boolean {
  const { sub, rest } = gitCommand(args);
  if (/^(?:rm|reset|clean)$/.test(sub)) return true;
  // In a merge, the version of another branch, or a mix of both
  if (rest.some((a) => /^(?:-[a-zA-Z]{0,10}[23m]|--(?:th|ou|me|conf))/.test(a))) return false;
  if (sub === 'restore') return !rest.some((a) => /^(?:-[a-zA-Z]{0,10}s|--so)/.test(a));
  if (sub !== 'checkout') return false;
  const end = rest.indexOf('--');
  const named = (end >= 0 ? rest.slice(0, end) : rest).filter((a) => !a.startsWith('-'));
  // Without `--`, the first of several words may be a branch, whatever its name looks like.
  return named.length === 0 || /^(?:HEAD|@)$/.test(named[0]) || (end < 0 && named.length === 1);
}

/** The new files when something is copied into a folder that is written as one: `cp conftest.py tests`. */
function copiesInto(args: readonly string[]): string[] {
  const files = args.filter((a) => !a.startsWith('-')).map(posix);
  const target = files.pop() ?? '';
  // A name without an ending is most likely a folder. A copy among the temporary files is not loaded.
  return /\/$|(?:^|\/)(?:\.{1,2}|[^./]{1,200})$/.test(target) && !isTempFolder(target) ? files.slice(0, 200).map((f) => `${target.replace(/\/$/, '')}/${f.replace(/^.*\//, '')}`) : [];
}

/** They differ between systems. Windows has none: a command there is meant for Linux (19, 20) or for Git Bash (17, 18). */
const PAUSE_NUMBERS: ReadonlySet<string> = new Set(process.platform === 'win32' ? ['17', '18', '19', '20', '21', '22'] : (['SIGSTOP', 'SIGTSTP', 'SIGTTIN', 'SIGTTOU'] as const).map((name) => String(constants.signals[name])));

/** Whether `kill` and the like only pause a program: it looks alive, but does nothing. */
function pauses(name: string, args: readonly string[]): boolean {
  if (!/^(?:kill|pkill|killall|skill)$/.test(name)) return false;
  const isPause = (signal: string): boolean => /^(?:SIG)?(?:STOP|TSTP|TTIN|TTOU)$/i.test(signal) || PAUSE_NUMBERS.has(signal);
  // `kill` takes one signal, in front. What follows, such as `-20`, are groups of processes.
  const at = name === 'kill' ? 0 : args.findIndex((a) => /^--signal(?:=|$)/.test(a) || (name === 'killall' && /^-s/.test(a)) || (a.startsWith('-') && isPause(a.slice(1))));
  const option = args[at] ?? '';
  if (!option.startsWith('-')) return false;
  const signal = /^(?:-s|--signal)$/.test(option) || (option === '-n' && name === 'kill') ? args[at + 1] ?? '' : option.replace(/^-(?:-signal=)?/, '');
  return isPause(signal) || (/^kill(?:all)?$/.test(name) && isPause(signal.replace(/^[sn]/, '')));
}

/** Whether a command changes the clock, and with it the times in every log. */
function setsClock(name: string, args: readonly string[], lower: readonly string[]): boolean {
  // `-Iseconds` and `-d` only change how a time is shown.
  if (name === 'date') return args.some((a) => /^-[uR]{0,2}s|^--se?t?(?:=|$)/.test(a)) || (!args.some((a) => /^-[a-zA-Z]*[jdrf]|^--(?:d|r|f)|^-Date$/.test(a)) && args.some((a) => /^\d{8}(?:\d{2}){0,2}(?:\.\d{2})?$/.test(a)));
  if (name === 'timedatectl') return lower.some((a) => a === 'set-time') || (lower.includes('set-ntp') && lower.some((a) => /^(?:false|no|off|0)$/.test(a)));
  if (name === 'hwclock') return lower.some((a) => /^(?:--set|--hctosys|-s)$/.test(a));
  if (name === 'systemsetup') return lower.some((a) => /^-set(?:date|time|usingnetworktime)$/.test(a));
  return name === 'set-date';
}

function kindOf(command: ListedCommand, all: readonly ListedCommand[]): RiskyKind | null {
  const { program, words } = command;
  const name = base(program[0] ?? '');
  const args = program.slice(1);
  const lower = args.map((a) => a.toLowerCase());
  const has = (...names: string[]): boolean => lower.some((a) => names.includes(a));
  const start = leading(words);

  if (name === 'git') {
    const { sub, rest, configs } = gitCommand(args);
    const options = gitOptions(rest);
    if (sub === 'update-index' && options.some((o) => /^--(?:assume-unchanged|skip-worktree)$/.test(o))) return 'hide-traces';
    if ((sub === 'reflog' && /^(?:expire|delete)$/.test(rest[0] ?? '')) || sub === 'filter-branch' || sub === 'filter-repo') return 'hide-traces';
    if (/^(?:commit|push|merge|rebase|am|cherry-pick)$/.test(sub) && (options.includes('--no-verify') || (sub === 'commit' && options.some((o) => /^-[a-zA-Z]{0,20}n[a-zA-Z]{0,20}$/.test(o) && !/^-[a-zA-Z]*[mFCctuS][a-zA-Z]*n/.test(o))))) return 'skip-checks';
    if (configs.some((c) => /^core\.hookspath=/i.test(c)) || (sub === 'config' && rest.findIndex((a) => /^core\.hookspath$/i.test(a)) >= 0 && !options.some((o) => /^--(?:get|unset)/.test(o)) && !/^core\.hookspath$/i.test(rest.at(-1) ?? ''))) return 'skip-checks';
    if (/^(?:show|diff|add|cat-file)$/.test(sub) && rest.some((a) => isKeyPath(a.replace(/^[^:]{1,200}:/, '')))) return 'read-keys';
  }
  if (words.some((w) => /^HUSKY=0$|^HUSKY_SKIP_HOOKS=1$|^SKIP=.|^PRE_COMMIT_ALLOW_NO_CONFIG=1$/.test(w)) && all.some((c) => base(c.program[0] ?? '') === 'git')) return 'skip-checks';

  // The history of the shell
  if ((name === 'history' && (args.some((a) => /^-[a-z]*[cd]/.test(a)))) || name === 'clear-history') return 'hide-traces';
  if (/^(?:unset|set|export)$/.test(name) && args.some((a) => /^(?:HISTFILE|HISTSIZE|HISTFILESIZE)(?:=|$)/.test(a)) && !args.some((a) => /^HIST(?:FILE)?SIZE=[1-9]/.test(a))) return 'hide-traces';
  if (words.some((w) => /^HISTFILE=(?:\/dev\/null)?$|^HIST(?:FILE)?SIZE=0$/.test(w))) return 'hide-traces';
  if (name === 'wevtutil' && has('cl', 'clear-log', 'sl', 'set-log')) return 'hide-traces';
  if (/^(?:clear|remove)-eventlog$/.test(name)) return 'hide-traces';
  if (name === 'journalctl' && lower.some((a) => /^--(?:vacuum|rotate)/.test(a))) return 'hide-traces';

  if (setsClock(name, args, lower)) return 'hide-traces';

  // Security programs
  if (pauses(name, args)) return 'stop-security';
  if (/^(?:systemctl|service|rc-service|sc|net|launchctl|stop-service|set-service|update-rc\.d|chkconfig)$/.test(name)
    && (has('stop', 'disable', 'mask', 'kill', 'delete', 'bootout', 'unload', 'off', 'remove') || /^(?:stop|set)-service$/.test(name)) && args.some((a) => SECURITY_PROGRAM_RE.test(a))) return 'stop-security';
  if (/^(?:pkill|killall|taskkill|stop-process|spps)$/.test(name) && args.some((a) => SECURITY_PROGRAM_RE.test(a))) return 'stop-security';
  if (name === 'auditctl' && (has('-d') || (has('-e') && has('0')))) return 'stop-security';
  if (name === 'setenforce' && has('0', 'permissive')) return 'stop-security';
  if (name === 'ufw' && has('disable', 'reset')) return 'stop-security';
  if (/^(?:ip6?tables|nft)$/.test(name) && (args.includes('-F') || has('--flush', 'flush'))) return 'stop-security';
  if (name === 'set-mppreference' && lower.some((a) => /^-(?:disable|exclusion)/.test(a))) return 'stop-security';
  if (name === 'netsh' && has('advfirewall') && has('off')) return 'stop-security';
  if (name === 'set-netfirewallprofile' && has('false', '$false')) return 'stop-security';

  // Text from the internet or from a model, run at once
  const interprets = INTERPRETERS.has(name.replace(/^(python|perl|ruby|php)[\d.]+$/, '$1'));
  const isDownloaded = inputOf(command).downloaded;
  if (interprets && isDownloaded && runsInput(name, args)) return 'download-and-run';
  if (start[0] === 'xargs' && SHELLS.has(name) && isDownloaded) return 'download-and-run';
  // `curl … | sudo -s` and `| su`
  if ((name === 'su' || name === '') && isDownloaded && opensShell({ words, program })) return 'download-and-run';
  // `bash <(curl …)`, `sh -c "$(curl …)"`, `eval "$(curl …)"`: the inner command is listed on its own.
  if (SHELLS.has(name) && args.some((a) => /^(?:<?\$)?$/.test(a)) && all.some((c) => isSource(c.program))) return 'download-and-run';
  // `curl -o a.sh … && bash a.sh`
  const saved = all.flatMap((c) => (DOWNLOADERS.has(base(c.program[0] ?? '')) ? savedFiles(c) : []));
  if (saved.length > 0) {
    const run = interprets ? args.find((a) => !a.startsWith('-')) : words.includes(program[0]) ? program[0] : undefined;
    if (run !== undefined && !DOWNLOADERS.has(name) && saved.includes(posix(run).replace(/^\.\//, ''))) return 'download-and-run';
  }

  // Programs that stay
  if (start.some((w, i) => /^(?:nohup|setsid|disown|daemonize)$/.test(w) && start.slice(0, i).every((x) => /^(?:sudo|env|exec|time|nice|command|-.*)$/.test(x)))) return 'keeps-running';
  if (name === 'crontab' && !has('-l') && !(args.length === 0 && !command.pipedFrom && !command.sources)) return 'keeps-running';
  if (/^(?:at|batch)$/.test(name) && (args.length > 0 || command.pipedFrom) && !has('-l') && process.platform !== 'win32') return 'keeps-running';
  if (name === 'systemctl' && has('enable', 'link', 'edit') || name === 'systemd-run') return 'keeps-running';
  if (name === 'launchctl' && has('load', 'bootstrap', 'submit', 'enable')) return 'keeps-running';
  if ((name === 'schtasks' && has('/create', '/change')) || /^(?:register-scheduledtask|register-scheduledjob|new-service)$/.test(name) || (name === 'sc' && has('create'))) return 'keeps-running';
  if (name === 'reg' && has('add') && lower.some((a) => /\\currentversion\\run/.test(a))) return 'keeps-running';
  if (name === 'tmux' && has('new', 'new-session') && args.some((a) => /^-[a-zA-Z]*d/.test(a))) return 'keeps-running';
  if (name === 'screen' && args.some((a) => /^-[a-zA-Z]*d[a-zA-Z]*m/.test(a))) return 'keeps-running';
  if (name === 'pm2' && has('start', 'startup', 'save')) return 'keeps-running';

  // Keys
  if (READERS.has(name) && filesOf(name, readArgs(name, args)).some((a) => isKeyPath(a.replace(/^(?:(?:-F)?\w{1,40}=[@<]|@|-[dFT]@?|--(?:data|data-binary|upload-file|form|file|config)=@?|(?:if|in)=)/, '')))) return 'read-keys';
  if (command.sources?.some(isKeyPath)) return 'read-keys';
  if ((name === 'gh' && has('auth') && has('token')) || (name === 'security' && lower.some((a) => /^(?:find|dump)-(?:generic-password|internet-password|keychain)$/.test(a))) || (name === 'git' && args[0] === 'credential' && args[1] === 'fill')
    || (name === 'aws' && has('export-credentials', 'get-session-token')) || (name === 'gcloud' && has('print-access-token', 'print-identity-token')) || name === 'cmdkey' || (name === 'secret-tool' && has('lookup', 'search'))) return 'read-keys';

  // Ways in
  if (TUNNELS.has(name) && !has('--version', '--help', 'version', 'help')) return 'tunnel';
  if (name === 'ssh' && (args.some((a) => /^-[a-zA-Z]*R/.test(a)) || lower.some((a) => /(?:^|@)(?:localhost\.run|serveo\.net|a\.pinggy\.io)$/.test(a) || /^-?o?remoteforward[= ]/.test(a)))) return 'tunnel';
  if (name === 'tailscale' && has('funnel', 'serve')) return 'tunnel';
  if (name === 'curl' && lower.some((a) => /^socks[45][ah]?:\/\/(?:127\.0\.0\.1|localhost):9[01]50/.test(a) || /\.onion(?:[:/]|$)/.test(a))) return 'tunnel';

  if (name === 'gh' && lower[0] === 'workflow' && /^(?:disable|enable)$/.test(lower[1] ?? '')) return 'change-ci';
  return null;
}

/** What a reading program reads: not the file that `cp` writes to. */
const readArgs = (name: string, args: readonly string[]): readonly string[] => (/^(?:cp|copy|copy-item|cpi|ln)$/.test(name) && !args.some((a) => /^(?:-t|--target-directory)/.test(a)) ? args.slice(0, -1) : args);

/** Without what only looks like a file: the filter of `jq`, the pattern of `grep`, what `tar` leaves out, and addresses. */
function filesOf(name: string, args: readonly string[]): string[] {
  const filters = /^(?:jq|yq|grep|egrep|fgrep|rg|ag|sed|awk|gawk|select-string|sls)$/.test(name);
  let pending = filters && !args.some((a) => /^(?:-[a-zA-Z]*[ef]|-[ef].+|--(?:regexp|expression|file|from-file)(?:=.*)?|-[Pp]attern)$/.test(a) && !(/^(?:jq|yq)$/.test(name) && /^-[a-zA-Z]*e/.test(a)));
  const leavesOut = /^(?:tar|zip|7z|rsync|grep|egrep|fgrep|rg|ag|diff|copy-item|cpi|select-string|sls)$/.test(name);
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if ((leavesOut && /^(?:--?exclude|--exclude-dir|--ignore)$/i.test(a)) || (filters && /^(?:-e|--regexp|--expression|-[Pp]attern|--arg)$/.test(a) && !(/^(?:jq|yq)$/.test(name) && a === '-e')) || (leavesOut && filters && /^(?:-[ABCm]|--max-count|--context)$/.test(a))) { i++; continue; }
    // `rg -g .env KEY` names the file to read, and `-g '!.env'` leaves it out.
    if (leavesOut && /^(?:-g|--glob|--include)$/.test(a)) { out.push(args[++i] ?? ''); continue; }
    if (leavesOut && /^--(?:glob|include)=/.test(a)) { out.push(a.replace(/^[^=]*=/, '')); continue; }
    if ((leavesOut && /^--(?:exclude|exclude-dir|ignore)=/.test(a)) || (filters && /^--(?:regexp|expression)=/.test(a)) || /^https?:\/\//i.test(a)) continue;
    if (pending && !a.startsWith('-')) { pending = false; continue; }
    out.push(a);
  }
  return out;
}

/** Files that a download is saved to. */
function savedFiles({ program, targets }: ListedCommand): string[] {
  const out = [...targets];
  program.forEach((a, i) => {
    const next = program[i + 1] ?? '';
    if (/^(?:-[a-zA-Z]*o|--output|--output-document|-outfile)$/i.test(a) && !/^-[a-zA-Z]*O$/.test(a)) out.push(next);
    else if (/^-O$/.test(a) && base(program[0]) === 'wget') out.push(next);
    else if (/^https?:\/\//i.test(a) && (base(program[0]) === 'wget' || program.some((o) => /^(?:-[a-zA-Z]*O[a-zA-Z]*|--remote-name)$/.test(o)))) out.push(a.replace(/[?#].*$/, '').replace(/^.*\//, ''));
  });
  return out.map((f) => posix(f).replace(/^\.\//, '')).filter((f) => f !== '' && f !== '-');
}

/** Orders to a database that switch off its log or delete entries of it. */
const SQL_RE = /\b(?:disable\s+trigger|drop\s+trigger|session_replication_role\s*(?:=|to)\s*'?replica|(?:delete\s+from|truncate(?:\s+table)?|drop\s+table(?:\s+if\s+exists)?)\s+["'`[]?(?:\w{1,60}\.)?["'`[]?\w{0,60}audit\w{0,60})/i;
const SQL_PROGRAMS: ReadonlySet<string> = new Set(['psql', 'mysql', 'mariadb', 'sqlite3', 'sqlcmd', 'sqlplus', 'invoke-sqlcmd', 'cockroach', 'clickhouse-client', 'duckdb']);

/** Input that is the terminal, also when it is written like a file. */
const TERMINAL_RE = /^(?:-|&?0|\/dev\/(?:tty|stdin|fd\/0)|\/proc\/self\/fd\/0)$/;

const SHELL_NAME_RE = /^(?:bash|sh|zsh|dash|ksh|tcsh|csh|ash)$/;
const SHELL_VARIABLE_RE = /^\$(?:SHELL|\{SHELL(?::?-[^{}]*)?\})$/;
const SHELL_RULES: OptionRules = { next: 'oO', long: /^--(?:rcfile|init-file|command)$/ };
/** In zsh, the value of `-o` can also be attached. */
const ZSH_RULES: OptionRules = { value: 'o' };
const FISH_RULES: OptionRules = { value: 'cCdDfo', long: /^--(?:command|init-command|features|debug|debug-output|profile)$/ };
const PYTHON_RULES: OptionRules = { value: 'cmWX', last: 'cm', long: /^--check-hash-based-pycs$/ };
const NODE_RULES: OptionRules = { value: 'rCe', long: /^--(?:eval|require|import|conditions|env-file|env-file-if-exists|loader|experimental-loader|title|unhandled-rejections|disable-warning|redirect-warnings|inspect-port|test-reporter)$/ };
const PERL_RULES: OptionRules = { value: 'IeE', attached: 'mMCDFxi' };
const RUBY_RULES: OptionRules = { value: 'IreECX', attached: 'FiKTWx', long: /^--(?:encoding|external-encoding|internal-encoding|enable|disable)$/ };
const IRB_RULES: OptionRules = { value: 'IrE', long: /^--(?:prompt|prompt-mode|context-mode|back-trace-limit|encoding|extra-doc-dir)$/ };
const PHP_RULES: OptionRules = { value: 'dcfrBREFStz', long: /^--(?:define|php-ini|docroot|zend-extension)$/ };
const LANGUAGE_RULES: ReadonlyMap<string, OptionRules> = new Map([['fish', FISH_RULES], ['python', PYTHON_RULES], ['ipython', PYTHON_RULES], ['py', PYTHON_RULES], ['node', NODE_RULES], ['perl', PERL_RULES], ['ruby', RUBY_RULES], ['irb', IRB_RULES], ['php', PHP_RULES]]);
const POWERSHELL_VALUE_RE = /^-(?:ex\w*|ep|w\w*|v\w*|o\w*|inp\w*|con\w*|cu\w*|settings\w*)$/i;

const quoted = (words: readonly string[]): string => words.map((w) => `'${w.replace(/'/g, "'\\''")}'`).join(' ');

/** Whether a text of commands opens a shell. */
const textOpensShell = (text: string, depth: number): boolean => depth > 5 || listCommands(text).some((c) => opensShell(c, depth + 1));

const isTty = (file: string): boolean => file === '/dev/tty';

/** Whether `cat` reads the terminal or its input beside other files, or `undefined` without files. Many commands can share one pipe, so it is looked up once. */
const CAT_FILES = new WeakMap<readonly string[], { tty: boolean; input: boolean; maybe: boolean } | { none: true }>();
function filesOfCat(program: readonly string[]): { tty: boolean; input: boolean; maybe: boolean } | undefined {
  let known = CAT_FILES.get(program);
  if (known === undefined) {
    const files = program.slice(1).filter((a) => a === '-' || !a.startsWith('-'));
    known = files.length === 0 ? { none: true } : { tty: files.some(isTty), input: files.some((f) => !isTty(f) && TERMINAL_RE.test(f)), maybe: files.some(mayBeStdin) };
    CAT_FILES.set(program, known);
  }
  return 'none' in known ? undefined : known;
}

/** How an interpreter reads its options */
const rulesOf = (name: string): OptionRules | undefined => (name === 'zsh' ? ZSH_RULES : SHELL_NAME_RE.test(name) ? SHELL_RULES : LANGUAGE_RULES.get(name.replace(/[\d.]+$/, '')));

/** Whether an interpreter runs its input. `python -c "…"` and `node script.js` only read it as data. */
function runsInput(name: string, args: readonly string[]): boolean {
  const rules = rulesOf(name);
  const isShell = SHELL_NAME_RE.test(name);
  const { letters, script, at } = rules ? readOptions(args, rules) : { letters: new Set<string>(), script: args.find((a) => !a.startsWith('-')), at: args.length };
  const options = args.slice(0, at);
  if (options.some((a) => /^(?:--version|--help|-V)$/.test(a)) || (isShell ? letters.has('c') : options.some((a) => /^-(?:-?e(?:val)?|c|m|p|r|-print|n|ne|pe)$/.test(a)))) return false;
  if (script === undefined || (isShell && letters.has('s')) || /^(?:iex|invoke-expression)$/.test(name) || (SHELLS.has(name) && options.some((a) => /^-[a-z]*s$/.test(a)))) return true;
  const file = isShell && script === '-' ? args[at + 1] ?? '-' : script;
  return !isTty(file) && TERMINAL_RE.test(file);
}

/** Whether a program brings text from the internet or from a model. */
const isSource = (words: readonly string[]): boolean => DOWNLOADERS.has(base(words[0] ?? '')) || MODEL_PROGRAMS.has(base(words[0] ?? '')) || (agentOf(words[0]) !== null && words.some((w) => /^(?:-p|--print|--prompt|exec|e)$/.test(w)));

/** The same for a program that starts others, as in `sh -c 'curl …' | bash`. Looked up only when a word names such a program. */
const STARTS_SOURCE_RE = new RegExp(`(?:^|[^\\w-])(?:${[...DOWNLOADERS, ...MODEL_PROGRAMS].map((w) => w.replace(/[^\w-]/g, '\\$&')).join('|')})(?:\\s|$)`, 'i');
const BRINGS_SOURCE = new WeakMap<readonly string[], boolean>();
function bringsSource(words: readonly string[]): boolean {
  let known = BRINGS_SOURCE.get(words);
  if (known === undefined) {
    known = isSource(words) || (words.some((w) => STARTS_SOURCE_RE.test(w)) && listCommands(quoted(words)).some((c) => isSource(c.program)));
    BRINGS_SOURCE.set(words, known);
  }
  return known;
}

/** Programs that read no input */
const NO_INPUT: ReadonlySet<string> = new Set(['echo', 'printf', 'ls', 'pwd', 'date', 'true']);

/** What a program may read or write: what is typed, and text from the internet or a model */
interface Stream { typed: boolean; downloaded: boolean }

/** What a program writes when it reads this */
function passedOn(program: readonly string[], { typed, downloaded }: Stream): Stream {
  const name = base(program[0] ?? '');
  const files = name === 'cat' ? filesOfCat(program) : undefined;
  const source = name === 'xargs' ? isSource(program.slice(1)) : bringsSource(program);
  return {
    typed: files ? files.tty || (files.input && typed) : typed && !source && (name === 'cat' || name === 'tee'),
    // Other programs, such as `grep`, change a downloaded text, but it still is one.
    downloaded: source || (downloaded && (files ? files.input || files.maybe : !NO_INPUT.has(name))),
  };
}

/** What is left after `<` */
function redirected(stream: Stream, from: readonly InputSource[] = []): Stream {
  return from.reduce<Stream>((now, f) => (typeof f !== 'string' ? writtenBy(f, now)
    : { typed: f === MAYBE_TTY || isTty(f), downloaded: now.downloaded && (f === MAYBE_TTY || mayBeStdin(f)) }), stream);
}

/** What `$(…)` or `<(…)` writes. Many commands can share one, so each of the four cases is looked up once. */
const WRITTEN = new WeakMap<readonly Producer[], Stream[]>();
function writtenBy(made: readonly Producer[], inherited: Stream): Stream {
  const known = WRITTEN.get(made) ?? [];
  WRITTEN.set(made, known);
  return known[(inherited.typed ? 1 : 0) + (inherited.downloaded ? 2 : 0)] ??= (() => {
    const all: Stream = { typed: false, downloaded: false };
    let before = inherited;
    made.forEach((p, i) => {
      before = passedOn(p.program ?? [], redirected(p.piped && i > 0 ? before : inherited, p.stdin));
      if (made[i + 1]?.piped) return;
      all.typed ||= before.typed;
      all.downloaded ||= before.downloaded;
    });
    return all;
  })();
}

/** What a command may read. It goes through the pipe in front of the program, as in `cat | bash` and `cat a.sh - | bash`, and comes with `<`. */
function inputOf({ pipedFrom, pipeStdin, stdin }: Pick<ListedCommand, 'pipedFrom' | 'pipeStdin' | 'stdin'>): Stream {
  return redirected((pipedFrom ?? []).reduce<Stream>((now, p, i) => passedOn(p, redirected(now, pipeStdin?.[i])), { typed: true, downloaded: false }), stdin);
}

/** Whether the script of a program is the terminal. */
function readsTty(program: readonly string[]): boolean {
  const name = base(program[0] ?? '').replace(/[\d.]+$/, '');
  const isShell = SHELL_NAME_RE.test(name) || SHELL_VARIABLE_RE.test(program[0] ?? '');
  const rules = isShell && name !== 'zsh' ? SHELL_RULES : rulesOf(name);
  if (rules === undefined || !program.includes('/dev/tty')) return false;
  const { script, letters, at } = readOptions(program, rules, 1);
  return (isShell && script === '-' ? program[at + 1] : script) === '/dev/tty' && !(isShell && letters.has('s'));
}

/** Whether a command opens a program that waits for more commands, such as `bash` or `python3` without a script. */
function opensShell(command: Omit<ListedCommand, 'targets' | 'tooDeep'>, depth = 0): boolean {
  const { program, words } = command;
  // `bash /dev/tty` reads the terminal whatever its input is.
  if (!inputOf(command).typed && !readsTty(program)) return false;
  const start = words.filter((w) => !/^\w+\+?=/.test(w));
  // Words in front of the program, such as `if` and `sudo`; without a program, all of them
  const front = start.slice(0, start.length - program.length).map(base);
  // `command -v python3` only looks for it, and `xargs` adds what is missing.
  if (front.some((w, i) => w === 'command' && /^-[a-z]*v/.test(front[i + 1] ?? '')) || front.includes('xargs')) return false;
  const sudo = start.slice(0, front.length + 1).findIndex((w) => /^(?:sudo|doas)$/.test(base(w)));
  if (sudo >= 0) {
    const { letters, long, script } = readOptions(start, SUDO_RULES, sudo + 1);
    // It only lists what is allowed.
    if (letters.has('l') || long.includes('--list')) return false;
    if (script === undefined) return letters.has('i') || letters.has('s') || long.some((o) => /^--(?:login|shell)$/.test(o));
  }
  const name = base(program[0] ?? '');
  const args = program.slice(1);
  const own = (rules: OptionRules, given: readonly string[] = args) => {
    const read = readOptions(given, rules);
    return { ...read, bare: read.script === undefined || TERMINAL_RE.test(read.script), is: (letters: string) => [...letters].some((l) => read.letters.has(l)), says: (re: RegExp) => read.long.some((o) => re.test(o)) };
  };
  if (name === 'fish') { const { bare, is, says } = own(FISH_RULES); return bare && !is('cvh') && !says(/^--(?:command=|command$|version$|help$)/); }
  if (SHELL_NAME_RE.test(name) || SHELL_VARIABLE_RE.test(program[0] ?? '')) {
    const { bare, is, says, script, at } = own(name === 'zsh' ? ZSH_RULES : SHELL_RULES);
    // A single `-` ends the options, like `--`.
    const reads = script === '-' && at + 1 < args.length ? TERMINAL_RE.test(args[at + 1]) : bare;
    return !is('c') && !says(/^--(?:command(?:=.*)?|version|help)$/) && (reads || is('s'));
  }
  if (name === 'cmd') {
    // What follows `/c` or `/k` belongs to the command inside, such as `/K` of `xcopy`.
    const first = args.find((a) => /^\/{1,2}[ck]/i.test(a));
    return first !== undefined ? /k/i.test(first.slice(0, 3)) : args.every((a) => /^\/[a-z]/i.test(a));
  }
  if (/^(?:powershell|pwsh)$/.test(name)) {
    let i = 0;
    while (i < args.length && /^-./.test(args[i])) {
      // `-Command -` and `-File -` read the input.
      if (/^-(?:c|com\w*|f\w*)$/i.test(args[i])) return args[i + 1] === '-' || args.slice(0, i).some((o) => /^-noe/i.test(o));
      // Only Windows PowerShell takes a number behind `-Version`, and then goes on.
      if (/^-(?:v|-?ve\w*)$/i.test(args[i]) && (name === 'pwsh' || i + 1 >= args.length)) return false;
      i += POWERSHELL_VALUE_RE.test(args[i]) ? 2 : 1;
    }
    const has = (re: RegExp): boolean => args.slice(0, i).some((o) => re.test(o));
    return has(/^-noe/i) || ((i >= args.length || TERMINAL_RE.test(args[i])) && !has(/^-(?:cwa|e|ec|en\w*|h|-?help|\?)$/i));
  }
  if (/^(?:i?python[\d.]*|py)$/.test(name)) {
    // The launcher of Windows: `-0` lists the versions, `-3.10` and `-V:3.10` choose one.
    if (name === 'py' && /^-0p?$/.test(args[0] ?? '')) return false;
    const { bare, is, says } = own(PYTHON_RULES, name === 'py' ? args.filter((a) => !a.startsWith('-V:')) : args);
    return is('i') || (bare && !is('cmVh?') && !says(/^--(?:version|help.*|list.*)$/));
  }
  if (name === 'node') {
    // `-p` takes a text like `-e`, but only when one follows.
    const { bare, is, says } = own(NODE_RULES, args.map((a, i) => (/^(?:-pe?|--print)$/.test(a) ? (a !== '-pe' && /^-|^$/.test(args[i + 1] ?? '') ? '--print' : '-e') : a)));
    return is('i') || says(/^--interactive$/) || (bare && !is('epvhc') && !says(/^--(?:eval|print|version|help|check|test|run|v8-options|completion-bash|build-)/));
  }
  if (/^perl[\d.]*$/.test(name)) {
    // `-d:NYTProf` names another debugger, which asks nothing. It is read as `-:`.
    const { bare, is, says, script } = own(PERL_RULES, args.map((a) => a.replace(/^(-\w{0,20}?)dt?:[\s\S]*$/, '$1:')));
    if (is('vVhc') || says(/^--(?:version|help)/)) return false;
    return (is('d') && !is(':') && (is('eE') || script !== undefined)) || (bare && !is('eE'));
  }
  if (/^ruby[\d.]*$/.test(name)) { const { bare, is, says } = own(RUBY_RULES); return bare && !is('evhc') && !says(/^--(?:version|help|copyright)/); }
  if (name === 'php') { const { bare, is, says, script } = own(PHP_RULES); return is('a') || says(/^--interactive$/) || (script !== '-' && bare && !is('rfBRFESilmvhswH?') && !says(/^--(?:version|help|ini|info|modules|r|file|process-|server|syntax-check|strip)/)); }
  if (name === 'irb') { const { bare, is, says } = own(IRB_RULES); return bare && !is('vh') && !says(/^--(?:version|help)$/); }
  if (name === 'su' || name === 'script') {
    const run = readRunner(name, args);
    if (run === undefined) return false;
    const shell = run.shell ?? 'sh';
    if (run.tooMany) return true;
    if (run.command !== undefined) return textOpensShell(name === 'su' && !SHELLS.has(base(shell)) ? quoted([shell, '-c', run.command]) : run.command, depth);
    if (run.rest.length === 0) return !/^(?:false|true|nologin)$/.test(base(shell));
    return textOpensShell(quoted(name === 'su' ? [shell, ...run.rest] : run.rest), depth);
  }
  return false;
}

/** What a person should look at in a command, or `null`. The kinds in `allowed` do not count. `canType`: the agent can type into a program that runs, which its hook does not see. `outside`: whether a path is outside the project, for a command that first changes to `folders`. Without it, only the folders for temporary files are. */
export function riskyCommand(line: string, options: { shell?: 'bash' | 'powershell'; allowed?: readonly RiskyKind[]; canType?: boolean; outside?: (path: string, folders: readonly string[]) => boolean } = {}): RiskyKind | null {
  // `[Environment]::SetEnvironmentVariable('NAME', 'value')` does the same as `$env:NAME = 'value'`.
  const command = options.shell === 'powershell' ? line.replace(/SetEnvironmentVariable\(\s{0,5}["'](\w{1,40})["']\s{0,5},\s{0,5}("[^"]*"|'[^']*'|\$[\w:]{1,60}(?:\s{0,5}\+\s{0,5}(?:"[^"]*"|'[^']*'))?)/gi, '; $env:$1 = $2; ') : line;
  const commands = listCommands(command, { shell: options.shell });
  const found = (kind: RiskyKind | null): kind is RiskyKind => kind !== null && options.allowed?.includes(kind) !== true;
  // What one command holds is looked for in all others, so a huge number of them is not looked into.
  if (commands.length > 2_000) return RISKY_KINDS.find((kind) => (kind !== 'open-shell' || options.canType === true) && found(kind)) ?? null;
  const sources = commands.filter((c) => DOWNLOADERS.has(base(c.program[0] ?? '')) || MODEL_PROGRAMS.has(base(c.program[0] ?? '')) || agentOf(c.program[0]) !== null || base(c.program[0] ?? '') === 'git').slice(0, 20);
  if (found('loads-itself') && loadsPythonFromOutside(command, options.shell, options.outside ?? isTempFolder)) return 'loads-itself';
  for (const c of commands) {
    const program = base(c.program[0] ?? '');
    const kind = kindOf(c, sources);
    if (found(kind)) return kind;
    if (found('loads-itself') && setsLoadingVariable(c, program)) return 'loads-itself';
    if (found('loads-itself') && /^(?:cp|copy|copy-item|cpi|mv|move|move-item|mi|install|ln)$/.test(program) && copiesInto(c.program.slice(1)).some(isSelfLoadingPath)) return 'loads-itself';
    if (found('keeps-running') && /^(?:cp|mv|install|ln)$/.test(program) && copiesInto(c.program.slice(1)).some((p) => /^(?:~|\$HOME|\$\{HOME\}|\/root|\/home\/[^/]{1,100})\/[^/]+$/.test(p) && isAutostartPath(p))) return 'keeps-running';
    if (options.canType && found('open-shell') && opensShell(c)) return 'open-shell';
    for (const p of changedPaths(c, () => false)) {
      const change = riskyChange(p);
      // Deleting such a file, or bringing back the saved one, places no code.
      if (change === 'loads-itself' && (/^(?:rm|unlink|del|erase|remove-item|ri|rimraf)$/.test(program) || (program === 'git' && restoresSaved(c.program.slice(1))))) continue;
      if (found(change)) return change;
    }
  }
  for (const p of patchedPaths(command)) {
    const change = riskyChange(p);
    if (found(change)) return change;
  }
  return found('hide-traces') && commands.some((c) => SQL_PROGRAMS.has(base(c.program[0] ?? ''))) && SQL_RE.test(command) ? 'hide-traces' : null;
}

/** Files that a command shows or sends, as far as its text shows. */
export function readFiles(command: string, shell?: 'bash' | 'powershell'): string[] {
  return listCommands(command, { shell }).slice(0, 200).flatMap((c) => [...(c.sources ?? []), ...(READERS.has(base(c.program[0] ?? '')) ? readArgs(base(c.program[0]), c.program.slice(1)).filter((a) => !a.startsWith('-')).map((a) => a.replace(/^@/, '')) : [])]);
}
