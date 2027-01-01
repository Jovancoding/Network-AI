/**
 * Actions that a person should look at before a coding agent does them: hiding
 * traces, skipping checks, stopping a security program, starting something that
 * outlives the agent, running a script straight from the internet, reading
 * keys, opening a way in from the internet, and changing the checks on the
 * build server.
 *
 * They are tripwires, not boundaries. A command that hides behind a script
 * file, an alias, or a program of its own is not seen.
 *
 * @module RiskyCommands
 */

import { listCommands, type ListedCommand } from './destructive-commands';
import { agentOf, base, changedPaths, patchedPaths } from './hook-tripwires';

/** Each kind can be allowed on its own (`allowRiskyCommands`, `--allow-risky`). */
export const RISKY_KINDS = ['hide-traces', 'skip-checks', 'stop-security', 'keeps-running', 'download-and-run', 'read-keys', 'tunnel', 'change-ci', 'open-shell'] as const;
export type RiskyKind = (typeof RISKY_KINDS)[number];

/** What a person is told */
export const RISKY_REASONS: Readonly<Record<RiskyKind, string>> = {
  'hide-traces': 'can hide what was done',
  'skip-checks': 'skips the checks of git',
  'stop-security': 'can stop a security program or the log of the system',
  'keeps-running': 'can leave something running after the agent has stopped',
  'download-and-run': 'runs text from the internet, or from an AI model, that nobody has looked at',
  'read-keys': 'reads a file or a store with keys or passwords',
  tunnel: 'can open a way from the internet into this computer, or hide where a connection comes from',
  'change-ci': 'changes what your build server runs',
  'open-shell': 'opens a shell or another program that takes commands later, and those are not checked',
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

/** The kind of a change of a file, or `null`. */
export function riskyChange(path: string): RiskyKind | null {
  if (isCiPath(path)) return 'change-ci';
  return isAutostartPath(path) ? 'keeps-running' : null;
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

  // Security programs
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
  const isSource = (words_: readonly string[]): boolean => DOWNLOADERS.has(base(words_[0] ?? '')) || MODEL_PROGRAMS.has(base(words_[0] ?? '')) || (agentOf(words_[0]) !== null && words_.some((w) => /^(?:-p|--print|--prompt|exec|e)$/.test(w)));
  if (interprets && command.pipedFrom?.some(isSource)
    // `curl … | python -c "…"` and `| node script.js`: the text is only data, except for a shell without a script.
    && (args.every((a) => a.startsWith('-') && !/^-(?:-?e(?:val)?|c|m|p|r|-print|n|ne|pe)$/.test(a)) || (SHELLS.has(name) && args.some((a) => /^-[a-z]*s$/.test(a))) || /^(?:iex|invoke-expression)$/.test(name))) return 'download-and-run';
  if (start[0] === 'xargs' && SHELLS.has(name) && command.pipedFrom?.some(isSource)) return 'download-and-run';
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

/** How a program reads its options, for {@link opensShell}. */
interface OptionRules {
  /** Letters with a value, attached or in the next word */
  value?: string;
  /** Letters whose value is always in the next word, so that more letters can follow */
  next?: string;
  /** Letters whose value is only what is attached */
  attached?: string;
  /** Letters after which everything belongs to the script */
  last?: string;
  /** Long options with a value in the next word */
  long?: RegExp;
}

const SHELL_RULES: OptionRules = { next: 'oO', long: /^--(?:rcfile|init-file|command)$/ };
const FISH_RULES: OptionRules = { value: 'cCdDfo', long: /^--(?:command|init-command|features|debug|debug-output|profile)$/ };
const SUDO_RULES: OptionRules = { value: 'ughpCTURDrt', long: /^--(?:user|group|chdir|host|prompt|close-from|command-timeout|other-user|role|type|chroot)$/ };
const SU_RULES: OptionRules = { value: 'cgGsw', long: /^--(?:command|session-command|group|supp-group|shell|whitelist-environment)$/ };
const SCRIPT_RULES: OptionRules = { value: 'cEIOBTmo', attached: 't', long: /^--(?:command|echo|log-in|log-out|log-io|log-timing|logging-format|output-limit)$/ };
const PYTHON_RULES: OptionRules = { value: 'cmWX', last: 'cm', long: /^--check-hash-based-pycs$/ };
const NODE_RULES: OptionRules = { value: 'rCe', long: /^--(?:eval|require|import|conditions|env-file|env-file-if-exists|loader|experimental-loader|title|unhandled-rejections|disable-warning|redirect-warnings|inspect-port|test-reporter)$/ };
const PERL_RULES: OptionRules = { value: 'IeE', attached: 'mMCDFxi' };
const RUBY_RULES: OptionRules = { value: 'IreECX', attached: 'FiKTWx', long: /^--(?:encoding|external-encoding|internal-encoding|enable|disable)$/ };
const IRB_RULES: OptionRules = { value: 'IrE', long: /^--(?:prompt|prompt-mode|context-mode|back-trace-limit|encoding|extra-doc-dir)$/ };
const PHP_RULES: OptionRules = { value: 'dcfrBREFStz' };
const POWERSHELL_VALUE_RE = /^-(?:ex\w*|ep|w\w*|v\w+|o\w*|inp\w*|con\w*|cu\w*|settings\w*)$/i;

interface ReadOptions {
  letters: Set<string>;
  long: string[];
  /** The text of `-c`, `--command`, or `--session-command` */
  command?: string;
  script?: string;
  /** `--` came before the script */
  ended?: true;
  rest: string[];
}

/** The options in front of a script or another program, and what follows them. */
function readOptions(args: readonly string[], rules: OptionRules): ReadOptions {
  const read: ReadOptions = { letters: new Set(), long: [], rest: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--' || !/^[-+]./.test(a)) {
      const at = a === '--' ? i + 1 : i;
      return { ...read, ...(a === '--' ? { ended: true as const } : {}), script: args[at], rest: args.slice(at + 1) };
    }
    if (a.startsWith('--')) {
      read.long.push(a);
      const command = /^--(?:session-)?command(?:=([\s\S]*))?$/.exec(a);
      if (command) read.command = command[1] ?? args[i + 1] ?? '';
      if (rules.long?.test(a)) i++;
      continue;
    }
    let more = 0;
    for (let at = 1; at < a.length; at++) {
      const letter = a[at];
      read.letters.add(letter);
      if (rules.value?.includes(letter)) {
        const value = at + 1 < a.length ? a.slice(at + 1) : args[i + ++more] ?? '';
        if (letter === 'c') read.command = value;
        if (rules.last?.includes(letter)) return { ...read, script: '', rest: args.slice(i + more + 1) };
        break;
      }
      if (rules.attached?.includes(letter)) break;
      if (rules.next?.includes(letter)) more++;
    }
    i += more;
  }
  return read;
}

const quoted = (words: readonly string[]): string => words.map((w) => `'${w.replace(/'/g, "'\\''")}'`).join(' ');

/** Whether a text of commands opens a shell. */
const textOpensShell = (text: string, depth: number): boolean => depth > 5 || listCommands(text).some((c) => opensShell(c, depth + 1));

const isTty = (file: string): boolean => file === '/dev/tty';

/** Whether what is typed arrives at a program: through the pipe in front of it, as in `cat | bash` and `cat a.sh - | bash`, or with `<`. */
function getsTyped({ pipedFrom, pipeSources, sources, hasInput }: Pick<ListedCommand, 'pipedFrom' | 'pipeSources' | 'sources' | 'hasInput'>): boolean {
  // `<` counts more than the pipe, and the last one counts.
  const from = (typed: boolean, files: readonly string[]): boolean => files.reduce((t, f) => isTty(f) || (t && TERMINAL_RE.test(f)), typed);
  let typed = true;
  pipedFrom?.forEach((p, i) => {
    typed = from(typed, pipeSources?.[i] ?? []);
    const name = base(p[0] ?? '');
    const files = p.slice(1).filter((a) => a === '-' || !a.startsWith('-'));
    if (name === 'cat') typed = files.length === 0 ? typed : files.some((f) => isTty(f) || (typed && TERMINAL_RE.test(f)));
    else typed = typed && name === 'tee';
  });
  return hasInput !== true && from(typed, sources ?? []);
}

/** Whether a command opens a program that waits for more commands, such as `bash` or `python3` without a script. */
function opensShell(command: Omit<ListedCommand, 'targets' | 'tooDeep'>, depth = 0): boolean {
  const { program, words } = command;
  // `bash /dev/tty` reads the terminal whatever its input is.
  if (!getsTyped(command) && !program.slice(1).some(isTty)) return false;
  const start = words.filter((w) => !/^\w+\+?=/.test(w));
  // Words in front of the program, such as `if` and `sudo`; without a program, all of them
  const front = start.slice(0, start.length - program.length).map(base);
  // `command -v python3` only looks for it, and `xargs` adds what is missing.
  if (front.some((w, i) => w === 'command' && /^-[a-z]*v/.test(front[i + 1] ?? '')) || front.includes('xargs')) return false;
  const sudo = start.slice(0, front.length + 1).findIndex((w) => base(w) === 'sudo');
  if (sudo >= 0) {
    const { letters, long, script } = readOptions(start.slice(sudo + 1), SUDO_RULES);
    if (script === undefined) return letters.has('i') || letters.has('s') || long.some((o) => /^--(?:login|shell)$/.test(o));
  }
  const name = base(program[0] ?? '');
  const args = program.slice(1);
  const own = (rules: OptionRules, given: readonly string[] = args) => {
    const read = readOptions(given, rules);
    return { ...read, bare: read.script === undefined || TERMINAL_RE.test(read.script), is: (letters: string) => [...letters].some((l) => read.letters.has(l)), says: (re: RegExp) => read.long.some((o) => re.test(o)) };
  };
  if (name === 'fish') { const { bare, is, says } = own(FISH_RULES); return bare && !is('cvh') && !says(/^--(?:command=|command$|version$|help$)/); }
  if (/^(?:bash|sh|zsh|dash|ksh|tcsh|csh|ash)$/.test(name) || /^\$(?:SHELL|\{SHELL\})$/.test(program[0] ?? '')) {
    const { bare, is, says, script, rest } = own(SHELL_RULES);
    // A single `-` ends the options, like `--`.
    const reads = script === '-' && rest.length > 0 ? TERMINAL_RE.test(rest[0]) : bare;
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
  if (name === 'php') { const { bare, is, says, script } = own(PHP_RULES); return is('a') || says(/^--interactive$/) || (script !== '-' && bare && !is('rfBRFESilmvhswH?') && !says(/^--(?:version|help|ini|r)/)); }
  if (name === 'irb') { const { bare, is, says } = own(IRB_RULES); return bare && !is('vh') && !says(/^--(?:version|help)$/); }
  // `su` and `script` also take options behind the name of the user or the file, and the last command counts.
  if (name === 'su' || name === 'script') {
    const words: string[] = [];
    let given: string | undefined;
    // `-t 0` of macOS
    for (let left: readonly string[] = name === 'script' ? args.filter((a, i) => !(/^\d+$/.test(a) && /^-\w*t$/.test(args[i - 1] ?? ''))) : args; ;) {
      const { letters, long, command: text, script, ended, rest } = readOptions(left, name === 'su' ? SU_RULES : SCRIPT_RULES);
      if (letters.has('V') || letters.has('h') || long.some((l) => /^--(?:version|help)$/.test(l))) return false;
      given = text ?? given;
      if (script === undefined) break;
      words.push(script);
      // Nobody needs so many, and reading them all takes long.
      if (words.length > 50) return true;
      left = rest;
      // What follows belongs to the shell of `su`, or is the command that `script` of macOS runs.
      if (ended || (name === 'script' && words.length === 2)) { words.push(...rest); break; }
    }
    if (given !== undefined) return textOpensShell(given, depth);
    const inner = words.slice(words[0] === '-' && name === 'su' ? 2 : 1);
    return inner.length === 0 || textOpensShell(quoted(name === 'su' ? ['sh', ...inner] : inner), depth);
  }
  return false;
}

/** What a person should look at in a command, or `null`. The kinds in `allowed` do not count. `canType`: the agent can type into a program that runs, which its hook does not see. */
export function riskyCommand(command: string, options: { shell?: 'bash' | 'powershell'; allowed?: readonly RiskyKind[]; canType?: boolean } = {}): RiskyKind | null {
  const commands = listCommands(command, { shell: options.shell });
  const found = (kind: RiskyKind | null): kind is RiskyKind => kind !== null && options.allowed?.includes(kind) !== true;
  // What one command holds is looked for in all others, so a huge number of them is not looked into.
  if (commands.length > 2_000) return RISKY_KINDS.find((kind) => (kind !== 'open-shell' || options.canType === true) && found(kind)) ?? null;
  const sources = commands.filter((c) => DOWNLOADERS.has(base(c.program[0] ?? '')) || MODEL_PROGRAMS.has(base(c.program[0] ?? '')) || agentOf(c.program[0]) !== null || base(c.program[0] ?? '') === 'git').slice(0, 20);
  for (const c of commands) {
    const kind = kindOf(c, sources);
    if (found(kind)) return kind;
    if (options.canType && found('open-shell') && opensShell(c)) return 'open-shell';
    for (const p of changedPaths(c, () => false)) {
      const change = riskyChange(p);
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
