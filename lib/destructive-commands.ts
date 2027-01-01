/**
 * Recognizes shell commands that delete folders, force-push, throw away
 * uncommitted work, or erase a disk, for Bash and PowerShell.
 *
 * It reads the command the way a shell splits it, so text that only mentions
 * such a command (a commit message, a search pattern, a here-document) does
 * not count. It is a tripwire against accidents: scripts, aliases, variables,
 * and programs with their own delete function are not looked into. Use a
 * sandbox for an agent you do not trust.
 *
 * @module DestructiveCommands
 * @version 1.0.0
 */

import { readOptions, readRunner, SUDO_RULES } from './command-options';

/** What an input comes from: a file, `<<` for a text in the command line, or the commands of `$(…)` and `<(…)` that write it. */
export type InputSource = string | readonly Producer[];

/** A command whose output another one reads */
export interface Producer {
  /** The program and its arguments, without `sudo` and similar */
  program?: string[];
  piped: boolean;
  stdin?: readonly InputSource[];
}

/** After `exec < /dev/tty`, which may sit behind `&&` or `if`: the input is as before, or the terminal. */
export const MAYBE_TTY = '?/dev/tty';

/** Whether a name may stand for `/dev/stdin`, such as `"$input"`, `/dev/std*`, `/proc/$$/fd/0`, or the 3 of `<&3`. */
export const mayBeStdin = (file: string): boolean => /[$*?[{]|^\d+$|(?:^|\/)(?:dev|proc)\//.test(file) && file !== '/dev/null' && file !== '/dev/tty' && file !== MAYBE_TTY;

/** What counts after more redirections: the last source, the one before it if the last {@link mayBeStdin} or can pass it on, as `<(cat)` does, and maybe {@link MAYBE_TTY}. `<&0` and `< /dev/stdin` change nothing. */
function redirect(before: readonly InputSource[], more: readonly InputSource[]): readonly InputSource[] {
  return more.reduce<readonly InputSource[]>((now, source) => {
    if (source === MAYBE_TTY) return now.includes(source) ? now : [...now, source];
    // Only many brackets in brackets give more than a few.
    if (typeof source !== 'string') return [...(now.length > 20 ? [now[0], ...now.slice(-10)] : now), source];
    if (typeof source === 'string' && /^(?:&?0|\/dev\/(?:stdin|fd\/0)|\/proc\/self\/fd\/0)$/.test(source)) return now;
    return typeof source === 'string' && mayBeStdin(source) ? [...now.filter((s) => s !== MAYBE_TTY && (typeof s !== 'string' || !mayBeStdin(s))), source] : [source];
  }, before);
}

/** `(…)` or `{ …; }` */
interface Group {
  parent?: Group;
  /** What its commands read if they do not say otherwise */
  stdin: readonly InputSource[];
  /** The place of the command in front of it in the same pipe */
  pipeAt?: number;
}

/** One `(…)`, `$(…)`, or program such as `bash -c`: a change of the folder in it ends with it. */
export interface ShellScope {
  parent?: ShellScope;
}

/** One simple command: its words without quotes, and whether it reads from a pipe. */
interface SimpleCommand extends Producer {
  words: string[];
  piped: boolean;
  /** Text of a here-document given to it */
  input: string;
  /** Files that `>` and `>>` write to */
  targets: string[];
  /** Files that `<` reads */
  sources?: string[];
  /** What its input is taken from */
  stdin?: readonly InputSource[];
  group?: Group;
  scope?: ShellScope;
}

/** Commands inside commands (`bash -c "…"`, `$(…)`) are followed this deep. */
const MAX_DEPTH = 5;

/** What {@link isDestructiveCommand} knows about the place a command runs in. */
export interface DestructiveCommandOptions {
  /** Shell that runs the command. Default: `bash`, which also reads the usual PowerShell. */
  shell?: 'bash' | 'powershell';
  /** Whether a path exists. With it, `git checkout name` is told apart: a file or a branch. */
  exists?: (path: string) => boolean;
}

/**
 * Splits a command line into simple commands, also those inside `$(…)`. One
 * pass, so the time grows with the length only.
 */
class CommandReader {
  readonly commands: SimpleCommand[] = [];
  private i = 0;
  private noBrackets = false;
  private readonly groups: Group[] = [];
  private group: Group | undefined;
  /** `exec < /dev/tty` came before */
  private afterExec = false;
  /** Commands that were copied from groups in front of a pipe. Limited, so that the time stays linear. */
  private copied = 0;

  constructor(private readonly text: string, private readonly powershell: boolean, private scope?: ShellScope) {
    this.read(0);
    // A group comes after the one around it.
    for (const group of this.groups) {
      if (group.pipeAt !== undefined) continue;
      group.stdin = redirect(group.parent?.stdin ?? [], group.stdin);
      group.pipeAt = group.parent?.pipeAt;
    }
    for (const command of this.commands) {
      if (command.group && !command.piped) command.stdin = redirect(command.group.stdin, command.stdin ?? []);
    }
  }

  /** Read up to the end, or inside `$(…)` up to its closing bracket. */
  private read(nesting: number): void {
    const { text } = this;
    const docs: Array<{ end: string; target: SimpleCommand }> = [];
    let current: SimpleCommand = { words: [], piped: false, input: '', targets: [] };
    let word = '';
    let inWord = false;
    let isTarget = false;
    let writes = false;
    let isInput = false;
    // The number in front of `<`, as in `3< file`. Only 0 is the input.
    let channel = '0';
    // Where the commands inside the target of `<` start, as in `bash < <(…)`
    let madeFrom = 0;
    // Open brackets, and the group that was just closed
    const open: Array<{ group: Group; from: number; afterExec: boolean; scope?: ShellScope }> = [];
    let closed: Group | undefined;
    let closedFrom = 0;
    const { group: groupBefore, afterExec: execBefore, scope: scopeBefore } = this;
    if (nesting > 0) this.enterScope();
    const readChannel = () => {
      channel = /^\d{1,4}$/.test(word) ? word : '0';
      if (channel === word) { word = ''; inWord = false; }
      endWord();
      madeFrom = this.commands.length;
    };
    let brackets = 0;
    const endWord = () => {
      if (inWord) {
        if (isTarget) {
          isTarget = false;
          if (writes) current.targets.push(word);
          // `bash <<< "…"`
          if (isInput) current.input += word;
          else if (!writes) (current.sources ??= []).push(word);
          if (!writes && channel === '0') {
            const made = this.producers(madeFrom);
            // `<(cat)` reads what the shell reads, not the files named before it.
            current.stdin = made.length > 0 ? [made] : redirect(current.stdin ?? [], [isInput ? '<<' : word]);
          }
          isInput = false;
        }
        else current.words.push(word);
      }
      word = '';
      inWord = false;
    };
    const endCommand = (piped: boolean) => {
      endWord();
      isTarget = false;
      const { words, stdin } = current;
      if (words.length === 0 && stdin && closed) closed.stdin = redirect(closed.stdin, stdin);
      else if (words.at(-1) === 'exec' && stdin?.includes('/dev/tty')) this.afterExec = true;
      else if (this.afterExec && !current.piped) current.stdin = redirect([MAYBE_TTY], stdin ?? []);
      if (this.group) current.group = this.group;
      if (this.scope) current.scope = this.scope;
      // `(curl …; echo) | bash`
      const made = piped && words.length === 0 && closed && this.copied < 50_000 ? this.producers(closedFrom) : undefined;
      if (made) this.copied += made.length;
      closed = undefined;
      if (current.words.length > 0 || current.targets.length > 0) this.commands.push(current);
      current = { words: [], piped, input: '', targets: [], ...(made ? { stdin: [made] } : {}) };
    };
    const add = (part: string) => {
      word += part;
      inWord = true;
    };
    for (; this.i < text.length; this.i++) {
      const c = text[this.i];
      const next = text[this.i + 1];
      if ((c === '\\' || c === '`') && (next === '\n' || (next === '\r' && text[this.i + 2] === '\n'))) {
        endWord();
        this.i += next === '\r' ? 2 : 1;
      } else if (c === '\\' && !this.powershell && next !== undefined && ('\'"'.includes(next) || (' ;(){}'.includes(next) && (next === ' ' || !inWord)))) {
        add(next);
        this.i++;
      } else if (c === '`' && this.powershell && next !== undefined) {
        add(next);
        this.i++;
      } else if (c === '@' && !inWord && (next === "'" || next === '"') && /^[ \t]*\r?\n/.test(text.slice(this.i + 2, this.i + 40))) {
        // Here-string of PowerShell: it ends at a line that starts with the quote and "@".
        const stop = text.indexOf(`\n${next}@`, this.i + 2);
        add(text.slice(this.i + 2, stop < 0 ? text.length : stop));
        this.i = stop < 0 ? text.length : stop + 2;
      } else if (c === "'") {
        const stop = text.indexOf("'", this.i + 1);
        add(text.slice(this.i + 1, stop < 0 ? text.length : stop));
        this.i = stop < 0 ? text.length : stop;
      } else if (c === '"') {
        add(this.readDoubleQuotes(nesting));
      } else if (c === '$' && next === '(' && text[this.i + 2] === '(') {
        // Searched only once when there is none, so that the time stays linear.
        const stop = this.noBrackets ? -1 : text.indexOf('))', this.i);
        if (stop < 0) this.noBrackets = true;
        add('$');
        if (stop > 0) this.i = stop + 1;
      } else if (c === '$' && next === '(' && nesting < MAX_DEPTH) {
        this.i += 2;
        this.read(nesting + 1);
        add('$');
      } else if ((c === '$' || c === '@') && next === '{') {
        // A hash table of PowerShell may be long; a variable or stash name is not.
        const stop = text.slice(this.i, this.i + 200).indexOf('}');
        // Programs are often started as `${SHELL}`.
        const isShell = /^\$\{SHELL(?::?-[^{}]*)?\}/.test(text.slice(this.i, this.i + 200));
        // A plain name stays, so that other checks can look it up.
        const plain = /^\$\{(?:\w{1,40}|PYTHONPATH[^{}]*)\}/.exec(text.slice(this.i, this.i + 200))?.[0];
        if (stop > 0) this.i += stop;
        add(isShell ? '$SHELL' : plain ?? c);
      } else if (c === '{' && next === '}') {
        add('{}');
        this.i++;
      } else if ((c === '>' || c === '<') && !(c === '<' && next === '<') && next !== '(') {
        readChannel();
        while ('>&|'.includes(text[this.i + 1] ?? ' ')) this.i++;
        isTarget = true;
        writes = c === '>';
      } else if (c === '<' && next === '<' && text[this.i + 2] === '<') {
        readChannel();
        this.i += 2;
        isTarget = true;
        writes = false;
        isInput = true;
      } else if (c === '<' && next === '<') {
        readChannel();
        let at = this.i + (text[this.i + 2] === '-' ? 3 : 2);
        while (text[at] === ' ' || text[at] === '\t') at++;
        const from = at;
        while (at < text.length && !/[\s;&|<>()]/.test(text[at])) at++;
        const end = text.slice(from, at).replace(/['"\\]/g, '');
        if (end) docs.push({ end, target: current });
        if (end && channel === '0') current.stdin = ['<<'];
        this.i = Math.max(at - 1, this.i + 1);
      } else if (c === '\n') {
        // After `|` the command goes on in the next line.
        if (inWord || !current.piped || current.words.length > 0 || current.targets.length > 0) endCommand(false);
        for (const doc of docs.splice(0)) this.readDocument(doc);
      } else if (c === '#' && !inWord) {
        const stop = text.indexOf('\n', this.i);
        this.i = stop < 0 ? text.length : stop - 1;
      } else if (c === '|') {
        endCommand(next !== '|');
        if (next === '|' || next === '&') this.i++;
      } else if (c === '&' && next === '>') {
        endWord();
      } else if (c === ')' && nesting > 0 && brackets === 0) {
        break;
      } else if (c === '(' && (current.words.length > 0 || word === '@' || (isTarget && word === '<')) && nesting < MAX_DEPTH) {
        // `Remove-Item (Join-Path a b) -Recurse`: the outer command goes on after the bracket.
        this.i++;
        this.read(nesting + 1);
        add('$');
      } else if (';&()`{}'.includes(c)) {
        if (c === '(') brackets++;
        if (c === ')') brackets--;
        // `curl … | (bash)`
        const isPiped = current.piped && current.words.length === 0 && !inWord;
        const from = current.stdin ?? [];
        endCommand(false);
        if (c === '(' || c === '{') {
          this.group = { ...(this.group ? { parent: this.group } : {}), stdin: isPiped ? from : [], ...(isPiped ? { pipeAt: this.commands.length - 1 } : {}) };
          this.groups.push(this.group);
          open.push({ group: this.group, from: this.commands.length, afterExec: this.afterExec, scope: this.scope });
          if (c === '(') this.enterScope();
        } else if (c === ')' || c === '}') {
          const last = open.pop();
          if (last) {
            closed = last.group;
            closedFrom = last.from;
            this.group = closed.parent;
            this.scope = last.scope;
            // `exec` in `(…)` counts only there.
            if (c === ')') this.afterExec = last.afterExec;
          }
        }
      } else if (/\s/.test(c)) {
        endWord();
      } else {
        add(c);
      }
    }
    endCommand(false);
    this.group = groupBefore;
    this.afterExec = execBefore;
    this.scope = scopeBefore;
  }

  /** Brackets of PowerShell are no shell of their own. */
  private enterScope(): void {
    if (!this.powershell) this.scope = this.scope ? { parent: this.scope } : {};
  }

  /** The commands from a place on. What they read is known once all is read. */
  private producers(from: number): Producer[] {
    const made = this.commands.slice(from);
    for (const command of made) command.program ??= unwrap(command.words);
    return made;
  }

  /** Text in double quotes. Leaves the position at the closing quote. */
  private readDoubleQuotes(nesting: number): string {
    const { text } = this;
    const start = this.i + 1;
    const isPath = /^(?:[a-z]:|\.{0,2}\\(?!"))/i.test(text.slice(start, start + 4));
    let out = '';
    let from = start;
    for (this.i = start; this.i < text.length && text[this.i] !== '"'; this.i++) {
      if (text[this.i] === (this.powershell ? '`' : '\\')) {
        // "C:\folder\" ends with a backslash and does not escape the quote.
        if (text[this.i + 1] !== '"' || !isPath) this.i++;
      } else if (text[this.i] === '$' && text[this.i + 1] === '(' && text[this.i + 2] !== '(' && nesting < MAX_DEPTH) {
        out += text.slice(from, this.i);
        this.i += 2;
        this.read(nesting + 1);
        from = this.i + 1;
      }
    }
    return out + text.slice(from, Math.min(this.i, text.length));
  }

  /** The lines of a here-document. Leaves the position at the end of its last line. */
  private readDocument(doc: { end: string; target: SimpleCommand }): void {
    const { text } = this;
    const from = this.i + 1;
    for (let at = from; at < text.length;) {
      const stop = text.indexOf('\n', at);
      const last = stop < 0 ? text.length : stop;
      if (text.slice(at, last).trim() === doc.end) {
        doc.target.input += text.slice(from, at);
        this.i = last;
        return;
      }
      at = last + 1;
    }
    doc.target.input += text.slice(from);
    this.i = text.length;
  }
}

/** Words that start another command, with their options that take a value. */
const WRAPPERS: Record<string, readonly string[]> = {
  sudo: [], doas: ['-u', '-C'], env: ['-u', '-C', '--unset', '--chdir'], xargs: ['--max-args', '--max-procs', '--max-lines', '--delimiter', '--arg-file', '-n', '-I', '-P', '-L', '-d', '-s', '-a', '-E'],
  npx: ['-p', '--package'], bunx: [], pnpx: [], nohup: [], time: [], nice: ['-n'], command: [], exec: ['-a'], builtin: [], timeout: ['-s', '-k', '--signal', '--kill-after'], setsid: [], stdbuf: ['-i', '-o', '-e'], winpty: [],
  caffeinate: ['-t', '-w'], unbuffer: [], ionice: ['-c', '-n'], 'xvfb-run': ['-n', '-s', '-e'],
  do: [], then: [], else: [], if: [], while: [], until: [], wsl: ['-d', '-u'], '!': [], '&': [],
};

/** Program name without folder and extension, in lower case. */
function programName(word: string): string {
  // `"${SHELL}"`, also with a default such as `${SHELL:-/bin/bash}`
  if (/^\$\{SHELL(?::?-[^{}]{0,200})?\}$/.test(word)) return '$shell';
  return word.slice(Math.max(word.lastIndexOf('/'), word.lastIndexOf('\\')) + 1).toLowerCase().replace(/\.(?:exe|cmd|bat)$/, '');
}

/** Whether the value of an option is the next word, also for letters in one word, such as `-0n` of `xargs`. */
function takesNext(word: string, options: readonly string[]): boolean {
  return options.includes(word) || (/^-\w{2,20}$/.test(word) && [...word].findIndex((l) => options.includes(`-${l}`)) === word.length - 1);
}

/** Remove assignments and wrappers such as `sudo` in front of the program. */
function unwrap(words: string[]): string[] {
  let i = 0;
  while (i < words.length) {
    if (/^\w+\+?=/.test(words[i])) { i++; continue; }
    if (words[i].startsWith('$') && words[i + 1] === '=') { i += 2; continue; }
    const name = programName(words[i]);
    if (['npm', 'pnpm', 'yarn', 'bun'].includes(name) && i + 1 < words.length) {
      const run = ['exec', 'dlx', 'x'].includes(words[i + 1]);
      if (!run && programName(words[i + 1]) !== 'rimraf') break;
      i += run ? 2 : 1;
      while (i < words.length && words[i].startsWith('-')) i++;
      continue;
    }
    if (!Object.hasOwn(WRAPPERS, name)) break;
    i++;
    if (name === 'sudo') { i = readOptions(words, SUDO_RULES, i).at; continue; }
    while (i < words.length && words[i].startsWith('-')) i += takesNext(words[i], WRAPPERS[name]) ? 2 : 1;
    if (name === 'timeout') i++;
  }
  // `rd/s/q folder` and `rimraf@5 folder`
  const first = /^(rd|rmdir|del|erase)(\/[a-z/]{1,20})$/i.exec(words[i] ?? '');
  if (first) return [first[1], first[2], ...words.slice(i + 1)];
  return i < words.length ? [words[i].replace(/(?<=\w)@[\w.^~-]{1,40}$/, ''), ...words.slice(i + 1)] : [];
}

/** Whether a group of single-letter options, such as `-xdf`, has one of the letters. Only `known` letters may occur. */
function hasShort(args: readonly string[], letters: string, known: string): boolean {
  return args.some((a) => /^-[a-zA-Z]{1,20}$/.test(a) && [...a.slice(1)].every((l) => known.includes(l)) && [...a.slice(1)].some((l) => letters.includes(l)));
}

/** `-Recurse` of PowerShell, also shortened. `-Recurse:$false` does not count. */
const POWERSHELL_RECURSE_RE = /^-r(?:e(?:c(?:u(?:r(?:se?)?)?)?)?)?(?::\$true)?$/i;

function isDestructiveGit(args: string[], options_: DestructiveCommandOptions, depth: number): boolean {
  let i = 0;
  while (i < args.length && args[i].startsWith('-')) i += ['-C', '-c', '--git-dir', '--work-tree', '--namespace'].includes(args[i]) ? 2 : 1;
  const [sub, ...rest] = args.slice(i);
  const dashes = rest.indexOf('--');
  const options = dashes < 0 ? rest : rest.slice(0, dashes);
  const has = (...names: string[]) => options.some((o) => names.includes(o));
  const force = has('--force') || hasShort(options, 'f', 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ');
  switch (sub) {
    case 'push':
      return !has('--dry-run', '-n') && (force || has('--mirror') || rest.some((o) => /^--force-(?:with-lease|if-includes)/.test(o) || /^\+./.test(o)));
    case 'reset':
      return has('--hard', '--merge');
    case 'clean':
      return force && !has('--dry-run') && !hasShort(options, 'n', 'dfinqxX');
    case 'checkout': {
      if (has('--ours', '--theirs')) return false;
      if (force || (dashes >= 0 && dashes < rest.length - 1)) return true;
      if (has('-b', '-B', '-t', '--track', '--orphan', '--detach', '-d')) return false;
      const plain = options.filter((o) => !o.startsWith('-'));
      return plain.length > 1 || plain.some((o) => /^(?:\.{1,2}(?:[\\/]|$)|:)|\*/.test(o) || (dashes < 0 && options_.exists?.(o) === true));
    }
    case 'submodule':
      return rest[0] === 'foreach' && findDestructive(rest.slice(1).filter((o) => o !== '--recursive').join(' '), depth + 1, options_);
    case 'restore':
      return !(has('--staged') || hasShort(options, 'S', 'SWqp')) || has('--worktree') || hasShort(options, 'W', 'SWqp');
    case 'switch':
      return force || has('--discard-changes');
    case 'stash':
      return rest[0] === 'drop' || rest[0] === 'clear';
    case 'worktree':
      return rest[0] === 'remove' && force;
    case 'rm':
      return force && !has('--cached', '--dry-run');
    default:
      return false;
  }
}

function isDestructive(command: SimpleCommand, previous: SimpleCommand | undefined, depth: number, options: DestructiveCommandOptions): boolean {
  if (depth > MAX_DEPTH) return true;
  const words = unwrap(command.words);
  if (words.length === 0) return false;
  const name = programName(words[0]);
  const all = words.slice(1);
  const dashes = all.indexOf('--');
  const args = dashes < 0 ? all : all.slice(0, dashes);
  const lower = args.map((a) => a.toLowerCase());
  if (lower.some((a) => a === '--help' || a === '-whatif' || a === '/?')) return false;

  switch (name) {
    case 'bash': case 'sh': case 'zsh': case 'dash': case 'ksh': case '$shell': case '$bash': {
      const at = args.findIndex((a) => /^-[a-z]*c$/i.test(a));
      return (at >= 0 && at + 1 < all.length && findDestructive(all[at + 1], depth + 1, options))
        || [command.input, command.piped && previous ? previous.input : ''].some((input) => input !== '' && findDestructive(input, depth + 1, options));
    }
    case 'powershell': case 'pwsh': {
      const at = lower.findIndex((a) => /^-c(?:o(?:m(?:m(?:a(?:nd?)?)?)?)?)?$/.test(a));
      const text = at >= 0 ? all.slice(at + 1).join(' ') : all.find((a) => /\s/.test(a)) ?? '';
      return text !== '' && findDestructive(text, depth + 1, { ...options, shell: 'powershell' });
    }
    case 'cmd': {
      const at = lower.findIndex((a) => /^\/{1,2}[ck]$/.test(a));
      return at >= 0 && findDestructive(all.slice(at + 1).join(' '), depth + 1, options);
    }
    case 'eval': case 'iex': case 'invoke-expression':
      return findDestructive(all.join(' '), depth + 1, options);
    case 'trap':
      return findDestructive(all[0] ?? '', depth + 1, options);
    case 'git':
      return isDestructiveGit(all, options, depth);
    case 'rm': case 'remove-item': case 'ri': case 'rd': case 'rmdir': case 'del': case 'erase': {
      if (name === 'rm' && (lower.includes('--recursive') || hasShort(args.map((a) => a.replace(/\\/g, '')), 'rR', 'dfiIrRvPx'))) return true;
      if (args.some((a) => POWERSHELL_RECURSE_RE.test(a))) return true;
      if (name !== 'rm' && lower.some((a) => /^(?:\/[a-z](?::[\w-]{0,20})?){1,10}$/.test(a) && /\/s(?:\/|$)/.test(a))) {
        // `del /s *.obj` cleans up one kind of file and keeps the folders.
        const targets = args.filter((a) => !a.startsWith('/'));
        return !(/^(?:del|erase)$/.test(name) && targets.length > 0 && targets.every((a) => /(?:^|[\\/])\*\.\w{1,20}$/.test(a)));
      }
      const source = command.piped && previous ? unwrap(previous.words) : [];
      return source.length > 0 && ['get-childitem', 'gci', 'ls', 'dir'].includes(programName(source[0])) && source.some((a) => POWERSHELL_RECURSE_RE.test(a))
        && !source.some((a) => /^-(?:fi(?:l(?:t(?:er?)?)?)?|file|in(?:c(?:l(?:u(?:de?)?)?)?)?)$/i.test(a) || /\*\.\w{1,20}$/.test(a));
    }
    case 'robocopy':
      return lower.some((a) => /^\/{1,2}(?:mir|purge)$/.test(a));
    case 'rimraf':
      return args.some((a) => !a.startsWith('-')) || dashes >= 0;
    case 'find': {
      const exec = all.findIndex((a) => /^-(?:exec|ok)(?:dir)?$/.test(a));
      if (exec >= 0 && isDestructive({ words: all.slice(exec + 1), piped: false, input: '', targets: [] }, undefined, depth + 1, options)) return true;
      const filtered = lower.some((a, i) => /^-(?:empty|[acm]time|[acm]min|newer\w{0,2}|size)$/.test(a) || (/^-i?(?:name|path|regex|wholename)$/.test(a) && !/^\*?$/.test(lower[i + 1] ?? '')));
      return lower.includes('-delete') && !filtered;
    }
    case 'dd':
      return lower.some((a) => /^of=\/dev\/(?!null$|zero$|stdout$|stderr$|tty|fd\/|shm\/)/.test(a));
    case 'format':
      return lower.some((a) => /^[a-z]:$/.test(a));
    case 'wipefs':
      return lower.includes('--all') || hasShort(args, 'a', 'abfhnopqtJ');
    case 'diskutil':
      return /^(?:erase|zero|secureerase)/.test(lower[0] ?? '');
    case 'format-volume': case 'clear-disk':
      return true;
    default:
      return /^mkfs(?:\.|$)/.test(name) && lower.some((a) => a.startsWith('/dev/'));
  }
}

function findDestructive(text: string, depth: number, options: DestructiveCommandOptions): boolean {
  if (depth > MAX_DEPTH) return true;
  const { commands } = new CommandReader(text, options.shell === 'powershell');
  return commands.some((c, i) => isDestructive(c, commands[i - 1], depth, options));
}

/**
 * Whether a shell command (Bash or PowerShell) deletes folders, force-pushes,
 * throws away uncommitted work, or erases a disk.
 */
export function isDestructiveCommand(command: string, options: DestructiveCommandOptions = {}): boolean {
  return typeof command === 'string' && findDestructive(command, 0, options);
}

/** One command of a command line, for other checks. */
export interface ListedCommand {
  /** All words, without quotes */
  words: string[];
  /** The words from the program on, without assignments and wrappers such as `sudo` */
  program: string[];
  /** Files that `>` and `>>` write to */
  targets: string[];
  /** Files that `<` reads */
  sources?: string[];
  /** The programs in front of it in the same pipe, first one first. `xargs` stays in front of its program. */
  pipedFrom?: string[][];
  /** What the input is taken from with `<`, in this order. `<<` stands for a text in the command line. */
  stdin?: readonly InputSource[];
  /** The same for each program in `pipedFrom` */
  pipeStdin?: Array<readonly InputSource[]>;
  /** The brackets or the program it runs in, if any */
  scope?: ShellScope;
  /** Commands inside commands went too deep to be followed */
  tooDeep?: true;
}

/** Every command in a command line, also those inside `$(…)`, `bash -c "…"`, `eval`, `find -exec`, and scripts given as here-documents. */
export function listCommands(text: string, options: Pick<DestructiveCommandOptions, 'shell'> = {}, depth = 0, scope?: ShellScope): ListedCommand[] {
  if (depth > MAX_DEPTH) return [{ words: [], program: [], targets: [], tooDeep: true }];
  const { commands } = new CommandReader(text, options.shell === 'powershell', scope);
  return commands.flatMap((c, i): ListedCommand[] => {
    const program = unwrap(c.words);
    const name = programName(program[0] ?? '');
    const args = program.slice(1);
    const lower = args.map((a) => a.toLowerCase());
    const inner = (script: string, shell = options.shell, own: ShellScope | undefined = c.scope ? { parent: c.scope } : {}): ListedCommand[] => (script === '' ? [] : listCommands(script, { shell }, depth + 1, own));
    // A pipe can be long: the last 20 programs are enough, and the time stays linear.
    const pipedFrom: string[][] = [];
    const pipeStdin: Array<readonly InputSource[]> = [];
    const beforeOf = (at: number): number => (commands[at].piped ? at - 1 : commands[at].group?.pipeAt ?? -1);
    for (let at = beforeOf(i); at >= 0 && pipedFrom.length < 20; at = beforeOf(at)) {
      const before = unwrap(commands[at].words);
      // `xargs echo` passes on what it reads, `echo` does not.
      const viaArgs = commands[at].words.slice(0, commands[at].words.length - before.length).some((w) => programName(w) === 'xargs');
      pipedFrom.unshift(viaArgs ? ['xargs', ...before] : before);
      pipeStdin.unshift(commands[at].stdin ?? []);
    }
    // Commands inside get the input of the outer one, in a pipe the first of them.
    const own = c.stdin ?? [];
    const withInput = (commands: ListedCommand[]): ListedCommand[] => (pipedFrom.length === 0 && own.length === 0 ? commands : commands.map((x) => {
      const [first, ...others] = [...(x.pipeStdin ?? []), x.stdin ?? []];
      const stdins = [...pipeStdin, redirect(own, first), ...others];
      const programs = [...pipedFrom, ...(x.pipedFrom ?? [])];
      return { ...x, ...(programs.length > 0 ? { pipedFrom: programs, pipeStdin: stdins.slice(0, -1) } : {}), stdin: stdins.at(-1)! };
    }));
    const listed: ListedCommand[] = [{ words: c.words, program, targets: c.targets, ...(c.sources ? { sources: c.sources } : {}), ...(pipedFrom.length > 0 ? { pipedFrom, pipeStdin } : {}), ...(c.stdin ? { stdin: c.stdin } : {}), ...(c.scope ? { scope: c.scope } : {}) }];
    if (['bash', 'sh', 'zsh', 'dash', 'ksh', '$shell', '$bash'].includes(name)) {
      const at = args.findIndex((a) => /^-[a-z]*c$/i.test(a));
      const piped = c.piped ? commands[i - 1] : undefined;
      // `echo "…" | sh`
      const echoed = piped && ['echo', 'printf'].includes(programName(piped.words[0] ?? '')) ? piped.words.slice(1).join(' ').replace(/\\n/g, '\n') : piped?.input ?? '';
      const script = at >= 0 ? args.slice(at + 1).find((a) => a !== '--') ?? '' : '';
      listed.push(...withInput(inner(script)), ...inner(c.input), ...inner(echoed));
    } else if (name === 'powershell' || name === 'pwsh') {
      const at = lower.findIndex((a) => /^-c(?:o(?:m(?:m(?:a(?:nd?)?)?)?)?)?$/.test(a));
      listed.push(...inner(at >= 0 ? args.slice(at + 1).join(' ') : args.find((a) => /\s/.test(a)) ?? '', 'powershell'));
    } else if (name === 'cmd') {
      const at = lower.findIndex((a) => /^\/{1,2}[ck]$/.test(a));
      listed.push(...inner(at >= 0 ? args.slice(at + 1).join(' ') : ''));
    } else if (name === 'su' || name === 'script') {
      const run = readRunner(name, args);
      if (run?.command === undefined) listed.push(...(run?.rest ?? []).filter((a) => /\s/.test(a)).flatMap((a) => inner(a)));
      // Another program than a shell reads its own language.
      else if (/^(?:\w*sh|\$.*)$/.test(programName(run.shell ?? 'sh'))) {
        listed.push(...withInput(inner(run.command)));
      }
    } else if (['eval', 'iex', 'invoke-expression'].includes(name)) listed.push(...(args.length === 0 ? [] : listCommands(args.join(' '), { shell: options.shell }, depth + 1, c.scope)));
    else if (['tmux', 'screen', 'ssh', 'watch', 'npx', 'npm', 'env'].includes(programName(c.words.find((w) => !/^\w+=/.test(w)) ?? '')) && c.words.some((a) => /\s/.test(a) && /^\S+\s/.test(a))) {
      const outer = programName(c.words.find((w) => !/^\w+=/.test(w)) ?? '');
      // `npx -c "…"` and `env -S "…"`: only these options take a command, everything else is an argument.
      const at = c.words.findIndex((w) => (outer === 'env' ? /^(?:-S|--split-string)$/ : /^(?:-c|--call)$/).test(w));
      const texts = ['npx', 'npm', 'env'].includes(outer) ? (at >= 0 ? c.words.slice(at + 1, at + 2) : []) : args.filter((a) => /\s/.test(a));
      listed.push(...texts.flatMap((a) => inner(a)));
    }
    else if (name === 'find') {
      // Each action ends with `;`, or with `+` behind `{}`.
      for (let at = 0; at < args.length; at++) {
        if (!/^-(?:exec|ok)(?:dir)?$/.test(args[at])) continue;
        const from = at + 1;
        for (at = from; at < args.length && args[at] !== ';' && !(args[at] === '+' && args[at - 1] === '{}');) at++;
        const found = args.slice(from, at);
        listed.push(...withInput([{ words: found, program: unwrap(found), targets: [], ...(c.scope ? { scope: c.scope } : {}) }]));
      }
    }
    return listed;
  });
}
