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

/** One simple command: its words without quotes, and whether it reads from a pipe. */
interface SimpleCommand {
  words: string[];
  piped: boolean;
  /** Text of a here-document given to it */
  input: string;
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

  constructor(private readonly text: string, private readonly powershell: boolean) {
    this.read(0);
  }

  /** Read up to the end, or inside `$(…)` up to its closing bracket. */
  private read(nesting: number): void {
    const { text } = this;
    const docs: Array<{ end: string; target: SimpleCommand }> = [];
    let current: SimpleCommand = { words: [], piped: false, input: '' };
    let word = '';
    let inWord = false;
    let isTarget = false;
    let brackets = 0;
    const endWord = () => {
      if (inWord) {
        if (isTarget) isTarget = false;
        else current.words.push(word);
      }
      word = '';
      inWord = false;
    };
    const endCommand = (piped: boolean) => {
      endWord();
      isTarget = false;
      if (current.words.length > 0) this.commands.push(current);
      current = { words: [], piped, input: '' };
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
        const stop = text.indexOf('))', this.i);
        add('$');
        if (stop > 0) this.i = stop + 1;
      } else if (c === '$' && next === '(' && nesting < MAX_DEPTH) {
        this.i += 2;
        this.read(nesting + 1);
        add('$');
      } else if ((c === '$' || c === '@') && next === '{') {
        const stop = text.indexOf('}', this.i);
        // A hash table of PowerShell may be long; a variable or stash name is not.
        if (stop > 0 && stop - this.i < 200) this.i = stop;
        add(c);
      } else if (c === '{' && next === '}') {
        add('{}');
        this.i++;
      } else if ((c === '>' || c === '<') && !(c === '<' && next === '<') && next !== '(') {
        if (/^\d$/.test(word)) { word = ''; inWord = false; }
        endWord();
        while ('>&|'.includes(text[this.i + 1] ?? ' ')) this.i++;
        isTarget = true;
      } else if (c === '<' && next === '<' && text[this.i + 2] === '<') {
        endWord();
        this.i += 2;
        isTarget = true;
      } else if (c === '<' && next === '<') {
        endWord();
        let at = this.i + (text[this.i + 2] === '-' ? 3 : 2);
        while (text[at] === ' ' || text[at] === '\t') at++;
        const from = at;
        while (at < text.length && !/[\s;&|<>()]/.test(text[at])) at++;
        const end = text.slice(from, at).replace(/['"\\]/g, '');
        if (end) docs.push({ end, target: current });
        this.i = Math.max(at - 1, this.i + 1);
      } else if (c === '\n') {
        endCommand(false);
        for (const doc of docs.splice(0)) this.readDocument(doc);
      } else if (c === '#' && !inWord) {
        const stop = text.indexOf('\n', this.i);
        this.i = stop < 0 ? text.length : stop - 1;
      } else if (c === '|') {
        endCommand(next !== '|');
        if (next === '|') this.i++;
      } else if (c === '&' && next === '>') {
        endWord();
      } else if (c === ')' && nesting > 0 && brackets === 0) {
        break;
      } else if (c === '(' && (current.words.length > 0 || word === '@') && nesting < MAX_DEPTH) {
        // `Remove-Item (Join-Path a b) -Recurse`: the outer command goes on after the bracket.
        this.i++;
        this.read(nesting + 1);
        add('$');
      } else if (';&()`{}'.includes(c)) {
        if (c === '(') brackets++;
        if (c === ')') brackets--;
        endCommand(false);
      } else if (/\s/.test(c)) {
        endWord();
      } else {
        add(c);
      }
    }
    endCommand(false);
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
  sudo: ['--user', '--group', '-u', '-g', '-h', '-p', '-C', '-D', '-R', '-T'], doas: ['-u', '-C'], env: ['-u', '-C', '-S'], xargs: ['-n', '-I', '-P', '-L', '-d', '-s', '-a', '-E'],
  npx: ['-p', '--package'], bunx: [], pnpx: [], nohup: [], time: [], nice: ['-n'], command: [], exec: ['-a'], builtin: [], timeout: ['-s', '-k'],
  do: [], then: [], else: [], if: [], while: [], until: [], wsl: ['-d', '-u'], '!': [], '&': [],
};

/** Program name without folder and extension, in lower case. */
function programName(word: string): string {
  return word.slice(Math.max(word.lastIndexOf('/'), word.lastIndexOf('\\')) + 1).toLowerCase().replace(/\.(?:exe|cmd|bat)$/, '');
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
    while (i < words.length && words[i].startsWith('-')) i += WRAPPERS[name].includes(words[i]) ? 2 : 1;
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
    case 'bash': case 'sh': case 'zsh': case 'dash': case 'ksh': {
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
      if (exec >= 0 && isDestructive({ words: all.slice(exec + 1), piped: false, input: '' }, undefined, depth + 1, options)) return true;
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
