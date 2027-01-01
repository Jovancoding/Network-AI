/**
 * How the programs that start other programs read their options, for the checks
 * of shell commands.
 */

/** How a program reads its options. */
export interface OptionRules {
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

export const SUDO_RULES: OptionRules = { value: 'ughpCTURDrt', long: /^--(?:user|group|chdir|host|prompt|close-from|command-timeout|other-user|role|type|chroot)$/ };
const SU_RULES: OptionRules = { value: 'cgGsw', long: /^--(?:command|session-command|group|supp-group|shell|whitelist-environment)$/ };
const SCRIPT_RULES: OptionRules = { value: 'cEIOBTmo', attached: 't', long: /^--(?:command|echo|log-in|log-out|log-io|log-timing|logging-format|output-limit)$/ };

export interface ReadOptions {
  letters: Set<string>;
  long: string[];
  /** The text of `-c`, `--command`, or `--session-command` */
  command?: string;
  /** The value of `-s` or `--shell` */
  shell?: string;
  script?: string;
  /** `--` came before the script */
  ended?: true;
  rest: string[];
  /** How many words the options are, with `--` */
  count: number;
}

/** The options in front of a script or another program, and what follows them. */
export function readOptions(args: readonly string[], rules: OptionRules): ReadOptions {
  const read: ReadOptions = { letters: new Set(), long: [], rest: [], count: args.length };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--' || !/^[-+]./.test(a)) {
      const at = a === '--' ? i + 1 : i;
      return { ...read, ...(a === '--' ? { ended: true as const } : {}), script: args[at], rest: args.slice(at + 1), count: at };
    }
    if (a.startsWith('--')) {
      read.long.push(a);
      const command = /^--(?:session-)?command(?:=([\s\S]*))?$/.exec(a);
      if (command) read.command = command[1] ?? args[i + 1] ?? '';
      const shell = /^--shell(?:=([\s\S]*))?$/.exec(a);
      if (shell) read.shell = shell[1] ?? args[i + 1] ?? '';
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
        if (letter === 's') read.shell = value;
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

/** What `su` and `script` start. `undefined`: they only show their version or help. */
export function readRunner(name: 'su' | 'script', args: readonly string[]): { command?: string; shell?: string; rest: string[]; tooMany?: true } | undefined {
  const words: string[] = [];
  let command: string | undefined;
  let shell: string | undefined;
  const result = () => ({ ...(command !== undefined ? { command } : {}), ...(shell !== undefined ? { shell } : {}), rest: words.slice(words[0] === '-' && name === 'su' ? 2 : 1) });
  // `-t 0` of macOS
  let left: readonly string[] = name === 'script' ? args.filter((a, i) => !(/^\d+$/.test(a) && /^-\w*t$/.test(args[i - 1] ?? ''))) : args;
  for (;;) {
    const read = readOptions(left, name === 'su' ? SU_RULES : SCRIPT_RULES);
    if (read.letters.has('V') || read.letters.has('h') || read.long.some((l) => /^--(?:version|help)$/.test(l))) return undefined;
    // Options may also come behind the name of the user or the file, and the last ones count.
    command = read.command ?? command;
    shell = read.shell ?? shell;
    if (read.script === undefined) return result();
    words.push(read.script);
    // Nobody needs so many, and reading them all takes long.
    if (words.length > 50) return { ...result(), tooMany: true };
    left = read.rest;
    // What follows belongs to the shell of `su`, or is the command that `script` of macOS runs.
    if (read.ended || (name === 'script' && words.length === 2)) { words.push(...left); return result(); }
  }
}
