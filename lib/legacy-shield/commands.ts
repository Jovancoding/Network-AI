/**
 * Legacy Software Shield — operator-written command and SQL templates.
 *
 * A template fixes everything except the values of its slots: which program
 * runs, in which order its arguments come, and the text of the SQL statement.
 * A slot value can never add a flag, start an option, choose a program, or
 * change a statement; it is one argument, part of one `--flag=value`, or one
 * bound query parameter.
 *
 * @module LegacyShieldCommands
 */

import { isAbsolute, posix, win32 } from 'path';
import { isOpenEndedProgram, programName } from '../command-policy';
import { defineField, valueMatches, type FieldSpec, type FieldValue, type ShieldSchema } from './schema';

/** One slot of a template. */
export interface SlotSpec {
  slot: string;
  check: FieldSpec;
  /** Accept free text extracted from a document. Off by default. */
  acceptsUntrustedText?: boolean;
}

/** One argument: a fixed string, a slot, or a fixed flag with a slot as its value. */
export type ArgSpec =
  | string
  | SlotSpec
  | (SlotSpec & {
    /** Fixed flag, e.g. `--order`, `-o`, or `/order` */
    flag: string;
    /** How the value follows the flag: `=` (default), `:`, or `space` (a separate argument) */
    join?: '=' | ':' | 'space';
  });

/** Settings shared by both kinds of template. */
interface TemplateBase {
  /** Template name; the lease scope and the plan call it `legacy:<name>` */
  name: string;
  description?: string;
  /**
   * What running it does. A template that writes, or does not say, needs a
   * person's approval on every run.
   */
  effect?: 'read' | 'write';
  /** Set `false` to run a writing template without a person's approval. */
  requireApproval?: boolean;
  /** Time limit (default 30 s, at most 10 min) */
  timeoutMs?: number;
  /** Most output kept, in bytes (default 64 KiB, at most 1 MiB) */
  maxOutputBytes?: number;
}

/** A command-line program with fixed arguments and checked slots. */
export interface CommandTemplate extends TemplateBase {
  kind: 'command';
  /** Absolute path of the program. Shells, interpreters, and batch files are refused. */
  program: string;
  args: readonly ArgSpec[];
  /** Environment variable → name of a mediator credential */
  credentialEnv?: Readonly<Record<string, string>>;
  /** Mediator credential written to the program's standard input, followed by a newline */
  credentialStdin?: string;
  /** Fixed environment variables */
  env?: Readonly<Record<string, string>>;
  /**
   * Windows only: accept `* ? [ ] { } ~` and quotes in slot values. They are
   * refused by default, because programs built with MSYS or Cygwin expand them
   * into several arguments. Set it only for programs that do not.
   */
  allowPatternCharacters?: boolean;
}

/** A fixed SQL statement with bound parameters. */
export interface SqlTemplate extends TemplateBase {
  kind: 'sql';
  /** One statement with `:slot` placeholders. No comments, no second statement. */
  sql: string;
  params: readonly SlotSpec[];
  /** Name of the mediator's database driver */
  database: string;
}

export type LegacyTemplate = CommandTemplate | SqlTemplate;

const NAME = /^[a-z][a-z0-9-]{0,63}$/;
const SLOT = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;
const FLAG = /^(?:--?[A-Za-z0-9][A-Za-z0-9_-]{0,63}|\/[A-Za-z][A-Za-z0-9_-]{0,63})$/;
const ENV = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
/** Variables that would let configuration choose what the program loads. */
const ENV_REFUSED = /^(?:LD_|DYLD_|NODE_|PYTHON|PERL|RUBY|JAVA_TOOL|BASH_ENV$|ENV$|IFS$|PATH$|COMSPEC$)/i;
const CREDENTIAL = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;

function fail(name: string, problem: string): never {
  throw new TypeError(`legacy template ${name}: ${problem}`);
}

function defineSlot(s: SlotSpec, template: string, seen: Set<string>): SlotSpec {
  if (!s || typeof s.slot !== 'string' || !SLOT.test(s.slot)) fail(template, 'invalid slot name');
  if (seen.has(s.slot)) fail(template, `slot ${s.slot} is used twice`);
  seen.add(s.slot);
  const check = defineField(s.check, `legacy template ${template}.${s.slot}`);
  if (check.type === 'list') fail(template, `slot ${s.slot}: lists cannot fill a slot`);
  if (check.optional) fail(template, `slot ${s.slot}: a slot cannot be optional`);
  if (check.type === 'text' && s.acceptsUntrustedText !== true) fail(template, `slot ${s.slot}: a text slot must set acceptsUntrustedText`);
  return { slot: s.slot, check, ...(s.acceptsUntrustedText === true ? { acceptsUntrustedText: true } : {}) };
}

/** Validate and freeze a template. Throws `TypeError` describing the first problem. */
export function defineTemplate<T extends LegacyTemplate>(input: T): Readonly<T> {
  const name = String(input?.name ?? '?').slice(0, 64);
  if (!input || typeof input.name !== 'string' || !NAME.test(input.name)) fail(name, 'name must be lower-case letters, digits, and dashes');
  if (input.effect !== undefined && input.effect !== 'read' && input.effect !== 'write') fail(name, 'effect must be read or write');
  if (input.requireApproval !== undefined && typeof input.requireApproval !== 'boolean') fail(name, 'requireApproval must be boolean');
  const timeoutMs = input.timeoutMs ?? 30_000;
  if (!Number.isInteger(timeoutMs) || timeoutMs < 10 || timeoutMs > 600_000) fail(name, 'timeoutMs must be between 10 ms and 10 min');
  const maxOutputBytes = input.maxOutputBytes ?? 65_536;
  if (!Number.isInteger(maxOutputBytes) || maxOutputBytes < 1 || maxOutputBytes > 1_048_576) fail(name, 'maxOutputBytes must be 1-1,048,576');
  const base = { timeoutMs, maxOutputBytes };
  const seen = new Set<string>();

  if (input.kind === 'sql') {
    const params = (input.params ?? []).map((p) => Object.freeze(defineSlot(p, name, seen)));
    if (params.length > 64) fail(name, 'at most 64 parameters');
    if (typeof input.database !== 'string' || !CREDENTIAL.test(input.database)) fail(name, 'invalid database name');
    const used = parseSql(input.sql, name, input.effect === 'read');
    for (const u of used) if (!seen.has(u)) fail(name, `:${u} has no parameter`);
    for (const s of seen) if (!used.includes(s)) fail(name, `parameter ${s} is not used in the statement`);
    return deepFreeze({ ...input, ...base, params }) as Readonly<T>;
  }
  if (input.kind !== 'command') fail(name, 'kind must be command or sql');

  const program = input.program;
  if (typeof program !== 'string' || !isAbsolute(program) || program.length > 1024 || /[\u0000-\u001f*?"'<>|]/.test(program)) fail(name, 'program must be an absolute path without wildcards or quotes');
  if (program !== (process.platform === 'win32' ? win32 : posix).normalize(program)) fail(name, 'program must be a normalized path');
  if (/\.(?:bat|cmd|ps1|vb[se]|jse?|ws[fh]|[bcz]?sh|bash|pyw?|pl|rb|php|lua)[. ]*$/i.test(program)) fail(name, 'script files are refused as the program (their arguments are parsed by a shell)');
  if (isOpenEndedProgram(program)) fail(name, `${programName(program)} runs whatever its arguments say and is refused as the program`);
  if (!Array.isArray(input.args) || input.args.length > 256) fail(name, 'args must be a list of at most 256');
  const args = input.args.map((a): ArgSpec => {
    if (typeof a === 'string') {
      if (a.length > 4096 || /[\u0000-\u001f]/.test(a)) fail(name, 'a fixed argument may not contain control characters');
      return a;
    }
    const slot = defineSlot(a, name, seen);
    if (!('flag' in a) || a.flag === undefined) return Object.freeze(slot);
    if (typeof a.flag !== 'string' || !FLAG.test(a.flag)) fail(name, `slot ${a.slot}: invalid flag`);
    const join = a.join ?? '=';
    if (join !== '=' && join !== ':' && join !== 'space') fail(name, `slot ${a.slot}: join must be =, :, or space`);
    return Object.freeze({ ...slot, flag: a.flag, join });
  });
  for (const [k, v] of Object.entries(input.env ?? {})) if (!ENV.test(k) || ENV_REFUSED.test(k) || typeof v !== 'string' || v.includes('\0')) fail(name, `invalid environment variable ${k.slice(0, 64)}`);
  for (const [k, v] of Object.entries(input.credentialEnv ?? {})) if (!ENV.test(k) || ENV_REFUSED.test(k) || typeof v !== 'string' || !CREDENTIAL.test(v)) fail(name, `invalid credential variable ${k.slice(0, 64)}`);
  if (input.allowPatternCharacters !== undefined && typeof input.allowPatternCharacters !== 'boolean') fail(name, 'allowPatternCharacters must be boolean');
  if (input.credentialStdin !== undefined && (typeof input.credentialStdin !== 'string' || !CREDENTIAL.test(input.credentialStdin))) fail(name, 'invalid credentialStdin');
  return deepFreeze({ ...input, ...base, args }) as Readonly<T>;
}

function deepFreeze<V>(value: V): V {
  if (value && typeof value === 'object' && !(value instanceof RegExp) && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const v of Object.values(value)) deepFreeze(v);
  }
  return value;
}

/** Whether a run of this template needs a person's approval. */
export function needsApproval(template: LegacyTemplate): boolean {
  return template.requireApproval ?? template.effect !== 'read';
}

/** Every slot of a template, by name. */
export function slotsOf(template: LegacyTemplate): ReadonlyMap<string, SlotSpec> {
  const list = template.kind === 'sql' ? template.params : template.args.filter((a): a is Exclude<ArgSpec, string> => typeof a !== 'string');
  return new Map(list.map((s) => [s.slot, s]));
}

/**
 * Check a set of slot values: exactly the template's slots, each valid.
 * Returns the values, or the names of the slots that failed.
 */
export function checkSlots(template: LegacyTemplate, input: unknown): { ok: true; values: Readonly<Record<string, string | number | boolean>> } | { ok: false; problems: readonly string[] } {
  let copy: unknown;
  try {
    copy = JSON.parse(JSON.stringify(input) ?? 'null');
  } catch {
    return { ok: false, problems: ['(not plain data)'] };
  }
  if (!copy || typeof copy !== 'object' || Array.isArray(copy)) return { ok: false, problems: ['(not an object)'] };
  const given = copy as Record<string, unknown>;
  const slots = slotsOf(template);
  const problems: string[] = Object.keys(given).some((k) => !slots.has(k)) ? ['(unknown slot)'] : [];
  const values: Record<string, string | number | boolean> = Object.create(null) as Record<string, string | number | boolean>;
  for (const [name, s] of slots) {
    const v = Object.prototype.hasOwnProperty.call(given, name) ? given[name] : undefined;
    const inline = template.kind === 'command' && typeof v === 'string';
    // An argument may not hold a line break, nor begin like an option.
    if (!valueMatches(s.check, v) || (inline && (/[\r\n]/.test(v) || (s.check.type !== 'enum' && (startsLikeOption(v) || expandsOnWindows(template, v)))))) problems.push(name);
    else values[name] = v as string | number | boolean;
  }
  return problems.length > 0 ? { ok: false, problems } : { ok: true, values: Object.freeze(values) };
}

/** `-x`, `--x`, `/x` (Windows switches), `@file` (response files), and a leading `+` can all change what a program does. */
function startsLikeOption(v: string): boolean {
  return /^\s*[-/@+]/.test(v);
}

/** Characters with which one argument can become several in a Windows program that parses its own command line. */
function expandsOnWindows(template: LegacyTemplate, v: string): boolean {
  return process.platform === 'win32' && template.kind === 'command' && template.allowPatternCharacters !== true && /[*?[\]{}~'"]/.test(v);
}

/** The argument list for checked `values` (from {@link checkSlots}). */
export function buildArgv(template: CommandTemplate, values: Readonly<Record<string, FieldValue>>): string[] {
  const argv: string[] = [template.program];
  for (const a of template.args) {
    if (typeof a === 'string') { argv.push(a); continue; }
    const v = values[a.slot];
    if (v === undefined || typeof v === 'object') throw new TypeError(`legacy template ${template.name}: slot ${a.slot} has no value`);
    const text = String(v);
    if (typeof v === 'number' && v < 0 && (!('flag' in a) || a.join === 'space')) throw new TypeError(`legacy template ${template.name}: slot ${a.slot}: a negative number would look like an option`);
    if (!('flag' in a)) argv.push(text);
    else if (a.join === 'space') argv.push(a.flag, text);
    else argv.push(`${a.flag}${a.join ?? '='}${text}`);
  }
  return argv;
}

/**
 * Words that change data or structure; a `read` template may not contain them
 * outside a string. Only a word check: a function can still write, so give
 * read templates a database account that cannot.
 */
const SQL_WRITES = /\b(?:insert|update|delete|merge|upsert|replace|truncate|drop|alter|create|rename|grant|revoke|call|exec|execute|do|copy|load|into|lock|vacuum|attach|detach|pragma|set|commit|rollback|begin|handler|import|export|outfile|dumpfile|kill|shutdown|backup|restore|deny|dbcc|reindex|cluster|refresh|notify|listen)\b/i;

/** Check a statement and return its placeholder names in order. */
function parseSql(sql: unknown, name: string, readOnly: boolean): string[] {
  if (typeof sql !== 'string' || sql.trim() === '' || sql.length > 20_000) fail(name, 'sql must be one statement of at most 20,000 characters');
  const used: string[] = [];
  let plain = '';
  for (let i = 0; i < sql.length;) {
    const c = sql[i]!;
    if (c === "'" || c === '"' || c === '`') {
      const end = sql.indexOf(c, i + 1);
      if (end < 0) fail(name, 'unterminated string in the statement');
      if (sql.slice(i, end).includes('\\')) fail(name, 'backslashes in SQL strings are read differently by different databases');
      if (/\?|\$\d/.test(sql.slice(i, end))) fail(name, '? and $1 inside a string can be mistaken for placeholders by a driver');
      plain += ' ? ';
      i = end + 1;
      continue;
    }
    if (sql.startsWith('--', i) || sql.startsWith('/*', i) || c === '#') fail(name, 'comments are not allowed in the statement');
    if (c === '$' && /^\$[A-Za-z_0-9]*\$/.test(sql.slice(i, i + 70))) fail(name, 'dollar-quoted strings are not allowed');
    if (c === ';') {
      if (sql.slice(i + 1).trim() !== '') fail(name, 'only one statement is allowed');
      break;
    }
    if (c === ':') {
      if (sql[i + 1] === ':') { plain += '::'; i += 2; continue; }
      const m = /^:([A-Za-z][A-Za-z0-9_]{0,63})/.exec(sql.slice(i, i + 66));
      if (!m) fail(name, 'invalid placeholder');
      used.push(m[1]!);
      plain += ' ? ';
      i += m[0].length;
      continue;
    }
    if (c === '?' || (c === '$' && /\d/.test(sql[i + 1] ?? '')) || (c === '@' && sql[i + 1] !== '@')) fail(name, 'use :slot placeholders');
    plain += c;
    i++;
  }
  if (readOnly && (!/^\s*(?:select|with|values|show|explain)\b/i.test(plain) || SQL_WRITES.test(plain))) fail(name, "effect 'read' needs a statement that only reads");
  return used;
}

/** What a database driver receives. The statement never contains a value. */
export interface BoundSql {
  /** The operator's statement with `:slot` placeholders */
  readonly sql: string;
  /** Values by placeholder name */
  readonly params: Readonly<Record<string, string | number | boolean>>;
  /** The same statement with `?` placeholders, and its values in order */
  readonly positional: { readonly sql: string; readonly values: readonly (string | number | boolean)[] };
  /** The same statement with `$1`, `$2`, … placeholders (use with `positional.values`) */
  readonly numbered: string;
}

/** Bind checked `values` to a SQL template. */
export function bindSql(template: SqlTemplate, values: Readonly<Record<string, string | number | boolean>>): BoundSql {
  const order: (string | number | boolean)[] = [];
  let question = '';
  let numbered = '';
  const sql = template.sql;
  for (let i = 0; i < sql.length;) {
    const c = sql[i]!;
    let take = 1;
    if (c === "'" || c === '"' || c === '`') take = sql.indexOf(c, i + 1) - i + 1;
    else if (c === ':' && sql[i + 1] === ':') take = 2;
    else if (c === ':') {
      const m = /^:([A-Za-z][A-Za-z0-9_]{0,63})/.exec(sql.slice(i, i + 66))!;
      order.push(values[m[1]!]!);
      question += '?';
      numbered += `$${order.length}`;
      i += m[0].length;
      continue;
    }
    const part = sql.slice(i, i + take);
    question += part;
    numbered += part;
    i += take;
  }
  return Object.freeze({ sql, params: Object.freeze({ ...values }), positional: Object.freeze({ sql: question, values: Object.freeze(order) }), numbered });
}

/** Description of a template for the planner's prompt: names and types only. */
export function describeTemplate(template: LegacyTemplate): { command: string; description?: string; effect: 'read' | 'write'; slots: Record<string, string> } {
  return {
    command: template.name,
    ...(template.description ? { description: template.description } : {}),
    effect: template.effect === 'read' ? 'read' : 'write',
    slots: Object.fromEntries([...slotsOf(template)].map(([n, s]) => [n, s.check.type])),
  };
}

/** Output schema type re-export for callers that build output extractors next to their templates. */
export type OutputSchema = ShieldSchema;
