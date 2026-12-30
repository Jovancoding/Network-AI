/**
 * What a person sees of a file before approving that it is written.
 *
 * The preview comes from an agent, so it is prepared for display: known
 * secrets are hidden, and characters that would let the text look different
 * from what it is (terminal control codes, invisible or reordering
 * characters) are shown as escapes such as `\u202e`. Whatever is left out is
 * counted, so nobody approves something without knowing that it was not shown.
 *
 * @module ApprovalContent
 */

import { createHash } from 'crypto';

/** The content of a file that an agent wants to write, as shown for approval. */
export interface ApprovalContent {
  /** Size of the whole content in bytes (UTF-8) */
  bytes: number;
  /** SHA-256 of the whole content, as it will be written */
  sha256: string;
  /**
   * The content, ready to display as plain text (escape it for HTML). Only the
   * approval callback gets it: events, histories, and the audit log do not.
   */
  preview?: string;
  /** Characters at the end that the preview leaves out because the content is long */
  notShown: number;
  /** Places where the preview hides something that looks like a secret */
  hiddenSecrets: number;
}

/** Most characters of the content that a preview shows. */
export const APPROVAL_PREVIEW_CHARS = 20_000;

/** Names of environment variables that hold secrets. */
export const SECRET_ENV = /(?:^ASI_)|(?:SECRET|TOKEN|PASSW(?:OR)?D|API_?KEY|PRIVATE_?KEY|CREDENTIAL)|(?:_AUTH$)/i;

/** Names that mean a secret in most programs, beyond {@link SECRET_ENV}. */
const MORE_SECRET_NAMES = /(?:^|_)(?:PASS|PASSPHRASE|PWD|KEY|DSN|COOKIE)$|ACCESS_?KEY|CONNECTION_?STRING|WEBHOOK|(?:DATABASE|DB|REDIS|MONGO(?:DB)?|POSTGRES(?:QL)?|PG|MYSQL|MARIADB|AMQP|RABBITMQ|CLICKHOUSE)_(?:URL|URI)$/i;
/** Names that only look like one: folders, programs that ask for a password, and settings of models. */
const NO_SECRET_NAMES = /^(?:OLD)?PWD$|_ASKPASS$|^TOKENIZERS_PARALLELISM$/i;
/** `https://user:password@host` */
const URL_WITH_PASSWORD = /^[a-z][a-z0-9+.-]{0,30}:\/\/[^\s/@:]{0,256}:[^\s/@]{1,1024}@/i;

/**
 * Whether an environment variable looks like a secret, by its name or its
 * value. Proxy settings with a password do not count, because without them
 * programs have no network.
 */
export function isSecretVariable(name: string, value: string | undefined): boolean {
  if (NO_SECRET_NAMES.test(name)) return false;
  // `MAX_OUTPUT_TOKENS=8000`
  if (/_TOKENS$/i.test(name) && /^\d{0,12}$/.test(value ?? '')) return false;
  if (SECRET_ENV.test(name) || MORE_SECRET_NAMES.test(name)) return true;
  if (value === undefined || /(?:^|_)PROXY$/i.test(name)) return false;
  const start = value.slice(0, 16_384);
  return URL_WITH_PASSWORD.test(start) || start.search(KEY_START) !== -1 || TOKEN_FORMATS.some((format) => start.search(format) !== -1);
}

/** How far past the preview a secret is searched that starts inside it. */
const LOOKAHEAD = 16_384;
/** Shorter values (`true`, `1234`) are too common to be hidden everywhere. */
const MIN_SECRET_LENGTH = 8;

/** Characters of a hidden text that stay visible, so that a command or name dressed up as a secret can be recognized. */
const KEPT = 4;

/**
 * Tokens that are secrets by their shape. A format that also fits ordinary
 * names with hyphens needs a digit and a capital letter as well.
 */
const TOKEN_FORMATS: readonly RegExp[] = [
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
  /\bgh[opsur]_[A-Za-z0-9]{36,255}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{36,255}\b/g,
  /\bglpat-[A-Za-z0-9_-]{20,100}/g,
  /\bnpm_[A-Za-z0-9]{36}\b/g,
  /\bsk-(?=[A-Za-z_-]{0,60}[0-9])(?=[a-z0-9_-]{0,60}[A-Z])[A-Za-z0-9_-]{20,255}/g,
  /\bsk-[0-9a-f]{32,255}\b/g,
  /\b[sr]k_live_[A-Za-z0-9]{16,255}\b/g,
  /\bxox[abeoprs]-[0-9]{6,20}-[A-Za-z0-9-]{10,255}/g,
  /\bAIza[A-Za-z0-9_-]{35}/g,
  /\beyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{10,2000}/g,
];

/** The first line of a private key. */
const KEY_START = /-----BEGIN (?:[A-Z0-9]{1,16} ){0,3}PRIVATE KEY(?: BLOCK)?-----/g;
/** Unbroken key data, also when it is indented or all on one line. Commands have spaces or are shorter. */
const KEY_DATA = /[A-Za-z0-9+/]{60,}={0,2}/g;
/** The last line of a key, which may be short. A line break is two characters (`\n`) inside JSON. */
const KEY_TAIL = /^((?:\s|\\[nr]){1,100})([A-Za-z0-9+/]{1,59}={0,2})(?:\s|\\[nr]){0,100}$/;

/**
 * Control codes (except tab and line feed), other spaces than the usual one,
 * and characters that are invisible or change the reading order.
 */
const DECEPTIVE = /(?![\t\n ])[\p{Cc}\p{Cf}\p{Cs}\p{Zs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]/gu;

function escaped(char: string): string {
  const code = (char.codePointAt(0) as number).toString(16);
  return code.length > 4 ? `\\u{${code}}` : `\\u${code.padStart(4, '0')}`;
}

/** `text` with every character that could mislead a reader shown as an escape. */
function visible(text: string): string {
  return text.replace(/\r\n/g, '\n').replace(DECEPTIVE, escaped);
}

/**
 * `text` on one line and with every character that could mislead a reader
 * shown as an escape. For names in a prompt, which an agent chose.
 */
export function visibleLine(text: string): string {
  return String(text).replace(/[\t\n]/g, escaped).replace(DECEPTIVE, escaped);
}

/** A part of the content to hide: from `start` to `end`, of which the first `kept` characters stay. */
interface Hidden { start: number; end: number; kept: number }

/** Where secrets are in `text`, sorted, overlapping ones joined. */
function secretRanges(text: string, env: NodeJS.ProcessEnv): Hidden[] {
  const found: Hidden[] = [];
  for (const format of TOKEN_FORMATS) {
    for (const m of text.matchAll(format)) found.push({ start: m.index as number, end: (m.index as number) + m[0].length, kept: KEPT });
  }
  // Only unbroken data is hidden, so that commands between the lines of a key stay readable.
  let done = 0;
  for (const m of text.matchAll(KEY_START)) {
    const from = (m.index as number) + m[0].length;
    if (from <= done) continue; // inside the part that was searched already
    const stop = text.indexOf('-----END ', from);
    done = stop === -1 ? text.length : stop;
    const body = text.slice(from, done);
    const parts = [...body.matchAll(KEY_DATA)].map((d) => [d.index as number, d[0].length] as const);
    // The rest of the data, right after the last whole line of it.
    const last = parts[parts.length - 1];
    if (last && stop !== -1) {
      const end = last[0] + last[1];
      const tail = KEY_TAIL.exec(body.slice(end, end + 300));
      if (tail && end + tail[0].length === body.length) parts.push([end + tail[1]!.length, tail[2]!.length]);
    }
    for (const [at, length] of parts) found.push({ start: from + at, end: from + at + length, kept: Math.min(KEPT, length) });
  }
  for (const [name, value] of Object.entries(env)) {
    if (value === undefined || value.trim().length < MIN_SECRET_LENGTH || !SECRET_ENV.test(name)) continue;
    for (let at = text.indexOf(value); at !== -1; at = text.indexOf(value, at + value.length)) found.push({ start: at, end: at + value.length, kept: 0 });
  }
  found.sort((a, b) => a.start - b.start || a.kept - b.kept);
  const joined: Hidden[] = [];
  for (const next of found) {
    const last = joined[joined.length - 1];
    if (last && next.start < last.end) {
      // The part that stays visible must not reach into the other secret.
      if (next.kept === 0) last.kept = Math.min(last.kept, next.start - last.start);
      last.end = Math.max(last.end, next.end);
    } else joined.push(next);
  }
  return joined;
}

/**
 * Describe `content` for the person who decides whether it is written.
 *
 * @param content  What the agent wants to write.
 * @param env  Environment whose secret values are hidden. Default: `process.env`.
 */
export function approvalContent(content: string, env: NodeJS.ProcessEnv = process.env): ApprovalContent {
  if (typeof content !== 'string') throw new TypeError('approvalContent: content must be a string');
  const limit = Math.min(content.length, APPROVAL_PREVIEW_CHARS);
  let preview = '';
  let at = 0;
  let hiddenSecrets = 0;
  for (const { start, end, kept } of secretRanges(content.slice(0, limit + LOOKAHEAD), env)) {
    if (start >= limit) break;
    preview += `${visible(content.slice(at, start + kept))}[hidden: looks like a secret, ${end - start - kept} more characters]`;
    hiddenSecrets++;
    at = end;
  }
  if (at < limit) {
    preview += visible(content.slice(at, limit));
    at = limit;
  }
  return {
    bytes: Buffer.byteLength(content, 'utf8'),
    sha256: createHash('sha256').update(content).digest('hex'),
    preview,
    notShown: content.length - at,
    hiddenSecrets,
  };
}

/** `request` as it is kept or announced: without the preview of the content. */
export function withoutPreview<T extends { content?: ApprovalContent }>(request: T): T {
  if (request.content?.preview === undefined) return request;
  const { preview: _preview, ...content } = request.content;
  return { ...request, content };
}

/** A line of the file for a prompt, in pieces short enough that a terminal does not wrap them to its first column. */
function prefixed(line: string): string[] {
  const pieces = [''];
  let width = 0;
  for (const char of line.replace(/\t/g, '    ')) {
    const columns = char <= '\u00ff' ? 1 : 2; // at most
    if (width + columns > 76) {
      pieces.push('');
      width = 0;
    }
    pieces[pieces.length - 1] += char;
    width += columns;
  }
  return pieces.map((piece, i) => `${i === 0 ? '|' : '+'} ${piece}`);
}

/**
 * `content` as text for a prompt. Every line of the file starts with `| `, and
 * the rest of a long line with `+ `, so that it cannot pass for a part of the
 * prompt. What is not shown is said first.
 */
export function formatApprovalContent(content: ApprovalContent): string {
  const notes = [
    ...(content.notShown > 0 ? [`WARNING: the last ${content.notShown} characters are NOT shown below.`] : []),
    ...(content.hiddenSecrets > 0 ? [`WARNING: ${content.hiddenSecrets} part(s) that look like a secret are hidden below.`] : []),
  ];
  const lines = content.preview === undefined ? ['(not available)'] : content.preview === '' ? ['(empty file)'] : content.preview.split('\n').flatMap(prefixed);
  return [`Content to write (${content.bytes} bytes, SHA-256 ${content.sha256}); its lines start with "|", or "+" when a long line goes on:`, ...notes, ...lines].join('\n');
}
