/**
 * Legacy Software Shield — strict value schemas.
 *
 * Every value that leaves an untrusted document, or fills a slot of a legacy
 * command, passes one of these checks. There is no coercion: a value of the
 * wrong type, an unknown field, or a missing field is refused.
 *
 * @module LegacyShieldSchema
 */

import { createHash } from 'crypto';

/** Checks for one value. */
export type FieldSpec =
  /** One of a closed list */
  | { type: 'enum'; values: readonly string[]; optional?: boolean }
  /** An identifier: `pattern` must match the whole value; no whitespace or control characters, at most 128 characters, never starting with `-` */
  | { type: 'id'; pattern: RegExp; optional?: boolean }
  /** A whole number in a range */
  | { type: 'int'; min: number; max: number; optional?: boolean }
  | { type: 'boolean'; optional?: boolean }
  /** A calendar date, `YYYY-MM-DD` */
  | { type: 'date'; optional?: boolean }
  /** Free text. Stays marked as untrusted: the planner never sees it and a slot takes it only when it says so */
  | { type: 'text'; maxLength: number; optional?: boolean }
  /** A list of enum, id, int, boolean, or date values */
  | { type: 'list'; of: Exclude<FieldSpec, { type: 'text' } | { type: 'list' }>; maxItems: number; optional?: boolean };

/** A checked value. */
export type FieldValue = string | number | boolean | readonly (string | number | boolean)[];

/** A named set of fields. */
export interface ShieldSchema {
  readonly name: string;
  readonly fields: Readonly<Record<string, FieldSpec>>;
}

/** Result of {@link checkValues}: the values, or the names of the fields that failed (never their content). */
export type CheckResult = { ok: true; values: Readonly<Record<string, FieldValue>> } | { ok: false; problems: readonly string[] };

const NAME = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
const MAX_FIELDS = 64;
const MAX_ID = 128;
const MAX_TEXT = 16_384;
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
/** Control, zero-width, bidirectional, variation-selector, and tag characters: invisible to a person, readable by a model. */
const INVISIBLE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\uffff]|[\u{1d173}-\u{1d17a}]|[\u{e0000}-\u{e0fff}]/u;

/** Validate and freeze a field check. Throws `TypeError` describing the first problem. */
export function defineField(spec: FieldSpec, label: string): FieldSpec {
  if (!spec || typeof spec !== 'object') throw new TypeError(`${label}: a field check is required`);
  if (spec.optional !== undefined && typeof spec.optional !== 'boolean') throw new TypeError(`${label}: optional must be boolean`);
  switch (spec.type) {
    case 'enum':
      if (!Array.isArray(spec.values) || spec.values.length === 0 || spec.values.length > 256 || new Set(spec.values).size !== spec.values.length
        || !spec.values.every((v) => typeof v === 'string' && v.length > 0 && v.length <= MAX_ID && !INVISIBLE.test(v))) {
        throw new TypeError(`${label}: enum values must be 1-256 distinct, non-empty strings`);
      }
      return Object.freeze({ ...spec, values: Object.freeze([...spec.values]) });
    case 'id':
      if (!(spec.pattern instanceof RegExp) || spec.pattern.global || spec.pattern.sticky || spec.pattern.multiline) throw new TypeError(`${label}: pattern must be a RegExp without the g, y, or m flags`);
      if (!spec.pattern.source.startsWith('^') || !spec.pattern.source.endsWith('$')) throw new TypeError(`${label}: pattern must match the whole value (^...$)`);
      // Anchored again as a whole, so `^a|b$` or an escaped final `\$` cannot leave an end open.
      return Object.freeze({ ...spec, pattern: new RegExp(`^(?:${spec.pattern.source})$`, spec.pattern.flags) });
    case 'int':
      if (!Number.isSafeInteger(spec.min) || !Number.isSafeInteger(spec.max) || spec.min > spec.max) throw new TypeError(`${label}: int needs whole numbers min <= max`);
      return Object.freeze({ ...spec });
    case 'boolean':
    case 'date':
      return Object.freeze({ ...spec });
    case 'text':
      if (!Number.isInteger(spec.maxLength) || spec.maxLength < 1 || spec.maxLength > MAX_TEXT) throw new TypeError(`${label}: maxLength must be 1-${MAX_TEXT}`);
      return Object.freeze({ ...spec });
    case 'list': {
      if (!Number.isInteger(spec.maxItems) || spec.maxItems < 1 || spec.maxItems > 256) throw new TypeError(`${label}: maxItems must be 1-256`);
      const of = defineField(spec.of, `${label}[]`);
      if (of.type === 'text' || of.type === 'list') throw new TypeError(`${label}: a list may not hold text or lists`);
      return Object.freeze({ ...spec, of });
    }
    default:
      throw new TypeError(`${label}: unknown field type`);
  }
}

/** Validate and freeze a schema. Throws `TypeError` describing the first problem. */
export function defineSchema(name: string, fields: Readonly<Record<string, FieldSpec>>): ShieldSchema {
  if (typeof name !== 'string' || !NAME.test(name)) throw new TypeError('schema: invalid name');
  const names = Object.keys(fields ?? {});
  if (names.length === 0 || names.length > MAX_FIELDS) throw new TypeError(`schema ${name}: needs 1-${MAX_FIELDS} fields`);
  const out: Record<string, FieldSpec> = Object.create(null) as Record<string, FieldSpec>;
  for (const f of names) {
    if (!NAME.test(f) || f === 'constructor' || f === 'prototype') throw new TypeError(`schema ${name}: invalid field name`);
    out[f] = defineField(fields[f]!, `schema ${name}.${f}`);
  }
  return Object.freeze({ name, fields: Object.freeze(out) });
}

function realDate(v: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v);
  if (!m) return false;
  const d = new Date(`${v}T00:00:00Z`);
  return Number.isFinite(d.getTime()) && d.toISOString().slice(0, 10) === v;
}

/** Whether `value` passes `spec` exactly (no conversion). `spec` must come from {@link defineField}. */
export function valueMatches(spec: FieldSpec, value: unknown): boolean {
  switch (spec.type) {
    case 'enum': return typeof value === 'string' && spec.values.includes(value);
    // At most 128 characters reach the pattern. That does not save a pattern with nested repeats (`(a+)+`): do not write one.
    case 'id': return typeof value === 'string' && value.length > 0 && value.length <= MAX_ID && !value.startsWith('-') && !/\s/.test(value) && !INVISIBLE.test(value) && spec.pattern.test(value);
    case 'int': return typeof value === 'number' && Number.isSafeInteger(value) && !Object.is(value, -0) && value >= spec.min && value <= spec.max;
    case 'boolean': return typeof value === 'boolean';
    case 'date': return typeof value === 'string' && realDate(value);
    case 'text': return typeof value === 'string' && value.length <= spec.maxLength && !INVISIBLE.test(value) && !LONE_SURROGATE.test(value);
    case 'list': return Array.isArray(value) && value.length <= spec.maxItems && value.every((v) => valueMatches(spec.of, v));
  }
}

/** Check a whole object against `schema`: exactly its fields, each valid. The result is a frozen copy. */
export function checkValues(schema: ShieldSchema, input: unknown): CheckResult {
  let copy: unknown;
  try {
    // One plain-data copy: accessors and exotic objects cannot answer differently later.
    copy = JSON.parse(JSON.stringify(input) ?? 'null');
  } catch {
    return { ok: false, problems: ['(not plain data)'] };
  }
  if (!copy || typeof copy !== 'object' || Array.isArray(copy)) return { ok: false, problems: ['(not an object)'] };
  const given = copy as Record<string, unknown>;
  const problems: string[] = [];
  // Unknown names come from the untrusted side, so they are counted, not repeated.
  const unknown = Object.keys(given).filter((k) => !Object.prototype.hasOwnProperty.call(schema.fields, k)).length;
  if (unknown > 0) problems.push(`(${unknown} unknown field${unknown > 1 ? 's' : ''})`);
  const values: Record<string, FieldValue> = Object.create(null) as Record<string, FieldValue>;
  for (const [name, spec] of Object.entries(schema.fields)) {
    const has = Object.prototype.hasOwnProperty.call(given, name) && given[name] !== null;
    if (!has) {
      if (!spec.optional) problems.push(name);
      continue;
    }
    if (!valueMatches(spec, given[name])) problems.push(name);
    else values[name] = Array.isArray(given[name]) ? Object.freeze([...(given[name] as (string | number | boolean)[])]) : (given[name] as FieldValue);
  }
  return problems.length > 0 ? { ok: false, problems } : { ok: true, values: Object.freeze(values) };
}

/** Plain description of a schema for a model prompt. Contains only what the operator wrote. */
export function describeSchema(schema: ShieldSchema): Record<string, unknown> {
  const one = (s: FieldSpec): Record<string, unknown> => {
    switch (s.type) {
      case 'enum': return { type: 'string', enum: [...s.values] };
      case 'id': return { type: 'string', pattern: s.pattern.source, maxLength: MAX_ID };
      case 'int': return { type: 'integer', minimum: s.min, maximum: s.max };
      case 'boolean': return { type: 'boolean' };
      case 'date': return { type: 'string', format: 'date' };
      case 'text': return { type: 'string', maxLength: s.maxLength };
      case 'list': return { type: 'array', maxItems: s.maxItems, items: one(s.of) };
    }
  };
  return {
    type: 'object',
    additionalProperties: false,
    required: Object.entries(schema.fields).filter(([, s]) => !s.optional).map(([n]) => n),
    properties: Object.fromEntries(Object.entries(schema.fields).map(([n, s]) => [n, one(s)])),
  };
}

/** SHA-256 of a text, for audit records that must not contain the text. */
export function textHash(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}
