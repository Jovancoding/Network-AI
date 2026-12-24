/**
 * Plain-data copies for values that are reviewed, hashed, and stored later.
 *
 * Freezing an object does not protect what a `Map`, `Set`, `Date`, or buffer
 * holds, and canonical JSON does not show it (or shows it in a form no check
 * reads), so a review could pass on one value and another be stored.
 * {@link frozenPlainCopy} therefore refuses them, except that a `Date` becomes
 * its ISO text. Store bytes as Base64.
 *
 * {@link packValue} is how `Map`, `Set`, and `Date` are kept all the same: as
 * plain JSON (a list of pairs, a list, ISO text) and, beside it, a list that
 * says which parts were what. Checks, hashes, and files work on that form, so
 * they see everything, and {@link unpackValue} gives readers the original types.
 *
 * @module PlainData
 */

import { createHash } from 'crypto';
import { types as types_ } from 'util';
import { canonicalHash, canonicalJson } from './asi/canonical';

/** Plain in any realm (`vm` contexts, test runners): the prototype is null or a root prototype. */
function isPlainObject(v: object): boolean {
  const proto = Object.getPrototypeOf(v) as object | null;
  return proto === null || Object.getPrototypeOf(proto) === null;
}

/** Which part of a packed value was a `Map`, `Set`, or `Date`: its path from the root, and the type. */
export type ValueTypes = readonly (readonly [path: readonly (string | number)[], type: 'map' | 'set' | 'date'])[];

/** A value as plain JSON. `types` is set only when it held a `Map`, `Set`, or `Date`. */
export interface PackedValue {
  value: unknown;
  types?: ValueTypes;
}

class CycleError extends TypeError {}

/** Members of a `Map` or `Set` that JSON would turn into `null` or drop, so that several could become one. */
function assertMember(v: unknown, what: string, allowUndefined = false): void {
  if ((v === undefined && !allowUndefined) || typeof v === 'function' || typeof v === 'symbol' || typeof v === 'bigint' || (typeof v === 'number' && !Number.isFinite(v))) {
    throw new TypeError(`a ${what} cannot hold ${typeof v === 'number' ? String(v) : typeof v} on the blackboard`);
  }
}

/** Longest list of types, counted in characters of all its paths. */
const MAX_PATH_CHARS = 64 * 1024 * 1024;

/** The list is ordered by path, so that it does not depend on the order of object keys. Also refuses one that would need far more memory than its value. */
function sortTypes(types: [(string | number)[], 'map' | 'set' | 'date'][]): void {
  let chars = 0;
  for (const [path] of types) for (const step of path) chars += typeof step === 'string' ? step.length + 3 : 8;
  if (chars > MAX_PATH_CHARS) throw new TypeError('the value has too many Map, Set, and Date parts under long keys');
  types.sort(([a], [b]) => {
    for (let i = 0; i < a.length && i < b.length; i++) {
      const [x, y] = [a[i]!, b[i]!];
      if (x === y) continue;
      if (typeof x !== typeof y) return typeof x === 'number' ? -1 : 1;
      return x < y ? -1 : 1;
    }
    return a.length - b.length;
  });
}

/**
 * Whether two members of a `Map` (or, with `sets`, of a `Set`) are the same
 * once they are plain JSON, so that unpacking would silently lose one.
 */
export function membersMerge(value: unknown, types: ValueTypes, sets: boolean): boolean {
  const find = (path: readonly (string | number)[]): unknown => path.reduce<unknown>((at, step) => own(at, step), value);
  // Where the text of a Date is: list → positions in it
  const dates = new Map<unknown, Set<string | number>>();
  for (const [path, type] of types) {
    if (type !== 'date' || path.length === 0) continue;
    const list = find(path.slice(0, -1));
    dates.set(list, (dates.get(list) ?? new Set()).add(path[path.length - 1]!));
  }
  return types.some(([path, type]) => {
    if (type === 'date' || (type === 'set' && !sets)) return false;
    const at = find(path);
    if (!Array.isArray(at)) return false;
    // Objects stay different members, whatever they contain, and so do Dates.
    const simple = at.filter((m: unknown, i) => !(type === 'map' ? dates.get(m)?.has(0) : dates.get(at)?.has(i))).map((m: unknown) => (type === 'map' ? own(m, 0) : m)).filter((m) => m === null || typeof m !== 'object');
    return new Set(simple).size !== simple.length;
  });
}

/** `plain` as JSON; throws when members of a `Map` or `Set` would become the same. */
function toJson(plain: unknown, types: ValueTypes): unknown {
  const json = JSON.parse(JSON.stringify(plain)) as unknown;
  if (membersMerge(json, types, true)) throw new TypeError('two members of a Map or Set are the same as JSON');
  return json;
}

/** `v` with every `Map`, `Set`, and valid `Date` replaced; the same reference when it holds none. */
function replaceTypes(v: unknown, path: (string | number)[], types: [(string | number)[], 'map' | 'set' | 'date'][], parents: Set<object>): unknown {
  if (v === null || typeof v !== 'object') return v;
  if (types_.isDate(v)) {
    const at = Date.prototype.getTime.call(v);
    if (!Number.isFinite(at)) return v;
    types.push([[...path], 'date']);
    return new Date(at).toISOString();
  }
  if (parents.has(v)) throw new CycleError('cyclic value');
  parents.add(v);
  const child = (key: string | number, c: unknown): unknown => {
    path.push(key);
    const r = replaceTypes(c, path, types, parents);
    path.pop();
    return r;
  };
  try {
    if (types_.isMap(v)) {
      types.push([[...path], 'map']);
      const pairs: unknown[] = [];
      // The built-in method, so a subclass cannot show one content here and another elsewhere.
      Map.prototype.forEach.call(v, (val: unknown, key: unknown) => {
        assertMember(key, 'Map');
        assertMember(val, 'Map', true);
        path.push(pairs.length);
        pairs.push([child(0, key), child(1, val)]);
        path.pop();
      });
      return pairs;
    }
    if (types_.isSet(v)) {
      types.push([[...path], 'set']);
      const items: unknown[] = [];
      Set.prototype.forEach.call(v, (item: unknown) => {
        assertMember(item, 'Set');
        items.push(child(items.length, item));
      });
      return items;
    }
    if (Array.isArray(v)) {
      let copy: unknown[] | undefined;
      for (let i = 0; i < v.length; i++) {
        const r = child(i, v[i]);
        if (!Object.is(r, v[i])) (copy ??= [...(v as unknown[])])[i] = r;
      }
      return copy ?? v;
    }
    if (ArrayBuffer.isView(v) || types_.isBoxedPrimitive(v) || typeof (v as { toJSON?: unknown }).toJSON === 'function') return v;
    let copy: Record<string, unknown> | undefined;
    for (const key of Object.keys(v)) {
      const c = (v as Record<string, unknown>)[key];
      const r = child(key, c);
      if (!Object.is(r, c)) setOwn(copy ??= { ...(v as Record<string, unknown>) }, key, r);
    }
    return copy ?? v;
  } finally {
    parents.delete(v);
  }
}

/** Plain assignment, also for a key such as `__proto__`. */
function setOwn(target: object, key: string | number, value: unknown): void {
  Object.defineProperty(target, key, { value, writable: true, enumerable: true, configurable: true });
}

/**
 * `value` as plain JSON with its `Map`, `Set`, and `Date` parts listed beside
 * it. A value without any is returned as it is; one with such a part becomes
 * JSON as a whole (`NaN` is `null`, a buffer a plain object). As in JSON, the value
 * `undefined` becomes `null` inside a `Map`. Throws `TypeError` for something
 * JSON cannot hold, such as a `bigint`, or when members of a `Map` or `Set`
 * would become the same.
 */
export function packValue(value: unknown): PackedValue {
  const types: [(string | number)[], 'map' | 'set' | 'date'][] = [];
  let plain: unknown;
  try {
    plain = replaceTypes(value, [], types, new Set());
  } catch (err) {
    if (err instanceof CycleError) return { value };
    throw err;
  }
  if (types.length === 0) return { value };
  sortTypes(types);
  return { value: toJson(plain, types), types };
}

/** Like {@link packValue}, from one private snapshot, deep-frozen, and refusing what {@link frozenPlainCopy} refuses. */
export function packFrozen(value: unknown, label: string): PackedValue {
  let copy: unknown;
  try {
    copy = structuredClone(value);
  } catch {
    throw new TypeError(`${label} must be plain cloneable data`);
  }
  const types: [(string | number)[], 'map' | 'set' | 'date'][] = [];
  try {
    copy = replaceTypes(copy, [], types, new Set());
  } catch (err) {
    if (!(err instanceof CycleError)) throw err;
    throw new TypeError(`${label} must not contain itself`);
  }
  const plain = frozenPlainCopy(copy, label);
  if (types.length === 0) return { value: plain };
  sortTypes(types);
  let json: unknown;
  try {
    json = toJson(plain, types);
  } catch {
    throw new TypeError(`${label} must be data that JSON can hold`);
  }
  return Object.freeze({ value: frozenPlainCopy(json, label), types: frozenPlainCopy(types, label) });
}

/** The original value: a new copy with its `Map`, `Set`, and `Date` parts. A part whose content does not fit its type stays plain JSON. */
export function unpackValue(value: unknown, types: ValueTypes | undefined): unknown {
  const valid = validTypes(types);
  if (valid.length === 0) return value;
  const root = { value: structuredClone(value) };
  // The innermost first, so that every path still leads through plain arrays and objects.
  for (const [path, type] of [...valid].sort((a, b) => b[0].length - a[0].length)) {
    let parent: unknown = root;
    let key: string | number = 'value';
    for (const step of path) {
      parent = own(parent, key);
      key = step;
    }
    const plain = own(parent, key);
    const typed = restoreType(plain, type);
    if (typed !== undefined) setOwn(parent as object, key, typed);
  }
  return root.value;
}

/** The well-formed entries of a type list that may come from a damaged file. */
export function validTypes(types: unknown): ValueTypes {
  if (!Array.isArray(types)) return [];
  return (types as unknown[]).filter((t): t is ValueTypes[number] => Array.isArray(t) && t.length === 2 && Array.isArray(t[0]) && t[0].every((s) => typeof s === 'string' || typeof s === 'number') && (t[1] === 'map' || t[1] === 'set' || t[1] === 'date'));
}

function own(holder: unknown, key: string | number): unknown {
  return holder !== null && typeof holder === 'object' && Object.prototype.hasOwnProperty.call(holder, key) ? (holder as Record<string | number, unknown>)[key] : undefined;
}

function restoreType(plain: unknown, type: unknown): unknown {
  if (type === 'date' && typeof plain === 'string') {
    const d = new Date(plain);
    return Number.isFinite(d.getTime()) ? d : undefined;
  }
  if (type === 'set' && Array.isArray(plain)) return new Set(plain);
  if (type === 'map' && Array.isArray(plain) && plain.every((p) => Array.isArray(p) && p.length === 2)) return new Map(plain as [unknown, unknown][]);
  return undefined;
}

/** Something with a value that may be packed. */
interface PackedHolder {
  value: unknown;
  value_types?: ValueTypes;
}

/** `entry` as its reader should see it: with the original types, and without `value_types`. */
export function unpackEntry<T extends PackedHolder>(entry: T): T {
  if (entry.value_types === undefined) return entry;
  const { value_types, ...rest } = entry;
  return { ...rest, value: unpackValue(entry.value, value_types) } as T;
}

/** The fields that store `packed` in an entry or a change. */
export function packedFields(packed: PackedValue): PackedHolder {
  return packed.types ? { value: packed.value, value_types: packed.types } : { value: packed.value };
}

/**
 * Canonical text of a value, for hashes and comparisons. An ordinary value has
 * its canonical JSON. The text of one with a `Map`, `Set`, or `Date` starts
 * differently from any JSON, so no ordinary value can have the same.
 */
export function canonicalValueText(value: unknown, types?: ValueTypes): string {
  const packed = types ? { value, types } : packValue(value);
  return packed.types ? `nai-typed-v1\0${canonicalJson({ value: packed.value, types: packed.types })}` : canonicalJson(packed.value);
}

/** Hash of {@link canonicalValueText}; for an ordinary value the same as `canonicalHash(value)`. */
export function valueContentHash(value: unknown, types?: ValueTypes): string {
  const packed = types ? { value, types } : packValue(value);
  return packed.types ? createHash('sha256').update(canonicalValueText(packed.value, packed.types), 'utf8').digest('hex') : canonicalHash(packed.value);
}

/** Deep-frozen, private copy of `value`. Accessors are read once. Throws `TypeError` when it is not plain data. */
export function frozenPlainCopy<T>(value: T, label: string): T {
  let copy: T;
  try {
    copy = structuredClone(value);
  } catch {
    throw new TypeError(`${label} must be plain cloneable data`);
  }
  const root = { value: copy as unknown };
  const pending: Record<string | symbol, unknown>[] = [root];
  const seen = new Set<unknown>([root]);
  while (pending.length > 0) {
    const holder = pending.pop()!;
    for (const key of Reflect.ownKeys(holder)) {
      const v = holder[key];
      if (v === null || typeof v !== 'object' || seen.has(v)) continue;
      if (types_.isDate(v)) {
        if (!Number.isFinite(v.getTime())) throw new TypeError(`${label} contains an invalid date`);
        holder[key] = v.toISOString();
        continue;
      }
      seen.add(v);
      if (Array.isArray(v)) {
        const { length } = v;
        if (Reflect.ownKeys(v).some((k) => k !== 'length' && !(typeof k === 'string' && /^(?:0|[1-9]\d*)$/.test(k) && Number(k) < length))) throw new TypeError(`${label} contains an array with named properties`);
      } else if (types_.isMap(v) || types_.isSet(v) || !isPlainObject(v)) {
        throw new TypeError(`${label} may hold only plain objects, arrays, and simple values (found ${v.constructor?.name ?? 'another object'})`);
      }
      pending.push(v as Record<string | symbol, unknown>);
    }
    if (holder !== root) Object.freeze(holder);
  }
  return root.value as T;
}
