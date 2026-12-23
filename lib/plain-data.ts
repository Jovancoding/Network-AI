/**
 * Plain-data copies for values that are reviewed, hashed, and stored later.
 *
 * Freezing an object does not protect what a `Map`, `Set`, `Date`, or buffer
 * holds, and canonical JSON does not show it (or shows it in a form no check
 * reads), so a review could pass on one value and another be stored.
 * {@link frozenPlainCopy} therefore refuses them, except that a `Date` becomes
 * its ISO text (which is what it turns into on disk). Store bytes as Base64.
 *
 * @module PlainData
 */

import { types } from 'util';

/** Plain in any realm (`vm` contexts, test runners): the prototype is null or a root prototype. */
function isPlainObject(v: object): boolean {
  const proto = Object.getPrototypeOf(v) as object | null;
  return proto === null || Object.getPrototypeOf(proto) === null;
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
      if (types.isDate(v)) {
        if (!Number.isFinite(v.getTime())) throw new TypeError(`${label} contains an invalid date`);
        holder[key] = v.toISOString();
        continue;
      }
      seen.add(v);
      if (Array.isArray(v)) {
        const { length } = v;
        if (Reflect.ownKeys(v).some((k) => k !== 'length' && !(typeof k === 'string' && /^(?:0|[1-9]\d*)$/.test(k) && Number(k) < length))) throw new TypeError(`${label} contains an array with named properties`);
      } else if (types.isMap(v) || types.isSet(v) || !isPlainObject(v)) {
        throw new TypeError(`${label} may hold only plain objects, arrays, and simple values (found ${v.constructor?.name ?? 'another object'})`);
      }
      pending.push(v as Record<string | symbol, unknown>);
    }
    if (holder !== root) Object.freeze(holder);
  }
  return root.value as T;
}
