/**
 * Checks what an agent reads while it works: blackboard entries, results of
 * other agents, and results of tools. `lib/caution.ts` asks it, and puts the
 * agent under caution when a text looks like an attack.
 *
 * Every agent may see the blackboard, so one harmless match would affect all
 * of them. Unlike for `context`, phrases that are also normal, such as `show
 * the key`, do not count here.
 *
 * @module MaterialWatch
 */

import { createHash, randomBytes } from 'crypto';
import { looksLikeAttack } from './task-material';
import { ValidationError } from './errors';
import { PromptInjectionShield } from '../security';

/** Texts whose outcome is remembered */
const MAX_REMEMBERED = 100_000;
const TEXT_ID = /^[0-9a-f]{64}$/;
/** Encoded data, such as an image: no phrase fits in it. */
const ENCODED = /^(?:data:[\w.+-]{1,60}\/[\w.+-]{1,60};base64,)?[A-Za-z0-9+/_-]{1000,}={0,2}$/;

/** Decides whether a value that an agent reads looks like an attack. */
export class MaterialWatch {
  private readonly outcomes = new Map<string, boolean>();
  private readonly checked = new Set<string>();

  /**
   * @param shield - The shield that also checks instructions
   * @param checked - Ids of texts that a person has checked, see {@link markChecked}
   */
  constructor(private readonly shield: PromptInjectionShield = new PromptInjectionShield(), checked: readonly string[] = []) {
    if (!Array.isArray(checked)) throw new ValidationError('checkedTexts must be a list of text ids');
    for (const id of checked) this.markChecked(id);
  }

  /** The id of `value` when it looks like an attack and nobody has checked it, otherwise `null`. */
  suspicious(value: unknown): string | null {
    if (value === null || value === undefined || typeof value === 'number' || typeof value === 'boolean') return null;
    let plain: unknown;
    let text: string;
    try {
      text = asJson(value);
      plain = JSON.parse(text);
    } catch {
      // Cannot be read as text, so it cannot be checked, or recognized again.
      return randomBytes(32).toString('hex');
    }
    const id = createHash('sha256').update(text).digest('hex');
    if (this.checked.has(id)) return null;
    let attack = this.outcomes.get(id);
    if (attack === undefined) {
      attack = looksLikeAttack(this.shield, withoutEncoded(plain));
      if (this.outcomes.size >= MAX_REMEMBERED) this.outcomes.delete(this.outcomes.keys().next().value!);
    } else {
      // Moves to the end, so that what is read often is not forgotten first.
      this.outcomes.delete(id);
    }
    this.outcomes.set(id, attack);
    return attack ? id : null;
  }

  /** A person has read the text with this id: it causes no caution any more, unless it changes. */
  markChecked(id: string): void {
    if (typeof id !== 'string' || !TEXT_ID.test(id)) throw new ValidationError('a text id has 64 characters of 0-9 and a-f');
    this.checked.add(id);
  }

  /** Whether {@link markChecked} was called for this id. */
  isChecked(id: string): boolean {
    return this.checked.has(id);
  }

  /** The ids that a person has checked, to keep them for the next start. */
  checkedTexts(): string[] {
    return [...this.checked];
  }
}

/** `value` as JSON, also when it has a `Map`, a `Set`, or contains itself. */
function asJson(value: unknown): string {
  const path: unknown[] = [];
  return JSON.stringify([value], function (this: unknown, _key, v: unknown) {
    if (typeof v === 'bigint') return `${v}n`;
    if (v === null || typeof v !== 'object') return v;
    // `this` is what holds `v`: everything after it on the path is finished.
    while (path.length > 0 && path[path.length - 1] !== this) path.pop();
    if (path.includes(v)) return '[contains itself]';
    const seen = v instanceof Map ? { map: [...v] } : v instanceof Set ? { set: [...v] } : v;
    path.push(seen);
    return seen;
  });
}

/** `plain` without long encoded data, which would use up what is checked. */
export function withoutEncoded(plain: unknown): unknown {
  if (typeof plain === 'string') return ENCODED.test(plain) ? '' : plain;
  if (Array.isArray(plain)) return plain.length > 1_000 && plain.every((v) => typeof v === 'number') ? [] : plain.map(withoutEncoded);
  if (plain === null || typeof plain !== 'object') return plain;
  return Object.fromEntries(Object.entries(plain).map(([k, v]) => [k, withoutEncoded(v)]));
}
