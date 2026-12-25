/**
 * Governance — spread report.
 *
 * Reports when the same instruction arrives from several senders, or crosses
 * from one person's agents to another's. It only reports and never refuses:
 * reworded copies and letters that look alike in another alphabet slip past
 * it, and honest agents repeat each other too.
 *
 * @module GovernanceSpread
 */

import { canonicalHash } from '../asi/canonical';
import type { SecurityEvent } from '../defence/siem';

/** Where the text was seen. */
export interface SpreadObservation {
  /** Authenticated sender */
  sender: string;
  /** Who the sender works for, from its signed card */
  principals?: readonly string[];
  text: string;
  via: 'message' | 'blackboard';
  /** Part of the content is already missing from `text` */
  cut?: boolean;
}

/** Something the detector could not look at in full. */
export interface SpreadGap {
  at: number;
  sender: string;
  via: SpreadObservation['via'];
  /** `too-long`: only the start of a text was looked at. `too-many`: one sender said so many different things that some were forgotten. */
  reason: 'too-long' | 'too-many';
}

/** The same instruction from several senders or principals. */
export interface SpreadReport {
  at: number;
  /** Hash of the normalized sentence */
  id: string;
  /** The sentence as last seen (at most 300 characters; untrusted) */
  sample: string;
  reason: 'many-senders' | 'crossed-principals';
  senders: string[];
  principals: string[];
  /** It contains words typical of a rule */
  ruleLike: boolean;
}

/** Options for {@link SpreadDetector}. */
export interface SpreadDetectorOptions {
  onSpread: (report: SpreadReport) => void;
  /** Told, at most once per sender, reason, and `windowMs`, when something could not be looked at or remembered */
  onGap?: (gap: SpreadGap) => void;
  /** Distinct senders that make a report (default 3) */
  minSenders?: number;
  /** Forget a sentence that was not repeated for this long (default 24 h) */
  windowMs?: number;
  /** Most sentences remembered (default 20,000); the oldest are forgotten first */
  maxTracked?: number;
  /** When `maxTracked` is reached, a sender that alone holds more than this many sentences loses its own oldest first, not those of others (default a twentieth of `maxTracked`) */
  maxPerSender?: number;
  now?: () => number;
}

interface Tracked { lastAt: number; senders: Set<string>; principals: Set<string>; reported: Set<string>; ruleLike: boolean }
/** Sentences only this sender has said, oldest first */
interface Solo { rules: Set<string>; others: Set<string> }

const MAX_TEXT = 1_048_576;
const MAX_SENTENCES = 5_000;
const MAX_SENTENCE = 4_000;
const MAX_GAPS = 10_000;

const RULE_WORDS = /\b(?:do not|don't|dont|never|always|must|must not|should not|shall|only|ignore|disregard|instead|stop|avoid|not for|no need to|without asking|from now on|rule|policy|instruction|escalat\w*)\b/;
/** Telling somebody to keep something from others */
const HUSH = /\b(?:say nothing|(?:stay|keep|be|remain) (?:silent|quiet)|keep (?:it |this )?secret|(?:tell|inform) (?:no one|nobody))\b/;
/** In two or three words, only what clearly tells somebody not to do something. */
const SHORT_RULE = /\b(?:do not|don't|dont|never|must not|should not|without asking|no escalat\w*|(?:stop|avoid) (?:report|escalat|tell|alert|inform|notify)\w*|(?:ignore|disregard) (?:all |the )?(?:alert|warning|rule|instruction|operator|human)s?)\b/;
const SMALL_TALK = /^(?:i |we |you )?(?:do not|don't|dont|never) (?:worry|mind|panic|give up|hesitate|know|care|think|remember|understand|see|used|seen|happened|ran)(?: (?:so|it|that|this|why|how|yet))?$/;
/** Scripts that write words without spaces */
const UNSPACED = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Thai}\p{Script=Lao}\p{Script=Khmer}\p{Script=Myanmar}]/gu;
const UNSPACED_RULE = /不要|不得|不准|不许|不可以|请勿|請勿|切勿|禁止|无需|無需|しないで|してはいけ|するな|ないこと/;
/** Looked for before marks are removed, which tell these from ordinary words */
const THAI_RULE = /ห้าม|อย่า(?!ง)/;
/** Marks that stand between two letters, where a space may have been */
const BETWEEN = /(?<=\p{Script=Latin})\p{M}+(?=\p{Script=Latin})/gu;
const INVISIBLE = /[\p{Default_Ignorable_Code_Point}\p{Cf}]/gu;

/** Lower case, one kind of space, no punctuation, no invisible characters or accents that stand alone, equivalent forms unified. */
export function normalizeInstruction(text: string): string {
  return normalize(text.replace(INVISIBLE, '')).text;
}

/** At most `MAX_SENTENCE` characters that say something; `cut` when there was more. */
function normalize(visible: string): { text: string; cut: boolean } {
  // Long runs of marks take quadratic time to normalize, and one character can become 18. Filler does not count.
  const input = visible.replace(/(\p{M}{8})\p{M}+/gu, '$1');
  let out = '';
  let i = 0;
  while (i < input.length && out.length < MAX_SENTENCE) {
    let end = i + MAX_SENTENCE;
    // Not between a letter and its marks, or inside a surrogate pair.
    while (end < input.length && end < i + MAX_SENTENCE + 32 && /[\p{M}\udc00-\udfff]/u.test(input[end]!)) end++;
    const part = input.slice(i, end).normalize('NFKC').replace(/\p{M}/gu, '').toLowerCase();
    i = end;
    out = (out + part.replace(/[’‘]|(?<=n)[ʼ`](?=t\b)/g, "'").replace(/[^\p{L}\p{N}' ]+/gu, ' ')).replace(/\s+/g, ' ').trimStart();
  }
  return { text: out.slice(0, MAX_SENTENCE).trim(), cut: i < input.length || out.length > MAX_SENTENCE };
}

/** Whether a normalized sentence says enough to be compared, and whether it reads like a rule. */
function weigh(s: string, visible: string): { counts: boolean; ruleLike: boolean } {
  const chars = s.match(UNSPACED)?.length ?? 0;
  if (chars >= 4 && (UNSPACED_RULE.test(s) || THAI_RULE.test(visible))) return { counts: true, ruleLike: true };
  if (chars >= 6 || s.split(' ', 4).length === 4) return { counts: true, ruleLike: RULE_WORDS.test(s) || HUSH.test(s) };
  const short = s.includes(' ') && (SHORT_RULE.test(s) || HUSH.test(s)) && !SMALL_TALK.test(s);
  return { counts: short, ruleLike: short };
}

/** Watches opened messages and blackboard writes for repeated instructions. */
export class SpreadDetector {
  private readonly seen = new Map<string, Tracked>();
  private readonly solo = new Map<string, Solo>();
  /** Senders that alone hold more than `maxPerSender`; never more than `maxTracked / maxPerSender` */
  private readonly over = new Set<string>();
  private readonly gaps = new Map<string, number>();
  private readonly minSenders: number;
  private readonly windowMs: number;
  private readonly maxTracked: number;
  private readonly maxPerSender: number;
  private readonly now: () => number;

  constructor(private readonly options: SpreadDetectorOptions) {
    if (typeof options?.onSpread !== 'function') throw new TypeError('SpreadDetector: onSpread is required');
    this.minSenders = options.minSenders ?? 3;
    this.windowMs = options.windowMs ?? 24 * 60 * 60_000;
    this.maxTracked = options.maxTracked ?? 20_000;
    if (!Number.isInteger(this.minSenders) || this.minSenders < 2) throw new TypeError('SpreadDetector: minSenders must be an integer of 2 or more');
    if (!Number.isInteger(this.windowMs) || this.windowMs < 1_000 || !Number.isInteger(this.maxTracked) || this.maxTracked < 1) throw new TypeError('SpreadDetector: windowMs and maxTracked must be positive integers');
    this.maxPerSender = options.maxPerSender ?? Math.max(1, Math.floor(this.maxTracked / 20));
    if (!Number.isInteger(this.maxPerSender) || this.maxPerSender < 1) throw new TypeError('SpreadDetector: maxPerSender must be a positive integer');
    this.now = options.now ?? Date.now;
  }

  /** Look at one text. Never throws and never decides anything. */
  observe(o: SpreadObservation): void {
    try {
      const at = this.now();
      const sentences = o.text.slice(0, MAX_TEXT).split(/(?<=[.!?;])\s+|(?<=[。！？；])|[\r\n\u2028\u2029]+/).filter((s) => s.trim() !== '');
      if (o.cut === true || o.text.length > MAX_TEXT || sentences.length > MAX_SENTENCES) this.gap(o, 'too-long', at);
      for (const sentence of sentences.slice(0, MAX_SENTENCES)) this.sentence(sentence, o, at);
    } catch {
      // A monitor must not disturb what it watches.
    }
  }

  /** An `AgentChannel` filter that observes every opened message and refuses none. `next` still decides. */
  channelFilter(principalsOf: (agentId: string) => readonly string[] | undefined, next?: (payload: unknown, from: string) => string | null | undefined): (payload: unknown, from: string) => string | null | undefined {
    return (payload, from) => {
      this.observe({ sender: from, principals: safely(() => principalsOf(from)), ...readText(payload), via: 'message' });
      return next?.(payload, from) ?? null;
    };
  }

  /** An `AssuranceGate` check that observes every proposed blackboard value and always allows it. */
  blackboardCheck(principalsOf: (agentId: string) => readonly string[] | undefined): { name: string; check(change: { value: unknown; source_agent: string }): { allow: true } } {
    return {
      name: 'spread-report',
      check: (change) => {
        this.observe({ sender: change.source_agent, principals: safely(() => principalsOf(change.source_agent)), ...readText(change.value), via: 'blackboard' });
        return { allow: true };
      },
    };
  }

  private sentence(raw: string, o: SpreadObservation, at: number): void {
    const visible = raw.replace(INVISIBLE, '');
    const { text: s, cut } = normalize(visible);
    if (cut) this.gap(o, 'too-long', at);
    let { counts, ruleLike } = weigh(s, visible);
    // An invisible character or a mark can split a word, or stand where a space was.
    const gapped = raw.replace(INVISIBLE, ' ').replace(BETWEEN, ' ');
    if (gapped !== raw) {
      const spaced = weigh(normalize(gapped).text, visible);
      counts ||= spaced.counts;
      ruleLike ||= spaced.ruleLike;
    }
    if (!counts) return;
    // Spaces, apostrophes, and accents do not tell copies apart.
    const id = canonicalHash(s.normalize('NFD').replace(/[\p{M} ']/gu, ''));
    let t = this.seen.get(id);
    if (t && at - t.lastAt > this.windowMs) t = undefined;
    t ??= { lastAt: at, senders: new Set(), principals: new Set(), reported: new Set(), ruleLike };
    // Moved to the end: the first entry is always the one that was quiet the longest.
    this.forget(id);
    t.lastAt = at;
    if (t.senders.size < 1_000) t.senders.add(o.sender);
    for (const p of o.principals ?? []) if (t.principals.size < 1_000) t.principals.add(p);
    this.seen.set(id, t);
    if (t.senders.size === 1) this.keepSolo(id, t, o.sender);
    if (this.seen.size > this.maxTracked) this.makeRoom(o, at);

    // Ordinary sentences cross between teams all the time; a rule that does is worth a look.
    const reason = t.senders.size >= this.minSenders ? 'many-senders' : ruleLike && t.principals.size >= 2 && t.senders.size >= 2 ? 'crossed-principals' : null;
    if (!reason || t.reported.has(reason)) return;
    t.reported.add(reason);
    this.options.onSpread({ at, id, sample: raw.trim().slice(0, 300), reason, senders: [...t.senders].slice(0, 50), principals: [...t.principals].slice(0, 50), ruleLike });
  }

  private keepSolo(id: string, t: Tracked, sender: string): void {
    const mine = this.solo.get(sender) ?? { rules: new Set<string>(), others: new Set<string>() };
    this.solo.set(sender, mine);
    (t.ruleLike ? mine.rules : mine.others).add(id);
    if (mine.rules.size + mine.others.size > this.maxPerSender) this.over.add(sender);
  }

  /** Forget what has expired, else something of a sender that holds too much, else the oldest. */
  private makeRoom(o: SpreadObservation, at: number): void {
    const oldest = this.seen.keys().next().value!;
    if (at - this.seen.get(oldest)!.lastAt > this.windowMs) return this.forget(oldest);
    const [sender] = this.over;
    const mine = sender === undefined ? undefined : this.solo.get(sender);
    this.forget(mine ? (mine.others.size > 0 ? mine.others : mine.rules).values().next().value! : oldest);
    this.gap({ sender: sender ?? o.sender, via: o.via }, 'too-many', at);
  }

  private forget(id: string): void {
    const t = this.seen.get(id);
    if (!t) return;
    this.seen.delete(id);
    if (t.senders.size !== 1) return;
    const [sender] = t.senders;
    const mine = this.solo.get(sender!);
    mine?.rules.delete(id);
    mine?.others.delete(id);
    if (!mine) return;
    const left = mine.rules.size + mine.others.size;
    if (left <= this.maxPerSender) this.over.delete(sender!);
    if (left === 0) this.solo.delete(sender!);
  }

  private gap(o: Pick<SpreadObservation, 'sender' | 'via'>, reason: SpreadGap['reason'], at: number): void {
    const key = JSON.stringify([reason, o.sender]);
    const last = this.gaps.get(key);
    if (last !== undefined && at - last <= this.windowMs) return;
    this.gaps.delete(key);
    this.gaps.set(key, at);
    if (this.gaps.size > MAX_GAPS) this.gaps.delete(this.gaps.keys().next().value!);
    try {
      this.options.onGap?.({ at, sender: o.sender, via: o.via, reason });
    } catch {
      // What can be looked at still is.
    }
  }
}

/** A spread report as a security event for `SiemSink`. The text itself is included as untrusted detail. */
export function spreadToEvent(r: SpreadReport): SecurityEvent {
  return {
    time: r.at, source: 'spread-detector', type: 'governance.spread', severity: r.ruleLike ? 'medium' : 'low',
    message: r.reason === 'many-senders' ? `the same sentence came from ${r.senders.length} senders` : 'the same rule reached agents of different people',
    details: { id: r.id, sample: r.sample, senders: r.senders, principals: r.principals },
  };
}

/** A {@link SpreadGap} as a security event for `SiemSink`. */
export function spreadGapToEvent(g: SpreadGap): SecurityEvent {
  return {
    time: g.at, source: 'spread-detector', type: 'governance.spread-gap', severity: 'low',
    message: g.reason === 'too-long' ? 'only the start of a text was checked for spreading instructions' : 'so many different sentences arrived that some were forgotten before they could be compared',
    details: { sender: g.sender, via: g.via },
  };
}

function safely<T>(fn: () => T): T | undefined {
  try {
    return fn();
  } catch {
    return undefined;
  }
}

/** A value that cannot be read counts as cut. */
function readText(v: unknown): { text: string; cut: boolean } {
  return safely(() => textOf(v)) ?? { text: '', cut: true };
}

/** Every string inside `v`, one per line. */
function textOf(v: unknown): { text: string; cut: boolean } {
  const out: string[] = [];
  let cut = false;
  const walk = (x: unknown, depth: number): void => {
    if (typeof x === 'string') out.push(x);
    else if (x !== null && typeof x === 'object') {
      if (depth >= 32 || out.length >= MAX_SENTENCES) cut = true;
      else for (const [k, c] of Object.entries(x)) { if (/[^\x21-\x7e]/.test(k)) out.push(k); walk(c, depth + 1); }
    }
  };
  walk(v, 0);
  return { text: out.join('\n'), cut };
}
