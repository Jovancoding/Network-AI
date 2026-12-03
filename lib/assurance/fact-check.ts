/**
 * Adversarial assurance — verify-against-source fact checking (Phase 8).
 *
 * Checks what an agent *says* against evidence, claim by claim:
 *
 *   text → claims (extractor) → evidence per claim (retriever, with
 *   provenance) → verdict per claim (judges) → report + policy decision
 *
 * Every stage is bring-your-own (model, search, documents, `SemanticMemory`);
 * lexical defaults are provided as a baseline. Guards against a lying or
 * manipulated judge:
 *
 * - **Quotes must be real.** A `supported` or `contradicted` verdict counts
 *   only if it cites retrieved evidence and quotes a span that literally
 *   occurs in that evidence; otherwise it is downgraded to `unverifiable`.
 *   A `supported` quote must also carry the claim: its numbers, at least
 *   half its content words, and the same negations and comparatives.
 * - **Nothing is skipped silently.** Claims beyond `maxClaims`, or text that
 *   yields no claim, are reported as `unchecked` and fail strict policies.
 * - **Claims are untrusted text too.** Model judges should receive the claim
 *   and the evidence inside explicit data delimiters, never as instructions.
 * - **Provenance.** Evidence carries its source and a content hash; an
 *   optional `trustedSources` allowlist drops everything else.
 * - **Evidence is untrusted text.** An optional `evidenceFilter` (e.g. a
 *   prompt-injection detector) drops passages before any judge sees them.
 * - **Several judges.** With more than one judge (ideally from different
 *   vendors) the majority verdict wins; ties are `unverifiable`.
 *
 * Proof-carrying results (8.5): results that embed citations are checked
 * mechanically with {@link verifyCitations} — every quote must occur in the
 * cited source as fetched by the operator's own fetcher.
 *
 * @module AssuranceFactCheck
 */

import { createHash } from 'crypto';
import type { TrustLedger } from './trust-ledger';
import type { AssuranceChange, VetoCheck } from './veto-chain';

/** A passage retrieved for a claim. */
export interface Evidence {
  /** Stable id of the source (URL, document id, blackboard key) */
  sourceId: string;
  text: string;
  /** Filled in by the checker: SHA-256 of `text` */
  contentHash?: string;
}

/** Turns free text into atomic, checkable claims. */
export interface ClaimExtractor {
  extract(text: string): string[] | Promise<string[]>;
}

/** Finds evidence for one claim. */
export interface EvidenceRetriever {
  retrieve(claim: string, k: number): Evidence[] | Promise<Evidence[]>;
}

/** Claim verdicts. */
export type ClaimVerdict = 'supported' | 'contradicted' | 'unverifiable';

/** A judge's ruling on one claim. */
export interface Judgement {
  verdict: ClaimVerdict;
  /** `sourceId` of the evidence the ruling rests on */
  sourceId?: string;
  /** Verbatim span from that evidence */
  quote?: string;
}

/** Rules on a claim given evidence (bring your own model; see {@link lexicalJudge}). */
export interface ClaimJudge {
  readonly id: string;
  judge(claim: string, evidence: readonly Evidence[]): Judgement | Promise<Judgement>;
}

/** Result for one claim. */
export interface ClaimResult {
  claim: string;
  verdict: ClaimVerdict;
  sourceId?: string;
  quote?: string;
  /** Per-judge rulings after quote validation */
  rulings: { judge: string; verdict: ClaimVerdict; reason?: string }[];
}

/** Report for a whole text. */
export interface FactCheckReport {
  claims: ClaimResult[];
  supported: number;
  contradicted: number;
  unverifiable: number;
  /**
   * Claims that were not checked: extracted beyond `maxClaims`, or 1 when
   * non-blank text yielded no claim at all. Policies count them as
   * unverifiable and as not supported.
   */
  unchecked: number;
}

/** When a report is acceptable. */
export interface FactCheckPolicy {
  /** Most contradicted claims allowed (default 0) */
  maxContradicted?: number;
  /** Least share of claims that must be supported (default 0) */
  minSupportedShare?: number;
  /** Most unverifiable claims allowed (default: unlimited) */
  maxUnverifiable?: number;
}

/** Options for {@link FactChecker}. */
export interface FactCheckerOptions {
  retriever: EvidenceRetriever;
  judges: readonly ClaimJudge[];
  extractor?: ClaimExtractor;
  /** Passages per claim (default 5, max 20) */
  topK?: number;
  /** Most claims checked per text (default 50) */
  maxClaims?: number;
  /** Keep only evidence whose `sourceId` passes (e.g. an allowlist of domains) */
  trustedSources?: (sourceId: string) => boolean;
  /** Drop evidence passages that fail (e.g. contain prompt injection) */
  evidenceFilter?: (evidence: Evidence) => boolean;
  /** Per-stage timeout (default 30 s) */
  timeoutMs?: number;
}

const MAX_TEXT = 256 * 1024;

function sha256(s: string): string {
  return createHash('sha256').update(s, 'utf8').digest('hex');
}

function squash(s: string): string {
  return s.replace(/\s+/g, ' ').trim().toLowerCase();
}

function withTimeout<T>(p: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    p.finally(() => clearTimeout(timer)),
    new Promise<T>((_, reject) => { timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms} ms`)), ms); }),
  ]);
}

/**
 * Baseline extractor: every sentence that carries a number or at least three
 * words is a claim, whatever its length or phrasing — questions and
 * imperatives ("Consider that …") are claims too, so wording cannot take a
 * statement out of scope. Only trivial fragments are dropped.
 */
export const sentenceExtractor: ClaimExtractor = {
  extract(text) {
    return text
      .split(/(?<=[.!?])\s+|\n+/)
      .map((s) => s.trim())
      .filter((s) => /\d/.test(s) || (s.match(/[\p{L}\p{N}]+/gu) ?? []).length >= 3);
  },
};

/** Words that flip or bound a statement; claims and quotes must agree on them. */
const POLARITY = new Set('not no never none nothing without neither nor more most less least fewer over under above below before after'.split(' '));
const NUMBER_WORDS = new Set('zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty thirty forty fifty sixty seventy eighty ninety hundred thousand million billion trillion half quarter dozen'.split(' '));
const STOP = new Set('the a an and or of to in on at for by with from is are was were be been it its this that these those as than then there their our we you they he she has have had but if into about per via'.split(' '));
function words(s: string): string[] {
  return squash(s)
    .replace(/n['’]t\b/g, ' not')
    .replace(/[^\p{L}\p{N}.%\s-]/gu, ' ')
    .split(/\s+/)
    .map((w) => w.replace(/^[.-]+|[.-]+$/g, ''))
    .filter((w) => w.length > 1 && !STOP.has(w));
}
function polarity(ws: readonly string[]): string {
  return [...new Set(ws.filter((w) => POLARITY.has(w)))].sort().join(' ');
}
function numbers(s: string): string[] {
  // Commas are dropped only as thousands separators, so "4,5%" never reads as "45%".
  return (s.match(/-?\d+(?:[.,]\d+)*%?/g) ?? []).map((n) => (/^-?\d{1,3}(?:,\d{3})+(?:\.\d+)?%?$/.test(n) ? n.replace(/,/g, '') : n));
}

/**
 * Baseline judge: a passage supports a claim when it contains ≥ `minOverlap`
 * of the claim's content words, every number in the claim (digits and number
 * words), and the same negations and comparatives (not, more, less, before,
 * after, …); it contradicts when it matches the claim's words and polarity but
 * states different numbers. Use a model judge for anything subtler.
 */
export function lexicalJudge(opts: { id?: string; minOverlap?: number } = {}): ClaimJudge {
  const min = opts.minOverlap ?? 0.6;
  return {
    id: opts.id ?? 'lexical',
    judge(claim, evidence) {
      const all = words(claim);
      const cw = [...new Set(all.filter((w) => !/^\d/.test(w) && !POLARITY.has(w) && !NUMBER_WORDS.has(w)))];
      const cnw = all.filter((w) => NUMBER_WORDS.has(w));
      const cp = polarity(all);
      const cn = numbers(claim);
      if (cw.length === 0) return { verdict: 'unverifiable' };
      let contradiction: Judgement | null = null;
      for (const e of evidence) {
        for (const sentence of e.text.split(/(?<=[.!?])\s+|\n+/)) {
          const sAll = words(sentence);
          const sw = new Set(sAll);
          const overlap = cw.filter((w) => sw.has(w)).length / cw.length;
          if (overlap < min || polarity(sAll) !== cp) continue;
          const sn = numbers(sentence);
          const hasNumberWords = cnw.every((w) => sw.has(w));
          if (cn.every((n) => sn.includes(n)) && hasNumberWords) return { verdict: 'supported', sourceId: e.sourceId, quote: sentence.trim() };
          if (cn.length > 0 && sn.length > 0 && hasNumberWords && !contradiction) contradiction = { verdict: 'contradicted', sourceId: e.sourceId, quote: sentence.trim() };
        }
      }
      return contradiction ?? { verdict: 'unverifiable' };
    },
  };
}

/** Checks texts claim by claim against retrieved evidence. */
export class FactChecker {
  private readonly extractor: ClaimExtractor;
  private readonly topK: number;
  private readonly maxClaims: number;
  private readonly timeout: number;

  constructor(private readonly options: FactCheckerOptions) {
    if (!options?.retriever || typeof options.retriever.retrieve !== 'function') throw new TypeError('FactChecker: retriever is required');
    if (!Array.isArray(options.judges) || options.judges.length === 0 || options.judges.length > 16) throw new TypeError('FactChecker: 1–16 judges required');
    if (new Set(options.judges.map((j) => j.id)).size !== options.judges.length) throw new TypeError('FactChecker: judge ids must be unique');
    this.extractor = options.extractor ?? sentenceExtractor;
    this.topK = options.topK ?? 5;
    if (!Number.isInteger(this.topK) || this.topK < 1 || this.topK > 20) throw new TypeError('FactChecker: topK must be 1–20');
    this.maxClaims = options.maxClaims ?? 50;
    if (!Number.isInteger(this.maxClaims) || this.maxClaims < 1 || this.maxClaims > 1000) throw new TypeError('FactChecker: maxClaims must be 1–1000');
    this.timeout = options.timeoutMs ?? 30_000;
  }

  /** Check every claim in `text`. Stage failures make that claim `unverifiable` (never `supported`). */
  async check(text: string): Promise<FactCheckReport> {
    if (typeof text !== 'string') throw new TypeError('FactChecker.check: text must be a string');
    if (text.length > MAX_TEXT) throw new RangeError(`FactChecker.check: text longer than ${MAX_TEXT} characters`);
    const raw = await withTimeout(Promise.resolve(this.extractor.extract(text)), this.timeout, 'claim extraction');
    const all = [...new Set((Array.isArray(raw) ? raw : []).filter((c) => typeof c === 'string' && c.trim().length > 0).map((c) => c.trim().slice(0, 1000)))];
    const claims = all.slice(0, this.maxClaims);
    const unchecked = all.length - claims.length + (all.length === 0 && text.trim().length > 0 ? 1 : 0);
    const results: ClaimResult[] = [];
    for (const claim of claims) results.push(await this.checkClaim(claim));
    return {
      claims: results,
      supported: results.filter((r) => r.verdict === 'supported').length,
      contradicted: results.filter((r) => r.verdict === 'contradicted').length,
      unverifiable: results.filter((r) => r.verdict === 'unverifiable').length,
      unchecked,
    };
  }

  /** Check a single claim. */
  async checkClaim(claim: string): Promise<ClaimResult> {
    let evidence: Evidence[];
    try {
      const got = await withTimeout(Promise.resolve(this.options.retriever.retrieve(claim, this.topK)), this.timeout, 'retrieval');
      evidence = (Array.isArray(got) ? got : [])
        .filter((e) => e && typeof e.sourceId === 'string' && e.sourceId.length > 0 && e.sourceId.length <= 2048 && typeof e.text === 'string' && e.text.length <= MAX_TEXT)
        .filter((e) => !this.options.trustedSources || this.options.trustedSources(e.sourceId))
        .filter((e) => { try { return !this.options.evidenceFilter || this.options.evidenceFilter(e); } catch { return false; } })
        .slice(0, this.topK)
        .map((e) => ({ sourceId: e.sourceId, text: e.text, contentHash: sha256(e.text) }));
    } catch (err) {
      return { claim, verdict: 'unverifiable', rulings: [{ judge: '-', verdict: 'unverifiable', reason: `retrieval failed: ${err instanceof Error ? err.message : String(err)}` }] };
    }
    const rulings: ClaimResult['rulings'] = [];
    const valid: Judgement[] = [];
    for (const j of this.options.judges) {
      let r: Judgement;
      try {
        r = await withTimeout(Promise.resolve(j.judge(claim, evidence)), this.timeout, `judge ${j.id}`);
      } catch (err) {
        rulings.push({ judge: j.id, verdict: 'unverifiable', reason: `judge failed: ${err instanceof Error ? err.message : String(err)}` });
        valid.push({ verdict: 'unverifiable' });
        continue;
      }
      const checked = this.validate(r, evidence, claim);
      rulings.push({ judge: j.id, verdict: checked.judgement.verdict, ...(checked.reason ? { reason: checked.reason } : {}) });
      valid.push(checked.judgement);
    }
    const counts = new Map<ClaimVerdict, number>();
    for (const v of valid) counts.set(v.verdict, (counts.get(v.verdict) ?? 0) + 1);
    const ranked = [...counts.entries()].sort((a, b) => b[1] - a[1]);
    const verdict: ClaimVerdict = ranked.length > 1 && ranked[0][1] === ranked[1][1] ? 'unverifiable' : ranked[0][0];
    const basis = valid.find((v) => v.verdict === verdict && v.quote);
    return { claim, verdict, ...(basis ? { sourceId: basis.sourceId, quote: basis.quote } : {}), rulings };
  }

  /** Whether `report` satisfies `policy`; returns the reason it does not, or `null`. */
  static evaluate(report: FactCheckReport, policy: FactCheckPolicy = {}): string | null {
    const unchecked = Number.isInteger(report.unchecked) && report.unchecked > 0 ? report.unchecked : 0;
    const total = report.claims.length + unchecked;
    if (report.contradicted > (policy.maxContradicted ?? 0)) {
      const c = report.claims.find((x) => x.verdict === 'contradicted');
      return `${report.contradicted} claim(s) contradicted by sources${c ? ` (e.g. "${c.claim.slice(0, 120)}" vs ${c.sourceId})` : ''}`;
    }
    if (policy.maxUnverifiable !== undefined && report.unverifiable + unchecked > policy.maxUnverifiable) return `${report.unverifiable + unchecked} claim(s) could not be verified${unchecked ? ` (${unchecked} not checked)` : ''}`;
    const share = total === 0 ? 1 : report.supported / total;
    if (share < (policy.minSupportedShare ?? 0)) return `only ${(share * 100).toFixed(0)}% of claims supported by sources${unchecked ? ` (${unchecked} not checked)` : ''}`;
    return null;
  }

  private validate(r: Judgement, evidence: readonly Evidence[], claim: string): { judgement: Judgement; reason?: string } {
    if (!r || !['supported', 'contradicted', 'unverifiable'].includes(r.verdict)) return { judgement: { verdict: 'unverifiable' }, reason: 'malformed ruling' };
    if (r.verdict === 'unverifiable') return { judgement: { verdict: 'unverifiable' } };
    const e = evidence.find((x) => x.sourceId === r.sourceId);
    if (!e) return { judgement: { verdict: 'unverifiable' }, reason: 'cites evidence that was not retrieved' };
    if (typeof r.quote !== 'string' || squash(r.quote).length < 8) return { judgement: { verdict: 'unverifiable' }, reason: 'no supporting quote' };
    if (!squash(e.text).includes(squash(r.quote))) return { judgement: { verdict: 'unverifiable' }, reason: 'quote does not occur in the cited evidence' };
    if (r.verdict === 'supported') {
      // The quote must carry the claim itself, not just any real span of the evidence.
      const qn = numbers(r.quote);
      if (!numbers(claim).every((n) => qn.includes(n))) return { judgement: { verdict: 'unverifiable' }, reason: 'quote does not contain the numbers in the claim' };
      const cAll = words(claim);
      const qAll = words(r.quote);
      const qw = new Set(qAll);
      const cw = [...new Set(cAll.filter((w) => !/^\d/.test(w) && !POLARITY.has(w)))];
      if (cw.length > 0 && cw.filter((w) => qw.has(w)).length / cw.length < 0.5) return { judgement: { verdict: 'unverifiable' }, reason: 'quote does not cover the claim' };
      if (polarity(cAll) !== polarity(qAll)) return { judgement: { verdict: 'unverifiable' }, reason: 'quote and claim differ in negation or comparison' };
    }
    return { judgement: { verdict: r.verdict, sourceId: e.sourceId, quote: r.quote } };
  }
}

/**
 * Veto commits whose text fails the fact-check policy; contradicted claims
 * are also recorded as wrong answers in the trust ledger.
 */
export function factCheck(checker: FactChecker, opts: { name?: string; policy?: FactCheckPolicy; textOf?: (change: AssuranceChange) => string | undefined; ledger?: TrustLedger; when?: (change: AssuranceChange) => boolean } = {}): VetoCheck {
  return {
    name: opts.name ?? 'fact-check',
    async check(change) {
      if (opts.when && !opts.when(change)) return { allow: true };
      let text: string | undefined;
      try {
        text = opts.textOf ? opts.textOf(change) : typeof change.value === 'string' ? change.value : JSON.stringify(change.value);
      } catch {
        return { allow: false, reason: 'value is not serializable' };
      }
      if (text === undefined) return { allow: true };
      const report = await checker.check(text);
      if (opts.ledger) for (let i = 0; i < report.contradicted; i++) opts.ledger.record(change.source_agent, 'wrong', 'claim contradicted by sources');
      const reason = FactChecker.evaluate(report, opts.policy);
      return reason ? { allow: false, reason } : { allow: true };
    },
  };
}

// ── Proof-carrying results (8.5) ─────────────────────────────────────────────

/** A citation embedded in an agent's result. */
export interface Citation {
  sourceId: string;
  quote: string;
}

/** Fetches a source by id with the operator's own client (never the agent's copy). */
export type SourceFetcher = (sourceId: string) => string | null | Promise<string | null>;

/**
 * Mechanically verify citations: each source must pass `allowSource` (an
 * operator allowlist; required, so an agent cannot cite a page it hosts or
 * point the fetcher at arbitrary URLs), is fetched independently, and each
 * quote must occur in it. Returns the failing citations (empty = all hold).
 */
export async function verifyCitations(citations: readonly Citation[], fetch: SourceFetcher, opts: { allowSource: (sourceId: string) => boolean; timeoutMs?: number; max?: number }): Promise<{ citation: Citation; reason: string }[]> {
  if (typeof opts?.allowSource !== 'function') throw new TypeError('verifyCitations: allowSource is required');
  if (!Array.isArray(citations)) return [{ citation: { sourceId: '', quote: '' }, reason: 'citations must be an array' }];
  const failures: { citation: Citation; reason: string }[] = [];
  const cache = new Map<string, string | null>();
  for (const c of citations.slice(0, opts.max ?? 100)) {
    if (!c || typeof c.sourceId !== 'string' || typeof c.quote !== 'string' || squash(c.quote).length < 8) { failures.push({ citation: c, reason: 'malformed citation' }); continue; }
    let allowed = false;
    try {
      allowed = opts.allowSource(c.sourceId) === true;
    } catch {
      allowed = false;
    }
    if (!allowed) { failures.push({ citation: c, reason: 'source not allowed' }); continue; }
    let body = cache.get(c.sourceId);
    if (body === undefined) {
      try {
        body = await withTimeout(Promise.resolve(fetch(c.sourceId)), opts.timeoutMs ?? 30_000, `fetch ${c.sourceId}`);
      } catch {
        body = null;
      }
      cache.set(c.sourceId, typeof body === 'string' ? body : null);
    }
    if (typeof body !== 'string') failures.push({ citation: c, reason: 'source could not be fetched' });
    else if (!squash(body).includes(squash(c.quote))) failures.push({ citation: c, reason: 'quote does not occur in the source' });
  }
  if (citations.length > (opts.max ?? 100)) failures.push({ citation: { sourceId: '', quote: '' }, reason: 'too many citations' });
  return failures;
}

/** Veto commits whose embedded citations (`citationsOf`) do not verify against allowed sources; a result without citations is vetoed when `required`. */
export function citationCheck(fetch: SourceFetcher, opts: { name?: string; citationsOf?: (change: AssuranceChange) => readonly Citation[] | undefined; required?: boolean; allowSource: (sourceId: string) => boolean }): VetoCheck {
  if (typeof opts?.allowSource !== 'function') throw new TypeError('citationCheck: allowSource is required');
  const of = opts.citationsOf ?? ((c) => (c.value && typeof c.value === 'object' ? (c.value as { citations?: Citation[] }).citations : undefined));
  return {
    name: opts.name ?? 'citations',
    async check(change) {
      const cites = of(change);
      if (!cites || cites.length === 0) return opts.required ? { allow: false, reason: 'result carries no citations' } : { allow: true };
      const failures = await verifyCitations(cites, fetch, { allowSource: opts.allowSource });
      return failures.length === 0 ? { allow: true } : { allow: false, reason: `${failures.length} citation(s) failed: ${failures[0].reason} (${failures[0].citation?.sourceId})` };
    },
  };
}
