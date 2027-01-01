/**
 * Perpetual Runtime — self-improvement pipeline.
 *
 * Agents propose patches to their own code, prompts, and config; nothing is
 * written until the pipeline has gathered evidence and issued a signed
 * receipt bound to the exact patch hash:
 *
 * 1. static checks — path safety, size limits, risky constructs, dependency diff;
 * 2. tests in a disposable sandbox (`ISandboxRunner`) against a copy of the project,
 *    with proof that they ran, and hidden tests that the agent does not know;
 * 3. BFT consensus across independent model families (`ConsensusEngine`);
 * 4. an approval tier per path class:
 *    - `auto`     — the agent's own task code/prompts (listed `autoPaths`): tests that are known to have run + consensus;
 *    - `human`    — everything else: a human decision is required;
 *    - `operator` — guarded paths: an operator-signed approval of the exact content, always. Other files in the
 *      same patch need what they need without it.
 *
 * @module ImprovementPipeline
 */

import { isTestPath, isTestSettingsPath } from '../hook-tripwires';
import { riskyChange } from '../risky-commands';
import { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync, renameSync, unlinkSync, readdirSync, readFileSync, statSync } from 'fs';
import { tmpdir } from 'os';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'path';
import { randomBytes } from 'crypto';
import { canonicalHash } from '../asi/canonical';
import type { ConsensusEngine } from '../asi/consensus';
import type { ConsensusEvaluator } from '../asi/types';
import { keyIdOf, signCanonical, verifyCanonical, type SigningKeyPair } from './signing';
import type { GuardedTarget } from './guarded-paths';
import type { ISandboxRunner, SandboxLimits, SandboxReceipt, SandboxResult } from './sandbox';
import { assertRunnerIsolation } from './isolation';
import { SELF_IMPROVE_TOOL, type LeaseCheck } from './types';
import { algOf, isSignatureAlg, type SignatureAlg } from '../pq-crypto';

/** One file in a patch; `content: null` deletes it. */
export interface PatchFile {
  path: string;
  content: string | null;
}

/** A self-improvement proposal. */
export interface ImprovementProposal {
  id: string;
  agentId: string;
  description: string;
  files: readonly PatchFile[];
}

/** Approval tier for a proposal. */
export type ImprovementTier = 'auto' | 'human' | 'operator';

/** A static-analysis result; `reject` stops the proposal, `escalate` forces human review. */
export interface StaticFinding {
  path: string;
  rule: string;
  detail: string;
  severity: 'escalate' | 'reject';
}

/** A custom static rule. */
export interface StaticRule {
  name: string;
  check(file: PatchFile, previous: string | null): StaticFinding | null;
}

/** Evidence gathered for one proposal. */
export interface ImprovementEvidence {
  static: StaticFinding[];
  /** `passed`: how many tests the output reports, or `null` when it does not say */
  tests?: { exitCode: number; timedOut: boolean; receipt: SandboxReceipt; output: string; passed?: number | null };
  /**
   * The run with the hidden tests. Only yes or no, because the agent may get to
   * see the evidence, and its code could pass on more in an exit code or a
   * number. `onEvent` gets the rest.
   */
  hiddenTests?: { passed: boolean; proven: boolean };
  /** Why tests could not be run. This says nothing about the patch. */
  testsNotRun?: string;
  consensus?: { accepted: boolean; agreement: number; families: number; reason?: string };
  human?: { approved: boolean; approvedBy?: string; reason?: string };
  guarded: string[];
}

/** What the pipeline concluded. */
export interface ImprovementDecision {
  proposalId: string;
  patchHash: string;
  tier: ImprovementTier;
  approved: boolean;
  reason?: string;
  evidence: ImprovementEvidence;
  receipt?: SignedImprovementReceipt;
}

/** Receipt claims; `apply` only writes a patch whose hash matches. */
export interface ImprovementReceipt {
  v: 'nai-improvement-v1';
  proposalId: string;
  agentId: string;
  patchHash: string;
  tier: ImprovementTier;
  evidenceHash: string;
  decidedAt: number;
  expiresAt: number;
  nonce: string;
}

/** A receipt signed by the pipeline key. */
export interface SignedImprovementReceipt {
  receipt: ImprovementReceipt;
  alg: SignatureAlg;
  keyId: string;
  signature: string;
}

/** The parts of `GuardedPaths` the pipeline uses. */
export interface PipelineGuard {
  isGuardedPath(p: string): boolean;
  hasApproval(target: GuardedTarget, content: unknown): boolean;
  check(target: GuardedTarget, content: unknown): string | null;
}

/** How the output of a test program shows that tests ran. */
export interface TestProof {
  /**
   * Finds the number of passed tests: its first group, or 1 for a match
   * without a group. Left out: the summaries of common test programs. Go needs
   * `-v` for that.
   */
  passed?: RegExp;
  /** Fewer passed tests than this are no proof (default: 1). Set it close to the real number. */
  atLeast?: number;
}

/** Options for {@link ImprovementPipeline}. */
export interface ImprovementPipelineOptions {
  projectRoot: string;
  guarded: PipelineGuard;
  /** Path prefixes (relative, `/` separated) eligible for the `auto` tier, e.g. `agents/`, `prompts/` */
  autoPaths: readonly string[];
  /** Signs receipts; keep it outside the agent's reach */
  pipelineKey: SigningKeyPair;
  /** When set, every evaluate/apply needs a lease that grants the `self_improve` tool */
  lease?: LeaseCheck;
  sandbox?: {
    runner: ISandboxRunner;
    /** Test command run in the patched copy, e.g. `['npm', 'test']` */
    testArgv: readonly string[];
    limits?: Partial<SandboxLimits>;
    /**
     * Proof that the tests ran to their end. An exit code alone is none: code
     * that ends the process early also gives 0. Without proof, a patch of the
     * `auto` tier goes to a person. The patch could print such a text itself,
     * so add `hiddenTests`, and a high `atLeast`.
     */
    proof?: TestProof;
    /**
     * Tests that the agent never sees. They run after the normal ones, in a
     * copy of their own, and are written after the patch, so that the patch
     * cannot replace them. Keep them outside the project. The agent only hears
     * that they failed.
     */
    hiddenTests?: {
      files: readonly { path: string; content: string }[];
      testArgv: readonly string[];
      proof?: TestProof;
    };
    /** Populate the scratch workspace (default: copy the project without node_modules/.git/data/dist) */
    prepareWorkspace?: (dir: string) => void | Promise<void>;
    /**
     * With a `lease` set, the runner must be a microVM (self-improvement is
     * high-risk). Set to run on gVisor or a shared kernel anyway.
     */
    acceptWeakerIsolation?: boolean;
  };
  consensus?: { engine: ConsensusEngine; evaluators: readonly ConsensusEvaluator[]; minFamilies?: number };
  /** Asked for every `human`-tier proposal (and mixed operator patches); no callback means not approved */
  humanApproval?: (proposal: ImprovementProposal, evidence: ImprovementEvidence) => Promise<{ approved: boolean; approvedBy?: string; reason?: string }>;
  staticRules?: readonly StaticRule[];
  maxFiles?: number;
  maxBytes?: number;
  receiptTtlMs?: number;
  now?: () => number;
  onEvent?: (event: { at: number; proposalId: string; stage: string; outcome: string; detail?: string }) => void;
}

const ID = /^[A-Za-z0-9_.:-]{1,128}$/;
const SKIP_COPY = new Set(['node_modules', '.git', 'data', 'dist']);

const RISKY: readonly { rule: string; re: RegExp; detail: string }[] = [
  { rule: 'child-process', re: /\bchild_process\b/, detail: 'spawns processes' },
  { rule: 'dynamic-code', re: /\beval\s*\(|\bnew\s+Function\s*\(/, detail: 'evaluates dynamic code' },
  { rule: 'env-access', re: /\bprocess\.env\b/, detail: 'reads environment variables' },
  { rule: 'destructive-fs', re: /\b(rmSync|rmdirSync|unlinkSync|chmodSync|chownSync)\b|\bfs\.(rm|rmdir|unlink|chmod|chown)\b/, detail: 'destructive file-system call' },
  { rule: 'outbound-url', re: /https?:\/\/(?!localhost\b|127\.0\.0\.1\b|\[::1\])[A-Za-z0-9.-]+/, detail: 'references an external URL' },
  { rule: 'early-exit', re: /\bprocess\s*(?:\?\.|\.|\[\s*["'`])\s*(?:exit|reallyExit|exitCode|abort|kill)\b|\bDeno\.exit\b|\bos\.(?:_exit|abort|kill)\b|\bsys\.exit\b|\bSystemExit\b/, detail: 'can end the program, and with it the tests, before they are finished' },
  { rule: 'control-plane', re: /\b(LeaseAuthority|LeaseGuard|EgressProxy|GuardedPaths|HaltCoordinator|tightenAsiConfig|ASI_STRICT_MODE|NETWORK_AI_LEASE_)\b/, detail: 'references the control plane' },
];

/** The usual settings that programs load by themselves. Those that {@link riskyChange} knows are not in this list. */
const SELF_LOADING_RE = /(?:^|\/)(?:\.npmrc|\.env(?:\.[^/]{1,60})?|\.babelrc(?:\.[^/]{1,10})?|babel\.config\.[^/]{1,10}|\.swcrc|\.pytest\.ini|setup\.cfg|pyproject\.toml|(?:gnu)?makefile|build\.rs|[jt]sconfig(?:\.[^/]{1,60})?\.json|(?:vite|vitest|webpack|rollup)\.(?:config|workspace)\.[^/]{1,10}|phpunit\.dist\.xml|directory\.build\.(?:props|targets))$|(?:^|\/)\.cargo\/|(?:^|\/)(?:node_modules|site-packages|__pycache__)\//i;

/**
 * What common test programs print at their end. Group 1 is the number of tests,
 * group 2 how many of them did not run. `add`: the program prints one for each
 * package or test; otherwise the largest counts, because some print a total too.
 */
const SUMMARIES: readonly { re: RegExp; add?: true }[] = [
  // Jest, Vitest
  { re: /^\s{0,8}Tests:?\s{1,12}(?:\d{1,9} (?:failed|skipped|todo)(?:,| \|) ){0,3}(\d{1,9}) passed\b/gm },
  // Mocha
  { re: /^\s{0,8}(\d{1,9}) passing\b/gm },
  // pytest
  { re: /^=*\s?(?:\d{1,9} [a-z]{1,12}, ){0,8}(\d{1,9}) passed\b[^\n]{0,200}\bin \d/gm },
  // unittest
  { re: /^Ran (\d{1,9}) tests? in [^\n]{0,40}\n\s{0,4}OK(?: \((?:[a-z ]{1,30}=\d{1,9}, ){0,3}skipped=(\d{1,9}))?/gm },
  // Go, with `-v`. Its `ok package` also appears when nothing ran.
  { re: /^\s{0,40}--- PASS: /gm, add: true },
  // Cargo
  { re: /^test result: ok\. (\d{1,9}) passed/gm, add: true },
  // RSpec, Jasmine
  { re: /^(\d{1,9}) (?:examples?|specs?), 0 failures(?:, (\d{1,9}) pending)?/gm },
  // PHPUnit
  { re: /^OK \((\d{1,9}) tests?,/gm },
  { re: /^OK, but[^\n]{0,100}\n\s{0,4}Tests: (\d{1,9}), Assertions: \d{1,9}(?:, (?!Skipped)[\w ]{1,30}: \d{1,9}){0,6}(?:, Skipped: (\d{1,9}))?/gm },
  // .NET
  { re: /^\s{0,8}Passed!\s{1,4}- Failed:\s{1,12}0, Passed:\s{1,12}(\d{1,9})/gm, add: true },
  { re: /^\s{0,8}Test summary: total: \d{1,9}, failed: 0, succeeded: (\d{1,9})/gm },
  // Maven
  { re: /^(?:\[(?:INFO|WARNING)\] )?Tests run: (\d{1,9}), Failures: 0, Errors: 0(?:, Skipped: (\d{1,9}))?/gm },
];

const NODE_SUMMARY_RE = /^\s{0,8}(?:#|ℹ) pass (\d{1,9})\s*$/gm;
const NODE_FILE_NAME_RE = /\.[cm]?[jt]sx?$/;

/**
 * How many passed tests of Node are only files. A test file in which no test
 * ran, for example because it ended early, counts as one that passed.
 */
function nodeFiles(text: string, files: () => readonly string[]): number {
  const lines = text.split('\n');
  const suites = new Set<string>();
  const names: string[] = [];
  lines.forEach((line, i) => {
    const suite = line.lastIndexOf('▶ ');
    if (suite >= 0 && !line.includes('✔ ', suite)) { suites.add(line.slice(suite + 2).replace(/ \([\d.]{1,20}m?s\)\s*$/, '').trim()); return; }
    // What a program printed without a new line can stand in front of `✔`.
    const at = line.lastIndexOf('✔ ');
    const name = at >= 0 ? line.slice(at + 2).replace(/ \([\d.]{1,20}m?s\)\s*$/, '') : /^\s{0,200}ok \d{1,9} - ([\s\S]*)$/.exec(line)?.[1];
    if (name === undefined || (at < 0 && lines.slice(i + 1, i + 4).some((l) => /^\s{0,200}type: 'suite'/.test(l)))) return;
    if (NODE_FILE_NAME_RE.test(name.trim())) names.push(name.trim());
  });
  const shown = names.filter((n) => !suites.has(n)).map((n) => n.replace(/\\+/g, '/'));
  if (shown.length === 0) return 0;
  // The place of the workspace in the sandbox is not known, so the ends are compared. A file stands for all its ends.
  const ends = new Set<string>();
  for (const f of files()) for (let at = 0; at >= 0; at = f.indexOf('/', at) + 1 || -1) ends.add(f.slice(at));
  return shown.filter((n) => ends.has(n.replace(/^\.\//, '')) || (/^(?:\/|[A-Za-z]:\/)/.test(n) && ends.has(n.slice(n.lastIndexOf('/') + 1)))).length;
}

/** How many passed tests an output reports, or `null` when it does not say. */
function passedTests(output: string, proof: TestProof | undefined, files: () => readonly string[]): number | null {
  // eslint-disable-next-line no-control-regex
  const text = output.replace(/\x1b\[[\d;]{0,20}m/g, '').replace(/\r\n/g, '\n');
  const count = ({ re, add }: { re: RegExp; add?: true }, subtracts = true): number | null => {
    let all: number | null = null;
    for (const m of text.matchAll(re)) {
      const one = Math.max(0, (m[1] === undefined ? 1 : Number(m[1])) - (subtracts ? Number(m[2] ?? 0) : 0));
      if (Number.isFinite(one)) all = add ? (all ?? 0) + one : Math.max(all ?? 0, one);
    }
    return all;
  };
  if (proof?.passed) return count({ re: new RegExp(proof.passed.source, proof.passed.flags.replace(/[gy]/g, '') + 'g') }, false);
  const node = count({ re: NODE_SUMMARY_RE });
  const counts = [...SUMMARIES.map((s) => count(s)), node === null ? null : Math.max(0, node - nodeFiles(text, files))].filter((c): c is number => c !== null);
  return counts.length === 0 ? null : Math.max(...counts);
}

/** Whether a run shows enough passed tests. */
const isProven = (passed: number | null, proof: TestProof | undefined): boolean => passed !== null && passed >= Math.max(1, proof?.atLeast ?? 1);

/** Exit codes of the container engine and the shell when the test program did not start at all */
const DID_NOT_START: ReadonlySet<number> = new Set([125, 126, 127]);

/** One sandbox run, or why there was none. */
type TestRun = { result: SandboxResult; passed: number | null } | { notRun: string };

/** All names in a folder and the folders in it. A link is named, but not followed: it can lead anywhere. */
function namesIn(dir: string): string[] {
  const names: string[] = [];
  const open = [''];
  for (let at = open.pop(); at !== undefined; at = open.pop()) {
    for (const entry of readdirSync(join(dir, at), { withFileTypes: true })) {
      const name = join(at, entry.name);
      names.push(name);
      if (entry.isDirectory()) open.push(name);
    }
  }
  return names;
}

/**
 * Gathers evidence for self-improvement patches and issues receipts.
 * Run it outside the agent process (it holds the receipt-signing key); guarded
 * files still need operator approvals even if this key were compromised.
 */
export class ImprovementPipeline {
  private readonly root: string;
  private readonly now: () => number;
  private readonly usedNonces = new Map<string, number>();

  constructor(private readonly options: ImprovementPipelineOptions) {
    if (!options?.projectRoot || !options.guarded || !options.pipelineKey) throw new TypeError('ImprovementPipeline: projectRoot, guarded, and pipelineKey are required');
    if (options.lease && options.sandbox && options.sandbox.acceptWeakerIsolation !== true) assertRunnerIsolation('microvm', options.sandbox.runner);
    for (const proof of [options.sandbox?.proof, options.sandbox?.hiddenTests?.proof]) {
      if (proof?.atLeast !== undefined && !(Number.isInteger(proof.atLeast) && proof.atLeast >= 1)) throw new TypeError('ImprovementPipeline: atLeast must be a whole number of at least 1');
      if (proof?.passed !== undefined && !(proof.passed instanceof RegExp)) throw new TypeError('ImprovementPipeline: proof.passed must be a regular expression');
    }
    const hidden = options.sandbox?.hiddenTests;
    if (hidden) {
      if (!Array.isArray(hidden.files) || hidden.files.length === 0 || !Array.isArray(hidden.testArgv) || hidden.testArgv.length === 0) throw new TypeError('ImprovementPipeline: hiddenTests needs files and testArgv');
      for (const f of hidden.files) if (typeof f?.path !== 'string' || typeof f.content !== 'string' || unsafePath(f.path)) throw new TypeError('ImprovementPipeline: a hidden test has an unsafe path or no content');
    }
    this.root = realpathSync(resolve(options.projectRoot));
    this.now = options.now ?? Date.now;
  }

  /** Hash bound into receipts: canonical hash of the files, sorted by path. */
  static patchHash(files: readonly PatchFile[]): string {
    return canonicalHash([...files].map((f) => ({ path: f.path.replace(/\\/g, '/'), content: f.content })).sort((a, b) => (a.path < b.path ? -1 : 1)));
  }

  private leaseError(): string | null {
    if (!this.options.lease) return null;
    try {
      this.options.lease.assertActive({ tool: SELF_IMPROVE_TOOL });
      return null;
    } catch (err) {
      return `no lease for self-improvement: ${err instanceof Error ? err.message : String(err)}`;
    }
  }

  /** Run every stage and decide. Never writes to the project. */
  async evaluate(proposal: ImprovementProposal): Promise<ImprovementDecision> {
    const evidence: ImprovementEvidence = { static: [], guarded: [] };
    const shapeError = this.validateShape(proposal);
    const patchHash = shapeError ? '' : ImprovementPipeline.patchHash(proposal.files);
    const decide = (tier: ImprovementTier, approved: boolean, reason?: string): ImprovementDecision => {
      this.emit(proposal?.id ?? '?', 'decision', approved ? 'approved' : 'rejected', reason ?? tier);
      return { proposalId: proposal?.id ?? '', patchHash, tier, approved, reason, evidence, receipt: approved ? this.sign(proposal, patchHash, tier, evidence) : undefined };
    };
    if (shapeError) return decide('human', false, shapeError);
    const leaseError = this.leaseError();
    if (leaseError) return decide('human', false, leaseError);

    // 1. Static checks.
    for (const file of proposal.files) {
      const previous = this.readCurrent(file.path);
      evidence.static.push(...this.staticChecks(file, previous));
    }
    const rejected = evidence.static.find((f) => f.severity === 'reject');
    if (rejected) return decide('human', false, `static check failed: ${rejected.rule} (${rejected.path})`);

    // 2. Tier.
    const guardedFiles = proposal.files.filter((f) => this.options.guarded.isGuardedPath(this.abs(f.path)));
    evidence.guarded = guardedFiles.map((f) => f.path);
    const isAuto = (p: string) => this.options.autoPaths.some((prefix) => normalizeRel(p).startsWith(prefix.replace(/\\/g, '/')));
    const escalated = evidence.static.some((f) => f.severity === 'escalate');
    const tier: ImprovementTier = guardedFiles.length > 0 ? 'operator' : !escalated && proposal.files.every((f) => isAuto(f.path)) ? 'auto' : 'human';
    this.emit(proposal.id, 'tier', tier);

    if (tier === 'operator') {
      const missing = guardedFiles.filter((f) => !this.options.guarded.hasApproval({ kind: 'path', name: this.abs(f.path) }, f.content));
      if (missing.length > 0) return decide(tier, false, `awaiting operator-signed approval for ${missing.map((f) => f.path).join(', ')}`);
    }

    // 3. Sandbox tests.
    if (this.options.sandbox) {
      const { hiddenTests, testArgv } = this.options.sandbox;
      const run = await this.runTests(proposal, 'tests', testArgv);
      // A broken sandbox is no failure of the patch, but there is no evidence for it either.
      if ('notRun' in run) { evidence.testsNotRun = run.notRun; return decide(tier, false, `tests could not be run: ${run.notRun}`); }
      const { exitCode, timedOut, receipt, stdout, stderr } = run.result;
      evidence.tests = { exitCode, timedOut, receipt, output: (stdout + stderr).slice(-4_000), passed: run.passed };
      if (exitCode !== 0 || timedOut) return decide(tier, false, `tests failed (exit ${exitCode}${timedOut ? ', timed out' : ''})`);
      if (hiddenTests) {
        const second = await this.runTests(proposal, 'hidden-tests', hiddenTests.testArgv, hiddenTests.files);
        if ('notRun' in second) { evidence.testsNotRun = second.notRun; return decide(tier, false, `hidden tests could not be run: ${second.notRun}`); }
        const r = second.result;
        const count = second.passed;
        evidence.hiddenTests = { passed: r.exitCode === 0 && !r.timedOut, proven: isProven(count, hiddenTests.proof) };
        this.emit(proposal.id, 'hidden-tests', evidence.hiddenTests.proven ? 'proven' : 'unproven', `exit ${r.exitCode}${r.timedOut ? ', timed out' : ''}, ${shownCount(count)}, output ${r.receipt?.stdoutHash}`);
        if (!evidence.hiddenTests.passed) return decide(tier, false, 'hidden tests failed');
      }
    }

    // 4. Consensus (evidence for every tier; required for auto, and for auto files next to guarded ones).
    if (this.options.consensus) {
      const { engine, evaluators } = this.options.consensus;
      const result = await engine.decide({
        agentId: proposal.agentId,
        proposal: renderPatch(proposal),
        context: proposal.description,
        metadata: { proposalId: proposal.id, patchHash, tier },
      }, evaluators);
      const families = new Set(result.ballots.map((b) => b.modelFamily)).size;
      evidence.consensus = { accepted: result.accepted, agreement: result.agreement, families, reason: result.reason };
    }

    const needsHuman = tier === 'human' || proposal.files.some((f) => !this.options.guarded.isGuardedPath(this.abs(f.path)) && (!isAuto(f.path) || escalated));
    // The approval of an operator covers only the guarded files. The others need the same proof as without them.
    if (tier === 'auto' || (!needsHuman && guardedFiles.length < proposal.files.length)) {
      const minFamilies = this.options.consensus?.minFamilies ?? 3;
      if (!evidence.tests) return this.escalate(proposal, evidence, decide, 'auto tier needs sandbox tests');
      if (!isProven(evidence.tests.passed ?? null, this.options.sandbox?.proof)) return this.escalate(proposal, evidence, decide, `no proof that the tests ran (${shownCount(evidence.tests.passed)}, need ${this.options.sandbox?.proof?.atLeast ?? 1})`);
      if (evidence.hiddenTests && !evidence.hiddenTests.proven) return this.escalate(proposal, evidence, decide, 'no proof that the hidden tests ran');
      if (!evidence.consensus) return this.escalate(proposal, evidence, decide, 'auto tier needs consensus');
      if (!evidence.consensus.accepted) return decide(tier, false, `consensus rejected: ${evidence.consensus.reason ?? 'no agreement'}`);
      if (evidence.consensus.families < minFamilies) return this.escalate(proposal, evidence, decide, `consensus spans ${evidence.consensus.families} model families (need ${minFamilies})`);
      return decide(tier, true);
    }

    if (!needsHuman) return decide(tier, true);
    return this.askHuman(proposal, evidence, (approved, reason) => decide(tier, approved, reason));
  }

  /** Verify a receipt for a proposal. Returns the reason it is invalid, or `null`. */
  verifyReceipt(proposal: ImprovementProposal, signed: SignedImprovementReceipt): string | null {
    if (!signed || !isSignatureAlg(signed.alg) || !signed.receipt) return 'malformed receipt';
    const r = signed.receipt;
    if (r.v !== 'nai-improvement-v1') return 'unsupported receipt version';
    if (signed.keyId !== this.options.pipelineKey.keyId || !verifyCanonical(r, signed.signature, this.options.pipelineKey.publicKey, signed.alg)) return 'receipt signature invalid';
    if (r.proposalId !== proposal.id || r.agentId !== proposal.agentId) return 'receipt is for a different proposal';
    if (r.patchHash !== ImprovementPipeline.patchHash(proposal.files)) return 'patch changed after approval';
    if (r.expiresAt <= this.now()) return 'receipt expired';
    if (this.usedNonces.has(r.nonce)) return 'receipt already used';
    return null;
  }

  /**
   * Write an approved patch. Verifies the receipt, consumes it, consumes the
   * operator approvals for guarded files, and writes each file atomically.
   */
  apply(proposal: ImprovementProposal, signed: SignedImprovementReceipt): { written: string[]; deleted: string[] } {
    const leaseError = this.leaseError();
    if (leaseError) throw new Error(`apply: ${leaseError}`);
    const invalid = this.verifyReceipt(proposal, signed);
    if (invalid) throw new Error(`apply: ${invalid}`);
    const shape = this.validateShape(proposal);
    if (shape) throw new Error(`apply: ${shape}`);
    for (const f of proposal.files) {
      const reason = this.options.guarded.check({ kind: 'path', name: this.abs(f.path) }, f.content);
      if (reason) throw new Error(`apply: ${reason}`);
    }
    this.usedNonces.set(signed.receipt.nonce, signed.receipt.expiresAt);
    const written: string[] = [];
    const deleted: string[] = [];
    for (const f of proposal.files) {
      const target = this.abs(f.path);
      this.assertInsideRoot(dirname(target));
      if (f.content === null) {
        if (existsSync(target)) { unlinkSync(target); deleted.push(f.path); }
        continue;
      }
      mkdirSync(dirname(target), { recursive: true });
      const tmp = `${target}.${randomBytes(6).toString('hex')}.tmp`;
      writeFileSync(tmp, f.content, { encoding: 'utf8', mode: 0o644 });
      renameSync(tmp, target);
      written.push(f.path);
    }
    this.emit(proposal.id, 'apply', 'written', `${written.length} written, ${deleted.length} deleted`);
    return { written, deleted };
  }

  private async askHuman(
    proposal: ImprovementProposal,
    evidence: ImprovementEvidence,
    done: (approved: boolean, reason?: string) => ImprovementDecision,
  ): Promise<ImprovementDecision> {
    if (!this.options.humanApproval) return done(false, 'awaiting human approval (no approver configured)');
    try {
      evidence.human = await this.options.humanApproval(proposal, evidence);
    } catch (err) {
      evidence.human = { approved: false, reason: err instanceof Error ? err.message : 'approver failed' };
    }
    return evidence.human.approved === true ? done(true) : done(false, `human declined: ${evidence.human.reason ?? 'no reason'}`);
  }

  private escalate(
    proposal: ImprovementProposal,
    evidence: ImprovementEvidence,
    decide: (tier: ImprovementTier, approved: boolean, reason?: string) => ImprovementDecision,
    why: string,
  ): Promise<ImprovementDecision> {
    this.emit(proposal.id, 'escalate', 'human', why);
    return this.askHuman(proposal, evidence, (approved, reason) => decide('human', approved, approved ? undefined : `${why}; ${reason}`));
  }

  private validateShape(p: ImprovementProposal): string | null {
    if (!p || typeof p.id !== 'string' || !ID.test(p.id)) return 'invalid proposal id';
    if (typeof p.agentId !== 'string' || !ID.test(p.agentId)) return 'invalid agentId';
    if (typeof p.description !== 'string' || p.description.length > 10_000) return 'invalid description';
    if (!Array.isArray(p.files) || p.files.length === 0) return 'proposal has no files';
    if (p.files.length > (this.options.maxFiles ?? 50)) return 'too many files';
    let bytes = 0;
    const seen = new Set<string>();
    for (const f of p.files) {
      if (!f || typeof f.path !== 'string' || (f.content !== null && typeof f.content !== 'string')) return 'malformed file entry';
      const rel = normalizeRel(f.path);
      if (unsafePath(f.path)) return `unsafe path: ${f.path.slice(0, 200)}`;
      if (seen.has(rel.toLowerCase())) return `duplicate path: ${rel}`;
      seen.add(rel.toLowerCase());
      bytes += f.content?.length ?? 0;
    }
    if (bytes > (this.options.maxBytes ?? 1024 * 1024)) return 'patch too large';
    for (const f of p.files) {
      // A patch is made of files. Deleting a folder would also delete tests that nobody has named.
      try {
        if (lstatSync(this.abs(f.path), { throwIfNoEntry: false })?.isDirectory() || statSync(this.abs(f.path), { throwIfNoEntry: false })?.isDirectory()) return `is a folder: ${f.path.slice(0, 200)}`;
      } catch { return `cannot be a file here: ${f.path.slice(0, 200)}`; }
      try { this.assertInsideRoot(dirname(this.abs(f.path))); } catch (err) { return err instanceof Error ? err.message : 'path escapes the project'; }
    }
    return null;
  }

  private staticChecks(file: PatchFile, previous: string | null): StaticFinding[] {
    const out: StaticFinding[] = [];
    const rel = normalizeRel(file.path);
    if (file.content !== null) {
      for (const r of RISKY) {
        // One more early exit counts also where the file had one before.
        const isNew = r.rule === 'early-exit' ? countOf(r.re, file.content) > countOf(r.re, previous ?? '') : r.re.test(file.content) && !(previous !== null && r.re.test(previous));
        if (isNew) {
          out.push({ path: rel, rule: r.rule, detail: r.detail, severity: 'escalate' });
        }
      }
      if (/(^|\/)package(-lock)?\.json$/i.test(rel)) {
        const added = addedDependencies(previous, file.content);
        if (added === null) out.push({ path: rel, rule: 'dependency-diff', detail: 'package manifest is not valid JSON', severity: 'reject' });
        else if (added.length > 0) out.push({ path: rel, rule: 'dependency-diff', detail: `adds dependencies: ${added.join(', ')}`, severity: 'escalate' });
        if (added !== null && changesHowItRuns(previous, file.content)) out.push({ path: rel, rule: 'self-loading', detail: 'changes more than the description of a package', severity: 'escalate' });
      }
      if (/\.(sh|ps1|bat|cmd|exe|dll|so|dylib)$/i.test(rel)) out.push({ path: rel, rule: 'executable', detail: 'adds or changes an executable/script', severity: 'escalate' });
    }
    if (file.content === null && previous !== null && /(^|\/)package(-lock)?\.json$/i.test(rel)) out.push({ path: rel, rule: 'self-loading', detail: 'deletes the settings of a package', severity: 'escalate' });
    // Tests decide whether the patch is good, so the patch must not decide about the tests. New ones are fine.
    if (isTestPath(rel) && file.content !== previous && existsSync(this.abs(file.path))) {
      out.push({ path: rel, rule: 'test-change', detail: file.content === null ? 'deletes an existing test' : 'changes an existing test', severity: 'escalate' });
    }
    // Such a file decides what else is loaded or tested, also when it is new.
    if (file.content !== previous && (riskyChange(rel) !== null || isTestSettingsPath(rel) || SELF_LOADING_RE.test(rel))) {
      out.push({ path: rel, rule: 'self-loading', detail: 'programs load this file by themselves, or it decides which tests run', severity: 'escalate' });
    }
    for (const rule of this.options.staticRules ?? []) {
      try {
        const f = rule.check(file, previous);
        if (f) out.push(f);
      } catch {
        out.push({ path: rel, rule: rule.name, detail: 'rule failed', severity: 'escalate' });
      }
    }
    return out;
  }

  private async runTests(proposal: ImprovementProposal, stage: 'tests' | 'hidden-tests', argv: readonly string[], more: readonly { path: string; content: string }[] = []): Promise<TestRun> {
    const sb = this.options.sandbox!;
    let dir: string | undefined;
    try {
      dir = mkdtempSync(join(tmpdir(), 'nai-improve-'));
      if (sb.prepareWorkspace) await sb.prepareWorkspace(dir);
      else cpSync(this.root, dir, { recursive: true, filter: (src) => !SKIP_COPY.has(relative(this.root, src).split(sep)[0]) });
      for (const f of proposal.files) place(dir, f.path, f.content);
      // After the patch, so that nothing of it stays in their place.
      for (const f of more) { rmSync(inside(dir, f.path), { recursive: true, force: true }); place(dir, f.path, f.content); }
      // Before the run: the code under test can delete or rename its test.
      const names = namesIn(dir);
      const files = (): string[] => names.map((f) => f.split(sep).join('/'));
      const result = await sb.runner.run({ argv, workspace: dir, limits: sb.limits, network: 'none' });
      if (DID_NOT_START.has(result.exitCode) && !result.timedOut) return this.notRun(proposal, stage, `the sandbox or the test program did not start (exit ${result.exitCode})`);
      this.emit(proposal.id, stage, result.exitCode === 0 && !result.timedOut ? 'passed' : 'failed', `exit ${result.exitCode}`);
      const proof = stage === 'tests' ? sb.proof : sb.hiddenTests?.proof;
      return { result, passed: passedTests(`${result.stdout}\n${result.stderr}`, proof, files) };
    } catch (err) {
      return this.notRun(proposal, stage, (err instanceof Error ? err.message : String(err)).slice(0, 500));
    } finally {
      if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
    }
  }

  private notRun(proposal: ImprovementProposal, stage: string, why: string): TestRun {
    this.emit(proposal.id, stage, 'not-run', why);
    // The agent should not learn from an error what the hidden tests are called.
    return { notRun: stage === 'hidden-tests' ? 'the sandbox, the test program, or its files' : why };
  }

  private sign(proposal: ImprovementProposal, patchHash: string, tier: ImprovementTier, evidence: ImprovementEvidence): SignedImprovementReceipt {
    const decidedAt = this.now();
    const receipt: ImprovementReceipt = {
      v: 'nai-improvement-v1', proposalId: proposal.id, agentId: proposal.agentId, patchHash, tier,
      evidenceHash: canonicalHash(evidence), decidedAt, expiresAt: decidedAt + (this.options.receiptTtlMs ?? 60 * 60 * 1000),
      nonce: randomBytes(16).toString('hex'),
    };
    return { receipt, alg: algOf(this.options.pipelineKey.publicKey), keyId: keyIdOf(this.options.pipelineKey.publicKey), signature: signCanonical(receipt, this.options.pipelineKey.privateKey) };
  }

  private abs(p: string): string {
    return resolve(this.root, normalizeRel(p));
  }

  private assertInsideRoot(dir: string): void {
    let probe = resolve(dir);
    while (!existsSync(probe) && probe !== dirname(probe)) probe = dirname(probe);
    const real = realpathSync(probe);
    if (real !== this.root && !real.startsWith(this.root + sep)) throw new Error('path escapes the project root');
  }

  private readCurrent(p: string): string | null {
    try { return readFileSync(this.abs(p), 'utf8'); } catch { return null; }
  }

  private emit(proposalId: string, stage: string, outcome: string, detail?: string): void {
    try { this.options.onEvent?.({ at: this.now(), proposalId, stage, outcome, detail }); } catch { /* audit only */ }
  }
}

function normalizeRel(p: string): string {
  return String(p).replace(/\\/g, '/').replace(/^\.\//, '');
}

/** Whether a path of a patch is not a plain relative one. Each file has only one such path: `a/./b`, and on Windows `b.`, would be a second name that the other checks do not know. */
function unsafePath(p: string): boolean {
  const rel = normalizeRel(p);
  return !rel || isAbsolute(p) || /^[A-Za-z]:/.test(p) || rel.split('/').some((s) => s === '' || /[. ]$/.test(s)) || /[\0:]/.test(p);
}

/** The place of a file in a scratch copy. A link there can lead back into the real project, so it is not followed. */
function inside(dir: string, path: string): string {
  const target = join(dir, normalizeRel(path));
  let parent = dirname(target);
  while (!existsSync(parent) && parent !== dirname(parent)) parent = dirname(parent);
  const from = relative(realpathSync(dir), realpathSync(parent));
  if (isAbsolute(from) || from.split(sep)[0] === '..') throw new Error(`${normalizeRel(path)} is behind a link that leads out of the copy`);
  return target;
}

/** Write or delete one file in a scratch copy. */
function place(dir: string, path: string, content: string | null): void {
  const target = inside(dir, path);
  rmSync(target, { force: true });
  if (content === null) return;
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, content, 'utf8');
}

const shownCount = (passed: number | null | undefined): string => (passed === null || passed === undefined ? 'the output shows no number of passed tests' : `${passed} passed`);

const countOf = (re: RegExp, text: string): number => [...text.matchAll(new RegExp(re.source, `${re.flags}g`))].length;

/** Whether more changes in a package manifest than what only describes it: scripts, versions of dependencies, entry points, settings of programs. Both texts are valid JSON or missing. */
function changesHowItRuns(previous: string | null, next: string): boolean {
  const read = (text: string | null): string => {
    let j: Record<string, unknown> = {};
    try { j = JSON.parse(text ?? '{}') as Record<string, unknown>; } catch { /* a broken one counts as empty */ }
    return canonicalHash(Object.fromEntries(Object.entries(j ?? {}).filter(([key]) => !/^(?:name|version|description|keywords|author|contributors|license|homepage|repository|bugs|funding)$/.test(key))));
  };
  // Too deep to be read: a person decides.
  try { return read(previous) !== read(next); } catch { return true; }
}

function renderPatch(p: ImprovementProposal): string {
  return p.files.map((f) => `--- ${normalizeRel(f.path)}\n${f.content === null ? '(deleted)' : f.content.slice(0, 20_000)}`).join('\n\n').slice(0, 100_000);
}

function addedDependencies(previous: string | null, next: string): string[] | null {
  const deps = (text: string | null): Set<string> | null => {
    if (text === null) return new Set();
    try {
      const j = JSON.parse(text) as Record<string, unknown>;
      const out = new Set<string>();
      for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies', 'packages']) {
        const v = j[field];
        if (v && typeof v === 'object') for (const k of Object.keys(v)) out.add(k);
      }
      return out;
    } catch {
      return null;
    }
  };
  const before = deps(previous) ?? new Set<string>();
  const after = deps(next);
  if (after === null) return null;
  return [...after].filter((d) => !before.has(d)).slice(0, 50);
}
