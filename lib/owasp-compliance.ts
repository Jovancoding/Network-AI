/**
 * OWASP Agentic AI Top 10 (2026) — coverage matrix and verifier.
 *
 * Maps each OWASP Agentic risk category to the deterministic Network-AI control
 * that addresses it, and provides an `agt verify`-style coverage report. Unlike
 * the Python-skill MAESTRO/ASI table in `SKILL.md` (which scopes the bundled
 * scripts), this matrix covers the **TypeScript orchestration engine**.
 *
 * The controls referenced here are existing engine features — not aspirational
 * roadmap items. This module is a single source of truth for the README/SKILL
 * compliance section and for programmatic verification in CI.
 *
 * @module OwaspCompliance
 * @version 1.0.0
 * @license MIT
 */

/** Coverage state for a single risk. */
export type CoverageStatus = 'covered' | 'partial' | 'not-applicable';

/**
 * A reproducible piece of evidence: one named test, in one suite, that
 * exercises the control against the risk. `test` is the exact name the suite
 * prints as `[PASS] <test>`, so evidence can be re-run and checked mechanically.
 */
export interface OwaspEvidence {
  /** Test suite file at the repository root, e.g. `test-defence.ts`. */
  suite: string;
  /** Exact test name. */
  test: string;
}

/** One OWASP Agentic risk and the controls that address it. */
export interface OwaspControl {
  /** Risk identifier, e.g. `ASI-01`. */
  id: string;
  /** Risk name. */
  risk: string;
  /** Coverage state. */
  status: CoverageStatus;
  /** Deterministic controls (with the modules that implement them). */
  controls: string[];
  /** Tests that demonstrate the controls hold (see `docs/owasp-evidence.md`). */
  evidence?: OwaspEvidence[];
}

/** Aggregate coverage report from {@link verifyOwaspCoverage}. */
export interface OwaspCoverageReport {
  total: number;
  covered: number;
  partial: number;
  notApplicable: number;
  controls: OwaspControl[];
  /** `true` when every applicable risk is at least `partial` (no gaps). */
  allAddressed: boolean;
}

/**
 * The OWASP Agentic AI Top 10 (2026) mapped to Network-AI engine controls.
 */
export const OWASP_AGENTIC_TOP10_2026: readonly OwaspControl[] = Object.freeze([
  {
    id: 'ASI-01',
    risk: 'Agent Goal Hijack',
    status: 'covered',
    controls: [
      'AuthGuardian weighted permission gating before sensitive resource access (index.ts)',
      'JourneyFSM behavioral control plane with ToolAuthorizationMatrix (lib/fsm-journey.ts)',
      'Scope guard responds directly for simple requests instead of decomposing',
      'DetectionEngine message-injection rule filters inter-agent messages; MCPToolConsumer result scanning withholds injected tool output (lib/defence/detection.ts, lib/mcp-tool-consumer.ts)',
    ],
    evidence: [
      { suite: 'test-adversarial.ts', test: 'prompt injection sent to another agent is filtered' },
      { suite: 'test-defence.ts', test: 'an injected tool result is withheld (block mode)' },
      { suite: 'test-assurance.ts', test: 'prompt injection planted in shared state is vetoed' },
    ],
  },
  {
    id: 'ASI-02',
    risk: 'Tool Misuse & Exploitation',
    status: 'covered',
    controls: [
      'AgentRuntime SandboxPolicy: command allow-list, shell:false argv execution (lib/agent-runtime.ts)',
      'ApprovalGate for approval-required operations',
      'AdapterHookManager beforeExecute matcher-based gating (lib/adapter-hooks.ts)',
      'ToolPinStore refuses unapproved, changed, or poisoned MCP tools; CapabilityStore binds handles to holder, tool, and resource (lib/defence/tool-supply-chain.ts, lib/defence/capabilities.ts)',
      'ClaudeHookBridge denies launching coding agents with their permission system disabled (lib/claude-hooks.ts)',
    ],
    evidence: [
      { suite: 'test-defence.ts', test: 'consumer never calls an unapproved tool' },
      { suite: 'test-defence.ts', test: 'a tool changed after approval is refused on the next refresh' },
      { suite: 'test-defence.ts', test: 'a stolen handle is useless to another agent' },
      { suite: 'test-adversarial.ts', test: 'spawning an unrestricted coding agent through a wrapper is denied' },
    ],
  },
  {
    id: 'ASI-03',
    risk: 'Identity & Privilege Abuse',
    status: 'covered',
    controls: [
      'SecureTokenManager HMAC-SHA256 / hybrid Ed25519 + ML-DSA-65 signed tokens with TTL (security.ts, lib/pq-crypto.ts)',
      'AuthGuardian trust scoring (trust 30%) keyed to data/trust_levels.json',
      'Grant tokens are advisory-only; platform auth required for destructive actions',
      'IdentityHygiene reports dormant, over-granted, long-lived, and out-of-grant identities and can refuse unregistered ones (lib/defence/identity-hygiene.ts)',
      'Operator-signed leases gate every egress request; self-signed or edited leases are refused (lib/perpetual/egress-proxy.ts)',
    ],
    evidence: [
      { suite: 'test-adversarial.ts', test: 'mallory cannot impersonate alice' },
      { suite: 'test-adversarial.ts', test: 'a self-signed (extended) lease is refused' },
      { suite: 'test-adversarial.ts', test: 'a stolen capability handle is useless to mallory' },
      { suite: 'test-defence.ts', test: 'enforcing governor refuses unregistered identities' },
    ],
  },
  {
    id: 'ASI-04',
    risk: 'Supply Chain Risks',
    status: 'covered',
    controls: [
      'Two pinned runtime dependencies (commander, @noble/post-quantum); BYOC adapters add none',
      'socket.json capability declarations + scripts/socket-check.js pre-publish gate',
      'scripts/clawhub-check.js bundle hygiene + scripts/codeql-check.js alert gate',
      'MCP tool manifest pinning (rug-pull detection) and McpServerAllowList: exact-version stdio servers only (lib/defence/tool-supply-chain.ts)',
      'Action-sink inventory test: any new network or process sink fails CI until reviewed (test-defence.ts)',
    ],
    evidence: [
      { suite: 'test-defence.ts', test: 'a changed manifest (rug pull) is refused' },
      { suite: 'test-defence.ts', test: 'a poisoned tool description is refused' },
      { suite: 'test-defence.ts', test: 'an unpinned package is refused' },
      { suite: 'test-adversarial.ts', test: 'an allowed package cannot be used to launch another executable' },
      { suite: 'test-defence.ts', test: 'no unreviewed network or process sinks' },
    ],
  },
  {
    id: 'ASI-05',
    risk: 'Unsafe Code Execution',
    status: 'covered',
    controls: [
      'AgentRuntime ShellExecutor: tokenized argv, shell-metacharacter rejection, no /bin/sh -c (lib/agent-runtime.ts)',
      'Programs given by name are looked up only through absolute PATH entries (lib/program-path.ts)',
      'SourceProtectionError + FileAccessor path-traversal protection',
      'Per-adapter CircuitBreaker bounds blast radius (lib/circuit-breaker.ts)',
      'GuardedPaths: writes to governance files need an operator-signed approval for the exact content (lib/perpetual/guarded-paths.ts)',
      'Shared-kernel sandboxes pin a checked seccomp profile refusing io_uring, bpf, socketcall, and reuseport BPF attach (CVE-2026-52910) on the low 32 bits of each argument (lib/perpetual/seccomp.ts)',
    ],
    evidence: [
      { suite: 'test-phase9.ts', test: 'Command chaining with ; blocked' },
      { suite: 'test-defence.ts', test: 'runtime: shell exec refused for a halted agent' },
      { suite: 'test-adversarial.ts', test: 'path tricks do not bypass guarded paths' },
      { suite: 'test-adversarial.ts', test: 'mallory cannot attach a classic BPF program to a reuseport group' },
      { suite: 'test-adversarial.ts', test: 'a sandbox profile that leaves reuseport BPF open is refused' },
      { suite: 'test-adversarial.ts', test: 'mallory cannot replace an allowed program with one from her workspace' },
    ],
  },
  {
    id: 'ASI-06',
    risk: 'Memory & Context Poisoning',
    status: 'covered',
    controls: [
      'LockedBlackboard atomic propose → validate → commit with file-system mutex (lib/locked-blackboard.ts)',
      'Blackboard validator injection-pattern detection on untrusted content',
      'ComplianceMonitor real-time behavior surveillance (lib/compliance-monitor.ts)',
      'Hash-chained append-only stores with signed off-host replication and restore drills (lib/defence/recovery.ts)',
    ],
    evidence: [
      { suite: 'test-assurance.ts', test: 'prompt injection planted in shared state is vetoed' },
      { suite: 'test-defence.ts', test: 'a tampered local store refuses appends' },
      { suite: 'test-defence.ts', test: 'a tampered replica segment is detected' },
    ],
  },
  {
    id: 'ASI-07',
    risk: 'Insecure Inter-Agent Communication',
    status: 'covered',
    controls: [
      'AgentChannel: every message signed by the sending agent\'s own hybrid post-quantum key, addressed to one recipient, time-limited, and accepted once (lib/agent-channel.ts)',
      'AgentDirectory accepts agent keys only on cards signed by an operator/orchestrator key, with revocation',
      'Optional or mandatory end-to-end encryption to the recipient (X25519 + ML-KEM-768, AES-256-GCM) and a content filter on every opened message',
      'SwarmTransport channel mode: per-agent signed requests and signed responses across hosts; the allowlist checks the authenticated sender (lib/swarm-transport.ts)',
      'Shared blackboard: proposers authenticated by credential (proposeAs) under assurance; LockedBlackboard file-system mutex locally',
    ],
    evidence: [
      { suite: 'test-adversarial.ts', test: 'mallory cannot impersonate alice' },
      { suite: 'test-adversarial.ts', test: 'mallory cannot replay a captured message' },
      { suite: 'test-adversarial.ts', test: 'mallory cannot open a message addressed to bob' },
      { suite: 'test-adversarial.ts', test: 'a revoked agent can no longer reach other agents' },
    ],
  },
  {
    id: 'ASI-08',
    risk: 'Cascading Failures',
    status: 'covered',
    controls: [
      'CircuitBreaker CLOSED/OPEN/HALF_OPEN per adapter with fallbackChain (lib/circuit-breaker.ts)',
      'FederatedBudget + ModelBudget ceilings bound runaway spend (lib/federated-budget.ts, lib/model-budget.ts)',
      'GovernedModelGateway + RetryBudget contain refusal-driven retry storms (lib/model-gateway.ts, lib/retry-budget.ts)',
      'BlastRadiusGovernor caps velocity, volume, and distinct secrets per agent at every choke point (lib/defence/blast-radius.ts)',
    ],
    evidence: [
      { suite: 'test-phase11.ts', test: 'Circuit trips to OPEN after threshold failures' },
      { suite: 'test-adversarial.ts', test: 'a flooding agent is halted' },
      { suite: 'test-adversarial.ts', test: 'switching to another choke point does not escape the halt' },
      { suite: 'test-adversarial.ts', test: 'other agents keep working' },
    ],
  },
  {
    id: 'ASI-09',
    risk: 'Human-Agent Trust Exploitation',
    status: 'covered',
    controls: [
      'ApprovalGate requires human acknowledgment for high-risk actions (lib/agent-runtime.ts)',
      'AuthGuardian justification scoring (justification 40%) on every grant',
      'SecureAuditLogger tamper-evident trail of grants and state transitions (security.ts)',
      'Quarantine release and guarded writes need operator signatures an agent cannot produce (lib/defence/quarantine.ts)',
    ],
    evidence: [
      { suite: 'test-phase18.ts', test: 'accept+approve:false denies' },
      { suite: 'test-adversarial.ts', test: 'mallory cannot release herself from quarantine' },
      { suite: 'test-adversarial.ts', test: 'an operator approval does not cover different content' },
    ],
  },
  {
    id: 'ASI-10',
    risk: 'Rogue Agents',
    status: 'covered',
    controls: [
      'ComplianceMonitor surveillance flags out-of-policy behavior (lib/compliance-monitor.ts)',
      'CircuitBreaker isolation + budget ceilings act as a kill switch',
      'Every write and state transition logged to data/audit_log.jsonl (security.ts)',
      'DetectionEngine + QuarantineManager: one call halts the agent, blocks its egress, revokes its lease, directory entry, and credentials (lib/defence/detection.ts, lib/defence/quarantine.ts)',
      'Operator-signed leases and dead-man switch stop a run without the agent\'s cooperation (lib/perpetual/lease-guard.ts)',
    ],
    evidence: [
      { suite: 'test-defence.ts', test: 'exfiltration volume over the window refuses and quarantines' },
      { suite: 'test-defence.ts', test: 'a blocked run is cut off at once' },
      { suite: 'test-perpetual.ts', test: 'operator revoke halts the run on the next poll, without agent cooperation' },
      { suite: 'test-adversarial.ts', test: 'mallory cannot approve her own governance change' },
      { suite: 'test-adversarial.ts', test: 'the runner cannot change its own policy' },
    ],
  },
]);

/**
 * Build a coverage report from a control matrix.
 *
 * @param controls  The matrix to verify (defaults to {@link OWASP_AGENTIC_TOP10_2026}).
 * @returns         Counts plus `allAddressed` (no `not-applicable`-excluded gaps).
 */
export function verifyOwaspCoverage(
  controls: readonly OwaspControl[] = OWASP_AGENTIC_TOP10_2026,
): OwaspCoverageReport {
  let covered = 0;
  let partial = 0;
  let notApplicable = 0;
  for (const c of controls) {
    if (c.status === 'covered') covered++;
    else if (c.status === 'partial') partial++;
    else notApplicable++;
  }
  const applicable = controls.filter((c) => c.status !== 'not-applicable');
  const allAddressed = applicable.every((c) => c.status === 'covered' || c.status === 'partial');
  return { total: controls.length, covered, partial, notApplicable, controls: [...controls], allAddressed };
}

/**
 * Render a coverage report as an `agt verify`-style text block.
 *
 * @param report  A report from {@link verifyOwaspCoverage}.
 */
export function formatOwaspReport(report: OwaspCoverageReport): string {
  const lines: string[] = [];
  lines.push('Network-AI — OWASP Agentic AI Top 10 (2026) Coverage');
  lines.push('─'.repeat(56));
  for (const c of report.controls) {
    const mark = c.status === 'covered' ? '✅' : c.status === 'partial' ? '🟡' : '⚪';
    lines.push(`  ${c.id}  ${mark} ${c.risk}`);
  }
  lines.push('─'.repeat(56));
  lines.push(`  ${report.covered}/${report.total} covered, ${report.partial} partial`);
  lines.push(`  ${report.allAddressed ? 'PASS — all risks addressed' : 'FAIL — gaps present'}`);
  return lines.join('\n');
}
