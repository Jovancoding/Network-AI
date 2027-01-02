# GitHub Copilot Instructions for Network-AI

## Project Overview

Network-AI is a TypeScript/Node.js multi-agent orchestrator — shared state, guardrails, budgets, and cross-framework coordination (v13.0.0). 10,045 tests across 74 suites.

## Architecture

- **Blackboard pattern**: All coordination via `LockedBlackboard` — `propose()` → `validate()` → `commit()` with filesystem mutex. Never write to shared state directly.
- **Permission gating**: `AuthGuardian` uses weighted scoring (justification 40%, trust 30%, risk 30%). Require permission before sensitive resource access.
- **Adapter system**: All 33 adapters extend `BaseAdapter`. Each is dependency-free (BYOC — bring your own client). No cross-adapter imports.
- **Audit trail**: Every write, permission grant, and state transition is logged to `data/audit_log.jsonl` via `SecureAuditLogger`.

## Code Conventions

- TypeScript strict mode, target ES2022
- No `any` types — use proper generics or `unknown`
- JSDoc on all exported functions and classes
- No new runtime dependencies without explicit approval
- Input validation required on all public API entry points
- Keep adapter files self-contained — no cross-adapter imports

## Key Files

- `index.ts` — Core engine: SwarmOrchestrator, AuthGuardian, FederatedBudget, QualityGateAgent
- `security.ts` — SecureTokenManager, InputSanitizer, RateLimiter, DataEncryptor, SecureAuditLogger
- `lib/locked-blackboard.ts` — LockedBlackboard with atomic propose → validate → commit
- `lib/fsm-journey.ts` — JourneyFSM behavioral control plane
- `lib/compliance-monitor.ts` — Real-time agent behavior surveillance
- `lib/adapter-hooks.ts` — AdapterHookManager lifecycle hooks + matcher-based filtering
- `lib/skill-composer.ts` — SkillComposer meta-operations (chain/batch/loop/verify)
- `lib/semantic-search.ts` — SemanticMemory BYOE vector store
- `lib/phase-pipeline.ts` — PhasePipeline multi-phase workflows with approval gates
- `lib/confidence-filter.ts` — ConfidenceFilter multi-agent result scoring and filtering
- `lib/fan-out.ts` — FanOutFanIn parallel agent spawning with pluggable aggregation
- `lib/mcp-transport-http.ts` — McpStreamableServer MCP 2025-03-26 Streamable HTTP + resources/prompts
- `lib/agent-runtime.ts` — AgentRuntime sandboxed execution with SandboxPolicy, ShellExecutor, FileAccessor, ApprovalGate, SourceProtectionError
- `lib/env-manager.ts` — EnvironmentManager: promotion chain dev→st→sit→qa→preprod→prod, backup/restore, env diff, NETWORK_AI_ENV routing
- `lib/console-ui.ts` — ConsoleUI interactive terminal dashboard
- `lib/strategy-agent.ts` — StrategyAgent meta-orchestrator with AgentPool, WorkloadPartitioner, adaptive scaling
- `lib/goal-decomposer.ts` — GoalDecomposer, TeamRunner, runTeam: LLM-powered goal → task DAG → parallel execution
- `lib/circuit-breaker.ts` — CircuitBreaker CLOSED/OPEN/HALF_OPEN state machine; CircuitOpenError; wired into AdapterRegistry per-adapter with fallbackChain
- `lib/telemetry-provider.ts` — ITelemetryProvider BYOT interface; NullTelemetryProvider, CapturingTelemetryProvider; createOtelHooks() factory for AdapterHookManager
- `lib/claude-hooks.ts` — ClaudeHookBridge: AuthGuardian-gated coding-agent tool calls (Claude Code PreToolUse/PostToolUse), observe/enforce modes, `network-ai hook` CLI
- `lib/mcp-elicitation.ts` — StdioElicitationChannel + createElicitationApprovalCallback: native in-client approval prompts over MCP elicitation (fail closed)
- `lib/a2a-server.ts` — A2AServer: expose the orchestrator as a Google A2A agent (agent card + tasks/send, Bearer-gated)
- `lib/agent-channel.ts` — AgentChannel/AgentDirectory: inter-agent messages signed by each agent's own post-quantum key, replay-protected, encrypted by default (X25519 + ML-KEM-768) with forward-secret prekeys; SwarmTransport channel mode (OWASP ASI-07)
- `lib/context-composer.ts` — ContextComposer: token-budgeted, relevance-ranked context assembly; estimateTokens()
- `lib/mcp-tools-context.ts` — ContextMcpTools: `context_pack` + `blackboard_search` MCP tools
- `lib/asi/` — ASI Strict Mode (opt-in `ASI_STRICT_MODE=audit|enforce`): ProofGate, ConsensusEngine, auditor receipts, HaltCoordinator kill switch, trust-tiered context, cognitive caps, canaries
- `lib/pq-crypto.ts` — post-quantum signatures: hybrid Ed25519 + ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) keys, sign/verify (both halves must verify), strict PEM, split HSM signing, key rotation, PQ TLS check; legacy Ed25519 refused unless `NETWORK_AI_PQ_LEGACY=allow` (warned once, audited, never under `ASI_STRICT_MODE=enforce`)
- `lib/assurance/` — Adversarial assurance (opt-in): AssuranceGate veto chain at blackboard commit (sentry, quality validator, consensus, random reviewer), signed post-quantum receipts, separation of duties; `LockedBlackboard({ assurance })` refuses commits without a receipt and direct writes
- `lib/perpetual/` — Perpetual Runtime (opt-in): LeaseAuthority + LeaseGuard (operator-signed leases, dead-man switch), EgressProxy, GuardedPaths, ContainerSandboxRunner, Sentry swarm (quorum), ImprovementPipeline, StateSnapshotter/SelfHealer, BudgetBalancer; CLI `network-ai perpetual`. Invariants: external stop works without agent cooperation; agents never modify their limits; spend stays inside signed ceilings
- `lib/defence/` — Active defence (opt-in): BlastRadiusGovernor at every choke point, CapabilityStore, QuarantineManager, ToolPinStore + McpServerAllowList, DetectionEngine, SiemSink, incident evidence, OffHostReplicator; attack suite `test-adversarial.ts`
- `lib/governance/` — Governance for large groups (opt-in): EscalationLedger + EscalationServer/EscalationClient (append-only reports, signed mutes), signDirective/DirectiveVerifier, SpreadDetector, GroupGovernor, SponsorGovernor, PopulationGuard; CLI `network-ai escalations`; docs/governance.md
- `lib/ai-detector/` — AI detector, level 1 (read-only, on request): collectSnapshot (Windows PowerShell or /proc), analyzeSnapshot, detectAi, formatDetectorReport; CLI `network-ai detect`; never reports command lines, always states what it cannot see; docs/ai-detector.md
- `lib/host-guard/` — Alarm and emergency stop (opt-in, Windows): one PowerShell script (`windows-script.ts`) that setup copies to an administrators-only folder; trap files with file auditing, changed instruction files, network off and undo; CLI `network-ai alarm` and `network-ai emergency-stop`; never runs Node.js with administrator rights; docs/host-guard.md
- `adapters/` — 33 framework adapters (LangChain, AutoGen, CrewAI, MCP, Codex, Gemini, OpenAI Responses, Claude Agent SDK, MiniMax, NemoClaw, APS, Hermes, Orchestrator, etc.)

## Build & Test

```bash
npm run typecheck              # Type-check (zero errors expected)
npm run test:all              # All 10,045 tests across 74 suites
npm test                      # Core orchestrator tests
npm run test:adapters         # All 33 adapters
```

All tests must pass before any commit. No test should be skipped or marked `.only`.

## Security

- AES-256-GCM encryption at rest
- HMAC-SHA256 / hybrid post-quantum (Ed25519 + ML-DSA-65) signed tokens with TTL
- No hardcoded secrets, keys, or credentials
- Path traversal and injection protections on all file operations
- Rate limiting on public-facing endpoints
