# CLAUDE.md — Project Instructions for Claude Code

This file is read automatically by Claude Code when working in this repository.

## Project Overview

Network-AI is a TypeScript/Node.js multi-agent orchestrator — shared state, guardrails, budgets, and cross-framework coordination. Version 13.0.0.

## Build & Test Commands

```bash
npm install                   # Install dependencies
npm run typecheck              # Type-check (zero errors expected)
npm run test:all              # Run all 10,045 tests across 74 suites
npm test                      # Core orchestrator tests only
npm run test:security         # Security module tests
npm run test:adapters         # All 33 adapter tests
npm run test:priority         # Priority & preemption tests
npm run test:cli              # CLI layer tests
```

All tests must pass before any commit. No test should be skipped or marked `.only`.

## Project Structure

- `index.ts` — Core engine: SwarmOrchestrator, AuthGuardian, FederatedBudget, QualityGateAgent, all exports
- `security.ts` — Security module: SecureTokenManager, InputSanitizer, RateLimiter, DataEncryptor, SecureAuditLogger
- `lib/locked-blackboard.ts` — LockedBlackboard with atomic propose → validate → commit and file-system mutex
- `lib/fsm-journey.ts` — JourneyFSM behavioral control plane
- `lib/compliance-monitor.ts` — Real-time agent behavior surveillance
- `lib/adapter-hooks.ts` — AdapterHookManager: beforeExecute/afterExecute/onError lifecycle hooks + matcher-based filtering
- `lib/skill-composer.ts` — SkillComposer: chain/batch/loop/verify meta-operations
- `lib/semantic-search.ts` — SemanticMemory: BYOE vector store with cosine similarity
- `lib/phase-pipeline.ts` — PhasePipeline: multi-phase workflows with approval gates
- `lib/confidence-filter.ts` — ConfidenceFilter: multi-agent result scoring and filtering
- `lib/fan-out.ts` — FanOutFanIn: parallel agent spawning with pluggable aggregation
- `lib/approval-content.ts` — What a person sees of a file before approving it: preview, hidden secrets, visible control characters
- `lib/approved-scripts.ts` — Ties the approval of a command to the scripts it runs: a file that changed after the question is refused
- `lib/blackboard-file.ts` — Layout of `swarm-blackboard.md`: a save rewrites only the cache section and keeps every other one
- `lib/process-tree.ts` — Ends a program together with the programs it started
- `lib/agent-runtime.ts` — AgentRuntime: sandboxed execution with SandboxPolicy, ShellExecutor, FileAccessor, ApprovalGate
- `lib/console-ui.ts` — ConsoleUI: interactive terminal dashboard with ANSI TUI
- `lib/strategy-agent.ts` — StrategyAgent: meta-orchestrator with AgentPool, WorkloadPartitioner, adaptive scaling
- `lib/goal-decomposer.ts` — GoalDecomposer, TeamRunner, runTeam: LLM-powered goal → task DAG → parallel execution
- `lib/env-manager.ts` — EnvironmentManager: promotion chain dev→st→sit→qa→preprod→prod, backup/restore, env diff, NETWORK_AI_ENV routing
- `lib/circuit-breaker.ts` — CircuitBreaker CLOSED/OPEN/HALF_OPEN state machine; CircuitOpenError; per-adapter in AdapterRegistry with fallbackChain
- `lib/telemetry-provider.ts` — ITelemetryProvider BYOT interface; NullTelemetryProvider, CapturingTelemetryProvider; createOtelHooks() factory for AdapterHookManager
- `lib/claude-hooks.ts` — ClaudeHookBridge: AuthGuardian-gated coding-agent tool calls (Claude Code PreToolUse/PostToolUse hooks), observe/enforce modes, `network-ai hook` CLI
- `lib/installed-skills.ts` — listInstalledSkills(), SkillApprovals: skills, commands, and plugins of AI tools, approved by the hash of every file; used by the hook before installs and use; CLI `network-ai skills`
- `lib/caution.ts` — Caution for an agent whose task or reading may hold an attack; `lib/task-material.ts` checks tasks, `lib/material-watch.ts` what an agent reads (blackboard, agent results, MCP tool results), `lib/hiding-orders.ts` has the rules for orders to hide something
- `lib/destructive-commands.ts` — isDestructiveCommand(): reads Bash/PowerShell commands for `hook pre-tool-use --block-destructive`; docs/agent-setup.md is the setup guide agents follow
- `lib/mcp-elicitation.ts` — StdioElicitationChannel + createElicitationApprovalCallback: native in-client approval prompts over MCP elicitation (fail closed)
- `lib/a2a-server.ts` — A2AServer: expose the orchestrator as a Google A2A agent (agent card + tasks/send, Bearer-gated)
- `lib/agent-channel.ts` — AgentChannel/AgentDirectory: inter-agent messages signed by each agent's own post-quantum key, replay-protected, encrypted by default (X25519 + ML-KEM-768) with forward-secret prekeys; SwarmTransport channel mode (OWASP ASI-07)
- `lib/context-composer.ts` — ContextComposer: token-budgeted, relevance-ranked context assembly (semantic/lexical × recency half-life × scope affinity, position-aware layout); estimateTokens()
- `lib/mcp-influence.ts` — McpInfluence + startInfluenceServer (opt-in, `network-ai-server --influence`): lineage and operator quarantine for MCP agents, hash-chained record on disk, operator door on its own loopback port; CLI `network-ai influence`
- `lib/mcp-tools-context.ts` — ContextMcpTools: `context_pack` + `blackboard_search` MCP tools (signal-over-noise retrieval)
- `lib/asi/` — ASI Strict Mode (opt-in `ASI_STRICT_MODE=audit|enforce`): ProofGate, ConsensusEngine, auditor receipts, HaltCoordinator kill switch, trust-tiered context, cognitive caps, canaries, HashChainSink
- `lib/pq-crypto.ts` — post-quantum signatures: hybrid Ed25519 + ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) keys, sign/verify (both halves must verify), strict PEM, split HSM signing, key rotation, PQ TLS check; legacy Ed25519 refused unless `NETWORK_AI_PQ_LEGACY=allow` (warned once, audited, never under `ASI_STRICT_MODE=enforce`)
- `lib/assurance/` — Adversarial assurance (opt-in): AssuranceGate veto chain at blackboard commit (sentry, quality validator, consensus, random reviewer), signed post-quantum receipts, separation of duties; `LockedBlackboard({ assurance })` refuses commits without a receipt and direct writes
- `lib/perpetual/` — Perpetual Runtime (opt-in): LeaseAuthority + LeaseGuard (operator-signed leases, dead-man switch), EgressProxy (credentials, financial limits), GuardedPaths, ContainerSandboxRunner, testSandbox (harmless attempt to get out; `perpetual doctor --test-sandbox`), Sentry swarm (authenticated identities, quorum), ImprovementPipeline, StateSnapshotter/SelfHealer, BudgetBalancer; CLI `network-ai perpetual`. Invariants I1–I3: external stop works without agent cooperation; agents never modify their limits; spend stays inside signed ceilings
- `lib/legacy-shield/` — Legacy Software Shield (opt-in): QuarantinedExtractor (typed values from untrusted text), command/SQL templates, LegacyMediator (credentials outside the sandbox, approval by default), LegacyShield flow; docs/legacy-shield.md
- `lib/defence/` — Active defence (opt-in): BlastRadiusGovernor at every choke point (egress, AgentRuntime, LockedBlackboard, AgentChannel, AdapterRegistry), CapabilityStore handles, QuarantineManager, ToolPinStore + McpServerAllowList, DetectionEngine, SiemSink, incident evidence (`network-ai incident`), OffHostReplicator. Attack suite: `test-adversarial.ts`; OWASP evidence: `npm run owasp:evidence`
- `lib/governance/` — Governance for large groups (opt-in): EscalationLedger + EscalationServer/EscalationClient (append-only reports, signed mutes and confirmations, reminders, silent monitors), PauseGuard (pauses agents named in unconfirmed critical reports), signDirective/DirectiveVerifier, SpreadDetector, GroupGovernor, SponsorGovernor, PopulationGuard; CLI `network-ai escalations`; docs/governance.md
- `lib/ai-detector/` — AI detector, level 1 (read-only, on request): collectSnapshot (Windows PowerShell or /proc), analyzeSnapshot, detectAi, formatDetectorReport; CLI `network-ai detect`; never reports command lines, always states what it cannot see; docs/ai-detector.md
- `lib/host-guard/` — Alarm and emergency stop (opt-in, Windows): one PowerShell script (`windows-script.ts`) that setup copies to an administrators-only folder; trap files with file auditing, changed instruction files, network off and undo; CLI `network-ai alarm` and `network-ai emergency-stop`; never runs Node.js with administrator rights; docs/host-guard.md
- `adapters/` — 33 framework adapters (LangChain, AutoGen, CrewAI, MCP, Codex, Gemini, OpenAI Responses, Claude Agent SDK, MiniMax, NemoClaw, APS, Hermes, Orchestrator, etc.)
- `bin/cli.ts` — CLI entry point (`npx -y network-ai@13.0.0`)
- `bin/mcp-server.ts` — MCP server (SSE + stdio transport)
- `bin/console.ts` — Interactive console with pipe mode (`npx -y -p network-ai@13.0.0 network-ai-console`)
- `scripts/` — Python helper scripts (blackboard, permissions, token management)
- `types/` — TypeScript declaration files
- `data/` — Runtime data (gitignored): audit log, pending changes

## Key Architecture Patterns

- **Blackboard pattern**: All agent coordination goes through `LockedBlackboard` — `propose()` → `validate()` → `commit()` with file-system mutex. Never write directly.
- **Permission gating**: `AuthGuardian` uses weighted scoring (justification 40%, trust 30%, risk 30%). Always require permission before sensitive resource access.
- **Adapter system**: All adapters extend `BaseAdapter`. Each is dependency-free (BYOC — bring your own client). Do not add runtime dependencies to adapters.
- **Audit trail**: Every write, permission grant, and state transition is logged to `data/audit_log.jsonl` via `SecureAuditLogger`.

## Code Conventions

- TypeScript strict mode, target ES2022
- No `any` types — use proper generics or `unknown`
- JSDoc on all exported functions and classes
- No new runtime dependencies without explicit approval
- Input validation required on all public API entry points
- Keep adapter files self-contained — no cross-adapter imports

## MCP Server

Network-AI exposes 24 tools over MCP (stdio and SSE transports):

```bash
# Stdio (for Claude Code / Cursor / Glama):
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0.0"}}}' | npx -y network-ai@13.0.0

# SSE:
npx -y -p network-ai@13.0.0 network-ai-server --port 3001
```

Tools: `blackboard_read`, `blackboard_write`, `blackboard_list`, `blackboard_delete`, `blackboard_exists`, `budget_status`, `budget_spend`, `budget_reset`, `token_create`, `token_validate`, `token_revoke`, `audit_query`, `config_get`, `config_set`, `agent_list`, `agent_spawn`, `agent_stop`, `fsm_transition`, and more.

## Security Requirements

- AES-256-GCM encryption for data at rest
- HMAC-SHA256 / hybrid post-quantum (Ed25519 + ML-DSA-65) signed tokens with TTL
- No hardcoded secrets, keys, or credentials anywhere
- Path traversal and injection protections on all file operations
- Rate limiting on all public-facing endpoints

## Common Workflows

**Adding a new adapter:**
1. Create `adapters/<name>-adapter.ts` extending `BaseAdapter`
2. Implement `executeAgent()`, `getCapabilities()`, lifecycle methods
3. Register in `adapters/adapter-registry.ts` and `adapters/index.ts`
4. Add tests in `test-adapters.ts`
5. Update README adapter table

**Bumping a version:**
The maintainer's release checklist (`RELEASING.md`) is kept out of the repository. Key files: `package.json`, `skill.json`, `openapi.yaml`, `README.md` badge, `CHANGELOG.md`, `SECURITY.md`, `.github/SECURITY.md`; every `network-ai@<version>` pin must match `package.json` (`test-plugin-pins.ts` enforces it).
