# CODEX.md — Project Instructions for OpenAI Codex

This file is read automatically by OpenAI Codex CLI when working in this repository.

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
- `lib/adapter-hooks.ts` — AdapterHookManager: lifecycle hooks + matcher-based filtering
- `lib/skill-composer.ts` — SkillComposer: chain/batch/loop/verify meta-operations
- `lib/semantic-search.ts` — SemanticMemory: BYOE vector store with cosine similarity
- `lib/phase-pipeline.ts` — PhasePipeline: multi-phase workflows with approval gates
- `lib/confidence-filter.ts` — ConfidenceFilter: multi-agent result scoring and filtering
- `lib/fan-out.ts` — FanOutFanIn: parallel agent spawning with pluggable aggregation
- `lib/agent-runtime.ts` — AgentRuntime: sandboxed execution with SandboxPolicy, ShellExecutor, FileAccessor, ApprovalGate
- `lib/console-ui.ts` — ConsoleUI: interactive terminal dashboard with ANSI TUI
- `lib/strategy-agent.ts` — StrategyAgent: meta-orchestrator with AgentPool, WorkloadPartitioner, adaptive scaling
- `lib/goal-decomposer.ts` — GoalDecomposer, TeamRunner, runTeam: LLM-powered goal → task DAG → parallel execution
- `lib/env-manager.ts` — EnvironmentManager: promotion chain dev→st→sit→qa→preprod→prod, backup/restore, env diff, NETWORK_AI_ENV routing
- `lib/pq-crypto.ts` — post-quantum signatures: hybrid Ed25519 + ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) keys, sign/verify (both halves must verify), strict PEM, split HSM signing, key rotation, PQ TLS check; legacy Ed25519 refused unless `NETWORK_AI_PQ_LEGACY=allow` (warned once, audited, never under `ASI_STRICT_MODE=enforce`)
- `lib/assurance/` — Adversarial assurance (opt-in): AssuranceGate veto chain at blackboard commit (sentry, quality validator, consensus, random reviewer), signed post-quantum receipts, separation of duties; `LockedBlackboard({ assurance })` refuses commits without a receipt and direct writes
- `lib/agent-channel.ts` — AgentChannel/AgentDirectory: inter-agent messages signed by each agent's own post-quantum key, replay-protected, encrypted by default (X25519 + ML-KEM-768) with forward-secret prekeys; SwarmTransport channel mode (OWASP ASI-07)
- `lib/perpetual/` — Perpetual Runtime (opt-in): operator-signed leases + dead-man switch, egress proxy, guarded paths, sandbox runner, sentry swarm, self-improvement pipeline, verified snapshots, budget balancer (`network-ai perpetual` CLI)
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
