# Architecture

Network-AI v13.0.0 — TypeScript/Node.js multi-agent orchestrator with 33 adapters, 10,045 tests, 80+ modules.

> **Two governance layers.** Policy engines govern *what an agent may do* before it acts (pre-wire tool gating). Network-AI adds the layer underneath — **model-interaction lifecycle governance**: when a frontier model returns a classifier refusal, the `GovernedModelGateway` audits it, falls over to another model, reprices the retry with fallback credit, hands off thinking blocks, and accounts the cost — one governed, budgeted, audited call. The two layers are complementary.

## The Multi-Agent Race Condition Problem

Most agent frameworks let you run multiple AI agents in parallel. None of them protect you when those agents write to the same resource at the same time.

**The "Bank Run" scenario:**

```
Agent A reads balance:  $10,000
Agent B reads balance:  $10,000       (same moment)
Agent A writes balance: $10,000 - $7,000 = $3,000
Agent B writes balance: $10,000 - $6,000 = $4,000   ← Agent A's write is gone
```

Both agents thought they had $10,000. Both spent from it. You lost $3,000 to a race condition.

Without concurrency control, parallel agents will:
- **Corrupt shared state** — two agents overwrite each other's blackboard entries
- **Double-spend budgets** — token costs exceed limits because agents don't see each other's spending
- **Produce contradictory outputs** — Agent A says "approved", Agent B says "denied", both write to the same key

**How Network-AI prevents this:**

```typescript
// Atomic commit — no other agent can read/write "account:balance" during this operation
const changeId = blackboard.proposeChange('account:balance', { amount: 7000 }, 'agent-a');
blackboard.validateChange(changeId);   // checks for conflicts
blackboard.commitChange(changeId);     // atomic write with file-system mutex
```

---

## Component Overview

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'primaryColor': '#1e293b', 'primaryTextColor': '#e2e8f0', 'primaryBorderColor': '#475569', 'lineColor': '#94a3b8', 'clusterBkg': '#0f172a', 'clusterBorder': '#334155', 'edgeLabelBackground': '#1e293b', 'edgeLabelColor': '#cbd5e1', 'titleColor': '#e2e8f0'}}}%%
flowchart TD
    classDef app        fill:#1e3a5f,stroke:#3b82f6,color:#bfdbfe,font-weight:bold
    classDef security   fill:#451a03,stroke:#d97706,color:#fde68a
    classDef routing    fill:#14532d,stroke:#16a34a,color:#bbf7d0
    classDef quality    fill:#3b0764,stroke:#9333ea,color:#e9d5ff
    classDef blackboard fill:#0c4a6e,stroke:#0284c7,color:#bae6fd
    classDef adapters   fill:#064e3b,stroke:#059669,color:#a7f3d0
    classDef audit      fill:#1e293b,stroke:#475569,color:#94a3b8

    App["Your Application"]:::app
    App -->|"createSwarmOrchestrator()"| SO

    subgraph SO["SwarmOrchestrator"]
        AG["AuthGuardian\n(HMAC / Ed25519+ML-DSA-65 permission tokens)"]:::security
        AR["AdapterRegistry\n(route tasks to frameworks)"]:::routing
        QG["QualityGateAgent\n(validate blackboard writes)"]:::quality
        QA["QAOrchestratorAgent\n(scenario replay, regression tracking)"]:::quality
        BB["SharedBlackboard\n(shared agent state)\npropose → validate → commit\nfilesystem mutex"]:::blackboard
        AD["Adapters — plug any framework in, swap freely\n33 adapters: LangChain · AutoGen · CrewAI · MCP · Gemini · Copilot · LangGraph · Hermes · …"]:::adapters
        RT["AgentRuntime\n(sandbox policy, approval gates)"]:::security
        CUI["ConsoleUI\n(TUI dashboard + pipe mode)"]:::app
        SA["StrategyAgent\n(AgentPool, WorkloadPartitioner,\nadaptive scaling)"]:::routing

        AG -->|"grant / deny"| AR
        AR -->|"tasks dispatched"| AD
        AD -->|"writes results"| BB
        QG -->|"validates"| BB
        QA -->|"orchestrates"| QG
        RT -->|"sandbox exec"| AD
        SA -->|"scale / partition"| AR
        CUI -->|"operator control"| SO
    end

    SO --> AUDIT["data/audit_log.jsonl\n(HMAC / Ed25519+ML-DSA-65-signed)"]:::audit
```

> `FederatedBudget` is a standalone export — instantiate it separately and optionally wire it to a blackboard backend for cross-node token budget enforcement.
>
> `ProjectContextManager` is a standalone Layer-3 Python helper — see [§ Layer 3](#layer-3--projectcontextmanager) below.

### LockedBlackboard

The coordination core. Uses file-system mutexes so any number of agents can write concurrently without data loss.

- `propose(key, value, agentId, ttl?, priority?)` — stages a change, detects conflicts
- `validate(changeId, validatorId)` — confirms no race occurred since propose
- `commit(changeId)` — atomic write
- Conflict strategies: `first-commit-wins`, `priority-wins`, `last-write-wins`
- `purgeExpired()` — evicts expired TTL entries on demand; returns eviction count
- `startSweep(intervalMs?)` / `stopSweep()` — background timer (default 60 s, unref'd) that calls `purgeExpired()` automatically
- **WAL crash recovery** — every write appends to `.wal.jsonl` before the file write and a checkpoint after; on startup `replayWAL()` recovers any uncommitted ops; `compactWAL()` truncates after a snapshot. **Durability scope:** WAL protects against *process crashes* (SIGKILL, uncaught exceptions). It does not guarantee durability against power loss or kernel OOM-kill because no `fsync` barrier is issued. Snapshots are written via atomic tmp+rename to prevent partial writes from corrupting committed state.
- **Filesystem scope:** The mutex relies on `O_EXCL`/atomic create which is guaranteed on local POSIX filesystems and NTFS. **NFS (v2/v3) is not supported** — `O_EXCL` is not atomic over NFS and will silently lose the mutual-exclusion guarantee.
- **`disableWal` / `NETWORK_AI_MINIMAL=1`** — skips WAL replay and disables crash recovery. Intended for CI/test fast startup only. A warning is logged at startup if this flag is active outside the `NETWORK_AI_MINIMAL` env var path.

### AuthGuardian

Permission gating before sensitive operations. Agents must request a token with a business justification — the guardian evaluates trust level, resource risk, and justification quality before granting.

```typescript
const grant = auth.requestPermission('data_analyst', 'DATABASE', 'read',
  'Need customer order history for sales report');
// grant.token is scoped HMAC / Ed25519+ML-DSA-65-signed token with TTL
```

Resource types: `DATABASE` (risk 0.5), `PAYMENTS` (0.7), `EMAIL` (0.4), `FILE_EXPORT` (0.6)

Permission scoring: justification quality 40%, agent trust level 30%, resource risk 30%. Threshold: 0.5.

### Original request

Each agent that hands work on rewrites the task, so a result can answer the last task well and still miss what the person asked. Store the request once and pass on its id:

```typescript
const requestId = orchestrator.registerOriginalRequest('Summarize the January invoices. Do not contact anyone.');
await orchestrator.execute('delegate_task', { targetAgent, taskPayload }, { agentId: 'boss', requestId });
```

Your `aiReviewCallback` then gets `originalRequest` and the whole `task` with every result and can refuse one that does not serve the request. `delegate_task` then fails with `RESULT_NOT_APPROVED`, and in `spawn_parallel_agents` that one task fails; both leave the result out. Your own code finds it with `getQualityGate().getQuarantined()`; agents cannot. Without that callback nothing is compared. The reviewer's feedback goes back to the caller, so it should not quote the result. Adapters get the text in `handoff.originalRequest`; `CustomAdapter`, `OrchestratorAdapter`, and `OpenClawAdapter` pass it on to the agent, the others only the instruction. An agent that hands work on itself has to pass on `context.requestId`; `requireOriginalRequest: true` refuses work without it.

### FederatedBudget

Hard token ceilings per agent and per task. Even if 5 agents run in parallel, total spend cannot exceed the budget.

```bash
python scripts/swarm_guard.py budget-init   --task-id "task_001" --budget 10000
python scripts/swarm_guard.py budget-check  --task-id "task_001"
python scripts/swarm_guard.py budget-report --task-id "task_001"
```

### CLI (bin/cli.ts)

A full in-process command-line interface that imports `LockedBlackboard`, `AuthGuardian`, and `FederatedBudget` directly — no server process required. Useful for one-off inspection, CI assertions, and debugging without spinning up the MCP server.

```bash
network-ai bb list                    # inspect shared state
network-ai audit tail                 # live-stream audit events
network-ai auth token my-bot \
  --resource DATABASE --action read   # issue a permission token
network-ai budget status              # check spend across agents
```

Four command groups mirror the four core subsystems: `bb` (LockedBlackboard), `auth` (AuthGuardian), `budget` (FederatedBudget), `audit` (SecureAuditLogger). Global `--data <path>` and `--json` flags apply to every command.

→ Full reference in [QUICKSTART.md § CLI](QUICKSTART.md)

### AdapterRegistry

Routes tasks to the right agent/framework automatically. Register multiple adapters and the registry dispatches by agent ID.

```typescript
const registry = new AdapterRegistry();
registry.register('my-langchain-agent', langchainAdapter);
registry.register('my-autogen-agent',   autogenAdapter);
```

Each adapter gets its own **Circuit Breaker** (CLOSED → OPEN → HALF_OPEN). If an adapter exceeds `failureThreshold` consecutive failures, the breaker opens and calls are rerouted through `fallbackChain` instead of hitting the failing adapter. The breaker transitions to HALF_OPEN after `recoveryTimeoutMs` and closes again after `successThreshold` successes.

```typescript
const registry = new AdapterRegistry({ circuitBreaker: { failureThreshold: 3, recoveryTimeoutMs: 30_000 }, fallbackChain: ['backup-agent'] });
```

### AdapterHookManager & OTel Telemetry

`beforeExecute` / `afterExecute` / `onError` lifecycle hooks fire around every adapter call. Use `createOtelHooks(provider)` to wire an `ITelemetryProvider` into the hook manager for zero-code span collection:

```typescript
import { createOtelHooks, CapturingTelemetryProvider } from 'network-ai';

const provider = new CapturingTelemetryProvider();
hookManager.register(...createOtelHooks(provider));
// Every adapter.executeAgent() call now emits a span
console.log(provider.spans);
```

Bring your own OTel SDK — `ITelemetryProvider` is a pure interface with zero runtime dependencies.

---

## FSM Journey (JourneyFSM)

The FSM governs agent phase transitions for long-running pipelines. Each phase transition is:
- Gated by AuthGuardian tokens
- Logged to the audit trail
- Subject to timeout enforcement

```
IDLE → PLANNING → EXECUTING → REVIEWING → COMMITTING → COMPLETE
                                           ↓
                                       BLOCKED (on violation)
```

ComplianceMonitor captures violations in real-time:
- `TOOL_ABUSE` — too many rapid writes
- `TURN_TAKING` — consecutive actions without yield
- `RESPONSE_TIMEOUT` — agent exceeds time budget
- `JOURNEY_TIMEOUT` — overall pipeline exceeds wall-clock limit

---

## Handoff Protocol

Format messages for delegation between agents:

```
[HANDOFF]
Instruction: Analyze monthly sales by product category
Context: Using database export from ./data/sales_export.csv
Constraints: Focus on top 5 categories only
Expected Output: JSON summary with category, revenue, growth_pct
[/HANDOFF]
```

Budget-aware handoff (wraps `sessions_send` with budget checks):

```bash
python scripts/swarm_guard.py intercept-handoff \
  --task-id "task_001" \
  --from orchestrator \
  --to data_analyst \
  --message "Analyze Q4 revenue data"
```

Output:
```
HANDOFF ALLOWED: orchestrator -> data_analyst
   Tokens spent: 156
   Budget remaining: 9,844
   Handoff #1 (remaining: 2)
   -> Proceed with sessions_send
```

---

## Content Quality Gate

Two-layer validation before blackboard writes:

**Layer 1 — BlackboardValidator (rule-based, zero LLM calls)**
- Hallucination detection (vague, unsupported, fabricated content)
- Dangerous code detection (`eval()`, `exec()`, `rm -rf`)
- Placeholder rejection (TODO/FIXME/stub content)
- Throughput: ~500,000 ops/sec on 1 KB inputs

**Layer 2 — QualityGateAgent (AI-assisted)**
- Async, intended for high-value writes only
- Quarantine system for suspicious content
- Optional fact check (`factCheck` option): claims are checked against retrieved sources; contradicted results are rejected, unverifiable ones quarantined, and a failing checker quarantines (`lib/assurance/fact-check.ts`)
- Adds LLM latency — use selectively

**Layer 3 — QAOrchestratorAgent (coordination)**
- Scenario replay: re-run blackboard entries through quality gates as a test harness
- Feedback loop: route rejections back to agents with structured feedback and retry limits
- Regression tracker: historical quality snapshots with trend comparison
- Cross-agent contradiction detection: detect conflicting outputs from multiple agents on the same key

---

## The 3-Layer Memory Model

Every agent in a Network-AI swarm operates with three memory layers:

| Layer | Name | Lifetime | Managed by |
|-------|------|----------|------------|
| **1** | Agent context | Ephemeral — current session only | Platform / LLM host |
| **2** | Blackboard | TTL-scoped — shared across agents | `LockedBlackboard` / `scripts/blackboard.py` |
| **3** | Project context | Persistent — survives all sessions | `scripts/context_manager.py` |

### Layer 2 — LockedBlackboard
Shared markdown file for real-time task coordination: results, grant tokens, status flags, TTL-scoped cache. Atomic `propose → validate → commit` cycle prevents race conditions.

### Layer 3 — ProjectContextManager
A JSON file (`data/project-context.json`) that holds information every agent should know regardless of which session or task is running: goals, tech stack, architecture decisions, milestones, and banned approaches.

```bash
# Inject context into an agent system prompt
python scripts/context_manager.py inject

# Record a decision
python scripts/context_manager.py update \
  --section decisions \
  --add '{"decision": "Atomic blackboard commits", "rationale": "Prevent race conditions"}'

# Mark milestone complete
python scripts/context_manager.py update --section milestones --complete "Ship v1.0"
```

---

## v5.0 Module Inventory

### New Adapters (9 new, 26 total)

| Adapter | Framework | File |
|---------|-----------|------|
| `CopilotAdapter` | GitHub Copilot | `adapters/copilot-adapter.ts` |
| `LangGraphAdapter` | LangGraph StateGraph | `adapters/langgraph-adapter.ts` |
| `AnthropicComputerUseAdapter` | Anthropic Computer Use | `adapters/anthropic-computer-use-adapter.ts` |
| `OpenAIAgentsAdapter` | OpenAI Agents SDK | `adapters/openai-agents-adapter.ts` |
| `VertexAIAdapter` | Vertex AI / Gemini | `adapters/vertex-ai-adapter.ts` |
| `PydanticAIAdapter` | Pydantic AI | `adapters/pydantic-ai-adapter.ts` |
| `BrowserAgentAdapter` | Browser automation | `adapters/browser-agent-adapter.ts` |

### New Core Modules

| Module | File | Purpose |
|--------|------|---------|
| `EnvironmentManager` | `lib/env-manager.ts` | Multi-env promotion chain (dev→st→sit→qa→preprod→prod+sandbox), backup/restore, env diff, gate enforcement |
| `ContextThrottler` | `lib/context-throttler.ts` | Prune blackboard keys per-agent scope before LLM calls; `filterState()` + wildcard / `exactMatch` / `maxKeys` options |
| `RouteClassifier` | `lib/route-classifier.ts` | Classify goals pre-DAG; short-circuit `FACTUAL_LOOKUP` to a lookup agent bypassing blackboard |
| `PartitionPlanner` | `lib/partition-planner.ts` | Assign non-overlapping focus areas to agents; pluggable planner + `createLexicalOverlapChecker()` |
| `CoverageGate` | `lib/coverage-gate.ts` | Recursive refinement loop: evaluate completeness, re-run GoalDecomposer for gaps until score ≥ threshold |
| `MCPToolConsumer` | `lib/mcp-tool-consumer.ts` | Consume remote MCP servers (stdio + HTTP transport) |
| `ApprovalInbox` | `lib/approval-inbox.ts` | Web approval queue with REST API + SSE streaming |
| `AgentVCR` | `lib/agent-vcr.ts` | Record/replay agent calls with cassette files |
| `ComparisonRunner` | `lib/comparison-runner.ts` | Side-by-side adapter comparison with scoring; the sides take turns, and a winner needs at least 7 `runs` and a difference that chance does not explain |
| `CoverageReporter` | `lib/coverage-reporter.ts` | V8 coverage collection + threshold enforcement |
| `JobQueue` / `FileJobStore` | `lib/job-queue.ts` | Persistent priority FIFO with crash recovery |
| `SwarmTransportServer` | `lib/swarm-transport.ts` | JSON-RPC 2.0 over HTTP with HMAC auth, or per-agent signed, encrypted requests and responses via `AgentChannel` (automatic prekey exchange) |
| `AgentChannel` / `AgentDirectory` | `lib/agent-channel.ts` | Inter-agent messages signed by each agent's own hybrid post-quantum key, replay-protected, encrypted by default (X25519 + ML-KEM-768) with forward-secret prekeys; operator-signed agent key cards (OWASP ASI-07) |
| `GoalDSL` | `lib/goal-dsl.ts` | YAML/JSON goal definitions + cycle detection |
| `startPlayground` | `lib/playground.ts` | Interactive REPL sandbox with mock agents |
| `createAdapterTestSuite` | `lib/adapter-test-harness.ts` | Parameterized adapter test battery |
| `IAuthValidator` | `lib/auth-validator.ts` | Pluggable auth interface (decoupled from AuthGuardian) |
| `NoOpAuthValidator` | `lib/auth-validator.ts` | Always-grant auth for testing |

### Existing Modules (from v4.x)

| Module | File | Purpose |
|--------|------|---------|
| `AgentConversation` | `lib/agent-conversation.ts` | Multi-turn agent dialogues |
| `AgentDebate` | `lib/agent-debate.ts` | Structured agent debate |
| `AgentMemory` | `lib/agent-memory.ts` | Per-agent memory persistence |
| `AnomalyDetector` | `lib/anomaly-detector.ts` | Behavioral anomaly detection |
| `ConfigWatcher` | `lib/config-watcher.ts` | Live config reload |
| `CostGovernor` | `lib/cost-governor.ts` | Cost budget enforcement |
| `CostHeatmap` | `lib/cost-heatmap.ts` | Agent cost visualization |
| `DashboardServer` | `lib/dashboard-server.ts` | Web dashboard (secret required off loopback; bearer or `/login` session) |
| `ServerGuards` | `lib/server-guards.ts` | The one boundary layer every HTTP server uses: hardened server (header/request/idle timeouts, connection cap), loopback-only unauthenticated binds, bounded body reader (413), JSON object parser (depth, `__proto__`), request-target parser, constant-time bearer secrets, bounded WebSocket frames, message-rate caps, dashboard sign-in; `test-server-conformance.ts` runs the same attacks against every server |
| `DryRun` | `lib/dry-run.ts` | Simulation mode |
| `EventBus` | `lib/event-bus.ts` | Typed pub/sub events |
| `Explainability` | `lib/explainability.ts` | Decision audit trails |
| `LearningLoop` | `lib/learning-loop.ts` | Agent self-improvement |
| `OTelBridge` | `lib/otel-bridge.ts` | OpenTelemetry export |
| `Quadtree` | `lib/quadtree.ts` | Spatial indexing |
| `SemanticMemory` | `lib/semantic-search.ts` | BYOE vector store |
| `SpeculativeExecutor` | `lib/speculative-executor.ts` | Several agents try the same task; a `judge` picks the winner, or else their own confidence |
| `TimelineScrubber` | `lib/timeline-scrubber.ts` | Time-travel debugging |
| `Topology` | `lib/topology.ts` | Agent network topology |

---

## Agent Trust Levels

| Agent | Trust | Role |
|---|---|---|
| `orchestrator` | 0.9 | Primary coordinator |
| `risk_assessor` | 0.85 | Compliance specialist |
| `data_analyst` | 0.8 | Data processing |
| `strategy_advisor` | 0.7 | Business strategy |
| Unknown | 0.5 | Default |

Configure in `scripts/check_permission.py`:

```python
DEFAULT_TRUST_LEVELS = {
    "orchestrator": 0.9,
    "my_new_agent": 0.75,
}
GRANT_TOKEN_TTL_MINUTES = 5
```

---

## ASI Strict Mode (`lib/asi/`)

Opt-in (`ASI_STRICT_MODE=audit|enforce`, default off). With strict mode off, every integration point costs one boolean check and behaviour is unchanged. Components accept an explicit `config` so the process-wide setting never has to be touched in tests or embedders.

```
                 ┌───────────── HaltCoordinator (PAS kill switch) ─────────────┐
 input ──screen──▶ GovernedModelGateway ──caps──▶ model ──canary/consensus──▶ output
                 │   ▲ EffortPolicy / ThinkingBlockManager (tier budgets)        │
 agent ──────────▶ AgentRuntime / McpCombinedBridge ──ProofGate──▶ tool          │
 agent ──propose─▶ LockedBlackboard ──auditor receipt──▶ commit                  │
                 └──────── AsiEvent ──▶ HashChainSink ──▶ ExternalAuthority ─────┘
```

| Module | Role |
|---|---|
| `config.ts` | Parse `ASI_STRICT_MODE` once (unknown values → `enforce`), deep-freeze; `tightenAsiConfig` only moves stricter; `asiViolation` returns block/allow by mode and emits `denied`/`would-deny` |
| `trust.ts` | AuthGuardian score → `AgentTrustLevel` (LOW/HIGH); AUDITOR only by operator designation |
| `proof-gate.ts` | `ActionBinding` (tool, canonical-args hash, agent, nonce, expiry); `ProofGate` checks binding, freshness, replay, BYO verifier, optional `ExternalAuthority.authorize`; `CapabilityIssuer` mints HMAC/Ed25519+ML-DSA-65 capabilities |
| `consensus.ts` | Weiszfeld geometric median, CP-WBFT confidence weights, 3f+1 quorum, outlier bound, model-family diversity, `BallotSigner` |
| `receipts.ts` | `ReceiptSigner` binds auditor verdicts to change id, key, value hash, base hash; `claimVerifierCheck` |
| `shutdown.ts` | `HaltCoordinator`: salted-HMAC token, constant-time match, input redaction, latch, `AbortSignal`, fan-out halt with timeouts, signal + HTTP channels, separate resume key |
| `policies.ts` | Tier context policy (budget, score floor, scopes, excluded producers) and cognitive budget (effort, thinking, output, depth) |
| `canary.ts`, `authority.ts` | Decoy leak detection; SHA-256 hash-chained event export with `verifyEventChain` |

Threat assumptions: at most f faulty and independent consensus evaluators; signing keys, shutdown token, and receipt secret held outside the agents' reach. Strict mode does not contain an agent that can execute arbitrary code on the host — use OS isolation and an out-of-process authority for that.

---

## Perpetual Runtime (`lib/perpetual/`)

Opt-in long-running execution under human control. A run continues only while an operator-signed policy keeps renewing its lease. Invariants: **I1** the external stop works without agent cooperation; **I2** agents can modify themselves, never their limits; **I3** spending stays inside operator-signed ceilings.

```
            OPERATOR (Ed25519+ML-DSA-65 key, role secrets, credentials)
                 │ signed policy · revoke · pause · resume · tighten · rollback
                 ▼
 LeaseAuthority (own process) ◀── alert / tighten only ── Sentry swarm (own processes, read-only audit tail, quorum)
                 │ short-lived signed leases
                 ▼
 Agent process: LeaseGuard ──vetoes──▶ AgentRuntime · GovernedModelGateway · LockedBlackboard
                GuardedPaths (operator-signed writes) · ISandboxRunner (gVisor) · BudgetBalancer · SelfHealer
                 │ lease header                                   │ patches
                 ▼                                                ▼
 EgressProxy (own process, holds credentials,           ImprovementPipeline (outside the agent):
 financial limits)                                        static → sandbox tests → consensus → signed receipt
```

| Module | Role |
|---|---|
| `types.ts`, `signing.ts` | Lease, policy, heartbeat types; hybrid Ed25519 + ML-DSA-65 signing over canonical JSON (`lib/pq-crypto.ts`); policy validation (TTL 10 s–24 h, scope, budget, sentry quorum) |
| `lease-authority.ts` | Issue/renew under the signed policy; spend only grows; stop conditions; role-gated revoke/pause/resume/tighten/install-policy; per-sentry identities and alert quorum; loopback HTTP API with constant-time auth and failure rate limits |
| `lease-guard.ts` | In-process `LeaseCheck`: renew before expiry, revocation polling, monotonic clock, scope checks for tools/paths/destinations, halt on loss; `HttpLeaseTransport` |
| `egress-proxy.ts` | Lease-gated forward gateway: signature + scope + live-status checks, method/path allowlists, credential injection and response scrubbing, per-lease rate limit, per-request/per-run financial caps |
| `guarded-paths.ts` | `GuardedMatcher` (governance paths/keys) and `GuardedPaths` (single-use operator approvals bound to the exact content hash) |
| `sandbox.ts` | `ISandboxRunner`; `ContainerSandboxRunner` (gVisor default, read-only root, `--cap-drop ALL`, no-new-privileges, no network or egress network only, minimal engine env); run receipts |
| `sentry.ts` | Detectors, `Sentry` (alert + tighten only), `HttpSentryControl`, read-only `AuditTail`, audit → observation mapping |
| `improvement-pipeline.ts` | Patch evaluation tiers (`auto`/`human`/`operator`), static checks incl. dependency diff, sandbox tests on a project copy, consensus with model-family minimum, hybrid-signed receipts bound to the patch hash, atomic apply |
| `self-healing.ts` | `StateSnapshotter` (HMAC-signed, hash-chained manifest, verified restore) and `SelfHealer` (canaries → failing health, rollback, session purge) |
| `budget-balancer.ts` | Operator-signed `BudgetPolicy`; authorize/record spend; cheapest-source selection; effort throttling; lower-only ceilings |
| `files.ts` | Key files (0600, never overwritten), JSON files, route files (credentials by env-var name only), role and per-sentry secrets |
| `authority-state.ts` | Signed, atomically written (file + directory fsync), optionally TPM-anchored authority state; unauthenticated or missing state starts the authority latched |
| `tpm-anchor.ts`, `shirudo.ts` | TPM-anchored audit roots; Shirudo kernel-shield attestation, shielded sandbox runner, shield governance |

Threat assumptions: the operator key, role secrets, snapshot secret, pipeline key, and upstream credentials are held outside the agents' reach; the authority, proxy, and sentries run where agents cannot write or signal; agents run in the sandbox with network access only through the proxy.

---

## Adversarial Assurance, Post-Quantum Signatures, and Secure Messaging

- **Post-quantum signatures** (`lib/pq-crypto.ts`): every public-key signature is hybrid Ed25519 + ML-DSA-65 (or SLH-DSA for long-lived keys); both halves must verify, and Ed25519-only keys are refused unless explicitly allowed during migration (warned once per process, reported to ASI strict mode, and refused under `ASI_STRICT_MODE=enforce`). `EgressProxy({ requirePqTls: true })` reaches model providers only over hybrid `X25519MLKEM768` TLS.
- **Adversarial assurance** (`lib/assurance/`, opt-in): `AssuranceGate` runs a veto chain (sentry detectors, quality validator, consensus across model families, a randomly drawn reviewer that is never the proposer) and signs a receipt; `LockedBlackboard({ assurance, identity })` then commits only with a valid receipt from a credential-authenticated proposer. Further checks plug into the chain: trust ledger with known-answer spot checks, commit-reveal cross-checks, staged commits with k-of-n approvals, plan-versus-action enforcement, and fact checking against sources. State that must survive restarts exposes `exportState()` / `restoreState()`.
- **Secure agent-to-agent messaging** (`lib/agent-channel.ts`, opt-in): `AgentChannel` signs each message with the sending agent's own hybrid key, binds it to one recipient and a short window, accepts it once, and encrypts it to the recipient by default (X25519 + ML-KEM-768, AES-256-GCM). Short-lived prekeys signed by each agent, erased soon after they expire, give forward secrecy. `AgentDirectory` holds operator-signed agent key cards and agents' prekeys. `SwarmTransport` channel mode carries these signed, encrypted requests and responses between hosts and exchanges prekeys automatically.

---

## Project Structure

```
Network-AI/
├── index.ts                      # Core orchestrator (SwarmOrchestrator, AuthGuardian, TaskDecomposer)
├── security.ts                   # Security module (tokens, encryption, rate limiting, audit)
├── setup.ts                      # Developer setup & installation checker
├── bin/
│   └── cli.ts                    # Full CLI — bb, auth, budget, audit commands (in-process)
├── adapters/                     # 32 plug-and-play agent framework adapters (BYOC)
│   ├── adapter-registry.ts       # Multi-adapter routing & discovery
│   ├── base-adapter.ts           # Abstract base class
│   ├── custom-adapter.ts         # Custom function/HTTP agent adapter
│   ├── langchain-adapter.ts
│   ├── autogen-adapter.ts
│   ├── crewai-adapter.ts
│   ├── mcp-adapter.ts
│   ├── llamaindex-adapter.ts
│   ├── semantic-kernel-adapter.ts
│   ├── openai-assistants-adapter.ts
│   ├── haystack-adapter.ts
│   ├── dspy-adapter.ts
│   ├── agno-adapter.ts
│   ├── aps-adapter.ts
│   └── openclaw-adapter.ts
├── lib/
│   ├── locked-blackboard.ts      # Atomic commits with file-system mutexes; disableWal/minimal mode (v5.8)
│   ├── blackboard-validator.ts   # Content quality gate (Layer 1 + Layer 2)
│   ├── qa-orchestrator.ts        # QA orchestrator (scenario replay, regression, contradictions)
│   ├── fsm-journey.ts            # FSM state machine and compliance monitor
│   ├── swarm-utils.ts            # Helper utilities
│   ├── adapter-hooks.ts          # Lifecycle hooks + matcher-based filtering (v4.12–4.13)
│   ├── skill-composer.ts         # chain/batch/loop/verify meta-operations (v4.12)
│   ├── semantic-search.ts        # BYOE vector store with cosine similarity (v4.12)
│   ├── phase-pipeline.ts         # Multi-phase workflows with approval gates (v4.13)
│   ├── confidence-filter.ts      # Multi-agent result scoring and filtering (v4.13)
│   ├── fan-out.ts                # Parallel agent spawning with pluggable aggregation (v4.13)
│   ├── agent-runtime.ts          # Sandboxed execution with SandboxPolicy, ShellExecutor (v4.14)
│   ├── console-ui.ts             # Interactive terminal dashboard with ANSI TUI (v4.14)
│   ├── strategy-agent.ts         # Meta-orchestrator with AgentPool, WorkloadPartitioner (v4.14)
│   ├── context-throttler.ts       # Prune blackboard keys per-agent scope (v5.3)
│   ├── route-classifier.ts        # Goal routing + FACTUAL_LOOKUP short-circuit (v5.3)
│   ├── partition-planner.ts       # Non-overlapping agent focus areas (v5.3)
│   ├── coverage-gate.ts           # Recursive completeness refinement loop (v5.3)
│   ├── goal-decomposer.ts        # LLM-powered goal → task DAG → parallel execution (v4.15)
│   ├── env-manager.ts            # Promotion chain dev→…→prod, backup/restore (v5.4)
│   ├── circuit-breaker.ts        # CLOSED/OPEN/HALF_OPEN per-adapter; fallbackChain (v5.6.1)
│   ├── telemetry-provider.ts     # ITelemetryProvider BYOT; NullTelemetryProvider; createOtelHooks (v5.7)
│   ├── auth-guardian.ts          # Permission wall; scoreRequest() diagnostic API (v5.8)
│   ├── claim-verifier.ts         # ClaimVerifier: manifest vs audit reconciliation, HMAC receipts (v5.10)
│   ├── mcp-transport-http.ts     # McpStreamableServer: MCP 2025-03-26 Streamable HTTP + resources/prompts (v5.11)
│   ├── model-gateway.ts          # GovernedModelGateway: refusal → fallback → billing lifecycle (v5.13)
│   ├── model-budget.ts           # ModelBudget: per-model USD cost + fallback-credit repricing (v5.13)
│   ├── retry-budget.ts           # RetryBudget: per-request (not per-session) retry accounting (v5.13)
│   ├── effort-policy.ts          # EffortPolicy: governed effort ceilings + justification gating (v5.13)
│   ├── thinking-blocks.ts        # ThinkingBlockManager: cross-model thinking-block handoff (v5.13)
│   ├── owasp-compliance.ts       # OWASP Agentic Top 10 (2026) matrix + verifyOwaspCoverage() (v5.13)
│   ├── claude-hooks.ts           # ClaudeHookBridge: AuthGuardian-gated coding-agent tool calls (v5.14)
│   ├── mcp-elicitation.ts        # StdioElicitationChannel + elicitation ApprovalCallback (v5.14)
│   ├── a2a-server.ts             # A2AServer: agent card + tasks/send — A2A server mode (v5.14)
│   ├── agent-channel.ts          # AgentChannel/AgentDirectory: signed, replay-protected, encrypted inter-agent messages (ASI-07)
│   ├── context-composer.ts       # ContextComposer: token-budgeted, relevance-ranked context packs (v5.15)
│   ├── mcp-tools-context.ts      # context_pack + blackboard_search MCP tools (v5.15)
│   ├── asi/                      # ASI Strict Mode: ProofGate, consensus, receipts, kill switch (v5.16)
│   ├── assurance/                # Adversarial assurance: veto chain, trust ledger, staging, plans, fact checking (v7.1)
│   ├── pq-crypto.ts              # Hybrid Ed25519 + ML-DSA-65 / SLH-DSA signatures (v7.0)
│   └── perpetual/                # Perpetual Runtime: leases, egress, guarded paths, sandbox, sentries, pipeline, self-healing, budget (v5.17)
├── scripts/                      # Python helper scripts (local orchestration only)
│   ├── blackboard.py             # Shared state management with atomic commits
│   ├── swarm_guard.py            # Handoff tax prevention, budget tracking
│   ├── check_permission.py       # AuthGuardian permission checker + active grants
│   ├── validate_token.py         # Token validation
│   ├── revoke_token.py           # Token revocation + TTL cleanup
│   └── context_manager.py        # Layer-3 persistent project context
├── types/
│   ├── agent-adapter.d.ts        # Universal adapter interfaces
│   └── openclaw-core.d.ts        # OpenClaw type stubs
├── references/                   # Deep-dive documentation
│   ├── adapter-system.md
│   ├── auth-guardian.md
│   ├── blackboard-schema.md
│   ├── trust-levels.md
│   └── mcp-roadmap.md
├── examples/                     # Runnable examples (01–06)
│   ├── 01-hello-swarm.ts
│   ├── 02-fsm-pipeline.ts
│   ├── 03-parallel-agents.ts
│   ├── 04-live-swarm.ts
│   └── 05-code-review-swarm.ts
└── data/
    ├── audit_log.jsonl           # HMAC / Ed25519+ML-DSA-65-signed audit trail (local only)
    ├── SYSTEM_PAUSED             # Kill-switch sentinel (pause/resume CLI) — optional
    ├── perpetual/                # Perpetual Runtime keys + verified snapshots — optional
    ├── perpetual_audit.jsonl     # Lease authority decisions — optional
    ├── egress_audit.jsonl        # Egress proxy decisions — optional
    └── pending_changes/          # In-flight atomic change records (WAL)
```
