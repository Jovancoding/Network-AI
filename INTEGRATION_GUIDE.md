# Network-AI Integration Guide

**For technical leads, solutions architects, and engineering teams evaluating or deploying Network-AI in a production environment.**

This guide walks from "we want this" to "it's running in production" — covering discovery, framework mapping, phased rollout, enterprise concerns, and validation.

---

## Table of Contents

1. [Before You Start — Discovery](#1-before-you-start--discovery)
2. [Framework Mapping](#2-framework-mapping)
3. [Primitive Mapping — What Solves What](#3-primitive-mapping--what-solves-what)
4. [Phased Rollout](#4-phased-rollout)
5. [Enterprise Concerns](#5-enterprise-concerns)
6. [Architecture Patterns](#6-architecture-patterns)
7. [Validation Checklist](#7-validation-checklist)
8. [Common Integration Mistakes](#8-common-integration-mistakes)

---

## 1. Before You Start — Discovery

Before touching any code, answer these questions. They determine which adapters you need and which governance primitives are non-negotiable.

### 1.1 Agent Inventory

Document every AI agent or automated process your team currently runs:

| Agent / Process | Language | Framework | Shares State With | Writes To |
|----------------|----------|-----------|-------------------|-----------|
| e.g. "invoice classifier" | Python | LangChain | "approvals bot" | Postgres |
| e.g. "customer triage" | Node | AutoGen | "CRM writer" | Salesforce API |

> **Why this matters:** Each row maps to one or more Network-AI adapters. Agents that share state with others are your highest-risk race condition points.

### 1.2 Race Condition Audit

For each pair of agents that write to the same resource, ask:

- Can both agents run at the same time?
- What happens if Agent A's write is overwritten by Agent B before Agent A reads it back?
- Is there any locking or retry logic today?

If the answer to the first question is "yes" and the second is "data loss / wrong decision / double spend" — that's a `LockedBlackboard` candidate.

### 1.3 Budget and Cost Exposure

- Do you have per-agent token limits today?
- Can a single runaway agent exhaust your OpenAI / Anthropic budget?
- Do you have hard cut-offs or just alerts?

Network-AI's `FederatedBudget` enforces hard ceilings. If you have no ceiling today, this is your first priority.

### 1.4 Compliance and Audit Requirements

- Does your industry require audit trails for automated decisions (GDPR, SOC 2, HIPAA, PCI-DSS)?
- Do you need to prove *which agent* made *which decision* and *when*?
- Are there regulatory rules about which systems an AI agent may access?

Answers drive `AuthGuardian` configuration and audit log retention policy.

---

## 2. Framework Mapping

Network-AI ships 33 adapters. Map your existing agents to the right one:

| Your Stack | Network-AI Adapter | Notes |
|-----------|-------------------|-------|
| LangChain (JS/TS) | `LangChainAdapter` | Supports Runnables, chains, agents |
| LangGraph | `LangGraphAdapter` | Compiled StateGraph execution |
| AutoGen / AG2 | `AutoGenAdapter` | Supports `.run()` and `.generateReply()` |
| CrewAI | `CrewAIAdapter` | Individual agents and full crew objects |
| OpenAI Assistants | `OpenAIAssistantsAdapter` | Thread management included |
| OpenAI Agents SDK | `OpenAIAgentsAdapter` | Tool use, handoffs, guardrails |
| LlamaIndex | `LlamaIndexAdapter` | Query engines, chat engines, agent runners |
| Semantic Kernel | `SemanticKernelAdapter` | Microsoft SK kernels, functions, planners |
| Haystack | `HaystackAdapter` | Pipelines, agents, components |
| DSPy | `DSPyAdapter` | Modules, programs, predictors |
| Agno (ex-Phidata) | `AgnoAdapter` | Agents, teams, functions |
| MCP tools | `McpAdapter` | Tool serving and discovery |
| OpenClaw / Clawdbot / Moltbot | `OpenClawAdapter` | Native skill execution via `callSkill` |
| A2A protocol | `A2AAdapter` | Agent-to-Agent protocol interop |
| OpenAI Codex CLI | `CodexAdapter` | Codex CLI task execution |
| MiniMax | `MiniMaxAdapter` | MiniMax chat completions (M2.5) |
| NVIDIA NemoClaw | `NemoClawAdapter` | Sandboxed agent execution via OpenShell 0.1.12 to 0.1.14, see [below](#nvidia-openshell-sandboxes) |
| APS delegation chains | `APSAdapter` | Delegation-chain trust mapping for AuthGuardian |
| GitHub Copilot | `CopilotAdapter` | Code generate/review/explain/fix/test/refactor/chat |
| Anthropic Computer Use | `AnthropicComputerUseAdapter` | Screenshot/click/type/scroll browser automation |
| Google Vertex AI / Gemini | `VertexAIAdapter` | Function calling, multi-modal (text+image) |
| Google Gemini (Developer API) | `GeminiAdapter` | Gemini 2.5 models, system instructions, thinking budgets (BYOC or `GEMINI_API_KEY`) |
| OpenAI Responses API | `OpenAIResponsesAdapter` | Assistants successor — reasoning effort, instructions (BYOC or `OPENAI_API_KEY`) |
| Claude Agent SDK | `ClaudeAgentSDKAdapter` | Full agentic loops (tools, file edits) as swarm agents (BYOC `query`) |
| Pydantic AI | `PydanticAIAdapter` | Structured output with validation, deps injection |
| Browser automation | `BrowserAgentAdapter` | Playwright/Puppeteer/CDP browser control |
| NousResearch Hermes / OpenAI-compatible | `HermesAdapter` | Ollama, Together AI, Fireworks, llama.cpp |
| Hierarchical multi-orchestrator | `OrchestratorAdapter` | Nested orchestrator coordination |
| RLM-compatible HTTP endpoint | `RLMAdapter` | Recursive Language Model servers (arxiv 2512.24601); BYOC client |
| **Anything else** | `CustomAdapter` | Wrap any async function or HTTP endpoint |

### Nvidia OpenShell sandboxes

`NemoClawAdapter` runs each agent in an OpenShell sandbox. You need a running OpenShell gateway and `openshell` on `PATH`. The tests run with OpenShell 0.1.12 and 0.1.14.

```typescript
const adapter = new NemoClawAdapter();
await adapter.initialize({});
adapter.registerSandboxAgent('analyst', {
  sandboxName: 'analyst',
  sandboxImage: 'registry.example.com/analyst:1.4',
  command: 'python3 /app/analyze.py',
  filesystem: { readOnly: ['/app'] },
  policies: [NemoClawAdapter.nvidiaPolicy(['/usr/bin/python3*'])],
  env: { NVIDIA_API_KEY: process.env.NVIDIA_API_KEY ?? '' },
});
```

- **Network rules** are given when the sandbox is created, so there is no moment without them. A sandbox that exists already gets them before the agent runs, also when another program changed or replaced it since the last run. If the adapter can't confirm that they are in force, the agent does not run. The same goes for a gateway with a global policy, which replaces the rules of every sandbox. `policies: []` allows no network, and is the right choice for an agent that needs none. If you leave out both `policies` and `filesystem`, the adapter sets no rules: a new sandbox gets the policy from `OPENSHELL_SANDBOX_POLICY`, from its image, or OpenShell's default (no network), and an existing sandbox keeps whatever it has. With `filesystem` alone, no network is allowed.
- **Every rule names its programs** in `binaries`, with full paths in the sandbox. OpenShell lets nothing through otherwise, so the adapter refuses such a rule. It also refuses `tls: 'skip'` together with a request protocol, because OpenShell could not see the requests.
- **Requests outside the rules are refused.** OpenShell only logs them unless a rule says `enforcement: 'enforce'`; the adapter adds that. Write `'audit'` to only log.
- **Folders:** the agent may read the system folders and use its working directory and `/tmp`. Add others, such as `/app`, with `filesystem`.
- **Secrets** in `env` stay out of the list of running programs when the adapter creates the sandbox. For a sandbox that exists already, and for `execInSandbox`, OpenShell takes them only as arguments, which other users of the same computer may see. The blackboard snapshot and the handoff are always passed that way.
- **Agents that share a sandbox** need the same `policies` and `filesystem`. They also see the `env` of the agent whose run created it, so give agents with different secrets their own sandboxes.
- **Time limit:** after `timeoutMs` (60 seconds by default) the adapter stops waiting, but OpenShell does not end the program in the sandbox. `destroySandbox` does.
- **Your own executor** receives the arguments of the `openshell` program, for example `sandbox`, `['exec', '--name', 'analyst', …]`. The file after `--policy` exists only until your executor returns.

### No matching framework?

Use `CustomAdapter`. Any async function becomes a governed agent in three lines:

```typescript
import { CustomAdapter } from 'network-ai';

const adapter = new CustomAdapter();
adapter.registerHandler('my-agent', async (payload) => {
  // your existing logic here — unchanged
  return { result: '...' };
});
```

This is the recommended entry point for **legacy systems**, **internal microservices**, and **REST APIs** — you do not need to rewrite anything.

---

## 3. Primitive Mapping — What Solves What

Match your problem to the Network-AI primitive:

| Problem | Primitive | How |
|---------|-----------|-----|
| Two agents overwriting each other's data | `LockedBlackboard` | Atomic `propose → validate → commit` with file-system mutex |
| Agent overspending token budget | `FederatedBudget` | Per-agent ceiling; hard cut-off on overspend |
| Agent accessing a resource it shouldn't | `AuthGuardian` + `SecureTokenManager` | HMAC / Ed25519+ML-DSA-65-signed scoped tokens required at every sensitive operation |
| No audit trail for automated decisions | Audit log (`data/audit_log.jsonl`) | Cryptographic HMAC / Ed25519+ML-DSA-65-signed chain, every write recorded |
| Agent running out of turn / taking too many actions | `ComplianceMonitor` | TOOL_ABUSE, TURN_TAKING, RESPONSE_TIMEOUT, JOURNEY_TIMEOUT detected in real time |
| Workflow needs defined states (e.g. INTAKE → REVIEW → APPROVE) | `JourneyFSM` | State machine gates which agents may act in which states |
| Content safety / hallucination in agent outputs | `QualityGateAgent` + `BlackboardValidator` | Two-layer validation before output enters the blackboard |
| Race conditions in parallel agent writes | `LockedBlackboard` with `priority-wins` | Higher-priority agents preempt lower-priority writes on conflict |
| Need to expose all tools to an AI via MCP | `McpSseServer` + `network-ai-server` | HTTP/SSE server at `GET /sse`, `POST /mcp`, `GET /tools` |
| Runtime AI control of the orchestrator | `ControlMcpTools` | AI can read/set config, spawn/stop agents, drive FSM transitions |
| Agents lose project context between sessions | `ProjectContextManager` (`context_manager.py`) | Persistent Layer-3 JSON file injected into every agent's system prompt |
| Agents must run for days but stay stoppable | `LeaseAuthority` + `LeaseGuard` (Perpetual Runtime) | Operator-signed, renewable leases; revoke/pause/expiry halts the run without agent cooperation |
| Agents must not change their own limits | `GuardedPaths` | Governance files and keys need a single-use operator-signed approval of the exact content |
| Agents must not hold API or payment credentials | `EgressProxy` | Credentials injected per route in a separate process; per-request and per-run payment caps |
| Agents improve their own code | `ImprovementPipeline` | Static checks → sandbox tests → multi-family consensus → signed receipt bound to the patch |

---

## 4. Phased Rollout

Do not try to enable everything at once. This is the recommended sequence for a zero-disruption integration:

### Phase 1 — Wrap (Day 1–3)

**Goal:** Get your existing agents running inside Network-AI without changing their behaviour.

1. `npm install network-ai`
2. Wrap each agent in the matching adapter (see §2)
3. Register all adapters with `AdapterRegistry`
4. Replace direct agent calls with `registry.executeAgent(...)` or `orchestrator.execute(...)`
5. Run `npm run demo -- --08` to verify the framework itself is healthy in your environment

**Nothing changes behaviourally yet.** This phase is purely structural.

```typescript
import { createSwarmOrchestrator, CustomAdapter } from 'network-ai';

const orchestrator = createSwarmOrchestrator({ swarmName: 'acme-swarm' });
const adapter = new CustomAdapter();

// Wrap your existing function — unchanged
adapter.registerHandler('invoice-classifier', async (payload) => {
  return await yourExistingClassifier(payload.params);
});

await orchestrator.addAdapter(adapter);
```

---

### Phase 2 — Shared State (Day 3–7)

**Goal:** Replace ad-hoc shared resources (databases, files, in-memory objects) with the blackboard.

1. Identify all keys agents share (from your §1.1 audit)
2. Introduce `SharedBlackboard` for low-contention data
3. Introduce `LockedBlackboard` for any key that two or more agents write to concurrently

```typescript
import { LockedBlackboard } from 'network-ai';

const board = new LockedBlackboard('.', { conflictResolution: 'priority-wins' });

// Atomic write — no other agent can interfere during this operation
const changeId = board.proposeChange('account:balance', newBalance, 'payment-agent');
board.validateChange(changeId);
board.commitChange(changeId);
```

> **Migration tip:** Start by shadowing — write to both your existing DB and the blackboard simultaneously. Once you're confident they match, remove the DB writes.

---

### Phase 3 — Budget Enforcement (Day 7–10)

**Goal:** Add hard token ceilings so no single agent can exhaust your LLM budget.

```typescript
import { FederatedBudget } from 'network-ai/lib/federated-budget';

const budget = new FederatedBudget({
  pools: {
    'classifier':   { ceiling: 50_000  },  // tokens per run
    'summarizer':   { ceiling: 100_000 },
    'orchestrator': { ceiling: 200_000 },
  }
});

// Check before each LLM call
const check = budget.canSpend('classifier', estimatedTokens);
if (!check.allowed) throw new Error(`Budget ceiling reached: ${check.reason}`);

// Record actual spend after
budget.recordSpend('classifier', actualTokens);
```

Map your cost centers to pool names. Budget state persists across agent runs.

---

### Phase 4 — Access Control (Day 10–14)

**Goal:** Gate access to sensitive APIs and resources behind cryptographically signed tokens.

1. Define your resources and risk levels (see `references/auth-guardian.md`)
2. Map your agents to trust levels (see `references/trust-levels.md`)
3. Replace direct API calls with `AuthGuardian`-gated calls

```typescript
import { AuthGuardian, SecureTokenManager } from 'network-ai';

const guardian = new AuthGuardian();
const tokenManager = new SecureTokenManager(process.env.HMAC_SECRET!);

// Agent requests access with a justification
const request = await guardian.requestPermission({
  agentId: 'payment-agent',
  resource: 'PAYMENTS',
  action: 'write',
  justification: 'Processing approved invoice #INV-2847 per workflow step 3',
  trustLevel: 0.8,
});

if (request.approved) {
  const token = tokenManager.createToken('payment-agent', ['PAYMENTS:write'], 300);
  // pass token to downstream call
}
```

**IAM integration:** The token payload (agentId, permissions, expiry) can be forwarded as a JWT claim to your existing IAM layer. Network-AI does not replace your IAM — it sits in front of it as a pre-authorization layer.

---

### Phase 5 — Governance and FSM (Day 14–21)

**Goal:** Define explicit workflow states so agents can only act when the system is in the right state.

```typescript
import { JourneyFSM, WORKFLOW_STATES } from 'network-ai';

const fsm = new JourneyFSM({
  agentId: 'workflow',
  journeyId: 'invoice-processing',
  transitions: [
    { from: 'INTAKE',   to: 'ANALYZE',  allowedAgents: ['intake-agent']  },
    { from: 'ANALYZE',  to: 'APPROVE',  allowedAgents: ['analyst-agent'] },
    { from: 'APPROVE',  to: 'EXECUTE',  allowedAgents: ['approver-agent'] },
    { from: 'EXECUTE',  to: 'DELIVER',  allowedAgents: ['payment-agent'] },
  ]
});

// Before any agent acts, check the FSM
const canAct = fsm.canTransition(currentState, nextState, agentId);
```

Add `ComplianceMonitor` to detect violations in real time without blocking the main thread:

```typescript
import { ComplianceMonitor } from 'network-ai';

const monitor = new ComplianceMonitor(fsm, {
  maxActionsPerTurn: 5,
  responseTimeoutMs: 30_000,
  journeyTimeoutMs: 300_000,
});
monitor.start(1_000); // poll every second
```

It runs inside your program, so it cannot look while an agent keeps that program busy. For agents that you do not trust, also run a monitor as a program of its own and let its silence count as an alarm: see [Monitors that stop](docs/governance.md#monitors-that-stop).

---

### Phase 6 — Observability and MCP (Day 21+)

**Goal:** Expose everything to your monitoring stack and optionally give your AI models control-plane access.

Start the MCP server (exposes 20+ tools via SSE/JSON-RPC):

```bash
npx -y -p network-ai@13.0.0 network-ai-server --port 3001 --audit-log data/audit_log.jsonl --ceiling 500000
```

Connect your AI model to `http://localhost:3001/sse` — it can now:
- Read and write live config (`config_get`, `config_set`)
- Spawn and stop agents (`agent_spawn`, `agent_stop`)
- Drive FSM transitions (`fsm_transition`)
- Query the audit log (`audit_query`, `audit_tail`)
- Check and top up budgets (`budget_status`, `budget_spend`)

---

### Phase 7 — Multi-Environment Promotion (v5.4.0+)

**Goal:** Promote validated config from dev → staging → production through gate-enforced checkpoints.

```bash
# Initialise the full environment chain in one command
npx -y network-ai@13.0.0 env init --all

# After validating in dev, promote config to st (auto-gate — no approval needed)
npx -y network-ai@13.0.0 env promote --from dev --to st

# Review differences before promoting further
npx -y network-ai@13.0.0 env diff --from st --to sit

# preprod requires a human confirmation
npx -y network-ai@13.0.0 env promote --from sit --to qa
npx -y network-ai@13.0.0 env promote --from qa --to preprod --confirmed-by "jane.doe"

# prod requires an approval token
npx -y network-ai@13.0.0 env promote --from preprod --to prod --approved-by "security-board"
```

**Backup and rollback:**

```bash
# Create a named backup before a risky change
npx -y network-ai@13.0.0 env backup create --env prod

# List available backups
npx -y network-ai@13.0.0 env backup list --env prod

# Roll back to the latest backup
npx -y network-ai@13.0.0 env backup restore --env prod --latest
```

**From TypeScript:**

```typescript
import { EnvironmentManager } from 'network-ai';

const mgr = new EnvironmentManager('.');
await mgr.initAll();

// Promote config files only (live state never promotes)
const result = await mgr.promote('dev', 'st');
console.log(result.copiedFiles);   // ['trust_levels.json', 'budget_ceilings.json']

// Auto-backup destination before overwriting
const backup = await mgr.backup('st');
console.log(backup.id);            // '2026-05-10T12-00-00-000Z'

// Diff two envs
const diff = await mgr.diff('dev', 'prod');
for (const f of diff.files) {
  console.log(f.file, f.status, f.changedKeys);
}
```

**Source protection** — lock agents inside `data/<env>/`:

```typescript
import { AgentRuntime, SandboxPolicy } from 'network-ai';

const policy: SandboxPolicy = {
  allowedCommands: [],
  allowedPaths: ['data/dev/'],
  sourceProtection: true,
  env: 'dev',
};

const runtime = new AgentRuntime({ policy });
```

Any `FileAccessor.read/write/list` call outside `data/dev/` will throw `SourceProtectionError` and be caught as `{ success: false, error: '...' }`.

---

### Phase 8 — Long-Running Agents Under Human Control (v5.17.0+, opt-in)

**Goal:** Let a swarm run indefinitely, improve itself, and spend within limits — while an operator can always stop it.

Adopt it in this order; each step is useful on its own:

1. **Leases and the stop button.** Generate keys and sign a renewal policy on an operator machine, then run the authority as its own process:

   ```bash
   network-ai perpetual keygen operator && network-ai perpetual keygen authority
   network-ai perpetual sign-policy policy.json --key data/perpetual/keys/operator.key --out policy.signed.json
   network-ai perpetual authority --operator-pub data/perpetual/keys/operator.pub \
     --authority-key data/perpetual/keys/authority.key --policy policy.signed.json \
     --state data/perpetual/authority.state.json --state-init   # drop --state-init after the first start
   ```

   `--state` keeps revocations, the stop latch, pause, and spend across authority restarts; without it a restart forgets them.

   In the agent process, start a `LeaseGuard` and pass it to `AgentRuntime`, `GovernedModelGateway`, and `LockedBlackboard` via the `lease` option. `network-ai perpetual pause | revoke` now stops the run within one poll interval; if the authority is unreachable the run halts when the lease expires.

2. **Egress through the proxy.** Move upstream credentials into a routes file (by environment-variable name) and run `network-ai perpetual proxy`. Agents call `http://127.0.0.1:4711/<route>/...` with the `X-Network-AI-Lease` header (`encodeLeaseHeader(guard.currentLease)`); mark payment routes `financial` to cap amounts.

3. **Guarded paths.** Construct `GuardedPaths` with the operator public key and pass it as `guarded` to `AgentRuntime` and `LockedBlackboard`. Approve an individual governance change with `network-ai perpetual sign-guarded` and `guarded.approve(approval)`.

4. **Sandbox.** Configure `sandbox: { runner: new ContainerSandboxRunner({ image, egressNetwork }) }` on `AgentRuntime` so commands run in disposable gVisor containers with network only through the proxy.

5. **Sentries.** Give each sentry its own secret (`NETWORK_AI_LEASE_SENTRY_SECRET_<ID>`), set `stopWhen.sentryQuorum` in the policy, and run `network-ai perpetual sentry --id <id> --audit-log ...` on a host the agents cannot reach.

6. **Self-improvement, self-healing, budget.** Run `ImprovementPipeline` outside the agent process for patches; wire `SelfHealer.health()` and `BudgetBalancer.spend()` into the `LeaseGuard` heartbeat so a failing canary or an exhausted budget stops renewal.

   An exit code alone does not prove that tests ran: code that ends the process early also gives 0. So a patch in `autoPaths` is only approved without a person when the output shows passed tests. The pipeline knows the summaries of common test programs (`go test` needs `-v`); for others, give a pattern. Set `atLeast` near the real number of your tests, and add tests that the agent never sees:

   ```typescript
   sandbox: {
     runner, testArgv: ['npm', 'test'],
     proof: { atLeast: 240 },                       // or { passed: /(\d+) checks passed/, atLeast: 240 }
     hiddenTests: {                                 // kept outside the project, run after the patch is in place
       files: [{ path: 'hidden/orders.test.js', content: readFileSync('/srv/hidden/orders.test.js', 'utf8') }],
       testArgv: ['node', '--test', 'hidden/orders.test.js'],
       proof: { atLeast: 12 },
     },
   }
   ```

   The agent only hears whether the hidden tests passed; `onEvent` gets the details, so do not show those to the agent. The code of the patch runs in the same program as the tests, so a clever patch could still read them or print a false summary. Keep the consensus, and look at a patch yourself now and then.

```typescript
import { LeaseGuard, HttpLeaseTransport, GuardedPaths, AgentRuntime, readPublicKey } from 'network-ai';

const guard = new LeaseGuard({
  runId: 'invoice-swarm',
  authorityPublicKey: readPublicKey('authority.pub'),
  transport: new HttpLeaseTransport('http://127.0.0.1:4710', process.env.NETWORK_AI_LEASE_RUNNER_SECRET!),
  halt: haltCoordinator,
});
await guard.start();

const guarded = new GuardedPaths({ operatorPublicKey: readPublicKey('operator.pub') });
const runtime = new AgentRuntime({ policy: { basePath: '.', allowedCommands: ['npm test', 'npm run *'] }, lease: guard, guarded });
```

Keep the operator private key off the agent hosts, and run the authority, proxy, and sentries where agents cannot write or signal — the guarantees depend on it.

### Phase 9 — Untrusted Agents and Agent-to-Agent Traffic (v7.x, opt-in)

**Goal:** Assume an agent may lie, sabotage, or be impersonated, and keep that from reaching shared state or other agents.

1. **Post-quantum keys.** From 7.0 every signing key is hybrid (Ed25519 + ML-DSA-65). Regenerate 6.x keys with `network-ai perpetual keygen`, or migrate them with `network-ai perpetual rotate`.
2. **Veto at commit.** Give each agent a credential from `AgentIdentityIssuer`, attach an `AssuranceGate` (sentry detectors, quality validator, cross-vendor consensus, random reviewer), and construct `LockedBlackboard({ assurance, identity })`. Agents then write with `proposeAs(credential, …)` and nothing commits without a receipt.
3. **Check what agents claim.** Pass a `FactChecker` to `QualityGateAgent({ factCheck: { checker, ledger } })` or add `factCheck()` to the veto chain; results that contradict your sources are rejected and cost the agent trust in the `TrustLedger`.
4. **Secure agent-to-agent messages.** Generate keys per agent (`generateAgentKeys`), sign each agent's key card with the orchestrator key (`signAgentKeyCard`) into an `AgentDirectory`, and send through `AgentChannel` (messages are encrypted and receivers refuse plaintext by default since 8.0; call `rotatePrekey()` / `currentPrekey()` on each agent's channel for forward secrecy; `requireEncryption: false` only for senders that cannot be upgraded — see [MIGRATION-8.0.md](MIGRATION-8.0.md)). Between hosts, give `SwarmTransportServer` and `SwarmTransportClient` a `channel` instead of a shared secret; they exchange prekeys automatically.
5. **Persist what must survive a restart.** Save `exportState()` from `TrustLedger`, `AgentIdentityIssuer`, `AuthorizationVerifier`, `DelayedFinality`, `AgentDirectory`, and `AgentChannel` where agents cannot write, and `restoreState()` at startup.

Keep the orchestrator key that signs credentials and key cards out of agent processes.

---

## 5. Enterprise Concerns

### Authentication & IAM

Network-AI does **not** require or replace an external IAM system. `AuthGuardian` operates as a **pre-authorization layer**:

```
AI Agent → AuthGuardian (justification scoring) → your IAM (final auth) → resource
```

The HMAC secret (`HMAC_SECRET` env var) should be rotated on the same schedule as your other API keys and stored in your secret manager (AWS Secrets Manager, Azure Key Vault, HashiCorp Vault). Alternatively, use `algorithm: 'ed25519+ml-dsa-65'` for asymmetric, post-quantum signing — no shared secret required (`'ed25519'` alone is refused unless `NETWORK_AI_PQ_LEGACY=allow`).

### Audit Log Retention

The audit log at `data/audit_log.jsonl` is a HMAC / Ed25519+ML-DSA-65-signed append-only chain. Each entry contains: timestamp, agentId, eventType, resource, outcome, and a chain signature.

- **GDPR / right to erasure:** Entries are immutable by design. If data subject erasure applies, store identifying data outside the log and reference only pseudonymized agent IDs inside it.
- **Retention:** Rotate files using your standard log rotation tooling (logrotate, Fluentd, etc.). The chain continues across files — verification just needs the previous file's last hash.
- **SIEM integration:** Stream `audit_log.jsonl` to Splunk, Datadog, or Elastic via the `audit_tail` MCP tool or a simple `tail -F` feed.

### Air-Gapped / On-Prem Deployment

Network-AI has **zero required external network calls**. All operations (blackboard, FSM, compliance, budget, tokens, audit) run entirely on-premises:

- No telemetry, no call-home, no cloud dependency
- LLM calls only happen if *you* add an adapter that calls an LLM — e.g. `OpenAIAssistantsAdapter` will call `api.openai.com`, but this is your explicit choice
- The MCP server (`network-ai-server`) binds to localhost by default; deploy behind your internal API gateway to expose it to your agent fleet

### Multi-Tenant Deployments

Isolate tenants by:
1. **Separate blackboard roots** — each tenant gets their own directory path passed to `LockedBlackboard(tenantPath)`
2. **Separate budget pools** — prefix pool names with tenant ID: `tenant-abc:classifier`
3. **Separate HMAC secrets / hybrid Ed25519+ML-DSA-65 keypairs** — one `SecureTokenManager` instance per tenant
4. **Namespace scoping** — use consistent key prefixes in the blackboard (e.g. `tenant-abc:invoice:42`)

### Scaling

Network-AI is a **single-process orchestrator** by design — it does not require a broker, queue, or service mesh. For horizontal scaling:

- **Shared `LockedBlackboard`:** Point multiple instances at the same directory on a shared volume (NFS, EFS, Azure Files). File-system mutexes work across processes on the same mount.
- **Independent budget tracking:** Each instance tracks its own pool. Use a sidecar or the `audit_tail` MCP tool to aggregate spend across instances.
- **FSM per workflow:** One `JourneyFSM` per workflow instance, not per process. FSM state persists to the blackboard, so any process can resume an interrupted journey.

---

## 6. Architecture Patterns

### Pattern A — Sidecar (Minimal Disruption)

Keep your existing agent orchestration. Add Network-AI only for coordination, safety, and audit on the shared state layer.

```
[Existing LangChain agent] ──writes──▶ [LockedBlackboard] ◀──reads── [Existing AutoGen agent]
                                              │
                                       [Audit log]
                                       [Budget tracking]
```

No changes to your agent code. Network-AI wraps the shared resource only.

---

### Pattern B — Full Orchestrator

Network-AI owns the entire agent lifecycle. All agents run through the adapter registry.

```
User request
     │
     ▼
SwarmOrchestrator
     │
     ├──▶ AuthGuardian (permission check)
     ├──▶ JourneyFSM (state gate)
     ├──▶ FederatedBudget (cost check)
     │
     ├──▶ LangChainAdapter ──▶ your LangChain agent
     ├──▶ AutoGenAdapter   ──▶ your AutoGen agent
     └──▶ CustomAdapter    ──▶ your existing functions
```

---

### Pattern C — MCP Control Plane

Your AI model connects to `network-ai-server` via SSE and drives the whole system through MCP tools — no hand-coded orchestration logic at all.

```
AI Model (Claude / GPT-4o)
     │  SSE/JSON-RPC
     ▼
network-ai-server (port 3001)
     │
     ├── ControlMcpTools   (spawn agents, drive FSM, set config)
     ├── ExtendedMcpTools  (budget, tokens, audit)
     └── BlackboardMCPTools (read/write blackboard)
```

---

## 7. Validation Checklist

Run these before declaring the integration production-ready:

### Functional

- [ ] All agents execute via the adapter registry without errors
- [ ] `npx ts-node test-standalone.ts` — 88 core tests pass
- [ ] `npx ts-node test-security.ts` — 34 security tests pass
- [ ] `npx ts-node test-adapters.ts` — 271 adapter tests pass
- [ ] `npx ts-node test-phase4.ts` — 147 behavioral tests pass
- [ ] `npx ts-node test-qa.ts` — 67 QA orchestrator tests pass
- [ ] `npx ts-node test-phase7.ts` — 94 Phase 7 tests pass (hooks, flow control, composer, semantic search)
- [ ] `npm run test:all` — all 10,045 tests pass across 74 suites
- [ ] `npm run demo -- --08` runs to completion in < 10 seconds

### Race Condition Safety

- [ ] Two agents can write to the same blackboard key concurrently without data loss
- [ ] `LockedBlackboard.validateChange()` rejects a stale change after a conflict
- [ ] `priority-wins` correctly overwrites a lower-priority pending write

### Budget Enforcement

- [ ] Spending past the ceiling throws / returns `allowed: false`
- [ ] Budget state persists across process restart
- [ ] Per-agent pools are independent (overspending in pool A does not affect pool B)

### Access Control

- [ ] A token issued by `SecureTokenManager` validates correctly
- [ ] An expired token is rejected
- [ ] A token with insufficient scope is rejected at the `AuthGuardian` gate
- [ ] `--active-grants` shows the correct active token set

### Compliance

- [ ] `ComplianceMonitor` fires `TOOL_ABUSE` after the configured action threshold
- [ ] `RESPONSE_TIMEOUT` fires when an agent exceeds the timeout window
- [ ] `JOURNEY_TIMEOUT` fires when the overall journey exceeds its ceiling
- [ ] FSM blocks a transition attempted by an unauthorized agent

### Audit

- [ ] Every blackboard write produces a signed entry in `audit_log.jsonl`
- [ ] `audit_query` returns filtered results correctly
- [ ] The audit chain signature is intact after N entries (run the chain verifier)

### Perpetual Runtime (if enabled)

- [ ] `network-ai perpetual revoke <runId>` halts the run without any agent action
- [ ] Stopping the authority process halts the run within one lease period
- [ ] An agent write to a guarded path without an operator approval is refused
- [ ] Requests outside the lease scope, or above a financial limit, get 403 from the proxy
- [ ] Two sentries are needed to stop renewal when `sentryQuorum` is 2
- [ ] `npx ts-node test-perpetual.ts` and `npx ts-node test-perpetual-safety.ts` pass
- [ ] (v6.0.0, autonomous or high-risk runs) `network-ai perpetual doctor` passes on every control-plane host; revoking at one of k authorities halts the run; a lapsed human checkpoint stops renewal; a decoy credential revokes every run; a modified agent image cannot renew; `test-perpetual-phase5.ts` and `test-perpetual-fuzz.ts` pass. Follow [docs/hardened-deployment.md](docs/hardened-deployment.md)
- [ ] (v7.2.0) The authority runs with `--state`; a run revoked before an authority restart is still revoked after it

### Untrusted agents and agent-to-agent traffic (if enabled)

- [ ] A blackboard write without an assurance receipt, or from a plain `propose()` name, is refused
- [ ] A result that contradicts your sources is rejected by the quality gate or veto chain
- [ ] A message changed in transit, replayed, sent under another agent's name, or from a revoked agent is refused by `AgentChannel`
- [ ] Messages never show their content on the wire; no channel sets `requireEncryption: false` (or each one has an owner and a removal date), and `onEvent` reports any plaintext still sent or received there
- [ ] With prekeys in use, messages carry a `kemKeyId` and a restarted agent publishes a new prekey

---

## 8. Common Integration Mistakes

| Mistake | Consequence | Fix |
|---------|-------------|-----|
| Using `SharedBlackboard` for concurrent writes | Race conditions / data loss | Use `LockedBlackboard` for any key two agents write to |
| Not committing the lock file (`package-lock.json`) | CI `npm ci` fails on Node version mismatch | Always commit `package-lock.json` after version bumps |
| Not including `socket.json` in `package.json` `files` | Socket.dev ignores aren't shipped; supply chain score drops | Add `socket.json` to the `files` array |
| Hardcoded agent IDs in trust level config | Agent added later gets default 0.5 trust and is silently denied | Maintain a central trust registry; register new agents before deploying |
| One `FederatedBudget` pool shared by all agents | One runaway agent exhausts budget for everyone | One pool per agent or per role |
| FSM with no timeout | Stuck workflow holds locks indefinitely | Always set `timeoutMs` on states that involve external calls |
| Storing PII as blackboard keys | Audit log contains PII in plain text | Use pseudonymised keys; store PII in a separate encrypted store |
| Running `network-ai-server` on `0.0.0.0` in production | MCP control plane is publicly accessible | Bind to localhost and expose via authenticated internal API gateway only |
| Running the Perpetual Runtime authority or proxy on the agents' host with write access | Agents can stop or bypass their own control plane | Separate host/user for authority, proxy, sentries; agents sandboxed with network only via the proxy |

---

## Further Reading

| Document | What It Covers |
|----------|---------------|
| [QUICKSTART.md](QUICKSTART.md) | Get running in 5 minutes |
| [QUICKSTART.md § CLI](QUICKSTART.md) | CLI reference — bb, auth, budget, audit, env, perpetual commands |
| [references/adapter-system.md](references/adapter-system.md) | All 33 adapters with code examples |
| [references/trust-levels.md](references/trust-levels.md) | Trust scoring formula and agent roles |
| [references/auth-guardian.md](references/auth-guardian.md) | Permission system, justification scoring, token lifecycle |
| [references/blackboard-schema.md](references/blackboard-schema.md) | Blackboard key conventions and namespacing |
| [references/mcp-roadmap.md](references/mcp-roadmap.md) | MCP server tools reference |
| [docs/hardened-deployment.md](docs/hardened-deployment.md) | Hardened production deployment of the Perpetual Runtime: keys, posture gate, durable state, attestation, drills |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Adversaries, trust boundaries, non-goals |
| [examples/README.md](examples/README.md) | All runnable demos |
| [CHANGELOG.md](CHANGELOG.md) | Full version history |

---

*Network-AI v7.4.1 · MIT License · https://github.com/Jovancoding/Network-AI*
