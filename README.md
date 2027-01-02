# Network-AI

**TypeScript/Node.js multi-agent orchestrator — shared state, guardrails, budgets, and cross-framework coordination**

[![Website](https://img.shields.io/badge/website-network--ai.org-4b9df2?style=flat&logo=web&logoColor=white)](https://network-ai.org/)
[![CI](https://github.com/Jovancoding/Network-AI/actions/workflows/ci.yml/badge.svg)](https://github.com/Jovancoding/Network-AI/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Jovancoding/Network-AI/actions/workflows/codeql.yml/badge.svg)](https://github.com/Jovancoding/Network-AI/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/badge/release-v13.0.0-blue.svg)](https://github.com/Jovancoding/Network-AI/releases)
[![npm](https://img.shields.io/npm/dw/network-ai.svg?label=npm%20downloads)](https://www.npmjs.com/package/network-ai)
[![Tests](https://img.shields.io/badge/tests-10045%20passing-brightgreen.svg)](#testing)
[![Adapters](https://img.shields.io/badge/frameworks-32%20supported-blueviolet.svg)](#adapter-system)
[![License](https://img.shields.io/badge/license-MIT-brightgreen.svg)](LICENSE)
[![Socket](https://socket.dev/api/badge/npm/package/network-ai)](https://socket.dev/npm/package/network-ai/overview)
[![Node.js](https://img.shields.io/badge/node-%3E%3D20.19.0-brightgreen.svg)](https://nodejs.org)
[![TypeScript](https://img.shields.io/badge/TypeScript-6.x-3178C6.svg)](https://typescriptlang.org)
[![ClawHub](https://img.shields.io/badge/ClawHub-network--ai-orange.svg)](https://clawhub.ai/jovancoding/network-ai)
[![Integration Guide](https://img.shields.io/badge/docs-integration%20guide-informational.svg)](INTEGRATION_GUIDE.md)
[![Sponsor](https://img.shields.io/badge/sponsor-support%20the%20project-f15bb5.svg)](https://github.com/sponsors/Jovancoding)
[![Discord](https://img.shields.io/badge/Discord-Join%20Community-5865F2?logo=discord&logoColor=white)](https://discord.gg/Cab5vAxc86)
[![Glama](https://glama.ai/mcp/servers/Jovancoding/network-ai/badges/score.svg)](https://glama.ai/mcp/servers/Jovancoding/network-ai)

<p align="center">
  <img src="assets/demo.svg" alt="Network-AI control-plane demo — atomic blackboard, priority preemption, AuthGuardian, FSM governance" width="720">
</p>

<p align="center">
  <b>If Network-AI is useful to you, consider <a href="https://github.com/Jovancoding/Network-AI">giving it a star ⭐</a> — it helps others find the project.</b>
</p>

## 🚀 Start with one message

Open your project in Claude Code, Codex, or Gemini CLI, and paste this:

```text
Set up Network-AI in this project. Use curl to download https://raw.githubusercontent.com/Jovancoding/Network-AI/v13.0.0/docs/agent-setup.md, read all of it, and follow it. Show me the plan first and change nothing until I say go.
```

1. Your agent looks at what is installed and shows you a short plan: what it installs, which settings it changes, and how to undo it.
2. You say **go**.
3. It sets everything up, checks it, and shows you one refused command as proof.

From then on, the usual commands that delete folders, force-push, or throw away uncommitted work are refused, every checked call is logged on your computer, and your agent has shared notes, budgets, and an audit log. This catches accidents; it is not a sandbox. You can read [the guide your agent follows](docs/agent-setup.md) first. Needs Node.js 20.19 or later.

---

Network-AI is a TypeScript/Node.js multi-agent orchestrator that adds coordination, guardrails, and governance to any AI agent stack.

- **Shared blackboard with locking** — atomic `propose → validate → commit` prevents race conditions and split-brain failures across parallel agents
- **Guardrails and budgets** — FSM governance, per-agent token ceilings, HMAC / Ed25519+ML-DSA-65 audit trails, and permission gating
- **Context signal-over-noise (v5.15)** — `ContextComposer` assembles token-budgeted, relevance-ranked context packs (semantic/lexical × recency decay × scope affinity, position-aware layout); `context_pack` + `blackboard_search` MCP tools let agents pull curated state instead of dumping the whole board into their window
- **33 adapters** — LangChain (+ streaming), AutoGen, CrewAI, OpenAI Assistants, OpenAI Responses (Assistants successor), LlamaIndex, Semantic Kernel, Haystack, DSPy, Agno, MCP, Custom (+ streaming), OpenClaw, A2A, Codex, MiniMax, NemoClaw, APS, Copilot, LangGraph, Anthropic Computer Use, Claude Agent SDK (agentic loops), OpenAI Agents SDK, Vertex AI, Gemini (Developer API), Pydantic AI, Browser Agent, Hermes (NousResearch Hermes / any OpenAI-compatible endpoint), Orchestrator (hierarchical multi-orchestrator), and RLM (Recursive Language Model / any RLM-compatible HTTP endpoint) — no glue code, no lock-in
- **Persistent project memory (Layer 3)** — `context_manager.py` injects decisions, goals, stack, milestones, and banned patterns into every system prompt so agents always have full project context
- **v5.0 modules** — Agent VCR (record/replay), comparison runner, coverage reporter, goal DSL, approval inbox, job queue, gRPC/HTTP transport, playground REPL, adapter test harness, and more
- **Model-interaction lifecycle governance (v5.13)** — `GovernedModelGateway` absorbs the model refusal → fallback → billing chain (cross-model fallback, fallback-credit repricing, effort governance, thinking-block handoff) behind one governed, budgeted, audited call

> **The silent failure mode in multi-agent systems:** parallel agents writing to the same key
> use last-write-wins by default — one agent's result silently overwrites another's mid-flight.
> The outcome is split-brain state: double-spends, contradictory decisions, corrupted context,
> no error thrown. Network-AI's `propose → validate → commit` mutex prevents this at the
> coordination layer, before any write reaches shared state.

**Use Network-AI as:**
- A **TypeScript/Node.js library** — `import { createSwarmOrchestrator } from 'network-ai'`
- An **MCP server** — `npx -y -p network-ai@13.0.0 network-ai-server --port 3001`
- A **CLI** — `network-ai bb get status` / `network-ai audit tail`
- A **Claude Code plugin** — `/plugin install network-ai@network-ai`
- A **Gemini CLI extension** — `gemini extensions install https://github.com/Jovancoding/Network-AI`
- An **OpenClaw skill** — `clawhub install network-ai`

[**5-minute quickstart →**](QUICKSTART.md) &nbsp;|&nbsp; [**Architecture →**](ARCHITECTURE.md) &nbsp;|&nbsp; [**All adapters →**](#adapter-system) &nbsp;|&nbsp; [**Benchmarks →**](BENCHMARKS.md)

---

## 🛡️ Model-Interaction Lifecycle Governance

Most governance tools stop at the agent boundary — they police which tools an agent may call *before* it acts. Network-AI also governs the layer underneath: **how an agent talks to the model.** When a frontier model declines a request with a classifier refusal, Network-AI absorbs the refusal → fallback → billing chain and presents one governed, budgeted, audited call.

- **`GovernedModelGateway`** — detect `stop_reason:"refusal"`, audit which classifier fired, route to a fallback model, and redeem the fallback-credit token so the retry is repriced as a cache read.
- **`ModelBudget`** — per-model USD accounting with fallback-credit repricing; never sums tokens across models.
- **`RefusalTelemetry`** — a refusal is an HTTP 200, invisible to error-rate monitoring; emitted as a discrete non-error signal with an `unservedRefusalCount` gap to alert on.
- **`EffortPolicy`** — turn the `effort` cost dial into a policy object: cap sub-agents at `low`, require justification for `xhigh`/`max`.
- **`ThinkingBlockManager`** — keep thinking blocks unchanged on the same model; strip them on a cross-model fallback; guard prompts against `reasoning_extraction` refusals.
- **Per-sub-agent fallback** — `FanOutFanIn` steps and `TeamRunner` tasks each carry their own fallback agent and per-request retry budget (`RetryBudget`), because a turn can refuse independently across an agent and its sub-agents.

```typescript
import { AnthropicMessagesAdapter, ModelBudget, RefusalTelemetry } from 'network-ai';

const adapter = new AnthropicMessagesAdapter();
await adapter.initialize({});
adapter.registerModelAgent('analyst', {
  client,                              // bring your own Anthropic client
  model: 'claude-fable-5',
  fallbackModels: ['claude-opus-4-8'], // classifier refusals fall through here
  budget: new ModelBudget({
    ceilingUsd: 5,
    pricing: {
      'claude-fable-5': { inputPerMTok: 10, outputPerMTok: 50 },
      'claude-opus-4-8': { inputPerMTok: 5, outputPerMTok: 25 },
    },
  }),
  telemetry: new RefusalTelemetry(),
});
const result = await adapter.executeAgent('analyst', { action: 'Summarize Q3 results', params: {} }, { agentId: 'cli' });
// result.data: { servedModel, servedByFallback, refused, refusalCategories, attempts, totalCostUsd }
```

### OWASP Agentic AI Top 10 (2026) — engine coverage

Verify programmatically with `verifyOwaspCoverage()` (exported from `network-ai`). Each risk also cites named attack tests; [`docs/owasp-evidence.md`](docs/owasp-evidence.md) shows them passing, and `npm run owasp:evidence -- --check` reproduces it.

| Risk | Status | Primary control |
|---|---|---|
| ASI-01 Agent Goal Hijack | ✅ Covered | AuthGuardian gating + JourneyFSM control plane |
| ASI-02 Tool Misuse & Exploitation | ✅ Covered | AgentRuntime SandboxPolicy + ApprovalGate |
| ASI-03 Identity & Privilege Abuse | ✅ Covered | HMAC / Ed25519+ML-DSA-65 signed tokens + trust scoring |
| ASI-04 Supply Chain Risks | ✅ Covered | 2 pinned runtime deps + socket / clawhub / codeql gates + npm provenance |
| ASI-05 Unsafe Code Execution | ✅ Covered | ShellExecutor `shell:false` argv + path guards |
| ASI-06 Memory & Context Poisoning | ✅ Covered | LockedBlackboard + injection detection |
| ASI-07 Insecure Inter-Agent Comms | ✅ Covered | `AgentChannel`: per-agent post-quantum-signed, replay-protected messages, encrypted by default with forward-secret prekeys; signed agent directory; signed, encrypted SwarmTransport requests and responses |
| ASI-08 Cascading Failures | ✅ Covered | CircuitBreaker + budgets + RetryBudget |
| ASI-09 Human-Agent Trust Exploitation | ✅ Covered | ApprovalGate + tamper-evident audit trail |
| ASI-10 Rogue Agents | ✅ Covered | ComplianceMonitor + circuit-breaker kill switch |

### 🔒 ASI Strict Mode (opt-in)

For deployments running highly capable agents, `ASI_STRICT_MODE` adds controls that assume an agent may be smarter than its overseers. It is **off by default**; when off, every code path is unchanged (a single boolean check).

| Setting | Behaviour |
|---|---|
| unset / `false` | Off — today's behaviour |
| `audit` | Every check runs and reports would-be denials (`outcome: 'would-deny'`) without blocking — measure before you enforce |
| `enforce` (or any other value — fails closed) | Violations are blocked |

The setting is read once and frozen; at runtime it can only be **tightened** (`tightenAsiConfig`), never loosened.

| Control | What it does |
|---|---|
| **Proof-carrying actions** (`ProofGate`) | Gated tools (`shell_exec`, `file_write`, MCP tools marked `requires_formal_proof`) run only with a proof bound to the exact tool, canonical arguments, agent, single-use nonce, and expiry. BYO verifiers (zkVM receipts, formal-verification certificates); built-in short-lived HMAC/Ed25519+ML-DSA-65 capability tokens (`CapabilityIssuer`) for deployments without a prover; optional out-of-process co-signer (`ExternalAuthority.authorize`). |
| **BFT consensus** (`ConsensusEngine`) | High-stakes `GovernedModelGateway` turns are judged by ≥ 3f+1 independent evaluators; robust geometric median (Weiszfeld) with CP-WBFT confidence weighting, outlier detection, signed ballots, and a minimum number of distinct **model families** (correlated models fail together). |
| **Auditor receipts** (`LockedBlackboard`) | LOW-trust agents' changes commit only with a signed receipt from an operator-designated AUDITOR, bound to the change id, key, value hash, and base version. `claimVerifierCheck` lets `ClaimVerifier` be the auditor's check. |
| **Kill switch** (`HaltCoordinator`) | Password-Activated Shutdown: a salted-hash token detected in the input stream (redacted before any model sees it), an OS signal, or an authenticated HTTP call halts every registered component, aborts in-flight work, and latches until a separate resume key is presented. |
| **Trust-tiered context** (`ContextComposer`) | Per-tier context policies: smaller budgets, higher score floors, allowed scopes, excluded producers. AUDITOR is never derived from a score. |
| **Cognitive caps** (`EffortPolicy`, `ThinkingBlockManager`) | Per-tier effort ceiling, thinking-token budget, output cap, and sub-agent depth limit. |
| **Canaries & export** (`CanaryRegistry`, `HashChainSink`) | Decoy values that flag exfiltration when they appear in output; strict-mode events hash-chained to an append-only store outside the agents' process. |

In `enforce` mode `AgentRuntime` also forces `sourceProtection`. In every mode it withholds environment variables that look like secrets from the programs it starts; name the ones they need in `passEnv: ['NPM_TOKEN']`.

```typescript
import { createAsiConfig, ProofGate, CapabilityIssuer, SignedAttestationVerifier, AgentRuntime } from 'network-ai';

const config = createAsiConfig({ mode: 'enforce', auditors: ['auditor-1'] });
const key = { name: 'ops', alg: 'hmac-sha256' as const, key: process.env.CAPABILITY_KEY! };
const proofGate = new ProofGate({ gatedTools: ['shell_exec', 'file_write'], verifiers: [new SignedAttestationVerifier([key])] }, config);
const runtime = new AgentRuntime({ policy: { basePath: '.', allowedCommands: ['npm test'] }, asi: { proofGate, config } });

// The approval service (outside the agent's process) mints a one-shot capability:
const issuer = new CapabilityIssuer('ops', { alg: 'hmac-sha256', secret: process.env.CAPABILITY_KEY! });
const proof = issuer.issue('shell_exec', runtime.shellProofArgs('npm test'), 'agent-7');
await runtime.exec('npm test', 'agent-7', { proof });
```

> **Limits.** Strict mode raises the cost of misbehaviour; it is not a containment proof. An agent with arbitrary code execution on the same host can restart the process with different settings — pair strict mode with OS-level isolation and an out-of-process `ExternalAuthority`. Consensus assumes at most f faulty, independent evaluators.

### ♾️ Perpetual Runtime (opt-in)

Lets agent swarms **run indefinitely, improve themselves, and fund their own work while humans keep control**. A run continues only while an operator-signed policy keeps renewing its lease, never because the agents arrange it. Nothing starts automatically, and every integration point is a single check when unused.

Three invariants hold whatever the configuration:

| # | Invariant | Mechanism |
|---|---|---|
| I1 | The external stop always works without agent cooperation | Out-of-process `LeaseAuthority`; short-lived hybrid post-quantum (Ed25519 + ML-DSA-65) leases; `LeaseGuard` halts the run when a lease is revoked, paused, expired, or cannot be renewed (dead-man switch); the egress proxy refuses traffic without a live lease |
| I2 | Agents can modify themselves, never their limits | `GuardedPaths`: governance files and blackboard keys are writable only with a single-use, operator-signed approval of the exact content |
| I3 | Self-funding stays inside human-set ceilings | Ceilings in the signed policy; agents can lower, never raise; new sources need a new signed policy; payments only through the egress proxy with per-request and per-run limits |
| I4 | Code on the agent host cannot cause a lease to be issued or extended (v6.0.0) | Granting needs k off-host authorities co-signing under the same signed policy; stopping needs any one of them, the sentry quorum, the operator, or lease expiry; high-risk scopes need k ≥ 2 unless the operator signs an `acceptRisk` |

| Component | What it does |
|---|---|
| **`LeaseAuthority`** (own process) | Issues and renews leases under an operator-signed `RenewalPolicy`: TTL, end date, scope (tools, paths, egress routes), budget ceilings, stop conditions (canary failure, failing health, sentry alerts). Operator: revoke, pause, resume, tighten, install policy. Sentries: alert and tighten only. |
| **`LeaseGuard`** (in the agent) | Holds the current lease, renews it with spend and health heartbeats, polls for revocation, and vetoes `AgentRuntime.exec`/`writeFile`, `GovernedModelGateway.send`, and `LockedBlackboard` writes without a valid, in-scope lease. |
| **`EgressProxy`** (own process) | The agents' only route to the network: lease-checked, per-route allowlist, injects credentials the agents never see, scrubs them from responses, rate-limits, and caps financial requests. |
| **`ISandboxRunner`** | Disposable sandbox per command; `ContainerSandboxRunner` defaults to gVisor (`runsc`), read-only root, no capabilities, no network or egress-proxy only. |
| **Sentry swarm** | Read-only processes over the audit stream: velocity, denied-access probing, prompt injection, blackboard poisoning, guarded-path attempts, canary leaks, goal drift. Each sentry has its own identity; with `sentryQuorum` set, renewal stops only when enough of them agree. |
| **`ImprovementPipeline`** | Self-modification with evidence: static checks, sandbox tests on a copy with proof that they ran, optional hidden tests, multi-family consensus, then a signed receipt bound to the patch hash. Tiers: `auto` (agent task code), `human`, `operator` (guarded paths, always). |
| **`StateSnapshotter` / `SelfHealer`** | HMAC-signed, hash-chained blackboard snapshots; canary failure ⇒ failing health (renewal stops), rollback to the last verified snapshot, session purge. |
| **`BudgetBalancer`** | Picks the cheapest approved source with headroom, throttles effort (`full` → `reduced` → `minimal` → `stopped`), feeds spend into lease heartbeats. |
| **Zero-day containment** (v6.0.0) | k-of-n authorities, a deployment posture gate (`perpetual doctor`), operator-signed human checkpoints, honeytokens that revoke runs, attestation-gated renewal, no-network microVM agents behind a fixed-schema vsock relay (or a one-way spool), a hardened Node profile, HSM/KMS signers, an RFC 9162 Merkle audit with a witness, capability-evaluation gating, and a pure decision core modelled in Lean 4. See [docs/hardened-deployment.md](docs/hardened-deployment.md). |
| **Hardware-enforced termination** (v8.0.0, Linux) | An out-of-band `perpetual supervisor` (separate OS user) halts a run's cgroup v2 leaf — freeze, sever, forensics, `cgroup.kill` — when its lease is invalid, expired, or revoked, even if the agent disabled `LeaseGuard`. Operator-signed eBPF cut-off of held sockets, GPU device cut-off, seccomp profiles without `io_uring`, microVMs required for high-risk work, a TPM NV counter against authority-state rollback across reboots, and lease- and attestation-gated key release (`KeyReleaseGate`). |

```bash
# The operator key stays off the authority host (keep it offline or on a hardware token).
network-ai perpetual keygen operator --out ~/operator-keys
network-ai perpetual keygen authority
network-ai perpetual sign-policy policy.json --key ~/operator-keys/operator.key --out policy.signed.json

# Role secrets come from the environment (each ≥ 32 chars, high-entropy, all distinct)
NETWORK_AI_LEASE_OPERATOR_SECRET=… NETWORK_AI_LEASE_RUNNER_SECRET=… \
NETWORK_AI_LEASE_SENTRY_SECRET_S1=… NETWORK_AI_LEASE_SENTRY_SECRET_S2=… \
  network-ai perpetual authority --operator-pub ~/operator-keys/operator.pub \
    --authority-key data/perpetual/keys/authority.key --policy policy.signed.json --agent-user nai-agent

network-ai perpetual doctor --role authority --operator-pub ~/operator-keys/operator.pub --key data/perpetual/keys/authority.key
network-ai perpetual status            # the human controls
network-ai perpetual pause | resume | revoke <runId> | revoke --all
network-ai perpetual checkpoint --all --key ~/operator-keys/operator.key --policy policy.signed.json
```

```typescript
import { LeaseGuard, HttpLeaseTransport, HaltCoordinator, AgentRuntime } from 'network-ai';

const guard = new LeaseGuard({
  runId: 'research-swarm',
  authorityPublicKey,                      // the authority's public key only
  transport: new HttpLeaseTransport('http://127.0.0.1:4710', process.env.NETWORK_AI_LEASE_RUNNER_SECRET!),
  halt: haltCoordinator,                   // fired when the lease is lost
  spend: () => balancer.spend(),
  health: () => healer.health(),
});
await guard.start();
const runtime = new AgentRuntime({ policy: { basePath: '.' }, lease: guard, guarded, sandbox: { runner } });
```

> **Limits.** The guarantees rest on the operator key, role secrets, and credentials staying outside the agents' reach, and on the authority, proxy, and sentries running where agents cannot write or signal. Run agents in the sandbox with network access only through the proxy; without that isolation an agent with host code execution can bypass in-process checks.

### 🔐 Post-quantum signatures (7.0.0+)

Every signature checked with a public key — leases, policies, checkpoints, approvals, audit tree heads, ProofGate capabilities, AuthGuardian tokens — is a **hybrid of Ed25519 and ML-DSA-65** (NIST FIPS 204). Both halves must verify, so a forger has to break classical *and* lattice cryptography. Ed25519-only keys are refused unless you opt in with `NETWORK_AI_PQ_LEGACY=allow` during migration (each process then warns once, every use is reported to ASI strict mode, and `ASI_STRICT_MODE=enforce` refuses them regardless), and the halves are domain-separated so a hybrid signature cannot be downgraded. Symmetric primitives (AES-256-GCM, HMAC-SHA256) are already quantum-safe. For model-provider traffic, `EgressProxy({ requirePqTls: true })` only connects over hybrid `X25519MLKEM768` TLS. Generate keys with `network-ai perpetual keygen <name>`; details in [THREAT_MODEL.md §3.8](THREAT_MODEL.md) and [docs/hardened-deployment.md](docs/hardened-deployment.md).

### 🛂 Adversarial assurance — veto at commit (opt-in)

No software can read an agent's intent, but it can stop a lying or malicious agent's writes before they reach shared state. Attach an `AssuranceGate` and every blackboard commit needs a signed receipt that **all** veto checks passed — sentry detectors (prompt injection, canary leaks), the hallucination/quality validator, BFT consensus across model families, a randomly assigned reviewer, or your own predicates. Direct writes are refused, the proposer can never review its own change, and a check that crashes or hangs is a veto.

```typescript
import { LockedBlackboard, AssuranceGate, AssuranceVerifier, AgentIdentityIssuer, sentryCheck, consensusCheck, promptInjectionDetector, generateSigningKeyPair } from 'network-ai';

const identities = new AgentIdentityIssuer(process.env.NAI_IDENTITY_SECRET!);  // orchestrator only
const gate = new AssuranceGate({
  checks: [sentryCheck([promptInjectionDetector()]), consensusCheck(engine, evaluators)],
  signingKey: generateSigningKeyPair(),          // keep outside agent processes
  reviewers: ['auditor-1', 'auditor-2', 'auditor-3'],
});
const board = new LockedBlackboard('.', { assurance: new AssuranceVerifier([gate.publicKey]), identity: identities });

const credential = identities.issue('agent-7');   // hand each agent only its own credential
const id = board.proposeAs(credential, 'result', value);   // proposer comes from the credential; value is sealed
const { validated, receipt } = await board.validateWithAssurance(id, gate);
if (validated) board.commit(id, undefined, receipt);   // no receipt, no commit
```

Further layers plug into the same chain: known-answer spot checks with a trust ledger that quarantines saboteurs (`SpotChecker`, `TrustLedger`, `trustCheck`), commit-reveal cross-checks between independent agents (`BlindCrossCheck`, `crossCheckVeto`), staged commits with k-of-n approvals for irreversible actions (`DelayedFinality`), plan-versus-action enforcement (`PlanRegistry`, `planCheck`), and fact checking against sources with verified quotes (`FactChecker`, `factCheck`, `citationCheck`). Privileged decisions (releasing a quarantine, approving plans) need signed operator/orchestrator authorizations. Quarantines, revocations, used authorizations, and vetoes survive a restart through `exportState()` / `restoreState()` (store the snapshots where agents cannot write). Below the agents, the audit log can be anchored in a TPM (`AnchoredAuditLog`), and on Linux hosts protected by [Shirudo](https://docs.shirudo.dev) kernel shields, lease renewal and sandbox launches require TPM-attested intact shields (`ShirudoAttestationVerifier`, `ShieldedSandboxRunner`). Shields written by agents are deployed only after a review window and k-of-n signed approvals (`ShieldGovernance`).

### ✉️ Secure agent-to-agent messages (opt-in)

When agents talk to each other directly — across processes or hosts — `AgentChannel` makes every message signed by the sending agent's own post-quantum key, addressed to exactly one recipient, valid for a short window, and accepted once. Bodies are encrypted to the recipient by default (X25519 + ML-KEM-768, AES-256-GCM); with short-lived prekeys, stealing an agent's keys later does not decrypt recorded messages (forward secrecy). A filter (for example a prompt-injection detector) checks every opened payload. Agent keys come from a directory that only accepts key cards signed by the operator or orchestrator.

```typescript
import { AgentDirectory, AgentChannel, generateAgentKeys, signAgentKeyCard, SwarmTransportClient } from 'network-ai';

const directory = new AgentDirectory({ authorityKeys: [orchestratorKey.publicKey] });
const alice = generateAgentKeys('alice');                       // stays in alice's process
directory.add(signAgentKeyCard(alice, orchestratorKey));        // orchestrator vouches for the key

const channel = new AgentChannel({ keys: alice, directory });
const msg = channel.seal('bob', { task: 'review PR 42' });     // always encrypted; receivers refuse plaintext (8.0)
// bob: bobChannel.open(msg) → { from: 'alice', payload, encrypted: true }; tampering, replay, or spoofing throws
// bob: bobChannel.rotatePrekey() → senders using this directory now get forward secrecy

// Across hosts: signed, encrypted requests and responses with automatic prekey exchange, no shared secret
const client = new SwarmTransportClient({ url: 'https://bob:4000', channel, serverId: 'bob' });
```

### 🚨 Active defence (opt-in)

Assume an agent will be compromised, then limit what it can do and how fast you notice. One `BlastRadiusGovernor` sits at every choke point (egress proxy, `AgentRuntime`, `LockedBlackboard`, `AgentChannel`, `AdapterRegistry`) and caps each agent's actions per minute, distinct secrets, resources and destinations, and bytes sent out. `DetectionEngine` watches for exfiltration, unusual destinations, credentials outside the plan, injected messages, and probing; in `enforce` mode it refuses the action and calls `QuarantineManager`, which revokes the agent's lease and directory card, blocks its egress, ends the programs it runs through `AgentRuntime` (`runtime` option), and can freeze its process. With an `AgentFamily` (`family` option), it does the same to every agent that this one started, and `quarantine.drill()` is a practice run. Release needs an operator signature. Agents hold short-lived capability handles instead of credentials (`CapabilityStore`), MCP tools are pinned by hash and their results scanned (`ToolPinStore`, `scanToolResult`), MCP servers launch only from an allowlist (`McpServerAllowList`), and security events stream to your SIEM as OCSF, CEF, syslog, or OTLP (`SiemSink`).

```bash
network-ai incident contain <runId>                          # revoke the run's lease at the authority
network-ai incident snapshot --out evidence/                 # copy evidence with a SHA-256 manifest
network-ai incident export --bundle evidence/ --key op.key   # operator-sign the bundle
network-ai incident verify --bundle evidence/ --pub op.pub   # check signature, hashes, no extra files
```

`test-adversarial.ts` plays the compromised agent: it impersonates peers, replays messages, steals handles, floods halts, smuggles bypass flags, launches unlisted MCP servers, and tries to rewrite its own policy, guarded files, and quarantine. Every attempt must fail. See [SECURITY.md](SECURITY.md#incident-driven-hardening) for how new real-world incidents become new attacks in that suite.

---

### 🔎 AI detector

`network-ai detect` reports the AI tools on a Windows or Linux computer, the programs connected to AI services, and what was added to startup since the last check. It only looks, and changes no program and no setting. It cannot find every AI: an empty report means that nothing known was found. See [docs/ai-detector.md](docs/ai-detector.md).

### 🚨 Alarm and emergency stop (Windows)

For programs that do not go through Network-AI. `network-ai alarm on` places a few trap files that nobody should open, and a window tells you which program touched one, or that the instructions of an AI tool changed. The **Emergency stop** on the desktop cuts the internet at once and lets you choose programs to close. `network-ai alarm off` takes everything back. A program with administrator rights can switch it off. See [docs/host-guard.md](docs/host-guard.md).

## ⚡ Try in 60 Seconds

```bash
npm install network-ai
```

```typescript
import { LockedBlackboard } from 'network-ai';

const board = new LockedBlackboard('.');
const id    = board.propose('status', { ready: true }, 'agent-1');
board.validate(id, 'agent-1');
board.commit(id);

console.log(board.read('status'));  // { ready: true }
```

Two agents, atomic writes, no race conditions. That's it.

Want the full stress test? **No API key, ~3 seconds:**

```bash
npx ts-node examples/08-control-plane-stress-demo.ts
```

Runs priority preemption, AuthGuardian permission gating, FSM governance, and compliance monitoring — all without a single LLM call.

> If it saves you from a race condition, a ⭐ helps others find it.

---

## What's Included

| | |
|---|---|
| ✅ Atomic shared state | `propose → validate → commit` with filesystem mutex — no split-brain |
| ✅ Token budgets | Hard per-agent ceilings with live spend tracking |
| ✅ Permission gating | HMAC / Ed25519+ML-DSA-65-signed tokens, scoped per agent and resource |
| ✅ Append-only audit log | Every write, grant, and transition signed and logged |
| ✅ 33 framework adapters | LangChain, CrewAI, AutoGen, MCP, Codex, Gemini, APS, RLM, and 24 more — zero lock-in |
| ✅ FSM governance | Hard-stop agents at state boundaries, timeout enforcement |
| ✅ Compliance monitoring | Real-time violation detection (tool abuse, turn-taking, timeouts) |
| ✅ Claim verification | Tier 1 agent honesty — outcome-bound signed receipts, manifest reconciliation, trust decay for liars |
| ✅ QA orchestration | Scenario replay, feedback loops, regression tracking, contradiction detection |
| ✅ Deferred adapter init | Lazy-load adapters on first use — zero startup cost for unused frameworks |
| ✅ Hook middleware | `beforeExecute` / `afterExecute` / `onError` hooks on any adapter call |
| ✅ Flow control | Pause / resume / throttle writes on the blackboard |
| ✅ Skill composition | `chain()` / `batch()` / `loop()` / `verify()` meta-operations over agent calls |
| ✅ Semantic memory search | BYOE vector store with cosine similarity over blackboard data |
| ✅ Phase pipeline | Multi-phase workflows with human-in-the-loop approval gates; `approvalTimeoutMs` fail-closed timeout prevents indefinite hangs |
| ✅ Confidence filtering | Multi-agent result scoring, threshold validation, and consensus aggregation |
| ✅ Matcher-based hooks | Glob patterns on agent/action/tool for targeted hook filtering |
| ✅ Fan-out / fan-in | Parallel agent spawning with pluggable aggregation strategies |
| ✅ Agent runtime sandbox | Sandboxed shell execution with policy enforcement and approval gates |
| ✅ Interactive console | TUI dashboard for live monitoring, agent control, blackboard/budget/FSM management |
| ✅ Pipe mode | JSON stdin/stdout protocol for programmatic AI-to-orchestrator control |
| ✅ Strategy agent | Meta-orchestrator with elastic agent pools, workload partitioning, and adaptive scaling |
| ✅ Goal decomposer | LLM-powered goal → task DAG → parallel execution with `runTeam()` one-liner |
| ✅ Context Throttler | Prune blackboard keys per agent scope before LLM calls — prevent context pollution |
| ✅ Partition Planner | Assign non-overlapping focus areas to agents before DAG execution — no redundant research |
| ✅ Coverage Gate | Recursive refinement loop — re-run decomposer for gaps until coverage score ≥ threshold |
| ✅ Route Classifier | Short-circuit routing — classify goals as factual lookup vs. complex synthesis before planning |
| ✅ Goal DSL | YAML/JSON goal definitions with cycle detection and topological compilation |
| ✅ Agent VCR | Record and replay LLM/agent interactions for deterministic tests |
| ✅ Comparison runner | Side-by-side adapter comparison with scoring, timing, cost analysis |
| ✅ Coverage reporter | V8 coverage collection with threshold enforcement |
| ✅ Job queue | Persistent priority FIFO with retries, crash recovery, pluggable backends |
| ✅ Approval inbox | Web-accessible approval queue with REST API and SSE streaming |
| ✅ TTL auto-eviction | `purgeExpired()` on-demand eviction; `startSweep(intervalMs)` / `stopSweep()` background timer (unref'd, default 60 s) |
| ✅ WAL crash recovery | `LockedBlackboard` Write-Ahead Log survives process crashes; `replayWAL()` replays uncommitted ops on restart; `compactWAL()` for manual truncation |
| ✅ Circuit Breaker | `AdapterRegistry` per-adapter CLOSED/OPEN/HALF_OPEN state machine; `fallbackChain` for automatic failover; `CircuitOpenError`; zero added dependencies |
| ✅ OTel telemetry hooks | `ITelemetryProvider` BYOT abstraction — `NullTelemetryProvider`, `CapturingTelemetryProvider`, `createOtelHooks()` factory; plug in any OTel SDK without modifying adapters |
| ✅ Transport layer | JSON-RPC 2.0 over HTTP with HMAC auth, TTL, node allowlisting |
| ✅ Playground REPL | Interactive sandbox with mock agents for rapid prototyping |
| ✅ Adapter test harness | Parameterized test battery for any adapter implementation |
| ✅ IAuthValidator | Interface to decouple authorization from concrete AuthGuardian |
| ✅ Kill switch | `network-ai pause` / `resume` — `SYSTEM_PAUSED` sentinel; `doctor` self-diagnostics; `inspect <key>` metadata + audit trail |
| ✅ Minimal mode | `--minimal` / `NETWORK_AI_MINIMAL=1` — skips WAL replay and sweep for fast CI/test startup |
| ✅ ASI Strict Mode | Opt-in proof-carrying actions, BFT consensus, auditor receipts, kill switch, trust-tiered context, cognitive caps |
| ✅ Perpetual Runtime | Opt-in indefinite runs under operator-signed leases: dead-man switch, egress proxy, guarded paths, sandbox, sentry swarm, self-improvement pipeline, self-healing state, budget balancer |
| ✅ TypeScript native | ES2022 strict mode, zero native dependencies |

---

## Why teams use Network-AI

| Problem | How Network-AI solves it |
|---|---|
| Race conditions in parallel agents | Atomic blackboard: `propose → validate → commit` with file-system mutex |
| Agent overspend / runaway costs | `FederatedBudget` — hard per-agent token ceilings with live spend tracking |
| No visibility into what agents did | HMAC / Ed25519+ML-DSA-65-signed audit log on every write, permission grant, and FSM transition |
| Locked into one AI framework | 33 adapters — mix LangChain + AutoGen + CrewAI + Codex + Gemini + MiniMax + NemoClaw + APS + LangGraph + Vertex AI + Hermes + RLM + custom in one swarm |
| Agents escalating beyond their scope | `AuthGuardian` — scoped permission tokens required before sensitive operations |
| Agents lack project context between runs | `ProjectContextManager` (Layer 3) — inject decisions, goals, stack, and milestones into every system prompt |
| No regression tracking on agent output quality | `QAOrchestratorAgent` — scenario replay, feedback loops, cross-agent contradiction detection, historical trend tracking |
| Long-running agents you cannot reliably stop | Perpetual Runtime — out-of-process lease authority, dead-man switch, and guarded governance paths keep humans in control |

---

## Architecture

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
        AD["Adapters — plug any framework in, swap freely\nLangChain · AutoGen · CrewAI · MCP · LlamaIndex · …"]:::adapters

        AG -->|"grant / deny"| AR
        AR -->|"tasks dispatched"| AD
        AD -->|"writes results"| BB
        QG -->|"validates"| BB
        QA -->|"orchestrates"| QG
    end

    SO --> AUDIT["data/audit_log.jsonl\n(HMAC / Ed25519+ML-DSA-65-signed)"]:::audit
```

> `FederatedBudget` is a standalone export — instantiate it separately and optionally wire it to a blackboard backend for cross-node token budget enforcement.
>
> `ProjectContextManager` is a Layer-3 Python helper (`scripts/context_manager.py`) that injects persistent project goals, decisions, and milestones into agent system prompts — see [ARCHITECTURE.md § Layer 3](ARCHITECTURE.md#layer-3--projectcontextmanager).

→ [Full architecture, FSM journey, and handoff protocol](ARCHITECTURE.md)

---

## Install

```bash
npm install network-ai
```

Requires Node.js 20.19 or later. No native dependencies, no build step. Adapters are dependency-free (BYOC — bring your own client).

---

## Use as MCP Server

Start the server (no config required, zero dependencies):

```bash
npx -y -p network-ai@13.0.0 network-ai-server --port 3001
# or from source:
npx ts-node bin/mcp-server.ts --port 3001
```

Then wire any MCP-compatible client to it.

**Claude Desktop** — add to `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or `%APPDATA%\Claude\claude_desktop_config.json` (Windows):

```json
{
  "mcpServers": {
    "network-ai": {
      "url": "http://localhost:3001/sse"
    }
  }
}
```

**Cursor / Cline / any SSE-based MCP client** — point to the same URL:

```json
{
  "mcpServers": {
    "network-ai": {
      "url": "http://localhost:3001/sse"
    }
  }
}
```

Verify it's running:

```bash
curl http://localhost:3001/health   # { "status": "ok", "tools": <n>, "uptime": <ms> }
curl http://localhost:3001/tools    # full tool list
```

**Tools exposed over MCP:**
- `blackboard_read` / `blackboard_write` / `blackboard_list` / `blackboard_delete` / `blackboard_exists`
- `context_pack` — token-budgeted, relevance-ranked context brief for a task (use instead of dumping the whole board into your window)
- `blackboard_search` — ranked top-K search over blackboard entries (semantic when an embedder is wired, lexical otherwise)
- `budget_status` / `budget_spend` / `budget_reset` — federated token tracking
- `token_create` / `token_validate` / `token_revoke` — HMAC / Ed25519+ML-DSA-65-signed permission tokens
- `audit_query` — query the append-only audit log
- `config_get` / `config_set` — live orchestrator configuration
- `agent_list` / `agent_spawn` / `agent_stop` — agent lifecycle
- `fsm_transition` — write FSM state transitions to the blackboard

Each tool takes an `agent_id` parameter, recorded as the source agent of every write. The MCP server's trust boundary is transport authentication (the bearer secret over SSE/HTTP, or local stdio): once a client is admitted, the server writes on its behalf with a server-held random identity, so any `agent_id` works and no shared token needs to be known. Caller-supplied `agent_token` values are ignored over MCP. To tie each agent to one name, see below. In-process TypeScript code keeps per-agent tokens and namespaces via `registerAgent()`.

Options: `--no-budget`, `--no-token`, `--no-control`, `--ceiling <n>`, `--board <name>`, `--audit-log <path>`.

**One fixed name per agent** (from 8.6). With a shared secret, a client can use any `agent_id`. If several agents use the server, give each its own secret, and the server decides the name:

```bash
# Make a secret for one agent, and the hash that goes into the file
node -e "const c=require('crypto'),s=c.randomBytes(32).toString('hex');console.log('secret      ',s);console.log('secretSha256',c.createHash('sha256').update(s).digest('hex'))"

npx -y -p network-ai@13.0.0 network-ai-server --port 3001 --agents-file agents.json
```

```json
[
  { "agentId": "researcher", "secretSha256": "<64 hex characters>", "tools": ["blackboard_read", "blackboard_write", "context_pack"] },
  { "agentId": "reviewer", "secretSha256": "<64 hex characters>" }
]
```

- Each client sends its own secret as the bearer token, also for `GET /tools`. A call with another `agent_id` is refused, and a missing one is filled in. `token_create` therefore issues tokens only for the caller. In `agent_spawn` and `agent_stop`, `agent_id` names the other agent, and the task or stop record says who asked (`requestedBy`).
- Names have up to 64 letters, digits, `_`, or `-`.
- `tools` limits what an agent can list and call. Without it the agent can use every tool, including `config_set`, `budget_reset`, and `agent_stop`, so set it for agents that should only work.
- `--agents-file` replaces the shared secret; the server does not start with both. Keep the file where agents cannot write.
- With `--tell-ledger <url>`, agents get the tool `tell_person`: they can say that something is wrong, that a task cannot be finished, or that they need a decision. [How to use it](docs/governance.md#when-an-agent-wants-to-tell-you-something). An agent with a `tools` list needs `tell_person` in it.
- With `--influence <file>` (from 9.0) the server also records which agent read what. You can then quarantine an agent, and work based on what it wrote is refused: [how to use it](docs/governance.md#on-network-ai-server).
- Over stdio, use `--stdio --agent researcher --agent-tools blackboard_read,blackboard_write`. This helps only if the agent cannot change the command that starts the server.
- In TypeScript, pass `agents` instead of `secret` to `McpSseServer` or `McpStreamableServer`. Resources and prompts that you register there are open to every agent.

---

## Use as a Claude Code Plugin

Network-AI ships as a [Claude Code](https://code.claude.com) plugin — the MCP server wires in automatically, so every tool listed above becomes available inside Claude Code with no manual config.

**Install from the self-hosted marketplace (zero approval needed):**

```bash
/plugin marketplace add Jovancoding/Network-AI
/plugin install network-ai@network-ai
```

That's it — `blackboard_read`, `budget_status`, `audit_query`, `token_create`, and the rest load as native Claude Code tools. Under the hood the plugin runs `npx -y -p network-ai@13.0.0 network-ai-server --stdio` (stdio MCP transport), pinned to the exact published npm version.

The plugin lives in its own folder, so the directory only reads plugin files:

| File | Role |
|---|---|
| [`plugins/network-ai/.claude-plugin/plugin.json`](plugins/network-ai/.claude-plugin/plugin.json) | Plugin manifest (icon: `.claude-plugin/icon.png`) |
| [`plugins/network-ai/.mcp.json`](plugins/network-ai/.mcp.json) | Registers the Network-AI MCP server (stdio, pinned version) |
| [`plugins/network-ai/commands/`](plugins/network-ai/commands/status.md) | Slash commands — `/network-ai:status`, `/network-ai:budget`, `/network-ai:audit`, `/network-ai:blackboard` |
| [`.claude-plugin/marketplace.json`](.claude-plugin/marketplace.json) | Self-hosted marketplace catalog (points at `plugins/network-ai`) |
| [`.mcp.json`](.mcp.json) | Project MCP config for contributors working in this repository |

Validate locally with `claude plugin validate ./plugins/network-ai` and `claude plugin validate .` (marketplace).

**Audit and restrict Claude Code itself (hooks).** Every tool call Claude Code makes (shell commands, file edits, web fetches) can be audited, and blocked or sent to you for confirmation. The hook adds to Claude Code's permission prompts and does not replace them:

```jsonc
// .claude/settings.json — see examples/claude-code-hooks.json for the full config
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "^(Bash|PowerShell|Monitor|Read|Grep|Write|Edit|MultiEdit|NotebookEdit|Skill|WebFetch|WebSearch|mcp__.*)$",
      "hooks": [{ "type": "command",
                  "command": "npx -y -p network-ai@13.0.0 network-ai hook pre-tool-use --mode enforce" }]
    }],
    // Skills that you start yourself
    "UserPromptExpansion": [{
      "hooks": [{ "type": "command",
                  "command": "npx -y -p network-ai@13.0.0 network-ai hook pre-tool-use --mode enforce" }]
    }],
    // What the tools give the agent; the same for "PostToolUseFailure"
    "PostToolUse": [{
      "matcher": "*",
      "hooks": [{ "type": "command",
                  "command": "npx -y -p network-ai@13.0.0 network-ai hook post-tool-use" }]
    }]
  }
}
```

`--mode observe` (default) audits every call to `data/hooks_audit.jsonl` and leaves the decision to Claude Code; `--mode enforce` also maps tools to resource types (Bash → `SHELL_EXEC`, Write/Edit → `FILE_SYSTEM`, WebFetch → `EXTERNAL_SERVICE`) and requires an AuthGuardian grant. Denied calls escalate to you as an interactive prompt, and granted calls still go through Claude Code's normal permission flow. The score reflects the kind of tool and the agent's trust level, not whether a command is safe. In enforce mode, calls that may change Claude Code's settings, hooks, plugins, skills, agents, or commands, `.mcp.json`, `.npmrc`, the audit log, or an installed copy of Network-AI always ask you. So do changes of instruction files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, and the rules of Cursor, Windsurf, Cline, and Copilot), the settings of Codex, Gemini, Cursor, and Windsurf, and git hooks and configuration. For commands and MCP tools a mention of these files is enough, except in simple read-only commands such as `ls` or `git status`, and any other command run inside one of these directories asks too. `--deny "rm -rf"` patterns hard-block regardless of mode and are matched against the tool name and **every** string field of the tool input (e.g. `Write.content`, `Edit.new_string`, MCP tool arguments). Only an `--allow` pattern makes the hook approve a call and skip Claude Code's prompt, so keep these narrow and anchored (`^npm test$`). They match the tool name, or the command, path, URL, or query of the built-in tools; MCP tools and subagents are approved by name only. A command with operators or expansions, a command that leaves the sandbox, and a path with `..` are never approved by their text. Checks on command text can be written around: for an agent you do not trust, use a sandbox as well. Invalid or backtracking-prone patterns make the hook exit `2`, which Claude Code treats as a block, so a bad rule fails closed rather than silently disabling the deny list.

**Skills.** A skill is a folder with instructions, often with scripts, that somebody else wrote and your agent follows. `network-ai skills` shows the skills, custom commands, and plugins that AI tools find in the project and in your home folder, and which ones are new or have changed:

```bash
network-ai skills                  # the list; changes nothing
network-ai skills approve <name>   # after you have read it; or --all
network-ai skills reset            # forget every approval
```

- An approval covers every file in the folder of the skill. When one of them is added, changed, or removed, the skill has to be approved again.
- With `--mode enforce`, the hook asks before a skill is installed (`npx skills add`, `clawhub install`, `gh skill install`, and similar) and before files in the skill folders of common AI tools change.
- Once you have approved something, the hook also asks before Claude Code uses a skill that is new or has changed. If you start such a skill yourself, it is stopped, and the message says how to approve it. This needs `Skill` in the matcher and the `UserPromptExpansion` entry above.
- Not in the list: skills that a program has built in, that your organization installs, that you name only on the command line (`--plugin-dir`, `--add-dir`), or that lie beyond the first 5,000 folders of the project. The hook does not ask before their use. For a skill of an installed plugin whose files it cannot find, it asks every time, but does not stop one that you start yourself.
- A skill with Python scripts can change itself: Python writes `__pycache__` into its folder. Set `PYTHONDONTWRITEBYTECODE=1`, or approve the skill once more after its first use.
- Codex and Gemini CLI: the list and the question before an install work, with `--mode enforce`. Both refuse the call instead of asking, because their hooks cannot ask you. The check before a skill is used works only in Claude Code.

**What else the hook looks at**

- **Agents without a hook.** In both modes it refuses a command that starts Claude Code, Codex, or Gemini CLI in a way that skips the hooks, such as `claude --bare`, `CLAUDE_CODE_SIMPLE=1`, another `CLAUDE_CONFIG_DIR`, or `codex features disable hooks`. A plain `claude -p "..."` is fine. It cannot see a start that is hidden in a script, and it does not check whether you set up the hook in the other program or folder: put the hook in your user settings to cover every project.
- **Changed tests.** In enforce mode it asks before an existing test, or the settings of a test program, is changed, moved, or deleted, because an agent can also make a test pass by weakening it. New tests are free. It reads the text of commands, so it does not see every way: a script, `git apply`, or `rm -rf src` with tests inside is not noticed. Codex and Gemini CLI cannot ask, so there the call is refused. `--allow-test-changes` switches this off.
- **Results that look like an attack.** A web page, a file, or the answer of a tool can hold orders for your agent. The `post-tool-use` hook looks for them, tells the agent not to follow them, and tells you. In enforce mode, commands, MCP tools that do more than read, and long web addresses then ask you for 30 minutes (`--caution-minutes`, `0` switches it off). An `--allow` pattern still decides. It knows common wordings in English and a few in Serbian, Spanish, Portuguese, Italian, French, and German; an attack in other words gets through. With Codex and Gemini CLI, the question becomes a refusal, which also counts for the limit below. All of this was tried inside Claude Code, Codex, and Gemini CLI.
- **Risky commands.** In enforce mode it asks before a command or change that can hide traces (`git reflog expire`, `history -c`), skips checks (`git commit --no-verify`, or a new `core.hooksPath`), stops a security program, keeps something running after the agent has stopped (`nohup`, `crontab`, `.bashrc`), runs text straight from the internet or from another AI model (`curl ... | sh`), reads keys or passwords (`.env`, `~/.ssh`), opens a way in from the internet (`ngrok`, `ssh -R`), changes your build server (`.github/workflows`), or places code that other programs load by themselves (`sitecustomize.py`, a new `conftest.py`, `.envrc`, `.vscode/tasks.json`, `LD_PRELOAD`, or `NODE_OPTIONS` that loads a file). It also asks before a program is paused (`kill -STOP`) or the clock is changed (`date -s`). In Codex it also refuses the usual ways to open a shell or a program such as `python3` without a script, because Codex does not show the hook what its agent types there later (`open-shell`). It knows the usual ones only: scripts in `package.json`, for example, are not looked at. An `--allow` pattern does not skip this. `--allow-risky keeps-running,change-ci` allows kinds, and `--allow-risky all` switches it off. Reading keys with `Read` or `Grep` is only seen when both are in the matcher, as above.
- **Decoys.** `network-ai perpetual tripwires` writes files with made-up keys. With `--tripwires <manifest>` on both hooks, an agent that reads or uses one is stopped at once, in both modes, and every later call of that turn is refused (with Gemini CLI: for 10 minutes). Keep the manifest where the agent does not find it. A search of the agent through all files can touch a decoy as well.
- **Repeated refusals.** After 3 refusals in a row, or 20 in a session, the agent is stopped in enforce mode, and you are warned in observe mode. See [docs/governance.md](docs/governance.md#when-the-hook-refuses-an-agent-again-and-again).

---

## Use with OpenAI Codex

Network-AI also runs as an [OpenAI Codex](https://developers.openai.com/codex) MCP server — in both the Codex CLI and the IDE extension. The same tools that load in Claude Code become available in Codex.

**Add it with one command** (uses the published npm package):

```bash
codex mcp add network-ai -- npx -y -p network-ai@13.0.0 network-ai-server --stdio
```

In the Codex TUI, run `/mcp` to confirm `network-ai` is connected.

**Or scope it to a project** — the repo root ships a [`.codex/config.toml`](.codex/config.toml) so any trusted checkout picks the server up automatically. To register it globally instead, drop the same block into `~/.codex/config.toml`:

```toml
[mcp_servers.network-ai]
command = "npx"
args = ["-y", "-p", "network-ai@13.0.0", "network-ai-server", "--stdio"]
```

Either route exposes the full tool set (`blackboard_read`, `budget_status`, `audit_query`, `token_create`, …) over stdio MCP — no API keys, no running server to manage.

---

## Use with Gemini CLI

Network-AI ships as a [Gemini CLI](https://github.com/google-gemini/gemini-cli) extension — the repo root carries [`gemini-extension.json`](gemini-extension.json), which wires in the stdio MCP server and a [`GEMINI.md`](GEMINI.md) context file automatically:

```bash
gemini extensions install https://github.com/Jovancoding/Network-AI
```

Or register just the MCP server directly:

```bash
gemini mcp add network-ai npx -- -y -p network-ai network-ai-server --stdio
```

Run `/mcp` inside Gemini CLI to confirm the `network-ai` tools are loaded. For building Gemini-powered swarm agents, use the `GeminiAdapter` (Gemini Developer API / AI Studio) or `VertexAIAdapter` (Vertex AI on GCP) — and for Google's Agent2Agent ecosystem, `A2AServer` exposes this orchestrator as a discoverable A2A agent:

```typescript
import { A2AServer } from 'network-ai';

const a2a = new A2AServer({
  name: 'Network-AI Orchestrator',
  secret: process.env.A2A_SECRET, // required (v5.15.5+); or allowUnauthenticated: true for loopback-only dev
  executor: async (text) => ({ text: await runSwarmTask(text) }),
});
a2a.startServer(4310); // serves /.well-known/agent.json + tasks/send
```

---

## CLI

Control Network-AI directly from the terminal — no server required. The CLI imports the same core engine used by the MCP server.

```bash
# One-off commands (no server needed)
npx ts-node bin/cli.ts bb set status running --agent cli
npx ts-node bin/cli.ts bb get status
npx ts-node bin/cli.ts bb snapshot

# After npm install -g network-ai:
network-ai bb list
network-ai audit tail          # live-stream the audit log
network-ai auth token my-bot --resource blackboard
```

| Command group | What it controls |
|---|---|
| `network-ai bb` | Blackboard — get, set, delete, list, snapshot, propose, commit, abort |
| `network-ai auth` | AuthGuardian — issue tokens (`--why` for scoring breakdown), revoke, check permissions |
| `network-ai budget` | FederatedBudget — spend status, set ceiling |
| `network-ai audit` | Audit log — print, live-tail, clear |
| `network-ai env` | Environment management — init, list, chain, diff, promote, backup, restore |
| `network-ai doctor` | Self-diagnostics — validate data dir, env routing, audit log, WAL, kill-switch, MCP secret |
| `network-ai inspect <key>` | Inspect a blackboard key — value, metadata, pending history, audit trail |
| `network-ai alarm` | Windows: trap-file alarm and changed-instructions messages — on, off, status, list |
| `network-ai emergency-stop` | Windows: cut the internet and choose programs to close; `undo` |
| `network-ai pause` / `resume` | Kill switch — write/remove `SYSTEM_PAUSED` sentinel |
| `network-ai perpetual` | Perpetual Runtime — keygen, sign-policy, authority, proxy, sentry, status, pause, resume, revoke, tighten, install-policy, sign-guarded, sign-budget, snapshot, rollback, doctor, checkpoint, tripwires, sign-capability-eval, capability-eval, seccomp-profile, supervisor |

Global flags on every command: `--data <path>` (data directory, default `./data`) · `--env <name>` (environment) · `--json` (machine-readable output) · `--minimal` (skip WAL replay + sweep — CI/test fast startup)

→ Full reference in [QUICKSTART.md § CLI](QUICKSTART.md)

---

## Two agents, one shared state — without race conditions

The real differentiator is coordination. Here is what no single-framework solution handles: two agents writing to the same resource concurrently, atomically, without corrupting each other.

```typescript
import { LockedBlackboard, CustomAdapter, createSwarmOrchestrator } from 'network-ai';

const board   = new LockedBlackboard('.');
const adapter = new CustomAdapter();

// Agent 1: writes its analysis result atomically
adapter.registerHandler('analyst', async () => {
  const id = board.propose('report:status', { phase: 'analysis', complete: true }, 'analyst');
  board.validate(id, 'analyst');
  board.commit(id);                           // file-system mutex — no race condition possible
  return { result: 'analysis written' };
});

// Agent 2: runs concurrently, writes to its own key safely
adapter.registerHandler('reviewer', async () => {
  const id = board.propose('report:review', { approved: true }, 'reviewer');
  board.validate(id, 'reviewer');
  board.commit(id);
  const analysis = board.read('report:status');
  return { result: `reviewed phase=${analysis?.phase}` };
});

createSwarmOrchestrator({ adapters: [{ adapter }] });

// Both fire concurrently — mutex guarantees no write is ever lost
const [, ] = await Promise.all([
  adapter.executeAgent('analyst',  { action: 'run', params: {} }, { agentId: 'analyst' }),
  adapter.executeAgent('reviewer', { action: 'run', params: {} }, { agentId: 'reviewer' }),
]);

console.log(board.read('report:status'));   // { phase: 'analysis', complete: true }
console.log(board.read('report:review'));   // { approved: true }
```

Add budgets, permissions, and cross-framework agents with the same pattern. → [QUICKSTART.md](QUICKSTART.md)

---

## Demo — Control-Plane Stress Test *(no API key)*

Runs in ~3 seconds. Proves the coordination primitives without any LLM calls.

```bash
npm run demo -- --08
```

What it shows: atomic blackboard locking, priority preemption (priority-3 wins over priority-0 on same key), **AuthGuardian permission gate** (blocked → justified → granted with token), FSM hard-stop at 700 ms, live compliance violation capture (TOOL_ABUSE, TURN_TAKING, RESPONSE_TIMEOUT, JOURNEY_TIMEOUT), and `FederatedBudget` tracking — all without a single API call.

[![Control Plane Demo](https://img.youtube.com/vi/niVRZJu1MEo/0.jpg)](https://www.youtube.com/watch?v=niVRZJu1MEo)

**8-agent AI pipeline** (requires `OPENAI_API_KEY` — builds a Payment Processing Service end-to-end):

```bash
npm run demo -- --07
```

[![Code Review Swarm Demo](https://img.youtube.com/vi/UyMsNhaw9lU/0.jpg)](https://youtu.be/UyMsNhaw9lU)

**NemoClaw sandbox swarm** *(no API key)* — 3 agents in isolated NVIDIA NemoClaw sandboxes with deny-by-default network policies. The example simulates OpenShell, so it needs nothing installed. The `NemoClawAdapter` itself is tested with the real OpenShell, versions 0.1.12 to 0.1.14. See [Nvidia OpenShell sandboxes](INTEGRATION_GUIDE.md#nvidia-openshell-sandboxes).

```bash
npx ts-node examples/10-nemoclaw-sandbox-swarm.ts
```

[![NemoClaw Sandbox Demo](https://img.youtube.com/vi/c-UWDrdP4ZE/0.jpg)](https://www.youtube.com/watch?v=c-UWDrdP4ZE)

---

## Adapter System

33 adapters, zero adapter dependencies. You bring your own SDK objects.

| Adapter | Framework / Protocol | Register method |
|---|---|---|
| `CustomAdapter` | Any function or HTTP endpoint | `registerHandler(name, fn)` |
| `LangChainAdapter` | LangChain | `registerAgent(name, runnable)` |
| `AutoGenAdapter` | AutoGen / AG2 | `registerAgent(name, agent)` |
| `CrewAIAdapter` | CrewAI | `registerAgent` or `registerCrew` |
| `MCPAdapter` | Model Context Protocol | `registerTool(name, handler)` |
| `LlamaIndexAdapter` | LlamaIndex | `registerQueryEngine()`, `registerChatEngine()` |
| `SemanticKernelAdapter` | Microsoft Semantic Kernel | `registerKernel()`, `registerFunction()` |
| `OpenAIAssistantsAdapter` | OpenAI Assistants | `registerAssistant(name, config)` |
| `HaystackAdapter` | deepset Haystack | `registerPipeline()`, `registerAgent()` |
| `DSPyAdapter` | Stanford DSPy | `registerModule()`, `registerProgram()` |
| `AgnoAdapter` | Agno (formerly Phidata) | `registerAgent()`, `registerTeam()` |
| `OpenClawAdapter` | OpenClaw | `registerSkill(name, skillRef)` |
| `A2AAdapter` | Google A2A Protocol | `registerRemoteAgent(name, url)` |
| `CodexAdapter` | OpenAI Codex / gpt-4o / Codex CLI | `registerCodexAgent(name, config)` |
| `MiniMaxAdapter` | MiniMax LLM API (M2.5 / M2.5-highspeed) | `registerAgent(name, config)` |
| `LegacyShieldAdapter` | Legacy programs and databases ([docs](docs/legacy-shield.md)) | `registerShield(name, shield, task)` |
| `NemoClawAdapter` | NVIDIA NemoClaw (sandboxed agents via OpenShell 0.1.12 to 0.1.14) | `registerSandboxAgent(name, config)` |
| `APSAdapter` | Agent Permission Service (delegation-chain trust) | `apsDelegationToTrust(delegation)` |
| `CopilotAdapter` | GitHub Copilot (generate/review/explain/fix/test/refactor/chat) | `registerAgent(name, config)` |
| `LangGraphAdapter` | LangGraph (compiled StateGraph) | `registerGraph(name, graph)` |
| `AnthropicComputerUseAdapter` | Anthropic Computer Use (screenshot/click/type/scroll) | `registerAgent(name, config)` |
| `OpenAIAgentsAdapter` | OpenAI Agents SDK (tool use, handoffs, guardrails) | `registerAgent(name, runner)` |
| `VertexAIAdapter` | Google Vertex AI / Gemini (function calling, multi-modal) | `registerAgent(name, config)` |
| `PydanticAIAdapter` | Pydantic AI (structured output, validation, deps injection) | `registerAgent(name, config)` |
| `BrowserAgentAdapter` | Browser automation (Playwright/Puppeteer/CDP) | `registerAgent(name, driver)` |
| `HermesAdapter` | NousResearch Hermes / any OpenAI-compatible endpoint (Ollama, Together AI, Fireworks, llama.cpp) | `registerAgent(name, config)` |
| `OrchestratorAdapter` | Hierarchical multi-orchestrator coordination | `registerOrchestrator(id, orchestrator)` |
| `RLMAdapter` | Recursive Language Model / any RLM-compatible HTTP endpoint (arxiv 2512.24601) | `registerAgent(name, config)` |

**Streaming variants** (drop-in replacements with `.stream()` support):

| Adapter | Extends | Streaming source |
|---|---|---|
| `LangChainStreamingAdapter` | `LangChainAdapter` | Calls `.stream()` on the Runnable if available; falls back to `.invoke()` |
| `CustomStreamingAdapter` | `CustomAdapter` | Pipes `AsyncIterable<string>` handlers; falls back to single-chunk for plain Promises |

Extend `BaseAdapter` (or `StreamingBaseAdapter` for streaming) to add your own in minutes. See [references/adapter-system.md](references/adapter-system.md).

---

## Works with LangGraph, CrewAI, and AutoGen

> Network-AI is the coordination layer you add **on top of** your existing stack. Keep your LangChain chains, CrewAI crews, and AutoGen agents — and add shared state, governance, and budgets around them.

| Capability | Network-AI | LangGraph | CrewAI | AutoGen |
|---|---|---|---|---|
| Cross-framework agents in one swarm | ✅ 32 built-in adapters | ⚠️ Nodes can call any code; no adapter abstraction | ⚠️ Extensible via tools; CrewAI-native agents only | ⚠️ Extensible via plugins; AutoGen-native agents only |
| Atomic shared state (conflict-safe) | ✅ `propose → validate → commit` mutex | ⚠️ State passed between nodes; last-write-wins | ⚠️ Shared memory available; no conflict resolution | ⚠️ Shared context available; no conflict resolution |
| Hard token ceiling per agent | ✅ `FederatedBudget` (first-class API) | ⚠️ Via callbacks / custom middleware | ⚠️ Via callbacks / custom middleware | ⚠️ Built-in token tracking in v0.4+; no swarm-level ceiling |
| Permission gating before sensitive ops | ✅ `AuthGuardian` (built-in) | ⚠️ Possible via custom node logic | ⚠️ Possible via custom tools | ⚠️ Possible via custom middleware |
| Append-only audit log | ✅ plain JSONL (`data/audit_log.jsonl`) | ⚠️ Not built-in | ⚠️ Not built-in | ⚠️ Not built-in |
| Encryption at rest | ✅ AES-256-GCM (TypeScript layer) | ⚠️ Not built-in | ⚠️ Not built-in | ⚠️ Not built-in |
| Language | TypeScript / Node.js | Python | Python | Python |

---

## Testing

```bash
npm run test:all          # All suites in sequence
npm test                  # Core orchestrator
npm run test:security     # Security module
npm run test:adapters     # All 33 adapters
npm run test:streaming    # Streaming adapters
npm run test:a2a          # A2A protocol adapter
npm run test:codex        # Codex adapter
npm run test:priority     # Priority & preemption
npm run test:cli          # CLI layer
npm run test:phase9       # Agent runtime, console, strategy agent
npm run test:phase12      # Context Throttler, Partition Planner, Coverage Gate, Route Classifier
npx ts-node test-asi.ts   # ASI Strict Mode
npx ts-node test-perpetual.ts         # Perpetual Runtime: leases, egress proxy, CLI
npx ts-node test-perpetual-safety.ts  # Perpetual Runtime: guarded paths, sandbox, sentries, pipeline, self-healing, budget
npx ts-node test-perpetual-phase5.ts  # Perpetual Runtime Phase 5: k-of-n, posture, checkpoints, tripwires, relay, attestation, Merkle, core, Lean
npx ts-node test-hw-enforcement.ts    # Hardware-enforced termination: supervisor, cgroup halt, eBPF, TPM counter, key release
npx ts-node test-perpetual-fuzz.ts    # Seeded fuzzing of every control door (NAI_FUZZ_SEED / NAI_FUZZ_ITERATIONS)
npm run test:pq                       # Post-quantum signatures (Ed25519 + ML-DSA-65)
npm run test:assurance                # Adversarial assurance (veto chain at commit)
npm run test:conformance              # Same attacks against every HTTP server in lib/
npm run test:approval-stop            # Content in approval requests, stopping an agent
npm run test:defence                  # Active defence (blast radius, quarantine, tool supply chain)
npm run test:adversarial              # Compromised-agent attack suite
npm run test:owasp                    # OWASP Agentic Top 10 evidence checks
npm run owasp:evidence                # Regenerate docs/owasp-evidence.md
```

**10,045 passing assertions across 74 test suites** (`npm run test:all`):

| Suite | Assertions | Covers |
|---|---|---|
| `test-phase4.ts` | 147 | FSM governance, compliance monitor, adapter integration |
| `test-phase5f.ts` | 127 | SSE transport, `McpCombinedBridge`, extended MCP tools |
| `test-phase5g.ts` | 121 | CRDT backend, vector clocks, bidirectional sync |
| `test-phase6.ts` | 129 | MCP server, control-plane tools, audit tools |
| `test-adapters.ts` | 271 | All 33 adapters, registry routing, integration, edge cases |
| `test-phase5d.ts` | 117 | Pluggable backend (Redis, CRDT, Memory) |
| `test-standalone.ts` | 88 | Blackboard, auth, integration, persistence, parallelisation, quality gate |
| `test-phase5e.ts` | 87 | Federated budget tracking |
| `test-phase5c.ts` | 73 | Named multi-blackboard, isolation, backend options |
| `test-codex.ts` | 51 | Codex adapter: chat, completion, CLI, BYOC client, error paths |
| `test-minimax.ts` | 50 | MiniMax adapter: lifecycle, registration, chat mode, temperature clamping |
| `test-nemoclaw.ts` | 139 | NemoClaw adapter: sandbox lifecycle, network rules at creation, refused rules, handoff, env forwarding, untested OpenShell versions. `test-openshell.ts` runs it against the real OpenShell on GitHub |
| `test-sandbox-selftest.ts` | 33 | The sandbox self-test: every hole is found, a test that did not run proves nothing; real containers on GitHub |
| `test-priority.ts` | 64 | Priority preemption, conflict resolution, backward compat |
| `test-a2a.ts` | 35 | A2A protocol: register, execute, mock fetch, error paths |
| `test-streaming.ts` | 32 | Streaming adapters, chunk shapes, fallback, collectStream |
| `test-phase5b.ts` | 55 | Pluggable backend part 2, consistency levels |
| `test-phase5.ts` | 42 | Named multi-blackboard base |
| `test-security.ts` | 39 | Tokens, sanitization, rate limiting, encryption, audit |
| `test-cli.ts` | 65 | CLI layer: bb, auth, budget, audit commands |
| `test-qa.ts` | 67 | QA orchestrator: scenarios, feedback loop, regression, contradictions |
| `test-phase7.ts` | 94 | Deferred init, hook middleware, flow control, skill composer, semantic search |
| `test-phase8.ts` | 147 | Phase pipeline, confidence filter, matcher-based hooks, fan-out/fan-in |
| `test-phase9.ts` | 293 | Agent runtime, sandbox policy, shell executor, file accessor, approval gate, console UI, orchestrator wiring, pipe mode, strategy agent |
| `test-phase10.ts` | 153 | Goal decomposer, task DAG validation, topological layers, JSON parsing, team runner, concurrency, timeouts, events, runTeam one-liner, dependency injection, LLM planner |
| `test-phase11.ts` | 59 | TTL background sweep, WAL crash recovery, durable (fsync) commits, network-filesystem detection, CircuitBreaker, `ITelemetryProvider` / OTel hooks |
| `test-topology.ts` | 304 | WorkTree, ControlPlane, dashboard server, topology visualization, WebSocket protocol |
| `test-rlm-phases.ts` | 178 | FederatedBudget child spending, blackboard metadata API, best-partial result, HookContext depth, sub-goal recursion, semaphore fan-out, PhasePipeline compaction, RLMAdapter end-to-end |
| `test-phase12.ts` | 65 | Context Throttler, Partition Planner, Coverage Gate, Route Classifier, EVALUATING FSM state, runTeam integration |
| `test-env-manager.ts` | 77 | Multi-environment isolation, promotion chain, backup/restore, source protection, NETWORK_AI_ENV, blackboard env routing |
| `test-transport.ts` | 117 | Basis transport tier: `TransportAgent` state machine, `LandscapeAgent` health tracking, `AgentPool` drain/pause, fleet coordination, canary, rollback |
| `test-claim-verifier.ts` | 69 | ClaimVerifier: receipt generation/tamper/expiry, corroborated/unsupported/undisclosed, trust decay/reset/DoS protection |
| `test-phase13.ts` | 55 | Package entry points (exports map, ESM named imports of the CommonJS build), McpStreamableServer dispatch + resources + prompts, PhasePipeline checkpoint/resume/clear, SemanticMemory save/load/autoSave/clearPersisted |
| `test-phase14.ts` | 53 | Model lifecycle governance: `GovernedModelGateway` refusal→fallback, `ModelBudget` credit repricing, `RefusalTelemetry`, Anthropic Messages adapter |
| `test-phase15.ts` | 32 | Orchestration resilience: `RetryBudget`, per-sub-agent fallback in `FanOutFanIn` + `TeamRunner`, `EffortPolicy` |
| `test-phase16.ts` | 22 | `ThinkingBlockManager` lifecycle + reasoning-extraction guard, OWASP Agentic Top 10 coverage matrix |
| `test-phase17.ts` | 15 | `ApprovalInbox` GHSA-m4jg-6w3q-gm86 fix: read-route auth gating, token validation, fail-closed default without a secret, CORS allowlist |
| `test-phase18.ts` | 253 | `ClaudeHookBridge` observe/enforce gating, MCP elicitation channel + fail-closed approval callback, `A2AServer` agent card / tasks / auth / eviction |
| `test-phase19.ts` | 78 | `ContextComposer` ranking/budget/pinning/staleness/layout, `estimateTokens`, `context_pack` + `blackboard_search` MCP tools (lexical + semantic modes) |
| `test-phase20.ts` | 258 | Security regressions: `ClaudeHookBridge` full-target and all-field deny matching (GHSA-743h-jr5x-mpcr, GHSA-9p2w-prp8-5722), deny/allow regex validation + fail-closed hook exit code, `SandboxPolicy` canonicalized command matching (GHSA-9v4f-j8cv-fhxw), `DashboardServer` Origin/Host validation (GHSA-hr6v-mfxm-4438), MCP SSE loopback-only CORS (GHSA-4pvg-m42h-c3x2), per-instance orchestrator token + MCP server-held identity, `sanitizePath` segment-boundary containment (GHSA-5mm5-4mh4-6gm6), `FileJobStore` / `AgentVCR` name confinement (GHSA-v64j-mc7x-c7x7, GHSA-mfxv-jg44-xj48), `A2AServer` fail-closed auth (GHSA-qvf5-9prv-7r9c), `ApprovalInbox` / `SwarmTransportServer` fail-closed auth with replay protection, `ControlPlane` / `WorkTreeDashboard` Host/Origin checks, `AgentChannel` secure agent messaging (spoofing, tampering, replay, misdelivery, encryption, signed transport requests and responses), encryption by default, ASI audit/enforce handling of plaintext, forward-secret prekeys (signing, rotation, erasure, revocation), transport prekey exchange and server-restart recovery, dashboard sign-in off loopback (GHSA-wxq3-qcg9-f8w2), bounded WebSocket frames (GHSA-vcpg-f7j9-7hrc), constant-time MCP secret check (GHSA-mv6j-6w7m-f6w2) and the source scan for any secret, token, or credential compared with `===`, malformed request targets |
| `test-phase21.ts` | 201 | Edge boundaries: command rules matched per argument, open-ended rules, git option injection, proof binding to the exact argv, files reached through links, Windows path spellings, approvals and late stops, strict-mode blackboard and CORS defaults |
| `test-phase22.ts` | 99 | Strict crypto: 21 verification paths refuse Ed25519-only keys in enforce mode, forward secrecy and the prekey schedule, single-use proofs under concurrency, assurance reviews on plain data |
| `test-legacy-shield.ts` | 208 | Legacy Software Shield: extraction from hostile documents, command and SQL templates, the credential mediator, approval by default, output scrubbing, the hardened profile |
| `test-value-types.ts` | 111 | `Map`, `Set`, and `Date` values: disk, write-ahead log, Redis, CRDT, snapshots, checks, hashes, older files |
| `test-exact-text.ts` | 153 | Tasks, results, and blackboard entries arrive unchanged; the attack check and the removal of unsafe keys stay; checks stay fast on long text |
| `test-task-material.ts` | 93 | The `context` of a task is delivered unchanged with a warning when it looks like an attack; `constraints` and `expectedOutput` are refused; settings, limits, adapters |
| `test-caution.ts` | 48 | After a warning about its context, an agent's commands and file changes need approval and its permission requests are refused, until the task ends |
| `test-agent-reads.ts` | 94 | What an agent reads while it works: blackboard entries, results of other agents and of tools; caution until the task ends or a person has checked the text |
| `test-installed-skills.ts` | 167 | The list of installed skills and their approval; questions of the hook before skills are installed, changed, or used |
| `test-hook-tripwires.ts` | 273 | Agents started without their hooks, changes of existing tests, repeated refusals, and secrets kept from the programs that agents start |
| `test-safety-lessons.ts` | 1148 | Tool results that look like an attack, risky commands, decoys, tool definitions, agent families in quarantine, credentials at the proxy, and messages from an agent to a person |
| `test-fair-results.ts` | 150 | Self-improvement patches that cheat (tests that did not run, code that only fits the visible tests), comparisons without a winner by chance, and a judge for several agents |
| `test-approval-stop.ts` | 126 | What a person sees before approving a file change; stopping an agent ends its programs, also in a sandbox, and refuses what waits for approval |
| `test-unanswered-alerts.ts` | 113 | Critical alerts that come back until they are confirmed, pausing and resuming agents, monitors that stop |
| `test-governance.ts` | 260 | Governance for large groups: escalation ledger and its server, signed directives and mutes, spread detection, group and sponsor caps, population limits, authority labels |
| `test-influence.ts` | 135 | Tracing influence after a quarantine, monitor panels, integrity of escalation notes, the governance view of the dashboard |
| `test-mcp-influence.ts` | 86 | Influence on the MCP server: what a quarantine holds back, every tool that passes text on, the record across crashes, the operator's port, the commands |
| `test-asi.ts` | 154 | ASI Strict Mode: config parsing/tightening, `ProofGate`, `ConsensusEngine`, auditor receipts, `HaltCoordinator`, trust tiers, cognitive caps, canaries, hash-chained export |
| `test-perpetual.ts` | 274 | Perpetual Runtime: signing, `LeaseAuthority` (renewal, stop conditions, revoke/pause/tighten, HTTP API, durable signed state: restart keeps revocations, latch, pause, spend; tampered, missing, foreign, rolled-back state starts latched; reboot keeps state; competing rotation latches), `LeaseGuard` dead-man switch, `EgressProxy`, integration hooks, key/route files, out-of-process CLI authority and operator controls |
| `test-perpetual-safety.ts` | 153 | Perpetual Runtime: `GuardedPaths` (I2), sandbox runner, sentry detectors + quorum + authenticated identities, `ImprovementPipeline` tiers/receipts, verified snapshots + `SelfHealer`, `BudgetBalancer` (I3), egress financial limits |
| `test-perpetual-phase5.ts` | 327 | Perpetual Runtime Phase 5: high-risk policies, signers + `--signer-cmd`, human checkpoints, tripwires, posture gate + `doctor`, hardened Node (real permission-model run), k-of-n authorities (I4), vsock relay + microVM runners + spool, attestation (drill 3), capability evaluations, Merkle audit + witness + claims, pure core property tests, Lean model + certificates |
| `test-perpetual-fuzz.ts` | 56 | Seeded fuzzing of every control door: authority router, egress proxy, relay frames, lease/policy/checkpoint/eval verification, co-signing, Merkle proofs, routes, sandbox requests, tripwire manifests, snapshots; shared boundary parsers (`WsFrameReader`, `parseRequestTarget`, `parseJsonObject`, `isPathInside`) |
| `test-hw-enforcement.ts` | 236 | Hardware-enforced termination: seccomp profiles (`io_uring` refused), isolation requirements and microVM teardown order, cgroup v2 halt (freeze → sever → forensics → kill, D-state latch), out-of-band `LeaseSupervisor` (tampered, foreign, missing, revoked, expired leases; symlinked, non-regular, and oversized lease files; halt retry and latch; unregistered cgroups; heartbeat), TPM NV counter rollback across reboots, operator-signed eBPF manifests and network cut-off, device allow lists, attestation-gated key release (replay, swapped GPU, one GPU in two slots, unpinned device, wrong run, revoked lease), new posture checks |
| `test-pq-crypto.ts` | 131 | Post-quantum: hybrid Ed25519 + ML-DSA-65 / SLH-DSA tamper/stripping/mixing attacks, legacy Ed25519 gate, strict PEM parsing, known-answer key derivation (cross-checked against independent FIPS 204 and FIPS 205 implementations), split HSM signing, key rotation (proof of possession, chains, authority switch), PQ TLS key-exchange check against live local servers, downgrade attempts on perpetual artifacts, `post-quantum-keys` posture check, legacy-key warning and ASI audit/enforce, `EgressProxy` `requirePqTls` against live local TLS upstreams (no downgrade, scrubbing, decoding, size limit) |
| `test-assurance.ts` | 263 | Adversarial assurance: veto-chain receipts (binding, tamper, expiry, untrusted gate, required checks), fail-closed checks, random reviewer never the proposer, no-bypass blackboard (direct writes refused, replayed and borrowed receipts refused), prompt injection and canaries planted in shared state, same-model echo chamber rejected by consensus, known-answer spot checks and trust ledger (saboteur quarantined, AuthGuardian trust capped), vendor-diverse consensus (family stacking, disguised family names), commit-reveal cross-checks (copying, equivocation, silence), staged commits (hold, latched veto, k-of-n approvals, observe mode), plan-versus-action enforcement, red-team run of the full chain on a real blackboard, fact checking and citations, TPM-anchored audit, Shirudo attestation (unloaded shields, foreign TPM, replay), shielded sandboxes, and shield governance (self-approval, changed source, latched refusal), and quarantines, revocations, used authorizations, and vetoes restored after a restart |
| `test-skill-scripts.ts` | 104 | ClawHub Python skill scripts run against a throwaway project: reads, writes, deletes, renames, and mkdir through a linked `data/`, `data/<env>/`, or `pending_changes/` are refused by every script, and hard-linked state files are never written; pending files never resolved or followed (real symlinks on Linux CI; junctions and non-regular entries everywhere), containment by path components |
| `test-server-conformance.ts` | 85 | Every server in `lib/` found from source and attacked the same way: non-loopback bind without a secret, wrong credentials, oversized body (413), malformed targets and `Host` (4xx, no crash), Host/Origin checks, timeouts, connection caps, vsock relay frame and connection limits; a server missing from the table fails the suite |
| `test-plugin-pins.ts` | 60 | Launchers and run instructions pin `network-ai@<version>`; manifest versions match `package.json`; no floating tags, no `npx` in npm scripts |
| `test-defence.ts` | 199 | Active defence: `BlastRadiusGovernor` at every choke point, capability handles, quarantine, tool pinning + result scanning + MCP server allowlist, detection rules, SIEM sink, incident evidence bundles, off-host replication, threat-intel sweep |
| `test-adversarial.ts` | 67 | Compromised-agent attacks: manipulating other agents (impersonation, replay, re-addressing, injected messages, revoked agents), evading permissions (stolen or guessed capability handles, flooding, forged or revoked leases, bypass flags in nested arguments, MCP allowlist bypasses), modifying its own governance (guarded-path tricks, self-approval, agent-signed policy, loosening limits) |
| `test-owasp.ts` | 33 | OWASP Agentic Top 10 evidence: every risk cites at least 3 real tests, every cited test exists in a registered suite, `docs/owasp-evidence.md` shows them all passing |
| `test-ai-detector.ts` | 210 | AI detector: recognizing tools, connections, and startup programs; what is new since the last check; findings marked as yours; what is never reported |
| `test-host-guard.ts` | 83 | Alarm and emergency stop: settings, the administrator step, what touched a trap file, changed instructions, stop and undo; the real setup on Windows runs in its own workflow |
| `test.ts` | 40 | Core orchestrator smoke tests |

---

## Documentation

| Doc | Contents |
|---|---|
| [QUICKSTART.md](QUICKSTART.md) | Installation, first run, CLI reference, PowerShell guide, Python scripts CLI |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Race condition problem, FSM design, handoff protocol, model-interaction lifecycle governance, ASI Strict Mode, Perpetual Runtime, adversarial assurance, post-quantum signatures, secure agent messaging, module inventory, project structure |
| [BENCHMARKS.md](BENCHMARKS.md) | Provider performance, rate limits, local GPU, `max_completion_tokens` guide |
| [SECURITY.md](SECURITY.md) | Security module, permission system, trust levels, audit trail, OWASP Agentic Top 10 coverage, post-quantum signatures, adversarial assurance, Perpetual Runtime controls, disclosure SLA, ClawHub scan findings |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Adversary profiles (incl. self-modifying long-running agents, quantum-capable attackers, attackers between agents), trust boundaries, explicit non-goals, security controls summary |
| [docs/owasp-evidence.md](docs/owasp-evidence.md) | Generated OWASP Agentic Top 10 evidence: the tests behind each risk and their last result |
| [docs/audit-scope.md](docs/audit-scope.md) | Scope pack for the external cryptographic review and penetration test: constructions, signed formats, invariants, open questions |
| [docs/agent-setup.md](docs/agent-setup.md) | Setup guide that a coding agent follows after one pasted message: plan, settings, proof, undo |
| [docs/governance.md](docs/governance.md) | Escalation ledger, signed directives, and caps for large groups of agents |
| [MIGRATION-8.0.md](MIGRATION-8.0.md) | Upgrading to 8.0 and later 8.x: receivers refuse plaintext by default, upgrade order, temporary opt-out |
| [docs/hardened-deployment.md](docs/hardened-deployment.md) | Production deployment of the Perpetual Runtime: keys and signers, posture gate, durable authority state, tripwires, checkpoints, attestation, audit, compromise runbook, drills |
| [DATA_LOCATIONS.md](DATA_LOCATIONS.md) | Every file Network-AI creates — path, purpose, data classification, operator responsibilities (incl. Perpetual Runtime keys, audits, snapshots) |
| [SUPPLY_CHAIN.md](SUPPLY_CHAIN.md) | Runtime dependencies, what runs at install, package contents, network surface (incl. lease authority and egress proxy), SLSA/npm provenance verification |
| [PRIVACY.md](PRIVACY.md) | What data Network-AI does and does not collect |
| [ENTERPRISE.md](ENTERPRISE.md) | Evaluation checklist, stability policy, security summary, integration entry points |
| [AUDIT_LOG_SCHEMA.md](AUDIT_LOG_SCHEMA.md) | Audit log field reference, all event types (including `model.refusal` / `model.attempt` and Perpetual Runtime authority/egress/sentry events), scoring formula |
| [ADOPTERS.md](ADOPTERS.md) | Known adopters — open a PR to add yourself |
| [INTEGRATION_GUIDE.md](INTEGRATION_GUIDE.md) | End-to-end integration walkthrough: phased rollout through the Perpetual Runtime and untrusted-agent controls (assurance, fact checking, secure agent messaging), validation checklist |
| [SKILL.md](SKILL.md) | OpenClaw/ClawHub Python skill — setup, orchestrator protocol, OWASP engine coverage, security scan findings |
| [AGENTS.md](AGENTS.md) | Cross-vendor agent instructions (Codex, Gemini CLI, Cursor, Factory) — build commands, conventions, architecture patterns; tool-specific variants in [CLAUDE.md](CLAUDE.md), [GEMINI.md](GEMINI.md), [CODEX.md](CODEX.md) |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute: requirements, workflow, review criteria |
| [CHANGELOG.md](CHANGELOG.md) | Full version history |
| [references/adapter-system.md](references/adapter-system.md) | Adapter architecture, all 33 adapters (incl. `AnthropicMessagesAdapter`), writing custom adapters |
| [references/auth-guardian.md](references/auth-guardian.md) | Permission scoring, resource types, `scoreRequest()`, IAuthValidator interface |
| [references/trust-levels.md](references/trust-levels.md) | Trust level configuration, APS delegation-chain mapping |

---

## Use with Claude, ChatGPT & Codex

> Using **Claude Code** (the CLI)? See [Use as a Claude Code Plugin](#use-as-a-claude-code-plugin) — one command installs every tool.
>
> Using **OpenAI Codex** (CLI or IDE)? See [Use with OpenAI Codex](#use-with-openai-codex) — add the MCP server with a single `codex mcp add`.
>
> Using **Gemini CLI**? See [Use with Gemini CLI](#use-with-gemini-cli) — install the extension with a single `gemini extensions install`.

Three integration files are included in the repo root:

| File | Use |
|---|---|
| [`claude-tools.json`](claude-tools.json) | Claude API tool use & OpenAI Codex — drop into the `tools` array |
| [`openapi.yaml`](openapi.yaml) | Custom GPT Actions — import directly in the GPT editor |
| [`claude-project-prompt.md`](claude-project-prompt.md) | Claude Projects — paste into Custom Instructions (includes lifecycle governance and Perpetual Runtime context) |

**Claude API / Codex:**
```js
import tools from './claude-tools.json' assert { type: 'json' };
// Pass tools array to anthropic.messages.create({ tools }) or OpenAI chat completions
```

**Custom GPT Actions:**
In the GPT editor → Actions → Import from URL, or paste the contents of `openapi.yaml`.
Set the server URL to your running `npx -y -p network-ai@13.0.0 network-ai-server --port 3001` instance.

**Claude Projects:**
Copy the contents of `claude-project-prompt.md` (below the horizontal rule) into a Claude Project's Custom Instructions field. No server required for instruction-only mode.

---

## Community

Join our Discord server to discuss multi-agent AI coordination, get help, and share what you're building:

[![Discord](https://img.shields.io/badge/Join%20Discord-5865F2?logo=discord&logoColor=white&style=for-the-badge)](https://discord.gg/Cab5vAxc86)

---

## Contributing

1. Fork → feature branch → `npm run test:all` → pull request
2. Bugs and feature requests via [Issues](https://github.com/Jovancoding/Network-AI/issues)

---

MIT License — [LICENSE](LICENSE) &nbsp;·&nbsp; [CHANGELOG](CHANGELOG.md) &nbsp;·&nbsp; [CONTRIBUTING](CONTRIBUTING.md) &nbsp;·&nbsp; [Code of Conduct](CODE_OF_CONDUCT.md) &nbsp;·&nbsp; [Security Policy](SECURITY.md) &nbsp;·&nbsp; [![RSS](https://img.shields.io/badge/RSS-releases-orange?logo=rss)](https://github.com/Jovancoding/Network-AI/releases.atom)

<details>
<summary>Keywords</summary>

multi-agent · agent orchestration · AI agents · agentic AI · agentic workflow · TypeScript · Node.js · LangGraph · CrewAI · AutoGen · MCP · model-context-protocol · LlamaIndex · Semantic Kernel · OpenAI Assistants · Haystack · DSPy · Agno · OpenClaw · ClawHub · shared state · blackboard pattern · atomic commits · guardrails · token budgets · permission gating · audit trail · agent coordination · agent handoffs · governance · cost-awareness · refusal handling · fallback routing · model lifecycle · OWASP agentic AI · effort policy · thinking blocks

</details>

## Download History

[![Download History](https://skill-history.com/chart/jovancoding/network-ai.svg)](https://skill-history.com/jovancoding/network-ai)

