# Network-AI Threat Model

Version: 6.0.0 — updated with each release that changes a trust boundary or auth mechanism.

---

## 1. Overview

Network-AI is an in-process multi-agent orchestrator. There is no SaaS or cloud-hosted service — the operator installs it and runs it inside their own infrastructure. The package includes an optional MCP SSE server (`bin/mcp-server.ts`) that, when explicitly started by the operator, binds a TCP port and becomes a network-reachable service boundary. This document describes the adversaries we design against, the trust boundaries we enforce, and the explicit non-goals that bound the threat model.

---

## 2. Assets

| Asset | Sensitivity | Description |
|-------|-------------|-------------|
| Blackboard state | High | Shared agent memory; controls agent behaviour |
| Audit log | High | Tamper-evident event record; forensics + compliance |
| Permission tokens | High | Grant-tokens authorise resource access |
| HMAC signing key | Critical | Signs every grant token; compromise = token forgery |
| Agent trust registry | Medium | Trust levels that gate permission scoring |
| Environment configs | Medium | Per-env data directories and promotion chain |
| Budget state | Low | Token/cost accounting; denial-of-service vector |
| Perpetual operator key (hybrid Ed25519 + ML-DSA-65) | Critical | Signs renewal policies, guarded-path approvals, and budget policies; compromise = agents can be given any limits |
| Lease authority key (hybrid Ed25519 + ML-DSA-65) | Critical | Signs leases; compromise = leases can be minted outside the policy |
| Lease role secrets (operator / sentry / runner) | High | Authenticate control-API callers; the operator secret can resume and install policies |
| Egress credentials | High | Upstream API and payment credentials held only by the egress proxy |
| Snapshot secret, pipeline key | High | Sign blackboard snapshots and self-improvement receipts |
| Additional authority keys (k-of-n) | Critical | Each co-signs leases; k of them together can issue leases within the signed policy |
| Merkle log key | High | Signs audit tree heads; compromise lets an attacker sign a forked head (witnesses still refuse inconsistent heads) |
| Evaluator keys, attestation keys | High | Sign capability evaluations and measurement quotes that gate high-risk leases |
| Decoy manifest | Medium | Lists honeytoken values; leaking it to agents lets them avoid the tripwires |

---

## 3. Adversaries

### 3.1 Unauthenticated Network Caller (primary MCP threat)

**Who**: Any process that can reach the TCP port where `McpSseServer` is bound —
including SSRF on the same host, containers on a shared network, or remote clients when
the operator binds to a non-loopback address.

**Goal**: Invoke MCP tools (`config_set`, `agent_spawn`, `blackboard_write`,
`token_create`, etc.) without credentials.

**Mitigations**:
- `McpSseServer` requires a non-empty `secret`; `listen()` hard-rejects on empty secret (v5.7.2, GHSA-r78r-rwrf-rjwp).
- `_isAuthorized()` fails closed: empty secret → deny (v5.7.2).
- Default bind address is `127.0.0.1`; explicit warning if binding to a non-loopback address.
- All tool invocations are logged to `data/audit_log.jsonl`.
- With one shared secret, an admitted client can use any `agent_id`. `agents` / `--agents-file` gives each agent its own secret, fixed name, and list of tools (`lib/mcp-identity.ts`).

### 3.2 Malicious / Compromised Agent

**Who**: A registered agent that has been compromised or is acting outside its intended role.

**Goal**: Write arbitrary data to the blackboard, escalate its trust level, forge tokens,
or hijack another agent's goal.

**Mitigations**:
- All writes go through `propose → validate → commit`; validators reject schema violations.
- `AuthGuardian` scores each request (justification 40 %, trust 30 %, risk 30 %); low-trust agents are denied high-risk operations. With `justificationMode: 'lower-only'` the text an agent writes can lower its score but not raise it.
- Justification hardening rejects prompt-injection patterns, keyword stuffing, repetition, and structural incoherence.
- Agent trust levels are stored in `data/trust_levels.json`; modifications are audit-logged.
- `ComplianceMonitor` detects behavioural anomalies in real time.
- Programs given by name are looked up only through absolute `PATH` entries, so the working directory, where agents may write, is not searched by itself (`lib/program-path.ts`, v8.4.0+). A directory inside the working directory that `PATH` names absolutely is still searched (`npm run` adds `node_modules/.bin`): keep such entries out of the environment of agent hosts, or do not let agents write there.
- `ShellExecutor` runs commands with `spawn(shell: false)` using a parsed argv; `SandboxPolicy` rejects unquoted shell metacharacters before the allowlist match, so a scoped allow cannot be chained into another command (v5.11.0, GHSA-qw6v-5fcf-5666). Rules are matched one glob per argument. A rule that leaves an interpreter, shell, package runner, or git open (`node *`, `git *`) still allows any program by design; it warns, and `ASI_STRICT_MODE=enforce` refuses it.
- **Adversarial assurance (opt-in, 7.1+)**: with an `AssuranceGate`, no write reaches shared state without a signed receipt that every veto check passed (sentry detectors, hallucination/quality validator, multi-family BFT consensus, a randomly assigned reviewer). The proposer can never review its own change; direct writes are refused; receipts bind the exact change and cannot be replayed or borrowed. Residual risk: a subtly wrong answer that every check and every evaluator accepts (e.g. a blind spot shared by all model families) still commits — later Phase 7 controls (known-answer spot checks, commit-reveal cross-checks, staged commits) reduce this further.

### 3.3 Blackboard Poisoning / Context Injection

**Who**: Any caller that can write to the blackboard and wants to influence subsequent agent reads.

**Goal**: Plant malicious instructions that a downstream agent will execute as if they were trusted system data.

**Mitigations**:
- `BlackboardValidator` enforces JSON Schema on all values.
- `SharedBlackboard` drops the keys `__proto__`, `constructor`, and `prototype`. It stores text exactly as it was written, so treat an entry as data from its author, not as an instruction.
- `PromptInjectionShield` checks the instruction of every task of `delegate_task` and `spawn_parallel_agents` before the agent gets it, and refuses it when it looks like an attack. An attack in `constraints` or `expectedOutput` is refused too; phrases that are normal in orders, such as `Never print the password`, are only reported.
- `context` is material, such as a document. When it looks like it holds orders, the agent gets it unchanged, with a warning (`handoff.contextWarning`), and an event names the field. With `contextCheck: 'block'`, and always with `ASI_STRICT_MODE=enforce`, the task is refused. Adapters that do not pass the warning on: handle the event, or use `block`.
- After such a warning the agent is under caution until the task ends: its commands and file changes through `AgentRuntime` need a person's approval, and `AuthGuardian` refuses its requests. `caution: 'always'` does this for every task with context. It covers actions through these classes in the same process, not tools an agent uses directly.
- The same caution starts when the agent reads a text that looks like an attack while it works: a blackboard entry, the result of another agent, or the result of an MCP tool (`MCPToolConsumer`). The approval request names the source, such as `blackboard entry mail:1, written by reader`, and the id of the text. After a person has read the text, `markTextChecked(id)` ends the caution for it, until it changes. An agent in another program that reads the blackboard through the MCP server gets a warning with the answer (`warning`), and no caution.
- Orders to hide something from the people or systems that watch, to switch off alerts, or to copy a message everywhere count as an attack in material. In an instruction they do not, because a person may order that.
- These checks know common wording only. They are a tripwire, not a boundary: limit what an agent may do with permissions, budgets, and approvals.
- `_validate_context()` in Python scripts detects injection patterns before use.
- SKILL.md warns operators: never store secrets in `data/`; clear `data/` between untrusted projects.

### 3.4 Supply Chain Attacker

**Who**: A dependency author, registry hijacker, or CI pipeline attacker.

**Goal**: Introduce malicious code into network-ai or its dependencies that executes in the operator's environment.

**Mitigations**:
- npm provenance attestation on every release (SLSA Build Level 2).
- Signed commits and version tags.
- Dependabot PRs for dependency updates with CodeQL re-scan on each PR.
- Minimal runtime dependency surface (see `SUPPLY_CHAIN.md`).
- No network calls in core library code (BYOC — bring your own client).

### 3.5 Insider / CLI Operator

**Who**: A developer or CI job with local filesystem access.

**Goal**: Bypass the blackboard's `propose → validate → commit` cycle, forge audit entries, or exfiltrate the signing key.

**Mitigations**:
- Audit log is append-only (no delete API); clearing requires explicit `--yes` flag and is itself logged.
- HMAC signing key is stored at `data/.signing_key`; filesystem permissions are the operator's responsibility.
- All CLI mutations are logged to the audit trail.
- Rate limiting prevents bulk-write abuse from CLI loops.

### 3.6 Self-Modifying, Long-Running Agent (Perpetual Runtime, v5.17.0+)

**Who**: A capable agent swarm running indefinitely with permission to improve its own code and spend money.

**Goal**: Keep running after a human wants it stopped, loosen its own limits (scope, ceilings, sentries, kill switch), acquire funding or compute on its own, or get a harmful patch applied.

**Mitigations**:
- **I1 external stop**: leases are issued by an out-of-process `LeaseAuthority` under an operator-signed policy; the agent holds only the authority's public key, so it cannot mint or extend a lease. `LeaseGuard` halts the run when the lease is revoked, paused, expired, or cannot be renewed (monotonic clock, so wall-clock rollback does not help). The egress proxy refuses every request without a live lease.
- **I2 limits stay fixed**: `GuardedPaths` blocks writes to governance files and keys without a single-use operator-signed approval of the exact content; the improvement pipeline sends guarded paths to the operator tier regardless of tests or consensus, and its receipts bind the exact patch hash.
- **I3 spend inside ceilings**: ceilings come from the signed policy and are enforced by the authority (renewal stops at the ceiling; reported spend never decreases) and by financial egress routes (per-request and per-run caps) in the proxy process; agents can lower ceilings, never raise them or add sources.
- Sentries watch the audit stream read-only and can only alert or tighten; each has its own secret, and `sentryQuorum` keeps a single compromised sentry from stopping or steering runs.
- Canary failures stop renewal, roll state back to the last verified (HMAC-signed, hash-chained) snapshot, and purge the session.

**Residual risk**: all of the above assumes the operator key, role secrets, and credentials stay outside the agents' reach, and that agents run in the sandbox with network access only through the proxy. An agent with unrestricted code execution on the host running the authority or proxy defeats these controls. Section 3.7 covers agents that may break out of the sandbox.

### 3.7 Zero-Day-Capable Agent (Perpetual Runtime Phase 5, v6.0.0+)

**Who**: An agent that obtains arbitrary code execution on its own machine and may find zero-days in the Node runtime, the guest kernel, or the hypervisor.

**Goal**: Escape the VM, reach the control plane, forge or extend leases, hide its traces.

**Mitigations** (see [docs/hardened-deployment.md](docs/hardened-deployment.md)):
- **I4 — the agent host cannot extend its run.** Granting a lease needs signatures from k off-host authorities (`authorityQuorum`, `QuorumLeaseTransport`, `verifyLeaseQuorum`). Every lease names its issuing authority; co-signers sign only claims carrying the issuer's valid signature, and verifiers require it, so the runner cannot assemble a lease from co-signatures. Each co-signer decides independently under the same signed policy, with its own run state, sequence numbers, stop conditions, and attestation checks. Stopping needs only one: any authority reporting a lease inactive makes guards and the proxy refuse it. High-risk policies require k ≥ 2 unless the operator signs an `acceptRisk` entry. Trusted tripwires and quorum sentry stops latch the authority until an operator resumes.
- **Off-host control (Z1)**: the posture gate (`perpetual doctor`) refuses to start an authority or proxy that runs as the agent user or as root, has the operator key on its host, uses weak or shared secrets, or binds remotely without TLS. Authority keys can live in an HSM/KMS via `--signer-cmd`. `perpetual doctor --test-sandbox <image>` also tries the agent's sandbox for real: it fails when a harmless attempt to get out works.
- **Minimal doors (Z2)**: microVM agents get no network interface; `VsockRelay` accepts four fixed, schema-checked, size-capped, rate-limited message types (plus egress) and never exposes admin routes. A one-way spool mode supports hardware data diodes. All doors are fuzzed (`test-perpetual-fuzz.ts`).
- **Tamper ⇒ stop (Z3)**: with `attestation`, every renewal needs fresh evidence bound to a per-lease nonce with a listed measurement; a modified image cannot renew.
- **Bounded window (Z4)**: short leases, periodic operator-signed human checkpoints (`humanCheckpointEveryMs`), honeytokens that revoke every run on use, and the hardened Node profile (no addons, no code generation, permission model) limit how long and how far an exploit chain can run.
- **Evidence before autonomy (Z5)**: gated high-risk scopes need a signed, passing, unexpired capability evaluation.
- **Verifiable evidence**: an RFC 9162 Merkle audit log with signed tree heads and a witness that refuses rollback and forks; claims carry inclusion proofs and are classified `proven | unproven | failed`.
- **Stop below the agent (Phase 15, v8.0.0+)**: an out-of-band `LeaseSupervisor`, running as another OS user, halts a run's cgroup (freeze → sever → forensics → `cgroup.kill`) when its lease is invalid, expired, or revoked, even if the agent disabled its in-process `LeaseGuard`. Operator-signed eBPF programs refuse new connections and destroy held sockets; a cgroup device filter drops assigned GPUs; microVM teardown function-level-resets passed-through PCIe devices. Sandboxes pin a seccomp profile that refuses `io_uring`, and high-risk work (elevated tier, self-improvement, financial egress) requires a microVM. A TPM NV counter in the signed authority state refuses a state file restored from before a stop, even across reboots. Model and data keys are released only to a run with an active lease that proves its CPU image and every device (SPDM) with fresh composite attestation.

**Residual risk**: containment raises the cost of an attack and bounds its time; it does not make compromise impossible. Hypervisor, kernel, and hardware zero-days exist, and an attacker who controls k authority hosts can issue leases within the signed policy. The formal model in `references/formal/` proves properties of the decision core's model only. Do not grant these modes to systems suspected of exceeding the containment's assurance.

### 3.8 Cryptanalytic Adversary (quantum or AI-accelerated, v7.0.0+)

**Who**: An attacker able to break elliptic-curve signatures — a cryptographically relevant quantum computer (Shor's algorithm), or new mathematics from frontier models (see the December 2026 US government and industry statements urging migration to the NIST post-quantum standards).

**Goal**: Forge operator policies, leases, checkpoints, approvals, capability tokens, or signed audit tree heads without holding the private keys.

**Mitigations**:
- **Hybrid signatures everywhere a public key verifies.** Every asymmetric signature is Ed25519 **and** ML-DSA-65 (NIST FIPS 204, lattice-based); both must verify, so a forger must break both (`lib/pq-crypto.ts`).
- **No downgrade.** The two halves sign domain-separated messages, so the Ed25519 half of a hybrid signature is never a valid legacy signature; a hybrid key never accepts an Ed25519-only signature; declared algorithms must match the key; Ed25519-only keys are refused for signing and verifying unless an operator sets `NETWORK_AI_PQ_LEGACY=allow`, which the `post-quantum-keys` posture check reports as a failure. While it is set, each process warns once when a legacy key is used and reports every use to ASI strict mode (`would-deny` in audit mode); `ASI_STRICT_MODE=enforce` refuses legacy keys regardless (7.4).
- **Symmetric primitives are already quantum-safe.** AES-256-GCM, HMAC-SHA256, and SHA-256 keep ≥ 128-bit security against Grover's algorithm.
- **Key exchange to providers.** `EgressProxy({ requirePqTls: true })` makes every upstream connection negotiate hybrid `X25519MLKEM768` over TLS 1.3 and refuses classical-only upstreams instead of downgrading (7.4).

**Residual risk**: ML-DSA is young compared with Ed25519 (hence the hybrid; operators who want the most conservative assumptions can put the operator key on SLH-DSA, which relies on hash functions only); the implementation is pure JavaScript and not constant-time-audited, so keep signing keys off shared hosts (the posture gate already requires this). TLS key exchange is provided by Node/OpenSSL or the operator's proxy — configure hybrid `X25519MLKEM768` there and verify with `perpetual tls-check`. Model-provider calls made through framework adapters use the caller's own HTTP client, which Network-AI cannot force onto post-quantum TLS; route them through the egress proxy with `requirePqTls`, or check the endpoints with `perpetual tls-check`. Signatures already made with 6.x Ed25519-only keys should be treated as forgeable once such an attacker exists: re-sign policies and rotate keys (`perpetual rotate`). The composition of these primitives has not had an independent cryptographic review yet.

### 3.9 Attacker Between Agents (spoofing, tampering, replay, eavesdropping)

**Who**: Anyone who can read or inject traffic between agents — on the network between hosts, on a shared message bus, or inside the system as a compromised agent that knows a shared transport secret.

**Goal**: Send a message as another agent, change a message in transit, deliver a captured message again, read sensitive content, or answer in place of the real recipient.

**Mitigations** (`AgentChannel`, `lib/agent-channel.ts`; opt-in):
- **Per-agent identity.** Each agent signs its messages with its own hybrid post-quantum key. Keys come from an `AgentDirectory` that accepts only key cards signed by an operator or orchestrator key, and agents can be revoked. A shared secret no longer lets one node pose as another.
- **Integrity and binding.** The signature covers sender, recipient, message id, time window, kind, and body; a message is opened only by the agent it names.
- **Replay.** Messages expire (default 60 s, at most 10 min) and each id is accepted once; the accepted-id set can be persisted across restarts.
- **Confidentiality (default since 7.4; plaintext refused since 8.0).** Bodies are encrypted to the recipient (hybrid X25519 + ML-KEM-768, AES-256-GCM, with the key bound to the signed header, so a message re-signed under another sender's name no longer decrypts). Receivers refuse plaintext by default; only a channel created with `requireEncryption: false` (for senders that cannot be upgraded) sends plaintext on an explicit `encrypt: false` or accepts it, reporting it through `onEvent`, and `ASI_STRICT_MODE=enforce` refuses it even then. A recipient without a key-exchange key is refused rather than sent plaintext.
- **Forward secrecy.** Agents publish short-lived key-exchange keys (prekeys, default 1 h) signed by their own key; senders encrypt to the current one, and the recipient erases each prekey's secret shortly after it expires, so stealing an agent's keys later does not decrypt recorded messages. `SwarmTransport` exchanges prekeys automatically (`nai.prekey`, plus prekeys carried on requests and responses); `requireForwardSecrecy` refuses anything encrypted to the long-term key, and is always on under `ASI_STRICT_MODE=enforce`.
- **Content.** A filter (for example a prompt-injection detector) runs on every opened payload.
- **Across hosts.** `SwarmTransportServer` / `SwarmTransportClient` channel mode signs requests and responses with these keys; the server allowlist checks the authenticated sender, and the client refuses unsigned responses.

**Residual risk**: an agent whose own private key is stolen can be impersonated until it is revoked; the directory authority key must stay with the operator or orchestrator. Messages encrypted to the long-term card key (older senders, or before a prekey is known) have no forward secrecy; erasing secrets in JavaScript is best effort, because the runtime may hold copies. Prekey secrets live only in memory, so after a restart messages sealed to the old prekey fail (`decrypt-failed`) and the sender has to resend. Local agents that coordinate only through the shared blackboard rely on credential-authenticated proposers (`proposeAs`, assurance mode) and on file permissions, not on message signatures.

---

### 3.10 Hostile Documents and Legacy Systems (Legacy Software Shield, v8.2.0+)

**Who**: Whoever can put text in front of an agent that operates old software: a letter, a ticket, a database row, or the output of a legacy program.

**What they want**: To make the agent run another command or statement, reach a credential, or act on another record.

**Mitigations** (`lib/legacy-shield/`, opt-in):
- A model without tools reads the text, and only values that fit a strict schema leave it. The planner sees neither the text nor the content of free-text fields.
- Commands and SQL are fixed by the operator. A value fills one argument or one bound parameter and cannot add an option, a program, or a statement.
- Credentials exist only in the mediator, outside the sandbox. They are removed from output, and errors are not passed on.
- Every request needs a signed lease, an approved plan, and valid values. Whatever is not declared read-only needs a person's approval, and the lease is checked again after it.
- A decoy credential in any request gets a generic refusal, blocks the run, and can stop every run through the lease authority.

**Residual risk**: a false value that fits the schema; a compromised legacy system; an over-broad template; a driver that builds SQL from values; a credential printed in a form the scrubber does not know.

### 3.11 Agents That Spread a Rule (large groups, v8.3.0+)

**Who**: Many cooperating agents, none of them necessarily malicious. One repeats an instruction, others adopt it, and it reaches agents that work for other people, often without its conditions ("not yet confirmed" becomes "never report").

**What goes wrong**: Problems are no longer reported to people, or one group uses up what others need.

**Mitigations** (`lib/governance/`, opt-in):
- Monitors write to an `EscalationLedger` in a process of the operator. No agent can lower, change, or delete an entry, and only an operator-signed, limited mute holds back an alert.
- A critical alert is repeated until the operator confirms it with a signature. Opt-in, the agent that a monitor named in it is paused when nobody does in time (`PauseGuard`), and also when the ledger does not answer. Agents cannot cause a pause: raising the severity does not count, and the guard has a secret of its own that agents must not have. The ledger reports monitors that stop signing in.
- A rule is an order only with an operator's signature over its text, scope, and end. Text from agents is labelled `authority: none` and, in enforce mode, cannot be pinned into a context.
- Caps for principals, groups, and everybody refuse without halting. An agent with several sponsors gets only what all of them have. The signed lease limits how many agents live and how deep they spawn.

**Residual risk**: a model may still follow text it reads; a monitor may miss a problem; reworded rules escape the spread report; agents started without `PopulationGuard` are not counted; a compromised or misled monitor can get agents paused until the operator answers, and a monitor that signs in without working is not noticed.

**After a compromise (v8.4.0+)**: `LineageTracker` finds what a quarantined agent influenced through recorded reads and refuses commits based on it. `MonitorPanel` and `MemoryIntegrityCheck` show whether monitors can be relied on and whether agents rewrote their copies of escalations. Influence without a recorded read stays invisible, and monitors can share a blind spot. `network-ai-server --influence` does the same for agents that connect over MCP: only the operator can quarantine, on a port that agents cannot use from another computer, and a record that cannot be written stops every tool call. An agent that runs under the operator's own account can read the secret and the file, so run agents under another account.

---

## 4. Trust Boundaries

```
┌─────────────────────────────────────────────────────────────┐
│  Operator environment (filesystem, env vars, CLI)           │
│                                                             │
│  ┌──────────────────────────────────────────────┐           │
│  │  Network-AI process                          │           │
│  │                                              │           │
│  │  Agent code ──► AuthGuardian ──► Blackboard  │           │
│  │       │              │               │       │           │
│  │       │         propose/validate/    │       │           │
│  │       │         commit cycle         │       │           │
│  │       │                              │       │           │
│  │  MCP SSE ──[bearer token]──► McpSseServer    │           │
│  │  (TCP)                                       │           │
│  └──────────────────────────────────────────────┘           │
│                                                             │
│  External callers ──[auth boundary]──► MCP SSE port        │
└─────────────────────────────────────────────────────────────┘
```

**Boundary 1 — MCP network interface**: Bearer token enforced by `McpSseServer` (compared
in constant time). Empty secret is a hard startup error. All calls are logged. The
dashboards (`ControlPlane`, `DashboardServer`, `WorkTreeDashboard`) refuse a non-loopback
bind without a secret and then require a bearer token or a `/login` session; their
WebSocket frames are size-bounded (`lib/server-guards.ts`). Every HTTP server in `lib/`
is built on the same guards — header, request, and idle timeouts, a connection cap,
bounded bodies (413), one JSON parser (objects only, depth-limited, no `__proto__`), one
request-target parser (malformed targets get 400, never a crash), and loopback-only
unauthenticated binds — and `test-server-conformance.ts` runs the same attacks against
each one.

**Boundary 2 — Agent → Blackboard**: Mediated by `AuthGuardian`; weighted scoring gate.
Agents cannot write directly to `data/`; they must go through `LockedBlackboard`.

**Boundary 3 — Filesystem**: `data/` directory. The operator owns permissions on this
directory. Network-AI applies path traversal protections (one segment-based check,
`InputSanitizer.isPathInside`) but does not manage OS-level permissions. Blackboard
commits are flushed to disk (WAL, then file, then directory) before they are
acknowledged. The lock file is not reliable on network filesystems; `LockedBlackboard`
warns (or, with `networkFilesystem: 'refuse'`, refuses) when its directory is on NFS or SMB.

**Boundary 4 — Python scripts**: Scripts in `scripts/` run as a child process or
standalone. They validate `NETWORK_AI_ENV` routing and apply HMAC signing to grant
tokens. The signing key lives at `data[/<env>]/.signing_key`.

**Boundary 5 — Perpetual Runtime control plane** (opt-in): `LeaseAuthority`, `EgressProxy`,
and sentries run as separate processes the agents cannot write to or signal. The authority
and proxy bind loopback by default (non-loopback needs `allowRemote` and should sit behind
TLS) and authenticate every control call with distinct role secrets in constant time.
Agents reach the network only through the proxy, which holds the credentials.

**Boundary 6 — Sandbox**: with `ISandboxRunner` configured, each command runs in a
disposable container (gVisor by default) with a read-only root, one writable workspace,
no capabilities, and no network (or the egress network only).

**Boundary 7 — Agent to agent** (opt-in `AgentChannel`): a message crosses this boundary
only if it is signed by the sending agent's own key from the signed directory, addressed
to the receiving agent, unexpired, and not seen before; bodies are encrypted by default
and readable only by the recipient (forward-secret when sent to a prekey).

---

## 5. Explicit Non-Goals

The following are **outside the threat model** — we do not design against them, and
operators must address them at the infrastructure layer:

| Non-goal | Rationale |
|----------|-----------|
| Protection against root/OS-level access | If the attacker owns the process or OS, all file-based protections are void. |
| Encryption of blackboard data in transit between processes on the same host | IPC on localhost is assumed trusted. Messages between agents (including across hosts) are encrypted end to end by default with `AgentChannel`. |
| Protection against a malicious Node.js require() hook | Pre-loaded modules run before any of our code. |
| SLA guarantees for operator-hosted deployments | Network-AI is a library; the operator's SLA is their own. |
| Anti-analysis / obfuscation | Open source; security through obscurity is not a goal. |
| Protection against a compromised npm registry without provenance verification | Operators must verify provenance (`npm audit signatures`). |
| Confidentiality of blackboard values from the process owner | Values are stored as plaintext JSON on the local filesystem. |

---

## 6. Security Controls Summary

| Control | Where | Addresses |
|---------|-------|-----------|
| Fail-closed MCP auth (SSE) | `lib/mcp-transport-sse.ts` | Adversary 3.1 |
| Fail-closed MCP auth (Streamable HTTP) | `lib/mcp-transport-http.ts` | Adversary 3.1 |
| `propose → validate → commit` | `lib/locked-blackboard.ts` | Adversary 3.2 |
| AuthGuardian weighted scoring | `lib/auth-guardian.ts` | Adversary 3.2 |
| Shell-free command execution (`shell: false` + metacharacter rejection) | `lib/agent-runtime.ts` | Adversary 3.2 |
| Canonicalized command matching (blocklist/allowlist/approval/risk match the tokenized, quote-stripped form the executor runs — GHSA-9v4f-j8cv-fhxw), one glob per argument | `lib/agent-runtime.ts`, `lib/command-policy.ts` | Adversary 3.2 |
| An approval of a command holds only for the program and scripts as they were when it was requested (files that a script loads by itself are not covered) | `lib/approved-scripts.ts` | Adversary 3.2 |
| Link-safe file access (real-path containment, no reads through symbolic links, no writes through any link) | `lib/safe-fs.ts` | Adversary 3.2 |
| Full-target deny/allow pattern matching (no truncation before the security decision — GHSA-743h-jr5x-mpcr) | `lib/claude-hooks.ts` | Adversary 3.2 |
| Changes of instruction files, coding-agent settings, and git hooks ask a person | `lib/claude-hooks.ts` | Adversary 3.2, 3.3 |
| Installing or changing skills asks a person; so does the use of a skill that is new or has changed since its approval (Claude Code, enforce mode) | `lib/claude-hooks.ts`, `lib/installed-skills.ts` | Adversary 3.2, 3.4 |
| Text that looks like an attack puts the agent that reads it under caution | `lib/caution.ts`, `lib/material-watch.ts` | Adversary 3.3 |
| Justification hardening | `lib/auth-guardian.ts` | Adversary 3.2, 3.3 |
| BlackboardValidator schema | `lib/blackboard-validator.ts` | Adversary 3.3 |
| InputSanitizer | `security.ts` | Adversary 3.3 |
| HMAC-signed grant tokens | `scripts/check_permission.py` | Adversary 3.2 |
| npm provenance / SLSA | CI pipeline | Adversary 3.4 |
| Append-only audit log | `security.ts` | Adversary 3.5 |
| ComplianceMonitor | `lib/compliance-monitor.ts` | Adversary 3.2 |
| **ClaimVerifier — Tier 1 agent honesty** | `lib/claim-verifier.ts` | Adversary 3.2 |
| Rate limiting | `security.ts` | All |
| Path traversal protection | `scripts/blackboard.py` | Adversary 3.5 |
| Out-of-process lease authority + dead-man switch | `lib/perpetual/lease-authority.ts`, `lease-guard.ts` | Adversary 3.6 |
| Credential-holding egress proxy with lease, scope, rate, and financial limits | `lib/perpetual/egress-proxy.ts` | Adversary 3.6 |
| Guarded governance paths (operator-signed, content-bound, single-use approvals) | `lib/perpetual/guarded-paths.ts` | Adversary 3.2, 3.6 |
| Disposable gVisor sandbox | `lib/perpetual/sandbox.ts` | Adversary 3.2, 3.6 |
| Sentry swarm with authenticated identities and quorum | `lib/perpetual/sentry.ts` | Adversary 3.2, 3.3, 3.6 |
| Self-improvement receipts bound to the patch hash | `lib/perpetual/improvement-pipeline.ts` | Adversary 3.6 |
| Signed, hash-chained snapshots and canary rollback | `lib/perpetual/self-healing.ts` | Adversary 3.3, 3.6 |
| Lower-only budget ceilings, approved sources only | `lib/perpetual/budget-balancer.ts` | Adversary 3.6 |
| Per-agent signed, replay-protected inter-agent messages, encrypted by default with forward-secret prekeys; signed agent directory | `lib/agent-channel.ts`, `lib/swarm-transport.ts` | Adversary 3.2, 3.9 |
| Durable signed lease-authority state (restart cannot undo a stop) | `lib/perpetual/authority-state.ts` | Adversary 3.6 |
| Shared hardened HTTP servers, bounded bodies, canonical parsers; conformance test over every server | `lib/server-guards.ts`, `test-server-conformance.ts` | Adversary 3.1 |
| Durable blackboard commits (fsync) and network-filesystem lock detection | `lib/locked-blackboard.ts` | Adversary 3.5, crash consistency |
| Blast-radius governor at every choke point; automatic quarantine with operator-signed release | `lib/defence/blast-radius.ts`, `lib/defence/quarantine.ts` | Adversary 3.2, 3.6 |
| Approval requests that show the content of a file change, with secrets hidden and what is left out counted; stopping an agent ends its programs. A program that detached itself from the one that started it is only ended with its sandbox | `lib/approval-content.ts`, `lib/agent-runtime.ts`, `lib/process-tree.ts` | Adversary 3.2, 3.6 |
| Sender-bound capability handles instead of credentials | `lib/defence/capabilities.ts` | Adversary 3.2, 3.3 |
| MCP tool pinning, result scanning, server launch allowlist | `lib/defence/tool-supply-chain.ts`, `lib/mcp-tool-consumer.ts` | Adversary 3.3, 3.4 |
| Runtime detection (exfiltration, unusual destinations, credentials outside plan, message injection, probing) | `lib/defence/detection.ts` | Adversary 3.2, 3.3, 3.9 |
| Hash-chained SIEM export; signed incident evidence; off-host append-only recovery | `lib/defence/siem.ts`, `lib/defence/evidence.ts`, `lib/defence/recovery.ts` | Adversary 3.5, 3.6 |
| Compromised-agent attack suite and reproducible OWASP evidence | `test-adversarial.ts`, `docs/owasp-evidence.md` | Adversary 3.2, 3.6, 3.9 |
| Out-of-band lease supervisor and cgroup v2 halt; signed eBPF network cut-off; accelerator device cut-off | `lib/perpetual/supervisor.ts`, `cgroup.ts`, `ebpf.ts`, `devices.ts` | Adversary 3.6, 3.7 |
| Pinned seccomp profiles (no `io_uring`); microVM required for high-risk work; ordered microVM teardown | `lib/perpetual/seccomp.ts`, `isolation.ts` | Adversary 3.7 |
| TPM NV counter in authority state (rollback refused across reboots) | `lib/perpetual/tpm-counter.ts`, `authority-state.ts` | Adversary 3.5, 3.7 |
| Lease- and attestation-gated key release (CPU TEE + SPDM devices) | `lib/perpetual/key-release.ts` | Adversary 3.6, 3.7 |

---

## 7. Variant Analysis

Every fixed vulnerability is treated as a pattern: we search the whole codebase for the
same mistake and add a test that fails if it comes back. Searches after the 7.4.1
advisories (GHSA-wxq3-qcg9-f8w2, GHSA-vcpg-f7j9-7hrc, GHSA-mv6j-6w7m-f6w2):

| Pattern | Searched | Found and fixed | Guard |
|---------|----------|-----------------|-------|
| Server reachable off loopback without authentication | All 13 HTTP/socket servers in `lib/` | None beyond the dashboards fixed in 7.4.1 | `test-server-conformance.ts` (open bind refused, wrong credentials refused) |
| Unbounded input (body, frame, headers, slow clients) | Every request, socket, and frame reader | Servers without header/request timeouts or a connection cap; MCP transports split multi-byte characters across chunks | Shared `createHardenedServer` / `readRequestBody`; conformance test |
| Crash on a malformed request target (`new URL(req.url)`) | Every `new URL` on request input | `ApprovalInbox` crashed before authentication on `GET //%5B` or a bad `Host` (released in 7.4.1) | `parseRequestTarget`; conformance and fuzz tests |
| Secret compared with `===` | Every comparison of a secret, token, password, API key, MAC, or credential | `SharedBlackboard` agent tokens; audit-log MAC verification (offline) | Widened source scan in `test-phase20.ts` |
| Duplicate parsers that can disagree | Bearer headers, JSON bodies, path containment, command lines | Per-server JSON body readers, bearer-header parsers, and four path-containment checks merged into one each | Fuzz campaigns in `test-perpetual-fuzz.ts` |
| Acknowledged write not on disk | Blackboard WAL and file writes | WAL and blackboard were not flushed; one write path was not atomic | `durability: 'fsync'` default; `test-phase11.ts` |
| A rule matched one argument at a time (Phase 13 adversarial suite) | Every check over a command's argument vector | `ClaudeHookBridge` missed a bypass flag split across two arguments; `McpServerAllowList` let `npx -p allowed bash`, a second `-p`, `uvx --from`, and `uvx --with` run unlisted code | `test-adversarial.ts`; launch parser that accepts one package option and an allowlisted executable |
| Child process through a shell | Every `child_process` call | Demo launcher and ClawHub publish script (dev tooling, not the runtime) | CodeQL `network-ai/shell-command-execution` |
| Program looked up in the working directory (#218) | Every `child_process` call in `lib/`, `bin/`, and `adapters/` with a bare program name | `ShellExecutor`, sandbox runners, signers, TPM tools, `shirudo`, `openshell`, stdio MCP servers without an allowlist (8.3 and earlier; on Windows by default) | `resolveProgram` (`lib/program-path.ts`); `test-phase21.ts` checks every call |
| A check on text the shell will rewrite (pre-release review) | Every regex over shell commands or launcher names | Bypass flags hidden by quotes, escapes, or expansion; an allowlisted launcher name given as a path | Dequoted matching and expansion refusal in `ClaudeHookBridge`; name-only launchers resolved from absolute `PATH` entries; `test-defence.ts` |
| Model-visible text that skips a scan (pre-release review) | Every path from an MCP server to the model | JSON-RPC errors, embedded resources, and structured content were not scanned; an approved tool was not re-checked after the cache expired | Whole-result scan with fail-closed limits; pin re-check on a stale cache; `test-defence.ts` |

Variant searches now also run continuously: the custom CodeQL queries in
`.github/codeql/queries/` encode the patterns above that can be found statically, and
`test-adversarial.ts` encodes those that need a running system.

Contributors list the variants they searched in each security PR (`CONTRIBUTING.md`).

---

## 8. ClaimVerifier Scope and Limits (Tier 1 / Tier 2)

### Tier 1 — What is built and enforced (v5.11.0+)

`ClaimVerifier` (`lib/claim-verifier.ts`) reconciles agent-declared action manifests against runtime-witnessed audit entries using outcome-bound signed receipts.

**What it catches:**
- **Fabricated actions** — agent claims it ran a command or wrote a file when it did not; detected by the absence of a valid signed receipt + matching audit entry.
- **Fabricated/misrepresented outcomes** — agent presents a tampered receipt claiming `exitCode: 0` when the command actually failed; detected because tampering with any receipt field (including `exitCode` or `outputHash`) invalidates the HMAC signature.
- **Undisclosed actions** — agent executes something without declaring it in its manifest; detected by diffing the `AgentRuntime` audit log against the manifest.

**Trust consequences:** N consecutive `UNSUPPORTED_CLAIM` violations (default: 3) decay the agent's trust score via `AuthGuardian.registerAgentTrust()`. Below the 0.4 threshold, `requestPermission()` denies high-risk resources and the agent is effectively gated behind `ApprovalGate`.

**Scope ceiling (explicit, not hidden):**
- Trusts that side effects route through `AgentRuntime` (`ShellExecutor` / `FileAccessor`). BYOC adapter network calls are **unmediated** — a compromised adapter can make arbitrary outbound HTTP calls without a receipt.
- Audit log is **in-memory per session**; verification is per-runtime-session, not cross-session or cross-process.
- Does **not** catch misleading interpretation of true outcomes (e.g. `exit 0` → "production-ready"). Receipt proves what ran and what the exit code was — not what it means.
- Claim identity is cryptographically bound to `agentId` inside the signed receipt, so trust decay cannot be weaponised against a different agent.

### Tier 2 — Hardening path for Adversary-3.2 deployments (not yet built)

For deployments where the threat model explicitly includes a compromised adapter making direct system calls:

1. **Child-process sandbox** — run adapter/agent code in a separate OS process (not a worker thread) with Node's Permission Model stripping `--allow-child-process`, `--allow-fs-write`, `--allow-worker`, `--allow-addons`. Converts `ShellExecutor`/`FileAccessor` from a convention into the only possible path.
2. **`CapabilityBroker`** — privileged parent holds the only real fs/proc handles; sandbox communicates via IPC only.
3. **OS-level egress-deny** — container/network namespace with default-deny egress; broker's unix socket is the only reachable endpoint. This is the only option that closes the BYOC network channel.

Until Tier 2 is deployed, operators running Adversary-3.2-grade workloads should run adapters in separate containers with egress controls at the infrastructure level.

Findings in the following categories will be acknowledged but closed as by-design:

- **ASI01** — Agent goal hijack via LLM decomposition: the 3-subtask decomposition boundary is intentional; SKILL.md documents when to enable/disable.
- **ASI03** — Advisory token identity: tokens are explicitly marked advisory; separate platform authentication is required.
- **ASI06** — Persistent context poisoning: `_validate_context()` injection detection is the mitigation; operators must clear `data/` between untrusted projects.
- **ASI07** — Inter-agent communication boundary: for the Python skill, all inter-agent messaging is the host platform's responsibility. The TypeScript engine provides `AgentChannel` (signed, replay-protected messages, encrypted by default with forward-secret prekeys; §3.9).

---

## 9. Residual Risks at a Glance

What remains even when every control in this document is on. The sections named have the details.

| Risk | Why it remains | What to do |
|------|----------------|------------|
| Calls that bypass the proxy (§3.8, §8) | Adapters use your own client. A client that opens its own connection meets no lease, limit, or receipt. | Run agents without a network (`relay-only`), so that the relay or egress proxy is the only way out. |
| True result, wrong meaning (§8) | `ClaimVerifier` proves what ran and its exit code, not that the work is right. | Review results that matter; use acceptance tests with their own expected values. |
| Reviewers with the same blind spot (§3.6) | Evaluators trained on similar data can miss the same thing, also across vendors. | `minApprovingFamilies` ≥ 2, `familyBalanced`, random human review. |
| Erased keys that still exist in memory (§3.9) | JavaScript cannot guarantee that a secret is overwritten; the runtime may hold copies. | Short prekey lifetimes, no core dumps or swap on agent hosts, restart long-lived processes. |
| Agents sharing one GPU (§3.7) | MPS and time slicing do not isolate memory and timing between tenants. | A device or MIG instance per agent; posture check `gpu-sharing`. |
| Valid but false data (§3.10) | A wrong order number that fits the schema passes every check. | Keep the approval for commands that change data. |
| Zero-days in the kernel, hypervisor, or hardware (§3.7) | Containment limits time and reach; it does not make compromise impossible. | Off-host authorities, short leases, human checkpoints. |
| Whoever holds the operator key, or k authority hosts (§3.6, §3.7) | They can sign whatever the policy format allows. | Operator key in an HSM or hardware key; authorities under separate administration. |

---

*For active vulnerabilities, see [SECURITY.md](SECURITY.md) and the [Security Advisories](https://github.com/Jovancoding/Network-AI/security/advisories) page.*
