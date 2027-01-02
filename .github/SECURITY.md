# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 13.0.x  | ✅ Yes — full support (current) |
| 12.1.x  | ✅ Security fixes only |
| 12.0.x  | ✅ Security fixes only |
| 11.0.x  | ✅ Security fixes only |
| 10.0.x  | ✅ Security fixes only |
| 9.3.x   | ✅ Security fixes only |
| 9.2.x   | ✅ Security fixes only |
| 9.1.x   | ✅ Security fixes only |
| 9.0.x   | ✅ Security fixes only |
| 8.6.x   | ✅ Security fixes only |
| 8.5.x   | ✅ Security fixes only |
| 8.4.x   | ✅ Security fixes only |
| 8.3.x   | ✅ Security fixes only |
| 8.2.x   | ✅ Security fixes only |
| 8.1.x   | ✅ Security fixes only |
| 8.0.x   | ✅ Security fixes only |
| 7.4.x   | ✅ Security fixes only |
| 7.3.x   | ✅ Security fixes only |
| 7.2.x   | ✅ Security fixes only |
| 7.1.x   | ✅ Security fixes only |
| 7.0.x   | ✅ Security fixes only |
| 6.0.x   | ✅ Security fixes only (Ed25519-only signatures — upgrade to 7.x for post-quantum) |
| 5.17.x  | ✅ Security fixes only |
| 5.16.x  | ✅ Security fixes only |
| 5.15.x  | ✅ Security fixes only |
| 5.14.x  | ✅ Security fixes only |
| 5.13.x  | ✅ Security fixes only |
| 5.12.x  | ✅ Security fixes only |
| 5.11.x  | ✅ Security fixes only |
| 5.10.x  | ✅ Security fixes only |
| 5.9.x   | ✅ Security fixes only |
| 5.8.x   | ✅ Security fixes only |
| 5.7.x   | ✅ Security fixes only |
| 5.6.x   | ✅ Security fixes only |
| 5.5.x   | ✅ Security fixes only |
| 5.4.x   | ✅ Security fixes only |
| 5.3.x   | ✅ Security fixes only |
| 5.2.x   | ✅ Security fixes only |
| 5.1.x   | ✅ Security fixes only |
| 5.0.x   | ✅ Security fixes only |
| 4.15.x  | ✅ Security fixes only |
| 4.14.x  | ✅ Security fixes only |
| 4.13.x  | ✅ Security fixes only |
| 4.12.x  | ✅ Security fixes only |
| 4.9.x   | ✅ Security fixes only |
| 4.8.x   | ✅ Security fixes only |
| 4.7.x   | ✅ Security fixes only |
| 4.6.x   | ✅ Security fixes only |
| 4.5.x   | ✅ Security fixes only |
| 4.4.x   | ✅ Security fixes only |
| 4.3.x   | ✅ Security fixes only |
| 4.0.x – 4.2.x | ⚠️ Security fixes only |
| < 4.0   | ❌ No support |

**Do NOT open a public GitHub issue for security vulnerabilities.**

Instead, please report security issues privately:

1. Go to the [Security Advisories](https://github.com/Jovancoding/Network-AI/security/advisories) page
2. Click **"Report a vulnerability"**
3. Provide a clear description, reproduction steps, and impact assessment

You will receive an acknowledgment within 48 hours and a detailed response within 7 days.

## Security Measures in Network-AI

Network-AI includes built-in security features:

- **AES-256-GCM encryption** for blackboard data at rest
- **HMAC-SHA256 / hybrid post-quantum (Ed25519 + ML-DSA-65) signed tokens** via AuthGuardian with trust levels and scope restrictions
- **Rate limiting** to prevent abuse
- **Path traversal protection** in the Python blackboard (regex + resolved-path boundary checks)
- **Input validation** on all 20+ public API entry points
- **Secure audit logging** with tamper-resistant event trails
- **Justification hardening** (v3.2.1) -- prompt-injection detection (16 patterns), keyword-stuffing defense, repetition/padding detection, structural coherence validation
- **FSM Behavioral Control Plane** (v3.3.0) -- state-scoped agent and tool authorization via `JourneyFSM` and `ToolAuthorizationMatrix`; unauthorized actions blocked with `ComplianceViolationError`
- **ComplianceMonitor** (v3.3.0) -- real-time agent behavior surveillance with configurable violation policies, severity classification, and async audit loop
- **Named Multi-Blackboard API** (v3.4.0) -- isolated `SharedBlackboard` instances per name with independent namespaces, validation configs, and agent scoping; prevents cross-task data leakage
- **QA Orchestrator Agent** (v4.11.0) -- scenario replay through quality gates, cross-agent contradiction detection, feedback loop with retry limits, and regression tracking with historical snapshots
- **Deferred Adapter Initialization** (v4.12.0) -- adapters are materialized only on first use via `registerDeferred()`, preventing untrusted adapter code from running at startup
- **Adapter Hook Middleware** (v4.12.0) -- `beforeExecute` / `afterExecute` / `onError` lifecycle hooks; enables request-level logging, tracing, and custom security gates without modifying adapters
- **Flow Control** (v4.12.0) -- `pause()` / `resume()` / `setThrottle()` on the blackboard; prevents write floods and enables coordinated maintenance windows
- **Matcher-Based Hook Filtering** (v4.13.0) -- `HookMatcher` with `agentPattern`, `actionPattern`, `toolPattern` globs, and custom `condition` functions; hooks only fire when all conditions pass, enabling fine-grained security policies per tool or agent pattern
- **Phase Pipeline with Approval Gates** (v4.13.0) -- `PhasePipeline` orchestrates multi-phase workflows; `requiresApproval` boolean halts execution until explicit human approval is granted, enforcing human-in-the-loop for sensitive operations
- **Fail-Closed Approval Timeout** (v5.5.8) -- `PhasePipelineOptions.approvalTimeoutMs` (default 300,000 ms / 5 min) ensures approval gates never block indefinitely; if the `onApproval` callback does not settle within the deadline, the gate automatically denies — preventing hung pipelines in automated deployments
- **Confidence-Based Filtering** (v4.13.0) -- `ConfidenceFilter` rejects low-confidence agent findings below configurable thresholds and validates rejected results with secondary agents; aggregation strategies (unanimous, majority) enforce consensus before accepting multi-agent results
- **Agent Runtime Sandbox** (v4.14.0) -- `SandboxPolicy` enforces command allowlists/blocklists, path scoping with traversal protection, and risk assessment; `ShellExecutor` sandboxes child processes with timeout/output limits; `FileAccessor` restricts file I/O to scoped base paths
- **Approval Gates** (v4.14.0) -- `ApprovalGate` requires explicit human or callback approval for high-risk operations (writes, shell commands, budget spend); full approval history with audit trail. **WARNING:** `auto_approve: true` must only be used in explicitly isolated CI/dev sandboxes where all commands are known and trusted in advance — never in production, shared, or untrusted environments. Default is `auto_approve: false`.
- **ClaimVerifier — Tier 1 Agent Honesty** (v5.11.0) — `ClaimVerifier` (`lib/claim-verifier.ts`) reconciles agent-declared `ActionManifest[]` against runtime-witnessed `RuntimeAuditEntry` records using outcome-bound HMAC-signed `ExecutionReceipt`s. `AgentRuntime` issues receipts committing to `{ agentId, action, target, exitCode, outputHash }` — never the agent. Tampering with any field invalidates the signature. `UNSUPPORTED_CLAIM` / `UNDISCLOSED_ACTION` violations surface through `ComplianceMonitor`; repeated fabrication decays `AuthGuardian` trust and forces `ApprovalGate` supervision.
- **Pipe Mode Authentication** (v4.14.0) -- JSON stdin/stdout protocol for programmatic agent control; commands processed one-at-a-time with structured responses; no shell injection surface
- **Strategy Agent Pool Isolation** (v4.14.0) -- `AgentPool` enforces per-pool capacity ceilings; `WorkloadPartitioner` routes tasks by priority class; adaptive scaling respects budget constraints before spawning agents
- **Goal Decomposer DAG Validation** (v4.15.0) -- `validateDAG()` enforces acyclicity (Kahn's algorithm), rejects self-dependencies and unknown task references; task graphs are validated before execution to prevent infinite loops or orphaned tasks
- **Team Runner Approval Gate** (v4.15.0) -- optional `approvalCallback` on `runTeam()` requires explicit approval of the full task DAG before any agent execution begins; rejection skips all tasks with audit-ready status
- **Advisory Token Enforcement** (v5.3.1) -- `check_permission.py` marks all grant tokens `advisory: true`; unknown agent identities receive a reduced trust score of 0.3 and an explicit warning flag; `PAYMENTS` / `DATABASE` resources require `--confirm-high-risk` acknowledgment
- **Context Injection Validation** (v5.3.1) -- `context_manager.py` runs `_validate_context()` before every `inject` / `show` command: schema checks plus injection-pattern detection on free-text fields; warnings printed to stderr
- **Environment Isolation** (v5.4.0) -- `EnvironmentManager` enforces a promotion chain (dev→st→sit→qa→preprod→prod) with gate types: `auto`, `confirm`, and `approval`; config files promote, live state never does; auto-backup before each promotion
- **Strict Promotion Chain Enforcement** (v5.5.8) -- `EnvironmentManager` constructor accepts `enforcePromotionChain: true` to require a `.promotion-record.json` in the source environment before any promotion proceeds; prevents skipped-stage deployments; records accumulate incrementally after every successful promotion
- **TTL Background Sweep** (v5.5.9) -- `LockedBlackboard.startSweep(intervalMs)` evicts expired entries via an unref'd background timer (default 60 s); `stopSweep()` cancels cleanly; prevents stale entries from persisting in memory after their TTL has elapsed
- **WAL Crash Recovery** (v5.6.0) -- `LockedBlackboard` Write-Ahead Log records every write before file mutation; `replayWAL()` on startup recovers uncommitted ops after unclean process exit; malformed tail bytes silently dropped
- **LockedBlackboard Mutex Correctness** (v5.8.6) -- five correctness fixes: stale-lock compare-and-delete (`forceReleaseStale()`); ownership-verified `release()` unlink; atomic snapshot via tmp+rename; WAL/pending zombie-entry reconciliation; priority-aware pending eviction protecting approval-gate proposals
- **Circuit Breaker on AdapterRegistry** (v5.6.1) -- per-adapter `CircuitBreaker` (CLOSED/OPEN/HALF_OPEN) stops calls to failing adapters after `failureThreshold` failures; `fallbackChain` provides automatic failover; `CircuitOpenError` prevents thundering-herd load on degraded adapters
- **OTel `ITelemetryProvider` BYOT interface** (v5.7.0) -- `createOtelHooks(provider)` wires adapter lifecycle events as spans; `NullTelemetryProvider` default prevents accidental telemetry exfiltration; `CapturingTelemetryProvider` for deterministic CI testing without network calls
- **Source Protection** (v5.4.0) -- `SandboxPolicy.sourceProtection` constrains `FileAccessor.read/write/list` to `data/<env>/` only; any out-of-scope access throws `SourceProtectionError` and returns `{success: false}` to the agent
- **Streamable HTTP MCP Transport Fail-Closed** (v5.11.0) — `McpStreamableServer` enforces a non-empty bearer secret before `listen()` will bind; empty secret causes immediate rejection, consistent with the SSE transport policy (GHSA-j3vx-cx2r-pvg8).
- **SkillSpector (v5.11.0) — `check_permission.py` two findings resolved**: `FILE_EXPORT` added to `HIGH_RISK_RESOURCES` (was missing despite comment/policy requiring `--confirm-high-risk`); `ensure_data_dir()` now delegates to `_resolve_data_dir()` for env-scoped correctness.
- **CodeQL #174 (CWE-377) — Insecure temporary file path in `AuthGuardian`** (v5.11.0): All `join(tmpdir(), ...)` sources in `test-claim-verifier.ts` replaced with `join('.', 'data', ...)` paths, eliminating the taint source. `AuthGuardian` constructor retains `path.resolve()` for defense-in-depth.
- **Edge boundaries and strict mode** (v8.1.0) — command rules are matched one glob per argument, and blocked or approval-required rules hold however the program is spelled; proofs bind to the exact argument list and work once, also under concurrency; file checks follow links and Windows path aliases to the real file (`lib/safe-fs.ts`); assurance reviews cover plain data only, so nothing in a value is hidden from the checks. `ASI_STRICT_MODE=enforce` refuses open-ended command rules such as `node *`, requires forward secrecy between agents, and requires durable blackboard writes.
- **Legacy Software Shield and deployment checks** (v8.2.0) — opt-in: untrusted text becomes typed values in a model without tools; commands and SQL are operator-written templates; a mediator outside the sandbox holds the credentials, checks lease, plan, limits, and values, and asks a person before anything that changes data ([docs/legacy-shield.md](https://github.com/Jovancoding/Network-AI/blob/main/docs/legacy-shield.md)). `perpetual doctor --profile legacy-shield` checks a production host. With assurance on, `Map`, `Set`, and `Date` values are reviewed and signed with their contents
- **Governance for large groups of agents** (v8.3.0) — opt-in: monitors report to an append-only, hash-chained escalation ledger in a process of the operator; mutes and standing rules need an operator signature; caps per principal, group, and sponsor; limits on live agents and spawn depth ([docs/governance.md](https://github.com/Jovancoding/Network-AI/blob/main/docs/governance.md)). `ContextComposer` marks text written by agents as having no authority
- **Program lookup and tracing influence** (v8.4.0) — programs given by name are started only through absolute `PATH` entries, not from the working directory, where agents may write (`lib/program-path.ts`). Opt-in: `LineageTracker` finds what a quarantined agent influenced and refuses commits based on it, and `MonitorPanel` and `MemoryIntegrityCheck` check the monitors and the escalation notes of agents
- **Hook decisions and dashboard sign-out** (v8.4.1; CWE-863, High; CWE-613, Low) — `ClaudeHookBridge` and `network-ai hook pre-tool-use` answered "allow" in observe mode and for every AuthGuardian grant, which made Claude Code skip its permission prompt; and `/logout` on the dashboards cleared only the browser's cookie, so a copy of it worked until it expired. **Fixed**: the hook approves a call only when an operator's allow pattern matches, and otherwise leaves the decision to Claude Code; enforce mode asks before changes to the settings, hooks, and logs that control the agent. Signing out ends the session on the server and closes its WebSockets
- **ASI Strict Mode** (v5.16.0, opt-in `ASI_STRICT_MODE=audit|enforce`) — proof-carrying actions, BFT consensus on high-stakes model turns, auditor receipts for low-trust commits, Password-Activated Shutdown, trust-tiered context, cognitive caps, canaries, hash-chained event export. Config can only be tightened at runtime; unknown values fail closed to `enforce`.
- **Perpetual Runtime** (v5.17.0, opt-in) — out-of-process `LeaseAuthority` with operator-signed policies and short-lived hybrid post-quantum (Ed25519 + ML-DSA-65) leases; `LeaseGuard` dead-man switch; credential-holding `EgressProxy` with per-route and financial limits; `GuardedPaths` (governance writes need a single-use operator-signed approval of the exact content); gVisor-default sandbox; sentry swarm limited to alert/tighten with authenticated identities and quorum; self-improvement receipts bound to the patch hash; HMAC-signed, hash-chained snapshots; lower-only budget ceilings. See [SECURITY.md](../SECURITY.md) for details and limits.
- **Perpetual Runtime Phase 5** (v6.0.0, opt-in) — zero-day containment: k-of-n lease authorities (grant needs k, stop needs one), deployment posture gate (`perpetual doctor`), operator-signed human checkpoints, honeytokens that revoke runs, attestation-gated renewal, no-network microVM agents behind a fixed-schema vsock relay or one-way spool, hardened Node profile, HSM/KMS signers, RFC 9162 Merkle audit with a witness, capability-evaluation gating, a pure decision core modelled in Lean 4, and fuzzed control doors. See [docs/hardened-deployment.md](../docs/hardened-deployment.md).
- **Post-quantum signatures** (v7.0.0) — every public-key signature (leases, policies, checkpoints, approvals, receipts, audit tree heads, ProofGate capabilities, AuthGuardian tokens) is hybrid Ed25519 + ML-DSA-65 (NIST FIPS 204); both halves must verify. SLH-DSA (FIPS 205) is available for long-lived keys, plus split HSM signing, key rotation, and a post-quantum TLS check (7.1). Ed25519-only keys are refused unless `NETWORK_AI_PQ_LEGACY=allow`; since 7.4 their use is warned about and audited, and `ASI_STRICT_MODE=enforce` refuses them regardless.
- **Adversarial assurance** (v7.1.0, opt-in) — a veto chain at blackboard commit (sentry detectors, quality validator, cross-vendor consensus, random reviewer) with signed receipts; credential-authenticated proposers; trust ledger with known-answer spot checks; commit-reveal cross-checks; staged commits with k-of-n approvals; plan-versus-action enforcement; fact checking against sources (also in `QualityGateAgent`); TPM-anchored audit; Shirudo kernel-shield attestation.
- **Durable lease-authority state** (v7.2.0) — `perpetual authority --state` keeps revocations, the stop latch, pause, and spend across restarts in a signed, optionally TPM-anchored file; unauthenticated or missing state starts the authority latched.
- **Secure inter-agent messaging** (v7.3.0, OWASP ASI-07) — `AgentChannel`: messages signed by each agent's own post-quantum key, bound to one recipient and a short window, accepted once, encrypted by default (X25519 + ML-KEM-768, AES-256-GCM) with forward-secret prekeys since v7.4.0; operator-signed agent directory; signed, encrypted `SwarmTransport` requests and responses. See [SECURITY.md](../SECURITY.md).
- **Post-quantum TLS to providers** (v7.4.0, opt-in) — `EgressProxy({ requirePqTls: true })` reaches upstreams only over hybrid `X25519MLKEM768` TLS 1.3 and never downgrades.

## Security Scan Results

- **VirusTotal**: Benign (0/64 engines)
- **OpenClaw Scanner**: Benign, HIGH CONFIDENCE
- **GHSA-j3vx-cx2r-pvg8** (CWE-346, High, CVSS 7.6) — Unauthenticated Cross-Origin MCP Tool Invocation via Empty Default Secret — **Fixed in v5.4.5**. SSE server now requires a non-empty secret at startup; CORS restricted to localhost origins only. Reported by 232-323 and min8282.
- **GHSA-m4jg-6w3q-gm86** (CWE-862, CWE-352, High) — `ApprovalInbox` GET read routes (`/`, `/stats`, `/sse`, `/:id`) remained unauthenticated and served a hardcoded wildcard `Access-Control-Allow-Origin: *` even when a `secret` was configured — an incomplete fix for GHSA-mxjx-28vx-xjjj, which only gated the two POST mutating routes. **Fixed in v5.13.4** — `checkAuth()` now gates the entire route-dispatch pipeline uniformly; the wildcard CORS header was replaced with an explicit `allowedOrigins` allowlist (no header sent unless the request's `Origin` matches an allowlisted entry; matched origin is echoed back, never `*`). Reported by sec-reex.
- **GHSA-3jf7-33vc-hgf4** (CWE-347, High, CVSS 8.6) — `APSAdapter`'s default `verificationMode: 'local'` treated any non-empty `signature` string as a valid cryptographic signature when no `verifySignature` callback was configured (the documented canonical `new APSAdapter()` + `initialize({})` setup), allowing a forged delegation to obtain a signed `SHELL_EXEC` permission-grant token with no authentication. **Fixed in v5.13.4** — `initialize()` now throws if `verificationMode` is `'local'` and no `verifySignature` callback is supplied; `verifyDelegation()`'s fallback now returns `false` instead of a length check, failing closed as defense in depth.
- **GHSA-743h-jr5x-mpcr** (CWE-436, CWE-863, High) — `ClaudeHookBridge`'s `extractTarget()` truncated the security-decision string to 500 characters while Claude Code executes the full, untruncated tool input, letting dangerous content past byte 500 evade the `denyPatterns` hard-block. **Fixed in v5.15.1** — deny/allow matching now runs against the full target; oversized targets (beyond a configurable `maxTargetLength`, default 65,536 chars) are denied outright rather than matched.
- **GHSA-9v4f-j8cv-fhxw** (CWE-436, CWE-863, High) — `SandboxPolicy`'s blocklist/allowlist/approval/risk matchers evaluated the raw, quote-and-whitespace-preserving command string while the executor tokenizes it (stripping quotes, collapsing whitespace) before `spawn(..., { shell: false })`; quoting a destructive or gated command (e.g. `rm -rf '/'`, `git "push" origin main`) evaded the blocklist and the human-approval gate while executing identically to its unquoted form. **Fixed in v5.15.1** — all matchers now operate on a canonicalized (`parseCommandLine` → `argv.join(' ')`) form matching exactly what the executor runs; unparseable input fails closed (approval required / high risk assessed).
- **GHSA-9p2w-prp8-5722** (High) — `ClaudeHookBridge` deny patterns inspected only the first present candidate field of `tool_input`, so a payload in `Write.content`, `Edit.new_string`, or an MCP tool's `script` argument evaded `denyPatterns` (incomplete fix of GHSA-743h-jr5x-mpcr). **Fixed in v5.15.2** — deny patterns match every string value in `tool_input`; over-nested or oversized inputs (`maxInputLength`, default 1 MiB) fail closed. Reported by zx (Jace) / @manus-use.
- **GHSA-hr6v-mfxm-4438** (CWE-1385, CWE-346, Moderate) — `DashboardServer` completed the WebSocket handshake and served `/api/*` with no Origin or Host validation, allowing cross-site WebSocket hijacking and DNS-rebinding reads of the live agent topology. **Fixed in v5.15.2** — loopback `Host` header enforced on a loopback bind; WebSocket `Origin` must be the dashboard's own or in `allowedOrigins`. Reported by zx (Jace) / @manus-use.
- **GHSA-4pvg-m42h-c3x2** (CWE-346, Low) — `McpSseServer` reflected a localhost CORS `Origin` regardless of bind interface. **Fixed in v5.15.2** — reflected only on a loopback bind. Reported via Sebastion AI (@andesyteoss).
- **Hardcoded orchestrator token** (v5.15.3) — the orchestrator's full-access blackboard identity used the public constant `'system-orchestrator-token'`. **Fixed in v5.15.3** — per-instance random tokens; `network-ai-server` writes on behalf of admitted callers with a server-held random token (transport auth is the trust boundary). Found via the HOL plugin-scanner preflight.
- **ClawHub skill project-context memory poisoning** (v5.15.4, A.I.G T02) — `scripts/context_manager.py` saved `update`/`init` values without validation and only scanned three sections before `inject`. **Fixed in v5.15.4** — write-time validation with per-section type checks; every field and key scanned for injection and role-delimiter patterns with size, depth, and count caps; `inject` emits single-line values inside a delimited reference-data block. Found by the ClawHub A.I.G scan.
- **GHSA-5mm5-4mh4-6gm6** (CWE-22) — `InputSanitizer.sanitizePath()` accepted sibling directories sharing the base directory's name prefix. **Fixed in v5.15.5** — segment-boundary containment via `path.relative()`. Reported by zx (@manus-pi).
- **GHSA-v64j-mc7x-c7x7 / GHSA-mfxv-jg44-xj48** (CWE-23) — `FileJobStore` job IDs and `AgentVCR` cassette names allowed `../` traversal to read, write, or delete arbitrary `.json` files. **Fixed in v5.15.5** — `InputSanitizer.safeChildPath()` allowlist plus direct-child assertion. Reported by zx (@manus-pi).
- **GHSA-qvf5-9prv-7r9c** (CWE-306) — `A2AServer` task routes were unauthenticated when no `secret` was set (the default). **Fixed in v5.15.5** — secret required unless `allowUnauthenticated: true`; unauthenticated mode is loopback-only; constant-time token comparison. Reported by zx (@manus-pi).
- **CodeQL #183** (v5.15.5) — `py/mixed-returns` in `scripts/context_manager.py` `_parse_json_arg()`; now raises `SystemExit` explicitly.
- **Follow-up audit** (v5.15.5) — `ApprovalInbox` HTTP API and `SwarmTransportServer` now fail closed without a secret (explicit loopback-only `allowUnauthenticated` opt-out); transport signatures bind id/source/timestamp/TTL with constant-time verification, freshness, and replay rejection; `ControlPlane` and `WorkTreeDashboard` gained the GHSA-hr6v Host/Origin checks.
- **GHSA-wxq3-qcg9-f8w2** (CWE-306, Medium) — the three dashboards had no secret, so a non-loopback bind served the blackboard snapshot, task tree, and logs to anyone. **Fixed in v7.4.1** — a non-loopback bind needs a `secret`; pages, APIs, and the WebSocket need `Authorization: Bearer` or a session cookie from `/login` (form or single-use link; the secret never goes in a URL). Reported by Gal3m and mrostamipoor.
- **GHSA-vcpg-f7j9-7hrc** (CWE-770, CWE-400, Medium) — the dashboards' WebSocket handlers buffered frames without limit (declared length up to 4 GiB), exhausting memory and stalling the event loop. **Fixed in v7.4.1** — one shared bounded frame reader (64 KiB frames, masking required, high length bits refused, every frame in a chunk handled), client and message-rate caps. Reported by Gal3m and mrostamipoor.
- **GHSA-mv6j-6w7m-f6w2** (CWE-208, Low) — `McpSseServer` / `McpStreamableServer` compared the bearer secret with `===`. **Fixed in v7.4.1** — SHA-256 digests compared with `timingSafeEqual`; a test now fails on any `===` comparison of a secret in `lib/`. Reported by Gal3m and mrostamipoor.
- **GHSA-89vw-fgg5-q7vh** (CWE-248, CWE-400, Medium) — `ApprovalInbox` parsed the request target before authentication; a malformed target or `Host` header threw an uncaught exception that ended the process. **Fixed in v7.4.2** — every server in `lib/` uses one hardened boundary (`createHardenedServer`): a request-target parser that answers 400, bounded bodies, timeouts, and connection caps, checked against every server by `test-server-conformance.ts`. Found internally by variant analysis.
- **CodeQL #180 / #179** (v5.15.2) — `js/regex-injection`: `ClaudeHookBridge` deny/allow patterns are now validated at construction (invalid, oversized, or nested-quantifier patterns rejected) and the hook CLI exits `2` on any error so a bad rule fails closed. `js/incomplete-sanitization`: `scripts/clawhub-publish.js` rejects arguments cmd.exe cannot safely quote (`"`, `%`, newlines) and no longer uses a shell on non-Windows platforms.
- **ClawHub Security Scanner** (v5.4.5): 4 Notes acknowledged and mitigated — ASI01 (agent goal hijack, by design: Orchestrator skill decomposes into 3 sub-tasks; SKILL.md documents when to enable/disable), ASI03 (advisory token identity, by design: tokens explicitly marked advisory, separate platform auth required), ASI06 (persistent context poisoning, by design: `_validate_context()` injection detection, SKILL.md warns against storing secrets, clear `data/` between projects), ASI07 (inter-agent communication boundary, by design: all inter-agent messaging is host platform's responsibility, documented in SKILL.md). These Notes reflect inherent design characteristics and will recur on future scans; the documented controls are the mitigation.- **ClawHub Security Scanner** (v5.5.2): ASI03 grant-token integrity — `check_permission.py` now HMAC-SHA256 signs each grant (`_sig` field); `validate_token.py` verifies before accepting. Signing key auto-generated at `data[/<env>]/.signing_key`. Zero new deps (stdlib `hmac`+`hashlib`). **Fixed in v5.5.2**.- **CodeQL**: v4.3.2 clean — A2A bearer tokens transmitted only via `Authorization` header; no URL embedding; streaming paths carry no credential material; `AbortController` guards prevent hanging fetch calls; CLI layer adds no new network surface (fully in-process); CWE-367 TOCTOU alerts #86/#87 resolved — `audit tail` and CLI test now open fd first and use `fs.fstatSync(fd)` instead of `fs.statSync(filename)`
- **CodeQL** (historical): v3.3.0 — all fixable alerts resolved; unused imports cleaned; false-positive detection patterns dismissed; v3.4.0 clean; v3.4.1 — #65–#68 HIGH (insecure temporary file) resolved via `path.resolve()` sanitization and `mode: 0o700` directory permissions
- **Snyk**: All High/Medium findings resolved in v3.0.3

## Disclosure Policy

We follow coordinated disclosure. We will:

1. Confirm the vulnerability and determine its impact
2. Develop and test a fix
3. Release a patched version
4. Credit the reporter (unless anonymity is requested)

We ask that you give us reasonable time to address the issue before any public disclosure.
Scope, safe harbour, and the hall of fame are in the [Researcher Programme](../SECURITY.md#researcher-programme).


---

## Security Module

The security module (`security.ts`) provides defense-in-depth protections:

| Component | Class | Purpose |
|---|---|---|
| Token Manager | `SecureTokenManager` | HMAC / Ed25519+ML-DSA-65-signed tokens with expiration |
| Input Sanitizer | `InputSanitizer` | XSS, injection, path traversal prevention |
| Rate Limiter | `RateLimiter` | Per-agent request throttling + lockout |
| Encryptor | `DataEncryptor` | AES-256-GCM encryption for sensitive data |
| Permission Hardener | `PermissionHardener` | Trust-ceiling & privilege escalation prevention |
| Audit Logger | `SecureAuditLogger` | Cryptographically signed audit entries. **Note:** Permission `justification` fields are stored verbatim — never include PII, credentials, or secrets in justification text. |
| Gateway | `SecureSwarmGateway` | Integrated security layer wrapping all ops |

---

## Permission System

The AuthGuardian evaluates permission requests using weighted scoring:

| Factor | Weight | Description |
|---|---|---|
| Justification quality | 40% | Business reason (hardened against prompt injection) |
| Agent trust level | 30% | Agent's established trust score |
| Resource risk | 30% | Resource sensitivity + scope |

Approval threshold: **0.5**

### Resource Types

| Resource | Base Risk | Default Restrictions |
|---|---|---|
| `DATABASE` | 0.5 | `read_only`, `max_records:100` |
| `PAYMENTS` | 0.7 | `read_only`, `no_pii_fields`, `audit_required` |
| `EMAIL` | 0.4 | `rate_limit:10_per_minute` |
| `FILE_EXPORT` | 0.6 | `anonymize_pii`, `local_only` |

### Check Permissions (CLI)

```bash
python scripts/check_permission.py \
  --agent data_analyst \
  --resource DATABASE \
  --justification "Need customer order history for sales report"

# View all active grants
python scripts/check_permission.py --active-grants

# Audit summary
python scripts/check_permission.py --audit-summary --last 50
```

---

## Audit Trail

The `SecureAuditLogger` produces HMAC / Ed25519+ML-DSA-65-signed entries in `data/audit_log.jsonl`.

Logged events: `permission_granted`, `permission_denied`, `permission_revoked`, `ttl_cleanup`, `result_validated`, and all blackboard writes.

Each entry contains: `agentId`, `action`, `timestamp`, `outcome`, `resource`. No PII, no API keys, no message content.

To disable: pass `--no-audit` flag to `network-ai-server`, or set `auditLogPath: undefined` in `createSwarmOrchestrator` config.

Token revocation and TTL cleanup:

```bash
python scripts/revoke_token.py --list-expired
python scripts/revoke_token.py --cleanup
```

The audit log can also be queried and live-streamed via the CLI (no server required):

```bash
network-ai audit log --limit 50   # print recent entries
network-ai audit tail             # live-stream as new events arrive
network-ai audit clear            # reset the log
```
