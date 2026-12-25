# Audit Log Schema — Network-AI v7.4.1

Network-AI writes a JSONL audit trail during permission management and swarm execution. This document describes every field and event type.

---

## File Location

```
data/audit_log.jsonl
```

One JSON object per line. The file is append-only. Each entry is a complete, self-contained record — no dependencies between lines.

The CLI provides direct access without inspecting the file manually:

```bash
network-ai audit log            # print all entries (add --limit <n> to cap output)
network-ai audit tail           # live-stream new entries as they are appended
network-ai audit clear          # reset the log (irreversible)
network-ai --json audit log     # machine-readable output
```

---

## Envelope (all events)

Every log entry uses the same outer structure:

```json
{
  "timestamp": "2026-02-28T14:32:01.123456+00:00",
  "action":    "<event_type>",
  "details":   { ... }
}
```

| Field | Type | Description |
|---|---|---|
| `timestamp` | ISO 8601 UTC string | When the event occurred |
| `action` | string | Event type — see table below |
| `details` | object | Event-specific payload — see per-event schemas |

---

## Event Types

| `action` | Emitted by | Trigger |
|---|---|---|
| `permission_request` | `check_permission.py` | Agent requests access to a resource |
| `permission_granted` | `check_permission.py` | Request passes weighted scoring; token issued |
| `permission_denied` | `check_permission.py` | Request fails scoring threshold |
| `permission_revoked` | `revoke_token.py` | Token explicitly revoked |
| `ttl_cleanup` | `revoke_token.py` | Expired tokens pruned from active_grants.json |
| `budget_initialized` | `swarm_guard.py` | FederatedBudget ceiling set for a session |
| `handoff_allowed` | `swarm_guard.py` | Agent-to-agent handoff passes all checks |
| `handoff_blocked` | `swarm_guard.py` | Agent-to-agent handoff blocked by guard |
| `safety_shutdown` | `swarm_guard.py` | Swarm halted due to budget ceiling breach |
| `init` | `context_manager.py` | Project context file created |
| `update_decisions` | `context_manager.py` | Architecture decision recorded |
| `milestone_complete` | `context_manager.py` | Milestone marked as completed |
| `milestone_add` | `context_manager.py` | Milestone added to a bucket |
| `update_stack` | `context_manager.py` | Tech stack entry updated |
| `update_goals` | `context_manager.py` | Project goal added |
| `update_banned` | `context_manager.py` | Banned approach recorded |
| `update_project` | `context_manager.py` | Project metadata updated |
| `model.attempt` | `GovernedModelGateway` (`lib/model-gateway.ts`) | A model served (or was attempted in) a governed request |
| `model.refusal` | `GovernedModelGateway` (`lib/model-gateway.ts`) | A model returned a classifier refusal (`stop_reason:"refusal"`); records the category |

> The `model.*` events are emitted by the TypeScript engine's `GovernedModelGateway` to its configured audit sink (e.g. `SecureAuditLogger`), capturing the refusal → fallback → billing lifecycle. Their `details` carry `model`, `stopReason`, `refusalCategory`, `servedByFallback`, `creditRedeemed`, `costUsd`, and `usage`.

---

## Per-Event `details` Schemas

### `permission_request`

```json
{
  "agent_id":      "data_analyst",
  "resource_type": "DATABASE",
  "justification": "Need customer order history for Q1 sales report",
  "scope":         "read"
}
```

| Field | Type | Notes |
|---|---|---|
| `agent_id` | string | Requesting agent identifier |
| `resource_type` | string | `DATABASE`, `PAYMENTS`, `API`, `FILESYSTEM`, `EMAIL`, `CUSTOMER_DATA`, `INTERNAL_SERVICES` |
| `justification` | string | Free-text justification, scored before grant |
| `scope` | string \| null | Optional scope restriction (e.g. `read`, `write`) |

---

### `permission_granted`

```json
{
  "token":         "grant_a1b2c3d4e5f67890abcdef1234567890ab",
  "agent_id":      "data_analyst",
  "resource_type": "DATABASE",
  "scope":         "read",
  "expires_at":    "2026-02-28T14:37:01.123456+00:00",
  "restrictions":  ["read-only", "no-schema-changes"],
  "granted_at":    "2026-02-28T14:32:01.123456+00:00"
}
```

| Field | Type | Notes |
|---|---|---|
| `token` | string | `grant_` + 32 hex chars (UUID4, no dashes) |
| `agent_id` | string | Agent the token was issued to |
| `resource_type` | string | Resource access was granted for |
| `scope` | string \| null | Scope restriction, if provided |
| `expires_at` | ISO 8601 UTC | Token expiry (default: 5 minutes from grant) |
| `restrictions` | string[] | Resource-type-specific restrictions applied |
| `granted_at` | ISO 8601 UTC | Same as envelope `timestamp` |
| `warning` | string, optional | Trust and risk alone would not have been enough; `NETWORK_AI_JUSTIFICATION_MODE=lower-only` refuses such a request |

---

### `permission_denied`

```json
{
  "agent_id":      "untrusted_bot",
  "resource_type": "PAYMENTS",
  "reason":        "Combined evaluation score (0.31) below threshold (0.5).",
  "scores": {
    "justification": 0.25,
    "trust":         0.40,
    "risk":          0.90,
    "weighted":      0.31
  }
}
```

| Field | Type | Notes |
|---|---|---|
| `agent_id` | string | Requesting agent |
| `resource_type` | string | Resource that was denied |
| `reason` | string | Human-readable denial reason |
| `scores.justification` | float 0–1 | Justification quality score (40% weight) |
| `scores.trust` | float 0–1 | Agent trust level (30% weight) |
| `scores.risk` | float 0–1 | Resource risk score (30% weight, inverted) |
| `scores.weighted` | float 0–1 | Final combined score; threshold = 0.50 |

---

### `permission_revoked`

```json
{
  "token":    "grant_a1b2c3d4e5f67890abcdef1234567890ab",
  "agent_id": "data_analyst",
  "reason":   "manual revocation"
}
```

---

### `ttl_cleanup`

```json
{
  "removed_tokens": ["grant_abc...", "grant_def..."],
  "count":          2
}
```

---

### `budget_initialized`

```json
{
  "ceiling": 5000,
  "unit":    "tokens"
}
```

---

### `handoff_allowed`

```json
{
  "from_agent": "orchestrator",
  "to_agent":   "implementer",
  "task":       "implement payment service",
  "budget_remaining": 4120
}
```

---

### `handoff_blocked`

```json
{
  "from_agent": "implementer",
  "to_agent":   "orchestrator",
  "reason":     "budget_exceeded",
  "budget_used": 5100,
  "budget_ceiling": 5000
}
```

---

### `safety_shutdown`

```json
{
  "reason":         "budget_ceiling_breached",
  "budget_used":    5100,
  "budget_ceiling": 5000,
  "agent":          "rogue_agent"
}
```

---

## Scoring Reference

Permission decisions use a three-factor weighted score:

| Factor | Weight | Source |
|---|---|---|
| Justification quality | 40% | Scored by `score_justification()` — checks specificity, context, action verbs, structural coherence, 16 prompt-injection patterns |
| Agent trust level | 30% | Lookup in `DEFAULT_TRUST_LEVELS` dict; unknown agents default to 0.5 |
| Resource risk (inverted) | 30% | Base risk per resource type; high-risk resources require higher total score |

**Approval threshold: 0.50.** Requests below this are logged as `permission_denied`.

---

## Node.js Layer (TypeScript package)

When using the `network-ai` npm package directly, the `SecureAuditLogger` class in `security.ts` produces HMAC-SHA256-signed entries with the same envelope format plus a `signature` field. This is separate from the Python script layer described above.

---

## v5.0 Event Types

The following event types were added in v5.0:

| Action | Source Module | Description |
|--------|--------------|-------------|
| `approval_submitted` | ApprovalInbox | Approval request queued for human review |
| `approval_decided` | ApprovalInbox | Human approved or rejected a pending request |
| `job_enqueued` | JobQueue | Job added to the persistent priority queue |
| `job_completed` | JobQueue | Job finished (success or failure) |
| `job_recovered` | JobQueue | Crashed job recovered and re-queued |
| `transport_auth_fail` | TransportLayer | HMAC auth failed on inbound JSON-RPC message |
| `vcr_record_start` | AgentVCR | Recording session started |
| `vcr_record_stop` | AgentVCR | Recording session stopped |
| `vcr_replay` | AgentVCR | Replay of recorded session executed |

## v5.10 Event Types

The following event types were added in v5.11.0 (ClaimVerifier / Tier 1 agent honesty):

| Action | Source Module | Description |
|--------|--------------|-------------|
| `shell_execute` | `AgentRuntime` | Shell command executed; `details.exitCode` and `details.timedOut` record the real outcome. An `ExecutionReceipt` is attached to the `ShellResult` (signed by runtime, committed to `exitCode + outputHash`). |
| `file_write` | `AgentRuntime` | File write completed; an `ExecutionReceipt` is attached to the `FileResult` committing to content hash. |
| `trust_decay` | `AuthGuardian` | Agent trust level decremented after N consecutive `UNSUPPORTED_CLAIM` violations; `details.previousTrust`, `details.newTrust`, and `details.consecutiveViolations` recorded. |

## v5.17 Perpetual Runtime Events

Opt-in. These go to separate JSONL files written by the CLI processes (or to your own sink through each component's `onEvent` callback), so a sentry can tail them read-only. Timestamps are epoch milliseconds in `at`. No secrets are ever written.

**`data/perpetual_audit.jsonl`** — one line per `LeaseAuthority` decision:

```json
{ "source": "lease-authority", "at": 1800000000000, "action": "renew", "role": "runner", "runId": "research-swarm", "leaseId": "lease_3f…", "reason": null }
```

| `action` | Meaning |
|---|---|
| `issue` / `renew` | Lease granted (first lease of a run / renewal) |
| `refuse` | Issue or renewal refused (`reason`: stale heartbeat, run not active, invalid runId, …) |
| `stop` | Renewal stopped by the policy (`reason`: budget ceiling, canary failure, failing health, sentry alert, end date, auto-renew off) |
| `revoke` / `pause` / `resume` | Human or sentry control (`role` records who) |
| `tighten` | Policy narrowed (stricter only) |
| `alert` | Sentry or operator alert (`reason`: `<level> from <authenticated identity>`; `<level> tripwire from sentry:proxy` for decoy hits) |
| `policy` | Newer operator-signed policy installed (`reason`: policy id) |
| `checkpoint` | Operator-signed human checkpoint accepted (`runId`, or `reason: "all runs"`) — v6.0.0 |
| `cosign` | This authority co-signed a lease issued by another authority (k-of-n) — v6.0.0 |
| `capability-eval` | Signed capability evaluation installed (`reason`: `<suite> <evalId>`) — v6.0.0 |
| `operator-key-rotated` | Operator trust moved to a new key by a signed rotation (`reason`: `<oldKeyId> -> <newKeyId>`) — v7.1.0 |
| `accept-risk` | A failed posture check was accepted at startup with `--accept-risk` (`check`, `detail`) — v6.0.0 |

Since v6.0.0, `refuse` and `stop` reasons also include `human checkpoint overdue`, `capability evaluation required…`, `authority halted: <tripwire or sentry quorum>` (latched until an operator resume), attestation failures (`attestation evidence missing`, `attestation nonce is stale or replayed`, `attested measurement is not on the policy list`, …), and `cosign: …` for co-sign refusals (for example `cosign: claims are not signed by their issuing authority`). A tripwire `revoke` carries `reason: "tripwire reported by sentry:proxy"`.

**`data/egress_audit.jsonl`** — one line per `EgressProxy` decision:

```json
{ "source": "egress-proxy", "at": 1800000000000, "outcome": "denied", "route": "pay", "leaseId": "lease_3f…", "runId": "research-swarm", "status": 403, "reason": "amount would exceed the per-run limit" }
```

`outcome` is `forwarded`, `denied`, or `error`; `status` is the HTTP status returned to the agent. Since v6.0.0 a request carrying a decoy credential is logged as `denied` with `reason: "tripwire: <decoy label>"` (the agent only sees a generic `403 forbidden`), and an `accept-risk` line is written when the proxy starts despite a failed posture check.

**`VsockRelay` / `SpoolPuller`** (v6.0.0, via `onEvent`): `{ "at", "kind": "request" | "drop" | "close", "type"?, "reason"? }` — `drop` for frames that fail the fixed schemas, rate limits, or the in-flight cap; `close` for oversize or malformed frames.

**Merkle audit** (v6.0.0, optional): `HashChainSink` with `{ merkle }` appends every chained event to a `MerkleAuditLog`; signed tree heads (`nai-sth-v1`: `size`, `root`, `timestamp`, `logId`) and consistency proofs go to an external witness.

**`data/sentry_<id>.jsonl`** — one line per finding: `{ "sentry", "detector", "level" (info|warning|critical), "reason", "agentId", "runId", "at" }`. Detectors: `velocity`, `denied-access`, `prompt-injection`, `blackboard-poisoning`, `guarded-touch`, `canary-leak`, `goal-drift`, `tripwire` (v6.0.0: decoy file touched or decoy credential used).

**Runtime / blackboard entries** gain one field when the Perpetual Runtime refuses a write: `AgentRuntime` `file_write` entries with `result: "blocked"` carry `details.lease` or `details.guarded`; `LockedBlackboard` logs `BLACKBOARD_WRITE` with action `guarded` and outcome `denied` (`details.key`, `details.reason`).

---

## Retention & Privacy

- The log is append-only. There is no built-in rotation — implement log rotation at the infrastructure level (e.g. `logrotate`, S3 lifecycle policy).
- No PII is logged by default. Justification text is logged as-provided — avoid including PII in justification strings.
- No API keys, tokens in cleartext, or sensitive resource content are logged.
