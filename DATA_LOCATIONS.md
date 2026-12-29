# Data Locations

Every file and directory that Network-AI creates, reads, or modifies at runtime — with
the path, purpose, data classification, and retention guidance.

All paths are relative to the **data directory** (default: `./data/`, override with
`--data <path>` CLI flag or `NETWORK_AI_DATA` env var).

---

## Root Data Directory (`data/`)

| File / Directory | Created by | Purpose | Data class | Contains secrets? |
|-----------------|-----------|---------|-----------|------------------|
| `audit_log.jsonl` | `SecureAuditLogger` | Append-only event log — every write, permission grant, state transition | Sensitive | No (tokens are hashed) |
| `blackboard.json` | `LockedBlackboard` | Primary key-value store; all agent coordination state | Sensitive | Operator-dependent |
| `pending_changes/` | `LockedBlackboard` | WAL entries for in-flight `propose → commit` transactions | Sensitive | Mirrors blackboard |
| Escalation ledger (`--file`, outside `data/`) | `network-ai escalations serve` | Hash-chained reports of monitors, with evidence, signed mutes and confirmations, and paused agents | Sensitive | No (reports can quote agent data) |
| Influence record (`--influence`) | `network-ai-server` | Which agent read and wrote which entry (names, keys, times), quarantines with their reasons | Sensitive | No (needed to keep quarantines) |
| Escalation spool (`spoolFile`), `<spool>.refused` | `EscalationClient` | Reports the ledger has not recorded yet, or refused | Sensitive | No |
| `trust_levels.json` | `AuthGuardian` | Per-agent trust level registry | Sensitive | No |
| `.signing_key` | `check_permission.py` | HMAC-SHA256 key for signing grant tokens | **Critical** | **Yes** |
| `project-context.json` | `GoalDecomposer` | Active project metadata for LLM-assisted goal decomposition | Internal | No |
| `backups/` | `EnvironmentManager` | Point-in-time snapshots created by `env backup create` | Sensitive | Same as source |

## AI detector (in your home folder)

| File / Directory | Created by | Purpose | Data class | Contains secrets? |
|---|---|---|---|---|
| `~/.network-ai/ai-detector.json` (or `--state <file>`) | `network-ai detect`, `detectAi()` | What earlier checks saw, and what you marked as yours. Mode 0600. Not written with `--no-save`. | Sensitive | No (startup commands only as hashes; a weak password in one could be guessed from them) |
| `~/.network-ai/approved_skills.json` (or `--state <file>`) | `network-ai skills approve`, `SkillApprovals` | The skills that you approved: their folders, file names, and SHA-256 hashes. Mode 0600. Removed by `network-ai skills reset`. | Sensitive | No |

## Alarm and emergency stop (Windows, outside your project)

Created only by `network-ai alarm on`, and deleted by `network-ai alarm off`.

| File / Directory | Created by | Purpose | Data class | Contains secrets? |
|---|---|---|---|---|
| `C:\Program Files\Network-AI Guard\` | `network-ai alarm on` | The script, its status, and one file per message (program, path, time). Everyone can read it, only administrators can change it. | Sensitive | No |
| `C:\Program Files\Network-AI Guard\private\` | `network-ai alarm on` | Names of the trap files, hashes of instruction files, and the list for the undo. Administrators only. | Sensitive | No |
| Three new folders in your user folder | `network-ai alarm on` | Trap files | Public | No (random text that opens nothing) |
| `%LOCALAPPDATA%\network-ai-guard-seen.txt` | The alarm window | Which messages you closed. Stays after `alarm off`. | Public | No |

## Perpetual Runtime (`data/perpetual/` and audit files)

Created only when the operator uses the opt-in Perpetual Runtime (`network-ai perpetual …`). Keep everything under `data/perpetual/` outside the agents' writable paths — it is on the default guarded-path list.

| File / Directory | Created by | Purpose | Data class | Contains secrets? |
|---|---|---|---|---|
| `perpetual/keys/<name>.key` | `perpetual keygen` | hybrid Ed25519 + ML-DSA-65 private key (PKCS#8 PEM + ML-DSA-65 seed block, mode 0600, never overwritten) — operator or authority key | **Critical** | **Yes** |
| `perpetual/keys/<name>.pub` | `perpetual keygen` | Matching public key (SPKI PEM) | Public | No |
| `perpetual/snapshots/snap_<id>.json` | `StateSnapshotter` / `perpetual snapshot` | Verified blackboard snapshot | Sensitive | Mirrors blackboard |
| `perpetual/snapshots/manifest.jsonl` | `StateSnapshotter` | HMAC-signed, hash-chained snapshot manifest | Sensitive | No |
| `perpetual_audit.jsonl` | `perpetual authority` | Every lease decision: issue, renew, refuse, revoke, pause, resume, tighten, alert, policy, stop | Sensitive | No |
| `egress_audit.jsonl` | `perpetual proxy` | Every egress decision: forwarded, denied, error (route, lease, run, status, reason) | Sensitive | No |
| `sentry_<id>.jsonl` | `perpetual sentry` | Findings from one sentry (detector, level, reason) | Sensitive | No |
| `<--state file>` (e.g. `perpetual/authority.state.json`) | `perpetual authority --state` | Signed authority state: revocations, stop latch, pause, per-run spend and lease sequence, checkpoints, tightening, runtime key rotations, installed policy. Written atomically (mode 0600) after every change | Sensitive | No |
| `<--state file>.rejected-<time>` | `perpetual authority --state` | Copy of a state file that could not be used (tampered, foreign, malformed), kept for inspection | Sensitive | No |

Signed policies (`policy.signed.json`, budget policies, guarded-path approvals) are written only where the operator points `--out`. Role secrets, the snapshot secret, and upstream credentials are read from environment variables and never written to disk.

## Operator-Configured Paths

These files are written **only** when the operator explicitly sets the corresponding option. They are not created by default.

| Option | Created by | Purpose | Data class |
|--------|-----------|---------|-----------|
| `PhasePipelineOptions.checkpointPath` | `PhasePipeline` | JSON checkpoint recording completed phases and `nextPhaseIndex`; enables resume after crash | Internal |
| `SemanticMemory` constructor `persistPath` | `SemanticMemory` | Versioned JSON index of all embedded entries; enables vector store persistence across restarts | Internal |

### `pending_changes/` layout

```
data/pending_changes/
  <changeId>.json        — one file per in-flight proposal
```

Each file is a `BlackboardChange` JSON object with `key`, `value`, `agent`, `timestamp`,
`ttl`, and `priority`. Files are deleted on `commit` or `abort`.

---

## Per-Environment Directories (`data/<env>/`)

When multi-environment mode is active (`NETWORK_AI_ENV=<env>` or `--env <name>`), each
environment gets its own isolated copy of all root-level files:

| Environment | Directory |
|-------------|-----------|
| dev | `data/dev/` |
| st | `data/st/` |
| sit | `data/sit/` |
| qa | `data/qa/` |
| sandbox | `data/sandbox/` |
| preprod | `data/preprod/` |
| prod | `data/prod/` |

Each env directory contains the same set of files as the root data directory. The
promotion chain is: `dev → st → sit → qa → preprod → prod`.

---

## Backup Directories (`data/backups/<env>/`)

| Path | Created by | Format |
|------|-----------|--------|
| `data/backups/<env>/<timestamp>/` | `EnvironmentManager.backup()` | Directory copy of the env data dir |

Backups are created on demand via `network-ai env backup create --env <name>`.
They are not auto-pruned; use `network-ai env backup prune --env <name> --keep N`.

---

## Lock Files

| File | Purpose | Lifespan |
|------|---------|---------|
| `data/.lock` | Filesystem mutex for `LockedBlackboard` atomic operations | Held for duration of propose/commit; auto-released |
| `data/<env>/.lock` | Per-environment lock | Same |

Lock files are created and deleted by `LockedBlackboard`. A stale lock (process crash)
is detected by PID check and automatically cleared.

---

## Audit Log Schema

Each line in `audit_log.jsonl` is a JSON object. Full schema: [AUDIT_LOG_SCHEMA.md](AUDIT_LOG_SCHEMA.md).

Key fields:

```jsonc
{
  "timestamp": "2026-05-23T15:00:00.000Z",  // ISO 8601
  "event":     "BLACKBOARD_WRITE",           // event type
  "agent":     "orchestrator-1",             // acting agent
  "key":       "task/result",                // affected key (if applicable)
  "granted":   true,                         // permission outcome
  "tokenHash": "sha256:abc123…"              // hashed token (never raw)
}
```

---

## Data Classification

| Class | Definition | Examples in Network-AI |
|-------|-----------|----------------------|
| **Critical** | Compromise enables privilege escalation or token forgery | `.signing_key`, `perpetual/keys/*.key` |
| **Sensitive** | Contains operational data; exposure enables information disclosure or replay | `audit_log.jsonl`, `blackboard.json`, `trust_levels.json`, `perpetual_audit.jsonl`, `egress_audit.jsonl`, snapshots |
| **Internal** | Non-secret operational metadata | `project-context.json`, lock files |
| **Public** | Intentionally readable | `package.json`, source files |

---

## Operator Responsibilities

1. **Permissions**: Set `data/` to `0700` (or equivalent) — readable only by the
   Network-AI process owner. The `.signing_key` file should be `0600`.

2. **Secrets in blackboard**: Do **not** store API keys, passwords, or private keys as
   blackboard values. The blackboard is plaintext JSON on disk.

3. **Audit log retention**: The audit log is never auto-deleted. Implement a log-rotation
   policy appropriate for your compliance requirements.

4. **Backup encryption**: Backups are plaintext copies. Encrypt at the filesystem level
   (LUKS, FileVault, BitLocker) if required by your data-handling policy.

5. **Multi-project isolation**: Clear `data/` (or use a separate `--data` path) between
   unrelated projects to prevent cross-project context leakage.

6. **Perpetual Runtime keys**: Keep the operator private key off the hosts where agents
   run (sign policies and approvals on an operator machine); the authority host needs only
   the operator *public* key and its own authority key.

---

## Files Never Created by Network-AI

The following are **never** written by Network-AI and should be treated as suspicious if
they appear in the data directory:

- Executable files (`*.sh`, `*.exe`, `*.bat`)
- Private key files in PEM/DER format (`*.pem`, `*.key`, `*.p12`) — except `perpetual/keys/*.key`, written only by an explicit `network-ai perpetual keygen`
- Any file outside the `data/` directory tree (path traversal is blocked)
