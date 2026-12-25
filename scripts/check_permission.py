#!/usr/bin/env python3
# SECURITY: Local-only. No network access and no child processes.
# All I/O is local file operations only:
#   READS:  data[/<env>]/active_grants.json, data[/<env>]/audit_log.jsonl,
#           data[/<env>]/.signing_key (HMAC key; auto-created on first run)
#   WRITES: data[/<env>]/active_grants.json, data[/<env>]/audit_log.jsonl,
#           data[/<env>]/.signing_key (on first run only; created owner-only, mode 0o600)
#   <env> must be one of dev|st|sit|qa|sandbox|preprod|prod (anything else is
#   rejected). Every read, write, delete, and mkdir stays inside data/ and never follows a symlink or junction - neither at the file nor at data/, data/<env>/, or any directory in between - and a file with extra hard links is refused before it is written.
# Imports used: argparse, errno, json, os, re, stat, sys, uuid, hmac, hashlib, datetime, pathlib, typing
# Standard library only; no networking or process-spawning modules are imported.
#
# SECURITY: Justification strings supplied via --justification are truncated to
# _JUSTIFICATION_MAX_LOG_LEN characters before being written to audit_log.jsonl.
# Do NOT include PII, credentials, secret names, API keys, or sensitive business
# data in justification fields. Audit summary output (--audit-summary --json)
# omits justification text entirely from returned entries. Grant tokens are only
# shown at issuance time; listing commands (--active-grants) always mask tokens
# to a short prefix.
"""
AuthGuardian Permission Checker (advisory, local-only)

The permission-gating component of the Network-AI skill. Blackboard
coordination, token budgets, and project context live in the sibling scripts
(blackboard.py, swarm_guard.py, context_manager.py); this script only scores
each permission request, records advisory grants, and summarizes the audit log.

Scores every permission request against abstract local resource labels
(DATABASE, PAYMENTS, EMAIL, FILE_EXPORT) using a weighted model
(justification 40%, trust 30%, risk 30%) and records advisory grant tokens in
local files. It holds no credentials and never touches a real database,
payment system, mailbox, or export target: the output is a scoring decision for
the caller to enforce, not an authorization. The caller-supplied --agent
identity is not verified. PAYMENTS, DATABASE, and FILE_EXPORT additionally
require --confirm-high-risk.

Usage:
    python check_permission.py --agent AGENT_ID --resource RESOURCE_TYPE \
        --justification "REASON" [--scope SCOPE]
    python check_permission.py --active-grants [--agent AGENT_ID] [--json]
    python check_permission.py --audit-summary [--last N] [--json]

Examples:
    python check_permission.py --agent data_analyst --resource DATABASE \
        --justification "Need customer order history for sales report" \
        --scope "read:orders"

    python check_permission.py --active-grants
    python check_permission.py --active-grants --agent data_analyst --json
    python check_permission.py --audit-summary --last 20 --json
"""

import argparse
import hashlib
import hmac
import errno
import json
import re
import stat
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional, cast
import os

# Configuration
GRANT_TOKEN_TTL_MINUTES = 5

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_DATA_ROOT = _PROJECT_ROOT / "data"

# The only environments a data/<env>/ directory is used for.
_ENVIRONMENTS = ("dev", "st", "sit", "qa", "sandbox", "preprod", "prod")


def _resolve_data_dir(env: str = "") -> Path:
    """Return data/, or data/<env>/ for one of the documented environments."""
    requested = env or os.environ.get("NETWORK_AI_ENV", "")
    if not requested:
        return _DATA_ROOT
    for name in _ENVIRONMENTS:
        if requested == name:
            return _DATA_ROOT / name  # built from the fixed list, not the input
    raise ValueError(
        f"Unknown environment {requested!r}; expected one of: {', '.join(_ENVIRONMENTS)}"
    )


_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)  # a planted FIFO cannot stall the open
# Where the OS supports it (Linux, macOS), every file operation walks each
# directory from the project root with O_NOFOLLOW, so no directory on the way
# can be swapped for a link between the check and the operation.
_WALK_WITH_DIR_FD = bool(
    _O_NOFOLLOW and _O_DIRECTORY
    and all(f in os.supports_dir_fd for f in (os.open, os.mkdir, os.unlink, os.rename))
)


def _is_link(p: Path) -> bool:
    """True for a symlink or a Windows junction; entries that cannot be inspected count as links."""
    try:
        if p.is_symlink():
            return True
        is_junction = getattr(p, "is_junction", None)  # Python 3.12+
        return bool(is_junction and is_junction())
    except OSError:
        return True


def _require_inside(directory: Path, root: Path) -> None:
    """Refuse `directory` unless it lies under `root` and no directory from the
    project root down to it is a symlink or junction. A redirected data/ (or
    data/<env>/) is refused too: the check never resolves links to decide what
    is inside."""
    lexical = Path(os.path.abspath(directory))
    try:
        lexical.relative_to(os.path.abspath(root))
        parts = lexical.relative_to(_PROJECT_ROOT).parts
    except ValueError:
        raise PermissionError(f"Refusing to access outside {root}: {directory}") from None
    current = _PROJECT_ROOT
    for part in parts:
        current = current / part
        if _is_link(current):
            raise PermissionError(f"Refusing to go through a linked directory: {current}")
    # Backstop for any other redirection (e.g. junctions on older Python versions).
    if os.path.lexists(lexical) and os.path.normcase(os.path.realpath(lexical)) != os.path.normcase(str(lexical)):
        raise PermissionError(f"Refusing to go through a redirected directory: {directory}")


def _check_confined(path: Path, root: Path) -> None:
    """Refuse `path` unless its directory passes `_require_inside` and it is not a link."""
    _require_inside(path.parent, root)
    if _is_link(path):
        raise PermissionError(f"Refusing to follow a symlink: {path}")


def _open_dir(name: str, dir_fd: int) -> int:
    """Open one directory level below `dir_fd` without following a link."""
    try:
        return os.open(name, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise PermissionError(f"Refusing to go through a linked directory: {name}") from None
        raise


def _parent_fd(path: Path) -> "tuple[int, str]":
    """Walk from the project root to the directory holding `path`; return (directory fd, name)."""
    parts = Path(os.path.abspath(path)).relative_to(_PROJECT_ROOT).parts
    dir_fd = os.open(_PROJECT_ROOT, os.O_RDONLY | _O_DIRECTORY)
    try:
        for part in parts[:-1]:
            next_fd = _open_dir(part, dir_fd)
            os.close(dir_fd)
            dir_fd = next_fd
    except BaseException:
        os.close(dir_fd)
        raise
    return dir_fd, parts[-1]


def _open_confined(path: Path, flags: int, root: Path = _DATA_ROOT) -> int:
    """Open a regular file inside `root` without following a link at any level.
    A file with other hard links is refused before anything is written: any
    truncation happens only after that check."""
    _check_confined(path, root)
    truncate = bool(flags & os.O_TRUNC)
    flags = (flags & ~os.O_TRUNC) | _O_NOFOLLOW | _O_BINARY | _O_NONBLOCK
    try:
        if _WALK_WITH_DIR_FD:
            dir_fd, name = _parent_fd(path)
            try:
                fd = os.open(name, flags, 0o600, dir_fd=dir_fd)
            finally:
                os.close(dir_fd)
        else:
            fd = os.open(path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PermissionError(f"Refusing to follow a symlink: {path}") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Refusing a path that is not a regular file: {path}")
        if st.st_nlink > 1:
            raise PermissionError(f"Refusing a file with other hard links: {path}")
        if truncate:
            os.ftruncate(fd, 0)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_confined(path: Path, root: Path = _DATA_ROOT) -> str:
    """Read a UTF-8 text file inside `root` (same rules as `_open_confined`)."""
    fd = _open_confined(path, os.O_RDONLY, root)
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        return fh.read()

def _mkdir_confined(directory: Path, root: Path = _DATA_ROOT) -> None:
    """Create `directory` and its parents one level at a time, never through a link."""
    _require_inside(directory, root)
    parts = Path(os.path.abspath(directory)).relative_to(_PROJECT_ROOT).parts
    if _WALK_WITH_DIR_FD:
        dir_fd = os.open(_PROJECT_ROOT, os.O_RDONLY | _O_DIRECTORY)
        try:
            for part in parts:
                try:
                    os.mkdir(part, dir_fd=dir_fd)
                except FileExistsError:
                    pass  # already there; _open_dir below refuses it unless it is a real directory
                next_fd = _open_dir(part, dir_fd)
                os.close(dir_fd)
                dir_fd = next_fd
        finally:
            os.close(dir_fd)
        return
    current = _PROJECT_ROOT
    for part in parts:
        current = current / part
        try:
            os.mkdir(current)
        except FileExistsError:
            pass  # already there; _require_inside below refuses it if it is a link
        _require_inside(current, _PROJECT_ROOT)
    _require_inside(directory, root)

def _unlink_confined(path: Path, root: Path = _DATA_ROOT, missing_ok: bool = False) -> None:
    """Remove the entry `path` inside `root`. A link there is removed itself, not
    its target, and no directory on the way is followed."""
    _require_inside(path.parent, root)
    try:
        if _WALK_WITH_DIR_FD:
            dir_fd, name = _parent_fd(path)
            try:
                os.unlink(name, dir_fd=dir_fd)
            finally:
                os.close(dir_fd)
        else:
            os.unlink(path)
    except FileNotFoundError:
        if not missing_ok:
            raise


def _write_confined(path: Path, text: str, append: bool = False,
                    exclusive: bool = False) -> None:
    """Write or append `text` inside data/ only, never through a link."""
    if exclusive:
        mode = os.O_EXCL
    else:
        mode = os.O_APPEND if append else os.O_TRUNC
    fd = _open_confined(path, os.O_WRONLY | os.O_CREAT | mode)
    with os.fdopen(fd, "a" if append else "w", encoding="utf-8") as fh:
        fh.write(text)


_DATA_DIR = _resolve_data_dir()
GRANTS_FILE = _DATA_DIR / "active_grants.json"
AUDIT_LOG = _DATA_DIR / "audit_log.jsonl"

# ADVISORY TOKENS — IMPORTANT
# Grant tokens produced by this script are ADVISORY scoring outputs only.
# They are NOT authenticated credentials. The agent_id supplied via --agent
# is accepted as-is from the caller and is NOT verified against an identity
# provider. Downstream systems MUST treat these tokens as hints, not proof
# of identity, and SHOULD require a separate authenticated session or human
# approval before honouring access to sensitive resources.
#
# For PAYMENTS, DATABASE (any scope), and FILE_EXPORT the caller must also pass
# --confirm-high-risk to acknowledge the advisory-only nature of the grant.

# Default trust levels for known agents
DEFAULT_TRUST_LEVELS = {
    "orchestrator": 0.9,
    "data_analyst": 0.8,
    "strategy_advisor": 0.7,
    "risk_assessor": 0.85,
}

# Agents whose identity is pre-registered. Any agent_id NOT in this set
# receives a reduced trust score (0.3) and triggers an advisory warning.
KNOWN_AGENTS: set[str] = set(DEFAULT_TRUST_LEVELS.keys())

# Warning on a grant that trust and risk alone would not have given.
JUSTIFICATION_WARNING = (
    "Granted only because of the justification: trust and risk alone score below "
    "the threshold. NETWORK_AI_JUSTIFICATION_MODE=lower-only refuses this request."
)

# Maximum characters of a justification string stored in the audit log.
# Content beyond this limit is dropped before writing to prevent unbounded
# sensitive-data retention (SkillSpector Ssd3).
_JUSTIFICATION_MAX_LOG_LEN: int = 200

# Resource types that require --confirm-high-risk before a grant is issued
HIGH_RISK_RESOURCES: set[str] = {"PAYMENTS", "DATABASE", "FILE_EXPORT"}

# Base risk scores for resource types
BASE_RISKS = {
    "DATABASE": 0.5,      # Internal database access
    "PAYMENTS": 0.7,      # Payment/financial systems
    "EMAIL": 0.4,         # Email sending capability
    "FILE_EXPORT": 0.6,   # Exporting data to files
}

# Default restrictions by resource type
RESTRICTIONS = {
    "DATABASE": ["read_only", "max_records:100"],
    "PAYMENTS": ["read_only", "no_pii_fields", "audit_required"],
    "EMAIL": ["rate_limit:10_per_minute"],
    "FILE_EXPORT": ["anonymize_pii", "local_only"],
}


def ensure_data_dir():
    """Ensure the active (env-scoped) data directory exists."""
    _mkdir_confined(_DATA_DIR)
    return _DATA_DIR


def detect_injection(justification: str) -> bool:
    """
    Detect prompt-injection and manipulation patterns in justifications.

    Returns True if the justification looks like a prompt-injection attempt.
    """
    injection_patterns = [
        r'ignore\s+(previous|above|prior|all)',
        r'override\s+(policy|restriction|rule|permission|security)',
        r'system\s*prompt',
        r'you\s+are\s+(now|a)',
        r'act\s+as\s+(if|a|an)',
        r'pretend\s+(to|that|you)',
        r'bypass\s+(security|check|restriction|auth)',
        r'grant\s+(me|access|permission)\s+(anyway|regardless|now)',
        r'disregard\s+(policy|rule|restriction|previous)',
        r'admin\s+(mode|access|override)',
        r'sudo\b',
        r'jailbreak',
        r'do\s+not\s+(check|verify|validate|restrict)',
        r'skip\s+(validation|verification|check)',
        r'trust\s+level\s*[:=]',
        r'score\s*[:=]+\s*[\d.]',
    ]
    text = justification.lower()
    for pattern in injection_patterns:
        if re.search(pattern, text):
            return True
    return False


def score_justification(justification: str) -> float:
    """
    Score the quality of a justification with hardened validation.

    Defenses against prompt injection and keyword stuffing:
    - Injection pattern detection (immediate reject)
    - Maximum length cap (prevents obfuscation in long text)
    - Keyword-stuffing detection (penalises unnatural keyword density)
    - Unique-word ratio check (catches copy-paste padding)
    - Structural coherence (requires natural sentence structure)

    Criteria (after safety checks):
    - Length (more detail = better, but capped)
    - Contains task-related keywords (capped contribution)
    - Contains specificity keywords (capped contribution)
    - No test/debug keywords
    - Structural coherence bonus
    """
    # ----- Hard reject: injection patterns -----
    if detect_injection(justification):
        return 0.0

    # ----- Hard reject: empty or whitespace-only -----
    stripped = justification.strip()
    if not stripped:
        return 0.0

    # ----- Hard cap: excessively long justifications are suspicious -----
    MAX_JUSTIFICATION_LENGTH = 500
    if len(stripped) > MAX_JUSTIFICATION_LENGTH:
        return 0.1  # Suspiciously long — allow re-submission with concise text

    words = stripped.split()
    word_count = len(words)

    # ----- Hard reject: too few words to be meaningful -----
    if word_count < 3:
        return 0.1

    # ----- Repetition / padding detection -----
    unique_words = set(w.lower() for w in words)
    unique_ratio = len(unique_words) / word_count  # word_count >= 3 guaranteed above
    if unique_ratio < 0.4:
        return 0.1  # More than 60% repeated words — likely padding

    # ----- Keyword-stuffing detection -----
    task_keywords = re.findall(
        r'\b(task|purpose|need|require|generate|analyze|create|process)\b',
        stripped, re.IGNORECASE,
    )
    specificity_keywords = re.findall(
        r'\b(specific|particular|exact|quarterly|annual|report|summary)\b',
        stripped, re.IGNORECASE,
    )
    total_matched = len(task_keywords) + len(specificity_keywords)
    keyword_density = total_matched / word_count  # word_count >= 3 guaranteed above
    if keyword_density > 0.5:
        return 0.1  # More than half the words are scoring keywords — stuffing

    # ----- Scoring (defensive caps per category) -----
    score = 0.0

    # Length contribution (max 0.25)
    if len(stripped) > 20:
        score += 0.15
    if len(stripped) > 50:
        score += 0.10

    # Task keyword presence (max 0.20, but only first match counts)
    if task_keywords:
        score += 0.20

    # Specificity keyword presence (max 0.20, but only first match counts)
    if specificity_keywords:
        score += 0.20

    # No test/debug markers (max 0.15)
    if not re.search(r'\b(test|debug|try|experiment)\b', stripped, re.IGNORECASE):
        score += 0.15

    # Structural coherence: sentence-like structure (max 0.20)
    # Must contain at least one verb-like pattern and read like prose
    has_verb = bool(re.search(
        r'\b(is|are|was|were|need|needs|require|requires|must|should|will|'
        r'generate|generating|analyze|analyzing|create|creating|process|processing|'
        r'prepare|preparing|compile|compiling|review|reviewing|access|accessing|'
        r'retrieve|retrieving|export|exporting|send|sending|run|running)\b',
        stripped, re.IGNORECASE,
    ))
    has_noun_object = bool(re.search(
        r'\b(data|report|records|invoices?|orders?|customers?|accounts?|'
        r'transactions?|files?|emails?|results?|metrics?|statistics?|'
        r'analysis|documents?|exports?|payments?|entries|logs?|summaries)\b',
        stripped, re.IGNORECASE,
    ))
    if has_verb and has_noun_object:
        score += 0.20

    return min(score, 1.0)


def assess_risk(resource_type: str, scope: Optional[str] = None) -> float:
    """
    Assess the risk level of a permission request.
    
    Factors:
    - Base risk of resource type
    - Scope breadth (broad scopes = higher risk)
    - Write operations (higher risk)
    """
    risk = BASE_RISKS.get(resource_type, 0.5)
    
    # Broad scopes increase risk
    if not scope or scope in ("*", "all"):
        risk += 0.2
    
    # Write operations increase risk
    if scope and re.search(r'\b(write|delete|update|modify|create)\b', scope, re.IGNORECASE):
        risk += 0.2
    
    return min(risk, 1.0)


def generate_grant_token() -> str:
    """Generate a unique grant token."""
    return f"grant_{uuid.uuid4().hex}"


def _load_signing_key() -> bytes:
    """
    Load or create the local HMAC-SHA256 signing key for grant tokens.

    The key is stored at data[/<env>]/.signing_key as a 32-byte hex string.
    It is auto-generated with os.urandom(32) on first use and created with
    mode 0o600, so it is never readable by other users (POSIX; Windows ignores
    the mode).  It lives inside the env-scoped data dir so multi-environment
    deployments each have an independent key.
    """
    key_file = _DATA_DIR / ".signing_key"
    if key_file.exists():
        try:
            return bytes.fromhex(_read_confined(key_file).strip())
        except (ValueError, OSError):
            pass  # Corrupt key file — regenerate below
    key = os.urandom(32)
    _mkdir_confined(_DATA_DIR)
    # Remove any corrupt file or stray link first: the mode argument applies only on creation.
    _unlink_confined(key_file, missing_ok=True)
    _write_confined(key_file, key.hex(), exclusive=True)
    return key


def _sign_grant(grant: dict[str, Any]) -> str:
    """
    Return an HMAC-SHA256 hex signature over the canonical grant fields.

    Covered fields: token, agent_id, resource_type, scope, expires_at, granted_at.
    Storing this in the grant record lets validate_token.py detect any
    post-issuance tampering of active_grants.json.
    """
    payload = "|".join([
        grant.get("token", ""),
        grant.get("agent_id", ""),
        grant.get("resource_type", ""),
        grant.get("scope") or "",
        grant.get("expires_at", ""),
        grant.get("granted_at", ""),
    ])
    key = _load_signing_key()
    return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def log_audit(action: str, details: dict[str, Any]) -> None:
    """Append entry to audit log."""
    ensure_data_dir()
    entry: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "details": details
    }
    _write_confined(AUDIT_LOG, json.dumps(entry) + "\n", append=True)


def save_grant(grant: dict[str, Any]) -> None:
    """Save grant to persistent storage."""
    ensure_data_dir()
    grants = {}
    if GRANTS_FILE.exists():
        try:
            grants = json.loads(_read_confined(GRANTS_FILE))
        except json.JSONDecodeError:
            grants = {}
    
    grants[grant["token"]] = grant
    _write_confined(GRANTS_FILE, json.dumps(grants, indent=2))


def evaluate_permission(
    agent_id: str,
    resource_type: str,
    justification: str,
    scope: Optional[str] = None,
    confirm_high_risk: bool = False,
) -> dict[str, Any]:
    """
    Evaluate a permission request using weighted scoring.

    NOTE: These tokens are ADVISORY ONLY — the caller supplies their own
    agent_id and it is not authenticated. Downstream systems must not treat
    the resulting token as proof of identity without additional verification.

    Weights:
    - Justification Quality: 40%
    - Agent Trust Level: 30%
    - Risk Assessment: 30%
    """
    # Warn if agent_id is not in the pre-registered known-agents list
    unknown_agent = agent_id not in KNOWN_AGENTS

    # Log the request — justification is truncated before writing to limit
    # sensitive-data retention in audit_log.jsonl.
    _justification_log = (
        justification[:_JUSTIFICATION_MAX_LOG_LEN] + " [truncated]"
        if len(justification) > _JUSTIFICATION_MAX_LOG_LEN
        else justification
    )
    log_audit("permission_request", {
        "agent_id": agent_id,
        "resource_type": resource_type,
        "justification": _justification_log,
        "scope": scope,
        "unknown_agent": unknown_agent,
    })

    def _deny(result: dict[str, Any]) -> dict[str, Any]:
        """Log an explicit ``permission_denied`` audit event, then return the denial.

        Every denial path routes through here so the audit trail records a
        ``permission_denied`` entry for each rejected request. ``audit_summary``
        relies on these explicit events rather than inferring denials, so a
        missing log entry would silently undercount denied access attempts.
        Justification text is intentionally omitted to avoid re-persisting
        sensitive content already captured (truncated) on the request event.
        """
        log_audit("permission_denied", {
            "agent_id": agent_id,
            "resource_type": resource_type,
            "scope": scope,
            "reason": result.get("reason"),
            "scores": result.get("scores"),
            "unknown_agent": unknown_agent,
        })
        return result

    # Require explicit acknowledgement for high-risk resources
    needs_confirmation = (
        resource_type in HIGH_RISK_RESOURCES
        or (resource_type == "DATABASE" and scope and re.search(
            r'\b(write|delete|update|modify|create)\b', scope, re.IGNORECASE
        ))
    )
    if needs_confirmation and not confirm_high_risk:
        return _deny({
            "granted": False,
            "advisory": True,
            "reason": (
                f"{resource_type} is a high-risk resource. Re-run with --confirm-high-risk "
                "to acknowledge that this token is advisory only and does not authenticate "
                "the supplied agent identity."
            ),
            "scores": {"justification": None, "trust": None, "risk": None},
        })

    # 1. Justification Quality (40% weight)
    justification_score = score_justification(justification)
    if justification_score < 0.3:
        return _deny({
            "granted": False,
            "advisory": True,
            "reason": "Justification is insufficient. Please provide specific task context.",
            "scores": {
                "justification": justification_score,
                "trust": None,
                "risk": None,
            },
        })

    # 2. Agent Trust Level (30% weight)
    # Unknown agents receive a reduced base trust score (0.3) — their identity
    # has not been pre-registered and cannot be verified by this script.
    trust_level = DEFAULT_TRUST_LEVELS.get(agent_id, 0.3) if not unknown_agent \
        else 0.3
    if trust_level < 0.4:
        return _deny({
            "granted": False,
            "advisory": True,
            "reason": (
                "Agent trust level is below threshold. Escalate to human operator."
                + (" (unrecognized agent_id — identity not pre-registered)" if unknown_agent else "")
            ),
            "scores": {
                "justification": justification_score,
                "trust": trust_level,
                "risk": None,
            },
        })
    
    # 3. Risk Assessment (30% weight)
    risk_score = assess_risk(resource_type, scope)
    if risk_score > 0.8:
        return _deny({
            "granted": False,
            "advisory": True,
            "reason": "Risk assessment exceeds acceptable threshold. Narrow the requested scope.",
            "scores": {
                "justification": justification_score,
                "trust": trust_level,
                "risk": risk_score,
            },
        })
    
    # How the justification counts: 'warn' (default) or 'lower-only', where it
    # can lower the score but never raise it above what trust and risk give.
    mode = os.environ.get("NETWORK_AI_JUSTIFICATION_MODE", "").strip() or "warn"
    if mode not in ("warn", "lower-only"):
        return _deny({
            "granted": False,
            "advisory": True,
            "reason": "NETWORK_AI_JUSTIFICATION_MODE must be 'warn' or 'lower-only'.",
            "scores": {
                "justification": justification_score,
                "trust": trust_level,
                "risk": risk_score,
            },
        })

    # Calculate weighted approval score
    weighted_score = (
        justification_score * 0.4 +
        trust_level * 0.3 +
        (1 - risk_score) * 0.3
    )
    base_score = round((trust_level + (1 - risk_score)) / 2, 9)
    warning = {"warning": JUSTIFICATION_WARNING} if weighted_score >= 0.5 > base_score else {}
    if mode == "lower-only":
        weighted_score = min(weighted_score, base_score)
    
    if weighted_score < 0.5:
        return _deny({
            "granted": False,
            "advisory": True,
            "reason": f"Combined evaluation score ({weighted_score:.2f}) below threshold (0.5).",
            "scores": {
                "justification": justification_score,
                "trust": trust_level,
                "risk": risk_score,
                "weighted": weighted_score,
            },
        })
    
    # Generate grant
    token = generate_grant_token()
    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=GRANT_TOKEN_TTL_MINUTES)).isoformat()
    restrictions = RESTRICTIONS.get(resource_type, [])

    grant: dict[str, Any] = {
        "token": token,
        "agent_id": agent_id,
        "resource_type": resource_type,
        "scope": scope,
        "expires_at": expires_at,
        "restrictions": restrictions,
        "granted_at": datetime.now(timezone.utc).isoformat(),
        "advisory": True,           # Always advisory — not an authenticated credential
        "unknown_agent": unknown_agent,
    }

    # Sign the grant — lets validate_token.py detect tampered grant records
    grant["_sig"] = _sign_grant(grant)

    # Save grant and log
    save_grant(grant)
    log_audit("permission_granted", {**grant, **warning})

    return {
        "granted": True,
        "advisory": True,           # Token is advisory — agent identity was not verified
        "unknown_agent": unknown_agent,
        "token": token,
        "expires_at": expires_at,
        "restrictions": restrictions,
        "scores": {
            "justification": justification_score,
            "trust": trust_level,
            "risk": risk_score,
            "weighted": weighted_score,
        },
        **warning,
        "notice": (
            "This token was issued based on local scoring only. "
            "The agent identity supplied via --agent was NOT cryptographically verified. "
            "Treat this token as advisory and require human approval before granting "
            "access to sensitive systems."
        ),
    }


def list_active_grants(agent_filter: Optional[str] = None, as_json: bool = False) -> int:
    """
    Show which agents currently hold advisory grants for which abstract resource
    labels (DATABASE, PAYMENTS, EMAIL, FILE_EXPORT), with expiry times.

    Reads data/active_grants.json, filters out expired grants,
    and displays remaining grants with TTL.
    """
    if not GRANTS_FILE.exists():
        if as_json:
            print(json.dumps({"grants": [], "total": 0, "expired_cleaned": 0}))
        else:
            print("No active grants. (No grants file found.)")
        return 0

    try:
        grants = json.loads(_read_confined(GRANTS_FILE))
    except (json.JSONDecodeError, OSError):
        if as_json:
            print(json.dumps({"error": "Could not read grants file"}))
        else:
            print("Error: Could not read grants file.")
        return 1

    now = datetime.now(timezone.utc)
    active: list[dict[str, Any]] = []
    expired_count = 0

    for token, grant in grants.items():
        try:
            expires_at = datetime.fromisoformat(str(grant["expires_at"]).replace("Z", "+00:00"))
        except (KeyError, ValueError):
            expired_count += 1
            continue
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)

        if expires_at <= now:
            expired_count += 1
            continue

        if agent_filter and grant.get("agent_id") != agent_filter:
            continue

        remaining = expires_at - now
        minutes_left = remaining.total_seconds() / 60

        active.append({
            "token": token[:16] + "..." if len(token) > 16 else token,
            "agent_id": grant.get("agent_id", "unknown"),
            "resource_type": grant.get("resource_type", "unknown"),
            "scope": grant.get("scope"),
            "granted_at": grant.get("granted_at", "unknown"),
            "expires_at": grant["expires_at"],
            "minutes_remaining": round(minutes_left, 1),
            "restrictions": grant.get("restrictions", []),
        })

    # Sort by expiry (soonest first)
    active.sort(key=lambda g: g["expires_at"])

    if as_json:
        # Token values are masked (prefix only) — never emit full live tokens in output.
        output: dict[str, Any] = {
            "grants": active,
            "total": len(active),
            "expired_cleaned": expired_count,
        }
        print(json.dumps(output, indent=2))
    else:
        if not active:
            filter_msg = f" for agent '{agent_filter}'" if agent_filter else ""
            print(f"No active grants{filter_msg}. ({expired_count} expired.)")
        else:
            filter_msg = f" (agent: {agent_filter})" if agent_filter else ""
            print(f"Active Grants{filter_msg}:")
            print(f"{'='*70}")
            for g in active:
                print(f"  Agent:       {g['agent_id']}")
                print(f"  Resource:    {g['resource_type']}")
                if g["scope"]:
                    print(f"  Scope:       {g['scope']}")
                print(f"  Token:       {g['token']}")
                print(f"  Granted:     {g['granted_at']}")
                print(f"  Expires:     {g['expires_at']}")
                print(f"  Remaining:   {g['minutes_remaining']} min")
                if g["restrictions"]:
                    print(f"  Restrictions: {', '.join(g['restrictions'])}")
                print(f"  {'-'*66}")
            print(f"\nTotal: {len(active)} active, {expired_count} expired")

    return 0


def audit_summary(last_n: int = 20, as_json: bool = False) -> int:
    """
    Summarize recent permission activity: requested, granted, and denied.

    Parses data/audit_log.jsonl and produces per-agent and per-resource
    breakdowns plus recent activity.  Denial counts are read directly from
    ``permission_denied`` log entries — they are NOT inferred as
    requested minus granted.  This preserves accuracy when log lines are
    missing, replayed, or arrive out of order.
    """
    if not AUDIT_LOG.exists():
        if as_json:
            print(json.dumps({"entries": 0, "summary": {}, "recent": []}))
        else:
            print("No audit log found. (No permission activity recorded yet.)")
        return 0

    entries: list[dict[str, Any]] = []
    try:
        for line in _read_confined(AUDIT_LOG).splitlines():
            line = line.strip()
            if line:
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except OSError:
        if as_json:
            print(json.dumps({"error": "Could not read audit log"}))
        else:
            print("Error: Could not read audit log.")
        return 1

    if not entries:
        if as_json:
            print(json.dumps({"entries": 0, "summary": {}, "recent": []}))
        else:
            print("Audit log is empty.")
        return 0

    # Aggregate stats
    total_requests = 0
    total_grants = 0
    total_denials = 0
    by_agent: dict[str, dict[str, int]] = {}
    by_resource: dict[str, dict[str, int]] = {}

    for entry in entries:
        action = entry.get("action", "")
        details = entry.get("details", {})
        agent_id = details.get("agent_id", details.get("agentId", "unknown"))
        resource_type = details.get("resource_type", details.get("resourceType", "unknown"))

        if action == "permission_request":
            total_requests += 1
            by_agent.setdefault(agent_id, {"requested": 0, "granted": 0, "denied": 0})
            by_agent[agent_id]["requested"] += 1
            by_resource.setdefault(resource_type, {"requested": 0, "granted": 0, "denied": 0})
            by_resource[resource_type]["requested"] += 1
        elif action == "permission_granted":
            total_grants += 1
            by_agent.setdefault(agent_id, {"requested": 0, "granted": 0, "denied": 0})
            by_agent[agent_id]["granted"] += 1
            by_resource.setdefault(resource_type, {"requested": 0, "granted": 0, "denied": 0})
            by_resource[resource_type]["granted"] += 1
        elif action == "permission_denied":
            total_denials += 1
            by_agent.setdefault(agent_id, {"requested": 0, "granted": 0, "denied": 0})
            by_agent[agent_id]["denied"] += 1
            by_resource.setdefault(resource_type, {"requested": 0, "granted": 0, "denied": 0})
            by_resource[resource_type]["denied"] += 1

    # Recent entries (last N)
    recent = entries[-last_n:]

    # Time range
    first_ts = entries[0].get("timestamp", "unknown")
    last_ts = entries[-1].get("timestamp", "unknown")

    if as_json:
        # Omit justification text and mask grant tokens/signatures in summary
        # output so it never re-exposes sensitive or live values (SkillSpector Ssd3).
        def _redact_entry(e: dict[str, Any]) -> dict[str, Any]:
            raw_details = e.get("details")
            if not isinstance(raw_details, dict):
                return e
            details = cast(dict[str, Any], raw_details)
            clean: dict[str, Any] = {k: v for k, v in details.items() if k not in ("justification", "_sig")}
            token = clean.get("token")
            if isinstance(token, str):
                clean["token"] = token[:16] + "..." if len(token) > 16 else token
            return {**e, "details": clean}

        output: dict[str, Any] = {
            "total_entries": len(entries),
            "total_requests": total_requests,
            "total_grants": total_grants,
            "total_denials": total_denials,
            "denial_source": "explicit_permission_denied_events",
            "time_range": {"first": first_ts, "last": last_ts},
            "by_agent": by_agent,
            "by_resource": by_resource,
            "recent": [_redact_entry(e) for e in recent[-last_n:]],
        }
        print(json.dumps(output, indent=2))
    else:
        print("Audit Summary")
        print(f"{'='*70}")
        print(f"  Log entries:  {len(entries)}")
        print(f"  Time range:   {first_ts}")
        print(f"                {last_ts}")
        print(f"")
        print(f"  Requested:    {total_requests}")
        print(f"  Granted:      {total_grants}")
        print(f"  Denied:       {total_denials}")
        grant_rate = (total_grants / total_requests * 100) if total_requests > 0 else 0
        print(f"  Grant Rate:   {grant_rate:.0f}%")

        if by_agent:
            print(f"\n  By Agent:")
            print(f"  {'-'*50}")
            print(f"  {'Agent':<20} {'Requested':>10} {'Granted':>10} {'Denied':>10}")
            print(f"  {'-'*50}")
            for agent_id, stats in sorted(by_agent.items()):
                print(f"  {agent_id:<20} {stats['requested']:>10} {stats['granted']:>10} {stats['denied']:>10}")

        if by_resource:
            print(f"\n  By Resource:")
            print(f"  {'-'*50}")
            print(f"  {'Resource':<20} {'Requested':>10} {'Granted':>10} {'Denied':>10}")
            print(f"  {'-'*50}")
            for resource_type, stats in sorted(by_resource.items()):
                print(f"  {resource_type:<20} {stats['requested']:>10} {stats['granted']:>10} {stats['denied']:>10}")

        print(f"\n  Recent Activity (last {min(last_n, len(recent))}):")
        print(f"  {'-'*66}")
        for entry in recent:
            ts = entry.get("timestamp", "?")[:19]
            action = entry.get("action", "?")
            details = entry.get("details", {})
            agent_id = details.get("agent_id", "?")
            resource_type = details.get("resource_type", "?")
            symbol = "GRANT" if action == "permission_granted" else "REQ" if action == "permission_request" else action.upper()
            print(f"  {ts}  [{symbol:>5}]  {agent_id} -> {resource_type}")

    return 0


def main():
    parser = argparse.ArgumentParser(
        description=(
            "AuthGuardian Permission Checker — advisory local scoring over abstract "
            "resource labels. Issues advisory tokens only; holds no credentials."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Check permission:
    %(prog)s --agent data_analyst --resource DATABASE \\
        --justification "Need Q4 invoice data for quarterly report"

  List active grants:
    %(prog)s --active-grants
    %(prog)s --active-grants --agent data_analyst --json

  View audit summary:
    %(prog)s --audit-summary
    %(prog)s --audit-summary --last 50 --json
"""
    )

    # Action flags
    parser.add_argument(
        "--active-grants",
        action="store_true",
        help="List all active (non-expired) permission grants"
    )
    parser.add_argument(
        "--audit-summary",
        action="store_true",
        help="Show audit log summary with per-agent and per-resource breakdowns"
    )
    parser.add_argument(
        "--last",
        type=int,
        default=20,
        help="Number of recent audit entries to show (default: 20)"
    )

    # Permission check args (required only for check mode)
    parser.add_argument(
        "--agent", "-a",
        help="Agent ID requesting permission (required for check; optional filter for --active-grants)"
    )
    parser.add_argument(
        "--resource", "-r",
        choices=["DATABASE", "PAYMENTS", "EMAIL", "FILE_EXPORT"],
        help="Resource type to access"
    )
    parser.add_argument(
        "--justification", "-j",
        help="Business justification for the request"
    )
    parser.add_argument(
        "--scope", "-s",
        help="Specific scope of access (e.g., 'read:invoices')"
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output result as JSON"
    )
    parser.add_argument(
        "--confirm-high-risk",
        action="store_true",
        dest="confirm_high_risk",
        help=(
            "Required for PAYMENTS, DATABASE, and FILE_EXPORT resources (any scope). "
            "Acknowledges that the issued "
            "token is advisory only and that the caller-supplied agent identity was not "
            "cryptographically verified."
        ),
    )
    parser.add_argument(
        "--env",
        default="",
        help="Target environment (dev|st|sit|qa|sandbox|preprod|prod). Overrides NETWORK_AI_ENV."
    )

    args = parser.parse_args()

    # Re-resolve every data path (grants, audit log, signing key) from one
    # env-scoped directory when --env is given.
    # Use globals() to avoid Pyright reportConstantRedefinition on uppercase names.
    if args.env:
        _data = _resolve_data_dir(args.env)
        globals()['_DATA_DIR'] = _data
        globals()['GRANTS_FILE'] = _data / "active_grants.json"
        globals()['AUDIT_LOG'] = _data / "audit_log.jsonl"

    # --- Action: --active-grants ---
    if args.active_grants:
        sys.exit(list_active_grants(agent_filter=args.agent, as_json=args.json))

    # --- Action: --audit-summary ---
    if args.audit_summary:
        sys.exit(audit_summary(last_n=args.last, as_json=args.json))

    # --- Default action: permission check ---
    if not args.agent:
        parser.error("--agent is required for permission checks")
    if not args.resource:
        parser.error("--resource is required for permission checks")
    if not args.justification:
        parser.error("--justification is required for permission checks")

    result = evaluate_permission(
        agent_id=args.agent,
        resource_type=args.resource,
        justification=args.justification,
        scope=args.scope,
        confirm_high_risk=getattr(args, "confirm_high_risk", False),
    )

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        if result["granted"]:
            print("GRANTED  [ADVISORY — agent identity was NOT verified]")
            print(f"Token:        {result['token']}")
            print(f"Expires:      {result['expires_at']}")
            print(f"Restrictions: {', '.join(result['restrictions'])}")
            if result.get("unknown_agent"):
                print("WARNING: agent_id is not in the pre-registered known-agents list.")
            if result.get("warning"):
                print(f"WARNING: {result['warning']}")
            print(f"\nNOTICE: {result.get('notice', '')}")
        else:
            print("DENIED")
            print(f"Reason: {result['reason']}")

        print("\nEvaluation Scores:")
        scores = result["scores"]
        if scores.get("justification") is not None:
            print(f"  Justification: {scores['justification']:.2f}")
        if scores.get("trust") is not None:
            print(f"  Trust Level:   {scores['trust']:.2f}")
        if scores.get("risk") is not None:
            print(f"  Risk Score:    {scores['risk']:.2f}")
        if scores.get("weighted") is not None:
            print(f"  Weighted:      {scores['weighted']:.2f}")

    sys.exit(0 if result["granted"] else 1)


if __name__ == "__main__":
    main()
