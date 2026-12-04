#!/usr/bin/env python3
# SECURITY: Local-only. No network access and no child processes.
# All I/O is local file operations only:
#   READS:  data[/<env>]/active_grants.json, data[/<env>]/audit_log.jsonl
#   WRITES: data[/<env>]/active_grants.json, data[/<env>]/audit_log.jsonl
#   <env> must be one of dev|st|sit|qa|sandbox|preprod|prod (anything else is
#   rejected). Every read, write, delete, and mkdir stays inside data/ and never follows a symlink or junction - neither at the file nor at data/, data/<env>/, or any directory in between - and a file with extra hard links is refused before it is written.
# Imports used: argparse, errno, json, os, stat, sys, datetime, pathlib, typing
# Standard library only; no networking or process-spawning modules are imported.
"""
Revoke Grant Token & TTL Enforcement

Revoke permission tokens and automatically cleanup expired grants.

Usage:
    python revoke_token.py TOKEN           # Revoke specific token
    python revoke_token.py --cleanup       # Remove all expired tokens
    python revoke_token.py --list-expired  # List expired tokens without removing

Example:
    python revoke_token.py grant_a1b2c3d4e5f6
    python revoke_token.py --cleanup --json
"""

import argparse
import errno
import json
import os
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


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


def _write_confined(path: Path, text: str, append: bool = False) -> None:
    """Write or append `text` inside data/ only, never through a link."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC)
    fd = _open_confined(path, flags)
    with os.fdopen(fd, "a" if append else "w", encoding="utf-8") as fh:
        fh.write(text)


GRANTS_FILE = _resolve_data_dir() / "active_grants.json"
AUDIT_LOG = _resolve_data_dir() / "audit_log.jsonl"


def log_audit(action: str, details: dict[str, Any]) -> None:
    """Append entry to audit log."""
    _mkdir_confined(AUDIT_LOG.parent)
    entry: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "details": details
    }
    _write_confined(AUDIT_LOG, json.dumps(entry) + "\n", append=True)


def revoke_token(token: str) -> dict[str, Any]:
    """Revoke a grant token."""
    if not GRANTS_FILE.exists():
        return {
            "revoked": False,
            "reason": "No grants file found"
        }
    
    try:
        grants = json.loads(_read_confined(GRANTS_FILE))
    except json.JSONDecodeError:
        return {
            "revoked": False,
            "reason": "Invalid grants file"
        }
    
    if token not in grants:
        return {
            "revoked": False,
            "reason": "Token not found"
        }
    
    grant = grants.pop(token)
    _write_confined(GRANTS_FILE, json.dumps(grants, indent=2))
    
    log_audit("permission_revoked", {
        "token": token,
        "original_grant": grant
    })
    
    return {
        "revoked": True,
        "grant": grant
    }


def is_token_expired(grant: dict[str, Any]) -> bool:
    """Check if a grant token has expired. Missing or unparseable expiry counts as expired."""
    expires_at = grant.get("expires_at")
    if not isinstance(expires_at, str) or not expires_at.strip():
        return True
    try:
        expiry_time = datetime.fromisoformat(expires_at.strip().replace("Z", "+00:00"))
    except ValueError:
        return True
    if expiry_time.tzinfo is None:
        expiry_time = expiry_time.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) >= expiry_time


def list_expired_tokens() -> dict[str, Any]:
    """List all expired tokens without removing them."""
    if not GRANTS_FILE.exists():
        return {"expired_tokens": [], "total_grants": 0}
    
    try:
        grants = json.loads(_read_confined(GRANTS_FILE))
    except json.JSONDecodeError:
        return {"error": "Invalid grants file"}
    
    expired: list[dict[str, Any]] = []
    now = datetime.now(timezone.utc)
    
    for token, grant in grants.items():
        if is_token_expired(grant):
            expired.append({
                "token": token,
                "agent": grant.get("agent_id"),
                "resource": grant.get("resource_type"),
                "expired_at": grant.get("expires_at")
            })
    
    return {
        "expired_tokens": expired,
        "expired_count": len(expired),
        "total_grants": len(grants),
        "checked_at": now.isoformat()
    }


def cleanup_expired_tokens() -> dict[str, Any]:
    """Remove all expired tokens from active grants (TTL enforcement)."""
    if not GRANTS_FILE.exists():
        return {
            "cleaned": 0,
            "remaining": 0,
            "message": "No grants file found"
        }
    
    try:
        grants = json.loads(_read_confined(GRANTS_FILE))
    except json.JSONDecodeError:
        return {
            "cleaned": 0,
            "error": "Invalid grants file"
        }
    
    original_count = len(grants)
    expired_tokens: list[dict[str, Any]] = []
    
    # Find and remove expired tokens
    tokens_to_remove: list[str] = []
    for token, grant in grants.items():
        if is_token_expired(grant):
            tokens_to_remove.append(token)
            expired_tokens.append({
                "token": token,
                "agent": grant.get("agent_id"),
                "resource": grant.get("resource_type"),
                "expired_at": grant.get("expires_at")
            })
    
    for token in tokens_to_remove:
        grants.pop(token)
    
    # Write back cleaned grants
    _write_confined(GRANTS_FILE, json.dumps(grants, indent=2))
    
    # Log the cleanup
    if expired_tokens:
        log_audit("ttl_cleanup", {
            "expired_count": len(expired_tokens),
            "expired_tokens": expired_tokens,
            "remaining_grants": len(grants)
        })
    
    return {
        "cleaned": len(expired_tokens),
        "expired_tokens": expired_tokens,
        "remaining": len(grants),
        "original_count": original_count,
        "cleaned_at": datetime.now(timezone.utc).isoformat()
    }


def main():
    parser = argparse.ArgumentParser(
        description="Revoke permission grant tokens and enforce TTL cleanup"
    )
    parser.add_argument("token", nargs="?", help="Grant token to revoke")
    parser.add_argument("--cleanup", action="store_true", 
                        help="Remove all expired tokens (TTL enforcement)")
    parser.add_argument("--list-expired", action="store_true",
                        help="List expired tokens without removing")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    parser.add_argument(
        "--env",
        default="",
        help="Target environment (dev|st|sit|qa|sandbox|preprod|prod). Overrides NETWORK_AI_ENV."
    )

    args = parser.parse_args()

    # Re-resolve data paths if --env was provided explicitly
    global GRANTS_FILE, AUDIT_LOG
    if args.env:
        GRANTS_FILE = _resolve_data_dir(args.env) / "active_grants.json"
        AUDIT_LOG = _resolve_data_dir(args.env) / "audit_log.jsonl"

    # Handle --list-expired
    if args.list_expired:
        result = list_expired_tokens()
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            expired = result.get("expired_tokens", [])
            if expired:
                print(f"⏰ Found {len(expired)} expired token(s):")
                for t in expired:
                    print(f"   • {t['token'][:20]}... ({t['agent']} → {t['resource']})")
                    print(f"     Expired: {t['expired_at']}")
            else:
                print("✅ No expired tokens found")
            print(f"\n   Total grants: {result.get('total_grants', 0)}")
        sys.exit(0)
    
    # Handle --cleanup
    if args.cleanup:
        result = cleanup_expired_tokens()
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            cleaned = result.get("cleaned", 0)
            if cleaned > 0:
                print(f"🧹 TTL Cleanup Complete")
                print(f"   Removed: {cleaned} expired token(s)")
                for t in result.get("expired_tokens", []):
                    print(f"   • {t['token'][:20]}... ({t['agent']})")
            else:
                print("✅ No expired tokens to clean")
            print(f"   Remaining active grants: {result.get('remaining', 0)}")
        sys.exit(0)
    
    # Handle single token revocation
    if not args.token:
        parser.print_help()
        sys.exit(1)
    
    result = revoke_token(args.token)
    
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        if result["revoked"]:
            grant = result["grant"]
            print("✅ Token REVOKED")
            print(f"   Agent: {grant.get('agent_id')}")
            print(f"   Resource: {grant.get('resource_type')}")
        else:
            print("❌ Revocation FAILED")
            print(f"   Reason: {result.get('reason')}")
    
    sys.exit(0 if result.get("revoked") or result.get("cleaned", 0) >= 0 else 1)


if __name__ == "__main__":
    main()
