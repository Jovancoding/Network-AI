#!/usr/bin/env python3
# SECURITY: Local-only. No network access and no child processes.
# All I/O is local file operations only:
#   READS:  data[/<env>]/active_grants.json, data[/<env>]/.signing_key
#   WRITES: none
# Reads stay inside data/ and never follow a symlink or junction at the file or at any directory on the way.
#   <env> must be one of dev|st|sit|qa|sandbox|preprod|prod (anything else is rejected).
# Imports used: argparse, errno, json, os, stat, sys, hmac, hashlib, datetime, pathlib, typing
# Standard library only; no networking or process-spawning modules are imported.
"""
Validate Grant Token

Check if a permission grant token is valid and not expired.

Usage:
    python validate_token.py TOKEN

Example:
    python validate_token.py grant_a1b2c3d4e5f6
"""

import argparse
import hashlib
import hmac
import errno
import json
import os
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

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


GRANTS_FILE = _resolve_data_dir() / "active_grants.json"


def _load_signing_key() -> "Optional[bytes]":
    """
    Load the local HMAC-SHA256 signing key used by check_permission.py.
    Returns None if the key file does not exist or cannot be read.
    """
    key_file = GRANTS_FILE.parent / ".signing_key"
    if not key_file.exists():
        return None
    try:
        return bytes.fromhex(_read_confined(key_file).strip())
    except (ValueError, OSError):
        return None


def _verify_grant_sig(grant: "dict[str, Any]") -> "Optional[bool]":
    """
    Verify the HMAC-SHA256 signature stored in a grant record.

    Returns:
      True  — signature present and valid
      False — signature present but invalid (tampered)
      None  — no signature, or the signing key is unavailable (cannot verify)
    """
    stored_sig = grant.get("_sig")
    if not stored_sig:
        return None
    if not isinstance(stored_sig, str):
        return False
    key = _load_signing_key()
    if key is None:
        return None
    fields = [grant.get("token", ""), grant.get("agent_id", ""), grant.get("resource_type", ""),
              grant.get("scope") or "", grant.get("expires_at", ""), grant.get("granted_at", "")]
    if not all(isinstance(f, str) for f in fields):
        return False  # malformed record: cannot match what check_permission.py signed
    payload = "|".join(fields)
    expected = hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, stored_sig)


def validate_token(token: str) -> dict[str, Any]:
    """Validate a grant token and return its details."""
    if not GRANTS_FILE.exists():
        return {
            "valid": False,
            "reason": "No grants file found"
        }
    
    try:
        grants = json.loads(_read_confined(GRANTS_FILE))
    except json.JSONDecodeError:
        return {
            "valid": False,
            "reason": "Invalid grants file"
        }
    
    if token not in grants:
        return {
            "valid": False,
            "reason": "Token not found"
        }
    
    grant = grants[token]

    # Guard against tampered grant records (checks HMAC-SHA256 signature)
    sig_result = _verify_grant_sig(grant)
    if sig_result is False:
        return {
            "valid": False,
            "reason": "Token signature invalid — grant record may have been tampered with",
        }
    # Fail closed: a grant that cannot be verified (no signature, or no signing key) is never valid.
    if sig_result is None:
        return {
            "valid": False,
            "reason": "Token is unsigned or its signature cannot be verified (signing key unavailable)",
        }

    # Check expiration. A grant without a parseable expiry is rejected: a
    # corrupted or edited expires_at must never extend a token's lifetime.
    expiry = _parse_expiry(grant.get("expires_at"))
    if expiry is None:
        return {
            "valid": False,
            "reason": "Token has no valid expiry timestamp",
        }
    if datetime.now(timezone.utc) >= expiry:
        return {
            "valid": False,
            "reason": "Token has expired",
            "expired_at": grant.get("expires_at"),
        }

    return {
        "valid": True,
        "grant": grant,
        "sig_verified": sig_result is True,
    }


def _parse_expiry(value: Any) -> "Optional[datetime]":
    """Parse an ISO-8601 expiry as an aware UTC datetime; None if unusable."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def main():
    parser = argparse.ArgumentParser(description="Validate a permission grant token")
    parser.add_argument("token", help="Grant token to validate")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    parser.add_argument(
        "--env",
        default="",
        help="Target environment (dev|st|sit|qa|sandbox|preprod|prod). Overrides NETWORK_AI_ENV."
    )
    
    args = parser.parse_args()

    # Re-resolve data paths if --env was provided explicitly
    global GRANTS_FILE
    if args.env:
        GRANTS_FILE = _resolve_data_dir(args.env) / "active_grants.json"

    result = validate_token(args.token)
    
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        if result["valid"]:
            grant = result["grant"]
            print("✅ Token is VALID")
            print(f"   Agent: {grant.get('agent_id')}")
            print(f"   Resource: {grant.get('resource_type')}")
            print(f"   Scope: {grant.get('scope', 'N/A')}")
            print(f"   Expires: {grant.get('expires_at')}")
            print(f"   Restrictions: {', '.join(grant.get('restrictions', []))}")
        else:
            print("❌ Token is INVALID")
            print(f"   Reason: {result.get('reason')}")
    
    sys.exit(0 if result["valid"] else 1)


if __name__ == "__main__":
    main()
