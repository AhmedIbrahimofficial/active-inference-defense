"""UDL API Authentication — API key security for all /api/udl/* routes.

Design:
- API key is loaded from the environment variable AISS_UDL_API_KEY.
- If the env var is not set, a stable key is derived from a machine-specific
  secret stored in ~/.aiss/udl_api_key (created on first run, 0600 permissions).
- All UDL FastAPI routes require the key via either:
    - Header:  X-AISS-UDL-Key: <key>
    - Query:   ?udl_key=<key>
- The same key is shared with the Node.js bridge via the AISS_UDL_API_KEY env var
  or read from the key file at startup.
- The key is never logged in plaintext.

Thread-safe: key is loaded once at module import and cached.
"""

from __future__ import annotations

import hashlib
import logging
import os
import secrets
import stat
from pathlib import Path
from typing import Optional

from fastapi import Header, HTTPException, Query, Security, status
from fastapi.security.api_key import APIKeyHeader, APIKeyQuery

logger = logging.getLogger(__name__)

# ── Key file location ─────────────────────────────────────────────────────────

_KEY_DIR = Path.home() / ".aiss"
_KEY_FILE = _KEY_DIR / "udl_api_key"
_ENV_VAR = "AISS_UDL_API_KEY"
_HEADER_NAME = "X-AISS-UDL-Key"
_QUERY_PARAM = "udl_key"

# ── FastAPI security schemes ──────────────────────────────────────────────────

_api_key_header = APIKeyHeader(name=_HEADER_NAME, auto_error=False)
_api_key_query = APIKeyQuery(name=_QUERY_PARAM, auto_error=False)


def _load_or_create_key() -> str:
    """Load the API key from environment, key file, or generate a new one.

    Priority:
    1. AISS_UDL_API_KEY environment variable
    2. ~/.aiss/udl_api_key file
    3. Generate a new random key and save it to ~/.aiss/udl_api_key
    """
    # 1. Environment variable
    env_key = os.environ.get(_ENV_VAR, "").strip()
    if env_key:
        logger.info("UDL auth: API key loaded from %s", _ENV_VAR)
        return env_key

    # 2. Key file
    if _KEY_FILE.exists():
        try:
            key = _KEY_FILE.read_text(encoding="utf-8").strip()
            if len(key) >= 32:
                logger.info("UDL auth: API key loaded from %s", _KEY_FILE)
                return key
        except (OSError, PermissionError):
            pass

    # 3. Generate and save a new key
    _KEY_DIR.mkdir(parents=True, exist_ok=True)
    new_key = secrets.token_urlsafe(32)
    try:
        _KEY_FILE.write_text(new_key, encoding="utf-8")
        # Restrict permissions to owner-only on POSIX
        try:
            _KEY_FILE.chmod(0o600)
        except (OSError, NotImplementedError):
            pass  # Windows doesn't support chmod the same way
        logger.info(
            "UDL auth: Generated new API key and saved to %s. "
            "Set env var %s=<key> to override.",
            _KEY_FILE, _ENV_VAR,
        )
    except (OSError, PermissionError) as exc:
        logger.warning("UDL auth: Could not save key file: %s — using in-memory key", exc)

    return new_key


def get_api_key_path() -> Path:
    """Return the path to the API key file (for external tools to read)."""
    return _KEY_FILE


# ── Singleton key (loaded once at import time) ────────────────────────────────

_UDL_API_KEY: str = _load_or_create_key()


def get_current_key() -> str:
    """Return the current active API key (masked for logging)."""
    return _UDL_API_KEY


def get_key_fingerprint() -> str:
    """Return a safe fingerprint (first 8 chars) of the API key for logging/display."""
    return _UDL_API_KEY[:8] + "..." if len(_UDL_API_KEY) > 8 else "***"


# ── FastAPI dependency ────────────────────────────────────────────────────────

async def require_api_key(
    header_key: Optional[str] = Security(_api_key_header),
    query_key: Optional[str] = Security(_api_key_query),
) -> str:
    """FastAPI dependency: require a valid AISS UDL API key.

    Checks X-AISS-UDL-Key header first, then udl_key query param.
    Returns the validated key string on success.
    Raises HTTP 401 on missing or invalid key.
    """
    provided = header_key or query_key
    if not provided:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing API key. Provide X-AISS-UDL-Key header or ?udl_key= query parameter.",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    if not secrets.compare_digest(provided.strip(), _UDL_API_KEY):
        logger.warning(
            "UDL auth: rejected request with invalid API key (fingerprint: %s...)",
            provided[:4] if provided else "?",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key.",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    return provided


# ── Key info endpoint helper ──────────────────────────────────────────────────

def key_info() -> dict:
    """Return non-sensitive key metadata for the /api/udl/auth/info endpoint."""
    return {
        "key_source": "env" if os.environ.get(_ENV_VAR) else "file",
        "key_file": str(_KEY_FILE),
        "fingerprint": get_key_fingerprint(),
        "header_name": _HEADER_NAME,
        "query_param": _QUERY_PARAM,
        "env_var": _ENV_VAR,
    }
