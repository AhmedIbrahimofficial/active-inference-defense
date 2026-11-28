#!/usr/bin/env python3
"""UDL API Key Management CLI.

Usage:
    python udl_key_cli.py show      — show current key fingerprint and source
    python udl_key_cli.py rotate    — generate and save a new API key
    python udl_key_cli.py export    — print the full key (for use in env/config)
    python udl_key_cli.py set <key> — set a specific key value

The key is stored at ~/.aiss/udl_api_key with 0600 permissions.
Override using the AISS_UDL_API_KEY environment variable.
"""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

_KEY_DIR = Path.home() / ".aiss"
_KEY_FILE = _KEY_DIR / "udl_api_key"
_ENV_VAR = "AISS_UDL_API_KEY"


def _read_key() -> tuple[str, str]:
    """Return (key, source) where source is 'env' or 'file' or 'none'."""
    env_key = os.environ.get(_ENV_VAR, "").strip()
    if env_key:
        return env_key, "env"
    if _KEY_FILE.exists():
        try:
            k = _KEY_FILE.read_text(encoding="utf-8").strip()
            if k:
                return k, "file"
        except (OSError, PermissionError):
            pass
    return "", "none"


def _write_key(key: str) -> None:
    _KEY_DIR.mkdir(parents=True, exist_ok=True)
    _KEY_FILE.write_text(key, encoding="utf-8")
    try:
        _KEY_FILE.chmod(0o600)
    except (OSError, NotImplementedError):
        pass


def cmd_show() -> None:
    key, source = _read_key()
    if not key:
        print("No API key found.")
        print(f"  Set {_ENV_VAR} env var or run: python udl_key_cli.py rotate")
        return
    fp = key[:8] + "..." if len(key) > 8 else "***"
    print(f"UDL API Key")
    print(f"  Source      : {source}")
    print(f"  Fingerprint : {fp}")
    print(f"  Key file    : {_KEY_FILE}")
    print(f"  Env var     : {_ENV_VAR}")
    if source == "env":
        print(f"\n  NOTE: env var takes priority over key file.")


def cmd_rotate() -> None:
    new_key = secrets.token_urlsafe(32)
    _write_key(new_key)
    fp = new_key[:8] + "..."
    print(f"New API key generated and saved.")
    print(f"  Fingerprint : {fp}")
    print(f"  Key file    : {_KEY_FILE}")
    print(f"\n  Restart the Python server and Node.js agent to pick up the new key.")


def cmd_export() -> None:
    key, source = _read_key()
    if not key:
        print("No API key found. Run: python udl_key_cli.py rotate")
        sys.exit(1)
    print(key)


def cmd_set(key: str) -> None:
    if len(key) < 16:
        print("Error: key must be at least 16 characters.")
        sys.exit(1)
    _write_key(key)
    fp = key[:8] + "..."
    print(f"API key set.")
    print(f"  Fingerprint : {fp}")
    print(f"  Key file    : {_KEY_FILE}")


def main() -> None:
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help", "help"):
        print(__doc__)
        return
    cmd = args[0].lower()
    if cmd == "show":
        cmd_show()
    elif cmd == "rotate":
        cmd_rotate()
    elif cmd == "export":
        cmd_export()
    elif cmd == "set":
        if len(args) < 2:
            print("Usage: python udl_key_cli.py set <key>")
            sys.exit(1)
        cmd_set(args[1])
    else:
        print(f"Unknown command: {cmd}")
        print("Commands: show, rotate, export, set <key>")
        sys.exit(1)


if __name__ == "__main__":
    main()
