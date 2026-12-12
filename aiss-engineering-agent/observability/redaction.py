"""Recursive redaction for observability data."""

from __future__ import annotations

import math
import re
from typing import Any

_REDACTED = "[REDACTED]"
_SENSITIVE_KEYS = frozenset({
    "accesstoken", "accesskey", "accesskeyid", "apikey", "auth", "authorization", "bearer", "clientsecret",
    "connectionstring", "cookie", "credential", "credentials", "password",
    "passwd", "privatekey", "refreshToken".lower(), "secret", "secretkey", "sessiontoken",
    "setcookie", "signature", "token", "userpassword", "xapikey",
})
_PATTERNS = (
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.S), _REDACTED),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer " + _REDACTED),
    (re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}"), "Basic " + _REDACTED),
    (re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^\s/@:]+:[^\s/@]+@"), r"\1" + _REDACTED + "@"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), _REDACTED),
    (re.compile(r"(?i)\b((?:aws[_-]?)?secret[_-]?access[_-]?key|secret[_-]?key|access[_-]?key|password|passwd|secret|token|api[_-]?key|credentials?)\s*[:=]\s*[^\s,;]+"), r"\1=" + _REDACTED),
)


def redact_text(value: str) -> str:
    result = value
    for pattern, replacement in _PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def redact(value: Any, _depth: int = 0) -> Any:
    if _depth > 8:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        clean: dict[Any, Any] = {}
        for key, item in list(value.items())[:200]:
            normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
            if normalized in _SENSITIVE_KEYS or normalized.endswith((
                "password", "passwd", "secret", "token", "apikey", "privatekey",
                "accesskey", "accesskeyid", "secretkey", "credential", "credentials", "connectionstring",
            )):
                clean[str(key)] = _REDACTED
            else:
                clean[str(key)] = redact(item, _depth + 1)
        return clean
    if isinstance(value, (list, tuple, set)):
        return [redact(item, _depth + 1) for item in list(value)[:200]]
    if isinstance(value, str):
        return redact_text(value[:16000])
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact_text(str(value)[:2000])
