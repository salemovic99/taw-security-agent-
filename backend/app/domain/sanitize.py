"""Removes secrets before anything is stored.

When in doubt this removes too much: a missing detail can be looked up at the
source, a stored password cannot be taken back.
"""

import hashlib
import json
import re
from typing import Any

REDACTED = "[redacted]"

_SECRET_KEY = re.compile(
    r"passw(or)?d|passphrase|secret|token|api[_-]?key|authorization|cookie|credential"
    r"|private[_-]?key|psk|pre[_-]?shared|community|(^|[_-])key$",
    re.I,
)

# Recognizable wherever they appear.
_ANYWHERE = [
    (
        re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----.*?(-----END [^-]*PRIVATE KEY-----|\Z)", re.S),
        REDACTED,
    ),
    (re.compile(r"\b(bearer|authorization:\s*\w+)\s+[\w.~+/=-]{8,}", re.I), rf"\1 {REDACTED}"),
    (re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]*"), REDACTED),  # JSON Web Token
    (re.compile(r"\$\d\w?\$\S+"), REDACTED),  # password hash
    (re.compile(r"(?<=://)[^/\s:@]*:[^/\s@]+(?=@)"), REDACTED),  # user:password in a URL
    (
        re.compile(r"\b(\w*(?:password|passwd|passphrase|secret|token|api[_-]?key|psk)\w*\s*[:=]\s*)\S+", re.I),
        rf"\1{REDACTED}",
    ),
]

# In device configurations, everything after such a word may be the secret.
_CONFIG_LINE = re.compile(
    r"\b(passwords?|passwd|passphrase|secret|psk|pre-shared-key|community|api[_-]?key|token|key-string|key)\b.+",
    re.I,
)


def sanitize_string(value: str) -> str:
    value = value.replace("\x00", "")  # PostgreSQL cannot store it
    for pattern, replacement in _ANYWHERE:
        value = pattern.sub(replacement, value)
    return value


def sanitize(value: Any) -> Any:
    """Clean a JSON-like value. Unknown types become text."""
    if isinstance(value, dict):
        return {
            sanitize_string(str(key)): REDACTED if _SECRET_KEY.search(str(key)) else sanitize(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple, set, frozenset)):
        return [sanitize(item) for item in value]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return sanitize_string(str(value))


def sanitize_configuration(text: str) -> list[str]:
    """Clean a device configuration. Blocks are handled before the text is split into lines."""
    return [_CONFIG_LINE.sub(rf"\1 {REDACTED}", line.rstrip()) for line in sanitize_string(text).splitlines()]


def content_hash(sanitized: Any) -> str:
    """Hash of the cleaned content. A hash of the original could be used to guess a removed secret."""
    canonical = json.dumps(sanitized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()
