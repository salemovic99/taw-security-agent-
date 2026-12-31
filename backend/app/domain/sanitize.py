"""Removes secrets before anything is stored.

When in doubt this removes too much: a missing detail can be looked up at the
source, a stored password cannot be taken back.

People can submit long texts, so no pattern may take much longer than one pass: repetitions are limited, or they
can start only at the beginning of a word.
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

# {"name": "password", "value": "..."}
_NAME_FIELDS = {"name", "key", "id", "field", "label", "parameter", "setting"}
_VALUE_FIELDS = {"value", "val"}

# Recognizable wherever they appear.
_ANYWHERE = [
    (
        re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----.*?(-----END [^-]*PRIVATE KEY-----|\Z)", re.S),
        REDACTED,
    ),
    (re.compile(r"\b(bearer|authorization:\s*\w+)\s+[\w.~+/=-]{8,}", re.I), rf"\1 {REDACTED}"),
    (re.compile(r"(?<![\w-])(?=[\w-]*eyJ)[\w-]+\.[\w-]+\.[\w-]*"), REDACTED),  # JSON Web Token
    (re.compile(r"\$\d\w?\$\S+"), REDACTED),  # password hash
    (re.compile(r"(?<=://)[^/\s:@]*:[^/\s@]+(?=@)"), REDACTED),  # user:password in a URL
    (
        re.compile(
            r"((?:password|passwd|passphrase|secret|token|api[_-]?key|psk)\w{0,40}[\\\"']{0,3}\s{0,5}[:=]\s{0,5})"
            r"(?:\\?\"[^\"\n]{0,500}\"|'[^'\n]{0,500}'|\S+)",
            re.I,
        ),
        rf"\1{REDACTED}",
    ),
]

# In device configurations, everything after such a word may be the secret.
_CONFIG_LINE = re.compile(
    r"((?:password|passwd|passphrase|secret|psk|pwd|community|token|api[_-]?key)[\w-]{0,40}|\bkey(?:-string)?"
    r"|\bsnmp-server (?:host|user))\b.+",
    re.I,
)


def sanitize_string(value: str) -> str:
    value = value.replace("\x00", "")  # PostgreSQL cannot store it
    for pattern, replacement in _ANYWHERE:
        value = pattern.sub(replacement, value)
    return value


def sanitize(value: Any, *, configuration: bool = False) -> Any:
    """Clean a JSON-like value. Unknown types become text.

    configuration: any text may be part of a device configuration, so the stricter rules for those apply too.
    """
    if isinstance(value, dict):
        names_a_secret = any(
            isinstance(item, str) and str(key).lower() in _NAME_FIELDS and _SECRET_KEY.search(item)
            for key, item in value.items()
        )

        def is_secret(key: str) -> bool:
            return bool(_SECRET_KEY.search(key)) or (names_a_secret and key.lower() in _VALUE_FIELDS)

        return {
            sanitize_string(str(key)): REDACTED
            if is_secret(str(key))
            else sanitize(item, configuration=configuration)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple, set, frozenset)):
        return [sanitize(item, configuration=configuration) for item in value]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if configuration:
        return "\n".join(sanitize_configuration(str(value)))
    return sanitize_string(str(value))


def sanitize_configuration(text: str) -> list[str]:
    """Clean a device configuration. Blocks are handled before the text is split into lines."""
    return [_CONFIG_LINE.sub(rf"\1 {REDACTED}", line.rstrip()) for line in sanitize_string(text).splitlines()]


def content_hash(sanitized: Any) -> str:
    """Hash of the cleaned content. A hash of the original could be used to guess a removed secret."""
    canonical = json.dumps(sanitized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()
