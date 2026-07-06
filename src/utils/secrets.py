"""Secret detection and redaction helpers.

ContainerShield never emits raw secret material into reports. Every candidate
match is redacted to a fixed-width token before it is placed in ``evidence``.
"""

from __future__ import annotations

import math
import re
from collections import Counter

# (name, compiled pattern). Ordered roughly by specificity.
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe Secret Key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b")),
    (
        "Private Key Block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
    (
        "JWT",
        re.compile(
            r"\beyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{5,}\b"
        ),
    ),
    ("Generic Hex Secret", re.compile(r"\b[0-9a-fA-F]{32,}\b")),
]

# Keys whose *value* is treated as sensitive when found in ENV/ARG/environment.
_SENSITIVE_KEY_RE = re.compile(
    r"(pass(word|wd)?|secret|token|api[-_]?key|access[-_]?key|"
    r"private[-_]?key|credential|auth)",
    re.IGNORECASE,
)


def redact(value: str, keep: int = 4) -> str:
    """Redact a secret value, keeping only the first ``keep`` characters."""
    value = value.strip()
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "*" * min(len(value) - keep, 12)


def shannon_entropy(value: str) -> float:
    """Return the Shannon entropy (bits per character) of ``value``."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_sensitive_key(key: str) -> bool:
    """True if a configuration key name looks credential-bearing."""
    return bool(_SENSITIVE_KEY_RE.search(key))


def find_secrets(text: str) -> list[tuple[str, str]]:
    """Return ``(detector_name, redacted_value)`` pairs found in ``text``."""
    results: list[tuple[str, str]] = []
    seen: set[str] = set()
    for name, pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            raw = match.group(0)
            # Reduce false positives on generic hex: require high entropy.
            if name == "Generic Hex Secret" and shannon_entropy(raw) < 3.0:
                continue
            key = f"{name}:{raw}"
            if key in seen:
                continue
            seen.add(key)
            results.append((name, redact(raw)))
    return results


def looks_like_secret_value(value: str) -> bool:
    """Heuristic: does a bare value look like a real credential?

    Used for ``KEY=value`` style checks where the key already looks sensitive
    but we still want to avoid flagging obvious placeholders.
    """
    value = value.strip().strip("'\"")
    if not value or len(value) < 6:
        return False
    placeholders = {
        "changeme",
        "password",
        "example",
        "your_password",
        "secret",
        "xxx",
        "todo",
        "none",
        "null",
    }
    if value.lower() in placeholders:
        return False
    # Templated / interpolated values are not literal secrets.
    return not (value.startswith("$") or "{{" in value)
