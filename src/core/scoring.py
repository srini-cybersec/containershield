"""Risk scoring and verdict derivation.

The score is a capped, weighted sum of finding severities. Capping prevents a
single noisy file from saturating the score and keeps the 0-100 range
interpretable across projects of very different sizes.
"""

from __future__ import annotations

from .models import Finding, Severity

# Per-finding weight by severity.
_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 20,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}

# Maximum contribution any single severity band may add to the score.
_CAPS: dict[Severity, int] = {
    Severity.CRITICAL: 100,
    Severity.HIGH: 80,
    Severity.MEDIUM: 45,
    Severity.LOW: 20,
    Severity.INFO: 0,
}


def compute_score(findings: list[Finding]) -> int:
    """Return a capped 0-100 risk score for ``findings``."""
    per_band: dict[Severity, int] = dict.fromkeys(_WEIGHTS, 0)
    for finding in findings:
        per_band[finding.severity] += _WEIGHTS[finding.severity]
    total = sum(min(per_band[sev], _CAPS[sev]) for sev in _WEIGHTS)
    return min(total, 100)


def verdict_for(score: int, findings: list[Finding]) -> str:
    """Map a score (and worst severity) to a five-level verdict."""
    has_critical = any(f.severity is Severity.CRITICAL for f in findings)
    has_high = any(f.severity is Severity.HIGH for f in findings)
    if has_critical or score >= 80:
        return "CRITICAL"
    if has_high or score >= 50:
        return "HIGH_RISK"
    if score >= 25:
        return "MODERATE"
    if score > 0:
        return "LOW_RISK"
    return "CLEAN"
