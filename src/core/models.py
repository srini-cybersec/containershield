"""Core data models for ContainerShield.

These dataclasses form the vendor-neutral intermediate representation shared by
every parser, rule, scorer, and reporter. Keeping the model small and explicit
means a single rule set and a single report pipeline can serve Dockerfiles,
Compose files, and Kubernetes manifests alike.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class Severity(enum.IntEnum):
    """Ordered severity levels (higher is worse).

    Implemented as ``IntEnum`` so findings sort naturally and thresholds such as
    ``--min-severity`` / ``--fail-on`` become simple comparisons.
    """

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def from_name(cls, name: str) -> Severity:
        """Parse a case-insensitive severity name, raising ``ValueError`` if unknown."""
        try:
            return cls[name.strip().upper()]
        except KeyError as exc:  # pragma: no cover - defensive
            valid = ", ".join(s.name for s in cls)
            raise ValueError(f"Unknown severity '{name}'. Valid: {valid}") from exc

    @property
    def label(self) -> str:
        """Human-friendly title-case label (e.g. ``Critical``)."""
        return self.name.capitalize()


class Target(enum.Enum):
    """The kind of artifact a rule or finding applies to."""

    DOCKERFILE = "dockerfile"
    COMPOSE = "compose"
    KUBERNETES = "kubernetes"


@dataclass(frozen=True)
class Location:
    """Where a finding was detected within a source file."""

    path: str
    line: int = 0
    resource: str = ""

    def as_str(self) -> str:
        parts = [self.path]
        if self.line:
            parts.append(f":{self.line}")
        if self.resource:
            parts.append(f" ({self.resource})")
        return "".join(parts)


@dataclass
class Finding:
    """A single security issue produced by a rule."""

    rule_id: str
    title: str
    severity: Severity
    target: Target
    message: str
    location: Location
    remediation: str = ""
    cwe: str = ""
    cis: str = ""
    references: list[str] = field(default_factory=list)
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.name,
            "target": self.target.value,
            "message": self.message,
            "path": self.location.path,
            "line": self.location.line,
            "resource": self.location.resource,
            "remediation": self.remediation,
            "cwe": self.cwe,
            "cis": self.cis,
            "references": list(self.references),
            "evidence": self.evidence,
        }


@dataclass
class ParsedArtifact:
    """A parsed source file ready to be handed to the rule engine."""

    path: str
    target: Target
    # Free-form parsed content; each rule family knows the concrete shape.
    data: Any
    parse_errors: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    """Aggregate result of scanning one or more artifacts."""

    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    parse_errors: list[str] = field(default_factory=list)
    risk_score: int = 0
    verdict: str = "CLEAN"

    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.name: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.name] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_scanned": self.files_scanned,
            "risk_score": self.risk_score,
            "verdict": self.verdict,
            "counts_by_severity": self.counts_by_severity(),
            "parse_errors": list(self.parse_errors),
            "findings": [f.to_dict() for f in self.findings],
        }
