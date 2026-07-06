"""Rule engine primitives shared by all rule families.

A rule is metadata plus a ``check`` callable. Registering through
:class:`RuleRegistry` keeps rule discovery centralized so the CLI ``rules``
command and the scanner see exactly the same set.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from ..models import Finding, Location, Severity, Target

CheckFn = Callable[[Any, str], Iterable[Finding]]


@dataclass(frozen=True)
class RuleMeta:
    """Static description of a rule."""

    id: str
    title: str
    severity: Severity
    target: Target
    remediation: str
    cwe: str = ""
    cis: str = ""
    references: tuple[str, ...] = ()

    def finding(
        self,
        path: str,
        message: str,
        *,
        line: int = 0,
        resource: str = "",
        evidence: str = "",
    ) -> Finding:
        """Build a :class:`Finding` from this rule's metadata."""
        return Finding(
            rule_id=self.id,
            title=self.title,
            severity=self.severity,
            target=self.target,
            message=message,
            location=Location(path=path, line=line, resource=resource),
            remediation=self.remediation,
            cwe=self.cwe,
            cis=self.cis,
            references=list(self.references),
            evidence=evidence,
        )


@dataclass
class Rule:
    """A registered rule: metadata bound to a check function."""

    meta: RuleMeta
    check: CheckFn

    def run(self, data: Any, path: str) -> list[Finding]:
        try:
            return list(self.check(data, path))
        except Exception:  # pragma: no cover - a buggy rule must not crash a scan
            return []


@dataclass
class RuleRegistry:
    """A collection of rules for one target family."""

    target: Target
    rules: list[Rule] = field(default_factory=list)

    def register(self, meta: RuleMeta) -> Callable[[CheckFn], CheckFn]:
        """Decorator that registers ``fn`` as the check for ``meta``."""

        def decorator(fn: CheckFn) -> CheckFn:
            self.rules.append(Rule(meta=meta, check=fn))
            return fn

        return decorator

    def ids(self) -> set[str]:
        return {rule.meta.id for rule in self.rules}
