"""Aggregation of all rule registries."""

from __future__ import annotations

from ..models import Target
from . import compose_rules, dockerfile_rules, k8s_rules
from .base import Rule, RuleRegistry

REGISTRIES: dict[Target, RuleRegistry] = {
    Target.DOCKERFILE: dockerfile_rules.registry,
    Target.COMPOSE: compose_rules.registry,
    Target.KUBERNETES: k8s_rules.registry,
}


def all_rules() -> list[Rule]:
    """Return every registered rule across all targets, sorted by id."""
    rules: list[Rule] = []
    for registry in REGISTRIES.values():
        rules.extend(registry.rules)
    return sorted(rules, key=lambda r: r.meta.id)


def rule_count() -> int:
    return len(all_rules())
