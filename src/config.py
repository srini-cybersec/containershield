"""Configuration management for ContainerShield.

Precedence (highest wins): CLI flags -> environment variables -> config file
(.containershield.yml) -> built-in defaults. The scanner receives an immutable
:class:`Config` object so behaviour is fully determined up front.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml

from .core.models import Severity

DEFAULT_CONFIG_NAMES = (".containershield.yml", ".containershield.yaml")
ENV_PREFIX = "CONTAINERSHIELD_"


@dataclass(frozen=True)
class Config:
    """Resolved runtime configuration."""

    min_severity: Severity = Severity.INFO
    exclude_rules: frozenset[str] = frozenset()
    fail_on: Severity | None = None

    def with_overrides(self, **kwargs: Any) -> Config:
        clean = {k: v for k, v in kwargs.items() if v is not None}
        return replace(self, **clean)

    def is_excluded(self, rule_id: str) -> bool:
        return rule_id in self.exclude_rules


@dataclass
class _MutableConfig:
    min_severity: Severity = Severity.INFO
    exclude_rules: set[str] = field(default_factory=set)
    fail_on: Severity | None = None

    def freeze(self) -> Config:
        return Config(
            min_severity=self.min_severity,
            exclude_rules=frozenset(self.exclude_rules),
            fail_on=self.fail_on,
        )


def find_config_file(start: Path) -> Path | None:
    """Search ``start`` (and its parents if it is a file's dir) for a config."""
    directory = start if start.is_dir() else start.parent
    for name in DEFAULT_CONFIG_NAMES:
        candidate = directory / name
        if candidate.is_file():
            return candidate
    return None


def _apply_file(cfg: _MutableConfig, path: Path) -> None:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return
    if not isinstance(data, dict):
        return
    if "min_severity" in data:
        cfg.min_severity = Severity.from_name(str(data["min_severity"]))
    if isinstance(data.get("exclude_rules"), list):
        cfg.exclude_rules.update(str(r) for r in data["exclude_rules"])
    if data.get("fail_on"):
        cfg.fail_on = Severity.from_name(str(data["fail_on"]))


def _apply_env(cfg: _MutableConfig) -> None:
    min_sev = os.environ.get(f"{ENV_PREFIX}MIN_SEVERITY")
    if min_sev:
        cfg.min_severity = Severity.from_name(min_sev)
    exclude = os.environ.get(f"{ENV_PREFIX}EXCLUDE_RULES")
    if exclude:
        cfg.exclude_rules.update(r.strip() for r in exclude.split(",") if r.strip())
    fail_on = os.environ.get(f"{ENV_PREFIX}FAIL_ON")
    if fail_on:
        cfg.fail_on = Severity.from_name(fail_on)


def load_config(
    config_path: Path | None = None,
    search_from: Path | None = None,
) -> Config:
    """Build a :class:`Config` from file and environment sources."""
    cfg = _MutableConfig()
    path = config_path
    if path is None and search_from is not None:
        path = find_config_file(search_from)
    if path is not None and path.is_file():
        _apply_file(cfg, path)
    _apply_env(cfg)
    return cfg.freeze()
