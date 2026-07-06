"""Scan orchestration: discover files, detect type, parse, run rules, score."""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path

from ..config import Config
from .compose_parser import parse_compose
from .dockerfile_parser import parse_dockerfile
from .k8s_parser import parse_k8s
from .models import Finding, ScanResult, Severity, Target
from .rules import REGISTRIES
from .scoring import compute_score, verdict_for

# Filenames/globs used for discovery and type detection.
_DOCKERFILE_GLOBS = ("Dockerfile", "Dockerfile.*", "*.dockerfile", "*.Dockerfile")
_COMPOSE_GLOBS = (
    "docker-compose*.yml",
    "docker-compose*.yaml",
    "compose.yml",
    "compose.yaml",
    "compose.*.yml",
    "compose.*.yaml",
)
_YAML_EXTS = (".yml", ".yaml", ".json")
_K8S_HINT = re.compile(r"^\s*apiVersion\s*:", re.MULTILINE)
_K8S_KIND = re.compile(r"^\s*kind\s*:", re.MULTILINE)


def detect_target(path: Path, content: str) -> Target | None:
    """Best-effort detection of the artifact type for ``path``.

    Filename conventions win first; otherwise we sniff the content for
    Kubernetes ``apiVersion``/``kind`` markers.
    """
    name = path.name
    if any(fnmatch.fnmatch(name, g) for g in _DOCKERFILE_GLOBS):
        return Target.DOCKERFILE
    if any(fnmatch.fnmatch(name, g) for g in _COMPOSE_GLOBS):
        return Target.COMPOSE
    if path.suffix.lower() in _YAML_EXTS:
        if _K8S_HINT.search(content) and _K8S_KIND.search(content):
            return Target.KUBERNETES
        if "services:" in content:
            return Target.COMPOSE
    return None


def discover_files(root: Path) -> list[Path]:
    """Recursively collect candidate files under ``root`` (or ``[root]``)."""
    if root.is_file():
        return [root]
    candidates: list[Path] = []
    for file in sorted(root.rglob("*")):
        if not file.is_file():
            continue
        name = file.name
        if (
            any(fnmatch.fnmatch(name, g) for g in _DOCKERFILE_GLOBS)
            or file.suffix.lower() in _YAML_EXTS
        ):
            candidates.append(file)
    return candidates


def _parse(target: Target, content: str, path: str):  # type: ignore[no-untyped-def]
    if target is Target.DOCKERFILE:
        return parse_dockerfile(content, path)
    if target is Target.COMPOSE:
        return parse_compose(content, path)
    return parse_k8s(content, path)


def scan_content(
    target: Target,
    content: str,
    path: str,
    config: Config,
) -> list[Finding]:
    """Parse ``content`` and run the matching rule family against it."""
    parsed = _parse(target, content, path)
    findings: list[Finding] = []
    for rule in REGISTRIES[target].rules:
        if config.is_excluded(rule.meta.id):
            continue
        if rule.meta.severity < config.min_severity:
            continue
        findings.extend(rule.run(parsed, path))
    return [f for f in findings if f.severity >= config.min_severity]


def scan_paths(
    paths: list[Path],
    config: Config,
    forced_target: Target | None = None,
) -> ScanResult:
    """Scan every file reachable from ``paths`` and aggregate the result."""
    result = ScanResult()
    seen: set[Path] = set()
    files: list[Path] = []
    for entry in paths:
        for file in discover_files(entry):
            resolved = file.resolve()
            if resolved not in seen:
                seen.add(resolved)
                files.append(file)

    for file in files:
        try:
            content = file.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            result.parse_errors.append(f"{file}: {exc}")
            continue
        target = forced_target or detect_target(file, content)
        if target is None:
            continue
        result.files_scanned += 1
        try:
            result.findings.extend(scan_content(target, content, str(file), config))
        except Exception as exc:  # noqa: BLE001 - a bad file must not abort the scan
            result.parse_errors.append(f"{file}: parse error: {exc}")

    result.findings.sort(key=lambda f: (-int(f.severity), f.location.path, f.rule_id))
    result.risk_score = compute_score(result.findings)
    result.verdict = verdict_for(result.risk_score, result.findings)
    return result


def exceeds_threshold(result: ScanResult, fail_on: Severity | None) -> bool:
    """True if any finding meets/exceeds the ``fail_on`` severity."""
    if fail_on is None:
        return False
    return any(f.severity >= fail_on for f in result.findings)
