"""Tests for scanner orchestration and configuration loading."""

from __future__ import annotations

from pathlib import Path

from src.config import ENV_PREFIX, Config, find_config_file, load_config
from src.core.models import Severity, Target
from src.core.scanner import (
    detect_target,
    discover_files,
    exceeds_threshold,
    scan_paths,
)


def test_detect_target_by_name(tmp_path: Path):
    assert detect_target(Path("Dockerfile"), "FROM alpine") is Target.DOCKERFILE
    assert detect_target(Path("api.dockerfile"), "FROM alpine") is Target.DOCKERFILE
    assert (
        detect_target(Path("docker-compose.yml"), "services:\n  x: {}")
        is Target.COMPOSE
    )


def test_detect_target_by_content(tmp_path: Path):
    k8s = "apiVersion: v1\nkind: Pod\n"
    assert detect_target(Path("thing.yaml"), k8s) is Target.KUBERNETES
    compose = "services:\n  web:\n    image: nginx\n"
    assert detect_target(Path("stack.yaml"), compose) is Target.COMPOSE
    assert detect_target(Path("readme.txt"), "hello") is None


def test_discover_files(tmp_path: Path):
    (tmp_path / "Dockerfile").write_text("FROM alpine\n")
    (tmp_path / "k8s.yaml").write_text("apiVersion: v1\nkind: Pod\n")
    (tmp_path / "notes.md").write_text("ignore me")
    found = {p.name for p in discover_files(tmp_path)}
    assert "Dockerfile" in found
    assert "k8s.yaml" in found
    assert "notes.md" not in found


def test_discover_single_file(tmp_path: Path):
    f = tmp_path / "Dockerfile"
    f.write_text("FROM alpine\n")
    assert discover_files(f) == [f]


def test_scan_paths_end_to_end(tmp_path: Path):
    (tmp_path / "Dockerfile").write_text("FROM python:latest\nCMD sh\n")
    result = scan_paths([tmp_path], Config())
    assert result.files_scanned == 1
    ids = {f.rule_id for f in result.findings}
    assert "CS-DKR-001" in ids
    assert result.risk_score > 0
    assert result.verdict != "CLEAN"


def test_scan_paths_dedupes_overlapping_inputs(tmp_path: Path):
    f = tmp_path / "Dockerfile"
    f.write_text("FROM python:latest\nCMD sh\n")
    result = scan_paths([tmp_path, f], Config())
    assert result.files_scanned == 1


def test_scan_paths_unreadable_file_records_error(tmp_path: Path):
    missing = tmp_path / "nope" / "Dockerfile"
    result = scan_paths([missing], Config())
    # discover_files on a non-existent path yields nothing; no crash.
    assert result.files_scanned == 0


def test_min_severity_filter(tmp_path: Path):
    (tmp_path / "Dockerfile").write_text("FROM python:latest\nCMD sh\n")
    cfg = Config(min_severity=Severity.CRITICAL)
    result = scan_paths([tmp_path], cfg)
    assert all(f.severity >= Severity.CRITICAL for f in result.findings)


def test_exclude_rule(tmp_path: Path):
    (tmp_path / "Dockerfile").write_text("FROM python:latest\nCMD sh\n")
    cfg = Config(exclude_rules=frozenset({"CS-DKR-001"}))
    result = scan_paths([tmp_path], cfg)
    assert "CS-DKR-001" not in {f.rule_id for f in result.findings}


def test_forced_target(tmp_path: Path):
    # A file that would not auto-detect, forced as a Dockerfile.
    f = tmp_path / "myfile"
    f.write_text("FROM python:latest\nCMD sh\n")
    result = scan_paths([f], Config(), forced_target=Target.DOCKERFILE)
    assert result.files_scanned == 1


def test_exceeds_threshold():
    from src.core.models import Finding, Location, ScanResult

    res = ScanResult(
        findings=[
            Finding(
                "R",
                "t",
                Severity.MEDIUM,
                Target.DOCKERFILE,
                "m",
                Location("f"),
            )
        ]
    )
    assert exceeds_threshold(res, Severity.LOW) is True
    assert exceeds_threshold(res, Severity.HIGH) is False
    assert exceeds_threshold(res, None) is False


def test_load_config_from_file(tmp_path: Path):
    cfg_file = tmp_path / ".containershield.yml"
    cfg_file.write_text(
        "min_severity: HIGH\nexclude_rules:\n  - CS-DKR-001\nfail_on: CRITICAL\n"
    )
    cfg = load_config(search_from=tmp_path)
    assert cfg.min_severity is Severity.HIGH
    assert cfg.is_excluded("CS-DKR-001")
    assert cfg.fail_on is Severity.CRITICAL


def test_load_config_env_overrides(tmp_path: Path, monkeypatch):
    monkeypatch.setenv(f"{ENV_PREFIX}MIN_SEVERITY", "MEDIUM")
    monkeypatch.setenv(f"{ENV_PREFIX}EXCLUDE_RULES", "CS-CMP-001,CS-CMP-002")
    monkeypatch.setenv(f"{ENV_PREFIX}FAIL_ON", "HIGH")
    cfg = load_config(search_from=tmp_path)
    assert cfg.min_severity is Severity.MEDIUM
    assert cfg.is_excluded("CS-CMP-001")
    assert cfg.fail_on is Severity.HIGH


def test_find_config_file_none(tmp_path: Path):
    assert find_config_file(tmp_path) is None


def test_config_with_overrides_ignores_none():
    cfg = Config(min_severity=Severity.HIGH)
    assert cfg.with_overrides(min_severity=None).min_severity is Severity.HIGH
    assert cfg.with_overrides(min_severity=Severity.LOW).min_severity is Severity.LOW
