"""Tests for core models and risk scoring."""

from __future__ import annotations

import pytest

from src.core.models import (
    Finding,
    Location,
    ScanResult,
    Severity,
    Target,
)
from src.core.scoring import compute_score, verdict_for


def _finding(sev: Severity, rid: str = "X") -> Finding:
    return Finding(
        rule_id=rid,
        title="t",
        severity=sev,
        target=Target.DOCKERFILE,
        message="m",
        location=Location(path="f", line=1, resource="r"),
    )


def test_severity_from_name_case_insensitive():
    assert Severity.from_name("high") is Severity.HIGH
    assert Severity.from_name("  CRITICAL ") is Severity.CRITICAL


def test_severity_from_name_invalid():
    with pytest.raises(ValueError):
        Severity.from_name("bogus")


def test_severity_ordering_and_label():
    assert Severity.CRITICAL > Severity.LOW
    assert Severity.HIGH.label == "High"


def test_location_as_str():
    assert Location("f", 5, "svc").as_str() == "f:5 (svc)"
    assert Location("f").as_str() == "f"


def test_finding_to_dict_roundtrip():
    f = _finding(Severity.HIGH)
    d = f.to_dict()
    assert d["severity"] == "HIGH"
    assert d["target"] == "dockerfile"
    assert d["line"] == 1


def test_scan_result_counts_and_dict():
    result = ScanResult(findings=[_finding(Severity.HIGH), _finding(Severity.LOW)])
    counts = result.counts_by_severity()
    assert counts["HIGH"] == 1
    assert counts["LOW"] == 1
    assert counts["CRITICAL"] == 0
    assert result.to_dict()["counts_by_severity"]["HIGH"] == 1


def test_compute_score_empty():
    assert compute_score([]) == 0


def test_compute_score_capped_at_100():
    findings = [_finding(Severity.CRITICAL, f"c{i}") for i in range(10)]
    assert compute_score(findings) == 100


def test_compute_score_low_band_capped():
    findings = [_finding(Severity.LOW, f"l{i}") for i in range(50)]
    # Low band caps at 20.
    assert compute_score(findings) == 20


def test_verdict_levels():
    assert verdict_for(0, []) == "CLEAN"
    assert verdict_for(5, [_finding(Severity.LOW)]) == "LOW_RISK"
    assert verdict_for(30, [_finding(Severity.MEDIUM)]) == "MODERATE"
    assert verdict_for(10, [_finding(Severity.HIGH)]) == "HIGH_RISK"
    assert verdict_for(10, [_finding(Severity.CRITICAL)]) == "CRITICAL"
