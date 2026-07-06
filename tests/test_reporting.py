"""Tests for report renderers."""

from __future__ import annotations

import json

from src.core.models import (
    Finding,
    Location,
    ScanResult,
    Severity,
    Target,
)
from src.reporting import FORMATS, render, render_console, sarif


def _result() -> ScanResult:
    findings = [
        Finding(
            "CS-DKR-001",
            "Container runs as root",
            Severity.HIGH,
            Target.DOCKERFILE,
            "runs as root",
            Location("Dockerfile", 3, ""),
            remediation="add USER",
            cwe="CWE-250",
            cis="CIS Docker 4.1",
            evidence="USER root",
        ),
        Finding(
            "CS-K8S-001",
            "Privileged container",
            Severity.CRITICAL,
            Target.KUBERNETES,
            "privileged",
            Location("d.yaml", 0, "Deployment/app"),
        ),
    ]
    r = ScanResult(
        findings=findings, files_scanned=2, risk_score=60, verdict="HIGH_RISK"
    )
    return r


def test_json_render_valid():
    payload = json.loads(render(_result(), "json"))
    assert payload["tool"] == "ContainerShield"
    assert len(payload["findings"]) == 2
    assert payload["risk_score"] == 60


def test_csv_render_has_header_and_rows():
    out = render(_result(), "csv")
    lines = out.strip().splitlines()
    assert "rule_id" in lines[0]
    assert len(lines) == 3  # header + 2 findings


def test_sarif_render_valid_structure():
    doc = json.loads(render(_result(), "sarif"))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "ContainerShield"
    assert len(run["results"]) == 2
    # critical maps to error level with security-severity
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert rules["CS-K8S-001"]["defaultConfiguration"]["level"] == "error"
    assert "security-severity" in rules["CS-K8S-001"]["properties"]


def test_sarif_region_only_when_line_present():
    doc = json.loads(render(_result(), "sarif"))
    results = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
    dkr_loc = results["CS-DKR-001"]["locations"][0]["physicalLocation"]
    assert dkr_loc["region"]["startLine"] == 3
    k8s_loc = results["CS-K8S-001"]["locations"][0]["physicalLocation"]
    assert "region" not in k8s_loc


def test_html_render_contains_findings():
    out = render(_result(), "html")
    assert "<!DOCTYPE html>" in out
    assert "CS-DKR-001" in out
    assert "HIGH_RISK" in out


def test_html_render_no_findings():
    out = render(ScanResult(), "html")
    assert "No findings" in out


def test_unsupported_format_raises():
    import pytest

    with pytest.raises(ValueError):
        render(_result(), "console")


def test_formats_constant():
    assert set(FORMATS) == {"console", "json", "csv", "sarif", "html"}


def test_render_console_runs(capsys):
    render_console(_result())
    out = capsys.readouterr().out
    assert "CS-DKR-001" in out
    assert "HIGH_RISK" in out


def test_render_console_clean(capsys):
    render_console(ScanResult())
    out = capsys.readouterr().out
    assert "No findings" in out


def test_sarif_tool_version_constant():
    assert sarif.TOOL_VERSION
