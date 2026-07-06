"""SARIF 2.1.0 report renderer for GitHub Code Scanning integration."""

from __future__ import annotations

import json

from ..core.models import Finding, ScanResult, Severity

TOOL_VERSION = "1.0.0"
INFO_URI = "https://github.com/srini-cybersec/containershield"

# SARIF only defines error/warning/note/none.
_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

# GitHub reads security-severity (0.0-10.0) to bucket alerts.
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


def _rule_descriptor(finding: Finding) -> dict:
    tags = ["security", finding.target.value]
    if finding.cwe:
        tags.append(finding.cwe)
    return {
        "id": finding.rule_id,
        "name": finding.title.replace(" ", ""),
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.remediation or finding.title},
        "helpUri": INFO_URI,
        "help": {"text": finding.remediation or finding.title},
        "defaultConfiguration": {"level": _SARIF_LEVEL[finding.severity]},
        "properties": {
            "tags": tags,
            "security-severity": _SECURITY_SEVERITY[finding.severity],
            "cwe": finding.cwe,
            "cis": finding.cis,
        },
    }


def _result(finding: Finding) -> dict:
    region = {}
    if finding.location.line > 0:
        region = {"startLine": finding.location.line}
    return {
        "ruleId": finding.rule_id,
        "level": _SARIF_LEVEL[finding.severity],
        "message": {"text": finding.message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.location.path},
                    **({"region": region} if region else {}),
                }
            }
        ],
        "properties": {
            "resource": finding.location.resource,
            "severity": finding.severity.name,
        },
    }


def render(result: ScanResult) -> str:
    # One rule descriptor per unique rule id, in first-seen order.
    rules: list[dict] = []
    seen: set[str] = set()
    for finding in result.findings:
        if finding.rule_id not in seen:
            seen.add(finding.rule_id)
            rules.append(_rule_descriptor(finding))

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ContainerShield",
                        "version": TOOL_VERSION,
                        "informationUri": INFO_URI,
                        "rules": rules,
                    }
                },
                "results": [_result(f) for f in result.findings],
            }
        ],
    }
    return json.dumps(sarif, indent=2)
