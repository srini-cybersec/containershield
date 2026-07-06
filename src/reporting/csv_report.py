"""CSV report renderer."""

from __future__ import annotations

import csv
import io

from ..core.models import ScanResult

_COLUMNS = [
    "rule_id",
    "title",
    "severity",
    "target",
    "path",
    "line",
    "resource",
    "message",
    "cwe",
    "cis",
    "remediation",
]


def render(result: ScanResult) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for finding in result.findings:
        writer.writerow(finding.to_dict())
    return buffer.getvalue()
