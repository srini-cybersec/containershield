"""Programmatic demo of the ContainerShield API.

Run with:  python examples/demo.py
"""

from __future__ import annotations

import sys
from pathlib import Path

# Allow running directly (python examples/demo.py) without installation.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.config import Config
from src.core.models import Severity, Target
from src.core.scanner import scan_content, scan_paths
from src.reporting import render

INSECURE_DOCKERFILE = """\
FROM python:latest
USER root
RUN curl https://get.example.com/install.sh | bash
ENV API_KEY=AKIAIOSFODNN7EXAMPLE
EXPOSE 22
"""


def demo_inline_scan() -> None:
    """Scan a Dockerfile string directly and print findings."""
    print("=== Inline Dockerfile scan ===")
    findings = scan_content(
        Target.DOCKERFILE, INSECURE_DOCKERFILE, "Dockerfile", Config()
    )
    for f in findings:
        print(f"  [{f.severity.name:8}] {f.rule_id}  {f.title}")
    print(f"  -> {len(findings)} findings\n")


def demo_directory_scan() -> None:
    """Scan the bundled sample directory and print a summary."""
    print("=== Directory scan (examples/samples) ===")
    samples = Path(__file__).parent / "samples"
    result = scan_paths([samples], Config(min_severity=Severity.LOW))
    print(f"  Files scanned : {result.files_scanned}")
    print(f"  Findings      : {len(result.findings)}")
    print(f"  Risk score    : {result.risk_score}/100")
    print(f"  Verdict       : {result.verdict}\n")

    # Emit a SARIF report to prove the reporting pipeline works end-to-end.
    sarif = render(result, "sarif")
    print(f"  SARIF report  : {len(sarif)} bytes generated")


if __name__ == "__main__":
    demo_inline_scan()
    demo_directory_scan()
