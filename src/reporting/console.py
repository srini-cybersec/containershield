"""Rich terminal report renderer."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..core.models import ScanResult, Severity

_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_VERDICT_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH_RISK": "bold red",
    "MODERATE": "bold yellow",
    "LOW_RISK": "green",
    "CLEAN": "bold green",
}


def render(result: ScanResult, console: Console | None = None) -> None:
    console = console or Console()

    if result.findings:
        table = Table(
            title="ContainerShield Findings",
            show_lines=False,
            header_style="bold",
            expand=True,
        )
        table.add_column("Severity", no_wrap=True)
        table.add_column("Rule", no_wrap=True)
        table.add_column("Location")
        table.add_column("Issue")
        for f in result.findings:
            loc = f.location.path
            if f.location.line:
                loc += f":{f.location.line}"
            if f.location.resource:
                loc += f"\n[dim]{f.location.resource}[/dim]"
            issue = f.message
            if f.evidence:
                issue += f"\n[dim]{f.evidence}[/dim]"
            table.add_row(
                Text(f.severity.name, style=_SEVERITY_STYLE[f.severity]),
                f"{f.rule_id}",
                loc,
                issue,
            )
        console.print(table)
    else:
        console.print("[green]No findings.[/green]")

    counts = result.counts_by_severity()
    summary = Text()
    summary.append(f"Files scanned: {result.files_scanned}   ")
    for sev in reversed(Severity):
        if sev is Severity.INFO and counts[sev.name] == 0:
            continue
        summary.append(f"{sev.name}: {counts[sev.name]}  ", style=_SEVERITY_STYLE[sev])
    summary.append(f"\nRisk score: {result.risk_score}/100   Verdict: ")
    summary.append(result.verdict, style=_VERDICT_STYLE.get(result.verdict, "white"))
    console.print(Panel(summary, title="Summary", border_style="blue"))

    if result.parse_errors:
        console.print(
            f"[yellow]{len(result.parse_errors)} file(s) could not be parsed.[/yellow]"
        )
