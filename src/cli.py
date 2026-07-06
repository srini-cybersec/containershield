"""Command-line interface for ContainerShield."""

from __future__ import annotations

import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from .config import load_config
from .core.models import Severity, Target
from .core.rules import all_rules, rule_count
from .core.scanner import exceeds_threshold, scan_paths
from .reporting import render, render_console

__version__ = "1.0.0"

_SEVERITY_CHOICES = [s.name for s in Severity]
_TARGET_MAP = {
    "dockerfile": Target.DOCKERFILE,
    "compose": Target.COMPOSE,
    "kubernetes": Target.KUBERNETES,
}


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="ContainerShield")
def cli() -> None:
    """ContainerShield - offline security scanner for container configs.

    Statically analyzes Dockerfiles, Docker Compose files, and Kubernetes
    manifests for misconfigurations mapped to CIS Benchmarks. Zero network calls.
    """


@cli.command()
@click.argument("paths", nargs=-1, required=True, type=click.Path(path_type=Path))
@click.option(
    "-f",
    "--format",
    "fmt",
    type=click.Choice(["console", "json", "csv", "sarif", "html"]),
    default="console",
    show_default=True,
    help="Output format.",
)
@click.option(
    "-o",
    "--output",
    type=click.Path(path_type=Path, dir_okay=False),
    help="Write the report to a file instead of stdout.",
)
@click.option(
    "--min-severity",
    type=click.Choice(_SEVERITY_CHOICES, case_sensitive=False),
    help="Suppress findings below this severity.",
)
@click.option(
    "--exclude-rule",
    "exclude_rules",
    multiple=True,
    help="Rule ID to exclude (repeatable).",
)
@click.option(
    "--fail-on",
    type=click.Choice(_SEVERITY_CHOICES, case_sensitive=False),
    help="Exit non-zero if any finding meets/exceeds this severity.",
)
@click.option(
    "--target",
    "forced_target",
    type=click.Choice(list(_TARGET_MAP), case_sensitive=False),
    help="Force all inputs to be treated as this artifact type.",
)
@click.option(
    "--config",
    "config_path",
    type=click.Path(path_type=Path, dir_okay=False, exists=True),
    help="Path to a .containershield.yml config file.",
)
def scan(
    paths: tuple[Path, ...],
    fmt: str,
    output: Path | None,
    min_severity: str | None,
    exclude_rules: tuple[str, ...],
    fail_on: str | None,
    forced_target: str | None,
    config_path: Path | None,
) -> None:
    """Scan one or more files or directories."""
    config = load_config(config_path=config_path, search_from=paths[0])
    config = config.with_overrides(
        min_severity=Severity.from_name(min_severity) if min_severity else None,
        fail_on=Severity.from_name(fail_on) if fail_on else None,
    )
    if exclude_rules:
        config = config.with_overrides(
            exclude_rules=config.exclude_rules | frozenset(exclude_rules)
        )

    target = _TARGET_MAP.get(forced_target.lower()) if forced_target else None
    result = scan_paths(list(paths), config, forced_target=target)

    if fmt == "console" and output is None:
        render_console(result)
    else:
        report_fmt = fmt if fmt != "console" else "json"
        rendered = render(result, report_fmt)
        if output:
            output.write_text(rendered, encoding="utf-8")
            click.echo(f"Report written to {output}")
        else:
            click.echo(rendered)

    if exceeds_threshold(result, config.fail_on):
        sys.exit(1)


@cli.command(name="rules")
@click.option(
    "--target",
    "target_filter",
    type=click.Choice(list(_TARGET_MAP), case_sensitive=False),
    help="Only show rules for this target.",
)
@click.option("--json", "as_json", is_flag=True, help="Output rules as JSON.")
def rules_cmd(target_filter: str | None, as_json: bool) -> None:
    """List all built-in detection rules."""
    wanted = _TARGET_MAP.get(target_filter.lower()) if target_filter else None
    rules = [r for r in all_rules() if wanted is None or r.meta.target is wanted]

    if as_json:
        import json

        click.echo(
            json.dumps(
                [
                    {
                        "id": r.meta.id,
                        "title": r.meta.title,
                        "severity": r.meta.severity.name,
                        "target": r.meta.target.value,
                        "cwe": r.meta.cwe,
                        "cis": r.meta.cis,
                    }
                    for r in rules
                ],
                indent=2,
            )
        )
        return

    console = Console()
    table = Table(title=f"ContainerShield Rules ({len(rules)})", header_style="bold")
    table.add_column("ID", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Target", no_wrap=True)
    table.add_column("Title")
    table.add_column("CIS", no_wrap=True)
    for r in rules:
        table.add_row(
            r.meta.id,
            r.meta.severity.name,
            r.meta.target.value,
            r.meta.title,
            r.meta.cis,
        )
    console.print(table)


@cli.command()
def version() -> None:
    """Show version and rule count."""
    click.echo(f"ContainerShield {__version__}")
    click.echo(f"{rule_count()} built-in rules")


if __name__ == "__main__":  # pragma: no cover
    cli()
