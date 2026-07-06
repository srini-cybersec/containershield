"""Report renderers for every supported output format."""

from __future__ import annotations

from ..core.models import ScanResult
from . import console as _console
from . import csv_report, html, json_report, sarif

FORMATS = ("console", "json", "csv", "sarif", "html")


def render(result: ScanResult, fmt: str) -> str:
    """Render ``result`` to a string in ``fmt`` (all formats except console)."""
    if fmt == "json":
        return json_report.render(result)
    if fmt == "csv":
        return csv_report.render(result)
    if fmt == "sarif":
        return sarif.render(result)
    if fmt == "html":
        return html.render(result)
    raise ValueError(f"Unsupported non-console format: {fmt}")


def render_console(result: ScanResult) -> None:
    _console.render(result)
