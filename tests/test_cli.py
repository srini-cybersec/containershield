"""Tests for the Click CLI."""

from __future__ import annotations

from pathlib import Path

from click.testing import CliRunner

from src.cli import cli


def _write_insecure(tmp_path: Path) -> Path:
    f = tmp_path / "Dockerfile"
    f.write_text("FROM python:latest\nUSER root\nRUN sudo ls\n")
    return f


def test_version_command():
    result = CliRunner().invoke(cli, ["version"])
    assert result.exit_code == 0
    assert "ContainerShield" in result.output
    assert "built-in rules" in result.output


def test_rules_command_table():
    result = CliRunner().invoke(cli, ["rules"])
    assert result.exit_code == 0
    assert "CS-DKR-001" in result.output


def test_rules_command_json_and_filter():
    import json

    result = CliRunner().invoke(cli, ["rules", "--target", "kubernetes", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert all(r["target"] == "kubernetes" for r in data)
    assert len(data) == 13


def test_scan_console(tmp_path: Path):
    _write_insecure(tmp_path)
    result = CliRunner().invoke(cli, ["scan", str(tmp_path)])
    assert result.exit_code == 0
    assert "CS-DKR-001" in result.output


def test_scan_json_output(tmp_path: Path):
    import json

    _write_insecure(tmp_path)
    result = CliRunner().invoke(cli, ["scan", str(tmp_path), "-f", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["files_scanned"] == 1


def test_scan_fail_on_triggers_exit_1(tmp_path: Path):
    _write_insecure(tmp_path)
    result = CliRunner().invoke(
        cli, ["scan", str(tmp_path), "-f", "json", "--fail-on", "HIGH"]
    )
    assert result.exit_code == 1


def test_scan_fail_on_clean_exit_0(tmp_path: Path):
    f = tmp_path / "Dockerfile"
    f.write_text(
        "FROM python:3.11.9-slim@sha256:" + "a" * 64 + "\n"
        'USER app\nHEALTHCHECK CMD true\nCMD ["python"]\n'
    )
    result = CliRunner().invoke(
        cli, ["scan", str(tmp_path), "-f", "json", "--fail-on", "HIGH"]
    )
    assert result.exit_code == 0


def test_scan_output_to_file(tmp_path: Path):
    _write_insecure(tmp_path)
    out = tmp_path / "report.sarif"
    result = CliRunner().invoke(
        cli, ["scan", str(tmp_path), "-f", "sarif", "-o", str(out)]
    )
    assert result.exit_code == 0
    assert out.is_file()
    assert "2.1.0" in out.read_text()


def test_scan_exclude_rule(tmp_path: Path):
    import json

    _write_insecure(tmp_path)
    result = CliRunner().invoke(
        cli,
        ["scan", str(tmp_path), "-f", "json", "--exclude-rule", "CS-DKR-001"],
    )
    payload = json.loads(result.output)
    assert "CS-DKR-001" not in {f["rule_id"] for f in payload["findings"]}


def test_scan_min_severity(tmp_path: Path):
    import json

    _write_insecure(tmp_path)
    result = CliRunner().invoke(
        cli,
        ["scan", str(tmp_path), "-f", "json", "--min-severity", "CRITICAL"],
    )
    payload = json.loads(result.output)
    assert all(f["severity"] == "CRITICAL" for f in payload["findings"])


def test_scan_forced_target(tmp_path: Path):
    import json

    f = tmp_path / "arbitrary.conf"
    f.write_text("FROM python:latest\nUSER root\n")
    result = CliRunner().invoke(
        cli,
        ["scan", str(f), "-f", "json", "--target", "dockerfile"],
    )
    payload = json.loads(result.output)
    assert payload["files_scanned"] == 1
