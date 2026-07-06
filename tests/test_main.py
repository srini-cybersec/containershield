"""Tests for the module entry point."""

from __future__ import annotations

import pytest

from src import main as main_module


def test_main_invokes_cli(monkeypatch):
    called = {}

    def fake_cli(*args, **kwargs):
        called["ran"] = True

    monkeypatch.setattr(main_module, "cli", fake_cli)
    main_module.main()
    assert called["ran"]


def test_main_help_via_cli():
    from click.testing import CliRunner

    from src.cli import cli

    result = CliRunner().invoke(cli, ["--help"])
    assert result.exit_code == 0
    assert "ContainerShield" in result.output


def test_scan_requires_paths():
    from click.testing import CliRunner

    from src.cli import cli

    result = CliRunner().invoke(cli, ["scan"])
    assert result.exit_code != 0


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__])
