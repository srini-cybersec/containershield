"""Entry point for ContainerShield."""

from __future__ import annotations

from .cli import cli


def main() -> None:
    """Console-script entry point."""
    cli()


if __name__ == "__main__":  # pragma: no cover
    main()
