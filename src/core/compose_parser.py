"""Parser for Docker Compose files into the shared IR."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..utils.yaml_loader import line_of, load_one


@dataclass
class ComposeService:
    """A single service block from a Compose file."""

    name: str
    config: dict[str, Any]
    line: int = 0


@dataclass
class ComposeFile:
    """Parsed Docker Compose file."""

    path: str
    version: str = ""
    services: list[ComposeService] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


def parse_compose(text: str, path: str = "docker-compose.yml") -> ComposeFile:
    """Parse Compose ``text`` into a :class:`ComposeFile`.

    Raises ``ValueError`` if the document is not a mapping with ``services``.
    """
    data = load_one(text)
    if not isinstance(data, dict):
        raise ValueError("Compose file root is not a mapping")
    services_block = data.get("services")
    if not isinstance(services_block, dict):
        raise ValueError("Compose file has no 'services' mapping")

    compose = ComposeFile(path=path, version=str(data.get("version", "")), raw=data)
    for name, config in services_block.items():
        if name == "__line__" or not isinstance(config, dict):
            continue
        compose.services.append(
            ComposeService(name=name, config=config, line=line_of(config))
        )
    return compose
