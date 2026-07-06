"""YAML loading helpers that preserve line numbers.

PyYAML discards positional data by default. ``SafeLineLoader`` annotates every
mapping node with a ``__line__`` key (1-based) so findings can point at the
exact line that introduced a misconfiguration.
"""

from __future__ import annotations

from typing import Any

import yaml
from yaml.nodes import MappingNode


class SafeLineLoader(yaml.SafeLoader):
    """A ``SafeLoader`` that records the source line of each mapping."""


def _construct_mapping(loader: SafeLineLoader, node: MappingNode) -> dict[str, Any]:
    loader.flatten_mapping(node)
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        # Only hashable scalar keys are valid mapping keys.
        try:
            hash(key)
        except TypeError:
            continue
        mapping[key] = loader.construct_object(value_node, deep=True)
    # Store 1-based line of the mapping's first key (fallback to node start).
    mapping["__line__"] = node.start_mark.line + 1
    return mapping


SafeLineLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping
)


def load_all(text: str) -> list[Any]:
    """Load every YAML document in ``text`` with line annotations."""
    return [
        doc for doc in yaml.load_all(text, Loader=SafeLineLoader) if doc is not None
    ]


def load_one(text: str) -> Any:
    """Load a single YAML document with line annotations."""
    # SafeLineLoader subclasses yaml.SafeLoader (see load_all above).
    return yaml.load(text, Loader=SafeLineLoader)  # nosec B506


def line_of(obj: Any, default: int = 0) -> int:
    """Return the recorded ``__line__`` of a mapping, or ``default``."""
    if isinstance(obj, dict):
        value = obj.get("__line__", default)
        return int(value) if isinstance(value, int) else default
    return default
