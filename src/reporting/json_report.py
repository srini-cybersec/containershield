"""JSON report renderer."""

from __future__ import annotations

import json

from ..core.models import ScanResult

TOOL_VERSION = "1.0.0"


def render(result: ScanResult) -> str:
    payload = {
        "tool": "ContainerShield",
        "version": TOOL_VERSION,
        **result.to_dict(),
    }
    return json.dumps(payload, indent=2, sort_keys=False)
