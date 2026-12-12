from dataclasses import asdict
from enum import Enum
import json


def render_json(result) -> str:
    """Any check result as JSON. Findings are always included (--no-findings is terminal-only)."""
    data = asdict(result)  # nested dataclasses (findings, records) become dicts too
    data["target"] = result.target.host
    return json.dumps(data, default=_to_json, indent=2)


def _to_json(value):
    """Called by json.dumps for anything it can't encode on its own."""
    if isinstance(value, Enum):
        return value.name        # Severity.WARNING -> "WARNING"
    return str(value)            # errors -> their message, IPv4Address -> "1.1.1.1"
