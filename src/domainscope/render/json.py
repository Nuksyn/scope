from dataclasses import asdict
from datetime import datetime
from enum import Enum
import json


def render_json(result) -> str:
    """Any check result as JSON. Findings are always included (--no-findings is terminal-only)."""
    data = asdict(result)  # nested dataclasses (findings, records) become dicts too
    data["target"] = result.target.host
    if "findings" not in data:  # a composite (deepscan) that only has them as a combined property
        data["findings"] = [asdict(finding) for finding in result.findings]
    return json.dumps(data, default=_to_json, indent=2)


def _to_json(value):
    """Called by json.dumps for anything it can't encode on its own."""
    if isinstance(value, Enum):
        return value.name        # Severity.WARNING -> "WARNING"
    if isinstance(value, datetime):
        return value.isoformat() # "2028-09-14T04:00:00+00:00"
    if isinstance(value, (set, frozenset)):
        return sorted(value)     # JSON has no sets; sorted so the output is the same every run
    return str(value)            # errors -> their message, IPv4Address -> "1.1.1.1"
