"""Versioned JSON output for the offline review collector."""

from dataclasses import asdict
from datetime import datetime
import json

from magi_sec.domain.models import ConsensusDecision

from .review import REPORT_SCHEMA


def _encode(value: object) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError("unsupported report field")


def render_json(decision: ConsensusDecision) -> str:
    """Serialize canonical domain data without treating text as instructions."""
    result = {
        "schema_version": REPORT_SCHEMA,
        "session_isolation": "not_attested",
        "decision": asdict(decision),
    }
    return json.dumps(result, default=_encode, ensure_ascii=True, indent=2) + "\n"
