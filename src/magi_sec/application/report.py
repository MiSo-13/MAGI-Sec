"""Versioned JSON output for manual and automated review."""

from dataclasses import asdict
from datetime import datetime
import json

from magi_sec.domain.models import ConsensusDecision

from .execution import ExecutionReport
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


def render_execution_json(report: ExecutionReport) -> str:
    """Add actual session metadata without attesting remote model independence."""
    result = {
        "schema_version": REPORT_SCHEMA,
        "session_isolation": "not_attested",
        "execution": {
            "mode": "isolated_cli",
            "local_boundary": "fresh_linux_namespaces_required",
            "provider_network": "shared_host_network",
            "sessions": [asdict(session) for session in report.sessions],
        },
        "decision": asdict(report.decision),
    }
    return json.dumps(result, default=_encode, ensure_ascii=True, indent=2) + "\n"
