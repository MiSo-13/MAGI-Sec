"""Read only bounded declared severity metadata from the verified prepared bundle."""

from __future__ import annotations

from pathlib import Path

from magi_sec.application.detector_identity import DetectorInputError

from .assessment_workspace import PreparedAssessment, _candidate_id, read_verified_source_report

_COMMON_SEVERITIES = frozenset({"unknown", "low", "medium", "high", "critical"})
TOOL_SEVERITIES = {
    "nuclei": _COMMON_SEVERITIES | {"info"},
    "semgrep": _COMMON_SEVERITIES | {"error", "warning", "info", "inventory", "experiment"},
    "trivy": _COMMON_SEVERITIES,
    "gitleaks": frozenset({"unknown"}),
    "trivy-config": _COMMON_SEVERITIES,
    "checkov": _COMMON_SEVERITIES,
    "source-review": _COMMON_SEVERITIES,
}


def load_reported_severities(run_dir: Path, prepared: PreparedAssessment) -> dict[str, tuple[str, ...]]:
    expected = {request.candidate.candidate_id: source_id for source_id, request in prepared.requests}
    result = {}
    for source_id, source in prepared.sources.items():
        if source["state"] == "FAILED":
            continue
        data = read_verified_source_report(run_dir, source)
        for candidate in data["candidates"]:
            ident = _candidate_id(candidate.get("candidate_id"))
            labels = candidate.get("reported_severities")
            allowed = TOOL_SEVERITIES[source["tool"]]
            if (ident in result or expected.get(ident) != source_id
                    or not isinstance(labels, list) or len(labels) > len(allowed)
                    or any(not isinstance(label, str) or label not in allowed for label in labels)
                    or len(set(labels)) != len(labels)):
                raise DetectorInputError("invalid sealed candidate severity inventory")
            result[ident] = tuple(sorted(labels))
    if result.keys() != expected.keys():
        raise DetectorInputError("incomplete sealed candidate severity inventory")
    return result

