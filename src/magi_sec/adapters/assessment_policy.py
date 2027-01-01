"""Strict local policy input, verified assessment metadata and sealed gate output."""

from __future__ import annotations

from datetime import UTC, datetime
import json
from pathlib import Path
import re

from magi_sec.application.detector_identity import DetectorInputError, safe_label
from magi_sec.application.review import decode_object
from magi_sec.domain.project_policy import STATUSES, evaluate_project_policy

from .artifact_codec import HEX_DIGEST, canonical_json, keyed_digest
from .assessment_compare import Snapshot, load_snapshot, match_prepared_snapshot, participant_metadata
from .assessment_workspace import (
    MAX_ARTIFACT, MAX_CANDIDATES, MAX_SOURCES, _candidate_id,
    load_prepared_assessment, read_verified_source_report,
)
from .detector_import import TOOLS
from .document_io import read_document, write_new_document

POLICY_SCHEMA = "magi-project-policy/1"
RESULT_SCHEMA = "magi-project-policy-result/1"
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


def _fields(value: object, required: set[str], optional: set[str] | None = None) -> dict:
    if (not isinstance(value, dict) or not required <= value.keys()
            or not value.keys() <= required | (optional or set())):
        raise DetectorInputError("invalid project policy fields")
    return value


def _expiry(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value, re.ASCII):
        raise DetectorInputError("exception expiry must be UTC YYYY-MM-DDTHH:MM:SSZ")
    try:
        datetime.fromisoformat(value)
    except ValueError as exc:
        raise DetectorInputError("invalid exception expiry") from exc
    return value


def parse_policy(raw: bytes) -> dict:
    policy = _fields(decode_object(raw), {"schema_version", "policy_id", "assessment_id", "required_sources"},
                     {"max_status_counts", "blocked_severities", "exceptions"})
    if policy["schema_version"] != POLICY_SCHEMA:
        raise DetectorInputError("unsupported project policy schema")
    safe_label(policy["policy_id"])
    safe_label(policy["assessment_id"])
    sources = policy["required_sources"]
    if not isinstance(sources, list) or not 1 <= len(sources) <= MAX_SOURCES:
        raise DetectorInputError("project policy requires a bounded nonempty source list")
    aliases = set()
    for source in sources:
        _fields(source, {"source_id", "tool", "scope_id"},
                {"scope_hmac_sha256", "engine_version", "rules_version", "format_version", "max_age_hours"})
        ident = safe_label(source["source_id"]).casefold()
        safe_label(source["scope_id"])
        if ident in aliases or source["tool"] not in TOOLS:
            raise DetectorInputError("duplicate source or unsupported required tool")
        aliases.add(ident)
        for field in ("engine_version", "rules_version", "format_version"):
            if field in source:
                safe_label(source[field])
        if "scope_hmac_sha256" in source:
            digest = source["scope_hmac_sha256"]
            if not isinstance(digest, str) or not HEX_DIGEST.fullmatch(digest):
                raise DetectorInputError("invalid required scope digest")
        if "max_age_hours" in source and (type(source["max_age_hours"]) is not int
                                           or not 1 <= source["max_age_hours"] <= 8760):
            raise DetectorInputError("invalid source observation age limit")
    limits = policy.get("max_status_counts", {})
    if (not isinstance(limits, dict) or not limits.keys() <= set(STATUSES)
            or any(type(value) is not int or not 0 <= value <= MAX_CANDIDATES for value in limits.values())):
        raise DetectorInputError("invalid finding status limits")
    policy["max_status_counts"] = {status: limits.get(status, 0) for status in STATUSES}
    severity = policy.get("blocked_severities", {})
    if not isinstance(severity, dict) or not severity.keys() <= TOOL_SEVERITIES.keys():
        raise DetectorInputError("unsupported severity rule tool")
    for tool, labels in severity.items():
        if (not isinstance(labels, list) or not 1 <= len(labels) <= len(TOOL_SEVERITIES[tool])
                or any(not isinstance(label, str) or label not in TOOL_SEVERITIES[tool] for label in labels)
                or len(set(labels)) != len(labels)):
            raise DetectorInputError("invalid native severity labels")
    policy["blocked_severities"] = severity
    exceptions = policy.get("exceptions", [])
    if not isinstance(exceptions, list) or len(exceptions) > MAX_CANDIDATES:
        raise DetectorInputError("invalid project policy exceptions")
    seen = set()
    for exception in exceptions:
        _fields(exception, {"candidate_id", "source_id", "reference", "expires_at"})
        ident = _candidate_id(exception["candidate_id"])
        safe_label(exception["source_id"])
        safe_label(exception["reference"])
        _expiry(exception["expires_at"])
        if ident in seen:
            raise DetectorInputError("duplicate candidate exception")
        seen.add(ident)
    policy["exceptions"] = exceptions
    return policy


def _reported_severities(run_dir: Path, snapshot: Snapshot) -> dict[str, tuple[str, ...]]:
    result = {}
    for source_id, source in snapshot.sources.items():
        if source["state"] == "FAILED":
            continue
        data = read_verified_source_report(run_dir, source)
        for candidate in data["candidates"]:
            ident = _candidate_id(candidate.get("candidate_id"))
            labels = candidate.get("reported_severities")
            allowed = TOOL_SEVERITIES[source["tool"]]
            if (ident in result or ident not in snapshot.findings
                    or snapshot.findings[ident]["source_id"] != source_id
                    or not isinstance(labels, list) or len(labels) > len(allowed)
                    or any(not isinstance(label, str) or label not in allowed for label in labels)
                    or len(set(labels)) != len(labels)):
                raise DetectorInputError("invalid sealed candidate severity inventory")
            result[ident] = tuple(sorted(labels))
    if result.keys() != snapshot.findings.keys():
        raise DetectorInputError("incomplete sealed candidate severity inventory")
    return result


def check_assessment_policy(
    report_path: Path, run_dir: Path, policy_path: Path, output: Path, key: bytes,
) -> dict:
    policy = parse_policy(read_document(policy_path))
    snapshot = load_snapshot(report_path, key)
    if snapshot.report["assessment_id"] != policy["assessment_id"]:
        raise DetectorInputError("project policy assessment ID mismatch")
    prepared = load_prepared_assessment(run_dir, key)
    match_prepared_snapshot(snapshot, prepared)
    for finding in snapshot.findings.values():
        participant_metadata(finding)
    execution = snapshot.report.get("execution")
    if execution is not None and (not isinstance(execution, dict)
                                  or execution.get("stop_reason") not in ("NONE", "DEADLINE", "CANCELLED")):
        raise DetectorInputError("invalid hosted assessment stop reason")
    now = datetime.now(UTC)
    result = evaluate_project_policy(
        policy, snapshot.sources, snapshot.contexts, snapshot.findings,
        _reported_severities(run_dir, snapshot),
        report_warnings=snapshot.report["has_warnings"] or prepared.manifest["has_warnings"],
        interrupted=execution is not None and execution["stop_reason"] != "NONE",
        evaluated_at=now,
    )
    document = {
        "schema_version": RESULT_SCHEMA, "policy_id": policy["policy_id"],
        "assessment_id": policy["assessment_id"], "round_id": snapshot.report["round_id"],
        "evaluated_at": now.isoformat(), "consensus_policy_version": snapshot.report["policy_version"],
        "policy_hmac_sha256": keyed_digest(key, b"project-policy/1", canonical_json(policy)),
        "report_hmac_sha256": snapshot.report["report_hmac_sha256"],
        "coverage": "NOT_ATTESTED", "provenance_verified": False,
        **result,
    }
    document["result_hmac_sha256"] = keyed_digest(key, b"project-policy-result/1", canonical_json(document))
    raw = (json.dumps(document, ensure_ascii=True, indent=2, allow_nan=False) + "\n").encode("ascii")
    if len(raw) > MAX_ARTIFACT:
        raise DetectorInputError("project policy result exceeds artifact size limit")
    write_new_document(output, raw)
    return {field: document[field] for field in ("policy_id", "assessment_id", "round_id", "decision",
                                                 "coverage", "status_counts", "effective_status_counts")} | {
        "violation_count": len(result["violations"]),
    }
