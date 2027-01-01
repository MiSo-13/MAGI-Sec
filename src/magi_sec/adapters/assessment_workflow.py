"""Read-only workflow summaries over existing prepared/sealed assessment state."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.domain.models import AssessmentState, ParticipantRole

from .assessment_compare import load_snapshot, match_prepared_snapshot, participant_metadata
from .assessment_recovery import hosted_recovery_status
from .assessment_workspace import PreparedAssessment, collect_assessment, load_prepared_assessment
from .source_review_plan import GUIDED_PLAN_SCHEMA, RELATION_PLAN_SCHEMA

START_SCHEMA = "magi-assessment-start/1"
STATUS_SCHEMA = "magi-assessment-status/1"


def _source_summary(sources: list[dict]) -> list[dict]:
    """Do not forward paths, raw artifact metadata or detector prose."""
    return [{field: source[field] for field in ("source_id", "tool", "state", "advisory_state", "candidate_count")}
            for source in sources]


def assessment_start_summary(
    prepared: PreparedAssessment, *, preview: dict | None, selection_error: str | None = None,
) -> dict:
    manifest = prepared.manifest
    source_warnings = manifest["has_warnings"]
    if source_warnings:
        next_action = "REVIEW_INPUT_WARNINGS"
    elif preview is None:
        next_action = "ADJUST_REVIEW_SELECTION"
    elif not prepared.requests:
        next_action = "INSPECT_OBSERVATION_COVERAGE"
    else:
        next_action = "REVIEW_PLAN_AND_OBTAIN_CONSENT"
    return {
        "schema_version": START_SCHEMA,
        "assessment_id": manifest["assessment_id"], "round_id": manifest["round_id"],
        "manifest_hmac_sha256": manifest["manifest_hmac_sha256"],
        "coverage": "NOT_ATTESTED", "provenance_verified": False,
        "source_warnings": source_warnings,
        "sources": _source_summary(manifest["sources"]),
        "candidate_count": len(prepared.requests),
        "preview_state": "READY" if preview is not None else "BLOCKED",
        "preview": preview, "selection_error": selection_error,
        "has_warnings": source_warnings or preview is None,
        "provider_sessions_started": 0, "next_action": next_action,
    }


def inspect_assessment(run_dir: Path, key: bytes, *, report_path: Path | None = None) -> dict:
    """Verify the selected input and report incomplete roles without re-running work."""
    if report_path is None:
        report = collect_assessment(run_dir, key)
        origin = "MANUAL_WORKSPACE"
    else:
        snapshot = load_snapshot(report_path, key)
        prepared = load_prepared_assessment(run_dir, key)
        match_prepared_snapshot(snapshot, prepared)
        report = snapshot.report
        origin = "SAVED_REPORT"
        for finding in snapshot.findings.values():
            participant_metadata(finding)

    execution = report.get("execution")
    if execution is not None and (not isinstance(execution, dict)
                                  or execution.get("stop_reason") not in ("NONE", "DEADLINE", "CANCELLED")):
        raise DetectorInputError("invalid hosted assessment stop reason")
    stop_reason = execution["stop_reason"] if execution is not None else None
    interrupted = stop_reason not in (None, "NONE")
    relation_warnings = False
    relation_warning_candidates = []
    source_plan = execution.get("source_review_plan") if execution is not None else None
    relation_plan = isinstance(source_plan, dict) and (
        source_plan.get("schema_version") == RELATION_PLAN_SCHEMA
        or (source_plan.get("schema_version") == GUIDED_PLAN_SCHEMA and "relations" in source_plan)
    )
    if relation_plan:
        relation_warnings = source_plan.get("relation_warnings")
        relation_meta = source_plan.get("relations")
        rows = relation_meta.get("candidates") if isinstance(relation_meta, dict) else None
        selected = source_plan.get("candidate_ids")
        available = {finding["candidate_id"] for finding in report["findings"]}
        if (type(relation_warnings) is not bool or not isinstance(rows, list)
                or not isinstance(selected, list) or not 1 <= len(rows) == len(selected) <= len(available)
                or any(not isinstance(row, dict) or not isinstance(row.get("candidate_id"), str)
                       or row["candidate_id"] not in available or type(row.get("relation_warnings")) is not bool
                       for row in rows)
                or [row["candidate_id"] for row in rows] != selected
                or len({row["candidate_id"] for row in rows}) != len(rows)):
            raise DetectorInputError("invalid relation plan warning metadata")
        relation_warning_candidates = [row["candidate_id"] for row in rows if row["relation_warnings"]]
        if (relation_warnings != bool(relation_warning_candidates)
                or type(relation_meta.get("has_warnings")) is not bool
                or relation_warnings != relation_meta.get("has_warnings")
                or (relation_warnings and not report["has_warnings"])):
            raise DetectorInputError("inconsistent relation plan warnings")
    hosted_review, recovery_actions = (hosted_recovery_status(report, execution)
                                       if execution is not None else (None, {}))
    counts: Counter = Counter()
    pending = []
    for finding in report["findings"]:
        counts.update(p["state"] for p in finding["participants"])
        roles = [{"role": p["role"], "state": p["state"]}
                 for p in finding["participants"] if p["state"] != AssessmentState.COMPLETED.value]
        if roles:
            recovery = recovery_actions.get(finding["candidate_id"])
            if recovery is not None and recovery["selection"] == "SELECTED":
                for role in roles:
                    role.update(recovery["roles"][role["role"]])
            pending.append({"candidate_id": finding["candidate_id"], "source_id": finding["source_id"],
                            "incomplete_roles": roles,
                            **({"selection": recovery["selection"]} if recovery is not None else {}),
                            **({"next_action": recovery["next_action"]}
                               if recovery is not None and "next_action" in recovery else {})})
    source_warnings = any(source["state"] != "IMPORTED" for source in report["sources"])
    if source_warnings:
        next_action = "REVIEW_INPUT_WARNINGS"
    elif interrupted or pending:
        next_action = "REVIEW_PENDING_ROLES" if origin == "MANUAL_WORKSPACE" else "INSPECT_INCOMPLETE_REPORT"
    elif relation_warnings:
        next_action = "INSPECT_RELATION_WARNINGS"
    elif not report["findings"]:
        next_action = "INSPECT_OBSERVATION_COVERAGE"
    else:
        next_action = "INSPECT_REVIEW_RESULTS"
    return {
        "schema_version": STATUS_SCHEMA, "assessment_id": report["assessment_id"], "round_id": report["round_id"],
        "manifest_hmac_sha256": report["manifest_hmac_sha256"], "report_origin": origin,
        "report_hmac_sha256": report["report_hmac_sha256"],
        "coverage": "NOT_ATTESTED", "provenance_verified": False,
        "sources": _source_summary(report["sources"]), "source_warnings": source_warnings,
        "candidate_count": len(report["findings"]),
        "completed_candidate_reviews": len(report["findings"]) - len(pending),
        "incomplete_candidate_reviews": len(pending),
        "expected_participant_results": len(report["findings"]) * len(ParticipantRole),
        "participant_states": {state.value: counts[state.value] for state in AssessmentState},
        "finding_statuses": dict(sorted(Counter(f["status"] for f in report["findings"]).items())),
        "pending_candidates": pending, "hosted_stop_reason": stop_reason,
        **({"hosted_review": hosted_review} if hosted_review is not None else {}),
        **({"relation_plan_warnings": relation_warnings,
            "relation_warning_candidates": relation_warning_candidates} if relation_plan else {}),
        "has_warnings": bool(report["has_warnings"] or source_warnings or pending or interrupted),
        "provider_sessions_started": 0, "next_action": next_action,
    }
