"""Private, offline developer handoff from a sealed assessment and prepared bundle."""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import re
from urllib.parse import quote

from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.handoff import PRIORITIES, action_guidance, review_priority
from magi_sec.domain.models import AssessmentState, FindingStatus

from .artifact_codec import canonical_json, keyed_digest
from .assessment_compare import load_snapshot, match_prepared_snapshot, participant_metadata
from .assessment_metadata import load_reported_severities
from .assessment_workspace import MAX_ARTIFACT, load_prepared_assessment
from .document_io import write_new_document
from .source_review_plan import load_source_review_plan, read_source_review_plan

HANDOFF_SCHEMA = "magi-assessment-handoff/1"
PRIORITY_POLICY = "magi-review-priority/1"


def _evidence_ids(value: object, available: set[str]) -> list[str]:
    if (not isinstance(value, list)
            or any(not isinstance(item, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}", item)
                   or item not in available for item in value)
            or len(value) != len(set(value))):
        raise DetectorInputError("assessment handoff evidence references do not match the original request")
    return sorted(value)


def build_handoff(report_path: Path, run_dir: Path, key: bytes, *,
                  source_review_plan: Path | None = None, include_source_locations: bool = False) -> dict:
    """Derive a bounded sanitized work queue; never upgrade evidence or apply fixes."""
    if include_source_locations != (source_review_plan is not None):
        raise DetectorInputError("handoff source locations require explicit consent and a sealed source review plan")
    snapshot = load_snapshot(report_path, key)
    prepared = load_prepared_assessment(run_dir, key)
    match_prepared_snapshot(snapshot, prepared)
    severities = load_reported_severities(run_dir, prepared)
    requests = {request.candidate.candidate_id: request for _, request in prepared.requests}
    locations = {}
    location_plan_seal = None
    if source_review_plan is not None:
        plan = load_source_review_plan(read_source_review_plan(source_review_plan), prepared, key)
        location_plan_seal = plan.plan_hmac_sha256
        locations = {binding.request.candidate.candidate_id: binding.target for binding in plan.bindings}

    execution = snapshot.report.get("execution")
    if execution is not None and (
        not isinstance(execution, dict) or execution.get("stop_reason") not in ("NONE", "DEADLINE", "CANCELLED")
    ):
        raise DetectorInputError("invalid handoff hosted stop reason")
    stop_reason = execution["stop_reason"] if execution is not None else None

    findings = []
    priority_counts: Counter = Counter()
    incomplete_roles = 0
    for ident, finding in snapshot.findings.items():
        participants, votes = participant_metadata(finding)
        observed = {item.evidence_id for item in requests[ident].observations}
        evidence = _evidence_ids(finding.get("evidence_ids"), observed)
        if set(evidence) != observed:
            raise DetectorInputError("handoff observation inventory differs from original request")
        rows_by_role = {row["role"]: row for row in finding["participants"]}
        pending = []
        for participant in participants:
            refs = _evidence_ids(rows_by_role[participant["role"]].get("evidence_ids"), observed)
            if participant["state"] != AssessmentState.COMPLETED.value:
                if refs:
                    raise DetectorInputError("incomplete participant cannot cite assessment evidence")
                pending.append(participant["role"])
            participant["evidence_ids"] = refs
        incomplete_roles += len(pending)
        status = finding["status"]
        labels = severities[ident]
        priority, reasons = review_priority(status, labels, bool(pending))
        priority_counts[priority] += 1
        actions = []
        if pending:
            actions.append("COMPLETE_INDEPENDENT_ROLES")
        if status == FindingStatus.POTENTIAL.value:
            actions.append("CORROBORATE_POSITIVE_MAJORITY")
        else:
            actions.append("RESOLVE_INCONCLUSIVE_EVIDENCE")
        actions.append("RETEST_ONLY_AFTER_AUTHORIZED_REMEDIATION")
        tool = snapshot.sources[finding["source_id"]]["tool"]
        target = locations.get(ident)
        findings.append({
            "candidate_id": ident, "source_id": finding["source_id"], "tool": tool,
            "scope_id": finding["scope_id"], "asset": finding["asset"], "weakness": finding["weakness"],
            "status": status, "decision_reason": finding["reason"],
            "evidence_validation": "UNVALIDATED", "coverage_complete": False,
            "reported_severities": list(labels), "priority": priority, "priority_reasons": reasons,
            "votes": votes, "participants": participants, "evidence_ids": evidence,
            "pending_roles": pending, "review_actions": actions,
            **action_guidance(tool, finding["weakness"]),
            "location_state": "SEALED_PLAN_LOCATION" if target is not None else "NOT_EXPORTED",
            **({"location": {"path": target.path, "start_line": target.start_line,
                              "end_line": target.end_line}} if target is not None else {}),
            "remediation_status": "NOT_VERIFIED",
        })
    findings.sort(key=lambda finding: (PRIORITIES.index(finding["priority"]), finding["candidate_id"]))
    sources = [
        {field: source[field] for field in ("source_id", "tool", "state", "advisory_state", "candidate_count")}
        for _, source in sorted(snapshot.sources.items())
    ]
    if any(source["advisory_state"] not in ("NOT_REQUESTED", "NOT_RUN", "FAILED",
                                             "IMPORTED", "IMPORTED_WITH_WARNINGS") for source in sources):
        raise DetectorInputError("invalid handoff advisory state")
    source_warnings = sum(source["state"] != "IMPORTED" for source in sources)
    warnings = []
    if snapshot.report["has_warnings"]:
        warnings.append("SOURCE_OR_REPORT_WARNINGS")
    if source_warnings:
        warnings.append("INCOMPLETE_SOURCE_IMPORT")
    if incomplete_roles:
        warnings.append("INCOMPLETE_REVIEW")
    if stop_reason not in (None, "NONE"):
        warnings.append("HOSTED_RUN_INTERRUPTED")
    if include_source_locations and len(locations) != len(findings):
        warnings.append("MISSING_REQUESTED_LOCATIONS")
    if not findings:
        warnings.append("NO_CANDIDATES_NOT_COVERAGE")
    body = {
        "schema_version": HANDOFF_SCHEMA, "priority_policy": PRIORITY_POLICY,
        "assessment_id": snapshot.report["assessment_id"], "round_id": snapshot.report["round_id"],
        "manifest_hmac_sha256": snapshot.report["manifest_hmac_sha256"],
        "input_report_hmac_sha256": snapshot.report["report_hmac_sha256"],
        "policy_version": snapshot.report["policy_version"],
        "coverage": "NOT_ATTESTED", "provenance_verified": False, "human_review_required": True,
        "priority_is_risk_score": False, "remediation_verified": False,
        "hosted_stop_reason": stop_reason, "sources": sources,
        "source_locations_included": include_source_locations,
        **({"location_plan_hmac_sha256": location_plan_seal} if location_plan_seal is not None else {}),
        "candidate_count": len(findings), "incomplete_roles": incomplete_roles,
        "located_candidates": len(locations), "unlocated_candidates": len(findings) - len(locations),
        "priority_counts": {priority: priority_counts[priority] for priority in PRIORITIES},
        "warning_codes": warnings, "has_warnings": bool(warnings),
        "findings": findings,
    }
    return {**body, "handoff_hmac_sha256": keyed_digest(key, b"assessment-handoff/1", canonical_json(body))}


def render_handoff_markdown(report: dict) -> str:
    """Render fixed strings, validated enums/IDs and URI-encoded approved paths."""
    lines = [
        f"# MAGI developer handoff: `{report['assessment_id']}`",
        "", f"Round: `{report['round_id']}` · Policy: `{report['priority_policy']}`",
        "", "**Unvalidated candidates. Human review required; no verified vulnerability, fix, or coverage.**",
        "Priority is a review queue, not a risk score or release decision.",
        "", f"Candidates: {report['candidate_count']} · Incomplete roles: {report['incomplete_roles']} · "
        f"Located: {report['located_candidates']}",
        f"Warnings: {', '.join(report['warning_codes']) or 'none recorded (not proof of safety)'}",
        "", "## Review queue", "",
        "| Priority | Count |", "| --- | ---: |",
    ]
    lines.extend(f"| {name} | {count} |" for name, count in report["priority_counts"].items())
    lines += ["", "## Source status", "", "| Source | Detector | Import | Advisory | Candidates |",
              "| --- | --- | --- | --- | ---: |"]
    for source in report["sources"]:
        # Source metadata is from the verified bundle. Only fixed state enums
        # and validated source IDs are used in the presentation.
        lines.append(f"| {source['source_id']} | {source['tool']} | {source['state']} | "
                     f"{source['advisory_state']} | {source['candidate_count']} |")
    for finding in report["findings"]:
        lines += ["", f"### {finding['priority']} · {finding['weakness']}",
                  "", f"Candidate: `{finding['candidate_id']}`",
                  f"Source / asset: `{finding['source_id']}` / `{finding['asset']}`",
                  f"Status: {finding['status']} ({finding['decision_reason']})",
                  f"Reported labels: {', '.join(finding['reported_severities']) or 'unknown'}",
                  f"Priority signals: {', '.join(finding['priority_reasons'])}",
                  f"Pending roles: {', '.join(finding['pending_roles']) or 'none'}"]
        if "location" in finding:
            target = finding["location"]
            lines.append(f"Private relative location (URI encoded): `{quote(target['path'], safe='/._-')}:{target['start_line']}-{target['end_line']}`")
        lines += ["", "| Role | State | Verdict | Evidence references |",
                  "| --- | --- | --- | --- |"]
        for participant in finding["participants"]:
            refs = ", ".join(f"`{ident}`" for ident in participant["evidence_ids"]) or "none"
            lines.append(f"| {participant['role']} | {participant['state']} | {participant['verdict'] or '—'} | {refs} |")
        lines += ["", "Prepared observation IDs: " + (", ".join(f"`{ident}`" for ident in finding["evidence_ids"]) or "none"),
                  "", "Review actions: " + ", ".join(finding["review_actions"]),
                  f"- Verify: {finding['verification']}",
                  f"- Conditional remediation: {finding['conditional_remediation']}"]
    lines += ["", f"Input report seal: `{report['input_report_hmac_sha256']}`",
              "Use the JSON output for an authenticated handoff; this Markdown is a presentation only."]
    return "\n".join(lines) + "\n"


def export_assessment_handoff(report_path: Path, run_dir: Path, output: Path, key: bytes, *,
                              source_review_plan: Path | None = None, include_source_locations: bool = False,
                              output_format: str = "json") -> dict:
    if output_format not in ("json", "markdown"):
        raise DetectorInputError("unsupported handoff output format")
    # Do not record derived work files inside the assessment bundle.
    if output.resolve().is_relative_to(run_dir.resolve()):
        raise DetectorInputError("handoff output must be outside the prepared assessment")
    report = build_handoff(report_path, run_dir, key, source_review_plan=source_review_plan,
                           include_source_locations=include_source_locations)
    raw = (render_handoff_markdown(report).encode("utf-8") if output_format == "markdown" else
           (json.dumps(report, ensure_ascii=True, indent=2, allow_nan=False) + "\n").encode("ascii"))
    if len(raw) > MAX_ARTIFACT:
        raise DetectorInputError("assessment handoff exceeds output limit")
    write_new_document(output, raw)
    return {field: report[field] for field in ("schema_version", "candidate_count", "priority_counts",
                                                "incomplete_roles", "located_candidates", "unlocated_candidates",
                                                "coverage", "has_warnings")}
