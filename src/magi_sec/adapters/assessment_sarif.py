"""Export authenticated assessments as local SARIF review candidates, not alerts."""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
from urllib.parse import quote

from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.domain.models import AssessmentState, DecisionReason, Verdict

from .assessment_compare import Snapshot, load_snapshot
from .assessment_workspace import MAX_ARTIFACT, load_prepared_assessment
from .document_io import write_new_document
from .source_context import LineRange
from .source_review_plan import load_source_review_plan, read_source_review_plan

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SOURCE_ROOT_ID = "%SRCROOT%"


def _participant_metadata(finding: dict) -> tuple[list[dict], dict]:
    """Project only known enums; never forward model prose or arbitrary properties."""
    participants = []
    counts = Counter(vulnerable=0, not_detected=0, abstain=0, failed=0, missing=0)
    for item in sorted(finding["participants"], key=lambda row: row["role"]):
        state, verdict = AssessmentState(item["state"]), item.get("verdict")
        if state is AssessmentState.COMPLETED:
            if not isinstance(verdict, str) or verdict not in tuple(Verdict):
                raise DetectorInputError("invalid SARIF participant verdict")
            counts[verdict.lower()] += 1
        else:
            if verdict is not None:
                raise DetectorInputError("non-completed SARIF participant cannot vote")
            counts["failed"] += 1
        participants.append({"role": item["role"], "state": state.value, "verdict": verdict})
    votes = finding.get("votes")
    if (not isinstance(votes, dict) or set(votes) != set(counts)
            or any(type(votes[k]) is not int or votes[k] != count for k, count in counts.items())):
        raise DetectorInputError("invalid SARIF vote inventory")
    if finding.get("reason") not in tuple(DecisionReason):
        raise DetectorInputError("invalid SARIF decision reason")
    return participants, dict(counts)


def _plan_locations(snapshot: Snapshot, run_dir: Path, plan_path: Path, key: bytes) -> dict[str, LineRange]:
    """Reverify the plan against the original prepared inventory and report."""
    prepared = load_prepared_assessment(run_dir, key)
    manifest = prepared.manifest
    if (any(snapshot.report[field] != manifest[field]
            for field in ("assessment_id", "round_id", "manifest_hmac_sha256"))
            or snapshot.sources != prepared.sources
            or snapshot.contexts != prepared.source_contexts):
        raise DetectorInputError("SARIF location plan assessment does not match report")
    requests = {request.candidate.candidate_id: (source_id, request.candidate)
                for source_id, request in prepared.requests}
    if set(requests) != set(snapshot.findings):
        raise DetectorInputError("SARIF report candidate inventory does not match assessment")
    for ident, (source_id, candidate) in requests.items():
        finding = snapshot.findings[ident]
        if (finding["source_id"] != source_id or finding["scope_id"] != candidate.scope_id
                or finding["asset"] != candidate.asset or finding["weakness"] != candidate.weakness):
            raise DetectorInputError("SARIF location plan candidate does not match report")
    plan = load_source_review_plan(read_source_review_plan(plan_path), prepared, key)
    return {binding.request.candidate.candidate_id: binding.target for binding in plan.bindings}


def _location(target: LineRange) -> dict:
    # Encode individual path syntax as URI data, never as an absolute URI,
    # query or fragment. The sealed plan verifies normalized relative paths.
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": quote(target.path, safe="/"), "uriBaseId": SOURCE_ROOT_ID},
            "region": {"startLine": target.start_line, "endLine": target.end_line},
        },
    }


def export_assessment_sarif(
    report_path: Path, output: Path, key: bytes, *, run_dir: Path | None = None,
    source_review_plan: Path | None = None, include_source_locations: bool = False,
) -> dict:
    """Write a private SARIF file from a sealed JSON report, without running any tools."""
    if (include_source_locations != (run_dir is not None and source_review_plan is not None)
            or (run_dir is None) != (source_review_plan is None)):
        raise DetectorInputError("SARIF source locations require explicit consent, run directory and source review plan")
    snapshot = load_snapshot(report_path, key)
    locations = {}
    if run_dir is not None and source_review_plan is not None:
        locations = _plan_locations(snapshot, run_dir, source_review_plan, key)

    execution = snapshot.report.get("execution")
    stop_reason = None
    if execution is not None:
        if not isinstance(execution, dict) or execution.get("stop_reason") not in ("NONE", "DEADLINE", "CANCELLED"):
            raise DetectorInputError("invalid SARIF hosted assessment stop reason")
        stop_reason = execution["stop_reason"]

    sources = []
    for _, source in sorted(snapshot.sources.items()):
        advisory = source.get("advisory_state")
        if advisory not in ("NOT_REQUESTED", "NOT_RUN", "FAILED", "IMPORTED", "IMPORTED_WITH_WARNINGS"):
            raise DetectorInputError("invalid SARIF advisory state")
        sources.append({field: source[field] for field in
                        ("source_id", "tool", "state", "advisory_state", "candidate_count")})
    rules = sorted({finding["weakness"] for finding in snapshot.findings.values()})
    rule_indices = {rule: i for i, rule in enumerate(rules)}
    results = []
    statuses: Counter = Counter()
    for ident, finding in sorted(snapshot.findings.items()):
        participants, votes = _participant_metadata(finding)
        status, weakness = finding["status"], finding["weakness"]
        statuses[status] += 1
        result = {
            "ruleId": weakness,
            "ruleIndex": rule_indices[weakness],
            # SARIF's "review" kind must use level "none". A scanner match or
            # majority vote alone is not a confirmed problem or severity score.
            "kind": "review",
            "level": "none",
            "message": {"text": f"MAGI candidate {status}: {weakness}. Human review required; evidence is unvalidated."},
            "fingerprints": {"magiCandidateId/v1": ident},
            "properties": {
                "magiCandidateId": ident,
                "magiSourceId": finding["source_id"],
                "magiScopeId": finding["scope_id"],
                "magiAsset": finding["asset"],
                "magiStatus": status,
                "magiDecisionReason": finding["reason"],
                "magiEvidenceValidation": "UNVALIDATED",
                "magiVotes": votes,
                "magiParticipants": participants,
                "magiLocationState": "SEALED_PLAN_LOCATION" if ident in locations else "NOT_EXPORTED",
            },
        }
        if ident in locations:
            result["locations"] = [_location(locations[ident])]
        results.append(result)

    unlocated = len(results) - len(locations)
    warnings = (snapshot.report["has_warnings"] or stop_reason not in (None, "NONE")
                or (include_source_locations and unlocated > 0))
    summary = {
        "sarif_version": SARIF_VERSION,
        "candidate_count": len(results),
        "located_candidates": len(locations),
        "unlocated_candidates": unlocated,
        "finding_statuses": dict(sorted(statuses.items())),
        "coverage": "NOT_ATTESTED",
        "has_warnings": warnings,
    }
    run = {
        "tool": {"driver": {
            "name": "MAGI-Sec",
            "informationUri": "https://github.com/MiSo-13/MAGI-Sec",
            "rules": [{"id": rule, "shortDescription": {"text": f"MAGI candidate: {rule}"}}
                      for rule in rules],
        }},
        "results": results,
        "properties": {
            "magiAssessmentId": snapshot.report["assessment_id"],
            "magiRoundId": snapshot.report["round_id"],
            "magiPolicyVersion": snapshot.report["policy_version"],
            "magiCoverage": "NOT_ATTESTED",
            "magiProvenanceVerified": False,
            "magiReportHasWarnings": snapshot.report["has_warnings"],
            "magiExportHasWarnings": warnings,
            "magiCandidateCount": len(results),
            "magiUnlocatedCandidates": unlocated,
            "magiSources": sources,
            **({"magiHostedStopReason": stop_reason} if stop_reason is not None else {}),
        },
    }
    if locations:
        # Consumers resolve the project-relative URI base to the reviewed
        # checkout. The machine-specific absolute URI is deliberately omitted.
        run["originalUriBaseIds"] = {
            SOURCE_ROOT_ID: {"description": {"text": "Resolve against the reviewed source checkout."}},
        }
    document = {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}
    raw = (json.dumps(document, ensure_ascii=True, indent=2, allow_nan=False) + "\n").encode("ascii")
    if len(raw) > MAX_ARTIFACT:
        raise DetectorInputError("SARIF output exceeds artifact size limit")
    write_new_document(output, raw)
    return summary
