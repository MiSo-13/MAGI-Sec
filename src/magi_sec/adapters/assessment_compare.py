"""Read-only comparison of two authenticated local assessment report snapshots.

A disappearing detector observation is never verified remediation. This
adapter compares declared contexts and exact keyed IDs, not actual coverage.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime
import hmac
import re
from pathlib import Path

from magi_sec.application.detector_identity import DetectorInputError, safe_label
from magi_sec.domain.consensus import POLICY_VERSION
from magi_sec.domain.models import AssessmentState, DecisionReason, FindingStatus, ParticipantRole, Verdict

from .assessment_workspace import (
    MAX_CANDIDATES, MAX_SOURCES, REPORT_SCHEMA, PreparedAssessment, _candidate_id,
)
from .artifact_codec import (
    HEX_DIGEST, canonical_json, keyed_digest,
    read_assessment_document,
)
from .detector_import import TOOLS
from .scanner_import import MAX_JSON_BYTES, _decode_json

COMPARISON_SCHEMA = "magi-assessment-comparison/1"
CHANGES = ("NEWLY_OBSERVED", "PERSISTING_CANDIDATE", "NOT_REOBSERVED", "COMPARISON_UNAVAILABLE")
SOURCE_STATES = ("IMPORTED", "IMPORTED_WITH_WARNINGS", "FAILED")


@dataclass(frozen=True, slots=True)
class Snapshot:
    report: dict
    sources: dict[str, dict]
    contexts: dict[str, dict]
    findings: dict[str, dict]


def _digest_field(value: object) -> str:
    if not isinstance(value, str) or not HEX_DIGEST.fullmatch(value):
        raise DetectorInputError("invalid comparison digest")
    return value


def _time(value: object) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 64:
        raise DetectorInputError("invalid comparison observation timestamp")
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is not None:
            return parsed
    except (ValueError, OverflowError):
        pass
    raise DetectorInputError("invalid comparison observation timestamp")


def _check_context(context: object) -> dict:
    base_fields = {
        "scope_hmac_sha256", "source_root_hmac_sha256", "engine_version", "rules_version",
        "format_version", "observed_at", "input_hmac_sha256",
    }
    snapshot_fields = {"source_snapshot_hmac_sha256", "source_selection_hmac_sha256"}
    if not isinstance(context, dict) or set(context) not in (base_fields, base_fields | snapshot_fields):
        raise DetectorInputError("invalid assessment source comparison context")
    _digest_field(context["scope_hmac_sha256"])
    _digest_field(context["input_hmac_sha256"])
    if snapshot_fields <= context.keys():
        for field in snapshot_fields:
            _digest_field(context[field])
    if context["source_root_hmac_sha256"] is not None:
        _digest_field(context["source_root_hmac_sha256"])
    for key in ("engine_version", "rules_version", "format_version"):
        safe_label(context[key])
    _time(context["observed_at"])
    return context


def load_snapshot(path: Path, key: bytes) -> Snapshot:
    """Check full report seal before deriving any historical state."""
    report = _decode_json(read_assessment_document(path, MAX_JSON_BYTES))
    if not isinstance(report, dict) or report.get("schema_version") != REPORT_SCHEMA:
        raise DetectorInputError("unsupported assessment comparison report")
    seal = report.pop("report_hmac_sha256", None)
    if seal is None:
        raise DetectorInputError("unsealed assessment report; collect or save a sealed JSON report")
    if not hmac.compare_digest(_digest_field(seal), keyed_digest(key, b"assessment-report/1", canonical_json(report))):
        raise DetectorInputError("assessment report seal mismatch")
    report["report_hmac_sha256"] = seal
    for label in ("assessment_id", "round_id"):
        safe_label(report.get(label))
    _digest_field(report.get("manifest_hmac_sha256"))
    if (report.get("policy_version") != POLICY_VERSION or report.get("coverage") != "NOT_ATTESTED"
            or report.get("provenance_verified") is not False or type(report.get("has_warnings")) is not bool
            or not isinstance(report.get("sources"), list) or not 1 <= len(report["sources"]) <= MAX_SOURCES
            or not isinstance(report.get("findings"), list) or len(report["findings"]) > MAX_CANDIDATES
            or not isinstance(report.get("source_contexts"), dict)):
        raise DetectorInputError("invalid assessment report comparison inventory")
    sources = {}
    source_aliases = set()
    for source in report["sources"]:
        if not isinstance(source, dict):
            raise DetectorInputError("invalid comparison source")
        ident = safe_label(source.get("source_id"))
        if (ident.casefold() in source_aliases or source.get("tool") not in TOOLS or source.get("state") not in SOURCE_STATES
                or type(source.get("candidate_count")) is not int or not 0 <= source["candidate_count"] <= MAX_CANDIDATES):
            raise DetectorInputError("invalid comparison source identity or count")
        if source["state"] == "FAILED":
            if source["candidate_count"] != 0:
                raise DetectorInputError("failed source contains candidates")
        else:
            safe_label(source.get("scope_id"))
            safe_label(source.get("authorization_ref"))
            _digest_field(source.get("report_sha256"))
        sources[ident] = source
        source_aliases.add(ident.casefold())
    contexts = report["source_contexts"]
    if set(contexts) != {ident for ident, source in sources.items() if source["state"] != "FAILED"}:
        raise DetectorInputError("assessment source context inventory mismatch")
    for ident, context in contexts.items():
        _check_context(context)
        anchored = context["format_version"] == "magi-source-candidates-1-anchored"
        if (anchored != ("source_snapshot_hmac_sha256" in context)
                or (anchored and sources[ident]["tool"] != "source-review")):
            raise DetectorInputError("invalid source snapshot comparison context")
    findings = {}
    counts: Counter = Counter()
    valid_roles = {role.value for role in ParticipantRole}
    valid_states = {state.value for state in AssessmentState}
    # The current offline/hosted assessment path operates only on unvalidated
    # scanner evidence. It cannot confirm exposure or remediation.
    valid_statuses = {FindingStatus.POTENTIAL.value, FindingStatus.INCONCLUSIVE.value, FindingStatus.UNVERIFIED.value}
    for finding in report["findings"]:
        if not isinstance(finding, dict):
            raise DetectorInputError("invalid comparison finding")
        ident = _candidate_id(finding.get("candidate_id"))
        source_id = safe_label(finding.get("source_id"))
        if (ident in findings or source_id not in contexts
                or finding.get("scope_id") != sources[source_id]["scope_id"]
                or not ident.startswith(sources[source_id]["tool"] + "-")
                or not isinstance(finding.get("status"), str) or finding["status"] not in valid_statuses
                or finding.get("coverage_complete") is not False
                or finding.get("evidence_validation") != "UNVALIDATED"
                or not isinstance(finding.get("participants"), list) or len(finding["participants"]) != len(valid_roles)):
            raise DetectorInputError("invalid comparison finding identity or status")
        execution = finding.get("execution", {})
        if not isinstance(execution, dict):
            raise DetectorInputError("invalid comparison execution metadata")
        if "source_context_hmac_sha256" in execution:
            digest = execution["source_context_hmac_sha256"]
            if (not isinstance(digest, str) or not HEX_DIGEST.fullmatch(digest)
                    or execution.get("selected") is not True
                    or sources[source_id]["tool"] != "source-review"
                    or "source_snapshot_hmac_sha256" not in contexts[source_id]):
                raise DetectorInputError("invalid comparison source-review context")
        if "framework_guidance_sha256" in execution:
            digest = execution["framework_guidance_sha256"]
            if (not isinstance(digest, str) or not HEX_DIGEST.fullmatch(digest)
                    or "source_context_hmac_sha256" not in execution):
                raise DetectorInputError("invalid comparison framework guidance")
        safe_label(finding.get("asset"))
        weakness = finding.get("weakness")
        prefix = sources[source_id]["tool"] + ":"
        if (not isinstance(weakness, str) or not weakness.startswith(prefix)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", weakness[len(prefix):])):
            raise DetectorInputError("invalid comparison weakness label")
        roles = set()
        for participant in finding["participants"]:
            if (not isinstance(participant, dict) or not isinstance(participant.get("role"), str)
                    or participant["role"] not in valid_roles or participant["role"] in roles
                    or not isinstance(participant.get("state"), str) or participant["state"] not in valid_states):
                raise DetectorInputError("invalid comparison participant states")
            roles.add(participant["role"])
        counts[source_id] += 1
        findings[ident] = finding
    if any(counts[ident] != source["candidate_count"] for ident, source in sources.items()):
        raise DetectorInputError("assessment comparison candidate count mismatch")
    return Snapshot(report, sources, contexts, findings)



def participant_metadata(finding: dict) -> tuple[list[dict], dict]:
    """Project only known enums; never forward model prose or arbitrary properties."""
    participants = []
    counts = Counter(vulnerable=0, not_detected=0, abstain=0, failed=0, missing=0)
    for item in sorted(finding["participants"], key=lambda row: row["role"]):
        state, verdict = AssessmentState(item["state"]), item.get("verdict")
        if state is AssessmentState.COMPLETED:
            if not isinstance(verdict, str) or verdict not in tuple(Verdict):
                raise DetectorInputError("invalid assessment participant verdict")
            counts[verdict.lower()] += 1
        else:
            if verdict is not None:
                raise DetectorInputError("non-completed assessment participant cannot vote")
            counts["failed"] += 1
        participants.append({"role": item["role"], "state": state.value, "verdict": verdict})
    votes = finding.get("votes")
    if (not isinstance(votes, dict) or set(votes) != set(counts)
            or any(type(votes[k]) is not int or votes[k] != count for k, count in counts.items())):
        raise DetectorInputError("invalid assessment vote inventory")
    if finding.get("reason") not in tuple(DecisionReason):
        raise DetectorInputError("invalid assessment decision reason")
    return participants, dict(counts)


def match_prepared_snapshot(snapshot: Snapshot, prepared: PreparedAssessment) -> None:
    """Bind an authenticated report to its original verified prepared inventory."""
    manifest = prepared.manifest
    if (any(snapshot.report[field] != manifest[field]
            for field in ("assessment_id", "round_id", "manifest_hmac_sha256"))
            or snapshot.sources != prepared.sources
            or snapshot.contexts != prepared.source_contexts):
        raise DetectorInputError("prepared assessment does not match report")
    requests = {request.candidate.candidate_id: (source_id, request.candidate)
                for source_id, request in prepared.requests}
    if set(requests) != set(snapshot.findings):
        raise DetectorInputError("report candidate inventory does not match assessment")
    for ident, (source_id, candidate) in requests.items():
        finding = snapshot.findings[ident]
        if (finding["source_id"] != source_id or finding["scope_id"] != candidate.scope_id
                or finding["asset"] != candidate.asset or finding["weakness"] != candidate.weakness):
            raise DetectorInputError("report candidate does not match assessment")

def _source_delta(ident: str, baseline: Snapshot, current: Snapshot) -> dict:
    before, after = baseline.sources.get(ident), current.sources.get(ident)
    left, right = baseline.contexts.get(ident), current.contexts.get(ident)
    comparable_identity = bool(before and after and left and right and before["tool"] == after["tool"]
                               and before["scope_id"] == after["scope_id"]
                               and before["authorization_ref"] == after["authorization_ref"]
                               and all(left[k] == right[k] for k in ("scope_hmac_sha256", "source_root_hmac_sha256")))
    order = "UNKNOWN"
    if left and right:
        earlier, later = _time(left["observed_at"]), _time(right["observed_at"])
        if earlier is not None and later is not None:
            order = "ADVANCING" if later > earlier else "SAME_OR_OLDER"
    if before is None:
        state = "BASELINE_SOURCE_MISSING"
    elif after is None:
        state = "CURRENT_SOURCE_MISSING"
    elif before["state"] != "IMPORTED" or after["state"] != "IMPORTED":
        state = "SOURCE_INCOMPLETE"
    elif not comparable_identity:
        state = "SCOPE_OR_TOOL_CHANGED"
    elif left.get("source_selection_hmac_sha256") != right.get("source_selection_hmac_sha256"):
        state = "SOURCE_SELECTION_CHANGED"
    elif any(left[k] != right[k] for k in ("engine_version", "rules_version", "format_version")):
        state = "DETECTOR_CONTEXT_CHANGED"
    elif order == "SAME_OR_OLDER":
        state = "OBSERVATION_NOT_ADVANCING"
    else:
        state = "MATCHING_DECLARATIONS"
    return {"source_id": ident, "baseline_tool": before["tool"] if before else None,
            "current_tool": after["tool"] if after else None,
            "baseline_state": before["state"] if before else None, "current_state": after["state"] if after else None,
            "baseline_candidates": before["candidate_count"] if before else None,
            "current_candidates": after["candidate_count"] if after else None,
            "comparison_state": state, "identity_compatible": comparable_identity,
            "observation_order": order, "same_input_bytes": left["input_hmac_sha256"] == right["input_hmac_sha256"] if left and right else None,
            "changed_context_fields": [k for k in ("engine_version", "rules_version", "format_version", "scope_hmac_sha256",
                                        "source_root_hmac_sha256", "source_snapshot_hmac_sha256",
                                        "source_selection_hmac_sha256") if left and right and left.get(k) != right.get(k)]}


def _review_complete(finding: dict | None) -> bool | None:
    if finding is None:
        return None
    return all(p["state"] == AssessmentState.COMPLETED.value for p in finding["participants"])


def compare_assessments(baseline_path: Path, current_path: Path, key: bytes) -> dict:
    baseline, current = load_snapshot(baseline_path, key), load_snapshot(current_path, key)
    if baseline.report["assessment_id"] != current.report["assessment_id"]:
        raise DetectorInputError("assessment comparison requires the same assessment ID")
    if baseline.report["round_id"] == current.report["round_id"]:
        raise DetectorInputError("assessment comparison requires distinct round IDs")
    sources = {ident: _source_delta(ident, baseline, current)
               for ident in sorted(baseline.sources.keys() | current.sources.keys())}
    findings, counts = [], Counter()
    for ident in sorted(baseline.findings.keys() | current.findings.keys()):
        before, after = baseline.findings.get(ident), current.findings.get(ident)
        previous_source = before["source_id"] if before else None
        current_source = after["source_id"] if after else None
        delta = sources[current_source or previous_source]
        reason = delta["comparison_state"]
        if before and after:
            presence = "BOTH_REPORTS"
            if previous_source != current_source:
                change, reason = "COMPARISON_UNAVAILABLE", "SOURCE_ALIAS_CHANGED"
            elif delta["identity_compatible"]:
                change = "PERSISTING_CANDIDATE"
            else:
                change = "COMPARISON_UNAVAILABLE"
        else:
            presence = "BASELINE_ONLY" if before else "CURRENT_ONLY"
            change = ("NOT_REOBSERVED" if before else "NEWLY_OBSERVED") if reason == "MATCHING_DECLARATIONS" else "COMPARISON_UNAVAILABLE"
        prior_complete, current_complete = _review_complete(before), _review_complete(after)
        before_context = before.get("execution", {}).get("source_context_hmac_sha256") if before else None
        after_context = after.get("execution", {}).get("source_context_hmac_sha256") if after else None
        context_changed = bool(before and after and before_context != after_context)
        before_guidance = before.get("execution", {}).get("framework_guidance_sha256") if before else None
        after_guidance = after.get("execution", {}).get("framework_guidance_sha256") if after else None
        guidance_changed = bool(before and after and before_guidance != after_guidance)
        if (before and after and change == "PERSISTING_CANDIDATE" and reason == "MATCHING_DECLARATIONS"
                and prior_complete and current_complete and not context_changed and not guidance_changed):
            decision_change = "UNCHANGED" if before["status"] == after["status"] else "CHANGED"
        else:
            decision_change = "NOT_COMPARABLE"
        counts[change] += 1
        findings.append({"candidate_id": ident, "baseline_source_id": previous_source, "current_source_id": current_source,
                         "presence": presence, "change": change, "comparison_reason": reason,
                         "baseline_asset": before["asset"] if before else None, "current_asset": after["asset"] if after else None,
                         "baseline_weakness": before["weakness"] if before else None, "current_weakness": after["weakness"] if after else None,
                         "baseline_status": before["status"] if before else None, "current_status": after["status"] if after else None,
                         "baseline_review_complete": prior_complete, "current_review_complete": current_complete,
                         "decision_change": decision_change,
                         **({"review_context_changed": context_changed}
                            if before_context is not None or after_context is not None else {}),
                         **({"framework_guidance_changed": guidance_changed}
                            if before_guidance is not None or after_guidance is not None else {}),
                         "remediation_status": "NOT_VERIFIED"})
    warnings = (baseline.report["has_warnings"] or current.report["has_warnings"]
                or any(s["comparison_state"] != "MATCHING_DECLARATIONS" or s["observation_order"] == "UNKNOWN"
                       or s["same_input_bytes"] is True for s in sources.values())
                or counts["COMPARISON_UNAVAILABLE"] > 0
                or any(f["baseline_review_complete"] is False or f["current_review_complete"] is False
                       or f.get("review_context_changed") is True or f.get("framework_guidance_changed") is True
                       for f in findings))

    def reference(snapshot: Snapshot) -> dict:
        return {"round_id": snapshot.report["round_id"], "manifest_hmac_sha256": snapshot.report["manifest_hmac_sha256"],
                "report_hmac_sha256": snapshot.report["report_hmac_sha256"],
                "review_mode": "HOSTED" if "execution" in snapshot.report else "MANUAL",
                "has_warnings": snapshot.report["has_warnings"]}
    report = {"schema_version": COMPARISON_SCHEMA, "assessment_id": baseline.report["assessment_id"],
              "policy_version": POLICY_VERSION, "baseline": reference(baseline), "current": reference(current),
              "coverage": "NOT_ATTESTED", "provenance_verified": False, "has_warnings": bool(warnings),
              "counts": {"baseline_candidates": len(baseline.findings), "current_candidates": len(current.findings),
                         "changes": {change: counts[change] for change in CHANGES}, "verified_remediations": 0},
              "sources": list(sources.values()), "findings": findings}
    report["comparison_hmac_sha256"] = keyed_digest(key, b"assessment-comparison/1", canonical_json(report))
    return report


def render_comparison_markdown(report: dict) -> str:
    lines = [f"# MAGI retest comparison: `{report['assessment_id']}`", "",
             f"Baseline `{report['baseline']['round_id']}` ({report['baseline']['review_mode']}) → "
             f"current `{report['current']['round_id']}` ({report['current']['review_mode']})", "",
             f"Input/review warnings: {'yes' if report['has_warnings'] else 'no'}", "",
             "**Coverage NOT_ATTESTED. No verified remediation. A missing observation is not proof of a fix.**", "",
             "| Candidate change | Count |", "| --- | ---: |"]
    lines.extend(f"| {label} | {count} |" for label, count in report["counts"]["changes"].items())
    lines.extend(["", "## Source comparison", "", "| Source | Baseline / current import | Context | Observation order | Same input bytes |",
                  "| --- | --- | --- | --- | --- |"])
    lines.extend(f"| `{s['source_id']}` | {s['baseline_state'] or '—'} / {s['current_state'] or '—'} | "
                 f"{s['comparison_state']} | {s['observation_order']} | "
                 f"{('yes' if s['same_input_bytes'] else 'no') if s['same_input_bytes'] is not None else '—'} |"
                 for s in report["sources"])
    lines.extend(["", "## Candidate history", "", "| Candidate | Asset / weakness | Change | Baseline status | Current status | Decision change |",
                  "| --- | --- | --- | --- | --- | --- |"])
    lines.extend(f"| `{f['candidate_id']}` | `{f['current_asset'] or f['baseline_asset']}` / `{f['current_weakness'] or f['baseline_weakness']}` | {f['change']} | {f['baseline_status'] or '—'} | {f['current_status'] or '—'} | {f['decision_change']} |"
                 for f in report["findings"])
    if any(f.get("framework_guidance_changed") for f in report["findings"]):
        lines.extend(["", "Framework review guidance changed; affected decisions are not comparable."])
    if any(f.get("review_context_changed") for f in report["findings"]):
        lines.extend(["", "Some candidate review contexts changed; their decision changes are not comparable."])
    if not report["findings"]:
        lines.append("| (none) | — | — | — | — | — |")
    return "\n".join(lines) + "\n"
