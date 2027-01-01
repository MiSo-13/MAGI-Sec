"""Pure organizational gate: never changes a consensus or grants authority."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta

from .models import AssessmentState

STATUSES = ("POTENTIAL", "INCONCLUSIVE", "UNVERIFIED")


def evaluate_project_policy(
    policy: dict, sources: dict, contexts: dict, findings: dict,
    severities: dict[str, tuple[str, ...]], *, report_warnings: bool,
    interrupted: bool, evaluated_at: datetime,
) -> dict:
    """Evaluate validated, bounded metadata; no I/O, execution or mutations."""
    violations = []
    if report_warnings:
        violations.append({"reason": "REPORT_WARNINGS"})
    if interrupted:
        violations.append({"reason": "ASSESSMENT_INTERRUPTED"})

    for requirement in sorted(policy["required_sources"], key=lambda row: row["source_id"]):
        ident = requirement["source_id"]
        source = sources.get(ident)
        reasons = []
        if source is None:
            reasons.append("REQUIRED_SOURCE_MISSING")
        elif source["tool"] != requirement["tool"]:
            reasons.append("REQUIRED_TOOL_MISMATCH")
        elif source["state"] != "IMPORTED":
            reasons.append("REQUIRED_SOURCE_INCOMPLETE")
        else:
            context = contexts[ident]
            if source["scope_id"] != requirement["scope_id"]:
                reasons.append("REQUIRED_SCOPE_MISMATCH")
            for field in ("scope_hmac_sha256", "engine_version", "rules_version", "format_version"):
                if field in requirement and requirement[field] != context[field]:
                    reasons.append("REQUIRED_CONTEXT_MISMATCH:" + field)
            if "max_age_hours" in requirement:
                observed = context["observed_at"]
                if observed is None:
                    reasons.append("SOURCE_OBSERVATION_UNKNOWN")
                else:
                    age = evaluated_at - datetime.fromisoformat(observed)
                    if age < timedelta(0):
                        reasons.append("SOURCE_OBSERVATION_IN_FUTURE")
                    elif age > timedelta(hours=requirement["max_age_hours"]):
                        reasons.append("SOURCE_OBSERVATION_STALE")
        violations.extend({"reason": reason, "source_id": ident} for reason in reasons)

    exceptions = {row["candidate_id"]: row for row in policy["exceptions"]}
    counts, effective = Counter(), Counter()
    results = []
    for ident, finding in sorted(findings.items()):
        source_id, status = finding["source_id"], finding["status"]
        tool = sources[source_id]["tool"]
        counts[status] += 1
        complete = all(p["state"] == AssessmentState.COMPLETED.value for p in finding["participants"])
        if not complete:
            violations.append({"reason": "INCOMPLETE_REVIEW", "candidate_id": ident})
        labels = severities[ident]
        blocked = policy["blocked_severities"].get(tool, ())
        matches = sorted(set(labels) & set(blocked))
        # Unknown severity cannot silently pass a configured severity gate.
        unknown = tool in policy["blocked_severities"] and (not labels or "unknown" in labels)
        exception = exceptions.get(ident)
        exception_state = "NONE"
        if exception is not None:
            if exception["source_id"] != source_id:
                exception_state = "SOURCE_MISMATCH"
            elif datetime.fromisoformat(exception["expires_at"]) <= evaluated_at:
                exception_state = "EXPIRED"
            else:
                exception_state = "ACTIVE"
        if exception_state != "ACTIVE":
            effective[status] += 1
            if matches or unknown:
                violations.append({"reason": "REPORTED_SEVERITY_BLOCKED", "candidate_id": ident})
        results.append({
            "candidate_id": ident, "source_id": source_id, "tool": tool, "status": status,
            "review_complete": complete, "reported_severities": list(labels),
            "blocked_severity_matches": matches, "severity_unknown": unknown,
            "exception_state": exception_state,
            **({"exception_reference": exception["reference"], "exception_expires_at": exception["expires_at"]}
               if exception is not None else {}),
        })
    for status in STATUSES:
        limit = policy["max_status_counts"][status]
        if effective[status] > limit:
            violations.append({"reason": "STATUS_LIMIT_EXCEEDED", "status": status,
                               "count": effective[status], "limit": limit})
    return {
        "decision": "POLICY_BLOCKED" if violations else "POLICY_MET",
        "violations": violations,
        "status_counts": {status: counts[status] for status in STATUSES},
        "effective_status_counts": {status: effective[status] for status in STATUSES},
        "findings": results,
        "unobserved_exception_ids": sorted(exceptions.keys() - findings.keys()),
    }
