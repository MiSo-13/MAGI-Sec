"""Sanitized hosted status from a sealed report, never from a live checkpoint."""

from __future__ import annotations

from collections import Counter

from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.recovery import incomplete_role_action
from magi_sec.domain.models import AssessmentState, ParticipantRole


def _invalid() -> DetectorInputError:
    return DetectorInputError("invalid hosted assessment recovery inventory")


def _role_action(state: str, dispatched: bool, diagnostic: object) -> str:
    """Fixed guidance; never echo provider or adapter diagnostic strings."""
    if not dispatched:
        if diagnostic == "checkpoint_attempt_limit":
            return "CHECKPOINT_ATTEMPT_LIMIT"
        if diagnostic in ("batch_deadline", "batch_cancelled", "cancelled_before_launch"):
            return "REVIEW_BATCH_INTERRUPTION"
        return "REVIEW_UNDISPATCHED_ROLE"
    return incomplete_role_action(AssessmentState(state))


def hosted_recovery_status(report: dict, execution: dict) -> tuple[dict, dict[str, dict]]:
    """Cross-check selection and session inventory before projecting recovery hints.

    The saved report's checkpoint summary is historical. It is not a current
    checkpoint read, approval, or promise that any role can be dispatched.
    """
    findings = report["findings"]
    available = {finding["candidate_id"] for finding in findings}
    selected = execution.get("candidate_ids")
    if (not isinstance(selected, list)
            or any(not isinstance(ident, str) or ident not in available for ident in selected)
            or len(set(selected)) != len(selected)):
        raise _invalid()
    selected_ids = set(selected)
    expected = {"selected_candidates": len(selected), "total_candidates": len(findings),
                "planned_sessions": len(selected) * len(ParticipantRole)}
    if "unselected_candidates" in execution:
        expected["unselected_candidates"] = len(findings) - len(selected)
    if any(type(execution.get(field)) is not int or execution[field] != count for field, count in expected.items()):
        raise _invalid()
    if selected != [finding["candidate_id"] for finding in findings if finding["candidate_id"] in selected_ids]:
        raise _invalid()
    checkpoint_recorded = "checkpoint" in execution
    checkpoint = execution.get("checkpoint")
    if checkpoint_recorded and not isinstance(checkpoint, dict):
        raise _invalid()

    counts: Counter[str] = Counter()
    actions: dict[str, dict] = {}
    for finding in findings:
        ident = finding["candidate_id"]
        metadata = finding.get("execution")
        if not isinstance(metadata, dict) or metadata.get("selected") is not (ident in selected_ids):
            raise _invalid()
        sessions = metadata.get("sessions")
        participants = {row["role"]: row["state"] for row in finding["participants"]}
        if not isinstance(sessions, list):
            raise _invalid()
        if ident not in selected_ids:
            if sessions or any(state != AssessmentState.UNAVAILABLE.value for state in participants.values()):
                raise _invalid()
            counts["unselected_candidates"] += 1
            actions[ident] = {
                "selection": "NOT_SELECTED", "roles": {},
                "next_action": "REVIEW_SCOPE_BEFORE_NEW_SELECTION",
            }
            continue
        if len(sessions) != len(ParticipantRole):
            raise _invalid()
        seen: set[str] = set()
        incomplete: dict[str, dict] = {}
        for session in sessions:
            if not isinstance(session, dict):
                raise _invalid()
            role = session.get("role")
            if not isinstance(role, str) or role not in participants or role in seen:
                raise _invalid()
            seen.add(role)
            state = participants[role]
            dispatched = session.get("dispatched")
            reused = session.get("reused", False)
            if (session.get("state") != state or type(dispatched) is not bool or type(reused) is not bool
                    or (reused and (not checkpoint_recorded or dispatched or state != AssessmentState.COMPLETED.value))
                    or (state == AssessmentState.COMPLETED.value and not (dispatched or reused))):
                raise _invalid()
            counts["dispatched_sessions"] += int(dispatched)
            counts["reused_roles"] += int(reused)
            if state != AssessmentState.COMPLETED.value:
                if dispatched:
                    counts["dispatched_incomplete_roles"] += 1
                else:
                    counts["undispatched_incomplete_roles"] += 1
                action = _role_action(state, dispatched, session.get("diagnostic"))
                if action == "CHECKPOINT_ATTEMPT_LIMIT":
                    if not checkpoint_recorded:
                        raise _invalid()
                    counts["reported_attempt_limit_roles"] += 1
                incomplete[role] = {"adapter_dispatched": dispatched, "next_action": action}
        if incomplete:
            counts["selected_incomplete_candidates"] += 1
            counts["selected_incomplete_roles"] += len(incomplete)
            actions[ident] = {"selection": "SELECTED", "roles": incomplete}
        else:
            counts["selected_completed_candidates"] += 1

    if (type(execution.get("dispatched_sessions")) is not int
            or execution["dispatched_sessions"] != counts["dispatched_sessions"]):
        raise _invalid()
    if checkpoint_recorded and (type(checkpoint.get("reused_roles")) is not int
                                or checkpoint["reused_roles"] != counts["reused_roles"]):
        raise _invalid()

    if counts["selected_incomplete_candidates"]:
        next_action = ("INSPECT_CURRENT_CHECKPOINT_DRY_RUN" if checkpoint_recorded
                       else "REVIEW_FAILURES_BEFORE_NEW_INDEPENDENT_ROUND")
    elif counts["unselected_candidates"]:
        next_action = "REVIEW_UNSELECTED_COVERAGE_SEPARATELY"
    elif not findings:
        next_action = "INSPECT_OBSERVATION_COVERAGE"
    else:
        next_action = "INSPECT_COMPLETED_SELECTION"
    return {
        "selected_candidates": len(selected),
        "selected_completed_candidates": counts["selected_completed_candidates"],
        "selected_incomplete_candidates": counts["selected_incomplete_candidates"],
        "unselected_candidates": counts["unselected_candidates"],
        "selected_incomplete_roles": counts["selected_incomplete_roles"],
        "dispatched_incomplete_roles": counts["dispatched_incomplete_roles"],
        "undispatched_incomplete_roles": counts["undispatched_incomplete_roles"],
        "reported_attempt_limit_roles": counts["reported_attempt_limit_roles"],
        "dispatched_sessions": counts["dispatched_sessions"],
        "reused_roles": counts["reused_roles"],
        "checkpoint_state": "REPORT_SNAPSHOT_ONLY" if checkpoint_recorded else "NOT_RECORDED",
        "resume_authorized": False,
        "next_action": next_action,
    }, actions
