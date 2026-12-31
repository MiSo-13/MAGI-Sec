"""Explicitly bounded hosted review of verified assessment requests.

An automatic pass is separate from the manual verdict directory. No raw
provider responses, project files, or scanner commands are persisted/launched.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import time

from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.execution import (
    Client, ParticipantConfig, SessionResult, run_independent_review,
)
from magi_sec.application.review import ReviewRequest, collect_review
from magi_sec.domain.models import AssessmentState, ConsensusDecision, ParticipantRole

from .assessment_workspace import PreparedAssessment, build_assessment_report
from .local_cli import LocalCLIAdapter

DEFAULT_MAX_SESSIONS = 24
MAX_SESSIONS = 300
DEFAULT_MAX_SECONDS = 600
MAX_SECONDS = 3600


@dataclass(frozen=True, slots=True)
class BatchPlan:
    candidate_ids: tuple[str, ...]
    max_sessions: int
    max_seconds: int
    session_timeout: int

    @property
    def planned_sessions(self) -> int:
        return len(self.candidate_ids) * len(ParticipantRole)


def plan_batch(
    prepared: PreparedAssessment, *, candidate_ids: Sequence[str] | None,
    all_candidates: bool, max_sessions: int, max_seconds: int, session_timeout: int,
) -> BatchPlan:
    """Select whole three-role groups; reject over-budget plans, never truncate."""
    if (
        type(max_sessions) is not int or not 3 <= max_sessions <= MAX_SESSIONS
        or type(max_seconds) is not int or not 1 <= max_seconds <= MAX_SECONDS
        or type(session_timeout) is not int or not 1 <= session_timeout <= 300
    ):
        raise DetectorInputError("invalid hosted assessment budget")
    if all_candidates == bool(candidate_ids):
        raise DetectorInputError("select all candidates or explicit candidate IDs")
    available = tuple(request.candidate.candidate_id for _, request in prepared.requests)
    if all_candidates:
        selected = available
    else:
        chosen = set(candidate_ids or ())
        if len(chosen) != len(candidate_ids or ()) or not chosen <= set(available):
            raise DetectorInputError("unknown or duplicate assessment candidate selection")
        selected = tuple(ident for ident in available if ident in chosen)
    plan = BatchPlan(selected, max_sessions, max_seconds, session_timeout)
    if plan.planned_sessions > max_sessions:
        raise DetectorInputError("planned sessions exceed budget; select fewer candidates or raise max-sessions")
    return plan


def preview_batch(
    prepared: PreparedAssessment, plan: BatchPlan,
    configs: Mapping[ParticipantRole, ParticipantConfig],
) -> dict:
    return {
        "schema_version": "magi-assessment-execution-plan/1",
        "assessment_id": prepared.manifest["assessment_id"],
        "manifest_hmac_sha256": prepared.manifest["manifest_hmac_sha256"],
        "candidate_ids": list(plan.candidate_ids),
        "selected_candidates": len(plan.candidate_ids),
        "total_candidates": len(prepared.requests),
        "planned_sessions": plan.planned_sessions,
        "max_sessions": plan.max_sessions,
        "max_seconds": plan.max_seconds,
        "session_timeout": plan.session_timeout,
        "roles": {
            role.value: {"client": configs[role].client.value, "requested_model": configs[role].model}
            for role in ParticipantRole
        },
        "transfer": "normalized_request_metadata_only",
        "provider_network": "shared_host_network",
        "billing_limit_enforced": False,
        "source_warnings": prepared.manifest["has_warnings"],
    }


def run_batch(
    prepared: PreparedAssessment, key: bytes, plan: BatchPlan,
    configs: Mapping[ParticipantRole, ParticipantConfig],
    executables: Mapping[Client, str | None], *, allow_provider_transfer: bool,
) -> dict:
    """Run selected requests sequentially, without retries or peer verdicts."""
    if allow_provider_transfer is not True:
        raise DetectorInputError("hosted assessment requires explicit provider transfer consent")
    # Revalidate even if a Python caller constructs a BatchPlan directly.
    verified_plan = plan_batch(
        prepared, candidate_ids=plan.candidate_ids or None,
        all_candidates=not plan.candidate_ids,
        max_sessions=plan.max_sessions, max_seconds=plan.max_seconds,
        session_timeout=plan.session_timeout,
    )
    if plan != verified_plan:
        raise DetectorInputError("invalid hosted assessment selection")
    if (
        set(configs) != set(ParticipantRole)
        or any(not isinstance(role, ParticipantRole) for role in configs)
        or any(not isinstance(config, ParticipantConfig) for config in configs.values())
    ):
        raise DetectorInputError("invalid hosted participant configuration")
    selected = set(plan.candidate_ids)
    started = time.monotonic()
    deadline = started + plan.max_seconds
    adapters = {
        client: LocalCLIAdapter(
            client, executable=executables.get(client), timeout=plan.session_timeout,
            allow_provider_transfer=True, deadline=deadline,
        )
        for client in {config.client for config in configs.values()}
    } if selected else {}
    dispatched = 0
    stop_reason = "NONE"

    def stop() -> SessionResult | None:
        nonlocal stop_reason
        if stop_reason == "CANCELLED":
            return SessionResult(AssessmentState.CANCELLED, diagnostic="batch_cancelled")
        if stop_reason == "DEADLINE" or time.monotonic() >= deadline:
            stop_reason = "DEADLINE"
            return SessionResult(AssessmentState.TIMEOUT, diagnostic="batch_deadline")
        return None

    def review(request: ReviewRequest) -> tuple[ConsensusDecision, dict, dict]:
        nonlocal dispatched, stop_reason
        if request.candidate.candidate_id not in selected:
            return collect_review(request, {}), {}, {"selected": False, "sessions": []}
        result = run_independent_review(request, configs, adapters, stop=stop)
        sessions = []
        for session in result.sessions:
            dispatched += int(session.dispatched)
            if session.state is AssessmentState.CANCELLED:
                stop_reason = "CANCELLED"
            elif (session.diagnostic == "batch_deadline" or (
                session.state is AssessmentState.TIMEOUT and time.monotonic() >= deadline
            )) and stop_reason != "CANCELLED":
                stop_reason = "DEADLINE"
            # Provider/model are operator-selected, version and diagnostic
            # come from the trusted adapter, not from the model verdict.
            sessions.append({
                "role": session.role.value,
                "client": session.client.value,
                "requested_model": session.requested_model,
                "client_version": session.client_version,
                "state": session.state.value,
                "diagnostic": session.diagnostic,
                "dispatched": session.dispatched,
            })
        return result.decision, {}, {"selected": True, "sessions": sessions}

    report = build_assessment_report(prepared, key, review)
    report["execution"] = {
        **preview_batch(prepared, plan, configs),
        "mode": "isolated_cli_batch",
        "dispatched_sessions": dispatched,
        "stop_reason": stop_reason,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "raw_responses_retained": False,
        "manual_verdicts_used": False,
    }
    return report
