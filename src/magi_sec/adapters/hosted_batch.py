"""Shared bounded orchestration for explicitly approved, verified requests."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import time

from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.execution import (
    Client, ParticipantAdapter, ParticipantConfig, ReviewCheckpoint, SessionResult, run_independent_review,
)
from magi_sec.application.review import ReviewRequest, collect_review
from magi_sec.domain.models import AssessmentState, ConsensusDecision, ParticipantRole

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


class ReviewSelectionError(DetectorInputError):
    """A verified inventory needs a different explicit selection or session budget."""


def validate_batch_budget(max_sessions: int, max_seconds: int, session_timeout: int) -> None:
    if (
        type(max_sessions) is not int or not 3 <= max_sessions <= MAX_SESSIONS
        or type(max_seconds) is not int or not 1 <= max_seconds <= MAX_SECONDS
        or type(session_timeout) is not int or not 1 <= session_timeout <= 300
    ):
        raise DetectorInputError("invalid hosted assessment budget")


def plan_selection(
    available: Sequence[str], *, candidate_ids: Sequence[str] | None,
    all_candidates: bool, max_sessions: int, max_seconds: int, session_timeout: int,
) -> BatchPlan:
    """Select complete three-role groups; never silently truncate."""
    validate_batch_budget(max_sessions, max_seconds, session_timeout)
    if len(set(available)) != len(available):
        raise DetectorInputError("duplicate prepared candidate identity")
    if all_candidates == bool(candidate_ids):
        raise ReviewSelectionError("select all candidates or explicit candidate IDs")
    if all_candidates:
        selected = tuple(available)
    else:
        chosen = set(candidate_ids or ())
        if len(chosen) != len(candidate_ids or ()) or not chosen <= set(available):
            raise ReviewSelectionError("unknown or duplicate assessment candidate selection")
        selected = tuple(ident for ident in available if ident in chosen)
    plan = BatchPlan(selected, max_sessions, max_seconds, session_timeout)
    if plan.planned_sessions > max_sessions:
        raise ReviewSelectionError("planned sessions exceed budget; select fewer candidates or raise max-sessions")
    return plan


def _validate_plan(
    available: Sequence[str], plan: BatchPlan, configs: Mapping[ParticipantRole, ParticipantConfig],
) -> None:
    verified = plan_selection(
        available, candidate_ids=plan.candidate_ids or None,
        all_candidates=not plan.candidate_ids, max_sessions=plan.max_sessions,
        max_seconds=plan.max_seconds, session_timeout=plan.session_timeout,
    )
    if verified != plan:
        raise DetectorInputError("invalid hosted assessment selection")
    if (
        set(configs) != set(ParticipantRole)
        or any(not isinstance(role, ParticipantRole) for role in configs)
        or any(not isinstance(config, ParticipantConfig) for config in configs.values())
    ):
        raise DetectorInputError("invalid hosted participant configuration")


def preview_selection(
    available: Sequence[str], plan: BatchPlan, configs: Mapping[ParticipantRole, ParticipantConfig],
) -> dict:
    _validate_plan(available, plan, configs)
    return {
        "candidate_ids": list(plan.candidate_ids),
        "selected_candidates": len(plan.candidate_ids),
        "total_candidates": len(available),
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
    }


class HostedBatch:
    """One session per prepared candidate/role, with shared cancellation/deadline.

    Callers must perform their workspace-specific integrity/authority checks
    before instantiating this runner. It never reads review files or confers
    trusted evidence/coverage. Only the exact prepared requests may be reviewed.
    """

    def __init__(
        self, requests: Sequence[ReviewRequest], plan: BatchPlan,
        configs: Mapping[ParticipantRole, ParticipantConfig], executables: Mapping[Client, str | None],
        *, allow_provider_transfer: bool, adapter_factory: Callable[..., ParticipantAdapter],
        checkpoint: ReviewCheckpoint | None = None,
    ) -> None:
        if allow_provider_transfer is not True:
            raise DetectorInputError("hosted assessment requires explicit provider transfer consent")
        available = tuple(request.candidate.candidate_id for request in requests)
        _validate_plan(available, plan, configs)
        self._requests = dict(zip(available, requests, strict=True))
        self._selected = frozenset(plan.candidate_ids)
        self._visited: set[str] = set()
        self._configs = dict(configs)
        self._checkpoint = checkpoint
        self._started = time.monotonic()
        self._deadline = self._started + plan.max_seconds
        clients = {configs[role].client for request in requests
                   if request.candidate.candidate_id in self._selected
                   for role in ParticipantRole
                   if checkpoint is None or checkpoint.can_dispatch(request, role)}
        self._adapters = {
            client: adapter_factory(
                client, executable=executables.get(client), timeout=plan.session_timeout,
                allow_provider_transfer=True, deadline=self._deadline,
            )
            for client in clients
        }
        self._dispatched = 0
        self._stop_reason = "NONE"

    def _stop(self) -> SessionResult | None:
        if self._stop_reason == "CANCELLED":
            return SessionResult(AssessmentState.CANCELLED, diagnostic="batch_cancelled")
        if self._stop_reason == "DEADLINE" or time.monotonic() >= self._deadline:
            self._stop_reason = "DEADLINE"
            return SessionResult(AssessmentState.TIMEOUT, diagnostic="batch_deadline")
        return None

    def review(self, request: ReviewRequest) -> tuple[ConsensusDecision, dict, dict]:
        ident = request.candidate.candidate_id
        if ident in self._visited or self._requests.get(ident) != request:
            raise DetectorInputError("unknown, changed, or repeated hosted review request")
        self._visited.add(ident)
        if ident not in self._selected:
            return collect_review(request, {}), {}, {"selected": False, "sessions": []}
        result = run_independent_review(request, self._configs, self._adapters, stop=self._stop, checkpoint=self._checkpoint)
        sessions = []
        for session in result.sessions:
            self._dispatched += int(session.dispatched)
            if session.state is AssessmentState.CANCELLED:
                self._stop_reason = "CANCELLED"
            elif (session.diagnostic == "batch_deadline" or (
                session.state is AssessmentState.TIMEOUT and time.monotonic() >= self._deadline
            )) and self._stop_reason != "CANCELLED":
                self._stop_reason = "DEADLINE"
            sessions.append({
                "role": session.role.value,
                "client": session.client.value,
                "requested_model": session.requested_model,
                "client_version": session.client_version,
                "state": session.state.value,
                "diagnostic": session.diagnostic,
                "dispatched": session.dispatched,
                **({"reused": session.reused} if self._checkpoint is not None else {}),
            })
        return result.decision, {}, {"selected": True, "sessions": sessions}

    def summary(self) -> dict:
        return {
            "mode": "isolated_cli_batch",
            "dispatched_sessions": self._dispatched,
            "stop_reason": self._stop_reason,
            "elapsed_seconds": round(time.monotonic() - self._started, 3),
            "raw_responses_retained": False,
            "manual_verdicts_used": False,
        }
