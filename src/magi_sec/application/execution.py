"""Run initial participant sessions independently, then evaluate consensus."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
import re
from typing import Protocol
from uuid import uuid4

from magi_sec.domain.consensus import evaluate_consensus
from magi_sec.domain.models import (
    AssessmentState, ConsensusDecision, ParticipantAssessment, ParticipantRole,
)

from .review import (
    ReviewInputError, ReviewRequest, parse_verdict,
)


class Client(StrEnum):
    CODEX = "codex"
    CLAUDE = "claude"


@dataclass(frozen=True, slots=True)
class ParticipantConfig:
    client: Client
    model: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.client, Client):
            raise ValueError("unknown client")
        if self.model is not None and (
            not isinstance(self.model, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", self.model)
        ):
            raise ValueError("invalid model identifier")


@dataclass(frozen=True, slots=True)
class SessionResult:
    state: AssessmentState
    client_version: str | None = None
    verdict: bytes | None = None
    diagnostic: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.state, AssessmentState):
            raise ValueError("unknown session state")
        if (self.state is AssessmentState.COMPLETED and not isinstance(self.verdict, bytes)) or (
            self.state is not AssessmentState.COMPLETED and self.verdict is not None
        ):
            raise ValueError("only completed sessions may return verdict bytes")


class ParticipantAdapter(Protocol):
    def run(
        self, request: ReviewRequest, role: ParticipantRole, run_id: str,
        config: ParticipantConfig,
    ) -> SessionResult: ...


@dataclass(frozen=True, slots=True)
class SessionSummary:
    role: ParticipantRole
    run_id: str
    client: Client
    requested_model: str | None
    client_version: str | None
    state: AssessmentState
    diagnostic: str | None
    dispatched: bool = False
    reused: bool = False


@dataclass(frozen=True, slots=True)
class ExecutionReport:
    decision: ConsensusDecision
    sessions: tuple[SessionSummary, ...]


class ReviewCheckpoint(Protocol):
    """Trusted local lifecycle hooks; failures must abort before more dispatch."""

    def reuse(self, request: ReviewRequest, role: ParticipantRole,
              config: ParticipantConfig) -> ParticipantAssessment | None: ...

    def can_dispatch(self, request: ReviewRequest, role: ParticipantRole) -> bool: ...

    def begin(self, request: ReviewRequest, role: ParticipantRole, run_id: str) -> None: ...

    def finish(self, request: ReviewRequest, assessment: ParticipantAssessment) -> None: ...


def run_independent_review(
    request: ReviewRequest,
    configs: Mapping[ParticipantRole, ParticipantConfig],
    adapters: Mapping[Client, ParticipantAdapter],
    *, stop: Callable[[], SessionResult | None] | None = None,
    checkpoint: ReviewCheckpoint | None = None,
) -> ExecutionReport:
    """Invoke exactly one session per configured role; never share verdicts.

    Adapters are responsible for execution isolation. Missing and unsuccessful
    sessions remain explicit non-votes. Provider/model claims from the model
    are discarded; actual requested configuration is separate metadata.
    """
    if (
        len(configs) != len(ParticipantRole)
        or any(not isinstance(role, ParticipantRole) for role in configs)
        or set(configs) != set(ParticipantRole)
        or any(not isinstance(config, ParticipantConfig) for config in configs.values())
    ):
        raise ValueError("exactly three participant configurations are required")

    assessments: list[ParticipantAssessment] = []
    cancelled = False
    summaries: list[SessionSummary] = []
    for role in ParticipantRole:
        config = configs[role]
        if checkpoint is not None:
            reused = checkpoint.reuse(request, role, config)
            if reused is not None:
                assessments.append(reused)
                summaries.append(SessionSummary(
                    role, reused.run_id, config.client, config.model, None,
                    AssessmentState.COMPLETED, None, reused=True,
                ))
                continue
        run_id = f"{role.value}-{uuid4().hex}"
        adapter = adapters.get(config.client)
        dispatched = False
        stopped = stop() if stop is not None and not cancelled else None
        if cancelled:
            result = SessionResult(AssessmentState.CANCELLED, diagnostic="cancelled_before_launch")
        elif stopped is not None:
            result = stopped
        elif checkpoint is not None and not checkpoint.can_dispatch(request, role):
            result = SessionResult(AssessmentState.UNAVAILABLE, diagnostic="checkpoint_attempt_limit")
        elif adapter is None:
            result = SessionResult(AssessmentState.UNAVAILABLE, diagnostic="client_unavailable")
        else:
            if checkpoint is not None:
                checkpoint.begin(request, role, run_id)
            try:
                dispatched = True
                result = adapter.run(request, role, run_id, config)
                if not isinstance(result, SessionResult):
                    raise ValueError("invalid adapter result")
            except KeyboardInterrupt:
                cancelled = True
                result = SessionResult(AssessmentState.CANCELLED, diagnostic="cancelled")
            except Exception:
                # No raw adapter exception in a potentially public report.
                result = SessionResult(AssessmentState.FAILED, diagnostic="adapter_failure")
        state, diagnostic = result.state, result.diagnostic
        if state is AssessmentState.CANCELLED:
            cancelled = True
        if state is AssessmentState.COMPLETED:
            try:
                assert result.verdict is not None
                assessment = parse_verdict(result.verdict, request, role)
                if assessment.run_id != run_id:
                    raise ReviewInputError("participant session identity mismatch")
                assessments.append(replace(assessment, provider=config.client.value, model_version=None))
            except ReviewInputError:
                state = AssessmentState.INVALID
                diagnostic = "invalid_verdict"
        if state is not AssessmentState.COMPLETED:
            assessments.append(ParticipantAssessment(
                scope_id=request.candidate.scope_id,
                candidate_id=request.candidate.candidate_id,
                round_id=request.round_id,
                role=role, run_id=run_id, state=state,
                rationale="Participant session did not return a valid verdict.",
                provider=config.client.value,
            ))
        if checkpoint is not None and dispatched:
            checkpoint.finish(request, assessments[-1])
        summaries.append(SessionSummary(
            role, run_id, config.client, config.model, result.client_version, state, diagnostic, dispatched,
        ))

    decision = evaluate_consensus(
        request.candidate, request.round_id, assessments, request.observations,
    )
    return ExecutionReport(decision, tuple(summaries))
