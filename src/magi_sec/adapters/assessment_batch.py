"""Explicitly bounded hosted review of verified detector assessment requests."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from magi_sec.application.execution import Client, ParticipantConfig
from magi_sec.domain.models import ParticipantRole

from .assessment_workspace import PreparedAssessment, build_assessment_report, seal_assessment_report
from .hosted_batch import (
    BatchPlan, DEFAULT_MAX_SESSIONS, DEFAULT_MAX_SECONDS, MAX_SESSIONS, MAX_SECONDS,
    HostedBatch, plan_selection, preview_selection,
)
from .local_cli import LocalCLIAdapter


def plan_batch(
    prepared: PreparedAssessment, *, candidate_ids: Sequence[str] | None,
    all_candidates: bool, max_sessions: int, max_seconds: int, session_timeout: int,
) -> BatchPlan:
    return plan_selection(
        tuple(request.candidate.candidate_id for _, request in prepared.requests),
        candidate_ids=candidate_ids, all_candidates=all_candidates, max_sessions=max_sessions,
        max_seconds=max_seconds, session_timeout=session_timeout,
    )


def preview_batch(
    prepared: PreparedAssessment, plan: BatchPlan,
    configs: Mapping[ParticipantRole, ParticipantConfig],
) -> dict:
    return {
        "schema_version": "magi-assessment-execution-plan/1",
        "assessment_id": prepared.manifest["assessment_id"],
        "manifest_hmac_sha256": prepared.manifest["manifest_hmac_sha256"],
        **preview_selection(tuple(request.candidate.candidate_id for _, request in prepared.requests), plan, configs),
        "source_warnings": prepared.manifest["has_warnings"],
    }


def run_batch(
    prepared: PreparedAssessment, key: bytes, plan: BatchPlan,
    configs: Mapping[ParticipantRole, ParticipantConfig],
    executables: Mapping[Client, str | None], *, allow_provider_transfer: bool,
) -> dict:
    """Run selected requests sequentially, without retries or peer verdicts."""
    batch = HostedBatch(
        tuple(request for _, request in prepared.requests), plan, configs, executables,
        allow_provider_transfer=allow_provider_transfer, adapter_factory=LocalCLIAdapter,
    )
    report = build_assessment_report(prepared, key, batch.review)
    report["execution"] = {**preview_batch(prepared, plan, configs), **batch.summary()}
    return seal_assessment_report(report, key)
