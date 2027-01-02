"""Explicitly bounded hosted review of verified detector assessment requests."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from collections import Counter
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path

from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.execution import Client, ParticipantConfig
from magi_sec.application.framework_guidance import require_guidance_approval
from magi_sec.application.review import ReviewRequest
from magi_sec.application.review_profiles import PROFILES
from magi_sec.domain.models import ParticipantRole

from .assessment_checkpoint import AssessmentCheckpoint
from .assessment_workspace import PreparedAssessment, build_assessment_report, seal_assessment_report
from .hosted_batch import (
    BatchPlan, DEFAULT_MAX_SESSIONS, DEFAULT_MAX_SECONDS, MAX_SESSIONS, MAX_SECONDS,
    HostedBatch, plan_selection, preview_selection,
)
from .local_cli import LocalCLIAdapter
from .prompt_workload import PromptWorkload, dispatched_role_keys, measure_prompt_workload
from .review_profile_config import ProfileReference
from .source_review_context import SourceReviewAdapter, SourceReviewBinding, verify_binding
from .source_review_plan import SourceReviewPlan, encode_source_review_plan, load_source_review_plan


def plan_batch(
    prepared: PreparedAssessment, *, candidate_ids: Sequence[str] | None,
    all_candidates: bool, max_sessions: int, max_seconds: int, session_timeout: int,
) -> BatchPlan:
    return plan_selection(
        tuple(request.candidate.candidate_id for _, request in prepared.requests),
        candidate_ids=candidate_ids, all_candidates=all_candidates, max_sessions=max_sessions,
        max_seconds=max_seconds, session_timeout=session_timeout,
    )


def _validate_profile(profile: str | None, selection_strategy: str | None,
                      custom_profile: ProfileReference | None = None) -> None:
    if custom_profile is not None and (not isinstance(custom_profile, ProfileReference)
                                       or custom_profile.base_mode != profile):
        raise DetectorInputError("invalid review profile reference")
    if profile is not None and (profile not in PROFILES or selection_strategy not in (
        "NATIVE_LABEL_TRIAGE", "ALL_CANDIDATES", "EXPLICIT_CANDIDATES", "SEALED_SOURCE_PLAN",
    )):
        raise DetectorInputError("invalid review profile metadata")


def _profile_summary(prepared: PreparedAssessment, plan: BatchPlan, profile: str | None,
                     selection_strategy: str | None, custom_profile: ProfileReference | None) -> dict:
    _validate_profile(profile, selection_strategy, custom_profile)
    if profile is None:
        return {}
    selected = frozenset(plan.candidate_ids)
    totals = Counter(source_id for source_id, _ in prepared.requests)
    counts = Counter(source_id for source_id, request in prepared.requests
                     if request.candidate.candidate_id in selected)
    return {
        "review_profile": profile,
        **({"custom_profile": custom_profile.summary()} if custom_profile is not None else {}),
        "selection_strategy": selection_strategy,
        "unselected_candidates": len(prepared.requests) - len(selected),
        "source_selection": [
            {"source_id": source_id, "selected": counts[source_id], "total": totals[source_id]}
            for source_id in sorted(prepared.sources)
        ],
        "coverage": "NOT_ATTESTED",
    }


def preview_batch(
    prepared: PreparedAssessment, plan: BatchPlan,
    configs: Mapping[ParticipantRole, ParticipantConfig],
    *, source_review: SourceReviewBinding | None = None, source_plan: SourceReviewPlan | None = None,
    review_profile: str | None = None, selection_strategy: str | None = None,
    custom_profile: ProfileReference | None = None,
) -> dict:
    return {
        "schema_version": "magi-assessment-execution-plan/1",
        "assessment_id": prepared.manifest["assessment_id"],
        "manifest_hmac_sha256": prepared.manifest["manifest_hmac_sha256"],
        **preview_selection(tuple(request.candidate.candidate_id for _, request in prepared.requests), plan, configs),
        "source_warnings": prepared.manifest["has_warnings"],
        **_profile_summary(prepared, plan, review_profile, selection_strategy, custom_profile),
        **({"transfer": "normalized_request_and_approved_source_slices",
            "source_review": source_review.summary()} if source_review is not None else {}),
        **({"transfer": "normalized_request_and_approved_source_slices",
            "source_review_plan": source_plan.summary()} if source_plan is not None else {}),
    }


@dataclass(frozen=True, slots=True)
class MeasuredBatchPreview:
    """Keep the checkpoint-bound execution plan separate from derived accounting."""

    execution_plan: dict
    requests: tuple[ReviewRequest, ...]
    workload: PromptWorkload


def measure_batch_preview(
    prepared: PreparedAssessment, plan: BatchPlan,
    configs: Mapping[ParticipantRole, ParticipantConfig],
    *, source_review: SourceReviewBinding | None = None, source_plan: SourceReviewPlan | None = None,
    review_profile: str | None = None, selection_strategy: str | None = None,
    custom_profile: ProfileReference | None = None,
) -> MeasuredBatchPreview:
    """Produce the same canonical preview and workload for start, dry run and live execution."""
    preview = preview_batch(
        prepared, plan, configs, source_review=source_review, source_plan=source_plan,
        review_profile=review_profile, selection_strategy=selection_strategy, custom_profile=custom_profile,
    )
    requests = tuple(request for _, request in prepared.requests)
    workload = measure_prompt_workload(requests, plan.candidate_ids, configs, preview)
    return MeasuredBatchPreview(preview, requests, workload)


def run_batch(
    prepared: PreparedAssessment, key: bytes, plan: BatchPlan,
    configs: Mapping[ParticipantRole, ParticipantConfig],
    executables: Mapping[Client, str | None], *, allow_provider_transfer: bool,
    source_review: SourceReviewBinding | None = None, approved_context: str | None = None,
    approved_guidance: str | None = None,
    source_plan: SourceReviewPlan | None = None, approved_context_plan: str | None = None,
    review_profile: str | None = None, selection_strategy: str | None = None,
    custom_profile: ProfileReference | None = None,
    checkpoint_dir: Path | None = None, resume_checkpoint: bool = False,
    approved_checkpoint: str | None = None,
) -> dict:
    """Run selected requests sequentially, without retries or peer verdicts."""
    _validate_profile(review_profile, selection_strategy, custom_profile)
    require_guidance_approval(source_review.guidance if source_review is not None else None, approved_guidance)
    if source_plan is not None and (source_review is not None or approved_context is not None):
        raise DetectorInputError("choose either a single source context or a source review plan")
    if source_plan is not None:
        verified = load_source_review_plan(encode_source_review_plan(source_plan), prepared, key)
        if (verified != source_plan or source_plan.candidate_ids != plan.candidate_ids
                or approved_context_plan != source_plan.plan_hmac_sha256):
            raise DetectorInputError("exact source review plan approval and selection required")
    elif approved_context_plan is not None:
        raise DetectorInputError("source review plan approval requires a sealed plan")
    if source_review is not None:
        verify_binding(prepared, plan, key, source_review)
        if approved_context != source_review.context.context_hmac_sha256:
            raise DetectorInputError("exact source context seal approval is required")
    elif approved_context is not None:
        raise DetectorInputError("source context approval requires a source context")

    bindings = ({item.request.candidate.candidate_id: item for item in source_plan.bindings}
                if source_plan is not None else
                {source_review.request.candidate.candidate_id: source_review} if source_review is not None else {})

    def factory(client, **kwargs):
        adapter = LocalCLIAdapter(client, **kwargs)
        return SourceReviewAdapter(adapter, bindings) if bindings else adapter

    if allow_provider_transfer is not True:
        raise DetectorInputError("hosted assessment requires explicit provider transfer consent")
    if checkpoint_dir is None and (resume_checkpoint or approved_checkpoint is not None):
        raise DetectorInputError("checkpoint resume requires a checkpoint directory")
    measured = measure_batch_preview(
        prepared, plan, configs, source_review=source_review, source_plan=source_plan,
        review_profile=review_profile, selection_strategy=selection_strategy, custom_profile=custom_profile,
    )
    checkpoint = (AssessmentCheckpoint(checkpoint_dir, key, measured.execution_plan, measured.requests, executables)
                  if checkpoint_dir is not None else None)
    with (checkpoint.open(resume=resume_checkpoint, dry_run=False, approved=approved_checkpoint)
          if checkpoint is not None else nullcontext()):
        reused = checkpoint.summary()["completed_roles"] if checkpoint is not None else 0
        eligible = measured.workload.eligible_keys(measured.requests, checkpoint) if resume_checkpoint else None
        batch = HostedBatch(
            measured.requests, plan, configs, executables,
            allow_provider_transfer=allow_provider_transfer, adapter_factory=factory,
            checkpoint=checkpoint,
        )
        report = build_assessment_report(prepared, key, batch.review)
        if source_plan is not None and source_plan.relation_warnings:
            report["has_warnings"] = True
        if bindings:
            for finding in report["findings"]:
                binding = bindings.get(finding["candidate_id"])
                if binding is not None:
                    finding["execution"]["source_context_hmac_sha256"] = binding.context.context_hmac_sha256
                    if binding.guidance is not None:
                        finding["execution"]["framework_guidance_sha256"] = binding.guidance.summary()["guidance_sha256"]
        report["execution"] = {
            **measured.execution_plan, **batch.summary(),
            "prompt_workload": measured.workload.summary(
                resume_eligible=eligible, dispatched=dispatched_role_keys(report),
            ),
            **({"checkpoint": {**checkpoint.summary(), "reused_roles": reused}}
               if checkpoint is not None else {}),
        }
        return seal_assessment_report(report, key)
