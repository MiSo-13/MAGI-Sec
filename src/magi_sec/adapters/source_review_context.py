"""Bind an approved private source packet to one anchored assessment candidate."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from magi_sec.application.detector_identity import DetectorInputError, fingerprint
from magi_sec.application.framework_guidance import FrameworkGuidance
from magi_sec.application.execution import ParticipantConfig, SessionResult
from magi_sec.application.review import ReviewRequest
from magi_sec.domain.models import AssessmentState, ParticipantRole

from .assessment_workspace import PreparedAssessment
from .hosted_batch import BatchPlan
from .local_cli import LocalCLIAdapter, VERDICT_SCHEMA_JSON, build_prompt
from .source_context import LineRange, SourceContext, encode_context, load_source_context


@dataclass(frozen=True, slots=True)
class SourceReviewBinding:
    request: ReviewRequest
    context: SourceContext
    target: LineRange
    guidance: FrameworkGuidance | None = None

    def prompt(self, role: ParticipantRole, run_id: str) -> bytes:
        # Only the explicitly authorized source text and target coordinates,
        # never the key, graph output, raw detector rows or other votes.
        source = {
            "target": {"path": self.target.path, "start_line": self.target.start_line,
                       "end_line": self.target.end_line},
            "complete_selection": self.context.complete_selection,
            "slices": [{"path": item.path, "start_line": item.start_line,
                        "end_line": item.end_line, "source": item.source}
                       for item in self.context.slices],
        }
        return build_prompt(self.request, role, run_id, source_context=source, guidance=self.guidance)

    def prompt_sizes(self) -> dict[str, int]:
        # UUID length is identical to every dispatched session.
        return {role.value: len(self.prompt(role, f"{role.value}-{'0' * 32}"))
                for role in ParticipantRole}

    @property
    def planned_prompt_bytes(self) -> int:
        return sum(self.prompt_sizes().values())

    def summary(self) -> dict:
        sizes = self.prompt_sizes()
        return {
            "candidate_id": self.request.candidate.candidate_id,
            **self.context.summary(),
            "prompt_bytes_by_role": sizes,
            "planned_prompt_bytes": sum(sizes.values()),
            "source_context_binding": "ANCHORED_LOCATION_MATCHED",
            **({"framework_guidance": self.guidance.summary()} if self.guidance is not None else {}),
        }


def bind_source_review(prepared: PreparedAssessment, plan: BatchPlan, key: bytes,
                       raw_context: bytes, target: LineRange,
                       guidance: FrameworkGuidance | None = None) -> SourceReviewBinding:
    """Require one selected candidate, its sealed source snapshot and exact location."""
    if len(plan.candidate_ids) != 1:
        raise DetectorInputError("source context requires exactly one selected candidate")
    return bind_candidate_source(prepared, plan.candidate_ids[0], key, raw_context, target, guidance)


def bind_candidate_source(prepared: PreparedAssessment, ident: str, key: bytes,
                          raw_context: bytes, target: LineRange,
                          guidance: FrameworkGuidance | None = None) -> SourceReviewBinding:
    context = load_source_context(raw_context, key)
    matched = [(source_id, request) for source_id, request in prepared.requests
               if request.candidate.candidate_id == ident]
    if len(matched) != 1:
        raise DetectorInputError("source context candidate not found")
    source_id, request = matched[0]
    source = prepared.sources[source_id]
    anchor = prepared.source_contexts.get(source_id, {})
    candidate = request.candidate
    if (source.get("tool") != "source-review"
            or anchor.get("source_snapshot_hmac_sha256") != context.snapshot_hmac_sha256
            or candidate.scope_id != context.scope_id
            or not any(item.path == target.path and item.start_line <= target.start_line
                       <= target.end_line <= item.end_line for item in context.slices)):
        raise DetectorInputError("source context does not match anchored candidate or selected lines")
    location = fingerprint(key, "source-review-location/1", candidate.scope_id,
                           target.path, target.start_line, target.end_line)
    if candidate.location != f"detector-hmac:{location}":
        raise DetectorInputError("source context target does not match candidate location")
    if guidance is not None and not isinstance(guidance, FrameworkGuidance):
        raise DetectorInputError("invalid framework guidance")
    return SourceReviewBinding(request, context, target, guidance)


def verify_binding(prepared: PreparedAssessment, plan: BatchPlan, key: bytes,
                   binding: SourceReviewBinding) -> None:
    if bind_source_review(prepared, plan, key, encode_context(binding.context), binding.target, binding.guidance) != binding:
        raise DetectorInputError("source review binding changed")


class SourceReviewAdapter:
    """Dispatch the same immutable context to each isolated role, without peer output."""

    def __init__(self, transport: LocalCLIAdapter,
                 bindings: Mapping[str, SourceReviewBinding]):
        self.transport = transport
        self.bindings = dict(bindings)

    def run(self, request: ReviewRequest, role: ParticipantRole, run_id: str,
            config: ParticipantConfig) -> SessionResult:
        binding = self.bindings.get(request.candidate.candidate_id)
        if binding is None or request != binding.request:
            return SessionResult(AssessmentState.INVALID, diagnostic="source_context_request_mismatch")
        result = self.transport.run_structured(
            binding.prompt(role, run_id), config, schema_json=VERDICT_SCHEMA_JSON,
        )
        return SessionResult(result.state, result.client_version, result.response, result.diagnostic)
