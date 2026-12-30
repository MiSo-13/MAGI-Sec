"""Bounded offline collection of independent, untrusted participant results."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

from magi_sec.domain.consensus import evaluate_consensus
from magi_sec.domain.models import (
    AssessmentState,
    CandidateFinding,
    ConsensusDecision,
    EvidenceRecord,
    ParticipantAssessment,
    ParticipantRole,
    Verdict,
    VerificationCoverage,
)

REQUEST_SCHEMA = "magi-review-request/1"
VERDICT_SCHEMA = "magi-participant-verdict/1"
REPORT_SCHEMA = "magi-review-report/1"
MAX_INPUT_BYTES = 64 * 1024
MAX_TEXT = 1024
MAX_ITEMS = 32


class ReviewInputError(ValueError):
    """A malformed review request or participant response."""


def _invalid() -> ReviewInputError:
    # Do not echo untrusted content (potential secrets or terminal escapes).
    return ReviewInputError("invalid or out-of-bounds review input")


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _invalid()
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise _invalid()


def decode_object(raw: bytes) -> dict[str, object]:
    """Reject oversized, duplicate-key, non-object and malformed JSON."""
    if not isinstance(raw, bytes) or len(raw) > MAX_INPUT_BYTES:
        raise _invalid()
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_pairs,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise _invalid() from exc
    if not isinstance(value, dict):
        raise _invalid()
    return value


def _fields(
    value: object, required: set[str], optional: set[str] | frozenset[str] = frozenset()
) -> dict[str, object]:
    if (
        not isinstance(value, dict)
        or not required <= value.keys()
        or not value.keys() <= required | optional
    ):
        raise _invalid()
    return value


def _text(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > MAX_TEXT
        or any(ord(char) < 32 or 127 <= ord(char) <= 159 or 0xD800 <= ord(char) <= 0xDFFF for char in value)
    ):
        raise _invalid()
    return value


def _texts(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > MAX_ITEMS:
        raise _invalid()
    items = tuple(_text(item) for item in value)
    if len(set(items)) != len(items):
        raise _invalid()
    return items


@dataclass(frozen=True, slots=True)
class ReviewRequest:
    candidate: CandidateFinding
    round_id: str
    observations: tuple[EvidenceRecord, ...]


def parse_request(raw: bytes) -> ReviewRequest:
    """Import redacted observations only; caller input cannot attest validation."""
    fields = _fields(
        decode_object(raw),
        {"schema_version", "scope_id", "candidate_id", "round_id", "asset", "weakness"},
        {"location", "observations"},
    )
    if fields["schema_version"] != REQUEST_SCHEMA:
        raise _invalid()
    candidate = CandidateFinding(
        scope_id=_text(fields["scope_id"]),
        candidate_id=_text(fields["candidate_id"]),
        asset=_text(fields["asset"]),
        weakness=_text(fields["weakness"]),
        location=_text(fields["location"]) if "location" in fields else None,
    )
    round_id = _text(fields["round_id"])
    observations = fields.get("observations", [])
    if not isinstance(observations, list) or len(observations) > MAX_ITEMS:
        raise _invalid()
    evidence: list[EvidenceRecord] = []
    seen: set[str] = set()
    for item in observations:
        observation = _fields(item, {"evidence_id", "source", "method", "reference", "observed_at"})
        evidence_id = _text(observation["evidence_id"])
        if evidence_id in seen:
            raise _invalid()
        seen.add(evidence_id)
        try:
            observed_at = datetime.fromisoformat(_text(observation["observed_at"]))
            if observed_at.utcoffset() is None:
                raise _invalid()
            observed_at = observed_at.astimezone(UTC)
        except (ValueError, OverflowError) as exc:
            raise _invalid() from exc
        evidence.append(EvidenceRecord(
            evidence_id=evidence_id,
            scope_id=candidate.scope_id,
            candidate_id=candidate.candidate_id,
            round_id=round_id,
            source=_text(observation["source"]),
            method=_text(observation["method"]),
            reference=_text(observation["reference"]),
            observed_at=observed_at,
        ))
    return ReviewRequest(candidate, round_id, tuple(evidence))


def parse_verdict(
    raw: bytes,
    request: ReviewRequest,
    role: ParticipantRole,
) -> ParticipantAssessment:
    """Validate the sealed verdict's identity and existing evidence references."""
    fields = _fields(
        decode_object(raw),
        {"schema_version", "scope_id", "candidate_id", "round_id", "role",
         "run_id", "verdict", "rationale", "evidence_ids", "checks_attempted", "limitations"},
        {"provider", "model_version"},
    )
    candidate = request.candidate
    if (
        fields["schema_version"] != VERDICT_SCHEMA
        or fields["scope_id"] != candidate.scope_id
        or fields["candidate_id"] != candidate.candidate_id
        or fields["round_id"] != request.round_id
        or fields["role"] != role.value
    ):
        raise _invalid()
    evidence_ids = _texts(fields["evidence_ids"])
    if not set(evidence_ids) <= {item.evidence_id for item in request.observations}:
        raise _invalid()
    try:
        verdict = Verdict(_text(fields["verdict"]))
    except ValueError as exc:
        raise _invalid() from exc
    return ParticipantAssessment(
        scope_id=candidate.scope_id,
        candidate_id=candidate.candidate_id,
        round_id=request.round_id,
        role=role,
        run_id=_text(fields["run_id"]),
        state=AssessmentState.COMPLETED,
        verdict=verdict,
        rationale=_text(fields["rationale"]),
        evidence_ids=evidence_ids,
        checks_attempted=_texts(fields["checks_attempted"]),
        limitations=_texts(fields["limitations"]),
        provider=_text(fields["provider"]) if "provider" in fields else None,
        model_version=_text(fields["model_version"]) if "model_version" in fields else None,
    )


def _failure(
    request: ReviewRequest, role: ParticipantRole, state: AssessmentState, rationale: str,
    used_run_ids: set[str],
) -> ParticipantAssessment:
    run_id = f"collector:{role.value}"
    while run_id in used_run_ids:
        run_id += ":"
    used_run_ids.add(run_id)
    return ParticipantAssessment(
        scope_id=request.candidate.scope_id,
        candidate_id=request.candidate.candidate_id,
        round_id=request.round_id,
        role=role,
        run_id=run_id,
        state=state,
        rationale=rationale,
    )


def collect_review(
    request: ReviewRequest,
    responses: Mapping[ParticipantRole, bytes | AssessmentState],
    *,
    trusted_evidence: tuple[EvidenceRecord, ...] = (),
    trusted_coverage: VerificationCoverage | None = None,
) -> ConsensusDecision:
    """Collect one response per role before adjudicating; failed roles never vote.

    Only a trusted Python caller may pass validated evidence and coverage.
    Imported observations are never upgraded and verdicts cannot attest checks.
    Session isolation is the caller's responsibility; this does not launch agents.
    """
    if any(not isinstance(role, ParticipantRole) for role in responses):
        raise ReviewInputError("unknown participant role")
    accepted: dict[ParticipantRole, ParticipantAssessment] = {}
    failures: dict[ParticipantRole, tuple[AssessmentState, str]] = {}
    run_roles: dict[str, list[ParticipantRole]] = {}
    for role in ParticipantRole:
        response = responses.get(role, AssessmentState.UNAVAILABLE)
        if isinstance(response, AssessmentState):
            if response is AssessmentState.COMPLETED:
                raise ReviewInputError("completed state requires a verdict")
            failures[role] = (response, "Participant result unavailable or unsuccessful.")
            continue
        try:
            assessment = parse_verdict(response, request, role)
        except ReviewInputError:
            failures[role] = (AssessmentState.INVALID, "Participant response failed validation.")
            continue
        accepted[role] = assessment
        run_roles.setdefault(assessment.run_id, []).append(role)

    # Invalidate all duplicate run IDs, not just whichever arrived last.
    for roles in run_roles.values():
        if len(roles) > 1:
            for role in roles:
                del accepted[role]
                failures[role] = (AssessmentState.INVALID, "Participant run ID was reused.")

    used_run_ids = set(run_roles)
    for role, (state, rationale) in failures.items():
        accepted[role] = _failure(request, role, state, rationale, used_run_ids)

    return evaluate_consensus(
        request.candidate,
        request.round_id,
        accepted.values(),
        (*request.observations, *trusted_evidence),
        trusted_coverage,
    )
