"""Deterministic, evidence-aware three-participant consensus.

The domain never calls agents, executes tools, or accepts raw model output.
Future adapters must establish independent sessions, validate/redact evidence,
and attest required-check outcomes before constructing these typed inputs.
"""

from __future__ import annotations

from collections.abc import Iterable

from .models import (
    AssessmentState,
    CandidateFinding,
    ConsensusDecision,
    ConsensusInputError,
    DecisionReason,
    EvidenceDirection,
    EvidenceRecord,
    EvidenceValidation,
    FindingStatus,
    ParticipantAssessment,
    ParticipantRole,
    Verdict,
    VerificationCoverage,
    VoteCounts,
    _require_text,
)

POLICY_VERSION = "magi-consensus/1"
MAJORITY = 2
_PARTICIPANTS = tuple(ParticipantRole)


def evaluate_consensus(
    candidate: CandidateFinding,
    round_id: str,
    assessments: Iterable[ParticipantAssessment],
    evidence: Iterable[EvidenceRecord] = (),
    coverage: VerificationCoverage | None = None,
) -> ConsensusDecision:
    """Evaluate one candidate using a fixed quorum of two of three roles.

    Missing, failed and abstaining participants do not vote and do not lower
    the quorum. Duplicate roles/run IDs, mismatched identities, and dangling
    evidence references are rejected instead of producing a misleading result.
    Inputs may be supplied in any order; outputs are canonically ordered.

    Only a trusted, independently validated reproducible supporting evidence
    record makes a positive majority sufficient to confirm. Contrary validated
    records override an opposed majority. A negative majority additionally
    needs an explicit, non-empty, completed verification coverage record.
    """
    if not isinstance(candidate, CandidateFinding):
        raise ConsensusInputError("candidate must be a CandidateFinding")
    _require_text(round_id, "round_id")

    identity = (candidate.scope_id, candidate.candidate_id, round_id)
    evidence_by_id: dict[str, EvidenceRecord] = {}
    for record in evidence:
        if not isinstance(record, EvidenceRecord):
            raise ConsensusInputError("evidence must contain EvidenceRecord objects")
        _check_identity(record, identity)
        if record.evidence_id in evidence_by_id:
            raise ConsensusInputError(f"duplicate evidence ID: {record.evidence_id}")
        evidence_by_id[record.evidence_id] = record

    by_role: dict[ParticipantRole, ParticipantAssessment] = {}
    run_ids: set[str] = set()
    for assessment in assessments:
        if not isinstance(assessment, ParticipantAssessment):
            raise ConsensusInputError(
                "assessments must contain ParticipantAssessment objects"
            )
        _check_identity(assessment, identity)
        if assessment.role in by_role:
            raise ConsensusInputError(f"duplicate participant: {assessment.role}")
        if assessment.run_id in run_ids:
            raise ConsensusInputError(f"duplicate run ID: {assessment.run_id}")
        if any(ref not in evidence_by_id for ref in assessment.evidence_ids):
            raise ConsensusInputError(
                f"unknown evidence reference from {assessment.role}"
            )
        by_role[assessment.role] = assessment
        run_ids.add(assessment.run_id)

    if coverage is None:
        coverage = VerificationCoverage(*identity)
    elif not isinstance(coverage, VerificationCoverage):
        raise ConsensusInputError("coverage must be VerificationCoverage")
    _check_identity(coverage, identity)

    ordered = tuple(by_role[role] for role in _PARTICIPANTS if role in by_role)
    missing = tuple(role for role in _PARTICIPANTS if role not in by_role)
    votes = VoteCounts(
        vulnerable=sum(a.verdict is Verdict.VULNERABLE for a in ordered),
        not_detected=sum(a.verdict is Verdict.NOT_DETECTED for a in ordered),
        abstain=sum(a.verdict is Verdict.ABSTAIN for a in ordered),
        failed=sum(a.state is not AssessmentState.COMPLETED for a in ordered),
        missing=len(missing),
    )

    records = tuple(evidence_by_id[key] for key in sorted(evidence_by_id))
    support = tuple(
        record.evidence_id for record in records
        if record.validation is EvidenceValidation.VALIDATED
        and record.direction is EvidenceDirection.SUPPORTS
    )
    reproducible = tuple(
        evidence_id for evidence_id in support
        if evidence_by_id[evidence_id].reproducible
    )
    refutation = tuple(
        record.evidence_id for record in records
        if record.validation is EvidenceValidation.VALIDATED
        and record.direction is EvidenceDirection.REFUTES
    )

    status, reason = _decide(
        votes,
        bool(support),
        bool(reproducible),
        bool(refutation),
        coverage,
    )

    return ConsensusDecision(
        candidate=candidate,
        round_id=round_id,
        policy_version=POLICY_VERSION,
        status=status,
        reason=reason,
        votes=votes,
        assessments=ordered,
        missing_roles=missing,
        evidence=records,
        coverage=coverage,
        credible_support_ids=support,
        reproducible_support_ids=reproducible,
        credible_refutation_ids=refutation,
    )


def _check_identity(
    record: EvidenceRecord | ParticipantAssessment | VerificationCoverage,
    identity: tuple[str, str, str],
) -> None:
    if (record.scope_id, record.candidate_id, record.round_id) != identity:
        raise ConsensusInputError("scope, candidate, or round identity mismatch")


def _decide(
    votes: VoteCounts,
    has_support: bool,
    sufficient_support: bool,
    has_refutation: bool,
    coverage: VerificationCoverage,
) -> tuple[FindingStatus, DecisionReason]:
    positive = votes.vulnerable >= MAJORITY
    negative = votes.not_detected >= MAJORITY

    if (
        (has_support and has_refutation)
        or (positive and has_refutation)
        or (negative and has_support)
    ):
        return FindingStatus.INCONCLUSIVE, DecisionReason.CONTRADICTORY_EVIDENCE

    if positive:
        if sufficient_support:
            return FindingStatus.CONFIRMED, DecisionReason.VERIFIED_POSITIVE_MAJORITY
        return (
            FindingStatus.POTENTIAL,
            DecisionReason.POSITIVE_MAJORITY_INSUFFICIENT_EVIDENCE,
        )

    if negative and coverage.complete:
        return (
            FindingStatus.NOT_DETECTED,
            DecisionReason.NEGATIVE_MAJORITY_COMPLETE_COVERAGE,
        )

    if coverage.blocked and not sufficient_support:
        return FindingStatus.UNVERIFIED, DecisionReason.REQUIRED_VERIFICATION_UNAVAILABLE

    if negative:
        return (
            FindingStatus.INCONCLUSIVE,
            DecisionReason.NEGATIVE_MAJORITY_INCOMPLETE_COVERAGE,
        )

    return FindingStatus.INCONCLUSIVE, DecisionReason.INSUFFICIENT_CONSENSUS
