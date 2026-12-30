"""Immutable inputs and outputs for one independently assessed finding."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum


class ConsensusInputError(ValueError):
    """Input violates the consensus contract and must not be counted."""


class ParticipantRole(StrEnum):
    ANALYZER = "MAGI-01"
    VERIFIER = "MAGI-02"
    AUDITOR = "MAGI-03"


class Verdict(StrEnum):
    VULNERABLE = "VULNERABLE"
    NOT_DETECTED = "NOT_DETECTED"
    ABSTAIN = "ABSTAIN"


class AssessmentState(StrEnum):
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    UNAVAILABLE = "UNAVAILABLE"
    AUTH_FAILED = "AUTH_FAILED"
    CANCELLED = "CANCELLED"
    INVALID = "INVALID"


class EvidenceDirection(StrEnum):
    SUPPORTS = "SUPPORTS"
    REFUTES = "REFUTES"
    OBSERVATION = "OBSERVATION"


class EvidenceValidation(StrEnum):
    UNVALIDATED = "UNVALIDATED"
    VALIDATED = "VALIDATED"
    REJECTED = "REJECTED"


class CheckState(StrEnum):
    COMPLETED = "COMPLETED"
    PENDING = "PENDING"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_AUTHORIZED = "NOT_AUTHORIZED"


class FindingStatus(StrEnum):
    CONFIRMED = "CONFIRMED"
    POTENTIAL = "POTENTIAL"
    NOT_DETECTED = "NOT_DETECTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    UNVERIFIED = "UNVERIFIED"


class DecisionReason(StrEnum):
    CONTRADICTORY_EVIDENCE = "CONTRADICTORY_EVIDENCE"
    VERIFIED_POSITIVE_MAJORITY = "VERIFIED_POSITIVE_MAJORITY"
    POSITIVE_MAJORITY_INSUFFICIENT_EVIDENCE = (
        "POSITIVE_MAJORITY_INSUFFICIENT_EVIDENCE"
    )
    NEGATIVE_MAJORITY_COMPLETE_COVERAGE = (
        "NEGATIVE_MAJORITY_COMPLETE_COVERAGE"
    )
    REQUIRED_VERIFICATION_UNAVAILABLE = "REQUIRED_VERIFICATION_UNAVAILABLE"
    NEGATIVE_MAJORITY_INCOMPLETE_COVERAGE = (
        "NEGATIVE_MAJORITY_INCOMPLETE_COVERAGE"
    )
    INSUFFICIENT_CONSENSUS = "INSUFFICIENT_CONSENSUS"


def _require_text(value: object, field: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ConsensusInputError(f"{field} must be a non-empty string")


def _require_enum(value: object, enum_type: type[StrEnum], field: str) -> None:
    if not isinstance(value, enum_type):
        raise ConsensusInputError(f"{field} must be a {enum_type.__name__}")


def _unique_text_tuple(value: object, field: str) -> tuple[str, ...]:
    if not isinstance(value, (tuple, list)):
        raise ConsensusInputError(f"{field} must be a sequence of strings")

    for item in value:
        _require_text(item, field)

    items = tuple(value)
    if len(set(items)) != len(items):
        raise ConsensusInputError(f"{field} must not contain duplicates")

    return tuple(sorted(items))


@dataclass(frozen=True, slots=True)
class CandidateFinding:
    """Stable finding identity within one authorized assessment scope."""

    scope_id: str
    candidate_id: str
    asset: str
    weakness: str
    location: str | None = None

    def __post_init__(self) -> None:
        for field in ("scope_id", "candidate_id", "asset", "weakness"):
            _require_text(getattr(self, field), field)
        if self.location is not None:
            _require_text(self.location, "location")


@dataclass(frozen=True, slots=True)
class EvidenceRecord:
    """A redacted evidence reference, not a model's assertion of validation.

    Validation and reproducibility must be supplied by a trusted evidence
    verification boundary. The consensus core does not authenticate artifacts,
    execute checks, or sanitize sensitive source data.
    """

    evidence_id: str
    scope_id: str
    candidate_id: str
    round_id: str
    source: str
    method: str
    observed_at: datetime
    reference: str
    direction: EvidenceDirection = EvidenceDirection.OBSERVATION
    validation: EvidenceValidation = EvidenceValidation.UNVALIDATED
    reproducible: bool = False
    source_version: str | None = None

    def __post_init__(self) -> None:
        for field in (
            "evidence_id", "scope_id", "candidate_id", "round_id",
            "source", "method", "reference",
        ):
            _require_text(getattr(self, field), field)
        _require_enum(self.direction, EvidenceDirection, "direction")
        _require_enum(self.validation, EvidenceValidation, "validation")
        if type(self.reproducible) is not bool:
            raise ConsensusInputError("reproducible must be a bool")
        if (
            not isinstance(self.observed_at, datetime)
            or self.observed_at.utcoffset() is None
        ):
            raise ConsensusInputError("observed_at must be timezone-aware")
        object.__setattr__(self, "observed_at", self.observed_at.astimezone(UTC))
        if self.source_version is not None:
            _require_text(self.source_version, "source_version")


@dataclass(frozen=True, slots=True)
class ParticipantAssessment:
    """One sealed initial result from a distinct MAGI participant."""

    scope_id: str
    candidate_id: str
    round_id: str
    role: ParticipantRole
    run_id: str
    state: AssessmentState
    rationale: str
    verdict: Verdict | None = None
    evidence_ids: tuple[str, ...] = ()
    checks_attempted: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    provider: str | None = None
    model_version: str | None = None

    def __post_init__(self) -> None:
        for field in ("scope_id", "candidate_id", "round_id", "run_id", "rationale"):
            _require_text(getattr(self, field), field)
        _require_enum(self.role, ParticipantRole, "role")
        _require_enum(self.state, AssessmentState, "state")

        if self.state is AssessmentState.COMPLETED:
            _require_enum(self.verdict, Verdict, "verdict")
        elif self.verdict is not None:
            raise ConsensusInputError("non-completed assessments cannot vote")

        for field in ("evidence_ids", "checks_attempted", "limitations"):
            object.__setattr__(
                self, field, _unique_text_tuple(getattr(self, field), field)
            )

        for field in ("provider", "model_version"):
            value = getattr(self, field)
            if value is not None:
                _require_text(value, field)


@dataclass(frozen=True, slots=True)
class RequiredCheck:
    """Trusted execution-layer record of a required verification check."""

    check_id: str
    state: CheckState

    def __post_init__(self) -> None:
        _require_text(self.check_id, "check_id")
        _require_enum(self.state, CheckState, "state")


@dataclass(frozen=True, slots=True)
class VerificationCoverage:
    """Coverage for a candidate and round; empty coverage is not complete."""

    scope_id: str
    candidate_id: str
    round_id: str
    checks: tuple[RequiredCheck, ...] = ()

    def __post_init__(self) -> None:
        for field in ("scope_id", "candidate_id", "round_id"):
            _require_text(getattr(self, field), field)
        if not isinstance(self.checks, (tuple, list)) or any(
            not isinstance(check, RequiredCheck) for check in self.checks
        ):
            raise ConsensusInputError("checks must contain RequiredCheck objects")
        checks = tuple(sorted(self.checks, key=lambda check: check.check_id))
        if len({check.check_id for check in checks}) != len(checks):
            raise ConsensusInputError("duplicate required check IDs")
        object.__setattr__(self, "checks", checks)

    @property
    def complete(self) -> bool:
        return bool(self.checks) and all(
            check.state is CheckState.COMPLETED for check in self.checks
        )

    @property
    def blocked(self) -> bool:
        return any(
            check.state in (CheckState.UNAVAILABLE, CheckState.NOT_AUTHORIZED)
            for check in self.checks
        )


@dataclass(frozen=True, slots=True)
class VoteCounts:
    vulnerable: int
    not_detected: int
    abstain: int
    failed: int
    missing: int


@dataclass(frozen=True, slots=True)
class ConsensusDecision:
    """Auditable result; evidence and contrary/minority opinions stay visible."""

    candidate: CandidateFinding
    round_id: str
    policy_version: str
    status: FindingStatus
    reason: DecisionReason
    votes: VoteCounts
    assessments: tuple[ParticipantAssessment, ...]
    missing_roles: tuple[ParticipantRole, ...]
    evidence: tuple[EvidenceRecord, ...]
    coverage: VerificationCoverage
    credible_support_ids: tuple[str, ...]
    reproducible_support_ids: tuple[str, ...]
    credible_refutation_ids: tuple[str, ...]
