"""MAGI-Sec: evidence-based multi-agent security verification."""

from .domain.consensus import POLICY_VERSION, evaluate_consensus
from .domain.models import (
    AssessmentState,
    CandidateFinding,
    CheckState,
    ConsensusDecision,
    ConsensusInputError,
    DecisionReason,
    EvidenceDirection,
    EvidenceRecord,
    EvidenceValidation,
    FindingStatus,
    ParticipantAssessment,
    ParticipantRole,
    RequiredCheck,
    Verdict,
    VerificationCoverage,
    VoteCounts,
)

__all__ = [
    "POLICY_VERSION",
    "AssessmentState",
    "CandidateFinding",
    "CheckState",
    "ConsensusDecision",
    "ConsensusInputError",
    "DecisionReason",
    "EvidenceDirection",
    "EvidenceRecord",
    "EvidenceValidation",
    "FindingStatus",
    "ParticipantAssessment",
    "ParticipantRole",
    "RequiredCheck",
    "Verdict",
    "VerificationCoverage",
    "VoteCounts",
    "evaluate_consensus",
]
