"""Synthetic cases for the deterministic consensus policy."""

from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime
from itertools import permutations, product
import unittest

from magi_sec import (
    POLICY_VERSION,
    AssessmentState,
    CandidateFinding,
    CheckState,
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
    evaluate_consensus,
)


CANDIDATE = CandidateFinding(
    scope_id="synthetic-scope",
    candidate_id="finding-01",
    asset="local-fixture",
    weakness="synthetic-authorization-check",
    location="fixture.py",
)
ROUND = "round-01"
ROLES = tuple(ParticipantRole)
IDENTITY = (CANDIDATE.scope_id, CANDIDATE.candidate_id, ROUND)
OBSERVED_AT = datetime(2026, 1, 1, tzinfo=UTC)


def assessment(
    role: ParticipantRole,
    verdict: Verdict | None = Verdict.VULNERABLE,
    state: AssessmentState = AssessmentState.COMPLETED,
    **kwargs,
) -> ParticipantAssessment:
    return ParticipantAssessment(
        *IDENTITY,
        role=role,
        run_id=f"run-{role}",
        state=state,
        verdict=verdict,
        rationale="Synthetic independent assessment",
        **kwargs,
    )


def evidence(
    evidence_id: str = "proof-01",
    direction: EvidenceDirection = EvidenceDirection.SUPPORTS,
    validation: EvidenceValidation = EvidenceValidation.VALIDATED,
    reproducible: bool = True,
) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id,
        *IDENTITY,
        source="local-test-fixture",
        method="reviewed test",
        observed_at=OBSERVED_AT,
        reference=f"fixture-result:{evidence_id}",
        direction=direction,
        validation=validation,
        reproducible=reproducible,
        source_version="fixture-v1",
    )


def coverage(*states: CheckState) -> VerificationCoverage:
    return VerificationCoverage(
        *IDENTITY,
        checks=tuple(
            RequiredCheck(f"check-{i}", state) for i, state in enumerate(states)
        ),
    )


def ballots(*verdicts: Verdict) -> tuple[ParticipantAssessment, ...]:
    return tuple(assessment(role, verdict) for role, verdict in zip(ROLES, verdicts))


def decide(assessments=(), records=(), checks=None):
    return evaluate_consensus(CANDIDATE, ROUND, assessments, records, checks)


class ConsensusPolicyTest(unittest.TestCase):
    def test_all_verdict_combinations_and_evidence_directions(self) -> None:
        """27 vote combinations crossed with four evidence profiles."""
        profiles = {
            "none": (),
            "support": (evidence(),),
            "refute": (evidence("refute", EvidenceDirection.REFUTES),),
            "conflict": (evidence(), evidence("refute", EvidenceDirection.REFUTES)),
        }
        for votes in product(Verdict, repeat=3):
            positive = votes.count(Verdict.VULNERABLE) >= 2
            negative = votes.count(Verdict.NOT_DETECTED) >= 2
            for name, records in profiles.items():
                with self.subTest(votes=votes, evidence=name):
                    if (
                        name == "conflict"
                        or (name == "refute" and positive)
                        or (name == "support" and negative)
                    ):
                        expected = FindingStatus.INCONCLUSIVE
                    elif positive:
                        expected = (
                            FindingStatus.CONFIRMED if name == "support"
                            else FindingStatus.POTENTIAL
                        )
                    elif negative:
                        expected = FindingStatus.NOT_DETECTED
                    else:
                        expected = FindingStatus.INCONCLUSIVE
                    result = decide(
                        ballots(*votes), records, coverage(CheckState.COMPLETED)
                    )
                    self.assertEqual(result.status, expected)
                    self.assertEqual(result.policy_version, POLICY_VERSION)
                    self.assertEqual(result.votes.vulnerable, votes.count(Verdict.VULNERABLE))
                    self.assertEqual(result.votes.not_detected, votes.count(Verdict.NOT_DETECTED))
                    self.assertEqual(result.votes.abstain, votes.count(Verdict.ABSTAIN))
                    self.assertEqual(result.votes.missing, 0)

    def test_unanimous_claim_without_evidence_is_potential(self) -> None:
        result = decide(ballots(*([Verdict.VULNERABLE] * 3)))
        self.assertEqual(result.status, FindingStatus.POTENTIAL)
        self.assertEqual(
            result.reason, DecisionReason.POSITIVE_MAJORITY_INSUFFICIENT_EVIDENCE
        )

    def test_unvalidated_or_rejected_evidence_cannot_confirm(self) -> None:
        for validation in (EvidenceValidation.UNVALIDATED, EvidenceValidation.REJECTED):
            with self.subTest(validation=validation):
                result = decide(
                    ballots(Verdict.VULNERABLE, Verdict.VULNERABLE),
                    (evidence(validation=validation),),
                )
                self.assertEqual(result.status, FindingStatus.POTENTIAL)
                self.assertEqual(result.credible_support_ids, ())

    def test_validated_but_not_reproducible_is_not_enough_to_confirm(self) -> None:
        result = decide(
            ballots(Verdict.VULNERABLE, Verdict.VULNERABLE),
            (evidence(reproducible=False),),
        )
        self.assertEqual(result.status, FindingStatus.POTENTIAL)
        self.assertEqual(result.credible_support_ids, ("proof-01",))
        self.assertEqual(result.reproducible_support_ids, ())

    def test_observation_is_not_confirmation(self) -> None:
        result = decide(
            ballots(Verdict.VULNERABLE, Verdict.VULNERABLE),
            (evidence(direction=EvidenceDirection.OBSERVATION),),
        )
        self.assertEqual(result.status, FindingStatus.POTENTIAL)

    def test_positive_majority_retains_minority_and_evidence(self) -> None:
        votes = ballots(
            Verdict.VULNERABLE, Verdict.VULNERABLE, Verdict.NOT_DETECTED
        )
        result = decide(votes, (evidence(),))
        self.assertEqual(result.status, FindingStatus.CONFIRMED)
        self.assertEqual(result.reason, DecisionReason.VERIFIED_POSITIVE_MAJORITY)
        self.assertEqual(result.assessments, votes)
        self.assertEqual(result.reproducible_support_ids, ("proof-01",))
        self.assertEqual(result.votes.not_detected, 1)

    def test_credible_minor_opinion_overrides_majority(self) -> None:
        refute = evidence("refute", EvidenceDirection.REFUTES, reproducible=False)
        votes = (
            assessment(ROLES[0]),
            assessment(ROLES[1]),
            assessment(ROLES[2], Verdict.NOT_DETECTED, evidence_ids=("refute",)),
        )
        result = decide(votes, (evidence(), refute))
        self.assertEqual(result.status, FindingStatus.INCONCLUSIVE)
        self.assertEqual(result.reason, DecisionReason.CONTRADICTORY_EVIDENCE)
        self.assertEqual(result.credible_refutation_ids, ("refute",))

    def test_unvalidated_refutation_cannot_veto_confirmed_result(self) -> None:
        result = decide(
            ballots(Verdict.VULNERABLE, Verdict.VULNERABLE),
            (evidence(), evidence("claim", EvidenceDirection.REFUTES,
                                  EvidenceValidation.UNVALIDATED)),
        )
        self.assertEqual(result.status, FindingStatus.CONFIRMED)

    def test_credible_support_overrides_negative_majority_even_if_not_reproducible(self) -> None:
        result = decide(
            ballots(Verdict.NOT_DETECTED, Verdict.NOT_DETECTED),
            (evidence(reproducible=False),),
            coverage(CheckState.COMPLETED),
        )
        self.assertEqual(result.status, FindingStatus.INCONCLUSIVE)
        self.assertEqual(result.reason, DecisionReason.CONTRADICTORY_EVIDENCE)

    def test_negative_majority_requires_explicit_complete_coverage(self) -> None:
        votes = ballots(Verdict.NOT_DETECTED, Verdict.NOT_DETECTED)
        for checks in (
            None, coverage(), coverage(CheckState.PENDING),
            coverage(CheckState.COMPLETED, CheckState.PENDING),
        ):
            with self.subTest(checks=checks):
                result = decide(votes, checks=checks)
                self.assertEqual(result.status, FindingStatus.INCONCLUSIVE)
                self.assertEqual(
                    result.reason, DecisionReason.NEGATIVE_MAJORITY_INCOMPLETE_COVERAGE
                )
        result = decide(votes, checks=coverage(CheckState.COMPLETED))
        self.assertEqual(result.status, FindingStatus.NOT_DETECTED)
        self.assertEqual(result.reason, DecisionReason.NEGATIVE_MAJORITY_COMPLETE_COVERAGE)

    def test_failed_or_denied_required_verification_is_unverified(self) -> None:
        for check in (CheckState.UNAVAILABLE, CheckState.NOT_AUTHORIZED):
            for votes in ((), ballots(Verdict.NOT_DETECTED, Verdict.NOT_DETECTED)):
                with self.subTest(check=check, votes=votes):
                    result = decide(votes, checks=coverage(check))
                    self.assertEqual(result.status, FindingStatus.UNVERIFIED)
                    self.assertEqual(result.reason, DecisionReason.REQUIRED_VERIFICATION_UNAVAILABLE)

    def test_positive_majority_can_confirm_with_independent_evidence_despite_blocked_check(self) -> None:
        votes = ballots(Verdict.VULNERABLE, Verdict.VULNERABLE)
        checks = coverage(CheckState.NOT_AUTHORIZED)
        self.assertEqual(decide(votes, checks=checks).status, FindingStatus.POTENTIAL)
        result = decide(votes, (evidence(),), checks)
        self.assertEqual(result.status, FindingStatus.CONFIRMED)
        self.assertTrue(result.coverage.blocked)

    def test_empty_assessment_round_does_not_produce_negative_result(self) -> None:
        result = decide()
        self.assertEqual(result.status, FindingStatus.INCONCLUSIVE)
        self.assertEqual(result.missing_roles, ROLES)
        self.assertEqual(result.votes.missing, 3)

    def test_single_positive_vote_does_not_confirm_even_with_proof(self) -> None:
        result = decide(ballots(Verdict.VULNERABLE), (evidence(),))
        self.assertEqual(result.status, FindingStatus.INCONCLUSIVE)

    def test_failed_participants_do_not_vote_or_reduce_quorum(self) -> None:
        for state in AssessmentState:
            if state is AssessmentState.COMPLETED:
                continue
            with self.subTest(state=state):
                votes = (
                    assessment(ROLES[0], Verdict.NOT_DETECTED),
                    assessment(ROLES[1], None, state),
                )
                result = decide(votes, checks=coverage(CheckState.COMPLETED))
                self.assertEqual(result.status, FindingStatus.INCONCLUSIVE)
                self.assertEqual(result.votes.failed, 1)
                self.assertEqual(result.votes.missing, 1)
                self.assertEqual(result.votes.not_detected, 1)
                self.assertEqual(result.assessments[1].state, state)

    def test_missing_participant_does_not_prevent_two_valid_votes(self) -> None:
        result = decide(
            ballots(Verdict.VULNERABLE, Verdict.VULNERABLE), (evidence(),)
        )
        self.assertEqual(result.status, FindingStatus.CONFIRMED)
        self.assertEqual(result.missing_roles, (ParticipantRole.AUDITOR,))

    def test_abstention_does_not_count_as_a_vote(self) -> None:
        result = decide(
            ballots(Verdict.NOT_DETECTED, Verdict.ABSTAIN, Verdict.ABSTAIN),
            checks=coverage(CheckState.COMPLETED),
        )
        self.assertEqual(result.status, FindingStatus.INCONCLUSIVE)
        self.assertEqual(result.votes.abstain, 2)
        self.assertEqual(result.votes.failed, 0)

    def test_permutations_produce_identical_results(self) -> None:
        votes = ballots(Verdict.VULNERABLE, Verdict.VULNERABLE, Verdict.ABSTAIN)
        records = (evidence("z"), evidence("a", EvidenceDirection.OBSERVATION))
        checks = coverage(CheckState.COMPLETED, CheckState.PENDING)
        baseline = decide(votes, records, checks)
        for vote_order in permutations(votes):
            for record_order in permutations(records):
                self.assertEqual(decide(vote_order, record_order, checks), baseline)

    def test_referenced_evidence_is_preserved_but_not_counted_as_vote(self) -> None:
        result = decide(
            (assessment(ROLES[0], evidence_ids=("proof-01",)),),
            (evidence(),),
        )
        self.assertEqual(result.status, FindingStatus.INCONCLUSIVE)
        self.assertEqual(result.votes.vulnerable, 1)
        self.assertEqual(result.assessments[0].evidence_ids, ("proof-01",))


class ConsensusInputTest(unittest.TestCase):
    def test_duplicate_role_is_rejected_even_if_same_assessment(self) -> None:
        a = assessment(ROLES[0])
        with self.assertRaisesRegex(ConsensusInputError, "duplicate participant"):
            decide((a, a))

    def test_duplicate_run_ids_are_rejected_across_roles(self) -> None:
        a = assessment(ROLES[0])
        b = replace(assessment(ROLES[1]), run_id=a.run_id)
        with self.assertRaisesRegex(ConsensusInputError, "duplicate run ID"):
            decide((a, b))

    def test_duplicate_evidence_ids_are_rejected(self) -> None:
        with self.assertRaisesRegex(ConsensusInputError, "duplicate evidence ID"):
            decide(records=(evidence(), evidence()))

    def test_unknown_evidence_reference_is_rejected(self) -> None:
        with self.assertRaisesRegex(ConsensusInputError, "unknown evidence reference"):
            decide((assessment(ROLES[0], evidence_ids=("missing",)),))

    def test_cross_scope_candidate_or_round_is_rejected_for_all_inputs(self) -> None:
        for field in ("scope_id", "candidate_id", "round_id"):
            for kind, value in (
                ("assessment", assessment(ROLES[0])),
                ("evidence", evidence()),
                ("coverage", coverage(CheckState.COMPLETED)),
            ):
                with self.subTest(field=field, kind=kind):
                    wrong = replace(value, **{field: "other"})
                    with self.assertRaisesRegex(ConsensusInputError, "identity mismatch"):
                        if kind == "assessment":
                            decide((wrong,))
                        elif kind == "evidence":
                            decide(records=(wrong,))
                        else:
                            decide(checks=wrong)

    def test_completed_assessment_requires_valid_verdict(self) -> None:
        with self.assertRaises(ConsensusInputError):
            assessment(ROLES[0], None)
        with self.assertRaises(ConsensusInputError):
            assessment(ROLES[0], "VULNERABLE")

    def test_noncompleted_assessment_may_not_submit_vote(self) -> None:
        with self.assertRaisesRegex(ConsensusInputError, "cannot vote"):
            assessment(ROLES[0], Verdict.NOT_DETECTED, AssessmentState.TIMEOUT)

    def test_unknown_role_is_rejected(self) -> None:
        with self.assertRaises(ConsensusInputError):
            assessment("MAGI-04")

    def test_duplicate_required_checks_are_rejected(self) -> None:
        check = RequiredCheck("check-01", CheckState.COMPLETED)
        with self.assertRaisesRegex(ConsensusInputError, "duplicate required"):
            VerificationCoverage(*IDENTITY, checks=(check, check))

    def test_duplicate_evidence_references_are_rejected(self) -> None:
        with self.assertRaisesRegex(ConsensusInputError, "duplicates"):
            assessment(ROLES[0], evidence_ids=("ev", "ev"))

    def test_invalid_model_values_are_rejected(self) -> None:
        with self.assertRaises(ConsensusInputError):
            replace(CANDIDATE, candidate_id=" ")
        with self.assertRaises(ConsensusInputError):
            replace(evidence(), observed_at=datetime(2026, 1, 1))
        with self.assertRaises(ConsensusInputError):
            replace(evidence(), reproducible="yes")
        with self.assertRaises(ConsensusInputError):
            replace(evidence(), validation="VALIDATED")
        with self.assertRaises(ConsensusInputError):
            RequiredCheck("x", "COMPLETED")

    def test_input_sequences_are_copied_and_frozen(self) -> None:
        refs = ["proof-01"]
        a = assessment(ROLES[0], evidence_ids=refs)
        refs.clear()
        self.assertEqual(a.evidence_ids, ("proof-01",))
        with self.assertRaises(FrozenInstanceError):
            a.verdict = Verdict.NOT_DETECTED
        checks = [RequiredCheck("check-01", CheckState.COMPLETED)]
        cov = VerificationCoverage(*IDENTITY, checks=checks)
        checks.clear()
        self.assertTrue(cov.complete)

    def test_wrong_input_types_fail_closed(self) -> None:
        with self.assertRaises(ConsensusInputError):
            evaluate_consensus("not-candidate", ROUND, ())
        with self.assertRaises(ConsensusInputError):
            evaluate_consensus(CANDIDATE, "", ())
        with self.assertRaises(ConsensusInputError):
            decide(("invalid",))
        with self.assertRaises(ConsensusInputError):
            decide(records=("invalid",))
        with self.assertRaises(ConsensusInputError):
            decide(checks="invalid")


if __name__ == "__main__":
    unittest.main()
