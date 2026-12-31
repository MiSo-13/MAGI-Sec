"""Metrics for a labeled, fixed synthetic corpus; unresolved is not negative."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from magi_sec.domain.models import ConsensusDecision, FindingStatus, Verdict


class Prediction(StrEnum):
    POSITIVE = "POSITIVE"
    NEGATIVE = "NEGATIVE"
    UNRESOLVED = "UNRESOLVED"


def participant_prediction(verdict: Verdict | None) -> Prediction:
    if verdict is Verdict.VULNERABLE:
        return Prediction.POSITIVE
    if verdict is Verdict.NOT_DETECTED:
        return Prediction.NEGATIVE
    return Prediction.UNRESOLVED


def majority_prediction(decision: ConsensusDecision) -> Prediction:
    if decision.votes.vulnerable >= 2:
        return Prediction.POSITIVE
    if decision.votes.not_detected >= 2:
        return Prediction.NEGATIVE
    return Prediction.UNRESOLVED


def verified_prediction(decision: ConsensusDecision) -> Prediction:
    if decision.status is FindingStatus.CONFIRMED:
        return Prediction.POSITIVE
    if decision.status is FindingStatus.NOT_DETECTED:
        return Prediction.NEGATIVE
    return Prediction.UNRESOLVED


@dataclass(slots=True)
class Metrics:
    true_positive: int = 0
    false_positive: int = 0
    true_negative: int = 0
    false_negative: int = 0
    unresolved_positive: int = 0
    unresolved_negative: int = 0

    def add(self, *, expected_positive: bool, prediction: Prediction) -> None:
        if prediction is Prediction.POSITIVE:
            if expected_positive:
                self.true_positive += 1
            else:
                self.false_positive += 1
        elif prediction is Prediction.NEGATIVE:
            if expected_positive:
                self.false_negative += 1
            else:
                self.true_negative += 1
        elif expected_positive:
            self.unresolved_positive += 1
        else:
            self.unresolved_negative += 1

    def report(self) -> dict:
        tp, fp, tn, fn = self.true_positive, self.false_positive, self.true_negative, self.false_negative
        up, un = self.unresolved_positive, self.unresolved_negative
        resolved = tp + fp + tn + fn
        positives, negatives = tp + fn + up, tn + fp + un
        def rate(numerator: int, denominator: int) -> float | None:
            return numerator / denominator if denominator else None

        return {
            "true_positive": tp, "false_positive": fp, "true_negative": tn, "false_negative": fn,
            "unresolved_positive": up, "unresolved_negative": un,
            "evaluated_cases": positives + negatives,
            "resolved_cases": resolved,
            "precision": rate(tp, tp + fp),
            "recall": rate(tp, positives),
            "false_positive_rate": rate(fp, negatives),
            "decision_coverage": rate(resolved, positives + negatives),
            "resolved_accuracy": rate(tp + tn, resolved),
        }
