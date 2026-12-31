"""Policy fixtures, trusted evidence boundary and confusion-matrix regression."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.benchmark_workspace import (
    evaluate_benchmark, prepare_benchmark, render_benchmark_markdown,
)
from magi_sec.adapters.local_fixtures import (
    CASES, CORPUS_VERSION, FIXTURE_SCOPE, Control, ProbeObservation, Response,
    SyntheticAPI, execute_fixture,
)
from magi_sec.application.benchmark import Metrics, Prediction
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.review import ReviewInputError, parse_request
from magi_sec.cli import main
from magi_sec.domain.models import EvidenceDirection, ParticipantRole

KEY = bytes(range(32))


class FixtureTests(unittest.TestCase):
    def test_corpus_has_balanced_pairs_and_repeatable_behavior(self):
        self.assertEqual(len(CASES), 12)
        self.assertEqual(len({case.case_id for case in CASES}), 12)
        for control in Control:
            pair = [case for case in CASES if case.control is control]
            self.assertEqual({case.expected for case in pair}, {EvidenceDirection.SUPPORTS, EvidenceDirection.REFUTES})
            self.assertEqual(len(pair), 2)
            for case in pair:
                with self.subTest(case=case.case_id):
                    result = execute_fixture(case)
                    self.assertTrue(result.valid)
                    self.assertEqual(result.direction, case.expected)
                    self.assertEqual(result.observations[0], result.observations[1])
                    self.assertEqual(len(result.checks), 3)

    def test_oracle_uses_runtime_outcome_not_expected_label(self):
        case = CASES[0]
        wrong_label = replace(case, expected=EvidenceDirection.SUPPORTS)
        self.assertEqual(execute_fixture(wrong_label).direction, EvidenceDirection.REFUTES)

    def test_missing_required_coverage_cannot_validate_fixture(self):
        good = execute_fixture(CASES[0])
        self.assertFalse(replace(good, checks=()).valid)
        self.assertFalse(replace(good, observations=good.observations[:1]).valid)

    def test_broken_authorized_baseline_does_not_validate_denial(self):
        with patch.object(SyntheticAPI, "owned_report", return_value=Response(403)):
            result = execute_fixture(CASES[0])
        self.assertFalse(result.valid)
        self.assertIsNone(result.direction)

    def test_unexpected_result_does_not_validate_access(self):
        with patch.object(SyntheticAPI, "owned_report", side_effect=[Response(200, True), Response(500)] * 2):
            result = execute_fixture(CASES[0])
        self.assertFalse(result.valid)
        self.assertIsNone(result.direction)

    def test_nonreproducible_behavior_is_unavailable(self):
        with patch("magi_sec.adapters.local_fixtures._probe", side_effect=[
            ProbeObservation(True, "permitted-with-marker", EvidenceDirection.SUPPORTS),
            ProbeObservation(True, "denied-without-marker", EvidenceDirection.REFUTES),
        ]):
            result = execute_fixture(CASES[0])
        self.assertFalse(result.valid)
        self.assertIsNone(result.direction)

    def test_probe_exception_is_not_leaked(self):
        with patch("magi_sec.adapters.local_fixtures._probe", side_effect=RuntimeError("PRIVATE-ERROR")):
            result = execute_fixture(CASES[0])
        self.assertFalse(result.valid)
        self.assertNotIn("PRIVATE-ERROR", str(result))


class MetricTests(unittest.TestCase):
    def test_unresolved_cases_are_not_true_negatives_or_explicit_false_negatives(self):
        metrics = Metrics()
        for expected, prediction in [
            (True, Prediction.POSITIVE), (True, Prediction.NEGATIVE),
            (True, Prediction.UNRESOLVED), (False, Prediction.POSITIVE),
            (False, Prediction.NEGATIVE), (False, Prediction.UNRESOLVED),
        ]:
            metrics.add(expected_positive=expected, prediction=prediction)
        report = metrics.report()
        for name in ("true_positive", "true_negative", "false_positive", "false_negative",
                     "unresolved_positive", "unresolved_negative"):
            self.assertEqual(report[name], 1)
        self.assertEqual(report["precision"], 0.5)
        self.assertEqual(report["recall"], 1 / 3)
        self.assertEqual(report["false_positive_rate"], 1 / 3)
        self.assertEqual(report["decision_coverage"], 4 / 6)
        self.assertEqual(report["resolved_accuracy"], 0.5)

    def test_undefined_rates_are_null(self):
        report = Metrics().report()
        for name in ("precision", "recall", "false_positive_rate", "decision_coverage", "resolved_accuracy"):
            self.assertIsNone(report[name])


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.bundle = self.root / "run"
        self.manifest = prepare_benchmark(self.bundle, KEY, "benchmark-round")

    def verdict(self, case, role, verdict, **overrides):
        value = {
            "schema_version": "magi-participant-verdict/1", "scope_id": FIXTURE_SCOPE,
            "candidate_id": case.case_id, "round_id": "benchmark-round", "role": role.value,
            "run_id": f"synthetic-{case.case_id}-{role.value}", "verdict": verdict,
            "rationale": "PRIVATE-SYNTHETIC-RATIONALE", "evidence_ids": ["fixture-observation"],
            "limitations": ["unvalidated model opinion"], "checks_attempted": [],
            "provider": "PRIVATE-UNTRUSTED-PROVIDER",
            **overrides,
        }
        path = self.bundle / "verdicts" / role.value / f"{case.case_id}.json"
        path.write_text(json.dumps(value))
        return path

    def fill(self, prediction):
        for case in CASES:
            for role in ParticipantRole:
                self.verdict(case, role, prediction(case))

    def test_manifest_requests_do_not_copy_label_or_trusted_evidence(self):
        self.assertEqual(self.manifest["fixture_cases"], 12)
        self.assertEqual(self.manifest["corpus_version"], CORPUS_VERSION)
        self.assertEqual(len(self.manifest["requests"]), 12)
        for case in CASES:
            raw = (self.bundle / "requests" / f"{case.case_id}.json").read_bytes()
            request = parse_request(raw)
            self.assertEqual(request.candidate.scope_id, FIXTURE_SCOPE)
            self.assertEqual(len(request.observations), 2)
            self.assertNotIn(b'"expected"', raw)
            self.assertNotIn(b'"validation"', raw)
            self.assertNotIn(b'"omitted"', raw)
            self.assertNotIn(b"fixture-verified-behavior", raw)
        if os.name == "posix":
            self.assertEqual(self.bundle.stat().st_mode & 0o777, 0o700)
            self.assertEqual((self.bundle / "manifest.json").stat().st_mode & 0o777, 0o600)

    def test_no_votes_validates_fixture_execution_but_never_fabricates_decision(self):
        report = evaluate_benchmark(self.bundle, KEY)
        self.assertEqual(report["counts"]["valid_oracles"], 12)
        self.assertEqual(report["counts"]["validated_fixture_records"], 12)
        self.assertEqual(report["counts"]["participant_states"]["UNAVAILABLE"], 36)
        self.assertEqual(report["counts"]["finding_statuses"]["INCONCLUSIVE"], 12)
        self.assertEqual(report["production_coverage"], "NOT_ATTESTED")
        self.assertTrue(report["has_warnings"])
        for metrics in report["metrics"].values():
            self.assertEqual(metrics["unresolved_positive"], 6)
            self.assertEqual(metrics["unresolved_negative"], 6)
            self.assertIsNone(metrics["precision"])
            self.assertEqual(metrics["recall"], 0)
            self.assertEqual(metrics["decision_coverage"], 0)
        self.assertTrue(all(f["coverage_complete"] for f in report["findings"]))

    def test_correct_synthetic_votes_confirm_and_refute_only_fixture_policy(self):
        self.fill(lambda case: "VULNERABLE" if case.expected is EvidenceDirection.SUPPORTS else "NOT_DETECTED")
        report = evaluate_benchmark(self.bundle, KEY)
        self.assertFalse(report["has_warnings"])
        self.assertEqual(report["counts"]["finding_statuses"]["CONFIRMED"], 6)
        self.assertEqual(report["counts"]["finding_statuses"]["NOT_DETECTED"], 6)
        for metrics in report["metrics"].values():
            self.assertEqual(metrics["true_positive"], 6)
            self.assertEqual(metrics["true_negative"], 6)
            self.assertEqual(metrics["precision"], 1)
            self.assertEqual(metrics["recall"], 1)
        self.assertNotIn("PRIVATE-", json.dumps(report))
        self.assertNotIn("synthetic-api-01-MAGI", json.dumps(report))

    def test_wrong_majority_is_recorded_and_trusted_contradiction_blocks_it(self):
        self.fill(lambda case: "NOT_DETECTED" if case.expected is EvidenceDirection.SUPPORTS else "VULNERABLE")
        report = evaluate_benchmark(self.bundle, KEY)
        raw = report["metrics"]["initial_majority"]
        verified = report["metrics"]["evidence_aware_consensus"]
        self.assertEqual((raw["false_positive"], raw["false_negative"]), (6, 6))
        self.assertEqual((verified["false_positive"], verified["false_negative"]), (0, 0))
        self.assertEqual((verified["unresolved_positive"], verified["unresolved_negative"]), (6, 6))
        self.assertEqual(report["counts"]["finding_statuses"]["INCONCLUSIVE"], 12)
        self.assertTrue(all(f["reason"] == "CONTRADICTORY_EVIDENCE" for f in report["findings"]))

    def test_model_cannot_claim_validation_or_reference_unpublished_trusted_evidence(self):
        case = CASES[1]
        self.verdict(case, ParticipantRole.ANALYZER, "VULNERABLE", validation="VALIDATED")
        self.verdict(case, ParticipantRole.VERIFIER, "VULNERABLE", evidence_ids=["fixture-verified-behavior"])
        self.verdict(case, ParticipantRole.AUDITOR, "VULNERABLE")
        report = evaluate_benchmark(self.bundle, KEY)
        self.assertEqual(report["counts"]["participant_states"]["INVALID"], 2)
        finding = report["findings"][1]
        self.assertEqual(finding["status"], "INCONCLUSIVE")
        self.assertEqual(finding["votes"]["vulnerable"], 1)

    def test_failed_or_drifted_oracle_excluded_and_never_confirms(self):
        case = CASES[1]
        for role in ParticipantRole:
            self.verdict(case, role, "VULNERABLE")
        real_execute = execute_fixture
        def drifted(item):
            return execute_fixture(replace(item, omitted=None)) if item == case else real_execute(item)
        with patch("magi_sec.adapters.benchmark_workspace.execute_fixture", side_effect=drifted):
            report = evaluate_benchmark(self.bundle, KEY)
        self.assertEqual(report["counts"]["invalid_oracles"], 1)
        self.assertEqual(report["metrics"]["initial_majority"]["evaluated_cases"], 11)
        finding = report["findings"][1]
        self.assertFalse(finding["oracle_valid"])
        self.assertFalse(finding["coverage_complete"])
        self.assertEqual(finding["validated_evidence"], [])
        self.assertEqual(finding["status"], "POTENTIAL")
        self.assertTrue(report["has_warnings"])

    def test_prepare_fails_if_fixture_oracle_mismatch(self):
        destination = self.root / "bad-run"
        with patch.object(SyntheticAPI, "owned_report", return_value=Response(403)):
            with self.assertRaises(DetectorInputError):
                prepare_benchmark(destination, KEY, "bad-round")
        self.assertFalse(destination.exists())

    def test_integrity_failure_before_reexecuting_oracle(self):
        path = self.bundle / "requests" / f"{CASES[-1].case_id}.json"
        path.write_bytes(path.read_bytes() + b" ")
        with patch("magi_sec.adapters.benchmark_workspace.execute_fixture") as execute:
            with self.assertRaisesRegex(DetectorInputError, "integrity mismatch"):
                evaluate_benchmark(self.bundle, KEY)
        execute.assert_not_called()

    def test_wrong_key_and_nonascii_seal_rejected(self):
        with self.assertRaisesRegex(DetectorInputError, "seal mismatch"):
            evaluate_benchmark(self.bundle, b"x" * 32)
        path = self.bundle / "manifest.json"
        content = json.loads(path.read_text())
        content["manifest_hmac_sha256"] = "가" * 64
        path.write_text(json.dumps(content))
        with self.assertRaisesRegex(DetectorInputError, "seal mismatch"):
            evaluate_benchmark(self.bundle, KEY)

    def test_symlink_and_oversized_verdicts_do_not_vote(self):
        case = CASES[0]
        original = self.verdict(case, ParticipantRole.ANALYZER, "VULNERABLE")
        copy = self.root / "copied.json"
        copy.write_bytes(original.read_bytes())
        original.unlink()
        original.symlink_to(copy)
        oversized = self.verdict(case, ParticipantRole.VERIFIER, "VULNERABLE")
        oversized.write_bytes(b"x" * (64 * 1024 + 1))
        report = evaluate_benchmark(self.bundle, KEY)
        self.assertEqual(report["counts"]["participant_states"]["INVALID"], 2)

    def test_existing_bundle_not_overwritten(self):
        before = (self.bundle / "manifest.json").read_bytes()
        with self.assertRaises(DetectorInputError):
            prepare_benchmark(self.bundle, KEY, "another-round")
        self.assertEqual((self.bundle / "manifest.json").read_bytes(), before)

    def test_cli_and_markdown(self):
        def invoke(args):
            out, errors = StringIO(), StringIO()
            with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True):
                with redirect_stdout(out), redirect_stderr(errors):
                    status = main(args)
            return status, out.getvalue()
        dest = self.root / "other"
        status, raw = invoke(["benchmark-prepare", "--output-dir", str(dest), "--round-id", "another-round"])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(raw)["fixture_cases"], 12)
        status, output = invoke(["benchmark-evaluate", "--run-dir", str(dest), "--format", "markdown"])
        self.assertEqual(status, 3)
        self.assertIn("Valid oracles: 12", output)
        self.assertIn("unresolved_positive", output)
        self.assertIn("no production coverage", output)
        self.assertEqual(invoke(["benchmark-evaluate", "--run-dir", str(self.root / "missing")])[0], 2)

    def test_evaluate_does_not_modify_workspace(self):
        before = {p.relative_to(self.bundle): p.read_bytes() for p in self.bundle.rglob("*") if p.is_file()}
        evaluate_benchmark(self.bundle, KEY)
        after = {p.relative_to(self.bundle): p.read_bytes() for p in self.bundle.rglob("*") if p.is_file()}
        self.assertEqual(before, after)
