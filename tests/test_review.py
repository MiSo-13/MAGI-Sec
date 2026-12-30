"""Offline review: untrusted inputs, failures and consensus integration."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

from magi_sec.application.report import render_json
from magi_sec.application.review import (
    MAX_INPUT_BYTES,
    ReviewInputError,
    collect_review,
    parse_request,
    parse_verdict,
)
from magi_sec.cli import main, read_document
from magi_sec.domain.models import (
    AssessmentState,
    EvidenceDirection,
    EvidenceValidation,
    FindingStatus,
    ParticipantRole,
)

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples/manual-review"
ROLES = tuple(ParticipantRole)


def raw(value):
    return json.dumps(value).encode()


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.request_data = json.loads((EXAMPLE / "request.json").read_text())
        self.request = parse_request(raw(self.request_data))
        self.results = {
            role: json.loads((EXAMPLE / f"{name}.json").read_text())
            for role, name in zip(ROLES, ("analyzer", "verifier", "auditor"), strict=True)
        }

    def collect(self):
        return collect_review(self.request, {r: raw(v) for r, v in self.results.items()})

    def test_synthetic_majority_is_potential(self):
        decision = self.collect()
        self.assertEqual(decision.status, FindingStatus.POTENTIAL)
        self.assertEqual(decision.votes.vulnerable, 2)
        self.assertEqual(decision.votes.abstain, 1)
        self.assertEqual(decision.evidence[0].validation, EvidenceValidation.UNVALIDATED)
        report = json.loads(render_json(decision))
        self.assertEqual(report["schema_version"], "magi-review-report/1")
        self.assertEqual(report["session_isolation"], "not_attested")

    def test_two_negative_votes_cannot_attest_coverage(self):
        for result in self.results.values():
            result["verdict"] = "NOT_DETECTED"
        decision = self.collect()
        self.assertEqual(decision.status, FindingStatus.INCONCLUSIVE)
        self.assertFalse(decision.coverage.complete)

    def test_trusted_caller_can_supply_reproducible_evidence(self):
        verified = replace(self.request.observations[0], evidence_id="trusted",
                           direction=EvidenceDirection.SUPPORTS,
                           validation=EvidenceValidation.VALIDATED, reproducible=True)
        decision = collect_review(
            self.request, {r: raw(v) for r, v in self.results.items()},
            trusted_evidence=(verified,),
        )
        self.assertEqual(decision.status, FindingStatus.CONFIRMED)

    def test_verdict_cannot_supply_validation_or_coverage(self):
        for key, value in (("validation", "VALIDATED"), ("coverage", True), ("state", "COMPLETED")):
            with self.subTest(key=key):
                result = dict(self.results[ROLES[0]], **{key: value})
                with self.assertRaises(ReviewInputError):
                    parse_verdict(raw(result), self.request, ROLES[0])

    def test_request_cannot_supply_validation(self):
        self.request_data["observations"][0]["validation"] = "VALIDATED"
        with self.assertRaises(ReviewInputError):
            parse_request(raw(self.request_data))

    def test_rejects_bad_request_documents(self):
        for payload in (b"[]", b'{"x":1,"x":2}', b"\xff", b"{" * 3000, b" " * (MAX_INPUT_BYTES + 1)):
            with self.subTest(payload=payload[:20]), self.assertRaises(ReviewInputError):
                parse_request(payload)

    def test_request_requires_timezone_and_unique_observation_ids(self):
        original = self.request_data["observations"][0]
        self.request_data["observations"] = [original, original]
        with self.assertRaises(ReviewInputError):
            parse_request(raw(self.request_data))
        self.request_data["observations"] = [dict(original, observed_at="2026-01-01")]
        with self.assertRaises(ReviewInputError):
            parse_request(raw(self.request_data))

    def test_invalid_identity_and_unknown_evidence_are_not_votes(self):
        for key, value in (
            ("scope_id", "other"), ("candidate_id", "other"), ("round_id", "other"),
            ("role", "MAGI-02"), ("evidence_ids", ["invented"]), ("verdict", "CONFIRMED"),
            ("rationale", "secret\nline"), ("limitations", ["same", "same"]),
        ):
            with self.subTest(key=key):
                result = dict(self.results[ROLES[0]], **{key: value})
                decision = collect_review(
                    self.request, {ROLES[0]: raw(result), ROLES[1]: raw(self.results[ROLES[1]])},
                )
                self.assertEqual(decision.assessments[0].state, AssessmentState.INVALID)
                self.assertEqual(decision.votes.vulnerable, 1)
                self.assertEqual(decision.status, FindingStatus.INCONCLUSIVE)

    def test_duplicate_run_ids_invalidate_both_regardless_of_order(self):
        self.results[ROLES[1]]["run_id"] = self.results[ROLES[0]]["run_id"]
        decision = self.collect()
        self.assertEqual(decision.votes.vulnerable, 0)
        self.assertEqual(decision.votes.failed, 2)
        self.assertEqual(decision.assessments[0].state, AssessmentState.INVALID)
        self.assertEqual(decision.assessments[1].state, AssessmentState.INVALID)

    def test_missing_and_timeout_remain_separate(self):
        decision = collect_review(self.request, {ROLES[0]: AssessmentState.TIMEOUT})
        self.assertEqual(decision.assessments[0].state, AssessmentState.TIMEOUT)
        self.assertEqual(decision.assessments[1].state, AssessmentState.UNAVAILABLE)
        self.assertEqual(decision.votes.failed, 3)
        self.assertEqual(decision.votes.vulnerable, 0)
        self.assertEqual(render_json(decision), render_json(
            collect_review(self.request, {ROLES[0]: AssessmentState.TIMEOUT})))

    def test_invalid_json_does_not_abort_other_participants(self):
        decision = collect_review(
            self.request, {ROLES[0]: b"not JSON", ROLES[1]: raw(self.results[ROLES[1]]),
                           ROLES[2]: raw(self.results[ROLES[2]])},
        )
        self.assertEqual(decision.votes.failed, 1)
        self.assertEqual(decision.votes.vulnerable, 1)
        self.assertEqual(decision.votes.abstain, 1)

    def test_cli_report_exit_is_not_security_verdict(self):
        out = StringIO()
        with redirect_stdout(out):
            code = main(["review", "--request", str(EXAMPLE / "request.json"),
                         "--analyzer", str(EXAMPLE / "analyzer.json"),
                         "--verifier", str(EXAMPLE / "verifier.json"),
                         "--auditor", str(EXAMPLE / "auditor.json")])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue())["decision"]["status"], "POTENTIAL")

    def test_missing_request_fails_without_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(main(["review", "--request", str(Path(tmp) / "missing")]), 2)
            self.assertEqual(out.getvalue(), "")
            self.assertIn("request is unreadable", err.getvalue())

    def test_cli_oversized_and_missing_verdicts_remain_nonvotes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "large.json"
            path.write_bytes(b"x" * (MAX_INPUT_BYTES + 1))
            out = StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["review", "--request", str(EXAMPLE / "request.json"),
                                       "--analyzer", str(path), "--verifier", str(Path(tmp) / "missing")]), 0)
            decision = json.loads(out.getvalue())["decision"]
            self.assertEqual(decision["assessments"][0]["state"], "INVALID")
            self.assertEqual(decision["assessments"][1]["state"], "UNAVAILABLE")

    def test_read_rejects_directory_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ReviewInputError):
                read_document(root)
            link = root / "link"
            try:
                link.symlink_to(EXAMPLE / "request.json")
            except OSError:
                self.skipTest("symlink creation unavailable")
            with self.assertRaises(ReviewInputError):
                read_document(link)
