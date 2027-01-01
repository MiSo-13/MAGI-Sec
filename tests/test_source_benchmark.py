"""Public static corpus scoring; no actual providers, frameworks or scanners."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.artifact_codec import canonical_json, keyed_digest
from magi_sec.adapters.source_benchmark import evaluate_source_benchmark, prepare_source_benchmark
from magi_sec.adapters.source_benchmark_corpus import source_cases
from magi_sec.adapters.source_context import _seal, load_source_context
from magi_sec.adapters.source_discovery import discovery_prompt
from magi_sec.adapters.local_cli import StructuredResult
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.cli import main
from magi_sec.domain.models import AssessmentState

KEY = bytes(range(32))


def candidate(case, **overrides):
    return {"path": case.path, "start_line": case.anchor_start, "end_line": case.anchor_end,
            "cwe_id": case.accepted_cwes[0], "severity": "medium", **overrides}


class SourceBenchmarkTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.context = self.root / "context.json"
        self.proposals = self.root / "proposals.json"
        self.cases = source_cases("all")

    def invoke(self, args):
        output, error = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True), \
                redirect_stdout(output), redirect_stderr(error):
            code = main(args)
        return code, output.getvalue(), error.getvalue()

    def prepare(self, corpus="all"):
        return prepare_source_benchmark(self.context, KEY, corpus)

    def write_proposals(self, rows, state="COMPLETED"):
        self.proposals.write_bytes(canonical_json({
            "schema_version": "magi-source-candidates/1", "state": state, "candidates": rows,
        }))

    def score(self):
        return evaluate_source_benchmark(self.context, self.proposals, KEY)

    def positives(self):
        return [case for case in self.cases if case.expected_positive]

    def test_corpus_deterministic_balanced_private_and_no_overwrite(self):
        with patch("magi_sec.commands.source.LocalCLIAdapter") as client:
            report = self.prepare()
            other = self.root / "other.json"
            self.assertEqual(report, prepare_source_benchmark(other, KEY, "all"))
            self.assertEqual(self.context.read_bytes(), other.read_bytes())
            self.assertEqual(report["fixture_count"], 12)
            self.assertEqual(report["selected_lines"], 196)
            self.assertEqual(self.context.stat().st_mode & 0o777, 0o600)
            self.assertFalse(report["provider_called"])
            self.assertFalse(report["source_executed"])
            self.assertEqual(report["coverage"], "NOT_ATTESTED")
            for framework in ("django", "spring"):
                cases = source_cases(framework)
                self.assertEqual(len(cases), 6)
                self.assertEqual(sum(case.expected_positive for case in cases), 3)
                for control in ("authentication", "object_authorization", "private_download_cache"):
                    self.assertEqual({case.expected_positive for case in cases if case.control == control}, {False, True})
            with self.assertRaises(FileExistsError):
                self.prepare()
            client.assert_not_called()
        self.assertEqual(self.context.read_bytes(), other.read_bytes())

    def test_perfect_synthetic_proposals_score_by_framework_and_control(self):
        preview = self.prepare()
        # These are label-derived synthetic test rows, NOT observed AI accuracy.
        self.write_proposals([candidate(case) for case in self.positives()])
        report = self.score()
        metric = report["metrics"]
        self.assertEqual((metric["true_positive"], metric["true_negative"],
                          metric["false_positive"], metric["false_negative"]), (6, 6, 0, 0))
        self.assertEqual(metric["precision"], 1)
        self.assertEqual(metric["recall"], 1)
        self.assertEqual(report["strict_proposal_precision"], 1)
        self.assertEqual(report["metrics_by_framework"]["spring"]["true_positive"], 3)
        self.assertEqual(report["metrics_by_control"]["authentication"]["true_negative"], 2)
        self.assertEqual(report["prompt_bytes"], preview["prompt_bytes"])
        self.assertFalse(report["has_warnings"])
        self.assertFalse(report["proposal_origin_verified"])
        self.assertFalse(report["runtime_policy_verified"])
        self.assertNotIn("synthetic-private-report", json.dumps(report))
        saved = report.pop("report_hmac_sha256")
        self.assertEqual(saved, keyed_digest(KEY, b"source-benchmark-report/1", canonical_json(report)))

    def test_duplicates_wrong_labels_broad_ranges_and_false_positives(self):
        self.prepare()
        positive = self.positives()[0]
        negative = next(case for case in self.cases if not case.expected_positive)
        self.write_proposals([
            candidate(positive, cwe_id=positive.accepted_cwes[-1]),
            candidate(positive, severity="critical"),
            candidate(negative),
            candidate(positive, cwe_id="UNKNOWN"),
            candidate(positive, start_line=1, end_line=len(positive.source.splitlines())),
            candidate(positive, start_line=1, end_line=1),
        ])
        report = self.score()
        self.assertEqual(report["proposal_counts"], {
            "total": 6, "matched_positive": 1, "matched_negative": 1,
            "duplicate_matches": 1, "unmatched_proposals": 3,
        })
        metric = report["metrics"]
        self.assertEqual((metric["true_positive"], metric["false_positive"],
                          metric["false_negative"], metric["true_negative"]), (1, 1, 5, 5))
        self.assertAlmostEqual(report["strict_proposal_precision"], 1 / 6)
        self.assertEqual(metric["precision"], 0.5)
        self.assertTrue(report["has_warnings"])

    def test_missing_candidates_in_completed_vs_partial_or_failed(self):
        self.prepare()
        self.write_proposals([])
        report = self.score()
        self.assertEqual((report["metrics"]["false_negative"], report["metrics"]["true_negative"]), (6, 6))
        self.assertIsNone(report["strict_proposal_precision"])
        self.assertTrue(report["has_warnings"])
        for state in ("PARTIAL", "FAILED"):
            self.write_proposals([], state)
            metric = self.score()["metrics"]
            self.assertEqual((metric["false_negative"], metric["true_negative"],
                              metric["unresolved_positive"], metric["unresolved_negative"]), (0, 0, 6, 6))
        self.write_proposals([candidate(self.positives()[0])], "PARTIAL")
        report = self.score()
        self.assertEqual(report["metrics"]["true_positive"], 1)
        self.assertEqual(report["metrics"]["unresolved_positive"], 5)
        self.assertAlmostEqual(report["metrics"]["recall"], 1 / 6)
        unavailable = evaluate_source_benchmark(self.context, None, KEY)
        self.assertEqual(unavailable["discovery_state"], "UNAVAILABLE")
        self.assertIsNone(unavailable["proposals_hmac_sha256"])
        self.assertEqual(unavailable["metrics"]["unresolved_positive"], 6)

    def test_refuse_invalid_candidates_before_scoring(self):
        self.prepare("django")
        positive = self.positives()[0]
        for row in (candidate(positive, path="../other.py"),
                    candidate(positive, start_line=999, end_line=999),
                    candidate(positive, extra="unexpected"),
                    candidate(positive, start_line=True),
                    candidate(source_cases("spring")[0]),
                    candidate(positive, cwe_id="CWE-000"),
                    candidate(positive, severity="invalid")):
            with self.subTest(row=row):
                self.write_proposals([row])
                with self.assertRaises(DetectorInputError):
                    self.score()
        self.write_proposals([candidate(positive)], "FAILED")
        with self.assertRaises(DetectorInputError):
            self.score()

    def test_context_tamper_even_with_reseal_or_wrong_key_is_refused(self):
        self.prepare()
        self.write_proposals([])
        with self.assertRaises(DetectorInputError):
            evaluate_source_benchmark(self.context, self.proposals, bytes(32))
        data = json.loads(self.context.read_bytes())
        data["slices"][0]["source"] = data["slices"][0]["source"].replace(
            "synthetic-private-summary", "synthetic-private-summarz")
        self.context.write_bytes(canonical_json(data))
        with self.assertRaises(DetectorInputError):
            self.score()
        del data["context_hmac_sha256"]
        data["context_hmac_sha256"] = _seal(data, KEY)
        # This is valid in the general source-context format, but not the fixed benchmark.
        self.context.write_bytes(canonical_json(data))
        load_source_context(self.context.read_bytes(), KEY)
        with self.assertRaises(DetectorInputError):
            self.score()

    def test_cli_subset_and_markdown_warning_status(self):
        code, out, err = self.invoke(["source-benchmark-prepare", "--corpus", "spring",
                                      "--output", str(self.context)])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["fixture_count"], 6)
        self.write_proposals([candidate(case) for case in source_cases("spring") if case.expected_positive])
        args = ["source-benchmark-evaluate", "--context", str(self.context), "--input", str(self.proposals)]
        code, out, err = self.invoke(args)
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["metrics"]["true_positive"], 3)
        code, markdown, err = self.invoke(args + ["--format", "markdown"])
        self.assertEqual(code, 0, err)
        self.assertIn("Strict proposal precision: 100.0%", markdown)
        self.assertNotIn("synthetic-private-report", markdown)
        self.write_proposals([], "PARTIAL")
        code, out, err = self.invoke(args)
        self.assertEqual(code, 3, err)
        self.assertEqual(json.loads(out)["metrics"]["unresolved_negative"], 3)
        code, out, err = self.invoke(["source-benchmark-evaluate", "--context", str(self.context), "--unavailable"])
        self.assertEqual(code, 3, err)
        self.assertEqual(json.loads(out)["discovery_state"], "UNAVAILABLE")
        self.proposals.write_bytes(b"{}")
        self.assertEqual(self.invoke(args)[0], 2)

    def test_existing_discovery_runner_receives_source_without_labels_only_after_approval(self):
        preview = self.prepare("django")
        rows = [candidate(case) for case in source_cases("django") if case.expected_positive]
        response = canonical_json({"schema_version": "magi-source-candidates/1",
                                    "state": "COMPLETED", "candidates": rows})
        with patch("magi_sec.commands.source.LocalCLIAdapter") as client:
            client.return_value.run_structured.return_value = StructuredResult(
                AssessmentState.COMPLETED, "synthetic", response,
            )
            args = ["source-discover-run", "--context", str(self.context), "--client", "codex"]
            code, out, err = self.invoke(args + ["--dry-run"])
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["prompt_bytes"], preview["prompt_bytes"])
            self.assertEqual(self.invoke(args + ["--allow-provider-transfer",
                                                 "--output", str(self.proposals)])[0], 2)
            client.assert_not_called()
            code, out, err = self.invoke(args + ["--allow-provider-transfer",
                "--approved-context", preview["context_hmac_sha256"], "--output", str(self.proposals)])
            self.assertEqual(code, 0, err)
            prompt = client.return_value.run_structured.call_args.args[0]
            self.assertEqual(prompt, discovery_prompt(load_source_context(self.context.read_bytes(), KEY)))
            for forbidden in (b"expected_positive", b"accepted_cwes", b"anchor_start", b"label_registry", KEY.hex().encode()):
                self.assertNotIn(forbidden, prompt)
            self.assertEqual(self.score()["metrics"]["true_positive"], 3)

    def test_framework_guided_discovery_requires_both_approvals_and_records_bytes(self):
        from magi_sec.application.framework_guidance import framework_guidance
        preview = self.prepare("django")
        guidance = framework_guidance("django")
        response = canonical_json({"schema_version": "magi-source-candidates/1", "state": "COMPLETED",
                                   "candidates": [candidate(case) for case in source_cases("django")
                                                  if case.expected_positive]})
        args = ["source-discover-run", "--context", str(self.context), "--client", "claude",
                "--framework", "django"]
        with patch("magi_sec.commands.source.LocalCLIAdapter") as client:
            client.return_value.run_structured.return_value = StructuredResult(AssessmentState.COMPLETED, "synthetic", response)
            code, out, err = self.invoke(args + ["--dry-run"])
            self.assertEqual(code, 0, err)
            guided = json.loads(out)
            self.assertEqual(guided["framework_guidance"], guidance.summary())
            self.assertEqual(guided["prompt_bytes"], preview["prompt_bytes"] + len(guidance.text().encode()))
            base = args + ["--allow-provider-transfer", "--output", str(self.proposals)]
            context_approval = ["--approved-context", guided["context_hmac_sha256"]]
            guide_approval = ["--approved-guidance", guided["framework_guidance"]["guidance_sha256"]]
            self.assertEqual(self.invoke(base + context_approval)[0], 2)
            self.assertEqual(self.invoke(base + guide_approval)[0], 2)
            self.assertEqual(self.invoke(base + context_approval + ["--approved-guidance", "wrong"])[0], 2)
            self.assertEqual(self.invoke(args + ["--dry-run"] + guide_approval)[0], 2)
            self.assertFalse(self.proposals.exists())
            client.assert_not_called()
            code, out, err = self.invoke(base + context_approval + guide_approval)
            self.assertEqual(code, 0, err)
            prompt = client.return_value.run_structured.call_args.args[0]
            context = load_source_context(self.context.read_bytes(), KEY)
            self.assertEqual(prompt.replace(guidance.text().encode(), b"", 1), discovery_prompt(context))
            self.assertIn(b"get_queryset", prompt)
            self.assertNotIn(b"SecurityFilterChain", prompt)
        code, out, err = self.invoke(["source-benchmark-evaluate", "--context", str(self.context),
                                     "--input", str(self.proposals), "--framework", "django"])
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["declared_framework_guidance"], guidance.summary())
        self.assertEqual(report["prompt_bytes"], guided["prompt_bytes"])
        self.assertFalse(report["proposal_origin_verified"])
