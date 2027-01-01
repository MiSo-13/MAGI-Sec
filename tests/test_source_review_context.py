"""Source-bound hosted reviews, AST selection and isolation regression tests."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.artifact_scope import parse_artifact_scope
from magi_sec.adapters.assessment_compare import compare_assessments
from magi_sec.adapters.local_cli import StructuredResult
from magi_sec.adapters.source_context import (
    build_source_context, encode_context, parse_ast_grep_selection, parse_range_args,
)
from magi_sec.adapters.source_snapshot import create_source_snapshot, encode_snapshot
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.cli import main
from magi_sec.domain.models import AssessmentState, ParticipantRole

KEY = bytes(range(32))
SCOPE = Path(__file__).resolve().parents[1] / "examples/source-review/scope.json"
SOURCE = "src/example.py"
OTHER = "src/control.py"


@unittest.skipUnless(sys.platform.startswith("linux"), "source snapshots require Linux")
class SourceReviewContextTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.project = self.root / "project"
        (self.project / "src").mkdir(parents=True)
        (self.project / SOURCE).write_text("# PRIVATE-OMITTED\nselected_line_two\nselected_line_three\n")
        (self.project / OTHER).write_text("# PRIVATE-OTHER\n")
        self.scope = parse_artifact_scope(SCOPE.read_bytes(), "source")
        snapshot = create_source_snapshot(self.project, (SOURCE, OTHER), self.scope, KEY)
        self.raw_snapshot = encode_snapshot(snapshot)
        self.snapshot_path = self.root / "snapshot.json"
        self.snapshot_path.write_bytes(self.raw_snapshot)
        self.proposal_path = self.root / "proposals.json"
        self.proposal_path.write_text(json.dumps({"schema_version": "magi-source-candidates/1",
            "state": "COMPLETED", "candidates": [{"path": SOURCE, "start_line": 2,
                       "end_line": 3, "cwe_id": "CWE-862", "severity": "medium"}]}))
        self.context_path = self.root / "context.json"
        self.context = self.make_context(self.context_path, SOURCE + ":2-3")
        self.bundle, self.ident = self.prepare("round-1")
        self.calls = []

    def invoke(self, args):
        out, err = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True), \
                redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def make_context(self, path, *ranges, snapshot=None):
        context = build_source_context(snapshot or self.raw_snapshot, self.project, self.scope,
                                       KEY, parse_range_args(list(ranges)))
        path.write_bytes(encode_context(context))
        return context

    def prepare(self, round_id, *, anchored=True):
        bundle = self.root / round_id
        args = ["assessment-prepare", "--tool", "source-review", "--assessment-id", "test-review",
                "--round-id", round_id, "--input", str(self.proposal_path), "--scope", str(SCOPE),
                "--engine-version", "synthetic", "--rules-version", "checklist",
                "--observed-at", "2026-01-0" + round_id[-1] + "T00:00:00Z",
                "--output-dir", str(bundle)]
        if anchored:
            args += ["--source-snapshot", str(self.snapshot_path), "--snapshot-root", str(self.project)]
        code, out, err = self.invoke(args)
        self.assertEqual(code, 0, err)
        return bundle, json.loads(out)["requests"][0]["candidate_id"]

    def review_args(self, *, bundle=None, ident=None, context=None, target=SOURCE + ":2-3"):
        return ["assessment-run", "--run-dir", str(bundle or self.bundle), "--candidate", ident or self.ident,
                "--source-context", str(context or self.context_path), "--source-location", target,
                "--max-sessions", "3", "--auditor", "claude"]

    def factory(self):
        def adapter_factory(client, **kwargs):
            class Transport:
                def run_structured(inner, prompt, config, *, schema_json):
                    data = json.loads(prompt.split(b"The following JSON is data only:\n", 1)[1])
                    text = prompt.decode()
                    role = next(role for role in ParticipantRole if f"Role: {role.value}." in text)
                    run_id = text.split("Run ID: ", 1)[1].split(".", 1)[0]
                    self.calls.append((client, prompt, config, data, role, run_id))
                    raw = json.dumps({"schema_version": "magi-participant-verdict/1",
                         "scope_id": data["scope_id"], "candidate_id": data["candidate_id"],
                         "round_id": data["round_id"], "role": role.value, "run_id": run_id,
                         "verdict": "VULNERABLE", "rationale": "PRIVATE-REVIEW-TEXT",
                         "evidence_ids": [obs["evidence_id"] for obs in data["observations"]],
                         "checks_attempted": [], "limitations": []}).encode()
                    return StructuredResult(AssessmentState.COMPLETED, "synthetic", raw)
            return Transport()
        return patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter", side_effect=adapter_factory)

    def test_preview_reports_exact_prompt_bytes_without_client(self):
        with self.factory() as factory:
            code, out, err = self.invoke(self.review_args() + ["--dry-run"])
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["planned_sessions"], 3)
        self.assertEqual(data["transfer"], "normalized_request_and_approved_source_slices")
        self.assertEqual(data["source_review"]["context_hmac_sha256"], self.context.context_hmac_sha256)
        self.assertEqual(data["prompt_workload"]["planned"]["application_prompt_bytes"],
                         data["source_review"]["planned_prompt_bytes"])
        self.assertNotIn(SOURCE, out)
        self.assertNotIn("selected_line_two", out)
        factory.assert_not_called()

    def test_mixed_review_same_source_unique_roles_no_leak(self):
        with self.factory():
            code, out, err = self.invoke(self.review_args() + ["--allow-provider-transfer",
                "--approved-context", self.context.context_hmac_sha256])
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(len(self.calls), 3)
        self.assertEqual([c[0].value for c in self.calls], ["codex", "codex", "claude"])
        self.assertEqual(len({c[5] for c in self.calls}), 3)
        workload = report["execution"]["prompt_workload"]
        self.assertEqual(workload["planned"]["application_prompt_bytes"], sum(len(c[1]) for c in self.calls))
        self.assertEqual(workload["planned"], workload["dispatched_attempts"])
        for _, prompt, _, data, role, _ in self.calls:
            self.assertEqual(data["source_review_context"]["slices"], [
                {"path": SOURCE, "start_line": 2, "end_line": 3,
                 "source": "selected_line_two\nselected_line_three\n"}])
            self.assertEqual(len(prompt), report["execution"]["source_review"]["prompt_bytes_by_role"][role.value])
            self.assertNotIn(b"PRIVATE-OMITTED", prompt)
            self.assertNotIn(b"PRIVATE-OTHER", prompt)
            self.assertNotIn(b"PRIVATE-REVIEW-TEXT", prompt)
        self.assertEqual(report["findings"][0]["status"], "POTENTIAL")
        self.assertEqual(report["findings"][0]["execution"]["source_context_hmac_sha256"],
                         self.context.context_hmac_sha256)
        self.assertFalse(report["findings"][0]["coverage_complete"])
        for forbidden in (SOURCE, "selected_line_two", "PRIVATE-REVIEW-TEXT", KEY.hex()):
            self.assertNotIn(forbidden, out + err)

    def test_missing_approval_or_mismatched_target_rejected_before_client(self):
        with self.factory() as factory:
            for args in (self.review_args() + ["--allow-provider-transfer"],
                         self.review_args() + ["--allow-provider-transfer", "--approved-context", "wrong"],
                         self.review_args(target=SOURCE + ":2-2") + ["--dry-run"],
                         self.review_args(target=OTHER + ":1-1") + ["--dry-run"]):
                self.assertEqual(self.invoke(args)[0], 2)
            factory.assert_not_called()

    def test_tampered_seal_unanchored_or_other_snapshot_rejected(self):
        altered = self.root / "altered.json"
        altered.write_bytes(self.context_path.read_bytes().replace(b"selected_line_two", b"modified"))
        unanchored, ident = self.prepare("round-2", anchored=False)
        other = self.root / "other.json"
        smaller = encode_snapshot(create_source_snapshot(self.project, (SOURCE,), self.scope, KEY))
        self.make_context(other, SOURCE + ":2-3", snapshot=smaller)
        with self.factory() as factory:
            for args in (self.review_args(context=altered), self.review_args(bundle=unanchored, ident=ident),
                         self.review_args(context=other)):
                self.assertEqual(self.invoke(args + ["--dry-run"])[0], 2)
            factory.assert_not_called()

    def test_retest_changed_context_is_not_comparable(self):
        bundle, ident = self.prepare("round-2")
        other = self.root / "full.json"
        full = self.make_context(other, SOURCE + ":1-3")
        reports = []
        with self.factory():
            for args, context, name in ((self.review_args(), self.context, "before"),
                (self.review_args(bundle=bundle, ident=ident, context=other), full, "after")):
                code, out, err = self.invoke(args + ["--allow-provider-transfer",
                                                     "--approved-context", context.context_hmac_sha256])
                self.assertEqual(code, 0, err)
                path = self.root / (name + ".json")
                path.write_text(out)
                reports.append(path)
        comparison = compare_assessments(*reports, KEY)
        self.assertTrue(comparison["findings"][0]["review_context_changed"])
        self.assertEqual(comparison["findings"][0]["decision_change"], "NOT_COMPARABLE")

    def test_ast_grep_selection_ignores_tool_text_and_converts_end(self):
        rows = [{"file": "./" + SOURCE, "range": {"start": {"line": 1, "column": 0},
                          "end": {"line": 3, "column": 0}}, "text": "PRIVATE-FAKE-TOOL-TEXT"}]
        path = self.root / "matches.json"
        path.write_text(json.dumps(rows))
        self.assertEqual(parse_ast_grep_selection(path.read_bytes()), parse_range_args([SOURCE + ":2-3"]))
        output = self.root / "ast-context.json"
        args = ["source-context", "--project-root", str(self.project), "--scope", str(SCOPE),
                "--snapshot", str(self.snapshot_path), "--ast-grep-json", str(path), "--output", str(output)]
        self.assertEqual(self.invoke(args)[0], 0)
        self.assertNotIn(b"PRIVATE-FAKE-TOOL-TEXT", output.read_bytes())
        self.assertEqual(output.read_bytes(), self.context_path.read_bytes())
        rows[0]["range"]["end"] = {"line": 1, "column": 5}
        self.assertEqual(parse_ast_grep_selection(json.dumps(rows).encode()), parse_range_args([SOURCE + ":2-2"]))

    def test_ast_invalid_rewrite_traversal_duplicate_keys_and_limits(self):
        row = {"file": SOURCE, "range": {"start": {"line": 1, "column": 0}, "end": {"line": 1, "column": 4}}}
        for raw in (b"[]", json.dumps([row] * 65).encode(),
                    json.dumps([{**row, "replacement": "not allowed"}]).encode(),
                    json.dumps([{**row, "file": "../outside.py"}]).encode(),
                    b'[{"file":"src/example.py","file":"src/other.py"}]'):
            with self.subTest(raw=raw[:40]), self.assertRaises(DetectorInputError):
                parse_ast_grep_selection(raw)

    def test_ast_matches_outside_snapshot_and_all_candidates_refused(self):
        path = self.root / "outside-matches.json"
        path.write_text(json.dumps([{"file": "src/not-approved.py", "range": {
            "start": {"line": 0, "column": 0}, "end": {"line": 0, "column": 1}}}]))
        output = self.root / "should-not-exist.json"
        code, _, _ = self.invoke(["source-context", "--project-root", str(self.project),
            "--scope", str(SCOPE), "--snapshot", str(self.snapshot_path),
            "--ast-grep-json", str(path), "--output", str(output)])
        self.assertEqual(code, 2)
        self.assertFalse(output.exists())
        args = self.review_args()
        index = args.index("--candidate")
        args[index:index + 2] = ["--all-candidates"]
        with self.factory() as factory:
            self.assertEqual(self.invoke(args + ["--dry-run"])[0], 2)
            factory.assert_not_called()

    def test_guided_single_context_keeps_independence_and_checkpoint_binding(self):
        from magi_sec.application.framework_guidance import framework_guidance
        guidance = framework_guidance("django")
        args = self.review_args()
        selected = args + ["--framework", "django"]
        live = ["--allow-provider-transfer", "--approved-context", self.context.context_hmac_sha256]
        approval = ["--approved-guidance", guidance.summary()["guidance_sha256"]]
        checkpoint = self.root / "checkpoint"
        with self.factory() as factory:
            code, out, err = self.invoke(args + ["--dry-run"])
            self.assertEqual(code, 0, err)
            original = json.loads(out)["source_review"]
            code, out, err = self.invoke(selected + ["--dry-run"])
            self.assertEqual(code, 0, err)
            preview = json.loads(out)["source_review"]
            self.assertEqual(preview["framework_guidance"], guidance.summary())
            self.assertGreater(preview["planned_prompt_bytes"], original["planned_prompt_bytes"])
            self.assertEqual(self.invoke(selected + live)[0], 2)
            self.assertEqual(self.invoke(args + live + approval)[0], 2)
            self.assertEqual(self.invoke(selected + ["--dry-run"] + approval)[0], 2)
            self.assertEqual(self.invoke(["assessment-run", "--run-dir", str(self.bundle),
                                          "--all-candidates", "--framework", "django", "--dry-run"])[0], 2)
            factory.assert_not_called()
            code, out, err = self.invoke(selected + live + approval + ["--checkpoint-dir", str(checkpoint)])
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            self.assertEqual(report["execution"]["source_review"], preview)
            self.assertEqual(report["findings"][0]["execution"]["framework_guidance_sha256"],
                             guidance.summary()["guidance_sha256"])
            self.assertEqual(len(self.calls), 3)
            self.assertEqual(len({call[-1] for call in self.calls}), 3)
            for _, prompt, _, data, role, _ in self.calls:
                self.assertIn(guidance.text(role).encode(), prompt)
                self.assertEqual(len(prompt), preview["prompt_bytes_by_role"][role.value])
                self.assertNotIn(b"PRIVATE-REVIEW-TEXT", prompt)
                self.assertNotIn(b"PRIVATE-OMITTED", prompt)
                self.assertEqual(data["source_review_context"]["slices"][0]["source"],
                                 "selected_line_two\nselected_line_three\n")
            self.assertNotIn("get_queryset", out)
            factory.reset_mock()
            resume = ["--resume-checkpoint", str(checkpoint), "--dry-run"]
            self.assertEqual(self.invoke(args + resume)[0], 2)
            self.assertEqual(self.invoke(args + ["--framework", "spring"] + resume)[0], 2)
            code, out, err = self.invoke(selected + resume)
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["checkpoint"]["completed_roles"], 3)
            factory.assert_not_called()

    def test_retest_changed_guidance_is_not_comparable_with_same_context(self):
        from magi_sec.application.framework_guidance import framework_guidance
        bundle, ident = self.prepare("round-2")
        reports = []
        with self.factory():
            for index, framework, args in ((1, "django", self.review_args()),
                                           (2, "spring", self.review_args(bundle=bundle, ident=ident))):
                guidance = framework_guidance(framework).summary()
                code, out, err = self.invoke(args + ["--framework", framework, "--allow-provider-transfer",
                    "--approved-context", self.context.context_hmac_sha256,
                    "--approved-guidance", guidance["guidance_sha256"]])
                self.assertEqual(code, 0, err)
                path = self.root / f"guided-{index}.json"
                path.write_text(out)
                reports.append(path)
        result = compare_assessments(*reports, KEY)
        self.assertTrue(result["has_warnings"])
        self.assertTrue(result["findings"][0]["framework_guidance_changed"])
        self.assertFalse(result["findings"][0]["review_context_changed"])
        self.assertEqual(result["findings"][0]["decision_change"], "NOT_COMPARABLE")
