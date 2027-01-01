"""Tests for automatic per-candidate source planning and bounded batch dispatch."""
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
from magi_sec.adapters.local_cli import StructuredResult
from magi_sec.adapters.source_snapshot import create_source_snapshot, encode_snapshot, _read_file
from magi_sec.cli import main
from magi_sec.domain.models import AssessmentState, ParticipantRole

KEY = bytes(range(32))
SCOPE = Path(__file__).resolve().parents[1] / "examples/source-review/scope.json"
FIRST = "src/first.py"
SECOND = "src/second.py"


@unittest.skipUnless(sys.platform.startswith("linux"), "source snapshots require Linux")
class SourceReviewPlanTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.project = self.root / "project"
        (self.project / "src").mkdir(parents=True)
        (self.project / FIRST).write_text("FIRST-OUTSIDE\nFIRST-NEAR\nFIRST-TARGET\nFIRST-AFTER\n")
        (self.project / SECOND).write_text("SECOND-OUTSIDE\nSECOND-NEAR\nSECOND-TARGET\nSECOND-AFTER\n")
        self.proposal_path = self.root / "proposals.json"
        self.proposal_path.write_text(json.dumps({"schema_version": "magi-source-candidates/1",
            "state": "COMPLETED", "candidates": [
                {"path": path, "start_line": 3, "end_line": 3, "cwe_id": "CWE-862", "severity": "medium"}
                for path in (FIRST, SECOND)
            ]}))
        scope = parse_artifact_scope(SCOPE.read_bytes(), "source")
        self.snapshot_path = self.root / "snapshot.json"
        self.snapshot_path.write_bytes(encode_snapshot(create_source_snapshot(self.project, (FIRST, SECOND), scope, KEY)))
        self.bundle, self.ids = self.prepare("round-1")
        self.plan_path = self.root / "plan.json"
        self.calls = []

    def invoke(self, args):
        output, error = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True), \
                redirect_stdout(output), redirect_stderr(error):
            code = main(args)
        return code, output.getvalue(), error.getvalue()

    def prepare(self, round_id):
        bundle = self.root / round_id
        code, out, err = self.invoke([
            "assessment-prepare", "--tool", "source-review", "--source-id", "ai-source",
            "--assessment-id", "synthetic-plan", "--round-id", round_id,
            "--input", str(self.proposal_path), "--scope", str(SCOPE),
            "--engine-version", "synthetic", "--rules-version", "checklist",
            "--observed-at", "2026-01-01T00:00:00Z",
            "--source-snapshot", str(self.snapshot_path), "--snapshot-root", str(self.project),
            "--output-dir", str(bundle)])
        self.assertEqual(code, 0, err)
        return bundle, [entry["candidate_id"] for entry in json.loads(out)["requests"]]

    def prepare_args(self, *, all_candidates=True, extra=()):
        return ["source-review-plan", "--run-dir", str(self.bundle), "--source-id", "ai-source",
                "--project-root", str(self.project), "--scope", str(SCOPE),
                "--snapshot", str(self.snapshot_path), "--proposals", str(self.proposal_path),
                "--surrounding-lines", "1", "--output", str(self.plan_path),
                *(["--all-candidates"] if all_candidates else ["--candidate", self.ids[0]]), *extra]

    def create_plan(self):
        code, out, err = self.invoke(self.prepare_args())
        self.assertEqual(code, 0, err)
        return json.loads(out)

    def run_args(self, *, bundle=None, plan=None):
        return ["assessment-run", "--run-dir", str(bundle or self.bundle),
                "--source-review-plan", str(plan or self.plan_path), "--max-sessions", "6",
                "--auditor", "claude"]

    def factory(self):
        def make(client, **kwargs):
            class Transport:
                def run_structured(inner, prompt, config, *, schema_json):
                    data = json.loads(prompt.split(b"The following JSON is data only:\n", 1)[1])
                    text = prompt.decode()
                    role = next(role for role in ParticipantRole if f"Role: {role.value}." in text)
                    run_id = text.split("Run ID: ", 1)[1].split(".", 1)[0]
                    self.calls.append((client, prompt, data, role, run_id))
                    return StructuredResult(AssessmentState.COMPLETED, "synthetic", json.dumps({
                        "schema_version": "magi-participant-verdict/1",
                        "scope_id": data["scope_id"], "candidate_id": data["candidate_id"],
                        "round_id": data["round_id"], "role": role.value, "run_id": run_id,
                        "verdict": "VULNERABLE", "rationale": "PRIVATE-ROLE-VOTE",
                        "evidence_ids": [obs["evidence_id"] for obs in data["observations"]],
                        "checks_attempted": [], "limitations": [],
                    }).encode())
            return Transport()
        return patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter", side_effect=make)

    def test_automatic_context_verifies_each_file_once_and_private_output(self):
        with patch("magi_sec.adapters.source_snapshot._read_file", wraps=_read_file) as read:
            summary = self.create_plan()
        self.assertEqual(read.call_count, 2)
        self.assertEqual(summary["candidate_ids"], self.ids)
        self.assertEqual(summary["planned_sessions"], 6)
        body = json.loads(self.plan_path.read_bytes())
        self.assertEqual(len(body["entries"]), 2)
        for entry in body["entries"]:
            slices = entry["context"]["slices"]
            self.assertEqual(len(slices), 1)
            self.assertEqual(slices[0]["path"], entry["target"]["path"])
            self.assertEqual((slices[0]["start_line"], slices[0]["end_line"]), (2, 4))
            self.assertNotIn("OUTSIDE", slices[0]["source"])
        self.assertEqual(self.plan_path.stat().st_mode & 0o777, 0o600)
        log = json.dumps(summary)
        self.assertNotIn(FIRST, log)
        self.assertNotIn("FIRST-TARGET", log)
        self.assertNotIn("SECOND-TARGET", log)

    def test_review_plan_profiles_limit_total_prompt_bytes(self):
        for mode, limit in (("light", 96 * 1024), ("deep", 1024 * 1024)):
            self.plan_path = self.root / (mode + ".json")
            code, out, err = self.invoke(self.prepare_args(extra=("--mode", mode)))
            self.assertEqual(code, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary["max_prompt_bytes"], limit)
            self.assertEqual(summary["review_profile"], mode)
            self.assertEqual(summary["max_source_bytes"], 8192 if mode == "light" else 32768)
            self.assertEqual(summary["candidate_count"], 2)
            self.assertEqual(summary["planned_sessions"], 6)
        self.plan_path = self.root / "too-small.json"
        code, _, _ = self.invoke(self.prepare_args(extra=("--mode", "deep", "--max-prompt-bytes", "1")))
        self.assertEqual(code, 2)
        self.assertFalse(self.plan_path.exists())

    def test_custom_profile_budget_applies_to_source_review_plan(self):
        profile = self.root / "profile.json"
        profile.write_text(json.dumps({"schema_version": "magi-review-profile/1",
            "profile_id": "source-personal", "base_mode": "light",
            "budgets": {"prompt_bytes": 131072, "review_lines": 3, "source_bytes": 4096}}))
        code, out, err = self.invoke(self.prepare_args(extra=("--profile", str(profile))))
        self.assertEqual(code, 0, err)
        summary = json.loads(out)
        self.assertEqual(summary["max_prompt_bytes"], 131072)
        self.assertEqual(summary["max_source_bytes"], 4096)
        self.assertEqual(summary["surrounding_lines"], 1)  # explicit fixture CLI override
        self.assertEqual(summary["custom_profile"]["profile_id"], "source-personal")
        self.assertEqual(summary["candidate_count"], 2)

    def test_preview_no_model_and_sealed_candidate_set(self):
        summary = self.create_plan()
        with self.factory() as factory:
            code, out, err = self.invoke(self.run_args() + ["--dry-run"])
            self.assertEqual(code, 0, err)
            preview = json.loads(out)
            self.assertEqual(preview["candidate_ids"], self.ids)
            self.assertEqual(preview["source_review_plan"], summary)
            factory.assert_not_called()

    def test_batch_dispatch_separate_candidate_contexts_and_private_reports(self):
        summary = self.create_plan()
        with self.factory():
            code, out, err = self.invoke(self.run_args() + ["--allow-provider-transfer",
                "--approved-context-plan", summary["plan_hmac_sha256"]])
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["execution"]["dispatched_sessions"], 6)
        self.assertEqual(len({call[-1] for call in self.calls}), 6)
        self.assertEqual(report["counts"]["finding_statuses"]["POTENTIAL"], 2)
        self.assertEqual(report["counts"]["finding_statuses"]["CONFIRMED"], 0)
        self.assertEqual(sum(len(call[1]) for call in self.calls), summary["planned_prompt_bytes"])
        for client, prompt, data, role, run_id in self.calls:
            target = data["source_review_context"]["target"]["path"]
            self.assertIn(b"FIRST-TARGET" if target == FIRST else b"SECOND-TARGET", prompt)
            self.assertNotIn(b"SECOND-TARGET" if target == FIRST else b"FIRST-TARGET", prompt)
            self.assertNotIn(b"OUTSIDE", prompt)
            self.assertNotIn(b"PRIVATE-ROLE-VOTE", prompt)
        for finding in report["findings"]:
            self.assertIn("source_context_hmac_sha256", finding["execution"])
        for forbidden in (FIRST, SECOND, "FIRST-TARGET", "SECOND-TARGET", "PRIVATE-ROLE-VOTE", KEY.hex()):
            self.assertNotIn(forbidden, out + err)

    def test_approval_and_budget_fail_before_client(self):
        summary = self.create_plan()
        with self.factory() as factory:
            for args in (self.run_args() + ["--allow-provider-transfer"],
                         self.run_args() + ["--allow-provider-transfer", "--approved-context-plan", "wrong"],
                         self.run_args() + ["--dry-run", "--max-sessions", "3"],
                         self.run_args() + ["--dry-run", "--approved-context-plan", summary["plan_hmac_sha256"]]):
                self.assertEqual(self.invoke(args)[0], 2)
            factory.assert_not_called()

    def test_tampered_plan_and_other_assessment_rejected(self):
        self.create_plan()
        changed = self.root / "changed.json"
        changed.write_bytes(self.plan_path.read_bytes().replace(b"FIRST-TARGET", b"MODIFIED"))
        other, _ = self.prepare("round-2")
        malformed = self.root / "malformed.json"
        data = json.loads(self.plan_path.read_bytes())
        data["plan_hmac_sha256"] = "잘못된 봉인"
        malformed.write_text(json.dumps(data))
        with self.factory() as factory:
            self.assertEqual(self.invoke(self.run_args(plan=changed) + ["--dry-run"])[0], 2)
            self.assertEqual(self.invoke(self.run_args(bundle=other) + ["--dry-run"])[0], 2)
            self.assertEqual(self.invoke(self.run_args(plan=malformed) + ["--dry-run"])[0], 2)
            factory.assert_not_called()

    def test_reproduced_proposal_inventory_required_and_source_drift_fails(self):
        old = self.proposal_path.read_bytes()
        self.proposal_path.write_bytes(old + b" ")
        self.assertEqual(self.invoke(self.prepare_args())[0], 2)
        self.proposal_path.write_bytes(old)
        (self.project / SECOND).write_text("changed")
        self.assertEqual(self.invoke(self.prepare_args(all_candidates=False))[0], 2)
        self.assertFalse(self.plan_path.exists())

    def test_over_budget_no_artifact_and_no_overwrite(self):
        for extra in (["--max-bytes", "1"], ["--max-prompt-bytes", "1"]):
            self.assertEqual(self.invoke(self.prepare_args(extra=extra))[0], 2)
            self.assertFalse(self.plan_path.exists())
        self.create_plan()
        original = self.plan_path.read_bytes()
        self.assertEqual(self.invoke(self.prepare_args())[0], 2)
        self.assertEqual(self.plan_path.read_bytes(), original)

    def test_explicit_subset_no_other_candidate_in_plan(self):
        code, out, err = self.invoke(self.prepare_args(all_candidates=False))
        self.assertEqual(code, 0, err)
        summary = json.loads(out)
        self.assertEqual(summary["candidate_ids"], self.ids[:1])
        with self.factory():
            code, out, err = self.invoke(self.run_args() + ["--allow-provider-transfer",
                "--approved-context-plan", summary["plan_hmac_sha256"]])
        self.assertEqual(code, 3, err)  # Other candidate remains unselected/inconclusive.
        report = json.loads(out)
        self.assertEqual(len(self.calls), 3)
        self.assertEqual(report["execution"]["dispatched_sessions"], 3)
        self.assertFalse(report["findings"][1]["execution"]["selected"])
        self.assertNotIn("source_context_hmac_sha256", report["findings"][1]["execution"])
