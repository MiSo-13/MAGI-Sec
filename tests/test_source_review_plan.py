"""Tests for automatic per-candidate source planning and bounded batch dispatch."""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.artifact_scope import parse_artifact_scope
from magi_sec.adapters.artifact_codec import canonical_json, keyed_digest
from magi_sec.adapters.assessment_workspace import load_prepared_assessment
from magi_sec.adapters.source_review_plan import load_source_review_plan, PLAN_SCHEMA, RELATION_PLAN_SCHEMA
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
            self.assertEqual(preview["prompt_workload"]["planned"]["application_prompt_bytes"],
                             summary["planned_prompt_bytes"])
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
        workload = report["execution"]["prompt_workload"]
        self.assertEqual(workload["planned"], workload["dispatched_attempts"])
        for client, totals in workload["dispatched_attempts"]["by_client"].items():
            self.assertEqual(totals["application_prompt_bytes"],
                             sum(len(prompt) for used, prompt, *_ in self.calls if used.value == client))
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

    def test_handoff_exports_only_opt_in_sealed_candidate_locations(self):
        summary = self.create_plan()
        with self.factory():
            code, out, err = self.invoke(self.run_args() + ["--allow-provider-transfer",
                "--approved-context-plan", summary["plan_hmac_sha256"]])
        self.assertEqual(code, 0, err)
        saved = self.root / "report.json"
        saved.write_text(out)
        base_args = ["assessment-handoff", "--report", str(saved), "--run-dir", str(self.bundle)]
        private = self.root / "handoff.json"
        code, out, err = self.invoke(base_args + ["--output", str(private)])
        self.assertEqual(code, 0, err)
        for path in (FIRST, SECOND):
            self.assertNotIn(path, private.read_text() + out + err)
        located = self.root / "located.json"
        code, out, err = self.invoke(base_args + ["--output", str(located), "--include-source-locations",
                                                 "--source-review-plan", str(self.plan_path)])
        self.assertEqual(code, 0, err)
        result = json.loads(located.read_text())
        self.assertEqual(result["location_plan_hmac_sha256"], summary["plan_hmac_sha256"])
        self.assertEqual({f["location"]["path"] for f in result["findings"]}, {FIRST, SECOND})
        for f in result["findings"]:
            self.assertEqual(f["location"]["start_line"], 3)
            self.assertEqual(f["location"]["end_line"], 3)
            self.assertEqual(f["guidance_basis"], "DECLARED_CWE")
        for forbidden in ("FIRST-TARGET", "PRIVATE-ROLE-VOTE", KEY.hex(), str(self.root)):
            self.assertNotIn(forbidden, located.read_text() + out + err)
        for path in (FIRST, SECOND):
            self.assertNotIn(path, out + err)
        bad_plan = json.loads(self.plan_path.read_text())
        bad_plan["plan_hmac_sha256"] = "0" * 64
        self.plan_path.write_text(json.dumps(bad_plan))
        rejected = self.root / "rejected.json"
        code, _, _ = self.invoke(base_args + ["--output", str(rejected), "--include-source-locations",
                                              "--source-review-plan", str(self.plan_path)])
        self.assertEqual(code, 2)
        self.assertFalse(rejected.exists())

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

    def graph_fixture(self):
        self.first_related = "src/first_related.py"
        self.second_related = "src/second_related.py"
        self.transitive = "src/shared_policy.py"
        for path, label in ((self.first_related, "FIRST-RELATED"),
                            (self.second_related, "SECOND-RELATED"), (self.transitive, "SHARED-POLICY")):
            (self.project / path).write_text(f"{label}-OUTSIDE\n{label}-LINE\n{label}-OUTSIDE2\n")
        scope = parse_artifact_scope(SCOPE.read_bytes(), "source")
        snapshot = create_source_snapshot(self.project, (FIRST, SECOND, self.first_related,
                                                        self.second_related, self.transitive), scope, KEY)
        self.snapshot_path.write_bytes(encode_snapshot(snapshot))
        self.bundle, self.ids = self.prepare("graph-round")
        self.hints_path = self.root / "relations.json"

        def node(path, start, end):
            return {"path": path, "start_line": start, "end_line": end}

        a, b = node(FIRST, 3, 3), node(SECOND, 3, 3)
        c, d, e = node(self.first_related, 2, 2), node(self.second_related, 2, 2), node(self.transitive, 2, 2)
        self.hints = {"schema_version": "magi-source-relations/1", "origin": "codegraph",
                      "snapshot_hmac_sha256": snapshot.snapshot_hmac_sha256,
                      "edges": [{"source": c, "target": a, "kind": "CALL"},
                                {"source": b, "target": d, "kind": "CALL"},
                                {"source": c, "target": e, "kind": "REFERENCE"}]}
        self.hints_path.write_text(json.dumps(self.hints))

    def graph_args(self, *extra, all_candidates=True):
        return self.prepare_args(all_candidates=all_candidates,
                                 extra=("--relations", str(self.hints_path), *extra))

    def test_relation_plan_v2_uses_separate_candidate_contexts_and_keeps_v1(self):
        legacy = self.create_plan()
        self.assertEqual(legacy["schema_version"], PLAN_SCHEMA)
        raw = json.loads(self.plan_path.read_bytes())
        old_seal = raw.pop("plan_hmac_sha256")
        self.assertEqual(old_seal, keyed_digest(KEY, b"source-review-plan/1", canonical_json(raw)))
        self.assertNotIn("relations", legacy)
        self.graph_fixture()
        self.plan_path = self.root / "related-plan.json"
        with patch("magi_sec.adapters.source_snapshot._read_file", wraps=_read_file) as read, \
                patch("subprocess.Popen", side_effect=AssertionError("external process")):
            code, out, err = self.invoke(self.graph_args("--relation-depth", "2"))
        self.assertEqual(code, 0, err)
        self.assertEqual(read.call_count, 5)
        summary = json.loads(out)
        self.assertEqual(summary["schema_version"], RELATION_PLAN_SCHEMA)
        self.assertFalse(summary["relation_warnings"])
        self.assertEqual(summary["planned_sessions"], 6)
        self.assertEqual(summary["relations"]["edge_count"], 3)
        self.assertEqual(summary["planned_prompt_bytes"],
                         summary["relations"]["base_planned_prompt_bytes"] +
                         summary["relations"]["related_planned_prompt_bytes"])
        body = json.loads(self.plan_path.read_bytes())
        seal = body.pop("plan_hmac_sha256")
        self.assertEqual(seal, keyed_digest(KEY, b"source-review-plan/2", canonical_json(body)))
        self.assertEqual(body["relations"], summary["relations"])
        self.assertEqual(self.plan_path.stat().st_mode & 0o777, 0o600)
        for entry in body["entries"]:
            paths = {row["path"] for row in entry["context"]["slices"]}
            if entry["target"]["path"] == FIRST:
                self.assertEqual(paths, {FIRST, self.first_related, self.transitive})
            else:
                self.assertEqual(paths, {SECOND, self.second_related})
            self.assertFalse(entry["context"]["complete_selection"])
        for forbidden in ("src/", "FIRST-TARGET", "SECOND-TARGET", "SHARED-POLICY", KEY.hex()):
            self.assertNotIn(forbidden, out + err)
        # Preview reuses the exact sealed plan without reopening graph/source.
        self.hints_path.unlink()
        with self.factory() as factory, patch("magi_sec.adapters.source_snapshot._root_directory",
                                              side_effect=AssertionError("reopened source")):
            code, preview, err = self.invoke(self.run_args() + ["--dry-run"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(preview)["source_review_plan"], summary)
        factory.assert_not_called()

    def test_graph_batch_dispatches_equal_candidate_contexts_and_exact_prompt_sizes(self):
        self.graph_fixture()
        code, out, err = self.invoke(self.graph_args("--relation-depth", "2"))
        self.assertEqual(code, 0, err)
        summary = json.loads(out)
        with self.factory() as factory:
            self.assertEqual(self.invoke(self.run_args() + ["--allow-provider-transfer"])[0], 2)
            self.assertEqual(self.invoke(self.run_args() + ["--allow-provider-transfer",
                             "--approved-context-plan", "wrong"])[0], 2)
            factory.assert_not_called()
        with self.factory():
            code, out, err = self.invoke(self.run_args() + ["--allow-provider-transfer",
                                                "--approved-context-plan", summary["plan_hmac_sha256"]])
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["execution"]["dispatched_sessions"], 6)
        self.assertEqual(report["execution"]["source_review_plan"]["relations"], summary["relations"])
        self.assertEqual(sum(len(call[1]) for call in self.calls), summary["planned_prompt_bytes"])
        by_candidate = {}
        for client, prompt, data, role, run_id in self.calls:
            context = data["source_review_context"]
            by_candidate.setdefault(data["candidate_id"], []).append(context)
            if context["target"]["path"] == FIRST:
                self.assertIn(b"FIRST-RELATED-LINE", prompt)
                self.assertIn(b"SHARED-POLICY-LINE", prompt)
                self.assertNotIn(b"SECOND-RELATED-LINE", prompt)
            else:
                self.assertIn(b"SECOND-RELATED-LINE", prompt)
                self.assertNotIn(b"FIRST-RELATED-LINE", prompt)
            for forbidden in (b"PRIVATE-ROLE-VOTE", b"OUTSIDE", b"relation_input_hmac_sha256", b"codegraph"):
                self.assertNotIn(forbidden, prompt)
        self.assertEqual(len(by_candidate), 2)
        for contexts in by_candidate.values():
            self.assertEqual(len(contexts), 3)
            self.assertTrue(all(context == contexts[0] for context in contexts))
        self.assertEqual(len({call[-1] for call in self.calls}), 6)
        self.assertNotIn("src/", out + err)

    def test_global_budget_preserves_every_base_and_fails_when_base_does_not_fit(self):
        self.graph_fixture()
        code, out, err = self.invoke(self.graph_args("--relation-depth", "2"))
        self.assertEqual(code, 0, err)
        full = json.loads(out)
        base = full["relations"]["base_planned_prompt_bytes"]
        self.plan_path = self.root / "limited.json"
        code, out, err = self.invoke(self.graph_args("--relation-depth", "2", "--max-prompt-bytes", str(base)))
        self.assertEqual(code, 3, err)
        limited = json.loads(out)
        self.assertEqual(limited["candidate_ids"], self.ids)
        self.assertEqual(limited["planned_sessions"], 6)
        self.assertEqual(limited["planned_prompt_bytes"], base)
        self.assertEqual(limited["relations"]["related_planned_prompt_bytes"], 0)
        for row in limited["relations"]["candidates"]:
            self.assertGreater(row["counts"]["skipped_batch_prompt_budget_nodes"], 0)
            self.assertEqual(row["related_selected_bytes"], 0)
        for entry in json.loads(self.plan_path.read_bytes())["entries"]:
            self.assertEqual(len(entry["context"]["slices"]), 1)
            self.assertEqual(entry["context"]["slices"][0]["path"], entry["target"]["path"])
        self.plan_path = self.root / "impossible.json"
        self.assertEqual(self.invoke(self.graph_args("--max-prompt-bytes", str(base - 1)))[0], 2)
        self.assertFalse(self.plan_path.exists())

    def test_global_optional_budget_consumed_in_stable_candidate_order(self):
        self.graph_fixture()
        code, out, err = self.invoke(self.graph_args("--relation-depth", "2"))
        self.assertEqual(code, 0, err)
        full = json.loads(out)
        first, second = full["relations"]["candidates"]
        cap = full["relations"]["base_planned_prompt_bytes"] + first["related_planned_prompt_bytes"]
        self.plan_path = self.root / "stable-limited.json"
        code, out, err = self.invoke(self.graph_args("--relation-depth", "2", "--max-prompt-bytes", str(cap)))
        self.assertEqual(code, 3, err)
        limited = json.loads(out)
        self.assertEqual(limited["relations"]["candidates"][0], first)
        self.assertEqual(limited["relations"]["candidates"][1]["candidate_id"], second["candidate_id"])
        self.assertEqual(limited["relations"]["candidates"][1]["related_planned_prompt_bytes"], 0)
        self.assertEqual(limited["planned_prompt_bytes"], cap)

    def test_graph_warning_survives_plan_preview_live_status_and_policy(self):
        self.graph_fixture()
        code, out, err = self.invoke(self.graph_args("--mode", "light"))
        self.assertEqual(code, 3, err)
        summary = json.loads(out)
        self.assertTrue(summary["relation_warnings"])
        with self.factory() as factory:
            code, out, err = self.invoke(self.run_args() + ["--dry-run"])
            self.assertEqual(code, 3, err)
            self.assertTrue(json.loads(out)["source_review_plan"]["relation_warnings"])
            factory.assert_not_called()
        with self.factory():
            code, out, err = self.invoke(self.run_args() + ["--allow-provider-transfer",
                                                 "--approved-context-plan", summary["plan_hmac_sha256"]])
        self.assertEqual(code, 3, err)
        report = json.loads(out)
        self.assertTrue(report["has_warnings"])
        self.assertEqual(report["execution"]["dispatched_sessions"], 6)
        self.assertEqual(report["execution"]["source_review_plan"]["relations"], summary["relations"])
        saved = self.root / "report.json"
        saved.write_text(out)
        code, out, err = self.invoke(["assessment-status", "--run-dir", str(self.bundle), "--report", str(saved)])
        self.assertEqual(code, 3, err)
        status = json.loads(out)
        self.assertEqual(status["completed_candidate_reviews"], 2)
        self.assertTrue(status["relation_plan_warnings"])
        self.assertEqual(status["relation_warning_candidates"], [row["candidate_id"] for row in
                         summary["relations"]["candidates"] if row["relation_warnings"]])
        self.assertEqual(status["next_action"], "INSPECT_RELATION_WARNINGS")
        policy = self.root / "policy.json"
        policy.write_text(json.dumps({
            "schema_version": "magi-project-policy/1", "policy_id": "graph-policy",
            "assessment_id": "synthetic-plan",
            "required_sources": [{"source_id": "ai-source", "tool": "source-review", "scope_id": "synthetic-code"}],
            "max_status_counts": {"POTENTIAL": 2, "INCONCLUSIVE": 2, "UNVERIFIED": 2},
        }))
        policy_result = self.root / "policy-result.json"
        code, out, err = self.invoke(["assessment-policy", "--run-dir", str(self.bundle), "--report", str(saved),
                                      "--policy", str(policy), "--output", str(policy_result)])
        self.assertEqual(code, 3, err)
        self.assertEqual(json.loads(out)["decision"], "POLICY_BLOCKED")

    def test_relation_plan_rejects_stale_or_out_of_scope_hints_before_reads(self):
        self.graph_fixture()
        variants = [self.hints | {"snapshot_hmac_sha256": "0" * 64},
                    self.hints | {"edges": self.hints["edges"] + [{"source": {"path": "outside.py",
                            "start_line": 1, "end_line": 1}, "target": {"path": FIRST,
                            "start_line": 3, "end_line": 3}, "kind": "CALL"}]}]
        for variant in variants:
            self.hints_path.write_text(json.dumps(variant))
            with patch("magi_sec.adapters.source_snapshot._root_directory",
                       side_effect=AssertionError("opened source")):
                self.assertEqual(self.invoke(self.graph_args())[0], 2)
            self.assertFalse(self.plan_path.exists())
        self.hints_path.write_text(json.dumps(self.hints))
        (self.project / self.transitive).write_text("drift")
        self.assertEqual(self.invoke(self.graph_args())[0], 2)
        self.assertFalse(self.plan_path.exists())

    def test_relation_plan_bad_options_and_custom_profile_defaults(self):
        self.graph_fixture()
        for extra in (("--relation-depth", "0"), ("--relation-depth", "4"), ("--max-related-ranges", "33")):
            self.assertEqual(self.invoke(self.graph_args(*extra))[0], 2)
        self.assertEqual(self.invoke(self.prepare_args(extra=("--relation-depth", "1")))[0], 2)
        self.assertFalse(self.plan_path.exists())
        profile = self.root / "custom.json"
        profile.write_text(json.dumps({"schema_version": "magi-review-profile/1",
            "profile_id": "graph-custom", "base_mode": "deep",
            "budgets": {"source_bytes": 4096, "prompt_bytes": 50000}}))
        code, out, err = self.invoke(self.graph_args("--profile", str(profile)))
        self.assertEqual(code, 0, err)
        summary = json.loads(out)
        self.assertEqual(summary["relations"]["relation_depth"], 2)
        self.assertEqual(summary["relations"]["max_related_ranges"], 24)
        self.assertEqual(summary["relations"]["max_source_bytes"], 4096)
        self.assertEqual(summary["max_prompt_bytes"], 50000)
        self.plan_path = self.root / "override.json"
        code, out, err = self.invoke(self.graph_args("--profile", str(profile),
                                                   "--relation-depth", "1", "--max-related-ranges", "1"))
        self.assertEqual(code, 3, err)
        self.assertEqual(json.loads(out)["relations"]["max_related_ranges"], 1)

    def test_relation_metadata_tamper_and_resealed_inconsistency_rejected(self):
        self.graph_fixture()
        code, _, err = self.invoke(self.graph_args("--relation-depth", "2"))
        self.assertEqual(code, 0, err)
        original = json.loads(self.plan_path.read_bytes())
        prepared = load_prepared_assessment(self.bundle, KEY)

        tampered = deepcopy(original)
        tampered["relations"]["has_warnings"] = True
        from magi_sec.application.detector_identity import DetectorInputError
        with self.assertRaises(DetectorInputError):
            load_source_review_plan(json.dumps(tampered).encode(), prepared, KEY)

        def assert_invalid(edit):
            doc = deepcopy(original)
            edit(doc["relations"])
            doc.pop("plan_hmac_sha256")
            doc["plan_hmac_sha256"] = keyed_digest(KEY, b"source-review-plan/2", canonical_json(doc))
            with self.assertRaises(DetectorInputError):
                load_source_review_plan(json.dumps(doc).encode(), prepared, KEY)

        for edit in (lambda r: r.pop("has_warnings"),
                     lambda r: r.update({"declared_origin": "PRIVATE-PROSE"}),
                     lambda r: r.update({"base_planned_prompt_bytes": 1}),
                     lambda r: r["candidates"][0].update({"candidate_id": self.ids[1]}),
                     lambda r: r["candidates"][0]["counts"].update({"seed_nodes": True}),
                     lambda r: r["candidates"][0]["counts"].update({"unreached_nodes": 99}),
                     lambda r: r["candidates"][0].update({"relation_warnings": True}),
                     lambda r: r["candidates"][0].update({"related_selected_bytes": 0})):
            assert_invalid(edit)

    def test_empty_graph_and_per_candidate_source_budget_keep_all_base_contexts(self):
        self.graph_fixture()
        self.hints_path.write_text(json.dumps(self.hints | {"edges": []}))
        code, out, err = self.invoke(self.graph_args())
        self.assertEqual(code, 3, err)
        empty = json.loads(out)
        self.assertEqual(empty["candidate_ids"], self.ids)
        self.assertEqual(empty["relations"]["node_count"], 0)
        self.assertTrue(all(row["relation_warnings"] for row in empty["relations"]["candidates"]))
        self.assertEqual(empty["relations"]["related_planned_prompt_bytes"], 0)
        self.hints_path.write_text(json.dumps(self.hints))
        self.plan_path = self.root / "base-only.json"
        limit = max(row["base_selected_bytes"] for row in empty["relations"]["candidates"])
        code, out, err = self.invoke(self.graph_args("--max-bytes", str(limit), "--relation-depth", "2"))
        self.assertEqual(code, 3, err)
        base_only = json.loads(out)
        self.assertEqual(base_only["candidate_ids"], self.ids)
        self.assertEqual(base_only["relations"]["related_planned_prompt_bytes"], 0)
        self.assertTrue(all(row["counts"]["skipped_context_budget_nodes"] >= 1
                            for row in base_only["relations"]["candidates"]))

    def test_sarif_v2_exports_candidate_locations_not_related_paths(self):
        self.graph_fixture()
        code, out, err = self.invoke(self.graph_args("--relation-depth", "2"))
        self.assertEqual(code, 0, err)
        summary = json.loads(out)
        with self.factory():
            code, out, err = self.invoke(self.run_args() + ["--allow-provider-transfer",
                                                "--approved-context-plan", summary["plan_hmac_sha256"]])
        self.assertEqual(code, 0, err)
        saved = self.root / "report.json"
        saved.write_text(out)
        sarif = self.root / "report.sarif"
        code, out, err = self.invoke(["assessment-sarif", "--report", str(saved), "--run-dir", str(self.bundle),
                                      "--source-review-plan", str(self.plan_path), "--include-source-locations",
                                      "--output", str(sarif)])
        self.assertEqual(code, 0, err)
        raw = sarif.read_text()
        self.assertIn(FIRST, raw)
        self.assertIn(SECOND, raw)
        for forbidden in (self.first_related, self.second_related, self.transitive, "RELATED-LINE"):
            self.assertNotIn(forbidden, raw)

    def test_checkpoint_binds_relation_plan_and_preserves_source_approval(self):
        self.graph_fixture()
        code, out, err = self.invoke(self.graph_args("--relation-depth", "2"))
        self.assertEqual(code, 0, err)
        plan = json.loads(out)
        path = self.root / "checkpoint"
        with self.factory() as factory:
            code, out, err = self.invoke(self.run_args() + ["--checkpoint-dir", str(path),
                "--allow-provider-transfer", "--approved-context-plan", plan["plan_hmac_sha256"]])
            self.assertEqual(code, 0, err)
            self.assertEqual(len(self.calls), 6)
            self.assertNotIn("FIRST-TARGET", (path / "state.json").read_text())
            factory.reset_mock()
            resume = self.run_args() + ["--resume-checkpoint", str(path)]
            code, out, err = self.invoke(resume + ["--dry-run"])
            self.assertEqual(code, 0, err)
            checkpoint = json.loads(out)["checkpoint"]
            approve = ["--allow-provider-transfer", "--approved-checkpoint",
                       checkpoint["checkpoint_hmac_sha256"]]
            self.assertEqual(self.invoke(resume + approve)[0], 2)
            code, out, err = self.invoke(resume + approve + ["--approved-context-plan", plan["plan_hmac_sha256"]])
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["execution"]["checkpoint"]["reused_roles"], 6)
            self.assertEqual(len(self.calls), 6)
            self.plan_path = self.root / "different-plan.json"
            code, out, err = self.invoke(self.graph_args("--relation-depth", "1"))
            self.assertEqual(code, 3, err)
            self.assertNotEqual(json.loads(out)["plan_hmac_sha256"], plan["plan_hmac_sha256"])
            self.assertEqual(self.invoke(self.run_args() + ["--resume-checkpoint", str(path), "--dry-run"])[0], 2)
            factory.assert_not_called()

    def test_guided_plan_v3_seals_checklist_and_budget_without_changing_v1(self):
        from magi_sec.adapters.source_review_plan import GUIDED_PLAN_SCHEMA
        from magi_sec.application.framework_guidance import framework_guidance
        guidance = framework_guidance("spring")
        original = self.create_plan()
        self.assertEqual(original["schema_version"], PLAN_SCHEMA)
        self.plan_path = self.root / "guided.json"
        code, out, err = self.invoke(self.prepare_args(extra=("--framework", "spring")))
        self.assertEqual(code, 0, err)
        summary = json.loads(out)
        self.assertEqual(summary["schema_version"], GUIDED_PLAN_SCHEMA)
        self.assertEqual(summary["framework_guidance"], guidance.summary())
        expected_extra = len(self.ids) * sum(len(guidance.text(role).encode()) for role in ParticipantRole)
        self.assertEqual(summary["planned_prompt_bytes"], original["planned_prompt_bytes"] + expected_extra)
        raw = json.loads(self.plan_path.read_bytes())
        seal = raw.pop("plan_hmac_sha256")
        self.assertEqual(seal, keyed_digest(KEY, b"source-review-plan/3", canonical_json(raw)))
        with self.factory() as factory:
            code, out, err = self.invoke(self.run_args() + ["--dry-run"])
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["source_review_plan"], summary)
            self.assertEqual(self.invoke(self.run_args() + ["--framework", "django", "--dry-run"])[0], 2)
            self.assertEqual(self.invoke(self.run_args() + ["--allow-provider-transfer",
                                                           "--approved-context-plan", original["plan_hmac_sha256"]])[0], 2)
            factory.assert_not_called()
            code, out, err = self.invoke(self.run_args() + ["--allow-provider-transfer", "--approved-context-plan", seal])
            self.assertEqual(code, 0, err)
            self.assertEqual(sum(len(call[1]) for call in self.calls), summary["planned_prompt_bytes"])
            for _, prompt, _, role, _ in self.calls:
                self.assertIn(guidance.text(role).encode(), prompt)
                self.assertNotIn(b"PRIVATE-ROLE-VOTE", prompt)
            self.assertNotIn("SecurityFilterChain", out)
        # Re-sealing a stale or unknown reference with the local key still fails
        # reconstruction against the trusted installed checklist.
        raw["framework_guidance"]["guidance_sha256"] = "0" * 64
        raw["plan_hmac_sha256"] = keyed_digest(KEY, b"source-review-plan/3", canonical_json(raw))
        self.plan_path.write_bytes(canonical_json(raw))
        with self.factory() as factory:
            self.assertEqual(self.invoke(self.run_args() + ["--dry-run"])[0], 2)
            factory.assert_not_called()
        self.plan_path = self.root / "budget.json"
        self.assertEqual(self.invoke(self.prepare_args(extra=("--framework", "spring", "--max-prompt-bytes",
                                                              str(summary["planned_prompt_bytes"] - 1))))[0], 2)
        self.assertFalse(self.plan_path.exists())

    def test_guided_relation_plan_reserves_all_guided_base_prompts_and_warns(self):
        from magi_sec.application.framework_guidance import framework_guidance
        guidance = framework_guidance("django")
        self.graph_fixture()
        code, out, err = self.invoke(self.graph_args("--relation-depth", "2"))
        self.assertEqual(code, 0, err)
        generic = json.loads(out)
        guided_base = generic["relations"]["base_planned_prompt_bytes"] + len(self.ids) * sum(
            len(guidance.text(role).encode()) for role in ParticipantRole)
        self.plan_path = self.root / "guided-related.json"
        code, out, err = self.invoke(self.graph_args("--relation-depth", "2", "--framework", "django",
                                                   "--max-prompt-bytes", str(guided_base)))
        self.assertEqual(code, 3, err)
        summary = json.loads(out)
        self.assertEqual(summary["planned_prompt_bytes"], guided_base)
        self.assertEqual(summary["relations"]["base_planned_prompt_bytes"], guided_base)
        self.assertEqual(summary["relations"]["related_planned_prompt_bytes"], 0)
        self.assertTrue(summary["relation_warnings"])
        self.assertEqual(summary["candidate_ids"], self.ids)
        with self.factory():
            code, out, err = self.invoke(self.run_args() + ["--allow-provider-transfer",
                                                           "--approved-context-plan", summary["plan_hmac_sha256"]])
        self.assertEqual(code, 3, err)
        self.assertEqual(sum(len(call[1]) for call in self.calls), guided_base)
        saved = self.root / "guided-report.json"
        saved.write_text(out)
        code, out, err = self.invoke(["assessment-status", "--run-dir", str(self.bundle), "--report", str(saved)])
        self.assertEqual(code, 3, err)
        self.assertTrue(json.loads(out)["relation_plan_warnings"])
        self.plan_path = self.root / "guided-impossible.json"
        self.assertEqual(self.invoke(self.graph_args("--framework", "django",
                                                     "--max-prompt-bytes", str(guided_base - 1)))[0], 2)
        self.assertFalse(self.plan_path.exists())
