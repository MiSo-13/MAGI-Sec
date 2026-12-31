"""Sealed round history, conservative detection comparison and hosted handoff."""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.assessment_batch import plan_batch, run_batch
from magi_sec.adapters.assessment_compare import compare_assessments, load_snapshot, render_comparison_markdown
from magi_sec.adapters.assessment_workspace import collect_assessment, load_prepared_assessment, prepare_assessment, seal_assessment_report
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.execution import Client, ParticipantConfig
from magi_sec.application.review import ReviewInputError
from magi_sec.cli import main
from magi_sec.domain.models import ParticipantRole
from test_assessment_batch import SyntheticClient

KEY = bytes(range(32))
EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.scan = json.loads((EXAMPLES / "scanner-import/semgrep.json").read_text())
        self.scope = json.loads((EXAMPLES / "scanner-import/semgrep-scope.json").read_text())
        self.scope_path = self.root / "scope.json"
        self.scope_path.write_text(json.dumps(self.scope))
        self.index = 0

    def rows(self, *names):
        rows = []
        for name in names:
            row = deepcopy(self.scan["results"][0])
            row.update(check_id="synthetic." + name, path="src/" + name + ".py")
            rows.append(row)
        return rows

    def prepare(self, round_id, names=("same",), *, source_id="source", rules="fixed-rules",
                scope=None, observed="2026-12-30T00:00:00Z", warning=False, missing=False,
                assessment_id="same-assessment", verdict="VULNERABLE", manual=True):
        self.index += 1
        root = self.root / str(self.index)
        root.mkdir()
        data = deepcopy(self.scan)
        data["results"] = self.rows(*names)
        if warning:
            data["errors"] = [{"message": "PRIVATE-ERROR"}]
        path = root / "input.json"
        if not missing:
            path.write_text(json.dumps(data))
        scope_path = self.scope_path
        if scope is not None:
            scope_path = root / "changed-scope.json"
            scope_path.write_text(json.dumps(scope))
        plan = {"schema_version": "magi-assessment-plan/1", "assessment_id": assessment_id,
                "round_id": round_id, "sources": [{"source_id": source_id, "tool": "semgrep", "input": str(path),
                  "scope": str(scope_path), "engine_version": "1.100.0", "rules_version": rules, "observed_at": observed}]}
        plan_path = root / "plan.json"
        plan_path.write_text(json.dumps(plan))
        bundle = root / "bundle"
        prepared = prepare_assessment(plan_path, bundle, KEY)
        if manual:
            for entry in prepared["requests"]:
                ident = entry["candidate_id"]
                request = json.loads((bundle / "requests" / (ident + ".json")).read_text())
                for role in ParticipantRole:
                    response = {"schema_version": "magi-participant-verdict/1", "scope_id": request["scope_id"],
                                "candidate_id": ident, "round_id": round_id, "role": role.value,
                                "run_id": f"synthetic-{round_id}-{role.value}", "verdict": verdict,
                                "rationale": "PRIVATE-RATIONALE", "evidence_ids": [e["evidence_id"] for e in request["observations"]],
                                "checks_attempted": [], "limitations": []}
                    (bundle / "verdicts" / role.value / (ident + ".json")).write_text(json.dumps(response))
        report = collect_assessment(bundle, KEY)
        report_path = root / "report.json"
        report_path.write_text(json.dumps(report))
        return report_path, bundle, report

    def pair(self, **kwargs):
        baseline, _, _ = self.prepare("round-01", ("same", "old"))
        current, _, _ = self.prepare("round-02", ("same", "new"), observed="2026-12-31T00:00:00Z", **kwargs)
        return baseline, current

    def test_exact_new_persistent_and_absent_inventory_not_remediation(self):
        baseline, current = self.pair(verdict="NOT_DETECTED")
        unchanged = (baseline.read_bytes(), current.read_bytes())
        delta = compare_assessments(baseline, current, KEY)
        self.assertEqual(delta["counts"]["changes"], {"NEWLY_OBSERVED": 1, "PERSISTING_CANDIDATE": 1,
                                                       "NOT_REOBSERVED": 1, "COMPARISON_UNAVAILABLE": 0})
        self.assertEqual(delta["counts"]["verified_remediations"], 0)
        self.assertFalse(delta["has_warnings"])
        self.assertEqual(delta["coverage"], "NOT_ATTESTED")
        existing = next(row for row in delta["findings"] if row["change"] == "PERSISTING_CANDIDATE")
        self.assertEqual((existing["baseline_status"], existing["current_status"]), ("POTENTIAL", "INCONCLUSIVE"))
        self.assertEqual(existing["decision_change"], "CHANGED")
        self.assertTrue(all(row["remediation_status"] == "NOT_VERIFIED" for row in delta["findings"]))
        self.assertIn("No verified remediation", render_comparison_markdown(delta))
        self.assertNotIn("PRIVATE", json.dumps(delta))
        self.assertNotIn(str(self.root), json.dumps(delta))
        self.assertNotIn(KEY.hex(), json.dumps(delta))
        self.assertEqual(unchanged, (baseline.read_bytes(), current.read_bytes()))

    def test_failed_missing_warning_rules_and_scope_never_clear_missing_candidate(self):
        baseline, _, _ = self.prepare("round-01", ("same", "old"))
        changed_scope = deepcopy(self.scope)
        changed_scope["assets"][0]["path_prefix"] = "."
        cases = [({"missing": True}, "SOURCE_INCOMPLETE"), ({"warning": True}, "SOURCE_INCOMPLETE"),
                 ({"rules": "new-rule-set"}, "DETECTOR_CONTEXT_CHANGED"), ({"scope": changed_scope}, "SCOPE_OR_TOOL_CHANGED"),
                 ({"source_id": "replacement"}, "CURRENT_SOURCE_MISSING")]
        for i, (options, reason) in enumerate(cases):
            with self.subTest(reason=reason):
                current, _, _ = self.prepare(f"round-{i+2:02}", ("same",), observed="2026-12-31T00:00:00Z", **options)
                delta = compare_assessments(baseline, current, KEY)
                self.assertTrue(delta["has_warnings"])
                self.assertEqual(delta["counts"]["changes"]["NOT_REOBSERVED"], 0)
                self.assertEqual(delta["counts"]["verified_remediations"], 0)
                self.assertIn(reason, [v["comparison_state"] for v in delta["sources"]])
                self.assertGreater(delta["counts"]["changes"]["COMPARISON_UNAVAILABLE"], 0)
        current, _, _ = self.prepare("round-older", (), observed="2026-12-29T00:00:00Z")
        delta = compare_assessments(baseline, current, KEY)
        self.assertEqual(delta["sources"][0]["comparison_state"], "OBSERVATION_NOT_ADVANCING")
        self.assertEqual(delta["counts"]["changes"]["COMPARISON_UNAVAILABLE"], 2)

    def test_same_input_replayed_and_missing_reviews_visible(self):
        baseline, _, _ = self.prepare("round-01", ("same",))
        current, _, _ = self.prepare("round-02", ("same",), observed="2026-12-31T00:00:00Z", manual=False)
        delta = compare_assessments(baseline, current, KEY)
        self.assertTrue(delta["sources"][0]["same_input_bytes"])
        self.assertTrue(delta["has_warnings"])
        self.assertEqual(delta["findings"][0]["decision_change"], "NOT_COMPARABLE")
        self.assertFalse(delta["findings"][0]["current_review_complete"])
        self.assertEqual(delta["findings"][0]["change"], "PERSISTING_CANDIDATE")

    def test_zero_candidates_are_not_attested(self):
        baseline, _, _ = self.prepare("round-01", ())
        current, _, _ = self.prepare("round-02", (), observed="2026-12-31T00:00:00Z")
        delta = compare_assessments(baseline, current, KEY)
        self.assertEqual(delta["findings"], [])
        self.assertTrue(delta["sources"][0]["same_input_bytes"])
        self.assertEqual(delta["coverage"], "NOT_ATTESTED")
        self.assertEqual(delta["counts"]["verified_remediations"], 0)

    def test_wrong_key_tampered_unsealed_same_round_different_assessment_and_symlink(self):
        baseline, current = self.pair()
        with self.assertRaises(DetectorInputError):
            compare_assessments(baseline, current, bytes(32))
        with self.assertRaises(DetectorInputError):
            compare_assessments(baseline, baseline, KEY)
        other, _, _ = self.prepare("round-03", assessment_id="other")
        with self.assertRaises(DetectorInputError):
            compare_assessments(baseline, other, KEY)
        path = self.root / "link.json"
        path.symlink_to(current)
        with self.assertRaises((DetectorInputError, ReviewInputError)):
            load_snapshot(path, KEY)
        report = json.loads(current.read_text())
        for mutation in (lambda d: d.pop("report_hmac_sha256"), lambda d: d["findings"].pop(),
                         lambda d: d["source_contexts"]["source"].update(rules_version="changed")):
            value = deepcopy(report)
            mutation(value)
            current.write_text(json.dumps(value))
            with self.assertRaises(DetectorInputError):
                compare_assessments(baseline, current, KEY)
        # A key holder can reseal bytes, but cannot use malformed data to
        # assert remediation or invent a verified finding in the comparison.
        report["findings"][0]["status"] = "NOT_DETECTED"
        current.write_text(json.dumps(seal_assessment_report(report, KEY)))
        with self.assertRaises(DetectorInputError):
            load_snapshot(current, KEY)

    def test_hosted_result_is_sealed_after_execution_metadata_and_comparable(self):
        baseline, _, _ = self.prepare("round-01", ("same", "old"))
        current, bundle, _ = self.prepare("round-02", ("same", "new"), observed="2026-12-31T00:00:00Z", manual=False)
        prepared = load_prepared_assessment(bundle, KEY)
        plan = plan_batch(prepared, candidate_ids=None, all_candidates=True, max_sessions=6, max_seconds=60, session_timeout=5)
        clients = {client: SyntheticClient(client) for client in Client}
        configs = {role: ParticipantConfig(Client.CODEX) for role in ParticipantRole}
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter", side_effect=lambda client, **kwargs: clients[client]):
            report = run_batch(prepared, KEY, plan, configs, {}, allow_provider_transfer=True)
        current.write_text(json.dumps(report))
        delta = compare_assessments(baseline, current, KEY)
        self.assertEqual(delta["current"]["review_mode"], "HOSTED")
        self.assertEqual(delta["counts"]["changes"]["PERSISTING_CANDIDATE"], 1)
        self.assertEqual(len(clients[Client.CODEX].calls), 6)
        report["execution"]["dispatched_sessions"] = 0
        current.write_text(json.dumps(report))
        with self.assertRaises(DetectorInputError):
            load_snapshot(current, KEY)

    def test_all_detector_contexts_and_nuclei_unknown_observation_order(self):
        plan = json.loads((EXAMPLES / "assessment-plan.json").read_text())
        for source in plan["sources"]:
            for field in ("input", "scope"):
                source[field] = str(EXAMPLES / source[field])
            if "advisory" in source:
                source["advisory"]["input"] = str(EXAMPLES / source["advisory"]["input"])
        paths = []
        for i in range(2):
            plan["round_id"] = f"round-all-{i}"
            path = self.root / f"plan-all-{i}.json"
            path.write_text(json.dumps(plan))
            bundle = self.root / f"bundle-all-{i}"
            prepare_assessment(path, bundle, KEY)
            report = collect_assessment(bundle, KEY)
            path = self.root / f"report-all-{i}.json"
            path.write_text(json.dumps(report))
            paths.append(path)
        delta = compare_assessments(*paths, KEY)
        self.assertEqual(len(delta["sources"]), 6)
        self.assertEqual(delta["counts"]["changes"]["PERSISTING_CANDIDATE"], 8)
        http = next(source for source in delta["sources"] if source["baseline_tool"] == "nuclei")
        self.assertEqual(http["observation_order"], "UNKNOWN")
        self.assertTrue(delta["has_warnings"])
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True), \
                redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()):
            self.assertEqual(main(["assessment-compare", "--baseline", str(paths[0]), "--current", str(paths[1])]), 3)
        self.assertTrue(json.loads(out.getvalue())["has_warnings"])

    def test_cli_json_markdown_and_invalid_seal_exit_codes(self):
        baseline, current = self.pair()
        args = ["assessment-compare", "--baseline", str(baseline), "--current", str(current)]
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True):
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(main(args), 0)
            self.assertEqual(json.loads(out.getvalue())["counts"]["verified_remediations"], 0)
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()):
                self.assertEqual(main(args + ["--format", "markdown"]), 0)
                self.assertIn("NOT_REOBSERVED", out.getvalue())
            current.write_text("{}")
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()):
                self.assertEqual(main(args), 2)
                self.assertEqual(out.getvalue(), "")
