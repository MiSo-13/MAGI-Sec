"""SARIF export: authenticated inventory, honest review state, private locations."""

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
from magi_sec.adapters.assessment_workspace import collect_assessment, prepare_assessment, seal_assessment_report
from magi_sec.adapters.source_snapshot import create_source_snapshot, encode_snapshot
from magi_sec.cli import main
from magi_sec.domain.models import ParticipantRole
from test_assessment_batch import SyntheticClient

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
KEY = bytes(range(32))


class _SarifFixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bundle = self.root / "bundle"
        self.report = self.root / "report.json"
        self.output = self.root / "findings.sarif"

    def invoke(self, args, key=KEY.hex()):
        out, err = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": key}), redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def export(self, extra=(), *, key=KEY.hex(), output=None):
        return self.invoke(["assessment-sarif", "--report", str(self.report),
                            "--output", str(output or self.output), *extra], key)

    def prepare(self, sources=None, *, verdicts=False):
        plan = json.loads((EXAMPLES / "assessment-plan.json").read_bytes())
        if sources is not None:
            plan["sources"] = sources
        for item in plan["sources"]:
            item["input"] = str(EXAMPLES / item["input"])
            item["scope"] = str(EXAMPLES / item["scope"])
            if "advisory" in item:
                item["advisory"]["input"] = str(EXAMPLES / item["advisory"]["input"])
        plan_path = self.root / "plan.json"
        plan_path.write_text(json.dumps(plan))
        manifest = prepare_assessment(plan_path, self.bundle, KEY)
        if verdicts:
            for entry in manifest["requests"]:
                ident = entry["candidate_id"]
                request = json.loads((self.bundle / "requests" / (ident + ".json")).read_bytes())
                for role, verdict in zip(ParticipantRole, ("VULNERABLE", "VULNERABLE", "NOT_DETECTED")):
                    (self.bundle / "verdicts" / role.value / (ident + ".json")).write_text(json.dumps({
                        "schema_version": "magi-participant-verdict/1", "scope_id": request["scope_id"],
                        "candidate_id": ident, "round_id": request["round_id"], "role": role.value,
                        "run_id": "PRIVATE-RUN-" + role.value, "verdict": verdict,
                        "rationale": "PRIVATE-RATIONALE", "checks_attempted": [],
                        "evidence_ids": [row["evidence_id"] for row in request["observations"]],
                        "limitations": [],
                    }))
        record = collect_assessment(self.bundle, KEY)
        self.report.write_text(json.dumps(record))
        return record

class SarifTests(_SarifFixture):
    def test_metadata_export_all_six_detectors_no_raw_prose_or_severity_claims(self):
        record = self.prepare(verdicts=True)
        raw_before = self.report.read_bytes()
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter") as client:
            code, out, err = self.export()
            client.assert_not_called()
        self.assertEqual(code, 0, err)
        summary = json.loads(out)
        self.assertEqual(summary["candidate_count"], 8)
        self.assertEqual(summary["unlocated_candidates"], 8)
        self.assertFalse(summary["has_warnings"])
        data = json.loads(self.output.read_bytes())
        self.assertEqual(data["version"], "2.1.0")
        run, = data["runs"]
        self.assertEqual(run["properties"]["magiCoverage"], "NOT_ATTESTED")
        self.assertEqual(len(run["properties"]["magiSources"]), 6)
        by_id = {finding["candidate_id"]: finding for finding in record["findings"]}
        for result in run["results"]:
            props = result["properties"]
            ident = props["magiCandidateId"]
            self.assertEqual(result["fingerprints"]["magiCandidateId/v1"], ident)
            self.assertEqual(run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"], result["ruleId"])
            self.assertEqual((result["kind"], result["level"]), ("review", "none"))
            self.assertEqual(props["magiStatus"], "POTENTIAL")
            self.assertEqual(props["magiVotes"], by_id[ident]["votes"])
            self.assertEqual(props["magiEvidenceValidation"], "UNVALIDATED")
            self.assertNotIn("locations", result)
            self.assertNotIn("suppressions", result)
            self.assertNotIn("baselineState", result)
        self.assertNotIn("originalUriBaseIds", run)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.report.read_bytes(), raw_before)
        text = self.output.read_text() + out + err
        for forbidden in ("PRIVATE-RATIONALE", "PRIVATE-RUN", "src/", str(self.root), KEY.hex(),
                          "report_hmac_sha256", "response_hmac_sha256", "authorization_ref"):
            self.assertNotIn(forbidden, text)
        other = self.root / "again.sarif"
        code, _, _ = self.export(output=other)
        self.assertEqual(code, 0)
        self.assertEqual(self.output.read_bytes(), other.read_bytes())

    def test_hosted_mock_report_keeps_selected_and_unselected_candidates(self):
        record = self.prepare()
        selected = record["findings"][0]["candidate_id"]
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter",
                   side_effect=lambda client, **kwargs: SyntheticClient(client)):
            code, hosted, err = self.invoke([
                "assessment-run", "--run-dir", str(self.bundle), "--candidate", selected,
                "--allow-provider-transfer", "--max-sessions", "3",
            ])
        self.assertEqual(code, 3, err)
        self.report.write_text(hosted)
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter") as factory:
            code, out, err = self.export()
            factory.assert_not_called()
        self.assertEqual(code, 3, err)
        run, = json.loads(self.output.read_bytes())["runs"]
        self.assertEqual(run["properties"]["magiHostedStopReason"], "NONE")
        self.assertEqual(len(run["results"]), 8)
        by_id = {r["properties"]["magiCandidateId"]: r["properties"] for r in run["results"]}
        self.assertEqual(by_id[selected]["magiStatus"], "POTENTIAL")
        self.assertTrue(all(p["magiVotes"]["failed"] == 3 for ident, p in by_id.items() if ident != selected))
        self.assertNotIn("FORGED-PROVIDER", self.output.read_text() + out + err)

    def test_missing_participants_warn_and_never_create_safety_result(self):
        self.prepare()
        code, out, err = self.export()
        self.assertEqual(code, 3, err)
        self.assertTrue(json.loads(out)["has_warnings"])
        for result in json.loads(self.output.read_bytes())["runs"][0]["results"]:
            props = result["properties"]
            self.assertIn(props["magiStatus"], ("INCONCLUSIVE", "UNVERIFIED"))
            self.assertEqual(props["magiVotes"]["failed"], 3)
            self.assertEqual(result["kind"], "review")

    def test_failed_source_and_zero_candidates_remain_explicit(self):
        source = json.loads((EXAMPLES / "assessment-plan.json").read_bytes())["sources"][1]
        source["input"] = str(self.root / "missing.json")
        self.prepare([source])
        code, out, err = self.export()
        self.assertEqual(code, 3, err)
        self.assertEqual(json.loads(out)["candidate_count"], 0)
        run, = json.loads(self.output.read_bytes())["runs"]
        self.assertEqual(run["results"], [])
        self.assertTrue(run["properties"]["magiReportHasWarnings"])
        self.assertEqual(run["properties"]["magiSources"][0]["state"], "FAILED")
        self.assertEqual(run["properties"]["magiCoverage"], "NOT_ATTESTED")

    def test_wrong_key_tampered_report_invalid_vote_and_unsealed_are_refused(self):
        report = self.prepare()
        self.assertEqual(self.export(key=bytes(reversed(KEY)).hex())[0], 2)
        for mutation in ("tamper", "unsealed", "resealed-vote", "resealed-reason"):
            with self.subTest(mutation=mutation):
                bad = deepcopy(report)
                if mutation == "tamper":
                    bad["findings"][0]["status"] = "POTENTIAL"
                elif mutation == "unsealed":
                    bad.pop("report_hmac_sha256")
                else:
                    if mutation == "resealed-vote":
                        bad["findings"][0]["participants"][0]["verdict"] = "PRIVATE-VERDICT"
                    else:
                        bad["findings"][0]["reason"] = "PRIVATE-REASON"
                    bad = seal_assessment_report(bad, KEY)
                self.report.write_text(json.dumps(bad))
                code, out, err = self.export()
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertNotIn("PRIVATE", err)
                self.assertFalse(self.output.exists())

    def test_refuses_overwrite_including_symlink(self):
        self.prepare()
        self.output.write_bytes(b"retain")
        self.assertEqual(self.export()[0], 2)
        self.assertEqual(self.output.read_bytes(), b"retain")
        self.output.unlink()
        target = self.root / "target"
        target.write_bytes(b"retain")
        self.output.symlink_to(target)
        self.assertEqual(self.export()[0], 2)
        self.assertTrue(self.output.is_symlink())
        self.assertEqual(target.read_bytes(), b"retain")


@unittest.skipUnless(sys.platform.startswith("linux"), "source snapshots require Linux")
class SarifLocationTests(_SarifFixture):
    def setUp(self):
        super().setUp()
        self.project = self.root / "project"
        (self.project / "src").mkdir(parents=True)
        self.path = "src/example #%.py"
        (self.project / self.path).write_text("PRIVATE-CONTENT\nPRIVATE-TARGET\n")
        (self.project / "src/second.py").write_text("OTHER-PRIVATE-CONTENT\n")
        self.scope = EXAMPLES / "source-review/scope.json"
        self.snapshot = self.root / "snapshot.json"
        scope = parse_artifact_scope(self.scope.read_bytes(), "source")
        self.snapshot.write_bytes(encode_snapshot(create_source_snapshot(
            self.project, [self.path, "src/second.py"], scope, KEY)))
        self.proposals = self.root / "proposals.json"
        self.proposals.write_text(json.dumps({
            "schema_version": "magi-source-candidates/1", "state": "COMPLETED",
            "candidates": [
                {"path": self.path, "start_line": 2, "end_line": 2, "cwe_id": "CWE-862", "severity": "medium"},
                {"path": "src/second.py", "start_line": 1, "end_line": 1, "cwe_id": "UNKNOWN", "severity": "unknown"},
            ],
        }))
        self.review_plan = self.root / "review-plan.json"

    def prepare_locations(self, *, selection=True, round_id="round-1"):
        code, out, err = self.invoke([
            "assessment-prepare", "--tool", "source-review", "--source-id", "ai-source",
            "--input", str(self.proposals), "--scope", str(self.scope), "--engine-version", "synthetic",
            "--rules-version", "synthetic", "--observed-at", "2026-01-01T00:00:00Z",
            "--source-snapshot", str(self.snapshot), "--snapshot-root", str(self.project),
            "--output-dir", str(self.bundle), "--assessment-id", "sarif", "--round-id", round_id,
        ])
        self.assertEqual(code, 0, err)
        ids = [item["candidate_id"] for item in json.loads(out)["requests"]]
        record = collect_assessment(self.bundle, KEY)
        self.report.write_text(json.dumps(record))
        code, out, err = self.invoke([
            "source-review-plan", "--run-dir", str(self.bundle), "--source-id", "ai-source",
            "--project-root", str(self.project), "--scope", str(self.scope), "--snapshot", str(self.snapshot),
            "--proposals", str(self.proposals), "--output", str(self.review_plan),
            *(["--all-candidates"] if selection else ["--candidate", ids[0]]),
        ])
        self.assertEqual(code, 0, err)
        return record

    def location_args(self):
        return ["--include-source-locations", "--run-dir", str(self.bundle),
                "--source-review-plan", str(self.review_plan)]

    def test_opt_in_locations_from_sealed_plan_only(self):
        self.prepare_locations()
        with patch("magi_sec.adapters.source_snapshot._read_file", side_effect=AssertionError("source reread")):
            code, out, err = self.export(self.location_args())
        self.assertEqual(code, 3, err)  # participant responses unavailable
        self.assertEqual(json.loads(out)["located_candidates"], 2)
        run, = json.loads(self.output.read_bytes())["runs"]
        positions = {item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]:
                     item["locations"][0]["physicalLocation"]["region"] for item in run["results"]}
        self.assertEqual(positions["src/example%20%23%25.py"], {"startLine": 2, "endLine": 2})
        self.assertIn("src/second.py", positions)
        self.assertIn("%SRCROOT%", run["originalUriBaseIds"])
        self.assertNotIn("uri", run["originalUriBaseIds"]["%SRCROOT%"])
        all_text = self.output.read_text() + out + err
        for forbidden in ("PRIVATE-CONTENT", "PRIVATE-TARGET", "OTHER-PRIVATE-CONTENT", str(self.project), KEY.hex()):
            self.assertNotIn(forbidden, all_text)
        self.assertNotIn("src/", out + err)

    def test_partial_plan_keeps_unlocated_results(self):
        self.prepare_locations(selection=False)
        code, out, _ = self.export(self.location_args())
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out)["located_candidates"], 1)
        results = json.loads(self.output.read_bytes())["runs"][0]["results"]
        self.assertEqual(len(results), 2)
        self.assertEqual(sum("locations" in result for result in results), 1)

    def test_plan_cannot_release_coordinates_without_full_explicit_opt_in(self):
        self.prepare_locations()
        for args in (self.location_args()[1:], ["--include-source-locations"],
                     ["--run-dir", str(self.bundle)], ["--source-review-plan", str(self.review_plan)]):
            with self.subTest(args=args):
                self.assertEqual(self.export(args)[0], 2)
                self.assertFalse(self.output.exists())

    def test_wrong_report_manifest_or_tampered_plan_refused(self):
        record = self.prepare_locations()
        raw_plan = self.review_plan.read_bytes()
        bad_plan = json.loads(raw_plan)
        bad_plan["entries"][0]["target"]["path"] = "src/other.py"
        self.review_plan.write_text(json.dumps(bad_plan))
        self.assertEqual(self.export(self.location_args())[0], 2)
        self.assertFalse(self.output.exists())
        self.review_plan.write_bytes(raw_plan)
        record["manifest_hmac_sha256"] = "0" * 64
        self.report.write_text(json.dumps(seal_assessment_report(record, KEY)))
        self.assertEqual(self.export(self.location_args())[0], 2)
        self.assertFalse(self.output.exists())
